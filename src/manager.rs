//! The API's implementation: thin methods that run an action (the PHP twin's
//! `CertificatesManager`).

use std::sync::Arc;

use alerts_for_rust_laravel::{OwnerHealth, PendingMonitor};
use laravel::db;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use package_toolkit_for_rust_laravel::{app, async_trait};
use serde_json::Value;

use crate::actions::{
    ExpireCertificate, IssueCertificate, PruneCertificates, RenewCertificate, RenewDueCertificates, RevokeCertificate,
    SyncCertificates,
};
use crate::alerts::{CertificateExpiryCheck, live_notifiable};
use crate::contract::{CertificateTarget, CertificatesApi};
use crate::data::{self, CertificateStatusReport, RemoteCertificate, RenewalReport};
use crate::drivers::{CertificateProvider, Drivers};
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::handle::CertificateHandle;
use crate::jobs::RenewCertificateJob;
use crate::models::Certificate;
use crate::support::{lock, name, status_cache};
use crate::{CertificatesConfig, TABLE};

/// Runs `work` on the registry connection `connection` (the default one when `None`).
pub(crate) async fn scoped<T>(connection: Option<&str>, work: impl Future<Output = T>) -> T {
    // Boxed: an issuance is a large future, and nesting it in the connection scope on the
    // caller's stack overflowed a 2 MiB thread in debug builds.
    let work = Box::pin(work);
    match connection {
        Some(connection) => db::using_connection(connection, work).await,
        None => work.await,
    }
}

/// The driver registry from the container.
pub(crate) async fn drivers() -> Result<Drivers, CertificatesError> {
    Ok(Drivers::clone(&*laravel::resolve::<Drivers>().await?))
}

/// Issue, track, renew and monitor certificates; every method runs an action, so the fake and a
/// swapped action see every call.
#[derive(Debug, Clone)]
pub struct CertificatesManager {
    drivers: Drivers,
    connection: Option<String>,
}

impl CertificatesManager {
    /// The manager over `drivers`, on the configured registry connection (read per call).
    #[must_use]
    pub fn new(drivers: Drivers) -> Self {
        Self {
            drivers,
            connection: None,
        }
    }

    /// The registry connection: the one `on` chose, else `CERTIFICATES_DB_CONNECTION`.
    fn connection(&self) -> Option<String> {
        self.connection
            .clone()
            .or_else(|| CertificatesConfig::current().connection())
    }

    /// The driver registry.
    #[must_use]
    pub fn drivers(&self) -> &Drivers {
        &self.drivers
    }

    async fn run<T>(&self, work: impl Future<Output = T>) -> T {
        scoped(self.connection().as_deref(), work).await
    }

    async fn registry_available(&self) -> Result<bool, CertificatesError> {
        let connection = self
            .connection()
            .unwrap_or_else(|| db::manager().default_connection_name());
        Ok(db::connection(&connection)?.schema().has_table(TABLE).await?)
    }

    async fn resolve(&self, target: CertificateTarget) -> Result<Certificate, CertificatesError> {
        match target {
            CertificateTarget::Model(certificate) => Ok(*certificate),
            CertificateTarget::Domain(domain) => self
                .find(&domain, None)
                .await?
                .ok_or_else(|| CertificatesError::not_found(domain)),
        }
    }

    async fn newest(
        &self,
        domain: &str,
        driver: Option<&str>,
        covering: bool,
    ) -> Result<Option<Certificate>, CertificatesError> {
        let query = if covering {
            Certificate::covering_domain(domain)
        } else {
            Certificate::for_domain(domain)
        };
        let query = match driver {
            Some(driver) => query.filter(Certificate::driver.eq(driver.to_owned())),
            None => query,
        };
        Ok(self.run(query.order_by(Certificate::id.desc()).first()).await?)
    }
}

#[async_trait]
impl CertificatesApi for CertificatesManager {
    fn on(&self, connection: Option<&str>) -> Arc<dyn CertificatesApi> {
        Arc::new(Self {
            drivers: self.drivers.clone(),
            connection: connection.map(str::to_owned),
        })
    }

    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        running()?;
        self.drivers.provider(None)?.get().await
    }

    async fn exists(&self, domain: &str, driver: Option<&str>) -> Result<bool, CertificatesError> {
        running()?;
        self.drivers
            .provider(driver)?
            .exists(&name::for_domain(domain), domain)
            .await
    }

    async fn generate(&self, domain: &str) -> Result<bool, CertificatesError> {
        running()?;
        if self.registry_available().await? {
            return match self.issue(data::IssueCertificate::new(domain)).await {
                Ok(_) => Ok(true),
                Err(CertificatesError::ProvisioningInProgress { .. }) => Ok(false),
                Err(error) => Err(error),
            };
        }
        let name = name::for_domain(domain);
        let provider = self.drivers.provider(None)?;
        match lock::holding(&name, domain, provider.generate(&name, domain)).await {
            Ok(()) => Ok(true),
            Err(CertificatesError::ProvisioningInProgress { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn issue(&self, data: data::IssueCertificate) -> Result<Certificate, CertificatesError> {
        running()?;
        Box::pin(self.run(IssueCertificate::new(self.drivers.clone()).execute(data))).await
    }

    async fn issue_if_missing(&self, domain: &str, driver: Option<&str>) -> Result<Certificate, CertificatesError> {
        running()?;
        if let Some(existing) = self.covering(domain, driver).await?
            && existing.is_active()
        {
            return Ok(existing);
        }
        let mut data = data::IssueCertificate::new(domain);
        data.driver = driver.map(str::to_owned);
        self.issue(data).await
    }

    async fn find(&self, domain: &str, driver: Option<&str>) -> Result<Option<Certificate>, CertificatesError> {
        running()?;
        if !self.registry_available().await? {
            return Ok(None);
        }
        self.newest(domain, driver, false).await
    }

    async fn covering(&self, domain: &str, driver: Option<&str>) -> Result<Option<Certificate>, CertificatesError> {
        running()?;
        if !self.registry_available().await? {
            return Ok(None);
        }
        match self.newest(domain, driver, false).await? {
            Some(own) => Ok(Some(own)),
            None => self.newest(domain, driver, true).await,
        }
    }

    async fn status(&self, domain: &str, driver: Option<&str>) -> Result<Option<CertificateStatus>, CertificatesError> {
        running()?;
        Ok(self
            .covering(domain, driver)
            .await?
            .map(|certificate| certificate.status))
    }

    async fn status_report(
        &self,
        domain: &str,
        driver: Option<&str>,
        fresh: bool,
    ) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        running()?;
        let driver = driver.map_or_else(|| self.drivers.default_driver(), str::to_owned);
        status_cache::resolve(&self.drivers, &driver, &name::for_domain(domain), domain, fresh).await
    }

    async fn expiring(&self, days: Option<i64>, driver: Option<&str>) -> Result<Vec<Certificate>, CertificatesError> {
        running()?;
        let query = Certificate::expiring(days);
        let query = match driver {
            Some(driver) => query.filter(Certificate::driver.eq(driver.to_owned())),
            None => query,
        };
        Ok(self
            .run(query.order_by(Certificate::expires_at).order_by(Certificate::id).get())
            .await?)
    }

    async fn renew(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError> {
        running()?;
        let certificate = self.resolve(certificate).await?;
        Box::pin(self.run(RenewCertificate::new(self.drivers.clone()).execute(certificate))).await
    }

    async fn renew_later(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError> {
        running()?;
        let certificate = self.resolve(certificate).await?;
        if !certificate.can_renew() {
            return Err(CertificatesError::illegal(
                certificate.status,
                CertificateStatus::Renewing,
            ));
        }
        let connection = crate::actions::connection_of(&certificate).or_else(|| self.connection());
        RenewCertificateJob::queue(certificate.id, connection, None).await?;
        Ok(certificate)
    }

    async fn renew_due(&self, threshold_days: Option<i64>, queue: bool) -> Result<RenewalReport, CertificatesError> {
        running()?;
        let action = RenewDueCertificates::new(RenewCertificate::new(self.drivers.clone()));
        Box::pin(self.run(action.execute(threshold_days, queue, self.connection().as_deref()))).await
    }

    async fn revoke(
        &self,
        certificate: CertificateTarget,
        reason: Option<String>,
    ) -> Result<Certificate, CertificatesError> {
        running()?;
        let certificate = self.resolve(certificate).await?;
        self.run(RevokeCertificate.execute(certificate, reason)).await
    }

    async fn expire(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError> {
        running()?;
        let certificate = self.resolve(certificate).await?;
        self.run(ExpireCertificate.execute(certificate)).await
    }

    async fn sync(&self, driver: Option<&str>) -> Result<u64, CertificatesError> {
        running()?;
        Box::pin(self.run(SyncCertificates::new(self.drivers.clone()).execute(driver))).await
    }

    async fn prune(&self, days: i64, status: Option<CertificateStatus>) -> Result<u64, CertificatesError> {
        running()?;
        self.run(PruneCertificates.execute(days, status)).await
    }

    async fn monitor_expiry(
        &self,
        certificate: &Certificate,
        notifiable: Option<ModelRef>,
    ) -> Result<PendingMonitor, CertificatesError> {
        running()?;
        let Some(target) = live_notifiable(certificate, notifiable).await? else {
            return Err(CertificatesError::NoAlertNotifiable {
                domain: certificate.domain.clone(),
            });
        };
        let connection = crate::actions::connection_of(certificate).or_else(|| self.connection());
        Ok(OwnerHealth::new(target)
            .monitor(CertificateExpiryCheck::KEY)
            .await?
            .tags(["certificates"])
            .meta([
                ("certificate_id", Value::from(certificate.id)),
                ("connection", connection.map_or(Value::Null, Value::from)),
            ]))
    }

    fn driver(&self, name: Option<&str>) -> Result<Arc<dyn CertificateProvider>, CertificatesError> {
        running()?;
        self.drivers.provider(name)
    }

    fn handle(&self, domains: Vec<String>) -> CertificateHandle {
        CertificateHandle::new(Arc::new(self.clone()), domains)
    }

    fn extend(&self, name: &str, provider: Arc<dyn CertificateProvider>) {
        self.drivers.extend(name, provider);
    }
}

/// `Ok` inside a running application: the actions read config and the registry, which panic
/// outside one.
fn running() -> Result<(), CertificatesError> {
    Ok(app::ensure_running("CertificatesManager")?)
}
