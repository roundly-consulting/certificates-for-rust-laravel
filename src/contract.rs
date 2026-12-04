//! The package's API contract: what the `certificates()` helper resolves (the PHP twin's
//! `Certificates` facade surface). [`CertificatesManager`](crate::CertificatesManager) implements
//! it; [`CertificatesFake`](crate::CertificatesFake) stands in for it in tests.

use std::sync::Arc;

use alerts_for_rust_laravel::PendingMonitor;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::{CertificateStatusReport, IssueCertificate, RemoteCertificate, RenewalReport};
use crate::drivers::CertificateProvider;
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::handle::CertificateHandle;
use crate::models::Certificate;

/// A registry certificate to act on: the row itself, or a domain resolving to its newest row.
#[derive(Debug, Clone)]
pub enum CertificateTarget {
    /// The row.
    Model(Box<Certificate>),
    /// A domain (its newest row).
    Domain(String),
}

impl From<Certificate> for CertificateTarget {
    fn from(certificate: Certificate) -> Self {
        Self::Model(Box::new(certificate))
    }
}

impl From<&Certificate> for CertificateTarget {
    fn from(certificate: &Certificate) -> Self {
        Self::Model(Box::new(certificate.clone()))
    }
}

impl From<&str> for CertificateTarget {
    fn from(domain: &str) -> Self {
        Self::Domain(domain.to_owned())
    }
}

impl From<String> for CertificateTarget {
    fn from(domain: String) -> Self {
        Self::Domain(domain)
    }
}

/// Issue, track, renew and monitor TLS certificates.
#[async_trait]
pub trait CertificatesApi: Send + Sync {
    /// The same API on the registry connection `connection` (`None` for the configured one).
    fn on(&self, connection: Option<&str>) -> Arc<dyn CertificatesApi>;

    /// Every certificate the default driver holds.
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError>;

    /// Whether `driver` (the default one when `None`) holds a certificate for `domain`.
    async fn exists(&self, domain: &str, driver: Option<&str>) -> Result<bool, CertificatesError>;

    /// Provisions a certificate for `domain`: `false`, without provisioning, while another process
    /// provisions it. With the registry table present, the lifecycle is recorded and events fire.
    async fn generate(&self, domain: &str) -> Result<bool, CertificatesError>;

    /// Issues a certificate, recording it in the registry.
    async fn issue(&self, data: IssueCertificate) -> Result<Certificate, CertificatesError>;

    /// Issues a certificate unless an active one (its own, or a SAN one listing it) covers `domain`
    /// on `driver` (any driver when `None`).
    async fn issue_if_missing(&self, domain: &str, driver: Option<&str>) -> Result<Certificate, CertificatesError>;

    /// The newest live registry row of `domain` (on `driver` when given).
    async fn find(&self, domain: &str, driver: Option<&str>) -> Result<Option<Certificate>, CertificatesError>;

    /// The registry row covering `domain`: its own row first, else the newest SAN row listing it.
    async fn covering(&self, domain: &str, driver: Option<&str>) -> Result<Option<Certificate>, CertificatesError>;

    /// The status of the certificate covering `domain`.
    async fn status(&self, domain: &str, driver: Option<&str>) -> Result<Option<CertificateStatus>, CertificatesError>;

    /// What the driver reports about `domain`'s certificate, through the status cache (`fresh`
    /// skips and refreshes it); `None` when the driver doesn't report status.
    async fn status_report(
        &self,
        domain: &str,
        driver: Option<&str>,
        fresh: bool,
    ) -> Result<Option<CertificateStatusReport>, CertificatesError>;

    /// Registry rows due within `days` (the configured threshold when `None`) or already past
    /// expiry, soonest first.
    async fn expiring(&self, days: Option<i64>, driver: Option<&str>) -> Result<Vec<Certificate>, CertificatesError>;

    /// Renews a certificate now, through its own driver.
    async fn renew(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError>;

    /// Queues a renewal; a status that can't renew is refused now, not in the worker.
    async fn renew_later(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError>;

    /// Renews (inline, or queued with `queue`) everything due within the threshold.
    async fn renew_due(&self, threshold_days: Option<i64>, queue: bool) -> Result<RenewalReport, CertificatesError>;

    /// Records a revocation.
    async fn revoke(
        &self,
        certificate: CertificateTarget,
        reason: Option<String>,
    ) -> Result<Certificate, CertificatesError>;

    /// Marks a certificate expired.
    async fn expire(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError>;

    /// Pulls `driver`'s (the default one when `None`) certificates into the registry; returns how
    /// many were written.
    async fn sync(&self, driver: Option<&str>) -> Result<u64, CertificatesError>;

    /// Soft-deletes rows untouched for `days` days: expired, failed and revoked ones, or exactly
    /// `status`. Returns how many.
    async fn prune(&self, days: i64, status: Option<CertificateStatus>) -> Result<u64, CertificatesError>;

    /// Schedules expiry monitoring of `certificate` with the alerts package. The notifiable is the
    /// explicit one, else `CERTIFICATES_ALERTS_NOTIFIABLE`, else the certificate's owner.
    async fn monitor_expiry(
        &self,
        certificate: &Certificate,
        notifiable: Option<ModelRef>,
    ) -> Result<PendingMonitor, CertificatesError>;

    /// The driver `name` (the default one when `None`).
    fn driver(&self, name: Option<&str>) -> Result<Arc<dyn CertificateProvider>, CertificatesError>;

    /// A handle for the certificate of `domains` (the first is the primary), bound to this API.
    /// [`domain`](Self::domain) and [`domains`](Self::domains) build one.
    fn handle(&self, domains: Vec<String>) -> CertificateHandle;

    /// Registers a custom driver.
    fn extend(&self, name: &str, provider: Arc<dyn CertificateProvider>);

    /// The certificate (secret) name of `domain`: lowercase, DNS-1123 safe, at most 253
    /// characters.
    fn certificate_name(&self, domain: &str) -> String {
        crate::support::name::for_domain(domain)
    }
}

impl dyn CertificatesApi {
    /// A handle for `domain`: fluent issuance plus the lifecycle verbs and reads for it.
    #[must_use]
    pub fn domain(&self, domain: &str) -> CertificateHandle {
        self.handle(vec![domain.to_owned()])
    }

    /// A handle for a SAN certificate led by the first of `domains`.
    #[must_use]
    pub fn domains<S: Into<String>>(&self, domains: impl IntoIterator<Item = S>) -> CertificateHandle {
        self.handle(domains.into_iter().map(Into::into).collect())
    }
}
