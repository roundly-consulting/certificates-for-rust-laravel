use laravel::model::update;

use crate::drivers::Drivers;
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::events::CertificateRenewed;
use crate::models::{Certificate, days_after};
use crate::support::{lock, status_cache};

/// Renews one registry certificate through its own driver: Issued, Renewed or Failed →
/// Renewing → Renewed.
///
/// The provider's report is the proof: a status that isn't live, the very same certificate (same
/// fingerprint), or (without a fingerprint) an expiry no later than before is a failed renewal.
/// A failed renewal moves the row to Failed and fires `CertificateFailed` before the error
/// returns; a Failed row stays renewable.
///
/// It holds the certificate's provisioning lock, and the row moves to Renewing only while it
/// still holds the status this process read: a concurrent renewal, or a model loaded before
/// another process renewed it, fails with `ProvisioningInProgress` instead of renewing twice. A
/// row an interrupted renewal left in Renewing for longer than the lock lives is renewed again.
#[derive(Debug, Clone)]
pub struct RenewCertificate {
    drivers: Drivers,
}

impl RenewCertificate {
    /// The action over `drivers`.
    #[must_use]
    pub fn new(drivers: Drivers) -> Self {
        Self { drivers }
    }

    /// Renews `certificate`.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::IllegalTransition`] when its status can't renew,
    /// [`CertificatesError::ProvisioningInProgress`], or the driver's failure.
    pub async fn execute(&self, certificate: Certificate) -> Result<Certificate, CertificatesError> {
        if !certificate.can_renew() {
            return Err(CertificatesError::illegal(
                certificate.status,
                CertificateStatus::Renewing,
            ));
        }
        let name = certificate.name.clone();
        let domain = certificate.domain.clone();
        Box::pin(lock::holding(&name, &domain, self.renew(certificate))).await
    }

    async fn renew(&self, mut certificate: Certificate) -> Result<Certificate, CertificatesError> {
        let previous_fingerprint = certificate.fingerprint.clone();
        let previous_expires_at = certificate.expires_at;
        claim(&mut certificate).await?;
        let outcome = async {
            let provider = self.drivers.get(&certificate.driver)?;
            let domains = certificate.all_domains();
            // A SAN certificate is re-provisioned for every domain it covers: renewing only the
            // primary would silently drop the other hosts from the live certificate.
            if provider.supports_multiple_domains() && domains.len() > 1 {
                provider.generate_many(&certificate.name, &domains).await?;
            } else {
                provider.generate(&certificate.name, &certificate.domain).await?;
            }
            let report = provider.status(&certificate.name, &certificate.domain).await?;
            if let Some(report) = &report {
                if !report.status.is_active() {
                    return Err(CertificatesError::provider_reported(
                        &certificate.driver,
                        &certificate.domain,
                        report.status,
                    ));
                }
                // Same fingerprint = the same certificate: nothing was renewed.
                if report.fingerprint.is_some() && report.fingerprint == previous_fingerprint {
                    return Err(CertificatesError::not_renewed(&certificate.driver, &certificate.domain));
                }
                // Without a fingerprint the expiry is the proof: cert-manager keeps reporting
                // Ready while its renewal fails, so an unchanged notAfter is no renewal.
                if report.fingerprint.is_none()
                    && let (Some(reported), Some(previous)) = (report.expires_at, previous_expires_at)
                    && reported <= previous
                {
                    return Err(CertificatesError::not_renewed(&certificate.driver, &certificate.domain));
                }
            }
            Ok(report)
        }
        .await;
        // Whatever happened, the backend changed: a cached report predates it.
        let forgotten = status_cache::forget(&certificate.driver, &certificate.name).await;
        let report = match outcome {
            Ok(report) => report,
            Err(error) => {
                super::fail(&mut certificate, &error).await?;
                return Err(error);
            }
        };
        forgotten?;
        let reported =
            |field: fn(&crate::data::CertificateStatusReport) -> Option<String>| report.as_ref().and_then(field);
        let issuer = reported(|report| report.issuer.clone()).or_else(|| certificate.issuer.clone());
        let serial = reported(|report| report.serial.clone()).or_else(|| certificate.serial.clone());
        let fingerprint = reported(|report| report.fingerprint.clone()).or_else(|| certificate.fingerprint.clone());
        update!(certificate {
            issuer: issuer,
            serial: serial,
            fingerprint: fingerprint,
        })
        .await?;
        let expires_at = report
            .as_ref()
            .and_then(|report| report.expires_at)
            .unwrap_or_else(|| days_after(crate::now(), 90));
        super::mark_renewed(&mut certificate, expires_at).await?;
        CertificateRenewed {
            certificate: certificate.clone(),
        }
        .dispatch()
        .await?;
        Ok(certificate)
    }
}

/// Moves the row to Renewing in one conditional update, only while it still holds the status
/// this process read. A stuck Renewing row is taken over once: whoever reclaims it first moves
/// its timestamp, and a second process holding the same stale model then matches nothing.
async fn claim(certificate: &mut Certificate) -> Result<(), CertificatesError> {
    let now = crate::now();
    // On the connection the row was read from, where every later write of this renewal goes.
    let mut query = on_read_connection(certificate)
        .filter(Certificate::id.eq(certificate.id))
        .filter(Certificate::status.eq(certificate.status));
    if certificate.is_stale_renewal() {
        query = match certificate.updated_at {
            Some(at) => query.filter(Certificate::updated_at.eq(at)),
            None => query.filter(Certificate::updated_at.is_null()),
        };
    }
    let claimed = update!(query {
        status: CertificateStatus::Renewing,
        updated_at: Some(now),
    })
    .await?;
    if claimed != 1 {
        return Err(CertificatesError::in_progress(certificate.domain.clone()));
    }
    certificate.status = CertificateStatus::Renewing;
    certificate.updated_at = Some(now);
    Ok(())
}

/// A registry query on the connection `certificate` was read from, where `update!` on it writes.
/// Laravel Rust keeps that name on the model's (doc-hidden) connection marker; there is no other
/// accessor for it.
fn on_read_connection(certificate: &Certificate) -> laravel::db::Builder<Certificate> {
    use laravel::model::Model as _;

    let query = Certificate::query();
    match certificate.__connection().name() {
        Some(name) => query.connection(name),
        None => query,
    }
}
