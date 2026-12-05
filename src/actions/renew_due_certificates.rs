use crate::actions::RenewCertificate;
use crate::data::{RenewalFailure, RenewalReport};
use crate::error::CertificatesError;
use crate::events::CertificateExpiring;
use crate::jobs::RenewCertificateJob;
use crate::models::Certificate;

/// Renews every certificate expiring within the threshold or already past expiry (Issued,
/// Renewed, or Failed by an earlier attempt). `CertificateExpiring` fires for each, then it is
/// renewed inline or, with `queue`, handed to [`RenewCertificateJob`].
///
/// Each certificate is attempted on its own: one that fails is reported and the run moves on,
/// so a single CA rejection can't leave the rest of the due set to expire.
#[derive(Debug, Clone)]
pub struct RenewDueCertificates {
    renew: RenewCertificate,
}

impl RenewDueCertificates {
    /// The action renewing through `renew`.
    #[must_use]
    pub fn new(renew: RenewCertificate) -> Self {
        Self { renew }
    }

    /// Renews (or queues) what is due within `threshold_days` (the configured threshold when
    /// `None`); `connection` is the registry's connection the queued jobs read.
    ///
    /// # Errors
    ///
    /// Only when the due set can't be read: a failing certificate lands in the report.
    pub async fn execute(
        &self,
        threshold_days: Option<i64>,
        queue: bool,
        connection: Option<&str>,
    ) -> Result<RenewalReport, CertificatesError> {
        let threshold_days = threshold_days.unwrap_or_else(|| crate::CertificatesConfig::current().threshold_days());
        let due = Certificate::expiring(Some(threshold_days))
            .order_by(Certificate::expires_at)
            .order_by(Certificate::id)
            .get()
            .await?;
        let mut report = RenewalReport::default();
        for certificate in due {
            match Box::pin(self.attempt(certificate.clone(), threshold_days, queue, connection)).await {
                Ok(Outcome::Renewed(renewed)) => report.renewed.push(*renewed),
                Ok(Outcome::Queued) => report.queued.push(certificate),
                Err(error) => {
                    laravel::report(error.clone());
                    // The row as the failure left it (`Failed`, its `last_error`), as PHP reports
                    // the model `markFailed` updated; the row read before when it can't be re-read.
                    let failed = certificate.fresh().await.ok().flatten().unwrap_or(certificate);
                    report.failed.push(RenewalFailure {
                        certificate: failed,
                        error,
                    });
                }
            }
        }
        Ok(report)
    }

    async fn attempt(
        &self,
        certificate: Certificate,
        threshold_days: i64,
        queue: bool,
        connection: Option<&str>,
    ) -> Result<Outcome, CertificatesError> {
        CertificateExpiring {
            days_until_expiry: certificate.days_until_expiry().unwrap_or(0),
            certificate: certificate.clone(),
        }
        .dispatch()
        .await?;
        if queue {
            RenewCertificateJob::queue(certificate.id, connection.map(str::to_owned), Some(threshold_days)).await?;
            return Ok(Outcome::Queued);
        }
        Ok(Outcome::Renewed(Box::new(
            Box::pin(self.renew.execute(certificate)).await?,
        )))
    }
}

enum Outcome {
    Renewed(Box<Certificate>),
    Queued,
}
