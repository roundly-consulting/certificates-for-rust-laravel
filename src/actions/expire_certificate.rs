use laravel::model::update;

use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::events::CertificateExpired;
use crate::models::Certificate;

/// Marks a registry certificate expired: Issued/Renewed → Expired, firing `CertificateExpired`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExpireCertificate;

impl ExpireCertificate {
    /// Expires `certificate`.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::IllegalTransition`] when its status can't expire.
    pub async fn execute(&self, mut certificate: Certificate) -> Result<Certificate, CertificatesError> {
        if !certificate.status.can_transition_to(CertificateStatus::Expired) {
            return Err(CertificatesError::illegal(
                certificate.status,
                CertificateStatus::Expired,
            ));
        }
        update!(certificate {
            status: CertificateStatus::Expired,
        })
        .await?;
        CertificateExpired {
            certificate: certificate.clone(),
        }
        .dispatch()
        .await?;
        Ok(certificate)
    }
}
