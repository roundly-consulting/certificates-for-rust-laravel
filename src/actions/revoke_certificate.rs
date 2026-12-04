use laravel::model::update;

use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::events::CertificateRevoked;
use crate::models::Certificate;

/// Records a revocation in the registry: Issued/Renewed → Revoked, keeping the reason in
/// `last_error` and firing `CertificateRevoked`. It doesn't contact the CA or the cluster: no
/// bundled driver has an upstream revocation call.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeCertificate;

impl RevokeCertificate {
    /// Revokes `certificate`.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::IllegalTransition`] when its status can't be revoked.
    pub async fn execute(
        &self,
        mut certificate: Certificate,
        reason: Option<String>,
    ) -> Result<Certificate, CertificatesError> {
        if !certificate.status.can_transition_to(CertificateStatus::Revoked) {
            return Err(CertificatesError::illegal(
                certificate.status,
                CertificateStatus::Revoked,
            ));
        }
        update!(certificate {
            status: CertificateStatus::Revoked,
            last_error: reason.clone(),
        })
        .await?;
        CertificateRevoked {
            certificate: certificate.clone(),
            reason,
        }
        .dispatch()
        .await?;
        Ok(certificate)
    }
}
