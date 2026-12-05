//! The package's use cases. The manager calls them; call them directly when you need one
//! without the container.

mod expire_certificate;
mod issue_certificate;
mod prune_certificates;
mod renew_certificate;
mod renew_due_certificates;
mod revoke_certificate;
mod sync_certificates;

pub use expire_certificate::ExpireCertificate;
pub use issue_certificate::IssueCertificate;
pub use prune_certificates::PruneCertificates;
pub use renew_certificate::RenewCertificate;
pub use renew_due_certificates::RenewDueCertificates;
pub use revoke_certificate::RevokeCertificate;
pub use sync_certificates::SyncCertificates;

use laravel::model::update;
use laravel::time::Timestamp;

use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::events::CertificateFailed;
use crate::models::Certificate;

/// Issued now, expiring at `expires_at` (the PHP twin's `markIssued`).
pub(crate) async fn mark_issued(certificate: &mut Certificate, expires_at: Timestamp) -> Result<(), CertificatesError> {
    update!(certificate {
        status: CertificateStatus::Issued,
        issued_at: Some(crate::now()),
        expires_at: Some(expires_at),
        last_error: None::<String>,
    })
    .await?;
    Ok(())
}

/// Renewed now, expiring at `expires_at` (the PHP twin's `markRenewed`).
pub(crate) async fn mark_renewed(
    certificate: &mut Certificate,
    expires_at: Timestamp,
) -> Result<(), CertificatesError> {
    update!(certificate {
        status: CertificateStatus::Renewed,
        expires_at: Some(expires_at),
        last_renewed_at: Some(crate::now()),
        last_error: None::<String>,
    })
    .await?;
    Ok(())
}

/// Failed with `reason`, and [`CertificateFailed`] dispatched (the PHP twin's `markFailed` and
/// the event the issue and renew actions fire with it).
pub(crate) async fn fail(certificate: &mut Certificate, error: &CertificatesError) -> Result<(), CertificatesError> {
    let reason = error.to_string();
    update!(certificate {
        status: CertificateStatus::Failed,
        last_error: Some(reason.clone()),
    })
    .await?;
    CertificateFailed {
        certificate: certificate.clone(),
        reason,
    }
    .dispatch()
    .await?;
    Ok(())
}

/// The connection `certificate` was read from: its own, else the current default (which a
/// connection-bound API scopes), so a check or job reads the same registry.
pub(crate) fn connection_of(certificate: &Certificate) -> Option<String> {
    package_toolkit_for_rust_laravel::database::read_connection(certificate)
        .map_or_else(|| laravel::db::manager().default_connection_name(), str::to_owned)
        .into()
}
