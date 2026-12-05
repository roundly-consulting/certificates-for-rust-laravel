use laravel::model::update;

use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::models::{Certificate, days_before};

/// Soft-deletes registry rows untouched for `days` days. Without a status only dead ends
/// (expired, failed, revoked) are pruned; with one, exactly that status.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneCertificates;

impl PruneCertificates {
    /// Prunes; returns how many rows were soft-deleted.
    ///
    /// # Errors
    ///
    /// When the registry can't be written.
    pub async fn execute(&self, days: i64, status: Option<CertificateStatus>) -> Result<u64, CertificatesError> {
        let cutoff = days_before(crate::now(), days);
        let query = Certificate::live().filter(Certificate::updated_at.le(cutoff));
        let query = match status {
            Some(status) => query.filter(Certificate::status.eq(status)),
            None => query.filter(Certificate::status.is_in([
                CertificateStatus::Expired,
                CertificateStatus::Failed,
                CertificateStatus::Revoked,
            ])),
        };
        // Row by row, as PHP's `$certificate->delete()` loop: each prune fires the model's
        // `Updated` event, so a host listener can clean up the stored material.
        let mut pruned = 0;
        for mut certificate in query.get().await? {
            let now = crate::now();
            update!(certificate {
                deleted_at: Some(now),
                updated_at: Some(now),
            })
            .await?;
            pruned += 1;
        }
        Ok(pruned)
    }
}
