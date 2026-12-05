//! The per-certificate provisioning lock (the PHP twin's `ProvisioningLock`).

use laravel::cache::{self, Lock};
use laravel::time::ToSpan;

use crate::CertificatesConfig;
use crate::error::CertificatesError;

/// The lock that keeps two processes from provisioning the certificate `name` at once:
/// `{CERTIFICATES_LOCK_NAME}:{name}`, held for `CERTIFICATES_LOCK_SECONDS`.
pub(crate) fn for_name(name: &str) -> Result<Lock, CertificatesError> {
    let config = CertificatesConfig::current();
    let lock_name = format!("{}:{name}", config.lock_name.or("certificates:generate"));
    Ok(cache::lock(&lock_name, config.lock_seconds().seconds())?)
}

/// Runs `work` while holding the lock of `name`, or fails with `in_progress` when another
/// process holds it. The lock is released however `work` ends, also when the caller stops
/// waiting (a dropped future: a timeout, a client gone), through the cache's `Lock::get`.
pub(crate) async fn holding<T, F>(name: &str, domain: &str, work: F) -> Result<T, CertificatesError>
where
    F: Future<Output = Result<T, CertificatesError>>,
{
    let lock = for_name(name)?;
    match lock.get(move || async move { Ok(work.await) }).await? {
        Some(outcome) => outcome,
        None => Err(CertificatesError::in_progress(domain)),
    }
}
