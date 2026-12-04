//! Cached provider status reports (the PHP twin's `CachedStatusResolver`).

use laravel::cache::{self, Repository};
use laravel::time::ToSpan;

use crate::CertificatesConfig;
use crate::data::CertificateStatusReport;
use crate::drivers::Drivers;
use crate::error::CertificatesError;

fn key(driver: &str, name: &str) -> String {
    format!("certificates:status:{driver}:{name}")
}

fn store(config: &CertificatesConfig) -> Result<Repository, CertificatesError> {
    Ok(match config.status_cache_store.get() {
        Some(name) => cache::store(name)?,
        None => cache::manager().default_store()?,
    })
}

/// The report of `driver` for `name`: `None` when the driver doesn't report. Cached for
/// `CERTIFICATES_STATUS_CACHE_TTL` seconds unless the cache is off or `fresh` (a fresh read
/// refreshes the cache).
pub(crate) async fn resolve(
    drivers: &Drivers,
    driver: &str,
    name: &str,
    domain: &str,
    fresh: bool,
) -> Result<Option<CertificateStatusReport>, CertificatesError> {
    let provider = drivers.get(driver)?;
    let config = CertificatesConfig::current();
    let ttl = config.status_cache_ttl.get().seconds();
    if !config.status_cache.0 || fresh {
        let report = provider.status(name, domain).await?;
        if config.status_cache.0
            && let Some(report) = &report
        {
            store(&config)?.put(&key(driver, name), report, ttl).await?;
        }
        return Ok(report);
    }
    let store = store(&config)?;
    if let Some(report) = store.get::<CertificateStatusReport>(&key(driver, name)).await? {
        return Ok(Some(report));
    }
    let report = provider.status(name, domain).await?;
    if let Some(report) = &report {
        store.put(&key(driver, name), report, ttl).await?;
    }
    Ok(report)
}

/// Drops the cached report of `driver` for `name`.
pub(crate) async fn forget(driver: &str, name: &str) -> Result<(), CertificatesError> {
    store(&CertificatesConfig::current())?
        .forget(&key(driver, name))
        .await?;
    Ok(())
}
