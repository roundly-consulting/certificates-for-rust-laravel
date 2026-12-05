//! The filesystem driver: registers PEM material from a storage disk, optionally self-signing.

use std::fmt;
use std::sync::Arc;

use package_toolkit_for_rust_laravel::async_trait;

use crate::acme::Csr;
use crate::data::{CertificateStatusReport, RemoteCertificate, StoredCertificate};
use crate::drivers::{CertificateProvider, CertificateStore};
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::support::mapper;

/// Reads and writes material on a storage disk (the PHP twin's `LocalFilesystemProvider`). It is
/// not a CA: without self-signing, issuing a name with no stored PEM fails. With it, every issue
/// and renewal mints fresh self-signed material, but never over a CA-issued PEM.
#[derive(Clone)]
pub struct LocalFilesystemProvider {
    store: Arc<dyn CertificateStore>,
    self_signed: bool,
    self_signed_days: i64,
}

impl fmt::Debug for LocalFilesystemProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalFilesystemProvider")
            .field("self_signed", &self.self_signed)
            .field("self_signed_days", &self.self_signed_days)
            .finish_non_exhaustive()
    }
}

impl LocalFilesystemProvider {
    /// The driver over `store`: a [`FilesystemCertificateStore`](crate::drivers::FilesystemCertificateStore),
    /// or any [`CertificateStore`] of the host's (a vault, a database), as PHP takes the contract.
    #[must_use]
    pub fn new(store: impl CertificateStore, self_signed: bool, self_signed_days: i64) -> Self {
        Self {
            store: Arc::new(store),
            self_signed,
            self_signed_days,
        }
    }
}

/// Every name in `store` as a remote certificate: its CN, else its first SAN.
pub(crate) async fn listed(store: &dyn CertificateStore) -> Result<Vec<RemoteCertificate>, CertificatesError> {
    let mut remote = Vec::new();
    for name in store.names().await? {
        let Some(material) = store.get(&name).await? else {
            continue;
        };
        let parsed = mapper::parse(&material.certificate_pem)?;
        let domain = if parsed.common_name.is_empty() {
            parsed.subject_alt_names.first().cloned().unwrap_or_default()
        } else {
            parsed.common_name
        };
        remote.push(RemoteCertificate::new(name, domain));
    }
    Ok(remote)
}

/// The report of the material under `name`: pending without one.
pub(crate) async fn reported(
    store: &dyn CertificateStore,
    name: &str,
) -> Result<Option<CertificateStatusReport>, CertificatesError> {
    let Some(material) = store.get(name).await? else {
        return Ok(Some(CertificateStatusReport::of(CertificateStatus::Pending)));
    };
    let parsed = mapper::parse(&material.certificate_pem)?;
    Ok(Some(CertificateStatusReport {
        status: if parsed.is_expired() {
            CertificateStatus::Expired
        } else {
            CertificateStatus::Issued
        },
        expires_at: Some(parsed.not_after),
        issuer: parsed.issuer,
        serial: parsed.serial,
        fingerprint: parsed.fingerprint,
        domains: parsed.subject_alt_names,
    }))
}

#[async_trait]
impl CertificateProvider for LocalFilesystemProvider {
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        listed(&*self.store).await
    }

    async fn exists(&self, name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        self.store.exists(name).await
    }

    async fn generate(&self, name: &str, domain: &str) -> Result<(), CertificatesError> {
        self.generate_many(name, &[domain.to_owned()]).await
    }

    fn supports_multiple_domains(&self) -> bool {
        true
    }

    async fn generate_many(&self, name: &str, domains: &[String]) -> Result<(), CertificatesError> {
        let existing = self.store.get(name).await?;
        if !self.self_signed {
            // Not a CA: imported material is registered as it is, and without it there is
            // nothing to provision; reporting success would record a certificate that doesn't exist.
            return match existing {
                Some(_) => Ok(()),
                None => Err(CertificatesError::NoMaterial { name: name.to_owned() }),
            };
        }
        // Material a real CA issued is never overwritten with a self-signed one.
        if let Some(existing) = existing
            && !mapper::parse(&existing.certificate_pem)?.self_signed
        {
            return Ok(());
        }
        let (certificate, key) = Csr.self_signed(domains, self.self_signed_days).await?;
        self.store.put(name, &StoredCertificate::new(certificate, key)).await
    }

    async fn status(&self, name: &str, _domain: &str) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        reported(&*self.store, name).await
    }
}
