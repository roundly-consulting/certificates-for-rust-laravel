//! The no-op driver, for environments without a certificate backend.

use package_toolkit_for_rust_laravel::async_trait;

use crate::data::RemoteCertificate;
use crate::drivers::CertificateProvider;
use crate::error::CertificatesError;

/// Holds nothing and provisions nothing (the PHP twin's `NullProvider`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NullProvider;

#[async_trait]
impl CertificateProvider for NullProvider {
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        Ok(Vec::new())
    }

    async fn exists(&self, _name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        Ok(false)
    }

    async fn generate(&self, _name: &str, _domain: &str) -> Result<(), CertificatesError> {
        Ok(())
    }
}
