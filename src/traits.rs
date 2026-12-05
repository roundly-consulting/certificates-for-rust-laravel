//! The trait for host models that own certificates (the PHP twin's `HasCertificates`).

use laravel::db::Builder;
use laravel::model::Model;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::IssueCertificate;
use crate::error::CertificatesError;
use crate::keys::OwnerId;
use crate::models::Certificate;

/// Certificates owned by a host model (`certifiable_type` = its morph name).
///
/// ```ignore
/// impl HasCertificates for Team {}
///
/// let certificate = team.request_certificate("team.example.com", None).await?;
/// ```
#[async_trait]
pub trait HasCertificates: Model<Key = OwnerId> {
    /// The model as a certificate owner.
    fn certificate_owner(&self) -> ModelRef {
        ModelRef::new(Self::META.morph, *Self::META.key.get(self))
    }

    /// Its live certificates.
    fn certificates(&self) -> Builder<Certificate> {
        owned(Certificate::live(), self)
    }

    /// Issues a certificate it owns, through the API (so the fake records it).
    async fn request_certificate(&self, domain: &str, driver: Option<&str>) -> Result<Certificate, CertificatesError> {
        let mut data = IssueCertificate::new(domain).owner(self.certificate_owner());
        data.driver = driver.map(str::to_owned);
        crate::certificates().await?.issue(data).await
    }

    /// Its newest certificate whose primary domain is `domain`.
    async fn certificate_for(&self, domain: &str) -> Result<Option<Certificate>, CertificatesError> {
        Ok(self
            .certificates()
            .filter(Certificate::domain.eq(crate::models::normalize(domain)))
            .order_by(Certificate::id.desc())
            .first()
            .await?)
    }

    /// Whether one of its certificates covers `domain` (as primary or SAN domain).
    async fn has_certificate_for(&self, domain: &str) -> Result<bool, CertificatesError> {
        let domain = crate::models::normalize(domain);
        Ok(self
            .certificates()
            .filter(Certificate::domain.eq(domain.clone()) | Certificate::domains.json_contains(domain))
            .first()
            .await?
            .is_some())
    }

    /// Its active certificates.
    async fn active_certificates(&self) -> Result<Vec<Certificate>, CertificatesError> {
        Ok(owned(Certificate::active(), self).get().await?)
    }

    /// Its certificates due within `days` (the configured threshold when `None`).
    async fn expiring_certificates(&self, days: Option<i64>) -> Result<Vec<Certificate>, CertificatesError> {
        Ok(owned(Certificate::expiring(days), self).get().await?)
    }
}

/// `query` narrowed to the certificates `owner` owns, on the registry connection
/// (`CERTIFICATES_DB_CONNECTION`, where the manager writes them), as PHP's model connection
/// carries it into `morphMany`.
fn owned<M: Model<Key = OwnerId>>(query: Builder<Certificate>, owner: &M) -> Builder<Certificate> {
    let query = match crate::CertificatesConfig::current().connection() {
        Some(connection) => query.connection(connection),
        None => query,
    };
    query
        .filter(Certificate::certifiable_type.eq(M::META.morph))
        .filter(Certificate::certifiable_id.eq(*M::META.key.get(owner)))
}
