//! Answering ACME challenges: the [`ChallengeSolver`] contract, the shipped HTTP-01 solver and the
//! DNS-01 adapter (the PHP twin's `AcmeChallengeSolver`, `HttpChallengeSolver` and
//! `DnsChallengeSolver`).

use laravel::storage;
use package_toolkit_for_rust_laravel::async_trait;

use crate::data::AcmeChallenge;
use crate::error::CertificatesError;

/// Puts a challenge's proof where the CA looks for it, and takes it away again.
#[async_trait]
pub trait ChallengeSolver: Send + Sync + 'static {
    /// The challenge type it answers: `http-01` or `dns-01`.
    fn kind(&self) -> &str;

    /// The name `CERTIFICATES_ACME_SOLVER` selects it by (its kind by default).
    fn key(&self) -> String {
        self.kind().to_owned()
    }

    /// Publishes the proof.
    async fn solve(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError>;

    /// Removes it (best-effort: a failure here never masks the outcome).
    async fn cleanup(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError>;
}

impl std::fmt::Debug for dyn ChallengeSolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChallengeSolver")
            .field("key", &self.key())
            .finish()
    }
}

/// Writes the key authorization to `{path}/{token}` on a disk the web server serves at
/// `/.well-known/acme-challenge/`.
#[derive(Debug, Clone)]
pub struct HttpChallengeSolver {
    disk: String,
    path: String,
}

impl HttpChallengeSolver {
    /// The solver writing to `path` on `disk`.
    #[must_use]
    pub fn new(disk: &str, path: &str) -> Self {
        Self {
            disk: disk.to_owned(),
            path: path.to_owned(),
        }
    }

    fn file(&self, challenge: &AcmeChallenge) -> String {
        format!("{}/{}", self.path.trim_matches('/'), challenge.token)
    }
}

#[async_trait]
impl ChallengeSolver for HttpChallengeSolver {
    fn kind(&self) -> &'static str {
        "http-01"
    }

    async fn solve(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError> {
        storage::disk(&self.disk)?
            .put(&self.file(challenge), challenge.key_authorization.clone())
            .await?;
        Ok(())
    }

    async fn cleanup(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError> {
        storage::disk(&self.disk)?.delete(&self.file(challenge)).await?;
        Ok(())
    }
}

/// A DNS provider's TXT records, for [`DnsChallengeSolver`].
#[async_trait]
pub trait DnsRecords: Send + Sync + 'static {
    /// Publishes the TXT record `name` = `value`.
    async fn publish_record(&self, name: &str, value: &str) -> Result<(), CertificatesError>;

    /// Removes it.
    async fn remove_record(&self, name: &str, value: &str) -> Result<(), CertificatesError>;
}

/// Answers `dns-01` (the only challenge a wildcard can use) through a DNS provider: the record
/// is `_acme-challenge.{domain}` with the base64url SHA-256 of the key authorization.
///
/// ```ignore
/// CertificatesServiceProvider::new().solver(DnsChallengeSolver::new("cloudflare", Cloudflare::new(token)))
/// ```
#[derive(Debug, Clone)]
pub struct DnsChallengeSolver<R> {
    key: String,
    records: R,
}

impl<R: DnsRecords> DnsChallengeSolver<R> {
    /// The solver `key` (what `CERTIFICATES_ACME_SOLVER` names) over `records`.
    pub fn new(key: impl Into<String>, records: R) -> Self {
        Self {
            key: key.into(),
            records,
        }
    }
}

#[async_trait]
impl<R: DnsRecords> ChallengeSolver for DnsChallengeSolver<R> {
    fn kind(&self) -> &'static str {
        "dns-01"
    }

    fn key(&self) -> String {
        self.key.clone()
    }

    async fn solve(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError> {
        self.records
            .publish_record(&challenge.dns_record_name(), &challenge.dns_record_value())
            .await
    }

    async fn cleanup(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError> {
        self.records
            .remove_record(&challenge.dns_record_name(), &challenge.dns_record_value())
            .await
    }
}
