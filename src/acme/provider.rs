//! The `acme` driver: certificates from a real ACME v2 CA (Let's Encrypt), stored on a disk.

use std::sync::Arc;

use package_toolkit_for_rust_laravel::async_trait;

use crate::acme::{AcmeClient, ChallengeSolver, Csr};
use crate::data::{AcmeChallenge, CertificateStatusReport, RemoteCertificate, StoredCertificate};
use crate::drivers::{CertificateProvider, CertificateStore};
use crate::error::CertificatesError;
use crate::support::mapper;

/// Orders, validates, finalizes and stores certificates (the PHP twin's `AcmeProvider`).
pub struct AcmeProvider {
    client: AcmeClient,
    csr: Csr,
    store: Arc<dyn CertificateStore>,
    solver: Arc<dyn ChallengeSolver>,
    poll_attempts: i64,
    poll_seconds: i64,
}

impl std::fmt::Debug for AcmeProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AcmeProvider")
            .field("client", &self.client)
            .field("poll_attempts", &self.poll_attempts)
            .field("poll_seconds", &self.poll_seconds)
            .finish_non_exhaustive()
    }
}

impl AcmeProvider {
    /// The driver over `client`, storing material in `store` (a
    /// [`FilesystemCertificateStore`](crate::drivers::FilesystemCertificateStore) or any
    /// [`CertificateStore`] of the host's) and answering challenges with `solver`; validation is
    /// polled `poll_attempts` times, `poll_seconds` apart.
    #[must_use]
    pub fn new(
        client: AcmeClient,
        csr: Csr,
        store: impl CertificateStore,
        solver: Arc<dyn ChallengeSolver>,
        poll_attempts: i64,
        poll_seconds: i64,
    ) -> Self {
        Self {
            client,
            csr,
            store: Arc::new(store),
            solver,
            poll_attempts,
            poll_seconds,
        }
    }

    /// The client.
    #[must_use]
    pub fn client(&self) -> &AcmeClient {
        &self.client
    }

    async fn answer(&self, authorization_url: &str, challenge: &AcmeChallenge) -> Result<(), CertificatesError> {
        self.solver.solve(challenge).await?;
        self.client.respond_to_challenge(challenge).await?;
        self.client
            .poll_authorization(
                authorization_url,
                &challenge.domain,
                self.poll_attempts,
                self.poll_seconds,
            )
            .await
    }
}

#[async_trait]
impl CertificateProvider for AcmeProvider {
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        crate::drivers::filesystem_listed(&*self.store).await
    }

    async fn exists(&self, name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        match self.store.get(name).await? {
            Some(material) => Ok(!mapper::parse(&material.certificate_pem)?.is_expired()),
            None => Ok(false),
        }
    }

    async fn generate(&self, name: &str, domain: &str) -> Result<(), CertificatesError> {
        self.generate_many(name, &[domain.to_owned()]).await
    }

    fn supports_multiple_domains(&self) -> bool {
        true
    }

    async fn generate_many(&self, name: &str, domains: &[String]) -> Result<(), CertificatesError> {
        self.client.register_account().await?;
        let order = self.client.new_order(domains).await?;
        for authorization_url in &order.authorization_urls {
            // The solver decides which challenge is answered: a DNS solver gets dns-01. An
            // authorization the CA already holds as valid has nothing left to solve.
            let Some(challenge) = self
                .client
                .pending_challenge(authorization_url, self.solver.kind())
                .await?
            else {
                continue;
            };
            let outcome = self.answer(authorization_url, &challenge).await;
            // Cleanup is best-effort; it never masks the outcome.
            let _ = self.solver.cleanup(&challenge).await;
            outcome?;
        }
        let key = self.csr.new_key().await?;
        let csr = self.csr.for_domains(domains, &key)?;
        let finalized = self
            .client
            .finalize(&order.finalize_url, &csr, Some(&order.order_url))
            .await?;
        let completed = self
            .client
            .poll_order(&finalized.order_url, self.poll_attempts, self.poll_seconds)
            .await?;
        let pem = self
            .client
            .download_certificate(completed.certificate_url.as_deref().unwrap_or_default())
            .await?;
        self.store
            .put(
                name,
                &StoredCertificate::new(mapper::leaf(&pem), self.csr.export_key(&key)?).with_chain(mapper::chain(&pem)),
            )
            .await
    }

    async fn status(&self, name: &str, _domain: &str) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        crate::drivers::filesystem_reported(&*self.store, name).await
    }
}
