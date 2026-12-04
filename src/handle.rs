//! `certificates().domain(…)`: the handle for one certificate (the PHP twin's
//! `CertificateBuilder`).

use std::fmt;
use std::sync::Arc;

use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::{Map, Value};

use crate::contract::CertificatesApi;
use crate::data::{CertificateStatusReport, IssueCertificate};
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::models::Certificate;

/// Configures and issues a certificate fluently, reads its state, or runs a lifecycle verb on its
/// registry row. Every call goes through the API it came from, so a fake records it; `using`
/// also scopes the row lookup and the reads, so a handle never acts on another driver's
/// certificate for the same domain.
///
/// ```ignore
/// let certificate = certificates().await?.domain("example.com").also_for(["www.example.com"]).using("acme").issue().await?;
/// ```
#[derive(Clone)]
pub struct CertificateHandle {
    api: Arc<dyn CertificatesApi>,
    domains: Vec<String>,
    driver: Option<String>,
    valid_for_days: Option<i64>,
    meta: Map<String, Value>,
    owner: Option<ModelRef>,
    fresh: bool,
}

impl fmt::Debug for CertificateHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CertificateHandle")
            .field("domains", &self.domains)
            .field("driver", &self.driver)
            .field("valid_for_days", &self.valid_for_days)
            .field("owner", &self.owner)
            .field("fresh", &self.fresh)
            .finish_non_exhaustive()
    }
}

impl CertificateHandle {
    /// The handle of `domains` on `api` (build it with `certificates().await?.domain(…)`).
    #[must_use]
    pub fn new(api: Arc<dyn CertificatesApi>, domains: Vec<String>) -> Self {
        Self {
            api,
            domains,
            driver: None,
            valid_for_days: None,
            meta: Map::new(),
            owner: None,
            fresh: false,
        }
    }

    fn domain(&self) -> &str {
        self.domains.first().map_or("", String::as_str)
    }

    /// Adds SAN domains.
    #[must_use]
    pub fn also_for<S: Into<String>>(mut self, domains: impl IntoIterator<Item = S>) -> Self {
        self.domains.extend(domains.into_iter().map(Into::into));
        self
    }

    /// Through `driver`.
    #[must_use]
    pub fn using(mut self, driver: impl Into<String>) -> Self {
        self.driver = Some(driver.into());
        self
    }

    /// Recorded as valid for `days` when the driver reports no expiry.
    #[must_use]
    pub fn valid_for_days(mut self, days: i64) -> Self {
        self.valid_for_days = Some(days);
        self
    }

    /// With `meta` on the row.
    #[must_use]
    pub fn meta(mut self, meta: Map<String, Value>) -> Self {
        self.meta = meta;
        self
    }

    /// Owned by `owner`.
    #[must_use]
    pub fn owner(mut self, owner: ModelRef) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Skips (and refreshes) the status cache in [`status_report`](Self::status_report).
    #[must_use]
    pub fn fresh(mut self, fresh: bool) -> Self {
        self.fresh = fresh;
        self
    }

    fn data(&self) -> IssueCertificate {
        IssueCertificate {
            domain: self.domain().to_owned(),
            driver: self.driver.clone(),
            valid_for_days: self.valid_for_days,
            meta: self.meta.clone(),
            owner: self.owner.clone(),
            domains: if self.domains.len() > 1 {
                self.domains.clone()
            } else {
                Vec::new()
            },
        }
    }

    /// Issues it.
    ///
    /// # Errors
    ///
    /// See [`CertificatesApi::issue`].
    pub async fn issue(&self) -> Result<Certificate, CertificatesError> {
        self.api.issue(self.data()).await
    }

    /// Issues it unless an active certificate already covers the domain on the driver.
    ///
    /// # Errors
    ///
    /// See [`CertificatesApi::issue`].
    pub async fn issue_if_missing(&self) -> Result<Certificate, CertificatesError> {
        // Covered already (by its own certificate or a SAN one listing it) on the driver.
        if let Some(existing) = self.api.covering(self.domain(), self.driver.as_deref()).await?
            && existing.is_active()
        {
            return Ok(existing);
        }
        self.issue().await
    }

    /// Whether the driver holds it.
    ///
    /// # Errors
    ///
    /// The driver's failure.
    pub async fn exists(&self) -> Result<bool, CertificatesError> {
        self.api.exists(self.domain(), self.driver.as_deref()).await
    }

    /// The status of the certificate covering the domain.
    ///
    /// # Errors
    ///
    /// The registry's failure.
    pub async fn status(&self) -> Result<Option<CertificateStatus>, CertificatesError> {
        self.api.status(self.domain(), self.driver.as_deref()).await
    }

    /// What the driver reports.
    ///
    /// # Errors
    ///
    /// The driver's failure.
    pub async fn status_report(&self) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        self.api
            .status_report(self.domain(), self.driver.as_deref(), self.fresh)
            .await
    }

    /// The newest registry row of the domain.
    ///
    /// # Errors
    ///
    /// The registry's failure.
    pub async fn find(&self) -> Result<Option<Certificate>, CertificatesError> {
        self.api.find(self.domain(), self.driver.as_deref()).await
    }

    async fn registered(&self) -> Result<Certificate, CertificatesError> {
        self.find()
            .await?
            .ok_or_else(|| CertificatesError::not_found(self.domain()))
    }

    /// Renews its registry certificate now.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::NotFound`] without a row, or see [`CertificatesApi::renew`].
    pub async fn renew(&self) -> Result<Certificate, CertificatesError> {
        self.api.renew(self.registered().await?.into()).await
    }

    /// Queues a renewal of its registry certificate.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::NotFound`] without a row, or see [`CertificatesApi::renew_later`].
    pub async fn renew_later(&self) -> Result<Certificate, CertificatesError> {
        self.api.renew_later(self.registered().await?.into()).await
    }

    /// Records a revocation of its registry certificate.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::NotFound`] without a row, or see [`CertificatesApi::revoke`].
    pub async fn revoke(&self, reason: Option<String>) -> Result<Certificate, CertificatesError> {
        self.api.revoke(self.registered().await?.into(), reason).await
    }

    /// Marks its registry certificate expired.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::NotFound`] without a row, or see [`CertificatesApi::expire`].
    pub async fn expire(&self) -> Result<Certificate, CertificatesError> {
        self.api.expire(self.registered().await?.into()).await
    }
}
