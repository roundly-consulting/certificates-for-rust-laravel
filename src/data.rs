//! The package's input and output structs (the PHP twin's DTOs and value objects).

use crypto_for_rust_laravel::codec::base64url;
use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::models::Certificate;

/// What to issue (the PHP twin's `IssueCertificateData`).
///
/// ```
/// use certificates_for_rust_laravel::data::IssueCertificate;
///
/// let data = IssueCertificate::new("example.com").also_for(["www.example.com"]).using("acme");
/// assert_eq!(data.all_domains(), vec!["example.com", "www.example.com"]);
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IssueCertificate {
    /// The primary domain.
    pub domain: String,
    /// The driver, or `None` for the default one.
    pub driver: Option<String>,
    /// How long the certificate is recorded as valid when the provider reports no expiry
    /// (default 90 days).
    pub valid_for_days: Option<i64>,
    /// Free-form meta stored on the row (empty stores `null`).
    pub meta: Map<String, Value>,
    /// The host model that owns the certificate.
    pub owner: Option<ModelRef>,
    /// Every domain of a SAN certificate, primary first (empty for one domain).
    pub domains: Vec<String>,
}

impl IssueCertificate {
    /// A certificate for `domain`.
    #[must_use]
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            ..Self::default()
        }
    }

    /// One SAN certificate for `domains`, the first being the primary.
    #[must_use]
    pub fn for_domains<S: Into<String>>(domains: impl IntoIterator<Item = S>) -> Self {
        let domains: Vec<String> = domains.into_iter().map(Into::into).collect();
        Self {
            domain: domains.first().cloned().unwrap_or_default(),
            domains,
            ..Self::default()
        }
    }

    /// Adds `domains` to the certificate.
    #[must_use]
    pub fn also_for<S: Into<String>>(mut self, domains: impl IntoIterator<Item = S>) -> Self {
        if self.domains.is_empty() {
            self.domains.push(self.domain.clone());
        }
        self.domains.extend(domains.into_iter().map(Into::into));
        self
    }

    /// Issues through `driver`.
    #[must_use]
    pub fn using(mut self, driver: impl Into<String>) -> Self {
        self.driver = Some(driver.into());
        self
    }

    /// Records `days` of validity when the provider reports no expiry.
    #[must_use]
    pub fn valid_for_days(mut self, days: i64) -> Self {
        self.valid_for_days = Some(days);
        self
    }

    /// Stores `meta` on the row.
    #[must_use]
    pub fn meta(mut self, meta: Map<String, Value>) -> Self {
        self.meta = meta;
        self
    }

    /// Makes `owner` the certificate's owner.
    #[must_use]
    pub fn owner(mut self, owner: ModelRef) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Every domain: `domains`, or the primary alone.
    #[must_use]
    pub fn all_domains(&self) -> Vec<String> {
        if self.domains.is_empty() {
            vec![self.domain.clone()]
        } else {
            self.domains.clone()
        }
    }
}

/// What a provider reports about a certificate (the PHP twin's `CertificateStatusReport`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateStatusReport {
    /// The status.
    pub status: CertificateStatus,
    /// When it expires.
    pub expires_at: Option<Timestamp>,
    /// Who issued it.
    pub issuer: Option<String>,
    /// Its serial number.
    pub serial: Option<String>,
    /// Its SHA-256 fingerprint (uppercase hex).
    pub fingerprint: Option<String>,
    /// The hostnames it covers.
    pub domains: Vec<String>,
}

impl CertificateStatusReport {
    /// A report of `status` and nothing else.
    #[must_use]
    pub fn of(status: CertificateStatus) -> Self {
        Self {
            status,
            expires_at: None,
            issuer: None,
            serial: None,
            fingerprint: None,
            domains: Vec::new(),
        }
    }

    /// The same report, expiring at `at`.
    #[must_use]
    pub fn expiring(mut self, at: Option<Timestamp>) -> Self {
        self.expires_at = at;
        self
    }
}

/// A parsed X.509 certificate (the PHP twin's `ParsedCertificate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertificate {
    /// Valid from.
    pub not_before: Timestamp,
    /// Valid until.
    pub not_after: Timestamp,
    /// The subject CN, or empty.
    pub common_name: String,
    /// The SAN DNS names.
    pub subject_alt_names: Vec<String>,
    /// The issuer's CN, else its O.
    pub issuer: Option<String>,
    /// The serial number (uppercase hex).
    pub serial: Option<String>,
    /// The SHA-256 fingerprint (uppercase hex).
    pub fingerprint: Option<String>,
    /// Issued by itself.
    pub self_signed: bool,
}

impl ParsedCertificate {
    /// Whether `not_after` is past.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.not_after < crate::now()
    }
}

/// A certificate a provider holds (the PHP twin's `RemoteCertificate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCertificate {
    /// The certificate name.
    pub name: String,
    /// Its primary domain.
    pub domain: String,
}

impl RemoteCertificate {
    /// A remote certificate.
    #[must_use]
    pub fn new(name: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            domain: domain.into(),
        }
    }
}

/// Certificate material in a store (the PHP twin's `StoredCertificate`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    /// The leaf certificate PEM.
    pub certificate_pem: String,
    /// The private key PEM.
    pub private_key_pem: String,
    /// The intermediate chain PEM.
    pub chain_pem: Option<String>,
}

impl std::fmt::Debug for StoredCertificate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredCertificate")
            .field("certificate_pem", &self.certificate_pem)
            .field("private_key_pem", &"[redacted]")
            .field("chain_pem", &self.chain_pem)
            .finish()
    }
}

impl StoredCertificate {
    /// Material without a chain.
    #[must_use]
    pub fn new(certificate_pem: impl Into<String>, private_key_pem: impl Into<String>) -> Self {
        Self {
            certificate_pem: certificate_pem.into(),
            private_key_pem: private_key_pem.into(),
            chain_pem: None,
        }
    }

    /// The same material with `chain`.
    #[must_use]
    pub fn with_chain(mut self, chain: Option<String>) -> Self {
        self.chain_pem = chain;
        self
    }

    /// The leaf followed by the chain, as a web server wants it.
    #[must_use]
    pub fn full_chain_pem(&self) -> String {
        match &self.chain_pem {
            Some(chain) if !chain.trim().is_empty() => {
                format!("{}\n{}", self.certificate_pem.trim_end(), chain.trim_start())
            }
            _ => self.certificate_pem.clone(),
        }
    }
}

/// One renewal that failed in a run (the PHP twin's `RenewalFailure`).
#[derive(Debug, Clone)]
pub struct RenewalFailure {
    /// The certificate.
    pub certificate: Certificate,
    /// Why.
    pub error: CertificatesError,
}

impl RenewalFailure {
    /// The error's message.
    #[must_use]
    pub fn reason(&self) -> String {
        self.error.to_string()
    }
}

/// What a renew-due run did (the PHP twin's `RenewalReport`).
#[derive(Debug, Clone, Default)]
pub struct RenewalReport {
    /// Renewed inline.
    pub renewed: Vec<Certificate>,
    /// Queued for a worker.
    pub queued: Vec<Certificate>,
    /// Failed.
    pub failed: Vec<RenewalFailure>,
}

impl RenewalReport {
    /// Whether nothing was due.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count() == 0
    }

    /// Whether a renewal failed.
    #[must_use]
    pub fn has_failures(&self) -> bool {
        !self.failed.is_empty()
    }

    /// Every certificate the run touched.
    #[must_use]
    pub fn count(&self) -> usize {
        self.renewed.len() + self.queued.len() + self.failed.len()
    }

    /// The renewed domains.
    #[must_use]
    pub fn renewed_domains(&self) -> Vec<String> {
        self.renewed
            .iter()
            .map(|certificate| certificate.domain.clone())
            .collect()
    }

    /// The queued domains.
    #[must_use]
    pub fn queued_domains(&self) -> Vec<String> {
        self.queued
            .iter()
            .map(|certificate| certificate.domain.clone())
            .collect()
    }

    /// The failed domains.
    #[must_use]
    pub fn failed_domains(&self) -> Vec<String> {
        self.failed
            .iter()
            .map(|failure| failure.certificate.domain.clone())
            .collect()
    }
}

/// An ACME challenge to answer (the PHP twin's `AcmeChallenge`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeChallenge {
    /// `http-01` or `dns-01`.
    pub kind: String,
    /// The domain it proves.
    pub domain: String,
    /// The CA's token.
    pub token: String,
    /// `{token}.{account thumbprint}`.
    pub key_authorization: String,
    /// The authorization URL.
    pub authorization_url: String,
    /// The challenge URL.
    pub challenge_url: String,
}

impl AcmeChallenge {
    /// The path an HTTP-01 challenge is served at.
    #[must_use]
    pub fn http_path(&self) -> String {
        format!("/.well-known/acme-challenge/{}", self.token)
    }

    /// The TXT record name a DNS-01 challenge is published under.
    #[must_use]
    pub fn dns_record_name(&self) -> String {
        format!("_acme-challenge.{}", self.domain.trim_start_matches(['*', '.']))
    }

    /// The TXT record value: base64url SHA-256 of the key authorization.
    #[must_use]
    pub fn dns_record_value(&self) -> String {
        base64url::encode(Digest::new(HashAlgorithm::Sha256).raw(self.key_authorization.as_bytes()))
    }
}

/// An ACME order (the PHP twin's `AcmeOrder`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeOrder {
    /// The order URL.
    pub order_url: String,
    /// The finalize URL.
    pub finalize_url: String,
    /// The identifiers' values.
    pub domains: Vec<String>,
    /// The authorization URLs.
    pub authorization_urls: Vec<String>,
    /// The order status.
    pub status: String,
    /// The certificate URL, once valid.
    pub certificate_url: Option<String>,
}
