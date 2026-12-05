//! The package's one error type, with the PHP twin's exception messages.

use alerts_for_rust_laravel::AlertsError;
use enums_for_rust_laravel::Helpers as _;
use package_toolkit_for_rust_laravel::config::ConfigError;
use package_toolkit_for_rust_laravel::translation;

use crate::enums::CertificateStatus;

fn line(key: &str, replace: &[(&str, &str)]) -> String {
    translation::trans_with(&format!("{}::messages.{key}", crate::NAMESPACE), replace)
}

/// Everything the package can fail with. Each variant is one of the PHP twin's exception
/// factories, with the same message: translated where a user may read it, English where it wraps
/// what an external system (the ACME CA, the Kubernetes API) said.
#[derive(Debug, Clone, thiserror::Error, laravel::errors::Status)]
#[non_exhaustive]
pub enum CertificatesError {
    /// `InvalidDomainException`: not a valid hostname.
    #[error("{}", line("invalid_domain", &[("domain", domain)]))]
    #[status(422)]
    InvalidDomain {
        /// The rejected value.
        domain: String,
    },

    /// `UnknownProviderException`: no driver has the name.
    #[error("{}", line("unknown_provider", &[("driver", driver)]))]
    UnknownProvider {
        /// The driver asked for.
        driver: String,
    },

    /// `CertificateException::illegalTransition`.
    #[error("{}", line("illegal_transition", &[("from", from.as_str()), ("to", to.as_str())]))]
    #[status(409)]
    IllegalTransition {
        /// The stored status.
        from: CertificateStatus,
        /// The status asked for.
        to: CertificateStatus,
    },

    /// `CertificateException::notFound`: no certificate is registered for the domain.
    #[error("{}", line("not_found", &[("domain", domain)]))]
    #[status(404)]
    NotFound {
        /// The domain.
        domain: String,
    },

    /// `ProvisioningInProgressException`: another process holds the certificate's lock.
    #[error("{}", line("provisioning_in_progress", &[("domain", domain)]))]
    #[status(409)]
    ProvisioningInProgress {
        /// The domain.
        domain: String,
    },

    /// `CertificateException::nameTaken`: another domain registered the certificate name.
    #[error("{}", line("name_taken", &[("name", name), ("domain", domain)]))]
    #[status(409)]
    NameTaken {
        /// The certificate name.
        name: String,
        /// The domain asked for.
        domain: String,
    },

    /// `CertificateException::storeFailed`: the material could not be written.
    #[error("{}", line("store_failed", &[("name", name)]))]
    StoreFailed {
        /// The certificate name.
        name: String,
    },

    /// `CertificateException::noMaterial`: the filesystem driver has nothing to register.
    #[error("{}", line("no_material", &[("name", name)]))]
    NoMaterial {
        /// The certificate name.
        name: String,
    },

    /// `CertificateException::notRenewed`: the provider returned the same certificate.
    #[error("{}", line("not_renewed", &[("driver", driver), ("domain", domain)]))]
    NotRenewed {
        /// The driver.
        driver: String,
        /// The domain.
        domain: String,
    },

    /// `CertificateException::providerReported`: the provider reports a status that is no issuance.
    #[error("{}", line("provider_reported", &[("driver", driver), ("domain", domain), ("status", &status.label())]))]
    ProviderReported {
        /// The driver.
        driver: String,
        /// The domain.
        domain: String,
        /// What the provider reported.
        status: CertificateStatus,
    },

    /// `CertificateException::noAlertNotifiable`: nobody to alert about the certificate.
    #[error("{}", line("no_alert_notifiable", &[("domain", domain)]))]
    NoAlertNotifiable {
        /// The domain.
        domain: String,
    },

    /// The owner's key isn't of the type the `certifiable_id` column stores: a canonical integer,
    /// or a UUID / ULID with the `uuid-keys` / `ulid-keys` feature.
    #[error("The certificate owner [{owner}] has no {} key.", crate::keys::described())]
    #[status(422)]
    InvalidOwner {
        /// The owner, as `<morph>:<key>`.
        owner: String,
    },

    /// `CertificateException::unparseable`: the PEM is no X.509 certificate.
    #[error("The supplied PEM could not be parsed as an X.509 certificate.")]
    #[status(422)]
    Unparseable,

    /// `AcmeException`: the ACME flow failed.
    #[error("{0}")]
    Acme(AcmeFailure),

    /// `KubernetesApiException::fromResponse`: the API answered with an error.
    #[error(
        "Kubernetes API request failed while {action} (HTTP {status}): {}",
        if body.is_empty() { "<empty response body>" } else { body.as_str() }
    )]
    KubernetesApi {
        /// What was being done (`listing certificates`).
        action: String,
        /// The HTTP status.
        status: u16,
        /// The response body.
        body: String,
    },

    /// A request to a backend failed before it got an answer (connection, TLS, timeout, size).
    #[error("The request to [{url}] failed: {reason}")]
    Transport {
        /// The URL.
        url: String,
        /// Why.
        reason: String,
    },

    /// A custom driver failed (its own message).
    #[error("{0}")]
    Driver(String),

    /// `CertificatesFake::fail_renewal_of`: a renewal the fake was told to fail.
    #[error("Renewal of [{domain}] failed (CertificatesFake::fail_renewal_of).")]
    FakeRenewalFailed {
        /// The domain.
        domain: String,
    },

    /// A setting the package can't run with.
    #[error("{0}")]
    InvalidConfiguration(ConfigError),

    /// alerts-for-rust-laravel refused the call.
    #[error("{0}")]
    Alerts(Box<AlertsError>),

    /// The framework failed (database, cache, storage, queue).
    #[error("{0}")]
    Framework(laravel::Error),
}

/// What went wrong in the ACME flow (the PHP twin's `AcmeException` factories, same messages).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AcmeFailure {
    /// The directory could not be fetched, or lacks an endpoint.
    #[error("Unable to fetch the ACME directory at [{0}].")]
    DirectoryUnavailable(String),
    /// No `Replay-Nonce` came back.
    #[error("The ACME server did not return a replay nonce.")]
    NonceUnavailable,
    /// Registering the account failed.
    #[error("ACME account registration failed: {0}")]
    AccountFailed(String),
    /// The order failed.
    #[error("ACME order failed: {0}")]
    OrderFailed(String),
    /// A challenge was not validated.
    #[error("ACME challenge validation failed for [{domain}]{}.", if detail.is_empty() { String::new() } else { format!(" ({detail})") })]
    ChallengeFailed {
        /// The domain.
        domain: String,
        /// What the CA said.
        detail: String,
    },
    /// Finalization failed.
    #[error("ACME order finalization failed: {0}")]
    FinalizeFailed(String),
    /// The download failed.
    #[error("Downloading the issued certificate failed: {0}")]
    DownloadFailed(String),
    /// The JWS could not be signed.
    #[error("Failed to sign the ACME request payload.")]
    SigningFailed,
    /// A key could not be generated.
    #[error("Failed to generate a cryptographic key.")]
    KeyGenerationFailed,
    /// The account key is of a type the CA does not take.
    #[error("The account key is of an unsupported type.")]
    UnexpectedKey,
}

impl From<AcmeFailure> for CertificatesError {
    fn from(failure: AcmeFailure) -> Self {
        Self::Acme(failure)
    }
}

impl From<laravel::Error> for CertificatesError {
    fn from(error: laravel::Error) -> Self {
        Self::lift(error)
    }
}

impl From<AlertsError> for CertificatesError {
    fn from(error: AlertsError) -> Self {
        Self::Alerts(Box::new(error))
    }
}

impl From<ConfigError> for CertificatesError {
    fn from(error: ConfigError) -> Self {
        Self::InvalidConfiguration(error)
    }
}

impl CertificatesError {
    /// The package error inside a framework error (one that crossed a listener or a job), else
    /// the framework error itself.
    #[must_use]
    pub fn lift(error: laravel::Error) -> Self {
        if let Some(certificates) = error.downcast_ref::<Self>() {
            return certificates.clone();
        }
        if let Some(alerts) = error.downcast_ref::<AlertsError>() {
            return Self::Alerts(Box::new(alerts.clone()));
        }
        Self::Framework(error)
    }

    pub(crate) fn invalid_domain(domain: impl Into<String>) -> Self {
        Self::InvalidDomain { domain: domain.into() }
    }

    pub(crate) fn not_found(domain: impl Into<String>) -> Self {
        Self::NotFound { domain: domain.into() }
    }

    pub(crate) fn in_progress(domain: impl Into<String>) -> Self {
        Self::ProvisioningInProgress { domain: domain.into() }
    }

    pub(crate) fn illegal(from: CertificateStatus, to: CertificateStatus) -> Self {
        Self::IllegalTransition { from, to }
    }

    pub(crate) fn provider_reported(driver: &str, domain: &str, status: CertificateStatus) -> Self {
        Self::ProviderReported {
            driver: driver.to_owned(),
            domain: domain.to_owned(),
            status,
        }
    }

    pub(crate) fn not_renewed(driver: &str, domain: &str) -> Self {
        Self::NotRenewed {
            driver: driver.to_owned(),
            domain: domain.to_owned(),
        }
    }
}

/// The package error as a framework error, unwrapping a framework error it wrapped.
pub(crate) fn framework(error: CertificatesError) -> laravel::Error {
    match error {
        CertificatesError::Framework(inner) => inner,
        other => laravel::Error::from(other),
    }
}
