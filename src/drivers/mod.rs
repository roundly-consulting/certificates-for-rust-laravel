//! Certificate providers (the PHP twin's drivers): the [`CertificateProvider`] contract, the
//! built-in `kubernetes`, `acme`, `filesystem`, `null` and `array` drivers, and the registry that
//! resolves them by name.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use package_toolkit_for_rust_laravel::async_trait;

use crate::CertificatesConfig;
use crate::acme::{AcmeAccount, AcmeClient, AcmeProvider, ChallengeSolver, Csr, HttpChallengeSolver};
use crate::data::{CertificateStatusReport, RemoteCertificate};
use crate::error::CertificatesError;

mod array;
mod filesystem;
pub(crate) mod http;
mod kubernetes;
mod null;
mod store;

pub use array::{ArrayProvider, GeneratedCall};
pub use filesystem::LocalFilesystemProvider;
pub(crate) use filesystem::{listed as filesystem_listed, reported as filesystem_reported};
pub use kubernetes::{KubernetesProvider, KubernetesSettings};
pub use null::NullProvider;
pub use store::{CertificateStore, FilesystemCertificateStore};

/// A certificate backend (the PHP twin's `CertificateProvider` with its capability interfaces).
///
/// ```ignore
/// struct Vault;
///
/// #[async_trait]
/// impl CertificateProvider for Vault {
///     async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> { Ok(Vec::new()) }
///     async fn exists(&self, name: &str, _domain: &str) -> Result<bool, CertificatesError> { Ok(false) }
///     async fn generate(&self, name: &str, domain: &str) -> Result<(), CertificatesError> { Ok(()) }
/// }
/// ```
#[async_trait]
pub trait CertificateProvider: Send + Sync + 'static {
    /// Every certificate the backend holds.
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError>;

    /// Whether the backend holds the certificate `name` (of `domain`).
    async fn exists(&self, name: &str, domain: &str) -> Result<bool, CertificatesError>;

    /// Provisions the certificate `name` for `domain`.
    async fn generate(&self, name: &str, domain: &str) -> Result<(), CertificatesError>;

    /// Whether one certificate can cover several domains (the PHP twin's
    /// `ProvisionsMultipleDomains`). `false` by default.
    fn supports_multiple_domains(&self) -> bool {
        false
    }

    /// Provisions one certificate `name` for every domain of `domains` (the first is the primary).
    /// By default it provisions the primary alone.
    async fn generate_many(&self, name: &str, domains: &[String]) -> Result<(), CertificatesError> {
        let primary = domains.first().map_or("", String::as_str);
        self.generate(name, primary).await
    }

    /// What the backend reports about `name`, or `None` when it doesn't report status (the
    /// PHP twin's `ReportsCertificateStatus`). `None` by default.
    async fn status(&self, name: &str, domain: &str) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        let _ = (name, domain);
        Ok(None)
    }
}

/// The drivers by name (the PHP twin's `CertificateProviderManager`): custom ones first, then the
/// built-ins, each built once from the settings and kept (so the `array` driver keeps its state
/// and the ACME client its directory and nonce).
///
/// Cloning it shares the registry.
#[derive(Clone, Default)]
pub struct Drivers {
    custom: Arc<RwLock<HashMap<String, Arc<dyn CertificateProvider>>>>,
    built: Arc<Mutex<HashMap<String, Arc<dyn CertificateProvider>>>>,
    solvers: Arc<RwLock<Vec<Arc<dyn ChallengeSolver>>>>,
}

impl fmt::Debug for Drivers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let custom: Vec<String> = self
            .custom
            .read()
            .map_or_else(|_| Vec::new(), |custom| custom.keys().cloned().collect());
        formatter
            .debug_struct("Drivers")
            .field("custom", &custom)
            .finish_non_exhaustive()
    }
}

/// The built-in driver names.
pub const BUILT_IN: [&str; 5] = ["kubernetes", "acme", "filesystem", "null", "array"];

impl Drivers {
    /// Registers `provider` as the driver `name` (replacing a built-in of that name).
    pub fn extend(&self, name: impl Into<String>, provider: Arc<dyn CertificateProvider>) {
        if let Ok(mut custom) = self.custom.write() {
            custom.insert(name.into(), provider);
        }
    }

    /// Registers an ACME challenge solver, selected by `CERTIFICATES_ACME_SOLVER` naming its key.
    pub fn solver(&self, solver: Arc<dyn ChallengeSolver>) {
        if let Ok(mut solvers) = self.solvers.write() {
            solvers.push(solver);
        }
    }

    /// Whether a solver is registered under `key`.
    pub fn has_solver(&self, key: &str) -> bool {
        self.solvers
            .read()
            .is_ok_and(|solvers| solvers.iter().any(|solver| solver.key() == key))
    }

    /// Whether `name` is a known driver.
    pub fn has(&self, name: &str) -> bool {
        BUILT_IN.contains(&name) || self.custom.read().is_ok_and(|custom| custom.contains_key(name))
    }

    /// The configured default driver's name.
    pub fn default_driver(&self) -> String {
        CertificatesConfig::current().default_driver()
    }

    /// The driver `name`.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::UnknownProvider`] for a name nothing defines.
    pub fn get(&self, name: &str) -> Result<Arc<dyn CertificateProvider>, CertificatesError> {
        if let Some(provider) = self.custom.read().ok().and_then(|custom| custom.get(name).cloned()) {
            return Ok(provider);
        }
        let mut built = self
            .built
            .lock()
            .map_err(|_| CertificatesError::Driver("the driver registry is poisoned".to_owned()))?;
        if let Some(provider) = built.get(name) {
            return Ok(Arc::clone(provider));
        }
        let provider = self.build(name)?;
        built.insert(name.to_owned(), Arc::clone(&provider));
        Ok(provider)
    }

    /// The driver `name`, or the default one.
    ///
    /// # Errors
    ///
    /// See [`get`](Self::get).
    pub fn provider(&self, name: Option<&str>) -> Result<Arc<dyn CertificateProvider>, CertificatesError> {
        match name {
            Some(name) => self.get(name),
            None => self.get(&self.default_driver()),
        }
    }

    fn build(&self, name: &str) -> Result<Arc<dyn CertificateProvider>, CertificatesError> {
        let config = CertificatesConfig::current();
        Ok(match name {
            "kubernetes" => Arc::new(KubernetesProvider::new(KubernetesSettings::from_config(&config))),
            "null" => Arc::new(NullProvider),
            "array" => Arc::new(ArrayProvider::default()),
            "filesystem" => {
                let store =
                    FilesystemCertificateStore::new(config.fs_disk.or("local"), config.fs_path.or("certificates"));
                Arc::new(LocalFilesystemProvider::new(
                    store,
                    config.fs_self_signed.0,
                    config.fs_self_signed_days.get(),
                ))
            }
            "acme" => {
                let account = AcmeAccount::new(
                    config.acme_account_disk.or("local"),
                    config.acme_account_key.or("acme/account.pem"),
                    config.acme_key_type.or("EC"),
                    config.acme_auto_register.0,
                );
                let client = AcmeClient::new(
                    account,
                    config
                        .acme_directory
                        .or("https://acme-v02.api.letsencrypt.org/directory"),
                    config.acme_contact.get().map(str::to_owned),
                    config.acme_verify.clone(),
                );
                let store = FilesystemCertificateStore::new(
                    config.acme_store_disk.or("local"),
                    config.acme_store_path.or("certificates"),
                );
                Arc::new(AcmeProvider::new(
                    client,
                    Csr,
                    store,
                    self.resolve_solver(&config)?,
                    config.acme_poll_attempts.get(),
                    config.acme_poll_seconds.get(),
                ))
            }
            other => {
                return Err(CertificatesError::UnknownProvider {
                    driver: other.to_owned(),
                });
            }
        })
    }

    fn resolve_solver(&self, config: &CertificatesConfig) -> Result<Arc<dyn ChallengeSolver>, CertificatesError> {
        match config.acme_solver.get().map(str::trim) {
            None | Some("http" | "http-01") => Ok(Arc::new(HttpChallengeSolver::new(
                config.acme_http_disk.or("local"),
                config.acme_http_path.or("acme-challenge"),
            ))),
            Some(key) => self
                .solvers
                .read()
                .ok()
                .and_then(|solvers| solvers.iter().find(|solver| solver.key() == key).cloned())
                .ok_or_else(|| {
                    CertificatesError::InvalidConfiguration(
                        package_toolkit_for_rust_laravel::config::ConfigError::invalid(
                            "CERTIFICATES_ACME_SOLVER",
                            key,
                            "the key of a challenge solver registered with CertificatesServiceProvider::solver()",
                        ),
                    )
                }),
        }
    }
}
