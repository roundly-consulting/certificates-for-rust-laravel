//! The service provider: config, translations, drivers, the API, migrations, commands,
//! listeners and the alerts check.

use std::fmt;
use std::sync::Arc;

use alerts_for_rust_laravel::health;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::translation;

use crate::acme::ChallengeSolver;
use crate::alerts::CertificateExpiryCheck;
use crate::drivers::{CertificateProvider, Drivers};
use crate::error::CertificatesError;
use crate::{CertificatesApi, CertificatesConfig, CertificatesManager, NAMESPACE};

static LANG: Embedded = laravel::embed!("resources/lang");

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package. Add custom drivers and ACME challenge solvers on it:
///
/// ```ignore
/// providers.add(
///     CertificatesServiceProvider::new()
///         .driver("vault", Arc::new(Vault::new()))
///         .solver(Arc::new(DnsChallengeSolver::new("cloudflare", Cloudflare::new(token)))),
/// );
/// ```
///
/// It needs `alerts_for_rust_laravel::AlertsServiceProvider` registered too.
#[derive(Clone, Default)]
pub struct CertificatesServiceProvider {
    drivers: Vec<(String, Arc<dyn CertificateProvider>)>,
    solvers: Vec<Arc<dyn ChallengeSolver>>,
}

impl fmt::Debug for CertificatesServiceProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CertificatesServiceProvider")
            .field(
                "drivers",
                &self.drivers.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .field(
                "solvers",
                &self.solvers.iter().map(|solver| solver.key()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl CertificatesServiceProvider {
    /// The provider with the built-in drivers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds (or replaces) the driver `name`.
    #[must_use]
    pub fn driver(mut self, name: impl Into<String>, provider: Arc<dyn CertificateProvider>) -> Self {
        self.drivers.push((name.into(), provider));
        self
    }

    /// Adds an ACME challenge solver, selected by `CERTIFICATES_ACME_SOLVER` naming its key.
    #[must_use]
    pub fn solver(mut self, solver: Arc<dyn ChallengeSolver>) -> Self {
        self.solvers.push(solver);
        self
    }
}

impl ServiceProvider for CertificatesServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        translation::register(NAMESPACE, &LANG);
        let drivers = Drivers::default();
        for (name, provider) in &self.drivers {
            drivers.extend(name.clone(), Arc::clone(provider));
        }
        for solver in &self.solvers {
            drivers.solver(Arc::clone(solver));
        }
        app.instance(drivers.clone());
        app.instance_as(Arc::new(CertificatesManager::new(drivers)) as Arc<dyn CertificatesApi>);
        if app.config().section::<CertificatesConfig>().run_migrations {
            app.migrations().add(migrations());
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<CertificatesConfig>().clone();
        config.validate().map_err(CertificatesError::InvalidConfiguration)?;
        // An ACME solver key that names no registered solver is a configuration error now, not
        // on the first issuance (`http` / `http-01` / blank is the built-in one).
        if let Some(key) = config.acme_solver.get().map(str::trim)
            && !matches!(key, "" | "http" | "http-01")
            && !self.solvers.iter().any(|solver| solver.key() == key)
        {
            return Err(CertificatesError::InvalidConfiguration(
                package_toolkit_for_rust_laravel::config::ConfigError::invalid(
                    "CERTIFICATES_ACME_SOLVER",
                    key,
                    "the key of a challenge solver registered with CertificatesServiceProvider::solver()",
                ),
            )
            .into());
        }
        // Always registered, so a monitor scheduled by key finds it. The channels are what
        // `CERTIFICATES_ALERTS_REGISTER_CHECK` adds: without them the monitor would notify
        // wherever alerts defaults to, ignoring `CERTIFICATES_ALERTS_CHANNELS`.
        let check = if config.alerts_register_check.0 {
            CertificateExpiryCheck::new().via(config.alerts_channels())
        } else {
            CertificateExpiryCheck::new()
        };
        health().await?.register(Arc::new(check))?;
        Ok(())
    }
}
