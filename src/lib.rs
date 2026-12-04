//! Issue, track, monitor and renew TLS certificates for Laravel Rust: Kubernetes cert-manager,
//! a pure-Rust ACME v2 client (Let's Encrypt) and a filesystem store, one registry table, the
//! lifecycle events, renewal sweeps and alerts health checks.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`certificates()`]: the facade stand-in, resolving the [`CertificatesApi`] contract from
//!   the container (a test can swap in [`CertificatesFake`]);
//! - [`CertificatesManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! Register [`CertificatesServiceProvider`] (with the alerts provider) in your application:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(AlertsServiceProvider::new());
//!     providers.add(CertificatesServiceProvider::new());
//! });
//! ```

use laravel::container::Inject;
use laravel::time::Timestamp;

pub mod acme;
pub mod actions;
mod alerts;
mod commands;
mod config;
mod contract;
pub mod data;
pub mod drivers;
mod enums;
mod error;
pub mod events;
mod fake;
mod handle;
mod jobs;
mod listeners;
mod manager;
mod models;
mod provider;
pub mod support;
mod traits;

pub use alerts::{CertificateExpiryCheck, resolve_notifiable};
pub use config::CertificatesConfig;
pub use contract::{CertificateTarget, CertificatesApi};
pub use enums::CertificateStatus;
pub use error::{AcmeFailure, CertificatesError};
pub use fake::CertificatesFake;
pub use handle::CertificateHandle;
pub use jobs::RenewCertificateJob;
pub use manager::CertificatesManager;
pub use models::{Certificate, CertificateFactory};
pub use provider::CertificatesServiceProvider;
pub use support::tls::TlsVerification;
pub use traits::HasCertificates;

/// The translation namespace: `certificates::messages.statuses.issued`.
pub const NAMESPACE: &str = "certificates";

/// The registry table.
pub const TABLE: &str = "certificates";

/// The package's API, as registered in the container: the manager, or a fake in tests.
///
/// # Errors
///
/// When the provider isn't registered.
pub async fn certificates() -> laravel::Result<Inject<dyn CertificatesApi>> {
    laravel::resolve::<dyn CertificatesApi>().await
}

/// The current moment (the framework's clock, so tests can freeze it).
pub(crate) fn now() -> Timestamp {
    laravel::now().timestamp()
}
