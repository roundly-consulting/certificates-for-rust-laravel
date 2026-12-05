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
mod keys;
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
pub use keys::{OwnerId, owner_key_type};
pub use manager::CertificatesManager;
pub use models::{Certificate, CertificateFactory};
pub use provider::CertificatesServiceProvider;
pub use support::tls::TlsVerification;
pub use traits::HasCertificates;

// Hosts read `CertificateStatus::label()` (`Helpers`), name owners (`ModelRef`) and implement
// drivers (`async_trait`) without adding the enums crate or the toolkit themselves.
pub use enums_for_rust_laravel::Helpers;
pub use package_toolkit_for_rust_laravel::async_trait;
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

/// The translation namespace: `certificates::messages.statuses.issued`.
pub const NAMESPACE: &str = "certificates";

/// The registry table.
pub const TABLE: &str = "certificates";

/// The package's API, as registered in the container: the manager, or a fake in tests.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside a running
/// application (never a panic), or the container's error when the provider isn't registered.
pub async fn certificates() -> laravel::Result<Inject<dyn CertificatesApi>> {
    package_toolkit_for_rust_laravel::app::resolve::<dyn CertificatesApi>().await
}

/// The current moment (the framework's clock, so tests can freeze it).
pub(crate) fn now() -> Timestamp {
    laravel::now().timestamp()
}
