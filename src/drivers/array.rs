//! The in-memory driver, for tests.

use std::sync::Mutex;

use package_toolkit_for_rust_laravel::async_trait;

use crate::data::{CertificateStatusReport, RemoteCertificate};
use crate::drivers::CertificateProvider;
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::models::days_after;

/// One `generate` or `generate_many` call the array driver received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCall {
    /// The certificate name.
    pub name: String,
    /// The domains (one for `generate`).
    pub domains: Vec<String>,
}

#[derive(Debug, Default)]
struct State {
    certificates: Vec<RemoteCertificate>,
    generated: Vec<GeneratedCall>,
    generated_many: Vec<GeneratedCall>,
}

/// Keeps what it "provisions" in memory and reports it issued for 90 days (the PHP twin's
/// `ArrayProvider`).
#[derive(Debug, Default)]
pub struct ArrayProvider {
    state: Mutex<State>,
}

impl ArrayProvider {
    fn with<T: Default>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        self.state
            .lock()
            .map_or_else(|_| T::default(), |mut state| change(&mut state))
    }

    fn store(&self, name: &str, domain: &str) {
        self.with(|state| {
            let remote = RemoteCertificate::new(name, domain);
            match state.certificates.iter_mut().find(|held| held.name == name) {
                Some(held) => *held = remote,
                None => state.certificates.push(remote),
            }
        });
    }

    /// The `generate` calls so far.
    pub fn generated_calls(&self) -> Vec<GeneratedCall> {
        self.with(|state| state.generated.clone())
    }

    /// The `generate_many` calls so far.
    pub fn generated_many_calls(&self) -> Vec<GeneratedCall> {
        self.with(|state| state.generated_many.clone())
    }
}

#[async_trait]
impl CertificateProvider for ArrayProvider {
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        Ok(self.with(|state| state.certificates.clone()))
    }

    async fn exists(&self, name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        Ok(self.with(|state| state.certificates.iter().any(|held| held.name == name)))
    }

    async fn generate(&self, name: &str, domain: &str) -> Result<(), CertificatesError> {
        self.store(name, domain);
        self.with(|state| {
            state.generated.push(GeneratedCall {
                name: name.to_owned(),
                domains: vec![domain.to_owned()],
            });
        });
        Ok(())
    }

    fn supports_multiple_domains(&self) -> bool {
        true
    }

    async fn generate_many(&self, name: &str, domains: &[String]) -> Result<(), CertificatesError> {
        self.store(name, domains.first().map_or("", String::as_str));
        self.with(|state| {
            state.generated_many.push(GeneratedCall {
                name: name.to_owned(),
                domains: domains.to_vec(),
            });
        });
        Ok(())
    }

    async fn status(&self, name: &str, _domain: &str) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        let held = self.with(|state| state.certificates.iter().any(|held| held.name == name));
        Ok(Some(if held {
            CertificateStatusReport::of(CertificateStatus::Issued).expiring(Some(days_after(crate::now(), 90)))
        } else {
            CertificateStatusReport::of(CertificateStatus::Pending)
        }))
    }
}
