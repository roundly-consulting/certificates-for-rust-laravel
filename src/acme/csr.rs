//! Leaf keys, CSRs and self-signed certificates (the PHP twin's `Csr`), on rcgen (plan D9) over a
//! crypto RSA-2048 key (plan D10).

use crypto_for_rust_laravel::codec::base64;
use crypto_for_rust_laravel::signature::keys::RsaKey;
use crypto_for_rust_laravel::x509::Certificate;
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose, SerialNumber};
use time::OffsetDateTime;

use crate::error::{AcmeFailure, CertificatesError};

/// The longest subject CN (RFC 5280's `ub-common-name`).
const MAX_COMMON_NAME: usize = 64;

/// Builds certificate requests and self-signed certificates.
#[derive(Debug, Clone, Copy, Default)]
pub struct Csr;

/// The subject CN: the first domain short enough to be one, if any (a longer name lives in the
/// SAN extension alone).
fn common_name(domains: &[String]) -> Option<&str> {
    domains
        .iter()
        .map(String::as_str)
        .find(|domain| domain.len() <= MAX_COMMON_NAME)
}

fn unique(domains: &[String]) -> Vec<String> {
    let mut unique: Vec<String> = Vec::with_capacity(domains.len());
    for domain in domains {
        if !unique.contains(domain) {
            unique.push(domain.clone());
        }
    }
    unique
}

/// `basicConstraints = CA:FALSE`, `keyUsage = nonRepudiation, digitalSignature, keyEncipherment`
/// and a SAN of every unique domain, as the PHP twin's OpenSSL config writes them.
fn params(domains: &[String]) -> Result<CertificateParams, AcmeFailure> {
    let mut params = CertificateParams::new(unique(domains))
        .map_err(|error| AcmeFailure::FinalizeFailed(format!("could not create CSR: {error}")))?;
    let mut name = DistinguishedName::new();
    if let Some(common_name) = common_name(domains) {
        name.push(DnType::CommonName, common_name);
    }
    params.distinguished_name = name;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::ContentCommitment,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    Ok(params)
}

fn key_pair(key: &RsaKey) -> Result<KeyPair, AcmeFailure> {
    let pem = key.private_pem().map_err(|_| AcmeFailure::KeyGenerationFailed)?;
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    let der = base64::decode(&body).map_err(|_| AcmeFailure::KeyGenerationFailed)?;
    KeyPair::try_from(der.as_slice()).map_err(|_| AcmeFailure::KeyGenerationFailed)
}

impl Csr {
    /// A fresh RSA-2048 leaf key (generated off the async runtime).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::KeyGenerationFailed`].
    pub async fn new_key(&self) -> Result<RsaKey, AcmeFailure> {
        tokio::task::spawn_blocking(|| RsaKey::generate(2048))
            .await
            .map_err(|_| AcmeFailure::KeyGenerationFailed)?
            .map_err(|_| AcmeFailure::KeyGenerationFailed)
    }

    /// The DER CSR for `domains`, signed by `key` (SHA-256).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::FinalizeFailed`] when it can't be built.
    pub fn for_domains(&self, domains: &[String], key: &RsaKey) -> Result<Vec<u8>, AcmeFailure> {
        let params = params(domains)?;
        let request = params
            .serialize_request(&key_pair(key)?)
            .map_err(|error| AcmeFailure::FinalizeFailed(format!("could not create CSR: {error}")))?;
        Ok(request.der().to_vec())
    }

    /// The private key as PKCS#8 PEM.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::KeyGenerationFailed`] when it can't be exported.
    pub fn export_key(&self, key: &RsaKey) -> Result<String, AcmeFailure> {
        key.private_pem()
            .map(|pem| pem.as_str().to_owned())
            .map_err(|_| AcmeFailure::KeyGenerationFailed)
    }

    /// A self-signed certificate for `domains`, valid from now for `days` days, with serial `0`
    /// as OpenSSL's `openssl_csr_sign` writes it: `(certificate PEM, private key PEM)`.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::FinalizeFailed`] or [`AcmeFailure::KeyGenerationFailed`].
    pub async fn self_signed(&self, domains: &[String], days: i64) -> Result<(String, String), CertificatesError> {
        let key = self.new_key().await?;
        let mut params = params(domains)?;
        let now = crate::now().as_second();
        let not_before = OffsetDateTime::from_unix_timestamp(now)
            .map_err(|_| AcmeFailure::FinalizeFailed("could not sign self-signed certificate".to_owned()))?;
        let not_after = OffsetDateTime::from_unix_timestamp(now.saturating_add(days.saturating_mul(86_400)))
            .map_err(|_| AcmeFailure::FinalizeFailed("could not sign self-signed certificate".to_owned()))?;
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(SerialNumber::from_slice(&[0]));
        let certificate = params
            .self_signed(&key_pair(&key)?)
            .map_err(|error| AcmeFailure::FinalizeFailed(format!("could not sign self-signed certificate: {error}")))?;
        let pem = Certificate::from_der(certificate.der().as_ref())
            .map_err(|_| AcmeFailure::FinalizeFailed("could not sign self-signed certificate".to_owned()))?
            .pem();
        Ok((pem, self.export_key(&key)?))
    }
}
