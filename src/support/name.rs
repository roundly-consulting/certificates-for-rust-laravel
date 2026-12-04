//! Certificate names: the secret / store key a domain's certificate lives under (the PHP twin's
//! `CertificateName`).

use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};

const MAX_LENGTH: usize = 253;

/// The certificate name of `domain` under `prefix`: lowercase, `*.` read as `wildcard.`, every
/// run of characters outside `[a-z0-9-]` folded into `-`, trimmed of `-`. A name longer than 253
/// characters is cut and suffixed with the first 10 hex characters of its SHA-256.
#[must_use]
pub fn certificate_name(prefix: &str, domain: &str) -> String {
    let mut host = domain.trim().to_lowercase();
    if let Some(rest) = host.strip_prefix("*.") {
        host = format!("wildcard.{rest}");
    }
    let raw = format!("{}{host}", prefix.to_lowercase());
    let mut name = String::with_capacity(raw.len());
    let mut folding = false;
    for character in raw.chars() {
        if character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-' {
            name.push(character);
            folding = false;
        } else if !folding {
            name.push('-');
            folding = true;
        }
    }
    let name = name.trim_matches('-').to_owned();
    if name.len() <= MAX_LENGTH {
        return name;
    }
    let hash = Digest::new(HashAlgorithm::Sha256).hex(name.as_bytes());
    let hash = &hash[..10];
    // The name is ASCII by now, so any byte offset is a char boundary.
    let cut = name.get(..MAX_LENGTH - hash.len() - 1).unwrap_or(&name);
    format!("{}-{hash}", cut.trim_end_matches('-'))
}

/// The certificate name of `domain` under the configured `CERTIFICATES_NAME_PREFIX`.
#[must_use]
pub fn for_domain(domain: &str) -> String {
    certificate_name(&crate::CertificatesConfig::current().name_prefix, domain)
}
