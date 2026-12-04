//! Reads a PEM certificate into what the registry records (the PHP twin's `CertificateMapper`).

use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::x509::Certificate;

use crate::data::ParsedCertificate;
use crate::error::CertificatesError;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Every `BEGIN CERTIFICATE` … `END CERTIFICATE` block of `pem`, in order.
pub(crate) fn certificate_blocks(pem: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut rest = pem;
    let mut offset = 0;
    while let Some(start) = rest.find(BEGIN) {
        let after = start + BEGIN.len();
        let Some(end) = rest[after..].find(END) else {
            break;
        };
        let stop = after + end + END.len();
        blocks.push(&pem[offset + start..offset + stop]);
        offset += stop;
        rest = &rest[stop..];
    }
    blocks
}

/// Parses `pem` (its first certificate block, so a full chain reads as its leaf).
///
/// # Errors
///
/// [`CertificatesError::Unparseable`] when it holds no X.509 certificate.
pub fn parse(pem: &str) -> Result<ParsedCertificate, CertificatesError> {
    let first = certificate_blocks(pem).first().copied().unwrap_or(pem);
    let certificate = Certificate::from_pem(first).map_err(|_| CertificatesError::Unparseable)?;
    let issuer = certificate.issuer();
    Ok(ParsedCertificate {
        not_before: certificate.not_before(),
        not_after: certificate.not_after(),
        common_name: certificate.common_name().unwrap_or_default().to_owned(),
        subject_alt_names: certificate.dns_names().to_vec(),
        issuer: issuer.common_name.clone().or_else(|| issuer.organization.clone()),
        serial: Some(certificate.serial_number().to_owned()),
        fingerprint: Some(certificate.fingerprint(HashAlgorithm::Sha256).to_uppercase()),
        self_signed: issuer.to_string() == certificate.subject().to_string() && certificate.is_self_signed(),
    })
}

/// The leaf of a PEM bundle as the ACME store keeps it: the first block and a newline, or the
/// input as it is when it holds no block.
#[must_use]
pub fn leaf(pem: &str) -> String {
    certificate_blocks(pem)
        .first()
        .map_or_else(|| pem.to_owned(), |block| format!("{block}\n"))
}

/// The chain of a PEM bundle: every block after the first, newline-joined and terminated, or
/// `None` without a second block.
#[must_use]
pub fn chain(pem: &str) -> Option<String> {
    let blocks = certificate_blocks(pem);
    (blocks.len() > 1).then(|| format!("{}\n", blocks[1..].join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_split_as_in_the_php_twin() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/goldens/contract/parsing.json");
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let golden: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        let bundles = golden["bundles"].as_array().cloned().unwrap_or_default();
        assert_eq!(bundles.len(), 4);
        for case in bundles {
            let pem = case["pem"].as_str().unwrap_or_default();
            let leaf = leaf(pem);
            let chain = chain(pem);
            assert_eq!(leaf, case["leaf"], "{}", case["name"]);
            assert_eq!(serde_json::json!(chain), case["chain"], "{}", case["name"]);
            let stored = crate::data::StoredCertificate::new(leaf, "key").with_chain(chain);
            assert_eq!(stored.full_chain_pem(), case["full_chain"], "{}", case["name"]);
        }
    }
}
