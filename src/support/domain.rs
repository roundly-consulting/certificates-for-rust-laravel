//! The hostname rule (the PHP twin's `ValidDomain`).

/// Whether `value` is a hostname a certificate can be issued for: at least two labels of
/// `[A-Za-z0-9-]` (1–63 characters, no leading or trailing `-`), at most 253 characters, no
/// scheme, path, port, whitespace or trailing dot, and a top-level label that isn't all digits.
/// With `allow_wildcard`, a leading `*.` is accepted.
#[must_use]
pub fn is_valid_domain(value: &str, allow_wildcard: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    let host = match value.strip_prefix("*.") {
        Some(rest) if allow_wildcard => rest,
        _ => value,
    };
    if host.len() > 253 {
        return false;
    }
    if host
        .chars()
        .any(|character| character.is_whitespace() || character == '/' || character == ':')
        || host.ends_with('.')
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let valid_label = |label: &&str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    if !labels.iter().all(valid_label) {
        return false;
    }
    labels
        .last()
        .is_some_and(|tld| !tld.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The hostname rule: [`ValidDomain::new`] (wildcards allowed) or
/// [`ValidDomain::without_wildcard`], then [`passes`](ValidDomain::passes) or
/// [`validate`](ValidDomain::validate), called directly where a domain is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidDomain {
    allow_wildcard: bool,
}

impl Default for ValidDomain {
    fn default() -> Self {
        Self { allow_wildcard: true }
    }
}

impl ValidDomain {
    /// The rule, accepting a leading `*.`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The rule without wildcards.
    #[must_use]
    pub fn without_wildcard() -> Self {
        Self { allow_wildcard: false }
    }

    /// Whether `value` passes.
    #[must_use]
    pub fn passes(&self, value: &str) -> bool {
        is_valid_domain(value, self.allow_wildcard)
    }

    /// `Ok` when `value` passes, else the translated `invalid_domain` message.
    ///
    /// # Errors
    ///
    /// The message.
    pub fn validate(&self, value: &str) -> Result<(), String> {
        if self.passes(value) {
            Ok(())
        } else {
            Err(crate::CertificatesError::invalid_domain(value).to_string())
        }
    }
}
