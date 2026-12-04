//! How a backend's TLS certificate is verified (the PHP twin's `TlsVerification`).

use std::fmt;
use std::str::FromStr;

/// A TLS verification setting: verify against the system roots, don't verify, or verify against
/// a CA bundle file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsVerification {
    /// Verify against the system's CA roots (blank, `true`, `1`, `on`, `yes`).
    System,
    /// Don't verify (`false`, `0`, `off`, `no`; not recommended).
    Disabled,
    /// Verify against this CA bundle (any other value).
    Bundle(String),
}

impl TlsVerification {
    /// The setting `value` names, read as PHP's `TlsVerification::from` reads a string.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        if value.trim().is_empty() {
            return Self::System;
        }
        // PHP's FILTER_VALIDATE_BOOL trims and ignores case.
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => Self::System,
            "0" | "false" | "off" | "no" => Self::Disabled,
            _ => Self::Bundle(value.to_owned()),
        }
    }

    /// Whether certificates are checked at all.
    #[must_use]
    pub fn verifies(&self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

impl FromStr for TlsVerification {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse(value))
    }
}

impl From<&str> for TlsVerification {
    fn from(value: &str) -> Self {
        Self::parse(value)
    }
}

impl fmt::Display for TlsVerification {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => formatter.write_str("true"),
            Self::Disabled => formatter.write_str("false"),
            Self::Bundle(path) => formatter.write_str(path),
        }
    }
}
