//! The certificate status machine (the PHP twin's `CertificateStatus`).

use enums_for_rust_laravel::Helpers;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

/// Where a certificate is in its life. Stored as the snake-case value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum, Helpers)]
#[serde(rename_all = "snake_case")]
#[helpers(translated_labels = "certificates::messages.statuses")]
pub enum CertificateStatus {
    /// Registered, nothing requested yet.
    #[helpers(color = "amber")]
    Pending,
    /// Asked of the provider; not issued yet.
    #[helpers(color = "amber")]
    Requested,
    /// Issued and live.
    #[helpers(color = "green")]
    Issued,
    /// A renewal is running.
    #[helpers(color = "amber")]
    Renewing,
    /// Renewed and live.
    #[helpers(color = "green")]
    Renewed,
    /// The last issuance or renewal failed.
    #[helpers(color = "red")]
    Failed,
    /// Ran out.
    #[helpers(color = "red")]
    Expired,
    /// Revoked on purpose.
    #[helpers(color = "red")]
    Revoked,
}

impl CertificateStatus {
    /// Every case, in declaration order.
    pub const ALL: [Self; 8] = [
        Self::Pending,
        Self::Requested,
        Self::Issued,
        Self::Renewing,
        Self::Renewed,
        Self::Failed,
        Self::Expired,
        Self::Revoked,
    ];

    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Requested => "requested",
            Self::Issued => "issued",
            Self::Renewing => "renewing",
            Self::Renewed => "renewed",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    /// The case stored as `value`.
    #[must_use]
    pub fn from_value(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == value)
    }

    /// Whether a certificate in this status is live.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Issued | Self::Renewed)
    }

    /// Whether nothing follows this status.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Revoked | Self::Expired)
    }

    /// Whether the machine allows moving to `to`.
    #[must_use]
    pub fn can_transition_to(self, to: Self) -> bool {
        self.allowed_transitions().contains(&to)
    }

    /// The statuses this one may move to.
    #[must_use]
    pub const fn allowed_transitions(self) -> &'static [Self] {
        match self {
            Self::Pending => &[Self::Requested],
            Self::Requested => &[Self::Issued, Self::Failed],
            Self::Issued | Self::Renewed => &[Self::Renewing, Self::Expired, Self::Revoked],
            Self::Renewing => &[Self::Renewed, Self::Failed],
            // A failure is usually transient (a CA hiccup, a DNS delay): the live certificate
            // still runs out, so the renewal must stay retryable.
            Self::Failed => &[Self::Renewing],
            Self::Expired | Self::Revoked => &[],
        }
    }
}

impl std::fmt::Display for CertificateStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}
