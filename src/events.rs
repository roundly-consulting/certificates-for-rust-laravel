//! The package's events, with the PHP twin's names and payloads. They are dispatched at once,
//! like the PHP events.

use laravel::event::Event;

use crate::models::Certificate;

/// A certificate was requested: its row is recorded and the driver is about to provision it.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateRequested {
    /// The row.
    pub certificate: Certificate,
}

/// A certificate was issued.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateIssued {
    /// The row.
    pub certificate: Certificate,
}

/// A certificate was renewed.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateRenewed {
    /// The row.
    pub certificate: Certificate,
}

/// Issuing or renewing a certificate failed.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateFailed {
    /// The row, now failed.
    pub certificate: Certificate,
    /// Why.
    pub reason: String,
}

/// A certificate's revocation was recorded.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateRevoked {
    /// The row.
    pub certificate: Certificate,
    /// Why, when given.
    pub reason: Option<String>,
}

/// A certificate was marked expired.
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateExpired {
    /// The row.
    pub certificate: Certificate,
}

/// A certificate is due for renewal (fired by the renewal sweep before it renews or queues it).
#[derive(Debug, Clone, Event)]
#[event(at_dispatch)]
pub struct CertificateExpiring {
    /// The row.
    pub certificate: Certificate,
    /// Whole days left (negative once past, `0` without an expiry).
    pub days_until_expiry: i64,
}
