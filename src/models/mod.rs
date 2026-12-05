//! The package's model.

mod certificate;

pub use certificate::{Certificate, CertificateFactory};
pub(crate) use certificate::{days_after, days_before, normalize};
