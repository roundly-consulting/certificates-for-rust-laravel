//! Lifecycle failures as alerts (the PHP twin's `AlertOnCertificateLifecycleFailure`).

use std::sync::Arc;

use alerts_for_rust_laravel::{Check, OwnerHealth};
use laravel::event::{Event, listener};

use crate::CertificatesConfig;
use crate::actions::connection_of;
use crate::alerts::{CertificateExpiryCheck, live_notifiable};
use crate::error::{CertificatesError, framework};
use crate::events::{CertificateExpired, CertificateFailed, CertificateRevoked};
use crate::models::Certificate;

/// Runs the certificate's expiry check against its resolved notifiable, so the failure opens a
/// throttled, deduplicated alert. A no-op unless `CERTIFICATES_ALERTS` is on.
async fn alert(certificate: &Certificate) -> Result<(), CertificatesError> {
    if !CertificatesConfig::current().alerts.0 {
        return Ok(());
    }
    let Some(notifiable) = live_notifiable(certificate, None).await? else {
        return Ok(());
    };
    // The row's own connection: a tenant certificate is checked in the tenant registry.
    let check = CertificateExpiryCheck::new()
        .certificate(certificate.id)
        .on(connection_of(certificate));
    OwnerHealth::new(notifiable)
        .run(Arc::new(check) as Arc<dyn Check>)
        .await?;
    Ok(())
}

/// Alerts on a failed issuance or renewal.
#[listener]
pub async fn alert_on_certificate_failed(event: Event<CertificateFailed>) -> laravel::Result<()> {
    alert(&event.certificate).await.map_err(framework)
}

/// Alerts on a revocation.
#[listener]
pub async fn alert_on_certificate_revoked(event: Event<CertificateRevoked>) -> laravel::Result<()> {
    alert(&event.certificate).await.map_err(framework)
}

/// Alerts on an expiry.
#[listener]
pub async fn alert_on_certificate_expired(event: Event<CertificateExpired>) -> laravel::Result<()> {
    alert(&event.certificate).await.map_err(framework)
}
