//! The queued renewal.

use laravel::queue::{Queueable, job};
use laravel::time::{Span, ToSpan};
use package_toolkit_for_rust_laravel::app;

use crate::CertificatesConfig;
use crate::actions::RenewCertificate;
use crate::error::{CertificatesError, framework};
use crate::manager::scoped;
use crate::models::Certificate;

/// The queued form of a renewal, dispatched by `renew_later` and `renew_due(queue: true)`. It
/// re-reads the row on the registry connection it was queued from.
///
/// A job a sweep queued carries the sweep's threshold and does nothing once the certificate is no
/// longer due (an earlier job or a manual renewal got there first); a `renew_later` job carries
/// none and always renews. It may run as long as the provisioning lock lives: keep the queue's
/// retry window above `CERTIFICATES_LOCK_SECONDS`.
#[derive(Debug, Clone, Queueable)]
pub struct RenewCertificateJob {
    /// The registry row.
    pub certificate_id: i64,
    /// The registry's database connection (`None` for the default one).
    pub database_connection: Option<String>,
    /// The threshold of the sweep that queued it; `None` renews unconditionally.
    pub threshold_days: Option<i64>,
}

impl RenewCertificateJob {
    /// Queues the renewal on `CERTIFICATES_RENEW_QUEUE`.
    pub(crate) async fn queue(
        certificate_id: i64,
        database_connection: Option<String>,
        threshold_days: Option<i64>,
    ) -> Result<(), CertificatesError> {
        let job = Self {
            certificate_id,
            database_connection,
            threshold_days,
        };
        let pending = job.dispatch();
        match CertificatesConfig::current().renew_queue.get() {
            Some(queue) => pending.on_queue(queue).await?,
            None => pending.await?,
        };
        Ok(())
    }

    async fn run(self) -> Result<(), CertificatesError> {
        let connection = self
            .database_connection
            .clone()
            .or_else(|| CertificatesConfig::current().connection());
        Box::pin(scoped(connection.as_deref(), async move {
            let query = match self.threshold_days {
                Some(days) => Certificate::expiring(Some(days)),
                None => Certificate::live(),
            };
            let Some(certificate) = query.filter(Certificate::id.eq(self.certificate_id)).first().await? else {
                return Ok(());
            };
            let drivers = crate::manager::drivers().await?;
            Box::pin(RenewCertificate::new(drivers).execute(certificate)).await?;
            Ok(())
        }))
        .await
    }
}

/// How long one attempt may run: the provisioning lock's lifetime (`CERTIFICATES_LOCK_SECONDS`), as
/// PHP's `$timeout = ProvisioningLock::seconds()`. The worker reads it per attempt; outside an
/// application it is the default lock (600 s).
fn lock_timeout() -> Span {
    let seconds = if app::is_running() {
        CertificatesConfig::current().lock_seconds()
    } else {
        DEFAULT_LOCK_SECONDS
    };
    seconds.seconds()
}

/// The default `CERTIFICATES_LOCK_SECONDS`.
const DEFAULT_LOCK_SECONDS: i64 = 600;

// An ACME renewal polls for minutes: the attempt lives as long as the lock it holds.
#[job(name = "certificates.renew", timeout = lock_timeout())]
impl RenewCertificateJob {
    async fn handle(self) -> laravel::Result<()> {
        Box::pin(self.run()).await.map_err(framework)
    }
}
