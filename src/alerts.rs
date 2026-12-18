//! Certificate expiry as an alerts health check (the PHP twin's `CertificateExpiryCheck` and
//! `ExpiryNotifiableResolver`).

use alerts_for_rust_laravel::{Check, CheckContext, CheckError, CheckResult, Owners, ScheduleHealthCheck};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use package_toolkit_for_rust_laravel::translation;
use serde_json::{Map, Value, json};

use crate::CertificatesConfig;
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::manager::scoped;
use crate::models::{Certificate, days_after};

/// Turns certificate expiry into a monitored signal. Two modes:
///
/// - per certificate: bound to a `certificate_id` (given, or the scheduled row's meta); ok,
///   warning or failed banded on lead time, and failed for a failed, expired or revoked
///   certificate;
/// - registry-wide: no certificate id; failed when any certificate is in the critical window,
///   past its expiry, expired or failed, otherwise a warning or ok on the closest one (revoked
///   certificates don't count).
///
/// Either mode reads the registry on its connection (given, or the row's `connection` meta;
/// `None` is the default one), so a tenant certificate's check never evaluates the row with the
/// same id on another connection.
#[derive(Debug, Clone, Default)]
pub struct CertificateExpiryCheck {
    certificate_id: Option<i64>,
    warning_days: Option<i64>,
    critical_days: Option<i64>,
    connection: Option<String>,
    channels: Option<Vec<String>>,
}

impl CertificateExpiryCheck {
    /// The check's key.
    pub const KEY: &'static str = "certificate_expiry";

    /// The registry-wide check.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The check of one certificate.
    #[must_use]
    pub fn certificate(mut self, id: i64) -> Self {
        self.certificate_id = Some(id);
        self
    }

    /// Warns `days` before expiry (default `CERTIFICATES_ALERTS_WARNING_DAYS`).
    #[must_use]
    pub fn warning_days(mut self, days: i64) -> Self {
        self.warning_days = Some(days);
        self
    }

    /// Fails `days` before expiry (default `CERTIFICATES_ALERTS_CRITICAL_DAYS`).
    #[must_use]
    pub fn critical_days(mut self, days: i64) -> Self {
        self.critical_days = Some(days);
        self
    }

    /// Reads the registry on `connection`.
    #[must_use]
    pub fn on(mut self, connection: Option<String>) -> Self {
        self.connection = connection;
        self
    }

    /// Notifies through `channels` when monitored.
    #[must_use]
    pub fn via<S: Into<String>>(mut self, channels: impl IntoIterator<Item = S>) -> Self {
        self.channels = Some(channels.into_iter().map(Into::into).collect());
        self
    }

    /// Evaluates the check outside a scheduled row.
    ///
    /// # Errors
    ///
    /// When the registry can't be read.
    pub async fn evaluate_now(&self) -> Result<CheckResult, CheckError> {
        self.run(None).await
    }

    async fn run(&self, meta: Option<&Map<String, Value>>) -> Result<CheckResult, CheckError> {
        let settings = Settings::read(self, meta);
        let connection = self
            .connection
            .clone()
            .or_else(|| {
                meta.and_then(|meta| meta.get("connection"))
                    .and_then(Value::as_str)
                    .filter(|connection| !connection.is_empty())
                    .map(str::to_owned)
            })
            // The registry's own connection, where the manager writes it.
            .or_else(|| crate::CertificatesConfig::current().connection());
        let certificate_id = self
            .certificate_id
            .or_else(|| meta.and_then(|meta| meta.get("certificate_id")).and_then(numeric));
        scoped(connection.as_deref(), async move {
            match certificate_id {
                Some(id) => check_certificate(id, &settings).await,
                None => check_registry(&settings).await,
            }
        })
        .await
    }
}

/// The thresholds a run uses.
struct Settings {
    warning_days: i64,
    critical_days: i64,
}

impl Settings {
    fn read(check: &CertificateExpiryCheck, meta: Option<&Map<String, Value>>) -> Self {
        let config = CertificatesConfig::current();
        let meta_int = |key: &str| meta.and_then(|meta| meta.get(key)).and_then(numeric);
        Self {
            warning_days: check
                .warning_days
                .or_else(|| meta_int("warning_days"))
                .unwrap_or_else(|| config.alerts_warning_days.get()),
            critical_days: check
                .critical_days
                .or_else(|| meta_int("critical_days"))
                .unwrap_or_else(|| config.alerts_critical_days.get()),
        }
    }
}

/// A meta value PHP's `is_numeric` + `(int)` reads as an integer.
fn numeric(value: &Value) -> Option<i64> {
    match value {
        #[allow(clippy::cast_possible_truncation)] // PHP's (int) cast of a float truncates too.
        Value::Number(number) => number.as_i64().or_else(|| number.as_f64().map(|float| float as i64)),
        Value::String(text) => {
            let text = text.trim_start();
            text.parse::<i64>().ok().or_else(|| {
                #[allow(clippy::cast_possible_truncation)]
                text.parse::<f64>()
                    .ok()
                    .filter(|float| float.is_finite())
                    .map(|float| float as i64)
            })
        }
        _ => None,
    }
}

fn line(key: &str, replace: &[(&str, &str)]) -> String {
    translation::trans_with(&format!("{}::messages.alerts.{key}", crate::NAMESPACE), replace)
}

fn choice(key: &str, count: i64, replace: &[(&str, &str)]) -> String {
    translation::choice(&format!("{}::messages.alerts.{key}", crate::NAMESPACE), count, replace)
}

/// An ISO 8601 time in the application's time zone, as Carbon's `toIso8601String`.
fn iso8601(at: Timestamp) -> String {
    at.to_zoned_datetime(laravel::now().time_zone().clone())
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string()
}

fn meta_for(certificate: &Certificate) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert("certificate_id".to_owned(), json!(certificate.id));
    meta.insert("domain".to_owned(), json!(certificate.domain));
    meta.insert("driver".to_owned(), json!(certificate.driver));
    meta.insert("status".to_owned(), json!(certificate.status.as_str()));
    meta.insert("days_until_expiry".to_owned(), json!(certificate.days_until_expiry()));
    meta.insert("expires_at".to_owned(), json!(certificate.expires_at.map(iso8601)));
    meta
}

fn banded(result: CheckResult, mut meta: Map<String, Value>, band: &str) -> CheckResult {
    meta.insert("band".to_owned(), json!(band));
    result.with_meta(meta)
}

/// One certificate's verdict.
pub(crate) fn evaluate(certificate: &Certificate, warning_days: i64, critical_days: i64) -> CheckResult {
    let meta = meta_for(certificate);
    let domain = certificate.domain.as_str();
    if certificate.status == CertificateStatus::Failed {
        return banded(
            CheckResult::failed(line("failed", &[("domain", domain)])),
            meta,
            "critical",
        );
    }
    if certificate.status.is_terminal() || certificate.is_expired() {
        return banded(
            CheckResult::failed(line("expired", &[("domain", domain)])),
            meta,
            "critical",
        );
    }
    let Some(days) = certificate.days_until_expiry() else {
        return CheckResult::skipped(line("missing", &[])).with_meta(meta);
    };
    let count = days.to_string();
    let replace = [("domain", domain), ("days", count.as_str())];
    if days <= critical_days {
        return banded(
            CheckResult::failed(choice("critical", days, &replace)),
            meta,
            "critical",
        );
    }
    if days <= warning_days {
        return banded(CheckResult::warning(choice("warning", days, &replace)), meta, "warning");
    }
    banded(CheckResult::ok(choice("ok", days, &replace)), meta, "ok")
}

async fn check_certificate(id: i64, settings: &Settings) -> Result<CheckResult, CheckError> {
    let Some(certificate) = Certificate::live().filter(Certificate::id.eq(id)).first().await? else {
        return Ok(CheckResult::skipped(line("missing", &[])).with("certificate_id", id));
    };
    Ok(evaluate(&certificate, settings.warning_days, settings.critical_days))
}

async fn check_registry(settings: &Settings) -> Result<CheckResult, CheckError> {
    let now = crate::now();
    // Every certificate that is down or about to be: Issued/Renewed ones inside the warning
    // window (including any past expiry), Failed and Expired ones, and any still in flight past
    // its expiry. Revoked rows are a deliberate decision, alerted once.
    let rows = Certificate::live()
        .filter(
            Certificate::status.is_in([CertificateStatus::Failed, CertificateStatus::Expired])
                | (Certificate::status.is_in([CertificateStatus::Issued, CertificateStatus::Renewed])
                    & (Certificate::expires_at.is_null()
                        | Certificate::expires_at.le(days_after(now, settings.warning_days))))
                | (Certificate::status.is_in([
                    CertificateStatus::Pending,
                    CertificateStatus::Requested,
                    CertificateStatus::Renewing,
                ]) & Certificate::expires_at.le(now)),
        )
        .order_by(Certificate::expires_at)
        .order_by(Certificate::id)
        .get()
        .await?;
    let mut affected: Vec<Value> = Vec::new();
    let mut worst = CheckResult::ok(line("registry_ok", &[]));
    for certificate in &rows {
        let result = evaluate(certificate, settings.warning_days, settings.critical_days);
        if result.status.severity() >= 2 {
            affected.push(Value::Object(result.meta.clone()));
        }
        if result.status.severity() > worst.status.severity() {
            worst = result;
        }
    }
    let critical = affected
        .iter()
        .filter(|meta| meta.get("band").and_then(Value::as_str) == Some("critical"))
        .count();
    if critical > 0 {
        let count = i64::try_from(critical).unwrap_or(i64::MAX);
        let message = translation::choice(
            &format!("{}::messages.alerts.registry_failed", crate::NAMESPACE),
            count,
            &[("count", &count.to_string())],
        );
        return Ok(CheckResult::failed(message)
            .with("band", "registry")
            .with("warning_days", settings.warning_days)
            .with("affected", Value::Array(affected)));
    }
    if worst.status.severity() >= 2 {
        let meta = worst.meta.clone();
        return Ok(CheckResult::warning(worst.message.clone())
            .with_meta(meta)
            .with("affected", Value::Array(affected)));
    }
    Ok(worst)
}

#[async_trait]
impl Check for CertificateExpiryCheck {
    fn key(&self) -> String {
        Self::KEY.to_owned()
    }

    fn tags(&self) -> Vec<String> {
        vec!["certificates".to_owned()]
    }

    fn schedule_defaults(&self) -> Option<ScheduleHealthCheck> {
        // Without the channels a monitor carries alerts' own default, and
        // `CERTIFICATES_ALERTS_CHANNELS` would be silently ignored.
        self.channels
            .as_ref()
            .map(|channels| ScheduleHealthCheck::new(Self::KEY).notify_via(channels.clone(), None))
    }

    async fn check(&self, context: &CheckContext) -> Result<CheckResult, CheckError> {
        let meta = context
            .row
            .as_ref()
            .and_then(alerts_for_rust_laravel::HealthCheck::meta_map);
        self.run(meta.as_ref()).await
    }
}

/// The alerts notifiable of `certificate`: the explicit one, else
/// `CERTIFICATES_ALERTS_NOTIFIABLE`, else the certificate's owner.
///
/// It reads no row, so the owner it returns may be trashed or deleted. The package's own alerting
/// (`certificates:check --alert`, the lifecycle listener, `monitor_expiry`) skips such an owner.
#[must_use]
pub fn resolve_notifiable(certificate: &Certificate, explicit: Option<ModelRef>) -> Option<ModelRef> {
    explicit
        .or_else(|| CertificatesConfig::current().alerts_notifiable())
        .or_else(|| certificate.owner())
}

/// [`resolve_notifiable`], minus a certificate owner that is gone. PHP reads the owner through
/// `$certificate->certifiable`, a `morphTo` under the owner's `SoftDeletes` scope, so a trashed or
/// deleted owner is no notifiable there. An owner type alerts doesn't know is passed on, and the
/// alerts run reports it.
pub(crate) async fn live_notifiable(
    certificate: &Certificate,
    explicit: Option<ModelRef>,
) -> Result<Option<ModelRef>, CertificatesError> {
    if let Some(chosen) = explicit.or_else(|| CertificatesConfig::current().alerts_notifiable()) {
        return Ok(Some(chosen));
    }
    let Some(owner) = certificate.owner() else {
        return Ok(None);
    };
    let owners = package_toolkit_for_rust_laravel::app::resolve::<Owners>().await?;
    if owners.types().contains(&owner.kind) && !owners.exists(&owner).await? {
        return Ok(None);
    }
    Ok(Some(owner))
}
