//! The `certificates:*` console commands, with the PHP twin's names, arguments, options and
//! output.

use std::sync::Arc;

use alerts_for_rust_laravel::{Check, OwnerHealth};
use enums_for_rust_laravel::Helpers as _;
use laravel::console::{Console, command};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::translation;

use crate::CertificatesConfig;
use crate::actions::connection_of;
use crate::alerts::{CertificateExpiryCheck, live_notifiable};
use crate::contract::CertificatesApi;
use crate::data::IssueCertificate;
use crate::enums::CertificateStatus;
use crate::error::{CertificatesError, framework};
use crate::events::CertificateExpiring;
use crate::manager::scoped;
use crate::models::Certificate;

const DASH: &str = "—";

fn line(key: &str, replace: &[(&str, &str)]) -> String {
    translation::trans_with(&format!("{}::messages.commands.{key}", crate::NAMESPACE), replace)
}

fn choice(key: &str, count: u64, replace: &[(&str, &str)]) -> String {
    let count = i64::try_from(count).unwrap_or(i64::MAX);
    let text = count.to_string();
    let mut all = vec![("count", text.as_str())];
    all.extend_from_slice(replace);
    translation::choice(&format!("{}::messages.commands.{key}", crate::NAMESPACE), count, &all)
}

/// A string option as PHP reads it: blank is absent.
fn text(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

/// A numeric option as PHP's `is_numeric` + `(int)` read it.
fn number(value: Option<&str>) -> Option<i64> {
    let value = value?.trim_start();
    value.parse::<i64>().ok().or_else(|| {
        #[allow(clippy::cast_possible_truncation)] // PHP's (int) truncates a float too.
        value
            .parse::<f64>()
            .ok()
            .filter(|float| float.is_finite())
            .map(|float| float as i64)
    })
}

/// A time as Carbon's `toDateTimeString` writes it, in the application's time zone.
fn date_time(at: Timestamp) -> String {
    at.to_zoned_datetime(laravel::now().time_zone().clone())
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

async fn api(connection: Option<&str>) -> laravel::Result<Arc<dyn CertificatesApi>> {
    Ok(crate::certificates()
        .await?
        .on(connection.or(CertificatesConfig::current().connection().as_deref())))
}

/// Issue a certificate for a domain.
#[command("certificates:issue")]
pub async fn issue(
    /// The domain.
    domain: String,
    /// The driver (the default one when absent).
    #[arg(long)]
    driver: Option<String>,
    /// The registry's database connection.
    #[arg(long)]
    connection: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    console.info(line("issuing", &[("domain", &domain)]));
    let mut data = IssueCertificate::new(domain.as_str());
    data.driver = text(driver);
    let api = api(text(connection).as_deref()).await?;
    match api.issue(data).await {
        Ok(certificate) => {
            console.info(line(
                "issued",
                &[("domain", &domain), ("status", &certificate.status.label())],
            ));
            Ok(0)
        }
        Err(CertificatesError::Framework(error)) => Err(error),
        Err(error) => {
            console.error(line("failed", &[("domain", &domain), ("reason", &error.to_string())]));
            Ok(1)
        }
    }
}

/// List registry certificates.
#[command("certificates:list")]
pub async fn list(
    /// Only this driver's.
    #[arg(long)]
    driver: Option<String>,
    /// Only this status.
    #[arg(long)]
    status: Option<String>,
    /// Only those due within this many days.
    #[arg(long)]
    expiring: Option<String>,
    /// The registry's database connection.
    #[arg(long)]
    connection: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let connection = text(connection).or_else(|| CertificatesConfig::current().connection());
    let query = match number(expiring.as_deref()) {
        Some(days) => Certificate::expiring(Some(days)),
        None => Certificate::live(),
    };
    let query = match text(driver) {
        Some(driver) => query.filter(Certificate::driver.eq(driver)),
        None => query,
    };
    let query = match text(status) {
        // A status no row can hold matches nothing, as PHP's `where('status', …)` does.
        Some(status) => {
            let Some(status) = CertificateStatus::from_value(&status) else {
                console.info(line("none_found", &[]));
                return Ok(0);
            };
            query.filter(Certificate::status.eq(status))
        }
        None => query,
    };
    let certificates = scoped(connection.as_deref(), query.order_by(Certificate::domain).get()).await?;
    if certificates.is_empty() {
        console.info(line("none_found", &[]));
        return Ok(0);
    }
    let rows: Vec<[String; 4]> = certificates
        .iter()
        .map(|certificate| {
            [
                certificate.domain.clone(),
                certificate.driver.clone(),
                certificate.status.label(),
                certificate.expires_at.map_or_else(|| DASH.to_owned(), date_time),
            ]
        })
        .collect();
    console.table(["Domain", "Driver", "Status", "Expires at"], rows);
    Ok(0)
}

/// Renew one certificate, or every certificate due for renewal.
#[command("certificates:renew")]
pub async fn renew(
    /// One domain to renew (every due certificate when absent).
    domain: Option<String>,
    /// The due window in days (the configured threshold when absent).
    #[arg(long)]
    threshold: Option<String>,
    /// Queue the renewals instead of running them now.
    #[arg(long)]
    queue: bool,
    /// The registry's database connection.
    #[arg(long)]
    connection: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let api = api(text(connection).as_deref()).await?;
    if let Some(domain) = text(domain) {
        return renew_domain(&api, &domain, queue, console).await;
    }
    let report = api
        .renew_due(number(threshold.as_deref()), queue)
        .await
        .map_err(framework)?;
    if report.is_empty() {
        console.info(line("none_to_renew", &[]));
        return Ok(0);
    }
    for certificate in &report.renewed {
        console.info(line("renewed", &[("domain", &certificate.domain)]));
    }
    for certificate in &report.queued {
        console.info(line("queued", &[("domain", &certificate.domain)]));
    }
    for failure in &report.failed {
        console.error(line(
            "renew_failed",
            &[("domain", &failure.certificate.domain), ("reason", &failure.reason())],
        ));
    }
    Ok(u8::from(report.has_failures()))
}

async fn renew_domain(
    api: &Arc<dyn CertificatesApi>,
    domain: &str,
    queue: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(certificate) = api.find(domain, None).await.map_err(framework)? else {
        console.info(line("none_to_renew", &[]));
        return Ok(0);
    };
    let outcome = if queue {
        api.renew_later(certificate.into()).await.map(|_| {
            console.info(line("queued", &[("domain", domain)]));
        })
    } else {
        console.info(line("renewing", &[("domain", domain)]));
        api.renew(certificate.into()).await.map(|_| {
            console.info(line("renewed", &[("domain", domain)]));
        })
    };
    match outcome {
        Ok(()) => Ok(0),
        Err(CertificatesError::Framework(error)) => Err(error),
        Err(error) => {
            console.error(error.to_string());
            Ok(1)
        }
    }
}

/// Pull a driver's certificates into the registry.
#[command("certificates:sync")]
pub async fn sync(
    /// The driver (the default one when absent).
    #[arg(long)]
    driver: Option<String>,
    /// The registry's database connection.
    #[arg(long)]
    connection: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let driver = text(driver).unwrap_or_else(|| CertificatesConfig::current().default_driver());
    let count = api(text(connection).as_deref())
        .await?
        .sync(Some(&driver))
        .await
        .map_err(framework)?;
    console.info(choice("synced", count, &[("driver", &driver)]));
    Ok(0)
}

/// Soft-delete registry rows untouched for a number of days.
#[command("certificates:prune")]
pub async fn prune(
    /// Untouched for at least this many days (default 30).
    #[arg(long)]
    days: Option<String>,
    /// Only this status (expired, failed and revoked when absent).
    #[arg(long)]
    status: Option<String>,
    /// The registry's database connection.
    #[arg(long)]
    connection: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let days = number(days.as_deref()).unwrap_or(30);
    let count = match text(status) {
        None => api(text(connection).as_deref())
            .await?
            .prune(days, None)
            .await
            .map_err(framework)?,
        Some(status) => match CertificateStatus::from_value(&status) {
            Some(status) => api(text(connection).as_deref())
                .await?
                .prune(days, Some(status))
                .await
                .map_err(framework)?,
            // A status no row can hold prunes nothing, as PHP's `where('status', …)` does.
            None => 0,
        },
    };
    console.info(choice("pruned", count, &[]));
    Ok(0)
}

/// Scan for expiring certificates and optionally raise health alerts (never renews).
#[command("certificates:check")]
pub async fn check(
    /// The due window in days (the configured threshold when absent).
    #[arg(long)]
    threshold: Option<String>,
    /// Raise a health alert for each one (always on with `CERTIFICATES_ALERTS`).
    #[arg(long)]
    alert: bool,
    /// Only this driver's.
    #[arg(long)]
    driver: Option<String>,
    /// The registry's database connection.
    #[arg(long)]
    connection: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let certificates = api(text(connection).as_deref())
        .await?
        .expiring(number(threshold.as_deref()), text(driver).as_deref())
        .await
        .map_err(framework)?;
    if certificates.is_empty() {
        console.info(line("none_expiring", &[]));
        return Ok(0);
    }
    let alerting = alert || CertificatesConfig::current().alerts.0;
    let mut rows: Vec<[String; 4]> = Vec::new();
    for certificate in &certificates {
        let days = certificate.days_until_expiry().unwrap_or(0);
        CertificateExpiring {
            certificate: certificate.clone(),
            days_until_expiry: days,
        }
        .dispatch()
        .await?;
        rows.push([
            certificate.domain.clone(),
            certificate.driver.clone(),
            days.to_string(),
            certificate.expires_at.map_or_else(|| DASH.to_owned(), date_time),
        ]);
        if alerting {
            raise_alert(certificate, console).await?;
        }
    }
    console.table(["Domain", "Driver", "Days left", "Expires at"], rows);
    Ok(0)
}

async fn raise_alert(certificate: &Certificate, console: &mut Console) -> laravel::Result<()> {
    let Some(notifiable) = live_notifiable(certificate, None).await.map_err(framework)? else {
        console.warn(line("no_alert_notifiable", &[("domain", &certificate.domain)]));
        return Ok(());
    };
    let check = CertificateExpiryCheck::new()
        .certificate(certificate.id)
        .on(connection_of(certificate));
    OwnerHealth::new(notifiable)
        .run(Arc::new(check) as Arc<dyn Check>)
        .await?;
    console.info(line("alerted", &[("domain", &certificate.domain)]));
    Ok(())
}
