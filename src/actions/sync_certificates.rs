use laravel::model::update;

use crate::data::CertificateStatusReport;
use crate::drivers::Drivers;
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::events::{CertificateFailed, CertificateIssued, CertificateRenewed};
use crate::models::Certificate;

/// Pulls a driver's live certificates into the registry, one row per (driver, name).
///
/// Drivers that report status also refresh status, expiry, issuer, serial and fingerprint (a
/// Pending report never demotes a Requested or Renewing row); for the rest a new (or revived
/// pruned) row starts as Issued and an existing row keeps its status. A Revoked row stays
/// Revoked whatever the driver reports, and a pruned Revoked row stays pruned.
///
/// Sync also settles what was in flight, as issue and renew would have: Requested → Issued sets
/// `issued_at` and fires `CertificateIssued`; Renewing → Issued with a new certificate is
/// recorded as Renewed with `CertificateRenewed`; an existing row moving to Failed fires
/// `CertificateFailed`. A row sync discovers or revives fires nothing.
#[derive(Debug, Clone)]
pub struct SyncCertificates {
    drivers: Drivers,
}

/// The event a sync settles a row with.
enum Settled {
    Issued,
    Renewed,
    Failed(String),
}

impl SyncCertificates {
    /// The action over `drivers`.
    #[must_use]
    pub fn new(drivers: Drivers) -> Self {
        Self { drivers }
    }

    /// Syncs `driver` (the default one when `None`); returns how many remote certificates were
    /// written to the registry.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::UnknownProvider`], or the driver's or the registry's failure.
    pub async fn execute(&self, driver: Option<&str>) -> Result<u64, CertificatesError> {
        let driver = driver.map_or_else(|| self.drivers.default_driver(), str::to_owned);
        let provider = self.drivers.get(&driver)?;
        let mut count = 0;
        for remote in provider.get().await? {
            // unique(driver, name) also covers pruned rows: a certificate the driver still
            // reports revives its pruned row instead of colliding with it.
            let existing = Certificate::query()
                .filter(Certificate::driver.eq(driver.clone()) & Certificate::name.eq(remote.name.clone()))
                .first()
                .await?;
            let revived = existing.as_ref().is_some_and(|row| row.deleted_at.is_some());
            // A pruned revocation is still a revocation: the backend keeps the material, so
            // listing it never brings the row back; only a fresh issue does.
            if revived
                && existing
                    .as_ref()
                    .is_some_and(|row| row.status == CertificateStatus::Revoked)
            {
                continue;
            }
            let report = provider.status(&remote.name, &remote.domain).await?;
            let domain = remote.domain.to_lowercase();
            let (certificate, settled) = match existing {
                None => (create(&driver, &remote.name, domain, report.as_ref()).await?, None),
                Some(row) => write(row, revived, domain, report.as_ref(), &driver).await?,
            };
            count += 1;
            match settled {
                Some(Settled::Issued) => CertificateIssued { certificate }.dispatch().await?,
                Some(Settled::Renewed) => CertificateRenewed { certificate }.dispatch().await?,
                Some(Settled::Failed(reason)) => CertificateFailed { certificate, reason }.dispatch().await?,
                None => {}
            }
        }
        Ok(count)
    }
}

async fn create(
    driver: &str,
    name: &str,
    domain: String,
    report: Option<&CertificateStatusReport>,
) -> Result<Certificate, CertificatesError> {
    let builder = Certificate::create()
        .name(name.to_owned())
        .domain(domain)
        .driver(driver.to_owned());
    Ok(match report {
        Some(report) => {
            builder
                .status(report.status)
                .expires_at(report.expires_at)
                .issuer(report.issuer.clone())
                .serial(report.serial.clone())
                .fingerprint(report.fingerprint.clone())
                .await?
        }
        None => builder.status(CertificateStatus::Issued).await?,
    })
}

async fn write(
    mut row: Certificate,
    revived: bool,
    domain: String,
    report: Option<&CertificateStatusReport>,
    driver: &str,
) -> Result<(Certificate, Option<Settled>), CertificatesError> {
    let previous = (!revived).then(|| row.clone());
    let Some(report) = report else {
        let status = if revived { CertificateStatus::Issued } else { row.status };
        update!(row {
            deleted_at: None::<laravel::time::Timestamp>,
            domain: domain,
            status: status,
        })
        .await?;
        return Ok((row, None));
    };
    let status = status_for(&row, report.status, revived);
    let issuer = report.issuer.clone().or_else(|| row.issuer.clone());
    let serial = report.serial.clone().or_else(|| row.serial.clone());
    let fingerprint = report.fingerprint.clone().or_else(|| row.fingerprint.clone());
    let mut next = row.clone();
    next.status = status;
    next.domain.clone_from(&domain);
    next.expires_at = report.expires_at;
    let settled = previous.and_then(|previous| settle(&next, &previous, report, driver));
    let now = crate::now();
    let (status, issued_at, last_renewed_at, last_error) = match &settled {
        Some(Settled::Issued) => (status, Some(now), row.last_renewed_at, None),
        Some(Settled::Renewed) => (CertificateStatus::Renewed, row.issued_at, Some(now), None),
        Some(Settled::Failed(reason)) => (status, row.issued_at, row.last_renewed_at, Some(reason.clone())),
        None => (status, row.issued_at, row.last_renewed_at, row.last_error.clone()),
    };
    update!(row {
        deleted_at: None::<laravel::time::Timestamp>,
        domain: domain,
        status: status,
        expires_at: report.expires_at,
        issuer: issuer,
        serial: serial,
        fingerprint: fingerprint,
        issued_at: issued_at,
        last_renewed_at: last_renewed_at,
        last_error: last_error,
    })
    .await?;
    Ok((row, settled))
}

/// The lifecycle step this sync observed on an existing row: the event issue or renew would
/// have fired had the outcome been known then.
fn settle(
    next: &Certificate,
    previous: &Certificate,
    report: &CertificateStatusReport,
    driver: &str,
) -> Option<Settled> {
    if next.status == previous.status {
        return None;
    }
    if previous.status == CertificateStatus::Requested && next.status == CertificateStatus::Issued {
        return Some(Settled::Issued);
    }
    if previous.status == CertificateStatus::Renewing
        && next.status == CertificateStatus::Issued
        && replaced(previous, report)
    {
        return Some(Settled::Renewed);
    }
    if next.status == CertificateStatus::Failed {
        return Some(Settled::Failed(
            CertificatesError::provider_reported(driver, &next.domain, CertificateStatus::Failed).to_string(),
        ));
    }
    None
}

/// Whether the driver now holds a different certificate than the row recorded: a new
/// fingerprint, or without one a later expiry.
fn replaced(previous: &Certificate, report: &CertificateStatusReport) -> bool {
    if let Some(fingerprint) = &report.fingerprint {
        return previous.fingerprint.as_ref() != Some(fingerprint);
    }
    report
        .expires_at
        .is_some_and(|reported| previous.expires_at.is_none_or(|before| reported > before))
}

/// A driver reporting Pending is still issuing; a row already Requested or Renewing says the
/// same thing more precisely, so it keeps its status until there is an outcome. Revoked is
/// terminal and registry-only: what the driver reports never overrides it.
fn status_for(row: &Certificate, reported: CertificateStatus, revived: bool) -> CertificateStatus {
    if !revived && row.status == CertificateStatus::Revoked {
        return CertificateStatus::Revoked;
    }
    let in_flight = matches!(row.status, CertificateStatus::Requested | CertificateStatus::Renewing);
    if reported == CertificateStatus::Pending && in_flight {
        row.status
    } else {
        reported
    }
}
