//! The `certificates` registry row (the PHP twin's `Certificate` model).

use laravel::db::{Builder, Json};
use laravel::model::{Faker, IntoCreate, factory, model};
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::Deserialize;
use serde_json::Value;

use crate::CertificatesConfig;
use crate::enums::CertificateStatus;
use crate::keys::{self, OwnerId};

/// One certificate the application tracks: its domain(s), driver, status and expiry.
///
/// Pruning trashes a row: `deleted_at` is set and the row stays (a re-issue or a sync revives
/// it). Every read of the package skips trashed rows; [`Certificate::query()`] does not, so use
/// [`Certificate::live()`].
#[model(table = "certificates", morph = "certificate")]
#[derive(Deserialize)]
pub struct Certificate {
    /// The key.
    pub id: i64,
    /// The certificate name (the secret / store key).
    pub name: String,
    /// The primary domain, lowercase.
    pub domain: String,
    /// The driver it was issued through.
    #[default]
    pub driver: String,
    /// Where it is in its life.
    #[default]
    pub status: CertificateStatus,
    /// Who issued it.
    pub issuer: Option<String>,
    /// Its serial number.
    pub serial: Option<String>,
    /// Its SHA-256 fingerprint (uppercase hex).
    pub fingerprint: Option<String>,
    /// The owner's morph name.
    pub certifiable_type: Option<String>,
    /// The owner's key: an integer, or a UUID / ULID with the `uuid-keys` / `ulid-keys` feature.
    pub certifiable_id: Option<OwnerId>,
    /// When it was issued.
    pub issued_at: Option<Timestamp>,
    /// When it expires.
    pub expires_at: Option<Timestamp>,
    /// When it was last renewed.
    pub last_renewed_at: Option<Timestamp>,
    /// Why the last issuance or renewal failed.
    pub last_error: Option<String>,
    /// Free-form meta.
    pub meta: Option<Value>,
    /// When it was created.
    pub created_at: Option<Timestamp>,
    /// When it was last changed.
    pub updated_at: Option<Timestamp>,
    /// When it was pruned.
    pub deleted_at: Option<Timestamp>,
    /// Every domain of a SAN certificate (`None` for one domain).
    pub domains: Option<Json<Vec<String>>>,
}

/// The earliest instant every supported database stores (MySQL's `DATETIME` starts at year
/// 1000; jiff's own minimum, year -9999, is out of PostgreSQL's range too).
const EARLIEST: i64 = -30_610_224_000;

/// `days` days after `at` (24-hour days, as Carbon's `addDays` in UTC), clamped to what the
/// database stores (year 1000 to jiff's last instant in 9999): any `i64` (an operator's
/// `--threshold=1e300`, a monitor's meta) is an answer, never a panic or a database error.
pub(crate) fn days_after(at: Timestamp, days: i64) -> Timestamp {
    let earliest = Timestamp::from_second(EARLIEST).unwrap_or(Timestamp::MIN);
    let clamped = if days < 0 { earliest } else { Timestamp::MAX };
    days.checked_mul(86_400)
        .and_then(|seconds| at.checked_add(SignedDuration::from_secs(seconds)).ok())
        .unwrap_or(clamped)
        .max(earliest)
}

/// `days` days before `at`, clamped like [`days_after`] (`i64::MIN` days included).
pub(crate) fn days_before(at: Timestamp, days: i64) -> Timestamp {
    days.checked_neg().map_or(Timestamp::MAX, |back| days_after(at, back))
}

/// `seconds` seconds before `at`.
pub(crate) fn seconds_before(at: Timestamp, seconds: i64) -> Timestamp {
    at.checked_sub(SignedDuration::from_secs(seconds))
        .unwrap_or(Timestamp::MIN)
}

impl Certificate {
    /// Live (not pruned) rows.
    pub fn live() -> Builder<Self> {
        Self::query().filter(Self::deleted_at.is_null())
    }

    /// Live rows of `domain` (lowercased and trimmed), newest first.
    pub fn for_domain(domain: &str) -> Builder<Self> {
        Self::live().filter(Self::domain.eq(normalize(domain)))
    }

    /// Live rows of `driver`.
    pub fn for_driver(driver: &str) -> Builder<Self> {
        Self::live().filter(Self::driver.eq(driver))
    }

    /// Live rows whose primary domain is `domain` or whose SAN list holds it.
    pub fn covering_domain(domain: &str) -> Builder<Self> {
        let domain = normalize(domain);
        Self::live().filter(Self::domain.eq(domain.clone()) | Self::domains.json_contains(domain))
    }

    /// Live, issued or renewed rows that have not run out.
    pub fn active() -> Builder<Self> {
        Self::live()
            .filter(Self::status.is_in([CertificateStatus::Issued, CertificateStatus::Renewed]))
            .filter(Self::expires_at.is_null() | Self::expires_at.gt(crate::now()))
    }

    /// Live rows marked expired or past their expiry.
    pub fn expired() -> Builder<Self> {
        Self::live().filter(Self::status.eq(CertificateStatus::Expired) | Self::expires_at.le(crate::now()))
    }

    /// Live rows due for renewal within `days` (the configured threshold when `None`): issued,
    /// renewed or failed ones, and renewals stuck past the lock, expiring by then. No lower
    /// bound: one that already ran out while its renewal kept failing needs the next attempt most.
    pub fn expiring(days: Option<i64>) -> Builder<Self> {
        let config = CertificatesConfig::current();
        let days = days.unwrap_or_else(|| config.threshold_days());
        let now = crate::now();
        Self::live()
            .filter(
                Self::status.is_in([
                    CertificateStatus::Issued,
                    CertificateStatus::Renewed,
                    CertificateStatus::Failed,
                ]) | (Self::status.eq(CertificateStatus::Renewing)
                    & Self::updated_at.le(seconds_before(now, config.lock_seconds()))),
            )
            .filter(Self::expires_at.is_not_null())
            .filter(Self::expires_at.le(days_after(now, days)))
    }

    /// The owner, when one is set.
    pub fn owner(&self) -> Option<ModelRef> {
        match (&self.certifiable_type, &self.certifiable_id) {
            (Some(kind), Some(id)) => Some(ModelRef::new(kind.clone(), keys::to_ref(id))),
            _ => None,
        }
    }

    /// Every domain it covers: the SAN list, or the primary domain alone.
    pub fn all_domains(&self) -> Vec<String> {
        match &self.domains {
            Some(domains) if !domains.is_empty() => domains.0.clone(),
            _ => vec![self.domain.clone()],
        }
    }

    /// Whether it is issued or renewed and has not run out.
    pub fn is_active(&self) -> bool {
        self.status.is_active() && !self.is_expired()
    }

    /// Whether it is marked expired or its expiry is past.
    pub fn is_expired(&self) -> bool {
        self.status == CertificateStatus::Expired || self.expires_at.is_some_and(|at| at < crate::now())
    }

    /// Whether it expires within `days`.
    pub fn expires_within(&self, days: i64) -> bool {
        self.expires_at.is_some_and(|at| at <= days_after(crate::now(), days))
    }

    /// Whether a renewal may start: the machine allows it, or a renewal is stuck past the lock.
    pub fn can_renew(&self) -> bool {
        self.status.can_transition_to(CertificateStatus::Renewing) || self.is_stale_renewal()
    }

    /// Whether it has been renewing for longer than the provisioning lock lasts.
    pub fn is_stale_renewal(&self) -> bool {
        self.status == CertificateStatus::Renewing
            && self
                .updated_at
                .is_some_and(|at| at <= seconds_before(crate::now(), CertificatesConfig::current().lock_seconds()))
    }

    /// Whole calendar days from today to the expiry day (negative once past), or `None` without
    /// an expiry.
    pub fn days_until_expiry(&self) -> Option<i64> {
        let expires_at = self.expires_at?;
        let now = laravel::now();
        let expires = expires_at.to_zoned_datetime(now.time_zone().clone());
        let span = now.date().until(expires.date()).ok()?;
        Some(i64::from(span.get_days()))
    }

    /// The meta value at `key`.
    pub fn meta_value(&self, key: &str) -> Option<&Value> {
        self.meta.as_ref()?.as_object()?.get(key)
    }
}

/// A domain as the registry stores it.
pub(crate) fn normalize(domain: &str) -> String {
    domain.trim().to_lowercase()
}

/// The factory of [`Certificate`] rows: a pending `kubernetes` certificate for a random domain,
/// as in the PHP twin, with the same states.
#[factory(Certificate)]
pub struct CertificateFactory;

impl CertificateFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Certificate> {
        let domain = format!("{}.example.com", fake.unique().slug());
        Certificate::create()
            .name(format!("generated-tls-{}", domain.replace('.', "-")))
            .domain(domain)
            .driver("kubernetes")
            .status(CertificateStatus::Pending)
    }

    /// Issued now, expiring in 90 days.
    #[must_use]
    pub fn issued(self) -> Self {
        self.state(|row, _| {
            let now = crate::now();
            row.status(CertificateStatus::Issued)
                .issued_at(Some(now))
                .expires_at(Some(days_after(now, 90)))
        })
    }

    /// Issued 80 days ago, expiring in `days`.
    #[must_use]
    pub fn expiring(self, days: i64) -> Self {
        self.state(move |row, _| {
            let now = crate::now();
            row.status(CertificateStatus::Issued)
                .issued_at(Some(days_after(now, -80)))
                .expires_at(Some(days_after(now, days)))
        })
    }

    /// Expired five days ago.
    #[must_use]
    pub fn expired(self) -> Self {
        self.state(|row, _| {
            let now = crate::now();
            row.status(CertificateStatus::Expired)
                .issued_at(Some(days_after(now, -120)))
                .expires_at(Some(days_after(now, -5)))
        })
    }

    /// Failed provisioning.
    #[must_use]
    pub fn failed(self) -> Self {
        self.state(|row, _| {
            row.status(CertificateStatus::Failed)
                .last_error(Some("provisioning failed".to_owned()))
        })
    }

    /// For `domain`, with its default-prefix name.
    #[must_use]
    pub fn for_domain(self, domain: &str) -> Self {
        let domain = domain.to_owned();
        self.state(move |row, _| {
            row.name(format!("generated-tls-{}", domain.replace('.', "-")))
                .domain(domain.clone())
        })
    }

    /// Through `driver`.
    #[must_use]
    pub fn driver(self, driver: &str) -> Self {
        let driver = driver.to_owned();
        self.state(move |row, _| row.driver(driver.clone()))
    }
}
