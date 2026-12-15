//! The in-memory stand-in for the API (the PHP twin's `CertificatesFake`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use alerts_for_rust_laravel::PendingMonitor;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::json;

use crate::contract::{CertificateTarget, CertificatesApi};
use crate::data::{CertificateStatusReport, IssueCertificate, RemoteCertificate, RenewalFailure, RenewalReport};
use crate::drivers::{ArrayProvider, CertificateProvider, Drivers};
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::handle::CertificateHandle;
use crate::models::{Certificate, days_after, normalize};
use crate::support::domain::ValidDomain;
use crate::support::name;

#[derive(Debug, Default)]
struct State {
    store: Vec<Certificate>,
    next_id: i64,
    requested: Vec<String>,
    issued: Vec<String>,
    failed: Vec<String>,
    renewed: Vec<String>,
    renewed_later: Vec<String>,
    renewed_due: Vec<Option<i64>>,
    failing_renewals: Vec<String>,
    renewal_failures: Vec<String>,
    revoked: Vec<(String, Option<String>)>,
    expired: Vec<String>,
    synced: Vec<Option<String>>,
    pruned: Vec<i64>,
    drivers: HashMap<String, Arc<dyn CertificateProvider>>,
}

impl std::fmt::Debug for dyn CertificateProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CertificateProvider")
    }
}

/// Swap it in for the API in tests: certificates live in memory, every driver is an
/// [`ArrayProvider`], and every call (through `certificates()`, a handle or
/// [`HasCertificates`](crate::HasCertificates)) is recorded for the `assert_*` methods. Invalid
/// domains, illegal transitions and unknown domains still fail as they do for real;
/// [`fail_renewal_of`](Self::fail_renewal_of) makes chosen renewals fail like a rejecting CA.
///
/// ```ignore
/// let fake = Arc::new(CertificatesFake::default());
/// app.swap_as(fake.clone() as Arc<dyn CertificatesApi>);
/// // … run the code under test …
/// fake.assert_issued("example.com");
/// ```
///
/// Cloning it shares the recorded state.
#[derive(Debug, Clone, Default)]
pub struct CertificatesFake {
    state: Arc<Mutex<State>>,
}

fn key(domain: &str) -> String {
    normalize(domain)
}

fn blank(id: i64, name: &str, domain: &str, driver: &str) -> Result<Certificate, CertificatesError> {
    serde_json::from_value(json!({
        "id": id,
        "name": name,
        "domain": domain,
        "driver": driver,
        "status": CertificateStatus::Pending.as_str(),
    }))
    .map_err(|error| CertificatesError::Driver(format!("the fake could not build a certificate: {error}")))
}

impl CertificatesFake {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Puts certificates in the in-memory registry without recording an issuance, so a test can
    /// renew, revoke or expire something it didn't issue through the fake.
    #[must_use]
    pub fn seed(self, certificates: impl IntoIterator<Item = Certificate>) -> Self {
        {
            let mut state = self.state();
            for certificate in certificates {
                state.next_id = state.next_id.max(certificate.id);
                let domain = key(&certificate.domain);
                state.store.retain(|stored| key(&stored.domain) != domain);
                state.store.push(certificate);
            }
        }
        self
    }

    /// Makes renewals of `domains` fail: the certificate moves to Failed and `renew` fails, so
    /// `renew_due` reports it under `failed` and carries on.
    #[must_use]
    pub fn fail_renewal_of<S: AsRef<str>>(self, domains: impl IntoIterator<Item = S>) -> Self {
        self.state()
            .failing_renewals
            .extend(domains.into_iter().map(|domain| key(domain.as_ref())));
        self
    }

    /// Records an intentionally failed issuance.
    pub fn record_failure(&self, domain: &str) {
        let mut state = self.state();
        state.requested.push(key(domain));
        state.failed.push(key(domain));
    }

    /// The certificates in the fake registry.
    #[must_use]
    pub fn certificates(&self) -> Vec<Certificate> {
        self.state().store.clone()
    }

    fn lookup(&self, domain: &str, driver: Option<&str>) -> Option<Certificate> {
        let domain = key(domain);
        self.state()
            .store
            .iter()
            .find(|stored| stored.domain == domain && driver.is_none_or(|driver| stored.driver == driver))
            .cloned()
    }

    fn resolve(&self, target: CertificateTarget) -> Result<Certificate, CertificatesError> {
        match target {
            CertificateTarget::Model(certificate) => Ok(*certificate),
            CertificateTarget::Domain(domain) => self
                .lookup(&domain, None)
                .ok_or_else(|| CertificatesError::not_found(domain)),
        }
    }

    fn transition(&self, target: CertificateTarget, to: CertificateStatus) -> Result<Certificate, CertificatesError> {
        let certificate = self.resolve(target)?;
        // As for real: a renewal may also take over one an interrupted process left stuck.
        let allowed = if to == CertificateStatus::Renewing {
            certificate.can_renew()
        } else {
            certificate.status.can_transition_to(to)
        };
        if !allowed {
            return Err(CertificatesError::illegal(certificate.status, to));
        }
        Ok(certificate)
    }

    fn store(&self, certificate: &Certificate) {
        let mut state = self.state();
        let domain = key(&certificate.domain);
        match state.store.iter_mut().find(|stored| key(&stored.domain) == domain) {
            Some(stored) => *stored = certificate.clone(),
            None => state.store.push(certificate.clone()),
        }
    }

    fn renew_now(&self, target: CertificateTarget) -> Result<Certificate, CertificatesError> {
        let mut certificate = self.transition(target, CertificateStatus::Renewing)?;
        let now = crate::now();
        if self.state().failing_renewals.contains(&key(&certificate.domain)) {
            let error = CertificatesError::FakeRenewalFailed {
                domain: certificate.domain.clone(),
            };
            certificate.status = CertificateStatus::Failed;
            certificate.last_error = Some(error.to_string());
            self.store(&certificate);
            self.state().renewal_failures.push(certificate.domain.clone());
            return Err(error);
        }
        certificate.status = CertificateStatus::Renewed;
        certificate.expires_at = Some(days_after(now, 90));
        certificate.last_renewed_at = Some(now);
        certificate.last_error = None;
        self.store(&certificate);
        self.state().renewed.push(certificate.domain.clone());
        Ok(certificate)
    }

    fn due(&self, days: Option<i64>, driver: Option<&str>) -> Vec<Certificate> {
        let days = days.unwrap_or_else(|| crate::CertificatesConfig::current().threshold_days());
        let until = days_after(crate::now(), days);
        let mut due: Vec<Certificate> = self
            .state()
            .store
            .iter()
            .filter(|certificate| {
                (certificate.status.is_active()
                    || certificate.status == CertificateStatus::Failed
                    || certificate.is_stale_renewal())
                    && certificate.expires_at.is_some_and(|at| at <= until)
                    && driver.is_none_or(|driver| certificate.driver == driver)
            })
            .cloned()
            .collect();
        due.sort_by_key(|certificate| certificate.expires_at);
        due
    }

    #[track_caller]
    fn assert_in(list: &[String], domain: &str, message: &str) {
        assert!(list.contains(&key(domain)), "{message} [{domain}]; recorded: {list:?}");
    }

    #[track_caller]
    fn assert_not_in(list: &[String], domain: &str, message: &str) {
        assert!(!list.contains(&key(domain)), "{message} [{domain}]");
    }

    /// Asserts `domain` was issued.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_issued(&self, domain: &str) {
        Self::assert_in(&self.state().issued, domain, "Expected a certificate to be issued for");
    }

    /// Asserts `domain` wasn't issued.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_not_issued(&self, domain: &str) {
        Self::assert_not_in(&self.state().issued, domain, "Unexpected certificate issued for");
    }

    /// Asserts `count` issuances.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_issued_count(&self, count: usize) {
        let issued = self.state().issued.len();
        assert_eq!(issued, count, "Expected {count} issued certificates, got {issued}.");
    }

    /// Asserts nothing was issued.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_issued(&self) {
        let issued = self.state().issued.clone();
        assert!(
            issued.is_empty(),
            "Expected no certificate issuance; issued: {issued:?}"
        );
    }

    /// Asserts `domain` was requested.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_requested(&self, domain: &str) {
        Self::assert_in(&self.state().requested, domain, "Expected a certificate request for");
    }

    /// Asserts `domain`'s issuance was recorded as failed.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_failed(&self, domain: &str) {
        Self::assert_in(&self.state().failed, domain, "Expected a failed issuance for");
    }

    /// Asserts `domain` was renewed.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_renewed(&self, domain: &str) {
        Self::assert_in(&self.state().renewed, domain, "Expected a certificate renewal for");
    }

    /// Asserts `domain` wasn't renewed.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_not_renewed(&self, domain: &str) {
        Self::assert_not_in(&self.state().renewed, domain, "Unexpected certificate renewal for");
    }

    /// Asserts nothing was renewed.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_renewed(&self) {
        let renewed = self.state().renewed.clone();
        assert!(
            renewed.is_empty(),
            "Expected no certificate renewal; renewed: {renewed:?}"
        );
    }

    /// Asserts a renewal of `domain` was queued.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_renewed_later(&self, domain: &str) {
        Self::assert_in(&self.state().renewed_later, domain, "Expected a queued renewal for");
    }

    /// Asserts no renewal was queued.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_renewed_later(&self) {
        let queued = self.state().renewed_later.clone();
        assert!(queued.is_empty(), "Expected no queued renewal; queued: {queued:?}");
    }

    /// Asserts a renewal sweep ran (with `threshold_days` when given).
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_renewed_due(&self, threshold_days: Option<i64>) {
        let runs = self.state().renewed_due.clone();
        match threshold_days {
            None => assert!(!runs.is_empty(), "Expected a renewal sweep."),
            Some(days) => assert!(
                runs.contains(&Some(days)),
                "Expected a renewal sweep with a {days}-day threshold; runs: {runs:?}"
            ),
        }
    }

    /// Asserts no renewal sweep ran.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_renewed_due(&self) {
        let runs = self.state().renewed_due.clone();
        assert!(runs.is_empty(), "Expected no renewal sweep; runs: {runs:?}");
    }

    /// Asserts a renewal of `domain` failed.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_renewal_failed(&self, domain: &str) {
        Self::assert_in(&self.state().renewal_failures, domain, "Expected a failed renewal for");
    }

    /// Asserts no renewal failed.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_no_renewal_failures(&self) {
        let failures = self.state().renewal_failures.clone();
        assert!(failures.is_empty(), "Expected no failed renewal; failed: {failures:?}");
    }

    /// Asserts `domain` was revoked (with `reason` when given).
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_revoked(&self, domain: &str, reason: Option<&str>) {
        let revoked = self.state().revoked.clone();
        let domain = key(domain);
        assert!(
            revoked
                .iter()
                .any(|(revoked, given)| *revoked == domain
                    && reason.is_none_or(|reason| given.as_deref() == Some(reason))),
            "Expected a revocation of [{domain}]; revoked: {revoked:?}"
        );
    }

    /// Asserts `domain` wasn't revoked.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_not_revoked(&self, domain: &str) {
        let domain = key(domain);
        assert!(
            !self.state().revoked.iter().any(|(revoked, _)| *revoked == domain),
            "Unexpected revocation of [{domain}]"
        );
    }

    /// Asserts nothing was revoked.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_revoked(&self) {
        let revoked = self.state().revoked.clone();
        assert!(revoked.is_empty(), "Expected no revocation; revoked: {revoked:?}");
    }

    /// Asserts `domain` was expired.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_expired(&self, domain: &str) {
        Self::assert_in(&self.state().expired, domain, "Expected an expiry of");
    }

    /// Asserts nothing was expired.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_expired(&self) {
        let expired = self.state().expired.clone();
        assert!(expired.is_empty(), "Expected no expiry; expired: {expired:?}");
    }

    /// Asserts a sync ran (of `driver` when given).
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_synced(&self, driver: Option<&str>) {
        let synced = self.state().synced.clone();
        match driver {
            None => assert!(!synced.is_empty(), "Expected a certificate sync."),
            Some(driver) => assert!(
                synced.iter().any(|given| given.as_deref() == Some(driver)),
                "Expected a sync of the [{driver}] driver; synced: {synced:?}"
            ),
        }
    }

    /// Asserts no sync ran.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_synced(&self) {
        let synced = self.state().synced.clone();
        assert!(synced.is_empty(), "Expected no certificate sync; synced: {synced:?}");
    }

    /// Asserts a prune ran (over `days` when given).
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_pruned(&self, days: Option<i64>) {
        let pruned = self.state().pruned.clone();
        match days {
            None => assert!(!pruned.is_empty(), "Expected a certificate prune."),
            Some(days) => assert!(
                pruned.contains(&days),
                "Expected a {days}-day prune; pruned: {pruned:?}"
            ),
        }
    }

    /// Asserts no prune ran.
    ///
    /// # Panics
    ///
    /// When it doesn't hold.
    #[track_caller]
    pub fn assert_nothing_pruned(&self) {
        let pruned = self.state().pruned.clone();
        assert!(pruned.is_empty(), "Expected no certificate prune; pruned: {pruned:?}");
    }
}

#[async_trait]
impl CertificatesApi for CertificatesFake {
    fn on(&self, _connection: Option<&str>) -> Arc<dyn CertificatesApi> {
        Arc::new(self.clone())
    }

    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        Ok(self
            .state()
            .store
            .iter()
            .map(|certificate| RemoteCertificate::new(certificate.name.clone(), certificate.domain.clone()))
            .collect())
    }

    async fn exists(&self, domain: &str, driver: Option<&str>) -> Result<bool, CertificatesError> {
        Ok(self.lookup(domain, driver).is_some())
    }

    async fn generate(&self, domain: &str) -> Result<bool, CertificatesError> {
        self.issue(IssueCertificate::new(domain)).await?;
        Ok(true)
    }

    async fn issue(&self, data: IssueCertificate) -> Result<Certificate, CertificatesError> {
        let mut domains: Vec<String> = Vec::new();
        for domain in data.all_domains() {
            let domain = key(&domain);
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        let rule = ValidDomain::new();
        if let Some(invalid) = domains.iter().find(|domain| !rule.passes(domain)) {
            return Err(CertificatesError::invalid_domain(invalid.clone()));
        }
        let Some(domain) = domains.first().cloned() else {
            return Err(CertificatesError::invalid_domain(""));
        };
        // As for real: an owner key the registry can't store is refused before anything is recorded.
        let owner = match &data.owner {
            Some(owner) => Some((
                owner.kind.clone(),
                crate::keys::parse(&owner.id).ok_or_else(|| CertificatesError::InvalidOwner {
                    owner: format!("{}:{}", owner.kind, owner.id),
                })?,
            )),
            None => None,
        };
        let name = name::for_domain(&domain);
        // As for real: no explicit driver means the configured default one.
        let driver = data
            .driver
            .clone()
            .unwrap_or_else(|| crate::CertificatesConfig::current().default_driver());
        // As for real: a name another domain already holds is refused, not taken over.
        if self
            .state()
            .store
            .iter()
            .any(|stored| stored.name == name && stored.driver == driver && stored.domain != domain)
        {
            return Err(CertificatesError::NameTaken { name, domain });
        }
        let now = crate::now();
        let id = {
            let mut state = self.state();
            state.requested.push(domain.clone());
            state.next_id += 1;
            state.next_id
        };
        let mut certificate = blank(id, &name, &domain, &driver)?;
        certificate.domains = (domains.len() > 1).then_some(laravel::db::Json(domains));
        certificate.meta = (!data.meta.is_empty()).then(|| serde_json::Value::Object(data.meta.clone()));
        certificate.status = CertificateStatus::Issued;
        certificate.issued_at = Some(now);
        certificate.expires_at = Some(days_after(now, data.valid_for_days.unwrap_or(90)));
        certificate.created_at = Some(now);
        certificate.updated_at = Some(now);
        if let Some((kind, id)) = owner {
            certificate.certifiable_type = Some(kind);
            certificate.certifiable_id = Some(id);
        }
        self.store(&certificate);
        self.state().issued.push(domain);
        Ok(certificate)
    }

    async fn issue_if_missing(&self, domain: &str, driver: Option<&str>) -> Result<Certificate, CertificatesError> {
        if let Some(existing) = self.covering(domain, driver).await?
            && existing.is_active()
        {
            return Ok(existing);
        }
        let mut data = IssueCertificate::new(domain);
        data.driver = driver.map(str::to_owned);
        self.issue(data).await
    }

    async fn find(&self, domain: &str, driver: Option<&str>) -> Result<Option<Certificate>, CertificatesError> {
        Ok(self.lookup(domain, driver))
    }

    async fn covering(&self, domain: &str, driver: Option<&str>) -> Result<Option<Certificate>, CertificatesError> {
        if let Some(own) = self.lookup(domain, driver) {
            return Ok(Some(own));
        }
        let domain = key(domain);
        Ok(self
            .state()
            .store
            .iter()
            .rev()
            .find(|certificate| {
                certificate
                    .domains
                    .as_ref()
                    .is_some_and(|domains| domains.contains(&domain))
                    && driver.is_none_or(|driver| certificate.driver == driver)
            })
            .cloned())
    }

    async fn status(&self, domain: &str, driver: Option<&str>) -> Result<Option<CertificateStatus>, CertificatesError> {
        Ok(self
            .covering(domain, driver)
            .await?
            .map(|certificate| certificate.status))
    }

    async fn status_report(
        &self,
        domain: &str,
        driver: Option<&str>,
        _fresh: bool,
    ) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        Ok(self
            .lookup(domain, driver)
            .map(|certificate| CertificateStatusReport::of(certificate.status).expiring(certificate.expires_at)))
    }

    async fn expiring(&self, days: Option<i64>, driver: Option<&str>) -> Result<Vec<Certificate>, CertificatesError> {
        Ok(self.due(days, driver))
    }

    async fn renew(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError> {
        self.renew_now(certificate)
    }

    async fn renew_later(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError> {
        let certificate = self.transition(certificate, CertificateStatus::Renewing)?;
        self.state().renewed_later.push(certificate.domain.clone());
        Ok(certificate)
    }

    async fn renew_due(&self, threshold_days: Option<i64>, queue: bool) -> Result<RenewalReport, CertificatesError> {
        self.state().renewed_due.push(threshold_days);
        let mut report = RenewalReport::default();
        for certificate in self.due(threshold_days, None) {
            if queue {
                report.queued.push(self.renew_later(certificate.into()).await?);
                continue;
            }
            match self.renew_now(CertificateTarget::from(&certificate)) {
                Ok(renewed) => report.renewed.push(renewed),
                Err(error) => report.failed.push(RenewalFailure { certificate, error }),
            }
        }
        Ok(report)
    }

    async fn revoke(
        &self,
        certificate: CertificateTarget,
        reason: Option<String>,
    ) -> Result<Certificate, CertificatesError> {
        let mut certificate = self.transition(certificate, CertificateStatus::Revoked)?;
        certificate.status = CertificateStatus::Revoked;
        certificate.last_error.clone_from(&reason);
        self.store(&certificate);
        self.state().revoked.push((certificate.domain.clone(), reason));
        Ok(certificate)
    }

    async fn expire(&self, certificate: CertificateTarget) -> Result<Certificate, CertificatesError> {
        let mut certificate = self.transition(certificate, CertificateStatus::Expired)?;
        certificate.status = CertificateStatus::Expired;
        self.store(&certificate);
        self.state().expired.push(certificate.domain.clone());
        Ok(certificate)
    }

    async fn sync(&self, driver: Option<&str>) -> Result<u64, CertificatesError> {
        self.state().synced.push(driver.map(str::to_owned));
        Ok(0)
    }

    async fn prune(&self, days: i64, _status: Option<CertificateStatus>) -> Result<u64, CertificatesError> {
        self.state().pruned.push(days);
        Ok(0)
    }

    async fn monitor_expiry(
        &self,
        certificate: &Certificate,
        notifiable: Option<ModelRef>,
    ) -> Result<PendingMonitor, CertificatesError> {
        crate::CertificatesManager::new(Drivers::default())
            .monitor_expiry(certificate, notifiable)
            .await
    }

    fn driver(&self, name: Option<&str>) -> Result<Arc<dyn CertificateProvider>, CertificatesError> {
        let name = name.map_or_else(|| crate::CertificatesConfig::current().default_driver(), str::to_owned);
        Ok(Arc::clone(
            self.state()
                .drivers
                .entry(name)
                .or_insert_with(|| Arc::new(ArrayProvider::default())),
        ))
    }

    fn handle(&self, domains: Vec<String>) -> CertificateHandle {
        CertificateHandle::new(Arc::new(self.clone()), domains)
    }

    fn extend(&self, name: &str, provider: Arc<dyn CertificateProvider>) {
        self.state().drivers.insert(name.to_owned(), provider);
    }
}
