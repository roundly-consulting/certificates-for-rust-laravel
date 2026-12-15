//! Issuing, renewing, revoking, expiring, pruning and syncing through the API, on the array
//! driver and a scripted one.

mod common;

use std::sync::{Arc, Mutex};

use certificates_for_rust_laravel::data::{CertificateStatusReport, IssueCertificate, RemoteCertificate};
use certificates_for_rust_laravel::drivers::CertificateProvider;
use certificates_for_rust_laravel::events::{
    CertificateExpired, CertificateFailed, CertificateIssued, CertificateRenewed, CertificateRequested,
    CertificateRevoked,
};
use certificates_for_rust_laravel::{
    Certificate, CertificateStatus, CertificatesApi, CertificatesError, CertificatesServiceProvider, HasCertificates,
    certificates,
};
use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::{Map, json};

/// A driver whose next status report a test chooses; it fails on demand.
#[derive(Debug, Default)]
struct Scripted {
    report: Mutex<Option<CertificateStatusReport>>,
    failure: Mutex<Option<String>>,
    held: Mutex<Vec<RemoteCertificate>>,
}

impl Scripted {
    fn reports(&self, report: Option<CertificateStatusReport>) {
        if let Ok(mut slot) = self.report.lock() {
            *slot = report;
        }
    }

    fn fails(&self, reason: Option<&str>) {
        if let Ok(mut slot) = self.failure.lock() {
            *slot = reason.map(str::to_owned);
        }
    }

    fn holds(&self, remote: Vec<RemoteCertificate>) {
        if let Ok(mut slot) = self.held.lock() {
            *slot = remote;
        }
    }
}

#[async_trait]
impl CertificateProvider for Scripted {
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        Ok(self.held.lock().map_or_else(|_| Vec::new(), |held| held.clone()))
    }

    async fn exists(&self, name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        Ok(self
            .held
            .lock()
            .is_ok_and(|held| held.iter().any(|remote| remote.name == name)))
    }

    async fn generate(&self, _name: &str, _domain: &str) -> Result<(), CertificatesError> {
        match self.failure.lock().ok().and_then(|failure| failure.clone()) {
            Some(reason) => Err(CertificatesError::Driver(reason)),
            None => Ok(()),
        }
    }

    async fn status(&self, _name: &str, _domain: &str) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        Ok(self.report.lock().ok().and_then(|report| report.clone()))
    }
}

fn scripted() -> (Arc<Scripted>, Application) {
    let driver = Arc::new(Scripted::default());
    let app = common::configure_with(
        CertificatesServiceProvider::new().driver("scripted", Arc::clone(&driver) as Arc<dyn CertificateProvider>),
    )
    .create();
    (driver, app)
}

fn later(app: &Application, days: i64) {
    let at = laravel::now()
        .timestamp()
        .checked_add(SignedDuration::from_hours(days * 24))
        .unwrap_or(Timestamp::MAX);
    app.travel_to(at);
}

#[laravel::test(app = common::create)]
async fn issuing_records_an_issued_row_and_fires_the_events(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let certificate = certificates()
        .await?
        .issue(IssueCertificate::new("  Example.COM "))
        .await?;
    assert_eq!(certificate.domain, "example.com");
    assert_eq!(certificate.name, "generated-tls-example-com");
    assert_eq!(certificate.driver, "array");
    assert_eq!(certificate.status, CertificateStatus::Issued);
    assert!(certificate.is_active());
    assert_eq!(certificate.days_until_expiry(), Some(90));
    events.assert_dispatched::<CertificateRequested>();
    events.assert_dispatched_where::<CertificateIssued>(|event| event.certificate.domain == "example.com");
    assert!(certificates().await?.exists("example.com", None).await?);
    assert_eq!(
        certificates().await?.status("example.com", None).await?,
        Some(CertificateStatus::Issued)
    );
    let found = certificates().await?.find("example.com", Some("array")).await?;
    assert_eq!(found.map(|row| row.id), Some(certificate.id));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_san_certificate_records_every_domain(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let data = IssueCertificate::for_domains(["a.example.com", "B.example.com", "a.example.com"])
        .valid_for_days(30)
        .meta(Map::from_iter([("team".to_owned(), json!("ops"))]));
    let certificate = certificates().await?.issue(data).await?;
    assert_eq!(certificate.all_domains(), ["a.example.com", "b.example.com"]);
    assert_eq!(certificate.meta_value("team"), Some(&json!("ops")));
    let covering = certificates().await?.covering("b.example.com", None).await?;
    assert_eq!(covering.map(|row| row.id), Some(certificate.id));
    assert_eq!(
        certificates().await?.status("b.example.com", None).await?,
        Some(CertificateStatus::Issued)
    );
    assert!(certificates().await?.find("b.example.com", None).await?.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn invalid_input_is_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    assert!(matches!(
        api.issue(IssueCertificate::new("not a domain")).await,
        Err(CertificatesError::InvalidDomain { .. })
    ));
    assert!(matches!(
        api.issue(IssueCertificate::new("")).await,
        Err(CertificatesError::InvalidDomain { .. })
    ));
    assert!(matches!(
        api.issue(IssueCertificate::new("example.com").using("nope")).await,
        Err(CertificatesError::UnknownProvider { .. })
    ));
    for odd in ["abc", "05", "+5", " 5"] {
        let owner = ModelRef::new("team", odd);
        assert!(
            matches!(
                api.issue(IssueCertificate::new("example.com").owner(owner)).await,
                Err(CertificatesError::InvalidOwner { .. })
            ),
            "{odd}"
        );
    }
    let error = api.issue(IssueCertificate::new("bad domain")).await.err();
    assert_eq!(
        error.map(|error| error.to_string()),
        Some("The domain \"bad domain\" is not a valid hostname.".to_owned())
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn two_domains_folding_into_one_name_collide(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    api.issue(IssueCertificate::new("*.example.com")).await?;
    assert!(matches!(
        api.issue(IssueCertificate::new("wildcard.example.com")).await,
        Err(CertificatesError::NameTaken { .. })
    ));
    Ok(())
}

#[laravel::test]
async fn a_failing_driver_marks_the_row_failed() -> laravel::Result<()> {
    let (driver, app) = scripted();
    app.scope(async || {
        let events = event::fake();
        driver.fails(Some("backend down"));
        let api = certificates().await?;
        let error = api.issue(IssueCertificate::new("example.com").using("scripted")).await;
        assert!(matches!(error, Err(CertificatesError::Driver(_))));
        let row = api.find("example.com", None).await?.unwrap_or_else(|| panic!("no row"));
        assert_eq!(row.status, CertificateStatus::Failed);
        assert_eq!(row.last_error.as_deref(), Some("backend down"));
        events.assert_dispatched_where::<CertificateFailed>(|event| event.reason == "backend down");

        // A failed certificate is re-issued in place.
        driver.fails(None);
        let row = api
            .issue(IssueCertificate::new("example.com").using("scripted"))
            .await?;
        assert_eq!(row.status, CertificateStatus::Issued);
        assert_eq!(Certificate::query().count().await?, 1);
        laravel::Result::Ok(())
    })
    .await
}

#[laravel::test]
async fn the_reported_status_decides_the_outcome() -> laravel::Result<()> {
    let (driver, app) = scripted();
    app.scope(async || {
        let api = certificates().await?;
        // Still issuing: the row waits in Requested.
        driver.reports(Some(CertificateStatusReport::of(CertificateStatus::Pending)));
        let row = api
            .issue(IssueCertificate::new("a.example.com").using("scripted"))
            .await?;
        assert_eq!(row.status, CertificateStatus::Requested);
        // A failed report fails the issuance.
        driver.reports(Some(CertificateStatusReport::of(CertificateStatus::Failed)));
        let error = api
            .issue(IssueCertificate::new("b.example.com").using("scripted"))
            .await;
        assert!(matches!(error, Err(CertificatesError::ProviderReported { .. })));
        // An issued report is recorded.
        let at: Timestamp = "2030-01-01T00:00:00Z".parse()?;
        let mut report = CertificateStatusReport::of(CertificateStatus::Issued).expiring(Some(at));
        report.issuer = Some("R3".to_owned());
        report.serial = Some("01".to_owned());
        report.fingerprint = Some("AA".to_owned());
        driver.reports(Some(report));
        let row = api
            .issue(IssueCertificate::new("c.example.com").using("scripted"))
            .await?;
        assert_eq!(row.expires_at, Some(at));
        assert_eq!(row.issuer.as_deref(), Some("R3"));
        assert_eq!(row.fingerprint.as_deref(), Some("AA"));
        // The same fingerprint again is no renewal.
        let error = api.renew(row.into()).await;
        assert!(matches!(error, Err(CertificatesError::NotRenewed { .. })));
        laravel::Result::Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn renewing_moves_the_expiry_and_fires_renewed(app: Application) -> laravel::Result<()> {
    let events = event::fake();
    let api = certificates().await?;
    let issued = api.issue(IssueCertificate::new("example.com")).await?;
    later(&app, 10);
    let renewed = api.renew("example.com".into()).await?;
    assert_eq!(renewed.status, CertificateStatus::Renewed);
    assert!(renewed.expires_at > issued.expires_at);
    assert!(renewed.last_renewed_at.is_some());
    events.assert_dispatched::<CertificateRenewed>();
    // Unchanged expiry without a fingerprint is no renewal.
    let error = api.renew(renewed.into()).await;
    assert!(matches!(error, Err(CertificatesError::NotRenewed { .. })));
    let failed = api.find("example.com", None).await?.unwrap_or_else(|| panic!("no row"));
    assert_eq!(failed.status, CertificateStatus::Failed);
    // A failed certificate renews again.
    later(&app, 1);
    let again = api.renew(failed.into()).await?;
    assert_eq!(again.status, CertificateStatus::Renewed);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn renewing_checks_the_status_and_the_claim(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let pending = Certificate::factory().driver("array").create().await?;
    assert!(matches!(
        api.renew(pending.into()).await,
        Err(CertificatesError::IllegalTransition { .. })
    ));
    assert!(matches!(
        api.renew("missing.example.com".into()).await,
        Err(CertificatesError::NotFound { .. })
    ));
    // Another process moved the row since it was read: the claim matches nothing.
    let stale = Certificate::factory().issued().driver("array").create().await?;
    update!(Certificate::query().filter(Certificate::id.eq(stale.id)) { status: CertificateStatus::Renewing }).await?;
    assert!(matches!(
        api.renew(stale.into()).await,
        Err(CertificatesError::ProvisioningInProgress { .. })
    ));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_sweep_renews_whatever_is_due(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let due = Certificate::factory()
        .expiring(5)
        .for_domain("due.example.com")
        .driver("array")
        .create()
        .await?;
    Certificate::factory()
        .issued()
        .for_domain("fresh.example.com")
        .driver("array")
        .create()
        .await?;
    Certificate::factory()
        .expiring(3)
        .for_domain("broken.example.com")
        .driver("gone")
        .create()
        .await?;
    let report = api.renew_due(None, false).await?;
    assert_eq!(report.renewed_domains(), ["due.example.com"]);
    assert_eq!(report.failed_domains(), ["broken.example.com"]);
    assert!(report.has_failures());
    assert_eq!(report.count(), 2);
    let row = Certificate::query().filter(Certificate::id.eq(due.id)).first().await?;
    assert_eq!(row.map(|row| row.status), Some(CertificateStatus::Renewed));
    // Nothing due within one day.
    assert!(api.renew_due(Some(1), false).await?.renewed.is_empty());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn queued_renewals_dispatch_the_job(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let queue = laravel::queue::fake();
    let api = certificates().await?;
    let due = Certificate::factory().expiring(5).driver("array").create().await?;
    let report = api.renew_due(Some(30), true).await?;
    assert_eq!(report.queued_domains(), std::slice::from_ref(&due.domain));
    queue.assert_pushed_where::<certificates_for_rust_laravel::RenewCertificateJob>(|job| {
        job.certificate_id == due.id && job.threshold_days == Some(30)
    });
    api.renew_later(due.clone().into()).await?;
    queue.assert_pushed_times::<certificates_for_rust_laravel::RenewCertificateJob>(2);
    let pending = Certificate::factory().driver("array").create().await?;
    assert!(matches!(
        api.renew_later(pending.into()).await,
        Err(CertificatesError::IllegalTransition { .. })
    ));
    Ok(())
}

fn long_lock() -> Application {
    common::configure()
        .with_envs([("CERTIFICATES_LOCK_SECONDS", "1200".to_owned())])
        .create()
}

#[allow(clippy::unused_async)] // The test harness wants an async fn.
#[laravel::test(app = long_lock)]
async fn the_job_runs_as_long_as_the_lock_lives(app: Application) -> laravel::Result<()> {
    use laravel::queue::Job;
    let _ = &app;
    let timeout = certificates_for_rust_laravel::RenewCertificateJob::options().timeout;
    assert_eq!(
        timeout.map(std::time::Duration::from),
        Some(std::time::Duration::from_mins(20))
    );
    Ok(())
}

#[test]
fn outside_an_application_the_job_timeout_is_the_default_lock() {
    use laravel::queue::Job;
    let timeout = certificates_for_rust_laravel::RenewCertificateJob::options().timeout;
    assert_eq!(
        timeout.map(std::time::Duration::from),
        Some(std::time::Duration::from_mins(10))
    );
}

#[laravel::test(app = common::create)]
async fn the_job_renews_on_the_sync_queue(app: Application) -> laravel::Result<()> {
    let api = certificates().await?;
    let issued = api.issue(IssueCertificate::new("example.com")).await?;
    later(&app, 70);
    api.renew_later(issued.into()).await?;
    let row = api.find("example.com", None).await?;
    assert_eq!(row.map(|row| row.status), Some(CertificateStatus::Renewed));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoking_and_expiring_are_terminal(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let api = certificates().await?;
    api.issue(IssueCertificate::new("a.example.com")).await?;
    api.issue(IssueCertificate::new("b.example.com")).await?;
    let revoked = api
        .revoke("a.example.com".into(), Some("key compromise".to_owned()))
        .await?;
    assert_eq!(revoked.status, CertificateStatus::Revoked);
    events.assert_dispatched_where::<CertificateRevoked>(|event| event.reason.as_deref() == Some("key compromise"));
    let expired = api.expire("b.example.com".into()).await?;
    assert_eq!(expired.status, CertificateStatus::Expired);
    events.assert_dispatched::<CertificateExpired>();
    assert!(matches!(
        api.revoke(expired.into(), None).await,
        Err(CertificatesError::IllegalTransition { .. })
    ));
    assert!(matches!(
        api.expire(revoked.into()).await,
        Err(CertificatesError::IllegalTransition { .. })
    ));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn pruning_trashes_old_terminal_rows(app: Application) -> laravel::Result<()> {
    let api = certificates().await?;
    let expired = Certificate::factory().expired().driver("array").create().await?;
    let failed = Certificate::factory().failed().driver("array").create().await?;
    Certificate::factory().issued().driver("array").create().await?;
    assert_eq!(api.prune(30, None).await?, 0);
    later(&app, 31);
    assert_eq!(api.prune(30, Some(CertificateStatus::Failed)).await?, 1);
    assert_eq!(api.prune(30, None).await?, 1);
    assert_eq!(Certificate::live().count().await?, 1);
    assert_eq!(Certificate::query().count().await?, 3);
    // A pruned certificate is issued again on its own row, fresh.
    let revived = api
        .issue(IssueCertificate::new(expired.domain.clone()).using("array"))
        .await?;
    assert_eq!(revived.id, expired.id);
    assert!(revived.deleted_at.is_none());
    let _ = failed;
    Ok(())
}

#[laravel::test]
async fn syncing_records_what_the_driver_holds() -> laravel::Result<()> {
    let (driver, app) = scripted();
    app.scope(async || {
        let api = certificates().await?;
        let at: Timestamp = "2030-01-01T00:00:00Z".parse()?;
        driver.reports(Some(
            CertificateStatusReport::of(CertificateStatus::Issued).expiring(Some(at)),
        ));
        driver.holds(vec![
            RemoteCertificate::new("generated-tls-a-example-com", "a.example.com"),
            RemoteCertificate::new("generated-tls-b-example-com", "b.example.com"),
        ]);
        assert_eq!(api.sync(Some("scripted")).await?, 2);
        let rows = Certificate::live().order_by(Certificate::domain).get().await?;
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|row| row.status == CertificateStatus::Issued && row.expires_at == Some(at))
        );
        // Revoked rows keep their decision.
        api.revoke("a.example.com".into(), None).await?;
        assert_eq!(api.sync(Some("scripted")).await?, 2);
        let row = api.find("a.example.com", None).await?;
        assert_eq!(row.map(|row| row.status), Some(CertificateStatus::Revoked));
        let listed = api.driver(Some("scripted"))?.get().await?;
        assert_eq!(listed.len(), 2);
        laravel::Result::Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn the_handle_reads_and_acts_on_one_certificate(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let handle = api
        .domain("example.com")
        .also_for(["www.example.com"])
        .using("array")
        .valid_for_days(30)
        .fresh(true);
    let issued = handle.issue_if_missing().await?;
    assert_eq!(issued.all_domains(), ["example.com", "www.example.com"]);
    assert_eq!(handle.issue_if_missing().await?.id, issued.id);
    assert!(handle.exists().await?);
    assert_eq!(handle.status().await?, Some(CertificateStatus::Issued));
    let report = handle.status_report().await?.unwrap_or_else(|| panic!("no report"));
    assert_eq!(report.status, CertificateStatus::Issued);
    assert_eq!(handle.find().await?.map(|row| row.id), Some(issued.id));
    assert_eq!(handle.expire().await?.status, CertificateStatus::Expired);
    let other = api.domain("other.example.com");
    assert!(matches!(other.renew().await, Err(CertificatesError::NotFound { .. })));
    assert!(matches!(
        other.renew_later().await,
        Err(CertificatesError::NotFound { .. })
    ));
    assert!(matches!(
        other.revoke(None).await,
        Err(CertificatesError::NotFound { .. })
    ));
    let issued = api.domains(["c.example.com", "d.example.com"]).issue().await?;
    assert_eq!(issued.all_domains().len(), 2);
    assert_eq!(
        api.domain("c.example.com").revoke(None).await?.status,
        CertificateStatus::Revoked
    );
    assert!(format!("{handle:?}").contains("example.com"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn issue_if_missing_and_generate_skip_live_certificates(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let first = api.issue_if_missing("example.com", None).await?;
    let second = api.issue_if_missing("example.com", None).await?;
    assert_eq!(first.id, second.id);
    assert!(api.generate("other.example.com").await?);
    assert_eq!(Certificate::query().count().await?, 2);
    assert_eq!(api.expiring(Some(100), Some("array")).await?.len(), 2);
    assert!(api.expiring(Some(10), None).await?.is_empty());
    assert_eq!(api.get().await?.len(), 2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_status_report_is_cached_until_fresh(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let before = api.status_report("example.com", None, false).await?;
    assert_eq!(before.map(|report| report.status), Some(CertificateStatus::Pending));
    api.driver(None)?
        .generate("generated-tls-example-com", "example.com")
        .await?;
    let cached = api.status_report("example.com", None, false).await?;
    assert_eq!(cached.map(|report| report.status), Some(CertificateStatus::Pending));
    let fresh = api.status_report("example.com", None, true).await?;
    assert_eq!(fresh.map(|report| report.status), Some(CertificateStatus::Issued));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_custom_driver_can_be_added_at_runtime(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let driver = Arc::new(Scripted::default());
    api.extend("custom", Arc::clone(&driver) as Arc<dyn CertificateProvider>);
    let row = api.issue(IssueCertificate::new("example.com").using("custom")).await?;
    assert_eq!(row.driver, "custom");
    assert_eq!(api.certificate_name("Example.com"), "generated-tls-example-com");
    let _: &dyn CertificatesApi = &*api;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn host_models_own_their_certificates(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let team = common::team().await?;
    let other = common::team().await?;
    team.request_certificate("team.example.com", Some("array")).await?;
    certificates()
        .await?
        .issue(
            IssueCertificate::for_domains(["san.example.com", "www.san.example.com"]).owner(team.certificate_owner()),
        )
        .await?;
    other.request_certificate("other.example.com", None).await?;
    assert_eq!(team.certificates().count().await?, 2);
    assert!(team.certificate_for("TEAM.example.com").await?.is_some());
    assert!(team.has_certificate_for("www.san.example.com").await?);
    assert!(!team.has_certificate_for("other.example.com").await?);
    assert_eq!(team.active_certificates().await?.len(), 2);
    assert!(team.expiring_certificates(Some(10)).await?.is_empty());
    assert_eq!(team.expiring_certificates(Some(100)).await?.len(), 2);
    let row = team
        .certificate_for("team.example.com")
        .await?
        .unwrap_or_else(|| panic!("no row"));
    assert_eq!(row.owner(), Some(common::owner(&team)));
    Ok(())
}
