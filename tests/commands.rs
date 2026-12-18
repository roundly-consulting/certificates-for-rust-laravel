//! The `certificates:*` commands: the PHP twin's names, options and output.

mod common;

use alerts_for_rust_laravel::HealthCheckRun;
use certificates_for_rust_laravel::data::IssueCertificate;
use certificates_for_rust_laravel::events::CertificateExpiring;
use certificates_for_rust_laravel::{Certificate, CertificateStatus, certificates};
use laravel::event;
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn issue_reports_the_outcome(app: Application) -> laravel::Result<()> {
    app.command("certificates:issue example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Issuing certificate for example.com...")
        .assert_error_output_contains("Certificate for example.com is now Issued.");
    app.command("certificates:issue bad_domain --driver=array")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Failed to issue certificate for bad_domain");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn list_shows_the_registry(app: Application) -> laravel::Result<()> {
    app.command("certificates:list")
        .await
        .assert_successful()
        .assert_error_output_contains("No certificates found.");
    let api = certificates().await?;
    api.issue(IssueCertificate::new("b.example.com")).await?;
    api.issue(IssueCertificate::new("a.example.com")).await?;
    app.command("certificates:list --driver=array --status=issued --expiring=100")
        .await
        .assert_successful()
        .assert_output_contains("a.example.com")
        .assert_output_contains("b.example.com")
        .assert_output_contains("Issued");
    app.command("certificates:list --status=bogus")
        .await
        .assert_successful()
        .assert_error_output_contains("No certificates found.");
    app.command("certificates:list --expiring=5")
        .await
        .assert_error_output_contains("No certificates found.");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn renew_renews_one_or_every_due_certificate(app: Application) -> laravel::Result<()> {
    app.command("certificates:renew")
        .await
        .assert_successful()
        .assert_error_output_contains("No certificates are due for renewal.");
    app.command("certificates:renew missing.example.com")
        .await
        .assert_error_output_contains("No certificates are due for renewal.");
    Certificate::factory()
        .expiring(5)
        .for_domain("due.example.com")
        .driver("array")
        .create()
        .await?;
    Certificate::factory()
        .expiring(4)
        .for_domain("broken.example.com")
        .driver("gone")
        .create()
        .await?;
    app.command("certificates:renew --threshold=30")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Renewed certificate for due.example.com.")
        .assert_error_output_contains("Failed to renew certificate for broken.example.com");
    let pending = Certificate::factory()
        .for_domain("pending.example.com")
        .driver("array")
        .create()
        .await?;
    app.command("certificates:renew pending.example.com")
        .await
        .assert_exit_code(1);
    let _ = pending;
    Certificate::factory()
        .expiring(5)
        .for_domain("one.example.com")
        .driver("array")
        .create()
        .await?;
    app.command("certificates:renew one.example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Renewing certificate for one.example.com...")
        .assert_error_output_contains("Renewed certificate for one.example.com.");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn renew_can_queue(app: Application) -> laravel::Result<()> {
    let queue = laravel::queue::fake();
    Certificate::factory()
        .expiring(5)
        .for_domain("due.example.com")
        .driver("array")
        .create()
        .await?;
    app.command("certificates:renew --queue")
        .await
        .assert_successful()
        .assert_error_output_contains("Queued renewal for due.example.com.");
    app.command("certificates:renew due.example.com --queue")
        .await
        .assert_successful()
        .assert_error_output_contains("Queued renewal for due.example.com.");
    queue.assert_pushed_times::<certificates_for_rust_laravel::RenewCertificateJob>(2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn sync_and_prune_report_counts(app: Application) -> laravel::Result<()> {
    app.command("certificates:sync --driver=array")
        .await
        .assert_successful()
        .assert_error_output_contains("Synced 0 certificates from the array provider.");
    app.command("certificates:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 0 certificates.");
    app.command("certificates:prune --days=0 --status=bogus")
        .await
        .assert_error_output_contains("Pruned 0 certificates.");
    Certificate::factory().failed().driver("array").create().await?;
    app.command("certificates:prune --days=0 --status=failed")
        .await
        .assert_error_output_contains("Pruned 1 certificate.");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn check_dispatches_expiring_and_alerts(app: Application) -> laravel::Result<()> {
    app.command("certificates:check")
        .await
        .assert_successful()
        .assert_error_output_contains("No certificates are expiring within the threshold.");
    let team = common::team().await?;
    certificates()
        .await?
        .issue(IssueCertificate::new("owned.example.com").owner(common::owner(&team)))
        .await?;
    Certificate::factory()
        .expiring(5)
        .for_domain("orphan.example.com")
        .driver("array")
        .create()
        .await?;
    let events = event::fake().only::<CertificateExpiring>();
    app.command("certificates:check --threshold=100 --alert")
        .await
        .assert_successful()
        .assert_output_contains("owned.example.com")
        .assert_output_contains("orphan.example.com")
        .assert_error_output_contains("Recorded a health alert for owned.example.com via alerts.")
        .assert_error_output_contains("No alert notifiable resolved for orphan.example.com");
    events.assert_dispatched_times::<CertificateExpiring>(2);
    assert!(HealthCheckRun::query().count().await? >= 1);
    let row = certificates().await?.find("owned.example.com", None).await?;
    assert_eq!(row.map(|row| row.status), Some(CertificateStatus::Issued));
    Ok(())
}

/// PHP reads the owner through `$certificate->certifiable`, a `morphTo` under the owner's
/// `SoftDeletes` scope: a trashed or deleted owner is null, so the run warns and moves on.
#[laravel::test(app = common::create)]
async fn check_skips_a_trashed_or_deleted_owner(app: Application) -> laravel::Result<()> {
    let api = certificates().await?;
    let trashed = common::team().await?;
    let deleted = common::team().await?;
    let live = common::team().await?;
    for (domain, team) in [
        ("trashed.example.com", &trashed),
        ("deleted.example.com", &deleted),
        ("live.example.com", &live),
    ] {
        api.issue(IssueCertificate::new(domain).owner(common::owner(team)))
            .await?;
    }
    common::trash(&trashed).await?;
    common::force_delete(&deleted).await?;
    app.command("certificates:check --threshold=100 --alert")
        .await
        .assert_successful()
        .assert_error_output_contains("No alert notifiable resolved for trashed.example.com")
        .assert_error_output_contains("No alert notifiable resolved for deleted.example.com")
        .assert_error_output_contains("Recorded a health alert for live.example.com via alerts.");
    assert_eq!(HealthCheckRun::query().count().await?, 1);
    Ok(())
}
