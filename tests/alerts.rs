//! Expiry monitoring through alerts: monitors saved by key, lifecycle failures as alerts, and
//! the notifiable resolution.

mod common;

use alerts_for_rust_laravel::{Alert, HealthCheckRun, OwnerHealth, Status};
use certificates_for_rust_laravel::data::IssueCertificate;
use certificates_for_rust_laravel::{
    Certificate, CertificateExpiryCheck, CertificatesError, certificates, resolve_notifiable,
};
use laravel::foundation::ApplicationBuilder;
use laravel::mail;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;

fn alerting() -> ApplicationBuilder {
    common::configure().with_envs([
        ("CERTIFICATES_ALERTS", "true".to_owned()),
        ("CERTIFICATES_ALERTS_CHANNELS", "mail".to_owned()),
    ])
}

fn alerting_app() -> Application {
    alerting().create()
}

fn registered() -> Application {
    common::configure()
        .with_envs([("CERTIFICATES_ALERTS_REGISTER_CHECK", "true".to_owned())])
        .create()
}

#[laravel::test(app = common::create)]
async fn a_monitor_runs_the_check_by_key(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let team = common::team().await?;
    let certificate = certificates()
        .await?
        .issue(IssueCertificate::new("owned.example.com").owner(common::owner(&team)))
        .await?;
    let row = certificates()
        .await?
        .monitor_expiry(&certificate, None)
        .await?
        .daily()
        .save()
        .await?;
    assert_eq!(row.health_check, CertificateExpiryCheck::KEY);
    assert_eq!(row.owner(), common::owner(&team));
    let meta = row.meta_map().unwrap_or_default();
    assert_eq!(
        meta.get("certificate_id").and_then(serde_json::Value::as_i64),
        Some(certificate.id)
    );
    let result = OwnerHealth::new(common::owner(&team)).run(&row).await?;
    assert_eq!(result.status, Status::Ok);
    assert_eq!(
        result.message,
        "The certificate for owned.example.com is healthy (90 days until expiry)."
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_certificate_without_a_notifiable_cannot_be_monitored(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let certificate = certificates()
        .await?
        .issue(IssueCertificate::new("orphan.example.com"))
        .await?;
    assert!(resolve_notifiable(&certificate, None).is_none());
    assert!(matches!(
        certificates().await?.monitor_expiry(&certificate, None).await,
        Err(CertificatesError::NoAlertNotifiable { .. })
    ));
    let explicit = ModelRef::new("team", 9);
    assert_eq!(
        resolve_notifiable(&certificate, Some(explicit.clone())),
        Some(explicit.clone())
    );
    let pending = certificates()
        .await?
        .monitor_expiry(&certificate, Some(explicit))
        .await?;
    assert_eq!(pending.data().check, CertificateExpiryCheck::KEY);
    Ok(())
}

#[laravel::test(app = alerting_app)]
async fn lifecycle_failures_open_alerts(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let mails = mail::fake();
    let team = common::team().await?;
    let api = certificates().await?;
    api.issue(IssueCertificate::new("owned.example.com").owner(common::owner(&team)))
        .await?;
    api.issue(IssueCertificate::new("orphan.example.com")).await?;
    api.revoke("owned.example.com".into(), Some("compromised".to_owned()))
        .await?;
    api.expire("orphan.example.com".into()).await?;
    let runs = HealthCheckRun::query().count().await?;
    assert_eq!(runs, 1);
    assert_eq!(Alert::query().count().await?, 1);
    let _ = mails;
    Ok(())
}

#[laravel::test(app = registered)]
async fn the_registered_check_carries_the_channels(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let result = CertificateExpiryCheck::new().via(["mail"]).evaluate_now().await;
    assert_eq!(result.map(|result| result.status).ok(), Some(Status::Ok));
    Certificate::factory().expiring(3).driver("array").create().await?;
    let result = CertificateExpiryCheck::new()
        .warning_days(10)
        .critical_days(2)
        .on(None)
        .evaluate_now()
        .await;
    assert_eq!(result.map(|result| result.status).ok(), Some(Status::Warning));
    Ok(())
}

/// A trashed or deleted owner is no notifiable, as PHP's `certifiable` relation is null under the
/// owner's `SoftDeletes` scope: monitoring refuses it and a lifecycle failure alerts no one.
#[laravel::test(app = alerting_app)]
async fn a_trashed_or_deleted_owner_is_no_notifiable(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let trashed = common::team().await?;
    let deleted = common::team().await?;
    let first = api
        .issue(IssueCertificate::new("trashed.example.com").owner(common::owner(&trashed)))
        .await?;
    let second = api
        .issue(IssueCertificate::new("deleted.example.com").owner(common::owner(&deleted)))
        .await?;
    common::trash(&trashed).await?;
    common::force_delete(&deleted).await?;
    for certificate in [&first, &second] {
        assert!(matches!(
            api.monitor_expiry(certificate, None).await,
            Err(CertificatesError::NoAlertNotifiable { .. })
        ));
    }
    api.revoke("trashed.example.com".into(), None).await?;
    api.expire("deleted.example.com".into()).await?;
    assert_eq!(HealthCheckRun::query().count().await?, 0);
    assert_eq!(Alert::query().count().await?, 0);
    Ok(())
}
