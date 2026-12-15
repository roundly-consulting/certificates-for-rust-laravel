//! The fake records every call and asserts on it, and still refuses what the real API refuses.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use certificates_for_rust_laravel::data::IssueCertificate;
use certificates_for_rust_laravel::{
    CertificateStatus, CertificatesApi, CertificatesError, CertificatesFake, HasCertificates, ModelRef, RefKey,
    certificates,
};
use laravel::testing::prelude::*;

fn fails(check: impl FnOnce()) -> bool {
    catch_unwind(AssertUnwindSafe(check)).is_err()
}

#[laravel::test(app = common::create)]
async fn the_fake_records_the_lifecycle(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(CertificatesFake::default().fail_renewal_of(["broken.example.com"]));
    app.swap_as(Arc::clone(&fake) as Arc<dyn CertificatesApi>);
    fake.assert_nothing_issued();
    fake.assert_nothing_renewed();
    fake.assert_nothing_renewed_later();
    fake.assert_nothing_renewed_due();
    fake.assert_nothing_revoked();
    fake.assert_nothing_expired();
    fake.assert_nothing_synced();
    fake.assert_nothing_pruned();
    fake.assert_no_renewal_failures();

    let api = certificates().await?;
    api.issue(IssueCertificate::new("Example.com")).await?;
    api.domain("san.example.com")
        .also_for(["www.san.example.com"])
        .issue()
        .await?;
    api.issue(IssueCertificate::new("broken.example.com")).await?;
    fake.assert_issued("example.com");
    fake.assert_requested("example.com");
    fake.assert_not_issued("other.example.com");
    fake.assert_issued_count(3);
    assert!(fails(|| fake.assert_issued("other.example.com")));
    assert!(fails(|| fake.assert_nothing_issued()));
    assert!(fails(|| fake.assert_issued_count(1)));

    assert!(api.exists("example.com", None).await?);
    assert_eq!(
        api.status("www.san.example.com", None).await?,
        Some(CertificateStatus::Issued)
    );
    assert!(api.find("example.com", Some("array")).await?.is_some());
    assert_eq!(api.get().await?.len(), 3);
    let report = api.status_report("example.com", None, true).await?;
    assert_eq!(report.map(|report| report.status), Some(CertificateStatus::Issued));
    assert_eq!(api.issue_if_missing("example.com", None).await?.domain, "example.com");
    assert!(api.generate("gen.example.com").await?);

    api.renew("example.com".into()).await?;
    fake.assert_renewed("example.com");
    fake.assert_not_renewed("san.example.com");
    assert!(fails(|| fake.assert_not_renewed("example.com")));
    assert!(matches!(
        api.renew("broken.example.com".into()).await,
        Err(CertificatesError::FakeRenewalFailed { .. })
    ));
    fake.assert_renewal_failed("broken.example.com");
    assert!(fails(|| fake.assert_no_renewal_failures()));

    let report = api.renew_due(Some(100), false).await?;
    assert!(!report.is_empty());
    fake.assert_renewed_due(Some(100));
    api.renew_later("san.example.com".into()).await?;
    fake.assert_renewed_later("san.example.com");
    assert!(api.expiring(Some(1000), None).await?.len() >= 2);

    api.revoke("san.example.com".into(), Some("compromised".to_owned()))
        .await?;
    fake.assert_revoked("san.example.com", Some("compromised"));
    fake.assert_not_revoked("example.com");
    assert!(fails(|| fake.assert_revoked("example.com", None)));
    api.expire("gen.example.com".into()).await?;
    fake.assert_expired("gen.example.com");
    assert!(matches!(
        api.expire("gen.example.com".into()).await,
        Err(CertificatesError::IllegalTransition { .. })
    ));
    assert!(matches!(
        api.revoke("nowhere.example.com".into(), None).await,
        Err(CertificatesError::NotFound { .. })
    ));

    api.sync(Some("array")).await?;
    fake.assert_synced(Some("array"));
    api.prune(10, None).await?;
    fake.assert_pruned(Some(10));
    assert!(fails(|| fake.assert_nothing_pruned()));
    assert!(fails(|| fake.assert_nothing_synced()));

    fake.record_failure("failed.example.com");
    fake.assert_failed("failed.example.com");
    assert!(!fake.certificates().is_empty());
    assert!(matches!(
        api.issue(IssueCertificate::new("bad domain")).await,
        Err(CertificatesError::InvalidDomain { .. })
    ));
    let driver = api.driver(Some("array"))?;
    driver.generate("n", "d.example.com").await?;
    assert!(api.driver(Some("array"))?.exists("n", "d.example.com").await?);
    assert!(format!("{fake:?}").contains("CertificatesFake"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn host_models_go_through_the_api(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(CertificatesFake::default());
    app.swap_as(Arc::clone(&fake) as Arc<dyn CertificatesApi>);
    let team = common::team().await?;
    let certificate = team.request_certificate("team.example.com", None).await?;
    assert_eq!(certificate.certifiable_type.as_deref(), Some("team"));
    assert_eq!(certificate.certifiable_id, Some(team.id));
    fake.assert_issued("team.example.com");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_seeded_fake_acts_on_its_rows(app: Application) -> laravel::Result<()> {
    let seeded = certificates_for_rust_laravel::Certificate::factory()
        .issued()
        .for_domain("seeded.example.com")
        .driver("array")
        .create()
        .await?;
    let fake = Arc::new(CertificatesFake::default().seed([seeded]));
    app.swap_as(Arc::clone(&fake) as Arc<dyn CertificatesApi>);
    let api = certificates().await?;
    api.revoke("seeded.example.com".into(), None).await?;
    fake.assert_revoked("seeded.example.com", None);
    fake.assert_nothing_issued();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_fake_refuses_an_owner_the_real_api_refuses(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(CertificatesFake::default());
    app.swap_as(Arc::clone(&fake) as Arc<dyn CertificatesApi>);
    let mut data = IssueCertificate::new("owned.example.com");
    data.owner = Some(ModelRef::new("team", RefKey::String("05".into())));
    let refused = certificates().await?.issue(data).await;
    assert!(
        matches!(&refused, Err(CertificatesError::InvalidOwner { owner }) if owner == "team:05"),
        "{refused:?}"
    );
    fake.assert_nothing_issued();
    assert!(fails(|| fake.assert_requested("owned.example.com")));
    assert!(fake.certificates().is_empty());
    Ok(())
}
