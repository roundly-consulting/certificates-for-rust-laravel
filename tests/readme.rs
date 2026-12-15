//! The README's usage example, run as written (on the default `kubernetes` driver, against a
//! faked API server).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use certificates_for_rust_laravel::{CertificateStatus, HasCertificates, certificates};
use common::Team;
use laravel::http::client::{self, Request};
use laravel::testing::prelude::*;
use laravel::time::SignedDuration;
use serde_json::json;

fn kubernetes() -> Application {
    common::configure()
        .with_envs([
            ("CERTIFICATES_DRIVER", "kubernetes".to_owned()),
            ("CERTIFICATES_K8S_BASE_URL", "https://k8s.test".to_owned()),
            ("CERTIFICATES_K8S_TOKEN", "token".to_owned()),
            ("CERTIFICATES_K8S_INGRESS_NAME", "app".to_owned()),
            ("CERTIFICATES_K8S_CA_PATH", "true".to_owned()),
        ])
        .create()
}

#[laravel::test(app = kubernetes)]
async fn the_readme_example_runs(app: Application) -> laravel::Result<()> {
    app.travel_to(common::contract_now());
    let ready = Arc::new(AtomicBool::new(false));
    let issued = Arc::clone(&ready);
    let not_after = laravel::now()
        .timestamp()
        .checked_add(SignedDuration::from_hours(90 * 24 + 1))?
        .to_string();
    let _http = client::fake().with("*", move |request: &Request| {
        if request.url().ends_with("/certificates") {
            return client::response().json(json!({"items": [
                {"metadata": {"name": "generated-tls-shop-example-com"}, "spec": {"dnsNames": ["shop.example.com", "www.shop.example.com"]}},
            ]}));
        }
        if request.url().contains("/certificates/") {
            let ready = issued.load(Ordering::SeqCst);
            return client::response().json(json!({"status": {
                "notAfter": not_after,
                "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}],
            }}));
        }
        // The Ingress exists once the issuance created it.
        if request.url().contains("/ingresses/") && issued.load(Ordering::SeqCst) {
            return client::response().json(json!({"spec": {"tls": [{
                "hosts": ["shop.example.com", "www.shop.example.com"],
                "secretName": "generated-tls-shop-example-com",
            }]}}));
        }
        if request.method().as_str() == "GET" {
            return client::response().status(404).json(json!({"code": 404}));
        }
        client::response().json(json!({}))
    });
    let team = common::team().await?;

    let certificate = certificates()
        .await?
        .domain("shop.example.com")
        .also_for(["www.shop.example.com"])
        .owner(team.certificate_owner())
        .issue()
        .await?;

    assert_eq!(certificate.status, CertificateStatus::Requested);
    ready.store(true, Ordering::SeqCst);
    app.command("certificates:sync").await.assert_successful();

    let api = certificates().await?;
    assert_eq!(
        api.status("shop.example.com", None).await?,
        Some(CertificateStatus::Issued)
    );
    assert_eq!(
        api.find("shop.example.com", None)
            .await?
            .and_then(|c| c.days_until_expiry()),
        Some(90)
    );
    assert!(api.expiring(Some(14), None).await?.is_empty());
    api.revoke("shop.example.com".into(), Some("key compromise".into()))
        .await?;
    assert_eq!(team.certificates().count().await?, 1);
    let _: Option<&Team> = None;
    Ok(())
}
