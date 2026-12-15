//! The built-in drivers against faked backends: the filesystem store, a full ACME order, the
//! Kubernetes Ingress writes and the null driver.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use certificates_for_rust_laravel::acme::{
    AcmeAccount, AcmeClient, ChallengeSolver, Csr, DnsChallengeSolver, DnsRecords, HttpChallengeSolver,
};
use certificates_for_rust_laravel::data::{IssueCertificate, StoredCertificate};
use certificates_for_rust_laravel::drivers::{
    CertificateProvider, CertificateStore, FilesystemCertificateStore, KubernetesProvider, KubernetesSettings,
    LocalFilesystemProvider, NullProvider,
};
use certificates_for_rust_laravel::support::mapper;
use certificates_for_rust_laravel::{
    AcmeFailure, CertificateStatus, CertificatesError, CertificatesServiceProvider, TlsVerification, certificates,
};
use laravel::foundation::ApplicationBuilder;
use laravel::http::client::{self, FakeResponse, Request};
use laravel::storage;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::config::Secret;
use serde_json::{Value, json};

fn frozen_bundle() -> String {
    let golden = common::golden("parsing.json");
    let pem = |name: &str| {
        golden["certificates"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|case| case["name"] == name)
            .and_then(|case| case["pem"].as_str())
            .unwrap_or_default()
            .to_owned()
    };
    format!("{}{}", pem("frozen-leaf"), pem("org-only"))
}

fn with_envs(envs: &[(&str, &str)]) -> ApplicationBuilder {
    common::configure().with_envs(envs.iter().map(|(key, value)| (*key, (*value).to_owned())))
}

fn filesystem_app() -> Application {
    with_envs(&[
        ("CERTIFICATES_DRIVER", "filesystem"),
        ("CERTIFICATES_FS_SELF_SIGNED", "true"),
    ])
    .create()
}

#[laravel::test(app = filesystem_app)]
async fn the_filesystem_driver_self_signs_in_development(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let disk = storage::fake("local")?;
    let api = certificates().await?;
    let row = api
        .domain("dev.example.com")
        .also_for(["www.dev.example.com"])
        .issue()
        .await?;
    assert_eq!(row.status, CertificateStatus::Issued);
    assert_eq!(row.days_until_expiry(), Some(90));
    assert!(row.fingerprint.is_some());
    disk.assert_exists("certificates/generated-tls-dev-example-com/certificate.pem")
        .await;
    disk.assert_exists("certificates/generated-tls-dev-example-com/private.key")
        .await;
    let listed = api.get().await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].domain, "dev.example.com");
    let parsed = mapper::parse(&String::from_utf8(
        disk.get("certificates/generated-tls-dev-example-com/certificate.pem")
            .await?
            .to_vec(),
    )?)?;
    assert_eq!(parsed.subject_alt_names, ["dev.example.com", "www.dev.example.com"]);
    assert!(parsed.self_signed);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_filesystem_store_keeps_material(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let disk = storage::fake("local")?;
    let store = FilesystemCertificateStore::new("local", "/certs/");
    let provider = LocalFilesystemProvider::new(store.clone(), false, 90);
    assert!(matches!(
        provider.generate("missing", "missing.example.com").await,
        Err(CertificatesError::NoMaterial { .. })
    ));
    let status = provider.status("missing", "missing.example.com").await?;
    assert_eq!(status.map(|report| report.status), Some(CertificateStatus::Pending));
    let bundle = frozen_bundle();
    let material = StoredCertificate::new(mapper::leaf(&bundle), "KEY").with_chain(mapper::chain(&bundle));
    store.put("frozen", &material).await?;
    assert!(store.exists("frozen").await?);
    disk.assert_exists("certs/frozen/chain.pem").await;
    assert_eq!(store.get("frozen").await?, Some(material.clone()));
    provider.generate("frozen", "frozen.example").await?;
    let report = provider
        .status("frozen", "frozen.example")
        .await?
        .unwrap_or_else(|| panic!("no report"));
    assert_eq!(report.status, CertificateStatus::Issued);
    assert_eq!(report.serial.as_deref(), Some("1234567890ABCDEF"));
    assert!(provider.exists("frozen", "frozen.example").await?);
    // Self-signed material is replaced by a fresh self-signed one in development.
    let developer = LocalFilesystemProvider::new(store.clone(), true, 30);
    developer.generate("frozen", "frozen.example").await?;
    assert_ne!(store.get("frozen").await?, Some(material.clone()));
    store.put("frozen", &material).await?;
    // Re-stored without a chain, the stale chain goes.
    store
        .put(
            "frozen",
            &StoredCertificate::new(material.certificate_pem.clone(), "KEY"),
        )
        .await?;
    disk.assert_missing("certs/frozen/chain.pem").await;
    assert_eq!(store.names().await?, ["frozen"]);
    store.delete("frozen").await?;
    assert!(!store.exists("frozen").await?);
    assert!(store.get("frozen").await?.is_none());
    assert!(format!("{material:?}").contains("[redacted]"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_null_driver_does_nothing(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let provider = NullProvider;
    provider.generate("a", "a.example.com").await?;
    assert!(!provider.exists("a", "a.example.com").await?);
    assert_eq!(provider.get().await?, []);
    assert!(!provider.supports_multiple_domains());
    provider.generate_many("a", &["a.example.com".to_owned()]).await?;
    assert!(provider.status("a", "a.example.com").await?.is_none());
    Ok(())
}

/// A tiny ACME CA: one order with one http-01 authorization, a nonce refused once.
fn acme_server(bundle: String) -> impl Fn(&Request) -> FakeResponse + Send + Sync + 'static {
    let accounts = AtomicUsize::new(0);
    let authorizations = AtomicUsize::new(0);
    move |request: &Request| {
        let nonce = |response: FakeResponse| response.header("Replay-Nonce", "nonce-1");
        match request.url() {
            "https://acme.test/directory" => client::response().json(json!({
                "newNonce": "https://acme.test/nonce",
                "newAccount": "https://acme.test/acct",
                "newOrder": "https://acme.test/order",
            })),
            "https://acme.test/nonce" => nonce(client::response()),
            "https://acme.test/acct" => {
                if accounts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return nonce(client::response().status(400).json(json!({
                        "type": "urn:ietf:params:acme:error:badNonce",
                    })));
                }
                nonce(
                    client::response()
                        .status(201)
                        .header("Location", "https://acme.test/acct/1")
                        .json(json!({})),
                )
            }
            "https://acme.test/order" => nonce(
                client::response()
                    .status(201)
                    .header("Location", "https://acme.test/order/1")
                    .json(json!({
                        "status": "pending",
                        "identifiers": [{"type": "dns", "value": "example.com"}],
                        "authorizations": ["https://acme.test/authz/1"],
                        "finalize": "https://acme.test/finalize/1",
                    })),
            ),
            "https://acme.test/authz/1" => {
                if authorizations.fetch_add(1, Ordering::SeqCst) == 0 {
                    return nonce(client::response().json(json!({
                        "status": "pending",
                        "identifier": {"type": "dns", "value": "example.com"},
                        "challenges": [
                            {"type": "dns-01", "token": "dns_tok", "url": "https://acme.test/chall/2"},
                            {"type": "http-01", "token": "tok_1-x", "url": "https://acme.test/chall/1"},
                        ],
                    })));
                }
                nonce(client::response().json(json!({"status": "valid"})))
            }
            "https://acme.test/chall/1" | "https://acme.test/finalize/1" => {
                nonce(client::response().json(json!({"status": "processing"})))
            }
            "https://acme.test/order/1" => nonce(client::response().json(json!({
                "status": "valid",
                "certificate": "https://acme.test/cert/1",
            }))),
            "https://acme.test/cert/1" => nonce(client::response().body(bundle.clone())),
            _ => client::response().status(404),
        }
    }
}

fn acme_app() -> Application {
    with_envs(&[
        ("CERTIFICATES_DRIVER", "acme"),
        ("CERTIFICATES_ACME_DIRECTORY", "https://acme.test/directory"),
        ("CERTIFICATES_ACME_CONTACT", "ops@example.com"),
        ("CERTIFICATES_ACME_POLL_SECONDS", "1"),
    ])
    .create()
}

#[laravel::test(app = acme_app)]
async fn the_acme_driver_orders_validates_and_stores(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let disk = storage::fake("local")?;
    let http = client::fake()
        .with("*", acme_server(frozen_bundle()))
        .prevent_stray_requests();
    let row = certificates()
        .await?
        .issue(IssueCertificate::new("example.com"))
        .await?;
    assert_eq!(row.status, CertificateStatus::Issued);
    assert_eq!(row.serial.as_deref(), Some("1234567890ABCDEF"));
    disk.assert_exists("acme/account.pem").await;
    disk.assert_exists("certificates/generated-tls-example-com/chain.pem")
        .await;
    // The challenge file is cleaned up after validation.
    disk.assert_missing("acme-challenge/tok_1-x").await;
    http.assert_sent(|request| {
        request.url() == "https://acme.test/chall/1" && request.header("content-type") == Some("application/jose+json")
    });
    http.assert_sent(|request| {
        let body: Value = request.json().unwrap_or_default();
        request.url() == "https://acme.test/finalize/1"
            && body["payload"].as_str().is_some_and(|payload| !payload.is_empty())
    });
    let api = certificates().await?;
    assert!(api.exists("example.com", None).await?);
    let listed = api.get().await?;
    assert_eq!(listed[0].domain, "frozen.example");
    // The account was registered once and its kid recorded for the directory.
    let account = AcmeAccount::new("local", "acme/account.pem", "EC", false);
    assert_eq!(
        account.kid("https://acme.test/directory").await?.as_deref(),
        Some("https://acme.test/acct/1")
    );
    Ok(())
}

fn acme_client(verify: TlsVerification) -> AcmeClient {
    AcmeClient::new(
        AcmeAccount::new("local", "acme/account.pem", "RSA", true),
        "https://acme.test/directory",
        None,
        verify,
    )
}

#[allow(clippy::too_many_lines)] // One scenario per failure, kept together.
#[laravel::test(app = common::create)]
async fn acme_failures_say_what_failed(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let _disk = storage::fake("local")?;
    {
        let _http = client::fake().with("*", 500);
        let error = acme_client(TlsVerification::System).directory().await.err();
        assert!(matches!(
            error,
            Some(CertificatesError::Acme(AcmeFailure::DirectoryUnavailable(_)))
        ));
    }
    let directory = json!({"newNonce": "https://acme.test/nonce", "newAccount": "https://acme.test/acct", "newOrder": "https://acme.test/order"});
    {
        let directory = directory.clone();
        let _http = client::fake().with("*", move |request: &Request| match request.url() {
            "https://acme.test/directory" => client::response().json(directory.clone()),
            _ => client::response(),
        });
        let error = acme_client(TlsVerification::Disabled).new_nonce().await.err();
        assert!(matches!(
            error,
            Some(CertificatesError::Acme(AcmeFailure::NonceUnavailable))
        ));
    }
    let authorization = |body: Value, status: u16| {
        let directory = directory.clone();
        client::fake().with("*", move |request: &Request| match request.url() {
            "https://acme.test/directory" => client::response().json(directory.clone()),
            "https://acme.test/nonce" => client::response().header("Replay-Nonce", "n"),
            _ => client::response()
                .status(status)
                .header("Replay-Nonce", "n")
                .json(body.clone()),
        })
    };
    let client = acme_client(TlsVerification::System);
    let cases = [
        (
            json!({"status": "invalid", "identifier": {"value": "a.com"}}),
            200,
            "authorization invalid",
        ),
        (
            json!({"status": "pending", "identifier": {"value": "a.com"}, "challenges": [{"type": "http-01", "token": "../x", "url": "u"}]}),
            200,
            "not base64url",
        ),
        (
            json!({"status": "pending", "wildcard": true, "identifier": {"value": "a.com"}, "challenges": []}),
            200,
            "dns-01 only",
        ),
        (json!({"detail": "nope"}), 403, "could not read authorization"),
    ];
    for (body, status, needle) in cases {
        let _http = authorization(body, status);
        let error = client
            .pending_challenge("https://acme.test/authz/1", "http-01")
            .await
            .err();
        let text = error.map_or_else(String::new, |error| error.to_string());
        assert!(text.contains(needle), "{text}");
    }
    {
        let _http = authorization(json!({"status": "valid"}), 200);
        assert!(
            client
                .pending_challenge("https://acme.test/authz/1", "http-01")
                .await?
                .is_none()
        );
        let order = client.poll_order("https://acme.test/order/1", 1, 0).await?;
        assert_eq!(order.status, "valid");
    }
    {
        let _http = authorization(json!({"status": "pending"}), 200);
        let error = client
            .poll_authorization("https://acme.test/authz/1", "a.com", 2, 0)
            .await
            .err();
        assert!(
            error
                .map_or_else(String::new, |error| error.to_string())
                .contains("timed out")
        );
        let error = client.poll_order("https://acme.test/order/1", 1, 0).await.err();
        assert!(
            error
                .map_or_else(String::new, |error| error.to_string())
                .contains("timed out")
        );
    }
    {
        let _http = authorization(json!({"status": "invalid"}), 200);
        assert!(client.poll_order("https://acme.test/order/1", 1, 0).await.is_err());
        assert!(
            client
                .poll_authorization("https://acme.test/authz/1", "a.com", 1, 0)
                .await
                .is_err()
        );
    }
    {
        let _http = authorization(
            json!({"type": "urn:ietf:params:acme:error:malformed", "detail": "bad"}),
            400,
        );
        assert!(client.new_order(&["a.com".to_owned()]).await.is_err());
        assert!(
            client
                .finalize("https://acme.test/finalize/1", b"csr", None)
                .await
                .is_err()
        );
        assert!(client.download_certificate("https://acme.test/cert/1").await.is_err());
        assert!(client.poll_order("https://acme.test/order/1", 1, 0).await.is_err());
        assert!(
            client
                .poll_authorization("https://acme.test/authz/1", "a.com", 1, 0)
                .await
                .is_err()
        );
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
struct Records(Arc<Mutex<Vec<String>>>);

#[async_trait]
impl DnsRecords for Records {
    async fn publish_record(&self, name: &str, value: &str) -> Result<(), CertificatesError> {
        if let Ok(mut records) = self.0.lock() {
            records.push(format!("+{name}={value}"));
        }
        Ok(())
    }

    async fn remove_record(&self, name: &str, value: &str) -> Result<(), CertificatesError> {
        if let Ok(mut records) = self.0.lock() {
            records.push(format!("-{name}={value}"));
        }
        Ok(())
    }
}

#[laravel::test(app = common::create)]
async fn solvers_publish_and_clean_up(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let disk = storage::fake("local")?;
    let challenge = certificates_for_rust_laravel::data::AcmeChallenge {
        kind: "dns-01".to_owned(),
        domain: "*.example.com".to_owned(),
        token: "tok".to_owned(),
        key_authorization: "tok.thumb".to_owned(),
        authorization_url: "a".to_owned(),
        challenge_url: "c".to_owned(),
    };
    let records = Records::default();
    let dns = DnsChallengeSolver::new("cloudflare", records.clone());
    assert_eq!(dns.kind(), "dns-01");
    assert_eq!(dns.key(), "cloudflare");
    dns.solve(&challenge).await?;
    dns.cleanup(&challenge).await?;
    let published = records.0.lock().map_or_else(|_| Vec::new(), |records| records.clone());
    assert_eq!(published.len(), 2);
    assert!(published[0].starts_with("+_acme-challenge.example.com="));
    let http = HttpChallengeSolver::new("local", "/acme/");
    assert_eq!(http.kind(), "http-01");
    http.solve(&challenge).await?;
    disk.assert_exists("acme/tok").await;
    http.cleanup(&challenge).await?;
    disk.assert_missing("acme/tok").await;
    Ok(())
}

fn dns_app() -> Application {
    common::configure_with(
        CertificatesServiceProvider::new().solver(Arc::new(DnsChallengeSolver::new("dns", Records::default()))),
    )
    .with_envs([
        ("CERTIFICATES_ACME_SOLVER", "dns".to_owned()),
        ("CERTIFICATES_DRIVER", "acme".to_owned()),
    ])
    .create()
}

#[laravel::test(app = dns_app)]
async fn a_registered_solver_is_chosen_by_key(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let _disk = storage::fake("local")?;
    let _http = client::fake().with("*", 500);
    let error = certificates()
        .await?
        .issue(IssueCertificate::new("example.com"))
        .await
        .err();
    assert!(matches!(
        error,
        Some(CertificatesError::Acme(AcmeFailure::DirectoryUnavailable(_)))
    ));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn csrs_and_self_signed_certificates_carry_the_domains(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let golden = common::golden("parsing.json");
    let domains = [
        "self.example".to_owned(),
        "*.self.example".to_owned(),
        "self.example".to_owned(),
    ];
    let (pem, key) = Csr.self_signed(&domains, 90).await?;
    let ours = mapper::parse(&pem)?;
    let theirs = golden["certificates"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|case| case["name"] == "openssl-self-signed")
        .cloned()
        .unwrap_or_default();
    assert_eq!(ours.common_name, theirs["common_name"]);
    assert_eq!(json!(ours.subject_alt_names), theirs["subject_alt_names"]);
    assert_eq!(json!(ours.issuer), theirs["issuer"]);
    assert_eq!(json!(ours.self_signed), theirs["self_signed"]);
    assert!(key.contains("PRIVATE KEY"));
    // A first domain longer than a CN allows leaves the CN empty, as in PHP.
    let long = format!("{}.{}.example.com", "a".repeat(60), "b".repeat(10));
    let (pem, _) = Csr.self_signed(std::slice::from_ref(&long), 30).await?;
    let parsed = mapper::parse(&pem)?;
    assert_eq!(parsed.subject_alt_names, [long]);
    let rsa = Csr.new_key().await?;
    let der = Csr.for_domains(&["a.example.com".to_owned(), "b.example.com".to_owned()], &rsa)?;
    assert_ne!(der.len(), 0);
    assert!(Csr.export_key(&rsa)?.starts_with("-----BEGIN PRIVATE KEY-----"));
    Ok(())
}

fn kubernetes(token_path: Option<String>) -> KubernetesProvider {
    KubernetesProvider::new(KubernetesSettings {
        base_url: "https://k8s.test/".to_owned(),
        token: Secret::new(if token_path.is_some() { "" } else { "test-token" }),
        token_path,
        namespace: "apps".to_owned(),
        ingress_name: "app-ingress".to_owned(),
        service_name: Some("app-service".to_owned()),
        service_port: 8080,
        issuer: "letsencrypt".to_owned(),
        issuer_kind: "Issuer".to_owned(),
        ingress_class: "nginx".to_owned(),
        verify: TlsVerification::System,
    })
}

#[laravel::test(app = common::create)]
async fn kubernetes_retries_a_conflicting_write(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let writes = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&writes);
    let http = client::fake().with("*", move |request: &Request| {
        if request.method().as_str() == "GET" {
            return client::response()
                .json(json!({"metadata": {"name": "app-ingress", "resourceVersion": "1"}, "spec": {}}));
        }
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            return client::response().status(409).json(json!({"reason": "Conflict"}));
        }
        client::response().json(json!({"ok": true}))
    });
    kubernetes(None).generate("generated-tls-a-com", "a.com").await?;
    assert_eq!(writes.load(Ordering::SeqCst), 2);
    http.assert_sent(|request| request.has_header("authorization", "Bearer test-token"));
    assert!(kubernetes(None).exists("generated-tls-a-com", "a.com").await?);
    assert!(kubernetes(None).supports_multiple_domains());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn kubernetes_errors_carry_the_api_reply(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let directory = std::env::temp_dir().join(format!("certificates-token-{}", std::process::id()));
    std::fs::create_dir_all(&directory)?;
    let token = directory.join("token");
    std::fs::write(&token, "file-token\n")?;
    let http = client::fake().with(
        "*",
        client::response().status(403).json(json!({"message": "forbidden"})),
    );
    let provider = kubernetes(Some(token.to_string_lossy().into_owned()));
    let error = provider.generate("generated-tls-a-com", "a.com").await.err();
    assert!(matches!(error, Some(CertificatesError::KubernetesApi { .. })));
    assert!(provider.get().await.is_err());
    assert!(provider.status("generated-tls-a-com", "a.com").await.is_err());
    http.assert_sent(|request| request.has_header("authorization", "Bearer file-token"));
    drop(http);
    let _http = client::fake().with("*", client::failed_connection());
    let error = provider.get().await.err();
    assert!(matches!(error, Some(CertificatesError::Transport { .. })));
    let _ = std::fs::remove_dir_all(directory);
    Ok(())
}

fn kubernetes_app() -> Application {
    with_envs(&[
        ("CERTIFICATES_DRIVER", "kubernetes"),
        ("CERTIFICATES_K8S_BASE_URL", "https://k8s.test"),
        ("CERTIFICATES_K8S_TOKEN", "t"),
        ("CERTIFICATES_K8S_INGRESS_NAME", "app-ingress"),
        ("CERTIFICATES_K8S_SERVICE_NAME", "app"),
        ("CERTIFICATES_K8S_CA_PATH", "false"),
    ])
    .create()
}

#[laravel::test(app = kubernetes_app)]
async fn kubernetes_issuance_waits_for_cert_manager(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ready = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&ready);
    let _http = client::fake().with("*", move |request: &Request| {
        if request.url().contains("/certificates/") {
            let body = if flag.load(Ordering::SeqCst) == 0 {
                json!({"status": {"conditions": [{"type": "Ready", "status": "False"}]}})
            } else {
                json!({"status": {"notAfter": "2030-01-01T00:00:00Z", "conditions": [{"type": "Ready", "status": "True"}]}})
            };
            return client::response().json(body);
        }
        if request.url().ends_with("/certificates") {
            return client::response().json(json!({"items": [
                {"metadata": {"name": "generated-tls-a-example-com"}, "spec": {"dnsNames": ["a.example.com"]}},
            ]}));
        }
        // The Ingress exists once the issuance created it.
        if request.url().ends_with("/ingresses/app-ingress") && flag.load(Ordering::SeqCst) == 1 {
            return client::response().json(json!({"metadata": {"name": "app-ingress"}, "spec": {
                "tls": [{"hosts": ["a.example.com"], "secretName": "generated-tls-a-example-com"}],
            }}));
        }
        if request.method().as_str() == "GET" {
            return client::response().status(404).json(json!({"code": 404}));
        }
        client::response().json(json!({}))
    });
    let api = certificates().await?;
    let row = api.issue(IssueCertificate::new("a.example.com")).await?;
    assert_eq!(row.status, CertificateStatus::Requested);
    ready.store(1, Ordering::SeqCst);
    assert_eq!(api.sync(None).await?, 1);
    let row = api.find("a.example.com", None).await?;
    assert_eq!(row.as_ref().map(|row| row.status), Some(CertificateStatus::Issued));
    assert_eq!(
        row.and_then(|row| row.expires_at).map(|at| at.to_string()),
        Some("2030-01-01T00:00:00Z".to_owned())
    );
    Ok(())
}

/// A cluster whose namespace also holds another app's cert-manager `Certificate`: only the one
/// the managed Ingress secures is ours. Every Ingress write is recorded.
fn shared_namespace(writes: Arc<Mutex<Vec<String>>>) -> impl Fn(&Request) -> FakeResponse + Send + Sync + 'static {
    let soon = (laravel::time::Timestamp::now() + laravel::time::SignedDuration::from_hours(120)).to_string();
    move |request: &Request| {
        let url = request.url();
        if request.method().as_str() != "GET" {
            writes
                .lock()
                .map(|mut writes| writes.push(String::from_utf8_lossy(request.body()).into_owned()))
                .ok();
            return client::response().json(json!({}));
        }
        if url.ends_with("/ingresses/app-ingress") {
            return client::response().json(json!({
                "metadata": {"name": "app-ingress", "resourceVersion": "1"},
                "spec": {
                    "tls": [{"hosts": ["a.example.com"], "secretName": "generated-tls-a-example-com"}],
                    "rules": [{"host": "a.example.com"}],
                },
            }));
        }
        if url.ends_with("/certificates") {
            return client::response().json(json!({"items": [
                {"metadata": {"name": "generated-tls-a-example-com"}, "spec": {"dnsNames": ["a.example.com"]}},
                {"metadata": {"name": "other-tls"}, "spec": {"dnsNames": ["api.other.com"]}},
            ]}));
        }
        client::response().json(json!({"status": {
            "notAfter": soon,
            "conditions": [{"type": "Ready", "status": "True"}],
        }}))
    }
}

#[laravel::test(app = kubernetes_app)]
async fn kubernetes_manages_only_what_its_ingress_secures(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let writes = Arc::new(Mutex::new(Vec::new()));
    let http = client::fake().with("*", shared_namespace(Arc::clone(&writes)));
    let api = certificates().await?;
    let names: Vec<String> = api.get().await?.into_iter().map(|remote| remote.name).collect();
    assert_eq!(names, ["generated-tls-a-example-com"]);
    assert_eq!(api.sync(None).await?, 1);
    assert!(api.find("api.other.com", None).await?.is_none());
    api.renew_due(None, false).await?;
    let writes = writes.lock().map_or_else(|_| Vec::new(), |writes| writes.clone());
    assert!(
        writes
            .iter()
            .all(|body| !body.contains("api.other.com") && !body.contains("other-tls")),
        "{writes:?}"
    );
    drop(http);
    // Without the Ingress nothing is managed yet: nothing is listed.
    let _http = client::fake().with("*", client::response().status(404).json(json!({"code": 404})));
    assert_eq!(api.get().await?.len(), 0);
    Ok(())
}
