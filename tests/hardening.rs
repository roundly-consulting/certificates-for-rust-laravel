//! Wave 5a bug-hunt fixes: each test failed on the code before its fix.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use certificates_for_rust_laravel::acme::{AcmeAccount, AcmeClient, ChallengeSolver, HttpChallengeSolver};
use certificates_for_rust_laravel::data::{AcmeChallenge, IssueCertificate, StoredCertificate};
use certificates_for_rust_laravel::drivers::{
    CertificateProvider, CertificateStore, KubernetesProvider, KubernetesSettings, LocalFilesystemProvider,
};
use certificates_for_rust_laravel::{
    Certificate, CertificateStatus, CertificatesError, CertificatesServiceProvider, HasCertificates, TlsVerification,
    certificates,
};
use laravel::config::database::ConnectionConfig;
use laravel::event::Event;
use laravel::http::client::{self, Request};
use laravel::model::Updated;
use laravel::storage;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::config::Secret;
use serde_json::json;

fn on_sqlite() -> bool {
    laravel::db::default_connection().is_ok_and(|connection| connection.driver() == laravel::db::Driver::Sqlite)
}

#[laravel::test(app = common::create)]
async fn day_counts_past_the_timestamp_range_answer_instead_of_panicking(app: Application) -> laravel::Result<()> {
    let _ = &app;
    for days in [200_000_000_000_000, i64::MAX, i64::MIN] {
        Certificate::expiring(Some(days)).get().await?;
    }
    let api = certificates().await?;
    assert_eq!(api.prune(i64::MIN, None).await?, 0);
    assert_eq!(api.prune(i64::MAX, None).await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn two_first_uses_of_the_account_share_one_key(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let disk = storage::fake("local")?;
    let account = AcmeAccount::new("local", "acme/account.pem", "EC", true);
    let (first, second) = tokio::join!(account.thumbprint(), account.thumbprint());
    assert_eq!(first?, second?);
    // The stored key is the one both use.
    let stored = AcmeAccount::new("local", "acme/account.pem", "EC", false);
    assert_eq!(stored.thumbprint().await?, account.thumbprint().await?);
    disk.assert_exists("acme/account.pem").await;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_kid_is_bound_to_the_key_that_registered_it(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let _disk = storage::fake("local")?;
    let account = AcmeAccount::new("local", "acme/account.pem", "EC", true);
    let registering = account.load().await?;
    // The account key changes while the newAccount answer is on its way.
    account.generate().await?;
    account
        .set_kid("https://acme.test/directory", "https://acme.test/acct/1", &registering)
        .await?;
    // The record names the registering key, so the new key never signs under that kid.
    assert_eq!(account.kid("https://acme.test/directory").await?, None);
    Ok(())
}

fn acme_client() -> AcmeClient {
    AcmeClient::new(
        AcmeAccount::new("local", "acme/account.pem", "EC", true),
        "https://acme.test/directory",
        None,
        TlsVerification::System,
    )
}

#[laravel::test(app = common::create)]
async fn a_directory_that_is_no_directory_is_never_cached(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let _disk = storage::fake("local")?;
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let _http = client::fake().with("*", move |_: &Request| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            return client::response().body("<html>captive portal</html>");
        }
        client::response().json(json!({"newNonce": "https://acme.test/nonce"}))
    });
    let client = acme_client();
    assert!(client.directory().await.is_err());
    assert_eq!(client.directory().await?["newNonce"], "https://acme.test/nonce");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_fetched_nonce_is_spent_once(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let _disk = storage::fake("local")?;
    let nonces = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&nonces);
    let _http = client::fake().with("*", move |request: &Request| match request.url() {
        "https://acme.test/directory" => client::response().json(json!({
            "newNonce": "https://acme.test/nonce",
            "newAccount": "https://acme.test/acct",
            "newOrder": "https://acme.test/order",
        })),
        "https://acme.test/nonce" => {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            client::response().header("Replay-Nonce", &format!("nonce-{n}"))
        }
        // Replies without a Replay-Nonce: the next request needs a fresh one.
        "https://acme.test/acct" => client::response()
            .status(201)
            .header("Location", "https://acme.test/acct/1")
            .json(json!({})),
        _ => client::response().status(201).json(json!({
            "status": "pending",
            "authorizations": [],
            "finalize": "https://acme.test/finalize/1",
        })),
    });
    let client = acme_client();
    client.register_account().await?;
    let _ = client.new_order(&["example.com".to_owned()]).await;
    assert_eq!(nonces.load(Ordering::SeqCst), 2, "one fresh nonce per signed request");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_root_challenge_path_writes_at_the_disk_root(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let disk = storage::fake("local")?;
    let challenge = AcmeChallenge {
        kind: "http-01".to_owned(),
        domain: "example.com".to_owned(),
        token: "tok".to_owned(),
        key_authorization: "tok.thumb".to_owned(),
        authorization_url: "a".to_owned(),
        challenge_url: "c".to_owned(),
    };
    HttpChallengeSolver::new("local", "/").solve(&challenge).await?;
    disk.assert_exists("tok").await;
    Ok(())
}

/// A driver that takes its time: an issuance a caller gives up on.
#[derive(Debug, Default)]
struct Slow;

#[async_trait]
impl CertificateProvider for Slow {
    async fn get(&self) -> Result<Vec<certificates_for_rust_laravel::data::RemoteCertificate>, CertificatesError> {
        Ok(Vec::new())
    }

    async fn exists(&self, _name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        Ok(false)
    }

    async fn generate(&self, _name: &str, _domain: &str) -> Result<(), CertificatesError> {
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(())
    }
}

fn slow_app() -> Application {
    common::configure_with(CertificatesServiceProvider::new().driver("slow", Arc::new(Slow))).create()
}

#[laravel::test(app = slow_app)]
async fn an_abandoned_issuance_releases_its_lock(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = certificates().await?;
    let abandoned = tokio::time::timeout(
        Duration::from_millis(200),
        api.issue(IssueCertificate::new("slow.example.com").using("slow")),
    )
    .await;
    assert!(abandoned.is_err(), "the issuance was still running");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let lock = laravel::cache::lock("certificates:generate:generated-tls-slow-example-com", 10.seconds())?;
    assert!(lock.acquire().await?, "the lock was left held");
    lock.release().await?;
    Ok(())
}

/// A driver whose every issuance fails.
#[derive(Debug, Default)]
struct Broken;

#[async_trait]
impl CertificateProvider for Broken {
    async fn get(&self) -> Result<Vec<certificates_for_rust_laravel::data::RemoteCertificate>, CertificatesError> {
        Ok(Vec::new())
    }

    async fn exists(&self, _name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        Ok(false)
    }

    async fn generate(&self, _name: &str, _domain: &str) -> Result<(), CertificatesError> {
        Err(CertificatesError::Driver("backend down".to_owned()))
    }
}

fn broken_app() -> Application {
    common::configure_with(CertificatesServiceProvider::new().driver("broken", Arc::new(Broken))).create()
}

#[laravel::test(app = broken_app)]
async fn the_sweep_reports_a_failure_as_the_row_it_left(app: Application) -> laravel::Result<()> {
    let _ = &app;
    Certificate::factory().expiring(5).driver("broken").create().await?;
    let report = certificates().await?.renew_due(None, false).await?;
    assert_eq!(report.failed.len(), 1);
    let failed = &report.failed[0].certificate;
    assert_eq!(failed.status, CertificateStatus::Failed);
    assert_eq!(failed.last_error.as_deref(), Some("backend down"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_ingress_reply_that_is_no_object_is_an_error_not_a_panic(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let _http = client::fake().with("*", |request: &Request| {
        if request.method().as_str() == "GET" {
            return client::response().json(json!(["not", "an", "ingress"]));
        }
        client::response().json(json!({"ok": true}))
    });
    let provider = KubernetesProvider::new(KubernetesSettings {
        base_url: "https://k8s.test/".to_owned(),
        token: Secret::new("test-token"),
        token_path: None,
        namespace: "apps".to_owned(),
        ingress_name: "app-ingress".to_owned(),
        service_name: Some("app-service".to_owned()),
        service_port: 8080,
        issuer: "letsencrypt".to_owned(),
        issuer_kind: "Issuer".to_owned(),
        ingress_class: "nginx".to_owned(),
        verify: TlsVerification::System,
    });
    let error = provider.generate("generated-tls-a-com", "a.com").await.unwrap_err();
    assert!(matches!(error, CertificatesError::KubernetesApi { .. }), "{error}");
    Ok(())
}

/// The host's own store: material in memory.
#[derive(Debug, Default)]
struct MemoryStore(Mutex<HashMap<String, StoredCertificate>>);

#[async_trait]
impl CertificateStore for MemoryStore {
    async fn put(&self, name: &str, material: &StoredCertificate) -> Result<(), CertificatesError> {
        if let Ok(mut held) = self.0.lock() {
            held.insert(name.to_owned(), material.clone());
        }
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Option<StoredCertificate>, CertificatesError> {
        Ok(self.0.lock().ok().and_then(|held| held.get(name).cloned()))
    }

    async fn exists(&self, name: &str) -> Result<bool, CertificatesError> {
        Ok(self.0.lock().is_ok_and(|held| held.contains_key(name)))
    }

    async fn delete(&self, name: &str) -> Result<(), CertificatesError> {
        if let Ok(mut held) = self.0.lock() {
            held.remove(name);
        }
        Ok(())
    }

    async fn names(&self) -> Result<Vec<String>, CertificatesError> {
        Ok(self
            .0
            .lock()
            .map_or_else(|_| Vec::new(), |held| held.keys().cloned().collect()))
    }
}

#[laravel::test]
async fn a_driver_keeps_material_in_the_hosts_own_store() -> laravel::Result<()> {
    let store = Arc::new(MemoryStore::default());
    let driver = LocalFilesystemProvider::new(Arc::clone(&store), true, 30);
    let app = common::configure_with(CertificatesServiceProvider::new().driver("memory", Arc::new(driver))).create();
    app.scope(async || {
        let row = certificates()
            .await?
            .issue(IssueCertificate::new("mem.example.com").using("memory"))
            .await?;
        assert_eq!(row.status, CertificateStatus::Issued);
        assert!(store.exists("generated-tls-mem-example-com").await?);
        laravel::Result::Ok(())
    })
    .await
}

static UPDATES: AtomicUsize = AtomicUsize::new(0);

async fn count_update(_event: Event<Updated<Certificate>>) -> laravel::Result<()> {
    UPDATES.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

fn counting_updates() -> Application {
    common::configure()
        .with_events(|events, _| {
            events.listen(count_update);
        })
        .create()
}

#[laravel::test(app = counting_updates)]
async fn pruning_fires_an_update_per_row(app: Application) -> laravel::Result<()> {
    Certificate::factory().expired().driver("array").create().await?;
    Certificate::factory().failed().driver("array").create().await?;
    app.travel(40.days());
    UPDATES.store(0, Ordering::SeqCst);
    assert_eq!(certificates().await?.prune(30, None).await?, 2);
    assert_eq!(UPDATES.load(Ordering::SeqCst), 2);
    Ok(())
}

/// A second, empty in-memory registry (`certs`), migrated.
async fn certs_connection(app: &Application) {
    laravel::db::manager().add_connection("certs", ConnectionConfig::new("sqlite::memory:"));
    app.command("migrate --database=certs --force")
        .await
        .assert_successful();
}

fn registry_on_certs() -> Application {
    common::configure()
        .with_env("CERTIFICATES_DB_CONNECTION", "certs")
        .create()
}

#[laravel::test(app = registry_on_certs)]
async fn an_owner_reads_its_certificates_on_the_registry_connection(app: Application) -> laravel::Result<()> {
    if !on_sqlite() {
        return Ok(()); // a second in-memory database
    }
    certs_connection(&app).await;
    let team = common::team().await?;
    team.request_certificate("team.example.com", Some("array")).await?;
    assert_eq!(team.active_certificates().await?.len(), 1);
    assert!(team.has_certificate_for("team.example.com").await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_renewal_claims_the_row_where_it_was_read(app: Application) -> laravel::Result<()> {
    if !on_sqlite() {
        return Ok(()); // a second in-memory database
    }
    certs_connection(&app).await;
    let row = laravel::db::using_connection("certs", async {
        Certificate::factory().issued().driver("array").create().await
    })
    .await?;
    let read = Certificate::query()
        .connection("certs")
        .filter(Certificate::id.eq(row.id))
        .first()
        .await?
        .unwrap_or_else(|| panic!("no row"));
    let renewed = certificates().await?.renew(read.into()).await?;
    assert_eq!(renewed.status, CertificateStatus::Renewed);
    Ok(())
}
