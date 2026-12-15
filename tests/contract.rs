//! The PHP twin's contract fixtures: the registry schema, certificate parsing and expiry
//! verdicts, names and the hostname rule, ACME signing, the Kubernetes wire, the statuses and
//! the expiry check's verdicts.

mod common;

use alerts_for_rust_laravel::CheckResult;
use certificates_for_rust_laravel::acme::{AccountKey, AcmeAccount, Jws, Payload};
use certificates_for_rust_laravel::data::{AcmeChallenge, StoredCertificate};
use certificates_for_rust_laravel::drivers::{CertificateProvider, KubernetesProvider, KubernetesSettings};
use certificates_for_rust_laravel::support::domain::ValidDomain;
use certificates_for_rust_laravel::support::{mapper, name};
use certificates_for_rust_laravel::{Certificate, CertificateExpiryCheck, CertificateStatus, TlsVerification};
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::jose::json::JsonObject;
use crypto_for_rust_laravel::signature::keys::{EcKey, RsaKey};
use enums_for_rust_laravel::Helpers as _;
use laravel::http::client::{self, Request};
use laravel::model::update;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::config::Secret;
use package_toolkit_for_rust_laravel::locale;
use serde_json::{Value, json};

fn utc(text: &str) -> Timestamp {
    text.parse().unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn zulu(at: Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[laravel::test(app = common::create)]
async fn the_schema_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    // The golden is the PHP twin's SQLite schema; the PostgreSQL leg checks behaviour only.
    if laravel::db::default_connection()?.driver() != laravel::db::Driver::Sqlite {
        return Ok(());
    }
    testing_for_rust_laravel::schema::assert_matches_golden(
        common::DIR,
        "contract/schema.sqlite.json",
        &["certificates"],
    )
    .await
}

// The framework's test harness wants an async fn.
#[allow(clippy::unused_async)]
#[laravel::test(app = common::create)]
async fn certificates_parse_as_in_the_php_twin(app: Application) -> laravel::Result<()> {
    let golden = common::golden("parsing.json");
    for case in golden["certificates"].as_array().into_iter().flatten() {
        let pem = case["pem"].as_str().unwrap_or_default();
        let parsed = mapper::parse(pem).unwrap_or_else(|error| panic!("{}: {error}", case["name"]));
        let label = &case["name"];
        assert_eq!(zulu(parsed.not_before), case["not_before"], "{label} not_before");
        assert_eq!(zulu(parsed.not_after), case["not_after"], "{label} not_after");
        assert_eq!(parsed.common_name, case["common_name"], "{label} common_name");
        assert_eq!(
            json!(parsed.subject_alt_names),
            case["subject_alt_names"],
            "{label} sans"
        );
        assert_eq!(json!(parsed.issuer), case["issuer"], "{label} issuer");
        assert_eq!(json!(parsed.serial), case["serial"], "{label} serial");
        assert_eq!(json!(parsed.fingerprint), case["fingerprint"], "{label} fingerprint");
        assert_eq!(json!(parsed.self_signed), case["self_signed"], "{label} self_signed");
        for (at, expired) in case["expired_at"].as_object().into_iter().flatten() {
            app.travel_to(utc(at));
            assert_eq!(json!(parsed.is_expired()), *expired, "{label} expired at {at}");
        }
    }
    for case in golden["unparseable"].as_array().into_iter().flatten() {
        let error = mapper::parse(case["input"].as_str().unwrap_or_default()).map(|_| ());
        assert_eq!(
            error.err().map_or(Value::Null, |error| Value::from(error.to_string())),
            case["error"],
            "{case}"
        );
    }
    for case in golden["full_chains"].as_array().into_iter().flatten() {
        let stored = StoredCertificate::new(case["certificate"].as_str().unwrap_or_default(), "key")
            .with_chain(case["chain"].as_str().map(str::to_owned));
        assert_eq!(stored.full_chain_pem(), case["full_chain"], "{case}");
    }
    Ok(())
}

#[test]
fn names_and_hostnames_follow_the_php_twin() {
    let golden = common::golden("names.json");
    for set in golden["names"].as_array().into_iter().flatten() {
        // A null prefix is the configured default.
        let prefix = set["prefix"].as_str().unwrap_or("generated-tls-");
        for case in set["names"].as_array().into_iter().flatten() {
            let domain = case["domain"].as_str().unwrap_or_default();
            assert_eq!(
                name::certificate_name(prefix, domain),
                case["name"],
                "{prefix:?} {domain}"
            );
        }
    }
    let rule = ValidDomain::new();
    let strict = ValidDomain::without_wildcard();
    for case in golden["domains"].as_array().into_iter().flatten() {
        let domain = case["domain"].as_str().unwrap_or_default();
        assert_eq!(json!(rule.passes(domain)), case["valid"], "{domain}");
        assert_eq!(
            json!(strict.passes(domain)),
            case["valid_without_wildcard"],
            "{domain} strict"
        );
    }
    for case in golden["challenges"].as_array().into_iter().flatten() {
        let token = case["token"].as_str().unwrap_or_default();
        let challenge = AcmeChallenge {
            kind: "dns-01".to_owned(),
            domain: case["domain"].as_str().unwrap_or_default().to_owned(),
            token: token.to_owned(),
            key_authorization: format!("{token}.thumbprint"),
            authorization_url: "https://acme.test/authz/1".to_owned(),
            challenge_url: "https://acme.test/chall/1".to_owned(),
        };
        assert_eq!(challenge.key_authorization, case["key_authorization"]);
        assert_eq!(challenge.http_path(), case["http_path"]);
        assert_eq!(challenge.dns_record_name(), case["dns_record_name"]);
        assert_eq!(challenge.dns_record_value(), case["dns_record_value"]);
    }
}

fn account_key(kind: &str, pem: &str) -> AccountKey {
    match kind {
        "rsa" => AccountKey::Rsa(RsaKey::private(pem.as_bytes()).unwrap_or_else(|error| panic!("{error}"))),
        _ => AccountKey::Ec(EcKey::private(pem.as_bytes()).unwrap_or_else(|error| panic!("{error}"))),
    }
}

fn object(text: &str) -> JsonObject {
    JsonObject::parse(text).unwrap_or_else(|| panic!("{text}"))
}

fn flattened(jws: &crypto_for_rust_laravel::jose::FlattenedJws) -> Value {
    json!({"protected": jws.protected, "payload": jws.payload, "signature": jws.signature})
}

#[laravel::test(app = common::create)]
async fn acme_requests_sign_as_in_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let golden = common::golden("acme.json");
    let mut rsa = None;
    let mut ec_pem = String::new();
    for case in golden["keys"].as_array().into_iter().flatten() {
        let kind = case["type"].as_str().unwrap_or_default();
        let pem = case["pem"].as_str().unwrap_or_default();
        let key = account_key(kind, pem);
        assert_eq!(key.algorithm(), case["algorithm"], "{kind}");
        assert_eq!(
            serde_json::to_value(key.jwk()).ok(),
            Some(case["jwk"].clone()),
            "{kind}"
        );
        assert_eq!(
            key.jwk().thumbprint(HashAlgorithm::Sha256),
            case["thumbprint"],
            "{kind}"
        );
        if kind == "rsa" {
            rsa = Some(key);
        } else {
            ec_pem = pem.to_owned();
        }
    }
    let rsa = rsa.unwrap_or_else(|| panic!("no rsa key"));
    let payloads = [
        ("post-as-get", Payload::Empty),
        ("challenge-response", Payload::Object(JsonObject::new())),
        (
            "new-account",
            Payload::Object(object(
                r#"{"termsOfServiceAgreed":true,"contact":["mailto:ops@example.com"]}"#,
            )),
        ),
        (
            "new-order",
            Payload::Object(object(
                r#"{"identifiers":[{"type":"dns","value":"example.com"},{"type":"dns","value":"*.example.com"}]}"#,
            )),
        ),
        ("finalize", Payload::Object(object(r#"{"csr":"MIIBAA-_x"}"#))),
        (
            "unicode",
            Payload::Object(object(r#"{"contact":["mailto:ján@example.com/x"]}"#)),
        ),
    ];
    let signed = golden["signed_with_kid"].as_array().cloned().unwrap_or_default();
    assert_eq!(signed.len(), payloads.len());
    for ((name, payload), case) in payloads.iter().zip(&signed) {
        assert_eq!(case["name"], *name);
        let jws = Jws
            .sign_with_kid(
                &certificates_for_rust_laravel::acme::protected("fixed-nonce", "https://acme.test/order/1"),
                payload,
                &rsa,
                "https://acme.test/acct/1",
            )
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(flattened(&jws), case["jws"], "{name}");
    }
    let with_jwk = Jws
        .sign_with_jwk(
            &certificates_for_rust_laravel::acme::protected("fixed-nonce", "https://acme.test/new-acct"),
            &Payload::Object(object(r#"{"termsOfServiceAgreed":true}"#)),
            &rsa,
            &rsa.jwk(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(flattened(&with_jwk), golden["signed_with_jwk"]);

    let disk = storage::fake("local")?;
    disk.put("acme/account.pem", ec_pem).await?;
    let account = AcmeAccount::new("local", "acme/account.pem", "ec", false);
    let key = account.load().await?;
    for (index, case) in golden["kids"].as_array().into_iter().flatten().enumerate() {
        let directory = case["directory"].as_str().unwrap_or_default();
        account
            .set_kid(directory, &format!("https://acme.test/acct/{}", index + 1), &key)
            .await?;
        let path = account.kid_path(directory);
        assert_eq!(path, case["path"]);
        let record = String::from_utf8(disk.get(&path).await?.to_vec()).unwrap_or_default();
        assert_eq!(record, case["record"], "{directory}");
        // A fresh account reads the record back (and checks it is for this key).
        let fresh = AcmeAccount::new("local", "acme/account.pem", "ec", false);
        assert_eq!(
            fresh.kid(directory).await?,
            Some(format!("https://acme.test/acct/{}", index + 1))
        );
    }
    Ok(())
}

fn kubernetes() -> KubernetesProvider {
    KubernetesProvider::new(KubernetesSettings {
        base_url: "https://k8s.test".to_owned(),
        token: Secret::new("test-token"),
        token_path: None,
        namespace: "apps".to_owned(),
        ingress_name: "app-ingress".to_owned(),
        service_name: Some("app-service".to_owned()),
        service_port: 8080,
        issuer: "letsencrypt".to_owned(),
        issuer_kind: "ClusterIssuer".to_owned(),
        ingress_class: "nginx".to_owned(),
        verify: TlsVerification::Disabled,
    })
}

fn wire(request: &Request) -> Value {
    json!({
        "method": request.method().as_str(),
        "url": request.url(),
        "content_type": request.header("content-type"),
        "body": serde_json::from_slice::<Value>(request.body()).unwrap_or(Value::Null),
    })
}

#[laravel::test(app = common::create)]
async fn the_kubernetes_wire_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let golden = common::golden("kubernetes.json");
    app.travel_to(utc(golden["now"].as_str().unwrap_or_default()));
    for case in golden["statuses"].as_array().into_iter().flatten() {
        let code = u16::try_from(case["http_status"].as_u64().unwrap_or(200)).unwrap_or(200);
        let body = case["body"].clone();
        let _http = client::fake().with("*", client::response().status(code).json(body));
        let report = kubernetes()
            .status("generated-tls-a-com", "a.com")
            .await?
            .unwrap_or_else(|| panic!("no report for {}", case["name"]));
        let label = &case["name"];
        assert_eq!(report.status.as_str(), case["status"], "{label}");
        assert_eq!(json!(report.expires_at.map(zulu)), case["expires_at"], "{label}");
        // PHP hands a numeric issuer back as it is; the typed report holds its text.
        let issuer = match &case["issuer"] {
            Value::Number(number) => Value::from(number.to_string()),
            other => other.clone(),
        };
        assert_eq!(json!(report.issuer), issuer, "{label}");
    }

    // Only what the managed Ingress secures is listed: `other-tls` is another app's.
    let _http = client::fake().with("*", |request: &Request| {
        if request.url().contains("/ingresses/") {
            let secrets = ["one", "two", "three", "four"].map(|name| json!({"secretName": name}));
            return client::response().json(json!({"metadata": {"name": "app-ingress"}, "spec": {"tls": secrets}}));
        }
        client::response().json(json!({"items": [
            {"metadata": {"name": "one"}, "spec": {"dnsNames": ["a.com", "b.com"], "commonName": "cn.com"}},
            {"metadata": {"name": "two"}, "spec": {"commonName": "cn.com"}},
            {"metadata": {"name": "three"}, "spec": []},
            {"spec": {"dnsNames": ["x.com"]}},
            {"metadata": {"name": "four"}, "spec": {"dnsNames": []}},
            {"metadata": {"name": "other-tls"}, "spec": {"dnsNames": ["api.other.com"]}},
        ]}))
    });
    let listed: Vec<Value> = kubernetes()
        .get()
        .await?
        .into_iter()
        .map(|remote| json!({"name": remote.name, "domain": remote.domain}))
        .collect();
    assert_eq!(Value::Array(listed), golden["listed"]);

    for case in golden["writes"].as_array().into_iter().flatten() {
        let current = case["current"].clone();
        let http = client::fake().with("*", move |request: &Request| {
            if request.method().as_str() != "GET" {
                client::response().json(json!({"ok": true}))
            } else if current.is_null() {
                client::response()
                    .status(404)
                    .json(json!({"kind": "Status", "code": 404}))
            } else {
                client::response().json(current.clone())
            }
        });
        let domains: Vec<String> = serde_json::from_value(case["domains"].clone()).unwrap_or_default();
        kubernetes()
            .generate_many(case["secret"].as_str().unwrap_or_default(), &domains)
            .await?;
        let sent: Vec<Value> = http
            .sent()
            .iter()
            .filter(|request| request.method().as_str() != "GET")
            .map(wire)
            .collect();
        assert_eq!(Value::Array(sent), case["requests"], "{}", case["name"]);
    }
    Ok(())
}

#[allow(clippy::unused_async)]
#[laravel::test(app = common::create)]
async fn the_statuses_match_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let golden = common::golden("statuses.json");
    let cases = golden["statuses"].as_array().cloned().unwrap_or_default();
    assert_eq!(cases.len(), CertificateStatus::cases().len());
    for (status, case) in CertificateStatus::cases().iter().zip(&cases) {
        locale::set("en");
        let label = status.label();
        locale::set("sk");
        let label_sk = status.label();
        locale::set("en");
        let transitions: Vec<&str> = status.allowed_transitions().iter().map(|to| to.as_str()).collect();
        assert_eq!(
            json!({
                "value": status.as_str(),
                "label": label,
                "label_sk": label_sk,
                "color": status.color().unwrap_or_default(),
                "active": status.is_active(),
                "terminal": status.is_terminal(),
                "transitions": transitions,
            }),
            *case
        );
    }
    Ok(())
}

fn normalized(result: &CheckResult, ids: &[(i64, String)]) -> Value {
    fn swap(meta: &mut serde_json::Map<String, Value>, ids: &[(i64, String)]) {
        if let Some(id) = meta.get("certificate_id").and_then(Value::as_i64)
            && let Some((_, name)) = ids.iter().find(|(key, _)| *key == id)
        {
            meta.insert("certificate_id".to_owned(), Value::from(name.clone()));
        }
        if let Some(Value::Array(affected)) = meta.get_mut("affected") {
            for row in affected {
                if let Value::Object(row) = row {
                    swap(row, ids);
                }
            }
        }
    }
    let mut meta = result.meta.clone();
    swap(&mut meta, ids);
    Value::Object(meta)
}

fn verdict(result: &CheckResult, ids: &[(i64, String)]) -> Value {
    json!({"status": result.status.as_str(), "message": result.message, "meta": normalized(result, ids)})
}

fn expected(case: &Value) -> Value {
    // PHP writes an empty meta array as `[]`.
    let meta = if case["meta"] == json!([]) {
        json!({})
    } else {
        case["meta"].clone()
    };
    json!({"status": case["status"], "message": case["message"], "meta": meta})
}

#[laravel::test(app = common::create)]
async fn the_expiry_check_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let golden = common::golden("alerts.json");
    let now = utc(golden["now"].as_str().unwrap_or_default());
    app.travel_to(now);
    let mut ids: Vec<(i64, String)> = Vec::new();
    for (name, row) in golden["certificates"].as_object().into_iter().flatten() {
        let status = CertificateStatus::from_value(row["status"].as_str().unwrap_or_default())
            .unwrap_or_else(|| panic!("{row}"));
        let expires_at = row["expires_in_days"].as_i64().map(|days| {
            now.checked_add(SignedDuration::from_hours(days * 24 + 3))
                .unwrap_or_else(|error| panic!("{error}"))
        });
        let certificate = Certificate::factory()
            .state({
                let name = name.clone();
                move |definition, _| {
                    definition
                        .name(format!("generated-tls-{name}-example-com"))
                        .domain(format!("{name}.example.com"))
                        .driver("array")
                        .status(status)
                        .expires_at(expires_at)
                }
            })
            .create()
            .await?;
        ids.push((certificate.id, name.clone()));
    }
    let id = |name: &str| ids.iter().find(|(_, key)| key == name).map_or(0, |(id, _)| *id);

    let mut results = golden["results"].as_array().cloned().unwrap_or_default().into_iter();
    for language in ["en", "sk"] {
        locale::set(language);
        for (key, name) in &ids {
            let case = results.next().unwrap_or_default();
            assert_eq!(case["certificate"], *name);
            let result = CertificateExpiryCheck::new()
                .certificate(*key)
                .evaluate_now()
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(verdict(&result, &ids), expected(&case), "{language} {name}");
        }
        let case = results.next().unwrap_or_default();
        let missing = CertificateExpiryCheck::new()
            .certificate(999_999)
            .evaluate_now()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(verdict(&missing, &ids), expected(&case), "{language} missing");
        let case = results.next().unwrap_or_default();
        let narrow = CertificateExpiryCheck::new()
            .certificate(id("warning"))
            .warning_days(5)
            .critical_days(2)
            .evaluate_now()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(verdict(&narrow, &ids), expected(&case), "{language} narrowed");
    }

    let registry = golden["registry"].as_array().cloned().unwrap_or_default();
    for (index, language) in ["en", "sk"].into_iter().enumerate() {
        locale::set(language);
        let result = CertificateExpiryCheck::new()
            .evaluate_now()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            verdict(&result, &ids),
            expected(&registry[index]),
            "registry {language}"
        );
    }
    locale::set("en");
    for name in ["failed", "expired", "lapsed", "today", "one-day", "renewing-lapsed"] {
        update!(Certificate::query().filter(Certificate::id.eq(id(name))) { deleted_at: Some(now) }).await?;
    }
    let result = CertificateExpiryCheck::new()
        .evaluate_now()
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(verdict(&result, &ids), expected(&registry[2]), "warning only");
    Certificate::query().delete().await?;
    let result = CertificateExpiryCheck::new()
        .evaluate_now()
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(verdict(&result, &ids), expected(&registry[3]), "empty");
    Ok(())
}
