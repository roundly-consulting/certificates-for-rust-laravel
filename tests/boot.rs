//! Boot checks: the provider wires its pieces, and invalid settings stop the application.

mod common;

use alerts_for_rust_laravel::health;
use certificates_for_rust_laravel::support::tls::TlsVerification;
use certificates_for_rust_laravel::{
    CertificateExpiryCheck, CertificatesApi, CertificatesConfig, CertificatesServiceProvider, certificates,
};
use laravel::testing::prelude::*;

#[laravel::test]
async fn the_test_application_boots() {
    common::configure()
        .create()
        .boot()
        .await
        .unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn an_invalid_setting_stops_the_boot() {
    for (key, value) in [
        ("CERTIFICATES_KEY_TYPE", "uuid"),
        ("CERTIFICATES_KEY_TYPE", "nope"),
        ("CERTIFICATES_TABLE", "tls"),
        ("CERTIFICATES_ACME_KEY_TYPE", "DSA"),
        ("CERTIFICATES_ALERTS_NOTIFIABLE", "App\\Models\\Team"),
        ("CERTIFICATES_ALERTS_NOTIFIABLE", "team:07"),
        ("CERTIFICATES_ALERTS_NOTIFIABLE", "team:+7"),
        ("CERTIFICATES_ALERTS_CHANNELS", " , "),
        ("CERTIFICATES_RENEW_THRESHOLD_DAYS", "0"),
        ("CERTIFICATES_FS_SELF_SIGNED", "maybe"),
        // No solver registered under this key: refused at boot, not on the first issuance.
        ("CERTIFICATES_ACME_SOLVER", "nope"),
    ] {
        let booted = std::panic::catch_unwind(|| {
            let app = common::configure().with_env(key, value).create();
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            runtime.map(|runtime| runtime.block_on(app.boot()))
        });
        let failed = !matches!(booted, Ok(Ok(Ok(()))));
        assert!(failed, "{key}={value} booted");
    }
}

#[laravel::test(app = common::create)]
async fn the_expiry_check_is_registered(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let keys: Vec<String> = health().await?.all().iter().map(|check| check.key()).collect();
    assert!(keys.contains(&CertificateExpiryCheck::KEY.to_owned()), "{keys:?}");
    Ok(())
}

fn configured() -> Application {
    common::configure()
        .with_envs([
            ("CERTIFICATES_ALERTS_NOTIFIABLE", "team:7".to_owned()),
            ("CERTIFICATES_ALERTS_CHANNELS", "mail, slack ,".to_owned()),
            ("CERTIFICATES_DB_CONNECTION", String::new()),
            ("CERTIFICATES_K8S_CA_PATH", "/etc/ca.pem".to_owned()),
        ])
        .create()
}

#[allow(clippy::unused_async)] // The test harness wants an async fn.
#[laravel::test(app = configured)]
async fn settings_read_as_in_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let config = CertificatesConfig::current();
    assert_eq!(config.alerts_channels(), ["mail", "slack"]);
    assert_eq!(
        config.alerts_notifiable(),
        Some(package_toolkit_for_rust_laravel::reference::ModelRef::new("team", 7))
    );
    assert!(config.connection().is_none());
    assert_eq!(config.default_driver(), "array");
    assert_eq!(config.k8s_ca_path, TlsVerification::Bundle("/etc/ca.pem".to_owned()));
    assert!(format!("{config:?}").contains("CertificatesConfig"));
    Ok(())
}

fn blank_prefix_and_ca() -> Application {
    common::configure()
        .with_envs([
            ("CERTIFICATES_NAME_PREFIX", String::new()),
            ("CERTIFICATES_K8S_CA_PATH", String::new()),
        ])
        .create()
}

#[laravel::test(app = blank_prefix_and_ca)]
async fn a_blank_prefix_gives_bare_names_and_a_blank_ca_the_system_roots(app: Application) -> laravel::Result<()> {
    let _ = &app;
    assert_eq!(
        certificates().await?.certificate_name("shop.example.com"),
        "shop-example-com"
    );
    assert_eq!(CertificatesConfig::current().k8s_ca_path, TlsVerification::System);
    Ok(())
}

#[allow(clippy::unused_async)] // The test harness wants an async fn.
#[laravel::test(app = common::create)]
async fn unset_prefix_and_ca_take_their_defaults(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let config = CertificatesConfig::current();
    assert_eq!(config.name_prefix, "generated-tls-");
    assert_eq!(
        config.k8s_ca_path,
        TlsVerification::Bundle("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".to_owned())
    );
    Ok(())
}

#[test]
fn tls_settings_parse_as_php_booleans() {
    for (value, expected) in [
        ("", TlsVerification::System),
        (" TRUE ", TlsVerification::System),
        ("yes", TlsVerification::System),
        ("off", TlsVerification::Disabled),
        ("0", TlsVerification::Disabled),
        ("/ca.pem", TlsVerification::Bundle("/ca.pem".to_owned())),
    ] {
        assert_eq!(TlsVerification::parse(value), expected, "{value:?}");
        assert_eq!(value.parse::<TlsVerification>().ok(), Some(expected.clone()));
        assert_eq!(TlsVerification::from(value), expected);
    }
    assert!(!TlsVerification::Disabled.verifies());
    assert_eq!(TlsVerification::System.to_string(), "true");
    assert_eq!(TlsVerification::Disabled.to_string(), "false");
    assert_eq!(TlsVerification::Bundle("x".to_owned()).to_string(), "x");
}

#[test]
fn the_provider_lists_its_extensions() {
    let provider = CertificatesServiceProvider::new();
    assert!(format!("{provider:?}").contains("CertificatesServiceProvider"));
}

#[tokio::test]
async fn outside_an_application_the_api_is_an_error_not_a_panic() {
    use certificates_for_rust_laravel::{CertificatesManager, drivers::Drivers};

    assert!(certificates_for_rust_laravel::certificates().await.is_err());
    let manager = CertificatesManager::new(Drivers::default());
    let found = manager.find("example.com", None).await.map(|_| ());
    let expiring = manager.expiring(None, None).await.map(|_| ());
    let driver = manager.driver(None).map(|_| ());
    for outcome in [found, expiring, driver] {
        let error = outcome.expect_err("no application");
        assert!(
            error.to_string().contains("running Laravel Rust application"),
            "{error}"
        );
    }
}
