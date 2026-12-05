//! Owners keyed by UUID or ULID (`CERTIFICATES_KEY_TYPE=uuid|ulid`), built with the `uuid-keys` /
//! `ulid-keys` feature: `cargo test --features sqlite,uuid-keys --test string_keys`.

#![cfg(any(feature = "uuid-keys", feature = "ulid-keys"))]

mod common;

use certificates_for_rust_laravel::data::IssueCertificate;
use certificates_for_rust_laravel::{
    Certificate, CertificatesConfig, CertificatesError, ModelRef, RefKey, certificates, owner_key_type,
};
use laravel::testing::prelude::*;

fn keyed() -> Application {
    common::configure()
        .with_envs([
            ("CERTIFICATES_KEY_TYPE", owner_key_type().to_owned()),
            ("CERTIFICATES_ALERTS_NOTIFIABLE", format!("team:{}", key())),
        ])
        .create()
}

fn key() -> String {
    if owner_key_type() == "uuid" {
        "0193b6a2-6f1e-7c3a-9d2b-4c5e6f708192".to_owned()
    } else {
        "01HZY3M5Q8V2N4K6R9T0W1X2Y3".to_owned()
    }
}

#[laravel::test(app = keyed)]
async fn a_string_keyed_owner_is_stored_and_read_back(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let team = ModelRef::new("team", key());
    let issued = certificates()
        .await?
        .issue(IssueCertificate::new("example.com").owner(team.clone()))
        .await?;
    assert_eq!(issued.owner(), Some(team.clone()));
    let stored = Certificate::query()
        .filter(Certificate::id.eq(issued.id))
        .first()
        .await?
        .unwrap_or_else(|| panic!("stored"));
    assert_eq!(stored.owner(), Some(team.clone()));
    assert_eq!(CertificatesConfig::current().alerts_notifiable(), Some(team));

    for odd in [RefKey::Int(7), RefKey::String("abc".into())] {
        let refused = certificates()
            .await?
            .issue(IssueCertificate::new("example.org").owner(ModelRef::new("team", odd)))
            .await;
        assert!(
            matches!(refused, Err(CertificatesError::InvalidOwner { .. })),
            "{refused:?}"
        );
    }
    Ok(())
}

#[test]
fn another_key_type_stops_the_boot() {
    for value in ["bigint", if owner_key_type() == "uuid" { "ulid" } else { "uuid" }] {
        let booted = std::panic::catch_unwind(|| {
            let app = common::configure().with_env("CERTIFICATES_KEY_TYPE", value).create();
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            runtime.map(|runtime| runtime.block_on(app.boot()))
        });
        assert!(!matches!(booted, Ok(Ok(Ok(())))), "{value} booted");
    }
}
