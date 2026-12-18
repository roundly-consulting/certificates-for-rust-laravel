//! Host fixtures (a `Team` that owns certificates and receives alerts, and its `User`s) and the
//! test application.

#![allow(dead_code)]

use alerts_for_rust_laravel::{AlertOwner, AlertsServiceProvider, SoftDeletable};
use certificates_for_rust_laravel::CertificatesServiceProvider;
use laravel::foundation::ApplicationBuilder;
use laravel::mail::Address;
use laravel::model::{create, model};
use laravel::notification::ReceivesMail;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

laravel::db::migrations!(fn fixture_migrations = "tests/migrations");

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

#[model(morph = "team")]
pub struct Team {
    pub id: i64,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[model(morph = "user")]
pub struct User {
    pub id: i64,
    pub team_id: Option<i64>,
    pub email: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl ReceivesMail for User {
    fn mail_address(&self) -> Option<Address> {
        self.email.as_deref().map(Address::new)
    }
}

/// Soft-deleted, as a PHP model with `SoftDeletes`; the model doesn't map the column.
impl SoftDeletable for Team {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

#[async_trait]
impl AlertOwner for Team {
    type Recipient = User;

    async fn alert_recipients(&self, _group: Option<&str>) -> laravel::Result<Vec<User>> {
        User::query()
            .filter(User::team_id.eq(self.id))
            .order_by(User::id)
            .get()
            .await
    }
}

// The fixture team has an integer key: a `uuid-keys` / `ulid-keys` build stores other keys.
#[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
impl certificates_for_rust_laravel::HasCertificates for Team {}

/// The application with `provider`, on SQLite in memory (or `DB_CONNECTION` / `DATABASE_URL`).
pub fn configure_with(provider: CertificatesServiceProvider) -> ApplicationBuilder {
    testing_for_rust_laravel::app::configure(DIR, AlertsServiceProvider::new().owner::<Team>())
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_envs([
            (
                "DB_CONNECTION",
                std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
            ),
            (
                "DATABASE_URL",
                std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
            ),
            ("CERTIFICATES_DRIVER", "array".to_owned()),
            ("CACHE_STORE", "memory".to_owned()),
        ])
        .with_migrations(fixture_migrations())
        .refresh_database()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(CertificatesServiceProvider::new())
}

pub fn create() -> Application {
    configure().create()
}

/// 2026-10-02 08:00:00 UTC, the contract scenarios' clock.
pub fn contract_now() -> Timestamp {
    "2026-10-02T08:00:00Z".parse().unwrap_or_default()
}

pub async fn team() -> laravel::Result<Team> {
    create!(Team { name: "Ops" }).await
}

/// Trashes `team` as PHP's `SoftDeletes` does: `deleted_at` set, the row kept.
pub async fn trash(team: &Team) -> laravel::Result<()> {
    laravel::db::default_connection()?
        .query(laravel::db::AssertSqlSafe(format!(
            "update teams set deleted_at = CURRENT_TIMESTAMP where id = {}",
            team.id
        )))
        .statement()
        .await?;
    Ok(())
}

/// Deletes `team`'s row for good.
pub async fn force_delete(team: &Team) -> laravel::Result<()> {
    Team::query().filter(Team::id.eq(team.id)).delete().await?;
    Ok(())
}

pub fn owner(team: &Team) -> ModelRef {
    ModelRef::new("team", team.id)
}

/// A golden file's JSON.
pub fn golden(name: &str) -> serde_json::Value {
    let path = format!("{DIR}/tests/goldens/contract/{name}");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{path}: {error}"))
}
