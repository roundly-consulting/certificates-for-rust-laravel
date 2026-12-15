//! The package settings (`CERTIFICATES_*`, the PHP twin's `config/certificates.php`).
//!
//! As in the PHP twin's `Settings`, a blank value reads as unset: it takes the default.

use std::fmt;
use std::str::FromStr;

use laravel::config::{Env, Section};
use package_toolkit_for_rust_laravel::config::{ConfigError, Ranged, Secret, ensure_one_of};
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use crate::support::tls::TlsVerification;

/// The certifiable key types `CERTIFICATES_KEY_TYPE` names; only `bigint` is supported.
const KEY_TYPES: [&str; 3] = ["bigint", "uuid", "ulid"];

/// A string setting where blank means "take the default" (PHP's `Settings::string`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Text(Option<String>);

impl Text {
    /// The value, or `None` when blank.
    #[must_use]
    pub fn get(&self) -> Option<&str> {
        self.0.as_deref()
    }

    /// The value, or `default` when blank.
    #[must_use]
    pub fn or<'a>(&'a self, default: &'a str) -> &'a str {
        self.get().unwrap_or(default)
    }
}

impl FromStr for Text {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self((!value.trim().is_empty()).then(|| value.to_owned())))
    }
}

impl From<&str> for Text {
    fn from(value: &str) -> Self {
        Self((!value.trim().is_empty()).then(|| value.to_owned()))
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl fmt::Display for Text {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.get().unwrap_or(""))
    }
}

/// A boolean setting read the way PHP's `filter_var(FILTER_VALIDATE_BOOL)` reads it
/// (`1`/`true`/`on`/`yes` and `0`/`false`/`off`/`no`/blank).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flag(pub bool);

impl FromStr for Flag {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => Ok(Self(true)),
            "0" | "false" | "off" | "no" | "" => Ok(Self(false)),
            other => Err(format!("expected a boolean, got [{other}]")),
        }
    }
}

impl From<&str> for Flag {
    /// A default written in code: a boolean word as [`FromStr`] reads it; anything else is off
    /// (never a panic).
    fn from(value: &str) -> Self {
        value.parse().unwrap_or(Self(false))
    }
}

impl fmt::Display for Flag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(if self.0 { "true" } else { "false" })
    }
}

/// Whether `key` is set in `env` but blank (`""`, `null`, `empty`, …). Laravel Rust's `Env` reads
/// such a value as unset and has no presence check, so this looks the name up in the key list its
/// `Debug` prints (names only, never values).
fn env_is_blank(env: &Env, key: &str) -> bool {
    env.get::<String>(key).is_none() && format!("{env:?}").contains(&format!("{key:?}"))
}

/// `CERTIFICATES_NAME_PREFIX`: set but blank is the empty prefix (PHP's `env()` returns `''`).
fn name_prefix_from_env(env: &Env) -> Option<String> {
    const KEY: &str = "CERTIFICATES_NAME_PREFIX";
    env.get::<String>(KEY)
        .or_else(|| env_is_blank(env, KEY).then(String::new))
}

/// `CERTIFICATES_K8S_CA_PATH`: set but blank verifies against the system roots (PHP's
/// `TlsVerification::from('')`).
fn k8s_ca_path_from_env(env: &Env) -> Option<TlsVerification> {
    const KEY: &str = "CERTIFICATES_K8S_CA_PATH";
    env.get::<TlsVerification>(KEY)
        .or_else(|| env_is_blank(env, KEY).then_some(TlsVerification::System))
}

// One field per PHP config key: the twin's settings, one to one.
#[allow(clippy::struct_excessive_bools)]
/// The package's settings, read from the environment.
#[derive(Clone, Debug, Section)]
pub struct CertificatesConfig {
    /// Run the package migrations (`CERTIFICATES_RUN_MIGRATIONS`); off when the host copies them.
    #[env("CERTIFICATES_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,

    /// The default driver (`CERTIFICATES_DRIVER`).
    #[env("CERTIFICATES_DRIVER", default = "kubernetes")]
    pub driver: Text,

    /// The registry's database connection (`CERTIFICATES_DB_CONNECTION`; blank is the default one).
    #[env("CERTIFICATES_DB_CONNECTION", default = "")]
    pub connection: Text,

    /// The registry table (`CERTIFICATES_TABLE`): only `certificates` is supported.
    #[env("CERTIFICATES_TABLE", default = "certificates")]
    pub table: Text,

    /// The certifiable key type (`CERTIFICATES_KEY_TYPE`): only `bigint` is supported.
    #[env("CERTIFICATES_KEY_TYPE", default = "bigint")]
    pub key_type: Text,

    /// Days before expiry a certificate is due for renewal (`CERTIFICATES_RENEW_THRESHOLD_DAYS`).
    #[env("CERTIFICATES_RENEW_THRESHOLD_DAYS", default = "21")]
    pub renew_threshold_days: Ranged<1, 36_500>,

    /// The queue renewal jobs go to (`CERTIFICATES_RENEW_QUEUE`; blank is the default queue).
    #[env("CERTIFICATES_RENEW_QUEUE", default = "")]
    pub renew_queue: Text,

    /// The certificate name prefix (`CERTIFICATES_NAME_PREFIX`). Unlike every other setting, a
    /// blank value is kept: names are then the bare host. Only an unset variable takes the default.
    #[env(with = name_prefix_from_env, default = "generated-tls-")]
    pub name_prefix: String,

    /// The provisioning lock's name prefix (`CERTIFICATES_LOCK_NAME`).
    #[env("CERTIFICATES_LOCK_NAME", default = "certificates:generate")]
    pub lock_name: Text,

    /// How long the provisioning lock is held (`CERTIFICATES_LOCK_SECONDS`).
    #[env("CERTIFICATES_LOCK_SECONDS", default = "600")]
    pub lock_seconds: Ranged<1, 31_536_000>,

    /// Cache provider status reports (`CERTIFICATES_STATUS_CACHE`).
    #[env("CERTIFICATES_STATUS_CACHE", default = "true")]
    pub status_cache: Flag,

    /// The cache store for them (`CERTIFICATES_STATUS_CACHE_STORE`; blank is the default store).
    #[env("CERTIFICATES_STATUS_CACHE_STORE", default = "")]
    pub status_cache_store: Text,

    /// How long a report is cached, in seconds (`CERTIFICATES_STATUS_CACHE_TTL`).
    #[env("CERTIFICATES_STATUS_CACHE_TTL", default = "300")]
    pub status_cache_ttl: Ranged<1, 31_536_000>,

    /// Raise health alerts for failed, revoked and expired certificates (`CERTIFICATES_ALERTS`).
    #[env("CERTIFICATES_ALERTS", default = "false")]
    pub alerts: Flag,

    /// Who is alerted when a certificate has no owner (`CERTIFICATES_ALERTS_NOTIFIABLE`,
    /// `<morph>:<id>`, e.g. `team:1`).
    #[env("CERTIFICATES_ALERTS_NOTIFIABLE", default = "")]
    pub alerts_notifiable: Text,

    /// Days before expiry the check warns (`CERTIFICATES_ALERTS_WARNING_DAYS`).
    #[env("CERTIFICATES_ALERTS_WARNING_DAYS", default = "30")]
    pub alerts_warning_days: Ranged<0, 36_500>,

    /// Days before expiry the check fails (`CERTIFICATES_ALERTS_CRITICAL_DAYS`).
    #[env("CERTIFICATES_ALERTS_CRITICAL_DAYS", default = "7")]
    pub alerts_critical_days: Ranged<0, 36_500>,

    /// The channels alerts go out on (`CERTIFICATES_ALERTS_CHANNELS`, a comma list).
    #[env("CERTIFICATES_ALERTS_CHANNELS", default = "mail")]
    pub alerts_channels: Text,

    /// Give the `certificate_expiry` check's monitors the channels above
    /// (`CERTIFICATES_ALERTS_REGISTER_CHECK`).
    #[env("CERTIFICATES_ALERTS_REGISTER_CHECK", default = "false")]
    pub alerts_register_check: Flag,

    /// The Kubernetes API server (`CERTIFICATES_K8S_BASE_URL`).
    #[env("CERTIFICATES_K8S_BASE_URL", default = "https://kubernetes.default.svc")]
    pub k8s_base_url: Text,

    /// The bearer token (`CERTIFICATES_K8S_TOKEN`; blank reads `token_path`).
    #[env("CERTIFICATES_K8S_TOKEN", default = "")]
    pub k8s_token: Secret,

    /// The token file (`CERTIFICATES_K8S_TOKEN_PATH`).
    #[env(
        "CERTIFICATES_K8S_TOKEN_PATH",
        default = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    )]
    pub k8s_token_path: Text,

    /// The API server's CA bundle, or a boolean (`CERTIFICATES_K8S_CA_PATH`). Blank verifies
    /// against the system roots; only an unset variable takes the service account's bundle.
    #[env(
        with = k8s_ca_path_from_env,
        default = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    )]
    pub k8s_ca_path: TlsVerification,

    /// The namespace (`CERTIFICATES_K8S_NAMESPACE`).
    #[env("CERTIFICATES_K8S_NAMESPACE", default = "default")]
    pub k8s_namespace: Text,

    /// The cert-manager issuer (`CERTIFICATES_K8S_ISSUER`).
    #[env("CERTIFICATES_K8S_ISSUER", default = "letsencrypt")]
    pub k8s_issuer: Text,

    /// Its kind (`CERTIFICATES_K8S_ISSUER_KIND`).
    #[env("CERTIFICATES_K8S_ISSUER_KIND", default = "ClusterIssuer")]
    pub k8s_issuer_kind: Text,

    /// The managed Ingress (`CERTIFICATES_K8S_INGRESS_NAME`).
    #[env("CERTIFICATES_K8S_INGRESS_NAME", default = "")]
    pub k8s_ingress_name: Text,

    /// The Ingress class (`CERTIFICATES_K8S_INGRESS_CLASS`).
    #[env("CERTIFICATES_K8S_INGRESS_CLASS", default = "nginx")]
    pub k8s_ingress_class: Text,

    /// The backend service new hosts route to (`CERTIFICATES_K8S_SERVICE_NAME`).
    #[env("CERTIFICATES_K8S_SERVICE_NAME", default = "")]
    pub k8s_service_name: Text,

    /// Its port (`CERTIFICATES_K8S_SERVICE_PORT`).
    #[env("CERTIFICATES_K8S_SERVICE_PORT", default = "80")]
    pub k8s_service_port: Ranged<1, 65_535>,

    /// The ACME directory (`CERTIFICATES_ACME_DIRECTORY`).
    #[env(
        "CERTIFICATES_ACME_DIRECTORY",
        default = "https://acme-v02.api.letsencrypt.org/directory"
    )]
    pub acme_directory: Text,

    /// The contact email (`CERTIFICATES_ACME_CONTACT`).
    #[env("CERTIFICATES_ACME_CONTACT", default = "")]
    pub acme_contact: Text,

    /// The account key type a new key gets: `EC` (P-256) or `RSA` (2048) (`CERTIFICATES_ACME_KEY_TYPE`).
    #[env("CERTIFICATES_ACME_KEY_TYPE", default = "EC")]
    pub acme_key_type: Text,

    /// The account key's disk (`CERTIFICATES_ACME_ACCOUNT_DISK`).
    #[env("CERTIFICATES_ACME_ACCOUNT_DISK", default = "local")]
    pub acme_account_disk: Text,

    /// The account key's path (`CERTIFICATES_ACME_ACCOUNT_KEY`).
    #[env("CERTIFICATES_ACME_ACCOUNT_KEY", default = "acme/account.pem")]
    pub acme_account_key: Text,

    /// Generate and register an account when there is none (`CERTIFICATES_ACME_AUTO_REGISTER`).
    #[env("CERTIFICATES_ACME_AUTO_REGISTER", default = "true")]
    pub acme_auto_register: Flag,

    /// The challenge solver (`CERTIFICATES_ACME_SOLVER`): blank or `http` is the shipped
    /// HTTP-01 solver, any other value the key of a solver registered on the provider.
    #[env("CERTIFICATES_ACME_SOLVER", default = "")]
    pub acme_solver: Text,

    /// The HTTP-01 solver's disk (`CERTIFICATES_ACME_HTTP_DISK`).
    #[env("CERTIFICATES_ACME_HTTP_DISK", default = "local")]
    pub acme_http_disk: Text,

    /// The HTTP-01 solver's path (`CERTIFICATES_ACME_HTTP_PATH`).
    #[env("CERTIFICATES_ACME_HTTP_PATH", default = "acme-challenge")]
    pub acme_http_path: Text,

    /// Where issued material is stored: the disk (`CERTIFICATES_ACME_STORE_DISK`).
    #[env("CERTIFICATES_ACME_STORE_DISK", default = "local")]
    pub acme_store_disk: Text,

    /// … and the path (`CERTIFICATES_ACME_STORE_PATH`).
    #[env("CERTIFICATES_ACME_STORE_PATH", default = "certificates")]
    pub acme_store_path: Text,

    /// Validation and finalization polls (`CERTIFICATES_ACME_POLL_ATTEMPTS`).
    #[env("CERTIFICATES_ACME_POLL_ATTEMPTS", default = "30")]
    pub acme_poll_attempts: Ranged<1, 10_000>,

    /// Seconds between polls (`CERTIFICATES_ACME_POLL_SECONDS`).
    #[env("CERTIFICATES_ACME_POLL_SECONDS", default = "2")]
    pub acme_poll_seconds: Ranged<1, 3_600>,

    /// The CA's TLS verification: a CA bundle path or a boolean (`CERTIFICATES_ACME_VERIFY`).
    #[env("CERTIFICATES_ACME_VERIFY", default = "true")]
    pub acme_verify: TlsVerification,

    /// The filesystem driver's disk (`CERTIFICATES_FS_DISK`).
    #[env("CERTIFICATES_FS_DISK", default = "local")]
    pub fs_disk: Text,

    /// … and path (`CERTIFICATES_FS_PATH`).
    #[env("CERTIFICATES_FS_PATH", default = "certificates")]
    pub fs_path: Text,

    /// Self-sign when there is no material (`CERTIFICATES_FS_SELF_SIGNED`; development only).
    #[env("CERTIFICATES_FS_SELF_SIGNED", default = "false")]
    pub fs_self_signed: Flag,

    /// The self-signed validity in days (`CERTIFICATES_FS_SELF_SIGNED_DAYS`).
    #[env("CERTIFICATES_FS_SELF_SIGNED_DAYS", default = "90")]
    pub fs_self_signed_days: Ranged<1, 36_500>,
}

impl CertificatesConfig {
    /// The current settings.
    #[must_use]
    pub fn current() -> Self {
        laravel::config().section::<Self>().clone()
    }

    /// The default driver.
    #[must_use]
    pub fn default_driver(&self) -> String {
        self.driver.or("kubernetes").to_owned()
    }

    /// The registry connection, when one is configured.
    #[must_use]
    pub fn connection(&self) -> Option<String> {
        self.connection.get().map(str::to_owned)
    }

    /// The renewal threshold in days.
    #[must_use]
    pub fn threshold_days(&self) -> i64 {
        self.renew_threshold_days.get()
    }

    /// The provisioning lock's length in seconds.
    #[must_use]
    pub fn lock_seconds(&self) -> i64 {
        self.lock_seconds.get()
    }

    /// The configured alert notifiable (`<morph>:<id>`).
    #[must_use]
    pub fn alerts_notifiable(&self) -> Option<ModelRef> {
        let value = self.alerts_notifiable.get()?;
        let (kind, id) = value.trim().rsplit_once(':')?;
        let id = crate::keys::parse(&RefKey::String(id.trim().to_owned()))?;
        (!kind.trim().is_empty()).then(|| ModelRef::new(kind.trim(), crate::keys::to_ref(&id)))
    }

    /// The alert channels.
    #[must_use]
    pub fn alerts_channels(&self) -> Vec<String> {
        self.alerts_channels
            .or("mail")
            .split(',')
            .map(str::trim)
            .filter(|channel| !channel.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Checks what the environment parser can't.
    ///
    /// # Errors
    ///
    /// A message naming the setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let key_type = self.key_type.or("bigint");
        ensure_one_of("CERTIFICATES_KEY_TYPE", key_type, &KEY_TYPES)?;
        if key_type != crate::keys::owner_key_type() {
            return Err(ConfigError::invalid(
                "CERTIFICATES_KEY_TYPE",
                key_type,
                format!(
                    "\"{}\", the type this build stores (enable the `uuid-keys` or `ulid-keys` feature for another)",
                    crate::keys::owner_key_type()
                ),
            ));
        }
        let table = self.table.or("certificates");
        if table != "certificates" {
            return Err(ConfigError::invalid(
                "CERTIFICATES_TABLE",
                table,
                "\"certificates\": the Rust twin's table name is fixed",
            ));
        }
        ensure_one_of(
            "CERTIFICATES_ACME_KEY_TYPE",
            self.acme_key_type.or("EC"),
            &["EC", "RSA"],
        )?;
        if self.alerts_notifiable.get().is_some() && self.alerts_notifiable().is_none() {
            return Err(ConfigError::invalid(
                "CERTIFICATES_ALERTS_NOTIFIABLE",
                self.alerts_notifiable.or(""),
                "a model reference `<morph>:<id>`, e.g. `team:1`",
            ));
        }
        if self.alerts_channels().is_empty() {
            return Err(ConfigError::invalid(
                "CERTIFICATES_ALERTS_CHANNELS",
                self.alerts_channels.or(""),
                "a comma list of non-empty channel names",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod flag_tests {
    use super::Flag;

    #[test]
    fn a_flag_default_that_is_no_boolean_is_off() {
        assert!(!Flag::from("maybe").0);
        assert!(Flag::from("yes").0);
    }
}
