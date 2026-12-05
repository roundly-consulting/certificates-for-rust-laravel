//! The ACME account: its key on a disk and the account URL (`kid`) each directory handed back
//! (the PHP twin's `AcmeAccount`).

use std::collections::HashMap;
use std::sync::Mutex;

use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use crypto_for_rust_laravel::jose::Jwk;
use crypto_for_rust_laravel::jose::json::{Json, JsonObject};
use crypto_for_rust_laravel::signature::keys::{EcCurve, EcKey, RsaKey};
use laravel::storage::{self, Disk};

use crate::acme::jws::AccountKey;
use crate::error::{AcmeFailure, CertificatesError};

#[derive(Debug, Default)]
struct Loaded {
    key: Option<AccountKey>,
    kids: HashMap<String, String>,
}

/// The account key at `key_path` on `disk` (generated on first use when `auto_register`), and
/// the kid of each directory in `{key_path}.{sha256(directory)}.kid`, bound to the key's
/// thumbprint.
#[derive(Debug)]
pub struct AcmeAccount {
    disk: String,
    key_path: String,
    key_type: String,
    auto_register: bool,
    loaded: Mutex<Loaded>,
    /// Held while the key is read or generated: one shared account, so two first issuances
    /// must not each generate (and store) a key of their own.
    keying: tokio::sync::Mutex<()>,
}

impl AcmeAccount {
    /// The account at `key_path` on `disk`; a generated key is `key_type` (`EC` or `RSA`).
    #[must_use]
    pub fn new(disk: &str, key_path: &str, key_type: &str, auto_register: bool) -> Self {
        Self {
            disk: disk.to_owned(),
            key_path: key_path.to_owned(),
            key_type: key_type.to_owned(),
            auto_register,
            loaded: Mutex::new(Loaded::default()),
            keying: tokio::sync::Mutex::new(()),
        }
    }

    fn disk(&self) -> Result<Disk, CertificatesError> {
        Ok(storage::disk(&self.disk)?)
    }

    fn remember(&self, change: impl FnOnce(&mut Loaded)) {
        if let Ok(mut loaded) = self.loaded.lock() {
            change(&mut loaded);
        }
    }

    fn cached_key(&self) -> Option<AccountKey> {
        self.loaded.lock().ok().and_then(|loaded| loaded.key.clone())
    }

    /// Generates a new key, stores it and forgets every kid of the key it replaces.
    ///
    /// # Errors
    ///
    /// When generation or storage fails.
    pub async fn generate(&self) -> Result<AccountKey, CertificatesError> {
        let _keying = self.keying.lock().await;
        self.generate_now().await
    }

    async fn generate_now(&self) -> Result<AccountKey, CertificatesError> {
        let key_type = self.key_type.clone();
        let key = tokio::task::spawn_blocking(move || match key_type.as_str() {
            "RSA" => RsaKey::generate(2048)
                .map(AccountKey::Rsa)
                .map_err(|_| AcmeFailure::KeyGenerationFailed),
            "EC" => EcKey::generate("P-256")
                .map(AccountKey::Ec)
                .map_err(|_| AcmeFailure::KeyGenerationFailed),
            _ => Err(AcmeFailure::UnexpectedKey),
        })
        .await
        .map_err(|_| AcmeFailure::KeyGenerationFailed)??;
        let pem = key.private_pem()?;
        self.disk()?.put(&self.key_path, pem).await?;
        self.remember(|loaded| {
            loaded.key = Some(key.clone());
            loaded.kids.clear();
        });
        Ok(key)
    }

    /// The account key: loaded from the disk, or generated when there is none and
    /// `auto_register` is on.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::AccountFailed`] without a key (and auto registration off) or with an
    /// unreadable one; [`AcmeFailure::UnexpectedKey`] for an EC curve the CA doesn't take.
    pub async fn load(&self) -> Result<AccountKey, CertificatesError> {
        if let Some(key) = self.cached_key() {
            return Ok(key);
        }
        let _keying = self.keying.lock().await;
        // Another task may have read or generated it while this one waited.
        if let Some(key) = self.cached_key() {
            return Ok(key);
        }
        let disk = self.disk()?;
        if !disk.exists(&self.key_path).await? {
            if !self.auto_register {
                return Err(AcmeFailure::AccountFailed(
                    "no account key found and auto registration is disabled".to_owned(),
                )
                .into());
            }
            return self.generate_now().await;
        }
        let pem = disk.get(&self.key_path).await?;
        let key = read(&pem)?;
        self.remember(|loaded| loaded.key = Some(key.clone()));
        Ok(key)
    }

    /// Whether a key is stored.
    ///
    /// # Errors
    ///
    /// A storage failure.
    pub async fn exists(&self) -> Result<bool, CertificatesError> {
        Ok(self.disk()?.exists(&self.key_path).await?)
    }

    /// The account JWK.
    ///
    /// # Errors
    ///
    /// See [`load`](Self::load).
    pub async fn jwk(&self) -> Result<Jwk, CertificatesError> {
        Ok(self.load().await?.jwk())
    }

    /// The JWK thumbprint (SHA-256, base64url).
    ///
    /// # Errors
    ///
    /// See [`load`](Self::load).
    pub async fn thumbprint(&self) -> Result<String, CertificatesError> {
        Ok(self.jwk().await?.thumbprint(HashAlgorithm::Sha256))
    }

    /// The path of the kid record of `directory`.
    #[must_use]
    pub fn kid_path(&self, directory: &str) -> String {
        format!(
            "{}.{}.kid",
            self.key_path,
            Digest::new(HashAlgorithm::Sha256).hex(directory.as_bytes())
        )
    }

    /// The account URL `directory` handed back, when its record is for this key.
    ///
    /// # Errors
    ///
    /// A storage failure, or the key failing to load.
    pub async fn kid(&self, directory: &str) -> Result<Option<String>, CertificatesError> {
        if let Some(kid) = self
            .loaded
            .lock()
            .ok()
            .and_then(|loaded| loaded.kids.get(directory).cloned())
        {
            return Ok(Some(kid));
        }
        let disk = self.disk()?;
        let path = self.kid_path(directory);
        if !disk.exists(&path).await? {
            return Ok(None);
        }
        let record = disk.get(&path).await?;
        let Ok(record) = serde_json::from_slice::<serde_json::Value>(&record) else {
            return Ok(None);
        };
        let kid = match record["kid"].as_str() {
            Some(kid) if !kid.is_empty() => kid.to_owned(),
            _ => return Ok(None),
        };
        if record["directory"].as_str() != Some(directory)
            || record["thumbprint"].as_str() != Some(self.thumbprint().await?.as_str())
        {
            return Ok(None);
        }
        self.remember(|loaded| {
            loaded.kids.insert(directory.to_owned(), kid.clone());
        });
        Ok(Some(kid))
    }

    /// Records `kid` as the account URL `directory` handed back for `key`, the key that signed
    /// the `newAccount` request: the record is bound to that key's thumbprint, never to whatever
    /// key is cached by the time the answer arrives.
    ///
    /// # Errors
    ///
    /// A storage failure.
    pub async fn set_kid(&self, directory: &str, kid: &str, key: &AccountKey) -> Result<(), CertificatesError> {
        let thumbprint = key.jwk().thumbprint(HashAlgorithm::Sha256);
        let mut record = JsonObject::new();
        record.insert("directory", Json::from(directory));
        record.insert("kid", Json::from(kid));
        record.insert("thumbprint", Json::from(thumbprint.as_str()));
        let text = Json::Object(record).to_php_json().ok_or(AcmeFailure::AccountFailed(
            "the kid record could not be encoded".to_owned(),
        ))?;
        self.disk()?.put(&self.kid_path(directory), text).await?;
        // Remembered only while that key is still the account's.
        let current = self
            .cached_key()
            .map(|cached| cached.jwk().thumbprint(HashAlgorithm::Sha256));
        if current.as_deref() == Some(thumbprint.as_str()) {
            self.remember(|loaded| {
                loaded.kids.insert(directory.to_owned(), kid.to_owned());
            });
        }
        Ok(())
    }
}

/// A stored account key: EC P-256 or P-384, else RSA.
fn read(pem: &[u8]) -> Result<AccountKey, CertificatesError> {
    if let Ok(key) = EcKey::private(pem) {
        // A curve the CA does not accept is a misconfiguration.
        return if matches!(key.curve(), EcCurve::P256 | EcCurve::P384) {
            Ok(AccountKey::Ec(key))
        } else {
            Err(AcmeFailure::UnexpectedKey.into())
        };
    }
    RsaKey::private(pem)
        .map(AccountKey::Rsa)
        .map_err(|_| AcmeFailure::AccountFailed("the stored account key is invalid".to_owned()).into())
}
