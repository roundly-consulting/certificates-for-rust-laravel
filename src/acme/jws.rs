//! ACME's flattened JWS (RFC 8555 §6.2), byte for byte the PHP twin's `Jws`.

use crypto_for_rust_laravel::jose::json::{Json, JsonObject};
use crypto_for_rust_laravel::jose::{FlattenedJws, Jwk, Jws as JoseJws};
use crypto_for_rust_laravel::signature::keys::{EcKey, PublicKey, RsaKey};
use crypto_for_rust_laravel::signature::{Es, Rs, Signer};

use crate::error::AcmeFailure;

/// An ACME account key: EC (P-256 / P-384, ES256 / ES384) or RSA (RS256).
#[derive(Debug, Clone)]
pub enum AccountKey {
    /// An EC key.
    Ec(EcKey),
    /// An RSA key.
    Rsa(RsaKey),
}

impl AccountKey {
    /// The public half.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::Ec(key) => PublicKey::from(key.clone()),
            Self::Rsa(key) => PublicKey::from(key.clone()),
        }
    }

    fn signer(&self) -> Box<dyn Signer> {
        match self {
            Self::Ec(key) => Box::new(Es::new(key.clone())),
            Self::Rsa(key) => Box::new(Rs::with_key(key.clone())),
        }
    }

    /// The JWS algorithm it signs with (`ES256`, `ES384`, `RS256`).
    #[must_use]
    pub fn algorithm(&self) -> &'static str {
        self.signer().algorithm().as_str()
    }

    /// Its JWK.
    #[must_use]
    pub fn jwk(&self) -> Jwk {
        Jwk::from_public_key(&self.public_key())
    }

    /// The private key as PEM.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::KeyGenerationFailed`] when it can't be exported.
    pub fn private_pem(&self) -> Result<String, AcmeFailure> {
        let pem = match self {
            Self::Ec(key) => key.private_pem(),
            Self::Rsa(key) => key.private_pem(),
        };
        pem.map(|pem| pem.as_str().to_owned())
            .map_err(|_| AcmeFailure::KeyGenerationFailed)
    }
}

/// A request payload: POST-as-GET's empty string, or a JSON object (`{}` when empty).
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    /// The empty payload of a POST-as-GET.
    Empty,
    /// A JSON object, members in order.
    Object(JsonObject),
}

impl Payload {
    /// An object payload from anything that serializes to one (a struct keeps its field order).
    #[must_use]
    pub fn of<T: serde::Serialize + ?Sized>(value: &T) -> Self {
        match Json::from_serialize(value) {
            Some(Json::Object(object)) => Self::Object(object),
            _ => Self::Object(JsonObject::new()),
        }
    }

    /// The bytes signed: `""`, `{}` for an empty object, else the object as PHP's
    /// `json_encode($payload, JSON_UNESCAPED_SLASHES)` writes it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Empty => Vec::new(),
            Self::Object(object) if object.is_empty() => b"{}".to_vec(),
            Self::Object(object) => Json::Object(object.clone())
                .to_php_json()
                .unwrap_or_else(|| "{}".to_owned())
                .into_bytes(),
        }
    }
}

/// Signs ACME requests.
#[derive(Debug, Clone, Copy, Default)]
pub struct Jws;

impl Jws {
    /// Signs with the account JWK in the header (only `newAccount` does).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::SigningFailed`].
    pub fn sign_with_jwk(
        self,
        protected: &JsonObject,
        payload: &Payload,
        key: &AccountKey,
        jwk: &Jwk,
    ) -> Result<FlattenedJws, AcmeFailure> {
        let mut protected = protected.clone();
        protected.insert("jwk", Json::from_serialize(jwk).ok_or(AcmeFailure::SigningFailed)?);
        Self::sign(&protected, payload, key)
    }

    /// Signs with the account URL (`kid`) in the header.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::SigningFailed`].
    pub fn sign_with_kid(
        self,
        protected: &JsonObject,
        payload: &Payload,
        key: &AccountKey,
        kid: &str,
    ) -> Result<FlattenedJws, AcmeFailure> {
        let mut protected = protected.clone();
        protected.insert("kid", Json::from(kid));
        Self::sign(&protected, payload, key)
    }

    fn sign(protected: &JsonObject, payload: &Payload, key: &AccountKey) -> Result<FlattenedJws, AcmeFailure> {
        JoseJws
            .flattened(protected, &payload.bytes(), key.signer().as_ref())
            .map_err(|_| AcmeFailure::SigningFailed)
    }
}

/// The protected header ACME requests start from: `{"nonce": …, "url": …}`.
#[must_use]
pub fn protected(nonce: &str, url: &str) -> JsonObject {
    let mut header = JsonObject::new();
    header.insert("nonce", Json::from(nonce));
    header.insert("url", Json::from(url));
    header
}
