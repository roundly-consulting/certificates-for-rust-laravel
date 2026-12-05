//! An RFC 8555 client (the PHP twin's `AcmeClient`): directory, nonces, account, orders,
//! challenges, finalization and download, every request a flattened JWS.

use std::sync::Mutex;
use std::time::Duration;

use crypto_for_rust_laravel::codec::base64url;
use laravel::http::client;
use serde::Serialize;
use serde_json::Value;

use crate::acme::account::AcmeAccount;
use crate::acme::jws::{Jws, Payload, protected};
use crate::data::{AcmeChallenge, AcmeOrder};
use crate::drivers::http::{self, Reply};
use crate::error::{AcmeFailure, CertificatesError};
use crate::support::tls::TlsVerification;

#[derive(Debug, Default)]
struct Session {
    directory: Option<Value>,
    nonce: Option<String>,
}

/// Talks to one ACME directory with one account.
#[derive(Debug)]
pub struct AcmeClient {
    account: AcmeAccount,
    directory_url: String,
    contact: Option<String>,
    verify: TlsVerification,
    session: Mutex<Session>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewAccount {
    terms_of_service_agreed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    contact: Option<Vec<String>>,
}

#[derive(Serialize)]
struct Identifier<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    value: &'a str,
}

#[derive(Serialize)]
struct NewOrder<'a> {
    identifiers: Vec<Identifier<'a>>,
}

#[derive(Serialize)]
struct Finalize {
    csr: String,
}

/// A JSON value as PHP's `(string)` cast reads it (`""` for anything else).
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(true) => "1".to_owned(),
        _ => String::new(),
    }
}

/// The CA's `detail`, else the raw body.
fn problem(reply: &Reply) -> String {
    match reply.json()["detail"].as_str() {
        Some(detail) if !detail.is_empty() => detail.to_owned(),
        _ => reply.text(),
    }
}

impl AcmeClient {
    /// A client of the directory at `directory_url`.
    #[must_use]
    pub fn new(account: AcmeAccount, directory_url: &str, contact: Option<String>, verify: TlsVerification) -> Self {
        Self {
            account,
            directory_url: directory_url.to_owned(),
            contact,
            verify,
            session: Mutex::new(Session::default()),
        }
    }

    /// The account.
    #[must_use]
    pub fn account(&self) -> &AcmeAccount {
        &self.account
    }

    fn session<T>(&self, read: impl FnOnce(&mut Session) -> T) -> Option<T> {
        self.session.lock().ok().map(|mut session| read(&mut session))
    }

    async fn plain(&self, method: &str, url: &str) -> Result<Reply, CertificatesError> {
        let request = match method {
            "HEAD" => client::head(url),
            _ => client::get(url),
        };
        let request = http::with_tls(request.accept_json(), &self.verify, url).await?;
        http::send(request, url).await
    }

    /// The directory (fetched once it reads as one).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::DirectoryUnavailable`], also for a 2xx reply that isn't a directory (a
    /// captive portal's HTML): that is never cached, so the next call asks again.
    pub async fn directory(&self) -> Result<Value, CertificatesError> {
        if let Some(Some(directory)) = self.session(|session| session.directory.clone()) {
            return Ok(directory);
        }
        let reply = self.plain("GET", &self.directory_url).await?;
        let directory = reply.json();
        if reply.failed() || !directory.get("newNonce").is_some_and(Value::is_string) {
            return Err(AcmeFailure::DirectoryUnavailable(self.directory_url.clone()).into());
        }
        self.session(|session| session.directory = Some(directory.clone()));
        Ok(directory)
    }

    async fn endpoint(&self, key: &str) -> Result<String, CertificatesError> {
        match self.directory().await?.get(key) {
            Some(Value::String(url)) => Ok(url.clone()),
            _ => Err(AcmeFailure::DirectoryUnavailable(self.directory_url.clone()).into()),
        }
    }

    /// A fresh replay nonce, for the caller alone: it is not kept for another request, which
    /// could otherwise spend it at the same time (one of the two then fails `badNonce`).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::NonceUnavailable`].
    pub async fn new_nonce(&self) -> Result<String, CertificatesError> {
        let reply = self.plain("HEAD", &self.endpoint("newNonce").await?).await?;
        let nonce = reply.header("Replay-Nonce").to_owned();
        if nonce.is_empty() {
            return Err(AcmeFailure::NonceUnavailable.into());
        }
        Ok(nonce)
    }

    /// The account URL: recorded for this directory, or registered now.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::AccountFailed`].
    pub async fn register_account(&self) -> Result<String, CertificatesError> {
        if let Some(kid) = self.account.kid(&self.directory_url).await? {
            return Ok(kid);
        }
        let payload = Payload::of(&NewAccount {
            terms_of_service_agreed: true,
            contact: self
                .contact
                .as_ref()
                .filter(|contact| !contact.is_empty())
                .map(|contact| vec![format!("mailto:{contact}")]),
        });
        // The key the request is signed with: the kid gets bound to it.
        let key = self.account.load().await?;
        let reply = self.signed(&self.endpoint("newAccount").await?, &payload, true).await?;
        if reply.failed() {
            return Err(AcmeFailure::AccountFailed(reply.text()).into());
        }
        let kid = reply.header("Location").to_owned();
        if kid.is_empty() {
            return Err(AcmeFailure::AccountFailed("the server did not return an account URL".to_owned()).into());
        }
        self.account.set_kid(&self.directory_url, &kid, &key).await?;
        Ok(kid)
    }

    /// Orders a certificate for `domains`.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::OrderFailed`].
    pub async fn new_order(&self, domains: &[String]) -> Result<AcmeOrder, CertificatesError> {
        let payload = Payload::of(&NewOrder {
            identifiers: domains
                .iter()
                .map(|domain| Identifier {
                    kind: "dns",
                    value: domain,
                })
                .collect(),
        });
        let reply = self.signed(&self.endpoint("newOrder").await?, &payload, false).await?;
        if reply.failed() {
            return Err(AcmeFailure::OrderFailed(reply.text()).into());
        }
        Ok(order_from(reply.header("Location"), &reply))
    }

    async fn authorization(&self, url: &str) -> Result<Value, CertificatesError> {
        let reply = self.signed(url, &Payload::Empty, false).await?;
        if reply.failed() {
            return Err(AcmeFailure::OrderFailed(format!("could not read authorization: {}", reply.text())).into());
        }
        Ok(reply.json())
    }

    /// The `kind` challenge of the authorization at `url`.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::ChallengeFailed`] when the CA offers none.
    pub async fn challenge_for(&self, url: &str, kind: &str) -> Result<AcmeChallenge, CertificatesError> {
        let body = self.authorization(url).await?;
        self.challenge_from(&body, url, kind).await
    }

    /// The `kind` challenge still to answer for the authorization at `url`, or `None` when the
    /// CA already holds it as valid.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::ChallengeFailed`] for an authorization that is neither pending nor valid.
    pub async fn pending_challenge(&self, url: &str, kind: &str) -> Result<Option<AcmeChallenge>, CertificatesError> {
        let body = self.authorization(url).await?;
        let status = body["status"]
            .as_str()
            .map_or_else(|| "pending".to_owned(), str::to_owned);
        if status == "valid" {
            return Ok(None);
        }
        if status != "pending" {
            return Err(AcmeFailure::ChallengeFailed {
                domain: text(&body["identifier"]["value"]),
                detail: format!("authorization {status}"),
            }
            .into());
        }
        Ok(Some(self.challenge_from(&body, url, kind).await?))
    }

    async fn challenge_from(&self, body: &Value, url: &str, kind: &str) -> Result<AcmeChallenge, CertificatesError> {
        let domain = text(&body["identifier"]["value"]);
        let challenges = body["challenges"].as_array().map_or(&[][..], Vec::as_slice);
        if let Some(challenge) = challenges
            .iter()
            .find(|challenge| challenge["type"].as_str() == Some(kind))
        {
            let token = text(&challenge["token"]);
            // RFC 8555 §8.3: base64url characters only. The HTTP-01 solver writes the token as a
            // file name: anything else (`../`) would reach outside its path.
            if token.is_empty()
                || !token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            {
                return Err(AcmeFailure::ChallengeFailed {
                    domain,
                    detail: "the CA sent a challenge token that is not base64url".to_owned(),
                }
                .into());
            }
            let thumbprint = self.account.thumbprint().await?;
            return Ok(AcmeChallenge {
                kind: kind.to_owned(),
                domain,
                key_authorization: format!("{token}.{thumbprint}"),
                token,
                authorization_url: url.to_owned(),
                challenge_url: text(&challenge["url"]),
            });
        }
        // CAs offer wildcards dns-01 only (RFC 8555 §7.1.3), so say what to change.
        let detail = if body["wildcard"].as_bool() == Some(true) {
            format!(
                "no {kind} challenge offered — wildcard certificates validate over dns-01 only; register a DnsChallengeSolver and name it in CERTIFICATES_ACME_SOLVER"
            )
        } else {
            format!("no {kind} challenge offered")
        };
        Err(AcmeFailure::ChallengeFailed { domain, detail }.into())
    }

    /// Tells the CA the challenge is ready (RFC 8555 §7.5.1: an empty object payload).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::ChallengeFailed`].
    pub async fn respond_to_challenge(&self, challenge: &AcmeChallenge) -> Result<(), CertificatesError> {
        let reply = self
            .signed(&challenge.challenge_url, &Payload::of(&serde_json::Map::new()), false)
            .await?;
        if reply.failed() {
            return Err(AcmeFailure::ChallengeFailed {
                domain: challenge.domain.clone(),
                detail: reply.text(),
            }
            .into());
        }
        Ok(())
    }

    /// Polls the authorization at `url` until it is valid, up to `attempts` times, `seconds` apart.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::ChallengeFailed`] when it turns invalid, errs or times out.
    pub async fn poll_authorization(
        &self,
        url: &str,
        domain: &str,
        attempts: i64,
        seconds: i64,
    ) -> Result<(), CertificatesError> {
        let failed = |detail: String| AcmeFailure::ChallengeFailed {
            domain: domain.to_owned(),
            detail,
        };
        for _ in 0..attempts {
            let reply = self.signed(url, &Payload::Empty, false).await?;
            if reply.failed() {
                return Err(failed(problem(&reply)).into());
            }
            match reply.json()["status"].as_str().unwrap_or("pending") {
                "valid" => return Ok(()),
                "invalid" => return Err(failed("authorization invalid".to_owned()).into()),
                _ => pause(seconds).await,
            }
        }
        Err(failed("timed out waiting for validation".to_owned()).into())
    }

    /// Finalizes the order with the DER CSR.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::FinalizeFailed`].
    pub async fn finalize(
        &self,
        finalize_url: &str,
        csr_der: &[u8],
        order_url: Option<&str>,
    ) -> Result<AcmeOrder, CertificatesError> {
        let payload = Payload::of(&Finalize {
            csr: base64url::encode(csr_der),
        });
        let reply = self.signed(finalize_url, &payload, false).await?;
        if reply.failed() {
            return Err(AcmeFailure::FinalizeFailed(reply.text()).into());
        }
        let location = reply.header("Location");
        let order_url = if location.is_empty() {
            order_url.unwrap_or_default()
        } else {
            location
        };
        Ok(order_from(order_url, &reply))
    }

    /// Polls the order until it is valid, up to `attempts` times, `seconds` apart.
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::FinalizeFailed`] when it turns invalid, errs or times out.
    pub async fn poll_order(&self, url: &str, attempts: i64, seconds: i64) -> Result<AcmeOrder, CertificatesError> {
        for _ in 0..attempts {
            let reply = self.signed(url, &Payload::Empty, false).await?;
            if reply.failed() {
                return Err(AcmeFailure::FinalizeFailed(problem(&reply)).into());
            }
            let order = order_from(url, &reply);
            match order.status.as_str() {
                "valid" => return Ok(order),
                "invalid" => return Err(AcmeFailure::FinalizeFailed("order became invalid".to_owned()).into()),
                _ => pause(seconds).await,
            }
        }
        Err(AcmeFailure::FinalizeFailed("timed out waiting for the order to complete".to_owned()).into())
    }

    /// Downloads the issued certificate chain (PEM).
    ///
    /// # Errors
    ///
    /// [`AcmeFailure::DownloadFailed`].
    pub async fn download_certificate(&self, url: &str) -> Result<String, CertificatesError> {
        let reply = self.signed(url, &Payload::Empty, false).await?;
        if reply.failed() {
            return Err(AcmeFailure::DownloadFailed(reply.text()).into());
        }
        Ok(reply.text())
    }

    /// A signed POST, retried once on a `badNonce` refusal.
    async fn signed(&self, url: &str, payload: &Payload, use_jwk: bool) -> Result<Reply, CertificatesError> {
        let mut reply = self.send_signed(url, payload, use_jwk).await?;
        self.capture_nonce(&reply);
        if reply.status == 400 && reply.text().contains("badNonce") {
            self.session(|session| session.nonce = None);
            reply = self.send_signed(url, payload, use_jwk).await?;
            self.capture_nonce(&reply);
        }
        Ok(reply)
    }

    async fn send_signed(&self, url: &str, payload: &Payload, use_jwk: bool) -> Result<Reply, CertificatesError> {
        let nonce = match self.session(|session| session.nonce.take()).flatten() {
            Some(nonce) => nonce,
            None => self.new_nonce().await?,
        };
        let header = protected(&nonce, url);
        let key = self.account.load().await?;
        // ACME embeds the account JWK only for newAccount; every later request authenticates
        // with the account URL the server handed back.
        let body = if use_jwk {
            Jws.sign_with_jwk(&header, payload, &key, &key.jwk())?
        } else {
            let kid = self.account.kid(&self.directory_url).await?.unwrap_or_default();
            Jws.sign_with_kid(&header, payload, &key, &kid)?
        };
        let body = serde_json::to_vec(&body).map_err(|_| AcmeFailure::SigningFailed)?;
        let request = client::post(url).accept_json().body(body, "application/jose+json");
        let request = http::with_tls(request, &self.verify, url).await?;
        http::send(request, url).await
    }

    fn capture_nonce(&self, reply: &Reply) {
        let nonce = reply.header("Replay-Nonce");
        if !nonce.is_empty() {
            let nonce = nonce.to_owned();
            self.session(|session| session.nonce = Some(nonce));
        }
    }
}

async fn pause(seconds: i64) {
    if seconds > 0 {
        tokio::time::sleep(Duration::from_secs(seconds.unsigned_abs())).await;
    }
}

fn order_from(order_url: &str, reply: &Reply) -> AcmeOrder {
    let body = reply.json();
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .map_or_else(Default::default, |items| items.iter().map(text).collect())
    };
    AcmeOrder {
        order_url: order_url.to_owned(),
        finalize_url: text(&body["finalize"]),
        domains: body["identifiers"]
            .as_array()
            .map_or_else(Default::default, |identifiers| {
                identifiers
                    .iter()
                    .map(|identifier| text(&identifier["value"]))
                    .collect()
            }),
        authorization_urls: strings(&body["authorizations"]),
        status: body["status"]
            .as_str()
            .map_or_else(|| "pending".to_owned(), str::to_owned),
        certificate_url: body.get("certificate").filter(|url| !url.is_null()).map(text),
    }
}
