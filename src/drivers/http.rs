//! Bounded HTTP for the Kubernetes and ACME drivers: every body is read whole within one deadline
//! and a size cap, and TLS follows the driver's verification setting.

use std::time::Duration;

use futures_util::StreamExt;
use laravel::http::client::{self, PendingRequest};
use laravel::time::ToSpan;
use serde_json::Value;

use crate::error::CertificatesError;
use crate::support::tls::TlsVerification;

/// The longest a request may take, connection to last body byte.
pub(crate) const DEADLINE: Duration = Duration::from_secs(30);

/// The largest body read from a backend.
pub(crate) const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// A backend's answer, read whole.
#[derive(Debug, Clone)]
pub(crate) struct Reply {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    /// Whether the status is 4xx or 5xx.
    pub fn failed(&self) -> bool {
        self.status >= 400
    }

    /// The body as text (lossy).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as JSON, or `Value::Null` when it is none.
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The first value of the header `name`, or `""` (as PHP's `header()` reads a missing one).
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.as_str())
    }
}

fn transport(url: &str, reason: impl Into<String>) -> CertificatesError {
    CertificatesError::Transport {
        url: url.to_owned(),
        reason: reason.into(),
    }
}

/// `request` with TLS verified as `verify` says. A CA bundle replaces the system roots, as
/// Guzzle's `verify` path does.
pub(crate) async fn with_tls(
    request: PendingRequest,
    verify: &TlsVerification,
    url: &str,
) -> Result<PendingRequest, CertificatesError> {
    Ok(match verify {
        TlsVerification::System => request,
        TlsVerification::Disabled => request.configure_transport(|transport: client::reqwest::ClientBuilder| {
            transport.tls_danger_accept_invalid_certs(true)
        }),
        TlsVerification::Bundle(path) => {
            let pem = tokio::fs::read(path)
                .await
                .map_err(|error| transport(url, format!("the CA bundle [{path}] could not be read: {error}")))?;
            let roots = client::reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|error| transport(url, format!("the CA bundle [{path}] is not PEM: {error}")))?;
            request.configure_transport(move |transport: client::reqwest::ClientBuilder| {
                transport.tls_certs_only(roots.iter().cloned())
            })
        }
    })
}

/// Sends `request` to `url` and reads the whole answer within [`DEADLINE`] and [`MAX_BODY_BYTES`].
pub(crate) async fn send(request: PendingRequest, url: &str) -> Result<Reply, CertificatesError> {
    let exchange = async {
        let response = request
            .timeout(30.seconds())
            .stream()
            .await
            .map_err(|error| transport(url, error.to_string()))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned())))
            .collect();
        let mut body = Vec::new();
        let mut chunks = response.chunks();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|error| transport(url, error.to_string()))?;
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(transport(url, format!("the response exceeds {MAX_BODY_BYTES} bytes")));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply { status, headers, body })
    };
    tokio::time::timeout(DEADLINE, exchange).await.unwrap_or_else(|_| {
        Err(transport(
            url,
            format!("no complete answer within {} seconds", DEADLINE.as_secs()),
        ))
    })
}
