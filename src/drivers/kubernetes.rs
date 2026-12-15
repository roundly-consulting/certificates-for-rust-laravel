//! The Kubernetes driver: cert-manager issues, an Ingress routes and secures the hosts.

use laravel::http::client;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::config::Secret;
use serde_json::{Map, Value, json};

use crate::CertificatesConfig;
use crate::data::{CertificateStatusReport, RemoteCertificate};
use crate::drivers::CertificateProvider;
use crate::drivers::http::{self, Reply};
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::support::tls::TlsVerification;

/// How often a write the API refuses as stale (409) is re-read and re-applied.
const CONFLICT_ATTEMPTS: u32 = 5;

/// The Kubernetes driver's settings (`CERTIFICATES_K8S_*`).
#[derive(Clone, Debug)]
pub struct KubernetesSettings {
    /// The API server.
    pub base_url: String,
    /// The bearer token; blank reads `token_path` on every request.
    pub token: Secret,
    /// The service-account token file.
    pub token_path: Option<String>,
    /// The namespace.
    pub namespace: String,
    /// The managed Ingress.
    pub ingress_name: String,
    /// The backend service new hosts route to.
    pub service_name: Option<String>,
    /// Its port.
    pub service_port: i64,
    /// The cert-manager issuer.
    pub issuer: String,
    /// Its kind (`ClusterIssuer` or `Issuer`).
    pub issuer_kind: String,
    /// The Ingress class.
    pub ingress_class: String,
    /// The API server's TLS verification.
    pub verify: TlsVerification,
}

impl KubernetesSettings {
    /// The settings from the environment.
    #[must_use]
    pub fn from_config(config: &CertificatesConfig) -> Self {
        Self {
            base_url: config.k8s_base_url.get().unwrap_or_default().to_owned(),
            token: config.k8s_token.clone(),
            token_path: config.k8s_token_path.get().map(str::to_owned),
            namespace: config.k8s_namespace.or("default").to_owned(),
            ingress_name: config.k8s_ingress_name.get().unwrap_or_default().to_owned(),
            service_name: config.k8s_service_name.get().map(str::to_owned),
            service_port: config.k8s_service_port.get(),
            issuer: config.k8s_issuer.or("letsencrypt").to_owned(),
            issuer_kind: config.k8s_issuer_kind.or("ClusterIssuer").to_owned(),
            ingress_class: config.k8s_ingress_class.or("nginx").to_owned(),
            verify: config.k8s_ca_path.clone(),
        }
    }
}

/// Requests certificates through cert-manager by adding TLS entries (and host rules) to one
/// shared Ingress, and reads their status from cert-manager's `Certificate` resources (the PHP
/// twin's `KubernetesProvider`).
#[derive(Clone, Debug)]
pub struct KubernetesProvider {
    settings: KubernetesSettings,
}

impl KubernetesProvider {
    /// The driver with `settings`.
    #[must_use]
    pub fn new(settings: KubernetesSettings) -> Self {
        Self { settings }
    }

    fn certificates_path(&self) -> String {
        format!(
            "/apis/cert-manager.io/v1/namespaces/{}/certificates",
            self.settings.namespace
        )
    }

    fn ingress_path(&self) -> String {
        format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/ingresses",
            self.settings.namespace
        )
    }

    fn url(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.settings.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    async fn token(&self) -> String {
        if !self.settings.token.expose().trim().is_empty() {
            return self.settings.token.expose().to_owned();
        }
        match &self.settings.token_path {
            Some(path) => tokio::fs::read_to_string(path)
                .await
                .map_or_else(|_| String::new(), |token| token.trim().to_owned()),
            None => String::new(),
        }
    }

    async fn send(&self, method: &str, path: &str, body: Option<(&Value, &str)>) -> Result<Reply, CertificatesError> {
        let url = self.url(path);
        let request = match method {
            "POST" => client::post(&url),
            "PATCH" => client::patch(&url),
            _ => client::get(&url),
        };
        let mut request = request.token(self.token().await).accept_json();
        if let Some((body, content_type)) = body {
            let bytes = serde_json::to_vec(body).map_err(|error| CertificatesError::Driver(error.to_string()))?;
            request = request.body(bytes, content_type);
        }
        let request = http::with_tls(request, &self.settings.verify, &url).await?;
        http::send(request, &url).await
    }

    async fn get_json(&self, path: &str) -> Result<Reply, CertificatesError> {
        self.send("GET", path, None).await
    }

    async fn fetch_ingress(&self) -> Result<Option<Value>, CertificatesError> {
        let reply = self
            .get_json(&format!("{}/{}", self.ingress_path(), self.settings.ingress_name))
            .await?;
        if reply.status == 404 {
            return Ok(None);
        }
        let ingress = reply.json();
        // A reply that isn't an object (an array, a string) can't take a TLS entry: refused,
        // never indexed into (which would panic).
        if reply.failed() || !ingress.is_object() {
            return Err(failure("fetching ingress", &reply));
        }
        Ok(Some(ingress))
    }

    /// The `secretName`s of the managed Ingress's TLS entries (none when it doesn't exist yet).
    async fn managed_secrets(&self) -> Result<Vec<String>, CertificatesError> {
        let Some(ingress) = self.fetch_ingress().await? else {
            return Ok(Vec::new());
        };
        Ok(ingress["spec"]["tls"]
            .as_array()
            .map_or_else(Default::default, |entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry["secretName"].as_str().map(str::to_owned))
                    .collect()
            }))
    }

    fn base_ingress(&self) -> Value {
        let issuer_annotation = if self.settings.issuer_kind == "ClusterIssuer" {
            "cert-manager.io/cluster-issuer"
        } else {
            "cert-manager.io/issuer"
        };
        let mut annotations = Map::new();
        annotations.insert(
            "kubernetes.io/ingress.class".to_owned(),
            json!(self.settings.ingress_class),
        );
        annotations.insert(issuer_annotation.to_owned(), json!(self.settings.issuer));
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {
                "name": self.settings.ingress_name,
                "namespace": self.settings.namespace,
                "annotations": annotations,
            },
            "spec": {
                "tls": [],
                "rules": [],
            },
        })
    }

    fn rule_for(&self, domain: &str) -> Value {
        json!({
            "host": domain,
            "http": {
                "paths": [{
                    "path": "/",
                    "pathType": "Prefix",
                    "backend": {
                        "service": {
                            "name": self.settings.service_name,
                            "port": {"number": self.settings.service_port},
                        },
                    },
                }],
            },
        })
    }

    /// `schema` with a TLS entry for `name` covering `domains` and a rule for every host not
    /// routed yet, or `None` when it already secures and routes exactly these hosts.
    fn with_certificate(&self, mut schema: Value, name: &str, domains: &[String]) -> Option<Value> {
        let spec = &schema["spec"];
        let mut tls: Vec<Value> = spec["tls"].as_array().cloned().unwrap_or_default();
        let mut rules: Vec<Value> = spec["rules"].as_array().cloned().unwrap_or_default();
        let existing = tls.iter().position(|entry| entry["secretName"].as_str() == Some(name));
        // A host the Ingress already routes keeps its rule as it is: a second rule for the same
        // host is never added.
        let routed: Vec<Option<&str>> = rules.iter().map(|rule| rule["host"].as_str()).collect();
        let mut missing: Vec<String> = Vec::new();
        for domain in domains {
            if !routed.contains(&Some(domain.as_str())) && !missing.contains(domain) {
                missing.push(domain.clone());
            }
        }
        match existing {
            None => tls.push(json!({"hosts": domains, "secretName": name})),
            Some(index) => {
                let hosts: Vec<String> = tls[index]["hosts"].as_array().map_or_else(Default::default, |hosts| {
                    hosts
                        .iter()
                        .filter_map(|host| host.as_str().map(str::to_owned))
                        .collect()
                });
                if same_hosts(&hosts, domains) && missing.is_empty() {
                    return None;
                }
                tls[index]["hosts"] = json!(domains);
            }
        }
        rules.extend(missing.iter().map(|domain| self.rule_for(domain)));
        if !schema["spec"].is_object() {
            schema["spec"] = json!({});
        }
        schema["spec"]["tls"] = Value::Array(tls);
        schema["spec"]["rules"] = Value::Array(rules);
        Some(schema)
    }
}

fn failure(action: &str, reply: &Reply) -> CertificatesError {
    CertificatesError::KubernetesApi {
        action: action.to_owned(),
        status: reply.status,
        body: reply.text(),
    }
}

fn same_hosts(a: &[String], b: &[String]) -> bool {
    let set = |hosts: &[String]| {
        let mut hosts = hosts.to_vec();
        hosts.sort();
        hosts.dedup();
        hosts
    };
    set(a) == set(b)
}

/// A JSON scalar as PHP's `(string)` cast reads it.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(true) => Some("1".to_owned()),
        Value::Bool(false) => Some(String::new()),
        _ => None,
    }
}

/// The condition of `kind` among `conditions`.
fn condition<'a>(conditions: &'a [Value], kind: &str) -> Option<&'a Value> {
    conditions
        .iter()
        .find(|condition| condition["type"].as_str() == Some(kind))
}

/// cert-manager's state as a certificate status.
pub(crate) fn status_from(state: &Value, expires_at: Option<Timestamp>, now: Timestamp) -> CertificateStatus {
    let conditions = state["conditions"].as_array().map_or(&[][..], Vec::as_slice);
    let ready = condition(conditions, "Ready");
    let issuing = condition(conditions, "Issuing");
    let lapsed = expires_at.is_some_and(|at| at < now);
    if ready.is_some_and(|ready| ready["status"].as_str() == Some("True")) {
        return if lapsed {
            CertificateStatus::Expired
        } else {
            CertificateStatus::Issued
        };
    }
    if issuing.is_some_and(|issuing| issuing["status"].as_str() == Some("True")) {
        return CertificateStatus::Pending;
    }
    if issuing.is_some_and(|issuing| issuing["reason"].as_str() == Some("Failed"))
        || state.get("lastFailureTime").is_some_and(|failure| !failure.is_null())
    {
        return CertificateStatus::Failed;
    }
    if lapsed {
        CertificateStatus::Expired
    } else {
        CertificateStatus::Pending
    }
}

/// A `Certificate` resource of a cert-manager list, or `None` without a name or domain.
pub(crate) fn remote_from(item: &Value) -> Option<RemoteCertificate> {
    let name = text(&item["metadata"]["name"])?;
    let domain = item["spec"]["dnsNames"]
        .get(0)
        .filter(|first| !first.is_null())
        .or_else(|| item["spec"].get("commonName").filter(|common| !common.is_null()))
        .and_then(text)?;
    Some(RemoteCertificate::new(name, domain))
}

#[async_trait]
impl CertificateProvider for KubernetesProvider {
    /// The cert-manager `Certificate`s the managed Ingress secures. ingress-shim names each after
    /// its TLS entry's `secretName`; any other `Certificate` in the namespace belongs to someone
    /// else and is never listed (renewing it would route its hosts through this Ingress).
    async fn get(&self) -> Result<Vec<RemoteCertificate>, CertificatesError> {
        let managed = self.managed_secrets().await?;
        if managed.is_empty() {
            return Ok(Vec::new());
        }
        let reply = self.get_json(&self.certificates_path()).await?;
        if reply.failed() {
            return Err(failure("listing certificates", &reply));
        }
        let body = reply.json();
        Ok(body["items"].as_array().map_or_else(Default::default, |items| {
            items
                .iter()
                .filter_map(remote_from)
                .filter(|remote| managed.contains(&remote.name))
                .collect()
        }))
    }

    async fn exists(&self, name: &str, _domain: &str) -> Result<bool, CertificatesError> {
        let reply = self.get_json(&format!("{}/{name}", self.certificates_path())).await?;
        if reply.status == 404 {
            return Ok(false);
        }
        if reply.failed() {
            return Err(failure("checking certificate existence", &reply));
        }
        Ok(true)
    }

    async fn generate(&self, name: &str, domain: &str) -> Result<(), CertificatesError> {
        self.generate_many(name, &[domain.to_owned()]).await
    }

    fn supports_multiple_domains(&self) -> bool {
        true
    }

    async fn generate_many(&self, name: &str, domains: &[String]) -> Result<(), CertificatesError> {
        let mut attempt = 1;
        loop {
            let ingress = self.fetch_ingress().await?;
            let exists = ingress.is_some();
            let Some(schema) = self.with_certificate(ingress.unwrap_or_else(|| self.base_ingress()), name, domains)
            else {
                // The Ingress already secures and routes exactly these hosts.
                return Ok(());
            };
            let reply = if exists {
                self.send(
                    "PATCH",
                    &format!("{}/{}", self.ingress_path(), self.settings.ingress_name),
                    Some((&schema, "application/merge-patch+json")),
                )
                .await?
            } else {
                self.send("POST", &self.ingress_path(), Some((&schema, "application/json")))
                    .await?
            };
            // Every certificate shares this Ingress and the lock is per certificate: another
            // issuance may have changed it since it was read (the body carries the
            // resourceVersion read, so the API refuses the stale write). Re-read and re-apply.
            if reply.status == 409 && attempt < CONFLICT_ATTEMPTS {
                attempt += 1;
                continue;
            }
            if reply.failed() {
                return Err(failure(&format!("applying ingress for {name}"), &reply));
            }
            return Ok(());
        }
    }

    async fn status(&self, name: &str, _domain: &str) -> Result<Option<CertificateStatusReport>, CertificatesError> {
        let reply = self.get_json(&format!("{}/{name}", self.certificates_path())).await?;
        // ingress-shim creates the Certificate moments after the Ingress is patched, so on a
        // first issuance it is routinely absent: not issued yet, rather than an error.
        if reply.status == 404 {
            return Ok(Some(CertificateStatusReport::of(CertificateStatus::Pending)));
        }
        if reply.failed() {
            return Err(failure("reading certificate status", &reply));
        }
        let body = reply.json();
        let state = if body["status"].is_object() {
            body["status"].clone()
        } else {
            json!({})
        };
        let expires_at = state["notAfter"].as_str().and_then(parse_time);
        let mut report = CertificateStatusReport::of(status_from(&state, expires_at, crate::now()));
        report.expires_at = expires_at;
        report.issuer = text(&body["spec"]["issuerRef"]["name"]);
        Ok(Some(report))
    }
}

/// An RFC 3339 time as cert-manager writes it.
pub(crate) fn parse_time(value: &str) -> Option<Timestamp> {
    value.parse::<Timestamp>().ok()
}
