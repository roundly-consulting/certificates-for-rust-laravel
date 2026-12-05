use std::sync::Arc;

use laravel::model::update;

use crate::data;
use crate::drivers::{CertificateProvider, Drivers};
use crate::enums::CertificateStatus;
use crate::error::CertificatesError;
use crate::events::{CertificateIssued, CertificateRequested};
use crate::keys::{self, OwnerId};
use crate::models::{Certificate, days_after, normalize};
use crate::support::domain::ValidDomain;
use crate::support::{lock, name, status_cache};

/// Issues (or re-issues) a certificate: validates every domain, takes the certificate's own
/// provisioning lock (failing when another process is already provisioning it), upserts the
/// registry row, provisions it through the driver and records what the driver reports.
#[derive(Debug, Clone)]
pub struct IssueCertificate {
    drivers: Drivers,
}

impl IssueCertificate {
    /// The action over `drivers`.
    #[must_use]
    pub fn new(drivers: Drivers) -> Self {
        Self { drivers }
    }

    /// Issues the certificate `data` describes.
    ///
    /// # Errors
    ///
    /// [`CertificatesError::InvalidDomain`], [`CertificatesError::UnknownProvider`],
    /// [`CertificatesError::ProvisioningInProgress`], [`CertificatesError::NameTaken`], or the
    /// driver's failure (the row is then marked failed and [`CertificateFailed`] fires).
    ///
    /// [`CertificateFailed`]: crate::events::CertificateFailed
    pub async fn execute(&self, data: data::IssueCertificate) -> Result<Certificate, CertificatesError> {
        // Hostnames are case-insensitive: one host is one certificate, one row, one name.
        let mut domains: Vec<String> = Vec::new();
        for domain in data.all_domains() {
            let domain = normalize(&domain);
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        let rule = ValidDomain::new();
        let Some(primary) = domains.first().cloned() else {
            return Err(CertificatesError::invalid_domain(""));
        };
        if let Some(invalid) = domains.iter().find(|domain| !rule.passes(domain)) {
            return Err(CertificatesError::invalid_domain(invalid.clone()));
        }
        let driver = data.driver.clone().unwrap_or_else(|| self.drivers.default_driver());
        let provider = self.drivers.get(&driver)?;
        let name = name::for_domain(&primary);
        let request = Request {
            name: name.clone(),
            driver,
            primary: primary.clone(),
            domains,
            data,
        };
        // Taken before the row is touched: a concurrent issuance of the same certificate must
        // neither reset the row it is about to record nor be told it succeeded.
        Box::pin(lock::holding(&name, &primary, provision(provider, request))).await
    }
}

struct Request {
    name: String,
    driver: String,
    primary: String,
    domains: Vec<String>,
    data: data::IssueCertificate,
}

fn in_progress(status: CertificateStatus) -> bool {
    matches!(
        status,
        CertificateStatus::Pending | CertificateStatus::Requested | CertificateStatus::Renewing
    )
}

async fn provision(provider: Arc<dyn CertificateProvider>, request: Request) -> Result<Certificate, CertificatesError> {
    let mut certificate = upsert(&request).await?;
    CertificateRequested {
        certificate: certificate.clone(),
    }
    .dispatch()
    .await?;
    let outcome = async {
        if provider.supports_multiple_domains() && request.domains.len() > 1 {
            provider.generate_many(&request.name, &request.domains).await?;
        } else {
            provider.generate(&request.name, &request.primary).await?;
        }
        // The status read is part of issuance: a backend that can't report is a failed
        // issuance too, never a row stranded in Requested with no event.
        let report = provider.status(&request.name, &request.primary).await?;
        if let Some(report) = &report
            && !report.status.is_active()
            && !in_progress(report.status)
        {
            return Err(CertificatesError::provider_reported(
                &request.driver,
                &request.primary,
                report.status,
            ));
        }
        Ok(report)
    }
    .await;
    // Whatever happened, the backend changed: a cached report predates it.
    let forgotten = status_cache::forget(&request.driver, &request.name).await;
    let report = match outcome {
        Ok(report) => report,
        Err(error) => {
            super::fail(&mut certificate, &error).await?;
            return Err(error);
        }
    };
    forgotten?;
    if let Some(report) = &report
        && !report.status.is_active()
    {
        // Still being issued (cert-manager issues asynchronously): the row stays Requested
        // until certificates:sync records the outcome.
        return Ok(certificate);
    }
    let issuer = report
        .as_ref()
        .and_then(|report| report.issuer.clone())
        .or_else(|| certificate.issuer.clone());
    update!(certificate {
        issuer: issuer,
        serial: report.as_ref().and_then(|report| report.serial.clone()),
        fingerprint: report.as_ref().and_then(|report| report.fingerprint.clone()),
    })
    .await?;
    let expires_at = report
        .as_ref()
        .and_then(|report| report.expires_at)
        .unwrap_or_else(|| days_after(crate::now(), request.data.valid_for_days.unwrap_or(90)));
    super::mark_issued(&mut certificate, expires_at).await?;
    CertificateIssued {
        certificate: certificate.clone(),
    }
    .dispatch()
    .await?;
    Ok(certificate)
}

/// The owner's columns: its morph name and integer key.
fn owner_columns(data: &data::IssueCertificate) -> Result<(Option<String>, Option<OwnerId>), CertificatesError> {
    let Some(owner) = &data.owner else {
        return Ok((None, None));
    };
    // Only a canonical spelling: `"5"` names row 5, `"05"`, `"+5"` and `" 5"` name none.
    let id = keys::parse(&owner.id).ok_or_else(|| CertificatesError::InvalidOwner {
        owner: format!("{}:{}", owner.kind, owner.id),
    })?;
    Ok((Some(owner.kind.clone()), Some(id)))
}

async fn upsert(request: &Request) -> Result<Certificate, CertificatesError> {
    let (owner_type, owner_id) = owner_columns(&request.data)?;
    let domains = (request.domains.len() > 1).then(|| laravel::db::Json(request.domains.clone()));
    let meta = (!request.data.meta.is_empty()).then(|| serde_json::Value::Object(request.data.meta.clone()));
    // unique(driver, name) also covers pruned (soft-deleted) rows, so a re-issue finds and
    // revives the pruned row rather than inserting a duplicate of it.
    let existing = Certificate::query()
        .filter(Certificate::driver.eq(request.driver.clone()) & Certificate::name.eq(request.name.clone()))
        .first()
        .await?;
    let Some(mut certificate) = existing else {
        return Ok(Certificate::create()
            .name(request.name.clone())
            .domain(request.primary.clone())
            .driver(request.driver.clone())
            .status(CertificateStatus::Requested)
            .domains(domains)
            .meta(meta)
            .certifiable_type(owner_type)
            .certifiable_id(owner_id)
            .await?);
    };
    // The name folds `.` and `*.` into `-` / `wildcard-`, so two domains can share one. The row
    // (and the material keyed by the name) stays with the domain that registered it, pruned or
    // not. A blank domain is a row sync recorded without one; it is claimable.
    if !certificate.domain.is_empty() && certificate.domain != request.primary {
        return Err(CertificatesError::NameTaken {
            name: request.name.clone(),
            domain: request.primary.clone(),
        });
    }
    if certificate.deleted_at.is_some() {
        // A pruned row comes back as a fresh registration, not with its dead history.
        update!(certificate {
            deleted_at: None::<laravel::time::Timestamp>,
            issuer: None::<String>,
            issued_at: None::<laravel::time::Timestamp>,
            expires_at: None::<laravel::time::Timestamp>,
            last_renewed_at: None::<laravel::time::Timestamp>,
            last_error: None::<String>,
            serial: None::<String>,
            fingerprint: None::<String>,
            certifiable_type: None::<String>,
            certifiable_id: None::<OwnerId>,
        })
        .await?;
    }
    update!(certificate {
        domain: request.primary.clone(),
        domains: domains,
        status: CertificateStatus::Requested,
        meta: meta,
    })
    .await?;
    if owner_type.is_some() {
        update!(certificate {
            certifiable_type: owner_type,
            certifiable_id: owner_id,
        })
        .await?;
    }
    Ok(certificate)
}
