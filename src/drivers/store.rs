//! Where the ACME and filesystem drivers keep certificate material.

use futures_util::TryStreamExt;
use laravel::storage::{self, Disk};
use package_toolkit_for_rust_laravel::async_trait;

use crate::data::StoredCertificate;
use crate::error::CertificatesError;

/// A store of certificate material by name (the PHP twin's `CertificateStore`).
#[async_trait]
pub trait CertificateStore: Send + Sync + 'static {
    /// Writes `material` under `name`.
    async fn put(&self, name: &str, material: &StoredCertificate) -> Result<(), CertificatesError>;
    /// The material under `name`.
    async fn get(&self, name: &str) -> Result<Option<StoredCertificate>, CertificatesError>;
    /// Whether a certificate is stored under `name`.
    async fn exists(&self, name: &str) -> Result<bool, CertificatesError>;
    /// Deletes the material under `name`.
    async fn delete(&self, name: &str) -> Result<(), CertificatesError>;
    /// Every stored name.
    async fn names(&self) -> Result<Vec<String>, CertificatesError>;
}

/// A shared store (`Arc<dyn CertificateStore>` included) is a store.
#[async_trait]
impl<T: CertificateStore + ?Sized> CertificateStore for std::sync::Arc<T> {
    async fn put(&self, name: &str, material: &StoredCertificate) -> Result<(), CertificatesError> {
        (**self).put(name, material).await
    }

    async fn get(&self, name: &str) -> Result<Option<StoredCertificate>, CertificatesError> {
        (**self).get(name).await
    }

    async fn exists(&self, name: &str) -> Result<bool, CertificatesError> {
        (**self).exists(name).await
    }

    async fn delete(&self, name: &str) -> Result<(), CertificatesError> {
        (**self).delete(name).await
    }

    async fn names(&self) -> Result<Vec<String>, CertificatesError> {
        (**self).names().await
    }
}

/// Material on a storage disk: `{path}/{name}/certificate.pem`, `private.key` and `chain.pem`
/// (the PHP twin's `FilesystemCertificateStore`). Writes go to temporary files first, so a
/// failure leaves the stored certificate as it was.
#[derive(Debug, Clone)]
pub struct FilesystemCertificateStore {
    disk: String,
    path: String,
}

impl FilesystemCertificateStore {
    /// The store on `disk` under `path`.
    #[must_use]
    pub fn new(disk: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            disk: disk.into(),
            path: path.into(),
        }
    }

    fn disk(&self) -> Result<Disk, CertificatesError> {
        Ok(storage::disk(&self.disk)?)
    }

    fn base(&self, name: &str) -> String {
        crate::support::join_path(&self.path, name)
    }
}

async fn read(disk: &Disk, path: &str) -> Result<String, CertificatesError> {
    Ok(String::from_utf8_lossy(&disk.get(path).await?).into_owned())
}

#[async_trait]
impl CertificateStore for FilesystemCertificateStore {
    async fn put(&self, name: &str, material: &StoredCertificate) -> Result<(), CertificatesError> {
        let disk = self.disk()?;
        let base = self.base(name);
        let suffix = format!(".{}.tmp", laravel::str::random(12));
        let chain = material.chain_pem.as_deref().filter(|chain| !chain.trim().is_empty());
        let mut files: Vec<(&str, &str)> = vec![
            ("certificate.pem", material.certificate_pem.as_str()),
            ("private.key", material.private_key_pem.as_str()),
        ];
        if let Some(chain) = chain {
            files.push(("chain.pem", chain));
        }
        let mut written: Vec<String> = Vec::new();
        for (file, contents) in &files {
            let temporary = format!("{base}/{file}{suffix}");
            if disk.put(&temporary, contents.to_string()).await.is_err() {
                for path in &written {
                    let _ = disk.delete(path).await;
                }
                return Err(CertificatesError::StoreFailed { name: name.to_owned() });
            }
            written.push(temporary);
        }
        for (file, _) in &files {
            if disk
                .move_to(&format!("{base}/{file}{suffix}"), &format!("{base}/{file}"))
                .await
                .is_err()
            {
                return Err(CertificatesError::StoreFailed { name: name.to_owned() });
            }
        }
        if chain.is_none() {
            disk.delete(&format!("{base}/chain.pem")).await?;
        }
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Option<StoredCertificate>, CertificatesError> {
        let disk = self.disk()?;
        let base = self.base(name);
        if !disk.exists(&format!("{base}/certificate.pem")).await?
            || !disk.exists(&format!("{base}/private.key")).await?
        {
            return Ok(None);
        }
        let chain = if disk.exists(&format!("{base}/chain.pem")).await? {
            Some(read(&disk, &format!("{base}/chain.pem")).await?)
        } else {
            None
        };
        Ok(Some(
            StoredCertificate::new(
                read(&disk, &format!("{base}/certificate.pem")).await?,
                read(&disk, &format!("{base}/private.key")).await?,
            )
            .with_chain(chain),
        ))
    }

    async fn exists(&self, name: &str) -> Result<bool, CertificatesError> {
        Ok(self
            .disk()?
            .exists(&format!("{}/certificate.pem", self.base(name)))
            .await?)
    }

    async fn delete(&self, name: &str) -> Result<(), CertificatesError> {
        Ok(self.disk()?.delete_directory(&self.base(name)).await?)
    }

    async fn names(&self) -> Result<Vec<String>, CertificatesError> {
        let disk = self.disk()?;
        // As `base` does: Laravel's disks read `/certs/` as `certs`, Laravel Rust's refuse it.
        let path = self.path.trim_matches('/');
        if !disk.directory_exists(path).await? {
            return Ok(Vec::new());
        }
        let directories: Vec<String> = disk.directories(path).try_collect().await?;
        Ok(directories
            .iter()
            .map(|directory| directory.rsplit('/').next().unwrap_or(directory).to_owned())
            .collect())
    }
}
