# Changelog

All notable changes to `certificates-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- The Rust twin of `certificates-for-laravel`: the `certificates` registry (same schema), the
  `CertificatesApi` contract with `CertificatesManager`, the `certificates()` helper, domain
  handles and `CertificatesFake`.
- Drivers: Kubernetes cert-manager (shared Ingress), a pure-Rust ACME v2 client (HTTP-01 and
  DNS-01 solvers), filesystem (with development self-signing), null and array; custom drivers by
  name.
- Issue, renew (now or queued), renewal sweeps, revoke, expire, prune and sync actions, the seven
  lifecycle events, `RenewCertificateJob`, and the `certificates:issue|list|renew|sync|prune|check`
  commands.
- The `certificate_expiry` alerts check, `monitor_expiry`, lifecycle-failure alerts and the
  `HasCertificates` host-model trait.
- English and Slovak translations, and golden fixtures shared with the PHP twin.
- `AcmeProvider::new` and `LocalFilesystemProvider::new` take any `CertificateStore` (an `Arc` of
  one included), as PHP takes the contract.

### Changed

- An unknown `CERTIFICATES_ACME_SOLVER` stops the boot instead of failing the first issuance.
- `AcmeAccount::set_kid` takes the key that signed the registration.
- Prune trashes rows one by one, firing `Updated<Certificate>` per row as PHP's deletes do.

### Fixed

- Day counts past the timestamp range (`expiring`, prune, alerts) clamp to what the database
  stores (year 1000 to 9999) instead of panicking or failing the query.
- Concurrent first uses of an ACME account share one generated key, and a kid is never stored
  under a key that didn't register it.
- `HasCertificates` reads, the alerts check and the renewal job use `CERTIFICATES_DB_CONNECTION`;
  a renewal claims the row on the connection it was read from.
- A non-directory ACME reply is refused and not cached; a fetched nonce signs one request.
- A blank or `/` challenge or store path writes at the disk root.
- The renewal sweep reports a failure as the row it left (`Failed`, its `last_error`).
- An abandoned issuance or renewal releases its provisioning lock.
- An Ingress reply that isn't a JSON object is an error, not a panic; a non-boolean `Flag`
  default reads as off.
- Issuing on a configured registry connection no longer overflows a 2 MiB stack in debug builds.
