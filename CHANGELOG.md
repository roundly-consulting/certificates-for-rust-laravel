# Changelog

All notable changes to `certificates-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.1 - 2026-12-18

### Fixed

- A certificate whose owner is trashed or deleted no longer fails `certificates:check --alert`
  with `InvalidOwner`: the run warns "No alert notifiable resolved for …" and moves on, as the PHP
  twin does. The lifecycle listener skips such an owner, and `monitor_expiry` refuses it with
  `NoAlertNotifiable`. Needs `alerts-for-rust-laravel` 0.2.1 (`Owners::exists`).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`) and the 0.2 roundly crates.
- `rcgen` signs CSRs and self-signed certificates on its `aws_lc_rs` backend (`ring` left Laravel Rust's
  tree in 0.4).
- **Breaking:** with `ulid-keys`, `OwnerId` is the framework's `laravel::str::Ulid` (lower case, as PHP's
  `HasUlids` stores it) instead of the toolkit's removed `LowerUlid`. Owner keys read all lower or all
  upper case; mixed case is refused.

## 0.1.0 - 2026-12-16

### Added

- Owners keyed by UUID or ULID (`CERTIFICATES_KEY_TYPE=uuid|ulid`, the PHP twin's `key_type`):
  the `uuid-keys` / `ulid-keys` features store `certifiable_id` as that type (`OwnerId`,
  `owner_key_type()`), as coupons does.
- `Helpers`, `ModelRef`, `RefKey` and `async_trait` are re-exported at the crate root, so the app
  adds neither the enums crate nor the toolkit.
- CI runs the doctests (`cargo test --doc`), which `llvm-cov` skips.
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

- `certificates()` resolves through the toolkit's `app::resolve`, and every `CertificatesManager`
  method that reads config or the registry returns an error outside a running application,
  never a panic.
- A model's read connection comes from the toolkit's `database::read_connection` /
  `query_on_read_connection` instead of the framework's hidden connection marker.
- An owner key or `CERTIFICATES_ALERTS_NOTIFIABLE` id given as a string counts only in its
  canonical spelling: `"5"` is 5, while `"05"`, `"+5"` and `" 5"` are refused (`InvalidOwner`, or
  a boot error for the setting).
- An unknown `CERTIFICATES_ACME_SOLVER` stops the boot instead of failing the first issuance.
- `AcmeAccount::set_kid` takes the key that signed the registration.
- Prune trashes rows one by one, firing `Updated<Certificate>` per row as PHP's deletes do.
- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations take 0.3's `Transaction`.
- With `ulid-keys`, owner keys are the toolkit's `LowerUlid`: `certifiable_id` is bound and stored
  lower case, as PHP's `HasUlids` writes it, so rows the PHP twin wrote match on PostgreSQL and
  SQLite. An owner key reads in either case; a host model keyed by ULID uses `LowerUlid`.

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
- A blank `CERTIFICATES_NAME_PREFIX` gives bare host names and a blank `CERTIFICATES_K8S_CA_PATH`
  verifies against the system roots, as in PHP; only an unset variable takes the default.
- `CertificatesFake::issue` refuses an owner key the registry can't store (`InvalidOwner`), as the
  real API does, before recording anything.
- `RenewCertificateJob`'s timeout follows `CERTIFICATES_LOCK_SECONDS`, as PHP's does, instead of a
  fixed 10 minutes: the worker no longer stops a renewal that still holds the lock, nor lets one
  outlive it.
- The Kubernetes driver's `get()` (and so `certificates:sync`) lists only the cert-manager
  certificates its managed Ingress secures: another app's certificate in the namespace is no longer
  imported, and renewing it can't route that app's hosts through this Ingress.
