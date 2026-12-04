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
