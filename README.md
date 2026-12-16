<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/certificates-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=certificates-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/certificates-for-rust-laravel/main/art/hero.png" alt="Certificates for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/certificates-for-rust-laravel"><img src="https://img.shields.io/crates/v/certificates-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/certificates-for-rust-laravel"><img src="https://img.shields.io/docsrs/certificates-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/certificates-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/certificates-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/certificates-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/certificates-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=certificates-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Certificates for Rust Laravel

Issue, track, renew and monitor TLS certificates from a Laravel Rust app: Kubernetes
cert-manager, a pure-Rust ACME v2 client for Let's Encrypt and a filesystem store, behind one
registry table with lifecycle events, renewal sweeps and expiry alerts.

## Installation

Requires Rust 1.99 and Laravel Rust 0.3.

```bash
cargo add certificates-for-rust-laravel
cargo add alerts-for-rust-laravel
```

The crate's `sqlite`, `postgres` and `mysql` features are for its standalone builds, tests and
docs.rs only: your app's own `laravel-rust` driver feature (`database-postgres`, `database-mysql` or
`database-sqlite`) completes the build. `alerts-for-rust-laravel` is there for its provider, which
you register. `Helpers` (behind `CertificateStatus::label()` and `color()`), `ModelRef`, `RefKey`
and `async_trait` are re-exported at the crate root, so the enums crate and the toolkit are no
install lines.

## Usage

Register the provider next to alerts (`Team` is an alerts `AlertOwner`, so expiry alerts reach its
people), then request a certificate (one SAN certificate for both hosts) and attach it to its
owner. On the default `kubernetes` driver cert-manager issues it in the background:

```rust
use alerts_for_rust_laravel::AlertsServiceProvider;
use certificates_for_rust_laravel::{CertificatesServiceProvider, HasCertificates, certificates};
use laravel::Application;

Application::configure().with_providers(|providers| {
    providers.add(AlertsServiceProvider::new().owner::<Team>());
    providers.add(CertificatesServiceProvider::new());
});

impl HasCertificates for Team {}

let certificate = certificates().await?
    .domain("shop.example.com")
    .also_for(["www.shop.example.com"])
    .owner(team.certificate_owner())
    .issue().await?;

certificate.status;                    // Requested (acme, filesystem: Issued)
```

Schedule `certificates:sync` (Requested → Issued) and `certificates:renew`, then read and manage
the registry:

```rust
let api = certificates().await?;
api.status("shop.example.com", None).await?;                   // Some(CertificateStatus::Issued)
api.find("shop.example.com", None).await?.and_then(|c| c.days_until_expiry()); // Some(90)
api.expiring(Some(14), None).await?;                           // Vec<Certificate>, soonest first
api.revoke("shop.example.com".into(), Some("key compromise".into())).await?;
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/certificates-for-rust-laravel](https://roundly-consulting.com/open-source/docs/certificates-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=certificates-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=certificates-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=certificates-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
