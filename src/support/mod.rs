//! The building blocks the actions share: certificate names, the hostname rule, the PEM parser,
//! TLS verification settings, the provisioning lock and the status cache.

pub mod domain;
pub(crate) mod lock;
pub mod mapper;
pub mod name;
pub(crate) mod status_cache;
pub mod tls;

/// `base/name` on a storage disk, with only the non-empty segments of `base`: a configured
/// `/` or blank path writes `name` at the disk root, never the absolute `/name` that storage
/// refuses.
pub(crate) fn join_path(base: &str, name: &str) -> String {
    base.split('/')
        .filter(|segment| !segment.is_empty())
        .chain([name])
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::join_path;

    #[test]
    fn paths_join_without_a_leading_slash() {
        assert_eq!(join_path("/", "tok"), "tok");
        assert_eq!(join_path("", "tok"), "tok");
        assert_eq!(join_path("//a//b/", "tok"), "a/b/tok");
        assert_eq!(join_path("acme-challenge", "tok"), "acme-challenge/tok");
    }
}
