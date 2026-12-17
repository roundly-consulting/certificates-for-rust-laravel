//! The key type of the owner (`certifiable`) columns (the PHP twin's `certificates.key_type`),
//! chosen at build time because a model's field types can't follow runtime config.

use package_toolkit_for_rust_laravel::reference::RefKey;

#[cfg(all(feature = "ulid-keys", feature = "uuid-keys"))]
compile_error!("enable one of the `ulid-keys` and `uuid-keys` features, not both");

/// The key of a certificate's owner as the `certifiable_id` column stores it: an integer, or a
/// ULID / UUID with the `ulid-keys` / `uuid-keys` feature (`CERTIFICATES_KEY_TYPE`).
#[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
pub type OwnerId = i64;
/// The key of a certificate's owner (the `ulid-keys` feature), bound and stored lower case as
/// PHP's `HasUlids` writes it; all lower or all upper case reads, mixed case doesn't.
#[cfg(feature = "ulid-keys")]
pub type OwnerId = laravel::str::Ulid;
/// The key of a certificate's owner (the `uuid-keys` feature).
#[cfg(feature = "uuid-keys")]
pub type OwnerId = laravel::str::Uuid;

/// The owner key type this build stores (`bigint`, `ulid` or `uuid`).
#[must_use]
pub const fn owner_key_type() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// The key type in an error message: `integer`, `ULID` or `UUID`.
#[must_use]
pub(crate) const fn described() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ULID"
    } else if cfg!(feature = "uuid-keys") {
        "UUID"
    } else {
        "integer"
    }
}

/// `key` as this build's owner key, when it fits. An integer key given as a string counts only in
/// its canonical spelling (`"5"`; never `"05"`, `"+5"` or `" 5"`), and a ULID only all lower or all
/// upper case, so one owner never answers to many spellings.
#[must_use]
pub(crate) fn parse(key: &RefKey) -> Option<OwnerId> {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        key.as_int()
    }
    #[cfg(feature = "uuid-keys")]
    {
        key.to_string().parse().ok()
    }
    // All lower or all upper case: `Ulid`'s own `FromStr` reads mixed case too.
    #[cfg(feature = "ulid-keys")]
    {
        package_toolkit_for_rust_laravel::ulid::parse_one_case(&key.to_string())
    }
}

/// A stored key as the reference key an owner carries.
#[must_use]
#[allow(clippy::trivially_copy_pass_by_ref)] // `Copy` under every build; a reference reads better.
pub(crate) fn to_ref(id: &OwnerId) -> RefKey {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        RefKey::Int(*id)
    }
    #[cfg(any(feature = "ulid-keys", feature = "uuid-keys"))]
    {
        RefKey::String(id.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    #[test]
    fn integer_keys_are_canonical() {
        assert_eq!(parse(&RefKey::String("5".into())), Some(5));
        assert_eq!(parse(&RefKey::Int(7)), Some(7));
        for odd in ["05", "+5", " 5", "abc", "-1"] {
            assert_eq!(parse(&RefKey::String(odd.into())), None, "{odd}");
        }
        assert_eq!(to_ref(&9), RefKey::Int(9));
        assert_eq!((owner_key_type(), described()), ("bigint", "integer"));
    }

    #[cfg(any(feature = "ulid-keys", feature = "uuid-keys"))]
    #[test]
    fn string_keys_round_trip() {
        let key = if owner_key_type() == "uuid" {
            "0193b6a2-6f1e-7c3a-9d2b-4c5e6f708192"
        } else {
            "01hzy3m5q8v2n4k6r9t0w1x2y3"
        };
        let id = parse(&RefKey::String(key.into())).unwrap_or_else(|| panic!("{key}"));
        assert_eq!(to_ref(&id), RefKey::String(key.to_owned()));
        assert_eq!(parse(&RefKey::Int(7)), None);
        assert_eq!(parse(&RefKey::String("abc".into())), None);
    }

    #[cfg(feature = "ulid-keys")]
    #[test]
    fn ulid_keys_read_one_case_only() {
        let lower = "01hzy3m5q8v2n4k6r9t0w1x2y3";
        let id = parse(&RefKey::String(lower.into()));
        assert!(id.is_some());
        assert_eq!(parse(&RefKey::String(lower.to_ascii_uppercase())), id);
        assert_eq!(parse(&RefKey::String("01hZY3M5Q8V2N4K6R9T0W1X2Y3".into())), None);
    }
}
