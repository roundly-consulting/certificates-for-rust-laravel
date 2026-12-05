//! The `certificates` registry, column for column the PHP twin's migration.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("certificates", |table| {
            table.id();
            table.string("name").index();
            table.string("domain").index();
            table.string("driver").default("kubernetes").index();
            table.string("status").default("pending").index();
            table.string("issuer").nullable();
            table.string("serial").nullable();
            table.string("fingerprint").nullable();
            // `CERTIFICATES_KEY_TYPE`: the crate's `uuid-keys` / `ulid-keys` feature picks the column.
            #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
            table.nullable_morphs("certifiable");
            #[cfg(feature = "uuid-keys")]
            table.nullable_uuid_morphs("certifiable");
            #[cfg(feature = "ulid-keys")]
            table.nullable_ulid_morphs("certifiable");
            table.timestamp("issued_at").nullable();
            table.timestamp("expires_at").nullable().index();
            table.timestamp("last_renewed_at").nullable();
            table.text("last_error").nullable();
            table.jsonb("meta").nullable();
            table.timestamps();
            table.soft_deletes();
            table.unique(["driver", "name"]);
        })
        .await
}
