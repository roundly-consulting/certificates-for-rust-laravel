//! The SAN domains of a multi-domain certificate (the PHP twin's second migration; SQLite
//! appends the column, as it does for PHP).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("certificates", |table| {
            table.jsonb("domains").nullable();
        })
        .await
}
