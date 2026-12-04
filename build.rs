//! Rebuilds the crate when a migration changes (they are embedded).

fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}
