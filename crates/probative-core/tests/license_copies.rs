//! Every crate prepared for crates.io carries the license text, so each
//! package published on its own includes it. The copies must stay identical
//! to the repository's `LICENSE`.

use std::path::Path;

/// The crates with `publish = true`.
const PUBLISHED: &[&str] = &[
    "probative",
    "probative-core",
    "probative-oracle",
    "probative-extract",
    "probative-sandbox",
    "probative-build",
    "probative-verdict",
];

#[test]
fn every_published_crate_carries_the_license() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let license = std::fs::read_to_string(root.join("LICENSE")).unwrap();
    for name in PUBLISHED {
        let copy = std::fs::read_to_string(root.join("crates").join(name).join("LICENSE"))
            .unwrap_or_else(|e| panic!("crates/{name}/LICENSE: {e}"));
        assert!(
            copy == license,
            "crates/{name}/LICENSE must be a copy of LICENSE"
        );
    }
}
