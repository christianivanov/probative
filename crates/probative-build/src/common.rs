//! Pieces shared by the recipes that build from source.

use std::collections::BTreeMap;

use probative_core::{Sanitizer, Sha256};
use probative_sandbox::plan::{FileEntry, ImageStep};

/// apt keeps running as root instead of switching to its `_apt` user, which a
/// build container without the `SETUID` and `SETGID` capabilities cannot do.
const APT_CONFIG: (&str, &str) = (
    "/etc/apt/apt.conf.d/99probative",
    "// Written by Probative: build containers cannot switch users.\nAPT::Sandbox::User \"root\";\n",
);

/// The first step of every project image: the apt configuration above.
pub(crate) fn apt_config_step() -> ImageStep {
    let (path, text) = APT_CONFIG;
    ImageStep::Copy {
        dest: path.to_owned(),
        files: vec![FileEntry {
            name: "99probative".to_owned(),
            bytes: text.as_bytes().to_vec(),
            mode: 0o644,
        }],
    }
}

/// Hash of the apt configuration, part of the project image keys.
pub(crate) fn apt_config_hash() -> String {
    Sha256::of(APT_CONFIG.1.as_bytes()).as_str().to_owned()
}

/// A short, stable key: the first 16 hex characters of the SHA-256 of the
/// JSON of `fields`, with sorted keys.
pub(crate) fn key(fields: &BTreeMap<&str, String>) -> String {
    let json = serde_json::to_string(fields).unwrap_or_default();
    Sha256::of(json.as_bytes()).as_str()[..16].to_owned()
}

/// Probative's major and minor version, part of every cache key.
pub(crate) fn probative_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    version
        .rsplit_once('.')
        .map_or(version, |(major_minor, _)| major_minor)
        .to_owned()
}

/// The sanitizer's name, as OSS-Fuzz and the verdict write it.
pub(crate) fn sanitizer_name(sanitizer: Sanitizer) -> &'static str {
    match sanitizer {
        Sanitizer::Address => "address",
        Sanitizer::Undefined => "undefined",
    }
}

/// The compiler flags Probative adds to every manual build (design 7.3).
pub(crate) fn sanitizer_flags(sanitizer: Sanitizer) -> &'static str {
    match sanitizer {
        Sanitizer::Address => "-fsanitize=address -fno-omit-frame-pointer -g -O1",
        Sanitizer::Undefined => {
            "-fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_in_keys_is_major_and_minor() {
        assert_eq!(probative_version().matches('.').count(), 1);
    }

    #[test]
    fn keys_depend_on_every_field() {
        let a = key(&BTreeMap::from([("a", "1".to_owned())]));
        assert_eq!(a.len(), 16);
        assert_ne!(a, key(&BTreeMap::from([("a", "2".to_owned())])));
        assert_ne!(a, key(&BTreeMap::from([("b", "1".to_owned())])));
    }
}
