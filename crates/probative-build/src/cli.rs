//! How a `cli` PoC runs: a binary the recipe declared, with the manifest's
//! arguments, `{poc}` replaced by the PoC's path in the sandbox, and the PoC
//! on the standard input when the manifest says `stdin = true`.

use probative_sandbox::ExecSpec;

use crate::BuildError;
use crate::fuzz::{SYMBOLIZER, is_plain_name};
use crate::manual::{BIN_DIR, ManualRecipe};

/// The placeholder replaced by the PoC's path.
pub const POC_PLACEHOLDER: &str = "{poc}";

/// The execution of a `cli` PoC against a build of `recipe`.
pub fn cli_exec(
    recipe: &ManualRecipe,
    binary: &str,
    argv: &[String],
    stdin: bool,
    poc_path: &str,
    poc_bytes: &[u8],
) -> Result<ExecSpec, BuildError> {
    if !is_plain_name(binary) || !recipe.binaries.contains_key(binary) {
        return Err(BuildError::CliBinary {
            binary: binary.chars().take(80).collect(),
            recipe: recipe.name.clone(),
        });
    }
    let mut full = vec![format!("{BIN_DIR}/{binary}")];
    full.extend(
        argv.iter()
            .map(|arg| arg.replace(POC_PLACEHOLDER, poc_path)),
    );
    let exec = ExecSpec::new(full, Some(SYMBOLIZER.to_owned()))?;
    Ok(if stdin {
        exec.with_stdin(poc_bytes.to_vec())
    } else {
        exec
    })
}

/// The placeholder of a network PoC's loopback port in `argv`.
pub const PORT_PLACEHOLDER: &str = "{port}";

/// The target of a network PoC: a binary declared in the recipe, with
/// `{port}` replaced by the loopback port Probative chose.
pub fn network_target_exec(
    recipe: &ManualRecipe,
    binary: &str,
    argv: &[String],
    port: u16,
) -> Result<ExecSpec, BuildError> {
    if !is_plain_name(binary) || !recipe.binaries.contains_key(binary) {
        return Err(BuildError::CliBinary {
            binary: binary.chars().take(80).collect(),
            recipe: recipe.name.clone(),
        });
    }
    let mut full = vec![format!("{BIN_DIR}/{binary}")];
    full.extend(
        argv.iter()
            .map(|arg| arg.replace(PORT_PLACEHOLDER, &port.to_string())),
    );
    Ok(ExecSpec::new(full, Some(SYMBOLIZER.to_owned()))?)
}

/// The arguments of a network PoC itself, from the manifest's `peer_argv`,
/// with `{port}` replaced by the loopback port of the run.
pub fn network_peer_args(peer_argv: &[String], port: u16) -> Vec<String> {
    peer_argv
        .iter()
        .map(|arg| arg.replace(PORT_PLACEHOLDER, &port.to_string()))
        .collect()
}

/// How a C or C++ network PoC is compiled: no sanitizer and no project
/// flags, since it is the peer, not the target. Its source is the PoC file.
pub fn network_peer_compile(
    lang: probative_core::PeerLang,
    source_name: &str,
    source: &[u8],
) -> Option<probative_sandbox::HarnessPlan> {
    let compiler = match lang {
        probative_core::PeerLang::C => "clang",
        probative_core::PeerLang::Cpp => "clang++",
        probative_core::PeerLang::Python => return None,
    };
    Some(probative_sandbox::HarnessPlan {
        source_name: source_name.to_owned(),
        source: source.to_vec(),
        argv: vec![
            compiler.to_owned(),
            "-O1".to_owned(),
            "-g".to_owned(),
            "-o".to_owned(),
            probative_sandbox::HARNESS_BINARY.to_owned(),
            format!("{}/{source_name}", probative_sandbox::HARNESS_SOURCE_DIR),
        ],
    })
}

/// A random high port for one network run. The namespace is private to the
/// run, so any free port works; a random one keeps PoCs from hard-coding it.
pub fn network_port() -> Result<u16, BuildError> {
    let [a, b] =
        probative_core::random::os_random::<2>().map_err(|e| BuildError::Network(e.to_string()))?;
    Ok(20_000 + u16::from_be_bytes([a, b]) % 40_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manual::{RecipeSource, parse_recipe};

    fn recipe() -> ManualRecipe {
        let text = r#"
name = "example-cli"
base_image = "ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b"
repo_dir = "/src/example"
steps = ["make"]
[binaries]
xmllint = "/src/example/xmllint"
"#;
        parse_recipe(text.as_bytes(), "example-cli", RecipeSource::Local, None).unwrap()
    }

    #[test]
    fn network_targets_get_the_port() {
        let args = vec![
            "--port".to_owned(),
            "{port}".to_owned(),
            "http://127.0.0.1:{port}/".to_owned(),
        ];
        let exec = network_target_exec(&recipe(), "xmllint", &args, 40123).unwrap();
        assert_eq!(
            exec.argv(),
            [
                "/out/bin/xmllint",
                "--port",
                "40123",
                "http://127.0.0.1:40123/"
            ]
        );
        assert!(network_target_exec(&recipe(), "curl", &args, 1).is_err());
        assert_eq!(
            network_peer_args(&["127.0.0.1".to_owned(), "{port}".to_owned()], 8000),
            ["127.0.0.1", "8000"]
        );
        assert!(network_peer_args(&[], 8000).is_empty());
        let port = network_port().unwrap();
        assert!((20_000..60_000).contains(&port));
        let plan = network_peer_compile(probative_core::PeerLang::Cpp, "server.cpp", b"x").unwrap();
        assert_eq!(plan.argv[0], "clang++");
        assert_eq!(plan.argv.last().unwrap(), "/probative-harness/server.cpp");
        assert!(network_peer_compile(probative_core::PeerLang::Python, "s.py", b"x").is_none());
    }

    #[test]
    fn the_poc_path_replaces_the_placeholder() {
        let args = vec![
            "--noout".to_owned(),
            "{poc}".to_owned(),
            "--file={poc}".to_owned(),
        ];
        let exec = cli_exec(&recipe(), "xmllint", &args, false, "/poc/crash", b"bytes").unwrap();
        assert_eq!(
            exec.argv(),
            [
                "/out/bin/xmllint",
                "--noout",
                "/poc/crash",
                "--file=/poc/crash"
            ]
        );
        assert_eq!(exec.symbolizer(), Some("/out/llvm-symbolizer"));
        assert_eq!(exec.stdin(), None);
    }

    #[test]
    fn the_poc_can_go_to_standard_input() {
        let exec = cli_exec(
            &recipe(),
            "xmllint",
            &["-".to_owned()],
            true,
            "/poc/crash",
            b"bytes",
        )
        .unwrap();
        assert_eq!(exec.argv(), ["/out/bin/xmllint", "-"]);
        assert_eq!(exec.stdin(), Some(&b"bytes"[..]));
    }

    #[test]
    fn only_declared_binaries_run() {
        for binary in ["sh", "../xmllint", "/bin/sh", ""] {
            assert!(
                matches!(
                    cli_exec(&recipe(), binary, &[], false, "/poc/crash", b""),
                    Err(BuildError::CliBinary { .. })
                ),
                "{binary:?}"
            );
        }
    }
}
