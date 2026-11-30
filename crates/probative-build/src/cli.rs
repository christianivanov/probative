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
