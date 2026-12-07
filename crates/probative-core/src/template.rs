//! Commented `probative.toml` templates for `probative init` (section 12).
//!
//! A template has every field the recipe and PoC type require, with a
//! placeholder value in angle brackets (`"<commit>"`) and a comment that says
//! what to put there. It runs nothing and calls no model.

use std::fmt::Write as _;

use crate::manifest::SCHEMA_VERSION;

/// The recipes a template can be made for.
pub const RECIPES: [&str; 3] = ["oss_fuzz", "arvo", "manual"];
/// The PoC types a template can be made for.
pub const POC_TYPES: [&str; 4] = ["fuzz_input", "cli", "harness", "network"];

/// Why a template could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// Unknown recipe.
    #[error("unknown recipe {0:?}; use oss_fuzz, arvo or manual")]
    Recipe(String),
    /// Unknown PoC type.
    #[error("unknown PoC type {0:?}; use fuzz_input, cli, harness or network")]
    PocType(String),
}

/// A commented manifest template for `recipe` and `poc_type`.
pub fn template(recipe: &str, poc_type: &str) -> Result<String, TemplateError> {
    if !RECIPES.contains(&recipe) {
        return Err(TemplateError::Recipe(recipe.chars().take(40).collect()));
    }
    if !POC_TYPES.contains(&poc_type) {
        return Err(TemplateError::PocType(poc_type.chars().take(40).collect()));
    }
    let mut t = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(
        t,
        "# probative.toml: one verification case. Replace every \"<…>\" value.\n\
         # Paths are relative to this file. See docs/manifest.schema.json.\n\
         schema_version = \"{SCHEMA_VERSION}\"\n\n\
         [target]\n\
         # The repository, exactly as in [allowlist] repos of your configuration.\n\
         repo_url = \"<https://github.com/owner/project>\"\n\
         # The affected commit: the full 40-character SHA-1, on a branch or tag.\n\
         commit = \"<commit>\"\n\
         # Optional: the commit that fixes the bug, to check that it does.\n\
         # fix_commit = \"<fix commit>\"\n\n\
         [build]\n\
         recipe = \"{recipe}\"\n\
         # \"address\" (AddressSanitizer) or \"undefined\" (UndefinedBehaviorSanitizer).\n\
         sanitizer = \"address\""
    );
    match recipe {
        "oss_fuzz" => {
            let _ = writeln!(
                t,
                "# The project's directory name in OSS-Fuzz (projects/<name>).\n\
                 oss_fuzz_project = \"<project>\"\n\
                 # Optional: an OSS-Fuzz commit; by default, the one in your configuration.\n\
                 # oss_fuzz_commit = \"<oss-fuzz commit>\""
            );
        }
        "arvo" => {
            let _ = writeln!(
                t,
                "# The ARVO case id. Only cases in Probative's reviewed table are accepted.\n\
                 arvo_id = \"<arvo id>\""
            );
        }
        _ => {
            let _ = writeln!(
                t,
                "# A reviewed recipe from recipes/ or your local recipe directory\n\
                 # (`probative recipes list`).\n\
                 manual = \"<recipe>\""
            );
        }
    }
    let _ = writeln!(
        t,
        "\n[poc]\n\
         type = \"{poc_type}\"\n\
         # The PoC file, inside this directory. Probative never runs it outside the sandbox.\n\
         file = \"<poc/file>\"\n\
         # Optional: its expected SHA-256.\n\
         # sha256 = \"<sha256>\""
    );
    match poc_type {
        "fuzz_input" => {
            let _ = writeln!(
                t,
                "# The fuzz target in /out that reads the PoC.\n\
                 fuzz_target = \"<fuzz target>\""
            );
        }
        "cli" => {
            if recipe != "manual" {
                let _ = writeln!(
                    t,
                    "# cli PoCs run a binary declared by a manual recipe: use recipe = \"manual\"."
                );
            }
            let _ = writeln!(
                t,
                "# A binary declared in the recipe's [binaries], never a path.\n\
                 binary = \"<binary>\"\n\
                 # Its arguments; {{poc}} is replaced by the PoC's path in the sandbox.\n\
                 argv = [\"<argument>\", \"{{poc}}\"]\n\
                 # Or pass the PoC on standard input instead:\n\
                 # stdin = true"
            );
        }
        "harness" => {
            let _ = writeln!(
                t,
                "# \"c\" or \"cpp\". The harness is compiled without network and linked\n\
                 # with the recipe's [harness] flags and libraries.\n\
                 lang = \"c\""
            );
        }
        _ => {
            let _ = writeln!(
                t,
                "# \"server\": the PoC listens and the binary connects to it; \"client\": the reverse.\n\
                 role = \"server\"\n\
                 # \"c\", \"cpp\" or \"python\" (standard library only).\n\
                 lang = \"python\"\n\
                 # A binary declared in the recipe's [binaries].\n\
                 binary = \"<binary>\"\n\
                 # {{port}} is the loopback port: the PoC reads it from PROBATIVE_PORT.\n\
                 argv = [\"<argument>\", \"{{port}}\"]\n\
                 # Optional, for a report's script used as it is: the port it listens on\n\
                 # or connects to, instead of one Probative chooses.\n\
                 # port = 8000\n\
                 # Optional: arguments for the PoC; {{port}} is replaced by the port.\n\
                 # peer_argv = [\"127.0.0.1\", \"{{port}}\"]"
            );
        }
    }
    let _ = writeln!(
        t,
        "\n# What the report claims; every field is optional. The verdict says whether\n\
         # the finding matches it.\n\
         [claim]\n\
         # kind = \"heap-buffer-overflow\"\n\
         # access = \"write\"\n\
         # function = \"<function>\"\n\
         # file = \"<file.c>\"\n\n\
         # Informative only; never changes the verdict.\n\
         # [provenance]\n\
         # reporter = \"<name>\"\n\
         # found_with = \"fuzzing\""
    );
    Ok(t)
}

/// A template with an example value in every placeholder, for documentation
/// and tests. The result is a valid manifest, not a real case.
pub fn fill_with_examples(template: &str) -> String {
    [
        (
            "<https://github.com/owner/project>",
            "https://github.com/curl/curl",
        ),
        ("<commit>", "0123456789abcdef0123456789abcdef01234567"),
        ("<project>", "curl"),
        ("<arvo id>", "42487096"),
        ("<recipe>", "curl-cli"),
        ("<poc/file>", "poc/crash"),
        ("<fuzz target>", "curl_fuzzer_http"),
        ("<binary>", "curl"),
        ("<argument>", "--silent"),
    ]
    .iter()
    .fold(template.to_owned(), |t, (from, to)| t.replace(from, to))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_combination_parses_as_a_manifest_once_filled() {
        for recipe in RECIPES {
            for poc_type in POC_TYPES {
                let filled = fill_with_examples(&template(recipe, poc_type).unwrap());
                let uncommented: Vec<&str> = filled
                    .lines()
                    .filter(|l| !l.trim_start().starts_with('#'))
                    .collect();
                assert!(
                    !uncommented.join("\n").contains('<'),
                    "{recipe}/{poc_type}: a placeholder is left:\n{filled}"
                );
                crate::manifest::Manifest::from_toml_str(&filled)
                    .unwrap_or_else(|e| panic!("{recipe}/{poc_type}: {e}\n{filled}"));
            }
        }
    }

    #[test]
    fn unknown_names_are_refused() {
        assert!(matches!(
            template("docker", "cli"),
            Err(TemplateError::Recipe(_))
        ));
        assert!(matches!(
            template("arvo", "exe"),
            Err(TemplateError::PocType(_))
        ));
    }
}
