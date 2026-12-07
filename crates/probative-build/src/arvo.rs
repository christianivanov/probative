//! The `arvo` recipe: prebuilt images from [ARVO](https://github.com/n132/arvo).
//!
//! ARVO publishes every case as two images, `n132/arvo:<id>-vul` with the
//! vulnerable build and `n132/arvo:<id>-fix` with the fixed one. Probative
//! uses them as build images, pinned by the digests of a reviewed table that
//! is compiled into the binary (`arvo-images.toml`). An id that is not in the
//! table is refused; nothing is resolved on Docker Hub at run time.
//!
//! Layout of an ARVO image, as inspected for this recipe:
//!
//! - the libFuzzer targets are in `/out` ([`crate::fuzz::OUT_DIR`]), usually
//!   next to `llvm-symbolizer` ([`crate::fuzz::SYMBOLIZER`]); older images
//!   only have `/usr/local/bin/llvm-symbolizer`, which the table names for
//!   their cases;
//! - the testcase is [`POC_PATH`]. Probative never runs it from there: the PoC
//!   of a manifest is injected under `/poc`, and the run container's `/tmp` is
//!   an empty tmpfs that hides the image's own `/tmp`;
//! - the image's command is `sleep infinity`, and `/usr/bin/arvo` is a script
//!   that runs `/out/<target> /tmp/poc` with ARVO's own sanitizer options.
//!   Probative never runs that script: the run container replaces the
//!   entrypoint with the fuzz target itself and sets its own options.

use probative_core::PinnedImage;
use probative_sandbox::BuildPlan;
use serde::Deserialize;

use crate::BuildError;
use crate::fuzz::SYMBOLIZER;

/// Where the images come from.
pub const IMAGE_REPOSITORY: &str = "n132/arvo";
/// Where an ARVO image keeps the case's testcase. Used only to copy it out of
/// a container that is never started, for the evaluation.
pub const POC_PATH: &str = "/tmp/poc";

/// The reviewed table of images.
const TABLE: &str = include_str!("../arvo-images.toml");

/// Which build of a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    /// The vulnerable build (`-vul`).
    Vulnerable,
    /// The build with the developer's fix (`-fix`).
    Fixed,
}

/// One ARVO case of the reviewed table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArvoCase {
    /// The ARVO id.
    pub id: String,
    /// The OSS-Fuzz project, for reviewers.
    pub project: String,
    /// The project's source checkout inside the image: `repo_dir` in the
    /// table, or `/src/<project>`. The oracle classifies frames under it as
    /// project code. It is not the image's working directory, which for some
    /// projects is a fuzzer repository (`/src/curl_fuzzer`) or `/src` itself.
    pub repo_dir: String,
    /// The image's `llvm-symbolizer`: `symbolizer` in the table, or
    /// `/out/llvm-symbolizer`.
    pub symbolizer: String,
    /// The vulnerable image.
    pub vulnerable: PinnedImage,
    /// The fixed image.
    pub fixed: PinnedImage,
}

impl ArvoCase {
    /// The image of one variant.
    pub fn image(&self, variant: Variant) -> &PinnedImage {
        match variant {
            Variant::Vulnerable => &self.vulnerable,
            Variant::Fixed => &self.fixed,
        }
    }

    /// The build plan of one variant: the image, fetched by digest.
    pub fn build_plan(&self, variant: Variant) -> BuildPlan {
        BuildPlan::Prebuilt {
            image: self.image(variant).clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    case: Vec<RawCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    id: String,
    project: String,
    #[serde(default)]
    repo_dir: Option<String>,
    #[serde(default)]
    symbolizer: Option<String>,
    vul: String,
    fix: String,
}

fn is_arvo_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit())
}

/// A source directory directly under `/src`, as OSS-Fuzz projects clone
/// them: `/src/<name>` with a plain name.
fn is_src_dir(dir: &str) -> bool {
    dir.strip_prefix("/src/").is_some_and(|name| {
        !name.is_empty()
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    })
}

/// Where ARVO images keep `llvm-symbolizer`.
const SYMBOLIZERS: [&str; 2] = [SYMBOLIZER, "/usr/local/bin/llvm-symbolizer"];

fn parse_table(text: &str) -> Result<Vec<ArvoCase>, BuildError> {
    let invalid = |reason: String| BuildError::ArvoTable(reason);
    let raw: RawTable = toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
    let mut cases: Vec<ArvoCase> = Vec::with_capacity(raw.case.len());
    for case in raw.case {
        if !is_arvo_id(&case.id) {
            return Err(invalid(format!("{:?} is not a numeric id", case.id)));
        }
        if cases.iter().any(|c| c.id == case.id) {
            return Err(invalid(format!("case {} is listed twice", case.id)));
        }
        let pin = |digest: &str| {
            PinnedImage::new(format!("{IMAGE_REPOSITORY}@{digest}"))
                .map_err(|e| invalid(format!("case {}: {e}", case.id)))
        };
        let repo_dir = case
            .repo_dir
            .unwrap_or_else(|| format!("/src/{}", case.project));
        if !is_src_dir(&repo_dir) {
            return Err(invalid(format!(
                "case {}: {repo_dir:?} is not a directory directly under /src",
                case.id
            )));
        }
        let symbolizer = case.symbolizer.unwrap_or_else(|| SYMBOLIZER.to_owned());
        if !SYMBOLIZERS.contains(&symbolizer.as_str()) {
            return Err(invalid(format!(
                "case {}: {symbolizer:?} is not a known symbolizer path",
                case.id
            )));
        }
        cases.push(ArvoCase {
            vulnerable: pin(&case.vul)?,
            fixed: pin(&case.fix)?,
            id: case.id,
            project: case.project,
            repo_dir,
            symbolizer,
        });
    }
    Ok(cases)
}

/// Every case of the reviewed table.
pub fn cases() -> Result<Vec<ArvoCase>, BuildError> {
    parse_table(TABLE)
}

/// The case with this id, or [`BuildError::UnknownArvoId`].
pub fn case(id: &str) -> Result<ArvoCase, BuildError> {
    cases()?
        .into_iter()
        .find(|case| case.id == id)
        .ok_or_else(|| BuildError::UnknownArvoId(id.chars().take(40).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_valid() {
        let cases = cases().unwrap();
        assert_eq!(cases.len(), 301);
        for case in &cases {
            assert!(!case.project.is_empty());
            assert_ne!(case.vulnerable, case.fixed, "{}", case.id);
            assert!(case.vulnerable.as_str().starts_with("n132/arvo@sha256:"));
        }
    }

    /// The table and appendix B of the evaluation plan list the same images.
    #[test]
    fn the_table_matches_the_evaluation_plan() {
        let plan = include_str!("../../../docs/EVAL_PLAN.md");
        let appendix = plan.split("## Appendix B").nth(1).unwrap();
        let documented: Vec<(String, String, String)> = appendix
            .lines()
            .filter_map(|line| {
                let cells: Vec<&str> = line
                    .split('|')
                    .map(|c| c.trim().trim_matches('`'))
                    .collect();
                (cells.len() == 5 && is_arvo_id(cells[1])).then(|| {
                    (
                        cells[1].to_owned(),
                        cells[2].to_owned(),
                        cells[3].to_owned(),
                    )
                })
            })
            .collect();
        let table: Vec<(String, String, String)> = cases()
            .unwrap()
            .into_iter()
            .map(|c| {
                (
                    c.id,
                    c.vulnerable.digest().to_owned(),
                    c.fixed.digest().to_owned(),
                )
            })
            .collect();
        assert_eq!(table, documented);
    }

    #[test]
    fn known_cases_resolve_to_pinned_images() {
        let case = case("42521899").unwrap();
        assert_eq!(case.project, "hunspell");
        assert_eq!(case.repo_dir, "/src/hunspell");
        // curl's images work in the fuzzer repository; the table says where
        // curl itself is.
        assert_eq!(super::case("42539533").unwrap().repo_dir, "/src/curl");
        assert_eq!(case.symbolizer, SYMBOLIZER);
        assert_eq!(
            super::case("42483620").unwrap().symbolizer,
            "/usr/local/bin/llvm-symbolizer"
        );
        assert_eq!(
            case.build_plan(Variant::Vulnerable),
            BuildPlan::Prebuilt {
                image: PinnedImage::new(
                    "n132/arvo@sha256:713381849f3d1deb68a954646f559246dd3e3d8842cff52a0a806a73651ce578"
                )
                .unwrap()
            }
        );
        assert_eq!(
            case.image(Variant::Fixed).digest(),
            "sha256:cf0ffeac94cbac746865ce534c7ed7d5247fbb16d9c5177bb64792a439784259"
        );
    }

    #[test]
    fn unknown_cases_are_refused() {
        for id in ["42487096", "", "abc", "42521899-vul", "../42521899"] {
            assert!(
                matches!(case(id), Err(BuildError::UnknownArvoId(_))),
                "{id:?}"
            );
        }
    }

    #[test]
    fn invalid_tables_are_refused() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let entry = |id: &str, vul: &str| {
            format!(
                "[[case]]\nid = \"{id}\"\nproject = \"p\"\nvul = \"{vul}\"\nfix = \"{digest}\"\n"
            )
        };
        assert!(parse_table(&entry("1", &digest)).is_ok());
        let custom = format!("{}repo_dir = \"/src/binutils-gdb\"\n", entry("1", &digest));
        assert_eq!(
            parse_table(&custom).unwrap()[0].repo_dir,
            "/src/binutils-gdb"
        );
        for bad in [
            entry("x1", &digest),
            entry("1", "sha256:abc"),
            entry("1", "latest"),
            format!("{}{}", entry("1", &digest), entry("1", &digest)),
            format!("{}extra = 1\n", entry("1", &digest)),
            format!("{}repo_dir = \"/src\"\n", entry("1", &digest)),
            format!("{}repo_dir = \"/src/a/b\"\n", entry("1", &digest)),
            format!("{}repo_dir = \"/src/..\"\n", entry("1", &digest)),
            format!("{}repo_dir = \"/out/p\"\n", entry("1", &digest)),
            format!("{}symbolizer = \"/poc/x\"\n", entry("1", &digest)),
        ] {
            assert!(
                matches!(parse_table(&bad), Err(BuildError::ArvoTable(_))),
                "{bad}"
            );
        }
    }
}
