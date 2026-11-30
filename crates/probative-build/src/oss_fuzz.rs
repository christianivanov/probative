//! The `oss_fuzz` recipe: build an OSS-Fuzz project from source, without
//! `infra/helper.py`, which starts every container with `--privileged`.
//!
//! Probative repeats helper.py's steps in its own build zone:
//!
//! 1. Read `projects/<name>/` of OSS-Fuzz at the pinned commit
//!    ([`SandboxBackend::fetch_tree`]).
//! 2. Turn the project's Dockerfile into steps ([`crate::dockerfile`]), on
//!    the base image pinned by digest in `oss-fuzz-base-images.toml`, after a
//!    first step that lets apt work without changing user.
//! 3. In the build container, check out the target commit once it is known to
//!    be on a branch or tag (C21), and run `compile` with the environment
//!    helper.py sets: `FUZZING_ENGINE=libfuzzer`, `SANITIZER`,
//!    `ARCHITECTURE=x86_64`, `PROJECT_NAME`, `HELPER=True` and
//!    `FUZZING_LANGUAGE`.

use std::collections::BTreeMap;

use probative_core::config::BuildLimits;
use probative_core::{GitSha, PinnedImage, RepoUrl, Sanitizer, Sha256};
use probative_sandbox::plan::{CompileSpec, FileEntry, ImageStep, SourceSpec, StepsPlan, TreeFile};
use probative_sandbox::{BuildPlan, SandboxBackend};
use serde::Deserialize;

use crate::{BuildError, dockerfile};

/// The reviewed table of base images.
const BASE_IMAGES: &str = include_str!("../oss-fuzz-base-images.toml");
/// The base image whose git reads OSS-Fuzz itself.
const TOOL_IMAGE: (&str, &str) = ("gcr.io/oss-fuzz-base/base-builder", "ubuntu-24-04");
/// The first step of every project image: apt keeps running as root instead
/// of switching to its `_apt` user, which a build container without the
/// `SETUID` and `SETGID` capabilities cannot do.
const APT_CONFIG: (&str, &str) = (
    "/etc/apt/apt.conf.d/99probative",
    "// Written by Probative: build containers cannot switch users.\nAPT::Sandbox::User \"root\";\n",
);
/// Largest Dockerfile or project.yaml read.
const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// What to build.
#[derive(Debug, Clone, Copy)]
pub struct OssFuzzBuild<'a> {
    /// The OSS-Fuzz project name.
    pub project: &'a str,
    /// The OSS-Fuzz repository.
    pub oss_fuzz_repo: &'a RepoUrl,
    /// The pinned OSS-Fuzz commit.
    pub oss_fuzz_commit: &'a GitSha,
    /// The target repository.
    pub repo_url: &'a RepoUrl,
    /// The target commit.
    pub commit: &'a GitSha,
    /// The sanitizer.
    pub sanitizer: Sanitizer,
    /// Whether the operator listed `commit` in `[allowlist] commits`.
    pub operator_allowed: bool,
    /// The fuzz target that must exist after the build, if known.
    pub fuzz_target: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    image: Vec<RawImage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImage {
    name: String,
    tag: String,
    digest: String,
}

/// The pinned image for a `FROM` reference such as
/// `gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04` (no tag means `latest`).
pub fn base_image(from: &str) -> Result<PinnedImage, BuildError> {
    let (name, tag) = match from.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => (name, tag),
        _ => (from, "latest"),
    };
    let table: RawTable =
        toml::from_str(BASE_IMAGES).map_err(|e| BuildError::BaseImageTable(e.to_string()))?;
    let entry = table
        .image
        .iter()
        .find(|image| image.name == name && image.tag == tag)
        .ok_or_else(|| BuildError::UnknownBaseImage(from.chars().take(200).collect()))?;
    PinnedImage::new(format!("{}@{}", entry.name, entry.digest))
        .map_err(|e| BuildError::BaseImageTable(e.to_string()))
}

/// Every pinned base image, for `probative doctor`.
pub fn base_images() -> Result<Vec<PinnedImage>, BuildError> {
    let table: RawTable =
        toml::from_str(BASE_IMAGES).map_err(|e| BuildError::BaseImageTable(e.to_string()))?;
    table
        .image
        .iter()
        .map(|i| {
            PinnedImage::new(format!("{}@{}", i.name, i.digest))
                .map_err(|e| BuildError::BaseImageTable(e.to_string()))
        })
        .collect()
}

fn is_project_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn text_file<'a>(files: &'a [TreeFile], name: &str) -> Result<&'a str, BuildError> {
    let file = files
        .iter()
        .find(|f| f.path == name)
        .ok_or_else(|| BuildError::OssFuzzProject(format!("the project has no {name}")))?;
    if file.bytes.len() > MAX_CONFIG_BYTES {
        return Err(BuildError::OssFuzzProject(format!("{name} is too large")));
    }
    std::str::from_utf8(&file.bytes)
        .map_err(|_| BuildError::OssFuzzProject(format!("{name} is not UTF-8")))
}

/// The `language` of a project.yaml: `c` or `c++`.
fn language(project_yaml: &str) -> Result<&'static str, BuildError> {
    let value = project_yaml
        .lines()
        .find_map(|line| line.strip_prefix("language:"))
        .map(|v| v.trim().trim_matches(['"', '\'']))
        .ok_or_else(|| BuildError::OssFuzzProject("project.yaml has no language".to_owned()))?;
    match value {
        "c" => Ok("c"),
        "c++" => Ok("c++"),
        other => Err(BuildError::OssFuzzProject(format!(
            "the project's language is {:?}; Probative builds C and C++ only",
            other.chars().take(40).collect::<String>()
        ))),
    }
}

/// A short, stable key: the first 16 hex characters of the SHA-256 of the
/// JSON of `fields`, with sorted keys.
fn key(fields: &BTreeMap<&str, String>) -> String {
    let json = serde_json::to_string(fields).unwrap_or_default();
    Sha256::of(json.as_bytes()).as_str()[..16].to_owned()
}

/// A hash of the project directory: paths, modes and contents.
fn files_hash(files: &[TreeFile]) -> String {
    let mut sorted: Vec<&TreeFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let listing: String = sorted
        .iter()
        .map(|f| {
            format!(
                "{} {:o} {}\n",
                f.path,
                f.mode,
                Sha256::of(&f.bytes).as_str()
            )
        })
        .collect();
    Sha256::of(listing.as_bytes()).as_str().to_owned()
}

/// Probative's major and minor version, part of every cache key.
fn probative_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    version
        .rsplit_once('.')
        .map_or(version, |(major_minor, _)| major_minor)
        .to_owned()
}

/// The sanitizer's name in OSS-Fuzz.
fn sanitizer_name(sanitizer: Sanitizer) -> &'static str {
    match sanitizer {
        Sanitizer::Address => "address",
        Sanitizer::Undefined => "undefined",
    }
}

/// The build plan of `build`, from the files of its OSS-Fuzz project.
pub fn plan_from_files(
    build: &OssFuzzBuild<'_>,
    files: &[TreeFile],
) -> Result<BuildPlan, BuildError> {
    if !is_project_name(build.project) {
        return Err(BuildError::OssFuzzProject(format!(
            "{:?} is not an OSS-Fuzz project name",
            build.project.chars().take(80).collect::<String>()
        )));
    }
    if let Some(target) = build.fuzz_target
        && !crate::fuzz::is_plain_name(target)
    {
        return Err(BuildError::FuzzTarget(target.chars().take(80).collect()));
    }
    let parsed = dockerfile::parse(text_file(files, "Dockerfile")?, files)?;
    let language = language(text_file(files, "project.yaml")?)?;
    let base = base_image(&parsed.from)?;
    let sanitizer = sanitizer_name(build.sanitizer);

    let (apt_path, apt_text) = APT_CONFIG;
    let mut steps = vec![ImageStep::Copy {
        dest: apt_path.to_owned(),
        files: vec![FileEntry {
            name: "99probative".to_owned(),
            bytes: apt_text.as_bytes().to_vec(),
            mode: 0o644,
        }],
    }];
    steps.extend(parsed.steps);

    let version = probative_version();
    let image_key = key(&BTreeMap::from([
        (
            "apt_config",
            Sha256::of(apt_text.as_bytes()).as_str().to_owned(),
        ),
        ("base_image_digest", base.digest().to_owned()),
        ("oss_fuzz_commit", build.oss_fuzz_commit.as_str().to_owned()),
        ("oss_fuzz_repo", build.oss_fuzz_repo.as_str().to_owned()),
        ("probative", version.clone()),
        ("project", build.project.to_owned()),
        ("project_files", files_hash(files)),
    ]));
    let cache_key = key(&BTreeMap::from([
        ("commit", build.commit.as_str().to_owned()),
        ("image_key", image_key.clone()),
        ("operator_allowed", build.operator_allowed.to_string()),
        ("probative", version.clone()),
        ("recipe", "oss_fuzz".to_owned()),
        ("repo_url", build.repo_url.as_str().to_owned()),
        ("sanitizer", sanitizer.to_owned()),
    ]));

    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let compile_env = env(&[
        ("FUZZING_ENGINE", "libfuzzer"),
        ("SANITIZER", sanitizer),
        ("ARCHITECTURE", "x86_64"),
        ("PROJECT_NAME", build.project),
        ("HELPER", "True"),
        ("FUZZING_LANGUAGE", language),
    ]);
    let flags = compile_env
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ");
    let metadata = BTreeMap::from([
        ("base_image".to_owned(), base.as_str().to_owned()),
        ("base_image_digest".to_owned(), base.digest().to_owned()),
        ("commit".to_owned(), build.commit.as_str().to_owned()),
        ("flags".to_owned(), flags),
        (
            "oss_fuzz_commit".to_owned(),
            build.oss_fuzz_commit.as_str().to_owned(),
        ),
        ("oss_fuzz_project".to_owned(), build.project.to_owned()),
        (
            "probative_version".to_owned(),
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        ("recipe".to_owned(), "oss_fuzz".to_owned()),
        ("repo_url".to_owned(), build.repo_url.as_str().to_owned()),
        ("sanitizer".to_owned(), sanitizer.to_owned()),
    ]);

    Ok(BuildPlan::Steps(Box::new(StepsPlan {
        base,
        steps,
        image_key,
        source: SourceSpec {
            repo_url: build.repo_url.clone(),
            commit: build.commit.clone(),
            operator_allowed: build.operator_allowed,
        },
        compile: CompileSpec {
            argv: vec!["compile".to_owned()],
            env: compile_env,
        },
        required_outputs: build.fuzz_target.map(str::to_owned).into_iter().collect(),
        metadata,
        cache_key,
    })))
}

/// Reads the OSS-Fuzz project and returns its build plan.
pub async fn plan(
    backend: &dyn SandboxBackend,
    build: &OssFuzzBuild<'_>,
    limits: &BuildLimits,
) -> Result<BuildPlan, BuildError> {
    if !is_project_name(build.project) {
        return Err(BuildError::OssFuzzProject(format!(
            "{:?} is not an OSS-Fuzz project name",
            build.project.chars().take(80).collect::<String>()
        )));
    }
    let tool = base_image(&format!("{}:{}", TOOL_IMAGE.0, TOOL_IMAGE.1))?;
    let files = backend
        .fetch_tree(
            &tool,
            build.oss_fuzz_repo,
            build.oss_fuzz_commit,
            &format!("projects/{}", build.project),
            limits,
        )
        .await?;
    if files.is_empty() {
        return Err(BuildError::OssFuzzProject(format!(
            "OSS-Fuzz has no project named {} at commit {}",
            build.project,
            build.oss_fuzz_commit.as_str()
        )));
    }
    plan_from_files(build, &files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCKERFILE: &str = "FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04\n\
        RUN apt-get -qq update && apt-get install -qq -y cmake make zlib1g-dev\n\
        RUN git clone --depth=1 https://github.com/davea42/libdwarf-code $SRC/libdwarf\n\
        WORKDIR libdwarf\n\
        COPY build.sh $SRC/\n";

    fn files(dockerfile: &str, language: &str) -> Vec<TreeFile> {
        let file = |path: &str, text: &str, mode| TreeFile {
            path: path.to_owned(),
            bytes: text.as_bytes().to_vec(),
            mode,
        };
        vec![
            file("Dockerfile", dockerfile, 0o644),
            file("build.sh", "#!/bin/bash -eu\n", 0o755),
            file(
                "project.yaml",
                &format!("homepage: x\nlanguage: {language}\n"),
                0o644,
            ),
        ]
    }

    struct Inputs {
        repo: RepoUrl,
        oss_fuzz: RepoUrl,
        oss_fuzz_commit: GitSha,
        commit: GitSha,
    }

    fn inputs() -> Inputs {
        Inputs {
            repo: RepoUrl::new("https://github.com/davea42/libdwarf-code").unwrap(),
            oss_fuzz: RepoUrl::new("https://github.com/google/oss-fuzz").unwrap(),
            oss_fuzz_commit: GitSha::new("13df93cc67be7b3e0208a65cd82e1d9a875aee44").unwrap(),
            commit: GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap(),
        }
    }

    fn build(i: &Inputs) -> OssFuzzBuild<'_> {
        OssFuzzBuild {
            project: "libdwarf",
            oss_fuzz_repo: &i.oss_fuzz,
            oss_fuzz_commit: &i.oss_fuzz_commit,
            repo_url: &i.repo,
            commit: &i.commit,
            sanitizer: Sanitizer::Address,
            operator_allowed: false,
            fuzz_target: Some("fuzz_globals"),
        }
    }

    fn steps_plan(plan: BuildPlan) -> StepsPlan {
        match plan {
            BuildPlan::Steps(plan) => *plan,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_project_becomes_a_pinned_plan_with_helper_py_environment() {
        let i = inputs();
        let plan = steps_plan(plan_from_files(&build(&i), &files(DOCKERFILE, "c")).unwrap());
        assert_eq!(
            plan.base.as_str(),
            "gcr.io/oss-fuzz-base/base-builder@sha256:1c238f3cfca1de29105feb73a2e6ebf367063445456c779ad377ae85a44c0813"
        );
        let ImageStep::Copy { dest, files } = &plan.steps[0] else {
            panic!("{:?}", plan.steps[0]);
        };
        assert_eq!(dest, "/etc/apt/apt.conf.d/99probative");
        assert!(String::from_utf8_lossy(&files[0].bytes).contains("APT::Sandbox::User \"root\";"));
        assert_eq!(plan.steps.len(), 5);
        assert_eq!(plan.compile.argv, ["compile"]);
        let env: Vec<String> = plan
            .compile
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        assert_eq!(
            env,
            [
                "FUZZING_ENGINE=libfuzzer",
                "SANITIZER=address",
                "ARCHITECTURE=x86_64",
                "PROJECT_NAME=libdwarf",
                "HELPER=True",
                "FUZZING_LANGUAGE=c"
            ]
        );
        assert_eq!(plan.required_outputs, ["fuzz_globals"]);
        assert_eq!(plan.source.commit, i.commit);
        assert_eq!(plan.metadata["recipe"], "oss_fuzz");
        assert_eq!(plan.metadata["oss_fuzz_commit"], i.oss_fuzz_commit.as_str());
        assert_eq!(plan.cache_key.len(), 16);
        assert_eq!(plan.image_key.len(), 16);
    }

    #[test]
    fn every_build_input_changes_the_cache_key() {
        let i = inputs();
        let base = steps_plan(plan_from_files(&build(&i), &files(DOCKERFILE, "c")).unwrap());
        let other_commit = GitSha::new("1123456789abcdef0123456789abcdef01234567").unwrap();
        let other_repo = RepoUrl::new("https://github.com/example/libdwarf").unwrap();
        let other_oss_fuzz = GitSha::new("23df93cc67be7b3e0208a65cd82e1d9a875aee44").unwrap();
        let variants = [
            OssFuzzBuild {
                commit: &other_commit,
                ..build(&i)
            },
            OssFuzzBuild {
                repo_url: &other_repo,
                ..build(&i)
            },
            OssFuzzBuild {
                sanitizer: Sanitizer::Undefined,
                ..build(&i)
            },
            OssFuzzBuild {
                oss_fuzz_commit: &other_oss_fuzz,
                ..build(&i)
            },
            OssFuzzBuild {
                operator_allowed: true,
                ..build(&i)
            },
        ];
        for variant in variants {
            let plan = steps_plan(plan_from_files(&variant, &files(DOCKERFILE, "c")).unwrap());
            assert_ne!(plan.cache_key, base.cache_key, "{variant:?}");
        }
        // A different project directory changes both keys.
        let changed = steps_plan(
            plan_from_files(&build(&i), &files(&format!("{DOCKERFILE}RUN true\n"), "c")).unwrap(),
        );
        assert_ne!(changed.image_key, base.image_key);
        assert_ne!(changed.cache_key, base.cache_key);
        // The target commit does not change the project image.
        let plan = steps_plan(
            plan_from_files(
                &OssFuzzBuild {
                    commit: &other_commit,
                    ..build(&i)
                },
                &files(DOCKERFILE, "c"),
            )
            .unwrap(),
        );
        assert_eq!(plan.image_key, base.image_key);
        // The same inputs give the same keys.
        let again = steps_plan(plan_from_files(&build(&i), &files(DOCKERFILE, "c")).unwrap());
        assert_eq!(
            (again.image_key, again.cache_key),
            (base.image_key, base.cache_key)
        );
    }

    #[test]
    fn base_images_must_be_in_the_table() {
        assert!(
            base_image("gcr.io/oss-fuzz-base/base-builder")
                .unwrap()
                .as_str()
                .ends_with(
                    "@sha256:036f688603a7b11d4128d130af99beb83f492b791ff874d8567982e6e6b01601"
                )
        );
        assert!(base_image("gcr.io/oss-fuzz-base/base-builder:ubuntu-20-04").is_ok());
        for unknown in [
            "gcr.io/oss-fuzz-base/base-builder-go",
            "gcr.io/oss-fuzz-base/base-builder:ubuntu-26-04",
            "ubuntu:24.04",
            "evil.example/base-builder",
        ] {
            assert!(
                matches!(base_image(unknown), Err(BuildError::UnknownBaseImage(_))),
                "{unknown}"
            );
        }
        assert_eq!(base_images().unwrap().len(), 3);
        let i = inputs();
        let other = DOCKERFILE.replace(":ubuntu-24-04", "-rust");
        assert!(matches!(
            plan_from_files(&build(&i), &files(&other, "c")),
            Err(BuildError::UnknownBaseImage(_))
        ));
    }

    #[test]
    fn only_c_and_cpp_projects_are_built() {
        let i = inputs();
        assert!(plan_from_files(&build(&i), &files(DOCKERFILE, "c++")).is_ok());
        assert!(plan_from_files(&build(&i), &files(DOCKERFILE, "\"c\"")).is_ok());
        for other in ["rust", "go", "python", "jvm"] {
            assert!(matches!(
                plan_from_files(&build(&i), &files(DOCKERFILE, other)),
                Err(BuildError::OssFuzzProject(_))
            ));
        }
    }

    #[test]
    fn project_names_and_fuzz_targets_are_plain_names() {
        let i = inputs();
        for project in ["", "..", "../etc", "a/b", "Lib"] {
            let b = OssFuzzBuild {
                project,
                ..build(&i)
            };
            assert!(matches!(
                plan_from_files(&b, &files(DOCKERFILE, "c")),
                Err(BuildError::OssFuzzProject(_))
            ));
        }
        let b = OssFuzzBuild {
            fuzz_target: Some("../sh"),
            ..build(&i)
        };
        assert!(matches!(
            plan_from_files(&b, &files(DOCKERFILE, "c")),
            Err(BuildError::FuzzTarget(_))
        ));
        let missing: Vec<TreeFile> = files(DOCKERFILE, "c").into_iter().skip(1).collect();
        assert!(matches!(
            plan_from_files(&build(&i), &missing),
            Err(BuildError::OssFuzzProject(_))
        ));
    }

    #[test]
    fn the_version_in_keys_is_major_and_minor() {
        assert_eq!(probative_version().matches('.').count(), 1);
    }
}
