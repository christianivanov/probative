//! The `manual` recipe: reviewed recipes for projects outside OSS-Fuzz and
//! for `cli` PoCs.
//!
//! A recipe is a TOML file (design 7.3). It comes from Probative's own
//! `recipes/` directory, compiled into the binary, or from the operator's
//! local directory (`[recipes] local_dir`); never from a manifest or a
//! report, which can only name it. Both kinds run the same way, in the same
//! build zone.
//!
//! Local recipes are refused when they could have been written by someone
//! else: the directory and every recipe must belong to the user running
//! Probative and not be writable by its group or by others, and symbolic
//! links are refused. A name defined both in `recipes/` and locally is a
//! policy error: nothing is overridden silently.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use probative_core::{GitSha, PinnedImage, RepoUrl, Sanitizer, Sha256};
use probative_sandbox::BuildPlan;
use probative_sandbox::plan::{
    CompileSpec, ImageStep, OUT_DIR, SOURCE_ROOT, SourceSpec, StepsPlan,
};
use serde::{Deserialize, Serialize};

use crate::BuildError;
use crate::common::{
    apt_config_hash, apt_config_step, key, probative_version, sanitizer_flags, sanitizer_name,
};
use crate::fuzz::{SYMBOLIZER, is_plain_name};

/// The recipes reviewed in this repository, compiled into the binary.
const BUILTIN: &[(&str, &str)] = &[
    ("curl", include_str!("../recipes/curl.toml")),
    ("exiv2-cli", include_str!("../recipes/exiv2-cli.toml")),
    ("njs", include_str!("../recipes/njs.toml")),
];
/// Packages every manual build needs, installed before the recipe's own:
/// git for the checkout and llvm for `llvm-symbolizer`.
const PROBATIVE_PACKAGES: [&str; 3] = ["git", "ca-certificates", "llvm"];
/// Where `llvm-symbolizer` is on Debian and Ubuntu with the `llvm` package.
const SYSTEM_SYMBOLIZER: &str = "/usr/bin/llvm-symbolizer";
/// Directory of the declared binaries in the build image.
pub const BIN_DIR: &str = "/out/bin";
/// Variables a recipe may not set: Probative sets the sanitizer flags itself,
/// and the others would change how the sanitizer or the loader behave.
const RESERVED_ENV: [&str; 10] = [
    "CFLAGS",
    "CXXFLAGS",
    "LDFLAGS",
    "ASAN_OPTIONS",
    "UBSAN_OPTIONS",
    "MSAN_OPTIONS",
    "LSAN_OPTIONS",
    "ASAN_SYMBOLIZER_PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];
/// Largest recipe file read.
const MAX_RECIPE_BYTES: u64 = 256 * 1024;

/// Where a recipe comes from, recorded in the verdict as `recipe_source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeSource {
    /// Probative's own `recipes/` directory.
    Builtin,
    /// The operator's local directory.
    Local,
}

impl RecipeSource {
    /// The serialized name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Local => "local",
        }
    }
}

/// A validated manual recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualRecipe {
    /// The recipe name, equal to its file name without `.toml`.
    pub name: String,
    /// Where it comes from.
    pub source: RecipeSource,
    /// SHA-256 of the recipe file's bytes, recorded as `recipe_sha256`.
    pub sha256: Sha256,
    /// The file, for local recipes.
    pub path: Option<PathBuf>,
    /// The base image, pinned by digest. It must use apt.
    pub base_image: PinnedImage,
    /// Packages to install with apt.
    pub packages: Vec<String>,
    /// Where the repository is cloned: `/src/<name>`.
    pub repo_dir: String,
    /// Environment of the build steps.
    pub env: BTreeMap<String, String>,
    /// Build steps, each run with `sh -c` in `repo_dir`.
    pub steps: Vec<String>,
    /// Binaries a PoC may run, by name, and where the build leaves them.
    pub binaries: BTreeMap<String, String>,
    /// How `harness` PoCs compile against the project, if the recipe allows
    /// them.
    pub harness: Option<HarnessFlags>,
}

/// The `[harness]` section of a recipe: compiler and linker flags for
/// harness PoCs. Paths under `/src` are copied into the build image under
/// [`HARNESS_DIR`] after the build, because build images keep only `/out`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarnessFlags {
    /// `-I<path>`, `-D<NAME>[=<value>]` and `-std=<standard>` flags.
    pub cflags: Vec<String>,
    /// Library files (absolute paths), `-L<path>` and `-l<name>` flags.
    pub libs: Vec<String>,
}

/// Where a recipe's harness headers and libraries are kept in the build
/// image: `/src/x` becomes `/out/harness/src/x`.
pub const HARNESS_DIR: &str = "/out/harness";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecipe {
    name: String,
    base_image: String,
    #[serde(default)]
    packages: Vec<String>,
    repo_dir: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    steps: Vec<String>,
    binaries: BTreeMap<String, String>,
    /// Harness PoCs.
    #[serde(default)]
    harness: Option<RawHarness>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHarness {
    #[serde(default)]
    cflags: Vec<String>,
    #[serde(default)]
    libs: Vec<String>,
}

fn invalid(name: &str, reason: impl std::fmt::Display) -> BuildError {
    BuildError::RecipeInvalid(format!("{name}: {reason}"))
}

/// A recipe name: lowercase letters, digits, `.`, `_` and `-`.
pub fn is_recipe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn is_package(name: &str) -> bool {
    let (package, arch) = name.split_once(':').unwrap_or((name, "amd64"));
    !package.is_empty()
        && package.len() <= 100
        && package.as_bytes()[0].is_ascii_alphanumeric()
        && package
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".+-".contains(&b))
        && !arch.is_empty()
        && arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn is_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// An absolute path made of safe characters, without `.` or `..`.
fn is_safe_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 1024
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b))
        && path
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// `-I<path>`, `-D<NAME>[=<value>]` or `-std=<standard>`.
fn is_harness_cflag(flag: &str) -> bool {
    let simple = |v: &str| {
        !v.is_empty()
            && v.len() <= 128
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
    };
    if let Some(path) = flag.strip_prefix("-I") {
        return is_safe_path(path);
    }
    if let Some(define) = flag.strip_prefix("-D") {
        let (name, value) = define.split_once('=').unwrap_or((define, "x"));
        return simple(name)
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && (value.is_empty() || simple(value));
    }
    flag.strip_prefix("-std=").is_some_and(simple)
}

/// An absolute library path, `-L<path>` or `-l<name>`.
fn is_harness_lib(flag: &str) -> bool {
    if let Some(path) = flag.strip_prefix("-L") {
        return is_safe_path(path);
    }
    if let Some(name) = flag.strip_prefix("-l") {
        return !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b));
    }
    is_safe_path(flag)
}

/// The path a harness flag refers to, if any.
fn harness_path(flag: &str) -> Option<&str> {
    let path = flag
        .strip_prefix("-I")
        .or_else(|| flag.strip_prefix("-L"))
        .unwrap_or(flag);
    path.starts_with('/').then_some(path)
}

/// A flag with its path under `/src` moved to [`HARNESS_DIR`].
fn harness_flag_in_image(flag: &str) -> String {
    match harness_path(flag) {
        Some(path) if path.starts_with(&format!("{SOURCE_ROOT}/")) => {
            flag.replacen(path, &format!("{HARNESS_DIR}{path}"), 1)
        }
        _ => flag.to_owned(),
    }
}

/// The compile command of a harness PoC: the language's compiler, the
/// sanitizer flags, the recipe's flags, the harness and the libraries.
pub fn harness_plan(
    recipe: &ManualRecipe,
    lang: probative_core::Lang,
    sanitizer: Sanitizer,
    poc: &probative_core::PocBundle,
) -> Result<probative_sandbox::HarnessPlan, BuildError> {
    let flags = recipe.harness.as_ref().ok_or_else(|| {
        BuildError::RecipePolicy(format!(
            "the recipe {} has no [harness] section, so it does not accept harness PoCs",
            recipe.name
        ))
    })?;
    let compiler = match lang {
        probative_core::Lang::C => "clang",
        probative_core::Lang::Cpp => "clang++",
    };
    let mut argv = vec![compiler.to_owned()];
    argv.extend(sanitizer_flags(sanitizer).split(' ').map(str::to_owned));
    argv.extend(flags.cflags.iter().map(|f| harness_flag_in_image(f)));
    argv.push("-o".to_owned());
    argv.push(probative_sandbox::HARNESS_BINARY.to_owned());
    argv.push(format!(
        "{}/{}",
        probative_sandbox::HARNESS_SOURCE_DIR,
        poc.file_name
    ));
    argv.extend(flags.libs.iter().map(|f| harness_flag_in_image(f)));
    Ok(probative_sandbox::HarnessPlan {
        source_name: poc.file_name.clone(),
        source: poc.bytes.clone(),
        argv,
    })
}

/// The execution of a compiled harness: no arguments, with the symbolizer.
pub fn harness_exec() -> Result<probative_sandbox::ExecSpec, BuildError> {
    Ok(probative_sandbox::ExecSpec::new(
        vec![probative_sandbox::HARNESS_BINARY.to_owned()],
        Some(SYMBOLIZER.to_owned()),
    )?)
}

/// Parses and validates a recipe file.
pub fn parse_recipe(
    bytes: &[u8],
    file_stem: &str,
    source: RecipeSource,
    path: Option<PathBuf>,
) -> Result<ManualRecipe, BuildError> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(file_stem, "not UTF-8"))?;
    let raw: RawRecipe = toml::from_str(text).map_err(|e| invalid(file_stem, e))?;
    if !is_recipe_name(&raw.name) || raw.name != file_stem {
        return Err(invalid(
            file_stem,
            "the name must be the file name without .toml, in lowercase letters, digits, '.', '_' and '-'",
        ));
    }
    let name = raw.name.as_str();
    let base_image = PinnedImage::new(raw.base_image).map_err(|e| invalid(name, e))?;
    if raw.packages.len() > 200 {
        return Err(invalid(name, "too many packages"));
    }
    if let Some(bad) = raw.packages.iter().find(|p| !is_package(p)) {
        return Err(invalid(name, format!("{bad:?} is not a package name")));
    }
    let repo_dir_ok = raw
        .repo_dir
        .strip_prefix(&format!("{SOURCE_ROOT}/"))
        .is_some_and(is_recipe_name);
    if !repo_dir_ok {
        return Err(invalid(
            name,
            format!("repo_dir must be {SOURCE_ROOT}/<name>"),
        ));
    }
    for (key, value) in &raw.env {
        if !is_env_name(key) {
            return Err(invalid(name, format!("{key:?} is not a variable name")));
        }
        if RESERVED_ENV.contains(&key.as_str()) {
            return Err(invalid(
                name,
                format!("{key} is set by Probative, never by a recipe"),
            ));
        }
        if value.contains('\0') || value.len() > 4096 {
            return Err(invalid(name, format!("the value of {key} is invalid")));
        }
    }
    if raw.steps.is_empty() || raw.steps.len() > 100 {
        return Err(invalid(name, "a recipe needs 1 to 100 steps"));
    }
    if raw
        .steps
        .iter()
        .any(|s| s.trim().is_empty() || s.contains('\0') || s.len() > 16 * 1024)
    {
        return Err(invalid(
            name,
            "steps must be non-empty commands without NUL bytes",
        ));
    }
    if raw.binaries.is_empty() {
        return Err(invalid(name, "a recipe declares at least one binary"));
    }
    for (binary, path) in &raw.binaries {
        if !is_plain_name(binary) || !is_safe_path(path) {
            return Err(invalid(
                name,
                format!("binary {binary:?} must be a plain name and {path:?} an absolute path"),
            ));
        }
    }
    let harness = match raw.harness {
        None => None,
        Some(h) => {
            if let Some(bad) = h.cflags.iter().find(|f| !is_harness_cflag(f)) {
                return Err(invalid(
                    name,
                    format!(
                        "harness cflag {bad:?}: only -I<path>, -D<NAME>[=<value>] and -std=<standard> are allowed"
                    ),
                ));
            }
            if let Some(bad) = h.libs.iter().find(|f| !is_harness_lib(f)) {
                return Err(invalid(
                    name,
                    format!(
                        "harness lib {bad:?}: only absolute library paths, -L<path> and -l<name> are allowed"
                    ),
                ));
            }
            if h.cflags.len() + h.libs.len() > 64 {
                return Err(invalid(name, "the harness has more than 64 flags"));
            }
            Some(HarnessFlags {
                cflags: h.cflags,
                libs: h.libs,
            })
        }
    };
    Ok(ManualRecipe {
        name: raw.name,
        source,
        sha256: Sha256::of(bytes),
        path,
        base_image,
        packages: raw.packages,
        repo_dir: raw.repo_dir,
        env: raw.env,
        steps: raw.steps,
        binaries: raw.binaries,
        harness,
    })
}

/// Every recipe Probative can use: its own and the operator's.
#[derive(Debug, Clone)]
pub struct RecipeStore {
    recipes: Vec<ManualRecipe>,
}

impl RecipeStore {
    /// Loads Probative's recipes and those of `local_dir`, which may not
    /// exist.
    pub fn load(local_dir: &Path) -> Result<Self, BuildError> {
        let mut recipes = builtin()?;
        for recipe in load_local(local_dir)? {
            if recipes.iter().any(|r| r.name == recipe.name) {
                return Err(BuildError::RecipePolicy(format!(
                    "recipe {} exists both in Probative's recipes and in {}; rename the local one",
                    recipe.name,
                    local_dir.display()
                )));
            }
            recipes.push(recipe);
        }
        recipes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self { recipes })
    }

    /// Every recipe, sorted by name.
    pub fn recipes(&self) -> &[ManualRecipe] {
        &self.recipes
    }

    /// The recipe with this name.
    pub fn get(&self, name: &str) -> Result<&ManualRecipe, BuildError> {
        self.recipes
            .iter()
            .find(|r| r.name == name)
            .ok_or_else(|| BuildError::RecipeNotFound(name.chars().take(100).collect()))
    }
}

fn builtin() -> Result<Vec<ManualRecipe>, BuildError> {
    BUILTIN
        .iter()
        .map(|(name, text)| parse_recipe(text.as_bytes(), name, RecipeSource::Builtin, None))
        .collect()
}

fn load_local(dir: &Path) -> Result<Vec<ManualRecipe>, BuildError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source: std::io::Error| BuildError::RecipeIo { path, source }
    };
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(dir)(e)),
    };
    if !meta.is_dir() {
        return Err(BuildError::RecipePolicy(format!(
            "{} must be a directory, not a link or a file",
            dir.display()
        )));
    }
    check_private(dir, &meta)?;
    let mut recipes = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(io(dir))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(io(dir))?;
    entries.sort();
    for path in entries {
        let Some(stem) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".toml"))
        else {
            continue;
        };
        let meta = std::fs::symlink_metadata(&path).map_err(io(&path))?;
        if !meta.is_file() {
            return Err(BuildError::RecipePolicy(format!(
                "{} must be a regular file, not a link",
                path.display()
            )));
        }
        check_private(&path, &meta)?;
        if meta.len() > MAX_RECIPE_BYTES {
            return Err(invalid(stem, "the recipe file is too large"));
        }
        let bytes = std::fs::read(&path).map_err(io(&path))?;
        recipes.push(parse_recipe(
            &bytes,
            stem,
            RecipeSource::Local,
            Some(path.clone()),
        )?);
    }
    Ok(recipes)
}

/// The directory or file must belong to the current user and not be
/// writable by its group or by others.
#[cfg(unix)]
fn check_private(path: &Path, meta: &std::fs::Metadata) -> Result<(), BuildError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = current_uid()?;
    if meta.uid() != uid {
        return Err(BuildError::RecipePolicy(format!(
            "{} belongs to another user; local recipes must be yours",
            path.display()
        )));
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(BuildError::RecipePolicy(format!(
            "{} is writable by other users; run chmod go-w on it",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(path: &Path, _meta: &std::fs::Metadata) -> Result<(), BuildError> {
    Err(BuildError::RecipePolicy(format!(
        "local recipes need a Unix system to check who owns {}",
        path.display()
    )))
}

/// The user id of this process, without `unsafe`: the owner of a file it
/// creates.
#[cfg(unix)]
fn current_uid() -> Result<u32, BuildError> {
    use std::os::unix::fs::MetadataExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let probe = std::env::temp_dir().join(format!("probative-uid-{}-{nanos}", std::process::id()));
    let io = |source| BuildError::RecipeIo {
        path: probe.clone(),
        source,
    };
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(io)?;
    let uid = file.metadata().map_err(io).map(|m| m.uid());
    drop(file);
    let _ = std::fs::remove_file(&probe);
    uid
}

/// What to build with a manual recipe.
#[derive(Debug, Clone, Copy)]
pub struct ManualBuild<'a> {
    /// The recipe.
    pub recipe: &'a ManualRecipe,
    /// The repository, cloned into the recipe's `repo_dir`.
    pub repo_url: &'a RepoUrl,
    /// The commit.
    pub commit: &'a GitSha,
    /// The sanitizer.
    pub sanitizer: Sanitizer,
    /// Whether the operator listed `commit` in `[allowlist] commits`.
    pub operator_allowed: bool,
}

/// Quotes a validated path for `sh`.
fn quote(path: &str) -> String {
    format!("'{path}'")
}

/// The build plan of a manual recipe.
pub fn plan(build: &ManualBuild<'_>) -> Result<BuildPlan, BuildError> {
    let recipe = build.recipe;
    let apt_env = vec![("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned())];
    let mut install = vec![
        "apt-get".to_owned(),
        "install".to_owned(),
        "-y".to_owned(),
        "--no-install-recommends".to_owned(),
    ];
    install.extend(PROBATIVE_PACKAGES.iter().map(|&p| p.to_owned()));
    install.extend(recipe.packages.iter().cloned());
    let steps = vec![
        apt_config_step(),
        ImageStep::Run {
            argv: vec!["apt-get".to_owned(), "update".to_owned()],
            env: apt_env.clone(),
        },
        ImageStep::Run {
            argv: install,
            env: apt_env,
        },
        ImageStep::Run {
            argv: [
                "git",
                "clone",
                "--quiet",
                "--no-checkout",
                "--filter=blob:none",
                build.repo_url.as_str(),
                &recipe.repo_dir,
            ]
            .map(str::to_owned)
            .to_vec(),
            env: vec![("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned())],
        },
        ImageStep::Workdir(recipe.repo_dir.clone()),
        ImageStep::Env(recipe.env.clone().into_iter().collect()),
    ];

    // Each step runs in its own shell, as with `sh -c`, then the declared
    // binaries and llvm-symbolizer are copied to /out.
    let mut script = String::from("set -eu\n");
    for step in &recipe.steps {
        script.push_str(&format!("(\n{step}\n)\n"));
    }
    script.push_str(&format!("mkdir -p {BIN_DIR}\n"));
    for (binary, path) in &recipe.binaries {
        script.push_str(&format!("cp -L {} {BIN_DIR}/{binary}\n", quote(path)));
    }
    script.push_str(&format!("cp -L {SYSTEM_SYMBOLIZER} {SYMBOLIZER}\n"));
    // Headers and libraries for harness PoCs: build images keep only /out.
    if let Some(harness) = &recipe.harness {
        for path in harness
            .cflags
            .iter()
            .chain(&harness.libs)
            .filter_map(|f| harness_path(f))
            .filter(|p| p.starts_with(&format!("{SOURCE_ROOT}/")))
        {
            let target = format!("{HARNESS_DIR}{path}");
            let parent = target.rsplit_once('/').map_or(HARNESS_DIR, |(dir, _)| dir);
            script.push_str(&format!(
                "mkdir -p {} && cp -RL {} {}\n",
                quote(parent),
                quote(path),
                quote(&target)
            ));
        }
    }

    let flags = sanitizer_flags(build.sanitizer);
    let compile_env: Vec<(String, String)> = ["CFLAGS", "CXXFLAGS", "LDFLAGS"]
        .iter()
        .map(|k| ((*k).to_owned(), flags.to_owned()))
        .collect();
    let sanitizer = sanitizer_name(build.sanitizer);
    let version = probative_version();
    let image_key = key(&BTreeMap::from([
        ("apt_config", apt_config_hash()),
        ("base_image_digest", recipe.base_image.digest().to_owned()),
        ("probative", version.clone()),
        ("recipe", "manual".to_owned()),
        ("recipe_sha256", recipe.sha256.as_str().to_owned()),
        ("repo_url", build.repo_url.as_str().to_owned()),
    ]));
    let cache_key = key(&BTreeMap::from([
        ("commit", build.commit.as_str().to_owned()),
        ("image_key", image_key.clone()),
        ("operator_allowed", build.operator_allowed.to_string()),
        ("probative", version),
        ("recipe_source", recipe.source.as_str().to_owned()),
        ("sanitizer", sanitizer.to_owned()),
    ]));
    let mut required_outputs: Vec<String> =
        recipe.binaries.keys().map(|b| format!("bin/{b}")).collect();
    required_outputs.push(
        SYMBOLIZER
            .strip_prefix(&format!("{OUT_DIR}/"))
            .unwrap_or("llvm-symbolizer")
            .to_owned(),
    );
    let metadata = BTreeMap::from([
        (
            "base_image".to_owned(),
            recipe.base_image.as_str().to_owned(),
        ),
        (
            "base_image_digest".to_owned(),
            recipe.base_image.digest().to_owned(),
        ),
        ("commit".to_owned(), build.commit.as_str().to_owned()),
        ("flags".to_owned(), flags.to_owned()),
        ("manual".to_owned(), recipe.name.clone()),
        (
            "probative_version".to_owned(),
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        ("recipe".to_owned(), "manual".to_owned()),
        (
            "recipe_sha256".to_owned(),
            recipe.sha256.as_str().to_owned(),
        ),
        (
            "recipe_source".to_owned(),
            recipe.source.as_str().to_owned(),
        ),
        ("repo_url".to_owned(), build.repo_url.as_str().to_owned()),
        ("sanitizer".to_owned(), sanitizer.to_owned()),
    ]);
    Ok(BuildPlan::Steps(Box::new(StepsPlan {
        base: recipe.base_image.clone(),
        steps,
        image_key,
        source: SourceSpec {
            repo_url: build.repo_url.clone(),
            commit: build.commit.clone(),
            operator_allowed: build.operator_allowed,
        },
        compile: CompileSpec {
            argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
            env: compile_env,
        },
        required_outputs,
        metadata,
        cache_key,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECIPE: &str = r#"
name = "example-cli"
base_image = "ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b"
packages = ["clang", "make", "zlib1g-dev", "libc6-dev:i386"]
repo_dir = "/src/example"
env = { CC = "clang" }
steps = ["./configure", 'make -j"$(nproc)"']

[binaries]
example = "/src/example/build/example"
"#;

    fn recipe(text: &str) -> Result<ManualRecipe, BuildError> {
        parse_recipe(text.as_bytes(), "example-cli", RecipeSource::Builtin, None)
    }

    const HARNESS: &str = "\n[harness]\ncflags = [\"-I/src/example/include\", \"-DEXAMPLE_FUZZ=1\", \"-std=c11\"]\nlibs = [\"/src/example/build/libexample.a\", \"-L/usr/lib/x86_64-linux-gnu\", \"-lz\"]\n";

    #[test]
    fn harness_flags_are_restricted() {
        let r = recipe(&format!("{RECIPE}{HARNESS}")).unwrap();
        let h = r.harness.unwrap();
        assert_eq!(h.cflags.len(), 3);
        assert_eq!(h.libs.len(), 3);
        assert!(recipe(RECIPE).unwrap().harness.is_none());
        for bad_cflag in [
            "-fplugin=/x.so",
            "-I../x",
            "-Iinclude",
            "-D1X",
            "-DX=$(id)",
            "-include/x.h",
            "-B/x",
        ] {
            let text = format!("{RECIPE}\n[harness]\ncflags = [{bad_cflag:?}]\n");
            assert!(recipe(&text).is_err(), "{bad_cflag}");
        }
        for bad_lib in ["-Wl,-rpath,/x", "libx.a", "-l", "-l$(x)", "/x/../y.a", "-L"] {
            let text = format!("{RECIPE}\n[harness]\nlibs = [{bad_lib:?}]\n");
            assert!(recipe(&text).is_err(), "{bad_lib}");
        }
    }

    #[test]
    fn harness_plans_compile_against_the_copied_headers_and_libraries() {
        let r = recipe(&format!("{RECIPE}{HARNESS}")).unwrap();
        let poc = probative_core::PocBundle {
            file_name: "poc.cpp".into(),
            bytes: b"int main() {}".to_vec(),
            sha256: Sha256::of(b"int main() {}"),
        };
        let plan = harness_plan(&r, probative_core::Lang::Cpp, Sanitizer::Address, &poc).unwrap();
        assert_eq!(
            plan.argv,
            [
                "clang++",
                "-fsanitize=address",
                "-fno-omit-frame-pointer",
                "-g",
                "-O1",
                "-I/out/harness/src/example/include",
                "-DEXAMPLE_FUZZ=1",
                "-std=c11",
                "-o",
                "/out/probative-harness",
                "/probative-harness/poc.cpp",
                "/out/harness/src/example/build/libexample.a",
                "-L/usr/lib/x86_64-linux-gnu",
                "-lz",
            ]
        );
        assert_eq!(plan.source, poc.bytes);
        assert!(!format!("{plan:?}").contains("int main"));
        let c = harness_plan(&r, probative_core::Lang::C, Sanitizer::Undefined, &poc).unwrap();
        assert_eq!(c.argv[0], "clang");
        assert!(
            c.argv
                .contains(&"-fno-sanitize-recover=undefined".to_owned())
        );
        let without = recipe(RECIPE).unwrap();
        assert!(matches!(
            harness_plan(&without, probative_core::Lang::C, Sanitizer::Address, &poc),
            Err(BuildError::RecipePolicy(_))
        ));
        assert_eq!(harness_exec().unwrap().argv(), ["/out/probative-harness"]);
    }

    #[test]
    fn the_build_keeps_harness_paths_under_src() {
        let r = recipe(&format!("{RECIPE}{HARNESS}")).unwrap();
        let repo = RepoUrl::new("https://github.com/example/example").unwrap();
        let commit = GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap();
        let BuildPlan::Steps(plan) = plan(&ManualBuild {
            recipe: &r,
            repo_url: &repo,
            commit: &commit,
            sanitizer: Sanitizer::Address,
            operator_allowed: false,
        })
        .unwrap() else {
            panic!("a manual recipe builds from source");
        };
        let script = &plan.compile.argv[2];
        assert!(script.contains("mkdir -p '/out/harness/src/example' && cp -RL '/src/example/include' '/out/harness/src/example/include'"), "{script}");
        assert!(script.contains("cp -RL '/src/example/build/libexample.a' '/out/harness/src/example/build/libexample.a'"), "{script}");
        assert!(!script.contains("/out/harness/usr"), "{script}");
    }

    #[test]
    fn every_builtin_recipe_is_valid_and_listed() {
        let recipes = builtin().unwrap();
        assert!(recipes.iter().all(|r| r.source == RecipeSource::Builtin));
        let mut on_disk: Vec<String> =
            std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/recipes"))
                .unwrap()
                .filter_map(|e| {
                    let name = e.unwrap().file_name().into_string().unwrap();
                    name.strip_suffix(".toml").map(str::to_owned)
                })
                .collect();
        on_disk.sort();
        let mut listed: Vec<String> = recipes.into_iter().map(|r| r.name).collect();
        listed.sort();
        assert_eq!(listed, on_disk, "every file in recipes/ must be in BUILTIN");
    }

    #[test]
    fn a_valid_recipe_is_read_with_its_hash() {
        let r = recipe(RECIPE).unwrap();
        assert_eq!(r.name, "example-cli");
        assert_eq!(r.sha256, Sha256::of(RECIPE.as_bytes()));
        assert_eq!(r.binaries["example"], "/src/example/build/example");
        assert_eq!(r.steps.len(), 2);
    }

    #[test]
    fn invalid_recipes_are_refused() {
        let with = |from: &str, to: &str| RECIPE.replace(from, to);
        for bad in [
            with("name = \"example-cli\"", "name = \"other\""),
            with(
                "@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b",
                ":24.04",
            ),
            with("\"make\"", "\"make; rm -rf /\""),
            with("/src/example\"\nenv", "/opt/example\"\nenv"),
            with("/src/example\"\nenv", "/src/../etc\"\nenv"),
            with("CC = \"clang\"", "CFLAGS = \"-O0\""),
            with("CC = \"clang\"", "LD_PRELOAD = \"/x.so\""),
            with("CC = \"clang\"", "ASAN_OPTIONS = \"detect_leaks=1\""),
            with(
                "steps = [\"./configure\", 'make -j\"$(nproc)\"']",
                "steps = []",
            ),
            with(
                "example = \"/src/example/build/example\"",
                "\"../sh\" = \"/bin/sh\"",
            ),
            with(
                "example = \"/src/example/build/example\"",
                "example = \"build/example\"",
            ),
            with(
                "example = \"/src/example/build/example\"",
                "example = \"/src/x'; rm -rf /'\"",
            ),
            with("[binaries]", "extra = 1\n[binaries]"),
        ] {
            assert!(
                matches!(recipe(&bad), Err(BuildError::RecipeInvalid(_))),
                "{bad}"
            );
        }
        assert!(
            recipe(&format!(
                "{RECIPE}\n[harness]\ncflags = [\"-I/src/example\"]\n"
            ))
            .is_ok()
        );
    }

    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn local_recipes_are_loaded_with_their_origin_and_hash() {
        let dir = private_dir();
        let path = write(dir.path(), "example-cli.toml", RECIPE, 0o600);
        write(dir.path(), "notes.txt", "ignored", 0o644);
        let store = RecipeStore::load(dir.path()).unwrap();
        let local = store.get("example-cli").unwrap();
        assert_eq!(local.source, RecipeSource::Local);
        assert_eq!(local.sha256, Sha256::of(RECIPE.as_bytes()));
        assert_eq!(local.path.as_deref(), Some(path.as_path()));
        assert_eq!(
            store.get("exiv2-cli").unwrap().source,
            RecipeSource::Builtin
        );
        assert!(matches!(
            store.get("missing"),
            Err(BuildError::RecipeNotFound(_))
        ));
        // A missing directory just means no local recipes.
        let none = RecipeStore::load(&dir.path().join("absent")).unwrap();
        assert!(
            none.recipes()
                .iter()
                .all(|r| r.source == RecipeSource::Builtin)
        );
    }

    #[test]
    fn a_local_recipe_cannot_take_a_builtin_name() {
        let dir = private_dir();
        let text = RECIPE.replace("example-cli", "exiv2-cli");
        write(dir.path(), "exiv2-cli.toml", &text, 0o600);
        assert!(matches!(
            RecipeStore::load(dir.path()),
            Err(BuildError::RecipePolicy(message)) if message.contains("exiv2-cli")
        ));
    }

    #[test]
    fn local_recipes_writable_by_others_or_linked_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        // A recipe writable by the group.
        let dir = private_dir();
        write(dir.path(), "example-cli.toml", RECIPE, 0o620);
        assert!(matches!(
            RecipeStore::load(dir.path()),
            Err(BuildError::RecipePolicy(_))
        ));
        // A directory writable by others.
        let dir = private_dir();
        write(dir.path(), "example-cli.toml", RECIPE, 0o600);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o707)).unwrap();
        assert!(matches!(
            RecipeStore::load(dir.path()),
            Err(BuildError::RecipePolicy(_))
        ));
        // A recipe that is a symbolic link.
        let dir = private_dir();
        let target = write(dir.path(), "real.txt", RECIPE, 0o600);
        std::os::unix::fs::symlink(&target, dir.path().join("example-cli.toml")).unwrap();
        assert!(matches!(
            RecipeStore::load(dir.path()),
            Err(BuildError::RecipePolicy(_))
        ));
        // A directory that is a symbolic link.
        let dir = private_dir();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            RecipeStore::load(&link),
            Err(BuildError::RecipePolicy(_))
        ));
    }

    fn inputs() -> (RepoUrl, GitSha) {
        (
            RepoUrl::new("https://github.com/example/example").unwrap(),
            GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap(),
        )
    }

    fn steps_plan(plan: BuildPlan) -> StepsPlan {
        match plan {
            BuildPlan::Steps(plan) => *plan,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_plan_installs_clones_builds_and_copies_the_binaries() {
        let r = recipe(RECIPE).unwrap();
        let (repo, commit) = inputs();
        let build = ManualBuild {
            recipe: &r,
            repo_url: &repo,
            commit: &commit,
            sanitizer: Sanitizer::Address,
            operator_allowed: false,
        };
        let plan = steps_plan(plan(&build).unwrap());
        assert_eq!(plan.base, r.base_image);
        let ImageStep::Run { argv, .. } = &plan.steps[2] else {
            panic!("{:?}", plan.steps[2]);
        };
        assert_eq!(
            &argv[4..],
            [
                "git",
                "ca-certificates",
                "llvm",
                "clang",
                "make",
                "zlib1g-dev",
                "libc6-dev:i386"
            ]
        );
        let ImageStep::Run { argv, .. } = &plan.steps[3] else {
            panic!("{:?}", plan.steps[3]);
        };
        assert_eq!(&argv[..2], ["git", "clone"]);
        assert_eq!(
            &argv[5..],
            ["https://github.com/example/example", "/src/example"]
        );
        assert_eq!(plan.steps[4], ImageStep::Workdir("/src/example".into()));
        let script = &plan.compile.argv[2];
        assert!(script.starts_with("set -eu\n(\n./configure\n)\n(\nmake -j\"$(nproc)\"\n)\n"));
        assert!(script.contains("cp -L '/src/example/build/example' /out/bin/example\n"));
        assert!(script.ends_with("cp -L /usr/bin/llvm-symbolizer /out/llvm-symbolizer\n"));
        let env: Vec<String> = plan
            .compile
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        assert_eq!(
            env,
            [
                "CFLAGS=-fsanitize=address -fno-omit-frame-pointer -g -O1",
                "CXXFLAGS=-fsanitize=address -fno-omit-frame-pointer -g -O1",
                "LDFLAGS=-fsanitize=address -fno-omit-frame-pointer -g -O1",
            ]
        );
        assert_eq!(plan.required_outputs, ["bin/example", "llvm-symbolizer"]);
        assert_eq!(plan.metadata["recipe_source"], "builtin");
        assert_eq!(plan.metadata["recipe_sha256"], r.sha256.as_str());
        assert_eq!(plan.metadata["manual"], "example-cli");

        let ubsan = steps_plan(plan_for(&r, Sanitizer::Undefined, false));
        assert!(
            ubsan.compile.env[0]
                .1
                .starts_with("-fsanitize=undefined -fno-sanitize-recover=undefined")
        );
    }

    fn plan_for(r: &ManualRecipe, sanitizer: Sanitizer, allowed: bool) -> BuildPlan {
        let (repo, commit) = inputs();
        plan(&ManualBuild {
            recipe: r,
            repo_url: &repo,
            commit: &commit,
            sanitizer,
            operator_allowed: allowed,
        })
        .unwrap()
    }

    #[test]
    fn the_recipe_bytes_and_origin_change_the_cache_key() {
        let r = recipe(RECIPE).unwrap();
        let base = steps_plan(plan_for(&r, Sanitizer::Address, false));
        let edited = recipe(&format!("{RECIPE}# a comment\n")).unwrap();
        let edited = steps_plan(plan_for(&edited, Sanitizer::Address, false));
        assert_ne!(edited.image_key, base.image_key);
        assert_ne!(edited.cache_key, base.cache_key);
        let local = ManualRecipe {
            source: RecipeSource::Local,
            ..r.clone()
        };
        assert_ne!(
            steps_plan(plan_for(&local, Sanitizer::Address, false)).cache_key,
            base.cache_key
        );
        assert_ne!(
            steps_plan(plan_for(&r, Sanitizer::Undefined, false)).cache_key,
            base.cache_key
        );
        assert_ne!(
            steps_plan(plan_for(&r, Sanitizer::Address, true)).cache_key,
            base.cache_key
        );
    }
}
