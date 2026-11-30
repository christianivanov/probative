//! Backend-neutral description of a build from source.
//!
//! A recipe turns its trusted configuration (an OSS-Fuzz project, a manual
//! recipe) into a [`StepsPlan`]: a pinned base image, the steps that prepare
//! the project image, the source checkout and the compile command. A backend
//! executes the plan in its isolated build zone. Nothing here mentions Docker.

use std::collections::BTreeMap;

use probative_core::{GitSha, PinnedImage, RepoUrl};

/// Directory of the instrumented binaries in every build image.
pub const OUT_DIR: &str = "/out";
/// The build metadata file, written into [`OUT_DIR`] after a build.
pub const BUILD_INFO_PATH: &str = "/out/probative-build.json";
/// Where builds look for the checkout of the target repository.
pub const SOURCE_ROOT: &str = "/src";

/// How to build an image from source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepsPlan {
    /// The base image, pinned by digest.
    pub base: PinnedImage,
    /// Steps that turn the base image into the project image. They run in
    /// order, in the build zone, before anything else.
    pub steps: Vec<ImageStep>,
    /// Hex key of the project image (the base plus `steps`). The project
    /// image does not depend on the target commit, so builds of different
    /// commits share it.
    pub image_key: String,
    /// The repository and commit to check out.
    pub source: SourceSpec,
    /// The command that builds the instrumented binaries into [`OUT_DIR`].
    pub compile: CompileSpec,
    /// Files that must exist in [`OUT_DIR`] after the build, relative to it
    /// and at most one directory deep (`xml`, `bin/xmllint`).
    pub required_outputs: Vec<String>,
    /// Build metadata written to [`BUILD_INFO_PATH`]. The backend adds
    /// `repo_dir` (where the source was found) and `outputs`.
    pub metadata: BTreeMap<String, String>,
    /// Hex key of the build image: a hash of every build input.
    pub cache_key: String,
}

/// One step that prepares the project image, as in a Dockerfile.
///
/// Paths and values may refer to the image's environment as `$NAME` or
/// `${NAME}`; the backend expands them. Commands are not expanded: a shell
/// command does its own expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageStep {
    /// Runs a command as root, with network access.
    Run {
        /// The command, in exec form.
        argv: Vec<String>,
        /// Extra environment for this command only (build arguments).
        env: Vec<(String, String)>,
    },
    /// Adds files, owned by root.
    Copy {
        /// The destination: a directory if it ends with `/` or there are
        /// several files, otherwise the path of the single file. Relative
        /// paths are relative to the working directory.
        dest: String,
        /// The files.
        files: Vec<FileEntry>,
    },
    /// Sets the working directory; relative paths are relative to the
    /// current one.
    Workdir(String),
    /// Sets environment variables for later steps and for the build.
    Env(Vec<(String, String)>),
}

/// A file added to an image.
#[derive(Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The file name, without directories.
    pub name: String,
    /// The contents.
    pub bytes: Vec<u8>,
    /// The permission bits.
    pub mode: u32,
}

impl std::fmt::Debug for FileEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileEntry")
            .field("name", &self.name)
            .field("len", &self.bytes.len())
            .field("mode", &format_args!("{:o}", self.mode))
            .finish()
    }
}

/// The source checkout of a build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpec {
    /// The repository: the checkout under [`SOURCE_ROOT`] whose `origin`
    /// is this URL.
    pub repo_url: RepoUrl,
    /// The commit to build.
    pub commit: GitSha,
    /// Whether the operator listed this commit in `[allowlist] commits`, so
    /// it may be built even if no branch or tag of the repository contains
    /// it.
    pub operator_allowed: bool,
}

/// The compile command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileSpec {
    /// The command, in exec form, run in the project image's working
    /// directory.
    pub argv: Vec<String>,
    /// Environment for the command.
    pub env: Vec<(String, String)>,
}

/// A file of a repository tree, fetched with
/// [`SandboxBackend::fetch_tree`](crate::SandboxBackend::fetch_tree).
#[derive(Clone, PartialEq, Eq)]
pub struct TreeFile {
    /// The path, relative to the fetched directory.
    pub path: String,
    /// The contents.
    pub bytes: Vec<u8>,
    /// The permission bits.
    pub mode: u32,
}

impl std::fmt::Debug for TreeFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeFile")
            .field("path", &self.path)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Expands `$NAME` and `${NAME}` with `env`, as a Dockerfile does. Unknown
/// names expand to nothing; `\$` is a literal `$`.
pub fn expand_vars(text: &str, env: &[(String, String)]) -> String {
    let lookup = |name: &str| {
        env.iter()
            .rev()
            .find(|(key, _)| key == name)
            .map_or("", |(_, value)| value.as_str())
    };
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'$') => {
                out.push('$');
                chars.next();
            }
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                let name: String = chars.by_ref().take_while(|&c| c != '}').collect();
                out.push_str(lookup(&name));
            }
            '$' if chars.peek().is_some_and(|&c| is_name(c)) => {
                let mut name = String::new();
                while let Some(&c) = chars.peek().filter(|&&c| is_name(c)) {
                    name.push(c);
                    chars.next();
                }
                out.push_str(lookup(&name));
            }
            c => out.push(c),
        }
    }
    out
}

/// Resolves `path` against the working directory `workdir` and normalizes
/// `.` and `..`, never going above `/`.
pub fn resolve_path(workdir: &str, path: &str) -> String {
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", workdir.trim_end_matches('/'))
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn variables_expand_like_a_dockerfile() {
        let env = env(&[("SRC", "/src"), ("A", "1"), ("A", "2")]);
        assert_eq!(expand_vars("$SRC/curl_fuzzer", &env), "/src/curl_fuzzer");
        assert_eq!(expand_vars("${SRC}/x", &env), "/src/x");
        assert_eq!(expand_vars("$A", &env), "2");
        assert_eq!(expand_vars("$MISSING/x", &env), "/x");
        assert_eq!(expand_vars("a\\$SRC", &env), "a$SRC");
        assert_eq!(expand_vars("cost $ 5", &env), "cost $ 5");
        assert_eq!(expand_vars("plain", &env), "plain");
    }

    #[test]
    fn paths_resolve_against_the_working_directory() {
        assert_eq!(resolve_path("/src", "libxml2"), "/src/libxml2");
        assert_eq!(resolve_path("/src/", "./a/../b"), "/src/b");
        assert_eq!(resolve_path("/src", "/out"), "/out");
        assert_eq!(resolve_path("/", "../../etc"), "/etc");
        assert_eq!(resolve_path("/src", ""), "/src");
    }
}
