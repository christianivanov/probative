//! A strict reader for the Dockerfiles of OSS-Fuzz projects.
//!
//! Probative does not hand Dockerfiles to a Docker builder: it turns them into
//! [`ImageStep`]s that the sandbox runs in its own hardened build containers.
//! Only what OSS-Fuzz projects use is accepted: one `FROM`, `ARG`, `ENV`,
//! `RUN`, `WORKDIR` and `COPY` of files from the project directory, plus the
//! harmless `LABEL` and `MAINTAINER`, which are ignored. Anything else is
//! refused: `ADD` (it can download URLs), several stages, `USER`, `SHELL`,
//! `ENTRYPOINT`, `CMD`, `--mount` and the other instruction flags.

use probative_sandbox::plan::{FileEntry, ImageStep, TreeFile};

use crate::BuildError;

/// The platform every build targets, for `TARGETPLATFORM` and friends.
const PLATFORM_ARGS: [(&str, &str); 6] = [
    ("TARGETPLATFORM", "linux/amd64"),
    ("TARGETOS", "linux"),
    ("TARGETARCH", "amd64"),
    ("BUILDPLATFORM", "linux/amd64"),
    ("BUILDOS", "linux"),
    ("BUILDARCH", "amd64"),
];

/// A Dockerfile, as steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dockerfile {
    /// The base image, as written after `FROM`.
    pub from: String,
    /// The steps after `FROM`.
    pub steps: Vec<ImageStep>,
}

fn error(line: usize, message: impl std::fmt::Display) -> BuildError {
    BuildError::Dockerfile(format!("line {line}: {message}"))
}

/// Logical lines: continuations joined, comments and blank lines dropped,
/// each with the number of its first physical line.
fn logical_lines(text: &str) -> Result<Vec<(usize, String)>, BuildError> {
    let mut lines = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') {
            if current.is_none()
                && trimmed
                    .to_ascii_lowercase()
                    .replace(' ', "")
                    .starts_with("#escape=")
            {
                return Err(error(number, "the escape directive is not supported"));
            }
            continue;
        }
        if trimmed.is_empty() && current.is_none() {
            continue;
        }
        let (continues, content) = match raw.trim_end().strip_suffix('\\') {
            Some(content) => (true, content),
            None => (false, raw.trim_end()),
        };
        let entry = current.get_or_insert_with(|| (number, String::new()));
        if !entry.1.is_empty() {
            entry.1.push(' ');
        }
        entry.1.push_str(content.trim());
        if !continues && let Some(done) = current.take() {
            lines.push(done);
        }
    }
    if let Some((number, _)) = current {
        return Err(error(number, "the last line ends with a continuation"));
    }
    Ok(lines)
}

/// Splits `NAME=value` pairs, with double-quoted values.
fn parse_pairs(line: usize, text: &str) -> Result<Vec<(String, String)>, BuildError> {
    let mut pairs = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            return Ok(pairs);
        }
        let name: String = chars.by_ref().take_while(|&c| c != '=').collect();
        if !is_name(&name) {
            return Err(error(line, format!("invalid variable name {name:?}")));
        }
        let mut value = String::new();
        let mut quoted = false;
        while let Some(&c) = chars.peek() {
            match c {
                '"' => {
                    quoted = !quoted;
                    chars.next();
                }
                '\\' if quoted => {
                    chars.next();
                    if let Some(next) = chars.next() {
                        if next != '"' && next != '\\' {
                            value.push('\\');
                        }
                        value.push(next);
                    }
                }
                c if c.is_whitespace() && !quoted => break,
                c => {
                    value.push(c);
                    chars.next();
                }
            }
        }
        if quoted {
            return Err(error(line, "unterminated quote"));
        }
        pairs.push((name, value));
    }
}

fn is_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Files of the project directory that a `COPY` source names: a path, or a
/// `*` pattern in its last component. Directories are not supported.
fn copy_sources(
    line: usize,
    pattern: &str,
    context: &[TreeFile],
) -> Result<Vec<FileEntry>, BuildError> {
    let pattern = pattern.trim_start_matches("./");
    if pattern.is_empty() || pattern.starts_with('/') || pattern.split('/').any(|p| p == "..") {
        return Err(error(
            line,
            format!("COPY source {pattern:?} is outside the project"),
        ));
    }
    let matches = |path: &str| -> bool {
        match pattern.rsplit_once('/') {
            Some((dir, last)) => path
                .rsplit_once('/')
                .is_some_and(|(d, name)| d == dir && glob_match(last, name)),
            None => !path.contains('/') && glob_match(pattern, path),
        }
    };
    let files: Vec<FileEntry> = context
        .iter()
        .filter(|file| matches(&file.path))
        .map(|file| FileEntry {
            name: file
                .path
                .rsplit_once('/')
                .map_or(file.path.clone(), |(_, name)| name.to_owned()),
            bytes: file.bytes.clone(),
            mode: file.mode,
        })
        .collect();
    if files.is_empty() {
        let is_dir = context.iter().any(|file| {
            file.path
                .starts_with(&format!("{}/", pattern.trim_end_matches('/')))
        });
        return Err(error(
            line,
            if is_dir {
                format!("COPY of the directory {pattern:?} is not supported")
            } else {
                format!("COPY source {pattern:?} matches no file of the project")
            },
        ));
    }
    Ok(files)
}

/// `*` matches any run of characters; everything else is literal.
fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((prefix, rest)) => {
            let Some(tail) = name.strip_prefix(prefix) else {
                return false;
            };
            (0..=tail.len())
                .filter(|&i| tail.is_char_boundary(i))
                .any(|i| glob_match(rest, &tail[i..]))
        }
    }
}

/// Reads a Dockerfile whose `COPY` sources come from `context`.
pub fn parse(text: &str, context: &[TreeFile]) -> Result<Dockerfile, BuildError> {
    let mut from: Option<String> = None;
    let mut args: Vec<(String, String)> = Vec::new();
    let mut steps = Vec::new();
    for (line, content) in logical_lines(text)? {
        let (keyword, rest) = content
            .split_once(char::is_whitespace)
            .map_or((content.as_str(), ""), |(k, r)| (k, r.trim()));
        let keyword = keyword.to_ascii_uppercase();
        if rest.starts_with("--") {
            return Err(error(line, format!("{keyword} flags are not supported")));
        }
        if from.is_none() && keyword != "FROM" && keyword != "ARG" {
            return Err(error(line, "the first instruction must be FROM"));
        }
        match keyword.as_str() {
            "FROM" => {
                if from.is_some() {
                    return Err(error(line, "several stages are not supported"));
                }
                let mut words = rest.split_whitespace();
                let image = words
                    .next()
                    .ok_or_else(|| error(line, "FROM needs an image"))?;
                if words.next().is_some() {
                    return Err(error(line, "named stages are not supported"));
                }
                from = Some(image.to_owned());
            }
            "ARG" => {
                let (name, default) = rest
                    .split_once('=')
                    .map_or((rest, None), |(n, v)| (n, Some(v)));
                if !is_name(name) {
                    return Err(error(line, format!("invalid ARG {rest:?}")));
                }
                let value = PLATFORM_ARGS
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
                    .or_else(|| default.map(|d| d.trim_matches('"').to_owned()))
                    .unwrap_or_default();
                args.retain(|(n, _)| n != name);
                args.push((name.to_owned(), value));
            }
            "ENV" => {
                let pairs = if rest.contains('=') {
                    parse_pairs(line, rest)?
                } else {
                    let (name, value) = rest
                        .split_once(char::is_whitespace)
                        .ok_or_else(|| error(line, "ENV needs a name and a value"))?;
                    if !is_name(name) {
                        return Err(error(line, format!("invalid variable name {name:?}")));
                    }
                    vec![(name.to_owned(), value.trim().to_owned())]
                };
                steps.push(ImageStep::Env(pairs));
            }
            "RUN" => {
                let argv = if rest.starts_with('[') {
                    serde_json::from_str::<Vec<String>>(rest)
                        .map_err(|e| error(line, format!("invalid RUN in exec form: {e}")))?
                } else {
                    vec!["/bin/sh".to_owned(), "-c".to_owned(), rest.to_owned()]
                };
                if argv.is_empty() || rest.is_empty() {
                    return Err(error(line, "RUN needs a command"));
                }
                steps.push(ImageStep::Run {
                    argv,
                    env: args.clone(),
                });
            }
            "WORKDIR" => {
                if rest.is_empty() {
                    return Err(error(line, "WORKDIR needs a path"));
                }
                steps.push(ImageStep::Workdir(rest.to_owned()));
            }
            "COPY" => {
                if rest.starts_with('[') {
                    return Err(error(line, "COPY in exec form is not supported"));
                }
                let words: Vec<&str> = rest.split_whitespace().collect();
                let Some((dest, sources)) = words.split_last().filter(|(_, s)| !s.is_empty())
                else {
                    return Err(error(line, "COPY needs a source and a destination"));
                };
                let mut files = Vec::new();
                for source in sources {
                    files.extend(copy_sources(line, source, context)?);
                }
                let dest = if files.len() > 1 && !dest.ends_with('/') {
                    format!("{dest}/")
                } else {
                    (*dest).to_owned()
                };
                steps.push(ImageStep::Copy { dest, files });
            }
            "LABEL" | "MAINTAINER" => {}
            other => {
                return Err(error(line, format!("{other} is not supported")));
            }
        }
    }
    let from = from.ok_or_else(|| BuildError::Dockerfile("there is no FROM".to_owned()))?;
    Ok(Dockerfile { from, steps })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Vec<TreeFile> {
        [
            "Dockerfile",
            "build.sh",
            "run_tests.sh",
            "project.yaml",
            "patches/a.diff",
        ]
        .iter()
        .map(|path| TreeFile {
            path: (*path).to_owned(),
            bytes: path.as_bytes().to_vec(),
            mode: if path.ends_with(".sh") { 0o755 } else { 0o644 },
        })
        .collect()
    }

    fn run(cmd: &str, env: &[(&str, &str)]) -> ImageStep {
        ImageStep::Run {
            argv: vec!["/bin/sh".into(), "-c".into(), cmd.into()],
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    /// The libdwarf Dockerfile at the pinned OSS-Fuzz commit, without its
    /// license header.
    #[test]
    fn the_libdwarf_dockerfile() {
        let text = "FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04\n\
            RUN apt-get -qq update && apt-get install -qq -y cmake make zlib1g-dev\n\
            RUN git clone --depth=1 https://github.com/davea42/libdwarf-code $SRC/libdwarf\n\
            WORKDIR libdwarf\n\
            COPY build.sh run_tests.sh $SRC/\n";
        let parsed = parse(text, &context()).unwrap();
        assert_eq!(
            parsed.from,
            "gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04"
        );
        assert_eq!(parsed.steps.len(), 4);
        assert_eq!(
            parsed.steps[1],
            run(
                "git clone --depth=1 https://github.com/davea42/libdwarf-code $SRC/libdwarf",
                &[]
            )
        );
        assert_eq!(parsed.steps[2], ImageStep::Workdir("libdwarf".into()));
        let ImageStep::Copy { dest, files } = &parsed.steps[3] else {
            panic!("{:?}", parsed.steps[3]);
        };
        assert_eq!(dest, "$SRC/");
        let names: Vec<(&str, u32)> = files.iter().map(|f| (f.name.as_str(), f.mode)).collect();
        assert_eq!(names, [("build.sh", 0o755), ("run_tests.sh", 0o755)]);
    }

    /// The libxml2 Dockerfile: an ARG, a multi-line RUN and a relative WORKDIR.
    #[test]
    fn the_libxml2_dockerfile() {
        let text = "# Copyright\n\
            FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04\n\
            ARG TARGETPLATFORM\n\
            RUN apt-get update && \\\n    case \"$TARGETPLATFORM\" in \\\n        'linux/arm64') EXTRA_PACKAGES='' ;; \\\n        *)             EXTRA_PACKAGES='zlib1g-dev:i386 liblzma-dev:i386' ;; \\\n    esac\n\
            RUN git clone --depth 1 https://gitlab.gnome.org/GNOME/libxml2.git\n\
            WORKDIR libxml2\n\
            COPY build.sh $SRC/\n";
        let parsed = parse(text, &context()).unwrap();
        let ImageStep::Run { argv, env } = &parsed.steps[0] else {
            panic!("{:?}", parsed.steps[0]);
        };
        assert_eq!(
            env,
            &[("TARGETPLATFORM".to_owned(), "linux/amd64".to_owned())]
        );
        assert!(
            argv[2].starts_with("apt-get update && case \"$TARGETPLATFORM\" in 'linux/arm64')")
        );
        assert!(argv[2].ends_with("esac"));
        // ARG values only reach later RUN steps.
        assert_eq!(
            parsed.steps[1],
            run(
                "git clone --depth 1 https://gitlab.gnome.org/GNOME/libxml2.git",
                &[("TARGETPLATFORM", "linux/amd64")]
            )
        );
    }

    #[test]
    fn env_takes_both_forms_and_quotes() {
        let parsed = parse(
            "FROM base\nENV A=1 B=\"two words\" C=\"x\\\"y\"\nENV LEGACY some value\n",
            &[],
        )
        .unwrap();
        let pair = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        assert_eq!(
            parsed.steps,
            [
                ImageStep::Env(vec![
                    pair("A", "1"),
                    pair("B", "two words"),
                    pair("C", "x\"y")
                ]),
                ImageStep::Env(vec![pair("LEGACY", "some value")]),
            ]
        );
    }

    #[test]
    fn run_takes_the_exec_form() {
        let parsed = parse("FROM base\nRUN [\"make\", \"-j4\"]\n", &[]).unwrap();
        assert_eq!(
            parsed.steps,
            [ImageStep::Run {
                argv: vec!["make".into(), "-j4".into()],
                env: Vec::new()
            }]
        );
    }

    #[test]
    fn copy_takes_patterns_and_paths() {
        let parsed = parse(
            "FROM base\nCOPY *.sh /src/\nCOPY patches/a.diff /src/p.diff\n",
            &context(),
        )
        .unwrap();
        let names = |step: &ImageStep| match step {
            ImageStep::Copy { dest, files } => (
                dest.clone(),
                files.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
            ),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            names(&parsed.steps[0]),
            (
                "/src/".to_owned(),
                vec!["build.sh".to_owned(), "run_tests.sh".to_owned()]
            )
        );
        assert_eq!(
            names(&parsed.steps[1]),
            ("/src/p.diff".to_owned(), vec!["a.diff".to_owned()])
        );
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "RUN true\n",
            "FROM a\nFROM b\n",
            "FROM a AS build\n",
            "FROM --platform=linux/arm64 a\n",
            "FROM a\nADD https://example.com/x.tar.gz /src/\n",
            "FROM a\nUSER nobody\n",
            "FROM a\nSHELL [\"/bin/bash\", \"-c\"]\n",
            "FROM a\nENTRYPOINT [\"x\"]\n",
            "FROM a\nCMD [\"x\"]\n",
            "FROM a\nRUN --mount=type=secret,id=x cat /run/secrets/x\n",
            "FROM a\nRUN --network=host true\n",
            "FROM a\nCOPY --from=other /x /y\n",
            "FROM a\nCOPY --chown=1:1 build.sh /src/\n",
            "FROM a\nCOPY ../secret /src/\n",
            "FROM a\nCOPY /etc/passwd /src/\n",
            "FROM a\nCOPY missing.sh /src/\n",
            "FROM a\nCOPY patches /src/patches\n",
            "FROM a\nRUN echo \\\n",
            "# escape=`\nFROM a\n",
            "FROM a\nENV 1A=x\n",
            "FROM a\nENV A=\"open\n",
            "",
        ] {
            assert!(
                matches!(parse(text, &context()), Err(BuildError::Dockerfile(_))),
                "{text:?}"
            );
        }
    }

    #[test]
    fn harmless_metadata_is_ignored() {
        let parsed = parse("FROM a\nLABEL x=y\nMAINTAINER someone\n", &[]).unwrap();
        assert!(parsed.steps.is_empty());
    }

    #[test]
    fn globs_match_any_run_of_characters() {
        assert!(glob_match("*.sh", "build.sh"));
        assert!(glob_match("b*d.sh", "build.sh"));
        assert!(glob_match("*", "x"));
        assert!(!glob_match("*.sh", "build.py"));
        assert!(!glob_match("a*", "ba"));
    }
}
