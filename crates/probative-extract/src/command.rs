//! Commands in a report that run one of the recipe's binaries, such as
//! `curl --netrc-file .netrc test.local`, split into words as a POSIX shell
//! would, without expanding anything.
//!
//! Nothing is ever executed: the words only become a manifest's `argv`,
//! which runs inside the sandbox.

/// A command that runs a recipe binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// The binary, as the recipe names it.
    pub binary: String,
    /// The arguments after the binary, as written.
    pub args: Vec<String>,
}

/// Every command in `text` whose program is one of `binaries` (compared by
/// file name, so `./src/.libs/curl` is `curl`). Lines may be continued with
/// a trailing backslash; a leading `$ ` prompt, inline-code backticks and
/// `NAME=value` environment assignments are skipped. Words after an unquoted
/// `|`, `;`, `&`, `<` or `>` are not part of the command.
pub fn invocations(text: &str, binaries: &[&str]) -> Vec<Invocation> {
    let mut out = Vec::new();
    for line in logical_lines(text) {
        let mut line = line.trim();
        line = line.strip_prefix("$ ").unwrap_or(line);
        line = line.trim_matches('`').trim();
        let Some(words) = shell_words(line) else {
            continue;
        };
        let mut words = words
            .into_iter()
            .skip_while(|w| is_assignment(w))
            .peekable();
        let Some(program) = words.next() else {
            continue;
        };
        let name = program.rsplit('/').next().unwrap_or(&program);
        let Some(binary) = binaries.iter().find(|b| **b == name) else {
            continue;
        };
        let invocation = Invocation {
            binary: (*binary).to_owned(),
            args: words.collect(),
        };
        if !invocation.args.is_empty() && !out.contains(&invocation) {
            out.push(invocation);
        }
    }
    out
}

/// Lines with backslash continuations joined.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        let trimmed = line.trim_end();
        if let Some(head) = trimmed.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
        } else {
            current.push_str(trimmed);
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && !name.as_bytes()[0].is_ascii_digit()
    })
}

/// Splits `line` into words with POSIX shell quoting: single quotes,
/// double quotes (with `\"`, `\\`, `\$` and `` \` `` escapes) and backslash
/// escapes. Stops at an unquoted `|`, `;`, `&`, `<`, `>` or `#` that starts
/// a word. `None` if a quote is not closed or the line expands something
/// (`$`, `` ` ``), whose value the report does not give.
pub fn shell_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '|' | ';' | '&' | '<' | '>' => {
                // `2>&1`: the digit belongs to the redirection.
                if in_word && word.bytes().all(|b| b.is_ascii_digit()) {
                    word.clear();
                    in_word = false;
                }
                break;
            }
            '#' if !in_word => break,
            '$' | '`' => return None,
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.peek() {
                            Some(&n @ ('"' | '\\' | '$' | '`')) => {
                                word.push(n);
                                chars.next();
                            }
                            _ => word.push('\\'),
                        },
                        '$' | '`' => return None,
                        c => word.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(n) = chars.next() {
                    word.push(n);
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_words_like_a_shell() {
        assert_eq!(
            shell_words(r#"curl -H "Connection: Upgrade" 'a b' c\ d -o /dev/null 2>&1 | tee"#)
                .unwrap(),
            vec![
                "curl",
                "-H",
                "Connection: Upgrade",
                "a b",
                "c d",
                "-o",
                "/dev/null"
            ]
        );
        assert_eq!(shell_words("curl 'open"), None);
        assert_eq!(shell_words("curl $HOME"), None);
    }

    #[test]
    fn finds_commands_of_recipe_binaries() {
        let text = "  `curl --netrc-file .netrc test.local`\n\
            git clone https://github.com/curl/curl.git\n\
            \n    ASAN_OPTIONS=detect_leaks=0 LD_LIBRARY_PATH=./lib/.libs \\\n\
            \x20     ./src/.libs/curl -u guest:guest \\\n\
            \x20     \"smb://127.0.0.1:5445/share1/file1\" -o /dev/null\n\
            $ curl --netrc-file .netrc test.local\n";
        let found = invocations(text, &["curl"]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].args, vec!["--netrc-file", ".netrc", "test.local"]);
        assert_eq!(
            found[1].args,
            vec![
                "-u",
                "guest:guest",
                "smb://127.0.0.1:5445/share1/file1",
                "-o",
                "/dev/null"
            ]
        );
    }
}
