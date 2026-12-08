//! PoC candidates in a report: attachments, fenced code blocks and C code
//! pasted without a fence, each with what it looks like.
//!
//! Every candidate keeps the exact bytes the reporter published, and where
//! they came from, so `eval/fetch.sh` and a reviewer get the same bytes.

use crate::report::{IntakeReport, safe_file_name};

/// Where a candidate's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// An attachment, by the name the reporter gave it.
    Attachment(String),
    /// The fenced code block with this index (0 for the first) of the text.
    CodeBlock(usize),
    /// Lines `first..=last` of the text, counted from 1: code pasted
    /// without a fence.
    TextLines(usize, usize),
}

/// The language a candidate looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeLang {
    /// C.
    C,
    /// C++.
    Cpp,
    /// Python 3.
    Python,
    /// Python 2: `print` statements. The sandbox only runs Python 3.
    Python2,
    /// A shell script or commands.
    Shell,
    /// Anything else, binary data included.
    Other,
}

/// How a Python server script chooses its port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptPort {
    /// A fixed port in the script.
    Fixed(u16),
    /// The script's arguments: `peer_argv` with `{port}` where the port
    /// goes, and `127.0.0.1` for a host argument before it.
    Arguments(Vec<String>),
}

/// A PoC candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Where its bytes come from.
    pub origin: Origin,
    /// The file name it gets in the case directory.
    pub file_name: String,
    /// The bytes, exactly as published.
    pub bytes: Vec<u8>,
    /// The language it looks like.
    pub lang: CodeLang,
    /// A C or C++ program with a `main` function.
    pub has_main: bool,
    /// The C or C++ headers it includes: `<...>` ones by name, `"..."`
    /// ones with their quotes.
    pub includes: Vec<String>,
    /// A Python script that listens on a socket.
    pub python_server: bool,
    /// How that server picks its port, if the extractor can tell.
    pub port: Option<ScriptPort>,
}

/// Every candidate of `report`: attachments first, then fenced code blocks,
/// then C code pasted without a fence (only if no fenced block has a
/// `main` function).
pub fn candidates(report: &IntakeReport) -> Vec<Candidate> {
    let mut out = Vec::new();
    for attachment in &report.attachments {
        let lang = lang_of_name(&attachment.name)
            .unwrap_or_else(|| lang_of_text(&String::from_utf8_lossy(&attachment.bytes)));
        out.push(candidate(
            Origin::Attachment(attachment.name.clone()),
            safe_file_name(&attachment.name),
            attachment.bytes.clone(),
            lang,
        ));
    }
    let blocks = fenced_blocks(&report.text);
    let mut any_main = false;
    for (index, (info, body)) in blocks.iter().enumerate() {
        let lang = lang_of_fence(info).unwrap_or_else(|| lang_of_text(body));
        let c = candidate(
            Origin::CodeBlock(index),
            default_name(lang),
            body.as_bytes().to_vec(),
            lang,
        );
        any_main |= c.has_main;
        out.push(c);
    }
    if !any_main && let Some((first, last, body)) = unfenced_c_program(&report.text) {
        let lang = lang_of_text(&body);
        out.push(candidate(
            Origin::TextLines(first, last),
            default_name(lang),
            body.into_bytes(),
            lang,
        ));
    }
    out
}

fn candidate(origin: Origin, file_name: String, bytes: Vec<u8>, lang: CodeLang) -> Candidate {
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let lang = if lang == CodeLang::Python && is_python2(&text) {
        CodeLang::Python2
    } else {
        lang
    };
    let is_c = matches!(lang, CodeLang::C | CodeLang::Cpp);
    let python = matches!(lang, CodeLang::Python | CodeLang::Python2);
    let python_server = python && is_python_server(&text);
    Candidate {
        origin,
        file_name,
        has_main: is_c && has_main(&text),
        includes: if is_c { includes(&text) } else { Vec::new() },
        python_server,
        port: if python_server {
            script_port(&text)
        } else {
            None
        },
        bytes,
        lang,
    }
}

fn default_name(lang: CodeLang) -> String {
    match lang {
        CodeLang::C => "poc.c",
        CodeLang::Cpp => "poc.cpp",
        CodeLang::Python | CodeLang::Python2 => "poc.py",
        CodeLang::Shell => "poc.sh",
        CodeLang::Other => "poc.txt",
    }
    .to_owned()
}

/// The fenced code blocks of `text`, as `eval/fetch.sh` reads them: after
/// each opening ```` ``` ```` the rest of its line is the info string, and
/// the body runs to the next ```` ``` ````, wherever it is.
pub fn fenced_blocks(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("```") {
        let after = &rest[start + 3..];
        let Some(newline) = after.find('\n') else {
            break;
        };
        let info = after[..newline].trim().to_owned();
        let body_and_more = &after[newline + 1..];
        let Some(end) = body_and_more.find("```") else {
            break;
        };
        out.push((info, body_and_more[..end].to_owned()));
        rest = &body_and_more[end + 3..];
    }
    out
}

/// C code pasted without a fence: from the first `#include` line outside
/// any fence to the line that closes `main`. Returns the first and last
/// line (from 1) and the lines joined with `\n` and a final `\n`, as
/// `eval/fetch.sh` reads a range of lines.
pub fn unfenced_c_program(text: &str) -> Option<(usize, usize, String)> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut in_fence = false;
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && line.trim_start().starts_with("#include") {
            start = Some(i);
            break;
        }
    }
    let start = start?;
    let mut depth: i64 = 0;
    let mut seen_main = false;
    let mut opened = false;
    for (i, line) in lines.iter().enumerate().skip(start) {
        if line.trim_start().starts_with("```") {
            return None;
        }
        if is_main_line(line) {
            seen_main = true;
        }
        for c in line.chars() {
            match c {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if seen_main && opened && depth == 0 && line.trim_start().starts_with('}') {
            let body = lines[start..=i].join("\n") + "\n";
            return Some((start + 1, i + 1, body));
        }
    }
    None
}

fn lang_of_name(name: &str) -> Option<CodeLang> {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    Some(match ext.as_str() {
        "c" | "h" => CodeLang::C,
        "cc" | "cpp" | "cxx" | "hpp" => CodeLang::Cpp,
        "py" => CodeLang::Python,
        "sh" | "bash" => CodeLang::Shell,
        _ => return None,
    })
}

fn lang_of_fence(info: &str) -> Option<CodeLang> {
    let word = info.split_whitespace().next()?.to_ascii_lowercase();
    Some(match word.as_str() {
        "c" => CodeLang::C,
        "cpp" | "c++" | "cc" | "cxx" => CodeLang::Cpp,
        "python" | "py" | "python3" => CodeLang::Python,
        "bash" | "sh" | "shell" | "console" | "zsh" => CodeLang::Shell,
        _ => return None,
    })
}

fn lang_of_text(text: &str) -> CodeLang {
    if text.contains("#include") {
        if text.contains("std::") || text.contains("#include <iostream>") {
            return CodeLang::Cpp;
        }
        return CodeLang::C;
    }
    let python = text.contains("import ") && (text.contains("def ") || text.contains("socket"));
    if python {
        return if is_python2(text) {
            CodeLang::Python2
        } else {
            CodeLang::Python
        };
    }
    if text.starts_with("#!/bin/sh")
        || text.starts_with("#!/bin/bash")
        || text.starts_with("#!/usr/bin/env bash")
    {
        return CodeLang::Shell;
    }
    CodeLang::Other
}

/// `print "..."` or `print x` statements, which only Python 2 accepts.
fn is_python2(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim_start();
        t.strip_prefix("print ")
            .is_some_and(|rest| !rest.trim_start().starts_with('('))
    })
}

fn is_main_line(line: &str) -> bool {
    let t = line.trim_start();
    (t.starts_with("int main") || t.starts_with("main(") || t.starts_with("void main"))
        && t.contains('(')
}

fn has_main(text: &str) -> bool {
    text.lines().any(is_main_line)
}

fn includes(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("#include")?.trim();
            if let Some((inner, _)) = rest.strip_prefix('<').and_then(|r| r.split_once('>')) {
                return Some(inner.to_owned());
            }
            let (inner, _) = rest.strip_prefix('"')?.split_once('"')?;
            Some(format!("\"{inner}\""))
        })
        .collect()
}

fn is_python_server(text: &str) -> bool {
    (text.contains("socket") && (text.contains(".bind(") || text.contains(".listen(")))
        || text.contains("HTTPServer")
        || text.contains("TCPServer")
        || text.contains("serve_forever")
}

/// How a server script picks its port. Recognized: `port = int(sys.argv[N])`
/// (with any host argument before it), and a fixed `PORT = <n>` or
/// `port=<n>` default when the script reads no arguments.
fn script_port(text: &str) -> Option<ScriptPort> {
    for line in text.lines() {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        let lower = compact.to_ascii_lowercase();
        if let Some(pos) = lower.find("port=int(sys.argv[") {
            let digits: String = lower[pos + "port=int(sys.argv[".len()..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            let index: usize = digits.parse().ok()?;
            if index == 0 || index > 4 {
                return None;
            }
            let mut argv = Vec::new();
            for i in 1..index {
                // Only a host argument may come before the port.
                let host_arg = text.lines().any(|l| {
                    let c: String = l.chars().filter(|c| !c.is_whitespace()).collect();
                    let c = c.to_ascii_lowercase();
                    (c.starts_with("ip=") || c.starts_with("host="))
                        && c.contains(&format!("sys.argv[{i}]"))
                });
                if !host_arg {
                    return None;
                }
                argv.push("127.0.0.1".to_owned());
            }
            argv.push("{port}".to_owned());
            return Some(ScriptPort::Arguments(argv));
        }
    }
    // A port that may come from the arguments, in a way not recognized
    // above, is not guessed.
    let argv_port = text.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.contains("int(sys.argv") || (l.contains("sys.argv") && l.contains("port"))
    });
    if argv_port {
        return None;
    }
    let mut ports: Vec<u16> = Vec::new();
    for line in text.lines() {
        let compact: String = line
            .split('#')
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let lower = compact.to_ascii_lowercase();
        // `PORT = 8000`, `SERVER_PORT: int = 8000`, `self.port = 8000`.
        let assigned = lower.split_once('=').and_then(|(name, value)| {
            let name = name.strip_suffix(":int").unwrap_or(name);
            let ident = name.rsplit('.').next().unwrap_or(name);
            (ident.ends_with("port")
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .then(|| value.parse::<u16>().ok())
            .flatten()
        });
        // `bind(("0.0.0.0", 8000))` or `HTTPServer(("", 8000), Handler)`.
        let binds = lower.contains("bind(") || lower.contains("server(");
        let literal = ["',", "\","]
            .iter()
            .filter(|_| binds)
            .filter_map(|q| lower.find(q).map(|i| &lower[i + q.len()..]))
            .find_map(|rest| {
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                rest[digits.len()..]
                    .starts_with(')')
                    .then(|| digits.parse::<u16>().ok())
                    .flatten()
            });
        // `def __init__(self, host="127.0.0.1", port=8080)` or
        // `serve(port=8080)`.
        let keyword = ["(port=", ",port=", "(port:int=", ",port:int="]
            .iter()
            .filter_map(|k| lower.find(k).map(|i| &lower[i + k.len()..]))
            .find_map(|rest| {
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                digits.parse::<u16>().ok()
            });
        for port in [assigned, literal, keyword].into_iter().flatten() {
            if port > 0 && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    match ports.as_slice() {
        [port] => Some(ScriptPort::Fixed(*port)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Attachment, ReportSource};

    fn report(text: &str, attachments: Vec<Attachment>) -> IntakeReport {
        IntakeReport {
            source: ReportSource::File {
                name: "r.md".into(),
            },
            program: None,
            title: String::new(),
            text: text.to_owned(),
            submitted_at: None,
            attachments,
        }
    }

    #[test]
    fn fenced_blocks_match_fetch_semantics() {
        let text = "intro\n```c\nint x;\n```\nmid\n  ```\n  indented\n  ```\n";
        let blocks = fenced_blocks(text);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0], ("c".to_owned(), "int x;\n".to_owned()));
        // The closing fence's indentation stays in the body, as the regex of
        // eval/fetch.sh reads it.
        assert_eq!(blocks[1].1, "  indented\n  ");
    }

    #[test]
    fn finds_c_pasted_without_a_fence() {
        let text = "Steps\n\n#include <stdio.h>\nint main(void) {\n  if (1) { puts(\"x\"); }\n  return 0;\n}\n\n## Impact\n";
        let (first, last, body) = unfenced_c_program(text).unwrap();
        assert_eq!((first, last), (3, 7));
        assert!(body.starts_with("#include") && body.ends_with("}\n"));
        let c = candidates(&report(text, vec![]));
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].origin, Origin::TextLines(3, 7));
        assert!(c[0].has_main);
        assert_eq!(c[0].includes, vec!["stdio.h".to_owned()]);
    }

    #[test]
    fn classifies_attachments_and_servers() {
        let server = b"import socket, sys\nport = int(sys.argv[1]) if len(sys.argv) > 1 else 445\ns = socket.socket()\ns.bind(('0.0.0.0', port))\n".to_vec();
        let fixed = b"import socketserver\nPORT = 8000\nwith socketserver.TCPServer(('', PORT), H) as h:\n    h.serve_forever()\n".to_vec();
        let host = b"import socket, sys\nip = sys.argv[1]\nport = int(sys.argv[2])\ns=socket.socket()\ns.bind((ip, port))\nprint(1)\n".to_vec();
        let py2 =
            b"import socket, sys\ns = socket.socket()\ns.bind(('', 69))\nprint \"x\"\n".to_vec();
        let r = report(
            "",
            vec![
                Attachment {
                    name: "srv.py".into(),
                    bytes: server,
                },
                Attachment {
                    name: "fixed.py".into(),
                    bytes: fixed,
                },
                Attachment {
                    name: "host.py".into(),
                    bytes: host,
                },
                Attachment {
                    name: "old.py".into(),
                    bytes: py2,
                },
                Attachment {
                    name: ".netrc".into(),
                    bytes: b"aaaa".to_vec(),
                },
            ],
        );
        let c = candidates(&r);
        assert_eq!(
            c[0].port,
            Some(ScriptPort::Arguments(vec!["{port}".into()]))
        );
        assert_eq!(c[1].port, Some(ScriptPort::Fixed(8000)));
        assert_eq!(
            c[2].port,
            Some(ScriptPort::Arguments(vec![
                "127.0.0.1".into(),
                "{port}".into()
            ]))
        );
        assert_eq!(c[3].lang, CodeLang::Python2);
        assert_eq!(c[4].file_name, "netrc");
        assert_eq!(c[4].lang, CodeLang::Other);
    }

    #[test]
    fn reads_a_default_port_argument() {
        let text = "import socket, sys\nclass S:\n    def __init__(self, host='127.0.0.1', port=8080):\n        self.s = socket.socket()\n        self.s.bind((host, port))\nif sys.argv[1] == '--test':\n    pass\n";
        assert_eq!(script_port(text), Some(ScriptPort::Fixed(8080)));
        let from_args =
            "import socket, sys\nPORT = 8000\nif len(sys.argv) > 1: PORT = int(sys.argv[1])\n";
        assert_eq!(
            script_port(from_args),
            Some(ScriptPort::Arguments(vec!["{port}".into()]))
        );
        let maybe_args = "import socket, sys\nPORT = 8000\nPORT = pick(sys.argv, PORT)\n";
        assert_eq!(script_port(maybe_args), None);
        // Only a bind or a server constructor gives a literal port.
        let split = "PORT = 8000\nkey = line.split(':', 1)[1]\n";
        assert_eq!(script_port(split), Some(ScriptPort::Fixed(8000)));
    }
}
