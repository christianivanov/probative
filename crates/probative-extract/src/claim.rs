//! What a report claims, read from the sanitizer output it quotes with the
//! oracle's own parser, or, with low confidence, from the bug kind its title
//! names.

use probative_core::manifest::ClaimedBug;
use probative_core::{BugKind, Sanitizer};
use probative_oracle::FrameClass;
use probative_oracle::frames::{ClassifyContext, classify, normalize_function};
use probative_oracle::parse_report;

/// How sure the extractor is of a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSource {
    /// Read from a sanitizer report quoted in the text.
    SanitizerTrace,
    /// A bug kind named in the title or the first lines of the text.
    Words,
}

/// A claim and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedClaim {
    /// The claim.
    pub claim: ClaimedBug,
    /// The sanitizer that reported it, if a trace was found.
    pub sanitizer: Option<Sanitizer>,
    /// Where it came from.
    pub source: ClaimSource,
}

/// The claim of a report with `title` and `text`, or `None` if it names no
/// bug kind.
pub fn extract(title: &str, text: &str) -> Option<ExtractedClaim> {
    from_trace(text).or_else(|| from_words(title, text))
}

/// A sanitizer report quoted in `text`. Quote markers (`> `) and the
/// indentation of Markdown code are removed first, so the parser sees the
/// lines as the sanitizer printed them.
fn from_trace(text: &str) -> Option<ExtractedClaim> {
    let normalized: String = text
        .lines()
        .map(|line| {
            let mut l = line.trim_start();
            while let Some(rest) = l.strip_prefix('>') {
                l = rest.trim_start();
            }
            l
        })
        .collect::<Vec<_>>()
        .join("\n");
    let report = parse_report(normalized.as_bytes())?;
    let ctx = ClassifyContext {
        repo_dir: None,
        dependency_dirs: &[],
    };
    // The innermost frame with a source file that is not sanitizer or C
    // runtime code. Without the reporter's source directory the extractor
    // cannot tell project code from a dependency or the reporter's own
    // program; the oracle decides that on Probative's build.
    let frame = report.frames.iter().find(|f| {
        f.function.is_some()
            && f.file
                .as_deref()
                .is_some_and(|file| !is_sanitizer_source(file))
            && classify(f, &ctx) != FrameClass::Runtime
    });
    let (function, file) = match frame {
        Some(f) => (
            f.function.as_deref().map(normalize_function),
            f.file.as_deref().and_then(project_relative),
        ),
        // A trace edited by hand keeps its summary line:
        // `SUMMARY: AddressSanitizer: <kind> <file>:<line>:<col> in <function>`.
        None => report
            .summary_line
            .as_deref()
            .and_then(summary_location)
            .map_or((None, None), |(file, function)| {
                (Some(normalize_function(&function)), project_relative(&file))
            }),
    };
    let function =
        function.filter(|f| !f.is_empty() && f != "main" && f != "LLVMFuzzerTestOneInput");
    let kind = match report.kind {
        BugKind::Other(_) => None,
        kind => Some(kind),
    };
    Some(ExtractedClaim {
        claim: ClaimedBug {
            kind,
            access: report.access,
            function,
            file,
        },
        sanitizer: Some(report.sanitizer),
        source: ClaimSource::SanitizerTrace,
    })
}

/// A source file of a sanitizer runtime, as GCC's or LLVM's build prints
/// it without its directory (`asan_malloc_linux.cpp:51`), or of the C
/// library: glibc's per-architecture sources (`sysdeps/`) and assembly,
/// where a `memcpy` the interceptor forwards to runs.
fn is_sanitizer_source(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    ["asan_", "ubsan_", "lsan_", "sanitizer_", "interception_"]
        .iter()
        .any(|p| name.starts_with(p))
        || path.contains("libsanitizer")
        || path.contains("compiler-rt")
        || path.contains("/sysdeps/")
        || [".S", ".s", ".asm"].iter().any(|ext| name.ends_with(ext))
}

/// The file and function of an AddressSanitizer summary line.
fn summary_location(line: &str) -> Option<(String, String)> {
    let (location, function) = line.rsplit_once(" in ")?;
    let file = location.split_whitespace().last()?;
    let function = function.split_whitespace().next()?;
    (file.contains('.') && file.contains(':')).then(|| (file.to_owned(), function.to_owned()))
}

/// A path as the reporter's build printed it, cut to the part the oracle
/// compares: from `lib/`, `src/`, `include/` or similar, else the file name.
fn project_relative(path: &str) -> Option<String> {
    let path = path.split(':').next().unwrap_or(path);
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.last()?;
    if !name.contains('.') {
        return None;
    }
    let start = parts
        .iter()
        .rposition(|p| matches!(*p, "lib" | "src" | "include" | "tests" | "tools"));
    Some(match start {
        Some(i) => parts[i..].join("/"),
        None => (*name).to_owned(),
    })
}

/// Bug kinds named in words, most specific first.
const WORDS: &[(&str, &str)] = &[
    ("heap-use-after-free", "heap-use-after-free"),
    ("use-after-free", "heap-use-after-free"),
    ("use after free", "heap-use-after-free"),
    ("heap-buffer-overflow", "heap-buffer-overflow"),
    ("heap buffer overflow", "heap-buffer-overflow"),
    ("heap overflow", "heap-buffer-overflow"),
    ("stack-buffer-overflow", "stack-buffer-overflow"),
    ("stack buffer overflow", "stack-buffer-overflow"),
    ("global-buffer-overflow", "global-buffer-overflow"),
    ("double free", "double-free"),
    ("double-free", "double-free"),
    ("signed integer overflow", "signed-integer-overflow"),
    ("signed-integer-overflow", "signed-integer-overflow"),
    // Only UndefinedBehaviorSanitizer sees an integer overflow, and only a
    // signed one.
    ("integer overflow", "signed-integer-overflow"),
    ("stack-based buffer overflow", "stack-buffer-overflow"),
    ("heap-based buffer overflow", "heap-buffer-overflow"),
    ("null pointer dereference", "null-deref"),
    ("null-pointer dereference", "null-deref"),
    ("stack overflow", "stack-overflow"),
    ("stack exhaustion", "stack-overflow"),
];

fn from_words(title: &str, text: &str) -> Option<ExtractedClaim> {
    let head: String = text.chars().take(600).collect();
    for haystack in [title, head.as_str()] {
        let lower = haystack.to_ascii_lowercase();
        if let Some((_, kind)) = WORDS.iter().find(|(w, _)| lower.contains(w)) {
            let kind: BugKind = kind.parse().ok()?;
            return Some(ExtractedClaim {
                claim: ClaimedBug {
                    kind: Some(kind),
                    ..ClaimedBug::default()
                },
                sanitizer: None,
                source: ClaimSource::Words,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use probative_core::Access;

    #[test]
    fn reads_a_quoted_asan_trace() {
        let text = "Output:\n\n    ==123==ERROR: AddressSanitizer: heap-use-after-free on address 0x6 at pc 0x1 bp 0x2 sp 0x3\n    READ of size 1 at 0x6 thread T0\n        #0 0x4a in __interceptor_strlen (/usr/lib/llvm-18/lib/clang/18/lib/linux/libclang_rt.asan-x86_64.so+0x4a)\n        #1 0x5b in smb_send_open /home/me/curl/lib/smb.c:812:30\n        #2 0x5c in smb_request_state /home/me/curl/lib/smb.c:900:5\n\n    SUMMARY: AddressSanitizer: heap-use-after-free /home/me/curl/lib/smb.c:812:30 in smb_send_open\n";
        let c = extract("", text).unwrap();
        assert_eq!(c.source, ClaimSource::SanitizerTrace);
        assert_eq!(c.claim.kind, Some(BugKind::HeapUseAfterFree));
        assert_eq!(c.claim.access, Some(Access::Read));
        assert_eq!(c.claim.function.as_deref(), Some("smb_send_open"));
        assert_eq!(c.claim.file.as_deref(), Some("lib/smb.c"));
    }

    #[test]
    fn falls_back_to_words() {
        let c = extract("Use-after-free in SMB connection reuse", "body").unwrap();
        assert_eq!(c.source, ClaimSource::Words);
        assert_eq!(c.claim.kind, Some(BugKind::HeapUseAfterFree));
        assert!(extract("Bad things", "nothing here").is_none());
    }

    #[test]
    fn an_edited_trace_keeps_its_summary() {
        let text = "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2 bp 0x3 sp 0x4\n    #0 priority_remove_child   lib/url.c:3022:3\nSUMMARY: AddressSanitizer: heap-use-after-free lib/url.c:3022:3 in priority_remove_child\n";
        let c = extract("", text).unwrap();
        assert_eq!(c.claim.function.as_deref(), Some("priority_remove_child"));
        assert_eq!(c.claim.file.as_deref(), Some("lib/url.c"));
        // A frame without a source file names no function.
        let libc = "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4\nREAD of size 1 at 0x1 thread T0\n    #0 0x1 in strlen+0x1b0 (libclang_rt.asan_osx_dynamic.dylib:arm64e+0x7ac34)\n";
        assert_eq!(extract("", libc).unwrap().claim.function, None);
        // GCC's runtime prints its sources without a directory.
        let gcc = "==1==ERROR: AddressSanitizer: attempting double-free on 0x1 in thread T0:\n    #0 0x1 in free asan_malloc_linux.cpp:51\n    #1 0x2 in gsasl_done (libgsasl.so.18+0x4b04)\n    #2 0x3 in Curl_auth_gsasl_cleanup gsasl.c:113\n";
        let c = extract("", gcc).unwrap();
        assert_eq!(c.claim.function.as_deref(), Some("Curl_auth_gsasl_cleanup"));
        assert_eq!(c.claim.file.as_deref(), Some("gsasl.c"));
        // glibc's memcpy, reached through the interceptor, is not the claim.
        let glibc = "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n    #0 0x1 in memcpy /build/glibc-eX1tMB/glibc-2.31/string/../sysdeps/x86_64/multiarch/memmove-vec-unaligned-erms.S:142\n    #1 0x2 in __asan_memcpy (/home/me/njs/build/njs+0x495737)\n    #2 0x3 in njs_vmcode_typeof /home/me/njs/src/njs_vmcode.c:1521:18\n";
        let c = extract("", glibc).unwrap();
        assert_eq!(c.claim.function.as_deref(), Some("njs_vmcode_typeof"));
        assert_eq!(c.claim.file.as_deref(), Some("src/njs_vmcode.c"));
    }
}
