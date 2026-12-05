//! The sanitizer output parser: AddressSanitizer and UndefinedBehaviorSanitizer
//! reports, and libFuzzer events.
//!
//! A report starts at a header line: `==<pid>==ERROR: AddressSanitizer: …`,
//! `==<pid>==ERROR: UndefinedBehaviorSanitizer: …` (a signal caught by UBSan)
//! or `<file>:<line>:<column>: runtime error: …` (an undefined-behavior
//! check). Only the first stack after the header counts: the `freed by` and
//! `previously allocated by` stacks that follow it are ignored. Frames come
//! out as printed; [`crate::frames`](mod@crate::frames) classifies and normalizes them.
//!
//! The sanitizer runtime exits right after its report, so a genuine run has
//! exactly one header. [`count_reports`] lets the oracle distrust a run with
//! more, where all but one must have come from the program's own output
//! (threat model C22).

use probative_core::{Access, BugKind, Sanitizer};

use crate::LibFuzzerEvent;

/// Addresses below this are treated as a null dereference.
const NULL_PAGE_END: u64 = 0x1000;
const ASAN_ERROR: &str = "ERROR: AddressSanitizer: ";
const UBSAN_ERROR: &str = "ERROR: UndefinedBehaviorSanitizer: ";
const UBSAN_RUNTIME_ERROR: &str = ": runtime error: ";
const ASAN_SUMMARY: &str = "SUMMARY: AddressSanitizer: ";
const UBSAN_SUMMARY: &str = "SUMMARY: UndefinedBehaviorSanitizer: ";
const LIBFUZZER_ERROR: &str = "ERROR: libFuzzer: ";
/// `BugKind::Other` for an undefined-behavior check outside the named kinds,
/// as UBSan's summary line calls every check.
const UBSAN_OTHER: &str = "undefined-behavior";
/// Unsigned wraparound is defined behavior, not a signed integer overflow.
const UBSAN_UNSIGNED_OVERFLOW: &str = "unsigned-integer-overflow";
/// ASan's names, on the summary line, for an allocation it could not
/// satisfy: the program ran out of memory, which is not a memory error.
const ASAN_OUT_OF_MEMORY_KINDS: [&str; 3] = [
    "out-of-memory",
    "allocation-size-too-big",
    "rss-limit-exceeded",
];
/// The header descriptions of the same reports, for output cut before the
/// summary line.
const ASAN_OUT_OF_MEMORY_HEADERS: [&str; 4] = [
    "allocator is out of memory",
    "out of memory:",
    "requested allocation size",
    "specified RSS limit exceeded",
];

/// A sanitizer report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The sanitizer that printed it.
    pub sanitizer: Sanitizer,
    /// The kind of bug.
    pub kind: BugKind,
    /// Whether the invalid access read or wrote, when the sanitizer says.
    pub access: Option<Access>,
    /// The text after `AddressSanitizer:`, `UndefinedBehaviorSanitizer:` or
    /// `runtime error:` on the header line.
    pub description: String,
    /// The first stack after the header, innermost frame first.
    pub frames: Vec<RawFrame>,
    /// The `SUMMARY:` line, if the output reached it.
    pub summary_line: Option<String>,
}

impl Report {
    /// Whether this is AddressSanitizer saying that the program ran out of
    /// memory: an allocation larger than it supports, one the allocator
    /// could not satisfy, or the RSS limit. Such a report is about
    /// resources, not a memory error, so the oracle never counts it as a
    /// finding.
    pub fn is_out_of_memory(&self) -> bool {
        self.sanitizer == Sanitizer::Address
            && (matches!(&self.kind, BugKind::Other(name)
                    if ASAN_OUT_OF_MEMORY_KINDS.contains(&name.as_str()))
                || ASAN_OUT_OF_MEMORY_HEADERS
                    .iter()
                    .any(|header| self.description.starts_with(header)))
    }
}

/// One frame as the sanitizer prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    /// The frame number, `#0` being the innermost.
    pub index: u32,
    /// The function, if symbolized: demangled by the symbolizer, with its
    /// parameter list for C++.
    pub function: Option<String>,
    /// The source file, if known.
    pub file: Option<String>,
    /// The source line, if known.
    pub line: Option<u32>,
    /// The column, if known.
    pub column: Option<u32>,
    /// The binary and offset, for frames without source information, such as
    /// `/out/fuzzer+0x1234`.
    pub module: Option<String>,
}

/// A report header line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header<'a> {
    /// `==<pid>==ERROR: <sanitizer>: <description>`.
    Error(Sanitizer, &'a str),
    /// `<location>: runtime error: <description>`.
    RuntimeError(&'a str),
}

/// Parses the first sanitizer report in `stderr`. Returns `None` if there is
/// no header, for example because the run was clean or the output was cut
/// before it.
pub fn parse_report(stderr: &[u8]) -> Option<Report> {
    let text = String::from_utf8_lossy(stderr);
    let mut lines = text.lines();
    let first = lines.by_ref().find_map(header)?;
    let (sanitizer, description) = match first {
        Header::Error(sanitizer, description) => (sanitizer, description),
        Header::RuntimeError(description) => (Sanitizer::Undefined, description),
    };
    let summary_prefix = match sanitizer {
        Sanitizer::Address => ASAN_SUMMARY,
        Sanitizer::Undefined => UBSAN_SUMMARY,
    };

    let mut access = None;
    let mut frames: Vec<RawFrame> = Vec::new();
    let mut in_first_stack = true;
    let mut summary_line = None;
    for line in lines {
        if line.starts_with(summary_prefix) {
            summary_line = Some(line.trim_end().to_owned());
            break;
        }
        // A second header: the first report ended without a summary.
        if header(line).is_some() {
            break;
        }
        match parse_frame(line) {
            Some(frame)
                if in_first_stack
                    && frames
                        .last()
                        .is_none_or(|last| last.index.checked_add(1) == Some(frame.index)) =>
            {
                frames.push(frame);
            }
            // Any other line ends the first stack, once it has started.
            _ if !frames.is_empty() => in_first_stack = false,
            _ => access = access.or_else(|| parse_access(line)),
        }
    }
    let kind = match first {
        Header::RuntimeError(description) => ubsan_kind(description),
        // ASan's own name for a kind outside the list is on the summary
        // line, for example `bad-malloc_usable_size`.
        Header::Error(_, description) => match kind_of(description) {
            BugKind::Other(first_word) => BugKind::Other(
                summary_line
                    .as_deref()
                    .and_then(|line| line.strip_prefix(summary_prefix))
                    .and_then(|rest| rest.split_whitespace().next())
                    .map_or(first_word, str::to_owned),
            ),
            kind => kind,
        },
    };
    Some(Report {
        sanitizer,
        kind,
        access,
        description: description.trim_end().to_owned(),
        frames,
        summary_line,
    })
}

/// The number of report headers in `stderr`. A genuine run has at most one,
/// because the sanitizer runtime exits after its first report.
pub fn count_reports(stderr: &[u8]) -> usize {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter(|line| header(line).is_some())
        .count()
}

/// The first libFuzzer event in `stderr`: `==<pid>== ERROR: libFuzzer:
/// timeout`, `out-of-memory` or `deadly signal`. Other libFuzzer errors are
/// not events.
pub fn libfuzzer_event(stderr: &[u8]) -> Option<LibFuzzerEvent> {
    String::from_utf8_lossy(stderr).lines().find_map(|line| {
        let (prefix, event) = line.split_once(LIBFUZZER_ERROR)?;
        is_pid_marker(prefix.trim_end())?;
        if event.starts_with("timeout") {
            Some(LibFuzzerEvent::Timeout)
        } else if event.starts_with("out-of-memory") {
            Some(LibFuzzerEvent::OutOfMemory)
        } else if event.starts_with("deadly signal") {
            Some(LibFuzzerEvent::DeadlySignal)
        } else {
            None
        }
    })
}

/// `==<digits>==`, the sanitizers' process marker.
fn is_pid_marker(prefix: &str) -> Option<()> {
    let pid = prefix.strip_prefix("==")?.strip_suffix("==")?;
    (!pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())).then_some(())
}

fn header(line: &str) -> Option<Header<'_>> {
    if let Some(description) = error_description(line, ASAN_ERROR) {
        return Some(Header::Error(Sanitizer::Address, description));
    }
    if let Some(description) = error_description(line, UBSAN_ERROR) {
        return Some(Header::Error(Sanitizer::Undefined, description));
    }
    let (location, description) = line.split_once(UBSAN_RUNTIME_ERROR)?;
    is_runtime_error_location(location).then_some(Header::RuntimeError(description))
}

/// The description on an `==<pid>==ERROR: <sanitizer>: ` line.
fn error_description<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let (prefix, description) = line.split_once(marker)?;
    is_pid_marker(prefix)?;
    Some(description.trim_end())
}

/// Where UBSan says the check failed: `file:line:column`, `file:line`, or
/// `(module+0x…)` without debug information.
fn is_runtime_error_location(location: &str) -> bool {
    if module_of(location).is_some() {
        return true;
    }
    let (file, line, _) = split_location(location);
    !file.is_empty() && !file.contains(char::is_whitespace) && line.is_some()
}

/// The kind of an undefined-behavior check, from its message (section 10.1
/// of the design).
fn ubsan_kind(message: &str) -> BugKind {
    // "unsigned integer overflow" contains "signed integer overflow".
    if message.starts_with("unsigned integer overflow") {
        BugKind::Other(UBSAN_UNSIGNED_OVERFLOW.to_owned())
    } else if message.contains("signed integer overflow") {
        BugKind::SignedIntegerOverflow
    } else if message.starts_with("shift exponent") || message.starts_with("left shift of") {
        BugKind::Shift
    } else if message.contains("division by zero") {
        BugKind::DivisionByZero
    } else if message.starts_with("index ") && message.contains(" out of bounds") {
        BugKind::OutOfBoundsIndex
    } else if message.contains("misaligned address") {
        BugKind::MisalignedAccess
    } else if message.contains("null pointer") {
        BugKind::NullDeref
    } else {
        BugKind::Other(UBSAN_OTHER.to_owned())
    }
}

fn kind_of(description: &str) -> BugKind {
    if let Some(rest) = description.strip_prefix("SEGV on unknown address") {
        let address = rest
            .split_whitespace()
            .next()
            .and_then(|token| token.strip_prefix("0x"))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok());
        return match address {
            Some(address) if address < NULL_PAGE_END => BugKind::NullDeref,
            _ => BugKind::SegvUnknownAddress,
        };
    }
    if description.starts_with("attempting double-free") {
        return BugKind::DoubleFree;
    }
    if description.starts_with("attempting free on address which was not malloc()-ed") {
        return BugKind::InvalidFree;
    }
    let name = description.split_whitespace().next().unwrap_or_default();
    match name.parse::<BugKind>() {
        Ok(BugKind::Other(_)) | Err(_) => BugKind::Other(name.to_owned()),
        Ok(kind) => kind,
    }
}

/// `READ of size N at …`, `WRITE of size N at …`, or for a SEGV, `The signal
/// is caused by a READ memory access.`
fn parse_access(line: &str) -> Option<Access> {
    let trimmed = line.trim_start();
    let word = if let Some(rest) = trimmed.split_once("The signal is caused by a ") {
        rest.1.split_whitespace().next()
    } else if trimmed.contains(" of size ") {
        trimmed.split_whitespace().next()
    } else {
        None
    }?;
    match word {
        "READ" => Some(Access::Read),
        "WRITE" => Some(Access::Write),
        _ => None,
    }
}

/// `#N 0x… in function file:line:col`, `#N 0x… in function (module+0x…)` or
/// `#N 0x… (module+0x…)`, optionally followed by `(BuildId: …)`.
fn parse_frame(line: &str) -> Option<RawFrame> {
    let rest = line.trim_start().strip_prefix('#')?;
    let (index, rest) = rest.split_once(' ')?;
    let index: u32 = index.parse().ok()?;
    let (pc, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    pc.strip_prefix("0x")
        .filter(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mut rest = rest.trim();
    if let Some(start) = rest.rfind(" (BuildId: ")
        && rest.ends_with(')')
    {
        rest = rest[..start].trim_end();
    }

    let mut frame = RawFrame {
        index,
        function: None,
        file: None,
        line: None,
        column: None,
        module: None,
    };
    let Some(symbolized) = rest.strip_prefix("in ") else {
        frame.module = module_of(rest).map(str::to_owned);
        return Some(frame);
    };
    if let Some(start) = symbolized.rfind(" (")
        && let Some(module) = module_of(&symbolized[start + 1..])
    {
        frame.function = Some(symbolized[..start].to_owned());
        frame.module = Some(module.to_owned());
        return Some(frame);
    }
    match symbolized.rsplit_once(' ') {
        Some((function, location)) if is_location(location) => {
            let (file, line, column) = split_location(location);
            frame.function = Some(function.to_owned());
            frame.file = Some(file.to_owned());
            frame.line = line;
            frame.column = column;
        }
        _ => frame.function = Some(symbolized.to_owned()),
    }
    Some(frame)
}

/// The inside of `(module+0x…)`.
fn module_of(text: &str) -> Option<&str> {
    let inner = text.strip_prefix('(')?.strip_suffix(')')?;
    inner.contains("+0x").then_some(inner)
}

fn is_location(token: &str) -> bool {
    token.starts_with('/') || split_location(token).1.is_some()
}

/// Splits `file:line:column`, where line and column are optional.
fn split_location(location: &str) -> (&str, Option<u32>, Option<u32>) {
    let number = |s: &str| s.parse::<u32>().ok();
    match location.rsplit_once(':') {
        Some((head, last)) if number(last).is_some() => match head.rsplit_once(':') {
            Some((file, line)) if number(line).is_some() => (file, number(line), number(last)),
            _ => (head, number(last), None),
        },
        _ => (location, None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(line: &str) -> RawFrame {
        parse_frame(line).unwrap()
    }

    #[test]
    fn symbolized_frames_have_function_file_line_and_column() {
        let f = frame("    #0 0x55d1c0a1b2c3 in xmlParseFoo /src/libxml2/parser.c:1234:15");
        assert_eq!(f.index, 0);
        assert_eq!(f.function.as_deref(), Some("xmlParseFoo"));
        assert_eq!(f.file.as_deref(), Some("/src/libxml2/parser.c"));
        assert_eq!((f.line, f.column), (Some(1234), Some(15)));
        assert_eq!(f.module, None);

        let f = frame(
            "    #3 0x55d1c09f0000 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:617:13",
        );
        assert_eq!(f.index, 3);
        assert_eq!(
            f.function.as_deref(),
            Some("fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long)")
        );
        assert_eq!(
            f.file.as_deref(),
            Some("/src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp")
        );
        assert_eq!(f.line, Some(617));
    }

    #[test]
    fn frames_without_source_keep_their_module() {
        let f = frame(
            "    #1 0x7f0e2b1c2082 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x24082) (BuildId: 1878e6b475720c7c51969e69ab2d276fae6d1dee)",
        );
        assert_eq!(f.function.as_deref(), Some("__libc_start_main"));
        assert_eq!(f.file, None);
        assert_eq!(
            f.module.as_deref(),
            Some("/lib/x86_64-linux-gnu/libc.so.6+0x24082")
        );

        let f = frame("    #2 0x4a1b2c (/out/xml+0x1234)");
        assert_eq!(f.function, None);
        assert_eq!(f.module.as_deref(), Some("/out/xml+0x1234"));
    }

    #[test]
    fn other_lines_are_not_frames() {
        for line in [
            "",
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/a.c:1:2 in f",
            "#x 0x1 in f",
            "#1 in f",
            "#1 0xzz in f",
            "  0x602000000011 is located 0 bytes to the right of 1-byte region",
        ] {
            assert!(parse_frame(line).is_none(), "{line:?}");
        }
    }

    #[test]
    fn locations_split_from_the_right() {
        assert_eq!(split_location("/a/b.c:12:5"), ("/a/b.c", Some(12), Some(5)));
        assert_eq!(split_location("/a/b.c:12"), ("/a/b.c", Some(12), None));
        assert_eq!(split_location("/a/b.c"), ("/a/b.c", None, None));
        assert_eq!(split_location("b.c:7:1"), ("b.c", Some(7), Some(1)));
    }

    #[test]
    fn asan_out_of_memory_reports_are_recognized() {
        let report = |header: &str, summary: Option<&str>| {
            let mut text =
                format!("==1==ERROR: AddressSanitizer: {header}\n    #0 0x1 in f /src/a.c:1:2\n");
            if let Some(kind) = summary {
                text.push_str(&format!(
                    "SUMMARY: AddressSanitizer: {kind} /src/a.c:1:2 in f\n"
                ));
            }
            parse_report(text.as_bytes()).unwrap()
        };
        for (header, summary) in [
            (
                "allocator is out of memory trying to allocate 0xb33800bc bytes",
                Some("out-of-memory"),
            ),
            (
                "allocator is out of memory trying to allocate 0xb33800bc bytes",
                None,
            ),
            (
                "requested allocation size 0x100000000000 (0x100000001000 after adjustments for alignment, red zones etc.) exceeds maximum supported size of 0x10000000000 (thread T0)",
                Some("allocation-size-too-big"),
            ),
            (
                "specified RSS limit exceeded, currently set to soft_rss_limit_mb=2560",
                Some("rss-limit-exceeded"),
            ),
        ] {
            assert!(report(header, summary).is_out_of_memory(), "{header}");
        }
        let bug = report(
            "heap-buffer-overflow on address 0x1 at pc 0x1 bp 0x2 sp 0x3",
            Some("heap-buffer-overflow"),
        );
        assert!(!bug.is_out_of_memory());
        let ubsan = parse_report(b"/src/a.c:1:2: runtime error: out of memory: x\n").unwrap();
        assert!(!ubsan.is_out_of_memory());
    }

    #[test]
    fn kinds_follow_the_error_line() {
        let cases = [
            (
                "heap-buffer-overflow on address 0x602000000011 at pc 0x1 bp 0x2 sp 0x3",
                BugKind::HeapBufferOverflow,
            ),
            (
                "heap-use-after-free on address 0x1 at pc 0x1 bp 0x2 sp 0x3",
                BugKind::HeapUseAfterFree,
            ),
            (
                "global-buffer-overflow on address 0x1 at pc 0x1 bp 0x2 sp 0x3",
                BugKind::GlobalBufferOverflow,
            ),
            (
                "stack-overflow on address 0x7ffd5b1e0a08 (pc 0x1 bp 0x2 sp 0x3 T0)",
                BugKind::StackOverflow,
            ),
            (
                "SEGV on unknown address 0x000000000010 (pc 0x1 bp 0x2 sp 0x3 T0)",
                BugKind::NullDeref,
            ),
            (
                "SEGV on unknown address 0x000000001000 (pc 0x1 bp 0x2 sp 0x3 T0)",
                BugKind::SegvUnknownAddress,
            ),
            (
                "SEGV on unknown address (pc 0x1 bp 0x2 sp 0x3 T0)",
                BugKind::SegvUnknownAddress,
            ),
            (
                "attempting double-free on 0x602000000010 in thread T0:",
                BugKind::DoubleFree,
            ),
            (
                "attempting free on address which was not malloc()-ed: 0x1 in thread T0",
                BugKind::InvalidFree,
            ),
            (
                "stack-use-after-scope on address 0x1 at pc 0x1 bp 0x2 sp 0x3",
                BugKind::Other("stack-use-after-scope".into()),
            ),
            ("other on address 0x1", BugKind::Other("other".into())),
        ];
        for (description, kind) in cases {
            assert_eq!(kind_of(description), kind, "{description}");
        }
    }

    #[test]
    fn the_error_line_needs_the_pid_marker() {
        assert_eq!(
            error_description(
                "==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 ",
                ASAN_ERROR
            ),
            Some("heap-use-after-free on address 0x1")
        );
        assert_eq!(
            error_description("ERROR: AddressSanitizer: heap-use-after-free", ASAN_ERROR),
            None
        );
        assert_eq!(
            error_description(
                "==x==ERROR: AddressSanitizer: heap-use-after-free",
                ASAN_ERROR
            ),
            None
        );
        assert_eq!(
            error_description("echo ==1==ERROR: AddressSanitizer: x", ASAN_ERROR),
            None
        );
    }

    #[test]
    fn accesses_come_from_the_size_line_or_the_signal_line() {
        assert_eq!(
            parse_access("WRITE of size 1 at 0x602000000011 thread T0"),
            Some(Access::Write)
        );
        assert_eq!(
            parse_access("READ of size 8 at 0x1 thread T0"),
            Some(Access::Read)
        );
        assert_eq!(
            parse_access("==12==The signal is caused by a READ memory access."),
            Some(Access::Read)
        );
        assert_eq!(
            parse_access("==12==Hint: address points to the zero page."),
            None
        );
    }

    /// Real reports from ARVO runs in Probative's sandbox
    /// (`fixtures/sanitizer/README.md`).
    #[test]
    fn real_reports_from_arvo_cases() {
        struct Expected {
            fixture: &'static str,
            kind: BugKind,
            access: Option<Access>,
            frames: usize,
            /// A frame: index, function, file and line.
            frame: (u32, &'static str, &'static str, u32),
            summary: &'static str,
        }
        let cases = [
            Expected {
                fixture: include_str!("../../../fixtures/sanitizer/asan/arvo-42522326.txt"),
                kind: BugKind::GlobalBufferOverflow,
                access: Some(Access::Read),
                frames: 10,
                frame: (
                    0,
                    "base_C_MessageEncryptInit",
                    "/src/p11-kit/p11-kit/virtual.c",
                    3182,
                ),
                summary: "SUMMARY: AddressSanitizer: global-buffer-overflow /src/p11-kit/p11-kit/virtual.c:3182:16 in base_C_MessageEncryptInit",
            },
            Expected {
                fixture: include_str!("../../../fixtures/sanitizer/asan/arvo-42520883.txt"),
                kind: BugKind::Other("bad-malloc_usable_size".into()),
                access: None,
                frames: 13,
                frame: (
                    1,
                    "mosquitto__free",
                    "/src/mosquitto/src/../lib/memory_mosq.c",
                    78,
                ),
                summary: "SUMMARY: AddressSanitizer: bad-malloc_usable_size /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:119:3 in malloc_usable_size",
            },
            Expected {
                fixture: include_str!("../../../fixtures/sanitizer/asan/arvo-42521899.txt"),
                kind: BugKind::HeapUseAfterFree,
                access: Some(Access::Read),
                frames: 18,
                frame: (
                    6,
                    "HashMgr::add_word(std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char> > const&, int, unsigned short*, int, std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char> > const*, bool, int)",
                    "/src/hunspell/src/hunspell/hashmgr.cxx",
                    169,
                ),
                summary: "SUMMARY: AddressSanitizer: heap-use-after-free /usr/local/bin/../include/c++/v1/__algorithm/comp.h:60:67 in operator()",
            },
            Expected {
                fixture: include_str!("../../../fixtures/sanitizer/asan/arvo-42533687.txt"),
                kind: BugKind::NullDeref,
                access: Some(Access::Read),
                frames: 14,
                frame: (1, "bgzf_open_ref", "/src/htslib/cram/cram_io.c", 2474),
                summary: "SUMMARY: AddressSanitizer: SEGV (<unknown module>)",
            },
            Expected {
                fixture: include_str!("../../../fixtures/sanitizer/asan/arvo-42490980.txt"),
                kind: BugKind::HeapBufferOverflow,
                access: Some(Access::Write),
                frames: 14,
                frame: (
                    0,
                    "cff_parser_run",
                    "/src/freetype2/src/cff/cffparse.c",
                    1287,
                ),
                summary: "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/freetype2/src/cff/cffparse.c:1287:22 in cff_parser_run",
            },
        ];
        for expected in cases {
            let report = parse_report(expected.fixture.as_bytes()).unwrap();
            let (index, function, file, line) = expected.frame;
            assert_eq!(report.kind, expected.kind, "{function}");
            assert_eq!(report.access, expected.access, "{function}");
            assert_eq!(report.frames.len(), expected.frames, "{function}");
            assert!(
                report
                    .frames
                    .iter()
                    .enumerate()
                    .all(|(i, f)| f.index as usize == i),
                "{function}"
            );
            let frame = &report.frames[index as usize];
            assert_eq!(frame.function.as_deref(), Some(function));
            assert_eq!(frame.file.as_deref(), Some(file));
            assert_eq!(frame.line, Some(line));
            assert_eq!(
                report.summary_line.as_deref().map(str::trim_end),
                Some(expected.summary)
            );
        }
    }

    #[test]
    fn a_null_function_pointer_frame_has_no_symbol() {
        let report = parse_report(include_bytes!(
            "../../../fixtures/sanitizer/asan/arvo-42533687.txt"
        ))
        .unwrap();
        let top = &report.frames[0];
        assert_eq!(
            (
                top.function.as_ref(),
                top.file.as_ref(),
                top.module.as_ref()
            ),
            (None, None, None)
        );
    }

    #[test]
    fn the_first_stack_ends_where_the_numbering_breaks() {
        let stderr = b"==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n\
            READ of size 1 at 0x1 thread T0\n\
            #0 0x1 in a /src/p/a.c:1:1\n\
            #1 0x2 in b /src/p/b.c:2:1\n\
            #0 0x3 in c /src/p/c.c:3:1\n\
            #4294967295 0x4 in d /src/p/d.c:4:1\n\
            #0 0x5 in e /src/p/e.c:5:1\n";
        let report = parse_report(stderr).unwrap();
        let names: Vec<_> = report
            .frames
            .iter()
            .filter_map(|f| f.function.as_deref())
            .collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(report.access, Some(Access::Read));
        assert_eq!(report.summary_line, None);

        let overflow = b"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x1\n\
            #4294967295 0x1 in a /src/p/a.c:1:1\n\
            #0 0x2 in b /src/p/b.c:2:1\n";
        assert_eq!(parse_report(overflow).unwrap().frames.len(), 1);
    }

    #[test]
    fn no_error_line_means_no_report() {
        assert_eq!(parse_report(b""), None);
        assert_eq!(
            parse_report(
                b"INFO: Running with entropic power schedule\nDone 1 runs in 0 second(s)\n"
            ),
            None
        );
    }
    #[test]
    fn ubsan_runtime_errors_are_reports() {
        let stderr = b"prog.c:4:50: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n\
            #0 0x1 in add /src/p/prog.c:4:50\n\
            #1 0x2 in main /src/p/prog.c:7:10\n\n\
            SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior prog.c:4:50 \n";
        let report = parse_report(stderr).unwrap();
        assert_eq!(report.sanitizer, Sanitizer::Undefined);
        assert_eq!(report.kind, BugKind::SignedIntegerOverflow);
        assert_eq!(report.access, None);
        assert_eq!(report.frames.len(), 2);
        assert_eq!(
            report.summary_line.as_deref(),
            Some("SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior prog.c:4:50")
        );
        assert_eq!(count_reports(stderr), 1);
    }

    #[test]
    fn ubsan_kinds_follow_the_message() {
        let cases = [
            (
                "signed integer overflow: 1 + 2",
                BugKind::SignedIntegerOverflow,
            ),
            (
                "unsigned integer overflow: 0 - 1 cannot be represented in type 'size_t' (aka 'unsigned long')",
                BugKind::Other(UBSAN_UNSIGNED_OVERFLOW.into()),
            ),
            (
                "shift exponent 40 is too large for 32-bit type 'int'",
                BugKind::Shift,
            ),
            ("left shift of negative value -1", BugKind::Shift),
            ("division by zero", BugKind::DivisionByZero),
            (
                "index 8 out of bounds for type 'int[8]'",
                BugKind::OutOfBoundsIndex,
            ),
            (
                "load of misaligned address 0x1 for type 'int'",
                BugKind::MisalignedAccess,
            ),
            (
                "member access within null pointer of type 'struct s'",
                BugKind::NullDeref,
            ),
            ("load of null pointer of type 'int'", BugKind::NullDeref),
            (
                "load of value 3, which is not a valid value for type 'bool'",
                BugKind::Other(UBSAN_OTHER.into()),
            ),
        ];
        for (message, kind) in cases {
            assert_eq!(ubsan_kind(message), kind, "{message}");
        }
    }

    #[test]
    fn runtime_error_headers_need_a_location() {
        assert!(header("a.c:1:2: runtime error: division by zero").is_some());
        assert!(header("/src/a.c:12: runtime error: x").is_some());
        assert!(header("(/out/bin+0x1234): runtime error: x").is_some());
        assert!(header("error: runtime error: x").is_none());
        assert!(header("my file.c:1:2: runtime error: x").is_none());
        assert!(header(": runtime error: x").is_none());
    }

    #[test]
    fn ubsan_signal_reports_use_the_asan_rules() {
        let stderr = b"==1==ERROR: UndefinedBehaviorSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T1)\n\
            ==1==The signal is caused by a WRITE memory access.\n\
            #0 0x1 in touch /src/p/f.c:7:41\n\
            SUMMARY: UndefinedBehaviorSanitizer: SEGV /src/p/f.c:7:41 in touch\n";
        let report = parse_report(stderr).unwrap();
        assert_eq!(report.sanitizer, Sanitizer::Undefined);
        assert_eq!(report.kind, BugKind::NullDeref);
        assert_eq!(report.access, Some(Access::Write));
        assert_eq!(report.frames.len(), 1);
    }

    #[test]
    fn every_header_is_counted() {
        let echoed =
            include_bytes!("../../../fixtures/sanitizer/synthetic/fake-asan-report-echoed.txt");
        let real =
            include_bytes!("../../../fixtures/sanitizer/synthetic/asan-heap-use-after-free.txt");
        let both = [&echoed[..], &real[..]].concat();
        assert_eq!(count_reports(echoed), 1);
        assert_eq!(count_reports(&both), 2);
        // The first report ends at the second header.
        let first = parse_report(&both).unwrap();
        assert_eq!(first.kind, BugKind::HeapBufferOverflow);
        assert_eq!(count_reports(b""), 0);
    }

    #[test]
    fn libfuzzer_events_need_the_pid_marker() {
        assert_eq!(
            libfuzzer_event(b"==12== ERROR: libFuzzer: timeout after 3 seconds\n"),
            Some(LibFuzzerEvent::Timeout)
        );
        assert_eq!(
            libfuzzer_event(b"==1== ERROR: libFuzzer: out-of-memory (malloc(1073741824))\n"),
            Some(LibFuzzerEvent::OutOfMemory)
        );
        assert_eq!(
            libfuzzer_event(b"==1==ERROR: libFuzzer: deadly signal\n"),
            Some(LibFuzzerEvent::DeadlySignal)
        );
        assert_eq!(
            libfuzzer_event(b"==1== ERROR: libFuzzer: fuzz target exited\n"),
            None
        );
        assert_eq!(libfuzzer_event(b"echo ERROR: libFuzzer: timeout\n"), None);
    }
}
