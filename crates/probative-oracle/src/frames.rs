//! Frame normalization, classification and dedup signatures (sections 10.2
//! and 10.3 of the design).
//!
//! - [`normalize_function`] turns a function name into a stable form: C++
//!   names lose template arguments, parameter lists, anonymous namespaces,
//!   ABI tags and trailing qualifiers, and every name loses the compiler's
//!   clone suffixes (`.cold`, `.isra.N`, `.constprop.N`, `.part.N`).
//! - [`classify`] says where a frame's code comes from: the sanitizer and C
//!   runtime, the fuzzing harness, a dependency, the project, or unknown.
//! - [`signature`] hashes the bug kind, the access and the first three
//!   project frames, so the same bug gets the same signature whatever the
//!   addresses, line numbers, template arguments or process id.

use probative_core::{Access, BugKind, Sha256};

use crate::parse::RawFrame;
use crate::{Frame, FrameClass};

/// What [`classify`] needs to know about the build.
#[derive(Debug, Clone, Copy)]
pub struct ClassifyContext<'a> {
    /// The project's source directory in the build, such as `/src/libxml2`.
    /// Without it no frame can be attributed to the project.
    pub repo_dir: Option<&'a str>,
    /// Directory names that hold vendored code inside the project
    /// (`[oracle] dependency_dirs`).
    pub dependency_dirs: &'a [String],
}

/// Frames whose function starts with one of these are sanitizer, fuzzer or
/// C runtime code.
const RUNTIME_PREFIXES: [&str; 7] = [
    "__asan_",
    "__ubsan_",
    "__sanitizer_",
    "__interceptor_",
    "___interceptor_",
    "__lsan_",
    "fuzzer::",
];
/// C runtime entry points.
const RUNTIME_FUNCTIONS: [&str; 3] = ["__libc_start_main", "__libc_start_call_main", "_start"];
/// Shared objects of the C and C++ runtimes, by the start of their file name.
const RUNTIME_LIBRARIES: [&str; 8] = [
    "libc.so",
    "libc-",
    "libm.so",
    "libpthread",
    "ld-linux",
    "libstdc++",
    "libc++",
    "libgcc_s",
];
/// Source paths of the sanitizer runtimes and the C++ standard libraries.
const RUNTIME_PATHS: [&str; 5] = [
    "compiler-rt/",
    "sanitizer_common",
    "/include/c++/",
    "/libcxx/",
    "/libstdc++-v3/",
];
/// The libFuzzer entry points of a fuzz target.
const HARNESS_FUNCTIONS: [&str; 2] = ["LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize"];
/// Trailing qualifiers of a C++ member function.
const QUALIFIERS: [&str; 5] = [" const", " volatile", " noexcept", " &&", " &"];
/// Clone suffixes that take a number (`.isra.0`).
const NUMBERED_SUFFIXES: [&str; 3] = ["isra", "constprop", "part"];
/// C library functions that AddressSanitizer intercepts, and the helpers its
/// interceptors call, under the names they have in a stack (ADR-009).
///
/// The runtime is linked into the target without debug information, so since
/// clang names its interceptors plainly these frames have no source file and
/// [`classify`] cannot tell them from other code without one. The list is
/// closed: each name was seen in a report of clang 18, or is the name the same
/// interceptor has with an older glibc (`strtol` for `__isoc23_strtol`).
/// Functions that call back into the program (`qsort`) are left out.
#[rustfmt::skip]
const INTERCEPTORS: [&str; 61] = [
    // Strings and memory.
    "bcmp", "bzero", "memchr", "memcmp", "memcpy", "memmem", "memmove", "memrchr", "memset",
    "strcasecmp", "strcasestr", "strcat", "strchr", "strcmp", "strcpy", "strcspn", "strdup",
    "strlen", "strncasecmp", "strncat", "strncmp", "strncpy", "strndup", "strnlen", "strpbrk",
    "strrchr", "strspn", "strstr", "strtok", "wcslen",
    // Numbers.
    "__isoc23_strtol", "__isoc23_strtoll", "strtol", "strtoll",
    // Formatted input and output.
    "__isoc23_sscanf", "__isoc99_sscanf", "asprintf", "fprintf", "printf", "snprintf", "sprintf",
    "sscanf", "vasprintf", "vsnprintf", "vsprintf",
    // Files and sockets.
    "fputs", "fread", "fwrite", "puts", "read", "recv", "send", "write",
    // The heap: a double or invalid free is reported here.
    "free", "realloc", "reallocarray",
    // Helpers of the runtime.
    "MemcmpInterceptorCommon", "StrstrCheck", "StrtolFixAndCheck", "printf_common",
    "scanf_common",
];
/// The object file that clang's symbolizer prints after a helper's name, in
/// place of a source file.
const INTERCEPTOR_OBJECT: &str = " asan_interceptors.cpp.o";
/// Frames that go into a signature.
const SIGNATURE_FRAMES: usize = 3;

/// The stable form of a function name (section 10.3).
pub fn normalize_function(name: &str) -> String {
    let name = name.trim();
    let demangled = if name.starts_with("_Z") {
        cpp_demangle::Symbol::new(name.as_bytes())
            .ok()
            .and_then(|symbol| symbol.demangle().ok())
    } else {
        None
    };
    let mut text = demangled.unwrap_or_else(|| name.to_owned());
    text = remove_bracketed(&text, " [clone ", ']');
    text = remove_bracketed(&text, "[abi:", ']');
    for anonymous in ["(anonymous namespace)::", "{anonymous}::"] {
        text = text.replace(anonymous, "");
    }
    text = strip_templates_and_parameters(&text);
    let mut text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    loop {
        let before = text.len();
        for qualifier in QUALIFIERS {
            if let Some(rest) = text.strip_suffix(qualifier) {
                text = rest.trim_end().to_owned();
            }
        }
        text = strip_clone_suffix(&text).to_owned();
        if text.len() == before {
            break;
        }
    }
    text
}

/// Removes every `start … end` span, such as ` [clone .cold]`.
fn remove_bracketed(text: &str, start: &str, end: char) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(start) {
        out.push_str(&rest[..at]);
        match rest[at..].find(end) {
            Some(close) => rest = &rest[at + close + end.len_utf8()..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Removes balanced `<…>` and `(…)` groups, keeping the symbol of an
/// `operator` (`operator<`, `operator()`, `operator new[]`).
fn strip_templates_and_parameters(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut angle, mut paren) = (0usize, 0usize);
    let mut i = 0;
    while i < bytes.len() {
        if angle == 0 && paren == 0 && starts_operator(text, i) {
            let end = operator_end(text, i + "operator".len());
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' if paren > 0 => paren -= 1,
            b'<' if paren == 0 => angle += 1,
            b'>' if paren == 0 && angle > 0 => angle -= 1,
            _ if angle == 0 && paren == 0 => {
                // Copy one whole character.
                let len = text[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&text[i..i + len]);
                i += len;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Whether the keyword `operator` starts at `i`, as a whole word.
fn starts_operator(text: &str, i: usize) -> bool {
    let bytes = text.as_bytes();
    let after = i + "operator".len();
    text[i..].starts_with("operator")
        && (i == 0 || !is_ident(bytes[i - 1]))
        && bytes.get(after).is_none_or(|b| !is_ident(*b))
}

/// Where the operator symbol that starts at `i` ends.
fn operator_end(text: &str, i: usize) -> usize {
    let bytes = text.as_bytes();
    let mut j = i;
    if text[j..].starts_with("()") {
        return j + 2;
    }
    if bytes.get(j) == Some(&b' ') && bytes.get(j + 1).is_some_and(|b| is_ident(*b)) {
        // `operator new`, `operator delete[]`, a conversion `operator bool`.
        j += 1;
        while bytes.get(j).is_some_and(|b| is_ident(*b) || *b == b':') {
            j += 1;
        }
        if text[j..].starts_with("[]") {
            j += 2;
        }
        return j;
    }
    while bytes
        .get(j)
        .is_some_and(|b| b"+-*/%^&|~!=<>,[]".contains(b))
    {
        j += 1;
    }
    j
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Removes one compiler clone suffix: `.cold`, or `.isra.N`, `.constprop.N`
/// or `.part.N`.
fn strip_clone_suffix(name: &str) -> &str {
    if let Some(rest) = name.strip_suffix(".cold") {
        return rest;
    }
    if let Some((head, number)) = name.rsplit_once('.')
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && let Some((base, kind)) = head.rsplit_once('.')
        && NUMBERED_SUFFIXES.contains(&kind)
        && !base.is_empty()
    {
        return base;
    }
    name
}

/// Where a frame's code comes from (section 10.2), checked in order:
/// runtime, unknown (no symbol), harness, dependency, project.
pub fn classify(frame: &RawFrame, ctx: &ClassifyContext<'_>) -> FrameClass {
    let function = frame.function.as_deref().map(normalize_function);
    if is_runtime(frame, function.as_deref()) {
        return FrameClass::Runtime;
    }
    let Some(function) = function else {
        return FrameClass::Unknown;
    };
    if HARNESS_FUNCTIONS.contains(&function.as_str()) {
        return FrameClass::Harness;
    }
    // A symbol without a source location cannot be placed in the tree.
    let (Some(file), Some(repo_dir)) = (frame.file.as_deref(), ctx.repo_dir) else {
        return if frame.file.is_some() {
            FrameClass::Dependency
        } else {
            FrameClass::Unknown
        };
    };
    let repo_dir = normalize_path(repo_dir);
    let path = if file.starts_with('/') {
        normalize_path(file)
    } else {
        normalize_path(&format!("{repo_dir}/{file}"))
    };
    let Some(inside) = path
        .strip_prefix(&repo_dir)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return FrameClass::Dependency;
    };
    let vendored = inside
        .split('/')
        .rev()
        .skip(1) // the file name itself
        .any(|dir| ctx.dependency_dirs.iter().any(|d| d == dir));
    if vendored {
        FrameClass::Dependency
    } else {
        FrameClass::Project
    }
}

/// Whether a frame is one of the sanitizer's [`INTERCEPTORS`], linked in
/// without a source file. A function with the same name and a source file is
/// ordinary code.
pub(crate) fn is_interceptor(frame: &Frame) -> bool {
    let name = frame
        .function
        .strip_suffix(INTERCEPTOR_OBJECT)
        .unwrap_or(&frame.function);
    frame.class == FrameClass::Unknown && frame.file.is_none() && INTERCEPTORS.contains(&name)
}

fn is_runtime(frame: &RawFrame, function: Option<&str>) -> bool {
    if let Some(function) = function
        && (RUNTIME_PREFIXES.iter().any(|p| function.starts_with(p))
            || RUNTIME_FUNCTIONS.contains(&function))
    {
        return true;
    }
    if let Some(file) = &frame.file
        && RUNTIME_PATHS.iter().any(|p| file.contains(p))
    {
        return true;
    }
    frame.file.is_none()
        && frame.module.as_deref().is_some_and(|module| {
            let path = module.split("+0x").next().unwrap_or(module);
            let name = path.rsplit('/').next().unwrap_or(path);
            RUNTIME_LIBRARIES.iter().any(|lib| name.starts_with(lib))
        })
}

/// Resolves `.` and `..` components lexically, without touching any file
/// system (the paths are inside the build image).
fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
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

/// Normalizes and classifies a stack.
pub fn frames(raw: &[RawFrame], ctx: &ClassifyContext<'_>) -> Vec<Frame> {
    raw.iter()
        .map(|frame| Frame {
            index: frame.index,
            function: frame
                .function
                .as_deref()
                .map(normalize_function)
                .unwrap_or_default(),
            file: frame.file.clone(),
            line: frame.line,
            class: classify(frame, ctx),
        })
        .collect()
}

/// The dedup signature (section 10.3): SHA-256 of
/// `kind|access|f1|f2|f3`, with the normalized functions of the first three
/// project frames (fewer if there are fewer) and an empty access when the
/// sanitizer does not say. `None` without project frames.
pub fn signature(kind: &BugKind, access: Option<Access>, frames: &[Frame]) -> Option<Sha256> {
    let project: Vec<&str> = frames
        .iter()
        .filter(|f| f.class == FrameClass::Project)
        .take(SIGNATURE_FRAMES)
        .map(|f| f.function.as_str())
        .collect();
    if project.is_empty() {
        return None;
    }
    let access = match access {
        Some(Access::Read) => "read",
        Some(Access::Write) => "write",
        None => "",
    };
    let text = format!("{}|{access}|{}", kind.as_str(), project.join("|"));
    Some(Sha256::of(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(function: Option<&str>, file: Option<&str>, module: Option<&str>) -> RawFrame {
        RawFrame {
            index: 0,
            function: function.map(str::to_owned),
            file: file.map(str::to_owned),
            line: Some(1),
            column: None,
            module: module.map(str::to_owned),
        }
    }

    #[test]
    fn cpp_names_lose_templates_parameters_and_qualifiers() {
        let cases = [
            (
                "demo::(anonymous namespace)::Window<int>::at(unsigned long) const",
                "demo::Window::at",
            ),
            (
                "demo::read_sample(std::vector<int, std::allocator<int>> const&)",
                "demo::read_sample",
            ),
            (
                "HashMgr::add_word(std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char> > const&, int, unsigned short*, int, std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char> > const*, bool, int)",
                "HashMgr::add_word",
            ),
            (
                "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long)",
                "fuzzer::Fuzzer::ExecuteCallback",
            ),
            (
                "std::__cxx11::basic_string<char>::size[abi:cxx11]() const &&",
                "std::__cxx11::basic_string::size",
            ),
            (
                "ns::Map<K, std::pair<A, B>>::operator[](K const&)",
                "ns::Map::operator[]",
            ),
            (
                "ns::Less::operator()(int, int) const",
                "ns::Less::operator()",
            ),
            (
                "ns::Str::operator<(ns::Str const&) const",
                "ns::Str::operator<",
            ),
            ("ns::Str::operator<<(int)", "ns::Str::operator<<"),
            ("operator new[](unsigned long)", "operator new[]"),
            ("ns::Ptr::operator->() const", "ns::Ptr::operator->"),
            ("ns::Flag::operator bool() const", "ns::Flag::operator bool"),
            (
                "parse(int)::$_0::operator()(char) const",
                "parse::$_0::operator()",
            ),
            ("{anonymous}::helper(int)", "helper"),
            ("xmlParseFoo", "xmlParseFoo"),
            ("  spaced   name  ", "spaced name"),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_function(input), expected, "{input}");
        }
    }

    #[test]
    fn clone_suffixes_are_removed() {
        for (input, expected) in [
            ("parse_header.cold", "parse_header"),
            ("parse_header.isra.0", "parse_header"),
            ("parse_header.constprop.12", "parse_header"),
            ("parse_header.part.3", "parse_header"),
            ("parse_header.part.0.cold", "parse_header"),
            ("parse_header.isra.0.constprop.1", "parse_header"),
            ("foo() [clone .cold]", "foo"),
            ("parse.header", "parse.header"),
            ("x.part.", "x.part."),
            (".part.1", ".part.1"),
        ] {
            assert_eq!(normalize_function(input), expected, "{input}");
        }
    }

    #[test]
    fn mangled_names_are_demangled_first() {
        assert_eq!(
            normalize_function("_ZN4demo11read_sampleERKSt6vectorIiSaIiEE"),
            "demo::read_sample"
        );
        assert_eq!(normalize_function("_ZN3foo3BarIiE3bazEv"), "foo::Bar::baz");
        // Not a valid mangled name: kept as it is.
        assert_eq!(normalize_function("_Z!not-mangled"), "_Z!not-mangled");
    }

    fn ctx() -> ClassifyContext<'static> {
        static DIRS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        ClassifyContext {
            repo_dir: Some("/src/libxml2"),
            dependency_dirs: DIRS.get_or_init(|| {
                ["third_party", "vendor", "deps", "external"]
                    .map(str::to_owned)
                    .to_vec()
            }),
        }
    }

    #[test]
    fn frames_are_classified_in_order() {
        let ctx = ctx();
        let cases = [
            (
                raw(
                    Some("__asan_memcpy"),
                    Some("/src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp"),
                    None,
                ),
                FrameClass::Runtime,
            ),
            (
                raw(
                    Some("free"),
                    Some("/src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp"),
                    None,
                ),
                FrameClass::Runtime,
            ),
            (
                raw(Some("__interceptor_strlen"), None, Some("/out/xml+0x1")),
                FrameClass::Runtime,
            ),
            (
                raw(
                    Some("fuzzer::RunOneTest(fuzzer::Fuzzer*, char const*, unsigned long)"),
                    None,
                    None,
                ),
                FrameClass::Runtime,
            ),
            (
                raw(
                    Some("__libc_start_main"),
                    None,
                    Some("/lib/x86_64-linux-gnu/libc.so.6+0x24082"),
                ),
                FrameClass::Runtime,
            ),
            (
                raw(None, None, Some("/lib/x86_64-linux-gnu/libc.so.6+0x2a1c9")),
                FrameClass::Runtime,
            ),
            (
                raw(Some("_start"), None, Some("/out/xml+0x2c364")),
                FrameClass::Runtime,
            ),
            (
                raw(
                    Some("std::sort"),
                    Some("/usr/local/bin/../include/c++/v1/__algorithm/sort.h"),
                    None,
                ),
                FrameClass::Runtime,
            ),
            (
                raw(None, None, Some("/out/xml+0x1234")),
                FrameClass::Unknown,
            ),
            (raw(None, None, None), FrameClass::Unknown),
            (
                raw(
                    Some("LLVMFuzzerTestOneInput"),
                    Some("/src/libxml2/fuzz/xml.c"),
                    None,
                ),
                FrameClass::Harness,
            ),
            (
                raw(
                    Some("LLVMFuzzerTestOneInput(unsigned char const*, unsigned long)"),
                    Some("/src/x/fuzz.cc"),
                    None,
                ),
                FrameClass::Harness,
            ),
            (
                raw(Some("inflate"), Some("/src/zlib/inflate.c"), None),
                FrameClass::Dependency,
            ),
            (
                raw(
                    Some("sum"),
                    Some("/src/libxml2/third_party/lib/sum.c"),
                    None,
                ),
                FrameClass::Dependency,
            ),
            (
                raw(Some("escape"), Some("/src/libxml2/../zlib/x.c"), None),
                FrameClass::Dependency,
            ),
            (
                raw(Some("prefix"), Some("/src/libxml2-extra/x.c"), None),
                FrameClass::Dependency,
            ),
            (
                raw(Some("xmlParseFoo"), Some("/src/libxml2/parser.c"), None),
                FrameClass::Project,
            ),
            (
                raw(Some("xmlFoo"), Some("/src/libxml2/./src/../parser.c"), None),
                FrameClass::Project,
            ),
            (
                raw(Some("xmlFoo"), Some("parser.c"), None),
                FrameClass::Project,
            ),
            (
                raw(Some("vendor"), Some("/src/libxml2/vendor.c"), None),
                FrameClass::Project,
            ),
            (
                raw(Some("xmlFoo"), None, Some("/out/xml+0x1234")),
                FrameClass::Unknown,
            ),
        ];
        for (frame, class) in cases {
            assert_eq!(classify(&frame, &ctx), class, "{frame:?}");
        }
    }

    #[test]
    fn without_repo_dir_nothing_is_project_code() {
        let ctx = ClassifyContext {
            repo_dir: None,
            dependency_dirs: &[],
        };
        let frame = raw(Some("xmlParseFoo"), Some("/src/libxml2/parser.c"), None);
        assert_eq!(classify(&frame, &ctx), FrameClass::Dependency);
    }

    fn frame(function: &str, class: FrameClass) -> Frame {
        Frame {
            index: 0,
            function: function.to_owned(),
            file: None,
            line: None,
            class,
        }
    }

    #[test]
    fn signatures_use_the_first_three_project_frames() {
        let stack = [
            frame("__asan_memcpy", FrameClass::Runtime),
            frame("a", FrameClass::Project),
            frame("inflate", FrameClass::Dependency),
            frame("b", FrameClass::Project),
            frame("c", FrameClass::Project),
            frame("d", FrameClass::Project),
        ];
        let expected = Sha256::of(b"heap-buffer-overflow|write|a|b|c");
        assert_eq!(
            signature(&BugKind::HeapBufferOverflow, Some(Access::Write), &stack),
            Some(expected)
        );
        assert_eq!(
            signature(&BugKind::Shift, None, &stack[..2]),
            Some(Sha256::of(b"shift||a"))
        );
        assert_eq!(
            signature(&BugKind::Other("ABRT".into()), None, &stack[..2]),
            Some(Sha256::of(b"other||a"))
        );
        assert_eq!(signature(&BugKind::DoubleFree, None, &stack[..1]), None);
        assert_eq!(signature(&BugKind::DoubleFree, None, &[]), None);
    }
}
