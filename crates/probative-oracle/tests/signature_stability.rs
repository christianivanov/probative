//! Property test of section 10.3: the dedup signature does not change with
//! addresses, line and column numbers, C++ template arguments or the process
//! id, nor with compiler clone suffixes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use probative_core::Sha256;
use probative_oracle::{ClassifyContext, frames, parse_report, signature};
use proptest::prelude::*;

/// What varies between two runs of the same bug.
#[derive(Debug, Clone)]
struct Noise {
    pid: u32,
    addresses: Vec<u64>,
    lines: Vec<(u32, u32)>,
    template: String,
    suffix: &'static str,
}

fn template_argument() -> impl Strategy<Value = String> {
    let leaf = prop::sample::select(vec![
        "int",
        "char const*",
        "std::string",
        "unsigned long",
        "Foo",
    ])
    .prop_map(str::to_owned);
    leaf.prop_recursive(3, 8, 3, |inner| {
        prop::collection::vec(inner, 1..3)
            .prop_map(|args| format!("std::pair<{}>", args.join(", ")))
    })
}

fn noise() -> impl Strategy<Value = Noise> {
    (
        1u32..4_000_000,
        prop::collection::vec(0x1000u64..0x7fff_ffff_ffff, 8),
        prop::collection::vec((1u32..100_000, 1u32..200), 4),
        template_argument(),
        prop::sample::select(vec!["", ".cold", ".isra.0", ".constprop.3", ".part.12"]),
    )
        .prop_map(|(pid, addresses, lines, template, suffix)| Noise {
            pid,
            addresses,
            lines,
            template,
            suffix,
        })
}

/// An ASan report of the same bug, with `noise`.
fn report(n: &Noise) -> String {
    let a = &n.addresses;
    let l = &n.lines;
    format!(
        "=================================================================\n\
=={pid}==ERROR: AddressSanitizer: heap-buffer-overflow on address {a0:#x} at pc {a1:#x} bp {a2:#x} sp {a3:#x}\n\
WRITE of size 4 at {a0:#x} thread T0\n\
    #0 {a4:#x} in __asan_memcpy /src/llvm-project/compiler-rt/lib/asan/asan_interceptors_memintrinsics.cpp:63:3\n\
    #1 {a5:#x} in demo::(anonymous namespace)::Codec<{t}>::decode(unsigned char const*, unsigned long) const /src/demo/codec.cc:{l00}:{l01}\n\
    #2 {a6:#x} in demo::parse_record{s}(demo::Buffer<{t}>&) /src/demo/record.cc:{l10}:{l11}\n\
    #3 {a7:#x} in inflate /src/demo/third_party/zlib/inflate.c:{l20}:{l21}\n\
    #4 {a5:#x} in demo::load(std::vector<{t}, std::allocator<{t}>> const&) /src/demo/load.cc:{l30}:{l31}\n\
    #5 {a6:#x} in LLVMFuzzerTestOneInput /src/demo/fuzz/fuzz.cc:{l30}:{l31}\n\
    #6 {a7:#x} in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:614:13\n\
    #7 {a4:#x} in demo::never_reached() /src/demo/load.cc:1:1\n\
\n\
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/demo/codec.cc:{l00}:{l01} in decode\n",
        pid = n.pid,
        a0 = a[0],
        a1 = a[1],
        a2 = a[2],
        a3 = a[3],
        a4 = a[4],
        a5 = a[5],
        a6 = a[6],
        a7 = a[7],
        t = n.template,
        s = n.suffix,
        l00 = l[0].0,
        l01 = l[0].1,
        l10 = l[1].0,
        l11 = l[1].1,
        l20 = l[2].0,
        l21 = l[2].1,
        l30 = l[3].0,
        l31 = l[3].1,
    )
}

fn signature_of(text: &str) -> Option<Sha256> {
    let report = parse_report(text.as_bytes()).unwrap();
    let dependency_dirs = vec!["third_party".to_owned()];
    let ctx = ClassifyContext {
        repo_dir: Some("/src/demo"),
        dependency_dirs: &dependency_dirs,
    };
    signature(&report.kind, report.access, &frames(&report.frames, &ctx))
}

proptest! {
    #[test]
    fn the_signature_ignores_run_to_run_noise(a in noise(), b in noise()) {
        let expected = Sha256::of(
            b"heap-buffer-overflow|write|demo::Codec::decode|demo::parse_record|demo::load",
        );
        prop_assert_eq!(signature_of(&report(&a)), Some(expected.clone()));
        prop_assert_eq!(signature_of(&report(&b)), Some(expected));
    }
}
