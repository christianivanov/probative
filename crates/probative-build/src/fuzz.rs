//! How a `fuzz_input` PoC runs: the libFuzzer target executes the PoC file
//! once, with limits just below the container's, so libFuzzer reports its own
//! timeout or out-of-memory event before the sandbox kills the process.

use probative_core::config::RunLimits;
use probative_sandbox::ExecSpec;

use crate::BuildError;

/// Directory of the fuzz targets in every build image.
pub const OUT_DIR: &str = "/out";
/// `llvm-symbolizer` in every build image.
pub const SYMBOLIZER: &str = "/out/llvm-symbolizer";
/// Seconds between libFuzzer's per-input timeout and the container's limits.
const TIMEOUT_MARGIN_SECONDS: u64 = 5;

/// libFuzzer's `-timeout`: the shorter of the CPU and wall-clock limits, minus
/// a margin, and at least one second.
fn libfuzzer_timeout(limits: &RunLimits) -> u64 {
    limits
        .cpu_seconds
        .min(limits.wall_seconds)
        .saturating_sub(TIMEOUT_MARGIN_SECONDS)
        .max(1)
}

/// libFuzzer's `-rss_limit_mb`: seven eighths of the container's memory, so
/// libFuzzer's check fires before the kernel's OOM killer.
fn libfuzzer_rss_limit_mb(limits: &RunLimits) -> u64 {
    (limits.memory_mb - limits.memory_mb / 8).max(1)
}

pub(crate) fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
}

/// The execution of a `fuzz_input` PoC: `/out/<target> -runs=1 -timeout=<s>
/// -rss_limit_mb=<mb> <poc>`, with `/out/llvm-symbolizer` as the symbolizer.
pub fn fuzz_input_exec(
    fuzz_target: &str,
    poc_path: &str,
    limits: &RunLimits,
) -> Result<ExecSpec, BuildError> {
    fuzz_input_exec_with(fuzz_target, poc_path, limits, SYMBOLIZER)
}

/// [`fuzz_input_exec`] with another symbolizer, for images that keep it
/// elsewhere (older ARVO images only have `/usr/local/bin/llvm-symbolizer`).
pub fn fuzz_input_exec_with(
    fuzz_target: &str,
    poc_path: &str,
    limits: &RunLimits,
    symbolizer: &str,
) -> Result<ExecSpec, BuildError> {
    if !is_plain_name(fuzz_target) {
        return Err(BuildError::FuzzTarget(
            fuzz_target.chars().take(80).collect(),
        ));
    }
    let argv = vec![
        format!("{OUT_DIR}/{fuzz_target}"),
        "-runs=1".to_owned(),
        format!("-timeout={}", libfuzzer_timeout(limits)),
        format!("-rss_limit_mb={}", libfuzzer_rss_limit_mb(limits)),
        poc_path.to_owned(),
    ];
    Ok(ExecSpec::new(argv, Some(symbolizer.to_owned()))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_limits_give_the_libfuzzer_command() {
        let exec = fuzz_input_exec("xml", "/poc/crash", &RunLimits::default()).unwrap();
        assert_eq!(
            exec.argv(),
            [
                "/out/xml",
                "-runs=1",
                "-timeout=55",
                "-rss_limit_mb=1792",
                "/poc/crash"
            ]
        );
        assert_eq!(exec.symbolizer(), Some("/out/llvm-symbolizer"));
    }

    #[test]
    fn libfuzzer_limits_stay_below_the_container_limits() {
        let limits = RunLimits {
            cpu_seconds: 3,
            wall_seconds: 2,
            memory_mb: 1,
            ..RunLimits::default()
        };
        assert_eq!(libfuzzer_timeout(&limits), 1);
        assert_eq!(libfuzzer_rss_limit_mb(&limits), 1);
        let limits = RunLimits {
            cpu_seconds: 600,
            wall_seconds: 30,
            memory_mb: 4096,
            ..RunLimits::default()
        };
        assert_eq!(libfuzzer_timeout(&limits), 25);
        assert_eq!(libfuzzer_rss_limit_mb(&limits), 3584);
    }

    #[test]
    fn fuzz_targets_must_be_plain_names() {
        for bad in ["", ".", "..", "../bin/sh", "a/b", "a\\b", "a\0b"] {
            assert!(
                matches!(
                    fuzz_input_exec(bad, "/poc/crash", &RunLimits::default()),
                    Err(BuildError::FuzzTarget(_))
                ),
                "{bad:?}"
            );
        }
    }
}
