//! Verdicts end to end without Docker: real fixture outputs go through the
//! oracle, the decision becomes a signed verdict, and the verdict is checked,
//! tampered with and stored.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use ed25519_dalek::SigningKey;
use probative_core::{ClaimedBug, GitSha, RepoUrl, RunRecord, Sanitizer, Sha256};
use probative_oracle::{
    BuildInfo, DecideOptions, Decision, Oracle, Runs, SanitizerOracle, decide, fix_control,
};
use probative_verdict::{
    BuildFacts, PocFacts, Store, TrustList, UnsignedVerdict, VerdictContext, check, key_id,
    trust_line,
};
use serde_json::Value;

/// Validates a verdict against `docs/verdict.schema.json`.
fn assert_schema(verdict: &Value) {
    let schema: Value =
        serde_json::from_str(include_str!("../../../docs/verdict.schema.json")).unwrap();
    let validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();
    let errors: Vec<String> = validator
        .iter_errors(verdict)
        .map(|e| format!("{} {e}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:?}\n{verdict:#}");
}

fn record(name: &str) -> RunRecord {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sanitizer/synthetic");
    let meta: Value =
        serde_json::from_slice(&std::fs::read(base.join(format!("{name}.json"))).unwrap()).unwrap();
    RunRecord {
        exit_code: meta["exit_code"].as_i64(),
        wall_ms: 12,
        oom_killed: false,
        timed_out: false,
        stderr_tail: std::fs::read(base.join(format!("{name}.txt"))).unwrap(),
        stderr_truncated: false,
        stdout_bytes: 0,
        sanitizer_exit_code: u8::try_from(meta["sanitizer_exit_code"].as_u64().unwrap()).unwrap(),
    }
}

fn decision(name: &str) -> Decision {
    let build = BuildInfo {
        repo_dir: Some("/src/fixtures".into()),
        dependency_dirs: vec!["third_party".into()],
    };
    let runs: Vec<_> = (0..3)
        .map(|_| SanitizerOracle.analyze(&record(name), &build))
        .collect();
    decide(
        Runs::Completed(&runs),
        &ClaimedBug::default(),
        DecideOptions::default(),
    )
}

fn context() -> VerdictContext {
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    VerdictContext {
        manifest_sha256: Sha256::of(b"manifest"),
        manifest_file: "probative.toml".into(),
        repo_url: RepoUrl::new("https://github.com/example/project").unwrap(),
        commit: GitSha::new("0123456789abcdef0123456789abcdef01234567").unwrap(),
        fix_commit: Some(GitSha::new("89abcdef0123456789abcdef0123456789abcdef").unwrap()),
        build: BuildFacts {
            recipe: "arvo".into(),
            sanitizer: Sanitizer::Address,
            build_image_digest: Some(digest('a')),
            base_image_digest: Some(digest('b')),
            oss_fuzz_commit: None,
            arvo_id: Some("42487096".into()),
            manual: None,
            recipe_source: None,
            recipe_sha256: None,
        },
        poc: PocFacts {
            kind: "fuzz_input".into(),
            sha256: Sha256::of(b"poc"),
            fuzz_target: Some("xml".into()),
            binary: None,
            argv: None,
            lang: None,
            role: None,
            port: None,
            peer_argv: None,
        },
        run_image_digest: Some(digest('c')),
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn a_signed_verdict_checks_and_any_edit_breaks_it() {
    let vulnerable = decision("asan-heap-buffer-overflow-write");
    let fixed = decision("clean-exit-0");
    let control = fix_control(&vulnerable, &fixed);
    let fix_commit = context().fix_commit.unwrap();
    let verdict = UnsignedVerdict::new(
        context(),
        &vulnerable,
        Some((&fix_commit, &control)),
        vec![],
    )
    .unwrap()
    .sign(&key(1))
    .unwrap();
    let json = verdict.to_pretty_json().unwrap();
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_schema(&value);
    assert_eq!(value["outcome"], "reproduced");
    assert_eq!(value["fix"]["fixed_by_commit"], true);
    assert_eq!(value["finding"]["kind"], "heap-buffer-overflow");
    assert_eq!(
        value["finding"]["top_project_frames"],
        serde_json::json!(["store_byte", "parse_header", "main"])
    );
    assert_eq!(value["severity_hint"]["value"], "high");
    assert_eq!(value["runs"].as_array().unwrap().len(), 3);
    assert_eq!(
        value["runs"][0]["exit_code"],
        value["runs"][0]["sanitizer_exit_code"]
    );
    assert_eq!(
        value["signature"]["key_id"],
        key_id(&key(1).verifying_key())
    );
    assert_eq!(
        value["repro"]["command"],
        "probative verify --manifest probative.toml"
    );

    let untrusted = check(json.as_bytes(), &TrustList::default()).unwrap();
    assert!(
        untrusted.valid && !untrusted.trusted,
        "{:?}",
        untrusted.problem
    );
    let trust = TrustList::new(&[trust_line(&key(1).verifying_key())], None);
    let trusted = check(json.as_bytes(), &trust).unwrap();
    assert!(trusted.valid && trusted.trusted);
    let own = TrustList::new(&[], Some(&key(1).verifying_key()));
    assert!(check(json.as_bytes(), &own).unwrap().trusted);
    // Key formatting does not matter, the canonical form does.
    let compact = serde_json::to_string(&value).unwrap();
    assert!(check(compact.as_bytes(), &trust).unwrap().valid);

    let edits: [(&str, Value); 5] = [
        ("/outcome", "not_reproduced".into()),
        ("/runs/1/exit_code", 0.into()),
        ("/finding/top_project_frames/0", "other_function".into()),
        ("/fix/fixed_by_commit", false.into()),
        ("/duplicates_of", serde_json::json!([])),
    ];
    for (pointer, new) in edits {
        let mut tampered = value.clone();
        if pointer == "/duplicates_of" {
            tampered["duplicates_of"] = serde_json::json!(["0190a9e2-0000-7000-8000-000000000000"]);
        } else {
            *tampered.pointer_mut(pointer).unwrap() = new;
        }
        let bytes = serde_json::to_vec(&tampered).unwrap();
        let checked = check(&bytes, &trust).unwrap();
        assert!(!checked.valid, "{pointer} edited but still valid");
        assert!(!checked.trusted);
    }

    // Re-signed by someone else with their own key: valid, but not trusted.
    let mut forged = value.clone();
    forged["signature"]["public_key"] = trusted.verdict["signature"]["public_key"].clone();
    forged["signature"]["key_id"] = key_id(&key(2).verifying_key()).into();
    assert!(
        !check(&serde_json::to_vec(&forged).unwrap(), &trust)
            .unwrap()
            .valid
    );
}

#[test]
fn verdicts_follow_the_schema_for_every_outcome() {
    for name in [
        "asan-heap-buffer-overflow-write",
        "clean-exit-0",
        "libfuzzer-timeout",
        "asan-unsymbolized",
        "fake-asan-report-echoed",
    ] {
        let verdict = UnsignedVerdict::new(context(), &decision(name), None, vec![])
            .unwrap()
            .sign(&key(3))
            .unwrap();
        let checked = check(
            verdict.to_pretty_json().unwrap().as_bytes(),
            &TrustList::default(),
        )
        .unwrap();
        assert!(checked.valid, "{name}: {:?}", checked.problem);
    }
    // A failed build has no runs and no run image.
    let failed = decide(
        Runs::BuildFailed {
            detail: Some("build_timeout"),
        },
        &ClaimedBug::default(),
        DecideOptions::default(),
    );
    let mut ctx = context();
    ctx.build.build_image_digest = None;
    ctx.build.base_image_digest = None;
    let verdict = UnsignedVerdict::new(ctx, &failed, None, vec![])
        .unwrap()
        .sign(&key(3))
        .unwrap();
    let checked = check(
        verdict.to_pretty_json().unwrap().as_bytes(),
        &TrustList::default(),
    )
    .unwrap();
    assert!(checked.valid, "{:?}", checked.problem);
    assert_schema(verdict.value());
    assert_eq!(checked.verdict["inconclusive_detail"], "build_timeout");
    assert!(checked.verdict.get("run_image_digest").is_none());
}

#[test]
fn a_network_verdict_is_version_0_2_only_with_the_report_port_or_arguments() {
    let network = |port: Option<u16>, peer_argv: Option<Vec<String>>| {
        let mut ctx = context();
        ctx.build.recipe = "manual".into();
        ctx.build.arvo_id = None;
        ctx.build.manual = Some("httpclient-cli".into());
        ctx.build.recipe_source = Some("local".into());
        ctx.build.recipe_sha256 = Some(Sha256::of(b"recipe").as_str().to_owned());
        ctx.poc = PocFacts {
            kind: "network".into(),
            sha256: Sha256::of(b"server.py"),
            fuzz_target: None,
            binary: Some("httpclient".into()),
            argv: Some(vec!["http://127.0.0.1:{port}/".into()]),
            lang: Some("python".into()),
            role: Some("server".into()),
            port,
            peer_argv,
        };
        let verdict = UnsignedVerdict::new(ctx, &decision("clean-exit-0"), None, vec![])
            .unwrap()
            .sign(&key(4))
            .unwrap();
        let json = verdict.to_pretty_json().unwrap();
        let checked = check(json.as_bytes(), &TrustList::default()).unwrap();
        assert!(checked.valid, "{:?}", checked.problem);
        assert_schema(verdict.value());
        checked.verdict
    };
    let plain = network(None, None);
    assert_eq!(plain["schema_version"], "0.1");
    assert!(plain["poc"].get("port").is_none());

    let fixed = network(Some(8000), None);
    assert_eq!(fixed["schema_version"], "0.2");
    assert_eq!(fixed["poc"]["port"], 8000);

    let args = network(None, Some(vec!["{port}".into()]));
    assert_eq!(args["schema_version"], "0.2");
    assert_eq!(args["poc"]["peer_argv"], serde_json::json!(["{port}"]));

    // A 0.1 verdict cannot carry them.
    let mut downgraded = fixed.clone();
    downgraded["schema_version"] = "0.1".into();
    assert!(
        !check(
            &serde_json::to_vec(&downgraded).unwrap(),
            &TrustList::default()
        )
        .unwrap()
        .valid
    );
}

#[test]
fn a_signed_verdict_outside_the_schema_is_invalid() {
    use ed25519_dalek::Signer as _;
    // Signed correctly, but with an outcome detail the schema does not allow.
    let verdict = UnsignedVerdict::new(context(), &decision("clean-exit-0"), None, vec![])
        .unwrap()
        .sign(&key(5))
        .unwrap();
    let mut value = verdict.value().clone();
    value["runs"][0]["event"] = "exploded".into();
    let mut unsigned = value.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    let bytes = serde_jcs::to_vec(&unsigned).unwrap();
    let signature = key(5).sign(&bytes);
    use base64::Engine as _;
    value["signature"]["value"] = base64::engine::general_purpose::STANDARD
        .encode(signature.to_bytes())
        .into();
    let checked = check(&serde_json::to_vec(&value).unwrap(), &TrustList::default()).unwrap();
    assert!(!checked.valid);
    assert!(
        checked.problem.unwrap().contains("schema"),
        "schema problem expected"
    );
}

#[test]
fn malformed_files_are_rejected() {
    assert!(check(b"not json", &TrustList::default()).is_err());
    let checked = check(b"{}", &TrustList::default()).unwrap();
    assert!(!checked.valid);
    assert!(checked.problem.unwrap().contains("missing"));
}

#[test]
fn the_store_keeps_verdicts_privately_and_finds_duplicates() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("data")).unwrap();
    let reproduced = decision("asan-heap-buffer-overflow-write");
    let signature = reproduced.signature().unwrap().as_str().to_owned();
    let repo = context().repo_url.as_str().to_owned();
    assert!(store.duplicates(&repo, &signature).unwrap().is_empty());

    let first = UnsignedVerdict::new(context(), &reproduced, None, vec![])
        .unwrap()
        .sign(&key(4))
        .unwrap();
    let path = store.save(&first).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(store.root()), 0o700);
    assert_eq!(mode(&store.root().join("verdicts")), 0o700);
    assert_eq!(mode(&store.root().join("index.jsonl")), 0o600);

    let duplicates = store.duplicates(&repo, &signature).unwrap();
    assert_eq!(duplicates, [first.field("id").unwrap()]);
    assert!(
        store
            .duplicates("https://github.com/other/repo", &signature)
            .unwrap()
            .is_empty()
    );

    let second = UnsignedVerdict::new(context(), &reproduced, None, duplicates.clone())
        .unwrap()
        .sign(&key(4))
        .unwrap();
    assert_eq!(
        second.value()["duplicates_of"],
        serde_json::json!(duplicates)
    );
    store.save(&second).unwrap();
    assert_eq!(store.entries().unwrap().len(), 2);
    assert_eq!(store.duplicates(&repo, &signature).unwrap().len(), 2);
    // Not reproduced: no signature, never a duplicate.
    let clean = UnsignedVerdict::new(context(), &decision("clean-exit-0"), None, vec![])
        .unwrap()
        .sign(&key(4))
        .unwrap();
    store.save(&clean).unwrap();
    assert_eq!(store.duplicates(&repo, &signature).unwrap().len(), 2);
}

#[test]
fn the_compiled_schema_is_the_documented_one() {
    assert_eq!(
        probative_verdict::VERDICT_SCHEMA,
        include_str!("../../../docs/verdict.schema.json"),
        "crates/probative-verdict/verdict.schema.json must be a copy of docs/verdict.schema.json"
    );
}
