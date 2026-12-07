//! What the oracle says about a decision besides its outcome: how it
//! compares to the report's claim (10.5), a severity hint (10.6) and the
//! control with the fix commit (10.7).

use probative_core::{Access, BugKind, ClaimedBug};
use serde::Serialize;

use crate::decide::{Decision, SeverityHint};
use crate::frames::normalize_function;
use crate::{ClaimMatch, FrameClass, Outcome, SanitizerFinding, Severity};

/// Project frames a claimed function or file is compared with.
const CLAIM_FRAMES: usize = 3;

/// How the finding compares to the claim (section 10.5).
///
/// `matches` needs at least one claimed field and every claimed field to
/// match: the kind and the access exactly, the function (normalized like
/// frames, and allowed to leave out leading namespaces or classes, so
/// `Reader::OnSymbol` matches `wabt::Reader::OnSymbol` but `OnSymbol2` and
/// `Symbol` do not) and the file (by file name) with one of the first three
/// project frames. `different` is a reproduced finding where some claimed field does
/// not match. Anything else, including any outcome but `reproduced`, is
/// `unknown`.
pub fn claim_match(
    outcome: Outcome,
    finding: Option<&SanitizerFinding>,
    claim: &ClaimedBug,
) -> ClaimMatch {
    let claimed = claim.kind.is_some()
        || claim.access.is_some()
        || claim.function.is_some()
        || claim.file.is_some();
    let (Outcome::Reproduced, Some(finding), true) = (outcome, finding, claimed) else {
        return ClaimMatch::Unknown;
    };
    let top: Vec<_> = finding
        .frames
        .iter()
        .filter(|f| f.class == FrameClass::Project)
        .take(CLAIM_FRAMES)
        .collect();
    let kind_ok = claim
        .kind
        .as_ref()
        .is_none_or(|kind| kind.as_str() == finding.kind.as_str());
    let access_ok = claim
        .access
        .is_none_or(|access| finding.access == Some(access));
    let function_ok = claim.function.as_deref().is_none_or(|function| {
        let wanted = normalize_function(function);
        top.iter().any(|f| same_function(&f.function, &wanted))
    });
    let file_ok = claim.file.as_deref().is_none_or(|file| {
        let wanted = file_name(file);
        top.iter()
            .any(|f| f.file.as_deref().is_some_and(|f| file_name(f) == wanted))
    });
    if kind_ok && access_ok && function_ok && file_ok {
        ClaimMatch::Matches
    } else {
        ClaimMatch::Different
    }
}

/// `frame` is `claimed`, or `claimed` with leading `::` components left out.
fn same_function(frame: &str, claimed: &str) -> bool {
    !claimed.is_empty()
        && (frame == claimed
            || frame
                .strip_suffix(claimed)
                .is_some_and(|prefix| prefix.ends_with("::")))
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The fixed severity heuristic (section 10.6). Never a model.
pub fn severity(finding: &SanitizerFinding) -> SeverityHint {
    let kind = finding.kind.as_str();
    let (value, rationale) = match (&finding.kind, finding.access) {
        (
            BugKind::HeapBufferOverflow
            | BugKind::StackBufferOverflow
            | BugKind::GlobalBufferOverflow,
            Some(Access::Write),
        ) => (Severity::High, format!("{kind} write: out-of-bounds write")),
        (
            BugKind::HeapBufferOverflow
            | BugKind::StackBufferOverflow
            | BugKind::GlobalBufferOverflow,
            _,
        ) => (Severity::Medium, format!("{kind} read: out-of-bounds read")),
        (BugKind::HeapUseAfterFree, _) => (Severity::High, "use of freed memory".to_owned()),
        (BugKind::DoubleFree | BugKind::InvalidFree, _) => {
            (Severity::High, format!("{kind}: heap corruption"))
        }
        (BugKind::StackUseAfterReturn, _) => {
            (Severity::Medium, "use of a returned stack frame".to_owned())
        }
        _ => (
            Severity::Low,
            format!("{kind}: crash or undefined behavior without memory corruption shown"),
        ),
    };
    SeverityHint { value, rationale }
}

/// The control with the fix commit (section 10.7). Only [`fix_control`]
/// creates it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FixControl {
    outcome: Outcome,
    fixed_by_commit: Option<bool>,
    note: Option<String>,
}

impl FixControl {
    /// The outcome on the fix commit.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// `true` if the fix stops the reproduced bug, `false` if it reproduces
    /// with the same signature, `None` otherwise.
    pub fn fixed_by_commit(&self) -> Option<bool> {
        self.fixed_by_commit
    }

    /// Why `fixed_by_commit` is absent.
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }
}

/// Compares the decisions for the affected commit and the fix: the fix
/// counts as fixing the bug if the affected commit reproduced it and the fix
/// commit does not (three clean runs), and as not fixing it if the fix
/// reproduces the same signature. Anything else leaves `fixed_by_commit`
/// out, with a note.
pub fn fix_control(vulnerable: &Decision, fix: &Decision) -> FixControl {
    let outcome = fix.outcome();
    let (fixed_by_commit, note) = match (vulnerable.outcome(), outcome) {
        (Outcome::Reproduced, Outcome::NotReproduced) => (Some(true), None),
        (Outcome::Reproduced, Outcome::Reproduced) if fix.signature() == vulnerable.signature() => {
            (Some(false), None)
        }
        (Outcome::Reproduced, Outcome::Reproduced) => (
            None,
            Some("the fix commit reproduces a different bug".to_owned()),
        ),
        (Outcome::Reproduced, Outcome::Inconclusive) => {
            let reason = fix.reason().map_or("unknown", |r| r.as_str());
            let note = match fix.detail() {
                Some(detail) => format!("the fix commit is inconclusive ({reason}: {detail})"),
                None => format!("the fix commit is inconclusive ({reason})"),
            };
            (None, Some(note))
        }
        _ => (
            None,
            Some("the affected commit did not reproduce, so the fix cannot be judged".to_owned()),
        ),
    };
    FixControl {
        outcome,
        fixed_by_commit,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::tests::{clean, finding, found, frame, project_bug};
    use crate::decide::{DecideOptions, Runs, decide};

    fn claim(
        kind: Option<BugKind>,
        access: Option<Access>,
        function: Option<&str>,
        file: Option<&str>,
    ) -> ClaimedBug {
        ClaimedBug {
            kind,
            access,
            function: function.map(str::to_owned),
            file: file.map(str::to_owned),
        }
    }

    #[test]
    fn claims_match_when_every_claimed_field_matches() {
        let f = project_bug("xmlParseFoo");
        let full = claim(
            Some(BugKind::HeapBufferOverflow),
            Some(Access::Write),
            Some("xmlParseFoo"),
            Some("src/xmlParseFoo.c"),
        );
        assert_eq!(
            claim_match(Outcome::Reproduced, Some(&f), &full),
            ClaimMatch::Matches
        );
        // The function is normalized like frames; the file is compared by name.
        let cpp = claim(
            None,
            None,
            Some("xmlParseFoo(int) const"),
            Some("C:\\x\\xmlParseFoo.c"),
        );
        assert_eq!(
            claim_match(Outcome::Reproduced, Some(&f), &cpp),
            ClaimMatch::Matches
        );
        // Any of the first three project frames.
        let caller = claim(None, None, Some("main"), None);
        assert_eq!(
            claim_match(Outcome::Reproduced, Some(&f), &caller),
            ClaimMatch::Matches
        );
    }

    #[test]
    fn claimed_functions_may_leave_out_namespaces() {
        // Frames are normalized: the anonymous namespace is gone.
        let f = project_bug("wabt::BinaryReaderIR::OnFunctionSymbol");
        for (claimed, expected) in [
            ("BinaryReaderIR::OnFunctionSymbol", ClaimMatch::Matches),
            ("OnFunctionSymbol", ClaimMatch::Matches),
            (
                "wabt::BinaryReaderIR::OnFunctionSymbol",
                ClaimMatch::Matches,
            ),
            ("FunctionSymbol", ClaimMatch::Different),
            ("IR::OnFunctionSymbol", ClaimMatch::Different),
            (
                "other::BinaryReaderIR::OnFunctionSymbol",
                ClaimMatch::Different,
            ),
        ] {
            let c = claim(None, None, Some(claimed), None);
            assert_eq!(
                claim_match(Outcome::Reproduced, Some(&f), &c),
                expected,
                "{claimed}"
            );
        }
        assert!(!same_function("a::b", ""));
    }

    #[test]
    fn any_mismatch_is_different() {
        let f = project_bug("xmlParseFoo");
        for c in [
            claim(Some(BugKind::HeapUseAfterFree), None, None, None),
            claim(None, Some(Access::Read), None, None),
            claim(None, None, Some("xmlParseBar"), None),
            claim(None, None, None, Some("other.c")),
            claim(
                Some(BugKind::HeapBufferOverflow),
                None,
                Some("xmlParseBar"),
                None,
            ),
            // A runtime frame does not count.
            claim(None, None, Some("__asan_memcpy"), None),
        ] {
            assert_eq!(
                claim_match(Outcome::Reproduced, Some(&f), &c),
                ClaimMatch::Different,
                "{c:?}"
            );
        }
        // Only the first three project frames count.
        let deep = finding(
            BugKind::HeapBufferOverflow,
            ["a", "b", "c", "d"]
                .map(|n| frame(n, FrameClass::Project))
                .to_vec(),
        );
        let c = claim(None, None, Some("d"), None);
        assert_eq!(
            claim_match(Outcome::Reproduced, Some(&deep), &c),
            ClaimMatch::Different
        );
    }

    #[test]
    fn nothing_claimed_or_not_reproduced_is_unknown() {
        let f = project_bug("xmlParseFoo");
        assert_eq!(
            claim_match(Outcome::Reproduced, Some(&f), &ClaimedBug::default()),
            ClaimMatch::Unknown
        );
        let c = claim(None, None, Some("xmlParseFoo"), None);
        assert_eq!(
            claim_match(Outcome::Inconclusive, Some(&f), &c),
            ClaimMatch::Unknown
        );
        assert_eq!(
            claim_match(Outcome::NotReproduced, None, &c),
            ClaimMatch::Unknown
        );
        assert_eq!(
            claim_match(Outcome::Reproduced, None, &c),
            ClaimMatch::Unknown
        );
    }

    #[test]
    fn decisions_carry_the_claim_match() {
        let runs = [found(project_bug("a")), found(project_bug("a")), clean()];
        let d = decide(
            Runs::Completed(&runs),
            &claim(None, None, Some("b"), None),
            DecideOptions::default(),
        );
        assert_eq!(d.claim_match(), ClaimMatch::Different);
    }

    #[test]
    fn severity_follows_the_fixed_table() {
        let with = |kind: BugKind, access: Option<Access>| {
            let mut f = project_bug("f");
            f.kind = kind;
            f.access = access;
            severity(&f).value
        };
        use BugKind::*;
        for kind in [
            HeapBufferOverflow,
            StackBufferOverflow,
            GlobalBufferOverflow,
        ] {
            assert_eq!(with(kind.clone(), Some(Access::Write)), Severity::High);
            assert_eq!(with(kind.clone(), Some(Access::Read)), Severity::Medium);
            assert_eq!(with(kind, None), Severity::Medium);
        }
        for kind in [HeapUseAfterFree, DoubleFree, InvalidFree] {
            assert_eq!(with(kind, Some(Access::Read)), Severity::High);
        }
        assert_eq!(
            with(StackUseAfterReturn, Some(Access::Read)),
            Severity::Medium
        );
        for kind in [
            NullDeref,
            StackOverflow,
            SegvUnknownAddress,
            SignedIntegerOverflow,
            Shift,
            DivisionByZero,
            OutOfBoundsIndex,
            MisalignedAccess,
            Other("ABRT".into()),
        ] {
            assert_eq!(with(kind, Some(Access::Write)), Severity::Low);
        }
        assert!(!severity(&project_bug("f")).rationale.is_empty());
    }

    fn decision(runs: &[crate::RunAnalysis]) -> Decision {
        decide(
            Runs::Completed(runs),
            &ClaimedBug::default(),
            DecideOptions::default(),
        )
    }

    #[test]
    fn the_fix_control_compares_both_commits() {
        let reproduced = decision(&[found(project_bug("a")), found(project_bug("a")), clean()]);
        let other_bug = decision(&[found(project_bug("b")), found(project_bug("b")), clean()]);
        let not_reproduced = decision(&[clean(), clean(), clean()]);
        let flaky = decision(&[found(project_bug("a")), clean(), clean()]);

        let c = fix_control(&reproduced, &not_reproduced);
        assert_eq!(
            (c.outcome(), c.fixed_by_commit(), c.note()),
            (Outcome::NotReproduced, Some(true), None)
        );

        let c = fix_control(&reproduced, &reproduced);
        assert_eq!((c.fixed_by_commit(), c.note()), (Some(false), None));

        let c = fix_control(&reproduced, &other_bug);
        assert_eq!(c.fixed_by_commit(), None);
        assert!(c.note().unwrap().contains("different bug"));

        let c = fix_control(&reproduced, &flaky);
        assert_eq!(c.fixed_by_commit(), None);
        assert!(c.note().unwrap().contains("flaky"));

        // A fix commit that was not built: the note keeps the detail.
        let refused = decide(
            Runs::BuildFailed {
                detail: Some("fix_commit_not_reachable"),
            },
            &ClaimedBug::default(),
            DecideOptions::default(),
        );
        let c = fix_control(&reproduced, &refused);
        assert_eq!(c.fixed_by_commit(), None);
        assert_eq!(
            c.note(),
            Some("the fix commit is inconclusive (build_failed: fix_commit_not_reachable)")
        );

        // Nothing to fix: the affected commit did not reproduce.
        for vulnerable in [&not_reproduced, &flaky] {
            let c = fix_control(vulnerable, &not_reproduced);
            assert_eq!(c.fixed_by_commit(), None);
            assert!(c.note().unwrap().contains("did not reproduce"));
        }
    }
}
