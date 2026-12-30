// SPDX-License-Identifier: Apache-2.0

//! What the release step names of the standards the commit cites
//! (docs/releases.md, "What is checked before a release is published";
//! CONTRIBUTING §7a rule 2): every row of the inventory's table of cited
//! standards that is replaced, whose citations a roadmap row moves, every
//! row of an older edition followed until a roadmap row moves it, and
//! every row not checked at its publisher for
//! [`CHECK_DAYS`](atomos_conformance::specification::cited::CHECK_DAYS)
//! days, which may have been replaced since -- read from the commit to be
//! signed, by the table's one reader ([`lapsed`]).
//!
//! It names them, and holds nothing back (detect and warn; archreview-r48
//! R48-4): whether a lapse of a standard of security holds a release is
//! the owner's, not decided. A table it cannot read is named too, as the
//! line that says why: the gates hold the table's form (C-SPEC-6), so a
//! release meets that only on a commit that was never gated.

use std::path::Path;

use atomos_conformance::Day;
use atomos_conformance::specification::SOURCES;
use atomos_conformance::specification::cited::lapsed;

use crate::repository;

/// What the release step names of the standards `revision` of the
/// repository at `root` cites, on the day `today`: a line each, nothing
/// where every row is current and checked within its days.
#[must_use]
pub fn named(root: &Path, revision: &str, today: Day) -> Vec<String> {
    match repository::committed(root, revision, &[SOURCES]) {
        Ok(tree) => match lapsed(tree.file(SOURCES), today) {
            Ok(rows) => rows,
            Err(unread) => vec![format!(
                "the cited standards of {revision} are not named: {}",
                atomos_error::said(&unread)
            )],
        },
        Err(error) => vec![format!(
            "the cited standards of {revision} are not named: {}",
            atomos_error::said(&error)
        )],
    }
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Day;
    use atomos_conformance::specification::SOURCES;

    use super::named;
    use crate::release::held::tests::git;

    /// Verifies: REQ-CI-6199. Technique: partition over the commit's
    /// inventory (none, a table of no row, a row replaced beside a row
    /// checked today) and a revision Git does not know. Oracle:
    /// specification (each replaced row named, a row checked within its
    /// days not, and an unread table named with why, never a refusal).
    #[test]
    fn a_release_names_what_its_commit_cites_replaced_and_why_where_it_reads_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let today = Day::written("2026-12-30").expect("a day");
        // A commit of the inventory as `text` holds it, none at first.
        let committed = |text: Option<&str>| {
            std::fs::write(root.join("a"), format!("{text:?}")).expect("written");
            if let Some(text) = text {
                let path = root.join(SOURCES);
                std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
                std::fs::write(&path, text).expect("written");
            }
            git(root, &["add", "-A"]);
            git(root, &["commit", "-q", "-m", "a"]);
            "HEAD"
        };
        let absent = named(root, committed(None), today);
        assert_eq!(
            absent,
            [format!(
                "the cited standards of HEAD are not named: {SOURCES} is not there (C-SPEC-2)"
            )]
        );
        let head = "# Sources\n\n## Cited standards\n\n| Standard | Edition | State | Checked |\n\
                    | --- | --- | --- | --- |\n";
        assert_eq!(
            named(root, committed(Some(head)), today),
            [format!(
                "the cited standards of HEAD are not named: {SOURCES} holds no row of its table \
                 of cited standards (C-SPEC-6)"
            )]
        );
        let rows = format!(
            "{head}| RFC 8446 | 2018-08 | replaced by RFC 9846; moved by M0.665 | 2026-12-30 |\n\
             | RFC 9846 | 2026-07 | current | 2026-12-30 |\n"
        );
        assert_eq!(
            named(root, committed(Some(&rows)), today),
            [format!(
                "{SOURCES}:7: RFC 8446 is replaced by RFC 9846: M0.665 moves its citations"
            )]
        );
        let unknown = named(root, "no-such-revision", today);
        assert!(
            matches!(unknown.as_slice(), [said] if said.starts_with(
                "the cited standards of no-such-revision are not named: "
            )),
            "{unknown:?}"
        );
    }
}
