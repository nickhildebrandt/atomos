// SPDX-License-Identifier: Apache-2.0

//! The claims the pages make, held to the roadmap and the decisions they
//! rest on (`site.yaml`'s `claims`). The site describes atomos as 1.0 is
//! decided (the owner, 2026-12-20), so a claim whose rows are not done yet
//! is no fault: it is listed, with a claim whose rows were dropped or
//! changed and one whose decisions changed since `cargo xtask site update`
//! recorded them, for whoever keeps the site to read its words again. What
//! is a fault is a claim no page makes, a page's claim nobody listed, a row
//! or a decision that does not exist, and a row whose Done says no share.
//! The roadmap is read by its one reader, atomos-conformance's, as the
//! repository's rules read it: a row is a milestone's above the table of
//! what was dropped or changed, which runs from its heading -- amended or
//! not -- to the page's end, and the rows that table names are the ones
//! each clause of a first cell begins with (REQ-CI-6096).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_roadmap::RowSet;

use super::sources::Claim;

/// Where the decisions are, from the workspace.
pub(super) const DECISIONS: &str = "docs/decisions";

/// What the site records of the decisions its claims were written from,
/// beneath its sources: each decision's SHA-256 when it was last read.
pub(super) const LOCK: &str = "claims.lock";

/// The roadmap's rows, as its one reader reads them
/// (`atomos-roadmap`): each milestone row's Done, and which
/// rows the table of what was dropped or changed names.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Roadmap {
    /// Each milestone row's id and its Done as written; none where the row
    /// has no Done column.
    pub(crate) done: BTreeMap<String, Option<String>>,
    /// The rows the table of what was dropped or changed names.
    pub(crate) dropped: RowSet,
}

/// `text`, the roadmap, read by its one reader.
pub(crate) fn roadmap(text: &str) -> Roadmap {
    Roadmap {
        done: atomos_roadmap::done(text),
        dropped: atomos_roadmap::dropped_or_changed(text),
    }
}

/// What the build found of the claims: its faults, which fail it, and
/// what it notes for whoever keeps the site.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Held {
    /// A claim no page makes, a page's claim not listed, a row or a
    /// decision that does not exist, a row whose Done says no share.
    pub(super) faults: Vec<String>,
    /// A claim whose rows are not done, were dropped or changed, or whose
    /// decisions changed since they were pinned.
    pub(super) notes: Vec<String>,
}

/// The `claims` of `site.yaml`, held to the `roadmap`, to the decisions in
/// `decided` (each decision's name and its SHA-256 now), to `pinned` (the
/// same as `claims.lock` recorded them), and to `made`, the claims the
/// pages make.
pub(super) fn held(
    claims: &[Claim],
    roadmap: &Roadmap,
    (decided, pinned): (&BTreeMap<String, String>, &BTreeMap<String, String>),
    made: &BTreeSet<String>,
) -> Held {
    let mut held = Held::default();
    let listed: BTreeSet<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    for unlisted in made.iter().filter(|made| !listed.contains(made.as_str())) {
        held.faults.push(format!(
            "a page makes the claim {unlisted}, which site.yaml does not list with its rows"
        ));
    }
    for claim in claims {
        let id = &claim.id;
        if !made.contains(id) {
            held.faults.push(format!(
                "no page makes the claim {id}: take it out of site.yaml, or mark the element \
                 that makes it data-claim=\"{id}\""
            ));
        }
        let mut open = Vec::new();
        for row in &claim.rows {
            match roadmap
                .done
                .get(row)
                .map(|done| done.as_deref().and_then(atomos_roadmap::share))
            {
                None => held.faults.push(format!(
                    "the claim {id} rests on {row}, which is no row of the roadmap's milestones"
                )),
                Some(Some(done)) if done < 100 => open.push(format!("{row} ({done} %)")),
                Some(Some(_)) => {}
                Some(None) => held.faults.push(format!(
                    "the claim {id} rests on {row}, whose Done says no share in per cent"
                )),
            }
            if roadmap.dropped.contains(row) {
                held.notes.push(format!(
                    "the claim {id} rests on {row}, which the roadmap names as dropped or \
                     changed: read the claim's words again"
                ));
            }
        }
        if !open.is_empty() {
            held.notes.push(format!(
                "the claim {id} describes atomos as 1.0 is planned: {} not done yet",
                open.join(", ")
            ));
        }
        for decision in &claim.decisions {
            match (decided.get(decision), pinned.get(decision)) {
                (None, _) => held.faults.push(format!(
                    "the claim {id} was written from the decision {decision}, which is not in \
                     {DECISIONS}"
                )),
                (Some(now), Some(then)) if now == then => {}
                (Some(_), Some(_)) => held.notes.push(format!(
                    "the claim {id} was written from the decision {decision}, which changed \
                     since it was pinned: read the claim again, then run `cargo xtask site update`"
                )),
                (Some(_), None) => held.notes.push(format!(
                    "the claim {id} was written from the decision {decision}, which is not \
                     pinned: run `cargo xtask site update` once its words are read against it"
                )),
            }
        }
    }
    held
}

/// The decisions `claims` were written from, each its SHA-256 now, read
/// from `workspace`; one that is not there is left out, for [`held`] to
/// name.
pub(super) fn decided(workspace: &Path, claims: &[Claim]) -> BTreeMap<String, String> {
    claims
        .iter()
        .flat_map(|claim| &claim.decisions)
        .filter_map(|decision| {
            let bytes =
                std::fs::read(workspace.join(DECISIONS).join(format!("{decision}.md"))).ok()?;
            Some((
                decision.clone(),
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
            ))
        })
        .collect()
}

/// What `claims.lock` says: each line a decision and its SHA-256, after a
/// comment; or what it is not.
pub(super) fn pins(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut pinned = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        match line.split_once(' ') {
            Some((decision, digest))
                if digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                pinned.insert(decision.to_owned(), digest.to_owned());
            }
            _ => {
                return Err(format!(
                    "line {} is not a decision and its SHA-256: {line:?}",
                    number + 1
                ));
            }
        }
    }
    Ok(pinned)
}

/// `claims.lock` as `cargo xtask site update` writes it: every decision of
/// `decided`, in order, with its SHA-256.
pub(super) fn lock(decided: &BTreeMap<String, String>) -> String {
    let mut text = String::from(
        "# The decisions the site's claims were written from (site.yaml), each with its\n\
         # SHA-256 when the claims were last read against it. @generated by\n\
         # `cargo xtask site update`; `cargo xtask build site` names every claim whose\n\
         # decision changed since.\n",
    );
    text.extend(
        decided
            .iter()
            .map(|(decision, digest)| format!("{decision} {digest}\n")),
    );
    text
}

/// Every claim `html` makes: each `data-claim` attribute's value.
pub(super) fn made(html: &str) -> BTreeSet<String> {
    html.split(" data-claim=\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(claim, _)| claim.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Held, decided, held, lock, made, pins, roadmap};
    use crate::site::sources::Claim;

    /// A roadmap of two milestones, its table of what was dropped or
    /// changed under an amended heading, and a milestone's heading and row
    /// after it, which that table, closing the page, holds.
    const ROADMAP: &str = "# Roadmap\n\n## M1 -- One\n\n| ID | Item | Days | Done | Source |\n\
        | --- | --- | --- | --- | --- |\n\
        | M1.1 | Built | 2 | 100 | round 16 |\n\
        | M1.2 | A `a | b` pipe within | 1 | 30 | Q-1 |\n\
        | M1.3 | Not a number | 1 | many | Q-1 |\n\
        | M1.4 | No Done column |\n\
        | M1.10 | Past a whole | 1 | 101 | Q-1 |\n\
        | X1.4 | Not a row | 1 | 0 | Q-1 |\n\
        | M1. | Not a row | 1 | 0 | Q-1 |\n\
        prose | M1.9 | 1 | 0 |\n\n## M2 -- Two\n\n| M2.1 | Later | 1 | 0 | s |\n\n\
        ## Dropped or changed (amended 2026-12-26)\n\n| Was | Now | Why |\n| --- | --- | --- |\n\
        | M1.1 ACLs kept | gone | reasons |\n| M6.1-M6.3 Kanidm | Identity | reasons |\n\
        | M1.5, M1.6 and M1.7's tables | gone | M1.8 |\n\
        | W8 apps | dropped | reasons |\n\n## After\n\n| M2.2 | Later | 1 | 0 | s |\n";

    /// A claim of `rows` and `decisions`.
    fn claim(id: &str, rows: &[&str], decisions: &[&str]) -> Claim {
        Claim {
            id: id.to_owned(),
            rows: rows.iter().map(|row| (*row).to_owned()).collect(),
            decisions: decisions
                .iter()
                .map(|decision| (*decision).to_owned())
                .collect(),
        }
    }

    /// Verifies: REQ-CI-6096. Technique: partition. Oracle: specification
    /// -- CONTRIBUTING §8 and REQ-CI-506, as the repository's rules read
    /// the roadmap.
    ///
    /// The roadmap is read as the rules read it: each milestone row's Done
    /// as written, none where it has no column for it, and only the rows
    /// above the table of what was dropped or changed, whose heading is
    /// amended; that table names one row, a run and a list, and the row
    /// after a later heading, which it holds to the page's end -- and not
    /// what another column of it names.
    #[test]
    fn the_roadmap_says_each_rows_done_and_which_were_dropped_as_its_one_reader_reads_it() {
        let read = roadmap(ROADMAP);
        assert_eq!(
            read.done,
            [
                ("M1.1", Some("100")),
                ("M1.2", Some("30")),
                ("M1.3", Some("many")),
                ("M1.4", None),
                ("M1.10", Some("101")),
                ("M2.1", Some("0")),
            ]
            .into_iter()
            .map(|(id, done)| (id.to_owned(), done.map(str::to_owned)))
            .collect::<BTreeMap<_, _>>()
        );
        for row in [
            "M1.1", "M6.1", "M6.2", "M6.3", "M1.5", "M1.6", "M1.7", "M2.2",
        ] {
            assert!(read.dropped.contains(row), "{row}");
        }
        for row in ["M1.2", "M1.8", "M2.1", "M6.4"] {
            assert!(!read.dropped.contains(row), "{row}");
        }
    }

    /// Verifies: REQ-CI-6096, C-SITE-6. Technique: decision-table. Oracle:
    /// specification -- CONTRIBUTING §8b, what the build fails and what it
    /// notes.
    ///
    /// Each kind of row a claim rests on -- done and named dropped, open,
    /// no row, a row only the table of what was dropped or changed names,
    /// a row whose Done is no number and one without it -- and each state
    /// of a decision: pinned, changed, not pinned, not there.
    #[test]
    fn a_claim_is_held_to_its_rows_its_decisions_and_the_pages() {
        let read = roadmap(ROADMAP);
        let claims = [
            claim("built", &["M1.1"], &["0001-a"]),
            claim("open", &["M1.2", "M2.1"], &["0002-b"]),
            claim("unknown", &["M9.9", "M2.2"], &["0003-c", "0009-gone"]),
            claim("unmade", &["M2.1"], &[]),
            claim("unshared", &["M1.3", "M1.4", "M1.10"], &[]),
        ];
        let digests = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(decision, digest)| ((*decision).to_owned(), (*digest).to_owned()))
                .collect()
        };
        let decided = digests(&[("0001-a", "1"), ("0002-b", "2"), ("0003-c", "3")]);
        let pinned = digests(&[("0001-a", "1"), ("0002-b", "old")]);
        let made: BTreeSet<String> = ["built", "open", "unknown", "unshared", "stray"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            held(&claims, &read, (&decided, &pinned), &made),
            Held {
                faults: vec![
                    "a page makes the claim stray, which site.yaml does not list with its rows"
                        .to_owned(),
                    "the claim unknown rests on M9.9, which is no row of the roadmap's \
                     milestones"
                        .to_owned(),
                    "the claim unknown rests on M2.2, which is no row of the roadmap's \
                     milestones"
                        .to_owned(),
                    "the claim unknown was written from the decision 0009-gone, which is not in \
                     docs/decisions"
                        .to_owned(),
                    "no page makes the claim unmade: take it out of site.yaml, or mark the \
                     element that makes it data-claim=\"unmade\""
                        .to_owned(),
                    "the claim unshared rests on M1.3, whose Done says no share in per cent"
                        .to_owned(),
                    "the claim unshared rests on M1.4, whose Done says no share in per cent"
                        .to_owned(),
                    "the claim unshared rests on M1.10, whose Done says no share in per cent"
                        .to_owned(),
                ],
                notes: vec![
                    "the claim built rests on M1.1, which the roadmap names as dropped or \
                     changed: read the claim's words again"
                        .to_owned(),
                    "the claim open describes atomos as 1.0 is planned: M1.2 (30 %), M2.1 (0 %) \
                     not done yet"
                        .to_owned(),
                    "the claim open was written from the decision 0002-b, which changed since it \
                     was pinned: read the claim again, then run `cargo xtask site update`"
                        .to_owned(),
                    "the claim unknown rests on M2.2, which the roadmap names as dropped or \
                     changed: read the claim's words again"
                        .to_owned(),
                    "the claim unknown was written from the decision 0003-c, which is not \
                     pinned: run `cargo xtask site update` once its words are read against it"
                        .to_owned(),
                    "the claim unmade describes atomos as 1.0 is planned: M2.1 (0 %) not done \
                     yet"
                    .to_owned(),
                ],
            }
        );
    }

    #[test]
    fn the_decisions_are_digested_pinned_and_read_back() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(workspace.path().join("docs/decisions")).expect("made");
        std::fs::write(workspace.path().join("docs/decisions/0001-a.md"), "abc").expect("written");
        let claims = [claim("a", &["M1.1"], &["0001-a", "0002-gone"])];
        let decided = decided(workspace.path(), &claims);
        assert_eq!(
            decided,
            [(
                "0001-a".to_owned(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned()
            )]
            .into_iter()
            .collect()
        );
        let written = lock(&decided);
        assert!(written.starts_with("# The decisions the site's claims were written from"));
        assert_eq!(pins(&written).expect("read"), decided);
        assert_eq!(
            pins("0001-a ab\n").expect_err("refused"),
            "line 1 is not a decision and its SHA-256: \"0001-a ab\""
        );
        assert!(pins("\n# a\n0001-a\n").is_err());
        assert!(pins(&format!("x {}\n", "g".repeat(64))).is_err());
    }

    #[test]
    fn a_pages_claims_are_its_data_claim_attributes() {
        assert_eq!(
            made("<p data-claim=\"a\">x</p><li class=\"y\" data-claim=\"b\"><p data-claim=\"a\">"),
            ["a", "b"].into_iter().map(str::to_owned).collect()
        );
        assert!(made("<p data-claim=\"unclosed").is_empty());
    }
}
