// SPDX-License-Identifier: Apache-2.0

//! The claims the pages make, held to the roadmap and the decisions they
//! rest on (`site.yaml`'s `claims`). The site describes atomos as 1.0 is
//! decided (the owner, 2026-12-20), so a claim whose rows are not done yet
//! is no fault: it is listed, with a claim whose rows were dropped or
//! changed and one whose decisions changed since `cargo xtask site pin`
//! recorded them, for whoever keeps the site to read its words again. What
//! is a fault is a claim no page makes, a page's claim nobody listed, and a
//! row or a decision that does not exist.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::sources::Claim;

/// The roadmap, from the workspace.
pub(super) const ROADMAP: &str = "docs/planning/roadmap.md";

/// Where the decisions are, from the workspace.
pub(super) const DECISIONS: &str = "docs/decisions";

/// What the site records of the decisions its claims were written from,
/// beneath its sources: each decision's SHA-256 when it was last read.
pub(super) const LOCK: &str = "claims.lock";

/// The roadmap's rows: how much of each is done, and which were dropped or
/// changed.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Roadmap {
    /// Each row's id and its share done, in per cent.
    pub(super) done: BTreeMap<String, u8>,
    /// The rows the closing table names as dropped or changed.
    pub(super) dropped: BTreeSet<String>,
}

/// `text`, the roadmap, read: every row `| M<n>.<n> | ... | <days> | <done> |
/// <source> |` of its tables, and the ids the table under `## Dropped or
/// changed` starts a row with -- `M6.1-M6.4` naming the four.
pub(super) fn roadmap(text: &str) -> Roadmap {
    let mut roadmap = Roadmap::default();
    let mut closing = false;
    for line in text.lines() {
        if line.starts_with("## ") {
            closing = line == "## Dropped or changed";
            continue;
        }
        let Some(row) = line.strip_prefix("| ") else {
            continue;
        };
        if closing {
            let named = row.split_whitespace().next().unwrap_or_default();
            roadmap.dropped.extend(range(named));
            continue;
        }
        let cells: Vec<&str> = row.split(" | ").map(str::trim).collect();
        if let ([id, ..], [.., done, _]) = (cells.as_slice(), cells.as_slice())
            && cells.len() >= 5
            && identifier(id)
            && let Ok(done) = done.parse()
        {
            roadmap.done.insert((*id).to_owned(), done);
        }
    }
    roadmap
}

/// Whether `id` is a roadmap row's: `M`, a milestone, `.`, a number.
fn identifier(id: &str) -> bool {
    id.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, number)| {
            [milestone, number]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

/// The rows `named` names: one id, or a range of one milestone's,
/// `M6.1-M6.4`; nothing where it is neither.
fn range(named: &str) -> Vec<String> {
    let named = named.trim_end_matches([',', ':']);
    if identifier(named) {
        return vec![named.to_owned()];
    }
    let Some((first, last)) = named.split_once('-') else {
        return Vec::new();
    };
    match (first.rsplit_once('.'), last.rsplit_once('.')) {
        (Some((milestone, from)), Some((same, to)))
            if milestone == same && identifier(first) && identifier(last) =>
        {
            match (from.parse::<u32>(), to.parse::<u32>()) {
                (Ok(from), Ok(to)) => (from..=to)
                    .map(|number| format!("{milestone}.{number}"))
                    .collect(),
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

/// What the build found of the claims: its faults, which fail it, and
/// what it notes for whoever keeps the site.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Held {
    /// A claim no page makes, a page's claim not listed, a row or a
    /// decision that does not exist.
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
            match roadmap.done.get(row) {
                None => held.faults.push(format!(
                    "the claim {id} rests on {row}, which is no row of the roadmap"
                )),
                Some(done) if *done < 100 => open.push(format!("{row} ({done} %)")),
                Some(_) => {}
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
                     since it was pinned: read the claim again, then run `cargo xtask site pin`"
                )),
                (Some(_), None) => held.notes.push(format!(
                    "the claim {id} was written from the decision {decision}, which is not \
                     pinned: run `cargo xtask site pin` once its words are read against it"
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
                hex::encode(atomos_cryptography::digest::sha256(&bytes)),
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

/// `claims.lock` as `cargo xtask site pin` writes it: every decision of
/// `decided`, in order, with its SHA-256.
pub(super) fn lock(decided: &BTreeMap<String, String>) -> String {
    let mut text = String::from(
        "# The decisions the site's claims were written from (site.yaml), each with its\n\
         # SHA-256 when the claims were last read against it. @generated by\n\
         # `cargo xtask site pin`; `cargo xtask site build` names every claim whose\n\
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

    use super::{Held, Roadmap, decided, held, lock, made, pins, range, roadmap};
    use crate::site::sources::Claim;

    const ROADMAP: &str = "# Roadmap\n\n## M1 -- One\n\n| ID | Item | Days | Done | Source |\n\
        | --- | --- | --- | --- | --- |\n\
        | M1.1 | Built | 2 | 100 | round 16 |\n\
        | M1.2 | A `a | b` pipe within | 1 | 30 | Q-1 |\n\
        | M1.3 | Not a number | 1 | many | Q-1 |\n\
        | X1.4 | Not a row | 1 | 0 | Q-1 |\n\
        | M1. | Not a row | 1 | 0 | Q-1 |\n\
        prose | M1.9 | 1 | 0 |\n\n\
        ## Dropped or changed\n\n| Was | Now | Why |\n| --- | --- | --- |\n\
        | M1.1 ACLs kept | gone | reasons |\n| M6.1-M6.3 Kanidm | Identity | reasons |\n\
        | W8 apps | dropped | reasons |\n\n## After\n\n| M2.1 | Later | 1 | 0 | s |\n";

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

    #[test]
    fn the_roadmap_says_each_rows_share_done_and_which_were_dropped() {
        let read = roadmap(ROADMAP);
        assert_eq!(
            read,
            Roadmap {
                done: [("M1.1", 100), ("M1.2", 30), ("M2.1", 0)]
                    .into_iter()
                    .map(|(id, done)| (id.to_owned(), done))
                    .collect(),
                dropped: ["M1.1", "M6.1", "M6.2", "M6.3"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            }
        );
    }

    #[test]
    fn a_range_names_its_rows_and_anything_else_none() {
        assert_eq!(range("M6.1-M6.2"), ["M6.1", "M6.2"]);
        assert_eq!(range("M3.4:"), ["M3.4"]);
        for nothing in [
            "M6.1-M7.2",
            "M6.x-M6.y",
            "W8",
            "M6.1-x",
            "M6.1-M6.99999999999",
        ] {
            assert!(range(nothing).is_empty(), "{nothing}");
        }
    }

    /// Verifies: C-SITE-6.
    #[test]
    fn a_claim_is_held_to_its_rows_its_decisions_and_the_pages() {
        let read = roadmap(ROADMAP);
        let claims = [
            claim("built", &["M1.1"], &["0001-a"]),
            claim("open", &["M1.2", "M2.1"], &["0002-b"]),
            claim("unknown", &["M9.9"], &["0003-c", "0009-gone"]),
            claim("unmade", &["M2.1"], &[]),
        ];
        let digests = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(decision, digest)| ((*decision).to_owned(), (*digest).to_owned()))
                .collect()
        };
        let decided = digests(&[("0001-a", "1"), ("0002-b", "2"), ("0003-c", "3")]);
        let pinned = digests(&[("0001-a", "1"), ("0002-b", "old")]);
        let made: BTreeSet<String> = ["built", "open", "unknown", "stray"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            held(&claims, &read, (&decided, &pinned), &made),
            Held {
                faults: vec![
                    "a page makes the claim stray, which site.yaml does not list with its rows"
                        .to_owned(),
                    "the claim unknown rests on M9.9, which is no row of the roadmap".to_owned(),
                    "the claim unknown was written from the decision 0009-gone, which is not in \
                     docs/decisions"
                        .to_owned(),
                    "no page makes the claim unmade: take it out of site.yaml, or mark the \
                     element that makes it data-claim=\"unmade\""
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
                     was pinned: read the claim again, then run `cargo xtask site pin`"
                        .to_owned(),
                    "the claim unknown was written from the decision 0003-c, which is not \
                     pinned: run `cargo xtask site pin` once its words are read against it"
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
