// SPDX-License-Identifier: Apache-2.0

//! The three versions of a file a fold merges, and the four trees its
//! check reads (decision 0252): each side written by another block. The
//! input is the versions, split at each NUL byte. Whatever they are, the
//! merge of rows -- Markdown's and a tab-separated list's -- and of counts
//! ends, and where ours is the base it is theirs, whole and without a
//! conflict; a cell merged is made of units each standing whole in a side,
//! and the sentences of a text are the text end to end; the check's counts
//! of deleted and doubled lines end too.
//!
//! Checksums: none.

use std::collections::BTreeMap;

use atomos_ci::fold::check::{Versions, deleted, doubled, kept};
use atomos_ci::fold::merge::{self, Lines, Piece};
use atomos_ci::fold::{cell, numbers, rows};

/// The text of `pieces`, a conflict's place said as one.
fn texts(pieces: &[Piece]) -> Option<Vec<String>> {
    let mut texts = Vec::new();
    for piece in pieces {
        match piece {
            Piece::Taken(taken) => texts.extend(taken.iter().cloned()),
            Piece::Conflict(_) => return None,
        }
    }
    Some(texts)
}

/// One run: the versions merged every way, and checked.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0');
    let base = Lines::of(parts.next().unwrap_or_default()).lines;
    let ours = Lines::of(parts.next().unwrap_or_default()).lines;
    let theirs = Lines::of(parts.next().unwrap_or_default()).lines;
    for kind in [rows::Kind::Markdown, rows::Kind::Tabulated] {
        let [b, o, t] = rows::elements(kind, [&base, &ours, &theirs]);
        let pieces = merge::merged(&b, &o, &t, &rows::Rows { kind });
        let _ = rows::twice_placed(kind, [&base, &ours, &theirs], pieces);
        let [b, _, t] = rows::elements(kind, [&base, &base, &theirs]);
        let pieces = merge::merged(&b, &b, &t, &rows::Rows { kind });
        let pieces = rows::twice_placed(kind, [&base, &base, &theirs], pieces);
        assert_eq!(
            texts(&pieces).as_ref(),
            Some(&theirs),
            "ours left as the base"
        );
    }
    let [b, o, t] = numbers::elements([&base, &ours, &theirs]);
    let pieces = merge::merged(&b, &o, &t, &numbers::Numbers);
    let _ = merge::written(&pieces, true);
    let [b, _, t] = numbers::elements([&base, &base, &theirs]);
    let pieces = merge::merged(&b, &b, &t, &numbers::Numbers);
    assert_eq!(
        texts(&pieces).as_ref(),
        Some(&theirs),
        "ours left as the base"
    );
    let [base_text, our_text, their_text] = [&base, &ours, &theirs].map(|lines| lines.join("\n"));
    assert_eq!(
        cell::sentences(&base_text).concat(),
        base_text,
        "sentences end to end"
    );
    if let Ok(merged) = cell::merged(&base_text, &our_text, &their_text) {
        let units = cell::Units::of(&[&base_text, &our_text, &their_text]);
        let sides: Vec<&str> = [&base_text, &our_text, &their_text]
            .into_iter()
            .flat_map(|text| units.parts_over(text, &base_text))
            .collect();
        let merged_units = units.parts_over(&merged, &base_text);
        for unit in &merged_units {
            assert!(sides.contains(unit), "a unit no side holds: {unit:?}");
            let most = [&base_text, &our_text, &their_text]
                .into_iter()
                .map(|text| {
                    units
                        .parts_over(text, &base_text)
                        .iter()
                        .filter(|held| *held == unit)
                        .count()
                })
                .max()
                .unwrap_or_default();
            let count = merged_units.iter().filter(|held| *held == unit).count();
            assert!(count <= most, "a unit doubled: {unit:?}");
        }
    }
    let result = parts.next().map(str::to_owned);
    let versions: Versions = [
        Some(base.join("\n")),
        Some(ours.join("\n")),
        Some(theirs.join("\n")),
        result,
    ];
    let files = BTreeMap::from([("fuzzed".to_owned(), versions)]);
    let gone = deleted(&files);
    let _ = kept(&files, &gone, &BTreeMap::new());
    let _ = doubled(&files);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
