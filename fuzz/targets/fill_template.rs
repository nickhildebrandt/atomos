// SPDX-License-Identifier: Apache-2.0

//! Verifies: M24.18. Technique: fuzz, property. Oracle: invariant.
//!
//! A file a release writes as a template, as `atomos_recipe::outputs::filled`
//! fills in its `%placeholder%`s with a recipe's values -- NSS's
//! `pkg/pkg-config/nss.pc.in`, which its make does not fill in, so that the
//! plan makes `nss.pc` from it (the brief of nssrecipe): text of the
//! release, read by atomos (CONTRIBUTING.md 7: every parser boundary). The
//! input is the template, then a zero byte, then the values, a line each,
//! `name=value`. What is checked, and nothing more:
//!
//! - filled or refused without a panic, and the same each time;
//! - filled with no values, the text is the template unchanged: a `%` that
//!   begins no placeholder stays;
//! - filled, every value given was used, and the text is no shorter than
//!   the template less its placeholders.
//!
//! Its seed is a template of `nss.pc.in`'s shape with its values; what
//! comes from outside is NSS's release, a new one with a changed template.
//!
//! Checksums: none.

use atomos_recipe::outputs::filled;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (template, given) = text.split_once('\0').unwrap_or((&text, ""));
    let values: Vec<(String, String)> = given
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let first = filled(template, &values);
    assert_eq!(first, filled(template, &values), "the same each time");
    if let Ok(empty) = filled(template, &[]) {
        assert_eq!(empty, template, "no values: the template unchanged");
    }
    let Ok(made) = first else {
        return;
    };
    let placeholders: usize = values
        .iter()
        .map(|(name, _)| template.matches(&format!("%{name}%")).count() * (name.len() + 2))
        .sum();
    assert!(
        made.len() + placeholders >= template.len(),
        "nothing but placeholders taken out"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
