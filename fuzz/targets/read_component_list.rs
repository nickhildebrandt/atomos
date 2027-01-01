// SPDX-License-Identifier: Apache-2.0

//! A component list of the base line (decision 0399, point 4: the one list
//! of what each build of FFmpeg carries), as `atomos_recipe::components`
//! reads it: a file of atomos's configuration language a person writes as
//! a component is added with its purpose (CONTRIBUTING.md 7: every parser
//! boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - of a list read, each build carries every component a smaller build
//!   does, and its set, as a record says it, names each component it
//!   carries once and none the list leaves out.
//!
//! Its seed is the line's FFmpeg list, a test holding it equal.
//!
//! Checksums: none.

use atomos_recipe::components;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = components::read("fuzzed", &text);
    let again = components::read("fuzzed", &text);
    assert_eq!(
        first.as_ref().map_err(|error| atomos_error::said(error)),
        again.as_ref().map_err(|error| atomos_error::said(error)),
        "read, or refused, the same each time"
    );
    let Ok(list) = first else {
        return;
    };
    let mut smaller = 0;
    for build in list.builds() {
        let carried = list
            .carried(build.as_str())
            .map_or(0, |carried| carried.len());
        assert!(
            carried >= smaller,
            "a build carries what a smaller one does"
        );
        smaller = carried;
        let said = list.effective(build.as_str()).unwrap_or_default();
        let named = if said.is_empty() {
            0
        } else {
            said.split(", ").count()
        };
        assert_eq!(named, carried, "each component said once");
        for off in list.left_out() {
            let component = format!("{} {}", off.class, off.name);
            assert!(
                !said.split(", ").any(|one| one == component),
                "a component left out is carried by no build"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
