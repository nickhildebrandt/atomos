// SPDX-License-Identifier: MIT OR Apache-2.0

//! The commit this build is made from, for every program to say
//! ([decision 0068](../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! Stated, never read: the tooling that starts a build computes the revision
//! with Git itself (`ci/revision.py`) and states it in `ATOMOS_COMMIT` and
//! `ATOMOS_COMMIT_DATE`, the commit and its time at UTC to the second --
//! and, for a build from a record to hold the atomos that builds to
//! (Q-328), the compiler in `ATOMOS_TOOLCHAIN`; this script reads them
//! through `atomos-revision`, which holds them to their form, and runs no
//! command and reads no repository (§3). Neither commit nor date set, and
//! the build says `unknown` beside the version; one without the other, or
//! any written otherwise, stops it.
//!
//! The three variables are all it depends on, and all it says to Cargo it
//! depends on: an edit to a file of the working tree runs it again for no
//! reason and builds no program anew; a new statement -- a new commit, a
//! tree turned dirty, another compiler, which builds every program anew
//! whatever is stated -- does. Nothing of the moment it runs at goes into
//! what it says: the same statement says the same thing on any machine, on
//! any day.

#![forbid(unsafe_code)]

use atomos_revision::{COMMIT, DATE, Statement, TOOLCHAIN};

fn main() {
    for name in [COMMIT, DATE, TOOLCHAIN] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let (commit, date, toolchain) = (variable(COMMIT), variable(DATE), variable(TOOLCHAIN));
    let stated = atomos_revision::stated(Statement {
        commit: commit.as_deref(),
        date: date.as_deref(),
        toolchain: toolchain.as_deref(),
    })
    .unwrap_or_else(|error| {
        panic!(
            "no build says the revision stated: {} (decision 0068)",
            atomos_error::said(&error)
        )
    });
    for line in stated.directives(env!("CARGO_PKG_VERSION")) {
        println!("{line}");
    }
}

/// The variable `name`, where it is set: one that is not text states
/// nothing a build could say, and stops it.
fn variable(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("{name} is not text, and states no commit a build could say (decision 0068)")
        }
    }
}
