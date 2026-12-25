// SPDX-License-Identifier: Apache-2.0

//! The commit this build is made from, for every program to say
//! ([decision 0068](../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! Stated, never read: the tooling that starts a build computes the revision
//! with Git itself (`ci/revision.py`) and states it in `ATOMOS_COMMIT` and
//! `ATOMOS_COMMIT_DATE`, the commit and its time at UTC to the second; this
//! script reads the two through
//! `atomos-revision`, which holds them to their form, and runs no command and
//! reads no repository (§3). Neither set, and the build says `unknown`
//! beside the version; one without the other, or either written otherwise,
//! stops it.
//!
//! The two variables are all it depends on, and all it says to Cargo it
//! depends on: an edit to a file of the working tree runs it again for no
//! reason and builds no program anew; a new statement -- a new commit, a
//! tree turned dirty -- does. Nothing of the moment it runs at goes into
//! what it says: the same statement says the same thing on any machine, on
//! any day.

#![forbid(unsafe_code)]

use atomos_revision::{COMMIT, DATE};

fn main() {
    println!("cargo:rerun-if-env-changed={COMMIT}");
    println!("cargo:rerun-if-env-changed={DATE}");
    let built_from =
        atomos_revision::stated(variable(COMMIT).as_deref(), variable(DATE).as_deref())
            .unwrap_or_else(|error| {
                panic!(
                    "no build says the revision stated: {} (decision 0068)",
                    atomos_error::said(&error)
                )
            });
    for line in built_from.directives(env!("CARGO_PKG_VERSION")) {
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
