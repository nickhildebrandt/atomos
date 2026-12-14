// SPDX-License-Identifier: Apache-2.0

//! The commit this build is made from, for every program to say
//! ([decision 0068](../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! Read from the repository that holds this crate, by `atomos-revision`
//! through gitoxide, without running Git (§3) -- and held to `ATOMOS_COMMIT` and
//! `ATOMOS_COMMIT_DATE` where a release states them: a commit stated that
//! is not the one checked out stops the build, and a tree that is not its
//! commit is dirty whatever was stated. A tree no repository holds, one
//! built from an archive, is the commit those two state; neither, and the
//! build says `unknown`, and why, and builds all the same.
//!
//! What it depends on is said to Cargo, so that the script runs again when
//! it changes: the two variables and `SUDO_UID`, which Git's rule of
//! ownership reads for root; `HEAD`, the branch it names, and what ties a
//! linked worktree to its repository; and every file of the working tree
//! that the commit or the index tracks, or that counts, each by its own path
//! -- a file changed and not staged makes a tree dirty as much as one staged
//! does. No directory of the working tree is watched: Cargo would watch
//! everything beneath it, and a file the repository ignores would run the
//! script again and build every program anew. Nor is the index: `git status`
//! writes it again, meaning the same, after a checkout. Nothing of the moment it runs at goes into what it
//! says: the same commit says the same thing on any machine, on any day.
//! What a repository names -- a path, a reason -- reaches Cargo only through
//! `atomos_revision::directive`, so that no line of it can end a directive
//! early or drive the terminal Cargo shows a warning on.

use std::path::PathBuf;

use atomos_revision::directive;

/// The commit a build is made from, stated: forty hexadecimal digits in
/// lower case, and `-dirty` after them where the tree was not the commit.
const COMMIT: &str = "ATOMOS_COMMIT";

/// The day that commit was committed, stated: `YYYY-MM-DD`, at UTC.
const DATE: &str = "ATOMOS_COMMIT_DATE";

fn main() {
    println!("cargo:rerun-if-env-changed={COMMIT}");
    println!("cargo:rerun-if-env-changed={DATE}");
    for variable in atomos_revision::ENVIRONMENT {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let commit = stated(COMMIT);
    let date = stated(DATE);
    let manifest = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    )
    .join("Cargo.toml");
    let found = atomos_revision::found((commit.as_deref(), date.as_deref()), &manifest)
        .unwrap_or_else(|error| {
            panic!(
                "{COMMIT} and {DATE} state the commit a build is made from and the day it was \
                 committed, both or neither: {} (decision 0068)",
                atomos_journal::said(&error)
            )
        });
    for path in &found.watched {
        match directive::rerun_if_changed(path) {
            Ok(line) => println!("{line}"),
            Err(unsayable) => println!(
                "{}",
                directive::warning(&format!(
                    "{}; it is not watched",
                    atomos_journal::said(&unsayable)
                ))
            ),
        }
    }
    if let Some(reason) = &found.reason {
        println!(
            "{}",
            directive::warning(&format!("{reason}; every atomos program says so"))
        );
    }
    println!(
        "cargo:rustc-env=ATOMOS_VERSION_STATED={} ({})",
        env!("CARGO_PKG_VERSION"),
        found.built_from
    );
    println!(
        "cargo:rustc-env=ATOMOS_VERSION_COMMIT={}",
        found.built_from.commit().unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=ATOMOS_VERSION_DAY={}",
        found.built_from.day().unwrap_or_default()
    );
}

/// The variable `name`, where it is set: one that is not text states
/// nothing a build could say, and stops it.
fn stated(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("{name} is not text, and states no commit a build could say (decision 0068)")
        }
    }
}
