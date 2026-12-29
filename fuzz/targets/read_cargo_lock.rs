// SPDX-License-Identifier: Apache-2.0

//! A `Cargo.lock`, as `atomos-cargo` reads the versions the modules' cache
//! epochs pin (decision 0159; CONTRIBUTING.md 7: every parser boundary --
//! the workspace's lock, which every dependency change rewrites). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read, written again as Cargo writes a lock -- each string as
//!   it is, with no escape -- reads as the same packages: no field and no
//!   dependency is lost or made up, and none holds what TOML would escape
//!   (a source read from `\e` was, 2026-12-29: its seed `escaped-source`);
//! - every package read has its name and version, and a dependency
//!   resolved is a package of the name it names.
//!
//! The lock comes from whoever changes a dependency, and Cargo writing it.
//! Its seeds are the head of the workspace's lock, a crate locked at two
//! versions, and a source and a dependency TOML reads from an escape
//! (`escaped-source`, minimised from the first crash of 2026-12-29: the
//! reader took a source of a control character, which the lock written
//! again could not hold; `escaped-dependency`), which the reader refuses
//! by their line.
//!
//! Checksums: none.

use atomos_cargo_workspace::lock::{self, Lock};

/// A lock written again as Cargo writes one, each string as it is: the
/// reader gives none that TOML would have to escape.
fn written(read: &Lock) -> String {
    let mut text = String::from("version = 4\n");
    for package in &read.packages {
        text.push_str("\n[[package]]\n");
        text.push_str(&format!("name = \"{}\"\n", package.name));
        text.push_str(&format!("version = \"{}\"\n", package.version));
        if let Some(source) = &package.source {
            text.push_str(&format!("source = \"{source}\"\n"));
        }
        if let Some(checksum) = &package.checksum {
            text.push_str(&format!("checksum = \"{checksum}\"\n"));
        }
        text.push_str("dependencies = [\n");
        for dependency in &package.dependencies {
            text.push_str(&format!(" \"{dependency}\",\n"));
        }
        text.push_str("]\n");
    }
    text
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(read) = lock::read(&text) else {
        return;
    };
    assert_eq!(lock::read(&text), Ok(read.clone()), "read twice, the same");
    let again = written(&read);
    assert_eq!(
        lock::read(&again),
        Ok(read.clone()),
        "written again as {again:?}, it reads the same"
    );
    for package in &read.packages {
        assert!(
            !package.name.is_empty() && !package.version.is_empty(),
            "{package:?} has its name and version"
        );
        for dependency in &package.dependencies {
            if let Some(at) = read.resolve(dependency) {
                assert!(
                    dependency.split(' ').next() == Some(read.packages[at].name.as_str()),
                    "{dependency} resolved to {:?}",
                    read.packages[at]
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
