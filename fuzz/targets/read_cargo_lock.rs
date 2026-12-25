// SPDX-License-Identifier: Apache-2.0

//! A `Cargo.lock`, as `atomos-cargo` reads it for the versions the modules'
//! cache epochs pin (decision 0159), a fold's merge and the crates the image
//! programs' build fetches (CONTRIBUTING.md 7: every parser boundary --
//! the workspace's lock, which every dependency change rewrites). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read, written again as Cargo writes a lock, reads as the same
//!   packages: no field and no dependency is lost or made up;
//! - every package read has its name and version, which make one folder
//!   and one address -- no separator, no `..` -- as the image programs'
//!   build lays and fetches its crate, and a dependency resolved is a
//!   package of the name it names.
//!
//! A seed is this workspace's own lock, cut short, and one with a crate
//! from a git repository.

use atomos_cargo::lock::{self, Lock};

/// A string as TOML's basic strings write it: a quote, a backslash and
/// every control character escaped, which TOML holds no string to as
/// written.
fn quoted(text: &str) -> String {
    let mut written = String::from('"');
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            control if control.is_control() => {
                written.push_str(&format!("\\u{:04X}", u32::from(control)));
            }
            other => written.push(other),
        }
    }
    written.push('"');
    written
}

/// A lock written again as Cargo writes one.
fn written(read: &Lock) -> String {
    let mut text = String::from("version = 4\n");
    for package in &read.packages {
        text.push_str("\n[[package]]\n");
        text.push_str(&format!("name = {}\n", quoted(&package.name)));
        text.push_str(&format!("version = {}\n", quoted(&package.version)));
        if let Some(source) = &package.source {
            text.push_str(&format!("source = {}\n", quoted(source)));
        }
        if let Some(checksum) = &package.checksum {
            text.push_str(&format!("checksum = {}\n", quoted(checksum)));
        }
        text.push_str("dependencies = [\n");
        for dependency in &package.dependencies {
            text.push_str(&format!(" {},\n", quoted(dependency)));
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
        let folder = format!("{}-{}", package.name, package.version);
        assert!(
            !folder.contains('/') && !package.name.contains(".."),
            "{package:?} makes one folder and one address, as the image programs' build lays it"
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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_cargo_lock: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
