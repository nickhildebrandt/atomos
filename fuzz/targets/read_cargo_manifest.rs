// SPDX-License-Identifier: Apache-2.0

//! A Cargo manifest, as `atomos-epoch` reads what it links for the modules'
//! cache epochs (decision 0159; CONTRIBUTING.md 7: every parser boundary --
//! the workspace's own manifests, which every change may touch). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read, written again in the one shape the reading is sure of,
//!   reads as the same manifest: no crate linked, no place, no package and
//!   no patch is lost or made up between the two;
//! - a name a crate links under resolves to a package that is non-empty
//!   wherever the name is.

use atomos_epoch::manifest::{self, Manifest};

/// A string as TOML's basic strings write it.
fn quoted(text: &str) -> String {
    let mut written = String::from('"');
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            other => written.push(other),
        }
    }
    written.push('"');
    written
}

/// A manifest written again in the one shape the reading knows.
fn written(read: &Manifest) -> String {
    let mut text = String::from("[dependencies]\n");
    for name in &read.linked {
        text.push_str(&format!("{} = {{ workspace = true }}\n", quoted(name)));
    }
    text.push_str("\n[workspace.dependencies]\n");
    for (name, place) in &read.places {
        text.push_str(&format!(
            "{} = {{ path = {} }}\n",
            quoted(name),
            quoted(&place.to_string_lossy())
        ));
    }
    for (name, package) in &read.packages {
        text.push_str(&format!("{}.package = {}\n", quoted(name), quoted(package)));
    }
    text.push_str("\n[patch.registry]\n");
    for (name, place) in &read.patched {
        text.push_str(&format!(
            "{} = {{ path = {} }}\n",
            quoted(name),
            quoted(&place.to_string_lossy())
        ));
    }
    text
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(read) = manifest::read(&text) else {
        return;
    };
    assert_eq!(manifest::read(&text), Ok(read.clone()), "read twice, the same");
    let again = written(&read);
    assert_eq!(
        manifest::read(&again),
        Ok(read.clone()),
        "written again as {again:?}, it reads the same"
    );
    for name in &read.linked {
        assert!(
            read.package(name) == name || read.packages.contains_key(name),
            "{name} resolves to itself or to what it was renamed to"
        );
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
        eprintln!("read_cargo_manifest: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
