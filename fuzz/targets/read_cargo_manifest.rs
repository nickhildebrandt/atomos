// SPDX-License-Identifier: Apache-2.0

//! A Cargo manifest, as `atomos-cargo` reads what it links for the modules'
//! cache epochs (decision 0159; CONTRIBUTING.md 7: every parser boundary --
//! the workspace's own manifests, which every change may touch). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read, written again in the one shape the reading is sure of,
//!   reads as the same manifest: no crate linked, no place, no package and
//!   no member is lost or made up between the two;
//! - a name a crate links under resolves to a package that is non-empty
//!   wherever the name is;
//! - the package's name, its `[[bin]]` targets, the workspace's members,
//!   what it excludes, its version and the edition it gives its members
//!   (`[workspace.package]`), the program's facts of `[package.metadata.atomos]`
//!   (`atomos-programs`) and the Debian package's assets are read back the
//!   same from the shape they are written in again.
//!
//! Its seed `escaped-assets` holds the escapes `\e` and `\b` in a Debian
//! package's assets, as a smoke run's crash did (2026-12-29): the
//! target's own writer wrote their control characters as they are, which
//! a basic string may not hold, and escapes every one now.
//!
//! Checksums: none.

use atomos_cargo_workspace::manifest::{self, Fact, Manifest};

/// A string as TOML's basic strings write it: a quote and a backslash
/// escaped, and every control character -- which a basic string may not
/// hold as it is but the tab (TOML 1.0, "String") -- by its escape, so
/// that a string read from an escape (`\e`, `\b`) is written back as one.
fn quoted(text: &str) -> String {
    let mut written = String::from('"');
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            control if control.is_control() => {
                written.push_str(&format!("\\u{:04X}", u32::from(control)));
            }
            other => written.push(other),
        }
    }
    written.push('"');
    written
}

/// A fact as `[package.metadata.atomos]` writes it.
fn fact(fact: &Fact) -> String {
    match fact {
        Fact::Text(text) => quoted(text),
        Fact::Truth(truth) => truth.to_string(),
        Fact::Texts(texts) => format!(
            "[{}]",
            texts
                .iter()
                .map(|text| quoted(text))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Fact::Pairs(pairs) => format!(
            "{{ {} }}",
            pairs
                .iter()
                .map(|(name, text)| format!("{} = {}", quoted(name), quoted(text)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// A manifest written again in the one shape the reading knows.
fn written(read: &Manifest) -> String {
    let mut text = String::from("[package]\n");
    if let Some(name) = &read.name {
        text.push_str(&format!("name = {}\n", quoted(name)));
    }
    text.push_str("\n[package.metadata.atomos]\n");
    for (key, said) in &read.program {
        text.push_str(&format!("{} = {}\n", quoted(key), fact(said)));
    }
    text.push_str("\n[package.metadata.deb]\nassets = [\n");
    for asset in &read.assets {
        let fields: Vec<String> = [("source", &asset.source), ("dest", &asset.destination)]
            .into_iter()
            .filter_map(|(key, said)| {
                said.as_ref()
                    .map(|said| format!("{key} = {}", quoted(said)))
            })
            .collect();
        text.push_str(&format!("    {{ {} }},\n", fields.join(", ")));
    }
    text.push_str("]\n\n[workspace]\nmembers = [\n");
    for member in &read.members {
        text.push_str(&format!("    {},\n", quoted(member)));
    }
    text.push_str("]\nexclude = [\n");
    for excluded in &read.excluded {
        text.push_str(&format!("    {},\n", quoted(excluded)));
    }
    text.push_str("]\n");
    if read.version.is_some() || read.edition.is_some() {
        text.push_str("\n[workspace.package]\n");
        if let Some(edition) = &read.edition {
            text.push_str(&format!("edition = {}\n", quoted(edition)));
        }
        if let Some(version) = &read.version {
            text.push_str(&format!("version = {}\n", quoted(version)));
        }
    }
    text.push_str("\n[dependencies]\n");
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
    for binary in &read.binaries {
        text.push_str(&format!("\n[[bin]]\nname = {}\n", quoted(binary)));
    }
    text
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(read) = manifest::read(&text) else {
        return;
    };
    assert_eq!(
        manifest::read(&text),
        Ok(read.clone()),
        "read twice, the same"
    );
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
