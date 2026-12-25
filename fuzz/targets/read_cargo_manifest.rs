// SPDX-License-Identifier: Apache-2.0

//! A Cargo manifest, as `atomos-cargo` reads what it links for the modules'
//! cache epochs (decision 0159; CONTRIBUTING.md 7: every parser boundary --
//! the workspace's own manifests, which every change may touch). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - what is read, written again in one shape TOML reads -- every string
//!   escaped where TOML holds it to -- reads as the same manifest: no crate
//!   linked, no place, no package and no member is lost or made up between
//!   the two;
//! - a name a crate links under resolves to a package that is non-empty
//!   wherever the name is;
//! - the package's name, its `[[bin]]` targets, the workspace's members and
//!   what it excludes, and the program's facts of
//!   `[package.metadata.atomos]` (`atomos-programs`) are read back the same
//!   from the shape they are written in again.
//!
//! Checksums: none.

use atomos_cargo::manifest::{self, Fact, Manifest};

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
    text.push_str("\n[workspace]\nmembers = [\n");
    for member in &read.members {
        text.push_str(&format!("    {},\n", quoted(member)));
    }
    text.push_str("]\nexclude = [\n");
    for excluded in &read.excluded {
        text.push_str(&format!("    {},\n", quoted(excluded)));
    }
    text.push_str("]\n\n[dependencies]\n");
    for name in &read.linked {
        text.push_str(&format!("{} = {{ workspace = true }}\n", quoted(name)));
    }
    text.push_str("\n[workspace.dependencies]\n");
    let names: std::collections::BTreeSet<&String> =
        read.places.keys().chain(read.packages.keys()).collect();
    for name in names {
        let mut fields = Vec::new();
        if let Some(place) = read.places.get(name) {
            fields.push(format!("path = {}", quoted(&place.to_string_lossy())));
        }
        if let Some(package) = read.packages.get(name) {
            fields.push(format!("package = {}", quoted(package)));
        }
        text.push_str(&format!("{} = {{ {} }}\n", quoted(name), fields.join(", ")));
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
