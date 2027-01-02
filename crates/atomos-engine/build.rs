// SPDX-License-Identifier: Apache-2.0

//! What invalidates what the engine keeps between builds besides a step's
//! module, worked out rather than typed.
//!
//! A kept step's result, a compressed block, what was read of an index, a
//! recipe's result: each is kept under a key that says what it was made of,
//! and not how atomos made it. A change to
//! that -- how the sandbox runs a step, which candidate a package resolves
//! to, how a result is written down -- must not be served what the old code
//! made, and a number somebody raises by hand is a number somebody forgets
//! (§13). So it is worked out here, the way the modules' epochs are
//! (decision 0159): each kind of result names the modules of this crate
//! whose code makes it, and its epoch is everything those reach -- the
//! modules of this crate, the crates their code names and every crate
//! beneath -- never a list of places, which the code outgrows unseen.
//!
//! **No semantics**: moving a comment runs every step once more. That is one
//! cold build; a stale result is a wrong image.

use std::fmt::Write as _;
use std::path::Path;

/// Each kind of result the engine keeps, by the constant its epoch is
/// written as, the modules of this crate whose code makes it -- the rest of
/// what it reaches is worked out -- and what the constant says.
const KEPT: [(&str, &[&str], &str); 9] = [
    (
        "STEPS",
        &["run"],
        "What every kept step is addressed by besides its key: the code that \
         runs a step -- the sandbox, the environment its programs see, which \
         packages it installs and in which order, the essential packages laid \
         before dpkg runs -- and writes its result down.",
    ),
    (
        "BLOCKS",
        &["store"],
        "What every kept compressed block is named by besides libzstd's \
         version and the level: the code that keeps it and the compressor's.",
    ),
    (
        "INDEX",
        &["index"],
        "What a kept package index table is named by besides the index's \
         hash: the code that reads an index.",
    ),
    (
        "RECIPES",
        &["facility", "line"],
        "What a kept recipe's result is named by besides the recipe's own key \
         (decision 0056): the engine's code that ran it -- the facility, its \
         environment and its sandbox, and the line's run, which lays a plan's \
         places and packs what it made for the store.",
    ),
    (
        "CONTAINERS",
        &["containers"],
        "What a kept layout of container images is named by besides the key \
         of what it is packed from (roadmap M15.27): the engine's code that \
         lays each image's own layer and the layout, and atomos-oci's writer.",
    ),
    (
        "CACHES",
        &["image_caches", "layer"],
        "What the image's kept caches are keyed by besides the finished tree \
         and the date (roadmap M15.79): the code that makes them -- runs the \
         image's cache builders, writes what atomos makes itself and the \
         stamps -- and writes down the paths it changed as a layer.",
    ),
    (
        "SANDBOX",
        &["sandbox"],
        "What confines a program the build runs over a tree: the build \
         sandbox's code, in the key of every kept action whose program it \
         confines -- the image's cache builders.",
    ),
    (
        "PACK",
        &["packing"],
        "What the image's kept pack is keyed by besides the tree, its date, \
         the compressor and the salt (roadmap M15.79): the code that packs \
         the tree, holds it to its verity partition and writes down what it \
         made.",
    ),
    (
        "ASSEMBLY",
        &["deliver"],
        "What the kept assembly of the unified kernel image is keyed by \
         besides its ingredients (roadmap M15.79): the code that lays it out.",
    ),
];

/// The kind of result whose epoch's parts a build's record keeps beside
/// its number: the steps', so that a build whose steps ran because the code
/// that runs a step changed says which part of it did (`crate::miss`).
const PARTED: &str = "STEPS";

fn main() {
    let mut epochs = atomos_epoch::Epochs::read(
        atomos_epoch::workspace_directory(),
        (Path::new(""), env!("CARGO_PKG_NAME")),
        env!("CARGO_PKG_VERSION"),
        None,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, "The engine's cache epochs"));
    let mut generated = String::new();
    for (constant, entries, says) in KEPT {
        let derived = epochs
            .of(entries)
            .unwrap_or_else(|error| atomos_epoch::stop(&error, "The engine's cache epochs"));
        generated.push_str(&derived.comments(constant));
        for line in wrapped(says) {
            let _ = writeln!(generated, "/// {line}");
        }
        // And the constant's own name last, as the modules' epochs take
        // the module's.
        let epoch = derived.with_name(constant);
        let _ = writeln!(
            generated,
            "pub(crate) const {constant}: [u8; 32] = {};",
            atomos_epoch::literal(&epoch)
        );
        if constant == PARTED {
            let parts: Vec<String> = derived
                .parts
                .iter()
                .map(|(part, digest)| format!("({part:?}, {})", atomos_epoch::literal(digest)))
                .collect();
            let _ = writeln!(
                generated,
                "/// What [`{constant}`] is made of, part by part \
                 (`atomos_epoch::Derived::parts`): what a build's record keeps.\n\
                 pub(crate) const {constant}_PARTS: &[(&str, [u8; 32])] = &[{}];",
                parts.join(", ")
            );
        }
    }
    print!("{}", epochs.instructions());
    atomos_epoch::generate("epoch.rs", &generated)
        .unwrap_or_else(|error| atomos_epoch::stop(&error, "The engine's cache epochs"));
}

/// A sentence as doc comment lines of at most 76 characters.
fn wrapped(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > 76 {
            lines.push(std::mem::take(&mut line));
        } else if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    lines.push(line);
    lines
}
