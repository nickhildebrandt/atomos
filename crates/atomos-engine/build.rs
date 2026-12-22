// SPDX-License-Identifier: Apache-2.0

//! What invalidates what the engine keeps between builds besides a step's
//! module, worked out rather than typed.
//!
//! A kept step's result, a compressed block, what was read of an index, a
//! rescue shell, a recipe's result, a test image: each is kept under a key
//! that says what it was made of, and not how atomos made it. A change to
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
use std::path::{Path, PathBuf};

/// Each kind of result the engine keeps, by the constant its epoch is
/// written as, the modules of this crate whose code makes it -- the rest of
/// what it reaches is worked out -- and what the constant says.
const KEPT: [(&str, &[&str], &str); 6] = [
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
        "RESCUE",
        &["rescue"],
        "What a kept rescue shell is named by besides its package's hash: the \
         code that takes it out of the package.",
    ),
    (
        "RECIPES",
        &["facility"],
        "What a kept recipe's result is named by besides the recipe's own key \
         (decision 0056): the engine's code that ran it -- the facility, its \
         environment and its sandbox.",
    ),
    (
        "TESTED",
        &["deliver"],
        "What a kept test image is named by besides the image it is made from \
         and the test daemon: the code that fits it for a test.",
    ),
];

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
        // the module's: two kinds whose code reaches the same closure would
        // otherwise have one number -- not wrong, since each kind's key
        // has a domain of its own, but a table of equal rows reads like a
        // mistake.
        let epoch = atomos_epoch::field(constant.as_bytes(), derived.epoch);
        let _ = writeln!(
            generated,
            "pub(crate) const {constant}: u64 = {};",
            atomos_epoch::literal(epoch)
        );
    }
    print!("{}", epochs.instructions());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epoch.rs"), generated).expect("a writable output directory");
    println!("cargo:rerun-if-changed={RELEASE_PATHS}");
    std::fs::write(out.join("release_paths.rs"), release_paths())
        .expect("a writable output directory");
}

/// A sentence as doc comment lines of at most 76 characters.
fn wrapped(text: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let line = lines.last_mut().expect("one line at least");
        if !line.is_empty() && line.len() + 1 + word.len() > 76 {
            lines.push(word.to_owned());
        } else {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
    }
    lines
}

/// Where the programs a release ships are built, as they carry it: the one
/// scheme `ci/release-flags.sh` reads too.
const RELEASE_PATHS: &str = "data/release-paths";

/// The places of [`RELEASE_PATHS`], each a constant: the file's name for it,
/// and the constant's.
const PLACES: [(&str, &str); 3] = [
    ("checkout", "CHECKOUT"),
    ("cargo-home", "CARGO_HOME"),
    ("rustup-home", "RUSTUP_HOME"),
];

/// [`RELEASE_PATHS`] as Rust: a constant for each of [`PLACES`].
///
/// A file that does not say each place once, by an absolute path of
/// lower-case letters and slashes, stops the build: a scheme read wrong here
/// would build the programs where the shell does not remap to, and nothing
/// would say so.
fn release_paths() -> String {
    // Part of this script, so that it cannot be missing when it runs.
    let text = include_str!("data/release-paths");
    let mut paths = std::collections::BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (place, path) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("{RELEASE_PATHS}: {line:?} is no place and its path"));
        let named = PLACES.iter().any(|(name, _)| *name == place);
        let absolute = path.starts_with('/')
            && path.len() > 1
            && path
                .bytes()
                .all(|byte| byte == b'/' || byte.is_ascii_lowercase());
        let first = paths.insert(place, path).is_none();
        assert!(
            named && absolute && first,
            "{RELEASE_PATHS}: {line:?} is no place of {PLACES:?} said once by an absolute path of \
             lower-case letters"
        );
    }
    let mut generated = String::new();
    for (name, constant) in PLACES {
        use std::fmt::Write as _;
        let path = paths
            .get(name)
            .unwrap_or_else(|| panic!("{RELEASE_PATHS} does not say where {name} is"));
        // Writing into a String cannot fail.
        let _ = write!(
            generated,
            "/// The `{name}` of `{RELEASE_PATHS}`.\npub(crate) const {constant}: &str = {path:?};\n"
        );
    }
    generated
}
