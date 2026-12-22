// SPDX-License-Identifier: Apache-2.0

//! What invalidates what the engine keeps between builds besides a step's
//! module, worked out rather than typed.
//!
//! A kept step's result, a compressed block, what was read of an index, a
//! rescue shell: each is kept under a key that says what it was made of, and
//! not how atomos made it. A change to that -- how the sandbox runs a step,
//! how the extractor lays the essential packages and orders the rest, how a
//! result is written down -- must not be served what the old code made, and
//! a number somebody raises by hand is a number somebody forgets (§13). So it
//! is computed here, the way the modules' epochs are, from the source that
//! makes it and the package version.
//!
//! **No semantics**: moving a comment runs every step once more. That is one
//! cold build; a stale result is a wrong image.

use std::path::PathBuf;

/// The source that decides what a kept step holds besides its module: the
/// sandbox a package step runs in — what goes into it, what comes back out of
/// it — and how a step's result is written down. A module's own epoch cannot
/// see this crate, and a change here (the setuid bits a tree lost on the way
/// back, once) changes what every package step produces. And the extractor:
/// which packages a step installs ([`resolve`]), in which order, and the
/// essential packages' files laid before dpkg runs ([`bootstrap`]) -- and the
/// tar reader that reads them, and Debian's formats each of these reads a
/// package's relationships, versions, members and dpkg's status with.
///
/// [`resolve`]: src/resolve.rs
/// [`bootstrap`]: src/bootstrap.rs
const MAKES_A_STEP: &[&str] = &[
    "src/sandbox",
    "src/layer.rs",
    "src/resolve.rs",
    "src/bootstrap.rs",
    "src/deb.rs",
    "../atomos-debian/src",
    "../atomos-archive/src/tar",
    "../atomos-archive/src/limits.rs",
    "../atomos-modulekit/src",
];

/// The source that decides what is kept of a package index: how it is read,
/// and Debian's formats it is read with.
const READS_AN_INDEX: &[&str] = &["src/index.rs", "../atomos-debian/src"];

/// The source that decides what is kept of a rescue shell's package: how the
/// program is taken out of it, the package's members it is found in, and the
/// tar reader it is read with.
const TAKES_THE_RESCUE_SHELL: &[&str] = &[
    "src/rescue.rs",
    "src/deb.rs",
    "../atomos-debian/src/deb.rs",
    "../atomos-archive/src/tar",
    "../atomos-archive/src/limits.rs",
];

/// The source that decides a kept compressed block besides libzstd's version
/// and the level, which its name already says: the compressor that calls
/// libzstd -- a frame written with other parameters is another block.
const MAKES_A_BLOCK: &[&str] = &["../atomos-image/src/squashfs/mod.rs"];

fn main() {
    for source in MAKES_A_STEP
        .iter()
        .chain(MAKES_A_BLOCK)
        .chain(READS_AN_INDEX)
        .chain(TAKES_THE_RESCUE_SHELL)
    {
        println!("cargo:rerun-if-changed={source}");
    }
    let generated = format!(
        "/// What every kept step is addressed by besides its key: the source\n\
         /// that runs a step and writes its result down, and the package version.\n\
         pub(crate) const STEPS: u64 = {};\n\
         /// What every kept compressed block is named by besides libzstd's\n\
         /// version and the level: the source of the compressor that calls it.\n\
         pub(crate) const BLOCKS: u64 = {};\n\
         /// What a kept package index table is named by besides the index's\n\
         /// hash: the source that reads an index.\n\
         pub(crate) const INDEX: u64 = {};\n\
         /// What a kept rescue shell is named by besides its package's hash:\n\
         /// the source that takes it out of the package.\n\
         pub(crate) const RESCUE: u64 = {};\n",
        literal(epoch_of(MAKES_A_STEP)),
        literal(epoch_of(MAKES_A_BLOCK)),
        literal(epoch_of(READS_AN_INDEX)),
        literal(epoch_of(TAKES_THE_RESCUE_SHELL)),
    );
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epoch.rs"), generated).expect("a writable output directory");
    println!("cargo:rerun-if-changed={RELEASE_PATHS}");
    std::fs::write(out.join("release_paths.rs"), release_paths())
        .expect("a writable output directory");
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

/// The hash of every file under these sources, and of the package version.
///
/// A source that cannot be read stops the build (§13): read as nothing, it
/// would keep its epoch while its contents changed, and what it makes would
/// be served from before the change.
fn epoch_of(sources: &[&str]) -> u64 {
    atomos_epoch::of(env!("CARGO_PKG_VERSION"), sources).unwrap_or_else(|error| {
        panic!(
            "{}: {}. The engine's cache epochs are computed from its source, and one that \
             cannot be read is one whose changes would not reach the cache (§13)",
            error.path.display(),
            error.source
        )
    })
}

/// An epoch as a Rust literal, grouped so that it reads.
fn literal(epoch: u64) -> String {
    format!(
        "0x{:04x}_{:04x}_{:04x}_{:04x}",
        epoch >> 48,
        (epoch >> 32) & 0xffff,
        (epoch >> 16) & 0xffff,
        epoch & 0xffff,
    )
}
