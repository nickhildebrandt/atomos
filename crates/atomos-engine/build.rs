// SPDX-License-Identifier: Apache-2.0

//! What invalidates the folded base image kept between builds, worked out
//! rather than typed.
//!
//! The folded tree is kept in the step store under the manifest's digest
//! (Q-076). The digest says which image; it does not say how atomos turned the
//! image into a tree. A change to that — how a layer is read, how layers fold,
//! what is emptied on the way through, how a tree is written down — must not be
//! served a tree the old code made, and a number somebody raises by hand is a
//! number somebody forgets (§13). So it is computed here, the way the modules'
//! epochs are, from the source that makes the tree and the package version.
//!
//! **No semantics**: moving a comment folds the base image once more. That is
//! a quarter of a second; a stale tree is a wrong image.

use std::path::{Path, PathBuf};

/// The source that decides what the kept tree holds. Relative to this crate.
const MAKES_THE_TREE: &[&str] = &[
    "src/bootstrap.rs",
    "src/layer.rs",
    // Which extended attributes the folded tree keeps is decided where the
    // sandbox decides what it hands back, so that the two agree.
    "src/sandbox/tree.rs",
    "../atomos-oci/src",
    "../atomos-modulekit/src",
];

/// The source that decides what a kept step holds besides its module: the
/// sandbox a package step runs in — what goes into it, what comes back out of
/// it — and how a step's result is written down. A module's own epoch cannot
/// see this crate, and a change here (the setuid bits a tree lost on the way
/// back, once) changes what every package step produces.
const MAKES_A_STEP: &[&str] = &["src/sandbox", "src/layer.rs", "../atomos-modulekit/src"];

/// The source that decides what is kept of a package index: how it is read.
const READS_AN_INDEX: &[&str] = &["src/index.rs"];

/// The source that decides what is kept of a rescue shell's package: how the
/// program is taken out of it.
const TAKES_THE_RESCUE_SHELL: &[&str] = &["src/rescue.rs"];

/// The source that decides what is kept of a runtime's release: how it is
/// verified and how its program is taken out of it.
const TAKES_A_RUNTIME: &[&str] = &["src/runtimes.rs", "src/zip.rs", "src/openpgp"];

/// The source that decides a kept compressed block besides libzstd's version
/// and the level, which its name already says: the compressor that calls
/// libzstd -- a frame written with other parameters is another block.
const MAKES_A_BLOCK: &[&str] = &["../atomos-image/src/squashfs/mod.rs"];

fn main() {
    for source in MAKES_THE_TREE
        .iter()
        .chain(MAKES_A_STEP)
        .chain(MAKES_A_BLOCK)
        .chain(READS_AN_INDEX)
        .chain(TAKES_THE_RESCUE_SHELL)
        .chain(TAKES_A_RUNTIME)
    {
        println!("cargo:rerun-if-changed={source}");
    }
    let generated = format!(
        "/// What the kept base tree is keyed on besides the manifest's digest:\n\
         /// the source that makes it, and the package version.\n\
         pub(crate) const BASE_TREE: u64 = {};\n\
         /// What every kept step is addressed by besides its key: the source\n\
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
         pub(crate) const RESCUE: u64 = {};\n\
         /// What a kept runtime is named by besides its archive's hash: the\n\
         /// source that verifies it and takes its program out.\n\
         pub(crate) const RUNTIMES: u64 = {};\n",
        literal(epoch_of(MAKES_THE_TREE)),
        literal(epoch_of(MAKES_A_STEP)),
        literal(epoch_of(MAKES_A_BLOCK)),
        literal(epoch_of(READS_AN_INDEX)),
        literal(epoch_of(TAKES_THE_RESCUE_SHELL)),
        literal(epoch_of(TAKES_A_RUNTIME)),
    );
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epoch.rs"), generated).expect("a writable output directory");
}

/// The hash of every file under these sources, and of the package version.
fn epoch_of(sources: &[&str]) -> u64 {
    sources
        .iter()
        .flat_map(|source| rust_files(Path::new(source)))
        .fold(
            hash(env!("CARGO_PKG_VERSION").as_bytes(), START),
            |carried, file| hash(&read(&file), carried),
        )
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

/// A file, or every `.rs` file under a directory, in a fixed order — a hash
/// that depended on the order a directory was read in would differ between
/// machines.
fn rust_files(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        let entries =
            std::fs::read_dir(&directory).unwrap_or_else(|error| unreadable(&directory, &error));
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                left.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Where the hash starts. FNV-1a's offset basis.
const START: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a, as the modules' epochs use it: a number that changes when the bytes
/// do, going into a SHA-256 key, which is where the strength is.
fn hash(bytes: &[u8], mut carried: u64) -> u64 {
    for byte in bytes {
        carried ^= u64::from(*byte);
        carried = carried.wrapping_mul(0x0000_0100_0000_01b3);
    }
    carried
}

/// A file's bytes.
///
/// One that cannot be read stops the build (§13): read as nothing, it would
/// keep its epoch while its contents changed, and what it makes would be
/// served from before the change.
fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| unreadable(path, &error))
}

/// Stop the build over a source this script cannot read.
fn unreadable(path: &Path, error: &std::io::Error) -> ! {
    panic!(
        "{}: {error}. The engine's cache epochs are computed from its source, and one that \
         cannot be read is one whose changes would not reach the cache (§13)",
        path.display()
    )
}
