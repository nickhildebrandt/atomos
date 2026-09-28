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
    "../atomos-oci/src",
    "../atomos-modulekit/src",
];

fn main() {
    for source in MAKES_THE_TREE {
        println!("cargo:rerun-if-changed={source}");
    }
    let epoch = MAKES_THE_TREE
        .iter()
        .flat_map(|source| rust_files(Path::new(source)))
        .fold(
            hash(env!("CARGO_PKG_VERSION").as_bytes(), START),
            |carried, file| hash(&std::fs::read(&file).unwrap_or_default(), carried),
        );

    let generated = format!(
        "/// What the kept base tree is keyed on besides the manifest's digest:\n\
         /// the source that makes it, and the package version.\n\
         pub(crate) const BASE_TREE: u64 = 0x{:04x}_{:04x}_{:04x}_{:04x};\n",
        epoch >> 48,
        (epoch >> 32) & 0xffff,
        (epoch >> 16) & 0xffff,
        epoch & 0xffff,
    );
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epoch.rs"), generated).expect("a writable output directory");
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
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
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
