// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: the files of the tree's Unicode Character
//! Database they read.

/// A file of the tree's Unicode Character Database, which the crate
/// `atomos-terminal-text` carries.
pub(crate) fn database(file: &str) -> String {
    let path = format!(
        "{}/../atomos-terminal-text/data/character-database/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).expect(&path)
}
