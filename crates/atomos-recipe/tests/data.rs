// SPDX-License-Identifier: Apache-2.0

//! The format's crate holds no recipe of the line: the line's recipes, keys,
//! tags, toolchain and kernel configurations are `atomos-base-line`'s, which
//! the code that carries a plan out never links (roadmap M24.4, as amended
//! on 2026-12-25), and the probe the toolchain's check compiles, with its
//! breakers, is all of this crate's data.

use std::path::Path;

/// The names `directory` holds, sorted.
fn listed(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| {
            panic!(
                "{} could not be listed: {}",
                directory.display(),
                atomos_error::said(&error)
            )
        })
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// Requirement: a recipe changed moves no other recipe's key, so no file of
/// the line lies in the format's crate (roadmap M24.4; the coordinator's
/// ruling on buildpath, 2026-12-27). Technique: inventory. Oracle: the
/// crate's `data/` as the file system lists it -- the probe's directory
/// alone, holding its two sources and their breakers'.
#[test]
fn the_format_s_data_is_the_probe_alone() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
    assert_eq!(
        listed(&data),
        ["probe"],
        "data/ of atomos-recipe: the line's files are atomos-base-line's"
    );
    assert_eq!(
        listed(&data.join("probe")),
        ["breaker.c", "probe.c", "probe.cpp"]
    );
}
