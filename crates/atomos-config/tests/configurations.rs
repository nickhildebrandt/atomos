// SPDX-License-Identifier: Apache-2.0

//! Every configuration file the repository keeps goes through the check step.
//!
//! The examples, the acceptance tests' fixtures and the prober's own image
//! are read by tests that boot machines, which only the slower tiers run; a
//! fixture that a change to the schema left behind would be found there, an
//! hour later, as a machine that never built. Here it is found in a second,
//! by its file and line. What is checked is syntax, coherence and the
//! settings that weaken a machine acknowledged, as `atomos validate` checks
//! them short of the files on the disk.

use std::path::{Path, PathBuf};

/// Every `*.atomos.yaml` under `directory`, its subdirectories included.
fn configurations(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            configurations(&path, found);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".atomos.yaml"))
        {
            found.push(path);
        }
    }
}

#[test]
fn every_configuration_the_repository_keeps_passes_the_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    configurations(&root.join("examples"), &mut found);
    for crate_directory in std::fs::read_dir(root.join("crates"))
        .expect("the crates are there")
        .flatten()
    {
        configurations(&crate_directory.path().join("tests"), &mut found);
        configurations(&crate_directory.path().join("src"), &mut found);
    }
    found.sort();
    assert!(
        found.len() >= 10,
        "the examples and fixtures are found: {found:?}"
    );

    let refused: Vec<String> = found
        .iter()
        .filter_map(|path| {
            let source = std::fs::read_to_string(path).expect("readable");
            let shown = path
                .strip_prefix(&root)
                .unwrap_or(path)
                .display()
                .to_string();
            atomos_config::parse(&shown, &source)
                .and_then(|config| atomos_config::warnings::weakening(&shown, &config))
                .err()
                .map(|error| error.to_string())
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n\n"));
}
