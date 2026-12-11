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

/// Every configuration under `directory`, its subdirectories included: a
/// project's directory, or a `*.atomos.yaml` outside one.
fn configurations(directory: &Path, found: &mut Vec<PathBuf>) {
    if directory.join(atomos_config::project::FILE).is_file() {
        found.push(directory.join(atomos_config::project::FILE));
        return;
    }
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

/// Every machine of the project whose file is `path`, assembled and held to
/// the settings that weaken a machine, as `atomos validate` reads them.
fn project(path: &Path, shown: &str) -> Result<(), atomos_config::error::Error> {
    use atomos_config::project;
    let read = project::read(shown, &std::fs::read_to_string(path).expect("readable"))?;
    let directory = path.parent().expect("a directory");
    let mut machines = Vec::new();
    for entry in &read.machines {
        let file = directory.join(entry.file());
        let source = std::fs::read_to_string(&file).expect("the machine's file");
        let display = file.display().to_string();
        let machine = project::machine(&display, &source, entry)?;
        machines.push((entry, display, machine));
    }
    for (_, display, config) in project::assemble_every(&read, shown, machines)? {
        atomos_config::warnings::weakening(&display, &config)?;
    }
    Ok(())
}

#[test]
fn every_configuration_the_repository_keeps_passes_the_check() {
    // Each by its path, which ci/affected.py reads (M0.27).
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    configurations(&here.join("../../examples"), &mut found);
    for crate_directory in std::fs::read_dir(here.join("../../crates"))
        .expect("the crates are there")
        .flatten()
    {
        // What two crates' tests read is the data of the crate that owns
        // it (§5d rule 7): atomos-cli's machines, and the prober's image.
        configurations(&crate_directory.path().join("data"), &mut found);
    }
    found.sort();
    assert!(
        found
            .iter()
            .filter(|path| path.ends_with(atomos_config::project::FILE))
            .count()
            >= 3
            && found.len() >= 10,
        "the examples and fixtures are found: {found:?}"
    );

    let refused: Vec<String> = found
        .iter()
        .filter_map(|path| {
            let source = std::fs::read_to_string(path).expect("readable");
            // From the repository's root, as a reader names it.
            let shown = path
                .strip_prefix(here)
                .unwrap_or(path)
                .display()
                .to_string()
                .trim_start_matches("../")
                .to_owned();
            if path.ends_with(atomos_config::project::FILE) {
                return project(path, &shown).err().map(|error| error.to_string());
            }
            atomos_config::read(&shown, &source)
                .and_then(|config| atomos_config::warnings::weakening(&shown, &config))
                .err()
                .map(|error| error.to_string())
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n\n"));
}
