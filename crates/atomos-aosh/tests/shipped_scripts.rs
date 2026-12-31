// SPDX-License-Identifier: GPL-2.0-only

//! The scripts the Shell ships -- the language's functions, completions and
//! prompts and its configuration, `share/` laid as `/usr/share/aosh` and
//! `etc/` as `/etc/aosh` -- held by the Shell's own parser, in this
//! process: each one reads without an error and complete, as the Shell
//! checks a script before it runs one and as fish's own check of every
//! file (`check-all-fish-files.fish`, `--no-execute`) holds them. A script
//! that does not parse fails where it is loaded, at a prompt or a Tab, on
//! every image.

use std::path::{Path, PathBuf};

use atomos_aosh::parse_constants::ParseErrorList;
use atomos_aosh::parse_util::detect_parse_errors;
use atomos_aosh_widestring::bytes2wcstring;

/// The crate's directories whose scripts an image carries.
const SHIPPED: [&str; 2] = ["share", "etc"];

/// The ending of a script's file name.
const SCRIPT: &str = "fish";

/// Every script below `directory`, depth first.
fn scripts_below(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("a shipped directory is read") {
        let path = entry.expect("its entry is read").path();
        if path.is_dir() {
            scripts_below(&path, found);
        } else if path.extension().is_some_and(|ending| ending == SCRIPT) {
            found.push(path);
        }
    }
}

/// Every script the Shell ships, in the order of its path.
fn shipped_scripts() -> Vec<PathBuf> {
    let crate_directory = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for directory in SHIPPED {
        scripts_below(&crate_directory.join(directory), &mut found);
    }
    found.sort();
    found
}

/// What the Shell's parser finds wrong with the script at `path`, its
/// bytes decoded as the Shell decodes a file it reads: each error with its
/// line and a caret under it, or that the script ends inside a quote or a
/// substitution; none for a script that parses.
fn parse_faults(path: &Path) -> Option<String> {
    let text = bytes2wcstring(&std::fs::read(path).expect("a shipped script is read"));
    let mut errors = ParseErrorList::new();
    // Incomplete text is answered, not refused by an assertion: a script
    // that ends inside a quote or a substitution is a fault of its own.
    let issue = detect_parse_errors(&text, Some(&mut errors), /*allow_incomplete=*/ true).err()?;
    let mut said = if issue.incomplete {
        String::from("the script ends inside a quote or a substitution\n")
    } else {
        String::new()
    };
    for error in &errors {
        said.push_str(&error.describe(&text, false).to_string());
        said.push('\n');
    }
    Some(said)
}

/// Verifies: REQ-SHELL-480.
/// Technique: scenario, over every script the crate ships. Oracle: the
/// Shell's own parser (`parse_util::detect_parse_errors`), which checks a
/// script before the Shell runs it and whose errors `aosh --no-execute`
/// reports (fish's `doc_src/cmds/fish.rst`; fish's check
/// `check-all-fish-files.fish`) -- no error and no incomplete text.
#[test]
fn every_script_the_shell_ships_parses() {
    let scripts = shipped_scripts();
    assert!(
        scripts.len() > SHIPPED.len(),
        "the scripts are found: {scripts:?}"
    );
    let refused: Vec<String> = scripts
        .iter()
        .filter_map(|script| {
            parse_faults(script).map(|faults| format!("{}:\n{faults}", script.display()))
        })
        .collect();
    assert!(
        refused.is_empty(),
        "{} of {} scripts do not parse:\n{}",
        refused.len(),
        scripts.len(),
        refused.join("\n")
    );
}
