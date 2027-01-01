// SPDX-License-Identifier: Apache-2.0

//! Every start line of atomos's own programs in what the modules write,
//! read by the program's command line's tree (the owner, 2026-12-23,
//! D-20261223-0659-4; REQ-ARG-16, REQ-ARG-17): each `Exec*=` line of every
//! case's golden copy -- a unit's command lines and a D-Bus service file's
//! `Exec=` -- whose program is one of the programs table's
//! (`atomos_programs::PROGRAMS`), read as systemd reads a command line, by
//! the one reader of that form (`atomos-unit-file`, the coordinator's
//! ruling of 2026-12-27), and then by that program's tree as a command to
//! run. A desktop entry's `Exec` is another format, freedesktop's with its
//! field codes, whose start lines each app's tests hold to its tree
//! (`atomos_desktop_testkit::command_line::unread`). A start line the tree refuses, or
//! reads as a question for the help or the version, is a program that does
//! not start. The golden copies are what the modules write, held to it by
//! `tests/golden.rs`; this reads them, so that the start lines are the ones
//! shipped.
//!
//! A tree in a library that is no program's -- an app's model, a module's
//! own crate -- is linked here and reads its program's lines here
//! ([`LINES`]). A program's own library is linked by its own targets alone
//! (C-DEPS-3): its own tests read its start lines in the same golden copies
//! (`atomos_testkit::command_line::unread_shipped`), and this holds the
//! list of those programs both ways ([`OWN`]).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_arguments::Program as Line;
use atomos_testkit::command_line::{shipped, started};

/// The tree, in a library that is no program's, of every program of
/// atomos's a module starts by a command line, each its own -- `atomos-init`'s among them, whose start line,
/// `consoles-onto-the-screen`, is the program's of the started system: the
/// kernel's words it reads as PID 1 no unit writes, and no tree reads.
const LINES: [&Line; 19] = [
    &atomos_archive_manager_model::command_line::COMMAND_LINE,
    &atomos_calculator_model::command_line::COMMAND_LINE,
    &atomos_clocks_model::command_line::COMMAND_LINE,
    &atomos_connection_table::command_line::COMMAND_LINE,
    &atomos_console_model::command_line::COMMAND_LINE,
    &atomos_dyndns::command_line::COMMAND_LINE,
    &atomos_feeds::command_line::COMMAND_LINE,
    &atomos_files_model::command_line::COMMAND_LINE,
    &atomos_init::command_line::COMMAND_LINE,
    &atomos_keyring::command_line::COMMAND_LINE,
    &atomos_node::command_line::COMMAND_LINE,
    &atomos_power::command_line::COMMAND_LINE,
    &atomos_realtime::command_line::COMMAND_LINE,
    &atomos_reflect::command_line::COMMAND_LINE,
    &atomos_sound_recorder_model::command_line::COMMAND_LINE,
    &atomos_system_monitor_model::command_line::COMMAND_LINE,
    &atomos_system_settings_model::command_line::COMMAND_LINE,
    &atomos_text_editor_model::command_line::COMMAND_LINE,
    &atomos_time::command_line::COMMAND_LINE,
];

/// The programs whose own tests read every start line the modules write
/// of them, by their trees in their own libraries
/// (`atomos_testkit::command_line::unread_shipped`), which nothing but
/// their own targets links (C-DEPS-3). Held both ways: each has a tree and
/// such a test, and every crate with such a test is listed. The device
/// signer is not among them: no case's golden copy holds its unit, whose
/// one start line, no word, the signer module's own test holds
/// (`src/signer.rs`), and the signer's tree runs with no word (its own
/// test). Nor is the forecast service, which no image carries yet (roadmap
/// M22.61): its one start line, no word, the desktop module's test holds
/// (`tests/desktop.rs`), and its tree runs with no word (its own test).
const OWN: [&str; 11] = [
    "atomos-clocks-alarms",
    "atomos-console-host",
    "atomos-greeter",
    "atomos-ingress",
    "atomos-resident",
    "atomos-search",
    "atomos-search-feed",
    "atomos-secret-service",
    "atomos-session-manager",
    "atomos-shell",
    "atomos-wake",
];

/// The programs of atomos's that read their words by hand still, no tree
/// of theirs declared yet: their start lines are not read here. A debt
/// that only shrinks -- each program leaves it as its tree comes.
const BY_HAND: [&str; 9] = [
    // Reads its words by hand in its `act.rs`; 02-backupport, which ports
    // the backup's programs into it, gives it its tree and takes this row.
    "atomos-backup",
    "atomos-clipboard-history",
    "atomos-compositor",
    // Reads its words by hand in its `main.rs` (T3, laid before the one
    // grammar reached it): its tree comes with its port to
    // `atomos-arguments`, which takes this row.
    "atomos-lease-names",
    "atomos-node-health",
    "atomos-pools",
    "atomos-setup",
    // The resolver's reload (c6f9b672038): its run refuses every word by
    // hand in its `lib.rs` (`run`), started with none by the resolver's
    // ExecReload=; its tree comes with its port to `atomos-arguments`.
    "atomos-unbound-reload",
    "atomos-update",
];

/// Verifies: REQ-ARG-17. Technique: partition -- every start line of every
/// case's golden copy whose program is atomos's -- a unit's, a D-Bus
/// service file's --, each by the tree of its program;
/// and the closure: every tree listed reads one at least, so that none is
/// listed for a program no module starts. Oracle: specification
/// (systemd.service(5)'s command line, which the one reader of the form
/// holds, and the program's own tree, which it reads its words by).
#[test]
fn every_start_line_of_a_program_of_atomos_is_read_by_its_tree() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let name_of = |path: &str| {
        atomos_programs::PROGRAMS
            .iter()
            .find(|program| program.path == path)
            .map(|program| program.name)
    };
    let mut refused = Vec::new();
    let mut read = vec![0usize; LINES.len()];
    for each in shipped(manifest).unwrap_or_else(|why| panic!("{why}")) {
        let Some(name) = name_of(&each.program) else {
            continue;
        };
        if BY_HAND.contains(&name) || OWN.contains(&name) {
            continue;
        }
        let Some(at) = LINES.iter().position(|line| line.root.name == name) else {
            refused.push(format!(
                "{}: {name} is started, and no tree of its is listed",
                each.place
            ));
            continue;
        };
        read[at] += 1;
        match &each.words {
            Err(why) => refused.push(format!("{}: {why}", each.place)),
            Ok(words) => {
                if let Err(why) = started(LINES[at], words) {
                    refused.push(format!("{}: {why}", each.place));
                }
            }
        }
    }
    assert_eq!(refused, Vec::<String>::new());
    let unread: Vec<&str> = LINES
        .iter()
        .zip(&read)
        .filter(|(_, count)| **count == 0)
        .map(|(line, _)| line.root.name)
        .collect();
    assert_eq!(
        unread,
        Vec::<&str>::new(),
        "trees listed that start nothing"
    );
}

/// The folder of each crate of the workspace, by its name.
fn crates() -> Vec<(String, PathBuf)> {
    // The crates' folder named whole, so that a change beneath it tests
    // this (M0.27), as the other tests that read every crate name it.
    atomos_testkit::workspace::crate_directories(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    .into_iter()
    .filter_map(|folder| {
        let name = folder.file_name()?.to_str()?.to_owned();
        Some((name, folder))
    })
    .collect()
}

/// What a program's own test is seen asking by: the call, its name split
/// so that this file, which names it, does not ask it.
const ASKED: &str = concat!("command_line::unread_", "shipped(");

/// Whether a Rust source beneath `folder` asks
/// `atomos_testkit::command_line::unread_shipped`.
fn asks_its_own_start_lines(folder: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            asks_its_own_start_lines(&path)
        } else {
            path.extension().is_some_and(|extension| extension == "rs")
                && std::fs::read_to_string(&path).is_ok_and(|text| text.contains(ASKED))
        }
    })
}

/// Verifies: REQ-ARG-17. Technique: closure, both ways -- the programs
/// whose own tests read their start lines are those [`OWN`] lists, each
/// with its tree; a program [`BY_HAND`] lists has none yet. Oracle: the
/// workspace's sources (a tree is a library's `src/command_line.rs`; its
/// test asks `unread_shipped`).
#[test]
fn the_programs_that_read_their_own_start_lines_are_the_ones_listed() {
    let crates = crates();
    let asking: BTreeSet<&str> = crates
        .iter()
        .filter(|(name, _)| name != "atomos-testkit")
        .filter(|(_, folder)| {
            asks_its_own_start_lines(&folder.join("src"))
                || asks_its_own_start_lines(&folder.join("tests"))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(asking, OWN.into_iter().collect::<BTreeSet<_>>());
    let folder = |name: &str| {
        crates
            .iter()
            .find(|(each, _)| each == name)
            .map_or_else(|| panic!("no crate {name}"), |(_, folder)| folder.clone())
    };
    let treeless: Vec<&str> = OWN
        .into_iter()
        .filter(|name| !folder(name).join("src/command_line.rs").is_file())
        .collect();
    assert_eq!(treeless, Vec::<&str>::new(), "listed, and no tree");
    let treed: Vec<&str> = BY_HAND
        .into_iter()
        .filter(|name| folder(name).join("src/command_line.rs").is_file())
        .collect();
    assert_eq!(treed, Vec::<&str>::new(), "by hand, and a tree");
}
