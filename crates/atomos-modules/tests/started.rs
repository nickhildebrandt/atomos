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

use std::path::{Path, PathBuf};

use atomos_arguments::Program as Line;
use atomos_testkit::command_line::{started, unit_command};

/// The tree of every program of atomos's a module starts by a command
/// line, each its own -- `atomos-init`'s among them, whose start line,
/// `consoles-onto-the-screen`, is the program's of the started system: the
/// kernel's words it reads as PID 1 no unit writes, and no tree reads.
const LINES: [&Line; 30] = [
    &atomos_archive_manager_model::command_line::COMMAND_LINE,
    &atomos_calculator_model::command_line::COMMAND_LINE,
    &atomos_camera_model::command_line::COMMAND_LINE,
    &atomos_clocks_alarms::command_line::COMMAND_LINE,
    &atomos_clocks_model::command_line::COMMAND_LINE,
    &atomos_connection_table::command_line::COMMAND_LINE,
    &atomos_console_host::command_line::COMMAND_LINE,
    &atomos_console_model::command_line::COMMAND_LINE,
    &atomos_dyndns::command_line::COMMAND_LINE,
    &atomos_feeds::command_line::COMMAND_LINE,
    &atomos_files_model::command_line::COMMAND_LINE,
    &atomos_greeter::command_line::COMMAND_LINE,
    &atomos_ingress::command_line::COMMAND_LINE,
    &atomos_init::command_line::COMMAND_LINE,
    &atomos_keyring::command_line::COMMAND_LINE,
    &atomos_node::command_line::COMMAND_LINE,
    &atomos_power::command_line::COMMAND_LINE,
    &atomos_realtime::command_line::COMMAND_LINE,
    &atomos_reflect::command_line::COMMAND_LINE,
    &atomos_search::command_line::COMMAND_LINE,
    &atomos_search_feed::command_line::COMMAND_LINE,
    &atomos_secret_service::command_line::COMMAND_LINE,
    &atomos_session_manager::command_line::COMMAND_LINE,
    &atomos_shell::command_line::COMMAND_LINE,
    &atomos_sound_recorder_model::command_line::COMMAND_LINE,
    &atomos_system_monitor_model::command_line::COMMAND_LINE,
    &atomos_system_settings_model::command_line::COMMAND_LINE,
    &atomos_text_editor_model::command_line::COMMAND_LINE,
    &atomos_time::command_line::COMMAND_LINE,
    &atomos_wake::command_line::COMMAND_LINE,
];

/// The programs of atomos's that read their words by hand still, no tree
/// of theirs declared yet: their start lines are not read here. A debt
/// that only shrinks -- each program leaves it as its tree comes.
const BY_HAND: [&str; 6] = [
    "atomos-clipboard-history",
    "atomos-compositor",
    "atomos-node-health",
    "atomos-pools",
    "atomos-setup",
    "atomos-update",
];

/// Every golden copy's file under `directory`, by path, in order.
fn copies(directory: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)))
        .map(|entry| {
            entry.map_or_else(
                |error| panic!("{}", atomos_error::said(&error)),
                |entry| entry.path(),
            )
        })
        .collect();
    entries.sort();
    entries
        .into_iter()
        .flat_map(|path| {
            if path.is_dir() {
                copies(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

/// Each file of a golden copy's text, its path and its text: the lines
/// under each `== <path>  <kind>` header up to the next.
fn copied_files(text: &str) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(header) = line.strip_prefix("== ") {
            let path = header.split_once("  ").map_or(header, |(path, _)| path);
            files.push((path.to_owned(), String::new()));
        } else if let Some((_, file)) = files.last_mut() {
            file.push_str(line);
            file.push('\n');
        }
    }
    files
}

/// Whether the file at `path` holds command lines in systemd's form: a
/// unit's or a drop-in's, every `Exec*=`, and a D-Bus service file's
/// `Exec=`, which the bus starts as written.
fn commanding(path: &str) -> Option<bool> {
    if path.contains("/dbus-1/") && path.ends_with(".service") {
        Some(false)
    } else if path.contains("/systemd/")
        && [".service", ".socket", ".conf"]
            .iter()
            .any(|kind| path.ends_with(kind))
    {
        Some(true)
    } else {
        None
    }
}

/// Each start line of `text`, read as systemd's parser reads it -- its
/// continuations joined, its comments dropped (`atomos_unit_file::statements`):
/// the line, said `Key=value`, and its value -- every `Exec*=` of a unit's
/// (`unit`), the `Exec=` of a D-Bus service file's.
fn start_lines(text: &str, unit: bool) -> Vec<(String, String)> {
    atomos_unit_file::statements(text)
        .into_iter()
        .filter_map(|statement| {
            let atomos_unit_file::Statement::Assigned(assignment) = statement else {
                return None;
            };
            let key = assignment.key.as_str();
            let starts = if unit {
                key.strip_prefix("Exec")
                    .is_some_and(|kind| kind.bytes().all(|byte| byte.is_ascii_alphabetic()))
            } else {
                key == "Exec"
            };
            starts.then(|| {
                (
                    format!("{}={}", assignment.key, assignment.value),
                    assignment.value,
                )
            })
        })
        .collect()
}

/// The commands of a start line's `value`, each its words, the program
/// first; or why it is not read as the words its program receives.
fn commands(value: &str) -> Result<Vec<Vec<String>>, String> {
    unit_command(value)
        .map(|commands| commands.into_iter().map(|(_, words)| words).collect())
        .map_err(|error| atomos_error::said(&error))
}

/// Verifies: REQ-ARG-17. Technique: partition -- every start line of every
/// case's golden copy whose program is atomos's -- a unit's, a D-Bus
/// service file's --, each by the tree of its program;
/// and the closure: every tree listed reads one at least, so that none is
/// listed for a program no module starts. Oracle: specification
/// (systemd.service(5)'s command line, which the one reader of the form
/// holds, and the program's own tree, which it reads its words by).
#[test]
fn every_start_line_of_a_program_of_atomos_is_read_by_its_tree() {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let program_at = |path: &str| {
        atomos_programs::PROGRAMS
            .iter()
            .find(|program| program.path == path)
    };
    let mut refused = Vec::new();
    let mut read = vec![0usize; LINES.len()];
    for copy in copies(&golden) {
        let text = std::fs::read_to_string(&copy)
            .unwrap_or_else(|error| panic!("{}: {}", copy.display(), atomos_error::said(&error)));
        for (path, file) in copied_files(&text) {
            let Some(unit) = commanding(&path) else {
                continue;
            };
            for (line, value) in start_lines(&file, unit) {
                let place = format!("{}: {path}: {line}", copy.display());
                let commands = match commands(&value) {
                    Ok(commands) => commands,
                    Err(why) => {
                        // A line of another program's -- with systemd's
                        // specifiers, as pipewire's has -- is not read
                        // here: its program is its first word, after its
                        // prefixes, as written.
                        let first = value
                            .trim_start_matches(['-', '+', '@', ':', '!', '|'])
                            .split([' ', '\t'])
                            .next()
                            .unwrap_or_default();
                        if program_at(first).is_some() {
                            refused.push(format!("{place}: {why}"));
                        }
                        continue;
                    }
                };
                for words in commands {
                    let Some(program) = words.first().and_then(|first| program_at(first)) else {
                        continue;
                    };
                    if BY_HAND.contains(&program.name) {
                        continue;
                    }
                    let Some(at) = LINES.iter().position(|line| line.root.name == program.name)
                    else {
                        refused.push(format!(
                            "{place}: {} is started, and no tree of its is listed",
                            program.name
                        ));
                        continue;
                    };
                    read[at] += 1;
                    if let Err(why) = started(LINES[at], &words[1..]) {
                        refused.push(format!("{place}: {why}"));
                    }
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
