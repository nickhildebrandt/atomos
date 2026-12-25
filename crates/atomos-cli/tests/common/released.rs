// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`, as the one table of them
//! derives them; which of them each command the tests run is handed, by
//! `--program`; the trees a release lays beside them, which every such
//! command is handed by an option of each; and the tests' `atomos`, alone
//! in a directory of its own.

use std::path::Path;

/// Every program a release puts beside `atomos` -- the Debian package's
/// `/usr/lib/atomos/` -- by its name, as the one table of programs derives
/// them ([`atomos_programs::beside`], decision 0264). The tests hand every
/// one to every command they run that takes it ([`COMMANDS`]), so that none
/// looks beside the tests' own `atomos` -- which finds nothing there
/// ([`alone`]): the tests' `atomos` is a debug build in `target/debug`, where
/// the effect stage builds nothing, and whose neighbours, where an earlier
/// build left some, are not the programs a release ships (2026-12-17).
/// `tests/released.rs` holds them to the package's assets and to the command
/// line's grammar.
pub(crate) fn programs() -> Vec<&'static str> {
    atomos_programs::beside()
        .into_iter()
        .map(|program| program.name)
        .collect()
}

/// Every tree a release lays beside `atomos` that a command reads by an
/// option, by its name: the directory under `target/release` a release lays
/// it in, the name `atomos` looks for it by beside itself, and the option,
/// `--<name>`, that says where it is otherwise -- the atomos Manual's HTML
/// and the atomos Desktop. The tests hand both to every command of
/// [`COMMANDS`], as they hand the programs: the command reads what the
/// machine needs of them, and the tests' `atomos`, alone in its directory
/// ([`alone`]), finds neither beside itself. `tests/released.rs` holds them
/// to ci/release-flags.sh's `release_lists` and to the command line's
/// grammar.
pub(crate) const TREES: [&str; 2] = ["manual", "desktop"];

/// What a working copy runs to have beside its release programs, in
/// `target/release`, every list a release lays there -- the atomos Manual,
/// the atomos Desktop and the crates each program is built from -- as the
/// effect stage lays them (ci/release-flags.sh's `release_lay`): what a
/// test that reads one says where it is not there.
pub(crate) const LAY: &str = "cargo build --release --workspace --bins && \
                              . ci/release-flags.sh && release_lay \"$PWD\" target";

/// A command the tests run that takes the programs of [`programs`] by
/// `--program`, and the one of them it is not handed with the rest.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Taking {
    /// The command, as `atomos <command>`.
    pub(crate) command: &'static str,
    /// The program it is not handed, by its name, and why, where there is
    /// one.
    pub(crate) apart: Option<(&'static str, Apart)>,
}

/// Why a command is not handed a program with the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Apart {
    /// The command's `--program` refuses it: what it does needs no such
    /// program.
    NotTaken,
    /// The command takes it, for one case alone, and the test that asks for
    /// that case hands it itself.
    HandedByItsTest,
}

/// Each command the tests run that takes the programs, the one table of
/// them: [`every_program`] hands each what this says, and `tests/released.rs`
/// holds it to the command line's grammar.
pub(crate) const COMMANDS: [Taking; 4] = [
    // The daemon a build lays over its image for a test of its own, which a
    // build takes with `--test` alone.
    Taking {
        command: "build",
        apart: Some((atomos_programs::TESTD.name, Apart::HandedByItsTest)),
    },
    Taking {
        command: "test",
        apart: None,
    },
    // A machine installed, or pushed a version, is one that ships: no test's
    // daemon is laid over it.
    Taking {
        command: "install",
        apart: Some((atomos_programs::TESTD.name, Apart::NotTaken)),
    },
    Taking {
        command: "publish",
        apart: Some((atomos_programs::TESTD.name, Apart::NotTaken)),
    },
];

/// The programs of [`programs`] `atomos <command>` is handed, each by its
/// name: every one but what [`COMMANDS`] keeps apart.
///
/// # Panics
///
/// A command [`COMMANDS`] does not name: nothing is filtered by guesswork.
pub(crate) fn every_program(command: &str) -> Vec<&'static str> {
    let taking = COMMANDS
        .iter()
        .find(|taking| taking.command == command)
        .unwrap_or_else(|| panic!("atomos {command} is no command of COMMANDS"));
    programs()
        .into_iter()
        .filter(|program| taking.apart.is_none_or(|(apart, _)| apart != *program))
        .collect()
}

/// `--program <name>=<path>` for each program of [`every_program`]
/// `atomos <command>` is handed, each at `stand_in` -- a program of the
/// test's own, for a command that stops before it runs one -- but those
/// `own` names at their own paths: a command its test hands the programs so
/// finds each one it reads where it was handed, none beside the tests'
/// `atomos` ([`alone`]), whichever programs the table adds.
///
/// # Panics
///
/// An `own` name the command is not handed: it would be handed the stand-in
/// unsaid, and the test stop for another reason than it asks.
pub(crate) fn stood_in(command: &str, stand_in: &str, own: &[(&str, &str)]) -> Vec<String> {
    let handed = every_program(command);
    for (name, _) in own {
        assert!(
            handed.contains(name),
            "atomos {command} is handed no program {name}: {handed:?}"
        );
    }
    handed
        .into_iter()
        .flat_map(|program| {
            let at = own
                .iter()
                .find(|(name, _)| *name == program)
                .map_or(stand_in, |(_, at)| *at);
            ["--program".to_owned(), format!("{program}={at}")]
        })
        .collect()
}

/// The tests' `atomos`, copied alone into a directory of its own: where it
/// looks beside itself for a program it was not handed, it finds none, and
/// says so -- on every machine, however many programs an earlier build left
/// in `target/debug` beside the tests' own (M0.58's first defect, green on
/// the laptop and red on the first fresh host). The copy is the testkit's
/// ([`atomos_testkit::executable::alone`]): named by its content, made once
/// by whichever test process asks first, never written over, and held for
/// as long as this process runs -- every test runs as a process of its own
/// in the effect stage, and each starts programs from it by its path.
pub(crate) fn alone() -> &'static Path {
    static ALONE: std::sync::OnceLock<atomos_testkit::executable::Alone> =
        std::sync::OnceLock::new();
    ALONE
        .get_or_init(|| {
            atomos_testkit::executable::alone(
                Path::new(env!("CARGO_BIN_EXE_atomos")),
                &Path::new(env!("CARGO_TARGET_TMPDIR")).join("atomos-alone"),
            )
        })
        .program()
}
