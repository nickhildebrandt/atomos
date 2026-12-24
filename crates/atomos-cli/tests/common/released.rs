// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`, by the option a command is
//! told where each is with; which of them each command the tests run is
//! handed; and the tests' `atomos`, alone in a directory of its own.

use std::path::Path;

/// Every program a release puts beside `atomos` -- the Debian package's
/// `/usr/lib/atomos/`, whose assets are the one list of them
/// (ci/release-flags.sh's `release_programs`, decision 0069) -- by the
/// option of the commands that take it. The tests hand every one to every
/// command they run that takes it ([`COMMANDS`]), so that none looks beside
/// the tests' own `atomos` -- which finds nothing there ([`alone`]): the
/// tests' `atomos` is a debug build in `target/debug`, where the effect stage
/// builds nothing, and whose neighbours, where an earlier build left some,
/// are not the programs a release ships (2026-12-17). `tests/released.rs`
/// holds the table to the package's assets and to the command line's grammar.
pub(crate) const PROGRAMS: [(&str, &str); 11] = [
    ("init", "atomos-init"),
    ("testd", "atomos-testd"),
    // Laid beside the daemon where a machine's TPM opens its vault, and
    // found beside it ([`SETUP_APART`]).
    ("test-setup", "atomos-test-setup"),
    ("keyring", "atomos-keyring"),
    ("dyndns", "atomos-dyndns"),
    ("node", "atomos-node"),
    ("pools", "atomos-pools"),
    ("update", "atomos-update"),
    ("threats", "atomos-feeds"),
    ("ingress", "atomos-ingress"),
    // In the release's package, in no image until a module asks the signer
    // (roadmap M4.69): no command takes it yet ([`SIGNER_APART`]).
    ("signer", "atomos-device-signer"),
];

/// Why no command is handed the device signer: no module asks it yet, so
/// no command lays it -- the journal's sealer, the first that asks, gives
/// `build` its option (03-sealer).
const SIGNER_APART: (&str, Apart) = ("signer", Apart::NotTaken);

/// Why a command that tests is not handed the stand-in for atomos Setup: it
/// finds it beside the daemon it is handed, as a release lays the two
/// (decision 0258 as amended 2026-12-23).
const SETUP_BESIDE: (&str, Apart) = ("test-setup", Apart::BesideTheDaemon);
/// Why a command that lays no daemon is not handed it either: it needs
/// neither.
const SETUP_APART: (&str, Apart) = ("test-setup", Apart::NotTaken);

/// A command the tests run that takes the programs of [`PROGRAMS`], and the
/// one of them, by its option, it is not handed with the rest.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Taking {
    /// The command, as `atomos <command>`.
    pub(crate) command: &'static str,
    /// The options of the programs it is not handed, and why.
    pub(crate) apart: &'static [(&'static str, Apart)],
}

/// Why a command is not handed a program with the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Apart {
    /// The command takes no such option: what it does needs no such program.
    NotTaken,
    /// The command takes it, for one case alone, and the test that asks for
    /// that case hands it itself.
    HandedByItsTest,
    /// The command takes no option for it: it is found beside the daemon
    /// the command is handed, as a release lays the two.
    BesideTheDaemon,
}

/// Each command the tests run that takes the programs, the one table of
/// them: [`every_program`] hands each what this says, and `tests/released.rs`
/// holds it to the command line's grammar.
pub(crate) const COMMANDS: [Taking; 4] = [
    // The daemon a build lays over its image for a test of its own, which a
    // build takes with `--test` alone.
    Taking {
        command: "build",
        apart: &[
            ("testd", Apart::HandedByItsTest),
            SETUP_BESIDE,
            SIGNER_APART,
        ],
    },
    Taking {
        command: "test",
        apart: &[SETUP_BESIDE, SIGNER_APART],
    },
    // A machine installed, or pushed a version, is one that ships: no test's
    // daemon is laid over it.
    Taking {
        command: "install",
        apart: &[("testd", Apart::NotTaken), SETUP_APART, SIGNER_APART],
    },
    Taking {
        command: "publish",
        apart: &[("testd", Apart::NotTaken), SETUP_APART, SIGNER_APART],
    },
];

/// The programs of [`PROGRAMS`] `atomos <command>` is handed, each by its
/// option: every one but what [`COMMANDS`] keeps apart.
///
/// # Panics
///
/// A command [`COMMANDS`] does not name: nothing is filtered by guesswork.
pub(crate) fn every_program(command: &str) -> Vec<(&'static str, &'static str)> {
    let taking = COMMANDS
        .iter()
        .find(|taking| taking.command == command)
        .unwrap_or_else(|| panic!("atomos {command} is no command of COMMANDS"));
    PROGRAMS
        .into_iter()
        .filter(|(option, _)| taking.apart.iter().all(|(apart, _)| apart != option))
        .collect()
}

/// The long options `atomos <command>` takes, as its grammar says them.
pub(crate) fn options(command: &str) -> Vec<String> {
    use clap::CommandFactory as _;

    atomos_cli::arguments::Cli::command()
        .find_subcommand(command)
        .unwrap_or_else(|| panic!("atomos has no command {command}"))
        .get_arguments()
        .filter_map(clap::Arg::get_long)
        .map(str::to_owned)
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
