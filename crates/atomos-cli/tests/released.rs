// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`, as the tests hand them to
//! every command: the tests' table of them is the Debian package's list, as
//! ci/release-flags.sh reads it; each option in it is the one the command
//! line's grammar names for that program; and the acceptance tests run an
//! `atomos` with nothing beside it. The acceptance tests' `atomos` is a debug
//! build; a program not handed to it was looked for beside it, in
//! `target/debug`, where the effect stage builds nothing (2026-12-17).

#[expect(
    dead_code,
    reason = "the table of the programs alone: this target runs no command"
)]
mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::released::{Apart, COMMANDS, PROGRAMS, every_program, options};

/// The script whose `release_programs` says what a release ships.
const FLAGS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/release-flags.sh");
/// The workspace's crates, whose manifests it reads: what each builds, and
/// the Debian package's assets in atomos-cli's.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// What ci/release-flags.sh's `release_programs` says of the checkout at
/// `root`: whether it succeeded, the package and the program of each line,
/// and what it said on its standard error.
fn release_programs(root: &Path) -> (bool, Vec<(String, String)>, String) {
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(". \"$1\" && release_programs \"$2\"")
        .arg("release-programs")
        .arg(FLAGS)
        .arg(root)
        .output()
        .expect("bash runs");
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| {
            let (package, program) = line.split_once(' ').expect("a package and a program");
            (package.to_owned(), program.to_owned())
        })
        .collect();
    (
        out.status.success(),
        lines,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_desktop_is_gathered_by_the_target_directory_alone() {
    // release_desktop takes where the release's programs are built, and
    // nothing else: the checkout is the one its atomos-manual-build was built
    // from.
    // A target directory without that build is refused, named.
    let target = tempfile::Builder::new()
        .prefix("atomos-released-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(". \"$1\" && release_desktop \"$2\"")
        .arg("release-desktop")
        .arg(FLAGS)
        .arg(target.path())
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert_eq!(
        said,
        format!(
            "release_desktop: {}/release/atomos-manual-build is not built: the effect stage \
             builds it with the programs\n",
            target.path().display()
        )
    );
}

#[test]
fn the_tests_hand_every_program_the_debian_package_puts_beside_atomos() {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let (read, shipped, said) = release_programs(checkout);
    assert!(read, "{said}");
    let packaged: BTreeSet<String> = shipped
        .into_iter()
        .map(|(_, program)| program)
        .filter(|program| program != "atomos")
        .collect();
    let handed: BTreeSet<String> = PROGRAMS
        .iter()
        .map(|(_, program)| (*program).to_owned())
        .collect();
    assert_eq!(handed, packaged);
    assert_eq!(handed.len(), PROGRAMS.len(), "each once");
}

/// A checkout of one package, `atomos-cli`, whose binary is `atomos-tool`,
/// and whose Debian package's assets are `assets`.
fn checkout(assets: &str) -> tempfile::TempDir {
    let root = tempfile::Builder::new()
        .prefix("atomos-released-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let crate_root = root.path().join("crates/atomos-cli");
    std::fs::create_dir_all(crate_root.join("src")).expect("the package's directory");
    std::fs::write(
        crate_root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"atomos-cli\"\n\n[[bin]]\nname = \"atomos-tool\"\n\n\
             [package.metadata.deb]\nassets = [\n{assets}]\n"
        ),
    )
    .expect("the manifest");
    root
}

#[test]
fn the_list_reads_every_way_cargo_deb_writes_an_asset_and_refuses_an_empty_or_unknown_one() {
    // A list of three, and a table with its source (cargo-deb 3.8): both
    // are the program.
    for asset in [
        "    [\"target/release/atomos-tool\", \"usr/lib/atomos/\", \"755\"],\n",
        "    { source = \"target/release/atomos-tool\", dest = \"usr/lib/atomos/\", mode = \
         \"755\" },\n",
    ] {
        let root = checkout(asset);
        let (read, shipped, said) = release_programs(root.path());
        assert!(read, "{asset}: {said}");
        assert_eq!(
            shipped,
            [("atomos-cli".to_owned(), "atomos-tool".to_owned())],
            "{asset}"
        );
    }
    // No program among the assets: every consumer would build, pack and
    // ask nothing, so the list refuses it itself.
    let root = checkout("    [\"README\", \"usr/share/doc/atomos/\", \"644\"],\n");
    let (read, shipped, said) = release_programs(root.path());
    assert!(!read && shipped.is_empty(), "{said}");
    assert!(
        said.contains("name no program the workspace builds"),
        "{said}"
    );
    // A program no package builds.
    let root = checkout("    [\"target/release/atomos-other\", \"usr/lib/atomos/\", \"755\"],\n");
    let (read, _, said) = release_programs(root.path());
    assert!(!read, "{said}");
    assert!(
        said.contains("ships target/release/atomos-other, which no package of the workspace"),
        "{said}"
    );
}

#[test]
fn each_command_s_programs_are_the_ones_its_grammar_takes_and_names() {
    use clap::CommandFactory as _;

    let grammar = atomos_cli::arguments::Cli::command();
    for taking in COMMANDS {
        let command = taking.command;
        let taken = options(command);
        let subcommand = grammar.find_subcommand(command).expect("the command");
        let handed: Vec<&str> = every_program(command)
            .into_iter()
            .map(|(option, _)| option)
            .collect();
        for (option, program) in PROGRAMS {
            let apart = taking
                .apart
                .and_then(|(apart, why)| (apart == option).then_some(why));
            assert_eq!(
                handed.contains(&option),
                apart.is_none(),
                "{command} --{option}"
            );
            if apart == Some(Apart::NotTaken) {
                assert!(
                    !taken.iter().any(|own| own == option),
                    "{command} takes --{option}, which COMMANDS says it does not"
                );
                continue;
            }
            let argument = subcommand
                .get_arguments()
                .find(|argument| argument.get_long() == Some(option))
                .unwrap_or_else(|| panic!("{command} takes no --{option}"));
            let help = argument
                .get_long_help()
                .or_else(|| argument.get_help())
                .map_or_else(String::new, ToString::to_string);
            assert!(
                help.contains(&format!("`{program}` beside this program")),
                "{command} --{option} names {program}: {help}"
            );
        }
    }
    // A command the table does not name is handed nothing by guesswork.
    let refused = std::panic::catch_unwind(|| every_program("validate"))
        .expect_err("validate is no command of the table");
    let said = refused
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    assert!(
        said.contains("atomos validate is no command of COMMANDS"),
        "{said}"
    );
}

#[test]
fn the_acceptance_tests_run_atomos_alone_and_never_the_one_beside_the_debug_programs() {
    // Every `atomos` the acceptance tests start is the copy in a directory
    // of its own (`common::released::alone`): a program a test does not hand
    // it is then missing on every machine, not only on a fresh one. Named
    // anywhere else, the tests' own `atomos` would find what an earlier build
    // left beside it. The one other place reads its bytes, to install it
    // where a release puts it, with every program beside it.
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut files: Vec<std::path::PathBuf> = ["acceptance", "qemu"]
        .iter()
        .flat_map(|directory| std::fs::read_dir(tests.join(directory)).expect("a directory"))
        .map(|entry| entry.expect("an entry").path())
        .chain([tests.join("qemu.rs")])
        .collect();
    files.sort();
    let named: Vec<String> = files
        .iter()
        .filter(|file| {
            std::fs::read_to_string(file)
                .expect("a test's source")
                .contains("CARGO_BIN_EXE_atomos\"")
        })
        .map(|file| {
            file.strip_prefix(&tests)
                .expect("under tests")
                .display()
                .to_string()
        })
        .collect();
    assert_eq!(named, ["acceptance/manual.rs"]);
}
