// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`, as the tests hand them to
//! every command: the tests' table of them is the Debian package's list,
//! as the one table of programs derives it; each option in it is the one the command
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

use common::released::{Apart, COMMANDS, every_program, programs};

/// The script that lays the lists a release lays beside its programs.
const FLAGS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/release-flags.sh");
/// The lock, which pins the SHA-256 of every crate a program is built from.
const LOCK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
/// The workspace's crates, whose manifests it reads: what each builds, and
/// the Debian package's assets in atomos-cli's.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// The set a release builds, as `cargo xtask release programs --list`
/// writes it, a program a line -- its package, its name, its profile and
/// its part: the command line, every program beside it, the tool a release
/// is made with and the Desktop's programs, from the one table of programs.
fn release_set() -> String {
    let line = |program: &atomos_programs::Program, part: &str| {
        format!(
            "{} {} {} {part} {}\n",
            program.package,
            program.name,
            program.profile,
            program.role.directory().trim_start_matches('/')
        )
    };
    let mut set = String::from("atomos-cli atomos release command-line usr/lib/atomos\n");
    for program in atomos_programs::beside() {
        set.push_str(&line(program, "beside"));
    }
    set.push_str("atomos-manual-build atomos-manual-build release tool -\n");
    for program in atomos_programs::desktop() {
        set.push_str(&line(program, "desktop"));
    }
    set
}

/// What `release_crates` of ci/release-flags.sh says, run on the checkout
/// at `root` into the target directory `target` for the set `set`: whether
/// it succeeded, and what it said on its standard error.
fn release_crates(root: &Path, target: &Path, set: &str) -> (bool, String) {
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_crates \"$2\" \"$3\" \"$4\"")
        .arg("release-crates")
        .arg(FLAGS)
        .arg(root)
        .arg(target)
        .arg(set)
        .output()
        .expect("bash runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The packages of the workspace cargo builds a procedural macro of.
fn macros(checkout: &Path) -> BTreeSet<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = atomos_testkit::run::command(cargo)
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .current_dir(checkout)
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter(|package| {
            package["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .any(|target| target["kind"] == serde_json::json!(["proc-macro"]))
        })
        .map(|package| package["name"].as_str().expect("a name").to_owned())
        .collect()
}

#[test]
#[ignore = "an oracle: needs cargo, bash and python3, and the mechanism stage runs it"]
fn release_crates_writes_beside_every_program_what_cargo_built_it_from() {
    // Requirement: the release writes, beside every program it ships and
    // every one of the desktop's, the crates it is built from -- each crate
    // of a registry at the version and with the SHA-256 the lock pins, a
    // procedural macro and what only it brings in as no part of what runs
    // -- which the bill of every image names beneath the program (roadmap
    // M4.102). Technique: the release's own programs, written into a
    // directory of the test's. Oracle: the lock, cargo's metadata of which
    // crates are macros, and atomos_engine's reader of the list.
    let workspace = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let target = scratch_target();
    let set = release_set();
    let (written, said) = release_crates(workspace, target.path(), &set);
    assert!(written, "{said}");

    // Every program of the set but the tool, which no release ships.
    let programs: BTreeSet<String> = set
        .lines()
        .filter(|line| line.split(' ').nth(3) != Some("tool"))
        .map(|line| line.split(' ').nth(1).expect("a program").to_owned())
        .collect();
    let lists = target.path().join("release/crates");
    let listed: BTreeSet<String> = std::fs::read_dir(&lists)
        .expect("the lists")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        listed, programs,
        "a list for each program, and for nothing else"
    );

    let lock = std::fs::read_to_string(LOCK).expect("the lock");
    let lock = atomos_cargo::lock::read(&lock).expect("a lock cargo wrote");
    let macros = macros(workspace);
    for program in &programs {
        let text = std::fs::read_to_string(lists.join(program)).expect("its list");
        let crates = atomos_engine::sbom::crates::read(&text)
            .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
        for linked in &crates {
            let pinned = lock.packages.iter().find(|package| {
                package.name == linked.name
                    && package.version == linked.version
                    && package.source.as_deref()
                        == Some("registry+https://github.com/rust-lang/crates.io-index")
            });
            assert_eq!(
                pinned.and_then(|package| package.checksum.as_deref()),
                Some(linked.sha256.as_str()),
                "{program}: {} {}",
                linked.name,
                linked.version
            );
            if macros.contains(&linked.name) {
                assert_eq!(
                    linked.scope,
                    atomos_engine::manifest::Scope::Excluded,
                    "{program}: {} is a macro",
                    linked.name
                );
            }
        }
        // The init's errors are thiserror's: the crate it carries, and the
        // macro that writes them, which it does not.
        if program == "atomos-init" {
            let scope = |name: &str| {
                crates
                    .iter()
                    .find(|linked| linked.name == name)
                    .map(|linked| linked.scope)
            };
            assert_eq!(
                (scope("thiserror"), scope("thiserror-impl")),
                (
                    Some(atomos_engine::manifest::Scope::Required),
                    Some(atomos_engine::manifest::Scope::Excluded)
                )
            );
        }
    }
}

#[test]
#[ignore = "an oracle: needs cargo, bash and python3, and the mechanism stage runs it"]
fn release_crates_writes_nothing_for_a_checkout_cargo_cannot_read() {
    // Requirement: a list that cargo could not answer for is never written
    // in part (roadmap M4.102). Technique: a breaker. Oracle: cargo's
    // refusal, said, and the directory of lists not there.
    // Its workspace names a member that is not there.
    let broken = checkout();
    std::fs::write(
        broken.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/atomos-gone\"]\n",
    )
    .expect("the workspace's manifest");
    let elsewhere = scratch_target();
    let (written, said) = release_crates(
        broken.path(),
        elsewhere.path(),
        "atomos-cli atomos-tool release command-line\n",
    );
    assert!(!written, "{said}");
    assert!(
        said.starts_with("release_crates: cargo tree could not say what the programs link"),
        "{said}"
    );
    assert!(!elsewhere.path().join("release/crates").exists());
}

/// The lists ci/release-flags.sh's `release_lists` names, in its order:
/// the directory under `<target>/release` each is, and the function that
/// lays it.
fn release_lists() -> Vec<(String, String)> {
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_lists")
        .arg("release-lists")
        .arg(FLAGS)
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| {
            let (list, step) = line.split_once(' ').expect("a directory and its function");
            (list.to_owned(), step.to_owned())
        })
        .collect()
}

/// A target directory of the test's own.
fn scratch_target() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-released-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// Verifies: REQ-CI-591. Technique: exhaustive. Oracle: reference.
///
/// The table names every list a release lays beside its programs but the
/// atomos Desktop's tree, which the one build of the programs gathers
/// (`cargo xtask release programs`), each where the Debian package takes it
/// from under `target/release` and where `atomos` reads the crates' lists:
/// a list the package ships that no line of the table lays, nor the build,
/// would be laid by no caller. The table's every line and the build's
/// tree, held to the package's assets as cargo reads the manifest, and to
/// the bill's reader, `atomos_engine::sbom::crates::DIRECTORY`.
#[test]
#[ignore = "an oracle: needs cargo and bash, and the mechanism stage runs it"]
fn release_lists_names_every_list_the_package_and_the_bill_take_beside_the_programs() {
    let lists: BTreeSet<String> = release_lists().into_iter().map(|(list, _)| list).collect();
    // A directory of target/release/ an asset takes its files from: the
    // lists, the Desktop's tree, and the release step's own `package`, the
    // copyright, the changelog, the manual pages and the completions it
    // writes itself (ci/release-package.sh), which no image reads.
    let packaged: BTreeSet<String> = assets()
        .iter()
        .filter_map(|path| Some(path.split_once('/')?.0.to_owned()))
        .filter(|directory| directory != "package")
        .collect();
    let mut laid = lists.clone();
    laid.insert("desktop".to_owned());
    assert_eq!(laid, packaged);
    assert!(
        lists.contains(atomos_engine::sbom::crates::DIRECTORY),
        "{lists:?}"
    );
}

/// What the Debian package takes from `target/release/`, by the path under
/// it of each asset, as cargo reads atomos-cli's manifest: an asset is
/// cargo-deb's either way, a list of three or a table with its `source`.
fn assets() -> Vec<String> {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = atomos_testkit::run::command(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--locked",
            "--offline",
        ])
        .current_dir(checkout)
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    let cli = metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|package| package["name"] == "atomos-cli")
        .expect("atomos-cli");
    cli["metadata"]["deb"]["assets"]
        .as_array()
        .expect("the package's assets")
        .iter()
        .filter_map(|asset| asset.get(0).or_else(|| asset.get("source")))
        .filter_map(|source| source.as_str()?.strip_prefix("target/release/"))
        .map(str::to_owned)
        .collect()
}

/// What `release_lay` did with every step of the table replaced by a
/// stand-in ([`STAND_INS`]): whether it succeeded, what it said, each
/// step's call noted, the lists there after it, and the target directory.
struct Laid {
    succeeded: bool,
    said: String,
    calls: Vec<String>,
    there: Vec<String>,
    target: tempfile::TempDir,
}

/// The tool of [`SET`].
const TOOL: &str = "atomos-tool";

/// A set as `cargo xtask release programs --list` writes it: a program the
/// package ships and a tool, which `release_lay` asks for (`release_set`,
/// stood in for: the tests run no cargo of their own).
const SET: &str =
    "atomos-cli atomos release command-line usr/lib/atomos\natomos-tool atomos-tool release tool -";

/// `release_lay` run on the checkout `checkout` with [`STAND_INS`] in a
/// target directory of its own that holds an earlier run's `lists` and
/// the tool of [`SET`]: the step of `failing` writes part of its directory
/// and fails, the step of `bare` lays nothing.
fn lay_stood_in(checkout: &Path, lists: &[(String, String)], failing: &str, bare: &str) -> Laid {
    let target = scratch_target();
    earlier_run(target.path(), lists);
    atomos_testkit::executable::write(target.path().join("release").join(TOOL), "", 0o755);
    let noted = target.path().join("noted");
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(STAND_INS)
        .arg("release-lay")
        .arg(FLAGS)
        .arg(checkout)
        .arg(target.path())
        .arg(&noted)
        .arg(failing)
        .arg(bare)
        .arg(SET)
        .output()
        .expect("bash runs");
    let calls = std::fs::read_to_string(&noted)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    let there: Vec<String> = lists
        .iter()
        .filter(|(list, _)| target.path().join("release").join(list).is_dir())
        .map(|(list, _)| list.clone())
        .collect();
    for list in &there {
        assert!(
            !target
                .path()
                .join("release")
                .join(list)
                .join("earlier")
                .exists(),
            "{list} is an earlier run's"
        );
    }
    Laid {
        succeeded: out.status.success(),
        said: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls,
        there,
        target,
    }
}

/// Verifies: REQ-CI-591. Technique: scenario, fault-injection. Oracle: specification.
///
/// `release_lay` lays every list of the table, in its order, each step a
/// function of ci/release-flags.sh handed the checkout, the target
/// directory and the set a release builds; where a step fails or ends without
/// its directory, it fails, names the list, and neither that list -- what
/// its step wrote before it failed -- nor any after it is there, not even
/// one an earlier run laid. Every step stood in for, the table
/// read with one line added that no caller names -- so that what is laid
/// is what the table says -- and each step's failure and empty end injected
/// in turn.
#[test]
fn release_lay_lays_every_list_of_the_table_in_its_order_and_none_after_one_that_fails() {
    let mut lists = release_lists();
    lists.push(("added".to_owned(), "release_added".to_owned()));
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let called = |count: usize, target: &Path| -> Vec<String> {
        lists
            .iter()
            .take(count)
            .map(|(_, step)| {
                format!(
                    "{step} {} {} {}",
                    checkout.display(),
                    target.display(),
                    SET.replace('\n', ";")
                )
            })
            .collect()
    };
    let every: Vec<String> = lists.iter().map(|(list, _)| list.clone()).collect();

    let laid = lay_stood_in(checkout, &lists, "", "");
    assert!(laid.succeeded, "{}", laid.said);
    assert_eq!(laid.said, "");
    assert_eq!(laid.calls, called(lists.len(), laid.target.path()));
    assert_eq!(laid.there, every);

    for (at, (list, step)) in lists.iter().enumerate() {
        let laid = lay_stood_in(checkout, &lists, list, "");
        assert!(!laid.succeeded, "{list}");
        assert_eq!(
            laid.said,
            format!(
                "release_lay: the {list} could not be laid in {}/release ({step}, above)\n",
                laid.target.path().display()
            )
        );
        assert_eq!(laid.calls, called(at + 1, laid.target.path()));
        assert_eq!(laid.there, every[..at]);

        let laid = lay_stood_in(checkout, &lists, "", list);
        assert!(!laid.succeeded, "{list}");
        assert_eq!(
            laid.said,
            format!(
                "release_lay: {step} ended without laying {}/release/{list}\n",
                laid.target.path().display()
            )
        );
        assert_eq!(laid.calls, called(at + 1, laid.target.path()));
        assert_eq!(laid.there, every[..at]);
    }
}

/// ci/release-flags.sh with every step of its `release_lists` replaced by
/// a stand-in, its `release_set` by one that writes `$7`, and `release_lay`
/// run on the checkout `$2` and the target directory `$3`. Each step of the
/// table is a function of the script, or the run ends 3 before it lays
/// anything; the table is read with one line added, `added release_added`.
/// Each step notes its function and its arguments -- the set's lines
/// joined by `;` -- in the file `$4`, then, where its list is `$5`, writes
/// part of its directory and fails; lays nothing where it is `$6`; and lays
/// its directory otherwise.
const STAND_INS: &str = r#". "$1"
noted="$4" failing="$5" bare="$6" set="$7"
release_set() { printf '%s\n' "$set"; }
while read -r list step; do
    declare -F "$step" >/dev/null || { echo "$step is no function of $1" >&2; exit 3; }
done < <(release_lists)
table="$(release_lists)"
release_lists() { printf '%s\n' "$table" 'added release_added'; }
stand_in() {
    local list="$1" step="$2"
    shift 2
    printf '%s %s %s %s\n' "$step" "$1" "$2" "${3//$'\n'/;}" >>"$noted"
    if [ "$list" = "$failing" ]; then
        mkdir -p "$2/release/$list" && : >"$2/release/$list/partial"
        return 1
    fi
    [ "$list" = "$bare" ] || mkdir -p "$2/release/$list"
}
while read -r list step; do
    eval "$step() { stand_in $list $step \"\$@\"; }"
done < <(release_lists)
release_lay "$2" "$3"
"#;

/// Verifies: REQ-CI-591. Technique: partition. Oracle: specification.
///
/// `release_lay` refuses a target directory where a tool of the set a
/// release builds is not built, named, before any step runs, and leaves no
/// list an earlier run laid there: the real steps, the set stood in for
/// ([`SET`]), in a target directory that holds an earlier run's lists alone.
#[test]
fn a_target_without_the_release_s_tools_has_nothing_laid() {
    let target = scratch_target();
    let lists = release_lists();
    earlier_run(target.path(), &lists);
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && given=\"$4\" && release_set() { printf '%s\\n' \"$given\"; } && release_lay \"$2\" \"$3\"")
        .arg("release-lay")
        .arg(FLAGS)
        .arg(checkout)
        .arg(target.path())
        .arg(SET)
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert_eq!(
        said,
        format!(
            "release_lay: {}/release/{TOOL} is not built: cargo xtask release programs builds \
             it with the programs\n",
            target.path().display(),
        )
    );
    for (list, _) in &lists {
        assert!(!target.path().join("release").join(list).exists(), "{list}");
    }
}

/// An earlier run's lists in the target directory `target`: each list of
/// `lists`, a directory with a file in it.
fn earlier_run(target: &Path, lists: &[(String, String)]) {
    for (list, _) in lists {
        let directory = target.join("release").join(list);
        std::fs::create_dir_all(&directory).expect("an earlier run's list");
        std::fs::write(directory.join("earlier"), "").expect("a file of it");
    }
}

/// Requirement: the tests hand every command every program the Debian
/// package puts beside `atomos`, each once -- the one table's set beside
/// it, which the package's assets are held to (atomos-ci's
/// `release::programs`). Technique: equivalence of the two sets. Oracle:
/// `atomos_programs::beside`.
#[test]
fn the_tests_hand_every_program_the_debian_package_puts_beside_atomos() {
    let packaged: BTreeSet<String> = atomos_programs::beside()
        .into_iter()
        .map(|program| program.name.to_owned())
        .collect();
    // `atomos test` keeps none apart: what it is handed is every program.
    let handed: Vec<&str> = every_program("test");
    assert_eq!(
        handed
            .iter()
            .map(|program| (*program).to_owned())
            .collect::<BTreeSet<String>>(),
        packaged
    );
    assert_eq!(handed.len(), programs().len(), "each once");
}

/// A checkout of one package, `atomos-cli`, whose binary is `atomos-tool`.
fn checkout() -> tempfile::TempDir {
    let root = tempfile::Builder::new()
        .prefix("atomos-released-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let crate_root = root.path().join("crates/atomos-cli");
    std::fs::create_dir_all(crate_root.join("src")).expect("the package's directory");
    std::fs::write(
        crate_root.join("Cargo.toml"),
        "[package]\nname = \"atomos-cli\"\n\n[[bin]]\nname = \"atomos-tool\"\n",
    )
    .expect("the manifest");
    root
}

#[test]
fn each_command_s_programs_are_the_ones_its_grammar_takes_and_names() {
    // Requirement: each command of COMMANDS takes its programs by the one
    // option `--program NAME=PATH`, and refuses the one COMMANDS says it
    // does not take. Technique: every program of the table named to every
    // command, parsed by the grammar itself. Oracle: COMMANDS, against what
    // the grammar accepts and refuses.
    use clap::Parser as _;

    for taking in COMMANDS {
        let command = taking.command;
        let handed = every_program(command);
        for program in programs() {
            let apart = taking
                .apart
                .and_then(|(apart, why)| (apart == program).then_some(why));
            assert_eq!(
                handed.contains(&program),
                apart.is_none(),
                "{command} {program}"
            );
            let named = format!("{program}=/somewhere/{program}");
            // Every argument a command needs before it is parsed whole:
            // `install` its settings, `publish` where the machine is.
            let mut words = vec!["atomos", command];
            match command {
                "install" => words.extend(["--settings", "machine.yaml"]),
                "publish" => words.extend(["--at", "gw", "--image", "gw.efi"]),
                "build" => words.push("--test"),
                _ => {}
            }
            words.extend(["--program", &named]);
            let parsed = atomos_cli::command_line::arguments::Cli::try_parse_from(words.clone());
            if apart == Some(Apart::NotTaken) {
                let said = parsed
                    .expect_err("COMMANDS says it does not take it")
                    .to_string();
                assert!(
                    said.contains(&format!(
                        "{program} is no program this command builds an image with"
                    )),
                    "{command}: {said}"
                );
            } else {
                assert!(
                    parsed.is_ok(),
                    "{command} --program {named}: {}",
                    parsed.map(|_| ()).expect_err("refused")
                );
            }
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

#[test]
fn every_atomos_a_test_starts_keeps_its_state_in_the_tests_own_directory() {
    // Every `atomos` a test starts, the tests' own or a copy of it, is
    // handed the state directory of the build's tests (`common::state`) --
    // by `common::atomos`, or where it starts, as a program a test drives
    // while it runs is (ci/bounded-programs.tsv): none reads or writes the
    // state of the person or the gate running the tests (roadmap M0.125,
    // M0.144). One started by `Run::new`, or by `run::command` or
    // `run::cleared` -- the one way a test starts a program (CONTRIBUTING.md
    // §7) -- without it would keep its key in their home again.
    fn sources(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    /// Each call that begins at a match of `opening` in `text`: its
    /// argument, as far as its parenthesis closes, and the rest of its
    /// statement, as far as the next `;` -- both with their white space
    /// taken out.
    fn starts<'a>(text: &'a str, opening: &'a str) -> impl Iterator<Item = (String, String)> + 'a {
        text.match_indices(opening).map(move |(at, _)| {
            let after = &text[at + opening.len()..];
            let mut depth = 1_usize;
            let end = after
                .char_indices()
                .find(|(_, character)| {
                    match character {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .map_or(after.len(), |(index, _)| index);
            let bare = |part: &str| -> String {
                part.chars()
                    .filter(|character| !character.is_whitespace())
                    .collect()
            };
            let rest = &after[end..];
            let statement = rest.find(';').map_or(rest, |index| &rest[..index]);
            (bare(&after[..end]), bare(statement))
        })
    }
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut files = Vec::new();
    sources(&tests, &mut files);
    files.sort();
    // Spelt in parts, so that this test's own source starts nothing.
    let binary = concat!("CARGO_BIN_EXE_", "atomos\"");
    let state = concat!("common::", "state()");
    let (run, command, cleared) = (
        concat!("Run", "::new("),
        concat!("run::", "command("),
        concat!("run::", "cleared("),
    );
    let unstated = |text: &str, opening| -> Vec<String> {
        starts(text, opening)
            .filter(|(argument, statement)| {
                (argument.contains(binary) || argument.ends_with("alone()"))
                    && !statement.contains(state)
            })
            .map(|(argument, _)| format!("{opening}{argument})"))
            .collect()
    };
    let mut started = Vec::new();
    let mut handed = 0_usize;
    for file in &files {
        let text = std::fs::read_to_string(file).expect("a test's source");
        let shown = file.strip_prefix(&tests).expect("under tests").display();
        for opening in [run, command, cleared] {
            started.extend(
                unstated(&text, opening)
                    .into_iter()
                    .map(|start| format!("{shown}: {start}")),
            );
        }
        handed += [
            concat!("common::atomos", "("),
            concat!("super::atomos", "("),
            state,
        ]
        .iter()
        .map(|start| text.matches(start).count())
        .sum::<usize>();
    }
    assert!(
        started.is_empty(),
        "atomos started without the tests' state directory: {started:#?}"
    );
    assert!(handed > 20, "the starts are found where they are: {handed}");
    // The reading finds a start wherever its lines break, and tells one
    // handed the state directory from one that is not.
    let bare = format!("let out = {run}\n        env!(\"{binary})\n    )\n    .args([\"-V\"]);");
    assert_eq!(unstated(&bare, run), [format!("{run}env!(\"{binary}))")]);
    let driven = format!(
        "let child = {command}released::alone())\n    .env(\"XDG_STATE_HOME\", crate::{state})\n    .spawn();"
    );
    assert_eq!(unstated(&driven, command), Vec::<String>::new());
    let undriven = format!("let child = {command}released::alone()).spawn(); {state};");
    assert_eq!(
        unstated(&undriven, command),
        [format!("{command}released::alone())")]
    );
}
