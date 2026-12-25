// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`, as the tests hand them to
//! every command: the tests' table of them is the Debian package's list, as
//! ci/release-flags.sh reads it; each option in it is the one the command
//! line's grammar names for that program; the trees a release lays beside
//! them that a command reads by an option are the tests' table of trees,
//! each handed by the option of its name; and the acceptance tests run an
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

use common::released::{Apart, COMMANDS, TREES, every_program, programs};

/// The script whose `release_programs` says what a release ships.
const FLAGS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/release-flags.sh");
/// The lock, which pins the SHA-256 of every crate a program is built from.
const LOCK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
/// The workspace's crates, whose manifests it reads: what each builds, and
/// the Debian package's assets in atomos-cli's.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// What ci/release-flags.sh's `release_programs` says of the checkout at
/// `root`: whether it succeeded, the package and the program of each line,
/// and what it said on its standard error.
fn release_programs(root: &Path) -> (bool, Vec<(String, String)>, String) {
    let out = atomos_testkit::run::command("bash")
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

/// What `release_crates` of ci/release-flags.sh says, run on the checkout
/// at `root` into the target directory `target`: whether it succeeded, and
/// what it said on its standard error.
fn release_crates(root: &Path, target: &Path) -> (bool, String) {
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_crates \"$2\" \"$3\"")
        .arg("release-crates")
        .arg(FLAGS)
        .arg(root)
        .arg(target)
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
    // directory of the test's. Oracle: the lock, cargo's metadata of which crates are macros, and
    // atomos_engine's reader of the list.
    let workspace = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let target = scratch_target();
    let (written, said) = release_crates(workspace, target.path());
    assert!(written, "{said}");

    let (_, shipped, _) = release_programs(workspace);
    let desktop = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_desktop_programs")
        .arg("release-desktop-programs")
        .arg(FLAGS)
        .output()
        .expect("bash runs");
    let mut programs: BTreeSet<String> = shipped.into_iter().map(|(_, program)| program).collect();
    programs.extend(
        String::from_utf8_lossy(&desktop.stdout)
            .lines()
            .map(|line| line.split(' ').next().expect("a program").to_owned()),
    );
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
    let broken = checkout("    [\"target/release/atomos-tool\", \"usr/lib/atomos/\", \"755\"],\n");
    std::fs::write(
        broken.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/atomos-gone\"]\n",
    )
    .expect("the workspace's manifest");
    let elsewhere = scratch_target();
    let (written, said) = release_crates(broken.path(), elsewhere.path());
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

/// The tools a release is made with, ci/release-flags.sh's `release_tools`.
fn release_tools() -> Vec<String> {
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_tools")
        .arg("release-tools")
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
        .map(str::to_owned)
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
/// The table names every list a release lays beside its programs, each
/// where the Debian package takes it from under `target/release` and where
/// `atomos` reads the crates' lists: a list the package ships that no line
/// of the table lays would be laid by no caller. The table's every line,
/// held to the package's assets as cargo reads the manifest, and to the
/// bill's reader, `atomos_engine::sbom::crates::DIRECTORY`.
#[test]
#[ignore = "an oracle: needs cargo and bash, and the mechanism stage runs it"]
fn release_lists_names_every_list_the_package_and_the_bill_take_beside_the_programs() {
    let lists: BTreeSet<String> = release_lists().into_iter().map(|(list, _)| list).collect();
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
    // A directory of target/release/ an asset takes its files from: the
    // lists, and the release step's own `package`, the copyright, the
    // changelog, the manual pages and the completions it writes itself
    // (ci/release-package.sh), which no image reads.
    let packaged: BTreeSet<String> = cli["metadata"]["deb"]["assets"]
        .as_array()
        .expect("the package's assets")
        .iter()
        .filter_map(|asset| asset.get(0).or_else(|| asset.get("source")))
        .filter_map(|source| source.as_str()?.strip_prefix("target/release/"))
        .filter_map(|path| Some(path.split_once('/')?.0.to_owned()))
        .filter(|directory| directory != "package")
        .collect();
    assert_eq!(lists, packaged);
    assert!(
        lists.contains(atomos_engine::sbom::crates::DIRECTORY),
        "{lists:?}"
    );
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

/// `release_lay` run on the checkout `checkout` with [`STAND_INS`] in a
/// target directory of its own that holds an earlier run's `lists` and
/// every tool a release is made with: the step of `failing` writes part of
/// its directory and fails, the step of `bare` lays nothing.
fn lay_stood_in(checkout: &Path, lists: &[(String, String)], failing: &str, bare: &str) -> Laid {
    let target = scratch_target();
    earlier_run(target.path(), lists);
    for tool in release_tools() {
        atomos_testkit::executable::write(target.path().join("release").join(tool), "", 0o755);
    }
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
/// directory and the cargo arguments; where a step fails or ends without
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
                    "{step} {} {} --config env.ATOMOS_COMMIT=\"0\"",
                    checkout.display(),
                    target.display()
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
/// a stand-in, and `release_lay` run on the checkout `$2` and the target
/// directory `$3`. Each step of the table is a function of the script, or
/// the run ends 3 before it lays anything; the table is read with one line
/// added, `added release_added`. Each step notes its function and its
/// arguments in the file `$4`, then, where its list is `$5`, writes part
/// of its directory and fails; lays nothing where it is `$6`; and lays its
/// directory otherwise.
const STAND_INS: &str = r#". "$1"
noted="$4" failing="$5" bare="$6"
while read -r list step; do
    declare -F "$step" >/dev/null || { echo "$step is no function of $1" >&2; exit 3; }
done < <(release_lists)
table="$(release_lists)"
release_lists() { printf '%s\n' "$table" 'added release_added'; }
stand_in() {
    local list="$1" step="$2"
    shift 2
    printf '%s %s\n' "$step" "$*" >>"$noted"
    if [ "$list" = "$failing" ]; then
        mkdir -p "$2/release/$list" && : >"$2/release/$list/partial"
        return 1
    fi
    [ "$list" = "$bare" ] || mkdir -p "$2/release/$list"
}
while read -r list step; do
    eval "$step() { stand_in $list $step \"\$@\"; }"
done < <(release_lists)
release_lay "$2" "$3" --config 'env.ATOMOS_COMMIT="0"'
"#;

/// Verifies: REQ-CI-591. Technique: partition. Oracle: specification.
///
/// `release_lay` refuses a target directory where a tool a release is made
/// with is not built, named, before any step runs, and leaves no list an
/// earlier run laid there: the real steps, in a target directory that
/// holds an earlier run's lists alone.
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
        .arg(". \"$1\" && release_lay \"$2\" \"$3\"")
        .arg("release-lay")
        .arg(FLAGS)
        .arg(checkout)
        .arg(target.path())
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    let tools = release_tools();
    assert_eq!(
        said,
        format!(
            "release_lay: {}/release/{} is not built: the effect stage builds it with the \
             programs\n",
            target.path().display(),
            tools.first().expect("a tool a release is made with")
        )
    );
    for (list, _) in &lists {
        assert!(!target.path().join("release").join(list).exists(), "{list}");
    }
}

/// Verifies: REQ-CI-591. Technique: scenario. Oracle: specification.
///
/// The desktop's step builds the programs of the profiles the release's
/// own build does not make in the checkout it is handed, whatever directory
/// it is called from, into the target directory, with the cargo arguments
/// `release_lay` hands it; then gathers the tree into
/// `<target>/release/desktop` with the tool a release is made with, and
/// compiles its schemas there. cargo, GLib's compiler and that tool stood
/// in for by programs that note their calls.
#[test]
fn the_desktop_s_step_builds_in_the_checkout_it_is_handed_with_the_arguments() {
    let place = scratch_target();
    let checkout = std::fs::canonicalize(
        Path::new(CRATES)
            .parent()
            .expect("the checkout the crates are in"),
    )
    .expect("the checkout's path");
    let target = place.path().join("target");
    let stand_ins = place.path().join("bin");
    std::fs::create_dir_all(target.join("release")).expect("the target's release directory");
    std::fs::create_dir(&stand_ins).expect("a directory of stand-ins");
    let noted = place.path().join("noted");
    atomos_testkit::executable::write(
        stand_ins.join("cargo"),
        "#!/bin/bash\nprintf 'cargo %s in %s into %s\\n' \"$*\" \"$PWD\" \"$CARGO_TARGET_DIR\" >>\"$NOTED\"\n",
        0o755,
    );
    atomos_testkit::executable::write(
        stand_ins.join("glib-compile-schemas"),
        "#!/bin/bash\nprintf 'glib-compile-schemas %s\\n' \"$*\" >>\"$NOTED\"\n: >\"$3/gschemas.compiled\"\n",
        0o755,
    );
    let tools = release_tools();
    let tool = tools.first().expect("a tool a release is made with");
    atomos_testkit::executable::write(
        target.join("release").join(tool),
        format!(
            "#!/bin/bash\nprintf '{tool} %s into %s\\n' \"$*\" \"$CARGO_TARGET_DIR\" >>\"$NOTED\"\n\
             mkdir -p \"$4/usr/share/atomos/desktop/schemas\"\n"
        ),
        0o755,
    );
    let profiles = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_desktop_profiles")
        .arg("release-desktop-profiles")
        .arg(FLAGS)
        .output()
        .expect("bash runs");
    let path = std::env::var("PATH").unwrap_or_default();
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_desktop \"$2\" \"$3\" --config 'env.ATOMOS_COMMIT=\"0\"'")
        .arg("release-desktop")
        .arg(FLAGS)
        .arg(&checkout)
        .arg(&target)
        .current_dir(place.path())
        .env("PATH", format!("{}:{path}", stand_ins.display()))
        .env("NOTED", &noted)
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let into = target.join("release/desktop");
    let schemas = into.join("usr/share/atomos/desktop/schemas");
    let mut expected: Vec<String> = String::from_utf8_lossy(&profiles.stdout)
        .lines()
        .map(|line| {
            let (profile, packages) = line.split_once(' ').expect("a profile and its packages");
            format!(
                "cargo build --quiet --locked --config env.ATOMOS_COMMIT=\"0\" --profile \
                 {profile} {packages} in {} into {}",
                checkout.display(),
                target.display()
            )
        })
        .collect();
    expected.push(format!(
        "{tool} desktop build --into {} into {}",
        into.display(),
        target.display()
    ));
    expected.push(format!(
        "glib-compile-schemas --strict --targetdir {} {}",
        schemas.display(),
        schemas.display()
    ));
    let calls = std::fs::read_to_string(&noted).expect("the calls noted");
    assert_eq!(calls.lines().collect::<Vec<_>>(), expected);
    assert!(schemas.join("gschemas.compiled").is_file());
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

/// Requirement: the release ships beside `atomos` exactly the programs the
/// one table of programs derives for it -- every program an image carries
/// that the Desktop root does not take (decision 0264: the release set
/// derived; decision 0069: the Debian package). cargo-deb reads its assets
/// from the manifest as written, so they stay a list there, held to the
/// derived set. Technique: equivalence of the two sets, each in its place.
/// Oracle: `atomos_programs::beside`, and the command line itself.
#[test]
fn the_debian_package_ships_beside_atomos_the_programs_the_table_derives_for_it() {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let (read, shipped, said) = release_programs(checkout);
    assert!(read, "{said}");
    let packaged: BTreeSet<String> = shipped.into_iter().map(|(_, program)| program).collect();
    let derived: BTreeSet<String> = atomos_programs::beside()
        .into_iter()
        .map(|program| program.name.to_owned())
        .chain(std::iter::once("atomos".to_owned()))
        .collect();
    assert_eq!(packaged, derived);
    for program in atomos_programs::beside() {
        assert_eq!(
            program.path,
            format!("/usr/lib/atomos/{}", program.name),
            "where the package puts it"
        );
    }
}

#[test]
fn the_release_builds_and_gathers_the_desktop_programs_the_table_derives() {
    // Requirement: the release's shell step builds and gathers exactly the
    // programs of the Desktop root's closure, each from its package, into
    // its role's directory, with its profile. Technique: the release's own
    // function run by bash. Oracle: atomos_programs::desktop().
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_desktop_programs")
        .arg("release-desktop-programs")
        .arg(FLAGS)
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed: BTreeSet<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    let derived: BTreeSet<String> = atomos_programs::desktop()
        .into_iter()
        .map(|program| {
            format!(
                "{} {} {}",
                program.package,
                program.role.directory().trim_start_matches('/'),
                program.profile
            )
        })
        .collect();
    assert_eq!(listed, derived);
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
            let mut words = parsed_whole(command);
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

/// `atomos <command>` with every argument it needs before it is parsed
/// whole: `install` its settings, `publish` where the machine is, and
/// `build` its test, the one case it takes every program for.
fn parsed_whole(command: &str) -> Vec<&str> {
    let mut words = vec!["atomos", command];
    match command {
        "install" => words.extend(["--settings", "machine.yaml"]),
        "publish" => words.extend(["--at", "gw", "--image", "gw.efi"]),
        "build" => words.push("--test"),
        _ => {}
    }
    words
}

/// Verifies: REQ-CI-775. Technique: exhaustive. Oracle: specification.
///
/// Each command of COMMANDS takes every tree of TREES by the one option
/// `--<tree> <path>`, which the tests hand it with the programs, and reads
/// it as the path given: every tree named to every command, parsed by the
/// grammar itself, and what it puts under the tree's name read back.
#[test]
fn each_command_takes_every_tree_by_the_option_of_its_name() {
    use clap::CommandFactory as _;

    for taking in COMMANDS {
        let command = taking.command;
        for tree in TREES {
            let option = format!("--{tree}");
            let path = format!("/somewhere/{tree}");
            let mut words = parsed_whole(command);
            words.extend([option.as_str(), &path]);
            let parsed = atomos_cli::command_line::arguments::Cli::command()
                .try_get_matches_from(words)
                .unwrap_or_else(|error| {
                    panic!("{command} {option}: {}", atomos_error::said(&error))
                });
            let (named, matches) = parsed.subcommand().expect("a command");
            assert_eq!(named, command);
            assert_eq!(
                matches.get_one::<std::path::PathBuf>(tree),
                Some(&std::path::PathBuf::from(&path)),
                "{command} {option}"
            );
        }
    }
}

/// The lists of `lists` that a command of COMMANDS takes, in `grammar`, by
/// an option of the list's name: each a tree the tests are to hand by that
/// option, whichever commands take it.
fn read_by_an_option(
    grammar: &clap::Command,
    lists: impl IntoIterator<Item = String>,
) -> BTreeSet<String> {
    lists
        .into_iter()
        .filter(|list| {
            COMMANDS.iter().any(|taking| {
                grammar
                    .find_subcommand(taking.command)
                    .expect("a command of the grammar")
                    .get_arguments()
                    .any(|argument| argument.get_long() == Some(list.as_str()))
            })
        })
        .collect()
}

/// Verifies: REQ-CI-775. Technique: exhaustive. Oracle: reference.
///
/// TREES is every list ci/release-flags.sh's `release_lists` lays beside
/// the programs that a command of COMMANDS takes by an option of its name
/// -- the atomos Manual and the atomos Desktop; the crates' lists are read
/// beside each program -- so that a tree a release adds is one the tests
/// hand: the release's own table, read by bash, against the grammar's
/// options.
#[test]
fn the_tests_hand_by_an_option_every_list_a_release_lays_that_a_command_reads_so() {
    use clap::CommandFactory as _;

    let grammar = atomos_cli::command_line::arguments::Cli::command();
    let taken = read_by_an_option(&grammar, release_lists().into_iter().map(|(list, _)| list));
    assert_eq!(taken, TREES.iter().map(|tree| (*tree).to_owned()).collect());
}

/// Verifies: REQ-CI-775. Technique: partition. Oracle: specification.
///
/// A list one command alone reads by an option of its name is a tree the
/// tests are to hand, as one every command reads is: the grammar given a
/// `--firmware` that `build` alone takes, beside a `firmware` list, keeps
/// that list among the trees, and a list no command takes by its name,
/// `crates`, stays out.
#[test]
fn a_list_one_command_alone_reads_by_an_option_is_a_tree_the_tests_hand() {
    use clap::CommandFactory as _;

    let grammar = atomos_cli::command_line::arguments::Cli::command()
        .mut_subcommand("build", |build| {
            build.arg(clap::Arg::new("firmware").long("firmware"))
        });
    let lists = TREES
        .iter()
        .chain(&["crates", "firmware"])
        .map(|list| (*list).to_owned());
    let expected: BTreeSet<String> = TREES
        .iter()
        .chain(&["firmware"])
        .map(|tree| (*tree).to_owned())
        .collect();
    assert_eq!(read_by_an_option(&grammar, lists), expected);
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
