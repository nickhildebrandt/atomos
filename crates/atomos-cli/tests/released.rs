// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`: the tests' table of them is
//! the Debian package's list, as ci/release-flags.sh reads it; and the
//! acceptance tests run an `atomos` with nothing beside it, handed the
//! directory the effect stage builds them in. The acceptance tests'
//! `atomos` is a debug build; a program not handed to it was looked for
//! beside it, in `target/debug`, where the effect stage builds nothing
//! (2026-12-17).
//!
//! And the package's maintainer is the project, at its one address.

#[expect(
    dead_code,
    reason = "the table of the programs alone: this target runs no command"
)]
mod common;

use std::collections::BTreeSet;
use std::path::Path;

/// The script whose `release_programs` says what a release ships.
const FLAGS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/release-flags.sh");
/// The release set, as the CI's driver writes it, from a checkout's root.
const SET: &str = "crates/atomos-epoch/data/release-set.tsv";
/// The lock, which pins the SHA-256 of every crate a program is built from.
const LOCK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
/// The workspace's crates, whose manifests it reads -- what each builds and
/// the tools the release is made with -- and the checkout they are in.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");
/// atomos-cli's manifest, whose `[package.metadata.deb]` the Debian package
/// is made from.
const MANIFEST: &str = include_str!("../Cargo.toml");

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
    let broken = checkout(
        "atomos\tatomos-cli\tcommand-line\natomos-manual-build\tatomos-manual-build\trelease-tool\n",
    );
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

/// The tools a release is made with, by their programs' names:
/// ci/release-flags.sh's `release_tools` of the checkout.
fn release_tools() -> Vec<String> {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_tools \"$2\"")
        .arg("release-tools")
        .arg(FLAGS)
        .arg(checkout)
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
            let (_, program) = line.split_once(' ').expect("a package and a program");
            program.to_owned()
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

/// Verifies: REQ-NAMESPACE-14. Technique: partition. Oracle: specification.
///
/// The Debian package's maintainer is the project, at its one contact
/// address (Q-420; decision 0069), in Debian policy 5.6.2's form of the
/// field: a name, then the address in angle brackets. cargo-deb takes the
/// maintainer from this manifest's `[package.metadata.deb]` --
/// ci/release-package.sh and ci/package-check.sh from there too -- so it
/// stays text there, held to `atomos_namespace::ADDRESS`.
#[test]
fn the_debian_package_s_maintainer_is_the_project_at_its_one_address() {
    let manifest: toml::Table = MANIFEST.parse().expect("the manifest is TOML");
    let maintainer = manifest
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("deb"))
        .and_then(|deb| deb.get("maintainer"))
        .and_then(toml::Value::as_str);
    assert_eq!(
        maintainer,
        Some(format!("atomos <{}>", atomos_namespace::ADDRESS).as_str())
    );
}

/// A checkout whose release set, as the CI's driver writes it, holds
/// `rows` beneath its head.
fn checkout(rows: &str) -> tempfile::TempDir {
    let root = tempfile::Builder::new()
        .prefix("atomos-released-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let set = root.path().join(SET);
    std::fs::create_dir_all(set.parent().expect("in a directory")).expect("the set's directory");
    std::fs::write(
        set,
        format!("# @generated by the test\n# <program>\t<package>\t<kind>\n{rows}"),
    )
    .expect("the set");
    root
}

#[test]
fn release_programs_says_the_set_s_packaged_programs_in_its_order_and_refuses_one_it_cannot_read() {
    // Requirement: the release's shell steps compute nothing -- they read
    // the release set the CI's driver derived and wrote (archreview-r37
    // R37-7). Technique: partition -- a set of every kind, one without a
    // packaged program, none at all. Oracle: the set's own rows; the
    // refusal said.
    let root = checkout(
        "atomos\tatomos-cli\tcommand-line\natomos-init\tatomos-init\tbeside\n\
         atomos-manual-build\tatomos-manual-build\trelease-tool\n\
         atomos-clocks\tatomos-clocks\tdesktop\n",
    );
    let (read, shipped, said) = release_programs(root.path());
    assert!(read, "{said}");
    assert_eq!(
        shipped,
        [
            ("atomos-cli".to_owned(), "atomos".to_owned()),
            ("atomos-init".to_owned(), "atomos-init".to_owned())
        ]
    );
    // Nothing the package ships among the set: every consumer would build,
    // pack and ask nothing, so the list refuses it itself.
    let root = checkout("atomos-clocks\tatomos-clocks\tdesktop\n");
    let (read, shipped, said) = release_programs(root.path());
    assert!(!read && shipped.is_empty(), "{said}");
    assert!(
        said.contains("names no program of the kinds command-line beside"),
        "{said}"
    );
    // No set: the driver has not written it.
    let none = scratch_target();
    let (read, _, said) = release_programs(none.path());
    assert!(!read, "{said}");
    assert!(
        said.contains("cannot be read; `cargo xtask features regenerate` writes it"),
        "{said}"
    );
    // No checkout named, as a caller that hands none: refused, said, never
    // read as the set of a checkout at the file system's root.
    let (read, _, said) = release_programs(Path::new(""));
    assert!(!read, "{said}");
    assert!(
        said.contains("release_set: a checkout is to be named"),
        "{said}"
    );
}

/// Every program of a package whose `[package.metadata.atomos]` declares
/// `host = "release-tool"`, with its package: its `[[bin]]`s, or the
/// package's own name where it names none -- each manifest of the crates
/// read by the workspace's one reader of Cargo's files.
fn release_tools_declared() -> BTreeSet<(String, String)> {
    let tool = atomos_cargo::manifest::Fact::Text("release-tool".to_owned());
    let mut tools = BTreeSet::new();
    for entry in std::fs::read_dir(CRATES).expect("the crates") {
        let path = entry.expect("an entry").path().join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let manifest = atomos_cargo::manifest::read(&text)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        if manifest.program.get("host") != Some(&tool) {
            continue;
        }
        let package = manifest.name.expect("a package's name");
        let programs = if manifest.binaries.is_empty() {
            vec![package.clone()]
        } else {
            manifest.binaries
        };
        tools.extend(
            programs
                .into_iter()
                .map(|program| (program, package.clone())),
        );
    }
    tools
}

/// Verifies: REQ-CI-784. Technique: partition -- the set the driver
/// wrote, held equal to the sets each part is declared in. Oracle: the one table of
/// programs -- `atomos_programs::beside()` and `desktop()` -- and every
/// package whose manifest declares `host = "release-tool"`, as the one
/// reader of Cargo's files reads it.
///
/// The release set holds, in its one invocation of the release profile,
/// the programs the Debian package ships -- `atomos` and every program an
/// image carries that the Desktop root does not take (decision 0264: the
/// release set derived; decision 0069: the Debian package), each in
/// `/usr/lib/atomos` -- the tool the release is made with, and the
/// Desktop's programs of the release profile; a program of another profile
/// is built apart, and none other.
#[test]
fn the_release_set_is_the_package_s_programs_its_tool_and_the_desktop_s_of_its_profile() {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_set \"$2\"")
        .arg("release-set")
        .arg(FLAGS)
        .arg(checkout)
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed: BTreeSet<(String, String, String)> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [program, package, kind] = fields[..] else {
                panic!("a program, its package and its kind: {line:?}");
            };
            (program.to_owned(), package.to_owned(), kind.to_owned())
        })
        .collect();
    let row = |program: &str, package: &str, kind: &str| {
        (program.to_owned(), package.to_owned(), kind.to_owned())
    };
    let mut derived: BTreeSet<(String, String, String)> = atomos_programs::beside()
        .into_iter()
        .map(|program| row(program.name, program.package, "beside"))
        .collect();
    derived.insert(row("atomos", "atomos-cli", "command-line"));
    derived.extend(
        release_tools_declared()
            .into_iter()
            .map(|(program, package)| row(&program, &package, "release-tool")),
    );
    derived.extend(
        atomos_programs::desktop()
            .into_iter()
            .filter(|program| program.profile == "release")
            .map(|program| row(program.name, program.package, "desktop")),
    );
    assert_eq!(listed, derived);
    for program in atomos_programs::beside() {
        assert_eq!(
            program.path,
            format!("/usr/lib/atomos/{}", program.name),
            "where the package puts it"
        );
    }
}

#[test]
<<<<<<< HEAD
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

/// What `release_build_config` prints for the checkout, `ATOMOS_TOOLCHAIN`
/// set to `preset` or not set: whether it succeeded, its standard output
/// and its standard error. The compiler and the revision stood in for by
/// programs that say a known compiler, `1.101.0` of `fedcba...`, and a
/// known revision.
fn build_config(preset: Option<&str>) -> (bool, String, String) {
    let place = scratch_target();
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let stand_ins = place.path().join("bin");
    std::fs::create_dir(&stand_ins).expect("a directory of stand-ins");
    atomos_testkit::executable::write(
        stand_ins.join("rustc"),
        "#!/bin/bash\ncase \"$*\" in\n  -vV) printf 'rustc 1.101.0 (fedcba987 2026-12-24)\\n\
         binary: rustc\\ncommit-hash: fedcba9876543210fedcba9876543210fedcba98\\n\
         release: 1.101.0\\n' ;;\n  '--print sysroot') echo /sysroot ;;\n  *) exit 2 ;;\nesac\n",
        0o755,
    );
    atomos_testkit::executable::write(
        stand_ins.join("python3"),
        "#!/bin/bash\nprintf 'ATOMOS_COMMIT=0123456789abcdef0123456789abcdef01234567\\n\
         ATOMOS_COMMIT_DATE=2026-12-25\\n'\n",
        0o755,
    );
    let path = std::env::var("PATH").unwrap_or_default();
    let mut command = atomos_testkit::run::command("bash");
    command
        .arg("-c")
        .arg(". \"$1\" && release_build_config \"$2\"")
        .arg("release-build-config")
        .arg(FLAGS)
        .arg(checkout)
        .env("PATH", format!("{}:{path}", stand_ins.display()))
        .env_remove("ATOMOS_TOOLCHAIN");
    if let Some(preset) = preset {
        command.env("ATOMOS_TOOLCHAIN", preset);
    }
    let out = command.output().expect("bash runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Verifies: REQ-BUILD-707. Technique: equivalence partitioning over
/// `ATOMOS_TOOLCHAIN` before the release's flags are worked out -- not
/// set, set to what the compiler says, set to another compiler. Oracle:
/// Q-328 and ci/release-flags.sh's contract -- every build the release's
/// flags make states the compiler as `rustc -vV` says it, its release and
/// its commit, for the record of every image it builds to name; one set
/// that says another is refused, naming both, as cargo would let it win.
#[test]
fn the_release_s_flags_state_the_compiler_and_refuse_another_already_set() {
    let stated = "--config\nenv.ATOMOS_TOOLCHAIN=\"1.101.0 \
                  fedcba9876543210fedcba9876543210fedcba98\"\n";
    for preset in [
        None,
        Some("1.101.0 fedcba9876543210fedcba9876543210fedcba98"),
    ] {
        let (ok, printed, said) = build_config(preset);
        assert!(ok, "{preset:?}: {said}");
        assert_eq!(printed.matches(stated).count(), 1, "{preset:?}: {printed}");
        // After the revision, before the paths: one argument a line.
        assert!(
            printed.starts_with(
                "--config\nenv.ATOMOS_COMMIT=\"0123456789abcdef0123456789abcdef01234567\"\n\
                 --config\nenv.ATOMOS_COMMIT_DATE=\"2026-12-25\"\n"
            ),
            "{printed}"
        );
    }
    let (ok, printed, said) =
        build_config(Some("1.100.0 0000000000000000000000000000000000000000"));
    assert!(!ok, "{printed}");
    assert_eq!(
        said,
        "release-flags: ATOMOS_TOOLCHAIN is set to \"1.100.0 \
         0000000000000000000000000000000000000000\", and the compiler says \"1.101.0 \
         fedcba9876543210fedcba9876543210fedcba98\": unset it\n"
    );
    assert!(!printed.contains("ATOMOS_TOOLCHAIN"), "{printed}");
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
||||||| parent of 7d1b2d84c15 (refactor(cli)!: the programs of an image come from one directory)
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
=======
fn the_acceptance_tests_run_atomos_alone_and_never_the_one_beside_the_debug_programs() {
    // Every `atomos` the acceptance tests start is the copy in a directory
    // of its own (`common::released::alone`): a program a test does not hand
    // it is then missing on every machine, not only on a fresh one. Named
    // anywhere else, the tests' own `atomos` would find what an earlier build
    // left beside it. The one other place reads its bytes, to install it
    // where a release puts it, with every program beside it.
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut files: Vec<std::path::PathBuf> = ["acceptance", "qemu"]
>>>>>>> 7d1b2d84c15 (refactor(cli)!: the programs of an image come from one directory)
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
