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

/// The script whose `release_set` reads the set a release builds and whose
/// `release_lay` lays the lists a release lays beside its programs.
const FLAGS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/release-flags.sh");
/// The release set, as the CI's driver writes it, from a checkout's root.
const SET_FILE: &str = "crates/atomos-epoch/data/release-set.tsv";
/// The lock, which pins the SHA-256 of every crate a program is built from.
const LOCK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
/// The workspace's crates, whose manifests it reads -- what each builds and
/// the tools the release is made with -- and the checkout they are in.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");
/// atomos-cli's manifest, whose `[package.metadata.deb]` the Debian package
/// is made from.
const MANIFEST: &str = include_str!("../Cargo.toml");

/// What ci/release-flags.sh's `release_set` says of the checkout at `root`:
/// whether it succeeded, the words of each line -- package, program,
/// profile, kind and directory -- and what it said on its standard error.
fn release_set_of(root: &Path) -> (bool, Vec<Vec<String>>, String) {
    let out = atomos_testkit::run::command("bash")
        .arg("-c")
        .arg(". \"$1\" && release_set \"$2\"")
        .arg("release-set")
        .arg(FLAGS)
        .arg(root)
        .output()
        .expect("bash runs");
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| line.split(' ').map(str::to_owned).collect())
        .collect();
    (
        out.status.success(),
        lines,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The set a release builds, as ci/release-flags.sh's `release_set` reads
/// it from the checkout's file, a program a line -- its package, its name,
/// its profile, its kind and its directory: what `release_lay` hands its
/// steps.
fn release_set() -> String {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let (read, lines, said) = release_set_of(checkout);
    assert!(read, "{said}");
    lines.iter().map(|words| words.join(" ") + "\n").collect()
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
        .filter(|line| line.split(' ').nth(3) != Some("release-tool"))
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
    let broken = checkout(
        "atomos\tatomos-cli\tcommand-line\trelease\t-\tusr/lib/atomos\n\
         atomos-tool\tatomos-tool\trelease-tool\trelease\t-\t-\n",
    );
    std::fs::write(
        broken.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/atomos-gone\"]\n",
    )
    .expect("the workspace's manifest");
    let elsewhere = scratch_target();
    let (written, said) = release_crates(
        broken.path(),
        elsewhere.path(),
        "atomos-cli atomos-tool release command-line usr/lib/atomos\n",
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

/// A set as ci/release-flags.sh's `release_set` reads it: a program the
/// package ships and a tool, which `release_lay` asks for (`release_set`,
/// stood in for: the tests run no cargo of their own).
const SET: &str = "atomos-cli atomos release command-line usr/lib/atomos\n\
                   atomos-tool atomos-tool release release-tool -";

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

/// Verifies: REQ-CI-784. Technique: equivalence of the two sets, each in its
/// place. Oracle: `atomos_programs::beside`, and the command line itself.
///
/// The release ships beside `atomos` exactly the programs the one table of
/// programs derives for it -- every program an image carries that the
/// Desktop root does not take (decision 0264: the release set derived;
/// decision 0069: the Debian package) -- as the shell's steps read them from
/// the release set, each in `/usr/lib/atomos`.
#[test]
fn the_debian_package_ships_beside_atomos_the_programs_the_table_derives_for_it() {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let (read, set, said) = release_set_of(checkout);
    assert!(read, "{said}");
    let packaged: BTreeSet<(String, String)> = set
        .iter()
        .filter(|words| matches!(words[3].as_str(), "command-line" | "beside"))
        .map(|words| (words[1].clone(), words[4].clone()))
        .collect();
    let derived: BTreeSet<(String, String)> = atomos_programs::beside()
        .into_iter()
        .map(|program| (program.name.to_owned(), "usr/lib/atomos".to_owned()))
        .chain(std::iter::once((
            "atomos".to_owned(),
            "usr/lib/atomos".to_owned(),
        )))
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
fn the_release_set_holds_the_desktop_programs_the_table_derives_each_with_its_profile() {
    // Requirement: the release builds and gathers exactly the programs of
    // the Desktop root's closure, each from its package, into its role's
    // directory, with its profile -- the compositor with its own (the
    // coordinator's ruling, 2026-12-25). Technique: the release set as the
    // shell's steps read it. Oracle: atomos_programs::desktop().
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let (read, set, said) = release_set_of(checkout);
    assert!(read, "{said}");
    let listed: BTreeSet<String> = set
        .iter()
        .filter(|words| words[3] == "desktop")
        .map(|words| format!("{} {} {}", words[0], words[4], words[2]))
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
    assert!(
        listed
            .iter()
            .any(|row| row.starts_with("atomos-compositor ")),
        "the compositor is a member of the set: {listed:?}"
    );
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
    let set = root.path().join(SET_FILE);
    std::fs::create_dir_all(set.parent().expect("in a directory")).expect("the set's directory");
    std::fs::write(
        set,
        format!(
            "# @generated by the test\n\
             # <program>\t<package>\t<kind>\t<profile>\t<schema>\t<directory>\n{rows}"
        ),
    )
    .expect("the set");
    root
}

#[test]
fn release_set_reads_the_set_s_programs_in_its_order_and_refuses_a_set_it_cannot_read() {
    // Requirement: the release's shell steps compute nothing -- they read
    // the release set the CI's driver derived and wrote (archreview-r37
    // R37-7; the coordinator's ruling, 2026-12-25: no `--list`). Technique:
    // partition -- a set of every kind, an empty one, none at all, no
    // checkout. Oracle: the set's own rows; the refusal said.
    let root = checkout(
        "atomos\tatomos-cli\tcommand-line\trelease\t-\tusr/lib/atomos\n\
         atomos-init\tatomos-init\tbeside\trelease\t-\tusr/lib/atomos\n\
         atomos-manual-build\tatomos-manual-build\trelease-tool\trelease\t-\t-\n\
         atomos-compositor\tatomos-compositor\tdesktop\trelease-compositor\t-\tusr/lib/atomos\n\
         atomos-clocks\tatomos-clocks\tdesktop\trelease\tschema\tusr/bin\n",
    );
    let (read, set, said) = release_set_of(root.path());
    assert!(read, "{said}");
    assert_eq!(
        set.iter().map(|words| words.join(" ")).collect::<Vec<_>>(),
        [
            "atomos-cli atomos release command-line usr/lib/atomos",
            "atomos-init atomos-init release beside usr/lib/atomos",
            "atomos-manual-build atomos-manual-build release release-tool -",
            "atomos-compositor atomos-compositor release-compositor desktop usr/lib/atomos",
            "atomos-clocks atomos-clocks release desktop usr/bin",
        ]
    );
    // A set of no program: every consumer would build, pack and ask
    // nothing, so the reading refuses it itself.
    let root = checkout("");
    let (read, set, said) = release_set_of(root.path());
    assert!(!read && set.is_empty(), "{said}");
    assert!(said.contains("names no program"), "{said}");
    // No set: the driver has not written it.
    let none = scratch_target();
    let (read, _, said) = release_set_of(none.path());
    assert!(!read, "{said}");
    assert!(
        said.contains("cannot be read; `cargo xtask features regenerate` writes it"),
        "{said}"
    );
    // No checkout named, as a caller that hands none: refused, said, never
    // read as the set of a checkout at the file system's root.
    let (read, _, said) = release_set_of(Path::new(""));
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
/// Verifies: REQ-CI-784. Technique: partition -- the set the driver
/// wrote, as the shell's steps read it, held equal to the sets each part is
/// declared in. Oracle: the one table of programs --
/// `atomos_programs::beside()` and `desktop()` -- and every package whose
/// manifest declares `host = "release-tool"`, as the one reader of Cargo's
/// files reads it.
///
/// The release set holds the programs the Debian package ships -- `atomos`
/// and every program an image carries that the Desktop root does not take
/// (decision 0264: the release set derived; decision 0069: the Debian
/// package) -- the tool the release is made with, and the Desktop's
/// programs, each with its profile, and none other.
#[test]
fn the_release_set_is_the_package_s_programs_its_tool_and_the_desktop_s() {
    let checkout = Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in");
    let (read, set, said) = release_set_of(checkout);
    assert!(read, "{said}");
    let listed: BTreeSet<(String, String, String, String)> = set
        .into_iter()
        .map(|words| {
            let [package, program, profile, kind, _] = &words[..] else {
                panic!("a package, a program, a profile, a kind and a directory: {words:?}");
            };
            (
                program.clone(),
                package.clone(),
                kind.clone(),
                profile.clone(),
            )
        })
        .collect();
    let row = |program: &str, package: &str, kind: &str, profile: &str| {
        (
            program.to_owned(),
            package.to_owned(),
            kind.to_owned(),
            profile.to_owned(),
        )
    };
    let mut derived: BTreeSet<(String, String, String, String)> = atomos_programs::beside()
        .into_iter()
        .map(|program| row(program.name, program.package, "beside", program.profile))
        .collect();
    derived.insert(row("atomos", "atomos-cli", "command-line", "release"));
    derived.extend(
        release_tools_declared()
            .into_iter()
            .map(|(program, package)| row(&program, &package, "release-tool", "release")),
    );
    derived.extend(
        atomos_programs::desktop()
            .into_iter()
            .map(|program| row(program.name, program.package, "desktop", program.profile)),
    );
    assert_eq!(listed, derived);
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
