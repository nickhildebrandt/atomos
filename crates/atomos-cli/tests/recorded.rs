// SPDX-License-Identifier: Apache-2.0

//! `atomos build --from-record`, through the binary: a build from an earlier
//! build's record (Q-328) is refused before anything is fetched where the
//! record is none, another atomos built it, or the configuration is not the
//! one it is of. What it takes of the archive is the engine's, tested there
//! against snapshot.debian.org's fixtures. And `atomos lock update`, which
//! takes a variable's command's value from a record of the project's builds
//! and runs no such command (D-20261230-0800).

#[expect(
    dead_code,
    reason = "the project directory and the stand-in programs alone: this target runs nothing through `run`"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use common::Workspace;

/// A project of `machines`, each a machine file with one account.
fn project_of(name: &str, machines: &[&str]) -> Workspace {
    let at = Workspace::new(&format!("recorded-{name}"));
    let listed = machines
        .iter()
        .map(|machine| format!("  - name: {machine}\n    instances: one\n"))
        .collect::<Vec<_>>()
        .concat();
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n\
             {listed}"
        ),
    )
    .expect("a project");
    for machine in machines {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    at
}

/// The record of a build of `gw` by `atomos`, which installed nothing and
/// had no step.
fn record(at: &Path, atomos: &'static str) {
    recorded_by(at, atomos, atomos_version::COMMIT);
}

/// A record of atomos `atomos`, of the commit `commit`: of the machine
/// `gw`, as a build begins it ([`atomos_engine::manifest::Manifest::of`]),
/// its root laid from trixie.
fn recorded_by(at: &Path, atomos: &'static str, commit: Option<&str>) {
    recorded_with(at, (atomos, commit), Vec::new());
}

/// A compiler as `atomos-version` states it, as a record names it.
fn toolchain(stated: atomos_version::Toolchain) -> atomos_engine::manifest::Toolchain {
    atomos_engine::manifest::Toolchain {
        release: stated.release.to_owned(),
        commit: stated.commit.to_owned(),
    }
}

/// [`recorded_by`], the record naming `variables`.
fn recorded_with(
    at: &Path,
    (atomos, commit): (&'static str, Option<&str>),
    variables: Vec<atomos_engine::manifest::Variable>,
) {
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    let held =
        atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
    let version = "20261209t0130z";
    let moment = atomos_engine::moment::of_version(version).expect("a version");
    let record = atomos_engine::manifest::Manifest {
        atomos,
        commit: commit.map(str::to_owned),
        // The compiler as this atomos says it, which a record of its own
        // names (Q-328).
        toolchain: atomos_version::TOOLCHAIN.map(toolchain),
        variables,
        release: "trixie".to_owned(),
        ..atomos_engine::manifest::Manifest::of(
            &config,
            (moment, version),
            (b"MZ, the UKI", &held.verity),
            Vec::new(),
        )
    };
    std::fs::write(at.join("gw.manifest.json"), record.json()).expect("a record");
}

fn build(at: &Path, arguments: &[&str]) -> (bool, String) {
    build_with(at, &[], arguments)
}

/// The record at `record` in `at` registered as a root of the cache `cache`
/// in `at`, of the project in `at`, as its build registers one -- written
/// at `written`.
fn registered_as_a_root(at: &Path, record: &str, written: std::time::SystemTime) {
    let path = at.join(record);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(written))
        .expect("its moment");
    let identity = atomos_cache::roots::Identity::of(&path).expect("read");
    held_as_a_root(at, atomos_cache::roots::Anchor::File(path), Some(identity));
}

/// A root of the cache `cache` in `at`, of the project in `at`, held by
/// `anchor`.
fn held_as_a_root(
    at: &Path,
    anchor: atomos_cache::roots::Anchor,
    identity: Option<atomos_cache::roots::Identity>,
) {
    let project = std::fs::canonicalize(at.join("atomos.project.yaml")).expect("the project");
    atomos_cache::roots::Roots::of(&at.join("cache"))
        .register(
            &atomos_cache::roots::Root {
                anchor,
                identity,
                project: Some(atomos_cache::roots::Project {
                    file: project,
                    name: "office".to_owned(),
                }),
                references: std::collections::BTreeSet::new(),
            },
            atomos_cache::roots::Registration::Replacing,
        )
        .expect("kept");
}

/// `atomos lock update` of the project in `at`, its cache `cache` in it,
/// given `arguments` too: every program its modules may run, and the init
/// not there, so that a raise that read its project stops before it
/// fetches.
fn lock_updated(at: &Path, arguments: &[&str]) -> (bool, String) {
    let programs = common::stand_ins_but(at, &["atomos-init"]);
    let produced = common::atomos()
        .env(
            "ATOMOS_ADMIN_KEY",
            concat!(
                env!("CARGO_TARGET_TMPDIR"),
                "/recorded-administrator/id_atomos"
            ),
        )
        .args(["--yes", "lock", "update", "--cache", "cache"])
        .args(["--programs", programs.as_str()])
        .args(arguments)
        .current_dir(at)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

/// That no variable's command of [`of_commands_that_cannot_run`] ran in
/// what `said` says: one that ran failed, and said so.
fn no_command_said_it_ran(said: &str) {
    for name in ["branch", "revision", "seat"] {
        assert!(
            !said.contains(&format!("the variable \"{name}\" runs {NO_PROGRAM}")),
            "{name} ran: {said}"
        );
    }
}

/// Verifies: REQ-CONFIG-724. Technique: a project whose variables are
/// all literals, beside a record of it that is no record, the newest the
/// cache keeps, and named by `--from-record`. Oracle: the review of
/// 2026-12-31, finding 1 -- a raise looks for a record only where a
/// variable is a command's: it neither reads nor names one here, and goes
/// on to its builds.
#[test]
fn a_raise_of_a_project_of_no_command_reads_no_record() {
    let at = project_of("literal", &["gw"]);
    std::fs::write(at.join("gw.manifest.json"), "{}").expect("no record");
    registered_as_a_root(&at, "gw.manifest.json", std::time::SystemTime::now());
    for arguments in [&[][..], &["--from-record", "gw.manifest.json"][..]] {
        let (ok, said) = lock_updated(&at, arguments);
        assert!(!ok, "{said}");
        assert!(
            !said.contains("gw.manifest.json") && !said.contains("from the record"),
            "no record read for {arguments:?}: {said}"
        );
        assert!(said.contains("atomos-init"), "on to its builds: {said}");
    }
}

/// Verifies: REQ-CONFIG-724. Technique: partition over the records the
/// cache keeps of the project's builds -- none; an older one whose
/// `revision` was another command's and the newest, both of another atomos
/// of no commit, as the cache finds them, beside a root of the project held by a name; the older named by
/// `--from-record`, and one named there that is not there; a machine's
/// file that does not read. Oracle: the
/// coordinator's ruling of 2026-12-30 15:35 (D-20261230-0800) -- a raise
/// runs no variable's command (each would fail, and say so): with no
/// record it is refused before anything is made, naming `atomos build`; it
/// takes each command's value from the newest record, naming it and its
/// time, and goes on to its builds; a record older than the variable's
/// declaration is refused, naming `atomos build`, and one that is not
/// there naming it; any other refusal is said as it is.
#[test]
fn a_raise_takes_each_command_s_value_from_the_newest_record_and_runs_none() {
    let at = of_commands_that_cannot_run("raise");
    let (ok, said) = lock_updated(&at, &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("keeps no finished record of its builds")
            && said.contains("`atomos build` runs it"),
        "{said}"
    );
    no_command_said_it_ran(&said);
    assert!(!at.join("cache/lock").exists(), "nothing was made: {said}");
    // Records of another atomos, of no commit: a raise takes a command's
    // value of whichever atomos wrote the record, and nothing else of it.
    let another_atomos = ("0.0.1", None);
    let older = its_variables(RELEASE)
        .into_iter()
        .map(|variable| atomos_engine::manifest::Variable {
            from: variable.from.replace("rev-parse HEAD", "describe"),
            ..variable
        })
        .collect();
    recorded_with(&at, another_atomos, older);
    // Copied, as the newer record is written over the name next.
    std::fs::copy(at.join("gw.manifest.json"), at.join("older.manifest.json")).expect("copied");
    registered_as_a_root(
        &at,
        "older.manifest.json",
        std::time::SystemTime::UNIX_EPOCH,
    );
    recorded_with(&at, another_atomos, its_variables(RELEASE));
    registered_as_a_root(&at, "gw.manifest.json", std::time::SystemTime::now());
    // A root of the project held by a name is no record of its builds.
    held_as_a_root(
        &at,
        atomos_cache::roots::Anchor::Named("scan".to_owned()),
        None,
    );
    let (ok, said) = lock_updated(&at, &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("a variable's command takes its value from the record ")
            && said.contains("gw.manifest.json, built 2026-12-09"),
        "the newest record, named with its time: {said}"
    );
    assert!(
        !said.contains("none holds a value of it"),
        "every value taken: {said}"
    );
    no_command_said_it_ran(&said);
    let (ok, said) = lock_updated(&at, &["--from-record", "older.manifest.json"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("from the record older.manifest.json, built ")
            && said.contains("the variable \"revision\" is filled from")
            && said.contains("`atomos build` runs it"),
        "a record older than the variable's declaration: {said}"
    );
    no_command_said_it_ran(&said);
    // A record named that is not there, refused naming it.
    let (ok, said) = lock_updated(&at, &["--from-record", "absent.manifest.json"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("reading the record absent.manifest.json"),
        "{said}"
    );
    no_command_said_it_ran(&said);
    // A machine's file that does not read is refused as it is.
    let machine = at.join("gw.atomos.yaml");
    let text = std::fs::read_to_string(&machine).expect("the machine's file");
    std::fs::write(&machine, format!("{text}nonsense: [\n")).expect("written");
    let (ok, said) = lock_updated(&at, &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("gw.atomos.yaml") && !said.contains("a raise runs no variable's command"),
        "the machine's own refusal: {said}"
    );
    no_command_said_it_ran(&said);
    // And one that is not there, as the first reading of the machines'
    // files refuses it.
    std::fs::remove_file(&machine).expect("removed");
    let (ok, said) = lock_updated(&at, &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("gw.atomos.yaml")
            && said.contains("is described in no file that reads")
            && !said.contains("a raise runs no variable's command"),
        "the project's refusal of the machine's file: {said}"
    );
    no_command_said_it_ran(&said);
}

/// [`build`], atomos given `options` before its command.
fn build_with(at: &Path, options: &[&str], arguments: &[&str]) -> (bool, String) {
    // What passes for the init, the time service and Setup, for a build refused
    // before it fetches anything.
    let programs = common::stand_ins(
        at,
        &[
            "atomos-init",
            "atomos-time",
            "atomos-setup",
            "atomos-power",
            "atomos-node-health",
            "atomos-resident",
            "atomos-node",
            "atomos-layers-generator",
        ],
    );
    let produced = common::atomos()
        .env(
            "ATOMOS_ADMIN_KEY",
            concat!(
                env!("CARGO_TARGET_TMPDIR"),
                "/recorded-administrator/id_atomos"
            ),
        )
        .args(options)
        .args(["--yes", "build"])
        .args(arguments)
        .args(["--programs", programs.as_str(), "--cache", "cache"])
        .current_dir(at)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

#[test]
fn a_record_that_is_not_there_or_not_one_is_said_before_anything_is_read() {
    let at = project_of("none", &["gw"]);
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("reading the record gw.manifest.json"),
        "{said}"
    );
    assert!(!said.contains("Read configuration"), "{said}");
    std::fs::write(at.join("gw.manifest.json"), "<html>").expect("written");
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("building from the record gw.manifest.json: not as recorded: it is not the record of a build"),
        "{said}"
    );
    assert!(!at.join("cache").exists(), "nothing was opened: {said}");
}

#[test]
fn a_record_of_another_atomos_is_refused_naming_both() {
    let at = project_of("atomos", &["gw"]);
    record(&at, "0.0.1");
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "not as recorded: the record was built by atomos 0.0.1, and this is atomos {}",
            env!("CARGO_PKG_VERSION")
        )),
        "{said}"
    );
}

#[test]
fn a_record_of_another_commit_of_this_version_is_refused_naming_both() {
    let at = project_of("commit", &["gw"]);
    let other = "0123456789abcdef0123456789abcdef01234567";
    recorded_by(&at, env!("CARGO_PKG_VERSION"), Some(other));
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    let this = atomos_version::COMMIT.unwrap_or("a commit it does not know");
    assert!(
        said.contains(&format!(
            "not as recorded: the record was built by atomos {version} of {other}, and this is \
             atomos {version} of {this}",
            version = env!("CARGO_PKG_VERSION")
        )),
        "{said}"
    );
}

#[test]
fn a_record_that_names_no_commit_is_refused_whatever_this_atomos_knows() {
    // Decision 0068: a commit nobody knows cannot be had again.
    let at = project_of("unknown", &["gw"]);
    recorded_by(&at, env!("CARGO_PKG_VERSION"), None);
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "not as recorded: the record names no commit of the atomos {} that built it",
            env!("CARGO_PKG_VERSION")
        )),
        "{said}"
    );
    assert!(!at.join("cache").exists(), "nothing was opened: {said}");
}

#[test]
fn a_configuration_whose_plan_is_not_the_record_s_is_refused_before_anything_is_fetched() {
    let at = project_of("plan", &["gw"]);
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    record(&at, env!("CARGO_PKG_VERSION"));
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    if atomos_version::COMMIT.is_none() {
        // A build stated no revision -- a plain `cargo test` -- holds no
        // record, its own neither, before anything else (decision 0068).
        assert!(
            said.contains("not as recorded: the record names no commit of the atomos"),
            "{said}"
        );
        return;
    }
    assert!(
        said.contains("Hold the plan to the record gw.manifest.json"),
        "{said}"
    );
    // How many steps the plan has is the machine's, and moves with its modules.
    assert!(
        said.contains("building from gw.manifest.json: not as recorded: the plan has ")
            && said.contains(" steps, and the record's 0: "),
        "{said}"
    );
}

/// A program no machine has, which a variable's command names: run, it is
/// an error.
const NO_PROGRAM: &str = "/usr/bin/atomos-no-such-program";

/// The release file the machine `gw`'s variable `release` reads.
const RELEASE: &str = "2.4.1\n";

/// A project of `gw` and `desk` whose every file has a variable a command
/// fills that cannot run -- the project's `branch`, `gw`'s `revision`,
/// `desk`'s `seat` -- and `gw` one a file fills, `release`.
fn of_commands_that_cannot_run(name: &str) -> Workspace {
    let at = project_of(name, &["gw", "desk"]);
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "variables:\n  - name: branch\n    command: [{NO_PROGRAM}, symbolic-ref, HEAD]\n\
             description: \"office on ${{branch}}\"\n{project}"
        ),
    )
    .expect("the project");
    for (machine, variables) in [
        (
            "gw",
            format!(
                "  - name: revision\n    command: [{NO_PROGRAM}, rev-parse, HEAD]\n  - name: \
                 release\n    file: RELEASE\ndescription: \"${{release}} at ${{revision}}\"\n"
            ),
        ),
        (
            "desk",
            format!(
                "  - name: seat\n    command: [{NO_PROGRAM}, seat]\ndescription: seat ${{seat}}\n"
            ),
        ),
    ] {
        let file = at.join(format!("{machine}.atomos.yaml"));
        let written = std::fs::read_to_string(&file).expect("the machine");
        std::fs::write(&file, format!("variables:\n{variables}{written}")).expect("the machine");
    }
    std::fs::write(at.join("RELEASE"), RELEASE).expect("the release");
    at
}

/// The variables of [`of_commands_that_cannot_run`] as a record of `gw`
/// names them: each with its file, a command's by its value, the file's by
/// its SHA-256 `release`.
fn its_variables(release: &str) -> Vec<atomos_engine::manifest::Variable> {
    let variable =
        |file: &str, name: &str, from: String, value| atomos_engine::manifest::Variable {
            file: file.to_owned(),
            name: name.to_owned(),
            from,
            value,
            sha256: None,
        };
    vec![
        variable(
            "atomos.project.yaml",
            "branch",
            format!("{NO_PROGRAM} symbolic-ref HEAD"),
            atomos_json::json!("main"),
        ),
        variable(
            "desk.atomos.yaml",
            "seat",
            format!("{NO_PROGRAM} seat"),
            atomos_json::json!(3),
        ),
        atomos_engine::manifest::Variable {
            sha256: Some(atomos_hexadecimal::encode(
                atomos_cryptography::digest::content(release.as_bytes()),
            )),
            ..variable(
                "gw.atomos.yaml",
                "release",
                "the file RELEASE".to_owned(),
                atomos_json::Value::Null,
            )
        },
        variable(
            "gw.atomos.yaml",
            "revision",
            format!("{NO_PROGRAM} rev-parse HEAD"),
            atomos_json::json!("0123abc"),
        ),
    ]
}

/// Verifies: REQ-BUILD-708, REQ-BUILD-717. Technique: equivalence
/// partitioning over where a variable is declared -- the project's file,
/// the machine's, another machine's -- and over its origin, a command and
/// a file, in a build from no record and from a record naming each.
/// Oracle: Q-328 and REQ-BUILD-717 -- a build from a
/// record runs no command of any file of the project, each taking the
/// record's value, and reads the file, held to the record's SHA-256; the
/// log says each as taken from the record or held to it, and no value;
/// one from no record runs the first command it meets and fails there.
#[test]
fn a_build_from_a_record_runs_no_command_of_any_file_of_the_project() {
    let at = of_commands_that_cannot_run("commands");
    let (ok, said) = build(&at, &["gw.atomos.yaml"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "the variable \"branch\" runs {NO_PROGRAM} symbolic-ref HEAD"
        )),
        "the project's command is run without a record: {said}"
    );
    recorded_with(
        &at,
        (env!("CARGO_PKG_VERSION"), atomos_version::COMMIT),
        its_variables(RELEASE),
    );
    let from_record = ["gw.atomos.yaml", "--from-record", "gw.manifest.json"];
    let (ok, said) = build_with(&at, &["--verbose"], &from_record);
    assert!(!ok, "{said}");
    if atomos_version::COMMIT.is_none() {
        assert!(
            said.contains("not as recorded: the record names no commit of the atomos"),
            "{said}"
        );
        return;
    }
    // Every variable taken or held as the record names it, none run, and
    // each found there by the plan: what the record has no step of is the
    // first thing that differs.
    assert!(
        said.contains("Hold the plan to the record gw.manifest.json")
            && said.contains("building from gw.manifest.json: not as recorded: the plan has "),
        "the variables were resolved from the record: {said}"
    );
    for taken in [
        format!(
            "the variable branch: taken from the record, as {NO_PROGRAM} symbolic-ref HEAD printed it"
        ),
        format!("the variable seat: taken from the record, as {NO_PROGRAM} seat printed it"),
        format!(
            "the variable revision: taken from the record, as {NO_PROGRAM} rev-parse HEAD printed it"
        ),
        "the variable release: read from the file RELEASE, held to the record's SHA-256".to_owned(),
    ] {
        assert!(said.contains(&taken), "{taken}: {said}");
    }
    for value in ["0123abc", "main", "2.4.1"] {
        assert!(
            !said
                .lines()
                .any(|line| line.contains("the variable ") && line.contains(value)),
            "no line says a value: {said}"
        );
    }
    // The file another than the record's build read: refused naming both.
    std::fs::write(at.join("RELEASE"), "2.4.2\n").expect("another release");
    let (ok, said) = build(&at, &from_record);
    assert!(!ok, "{said}");
    assert!(
        said.contains("the variable \"release\" reads the file RELEASE, whose SHA-256 is ")
            && said.contains("and the record's build read one of "),
        "{said}"
    );
    // And a record that names another machine's variable no more: refused
    // at it, where its command would run.
    recorded_with(
        &at,
        (env!("CARGO_PKG_VERSION"), atomos_version::COMMIT),
        its_variables("2.4.2\n")
            .into_iter()
            .filter(|variable| variable.name != "seat")
            .collect(),
    );
    let (ok, said) = build(&at, &from_record);
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "the variable \"seat\" is declared now, and the record has none of that name"
        ),
        "{said}"
    );
}

/// Verifies: REQ-BUILD-717. Technique: equivalence partitioning over a
/// private key's form in a variable -- typed in the machine's file, and
/// printed by a command. Oracle: REQ-BUILD-717 -- every
/// build refuses it, naming the vault, before anything is built.
#[test]
fn a_private_key_in_a_variable_is_refused_by_every_build_naming_the_vault() {
    let at = project_of("keyed", &["gw"]);
    let (begin, end) = ("-----BEGIN", "-----END");
    let key = format!("{begin} PRIVATE KEY-----\nAAAAnot-a-key\n{end} PRIVATE KEY-----\n");
    std::fs::write(at.join("site.key"), &key).expect("the key");
    for variable in [
        format!(
            "    value: {}\n",
            atomos_json::to_string(&key).expect("JSON")
        ),
        format!(
            "    command: [/usr/bin/cat, {}]\n",
            at.join("site.key").display()
        ),
    ] {
        std::fs::write(
            at.join("gw.atomos.yaml"),
            format!(
                "variables:\n  - name: tls\n{variable}description: ${{tls}}\nusers:\n  - name: \
                 nick\n    service: false\n"
            ),
        )
        .expect("the machine");
        let (ok, said) = build(&at, &["gw.atomos.yaml"]);
        assert!(!ok, "{said}");
        assert!(
            said.contains("the variable \"tls\", from ")
                && said.contains("holds a private key")
                && said.contains("atomos vault set <entry>"),
            "{said}"
        );
        assert!(!said.contains("not-a-key"), "the key is not said: {said}");
    }
}

/// Verifies: REQ-BUILD-708. Technique: equivalence partitioning over what a
/// build from a record is given -- an image, which no project's machine
/// is. Oracle: Q-328 and Q-271 -- a record is one machine's of a project,
/// and a build from it is refused, naming the file, before any file of it
/// is read.
#[test]
fn a_build_from_a_record_of_an_image_is_refused_naming_it() {
    let at = project_of("image", &["gw"]);
    record(&at, env!("CARGO_PKG_VERSION"));
    std::fs::write(
        at.join("gw.efi"),
        b"MZ\x00\x01, an image and no configuration",
    )
    .expect("an image");
    // The project's file no reader takes: a build that read it would say so
    // first.
    std::fs::write(at.join("atomos.project.yaml"), "name: [unread\n").expect("written");
    let (ok, said) = build(&at, &["gw.efi", "--from-record", "gw.manifest.json"]);
    assert!(!ok, "{said}");
    if atomos_version::COMMIT.is_none() {
        assert!(
            said.contains("not as recorded: the record names no commit of the atomos"),
            "{said}"
        );
        return;
    }
    assert!(
        said.contains(
            "gw.efi is an image, built already: a record is one machine's of a project, and a \
             build from it builds that machine again (Q-328)"
        ),
        "{said}"
    );
}

#[test]
fn a_record_is_of_one_machine_and_a_build_of_several_is_refused() {
    let at = project_of("several", &["gw", "desk"]);
    record(&at, env!("CARGO_PKG_VERSION"));
    let (ok, said) = build(&at, &["--from-record", "gw.manifest.json"]);
    assert!(!ok, "{said}");
    if atomos_version::COMMIT.is_none() {
        // The record is read, and held to this atomos, before the project
        // is (Q-328): a build stated no revision -- a plain `cargo test` --
        // holds no record, before it counts the machines (decision 0068).
        assert!(
            said.contains("not as recorded: the record names no commit of the atomos"),
            "{said}"
        );
        return;
    }
    assert!(
        said.contains("--from-record names one machine's record, and this builds 2 of them"),
        "{said}"
    );
}
