// SPDX-License-Identifier: Apache-2.0

//! `atomos build --from-record`, through the binary: a build from an earlier
//! build's record (Q-328) is refused before anything is fetched where the
//! record is none, another atomos built it, or the configuration is not the
//! one it is of. What it takes of the archive is the engine's, tested there
//! against snapshot.debian.org's fixtures.

#[expect(
    dead_code,
    reason = "the project directory alone: this target runs nothing through `run`"
)]
mod common;

use std::path::Path;
use std::process::Command;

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
    // What passes for the init, for a build refused before it fetches
    // anything.
    std::fs::write(at.join("program"), common::a_static_program()).expect("a program");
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
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    let held = atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32], [2; 16])
        .expect("held");
    let version = "20261209T0130Z";
    let moment = atomos_engine::moment::of_version(version).expect("a version");
    let record = atomos_engine::manifest::Manifest {
        atomos,
        commit: commit.map(str::to_owned),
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
    let produced = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .env(
            "ATOMOS_ADMIN_KEY",
            concat!(
                env!("CARGO_TARGET_TMPDIR"),
                "/recorded-administrator/id_atomos"
            ),
        )
        .args(["--yes", "build"])
        .args(arguments)
        .args(["--init", "program", "--cache", "cache"])
        .current_dir(at)
        .output()
        .expect("the binary this test was built beside");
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
    assert!(
        said.contains(
            "building from gw.manifest.json: not as recorded: the plan has 18 steps, and the \
             record's 0"
        ),
        "{said}"
    );
}

#[test]
fn a_record_that_names_a_base_image_is_refused_as_one_of_other_inputs() {
    // Written before Q-375, when every image started from one.
    let at = project_of("based", &["gw"]);
    record(&at, env!("CARGO_PKG_VERSION"));
    let written = at.join("gw.manifest.json");
    let mut based: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&written).expect("the record"))
            .expect("JSON");
    based["base"] = serde_json::json!({
        "reference": "debian:trixie-slim",
        "digest": format!("sha256:{}", "c".repeat(64)),
    });
    std::fs::write(&written, based.to_string()).expect("a record");
    let (ok, said) = build(
        &at,
        &["gw.atomos.yaml", "--from-record", "gw.manifest.json"],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("written before Q-375"), "{said}");
    assert!(!at.join("cache").exists(), "nothing was opened: {said}");
}

#[test]
fn a_record_is_of_one_machine_and_a_build_of_several_is_refused() {
    let at = project_of("several", &["gw", "desk"]);
    record(&at, env!("CARGO_PKG_VERSION"));
    let (ok, said) = build(&at, &["--from-record", "gw.manifest.json"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("--from-record names one machine's record, and this builds 2 of them"),
        "{said}"
    );
}
