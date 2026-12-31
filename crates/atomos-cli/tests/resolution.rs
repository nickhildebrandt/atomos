// SPDX-License-Identifier: Apache-2.0

//! A command reads its project once (CONTRIBUTING §14b, decision 0016),
//! through the binary: whatever the number of machines it is about, each
//! `command:` variable of the project's file and of every machine's file
//! runs once in a run of a command that builds an image -- `atomos build`,
//! `test`, `install`, `publish` -- and in no run of any other (R139-7,
//! REQ-CONFIG-724): `validate`, `validate --plan`, `diff` on either side,
//! `doc` and `lock update` start no process for one, and say it as a
//! command's value not run here.
//!
//! The library's own tests ask every way a command asks of its project;
//! these ask the commands a person runs.

#[expect(
    dead_code,
    reason = "the project directory, its copy, the stand-in program and `run` alone"
)]
mod common;

use std::path::Path;

use common::{Workspace, run, runs_of};

/// `variables` declaring `name`, whose command makes a file of its own in
/// `runs/<runs>` beside the file -- `mktemp`, which makes one each time it
/// runs and says its name: a value that moves each time -- that directory
/// made.
fn counted_variable(at: &Path, name: &str, runs: &str) -> String {
    std::fs::create_dir_all(at.join("runs").join(runs)).expect("made");
    format!("variables:\n  - name: {name}\n    command: [/usr/bin/mktemp, -p, runs/{runs}]\n")
}

/// A project of `machines`, the project's file declaring `stamp` and each
/// machine's file `own`, both [`counted_variable`], each machine's description
/// saying both.
fn counting(test: &str, machines: &[&str]) -> Workspace {
    let at = Workspace::new(&format!("resolution-{test}"));
    let project = at.join("atomos.project.yaml");
    let entries = machines
        .iter()
        .map(|machine| format!("  - name: {machine}\n    instances: one\n"))
        .collect::<Vec<_>>()
        .concat();
    std::fs::write(
        &project,
        format!(
            "name: counted\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n\
             {entries}"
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
    // Their choices first: what writes them reads the files without their
    // variables' values, which a `${name}` in them needs.
    atomos_config::recommended::write(&at).expect("their choices written");
    let mut yaml = std::fs::read_to_string(&project).expect("the project");
    yaml.push_str(&counted_variable(&at, "stamp", "project"));
    std::fs::write(&project, yaml).expect("its variable");
    for machine in machines {
        let file = at.join(format!("{machine}.atomos.yaml"));
        let mut yaml = std::fs::read_to_string(&file).expect("the machine");
        yaml.push_str(&counted_variable(&at, "own", machine));
        yaml.push_str("description: \"${stamp} ${own}\"\n");
        std::fs::write(&file, yaml).expect("its variable");
    }
    at
}

/// That every command of the project in `at` ran once, `machines`' and the
/// project's, after `run`.
fn each_ran_once(at: &Path, machines: &[&str], run: &str) {
    commands_ran(at, (1, machines), run);
}

/// That no command of the project in `at` ran, `machines`' nor the
/// project's, after `run`.
fn none_ran(at: &Path, machines: &[&str], run: &str) {
    commands_ran(at, (0, machines), run);
}

/// That every command of the project in `at` ran `times` times, the
/// project's and each of `machines`', after `run`.
fn commands_ran(at: &Path, (times, machines): (usize, &[&str]), run: &str) {
    assert_eq!(
        runs_of(at, "project"),
        times,
        "the project's, {run} of {machines:?}"
    );
    for machine in machines {
        assert_eq!(
            runs_of(at, machine),
            times,
            "{machine}'s, {run} of {machines:?}"
        );
    }
}

/// Verifies: REQ-CONFIG-724, REQ-BUILD-717. Technique: partition over the
/// number of a project's machines -- one, two, many -- validated together,
/// with its plan and without. Oracle: R139-7's rule -- a command that
/// builds no image runs no variable's command: none ran; every machine's
/// summary says the project's variable and its own as a command's value
/// not run here, naming its program and arguments, and never a value.
#[test]
fn validate_runs_no_variable_s_command_and_says_each_as_not_run_however_many_machines_it_reads() {
    for machines in [&["gw"][..], &["gw", "nas"], &["a", "b", "c", "d", "e"]] {
        for plan in [None, Some("--plan")] {
            let at = counting(&format!("validate-{}", machines.len()), machines);
            let arguments: Vec<&str> = std::iter::once("validate").chain(plan).collect();
            let (ok, said) = run(&at, &arguments, &[]);
            assert!(ok, "{said}");
            none_ran(&at, machines, "validate");
            for (name, runs) in [("stamp", "project"), ("own", "")] {
                // A row of the table by its first column, never a line
                // another row's text wraps onto, which may begin with the
                // same word.
                let rows: Vec<&str> = said
                    .lines()
                    .filter_map(|line| line.strip_prefix("\u{2502} "))
                    .filter(|row| row.starts_with(&format!("{name} ")))
                    .collect();
                assert_eq!(rows.len(), machines.len(), "{name}: {said}");
                assert!(
                    rows.iter().all(|row| row.contains(&format!(
                        "a command's value, not run here: /usr/bin/mktemp -p runs/{runs}"
                    ))),
                    "{name} said as not run, by its program and arguments: {said}"
                );
            }
        }
    }
}

/// Verifies: REQ-CONFIG-724. Technique: partition over the commands that
/// read a project to show or compare it -- `validate --plan`, `diff` with
/// the command in the baseline only, in the project only and in both, and
/// `doc show`. Oracle: R139-7's rule -- whoever builds no image runs none:
/// no command ran, on either side of a comparison; each went through, the
/// plan saying a key the value feeds as made at the build, the comparison
/// of two sides that both hold the value saying what it feeds as depending
/// on it, and a command declared on one side alone said as a command of
/// the variables -- what it feeds there changed whatever it prints, as
/// the other side has none.
#[test]
fn a_command_that_builds_no_image_runs_no_variable_s_command_on_either_side() {
    const DEPENDING: &str = "Depending on a command's value, not run here";
    const DECLARED: &str = "Commands of variables";
    let machines = ["gw", "nas"];
    let at = counting("shown", &machines);
    let plain = Workspace::new("resolution-plain");
    common::copied(&at, &plain);
    for file in ["atomos.project.yaml", "gw.atomos.yaml", "nas.atomos.yaml"] {
        let text = std::fs::read_to_string(plain.join(file)).expect("read");
        let kept: String = text
            .split_inclusive('\n')
            .take_while(|line| !line.starts_with("variables:"))
            .collect();
        std::fs::write(plain.join(file), kept).expect("written");
    }
    let baseline = |side: &Path| side.display().to_string();
    let words = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    for (case, arguments, says) in [
        (
            "validate --plan",
            words(&["validate", "--plan"]),
            &["at the build"][..],
        ),
        (
            "diff, the command on both sides",
            words(&["diff", "--baseline", &baseline(&at)]),
            &[DEPENDING][..],
        ),
        (
            "diff, the command in the project only",
            words(&["diff", "--baseline", &baseline(&plain)]),
            &[DECLARED][..],
        ),
        ("doc show", words(&["doc", "show", "-p", "."]), &[][..]),
    ] {
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(ok, "{case}: {said}");
        for says in says {
            assert!(said.contains(says), "{case} says {says:?}: {said}");
        }
        none_ran(&at, &machines, case);
    }
    let (ok, said) = run(
        &plain,
        &["diff".to_owned(), "--baseline".to_owned(), baseline(&at)],
        &[],
    );
    assert!(ok, "{said}");
    assert!(said.contains(DECLARED), "the baseline's command: {said}");
    none_ran(&at, &machines, "diff, the command in the baseline only");
}

/// Verifies: REQ-CONFIG-724. Technique: one project whose every file's
/// variable is a command, raised. Oracle: the coordinator's rule
/// (D-20261230-0800) -- `atomos lock update` runs a command only for a
/// value it fetches with itself, and fetches with none a configuration
/// gives: none ran, and the raise is refused before anything is made,
/// naming the variable and `atomos build`.
#[test]
fn a_raise_runs_no_variable_s_command_and_refuses_one_it_has_no_value_of_naming_the_build() {
    let machines = ["gw"];
    let at = counting("raise", &machines);
    let (ok, said) = run(&at, &["--yes", "lock", "update", "--cache", "cache"], &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("\"stamp\" is a command's value, not run here")
            && said.contains("`atomos build` runs /usr/bin/mktemp -p runs/project"),
        "{said}"
    );
    assert!(!at.join("cache").exists(), "nothing was made: {said}");
    none_ran(&at, &machines, "lock update");
}

/// Verifies: REQ-CONFIG-724. Technique: partition over the commands that
/// build an image, each of one machine stopped where it can go no further
/// here -- `test` at an init not there, `install` past the machine's file,
/// at disks its settings name none of, `publish` at the administrator's key,
/// which it asks for before the machine's file is read. Oracle: R139-7's
/// rule -- whoever builds an image runs the commands, its grant taken before
/// the project is read: each command of a file read ran once, and the
/// machine's not at all where its file was not read.
#[test]
fn every_command_that_builds_an_image_runs_each_variable_s_command_once() {
    for (case, arguments, read) in [
        (
            "test",
            &["--yes", "test", "gw.atomos.yaml", "--cache", "cache"][..],
            &["gw"][..],
        ),
        (
            "install",
            &[
                "--yes",
                "install",
                "gw.atomos.yaml",
                "--settings",
                "gw.settings.yaml",
            ],
            &["gw"],
        ),
        (
            "publish",
            &[
                "--yes",
                "publish",
                "gw.atomos.yaml",
                "--at",
                "192.0.2.1",
                "--settings",
                "gw.settings.yaml",
            ],
            &[],
        ),
    ] {
        let at = counting(&format!("built-{case}"), &["gw"]);
        std::fs::write(at.join("gw.settings.yaml"), "hostname: gw\n").expect("its settings");
        let programs = common::stand_ins_but(&at, &["atomos-init"]);
        let given: Vec<&str> = arguments
            .iter()
            .copied()
            .chain(["--programs", &programs])
            .collect();
        let (ok, said) = run(&at, &given, &[]);
        assert!(!ok, "{case}: {said}");
        each_ran_once(&at, read, &format!("{case}, which said: {said}"));
        if read.is_empty() {
            assert_eq!(runs_of(&at, "gw"), 0, "{case}, which said: {said}");
        }
    }
}

/// Verifies: REQ-CONFIG-724. Technique: `install --image` and `publish
/// --image`, each given an image built already with its record beside it,
/// which names each command's value. Oracle: the coordinator's ruling 1 of
/// 2026-12-31 on the review's decision 2, (a) -- a command given an image
/// builds nothing and reads its project with the values the image's build
/// had, from the record beside it (Q-328): no variable's command runs,
/// none is refused, and the command goes on to the image it was given.
#[test]
fn a_command_given_an_image_runs_no_variable_s_command() {
    for (case, arguments) in [
        (
            "install",
            &[
                "--yes",
                "install",
                "gw.atomos.yaml",
                "--image",
                "gw.efi",
                "--settings",
                "gw.settings.yaml",
            ][..],
        ),
        (
            "publish",
            &[
                "--yes",
                "publish",
                "gw.atomos.yaml",
                "--image",
                "gw.efi",
                "--at",
                "192.0.2.1",
            ][..],
        ),
    ] {
        let at = counting(&format!("image-{case}"), &["gw"]);
        std::fs::write(at.join("gw.settings.yaml"), "hostname: gw\n").expect("its settings");
        std::fs::write(at.join("gw.efi"), "MZ, no UKI").expect("an image");
        let variable = |file: &str, name: &str, runs: &str| {
            atomos_json::json!({
                "file": file,
                "name": name,
                "from": format!("/usr/bin/mktemp -p runs/{runs}"),
                "value": format!("{name}, as built"),
                "sha256": null,
            })
        };
        let record = atomos_json::json!({
            "built": "2026-12-31T12:00:00Z",
            "variables": [
                variable("atomos.project.yaml", "stamp", "project"),
                variable("gw.atomos.yaml", "own", "gw"),
            ],
        });
        std::fs::write(at.join("gw.manifest.json"), record.to_string()).expect("its record");
        let programs = common::stand_ins_but(&at, &["atomos-init"]);
        let given: Vec<&str> = arguments
            .iter()
            .copied()
            .chain(["--programs", &programs])
            .collect();
        let (ok, said) = run(&at, &given, &[]);
        assert!(!ok, "{case}: {said}");
        none_ran(&at, &["gw"], &format!("{case}, which said: {said}"));
        assert!(
            !said.contains("the variable \""),
            "{case}: every value taken from the record: {said}"
        );
    }
}

/// Verifies: REQ-BUILD-696, REQ-CONFIG-724. Technique: partition over how
/// a command names the project in the working directory -- not at all, by
/// its directory, by its file -- where the velocity brake keeps a record,
/// whose alerts every command says first, reading the project's limits.
/// Oracle: §14b and decision 0097: the alerts are said; they read the
/// project's file for its limits, and no machine's -- and neither they nor
/// `validate`, which builds no image, run a variable's command (R139-7).
#[test]
fn a_project_with_a_brake_s_record_runs_no_variable_s_command_in_a_validate() {
    let machines = ["gw", "nas"];
    for (case, named) in [
        ("none", None),
        ("directory", Some(".")),
        ("file", Some("atomos.project.yaml")),
    ] {
        let at = counting(&format!("brake-{case}"), &machines);
        let records = at.join("atomos.project.brake");
        std::fs::create_dir(&records).expect("the records");
        std::fs::write(records.join("gw.record"), "a record changed by hand\n").expect("written");
        let arguments: Vec<&str> = std::iter::once("validate").chain(named).collect();
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(ok, "{said}");
        assert!(said.contains("was changed by hand"), "the alert: {said}");
        none_ran(&at, &machines, &format!("validate, named by {case}"));
    }
}

/// Verifies: REQ-BUILD-696. Technique: partition over what a build is
/// given -- the project, every machine of it; one machine of several by its
/// file -- each a build that reads every machine and stops before it
/// fetches anything, at a program not there. Oracle: §14b: each file's
/// command ran once in the run, whatever of the project the build read.
#[test]
fn a_build_runs_each_variable_s_command_once_however_many_machines_it_reads() {
    let machines = ["gw", "nas", "printer"];
    for (case, file) in [("every", None), ("one", Some("nas.atomos.yaml"))] {
        let at = counting(&format!("build-{case}"), &machines);
        // Every program its modules may run, and the init not there.
        let programs = common::stand_ins_but(&at, &["atomos-init"]);
        let given: Vec<&str> = ["--yes", "build"]
            .into_iter()
            .chain(file)
            .chain(["--programs", &programs, "--cache", "cache"])
            .collect();
        let (ok, said) = run(&at, &given, &[]);
        assert!(!ok, "{said}");
        assert!(
            said.contains("atomos-init is not in"),
            "it stopped at its init: {said}"
        );
        assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
        each_ran_once(&at, &machines, &format!("build of {case}"));
    }
}

/// The project of one machine, `gw`, of [`counting`], its user's `uid`
/// the value of its own variable -- a command's -- and `more` its file's
/// last lines.
fn uid_of_a_command(test: &str, more: &str) -> Workspace {
    let at = counting(test, &["gw"]);
    let file = at.join("gw.atomos.yaml");
    let written = std::fs::read_to_string(&file).expect("the machine");
    let written = written.replacen(
        "    service: false\n",
        "    service: false\n    uid: ${own}\n",
        1,
    );
    std::fs::write(&file, format!("{written}{more}")).expect("written");
    at
}

/// Verifies: REQ-CONFIG-724. Technique: one machine whose user's `uid`, a
/// number, is a command's value, validated. Oracle: R139-7's form (b) --
/// a refusal at a value not run waits for the build, said with the
/// variable and the check, and the command passes where nothing else
/// refuses; the machine's remaining checks wait with it.
#[test]
fn a_refusal_at_a_value_not_run_waits_for_the_build_and_validate_passes() {
    let at = uid_of_a_command("waiting", "");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    assert!(said.contains("Configuration waits for the build"), "{said}");
    assert!(
        said.contains("waits-for-the-build") && said.contains("`${own}`"),
        "the check that waits, with its variable: {said}"
    );
    assert!(said.contains("users.uid"), "the field: {said}");
    none_ran(&at, &["gw"], "validate");
}

/// Verifies: REQ-CONFIG-724. Technique: a project of two machines, the
/// user's `uid` of one a command's value -- its file waits whole -- the
/// other's plan shown, as `validate --plan` with a SARIF report shows it
/// and `diff` compares it, each reading that machine again with the other
/// stand-in. Oracle: the review of 2026-12-31, finding 4 -- the reading
/// again finds the waiting machine's refusal once more, quoting the other
/// stand-in: each refusal that waits is said once and written once, as
/// read first, and never as read again.
#[test]
fn a_refusal_that_waits_is_said_once_where_the_project_is_read_again() {
    let at = counting("once", &["gw", "files"]);
    let file = at.join("files.atomos.yaml");
    let written = std::fs::read_to_string(&file).expect("the machine");
    std::fs::write(
        &file,
        written.replacen(
            "    service: false\n",
            "    service: false\n    uid: ${own}\n",
            1,
        ),
    )
    .expect("written");
    let noted = |said: &str| said.matches("[waits-for-the-build]").count();
    // None quoting the other stand-in, which the reading again puts in.
    let again = |said: &str| {
        said.lines()
            .any(|line| line.contains("[waits-for-the-build]") && line.contains("[own: "))
    };
    let (ok, said) = run(
        &at,
        &["validate", "--plan", "--report", "sarif=findings.sarif"],
        &[],
    );
    assert!(ok, "{said}");
    assert_eq!(noted(&said), 1, "said once: {said}");
    assert!(!again(&said), "{said}");
    let log: atomos_json::Value = atomos_json::from_slice(
        &std::fs::read(at.join("findings.sarif")).expect("the report written"),
    )
    .expect("JSON");
    let written: Vec<String> = log["runs"][0]["results"]
        .as_array()
        .expect("a list of results")
        .iter()
        .filter(|result| result["ruleId"] == "waits-for-the-build")
        .map(|result| result["message"]["text"].to_string())
        .collect();
    assert!(
        written.len() == 1 && !written[0].contains("[own: "),
        "written once, as read first: {log}"
    );
    let baseline = at.display().to_string();
    let (ok, said) = run(&at, &["diff", "--baseline", &baseline], &[]);
    assert!(ok, "{said}");
    assert!(
        noted(&said) > 0 && !again(&said),
        "said by diff as read first: {said}"
    );
    none_ran(&at, &["gw", "files"], "validate and diff");
}

/// Verifies: REQ-CONFIG-724. Technique: partition over what the subject of
/// a project's acknowledgement that no finding answers is named like,
/// beside a machine whose file waits whole for the build -- the machine
/// that waits, the machine that does not, no machine. Oracle: the
/// coordinator's ruling 1 of 2026-12-31 on the review's decision 7 and the
/// interdiff review's finding 1 -- `clients-not-isolated`'s subject is a
/// network, never a machine, so that none is held to one machine's checks:
/// while any check waited, none is refused as answering nothing, a
/// network named like the machine that did not wait included.
#[test]
fn a_subject_named_like_a_machine_that_did_not_wait_is_not_held_while_a_check_waited() {
    let at = counting("acknowledged", &["gw", "files"]);
    let file = at.join("gw.atomos.yaml");
    let written = std::fs::read_to_string(&file).expect("the machine");
    std::fs::write(
        &file,
        written.replacen(
            "    service: false\n",
            "    service: false\n    uid: ${own}\n",
            1,
        ),
    )
    .expect("written");
    let project = at.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&project).expect("the project");
    let acknowledged = |subject: &str| {
        format!(
            "  - warning: clients-not-isolated\n    subject: {subject}\n    because: the office's \
             own\n"
        )
    };
    std::fs::write(
        &project,
        format!(
            "{written}acknowledge:\n{}{}{}",
            acknowledged("files"),
            acknowledged("gw"),
            acknowledged("lan")
        ),
    )
    .expect("its acknowledgements");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    assert!(said.contains("Configuration waits for the build"), "{said}");
    assert!(
        !said.contains("\"clients-not-isolated\" of \""),
        "the machine that did not wait, the machine that waited, no machine: {said}"
    );
    none_ran(&at, &["gw", "files"], "validate");
}

/// Verifies: REQ-CONFIG-724, REQ-CONFIG-714. Technique: a project of two
/// machines, the user's `uid` of one a command's value, the other validated
/// alone. Oracle: R139-7's form (b) beside the reading of one machine
/// (archreview-r82 R82-12) -- the refusal at the value not run waits for
/// the build, said with its variable, and is no refusal of the other
/// machine's file: the machine asked holds, and nothing says that file is
/// refused.
#[test]
fn a_refusal_that_waits_in_another_machine_s_file_is_no_refusal_of_it() {
    let at = counting("elsewhere", &["gw", "files"]);
    let file = at.join("files.atomos.yaml");
    let written = std::fs::read_to_string(&file).expect("the machine");
    std::fs::write(
        &file,
        written.replacen(
            "    service: false\n",
            "    service: false\n    uid: ${own}\n",
            1,
        ),
    )
    .expect("written");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("waits-for-the-build") && said.contains("`${own}`"),
        "the refusal that waits, with its variable: {said}"
    );
    assert!(
        !said.contains(atomos_config::warnings::ANOTHER_MACHINE_REFUSED.id),
        "no refusal of the other's file: {said}"
    );
    none_ran(&at, &["gw", "files"], "validate");
}

/// Verifies: REQ-CLI-131, REQ-CONFIG-724. Technique: one machine whose
/// user's `uid` is a command's value, validated with a SARIF report asked
/// for. Oracle: R139-7's form (b) and decision 0281 R9 -- the refusal that
/// waits is written as it is said: `waits-for-the-build`, a note at the
/// line its value stands at, never an error, in a run that held.
#[test]
fn a_refusal_that_waits_is_written_as_sarif_a_note_at_its_line() {
    let at = uid_of_a_command("sarif", "");
    let (ok, said) = run(&at, &["validate", "--report", "sarif=findings.sarif"], &[]);
    assert!(ok, "{said}");
    let log: atomos_json::Value = atomos_json::from_slice(
        &std::fs::read(at.join("findings.sarif")).expect("the report written"),
    )
    .expect("JSON");
    let run = &log["runs"][0];
    assert_eq!(run["invocations"][0]["executionSuccessful"], true, "{log}");
    let results = run["results"].as_array().expect("a list of results");
    let waits: Vec<&atomos_json::Value> = results
        .iter()
        .filter(|result| result["ruleId"] == "waits-for-the-build")
        .collect();
    assert_eq!(waits.len(), 1, "{log}");
    assert_eq!(waits[0]["level"], "note", "{log}");
    let location = &waits[0]["locations"][0]["physicalLocation"];
    assert_eq!(
        location["artifactLocation"]["uri"], "gw.atomos.yaml",
        "{log}"
    );
    let file = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("the machine");
    let line = file
        .lines()
        .position(|line| line.trim_start() == "uid: ${own}")
        .expect("its uid");
    assert_eq!(location["region"]["startLine"], line + 1, "{log}");
    assert!(
        results.iter().all(|result| result["level"] != "error"),
        "nothing refused: {log}"
    );
}

/// Verifies: REQ-CONFIG-724. Technique: one machine with a refusal at a
/// value not run beside one at a key nobody knows. Oracle: R139-7's form
/// (b) -- every other refusal stands as before: the command fails with
/// it, and the one that waits is said waiting.
#[test]
fn a_refusal_beside_one_that_waits_stands_and_fails_the_command() {
    let at = uid_of_a_command("standing", "nonsense: 1\n");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("nonsense"), "the refusal that stands: {said}");
    assert!(
        said.contains("waits-for-the-build"),
        "and the one that waits: {said}"
    );
    none_ran(&at, &["gw"], "validate");
}

/// Verifies: REQ-CONFIG-724. Technique: one machine whose variable names a
/// program that is not there, validated and built. Oracle: R139-7 -- a
/// command never started is not refused by `validate`; the build, which
/// starts it, refuses it as one that could not be started.
#[test]
fn a_program_that_is_not_there_is_refused_by_the_build_alone() {
    let at = counting("absent", &["gw"]);
    let file = at.join("gw.atomos.yaml");
    let text = std::fs::read_to_string(&file)
        .expect("the machine")
        .replacen("/usr/bin/mktemp", "/usr/bin/atomos-no-such-program", 1);
    std::fs::write(&file, text).expect("written");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    let programs = common::stand_ins_but(&at, &["atomos-init"]);
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("/usr/bin/atomos-no-such-program") && said.contains("could not be started"),
        "{said}"
    );
}

/// A project of one machine, `machine`, in `at`: the project's file and the
/// machine's as `written` writes them, their choices written, then each
/// given what `added` adds -- variables and what uses them, which reading
/// the files for their choices would refuse -- the project's line
/// beginning as an added one begins written over by it.
fn a_project(
    at: &Path,
    machine: &str,
    written: (&str, &str),
    (to_the_project, to_the_machine): (&str, &str),
) {
    let project = at.join("atomos.project.yaml");
    let file = at.join(format!("{machine}.atomos.yaml"));
    std::fs::write(&project, written.0).expect("a project");
    std::fs::write(&file, written.1).expect("a machine");
    atomos_config::recommended::write(at).expect("their choices written");
    for (path, added) in [(&project, to_the_project), (&file, to_the_machine)] {
        let text = std::fs::read_to_string(path).expect("written");
        let keys: Vec<&str> = added
            .lines()
            .filter_map(|line| line.split_once(':').map(|(key, _)| key))
            .filter(|key| !key.starts_with(' '))
            .collect();
        let kept: String = text
            .split_inclusive('\n')
            .filter(|line| !keys.iter().any(|key| line.starts_with(&format!("{key}:"))))
            .collect();
        std::fs::write(path, format!("{kept}{added}")).expect("added");
    }
}

/// A project of one site and one network, of the machine `gw`.
const OF_GW: &str = "name: waits\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - \
                     name: lan\n    internet: none\nmachines:\n  - name: gw\n    instances: one\n";

/// A variable `name`, whose command leaves the file `ran` beside the file
/// where it runs.
fn marking(name: &str) -> String {
    format!("variables:\n  - name: {name}\n    command: [/usr/bin/touch, ran]\n")
}

/// Verifies: REQ-CONFIG-724. Technique: partition over where a command's
/// value stands that no reading takes as the field's -- the project's own
/// file, a machine's file -- read by `validate` and by `diff`, as its
/// answer to a person and as `--json`. Oracle: R139-7 -- nothing ran; a
/// project's file that waits is said as waiting, every machine with it,
/// nothing compared and nothing failed; a machine's file that waits leaves
/// the project's checks that read it named as not made.
#[test]
fn a_file_that_waits_whole_is_said_and_nothing_it_holds_is_judged() {
    let at = Workspace::new("resolution-waits-project");
    a_project(
        &at,
        "gw",
        (OF_GW, ""),
        (&format!("language: ${{flag}}\n{}", marking("flag")), ""),
    );
    let plain = Workspace::new("resolution-waits-plain");
    a_project(&plain, "gw", (OF_GW, ""), ("", ""));
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Configuration waits for the build")
            && said.contains("the project")
            && said.contains("`${flag}`"),
        "{said}"
    );
    let baseline = plain.display().to_string();
    let (ok, said) = run(&at, &["diff", "--baseline", &baseline], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Changes not compared") && said.contains("`${flag}`"),
        "{said}"
    );
    let (ok, said) = run(&at, &["diff", "--json", "--baseline", &baseline], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("\"waits\"") && said.contains("`${flag}`"),
        "{said}"
    );
    assert!(!at.join("ran").exists(), "nothing ran");

    let at = Workspace::new("resolution-waits-machine");
    a_project(
        &at,
        "gw",
        (OF_GW, ""),
        (
            "",
            &format!("packages: ${{packages}}\n{}", marking("packages")),
        ),
    );
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("The project's checks not made")
            && said.contains("the workloads' findings, the workloads' observation plan"),
        "{said}"
    );
    assert!(!at.join("ran").exists(), "nothing ran");
}

/// Verifies: REQ-CONFIG-724. Technique: error guessing -- a refusal past
/// the reading of a machine of a project one of whose values is a
/// command's not run: a source the build cannot read, beside it; and a
/// workload's security document not there, in a project's file. Oracle:
/// R139-7 -- a refusal at no value not run stands, whatever waits: each is
/// refused, and validate fails.
#[test]
fn a_refusal_at_no_value_not_run_stands_beside_one_that_waits() {
    let at = Workspace::new("resolution-socket");
    a_project(
        &at,
        "gw",
        (OF_GW, "files:\n  - from: ./motd\n    to: /etc/motd\n"),
        (
            "",
            &format!("description: ${{about}}\n{}", marking("about")),
        ),
    );
    // Bound through the directory's open descriptor, as its path may be
    // longer than a socket's address holds (108 bytes).
    let open = std::fs::File::open(&*at).expect("the directory opened");
    let _socket = std::os::unix::net::UnixListener::bind(format!(
        "/proc/self/fd/{}/motd",
        std::os::fd::AsRawFd::as_raw_fd(&open)
    ))
    .expect("a socket");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("not a file, a directory or a link"), "{said}");
    assert!(!at.join("ran").exists(), "nothing ran");

    let at = Workspace::new("resolution-documents");
    let digest = format!("sha256:{}", "ab".repeat(32));
    a_project(
        &at,
        "alpha",
        (
            &format!(
                "name: office\ndomain: office.example.com\nsites:\n  - name: here\n    \
                 timezone: UTC\nnetworks:\n  - name: lan\n    internet: none\nmachines:\n  - name: alpha\n    \
                 instances: one\nworkloads:\n  - name: shop\n    \
                 image: registry.example.org/shop@{digest}\n    memory: 64MiB\n    \
                 minimum_replicas: 1\n    maximum_replicas: 1\n    security_documents:\n      - ./absent.cdx.json\n"
            ),
            "",
        ),
        (
            "",
            &format!("description: ${{about}}\n{}", marking("about")),
        ),
    );
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("workloads.security_documents"), "{said}");
    assert!(!at.join("ran").exists(), "nothing ran");
}
