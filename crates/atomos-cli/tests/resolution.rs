// SPDX-License-Identifier: Apache-2.0

//! A command reads its project once (CONTRIBUTING §14b, decision 0016),
//! through the binary: whatever the number of machines it is about, each
//! `command:` variable of the project's file and of every machine's file
//! runs once in a run of `atomos validate` and once in a run of
//! `atomos build`, and every machine is said with the one value its
//! variable was filled with.
//!
//! The library's own tests ask every way a command asks of its project;
//! these ask the commands a person runs.

#[expect(
    dead_code,
    reason = "the project directory, the stand-in program and `run` alone"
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
    assert_eq!(
        runs_of(at, "project"),
        1,
        "the project's, {run} of {machines:?}"
    );
    for machine in machines {
        assert_eq!(
            runs_of(at, machine),
            1,
            "{machine}'s, {run} of {machines:?}"
        );
    }
}

/// The values `said` shows for the variable `name`, one for each summary
/// that says it: the rows of the summaries' Variables sections, and of the
/// project's own.
fn values_shown<'s>(said: &'s str, name: &str) -> Vec<&'s str> {
    said.lines()
        .filter_map(|line| {
            line.trim_start_matches(['\u{2502}', ' '])
                .strip_prefix(name)?
                .split_whitespace()
                .next()
        })
        .collect()
}

/// Verifies: REQ-BUILD-696. Technique: partition over the number of a
/// project's machines -- one, two, many -- validated together. Oracle:
/// §14b's "every variable is resolved once": each file's command ran once;
/// brief item 2 and Q-617, "said once": the project's value is shown once
/// -- in the one machine's summary, or in a summary of the project's where
/// there are more -- and each machine's own value once, in its own.
#[test]
fn validate_runs_each_variable_s_command_once_however_many_machines_it_reads() {
    for machines in [&["gw"][..], &["gw", "nas"], &["a", "b", "c", "d", "e"]] {
        let at = counting(&format!("validate-{}", machines.len()), machines);
        let (ok, said) = run(&at, &["validate"], &[]);
        assert!(ok, "{said}");
        each_ran_once(&at, machines, "validate");
        let stamps = values_shown(&said, "stamp");
        assert!(
            stamps.len() == 1 && stamps[0].starts_with("runs/project/tmp."),
            "{said}"
        );
        assert_eq!(
            said.contains("Variables of"),
            machines.len() > 1,
            "the project's own summary: {said}"
        );
        let own = values_shown(&said, "own");
        assert_eq!(own.len(), machines.len(), "{said}");
        for machine in machines {
            assert_eq!(
                own.iter()
                    .filter(|value| value.starts_with(&format!("runs/{machine}/tmp.")))
                    .count(),
                1,
                "{machine}'s own: {said}"
            );
        }
    }
}

/// Verifies: REQ-BUILD-696. Technique: partition over how a command names
/// the project in the working directory -- not at all, by its directory, by
/// its file -- where the velocity brake keeps a record, whose alerts every
/// command says first, reading the project's limits. Oracle: §14b and
/// decision 0097 (the fix round's finding 2): the alerts are said, and each
/// file's command ran once in the run all the same.
#[test]
fn a_project_with_a_brake_s_record_runs_its_commands_once_a_command() {
    let machines = ["gw", "nas"];
    for (case, named) in [
        ("none", None),
        ("directory", Some(".")),
        ("file", Some("atomos.project.yaml")),
    ] {
        let at = counting(&format!("brake-{case}"), &machines);
        let records = at.join("atomos.project.brake");
        std::fs::create_dir(&records).expect("the records");
        std::fs::write(records.join("gw.ledger"), "a record changed by hand\n").expect("written");
        let arguments: Vec<&str> = std::iter::once("validate").chain(named).collect();
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(ok, "{said}");
        assert!(said.contains("was changed by hand"), "the alert: {said}");
        each_ran_once(&at, &machines, &format!("validate, named by {case}"));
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
        std::fs::write(at.join("program"), common::a_static_program()).expect("a program");
        let (ok, said) = run(
            &at,
            &common::stood_in("build", file, &[common::NO_INIT]),
            &[],
        );
        assert!(!ok, "{said}");
        assert!(said.contains("not-there"), "it stopped at its init: {said}");
        assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
        each_ran_once(&at, &machines, &format!("build of {case}"));
    }
}
