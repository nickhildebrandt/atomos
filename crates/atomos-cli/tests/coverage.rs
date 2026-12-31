// SPDX-License-Identifier: Apache-2.0

//! `atomos coverage show` from the outside (decision 0277 §9, roadmap
//! M3.154): the surface a machine declares, what asks each part, the tests
//! to copy for the rest -- and, with a run's record, the parts a test of the
//! project's took a connection on, and what of the record counts for none.
//!
//! Each test names its technique and its oracle; the oracle of what is
//! shown is the configuration read: the served machine's
//! (`data/machines/served`), whose two services answer on a port each from
//! its network, one asked by a test of the project's, and the studio's
//! (`examples/studio`).

#[expect(
    dead_code,
    reason = "the program's runner and the copier alone: this target reads configurations and \
              writes nothing"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use common::{Workspace, copied};

/// `atomos coverage show` of the project at `project` with `arguments`:
/// whether it succeeded, what it answered on standard output and what it
/// said on standard error.
fn coverage_shown(project: &Path, arguments: &[&str]) -> (bool, String, String) {
    let out = common::atomos()
        .timeout(Timeout::Start)
        .args([
            "coverage".as_ref(),
            "show".as_ref(),
            "-p".as_ref(),
            project.as_os_str(),
        ])
        .args(arguments)
        .output()
        .expect("run");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The served machine's project, copied into a workspace of its own.
fn served_project(name: &str) -> Workspace {
    let at = Workspace::new(&format!("coverage-{name}"));
    copied(Path::new("data/machines/served"), &at);
    at
}

/// A record of the connections `lines` say, as `atomos test` writes one.
fn recorded(at: &Path, lines: &[&str]) -> String {
    let file = at.join("run.json");
    std::fs::write(
        &file,
        format!(
            "{{\"connections\": [\n  {}\n], \"services\": []}}\n",
            lines.join(",\n  ")
        ),
    )
    .expect("written");
    file.display().to_string()
}

#[test]
fn a_port_a_run_saw_connected_is_reached_and_no_test_is_proposed_for_it() {
    // A state transition of the spare service's port: unreached, with a
    // page proposed; then, with a record in which a test of the project's
    // took a connection on it, reached, its proposal gone. Oracle: the
    // record's documented form (atomos_config::coverage::record) and the
    // configuration's two ports, one a test of the project's asks.
    let at = served_project("record");
    let (ok, before, said) = coverage_shown(&at, &[]);
    assert!(ok, "{said}");
    assert!(before.contains("Reached  1 of 4 parts"), "{before}");
    assert!(
        before.ends_with(
            "tests:\n  # <page>: the page that shows spare answers as it should on tcp/8081 from \
             lan, where it serves HTTP\n  - name: spare-lan-tcp-8081\n    http: \
             http://served:8081/<page>\n    from: lan\n"
        ),
        "{before}"
    );
    let record = recorded(
        &at,
        &[
            "{\"machine\":\"served\",\"test\":\"tests:answers-in-time\",\"network\":\"lan\",\
             \"port\":\"tcp/8081\"}",
        ],
    );
    let (ok, after, said) = coverage_shown(&at, &["-m", "served", "--record", &record]);
    assert!(ok, "{said}");
    assert!(
        after.contains("Reached  2 of 4 parts")
            && after.contains("connected in the run: tests:answers-in-time"),
        "{after}"
    );
}

#[test]
fn what_a_record_holds_that_counts_for_no_test_shown_is_said() {
    // Equivalence partitions of a record's connection that counts for
    // nothing here: of a test the machine no longer has, and of a machine
    // by a host name no machine shown has. Oracle: the notes, which name
    // each.
    let at = served_project("uncounted");
    let record = recorded(
        &at,
        &[
            "{\"machine\":\"served\",\"test\":\"tests:gone\",\"network\":\"lan\",\"port\":\
             \"tcp/8080\"}",
        ],
    );
    let (ok, _, said) = coverage_shown(&at, &["--record", &record]);
    assert!(ok, "{said}");
    assert!(
        said.contains(
            "note: served: the record says served took a connection on tcp/8080 from lan while \
             tests:gone was asked, which is no test of its that counts"
        ),
        "{said}"
    );
    let record = recorded(
        &at,
        &[
            "{\"machine\":\"elsewhere\",\"test\":\"tests:answers-in-time\",\"network\":\"lan\",\
             \"port\":\"tcp/8080\"}",
        ],
    );
    let (ok, _, said) = coverage_shown(&at, &["--record", &record]);
    assert!(ok, "{said}");
    assert!(
        said.contains(
            "note: the record names no machine shown here by its host name: it names elsewhere"
        ),
        "{said}"
    );
}

#[test]
fn a_machine_or_a_record_that_cannot_be_read_is_refused_by_its_name() {
    // Equivalence partitions of what the command is told that is not
    // there: a machine the project lacks, a record that is no file, and
    // one that is not a record. Oracle: the error, which names it.
    let studio = Path::new("../../examples/studio");
    let (ok, _, said) = coverage_shown(studio, &["-m", "printer"]);
    assert!(!ok, "refused");
    assert!(
        said.contains(
            "the project has no machine called \"printer\"; its machines are router, files, \
             intranet, desk"
        ),
        "{said}"
    );
    let at = Workspace::new("coverage-unread");
    let absent = at.join("absent.json").display().to_string();
    let (ok, _, said) = coverage_shown(studio, &["--record", &absent]);
    assert!(!ok, "refused");
    assert!(said.contains(&format!("reading {absent}")), "{said}");
    let foreign = at.join("foreign.json");
    std::fs::write(&foreign, "[]").expect("written");
    let foreign = foreign.display().to_string();
    let (ok, _, said) = coverage_shown(studio, &["--record", &foreign]);
    assert!(!ok, "refused");
    assert!(
        said.contains(&format!("reading the record {foreign}")),
        "{said}"
    );
}

#[test]
fn every_machine_is_shown_where_none_is_named() {
    // Boundary: no `-m`, every machine of the project. Oracle: the
    // studio's configuration, its four machines.
    let (ok, out, said) = coverage_shown(Path::new("../../examples/studio"), &[]);
    assert!(ok, "{said}");
    for machine in ["router", "files", "intranet", "desk"] {
        assert!(
            out.contains(&format!("The surface of {machine} ")),
            "{machine}: {out}"
        );
    }
}

#[test]
fn a_test_that_repeats_a_derived_claim_is_said_and_counts_for_nothing() {
    // Q-566: the served machine's test of spare's unit asks exactly what
    // its derived claim asks. Oracle: the claim derivation makes of a
    // service's unit (services:running), named beside the test; and the
    // parts reached, which it does not change.
    let at = served_project("repeated");
    let (ok, out, said) = coverage_shown(&at, &[]);
    assert!(ok, "{said}");
    assert!(
        out.contains("tests:spare-runs  asks exactly what services:running/spare asks"),
        "{out}"
    );
    assert!(out.contains("Reached  1 of 4 parts"), "{out}");
}

/// Verifies: REQ-CLI-293.
/// What a service of the project's own may do is shown before the machine
/// runs, from the description its unit is written from (decision 0411 item
/// 5; the brief rightspage's item 4): for each service, a section of its
/// own with each part of its listing, in the listing's order, and the
/// grants the configuration gives it. Technique: the served machine's two
/// services, each a section, each port the firewall opens to it, and
/// where what it keeps is. Oracle: the listing's one generator
/// (`atomos_modules::services::rights`) over the configuration read, whose
/// every part's heading and every grant the shown summary holds, in order.
#[test]
fn what_each_service_may_do_is_shown_as_its_listing_says() {
    let at = served_project("rights");
    let (ok, shown, said) = coverage_shown(&at, &["-m", "served"]);
    assert!(ok, "{said}");
    let shown = format!("{shown}{said}");
    let read = |file: &str| {
        std::fs::read_to_string(Path::new("data/machines/served").join(file)).expect("its file")
    };
    let config = atomos_config::recommended::machine(
        &read("atomos.project.yaml"),
        "served",
        &read("served.atomos.yaml"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for service in &config.services {
        let rights =
            atomos_modules::services::rights(&config, service).expect("every grant reasoned");
        let heading = format!("What the service {} may do", rights.name);
        let mut rest = shown
            .split_once(&heading)
            .unwrap_or_else(|| panic!("no section {heading:?}:\n{shown}"))
            .1;
        for section in &rights.sections {
            for said in std::iter::once(section.bound.title())
                .chain(section.entries.iter().map(|entry| entry.grant.as_str()))
            {
                rest = rest
                    .split_once(said)
                    .unwrap_or_else(|| panic!("{heading}: {said:?} not in order:\n{shown}"))
                    .1;
            }
        }
    }
    assert!(
        shown.contains("the account answers") && shown.contains("the account spare"),
        "{shown}"
    );
    // Where the firewall's one list opens each, and where what it keeps
    // is: the machine has no pool.
    for said in [
        "tcp/8080 opened from the network lan",
        "tcp/8081 opened from the network lan",
        "/var/lib/answers in memory",
        "/var/lib/spare in memory",
    ] {
        assert!(shown.contains(said), "{said:?}:\n{shown}");
    }
}
