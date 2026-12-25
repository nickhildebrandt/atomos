// SPDX-License-Identifier: Apache-2.0

//! Roadmap M3.153, decision 0277 §5: a machine of the test world alone,
//! `client`, built and booted by `atomos test` beside the router of the
//! `suited` project, runs a program of the test's own -- compiled here,
//! handed to it as the test's file, carried by no image -- against the
//! router's nginx, and the TAP report it writes is read by `report` case by
//! case: the case that holds held, the one that fails on purpose failed,
//! each a result of its own in the record, and the test failed, said with
//! its first failed case.
//!
//! The test of the readers and of the record on a booted machine, not the
//! way people bring a suite: a person's own suite -- pytest, Playwright, k6
//! or a compiled one -- comes as its own finished container image, run as a
//! workload of the test world (Q-709, roadmap M3.302, not built yet), whose
//! report the same readers read.

use std::path::Path;

use atomos_json::Value;
use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::atomos_test_told;
use crate::acceptance::projects::SUITED;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};

/// The test, whose cases are `tests:the-sensor-s-suite/<case>`.
const SUITE: &str = "tests:the-sensor-s-suite";

/// The test that runs the program, the client's to ask of the router: the
/// program compiled, the test's file, and the TAP report it writes.
const SUITE_TEST: &str = "
tests:
  - name: the-sensor-s-suite
    by: client
    on: router
    files:
      - from: sensor-suite
        to: /srv/suite/sensor-suite
    command: [/srv/suite/sensor-suite]
    report: /var/tmp/report.tap
    timeout: 2min
";

#[test]
fn a_machine_of_the_test_world_runs_a_person_s_suite_and_each_case_is_recorded() {
    // Requirement: decision 0277 §5 -- a machine of the test world alone,
    // booted by `atomos test` alone, and a command's report read case by
    // case. Technique: end to end on QEMU, one case of each outcome.
    // Oracle: the suite's own words (an HTTP status of a page the service
    // has, and of one it has not, in TAP 14) and CTRF 0.4's statuses.
    let at = workspace();
    let project = at.join("suited");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "client.atomos.yaml",
        "sensor-nginx.conf",
        "state.json",
    ] {
        std::fs::copy(Path::new(SUITED).join(file), project.join(file)).expect("the fixture");
    }
    // The program, compiled: the test's file.
    let compiled = atomos_testkit::run::command("rustc")
        .args(["--edition", "2024", "-C", "opt-level=1", "-o"])
        .arg(project.join("sensor-suite"))
        .arg(Path::new(SUITED).join("sensor_suite.rs"))
        .status()
        .expect("rustc runs");
    assert!(compiled.success(), "the program compiles: {compiled}");
    let file = project.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&file).expect("the project");
    std::fs::write(&file, format!("{written}{SUITE_TEST}")).expect("the test added");
    // The router's clock is served over NTS from the instance's CA, whose
    // root the build makes into the vault, as `applied`'s is.
    admitted(project.as_os_str());
    let report = at.join("suited.ctrf.json");
    let reported = format!("ctrf={}", report.display());
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
            "--report",
            &reported,
        ],
        &[PASSPHRASE],
    );
    println!("{said}");
    assert!(
        !passed,
        "a case failing on purpose let the run pass:\n{said}"
    );
    let ctrf: Value =
        atomos_json::from_slice(&std::fs::read(&report).expect("the CTRF report")).expect("JSON");
    let first: Vec<(&str, &str, &str)> = ctrf["results"]["tests"]
        .as_array()
        .expect("its tests")
        .iter()
        .filter_map(|test| {
            let name = test["name"].as_str()?;
            (name == SUITE || name.starts_with(&format!("{SUITE}/"))).then(|| {
                (
                    name,
                    test["status"].as_str().unwrap_or_default(),
                    test["message"].as_str().unwrap_or_default(),
                )
            })
        })
        .collect();
    let [suite, held, failed] = first.as_slice() else {
        panic!("the suite and its two cases, once each:\n{first:?}\n{said}");
    };
    assert!(
        held.0.ends_with("the%20sensor%20answers%20its%20state") && held.1 == "passed",
        "{held:?}\n{said}"
    );
    assert!(
        failed.0.ends_with(
            "the%20sensor%20answers%20a%20page%20it%20has%20not,%20failing%20on%20purpose"
        ) && failed.1 == "failed"
            && !failed.2.is_empty(),
        "{failed:?}\n{said}"
    );
    assert_eq!(suite.0, SUITE, "{said}");
    assert_eq!(suite.1, "failed", "{said}");
    // The suite's reason names its first failed case as the suite wrote it,
    // its answer after it; the id alone is encoded.
    assert!(
        suite.2.starts_with(
            "1 of 2 cases failed, the first the sensor answers a page it has not, failing on \
             purpose: /missing.json answered 404"
        ),
        "{suite:?}\n{said}"
    );
}
