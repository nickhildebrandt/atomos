// SPDX-License-Identifier: Apache-2.0

//! The surface a project declares, as a run saw it (draft decision 0277 §9,
//! roadmap M3.154): `atomos test --report coverage=` records each port that
//! took a connection while a test of the project's was asked, read from the
//! capture of the machine's card at the run's end, and `atomos coverage
//! show --record` reads the record beside the configuration.

use atomos_config::coverage::record::{self, Connection};
use atomos_config::schema::firewall::Port;
use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{SERVED_CONFIGURATION, atomos_test_told};
use crate::acceptance::vm::changed_in_its_project;

#[test]
fn a_run_records_the_port_a_project_s_test_connected_to_and_coverage_shows_it() {
    // Draft decision 0277 §9 end to end: a machine with two services of its
    // operator's, a port each from its network, one asked by a test of the
    // project's that the prober asks. The run's record holds the one port
    // that took a connection while that test was asked, by the test -- read
    // from the capture of the machine's card at the run's end -- and
    // `atomos coverage show` reads it: that port reached, the other a gap
    // with a test to copy. Oracle: the record's documented form and the
    // configuration's surface.
    let at = workspace("served");
    let configuration = changed_in_its_project(&at, SERVED_CONFIGURATION, |fixture| fixture);
    let record = at.join("coverage.json");
    let reported = format!("coverage={}", record.display());
    let (said, passed) = atomos_test_told(
        &configuration,
        &at,
        &[
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
            "--report",
            &reported,
        ],
        &[],
    );
    assert!(
        passed,
        "the served machine's claims did not all hold:\n{said}"
    );
    assert!(
        said.contains("\u{2713} tests:answers-in-time ["),
        "the project's test did not hold:\n{said}"
    );
    let read = record::read(&std::fs::read(&record).expect("the record")).expect("a record");
    assert_eq!(
        read.connections,
        [Connection {
            machine: "served".to_owned(),
            test: "tests:answers-in-time".to_owned(),
            network: "lan".to_owned(),
            port: Port::tcp(8080),
        }],
        "{said}"
    );
    let shown = crate::common::atomos(crate::common::released::alone())
        .args([
            "coverage".as_ref(),
            "show".as_ref(),
            "-p".as_ref(),
            at.as_os_str(),
        ])
        .args(["--record".as_ref(), record.as_os_str()])
        .timeout(Timeout::Start)
        .output()
        .expect("atomos runs");
    let out = String::from_utf8_lossy(&shown.stdout);
    assert!(
        shown.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(
        out.contains("Reached  1 of 4 parts")
            && out.contains("connected in the run: tests:answers-in-time"),
        "{out}"
    );
    assert!(
        out.ends_with(
            "# served: tests to copy under tests:, each with the part only you know to write\n\
             tests:\n  # <page>: the page that shows spare answers as it should on tcp/8081 from \
             lan, where it serves HTTP\n  - name: spare-lan-tcp-8081\n    http: \
             http://served:8081/<page>\n    from: lan\n"
        ),
        "{out}"
    );
}
