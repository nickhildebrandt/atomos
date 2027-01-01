// SPDX-License-Identifier: Apache-2.0

//! The oracle of IPP (decision 0249, roadmap M12.76): CUPS's `ipptool`, a
//! client of libcups written apart from atomos, runs CUPS's own test files
//! -- RFC 8011's conformance suite `ipp-1.1.test` and the standard tests of
//! single operations -- against the IPP Everywhere simulator
//! (`atomos_testkit::ipp`) on a port of the loopback of its own, and
//! against the print service on its Unix socket, reached as any program of
//! libcups reaches it (decision 0249, amended 2026-12-23).
//!
//! `ipptool` is a tool of the build machines (`cups-ipp-utils`, a row of
//! `ci/tools.tsv`), and the mechanism stage runs these tests (the oracle
//! group of `ci/legacy.sh`); where it is missing, they fail, as an oracle
//! missing is no pass. CUPS's IPP Everywhere suite, `ipp-everywhere.test`,
//! is not among them: it asks for raster formats and operations neither
//! the simulator nor the service has yet (the roadmap's M12.76 names what
//! is left).

mod common;

use std::path::Path;

use atomos_journal::message::printd::PRINT_JOB_OVER;
use atomos_printd::outcome;
use atomos_testkit::ipp::{self as simulator, Device, Faults};
use atomos_testkit::timeout::Timeout;

use common::{OnASocket, PAGE, QUICK, Served, alice_named, field, on_a_socket};

/// Where CUPS keeps its test files.
const TESTS: &str = "/usr/share/cups/ipptool";

/// The standard tests every printer is held to: RFC 8011's suite, its
/// attributes, a job validated and one printed, and the lists of its jobs.
const STANDARD: [&str; 6] = [
    "ipp-1.1.test",
    "get-printer-attributes.test",
    "validate-job.test",
    "print-job.test",
    "get-jobs.test",
    "get-completed-jobs.test",
];

/// What the print service is held to besides, as a client of CUPS's local
/// socket asks it: a job created and its document sent after it, one
/// printed and waited for until it is completed, and the printers listed
/// as CUPS lists them.
const SERVICE: [&str; 3] = [
    "create-job.test",
    "print-job-and-wait.test",
    "get-printers.test",
];

/// `ipptool`'s run of the test files `files` against `uri`, a PDF of a
/// page the document of those that print: whether every test passed, and
/// its report.
fn ipptool(uri: &str, files: &[&str]) -> (bool, String) {
    let directory = tempfile::tempdir().expect("a directory");
    let page = directory.path().join("page.pdf");
    std::fs::write(&page, PAGE).expect("the page");
    let mut arguments: Vec<String> = vec![
        "-t".to_owned(),
        "-f".to_owned(),
        page.display().to_string(),
        uri.to_owned(),
    ];
    arguments.extend(files.iter().map(|file| format!("{TESTS}/{file}")));
    let out = atomos_testkit::run::Run::new("ipptool")
        .args(&arguments)
        .current_dir(directory.path())
        .stderr_to_stdout()
        .timeout(Timeout::Scenario)
        .output()
        .expect("ipptool runs: cups-ipp-utils is a tool of the build machines (ci/tools.tsv)");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// The tests a report of `ipptool -t` says passed, summed over its
/// summaries, where every summary says each test it ran passed or was
/// skipped as its file allows -- a test of what the target says it does
/// not support.
fn passed(report: &str) -> Option<usize> {
    let mut count = 0;
    let mut summaries = 0;
    for summary in report
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Summary: "))
    {
        let words: Vec<&str> = summary.split(' ').collect();
        let [
            ran,
            "tests,",
            passed,
            "passed,",
            "0",
            "failed,",
            skipped,
            "skipped",
        ] = words.as_slice()
        else {
            return None;
        };
        let [ran, passed, skipped] =
            [ran, passed, skipped].map(|count| count.parse::<usize>().ok());
        let (ran, passed, skipped) = (ran?, passed?, skipped?);
        if ran != passed + skipped {
            return None;
        }
        count += passed;
        summaries += 1;
    }
    (summaries > 0).then_some(count)
}

/// The URI `ipptool` reaches the service on `socket` by: the socket's
/// path in its host, as libcups names one.
fn uri_of(socket: &Path) -> String {
    let host = socket.display().to_string().replace('/', "%2F");
    format!("ipp://{host}/printers/office")
}

/// Verifies: M12.76 and M12.122 (the simulator a printer as RFC 8011 and
/// CUPS's standard tests hold one to, Create-Job and Send-Document among
/// them). Technique: conformance testing. Oracle: `ipptool`, CUPS's client
/// of IPP, its tests passed one and all, and the page it printed taken as
/// sent.
#[test]
#[ignore = "an oracle: needs ipptool, and the mechanism stage runs it"]
fn ipptool_holds_the_printer_simulator_to_rfc_8011_and_cups_s_standard_tests() {
    let simulated = simulator::Printer::start(Device::office(), Faults::default());
    let files: Vec<&str> = STANDARD
        .iter()
        .chain(&["create-job.test"])
        .copied()
        .collect();
    let (all, report) = ipptool(&simulated.uri(), &files);
    assert!(all, "{report}");
    assert!(passed(&report).is_some_and(|count| count >= 30), "{report}");
    let jobs = simulated.jobs();
    assert!(
        jobs.iter().any(|job| job.document == PAGE),
        "{} job(s), none of the page",
        jobs.len()
    );
}

/// Verifies: M12.72 and M12.76, and decision 0249 as amended on
/// 2026-12-23 (one local socket speaking IPP, as libcups's clients speak
/// it; each job printed onward over IPPS). Technique: conformance testing.
/// Oracle: `ipptool`, CUPS's client of IPP, its tests passed one and all;
/// the printer simulator, the page it took; the journal, each job's
/// outcome.
#[test]
#[ignore = "an oracle: needs ipptool, and the mechanism stage runs it"]
fn ipptool_holds_the_print_service_to_rfc_8011_and_cups_s_standard_tests() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let directory = atomos_testkit::shallow::directory("printd-ipptool")
        .expect("a directory of the test's own");
    let served = Served::office(&simulated, QUICK);
    let OnASocket {
        socket,
        accounts: _accounts,
        ..
    } = on_a_socket(
        &served,
        directory.path(),
        alice_named(),
        Timeout::Scenario.duration(),
    );
    let uri = uri_of(&socket);
    let files: Vec<&str> = STANDARD.iter().chain(&SERVICE).copied().collect();
    let (all, report) = ipptool(&uri, &files);
    assert!(all, "{report}");
    assert!(passed(&report).is_some_and(|count| count >= 40), "{report}");
    // print-job-and-wait.test waited for its job to be completed: the page
    // reached the printer, and the journal said the job's outcome.
    assert!(
        simulated.jobs().iter().any(|job| job.document == PAGE),
        "{report}"
    );
    let said = served.said();
    assert!(
        said.of(&PRINT_JOB_OVER).iter().any(|entry| {
            [
                (outcome::USER, "alice"),
                (outcome::PRINTER, "office"),
                (outcome::FORMAT, "application/pdf"),
                (outcome::STATE, "completed"),
            ]
            .iter()
            .all(|(name, value)| field(entry, name) == Some(*value))
        }),
        "{said:?}"
    );
}

/// Verifies: the summaries `ipptool -t` ends each file's report with, read
/// as it writes them. Technique: equivalence partitioning. Oracle: the
/// summaries of CUPS 2.4's ipptool.
#[test]
fn ipptool_s_summaries_are_read_as_it_writes_them() {
    let passing =
        "    A test [PASS]\n\nSummary: 3 tests, 3 passed, 0 failed, 0 skipped\nScore: 100%\n";
    assert_eq!(passed(passing), Some(3));
    assert_eq!(passed(&format!("{passing}{passing}")), Some(6));
    assert_eq!(
        passed("Summary: 3 tests, 2 passed, 0 failed, 1 skipped\n"),
        Some(2)
    );
    for failing in [
        "Summary: 3 tests, 2 passed, 1 failed, 0 skipped\n",
        "Summary: 3 tests, 1 passed, 0 failed, 1 skipped\n",
        "Summary: many tests, many passed, 0 failed, 0 skipped\n",
        "Summary: none\n",
    ] {
        assert_eq!(passed(&format!("{passing}{failing}")), None, "{failing}");
    }
    assert_eq!(passed("no summary\n"), None);
}
