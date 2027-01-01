// SPDX-License-Identifier: Apache-2.0

//! A coverage run (decision 0277 §9, roadmap M3.155): `atomos test
//! --coverage` measures the code of a machine's own services as its tests
//! ask them -- Node.js's by V8's coverage, the service stopped once every
//! claim was asked -- reports the project's own files that ran as LCOV and
//! Cobertura, and records each service's share, or why no coverage was
//! recorded, which `atomos coverage show --record` shows beside the
//! surface.

use atomos_code_coverage::lcov;
use atomos_config::coverage::record::{self, Outcome, Share};
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{atomos_test_run, prober};
use crate::acceptance::vm::changed_in_its_project;

/// The machine whose services the run measures.
const MEASURED: &str = "data/machines/measured/measured.atomos.yaml";

#[test]
fn a_coverage_run_measures_a_node_service_s_request_path_and_says_why_of_the_others() {
    // Decision 0277 §9 end to end, by a service whose request path is known
    // by construction: the project's test asks greeter.js for `/hello` --
    // read twice, by curl and by atomos's client -- which runs greet() and
    // never never(), nor the branch for `/never`.
    // Beside it a Node.js service that does not exit on SIGTERM, and socat,
    // which atomos does not build. Oracle: greeter.js's own lines -- each
    // that the request ran counted, each it did not 0 -- and the sentences
    // decision 0277 §9 and docs/boot/testd.md give the others, never 0 %.
    // The machine runs its project's plane: `atomos test` boots it on the
    // plane's floor, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            crate::acceptance::atomos_test::PLANE,
            Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    let at = workspace();
    let configuration = changed_in_its_project(&at, MEASURED, |fixture| fixture);
    // The services' sources beside the machine's file, as its `files:`
    // entries name them.
    let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/measured");
    for source in ["greeter.js", "stubborn.js"] {
        std::fs::copy(sources.join(source), at.join(source)).expect("the service's source");
    }
    let (record_file, lcov_file, cobertura_file) = (
        at.join("coverage.json"),
        at.join("coverage.info"),
        at.join("coverage.xml"),
    );
    let reports = [
        format!("coverage={}", record_file.display()),
        format!("lcov={}", lcov_file.display()),
        format!("cobertura={}", cobertura_file.display()),
    ];
    // Said as they are in every tier ([`atomos_test_run`]): the counts are
    // the one round of asking's, which the release tier's breaking and
    // disturbing rounds would ask again, each time a request more.
    let (said, passed) = atomos_test_run(
        &configuration,
        &at,
        (
            &[
                "--coverage",
                "--leave-out",
                "breaking",
                "--leave-out",
                "disturbing",
                "--report",
                &reports[0],
                "--report",
                &reports[1],
                "--report",
                &reports[2],
            ],
            &[],
        ),
        ("real", None),
    );
    assert!(
        passed,
        "the measured machine's claims did not all hold:\n{said}"
    );
    assert!(
        said.contains("\u{2713} tests:greets ["),
        "the project's test did not hold:\n{said}"
    );

    let greeter = the_project_s_file(&lcov_file, &cobertura_file);

    // Each service's share, or why none was recorded.
    let read = record::read(&std::fs::read(&record_file).expect("the record")).expect("a record");
    assert_eq!(greeter.lines_hit(), (19, 25));
    assert_eq!(
        read.of_service("measured", "greeter"),
        Some(&Outcome::Recorded {
            lines: Share {
                covered: 19,
                of: 25
            },
            functions: Share { covered: 3, of: 4 },
        }),
        "{said}"
    );
    assert_eq!(
        read.of_service("measured", "stubborn"),
        Some(&Outcome::Unrecorded(
            "the service does not exit on SIGTERM".to_owned()
        )),
        "{said}"
    );
    // The program the kernel runs: Debian's socat is `/usr/bin/socat1`, which
    // `/usr/bin/socat` links to.
    assert_eq!(
        read.of_service("measured", "answers"),
        Some(&Outcome::Unrecorded(
            "it runs /usr/bin/socat1, which is not measured: only Node.js is, and compiled \
             software atomos does not build carries no counters"
                .to_owned()
        )),
        "{said}"
    );
    assert!(
        said.contains("The code of ")
            && said.contains("no coverage recorded: the service does not exit on SIGTERM"),
        "{said}"
    );

    shown_beside_the_surface(&at, &record_file);
}

/// The project's own file of the code the run reported, `greeter.js`, as
/// LCOV in `lcov_file` and Cobertura in `cobertura_file` say it: by its
/// path in the project, each line the request ran counted and each it did
/// not 0.
fn the_project_s_file(
    lcov_file: &std::path::Path,
    cobertura_file: &std::path::Path,
) -> atomos_code_coverage::File {
    let traced = std::fs::read_to_string(lcov_file).expect("the LCOV report");
    let code = lcov::read(&traced).expect("a tracefile");
    assert_eq!(
        code.files.keys().collect::<Vec<_>>(),
        ["greeter.js"],
        "only the project's file, not Node.js's own:\n{traced}"
    );
    let greeter = code.files["greeter.js"].clone();
    // Each line that holds text, by the innermost range of V8's around all
    // of it (atomos_code_coverage::v8): the script's top level once -- its
    // comments among it -- greet() and the request's handler twice for the
    // one request the project's test makes, a plain-HTTP `GET` the prober
    // reads by curl and again by atomos's client (docs/boot/testd.md, "A
    // page read twice"), its stop's handler once as the run stopped it,
    // never() and the branch for `/never`, up to the brace that closes it,
    // not at all.
    let ran: Vec<(u32, u64)> = [1, 2, 3, 4, 5]
        .map(|line| (line, 1))
        .into_iter()
        .chain([7, 8, 9].map(|line| (line, 2)))
        .chain([11, 12, 13].map(|line| (line, 0)))
        .chain([
            (15, 1),
            (16, 2),
            (17, 0),
            (18, 0),
            (19, 0),
            (20, 2),
            (21, 1),
        ])
        .chain([23, 24, 25, 26, 27, 28, 30].map(|line| (line, 1)))
        .collect();
    assert_eq!(
        greeter
            .lines
            .iter()
            .map(|(line, count)| (line.get(), *count))
            .collect::<Vec<_>>(),
        ran,
        "{traced}"
    );
    // Each function, named as V8 names it -- an arrow function by where it
    // starts -- called as often as the construction calls it.
    assert_eq!(
        greeter
            .functions
            .iter()
            .map(|(name, function)| (name.as_str(), function.line.get(), function.count))
            .collect::<Vec<_>>(),
        [
            ("(anonymous)@15:34", 15, 2),
            ("(anonymous)@25:23", 25, 1),
            ("greet", 7, 2),
            ("never", 11, 0),
        ],
        "{traced}"
    );
    let cobertura = std::fs::read_to_string(cobertura_file).expect("the Cobertura report");
    assert!(cobertura.contains("filename=\"greeter.js\""), "{cobertura}");
    greeter
}

/// The record in `record_file` shown by `atomos coverage show` of the
/// project at `at`: each service's code beside the surface and atomos's
/// claims, one report.
fn shown_beside_the_surface(at: &std::path::Path, record_file: &std::path::Path) {
    let shown = crate::common::atomos()
        .args([
            "coverage".as_ref(),
            "show".as_ref(),
            "-p".as_ref(),
            at.as_os_str(),
        ])
        .args(["--record".as_ref(), record_file.as_os_str()])
        .timeout(Timeout::Start)
        .output()
        .expect("atomos runs");
    let shown_said = format!(
        "{}{}",
        String::from_utf8_lossy(&shown.stdout),
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(shown.status.success(), "{shown_said}");
    assert!(
        shown_said.contains("Its code") && shown_said.contains("lines and"),
        "{shown_said}"
    );
}
