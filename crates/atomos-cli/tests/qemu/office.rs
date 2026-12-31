// SPDX-License-Identifier: Apache-2.0

//! The office of `examples/office` tested as a person tests its file
//! server: `atomos test files.atomos.yaml`, the router `gw01` built and
//! booted beside it (realuse-r2, realuse-r19). The file server is at a
//! fixed address on `private`, which `gw01` runs and leaves for the
//! internet through: its gateway is the router's own address. The prober
//! is a client of the router there and never stands at that address, so
//! the router takes it, answers the file server's name and serves it the
//! time -- every claim of the file server holds.
//!
//! Of the office this is the file server's test alone: `gw01`'s own
//! claims, and the breaking and disturbing runs of the file server's, are
//! not asked here (Q-189; `gw01`'s host certificate is 04-planeproof's).
//!
//! The repository's example is the case held, operated and given its keys
//! as its README says ([`crate::warmed::checked_out_example`]), and bound
//! to its cards by a settings file for each machine, as its project file
//! says an operator writes them: no fixture of the test's own can drift
//! from it.

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::{atomos_test_told, held_when_first_told};
use crate::acceptance::vaulted::PASSPHRASE;

/// Each machine's settings file, by its name, as the office's project file
/// says its operator writes them: the router's three networks each on a
/// card of its own, the file server's one.
const SETTINGS: [(&str, &str); 2] = [
    (
        "gw01.settings.yaml",
        "hostname: gw01\nnetworks:\n  - network: private\n    socket: \"52:54:00:0f:10:01\"\n    \
         tagged: false\n  - network: admin\n    socket: \"52:54:00:0f:11:01\"\n    tagged: \
         false\n  - network: external\n    socket: \"52:54:00:0f:12:01\"\n    tagged: false\n",
    ),
    (
        "files.settings.yaml",
        "hostname: files\nnetworks:\n  - network: private\n    socket: \"52:54:00:0f:10:05\"\n    \
         tagged: false\n",
    ),
];

/// The claims of the file server that the router beside it answers: the
/// router at its own address -- its resolver answers the file server's
/// name, and its clock is reached by its name -- with the world's behind it,
/// the file server's synchronised.
const CLAIMS: [&str; 4] = [
    "networks:named/private",
    "time:router_reached/private",
    "time:synchronised",
    "time:synchronised_target",
];

/// Verifies: REQ-TEST-899, REQ-TEST-900, REQ-TEST-901. Technique: scenario. Oracle: specification.
///
/// The repository's office, its file server tested as a person tests it
/// (realuse-r2, realuse-r19-7): every claim of the file server holds, the
/// router's name and its clock among them, which the router answers only
/// at its own address (docs/boot/testd.md, "On a network another machine
/// of the project runs"); and the test said first what it needs.
#[test]
fn the_office_s_file_server_holds_every_claim_with_its_router_booted_beside_it() {
    let at = workspace();
    let office = crate::warmed::checked_out_example(&at, "office");
    for (file, settings) in SETTINGS {
        std::fs::write(office.join(file), settings).expect("the settings written");
    }
    let settings = |file: &str| office.join(file).display().to_string();
    let (gw01, files) = (settings(SETTINGS[0].0), settings(SETTINGS[1].0));
    let ctrf = at.join("files.ctrf.json");
    let report = format!("ctrf={}", ctrf.display());
    // What is done to the machine once its claims held is the other tests'
    // (Q-189); the breaking run too.
    let (said, passed) = atomos_test_told(
        &office.join("files.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--settings",
            &gw01,
            "--settings",
            &files,
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
            "--report",
            &report,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 1, "{said}");
    // Each held the first time it was asked ([`CLAIMS`]).
    for claim in CLAIMS {
        assert_eq!(held_when_first_told(&said, claim), 1, "{claim}:\n{said}");
    }
    // What the run said before the first boot: what the test needs of what
    // this machine has free.
    assert!(said.contains("The test of files needs "), "{said}");
    // Its CTRF report, read back as a person's pipeline reads it: CTRF's
    // schema, no test failed, and each claim above passed.
    let read = std::fs::read_to_string(&ctrf).expect("the CTRF report");
    let ctrf: atomos_json::Value = atomos_json::from_str(&read).expect("CTRF's JSON");
    assert_eq!(atomos_report_oracles::ctrf::report(&ctrf), Ok(()));
    let summary = &ctrf["results"]["summary"];
    assert_eq!(summary["failed"], 0, "{summary}");
    let tests = ctrf["results"]["tests"].as_array().expect("its tests");
    assert_eq!(summary["tests"].as_u64(), u64::try_from(tests.len()).ok());
    for claim in CLAIMS {
        let passed: Vec<&str> = tests
            .iter()
            .filter(|test| {
                test["testId"]
                    .as_str()
                    .is_some_and(|id| id.ends_with(&format!("/{claim}")))
            })
            .filter_map(|test| test["status"].as_str())
            .collect();
        assert_eq!(passed, ["passed"], "{claim}: {summary}");
    }
}
