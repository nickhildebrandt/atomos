// SPDX-License-Identifier: Apache-2.0

//! Roadmap M3.150, every new form asked both ways and broken, on the
//! machines of the `applied` project: Debian's nginx, a service of the
//! operator's own on the router, answers a JSON document -- a node of it
//! by RFC 9535's JSONPath, a string, a number by its decimal form, a truth
//! value, one a filter selects by an I-Regexp and, turned round, none --
//! and takes a reading by a `PUT` (RFC 4918) with the file beside the
//! project as its content -- read by `atomos test`, never put into the
//! image -- where a `DELETE` of its state is refused; what the service
//! logged since the router started, by systemd's identifier, by its text
//! and, turned round, nothing critical; and the certificate of the
//! router's clock, valid for a day from the moment it is asked, from the
//! network by the prober and on the desk by the test daemon's horizon.
//! The breaking run breaks each that can be: the clock's horizon asked
//! from the network one second past the last instant its certificate
//! lasts, where the test daemon's `horizon` must say it does not; a page
//! and a certificate asked from the network by a reset at their port, one
//! the desk asks by its name pointed elsewhere; what is turned round and
//! what a journal said are said unbreakable. Neither disturbed nor scanned: the other
//! project tests disturb a router and a desk, and the gateway's scans.
//!
//! Roadmap M4.254, the differential of decision 0405: the document nginx
//! is asked for with `GET` -- for the sensor's state, its offset, its
//! calibration and its sensors, either way turned -- the prober reads by
//! Debian's curl and again by atomos's one client, atomos-http's client
//! machine, in the namespace curl asks from (`ask-page`); a claim of them
//! holds only where the two read its status, its media type and its
//! content alike, so that each of them held below is nginx read alike by
//! both.

use std::path::Path;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    FIREWALL_ANSWERS, atomos_test_told, broken_and_mended, held_when_first_told, image_at_most,
    prober,
};
use crate::acceptance::projects::APPLIED;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};

/// The memory the machine that runs the project's Management Plane is
/// given: the plane's floor, which its image carries and `atomos test`
/// raises it to (Q-513).
const THE_PLANE_S: std::num::NonZeroU64 = crate::acceptance::atomos_test::PLANE;

#[test]
fn an_application_is_asked_as_its_people_ask_it_and_broken() {
    // The router, which runs the plane, and the desk, held to no floor,
    // each tested with the other beside it, and the prober: both tests at
    // once where the host carries them (M0.146).
    let each = Machines::of(1, THE_PLANE_S, Display::OF_A_MACHINE)
        .and(Machines::of(1, image_at_most(), Display::OF_A_MACHINE))
        .and(prober());
    let _machines = qemu::declared(each.and(each));
    let at = workspace();
    let project = at.join("applied");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
        "sensor-nginx.conf",
        "state.json",
        "reading.json",
    ] {
        std::fs::copy(Path::new(APPLIED).join(file), project.join(file)).expect("the fixture");
    }
    // The router's clock is served over NTS from the instance's CA (Q-263),
    // whose root the build makes into the vault.
    admitted(project.as_os_str());
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    // The run's own words of an application's tests.
    println!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    // The first four, and the first that cannot be broken, are each nginx
    // read alike by curl and atomos's client (M4.254): held, they are the
    // differential's verdict.
    let asked = [
        "tests:the-sensor-is-up",
        "tests:the-offset-is-a-half",
        "tests:the-sensor-is-calibrated",
        "tests:a-hall-sensor-is-listed",
        "tests:a-reading-is-put",
        "tests:the-clock-lasts-a-day",
        "tests:the-clock-lasts-a-day-for-the-desk",
    ];
    let unbreakable = [
        "tests:no-sensor-is-faulty",
        "tests:the-state-is-not-deleted",
        "tests:the-sensor-was-started",
        "tests:the-sensor-said-it-started",
        "tests:the-sensor-said-nothing-critical",
    ];
    for claim in asked.iter().chain(&unbreakable) {
        assert_eq!(held_when_first_told(&said, claim), 1, "{claim}:\n{said}");
    }
    broken_and_mended(&said, &asked);
    let Some((_, broken)) = said.split_once("each said as it is broken") else {
        panic!("no breaking run was told:\n{said}");
    };
    for claim in unbreakable {
        assert!(
            broken.contains(&format!("- {claim} [")),
            "{claim} was not said unbreakable:\n{said}"
        );
    }
}
