// SPDX-License-Identifier: Apache-2.0

//! A machine something shows on the screen of, tested by `atomos test` on a
//! machine with a screen (roadmap M0.190): the lobby's kiosk, as an
//! operator tests it, every claim about its screen held -- as the
//! acceptance tests start a kiosk, with a VGA card.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    atomos_test_told, held_when_first_told, image_at_most, prober,
};
use crate::acceptance::vm::changed_in_its_project;
use crate::common::fixtures::{KIOSK_CONFIGURATION, office_left_to_the_settings};

/// The claims of the kiosk that need a screen to hold: its compositor runs
/// on the machine's display, its browser shows the page there, and what it
/// asks of devices is refused there (docs/modules/kiosk.md), the cards
/// among them.
const ON_ITS_SCREEN: [&str; 5] = [
    "kiosk:running",
    "kiosk:shows",
    "kiosk:display",
    "kiosk:devices",
    "kiosk:cards",
];

#[test]
fn the_lobby_s_kiosk_tested_by_atomos_test_holds_every_claim_of_its_screen() {
    // Technique: an end-to-end example (roadmap M0.190). Oracle: the
    // kiosk's claims (docs/modules/kiosk.md), each of which holds on a
    // machine with a screen, which `atomos test` starts each of a project with
    // (manual/src/concepts/how-a-machine-is-tested.md).
    // The kiosk and the prober beside it.
    let _machines =
        qemu::declared(Machines::of(1, image_at_most(), Display::OF_A_MACHINE).and(prober()));
    let at = workspace();
    let project = at.join("lobby");
    let kiosk = changed_in_its_project(&project, KIOSK_CONFIGURATION, |text| {
        office_left_to_the_settings(&text)
    });
    let settings = project.join("kiosk01.settings.yaml");
    std::fs::write(
        &settings,
        "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: 52:54:00:00:10:01\n    \
         tagged: false\nadapters:\n  - adapter: 52:54:00:00:10:01\n    bus: pci\n",
    )
    .expect("the settings");
    let settings = settings.to_str().expect("a path that is text");
    let (said, passed) = atomos_test_told(
        &kiosk,
        &at,
        &[
            "--settings",
            settings,
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the lobby's test failed:\n{said}");
    for claim in ON_ITS_SCREEN {
        assert_eq!(
            held_when_first_told(&said, claim),
            1,
            "{claim} held, on its screen:\n{said}"
        );
    }
}
