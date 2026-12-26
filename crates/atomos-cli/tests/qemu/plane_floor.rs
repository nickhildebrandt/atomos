// SPDX-License-Identifier: Apache-2.0

//! The Management Plane's machine below its floor and on it (Q-513, decision
//! 0099, roadmap M9.56): the vaulted fixture's machine, which runs its
//! project's plane, booted from one build in 8 GiB with no `NVMe` disk and
//! then on its floor.

use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card};
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{claim_held, it_handed_over, reported, reported_at, tail};
use crate::acceptance::building::{enrolled_firmware, its_raw_disk, on_its_floor, started_from};
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, its_provider, named, vaulted, vaulted_built, vaulted_card, vaulted_office,
};

/// The claims of the machine's hardware reader, each of which holds the
/// machine to what its running version needs (`atomos-update hardware`).
const HARDWARE: [&str; 4] = [
    "updates:hardware",
    "updates:hardware_secure_boot",
    "updates:hardware_disks",
    "updates:hardware_memory",
];

/// The vaulted machine built in `at`, its own vault's passphrase `own`,
/// booted in `memory` mebibytes -- on its floor where `floored` -- behind its
/// provider, from its overlay in `at`, its own files in `at`'s `name`: what
/// its daemon answered on its own line, up to its summary and every answer
/// the summary counts read.
fn the_vaulted_machine_booted(
    at: &std::path::Path,
    name: &str,
    own: &str,
    (memory, floored): (u64, bool),
) -> atomos_testkit::qemu::Answered {
    let here = at.join(name);
    std::fs::create_dir_all(&here).expect("a directory for the machine");
    let provider = its_provider(&here, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let described = machine::Machine {
        memory: machine::mebibytes(memory),
        disks: vec![booted_from(&started_from(at))],
        cards: vec![
            Card {
                network: provider.card().clone(),
                ..vaulted_card()
            },
            vaulted_office(),
        ],
        credentials: std::iter::once(credential("atomos.vault", own))
            .chain(qemu::failing(&behind_the_provider))
            .collect(),
        // Its daemon's line, which its answers come back on.
        ports: vec![qemu::asked(&here)],
        ..described(&here)
    };
    let described = if floored {
        on_its_floor(at, described)
    } else {
        described
    };
    let mut started = Machine::start(
        &enrolled_firmware(&at.join("keys"), &here),
        &here,
        &described,
    );
    let answered = reported_at(&started, 0, Timeout::Boot.duration());
    let said = plain(&started.until(
        &["Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    started
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    answered
}

/// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
#[test]
fn a_plane_machine_of_8_gib_is_told_short_of_its_floor_and_on_its_floor_is_not() {
    // Q-513 through decision 0099, by the comparison the installer, `atomos
    // doctor` and the machine's own reader share: the machine its project's
    // plane runs on, booted from its build in 8 GiB with no NVMe disk, is
    // read to lack what the version it runs needs -- 16 GiB and a local NVMe
    // disk of 256 GB -- and its hardware reader says so at the highest
    // priority, each of its claims failing. The breaker is the same build
    // on the same overlay, given its floor and nothing else: every one of
    // them holds.
    let at = workspace();
    let configuration = vaulted(&at, |fixture| fixture);
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    let short = the_vaulted_machine_booted(&at, "short", &own, (8192, false));
    for claim in HARDWARE {
        assert!(
            !claim_held(&short, claim),
            "{claim} held on 8 GiB:\n{}",
            tail(&short)
        );
    }
    let told: Vec<&str> = reported(&short)
        .into_iter()
        .filter(|line| line.starts_with("TESTD failed updates:hardware "))
        .collect();
    assert!(
        told.iter().any(|line| {
            line.contains("memory: 16384 MiB at the minimum, and the machine has ")
                && line.contains("NVMe")
        }),
        "the reader did not say the floor it fell short of: {told:?}"
    );

    let floored = the_vaulted_machine_booted(&at, "floored", &own, (8192, true));
    for claim in HARDWARE {
        assert!(
            claim_held(&floored, claim),
            "{claim} failed on its floor:\n{}",
            tail(&floored)
        );
    }
}
