// SPDX-License-Identifier: Apache-2.0

//! The vault a machine opens at its start (Q-115): from the passphrase its
//! hypervisor hands it (Q-120, Q-123), and by a passphrase asked on its
//! console, again until it is the one.

use std::time::Duration;

use atomos_config::requirements::{
    FEEDS, INGRESS, INGRESS_ATTACHED, JOURNAL, KEYRING, Measured, NFTABLES, PUSHES, THE_REST,
    UNBOUND, UPDATER,
};
use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card};
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::declined_for;
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{enrolled_firmware, its_raw_disk, output, started_from};
use crate::acceptance::kept::said_times;
use crate::acceptance::shares::{every_part_held_within_its_share, its_uki};
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, OPERATORS_TESTS_OF_THE_CLOCK, VAULTED_CLAIMS, its_provider, named,
    the_sensor_is_handed_its_file, the_vaulted_machine_as_atomos_test_tests_it, vaulted,
    vaulted_built, vaulted_card, vaulted_office,
};
use crate::common::fixtures::edited;

/// The parts the vaulted machine runs, each of which its readout judges.
const VAULTED: &[Measured] = &[
    THE_REST,
    UNBOUND,
    NFTABLES,
    INGRESS,
    INGRESS_ATTACHED,
    FEEDS,
    JOURNAL,
    KEYRING,
    UPDATER,
    PUSHES,
];

#[test]
fn a_virtual_machine_opens_its_vault_from_its_hypervisor() {
    // Q-115, Q-120, Q-123 on a booted machine: the image carries the vault,
    // the hypervisor hands the machine its passphrase as the credential
    // `atomos.vault`, and the keyring opens the vault and holds it before
    // NetworkManager starts. With a credential that does not open it, the
    // machine stops and says why -- never a way around it.
    let at = workspace();
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's.
    let configuration = vaulted(&at, |fixture| fixture + OPERATORS_TESTS_OF_THE_CLOCK);
    let own = vaulted_built(&at, &configuration);
    the_sensor_is_handed_its_file(&at);
    its_raw_disk(&at);

    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![
                Card {
                    network: provider.card().clone(),
                    ..vaulted_card()
                },
                vaulted_office(),
            ],
            credentials: std::iter::once(credential("atomos.vault", &own))
                .chain(qemu::failing(&behind_the_provider))
                .collect(),
            // Asked on its line what each part of it held.
            ports: vec![qemu::asked(&at)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    for claim in VAULTED_CLAIMS {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    every_claim_it_makes_about_itself(&said, BEHIND_THE_PROVIDER, 20);
    assert!(
        !said.contains("the ISP's password"),
        "the secret itself reached the console"
    );
    let seen = provider.seen();
    assert!(
        seen.iter().any(|step| step == "PAP accepted"),
        "the provider let nobody in: {seen:?}"
    );
    // What each part of it held at most, once every claim was answered,
    // within what the requirements count it by (measurement 0240).
    let uki = its_uki(&output(&at, "manifest.json"));
    every_part_held_within_its_share(&mut machine, "vaulted", VAULTED, uki);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    // The same disk, and a credential that is not the passphrase.
    let wrong = at.join("wrong");
    std::fs::create_dir_all(&wrong).expect("a directory for the second machine");
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &wrong),
        &wrong,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![vaulted_card()],
            credentials: vec![credential("atomos.vault", "not the passphrase")],
            ..described(&wrong)
        },
    );
    let said = plain(&machine.until(
        &[
            "atomos-keyring: the vault does not open",
            "reboot: System halted",
        ],
        Timeout::Boot.duration(),
    ));
    assert!(
        !said.contains("TESTD summary"),
        "a machine whose vault did not open went on to answer its claims:\n{}",
        tail(&said)
    );
    // The reason, as a person at the console reads it: the line's priority
    // is the journal's to keep, not the screen's to show.
    assert!(
        said.lines()
            .any(|line| line.contains("atomos-keyring: the vault does not open"))
            && !said.contains("<2>atomos-keyring"),
        "{}",
        tail(&said)
    );
    // Halted, it holds its memory until it is gone: gone before the test
    // boots two more.
    drop(machine);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
}

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: nobody hands the machine its passphrase, so it asks
    // on its console -- here the serial line -- through systemd's password
    // agents, and asks again when what was typed does not open the vault.
    let at = workspace();
    let configuration = vaulted(&at, |fixture| {
        let fixture = edited(&fixture, "unlock: hypervisor", "unlock: passphrase");
        // PAP, chosen, where the other machine negotiates: the provider
        // takes either, and each profile says what it was told.
        edited(
            &fixture,
            "      password: vault:isp\n",
            "      password: vault:isp\n      authentication: pap\n",
        )
    });
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    // A provider that asks for MS-CHAPv1 first, which no machine may agree
    // to: declined, and PAP taken where the machine asks for it.
    let provider = its_provider(&at, Proof::MsChapV1);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![
                Card {
                    network: provider.card().clone(),
                    ..vaulted_card()
                },
                vaulted_office(),
            ],
            credentials: qemu::failing(&behind_the_provider).into_iter().collect(),
            ..described(&at)
        },
    );
    let question = "the passphrase of this machine's vault";
    // Typed once the console's password agent reads: it lets go of what was
    // typed before it began, as a person would see by waiting for it.
    let asking = "Starting password query on /dev/ttyS0";
    let said = said_times(&machine, asking, 1, Timeout::Boot.duration());
    assert!(said.contains(question), "it did not ask:\n{}", tail(&said));
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the console's password agent reading, a second after its `Starting password query` line and before a line is typed; the event it should wait on instead: the agent's own prompt for the passphrase, which it writes on the serial line once it reads, the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line("not the passphrase");
    let said = said_times(&machine, asking, 2, Timeout::Boot.duration());
    assert!(
        said.contains("that passphrase does not open the vault; asked again")
            && said.matches(question).count() >= 2,
        "a wrong passphrase was not asked again:\n{}",
        tail(&said)
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the console's password agent reading, a second after its `Starting password query` line and before a line is typed; the event it should wait on instead: the agent's own prompt for the passphrase, which it writes on the serial line once it reads, the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(&own);
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    for claim in [
        "vault:held_open/passphrase",
        "vault:opened_by/passphrase",
        "vault:not_opened_halts/passphrase",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    every_claim_it_makes_about_itself(&said, BEHIND_THE_PROVIDER, 20);
    declined_for(&provider.seen(), Proof::MsChapV1, Proof::Pap);
}
