// SPDX-License-Identifier: Apache-2.0

//! A machine whose vault nobody hands its passphrase (Q-115, decision
//! 0031): it asks on its console -- here the serial line -- through
//! systemd's password agents, asks again when what was typed does not open
//! the vault, and starts once it is the one.

use std::time::Duration;

use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card};
use atomos_testkit::qemu::{self, Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::{
    BEHIND_THE_PROVIDER, declined_for, edited, enrolled_firmware,
    every_claim_it_makes_about_itself, its_provider, named, reported, said_times, started_from,
    tail, vaulted, vaulted_built, vaulted_card, vaulted_office,
};

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: nobody hands the machine its passphrase, so it asks
    // on its console -- here the serial line -- through systemd's password
    // agents, and asks again when what was typed does not open the vault.
    let at = workspace("built-asking");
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
    let (disk, own) = vaulted_built(&at, &configuration);
    let file = at.join("asking.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");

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
