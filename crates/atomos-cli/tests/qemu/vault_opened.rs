// SPDX-License-Identifier: Apache-2.0

//! The vault a machine opens at its start (Q-115): from the passphrase its
//! hypervisor hands it (Q-120, Q-123), and by a passphrase asked on its
//! console, again until it is the one.

use std::path::Path;
use std::time::Duration;

use atomos_config::expectations::traffic;
use atomos_config::requirements::{
    FEEDS, INGRESS, INGRESS_ATTACHED, JOURNAL, KEYRING, Measured, NFTABLES, THE_REST, UNBOUND,
    UPDATER,
};
use atomos_provider_simulator::{Concentrator, Proof, Refusal};
use atomos_qemu::machine::{self, Capture, Card, Credential};
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{declined_for, provider_saw};
use crate::acceptance::booted::{
    claim_held, every_claim_it_makes_about_itself, it_handed_over, left_out_of, reported, tail,
};
use crate::acceptance::building::{
    enrolled_firmware, its_raw_disk, on_what_it_needs, output, started_from,
};
use crate::acceptance::kept::{said_times, with_ssh_forwarded_to};
use crate::acceptance::shares::{every_part_held_within_its_share, its_uki};
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, ISP_PASSWORD, OPERATORS_TESTS_OF_THE_CLOCK, ROOT_READS_THE_JOURNAL,
    VAULTED_CLAIMS, WITHOUT_ITS_VAULT, every_secret_reaches_only_its_consumer,
    its_journal_and_powered_off, its_provider, named, on_its_office, the_sensor_is_handed_its_file,
    the_vaulted_machine_as_atomos_test_tests_it, vaulted, vaulted_built, vaulted_card,
    vaulted_office, vaulted_office_on, with_root_over_ssh,
};
use crate::common::administrator::acknowledging;
use crate::common::fixtures::edited;

/// The parts the vaulted machine runs, each of which its readout judges.
/// No push: nobody pushes it a version. Its receiver starts only for a
/// probe of its port, and ends at once, too small for systemd to say its
/// peak as it stops; unloaded then, in its layer's slice, it leaves none
/// to judge. A push is judged where one is made (`pushed`).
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
];

/// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: scenario. Oracle: observation.
#[test]
fn a_virtual_machine_opens_its_vault_from_its_hypervisor() {
    // Q-115, Q-120, Q-123 on a booted machine: the image carries the vault,
    // the hypervisor hands the machine its passphrase as the credential
    // `atomos.vault`, and the keyring opens the vault and holds it, and
    // NetworkManager asks it the network's secrets. With a credential that
    // does not open it, the machine runs without its secrets and says why:
    // [`a_vault_that_stays_shut_leaves_the_machine_serving_its_networks`].
    let at = workspace();
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's. And root logs in from the office, to read the journal.
    let configuration = vaulted(&at, |fixture| {
        with_root_over_ssh(&fixture) + OPERATORS_TESTS_OF_THE_CLOCK
    });
    acknowledging(&at, "vaulted.atomos.yaml", ROOT_READS_THE_JOURNAL);
    let own = vaulted_built(&at, &configuration);
    the_sensor_is_handed_its_file(&at);
    its_raw_disk(&at);

    // A concentrator that asks for PAP first and takes CHAP where it is
    // refused: the machine, whose file writes no method, admits CHAP alone
    // (A-7, Q-547's answer).
    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let (mut machine, port) = with_ssh_forwarded_to(Some(on_its_office()), |office| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                // Asked on its line what each part of it held.
                ports: vec![qemu::asked(&at)],
                ..behind(
                    &at,
                    (&provider, vaulted_office_on(office)),
                    std::iter::once(credential("atomos.vault", &own))
                        .chain(qemu::failing(&behind_the_provider))
                        .collect(),
                    None,
                )
            },
        )
    });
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
    // REQ: A-7, Q-547's answer. Technique: state transition on the wire --
    // PAP asked for, refused by the machine toward CHAP, and the session up
    // by CHAP. Oracle: RFC 1661 section 5.3, the decisions.
    let seen = provider.seen();
    for step in ["LCP asked for CHAP instead", "CHAP accepted"] {
        assert!(seen.iter().any(|saw| saw == step), "{step}: {seen:?}");
    }
    assert!(
        !seen.iter().any(|saw| saw.starts_with("PAP ")),
        "the machine sent its password in the clear: {seen:?}"
    );
    built_without_an_ordering_cycle(&said);
    // What each part of it held at most, once every claim was answered,
    // within what the requirements count it by (measurement 0240).
    let uki = its_uki(&output(&at, "manifest.json"));
    every_part_held_within_its_share(&mut machine, "vaulted", VAULTED, uki);
    // Read once the keyring gave NetworkManager the password the provider
    // took.
    let journal = its_journal_and_powered_off(&at, &mut machine, port);
    every_secret_reaches_only_its_consumer(&at, &own, (&said, &journal));

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
}

/// Requirement: Q-499, roadmap M7.34 -- a machine whose vault does not open
/// keeps running without its secrets: its LAN served by DHCP, its resolver
/// and firewall up, and exactly what needs a secret of the vault down.
/// Technique: scenario -- the vaulted machine, its office served by DHCP,
/// started once with the passphrase its hypervisor hands it and once more,
/// the same disk, with a credential that does not open its vault. Oracle:
/// the start that opened the vault, whose claims that held each hold again
/// but those [`without_its_vault`] names; and each claim the DHCP server
/// brings ([`SERVED_BY_DHCP`]) broken and mended on the daemon's line, the
/// vault still shut. The machine's other claims are broken and mended by
/// `atomos test` in [`a_virtual_machine_opens_its_vault_from_its_hypervisor`],
/// on the office as it is without a DHCP server.
#[test]
fn a_vault_that_stays_shut_leaves_the_machine_serving_its_networks() {
    let at = workspace();
    // Root logs in from the office, as on the hypervisor's machine: its
    // host key, sealed to the first machine's TPM, opens on no other.
    let configuration = vaulted(&at, |fixture| {
        with_root_over_ssh(&edited(&fixture, IN_MEMORY, IN_MEMORY_SERVING))
    });
    acknowledging(&at, "vaulted.atomos.yaml", ROOT_READS_THE_JOURNAL);
    serving_its_office(&at);
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);
    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            (&provider, vaulted_office()),
            std::iter::once(credential("atomos.vault", &own))
                .chain(qemu::failing(&behind_the_provider))
                .collect(),
            None,
        ),
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    let opened = held_claims(&said);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);
    without_its_vault(&at, &opened);
}

/// The digest the vaulted machine acknowledges its services' state in
/// memory by, its office served by no DHCP server.
const IN_MEMORY: &str = "74b471efd8e062b130bc0a18010dfe5a12905669271c2f355bda35a2c0642aa6";

/// [`IN_MEMORY`], the office served by the machine's DHCP server, whose
/// leases are kept in memory too.
const IN_MEMORY_SERVING: &str = "51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7";

/// The vaulted project in `at`, its office's devices given their addresses
/// by the machine's DHCP server, which serves whether the vault opens or
/// not (Q-499).
fn serving_its_office(at: &Path) {
    let project = at.join(atomos_config::project::FILE);
    let written = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        edited(
            &written,
            "    vlan: 10\n",
            "    vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n",
        ),
    )
    .expect("the office served by DHCP");
}

/// What the vaulted machine `said` as it booted holds no ordering cycle:
/// systemd built the boot's transaction over the image's own units -- the
/// keyring after the system bus and before `network-pre.target` among them
/// -- without deleting a job to break one, which it says on the console
/// (`systemd.journald.forward_to_console=1`) as "Found ordering cycle". That
/// the directive is in force on the machine is the claim
/// `vault:ordered_after_the_bus`, read back from its systemd; that it is
/// written is the keyring module's goldens'. The order the units then started
/// or stopped in is not asserted: the socket starts the bus long before the
/// keyring is ready, so chance would give it too.
fn built_without_an_ordering_cycle(said: &str) {
    let cycles: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("ordering cycle"))
        .collect();
    assert_eq!(cycles, Vec::<&str>::new(), "{}", tail(said));
}

/// The vaulted machine of the disk started from `at`, given a credential
/// that is not the passphrase: the vault does not open, and the machine runs
/// without its secrets (Q-499, roadmap M7.34) -- the provider there as
/// before, the office's wire too. The oracle is the same disk's start that
/// opened the vault, whose claims that held are `opened`: each holds again
/// but those of what needs a secret of the vault, which the list names and
/// each of which fails -- and nothing else fails. Named among them, as the
/// review of the block asked: DHCP served on the office's network, the
/// resolver answering, the firewall's ruleset loaded and NetworkManager
/// behind it, each behind no gate. A boot whose vault does not open is
/// marked good where everything else holds (the coordinator's ruling of
/// 2026-12-24), so the daemon's summary comes.
fn without_its_vault(at: &Path, opened: &[String]) {
    let shut = at.join("shut");
    std::fs::create_dir_all(&shut).expect("a directory for the second machine");
    let provider = its_provider(&shut, Proof::Pap);
    let without: Vec<(&str, &str)> = [WITHOUT_ITS_VAULT, BEHIND_THE_PROVIDER, ANOTHER_TPM].concat();
    // On the floor of its image, a plane's, as every machine of it.
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &shut),
        &shut,
        &on_what_it_needs(
            at,
            machine::Machine {
                // Asked on its line to break and mend what it serves by
                // DHCP, its vault still shut.
                ports: vec![qemu::asked(&shut)],
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![
                    Card {
                        network: provider.card().clone(),
                        ..vaulted_card()
                    },
                    vaulted_office(),
                ],
                credentials: [
                    credential("atomos.vault", "not the passphrase"),
                    unclocked(at, &shut),
                ]
                .into_iter()
                .chain(qemu::failing(&named(&without)))
                .collect(),
                ..described(&shut)
            },
        ),
    );
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    it_handed_over(&said);
    for line in [
        "atomos-keyring: warning[vault-not-opened]: the vault did not open at this start: the \
         passphrase it was given does not open it",
        "start the machine again with the vault's passphrase",
        "Failed to start atomos-vault-opened.service",
    ] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    // Never halted (decision 0152 §7), and the reason as a person at the
    // console reads it: the line's priority is the journal's to keep, not
    // the screen's to show.
    for line in ["reboot: System halted", "<2>atomos-keyring"] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
    for claim in [
        "vault:not_opened_stops_itself/hypervisor",
        "vault:network_never_waits/hypervisor",
        "vault:opened_by/hypervisor",
        "vault:serves_without/NetworkManager.service",
        "vault:serves_without/nftables.service",
        "vault:serves_without/unbound.service",
        // DHCP served on the office's network, its resolver answering, the
        // firewall's ruleset loaded, the clock kept and served without its
        // NTS certificate, and the version marked good.
        DEGRADED_DHCP,
        "hardening:running/unbound.service",
        "dns:resolves_through_itself",
        "firewall:reverse_path/vpn",
        "firewall:before_the_network",
        "hardening:running/atomos-time.service",
        "time:synchronised",
        "updates:blessed",
    ] {
        assert!(claim_held(&said, claim), "{claim}:\n{}", tail(&said));
        assert!(
            opened.iter().any(|held| held == claim),
            "{claim} held on the start that opened the vault too"
        );
    }
    every_claim_it_makes_about_itself(&said, &without, 20);
    let held = held_claims(&said);
    let lost: Vec<&String> = opened
        .iter()
        .filter(|claim| !held.contains(claim))
        .filter(|claim| !without.iter().any(|(listed, _)| claim.starts_with(listed)))
        .collect();
    assert_eq!(lost, Vec::<&String>::new(), "{}", tail(&said));
    for claim in SERVED_BY_DHCP {
        assert!(claim_held(&said, claim), "{claim}:\n{}", tail(&said));
        broken_and_mended_on_its_line(&mut machine, claim);
    }
}

/// The claims the office's DHCP server brings onto the vaulted machine
/// (Q-499): Kea and what serves beside it -- the lease names, the ingress
/// limits and their clients -- the range, the port, the leases in memory
/// and the subdomain a network that hands addresses out has. Each is broken
/// and mended once, in the state it speaks about: the vault shut.
const SERVED_BY_DHCP: &[&str] = &[
    DEGRADED_DHCP,
    "hardening:confined/atomos-kea@office.service",
    "hardening:running/atomos-lease-names.service",
    "hardening:confined/atomos-lease-names.service",
    "hardening:running/atomos-ingress-clients.service",
    "hardening:confined/atomos-ingress-clients.service",
    "ingress:served/office",
    "ingress:dhcp_held_back/office",
    "ingress:late_port/office",
    "networks:dhcp_range/office",
    "networks:subdomain/office",
    "firewall:limit/office/udp/67",
    "state:in_memory/var/lib/kea",
];

/// `claim` broken by the daemon of `machine` on its line (docs/boot/testd.md,
/// "Asked on its line"), asked until it fails, mended, and asked until it
/// holds again -- each within an answer's patience, which holds the
/// daemon's own (a breaker whose effect takes a moment, a service that
/// takes a moment to come back).
fn broken_and_mended_on_its_line(machine: &mut Machine, claim: &str) {
    let broke = machine.told(
        &format!("break {claim}"),
        told_broken,
        Timeout::Scenario.duration(),
    );
    assert!(!broke.contains('\t'), "{claim} was not broken: {broke}");
    asked_until(machine, claim, "failed");
    let mended = machine.told(
        &format!("mend {claim}"),
        told_mended,
        Timeout::Scenario.duration(),
    );
    assert!(!mended.contains('\t'), "{claim} was not mended: {mended}");
    asked_until(machine, claim, "ok");
}

/// `claim` asked of `machine` on its line until its answer is `word` --
/// `ok` or `failed` -- asked once more after an answer's patience at the
/// latest.
fn asked_until(machine: &mut Machine, claim: &str, word: &str) {
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        let answer = machine.told(
            &format!("ask {claim}"),
            told_answer,
            Timeout::Scenario.duration(),
        );
        if answer.contains(&format!("TESTD {word} {claim} ")) {
            return;
        }
        assert!(
            std::time::Instant::now() < until,
            "{claim} was not {word} within an answer's patience: {answer}"
        );
    }
}

/// The line the daemon said a claim broken by.
fn told_broken(said: &str) -> Option<&str> {
    whole_line_from(said, "TESTD broke ")
}

/// The line the daemon said a claim mended by.
fn told_mended(said: &str) -> Option<&str> {
    whole_line_from(said, "TESTD mended ")
}

/// The line the daemon answered a claim asked once by.
fn told_answer(said: &str) -> Option<&str> {
    whole_line_from(said, "TESTD ok ").or_else(|| whole_line_from(said, "TESTD failed "))
}

/// The first whole line of `said` from `start`.
fn whole_line_from<'a>(said: &'a str, start: &str) -> Option<&'a str> {
    let from = said.find(start)?;
    let to = from + said[from..].find('\n')?;
    Some(&said[from..to])
}

/// What the same disk does not do started beside a TPM of its own, the
/// second machine's here: the SSH host key the first machine's TPM sealed
/// opens on no other, so it answers with another -- the harness's, not the
/// vault's.
const ANOTHER_TPM: &[(&str, &str)] = &[(
    "ssh:host_key_sealed",
    "the host key sealed to the first machine's TPM opens on no other",
)];

/// The claim the vaulted machine serves DHCP on its office's network by.
const DEGRADED_DHCP: &str = "hardening:running/atomos-kea@office.service";

/// The ids of the claims that held on the boot that `said` it.
fn held_claims(said: &str) -> Vec<String> {
    reported(said)
        .into_iter()
        .filter_map(|line| line.strip_prefix("TESTD ok "))
        .filter_map(|line| line.split(' ').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: nobody hands the machine its passphrase, so it asks
    // on its console -- here the serial line -- through systemd's password
    // agents, and asks again when what was typed does not open the vault.
    let at = workspace();
    let configuration = vaulted(&at, |fixture| {
        let fixture = edited(&fixture, "unlock: hypervisor", "unlock: passphrase");
        // PAP admitted beside CHAP, acknowledged for `external` (A-7, Q-547's
        // answer), where the other machine admits CHAP alone: each profile
        // says what it was told, as its claims hold.
        let fixture = edited(
            &fixture,
            "      password: vault:isp\n",
            "      password: vault:isp\n      authentication: pap\n",
        );
        edited(&fixture, "acknowledge:\n", PAP_ACKNOWLEDGED)
    });
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    // A provider that asks for MS-CHAPv1 first, which no machine may agree
    // to: declined, and CHAP taken, which the machine asks for before PAP
    // even where it admits PAP.
    let provider = its_provider(&at, Proof::MsChapV1);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let line = at.join("external.pcap");
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            (&provider, vaulted_office()),
            qemu::failing(&behind_the_provider).into_iter().collect(),
            Some(captured(&line)),
        ),
    );
    let question = "the passphrase of this machine's vault";
    // Typed once the console's password agent reads: it lets go of what was
    // typed before it began, as a person would see by waiting for it.
    // Waited for by the agent's own prompt, which it writes after its
    // `Starting password query` line, as the second question is below: read
    // at that line, the prompt was not there yet (the QEMU run of 2026-12-25
    // on build16 of a60c5cd08c, the prompt on the serial line's next line).
    let said = said_times(&machine, question, 1, Timeout::Boot.duration());
    assert!(said.contains(question), "it did not ask:\n{}", tail(&said));
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the console's password agent reading, a second after its prompt for the passphrase and before a line is typed: that it keeps what is typed from the moment its prompt is on the serial line is not proven; the event it should wait on instead: the agent's read itself, once its prompt is proven to follow it, the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line("not the passphrase");
    // Waited for by the agent's own prompt, which it writes after its
    // `Starting password query` line: read at that line, the prompt was not
    // there yet (the effect run of 2026-12-25).
    let said = said_times(&machine, question, 2, Timeout::Boot.duration());
    assert!(
        said.contains("that passphrase does not open the vault; asked again")
            && said.matches(question).count() >= 2,
        "a wrong passphrase was not asked again:\n{}",
        tail(&said)
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the console's password agent reading, a second after its prompt for the passphrase and before a line is typed: that it keeps what is typed from the moment its prompt is on the serial line is not proven; the event it should wait on instead: the agent's read itself, once its prompt is proven to follow it, the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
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
        "vault:not_opened_stops_itself/passphrase",
        "vault:not_opened_falls_back/passphrase",
        "vault:network_never_waits/passphrase",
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
    declined_for(&provider.seen(), Proof::MsChapV1, Proof::Chap);
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok networks:pppoe_authentication/external ")),
        "the profile does not admit PAP as acknowledged:\n{}",
        tail(&said)
    );
    // REQ: A-7, Q-547's answer -- PAP admitted is PAP agreed to where the
    // concentrator takes nothing else. Technique: state transition (hung
    // up, dialled again against a concentrator that insists on PAP).
    // Oracle: the acknowledgement written.
    provider.hang_up_asking(Proof::PapAlone(Refusal::Terminated));
    provider_saw(&provider, "PAP accepted", Timeout::Scenario.duration());
    // The breaker of the claim of
    // [`stays_down_against`]: a machine that does send its password in the
    // clear, read by the same wire and the same checker, is found out --
    // its PAP request, and the password's bytes in it.
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    let found = in_the_clear(&std::fs::read(&line).expect("the line's capture"));
    assert!(
        found.iter().any(|said| said.starts_with("a PAP frame"))
            && found.iter().any(|said| said.starts_with("the password")),
        "a machine that sent its password in the clear was not found out: {found:?}"
    );
}

/// The capture of a card of the machine's, into `file`: every frame whole
/// up to what a PAP request or a control packet can hold.
fn captured(file: &Path) -> Capture {
    Capture {
        file: file.to_path_buf(),
        length: traffic::KEPT,
    }
}

/// PPP's protocols, as a capture reads them (RFC 1661 section 2; RFC 1334,
/// RFC 1332, RFC 5072).
const PAP: u16 = 0xc023;
const IPCP: u16 = 0x8021;
const IPV6CP: u16 = 0x8057;
const IPV4: u16 = 0x0021;
const LCP: u16 = 0xc021;

/// What the capture of a line, `wire`, shows of a password in the clear:
/// every frame of PAP a session carried, by its card, and every place the
/// password's bytes stand in the file -- nothing where there is none.
fn in_the_clear(wire: &[u8]) -> Vec<String> {
    let crossed = traffic::read(wire)
        .unwrap_or_else(|why| panic!("the line's capture: {why}"))
        .in_sessions();
    let password = ISP_PASSWORD.as_bytes();
    crossed
        .iter()
        .filter(|(_, protocol)| *protocol == PAP)
        .map(|(card, _)| format!("a PAP frame from {card:02x?}"))
        .chain(
            wire.windows(password.len())
                .enumerate()
                .filter(|(_, window)| *window == password)
                .map(|(at, _)| format!("the password at byte {at} of the capture")),
        )
        .collect()
}

/// The project's acknowledgement of `pppoe-password-in-the-clear` for
/// `external`, at the head of the vaulted machine's list: its digest the
/// framed digest (domain "atomos finding facts") of the identifier,
/// `external` and "networks.pppoe.authentication: pap", by an independent
/// implementation (Python's hashlib over the length-prefixed fields).
const PAP_ACKNOWLEDGED: &str = "acknowledge:\n  - warning: pppoe-password-in-the-clear\n    \
     subject: external\n    digest: \
     6b5c0d4096f55b66689e74feb92c6ea944c6fcb7c87dee3f7308050934e440b4\n    because: a test of a \
     line whose concentrator may ask for PAP\n";

/// REQ: A-7, Q-547's answer -- a line whose configuration does not
/// acknowledge `pppoe-password-in-the-clear` never sends its password in
/// the clear, even to a concentrator that takes PAP alone, and stays down,
/// whichever of the two endings the concentrator gives a refusal of PAP:
/// LCP opened without a method and ended at once by its Terminate-Request,
/// as pppd lets go of a peer that refused to authenticate (here, and RFC
/// 1661 section 5.5), or the machine's Configure-Reject answered by nothing
/// ([`a_line_without_the_acknowledgement_stays_down_against_a_concentrator_that_leaves_its_reject_unanswered`]).
/// Technique: state transition against a hostile peer (PAP asked, Naked
/// toward CHAP, asked again, Rejected), its claim read from the wire --
/// the provider's simulator is the program under change, no witness of
/// itself -- and broken by the machine of
/// [`a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one`], whose
/// acknowledgement lets it send PAP. Oracle: the decisions, RFC 1661
/// sections 5.3 to 5.5, RFC 1334.
///
/// What it does not show: that the person learns why. Under pppd neither
/// pppd nor NetworkManager names PAP -- the first ending reads "LCP
/// terminated by peer" and the reason `ppp-disconnect`, the second
/// `ppp-failed` -- and atomos says nothing of its own; atomos's own client
/// on the line names the method and the acknowledgement (roadmap M4.29,
/// its "Left", carried by 12-netswitch).
#[test]
fn a_line_without_the_acknowledgement_stays_down_against_a_concentrator_that_ends_it() {
    stays_down_against(Refusal::Terminated);
}

/// The claim of
/// [`a_line_without_the_acknowledgement_stays_down_against_a_concentrator_that_ends_it`],
/// against a concentrator that answers the machine's Configure-Reject of
/// PAP with nothing, as some providers do: its request sent again on its
/// Restart timer until it gives up (RFC 1661 section 4.6).
#[test]
fn a_line_without_the_acknowledgement_stays_down_against_a_concentrator_that_leaves_its_reject_unanswered()
 {
    stays_down_against(Refusal::Unanswered);
}

/// How many sessions the machine is watched dialling: the line stays down
/// over the attempts after the first, not at one alone.
const ATTEMPTS: usize = 3;

/// The vaulted machine, whose file acknowledges no PAP, on a line whose
/// concentrator takes PAP alone and meets its refusal as `refusal` says:
/// watched over [`ATTEMPTS`] sessions, then its line read.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn stays_down_against(refusal: Refusal) {
    let at = workspace();
    let configuration = vaulted(&at, |fixture| fixture);
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    let provider = its_provider(&at, Proof::PapAlone(refusal));
    let line = at.join("external.pcap");
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            (&provider, vaulted_office()),
            vec![credential("atomos.vault", &own)],
            Some(captured(&line)),
        ),
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    let reported = reported(&said);
    // Down, as the machine itself reports it: no session with an address
    // on its device, and no way out through it.
    for claim in [
        "networks:pppoe_session/external",
        "networks:way_out/external",
    ] {
        assert!(
            reported
                .iter()
                .any(|line| line.starts_with(&format!("TESTD failed {claim} "))),
            "{claim} is not reported down:\n{}",
            tail(&said)
        );
    }
    provider_saw(
        &provider,
        &format!("PADR: session {ATTEMPTS}"),
        Timeout::Scenario.duration(),
    );
    // Asked for PAP, refused toward CHAP, asked again: the hostile peer was
    // met, in every session watched.
    let seen = provider.seen();
    assert!(
        seen.iter().any(|saw| saw == "LCP asked for PAP again"),
        "the machine was never asked for PAP twice: {seen:?}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    let wire = std::fs::read(&line).expect("the line's capture");
    let crossed = traffic::read(&wire)
        .unwrap_or_else(|why| panic!("the line's capture: {why}"))
        .in_sessions();
    let machine_s = vaulted_card().address.0;
    // What crossed, kept with the run's output: each side's frames by
    // their protocol, counted.
    let mut counted = std::collections::BTreeMap::new();
    for (card, protocol) in &crossed {
        let side = if *card == machine_s {
            "machine"
        } else {
            "concentrator"
        };
        *counted
            .entry((side, format!("{protocol:#06x}")))
            .or_insert(0_usize) += 1;
    }
    println!("the line carried, by side and PPP protocol: {counted:?}");
    // The control: the capture saw the sessions -- the machine's LCP and
    // the concentrator's.
    assert!(
        crossed
            .iter()
            .any(|(card, protocol)| *card == machine_s && *protocol == LCP)
            && crossed
                .iter()
                .any(|(card, protocol)| *card != machine_s && *protocol == LCP),
        "the capture saw no session's LCP: {crossed:02x?}"
    );
    // No PAP request on the wire, and the password's bytes nowhere in it.
    let found = in_the_clear(&wire);
    assert!(
        found.is_empty(),
        "the password crossed in the clear: {found:?}"
    );
    // Nothing of a network: the concentrator opened no IPCP or IPv6CP, so
    // no address and no route came of the line, and no IP crossed it.
    let carried: Vec<&([u8; 6], u16)> = crossed
        .iter()
        .filter(|(card, protocol)| {
            *protocol == IPV4 || (*card != machine_s && matches!(*protocol, IPCP | IPV6CP))
        })
        .collect();
    assert!(
        carried.is_empty(),
        "the line carried a network: {carried:02x?}"
    );
}

/// The vaulted machine's claims its world cannot hold for want of a clock,
/// each with why, left out of what its daemon asks ([`left_out_of`]) as the
/// gateway built without its settings leaves them out (`UNBOUND`): past its
/// provider there is no world, so no server sets its clock, and the raise
/// of the minimum waits five minutes for one before it is skipped -- both
/// halves of the minimum then the epoch's day, and their claims waiting
/// those five minutes before they fail. They are asked and broken where a
/// server sets the clock:
/// `floor::an_update_of_a_day_before_the_minimum_is_refused_though_newer_than_the_version_that_runs`.
const UNCLOCKED: &[(&str, &str)] = &[
    ("updates:floor", super::NO_CLOCK),
    ("updates:recorded", super::NO_CLOCK),
];

/// [`UNCLOCKED`] of the image built in `at`, written into `into` as the
/// credential its daemon reads what it leaves out from.
fn unclocked(at: &Path, into: &Path) -> Credential {
    let file = into.join("left-out.credential");
    left_out_of(
        &std::fs::read(output(at, "efi")).expect("the image"),
        UNCLOCKED,
        &file,
    );
    Credential::File(file)
}

/// The vaulted machine on its floor, on its provider's wire -- captured
/// as `capture` says, where it says -- and on `office`, the office's card,
/// handed `credentials`: the one machine every test here starts first.
fn behind(
    at: &Path,
    (provider, office): (&Concentrator, Card),
    mut credentials: Vec<Credential>,
    capture: Option<Capture>,
) -> machine::Machine {
    credentials.push(unclocked(at, at));
    on_what_it_needs(
        at,
        machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                Card {
                    network: provider.card().clone(),
                    capture,
                    ..vaulted_card()
                },
                office,
            ],
            credentials,
            ..described(at)
        },
    )
}
