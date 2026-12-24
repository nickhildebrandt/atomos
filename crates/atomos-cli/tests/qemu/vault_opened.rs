// SPDX-License-Identifier: Apache-2.0

//! The vault a machine opens at its start (Q-115): from the passphrase its
//! hypervisor hands it (Q-120, Q-123), and by a passphrase asked on its
//! console, again until it is the one.

use std::path::Path;
use std::time::Duration;

use atomos_provider_simulator::{Concentrator, Proof};
use atomos_qemu::machine::{self, Card, Credential};
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{declined_for, provider_saw};
use crate::acceptance::booted::{
    claim_held, every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{enrolled_firmware, its_raw_disk, on_its_floor, started_from};
use crate::acceptance::kept::said_times;
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, OPERATORS_TESTS_OF_THE_CLOCK, VAULTED_CLAIMS, WITHOUT_ITS_VAULT,
    its_provider, named, the_sensor_is_handed_its_file,
    the_vaulted_machine_as_atomos_test_tests_it, vaulted, vaulted_built, vaulted_card,
    vaulted_office,
};
use crate::common::fixtures::edited;

#[test]
fn a_virtual_machine_opens_its_vault_from_its_hypervisor() {
    // Q-115, Q-120, Q-123 on a booted machine: the image carries the vault,
    // the hypervisor hands the machine its passphrase as the credential
    // `atomos.vault`, and the keyring opens the vault and holds it, and
    // NetworkManager asks it the network's secrets. With a credential that
    // does not open it, the machine runs without its secrets and says why
    // -- never a way around it (Q-499).
    let at = workspace();
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's.
    let configuration = vaulted(&at, |fixture| fixture + OPERATORS_TESTS_OF_THE_CLOCK);
    let own = vaulted_built(&at, &configuration);
    the_sensor_is_handed_its_file(&at);
    its_raw_disk(&at);

    // A concentrator that asks for PAP first and takes CHAP where it is
    // refused: the machine, whose file writes no method, admits CHAP alone
    // (A-7, Q-547's answer).
    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            &provider,
            std::iter::once(credential("atomos.vault", &own))
                .chain(qemu::failing(&behind_the_provider))
                .collect(),
        ),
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
    let opened = held_claims(&said);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    without_its_vault(&at, &opened);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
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
    let without: Vec<(&str, &str)> = [WITHOUT_ITS_VAULT, BEHIND_THE_PROVIDER].concat();
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &shut),
        &shut,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                Card {
                    network: provider.card().clone(),
                    ..vaulted_card()
                },
                vaulted_office(),
            ],
            credentials: std::iter::once(credential("atomos.vault", "not the passphrase"))
                .chain(qemu::failing(&named(&without)))
                .collect(),
            ..described(&shut)
        },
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
    for claim in [
        "vault:not_opened_degrades/hypervisor",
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
}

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
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            &provider,
            qemu::failing(&behind_the_provider).into_iter().collect(),
        ),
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
        "vault:not_opened_degrades/passphrase",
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
    provider.hang_up_asking(Proof::PapAlone);
    provider_saw(&provider, "PAP accepted", Timeout::Scenario.duration());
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
/// the clear, even to a concentrator that takes PAP alone: the session stays
/// down, the machine reports it down and its journal says the session
/// failed. Technique: state transition against a hostile peer (PAP asked,
/// refused toward CHAP, asked again). Oracle: the decisions, RFC 1661
/// section 5.3. pppd says nothing of a method it refuses at its default
/// level; NetworkManager ends each attempt after its 30 seconds and says
/// the connection failed with the reason `ppp-failed` (seen on the run of
/// 2026-12-23, its serial log kept with the run's evidence).
#[test]
fn a_line_without_the_acknowledgement_stays_down_against_a_concentrator_that_takes_pap_alone() {
    let at = workspace();
    let configuration = vaulted(&at, |fixture| fixture + FAILED_SAID);
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);

    let provider = its_provider(&at, Proof::PapAlone);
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
            credentials: vec![credential("atomos.vault", &own)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    let seen = provider.seen();
    assert!(
        seen.iter().any(|saw| saw == "LCP asked for PAP again"),
        "the machine was never asked for PAP twice: {seen:?}"
    );
    assert!(
        !seen.iter().any(|saw| saw.starts_with("PAP ")),
        "the machine sent its password in the clear: {seen:?}"
    );
    let reported = reported(&said);
    assert!(
        reported
            .iter()
            .any(|line| line.starts_with("TESTD failed networks:pppoe_session/external ")),
        "the session is not reported down:\n{}",
        tail(&said)
    );
    assert!(
        reported
            .iter()
            .any(|line| line.starts_with("TESTD ok tests:the-session-failed-on-the-line ")),
        "the journal does not say the session failed:\n{}",
        tail(&said)
    );
}

/// The operator's test the machine of
/// [`a_line_without_the_acknowledgement_stays_down_against_a_concentrator_that_takes_pap_alone`]
/// answers: NetworkManager says the session's device failed for its PPP.
/// Under pppd the journal names neither PAP nor the word, so the refusal
/// itself is read from the provider's side until 12-netswitch (roadmap
/// M4.29, the coordinator's ruling of 2026-12-24).
const FAILED_SAID: &str = "\ntests:\n  - name: the-session-failed-on-the-line\n    journal: \
     NetworkManager.service\n    contains: \"device (external): state change: config -> failed \
     (reason 'ppp-failed'\"\n";

/// The vaulted machine on its floor, on its provider's wire and the
/// office's, handed `credentials`: the one machine both tests start first.
fn behind(at: &Path, provider: &Concentrator, credentials: Vec<Credential>) -> machine::Machine {
    on_its_floor(
        at,
        machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                Card {
                    network: provider.card().clone(),
                    ..vaulted_card()
                },
                vaulted_office(),
            ],
            credentials,
            ..described(at)
        },
    )
}
