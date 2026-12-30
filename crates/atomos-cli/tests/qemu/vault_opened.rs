// SPDX-License-Identifier: Apache-2.0

//! The vault a machine opens at its start (Q-115): by its virtual TPM, from
//! the seal the test's stand-in for atomos Setup makes at its first start
//! (Q-405, decision 0063), and by a passphrase asked on its console, again
//! until it is the one.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::num::NonZeroU64;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_config::expectations::traffic;
use atomos_config::requirements::{
    FEEDS, INGRESS, INGRESS_ATTACHED, JOURNAL, KEYRING, Measured, NFTABLES, THE_REST, UNBOUND,
    UPDATER,
};
use atomos_config::schema::update::RAISE;
use atomos_journal::message::keyring::KEYRING_PASSPHRASE_REFUSED;
use atomos_pppoe::redial::REFUSED_FIRST;
use atomos_provider_simulator::{Concentrator, Proof, Refusal};
use atomos_qemu::machine::{self, Capture, Card, Credential, Display};
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{
    self, Machine, Machines, Transcript, booted_from, described, plain, workspace,
};
use atomos_testkit::timed::{POWERING_OFF, stopped_within};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{declined_for, image_at_most, prober, provider_saw};
use crate::acceptance::booted::{
    claim_held, every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{
    enrolled_firmware, its_raw_disk, laying, on_what_it_needs, output, said_after_sealing,
    setup_credential, started_from,
};
use crate::acceptance::kept::{machine_vault, vault_secret, with_ssh_forwarded_to};
use crate::acceptance::keyring_order;
use crate::acceptance::login::output_as;
use crate::acceptance::shares::{every_part_held_within_its_share, its_uki};
use crate::acceptance::slots::on_the_esp_making;
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, ISP_PASSWORD, OPERATORS_TESTS_OF_THE_CLOCK, ROOT_READS_THE_JOURNAL,
    VAULTED_CLAIMS, WITHOUT_ITS_VAULT, every_secret_reaches_only_its_consumer,
    its_journal_and_powered_off, its_provider, named, on_its_office,
    the_vaulted_machine_as_atomos_test_tests_it, vaulted, vaulted_built, vaulted_card,
    vaulted_office, vaulted_office_on, vaulted_typed, with_root_over_ssh,
};
use crate::acceptance::vm::root_logs_in;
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

/// The memory each start of the vaulted machine here describes it with,
/// in mebibytes, before it is raised to its floor ([`on_its_floor`]).
const MEMORY: NonZeroU64 = machine::mebibytes(2048);

/// The vaulted machine built in `at` as each start here gives it its
/// memory: [`MEMORY`], raised to the floor its image carries, a plane's,
/// and to what its build recorded it needs ([`on_what_it_needs`]) -- what a
/// test declares each of its starts at.
fn on_its_floor(at: &Path) -> machine::Machine {
    on_what_it_needs(
        at,
        machine::Machine {
            memory: MEMORY,
            ..described(at)
        },
    )
}

/// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-86, REQ-VAULT-132. Technique: scenario.
/// Oracle: observation. Escape: ESC-96.
#[test]
fn a_virtual_machine_opens_its_vault_by_its_virtual_tpm() {
    // Q-115, Q-405 and decision 0063 on a booted machine: the image carries
    // the vault, the test's stand-in for atomos Setup seals its unlock key
    // to the machine's virtual TPM at the first start and starts it again,
    // and the keyring opens the vault from the seal and holds it, and
    // NetworkManager asks it the network's secrets. Where its TPM opens no
    // seal, the machine runs without its secrets and says why:
    // [`a_vault_that_stays_shut_leaves_the_machine_serving_its_networks`].
    let at = workspace();
    // With the operator's own tests, which `atomos test` asks below: one
    // project and one build for both, so that the test's build is the
    // cache's. And root logs in from the office, to read the journal.
    let configuration = vaulted(&at, |fixture| {
        with_root_over_ssh(&fixture) + OPERATORS_TESTS_OF_THE_CLOCK
    });
    acknowledging(&at, "vaulted.atomos.yaml", ROOT_READS_THE_JOURNAL);
    let keys = [at.join("keys"), at.join("atomos.project.keys")];
    let before = keys.each_ref().map(|keys| entries_under(keys));
    let own = vaulted_built(&at, &configuration);
    // REQ: Q-487 ("shown once ... and never stored"), Q-489 (a private key
    // lives with a person, in the project's vault or in a machine's TPM, and
    // nowhere else), D-20261229-2152-19. Technique: scenario -- a build of a
    // project that lets three devices in, two of them the test world's.
    // Oracle: decision 0013 (a build keeps an account's pair, the private
    // half and its `.pub`) and roadmap M3.5 (an access's server key made
    // into the project's vault, its public half beside the project's
    // keys): what the build adds to the machine's keys directory and to the
    // project's is exactly the expected set, and nothing named for a
    // device.
    let kept: [Vec<String>; 2] = [0, 1].map(|index| {
        entries_under(&keys[index])
            .difference(&before[index])
            .cloned()
            .collect()
    });
    assert_eq!(
        kept,
        [KEPT_BY_THE_BUILD, KEPT_FOR_THE_PROJECT],
        "before the build: {before:?}"
    );
    let joined = joins_with(&at);
    let vault = machine_vault(&at, "vaulted");
    its_raw_disk(&at);
    // One start at a time, each gone before the next -- the last `atomos
    // test`'s boot of the machine, sized as it sizes an image, beside its
    // prober.
    let given = on_its_floor(&at);
    let vaulted = Machines::like(1, &given);
    let tested =
        Machines::of(1, given.memory.max(image_at_most()), Display::OF_A_MACHINE).and(prober());
    let _machines = qemu::declared(vaulted.or(tested));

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
                    // The image's key the stand-in for atomos Setup installs
                    // its vault with at the first start, sealed to the TPM,
                    // the machine then starting again (D-20261224-0120).
                    std::iter::once(setup_credential(&at, &vault, &own))
                        .chain(qemu::failing(&behind_the_provider))
                        .collect(),
                    None,
                )
            },
        )
    });
    // Two starts: the one the stand-in seals in, and the one after.
    let started = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration() * 2,
        )
        .plain();
    // The start after the sealing, which opened the vault from the seal.
    let said = said_after_sealing(&started);
    assert!(
        said.contains(&super::vault_sealed::opened_by_the_tpm()),
        "the keyring did not open the vault from its seal:\n{}",
        tail(&said)
    );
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
    let (_, _shares) = every_part_held_within_its_share(&mut machine, "vaulted", VAULTED, uki);
    // REQ-LOGIN-169 where the serial line is the kernel's console, a
    // virtual machine's, on which a getty would answer were the generator's
    // mask lost. Root writes the window's mark over SSH, once it is let in.
    let root = at.join("keys/ssh-root");
    crate::acceptance::vm::root_logs_in(&machine, port, &root);
    crate::asked::nothing_answers_on_the_line(&machine, port, &root);
    refused_cut_and_restarted(&at, &provider, &machine, port);
    // Read once the keyring gave NetworkManager the password the provider
    // took.
    let journal = its_journal_and_powered_off(&at, &mut machine, port);
    // Gone before the next start, and its memory given back with it.
    drop(machine);
    every_secret_reaches_only_its_consumer(&at, &own, (&started, &journal));
    refusals_said_once(&journal);

    runs_on_without_its_secrets(&at, &configuration);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
    // REQ: D-20261229-2152-19 ("a router installed anew gets it back with
    // the access key and no access already given breaks"), decision 0066.
    // Technique: state transition -- the router installed from the project,
    // then installed anew from the same project and vault by `atomos test`,
    // on a disk of its own, where the sensor joined (above). Oracle: the
    // decision -- the device joins with what it was given before the first
    // installation: the server's public half and its preshared key, as the
    // project kept them then.
    assert!(
        joins_with(&at) == joined,
        "a key the sensor joins with changed with an installation"
    );
}

/// What the sensor, let in to `vpn` by the vaulted project in `at`, joins
/// with of the router's, as the project's vault keeps them: the server key,
/// whose public half the sensor's configuration names, and the preshared
/// key it keeps for the sensor -- secrets, compared and never said.
fn joins_with(at: &Path) -> [String; 2] {
    [
        vault_secret(at, "wireguard_vpn"),
        vault_secret(
            at,
            &atomos_config::schema::wireguard::preshared_entry("vpn", "sensor-hall"),
        ),
    ]
}

/// What the vaulted machine's build adds to the keys directory it is
/// given, by each file's path from it: the keys `atomos init` makes a
/// project, which the test's build lays in their place first -- the key its
/// UKI's Secure Boot database names, with its certificate and the lock it
/// is made under, and the two keys its PCR policy is signed with, the
/// first phase's and the `ready` phase's (decision 0065), each the test's
/// own and never a machine's or a person's secret (Q-489 holds for a
/// private key atomos keeps; these are laid by the test kit, as `atomos
/// init` lays a project's) -- and root's pair, which its file asks the
/// build to make (decision 0013). Of the devices its accesses let in,
/// nothing (D-20261229-2152-19).
const KEPT_BY_THE_BUILD: &[&str] = &[
    "pcr-policy-ready.key",
    "pcr-policy.key",
    "secure-boot-db.crt",
    "secure-boot-db.key",
    "secure-boot-db.lock",
    "ssh-root",
    "ssh-root.pub",
];

/// What the build adds beside the project's keys, by each file's path
/// from them: what the project derives and trusts (roadmap M3.5) -- the
/// certificate of the machine's issuing intermediate (Q-485, roadmap
/// M4.59), public, whose private half lies in no folder here, the
/// internal CA's root, the certificate the machine's receiver answers with
/// (decision 0098), the SSH host authority's public half, and the public
/// half of each access's server key, which it makes into the project's
/// vault --, the project's Secure Boot db key, with its certificate and its
/// lock, which the test's build lays as `atomos init` makes a project's, and
/// the machine's own vault as the project keeps it (Q-489). Of the devices
/// the accesses let in, nothing (D-20261229-2152-19).
const KEPT_FOR_THE_PROJECT: &[&str] = &[
    "ca-issuing-vaulted.crt",
    "ca-root.crt",
    "receiver-vaulted.pem",
    "secure-boot-db.crt",
    "secure-boot-db.key",
    "secure-boot-db.lock",
    "ssh-host-authority.pub",
    "vaulted",
    "vaulted/vault.kept",
    "wireguard-lab.pub",
    "wireguard-office.pub",
    "wireguard-vpn.pub",
];

/// Every file and directory under `directory`, by its path from it.
fn entries_under(directory: &Path) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();
    let mut waiting = vec![directory.to_owned()];
    while let Some(at) = waiting.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                waiting.push(path.clone());
            }
            let relative = path.strip_prefix(directory).expect("within");
            found.insert(relative.display().to_string());
        }
    }
    found
}

/// The provider's verdict numbered `number`, waited for up to `within`:
/// when it was given, and whether it let the account in.
fn verdict(provider: &Concentrator, number: usize, within: Duration) -> (Instant, bool) {
    provider.verdict(number, within).unwrap_or_else(|| {
        panic!(
            "no verdict {number} within {within:?}: {:?}",
            provider.seen()
        )
    })
}

/// How far a wait before a dial may run over what the rule states, on a
/// QEMU machine: liveness only -- NetworkManager's activation, discovery
/// and LCP before the password is asked again, on a loaded host.
const DIALLING: Timeout = Timeout::Answer;

/// How many looks for its provider a machine is counted by down a dead
/// line: two dials of three PADIs each, and the first of the next.
const LOOKS: usize = 7;

/// What NetworkManager says once the PPPoE session's activation came up.
const ACTIVATED: &str = "device (external): state change: secondaries -> activated";

/// What each of the provider's verdicts so far took from the machine's last
/// look for the provider before it: discovery, LCP, and the password asked
/// of the keyring and sent -- what the keyring adds to a dial is in it.
fn dialled(provider: &Concentrator) -> Vec<Duration> {
    let looks = provider.looks();
    provider
        .verdicts()
        .into_iter()
        .filter_map(|(at, _)| {
            looks
                .iter()
                .rev()
                .find(|look| **look <= at)
                .map(|look| at.duration_since(*look))
        })
        .collect()
}

/// How often the machine said its PPPoE session's activation came up, so
/// far.
fn activated(machine: &Machine) -> usize {
    plain(&machine.said()).matches(ACTIVATED).count()
}

/// `machine`'s session up as NetworkManager says it too ([`ACTIVATED`]),
/// after the keyring said `came_up`: counted before its line, the
/// activation up after the dead line would be this one, and the restart
/// would meet the next one under way, whose cut the keyring waits out as a
/// refusal's.
fn up_as_network_manager_says(machine: &Machine, came_up: &str) {
    let up = machine.waiting_for(
        "the session's activation up",
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.find(came_up)
                .is_some_and(|at| said[at..].contains(ACTIVATED))
        },
    );
    assert!(plain(&up).contains(ACTIVATED));
}

/// Verifies: REQ-VAULT-354, REQ-PPPOE-12. Technique: scenario. Oracle:
/// specification. A session the provider refuses is dialled again only
/// after the one rule's waits, half a minute and then a minute, while its
/// line gone is dialled again at once; a dead line's dials, which reach no
/// password, are made again at once, one after the other; and a restart of
/// NetworkManager costs the session no refusal (decision 0032, amended
/// 2026-12-27; quirk Q-11). On the wire: the provider hangs up and refuses
/// the account twice, then takes it again; once the keyring says the
/// session came up, the line goes dead and is hung up, and comes back after
/// seven looks for the provider; once NetworkManager says the session came
/// up, it is restarted by root. Counted at the provider: the hang-up's dial
/// within less than the least first wait, each wait at least its stated
/// length less the fifth it is spread by, and within that fifth over it and
/// [`DIALLING`] (liveness, a QEMU machine); no gap between a dead line's
/// looks as long as the least first wait -- pppd looks again after 5 and
/// 10 s, and a dial that found no provider is given up after 30 s and the
/// next made at once (looks 5.0, 10.0 and 15.0 s apart, 2026-12-28), where a
/// dial waited out as a refusal would leave a gap of 39 s at the least. What
/// each dial took from its last look to its verdict is printed: the time the
/// keyring adds to a dial is in it.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn refused_cut_and_restarted(at: &Path, provider: &Concentrator, machine: &Machine, port: u16) {
    let within = |stated: Duration| stated * 6 / 5 + DIALLING.duration();
    // The first wait after a refusal, and the second: the first doubled
    // (quirk Q-11), each spread by a fifth either way.
    let least = REFUSED_FIRST * 4 / 5;
    provider.refuse_the_account();
    let first = provider.verdicts().len();
    let hung_up = Instant::now();
    provider.hang_up();
    let (refused, taken) = verdict(provider, first, DIALLING.duration());
    let at_once = refused.duration_since(hung_up);
    eprintln!("the hang-up's dial refused {at_once:?} after the hang-up");
    assert!(!taken, "the account refused");
    assert!(
        at_once < least,
        "the hang-up's dial waited {at_once:?}, as a refusal's would: {:?}",
        provider.verdicts()
    );
    let (again, taken) = verdict(provider, first + 1, within(REFUSED_FIRST));
    assert!(!taken, "the account refused again");
    provider.take_the_account_again();
    let (up, taken) = verdict(provider, first + 2, within(REFUSED_FIRST * 2));
    assert!(taken, "the account taken again: {:?}", provider.verdicts());
    let waits = [again.duration_since(refused), up.duration_since(again)];
    eprintln!(
        "the dials so far, from the last look to the verdict: {:?}",
        dialled(provider)
    );
    for (wait, stated) in waits.into_iter().zip([REFUSED_FIRST, REFUSED_FIRST * 2]) {
        assert!(
            wait >= stated * 4 / 5 && wait <= within(stated),
            "a wait of {wait:?} where {stated:?} is stated: {:?}",
            provider.verdicts()
        );
    }
    eprintln!("refused at the hang-up's dial, then dialled again after waits of {waits:?}");
    // Its activation up, as the keyring says, once: no hang-up meets the
    // session before it came up.
    let came_up = "external came up after 2 activations in a row that did not";
    let said = plain(&machine.until(&[came_up], Timeout::Scenario.duration()));
    assert_eq!(said.matches(came_up).count(), 1, "said once");

    up_as_network_manager_says(machine, came_up);
    // The line dead, and the session hung up: the machine's dials reach no
    // password, and none is waited out as a refusal's.
    let activations = activated(machine);
    let looked = provider.looks().len();
    provider.go_silent();
    let cut = Instant::now();
    provider.hang_up();
    let looks: Vec<Instant> = (looked..looked + LOOKS)
        .map(|number| {
            provider
                .look(number, Timeout::Scenario.duration())
                .unwrap_or_else(|| panic!("no look {number}: {:?}", provider.seen()))
        })
        .collect();
    provider.speak_again();
    let back = provider.verdicts().len();
    let (_, taken) = verdict(provider, back, Timeout::Boot.duration());
    let gaps: Vec<Duration> = std::iter::once(cut)
        .chain(looks.iter().copied())
        .collect::<Vec<_>>()
        .windows(2)
        .map(|pair| pair[1].duration_since(pair[0]))
        .collect();
    eprintln!("the line dead, the machine looked for its provider after {gaps:?}");
    assert!(taken, "the account taken once the line is back");
    let longest = gaps.iter().max().copied().unwrap_or_default();
    assert!(
        longest < least,
        "a dead line's dial waited {longest:?}, as a refusal's would: {gaps:?}"
    );
    // Up, as NetworkManager says: a restart meets no activation under way.
    let up_again = machine.waiting_for(
        "the session's activation up again",
        Timeout::Boot.duration(),
        |said| plain(said).matches(ACTIVATED).count() > activations,
    );
    assert!(plain(&up_again).contains(ACTIVATED));

    let key = at.join("keys/ssh-root");
    root_logs_in(machine, port, &key);
    let restart = provider.verdicts().len();
    let restarted = Instant::now();
    output_as(
        "root",
        port,
        &key,
        "systemctl restart NetworkManager.service",
        Timeout::Start,
    );
    let (verdict_at, taken) = verdict(provider, restart, Timeout::Boot.duration());
    eprintln!(
        "dialled after NetworkManager's restart, judged {:?} after it; the dials, from the last \
         look to the verdict: {:?}",
        verdict_at.duration_since(restarted),
        dialled(provider)
    );
    assert!(
        taken,
        "dialled after NetworkManager's restart and refused: {:?}",
        provider.verdicts()
    );
}

/// Verifies: REQ-VAULT-354. Technique: scenario. Oracle: specification.
/// A refusal is said once, at its first, with the vault's entry, and the
/// session's coming up after it said too; the line's end and a dead line's
/// dials were dialled again at once -- only the two refusals' waits were
/// waited out -- and nothing was refused after NetworkManager's restart:
/// read from the boot's journal, in the decision's words (decision 0032,
/// amended 2026-12-27).
fn refusals_said_once(journal: &[u8]) {
    let count = |words: &str| {
        journal
            .windows(words.len())
            .filter(|window| *window == words.as_bytes())
            .count()
    };
    assert_eq!(
        count("the provider took no session of external with the password"),
        1,
        "the refusal said once"
    );
    assert_eq!(
        count("the vault's entry isp is not the account's password"),
        1
    );
    assert_eq!(
        count("external came up after 2 activations in a row that did not"),
        1
    );
    assert_eq!(
        count("external: NetworkManager dials it again, its wait being over"),
        2,
        "the line's end and the dead line's dials dialled again at once, each refusal waited out"
    );
}

/// The vaulted machine of `at`'s disk booted with a seal its TPM opens no
/// unlock key from, and nothing to set its clock: it runs on without its
/// secrets, and hands none out; its version is held to its minimum without
/// a time server; and a power cut in between loses nothing -- powered off
/// while the raise of its minimum waits for the clock, its stop held up by
/// nothing it started, and started again with its clock set, its minimum is
/// raised to its version's day (decision 0078 as amended 2026-12-26,
/// REQ-UPDATE-230). And the breaker of the stop's claim: the same machine
/// with measurement 0358's mend taken back from the raise holds its
/// power-off again, which the claim says
/// ([`held_without_the_mend_of_measurement_0358`]).
fn runs_on_without_its_secrets(at: &Path, configuration: &Path) {
    let wrong = at.join("wrong");
    let (machine, said) = ran_on_without_its_secrets(at, configuration, &wrong, &[]);
    // Without a time server: the check of the minimum gave its verdict --
    // the version held to the minimum -- having called no wait for a clock
    // nothing set, which a version of the minimum's day or later does not
    // need. Before the amendment its unit waited two minutes for the clock
    // at every start, and a stop during that wait was the one measurement
    // 0358 found held.
    let waits = waits_before_the_verdict(&said);
    assert!(
        waits.is_empty(),
        "the check of the minimum waited for the clock, which its verdict on a version of the \
         minimum's day or later does not need: {waits:?}\n{}",
        tail(&said)
    );
    // The power cut in between: the power button pressed as soon as the
    // raise began its wait for the clock, the clock still unset; nothing
    // the machine started holds its stop up -- the raise's wait among
    // them, the first process of a PID namespace of its own, which
    // systemd's SIGTERM never reaches, and which is stopped by SIGKILL for
    // that (measurement 0358).
    let said = powered_off_while_the_raise_waits(machine);
    stopped_within(&said, POWERING_OFF)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));

    // Nothing lost: started again, its TPM as the power cut left it and its
    // clock set by the hypervisor's, it raises the minimum to the day of
    // the version the build's record names at this first start that knows
    // the time -- the raise run, and its last step's verdict of the minimum
    // it raised, which `until` refuses unsaid. The check's verdict at the
    // start, before the raise, names the minimum as the power cut left it.
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("its record");
    let version =
        atomos_engine::manifest::version(&record).expect("a record that names its version");
    let built =
        atomos_update::floor::day_of(&version).unwrap_or_else(|| panic!("{version} is of no day"));
    let mut machine = started_without_its_secrets(at, configuration, &wrong, &[]);
    let raised = format!("{HELD}{built}, and {version} runs");
    let _ = machine.until(
        &[crate::clocked::RAISE_RAN, &raised],
        Timeout::Boot.duration(),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    held_without_the_mend_of_measurement_0358(at, configuration);
}

/// The breaker of the claim that nothing holds the stop of the vaulted
/// machine of `at`'s disk, built of `configuration`, up while the raise of
/// its minimum waits for the clock (measurement 0358): the raise's unit
/// stopped by SIGTERM again, by a drop-in the test image lays over the root
/// at boot ([`drop_in`]; no credential reaches a machine's systemd,
/// decision 0337), and the power-off waits on its wait again -- the claim
/// refuses it, naming the raise's unit.
///
/// Whether systemd waits depends on how it took the waiting process: as its
/// own child it waits for the SIGTERM it sent to end it, which never does;
/// taken while the process it forked first still held it ("Supervising
/// process ... which is not our child"), it waits for no such process, and
/// the stop is quick whatever the signal -- a race in systemd 257's
/// `PrivatePIDs=`, seen of the minimum's check's process (fasthalt's fix
/// round). So the breaker boots again while a boot's console says that
/// race went the other way for the raise's unit, at most
/// [`BREAKER_BOOTS`] times; a boot that neither waits nor says so fails.
fn held_without_the_mend_of_measurement_0358(at: &Path, configuration: &Path) {
    for boot in 1..=BREAKER_BOOTS {
        let broken = at.join(format!("broken-{boot}"));
        let taken_back = drop_in(RAISE, "[Service]\nKillSignal=SIGTERM\n");
        let (machine, _) = ran_on_without_its_secrets(at, configuration, &broken, &[taken_back]);
        let said = powered_off_while_the_raise_waits(machine);
        match stopped_within(&said, POWERING_OFF) {
            Err(held) => {
                assert!(
                    held.waited
                        .as_deref()
                        .is_some_and(|line| line.contains(RAISE)),
                    "the mend taken back, the stop was held, but not by the raise's unit:\n{}",
                    atomos_error::said(&*held)
                );
                return;
            }
            Ok(took) => assert!(
                taken_as_not_its_child(&said),
                "the mend taken back, the power-off took {took:?} and nothing held it, though \
                 systemd took the raise's process as its own child: the breaker no longer \
                 breaks\n{}",
                tail(&said)
            ),
        }
    }
    panic!(
        "{BREAKER_BOOTS} boots with the mend taken back, and in each systemd took the raise's \
         process as not its child, so that no power-off waited on it"
    );
}

/// How many times the breaker boots the machine with the mend taken back
/// before it holds a power-off; each boot that does not costs a boot and
/// its stop.
const BREAKER_BOOTS: u32 = 3;

/// Whether systemd said, before the machine `said` it powers off, that it
/// took the raise's process as not its child -- for which it waits at no
/// stop.
fn taken_as_not_its_child(said: &str) -> bool {
    said.lines()
        .take_while(|line| !line.contains(POWERING_OFF))
        .any(|line| {
            line.contains(&format!("{RAISE}: Supervising process"))
                && line.contains("which is not our child")
        })
}

/// What `machine` said, powered off by its power button as soon as the
/// raise of its minimum ([`RAISE`]) began, while it still ran -- which, the
/// order given by what the machine said and never by a pause, the test says
/// where it had ended first. Its version is not on trial, so the raise
/// runs on this boot once the minimum's check has held the version to the
/// minimum, and waits for the clock as its condition: five minutes on a
/// machine whose clock something can set
/// (`atomos_image::floor::RAISE_CLOCK_PATIENCE`), kept unset here
/// ([`ran_on_without_its_secrets`]). Stopped, the machine holds its memory
/// no more: gone before the test starts the next.
fn powered_off_while_the_raise_waits(mut machine: Machine) -> String {
    // A scenario's patience, not a boot's: a stop the breaker holds waits
    // for systemd's stop limit, a minute and a half, or, where the stop
    // came before the raise's wait began, for the wait's own five minutes:
    // a step started during a stop is bounded by the unit's start limit
    // alone (measurement 0358).
    let said = plain(
        &machine
            .power_off(Timeout::Scenario.duration())
            .unwrap_or_else(|why| panic!("{why}")),
    );
    assert!(
        the_raise_still_ran(&said),
        "the raise's unit had ended before the machine powered off, so nothing of it could \
         hold the stop: this power-off proves nothing of measurement 0358's mend\n{}",
        tail(&said)
    );
    said
}

/// Whether the raise's unit had started and not yet ended when the machine
/// `said` it powers off: still at its conditions -- whether the version
/// that runs is marked good, or the wait for the clock, a stop of either
/// held where `SIGTERM` does not reach it (measurement 0358). Skipped by
/// either condition, it has ended too.
fn the_raise_still_ran(said: &str) -> bool {
    let before: Vec<&str> = said
        .lines()
        .take_while(|line| !line.contains(POWERING_OFF))
        .collect();
    let ended = [
        format!("Finished {RAISE}"),
        format!("Stopped {RAISE}"),
        format!("Failed to start {RAISE}"),
        format!("{RAISE}: Deactivated successfully"),
        format!("{RAISE}: Failed with result"),
        format!("{RAISE}: Skipped due to"),
    ];
    before
        .iter()
        .any(|line| line.contains(&format!("Starting {RAISE}")))
        && !before
            .iter()
            .any(|line| ended.iter().any(|end| line.contains(end.as_str())))
}

/// What the keyring says at a start whose vault did not open (Q-499), as
/// its stream names the message (decision 0256).
const VAULT_NOT_OPENED: &str = "[keyring-vault-not-opened] the vault did not open at this start";

/// What the check of the minimum says as it holds the version that runs to
/// the minimum, up to the minimum's day (`atomos-update floor check`); the
/// raise says it again as it ends, of the minimum it raised.
const HELD: &str = "the minimum version this machine's TPM holds is of ";

/// The lines a machine `said` from systemd's start of the check of the
/// minimum to the check's verdict ([`HELD`]) that end a wait for the clock
/// (`crate::clocked::A_WAIT_ENDED`), as a program that waits said them
/// (`crate::clocked::THE_WAITS_SAYERS`) -- never systemd's line of the
/// waiter's unit, whose description says the words of a wait: none where
/// the check called no wait.
/// Read up to the verdict, which the check says after any wait it called,
/// never up to systemd's end of its unit, which the console may show
/// before the check's own last lines (the effect run of pin a474931de2,
/// 2026-12-27: `Finished` 14 ms before the verdict).
fn waits_before_the_verdict(said: &str) -> Vec<&str> {
    let started = format!("Starting {}", crate::clocked::THE_MINIMUM_S_CHECK);
    said.lines()
        .skip_while(|line| !line.contains(&started))
        .take_while(|line| !line.contains(HELD))
        .filter(|line| {
            crate::clocked::THE_WAITS_SAYERS
                .iter()
                .any(|sayer| line.contains(sayer))
                && crate::clocked::A_WAIT_ENDED
                    .iter()
                    .any(|wait| line.contains(wait))
        })
        .collect()
}

/// What sets the clock, kept from starting while the machine runs without
/// a time server: the time service -- its socket with it, which would
/// start it at the first question of its interface and, the service
/// skipped, end that question unanswered, the time service there but
/// failing at its start, where the raise's wait is to find none at all
/// and wait for it as before the interface (D-20261224-1329-4) -- and its
/// wait, which would hold `time-sync.target`.
const CLOCK_KEEPERS: [&str; 3] = [
    "atomos-time.socket",
    "atomos-time.service",
    "atomos-time-wait.service",
];

/// The drop-in the test lays over each unit it sets aside, read after the
/// image's own.
const SET_ASIDE: &str = "96-atomos-test-set-aside.conf";

/// The drop-in `text` the test image lays over the root at boot for
/// `unit` ([`SET_ASIDE`]), beside the image's units.
fn drop_in(unit: &str, text: &str) -> Laid {
    let path = format!("/etc/systemd/system/{unit}.d/{SET_ASIDE}");
    Laid::file(&path, 0o644, text.as_bytes().to_vec()).unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// The disk the vaulted machine of `at` starts from with a seal on its ESP
/// that does not read, in the seal's place: three bytes no TPM opens. The
/// disk is laid out afresh and never sealed, so the seal's directories are
/// made first where they are not there, in atomos's one spelling of them
/// ([`atomos_image_names::ESP_DIRECTORY`]).
fn a_damaged_seal_laid_on_its_fresh_disk(at: &Path) {
    let damaged = at.join("seal.damaged");
    std::fs::write(&damaged, [0, 5, 1]).expect("written");
    let place = atomos_config::schema::vault::SEALED
        .strip_prefix("/efi")
        .expect("the seal is on the ESP");
    let directory = format!("::{}", atomos_image_names::ESP_DIRECTORY);
    let vault = format!("{directory}/vault");
    on_the_esp_making(
        &started_from(at),
        &[&directory, &vault],
        &[(
            "/usr/bin/mcopy",
            vec![
                "-o".to_owned(),
                damaged.display().to_string(),
                format!("::{place}"),
            ],
        )],
    );
    std::fs::remove_file(&damaged).expect("the copy removed");
}

/// The vaulted machine of `at`'s disk, built of `configuration`, started
/// in `wrong` with `laid` over its root: its disk laid out afresh around
/// that test image ([`laying`]), a seal on its ESP that does not read
/// ([`a_damaged_seal_laid_on_its_fresh_disk`]), and nothing handed, so
/// that the stand-in for atomos Setup, which seals only where the ESP keeps
/// no seal, seals nothing; its TPM, kept in `wrong`, as its last start
/// there left it. Stopped, it holds its memory no more: gone before the test starts
/// the next.
fn started_without_its_secrets(
    at: &Path,
    configuration: &Path,
    wrong: &Path,
    laid: &[Laid],
) -> Machine {
    std::fs::create_dir_all(wrong).expect("a directory for the machine");
    laying(at, configuration, laid);
    a_damaged_seal_laid_on_its_fresh_disk(at);
    // On the floor of its image, a plane's, as every machine of it.
    Machine::start(
        &enrolled_firmware(&at.join("keys"), wrong),
        wrong,
        &on_what_it_needs(
            at,
            machine::Machine {
                memory: MEMORY,
                disks: vec![booted_from(&started_from(at))],
                cards: vec![vaulted_card()],
                ..described(wrong)
            },
        ),
    )
}

/// The vaulted machine of `at`'s disk, built of `configuration`, started
/// in `wrong` ([`started_without_its_secrets`]) with nothing to set its
/// clock and `also` laid over its root, as it ran on without its secrets;
/// and what it said, up to the end of the check of its minimum and the
/// start of the raise ([`RAISE`]) after it -- the order given by what the
/// machine said, never by a pause. The clock is kept unset for it:
/// atomos-time not started, by drop-ins the test image lays over the root
/// at boot ([`drop_in`]), as on a machine no time server answers;
/// otherwise the hypervisor's clock sets it within seconds (the effect run
/// of 2026-12-26), the check would give its verdict with a clock all the
/// same, and the raise's wait would end at once, the unit over before
/// anything could stop it.
fn ran_on_without_its_secrets(
    at: &Path,
    configuration: &Path,
    wrong: &Path,
    also: &[Laid],
) -> (Machine, String) {
    let laid: Vec<Laid> = CLOCK_KEEPERS
        .iter()
        .map(|unit| {
            drop_in(
                unit,
                "[Unit]\nConditionPathExists=/atomos-test-keeps-the-clock\n",
            )
        })
        .chain(also.iter().cloned())
        .collect();
    let machine = started_without_its_secrets(at, configuration, wrong, &laid);
    // Decision 0152 §7, which replaced decision 0031's halt: a vault that
    // does not open fails the vault's gate alone (Q-499), and the machine
    // runs on without its secrets -- its network, its base -- where a
    // version on trial would fall back instead. No secret is handed out: what needs
    // one fails, and says why -- NetworkManager's connections that need the
    // vault's keys with the reason `no-secrets` (the run of 2026-12-24 saw
    // the WireGuard tunnel and the line fail so). Not `multi-user.target`,
    // which says nothing of the raise -- wanted by the target, it has no
    // default dependencies, so the target is not ordered after it: the end
    // of the check of the minimum, its verdict said and its unit finished,
    // and the raise's start after it are what the power cut follows.
    let said = plain(&machine.until(
        &[
            VAULT_NOT_OPENED,
            "(reason 'no-secrets'",
            HELD,
            &format!("Started {}", crate::clocked::THE_MINIMUM_S_CHECK),
            &format!("Starting {RAISE}"),
        ],
        Timeout::Boot.duration(),
    ));
    assert!(
        !said.contains("reboot: System halted"),
        "a machine whose vault did not open halted, where it runs on without its secrets:\n{}",
        tail(&said)
    );
    assert!(
        said.contains("(reason 'no-secrets'") && !said.contains("the ISP's password"),
        "a connection that needs the vault's secrets did not fail for want of them, or a \
         secret reached the console:\n{}",
        tail(&said)
    );
    // The reason, as a person at the console reads it: the keyring's alarm
    // of a vault that did not open (its stream carries the message's name,
    // decision 0256), naming its cause as the keyring says it -- no seal
    // that reads (`Unsealed`), not another way to fail; the line's priority
    // is the journal's to keep, not the screen's to show.
    let refused = "the TPM opened no unlock key of the vault: no ESP keeps a seal of the vault \
                   that reads";
    assert!(
        said.lines().any(|line| {
            line.contains("atomos-keyring")
                && line.contains(VAULT_NOT_OPENED)
                && line.contains(refused)
        }) && !said.contains("<2>[keyring-vault-not-opened]"),
        "{}",
        tail(&said)
    );
    (machine, said)
}

/// Requirement: Q-499, roadmap M7.34 -- a machine whose vault does not open
/// keeps running without its secrets: its LAN served by DHCP, its resolver
/// and firewall up, and exactly what needs a secret of the vault down.
/// Technique: scenario -- the vaulted machine, its office served by DHCP,
/// started once on the TPM its seal is made for and once more, the same
/// disk, beside a TPM of its own, which opens no unlock key from that seal.
/// Oracle:
/// the start that opened the vault, whose claims that held each hold again
/// but those [`without_its_vault`] names; and each claim the DHCP server
/// brings ([`SERVED_BY_DHCP`]), and each tunnel's seal on the way out its
/// dial never brings up ([`SEALED_WITH_THE_DIAL_DOWN`]), broken and mended
/// on the daemon's line, the vault still shut. The machine's other claims
/// are broken and mended by `atomos test` in
/// [`a_virtual_machine_opens_its_vault_by_its_virtual_tpm`], on the office
/// as it is without a DHCP server.
#[test]
fn a_vault_that_stays_shut_leaves_the_machine_serving_its_networks() {
    let at = workspace();
    // Root logs in from the office, as on the first machine: its host key,
    // sealed to the first machine's TPM, opens on no other.
    let configuration = vaulted(&at, |fixture| {
        with_root_over_ssh(&edited(&fixture, IN_MEMORY, IN_MEMORY_SERVING))
    });
    acknowledging(&at, "vaulted.atomos.yaml", ROOT_READS_THE_JOURNAL);
    serving_its_office(&at);
    let own = vaulted_built(&at, &configuration);
    let vault = machine_vault(&at, "vaulted");
    its_raw_disk(&at);
    // One machine at a time: the first dropped before the second starts.
    let _machines = qemu::declared(Machines::like(1, &on_its_floor(&at)));
    let provider = its_provider(&at, Proof::Pap);
    let behind_the_provider = named(BEHIND_THE_PROVIDER);
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            (&provider, vaulted_office()),
            // The image's key the stand-in for atomos Setup installs its
            // vault with at the first start, sealed to the TPM, the machine
            // then starting again (D-20261224-0120).
            std::iter::once(setup_credential(&at, &vault, &own))
                .chain(qemu::failing(&behind_the_provider))
                .collect(),
            None,
        ),
    );
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration() * 2,
        )
        .plain();
    let said = said_after_sealing(&said);
    it_handed_over(&said);
    let opened = held_claims(&said);
    // The resolver's front, which the vault shut keeps down
    // (`WITHOUT_ITS_VAULT`), runs once it is open: the exception hides no
    // front that never starts.
    let front = "hardening:running/atomos-resolver-tls.service";
    assert!(
        opened.iter().any(|held| held == front),
        "{front} did not hold with the vault open:\n{}",
        tail(&said)
    );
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
pub(super) fn serving_its_office(at: &Path) {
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
/// keyring its TPM opens before `sysinit.target` among them -- without
/// deleting a job to break one, which it says on the console
/// (`ForwardToConsole=yes`, a test image's drop-in) as "Found ordering
/// cycle". The order the keyring is written in is the keyring module's
/// goldens'; the order the units then started or stopped in is not
/// asserted here.
fn built_without_an_ordering_cycle(said: &str) {
    let cycles: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("ordering cycle"))
        .collect();
    assert_eq!(cycles, Vec::<&str>::new(), "{}", tail(said));
}

/// The vaulted machine of the disk started from `at`, beside a TPM of its
/// own, which opens no unlock key from the seal made for the first
/// machine's: the vault does not open, and the machine runs without its
/// secrets (Q-499, roadmap M7.34) -- the provider there as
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
                memory: MEMORY,
                disks: vec![booted_from(&started_from(at))],
                cards: vec![
                    Card {
                        network: provider.card().clone(),
                        ..vaulted_card()
                    },
                    vaulted_office(),
                ],
                // Nothing the stand-in for atomos Setup takes: the ESP keeps
                // the first machine's seal, so it seals nothing.
                credentials: qemu::failing(&named(&without)).into_iter().collect(),
                ..described(&shut)
            },
        ),
    );
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    for line in [
        "[keyring-vault-not-opened] the vault did not open at this start: the TPM opened no \
         unlock key of the vault: ",
        "recover it through atomos Setup, `atomos machine recover-vault` (M8.24)",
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
        "vault:not_opened_stops_itself/tpm",
        "vault:network_never_waits/tpm",
        "vault:opened_by/tpm",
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
    for claim in SERVED_BY_DHCP.iter().chain(SEALED_WITH_THE_DIAL_DOWN) {
        assert!(claim_held(&said, claim), "{claim}:\n{}", tail(&said));
        broken_and_mended_on_its_line(&mut machine, claim);
    }
}

/// What each tunnel carries refused on the machine's way out with its
/// vault shut (attack-r7-1 item 5), where the `PPPoE` dial the way out is
/// never comes up: the datagram is sent by the device the dial runs over,
/// there all the same, and the firewall's rule that lets what the tunnel
/// carries leave by it alone refuses it -- broken by that rule taken out,
/// once each, in the state the claim speaks about. With the vault open the
/// same claims are broken by `atomos test`
/// ([`a_virtual_machine_opens_its_vault_by_its_virtual_tpm`]).
const SEALED_WITH_THE_DIAL_DOWN: &[&str] = &[
    "wireguard:sealed/vpn",
    "wireguard:sealed/lab",
    "wireguard:sealed/office",
];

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
    let broke = machine.broke(claim, Timeout::Scenario.duration());
    assert_eq!(
        broke.trim_end(),
        format!("TESTD broke {claim} {}", planned(claim).word()),
        "{claim} was not broken as its breaker plans"
    );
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

/// The outcome the breaker of `claim`, one of [`SERVED_BY_DHCP`] and
/// [`SEALED_WITH_THE_DIAL_DOWN`], plans (2c3f263df1b): a stopped unit for
/// the late port, whose breaker holds the port's listener aside
/// (expectations/ingress.rs, `held_aside`); another answer for every other
/// claim of the two lists, as each one's row declares it.
fn planned(claim: &str) -> atomos_test_world::answer::Outcome {
    use atomos_test_world::answer::Outcome;
    if claim == "ingress:late_port/office" {
        Outcome::Stopped
    } else {
        Outcome::Otherwise
    }
}

/// The line the daemon said a claim mended by.
fn told_mended(said: &str) -> Option<String> {
    whole_line_from(said, "TESTD mended ").map(str::to_owned)
}

/// The line the daemon answered a claim asked once by.
fn told_answer(said: &str) -> Option<String> {
    whole_line_from(said, "TESTD ok ")
        .or_else(|| whole_line_from(said, "TESTD failed "))
        .map(str::to_owned)
}

/// The first line of what the daemon `said`, as its transcript holds it,
/// that begins with `start`.
fn whole_line_from<'a>(said: &'a str, start: &str) -> Option<&'a str> {
    said.lines().find(|line| line.starts_with(start))
}

/// What the same disk does not do started beside a TPM of its own, the
/// second machine's here: the SSH host key the first machine's TPM sealed
/// opens on no other, and no key is made in its place, so that start offers
/// no SSH (roadmap M4.278) -- the harness's, not the vault's.
const ANOTHER_TPM: &[(&str, &str)] = &[
    (
        "ssh:host_key_sealed",
        "the host key sealed to the first machine's TPM opens on no other",
    ),
    ("ssh:host_key_agent", NO_SSH),
    ("ssh:host_key_ed25519", NO_SSH),
    ("ssh:policy", NO_SSH),
    ("ssh:root_by_key_only", NO_SSH),
    ("ssh:allowed/root", NO_SSH),
    ("ssh:denied/nick", NO_SSH),
    ("ssh:host_uncertified_refused", NO_SSH),
];

/// Why a claim `sshd -T`, the host key's agent or a client of the machine's
/// own answers fails on another TPM.
const NO_SSH: &str =
    "no key opened and none made: no SSH on that start, `sshd -T` refuses, and no server answers";

/// The claim the vaulted machine serves DHCP on its office's network by.
const DEGRADED_DHCP: &str = "hardening:running/atomos-kea@office.service";

/// The ids of the claims that held on the boot whose daemon `said` it, as
/// its transcript holds it.
fn held_claims(said: &impl AsRef<Transcript>) -> Vec<String> {
    reported(said)
        .into_iter()
        .filter_map(|line| line.strip_prefix("TESTD ok "))
        .filter_map(|line| line.split(' ').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one() {
    // Q-115's other way: a passphrase typed at the console opens the vault,
    // so the machine asks on its console -- a virtual machine's, the first
    // serial line, which its test image keeps its console and the harness
    // reads it on (Q-075, archreview-r9 item 3) -- through systemd's
    // password agents, and asks again when what was typed there does not
    // open the vault.
    let at = workspace();
    let configuration = vaulted_typed(&at, |fixture| {
        // A layout the kernel's own map is not: the question names it.
        let fixture = edited(&fixture, "keyboard: us ", "keyboard: de ");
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
    let vault = machine_vault(&at, "vaulted");
    its_raw_disk(&at);
    let _machines = qemu::declared(Machines::like(1, &on_its_floor(&at)));
    // What says how its systemd ordered the keyring, which a person opens
    // (decision 0327 as amended 2026-12-28).
    laying(&at, &configuration, &keyring_order::order_asked_laid());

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
            // Nothing that opens its vault, which it asks for: the image's
            // key alone, which the stand-in for atomos Setup installs its
            // vault with at the first start (D-20261224-0120).
            std::iter::once(setup_credential(&at, &vault, &own))
                .chain(qemu::failing(&behind_the_provider))
                .collect(),
            Some(captured(&line)),
        ),
    );
    // The question in the keyring's own words: the layout named before the
    // request, and that on this line -- the serial line, where no keymap of
    // the machine's applies -- the terminal's types (S9 of the clarity
    // review's fifth round).
    let question = &atomos_vault::passphrase_question("de", "vaulted");
    // Typed once the console's password agent reads: it lets go of what was
    // typed before it began, as a person would see by waiting for it.
    // Waited for by the agent's own prompt, which it writes after its
    // `Starting password query` line, as the second question is below: read
    // at that line, the prompt was not there yet (the QEMU run of 2026-12-25
    // on build16 of a60c5cd08c, the prompt on the serial line's next line).
    let said = machine.until_said(question, 1, Timeout::Boot.duration());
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
    let said = machine.until_said(question, 2, Timeout::Boot.duration());
    assert!(
        said.contains(&format!("[{}] ", KEYRING_PASSPHRASE_REFUSED.id))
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
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    keyring_order::ordered(&at, "the keyring a person opens");
    asked_twice_on_its_own_line(&machine, question);
    for claim in [
        "vault:held_open/passphrase",
        "vault:opened_by/passphrase",
        "vault:not_opened_stops_itself/passphrase",
        "vault:not_opened_falls_back/passphrase",
        "vault:network_never_waits/passphrase",
        // Its profile admits PAP as acknowledged (A-7).
        "networks:pppoe_authentication/external",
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

/// That `machine` asked `question` at least twice on its own serial line,
/// where both answers were typed: the console's agent asks on every
/// console the kernel has, a virtual machine's first serial line among
/// them.
fn asked_twice_on_its_own_line(machine: &Machine, question: &str) {
    let own = plain(&machine.said_on_its_own_line());
    assert!(
        own.matches(question).count() >= 2,
        "the passphrase was not asked twice on the serial line:\n{}",
        tail(&own)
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

/// PPP's protocols, as a capture reads them (RFC 1661 section 2; RFC 1334 (PAP's one definition),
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
    let vault = machine_vault(&at, "vaulted");
    its_raw_disk(&at);
    let _machines = qemu::declared(Machines::like(1, &on_its_floor(&at)));

    let provider = its_provider(&at, Proof::PapAlone(refusal));
    let line = at.join("external.pcap");
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &behind(
            &at,
            (&provider, vaulted_office()),
            // The image's key the stand-in for atomos Setup installs its
            // vault with at the first start, sealed to the TPM, the machine
            // then starting again (D-20261224-0120).
            vec![setup_credential(&at, &vault, &own)],
            Some(captured(&line)),
        ),
    );
    // Two starts: the one the stand-in seals in, and the one after.
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration() * 2,
        )
        .plain();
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

/// The vaulted machine on its floor, on its provider's wire -- captured
/// as `capture` says, where it says -- and on `office`, the office's card,
/// handed `credentials`: the one machine every test here starts first.
fn behind(
    at: &Path,
    (provider, office): (&Concentrator, Card),
    credentials: Vec<Credential>,
    capture: Option<Capture>,
) -> machine::Machine {
    on_what_it_needs(
        at,
        machine::Machine {
            memory: MEMORY,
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
