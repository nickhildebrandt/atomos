// SPDX-License-Identifier: Apache-2.0

//! The vault a machine opens at its start (Q-115): from the passphrase its
//! hypervisor hands it (Q-120, Q-123), and by a passphrase asked on its
//! console, again until it is the one.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_config::expectations::traffic;
use atomos_config::requirements::{
    FEEDS, INGRESS, INGRESS_ATTACHED, JOURNAL, KEYRING, Measured, NFTABLES, THE_REST, UNBOUND,
    UPDATER,
};
use atomos_pppoe::redial::REFUSED;
use atomos_provider_simulator::{Concentrator, Proof, Refusal};
use atomos_qemu::machine::{self, Capture, Card, Credential};
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{declined_for, provider_saw};
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{
    enrolled_firmware, its_raw_disk, on_what_it_needs, output, started_from,
};
use crate::acceptance::kept::{said_times, with_ssh_forwarded_to};
use crate::acceptance::login::output_as;
use crate::acceptance::shares::{every_part_held_within_its_share, its_uki};
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, ISP_PASSWORD, OPERATORS_TESTS_OF_THE_CLOCK, ROOT_READS_THE_JOURNAL,
    VAULTED_CLAIMS, every_secret_reaches_only_its_consumer, its_journal_and_powered_off,
    its_provider, named, on_its_office, the_sensor_is_handed_its_file,
    the_vaulted_machine_as_atomos_test_tests_it, vaulted, vaulted_built, vaulted_card,
    vaulted_office, vaulted_office_on, with_root_over_ssh,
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

/// Verifies: REQ-VAULT-66, REQ-VAULT-73, REQ-VAULT-132. Technique: scenario. Oracle: observation.
#[test]
fn a_virtual_machine_opens_its_vault_from_its_hypervisor() {
    // Q-115, Q-120, Q-123 on a booted machine: the image carries the vault,
    // the hypervisor hands the machine its passphrase as the credential
    // `atomos.vault`, and the keyring opens the vault and holds it. With a
    // credential that does not open it, the keyring stops and says why, and
    // the machine runs on without its secrets (decision 0152 §7) -- never a
    // way around the vault.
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
    refused_cut_and_restarted(&at, &provider, &machine, port);
    // Read once the keyring gave NetworkManager the password the provider
    // took.
    let journal = its_journal_and_powered_off(&at, &mut machine, port);
    every_secret_reaches_only_its_consumer(&at, &own, (&said, &journal));
    refusals_said_once(&journal);

    runs_on_without_its_secrets(&at);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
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

/// Verifies: REQ-VAULT-345, REQ-PPPOE-12. Technique: scenario. Oracle:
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
fn refused_cut_and_restarted(at: &Path, provider: &Concentrator, machine: &Machine, port: u16) {
    let within = |stated: Duration| stated * 6 / 5 + DIALLING.duration();
    let least = REFUSED.nominal(0) * 4 / 5;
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
    let (again, taken) = verdict(provider, first + 1, within(REFUSED.nominal(0)));
    assert!(!taken, "the account refused again");
    provider.take_the_account_again();
    let (up, taken) = verdict(provider, first + 2, within(REFUSED.nominal(1)));
    assert!(taken, "the account taken again: {:?}", provider.verdicts());
    let waits = [again.duration_since(refused), up.duration_since(again)];
    eprintln!(
        "the dials so far, from the last look to the verdict: {:?}",
        dialled(provider)
    );
    for (wait, stated) in waits
        .into_iter()
        .zip([REFUSED.nominal(0), REFUSED.nominal(1)])
    {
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

/// Verifies: REQ-VAULT-345. Technique: scenario. Oracle: specification.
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
        count("NetworkManager dials external again: its wait is over"),
        2,
        "the line's end and the dead line's dials dialled again at once, each refusal waited out"
    );
}

/// The vaulted machine of `at`'s disk booted with a credential that is not
/// its passphrase: it runs on without its secrets, and hands none out.
fn runs_on_without_its_secrets(at: &Path) {
    // The same disk, and a credential that is not the passphrase.
    let wrong = at.join("wrong");
    std::fs::create_dir_all(&wrong).expect("a directory for the second machine");
    // On the floor of its image, a plane's, as every machine of it.
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &wrong),
        &wrong,
        &on_what_it_needs(
            at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![vaulted_card()],
                credentials: vec![credential("atomos.vault", "not the passphrase")],
                ..described(&wrong)
            },
        ),
    );
    // Decision 0152 §7, which replaced decision 0031's halt: a vault that
    // does not open stops the keyring alone, and the machine runs on
    // without its secrets -- its network, its base -- where a version on
    // trial would fall back instead. No secret is handed out: what needs
    // one fails, and says why -- NetworkManager's connections that need the
    // vault's keys with the reason `no-secrets` (the run of 2026-12-24 saw
    // the WireGuard tunnel and the line fail so).
    let said = plain(&machine.until(
        &[
            "atomos-keyring: the vault does not open",
            "(reason 'no-secrets'",
            "Reached target multi-user.target",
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
    // The reason, as a person at the console reads it: the line's priority
    // is the journal's to keep, not the screen's to show.
    assert!(
        said.lines()
            .any(|line| line.contains("atomos-keyring: the vault does not open"))
            && !said.contains("<2>atomos-keyring"),
        "{}",
        tail(&said)
    );
    // Running on, it holds its memory until it is gone: gone before the
    // test boots two more.
    drop(machine);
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
