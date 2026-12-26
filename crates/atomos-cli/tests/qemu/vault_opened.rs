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
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timed::{POWERING_OFF, stopped_within};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{declined_for, provider_saw};
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{
    enrolled_firmware, its_raw_disk, laying, on_what_it_needs, output, started_from,
};
use crate::acceptance::kept::{said_times, with_ssh_forwarded_to};
use crate::acceptance::shares::{every_part_held_within_its_share, its_uki};
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, ISP_PASSWORD, OPERATORS_TESTS_OF_THE_CLOCK, ROOT_READS_THE_JOURNAL,
    VAULTED_CLAIMS, every_secret_reaches_only_its_consumer, its_journal_and_powered_off,
    its_provider, named, on_its_office, the_sensor_is_handed_its_file,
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
    // Read once the keyring gave NetworkManager the password the provider
    // took.
    let journal = its_journal_and_powered_off(&at, &mut machine, port);
    every_secret_reaches_only_its_consumer(&at, &own, (&said, &journal));

    runs_on_without_its_secrets(&at, &configuration);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
}

/// The vaulted machine of `at`'s disk booted with a credential that is not
/// its passphrase: it runs on without its secrets, and hands none out; and
/// powered off while the minimum's unit still waits for the clock, its stop
/// is held up by nothing it started. And its breaker: the same machine
/// with the mend of measurement 0358 taken back holds its power-off again,
/// which the claim says.
fn runs_on_without_its_secrets(at: &Path, configuration: &Path) {
    // Powered off at once: nothing it started holds its stop up -- the
    // minimum's wait for the clock among them, the first process of a PID
    // namespace of its own, which systemd's SIGTERM never reached, so that
    // its stop waited for systemd's 90 s or the wait's own 120 s
    // (measurement 0358). Decision 0152 §7 took away the halt the
    // measurement timed: the power-off during the same wait is the stop
    // that is left to hold.
    let said = ran_on_without_its_secrets(at, configuration, "wrong", &[]);
    stopped_within(&said, POWERING_OFF)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));

    // The breaker: the minimum's unit stopped by SIGTERM again, by a
    // drop-in the test image lays over the root at boot (`Fitting::Laid`;
    // no credential reaches a machine's systemd, decision 0337), and the
    // power-off waits on it again -- the claim refuses it, naming the unit
    // its stop waited on. Whether
    // systemd waits depends on how it took the floor's process: as its own
    // child it waits for the SIGTERM it sent to end it, which never does;
    // taken while the process it forked first still held it ("Supervising
    // process ... which is not our child"), it waits for no such process,
    // and the stop is quick whatever the signal -- a race in systemd 257's
    // `PrivatePIDs=` (fasthalt's fix round). So the breaker boots again
    // while a boot's console says that race went the other way, at most
    // BREAKER_BOOTS times; a boot that neither waits nor says so fails.
    for boot in 1..=BREAKER_BOOTS {
        let named = format!("broken-{boot}");
        let taken_back = drop_in(FLOOR, "[Service]\nKillSignal=SIGTERM\n");
        let said = ran_on_without_its_secrets(at, configuration, &named, &[taken_back]);
        match stopped_within(&said, POWERING_OFF) {
            Err(held) => {
                assert!(
                    held.waited
                        .as_deref()
                        .is_some_and(|line| line.contains(FLOOR)),
                    "{}",
                    atomos_error::said(&*held)
                );
                return;
            }
            Ok(took) => assert!(
                taken_as_not_its_child(&said),
                "the mend taken back, the power-off took {took:?} and nothing held it, though \
                 systemd took the minimum's process as its own child: the breaker no longer \
                 breaks\n{}",
                tail(&said)
            ),
        }
    }
    panic!(
        "{BREAKER_BOOTS} boots with the mend taken back, and in each systemd took the minimum's \
         process as not its child, so that no power-off waited on it"
    );
}

/// The minimum's unit, whose wait for the clock -- two minutes on a
/// machine whose clock nothing sets yet -- is the stop measurement 0358
/// found held.
const FLOOR: &str = "atomos-update-floor.service";

/// What sets the clock, kept from starting for the minimum's wait: the
/// time service and its wait, which would hold `time-sync.target`.
const CLOCK_KEEPERS: [&str; 2] = ["atomos-time.service", "atomos-time-wait.service"];

/// The drop-in the test lays over each unit it sets aside, read after the
/// image's own.
const SET_ASIDE: &str = "96-atomos-test-set-aside.conf";

/// The drop-in `text` the test image lays over the root at boot for
/// `unit` ([`SET_ASIDE`]), beside the image's units.
fn drop_in(unit: &str, text: &str) -> Laid {
    let path = format!("/etc/systemd/system/{unit}.d/{SET_ASIDE}");
    Laid::file(&path, 0o644, text.as_bytes().to_vec()).unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// How many times the breaker boots the machine with the mend taken back
/// before it holds a power-off; each boot that does not costs a minute.
const BREAKER_BOOTS: u32 = 3;

/// Whether systemd said, before the machine `said` it powers off, that it
/// took the minimum's process as not its child -- for which it waits at
/// no stop.
fn taken_as_not_its_child(said: &str) -> bool {
    said.lines()
        .take_while(|line| !line.contains(POWERING_OFF))
        .any(|line| {
            line.contains("atomos-update-floor.service: Supervising process")
                && line.contains("which is not our child")
        })
}

/// Whether the minimum's unit had started and not yet ended when the
/// machine `said` it powers off: still at its steps -- the TPM's read or
/// the wait for the clock, a stop of either held where `SIGTERM` does not
/// reach it (measurement 0358).
fn the_floor_still_ran(said: &str) -> bool {
    let before: Vec<&str> = said
        .lines()
        .take_while(|line| !line.contains(POWERING_OFF))
        .collect();
    let ended = [
        format!("Finished {FLOOR}"),
        format!("Stopped {FLOOR}"),
        format!("Failed to start {FLOOR}"),
        format!("{FLOOR}: Deactivated successfully"),
        format!("{FLOOR}: Failed with result"),
    ];
    before
        .iter()
        .any(|line| line.contains(&format!("Starting {FLOOR}")))
        && !before
            .iter()
            .any(|line| ended.iter().any(|end| line.contains(end.as_str())))
}

/// What the vaulted machine of `at`'s disk, built of `configuration`,
/// said, booted in `at`'s directory `named` with a credential that is not
/// the passphrase and `also` laid over its root, as it ran on without its
/// secrets and was then powered off by its power button as soon as the
/// minimum's unit had started, while it still ran -- which, the order
/// given by what the machine said and never by a pause, the test says
/// where it had ended first. The clock is kept unset for it: atomos-time
/// not started, by drop-ins the test image lays over the root at boot
/// ([`drop_in`]), so that the unit's wait for the clock takes its two
/// minutes, as on a machine nothing has set the clock of yet; otherwise the
/// hypervisor's clock sets it within seconds, the wait ends at once, and
/// the unit is over before anything could stop it (the effect run of
/// 2026-12-26). Its disk is laid out afresh around that test image
/// ([`laying`]), so each boot starts from the same one. Stopped, it holds
/// its memory no more: gone before the test boots the next.
fn ran_on_without_its_secrets(
    at: &Path,
    configuration: &Path,
    named: &str,
    also: &[Laid],
) -> String {
    let wrong = at.join(named);
    std::fs::create_dir_all(&wrong).expect("a directory for the machine");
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
    laying(at, configuration, &laid);
    // On the floor of its image, a plane's, as every machine of it.
    let mut machine = Machine::start(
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
    // the WireGuard tunnel and the line fail so). Not `multi-user.target`:
    // it wants the minimum's unit, and so is reached only once that ended.
    let said = plain(&machine.until(
        &[
            "atomos-keyring: the vault does not open",
            "(reason 'no-secrets'",
            &format!("Starting {FLOOR}"),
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
    // A scenario's patience, not a boot's: a stop the breaker holds waits
    // for the stop limit the unit's step started with, five minutes
    // (measurement 0358).
    let said = plain(
        &machine
            .power_off(Timeout::Scenario.duration())
            .unwrap_or_else(|why| panic!("{why}")),
    );
    assert!(
        the_floor_still_ran(&said),
        "the minimum's unit had ended before the machine powered off, so nothing of it could \
         hold the stop: this power-off proves nothing of measurement 0358's mend\n{}",
        tail(&said)
    );
    said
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
