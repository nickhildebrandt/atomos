// SPDX-License-Identifier: Apache-2.0

//! The vault a machine opens at its start (Q-115): from the passphrase its
//! hypervisor hands it (Q-120, Q-123), and by a passphrase asked on its
//! console, again until it is the one.

use std::path::Path;
use std::time::Duration;

use atomos_provider_simulator::{Concentrator, Proof};
use atomos_qemu::machine::{self, Card, Credential};
use atomos_testkit::qemu::{self, Machine, booted_from, credential, described, plain, workspace};
use atomos_testkit::timed::{POWERING_OFF, stopped_within};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{declined_for, provider_saw};
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, powered_off_at_once, reported, tail,
};
use crate::acceptance::building::{enrolled_firmware, its_raw_disk, on_its_floor, started_from};
use crate::acceptance::kept::said_times;
use crate::acceptance::vaulted::{
    BEHIND_THE_PROVIDER, OPERATORS_TESTS_OF_THE_CLOCK, VAULTED_CLAIMS, its_provider, named,
    the_sensor_is_handed_its_file, the_vaulted_machine_as_atomos_test_tests_it, vaulted,
    vaulted_built, vaulted_card, vaulted_office,
};
use crate::common::fixtures::edited;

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
    // An ordinary shutdown, by the power button, as a person ends a day:
    // held up by nothing.
    powered_off_at_once(&mut machine);

    runs_on_without_its_secrets(&at);

    the_vaulted_machine_as_atomos_test_tests_it(&at, &configuration);
}

/// The vaulted machine of `at`'s disk booted with a credential that is not
/// its passphrase: it runs on without its secrets, and hands none out; and
/// powered off while the minimum's unit still waits for the clock, its stop
/// is held up by nothing it started. And its breaker: the same machine
/// with the mend of measurement 0358 taken back holds its power-off again,
/// which the claim says.
fn runs_on_without_its_secrets(at: &Path) {
    // Powered off at once: nothing it started holds its stop up -- the
    // minimum's wait for the clock among them, the first process of a PID
    // namespace of its own, which systemd's SIGTERM never reached, so that
    // its stop waited for systemd's 90 s or the wait's own 120 s
    // (measurement 0358). Decision 0152 §7 took away the halt the
    // measurement timed: the power-off during the same wait is the stop
    // that is left to hold.
    let said = ran_on_without_its_secrets(at, "wrong", Vec::new());
    stopped_within(&said, POWERING_OFF)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));

    // The breaker: the minimum's unit stopped by SIGTERM again, by a
    // drop-in systemd takes from a credential (`systemd.unit-dropin.`,
    // systemd.system-credentials(7)), and the power-off waits on it again
    // -- the claim refuses it, naming the unit its stop waited on. Whether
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
        let broken = at.join(&named);
        std::fs::create_dir_all(&broken).expect("a directory for the breaker's machine");
        let taken_back = Credential::kept(
            &broken.join("taken-back.credential"),
            "systemd.unit-dropin.atomos-update-floor.service",
            "[Service]\nKillSignal=SIGTERM\n",
        )
        .expect("the drop-in handed as a credential");
        let said = ran_on_without_its_secrets(at, &named, vec![taken_back]);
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

/// What the vaulted machine of `at`'s disk said, booted in `at`'s
/// directory `named` with a credential that is not the passphrase and the
/// `credentials` beside it, as it ran on without its secrets and was then
/// powered off by its power button as soon as the minimum's unit had
/// started, while it still ran -- which, the order given by what the
/// machine said and never by a pause, the test says where it had ended
/// first. The clock is kept unset for it: atomos-time not started, by
/// drop-ins handed as credentials, so that the unit's wait for the clock
/// takes its two minutes, as on a machine nothing has set the clock of
/// yet; otherwise the hypervisor's clock sets it within seconds, the wait
/// ends at once, and the unit is over before anything could stop it (the
/// effect run of 2026-12-26). Stopped, it holds its memory no more: gone
/// before the test boots the next.
fn ran_on_without_its_secrets(at: &Path, named: &str, credentials: Vec<Credential>) -> String {
    let wrong = at.join(named);
    std::fs::create_dir_all(&wrong).expect("a directory for the machine");
    let unset = CLOCK_KEEPERS.iter().map(|unit| {
        Credential::kept(
            &wrong.join(format!("{unit}.credential")),
            &format!("systemd.unit-dropin.{unit}~atomos-test"),
            "[Unit]\nConditionPathExists=/atomos-test-keeps-the-clock\n",
        )
        .expect("the drop-in handed as a credential")
    });
    // On the floor of its image, a plane's, as every machine of it.
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &wrong),
        &wrong,
        &on_its_floor(
            at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![vaulted_card()],
                credentials: std::iter::once(credential("atomos.vault", "not the passphrase"))
                    .chain(unset)
                    .chain(credentials)
                    .collect(),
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
        &behind(&at, &provider, vec![credential("atomos.vault", &own)]),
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
