// SPDX-License-Identifier: Apache-2.0

//! The serial line's password agent (Q-115) under the confinement the unit
//! builder gives it: root's case `PasswordAgent`, no capability, the line its
//! one device, local sockets alone -- asked a question on a booted machine
//! and answering it from the serial line. And the serial line the harness's
//! alone (roadmap M3.287): no getty on it to reset it, and the round its
//! daemon said there said again whole on the daemon's own line.

use std::collections::BTreeSet;
use std::time::Duration;

use atomos_test_world::answer::{Answer, Speaker, Verdict};
use atomos_testkit::qemu::{asked, workspace};

use crate::{
    Machine, PASSPHRASE, Timeout, booted_from, built_answering, card, described, edited,
    enrolled_firmware, every_claim_it_makes_about_itself, kept_in_its_project, logged_in_as,
    machine, plain, reported, root_logs_in, said_times, signing_keys, started_from, tail,
    vault_secret, with_ssh_forwarded,
};

/// The agent's unit, as the keyring module writes it.
const AGENT: &str = "atomos-ask-password-serial.service";

/// What the test asks through systemd's password agents, once the agent is
/// the one left that answers.
const QUESTION: &str = "the question of the serial line agent";

/// What is typed on the serial line in answer.
const ANSWER: &str = "typed-on-the-serial-line";

/// Requirement: Q-115 and §12b -- where the kernel's console is not the
/// first serial line, the keyring's passphrase is asked on that line as
/// well, by systemd's agent in its unit of root's: no capability, the line
/// its one device, local sockets alone, a read-only system. Technique:
/// scenario -- the passphrase machine booted, its passphrase typed, then the
/// agent alone asked a question through systemd's password protocol and
/// answered on the line. A test image's console is the serial line, where
/// the agent's condition (`!console=ttyS0`) keeps it stopped, so its
/// condition is lifted by a drop-in of the test's and the console's own
/// agents stopped: what is exercised is its confinement, which the unit
/// builder writes. Oracle: systemd's password agent protocol
/// (systemd-ask-password(1)): the asking process is given what was typed,
/// and the agent's unit is still active, so neither its sandbox nor its
/// device policy refused the line, the question's socket or the asker's
/// process. And on the way, M3.287 on a machine: the console's round, its
/// answers, said again on the daemon's line ([`the_round_is_said_again_whole`]),
/// and the line nobody else's ([`no_getty_on_the_line`]).
#[test]
fn the_serial_line_s_agent_answers_a_question_under_its_confinement() {
    let at = workspace();
    let configuration = kept_in_its_project(&at, |fixture| {
        edited(&fixture, "unlock: hypervisor", "unlock: passphrase")
    });
    // Its pool is OpenZFS's, whose module loads signed alone.
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_kept");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                ports: vec![asked(&at)],
                ..described(&at)
            },
        )
    });
    // Typed once the console's agent reads, as the asking machine's is.
    let asking = "Starting password query on /dev/ttyS0";
    let said = said_times(&machine, asking, 1, Timeout::Boot.duration());
    assert!(said.contains(asking), "it did not ask:\n{}", tail(&said));
    #[expect(
        clippy::disallowed_methods,
        reason = "the agent asks before it reads the serial line, and no line says it reads: the passphrase is typed a second after the question"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(&own);
    let console = machine.answered(Timeout::Boot.duration());
    let said = plain(&console);
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok vault:opened_by/passphrase ")),
        "the vault was not opened by its passphrase:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 20);
    the_round_is_said_again_whole(&machine, (&console, &said));

    let key = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &key);
    // The console's agents stopped -- a test image runs no getty on the
    // line (systemd.getty_auto=0) -- so that the serial line's agent is the
    // one left that reads it; its condition lifted, and it started.
    let (started, why) = logged_in_as(
        "root",
        port,
        &key,
        &format!(
            "systemctl stop systemd-ask-password-console.path \
             systemd-ask-password-console.service systemd-ask-password-wall.path \
             systemd-ask-password-wall.service 2>/dev/null; \
             mkdir -p /run/systemd/system/{AGENT}.d && \
             printf '[Unit]\\nConditionKernelCommandLine=\\n' \
             >/run/systemd/system/{AGENT}.d/10-test.conf && \
             systemctl daemon-reload && systemctl start {AGENT} && \
             systemctl is-active {AGENT} && \
             systemd-run --unit=atomos-test-question --description=atomos-test-question \
             --property=Type=oneshot --no-block \
             /bin/sh -c 'systemd-ask-password --no-tty --timeout=120 \"{QUESTION}\" \
             >/run/atomos-test-answer'"
        ),
    );
    assert!(started, "the agent was not started:\n{why}");
    let said = said_times(&machine, QUESTION, 1, Timeout::Boot.duration());
    assert!(
        said.contains(QUESTION),
        "the agent did not ask on the serial line:\n{}",
        tail(&said)
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "the agent asks before it reads the serial line, and no line says it reads: the answer is typed a second after the question"
    )]
    std::thread::sleep(Duration::from_secs(1));
    machine.type_line(ANSWER);
    let until = std::time::Instant::now() + Timeout::Boot.duration();
    let answered = loop {
        let (_, answer) = logged_in_as("root", port, &key, "cat /run/atomos-test-answer");
        if answer.trim() == ANSWER || std::time::Instant::now() > until {
            break answer;
        }
        // Not faster: the machine takes thirty logins a minute.
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the answer asked over ssh every three seconds, the logins the machine takes; the event it should wait on instead: the agent's line of the answer, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_secs(3));
    };
    assert_eq!(
        answered.trim(),
        ANSWER,
        "the asker was not given what was typed:\n{}",
        tail(&plain(&machine.said()))
    );
    let (active, state) = logged_in_as("root", port, &key, &format!("systemctl is-active {AGENT}"));
    assert!(active, "the agent did not stay active: {state}");
    no_getty_on_the_line(&machine.said());
}

/// Requirement: no answer of a machine under test is lost on its console
/// (roadmap M3.287). Technique: the daemon's `said` asked on a booted
/// machine's line, once its round ended whole on the console. Oracle: the
/// console's round -- what it says said again there, round 1 and whole by
/// its summary, every answer the same claim with the same verdict -- and
/// the console, as the machine said it on the line, reset by nobody
/// ([`no_getty_on_the_line`]).
fn the_round_is_said_again_whole(machine: &Machine, (console, said): (&str, &str)) {
    no_getty_on_the_line(console);
    let replay = machine.said_again(1, Timeout::Answer.duration());
    assert_eq!(
        Some(replay.tally),
        atomos_test_world::round::last(said),
        "the round said again is not the console's:\n{}",
        replay.said
    );
    let answers = |said: &str| -> BTreeSet<(Verdict, String)> {
        said.lines()
            .filter_map(Answer::read)
            .filter(|answer| answer.speaker == Speaker::Machine)
            .map(|answer| (answer.verdict, answer.id))
            .collect()
    };
    assert_eq!(answers(&replay.said), answers(said), "{}", replay.said);
}

/// Requirement: the harness's serial line is reset by nobody (roadmap
/// M3.287): a getty on it resets the line as it starts, and the reset throws
/// away what the line had not sent -- six answers of a desktop's round, on
/// 2026-12-25. Technique: what the line said, as it said it, read whole.
/// Oracle: no getty was started on it -- systemd's word that it was, or the
/// getty's prompt -- and no terminal reset (`ESC [ ! p`, systemd's
/// `terminal_reset_ansi_seq`) came on it once the daemon began its round.
fn no_getty_on_the_line(said: &str) {
    for getty in ["serial-getty@ttyS0", "Serial Getty on ttyS0", " login: "] {
        assert!(
            !said.contains(getty),
            "a getty was started on the harness's line ({getty:?}):\n{}",
            tail(&plain(said))
        );
    }
    let round = said.find("TESTD ").unwrap_or(said.len());
    assert!(
        !said[round..].contains("\x1b[!p"),
        "the harness's line was reset while the daemon said its round:\n{}",
        tail(&plain(said))
    );
}
