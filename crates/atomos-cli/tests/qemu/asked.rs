// SPDX-License-Identifier: Apache-2.0

//! The serial line's password agent (Q-115) under the confinement the unit
//! builder gives it: root's case `PasswordAgent`, no capability, the line its
//! one device, local sockets alone -- asked a question on a booted machine
//! and answering it from the serial line; and the line, the vault opened
//! there, answering a carriage return with no login (D-20261226-1715).

use std::time::Duration;

use atomos_testkit::qemu::workspace;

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

/// What root writes on the serial line once a carriage return was typed
/// there: the end of what the line is read for in answer to it.
const MARK: &str = "atomos-mark-after-the-carriage-return";

/// What systemd says on the console once the boot's last job has ended:
/// the test daemon's start, which ends once the daemon has said all it
/// says after its summary -- every socket of the machine, on the serial
/// line itself (docs/boot/testd.md, "What its sockets are"). Until then the
/// line carries those, and systemd's word of each unit it starts.
const BOOTED: &str = "systemd[1]: Startup finished in ";

/// Requirement: REQ-LOGIN-169 -- no text login on any console, the serial
/// line among them (D-20261226-1715). Technique: scenario -- after the whole
/// boot, its vault opened by the passphrase typed on this line, a carriage
/// return typed there, as a person at the console would to wake a login
/// prompt; the window it is read for ends at a mark root writes on the line
/// over SSH, an event after any answer a program reading the line would
/// have given (a getty answers at once with its prompt). The window begins
/// with the whole line the carriage return was typed on, so that a line
/// half printed then is read whole. Oracle: every line the line says in
/// that window is a message led by its time since the start, as the
/// kernel's console prints the kernel's and journald forwards the
/// journal's to it (`systemd.journald.forward_to_console=1` of a test's
/// image) -- no prompt, which a getty writes on the line as it is, and
/// nothing else of a program reading the line.
fn nothing_answers_on_the_line(machine: &Machine, port: u16, key: &std::path::Path) {
    let said = machine.said();
    let before = said
        .as_bytes()
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline + 1);
    machine.type_line("");
    let (marked, why) = logged_in_as(
        "root",
        port,
        key,
        &format!("printf '%s\\n' {MARK} >/dev/ttyS0"),
    );
    assert!(marked, "root could not write on the serial line:\n{why}");
    let said = machine.until(&[MARK], Timeout::Boot.duration());
    let window = plain(&said[before..]);
    let answered = window.split(MARK).next().unwrap_or_default();
    let words: Vec<&str> = answered
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    assert!(
        words.iter().all(|line| a_timed_message(line)),
        "the serial line answered a carriage return: {words:?}"
    );
}

/// Whether `line` is a message led by its time since the start in
/// brackets, `[   12.345678] `, as the kernel's console prints the kernel's
/// and journald forwards the journal's.
fn a_timed_message(line: &str) -> bool {
    line.strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .is_some_and(|(time, _)| {
            let time = time.trim();
            !time.is_empty()
                && time
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        })
}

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
/// process.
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
    // The whole boot: its round, and its end ([`BOOTED`]).
    let said = plain(&machine.until(&["TESTD summary", BOOTED], Timeout::Boot.duration()));
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok vault:opened_by/passphrase ")),
        "the vault was not opened by its passphrase:\n{}",
        tail(&said)
    );
    every_claim_it_makes_about_itself(&said, &[], 20);

    let key = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &key);
    nothing_answers_on_the_line(&machine, port, &key);
    // The console's agents stopped, so that the serial line's agent is the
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
        // Each ask is a session on the connection kept for root, which the
        // machine's firewall admitted once: no limit sets the pause's pace.
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the answer asked over ssh every three seconds, each ask a session on the connection kept for root, a pace no cause sets; the event it should wait on instead: the agent's line of the answer, watched on the serial console as said_times waits"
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
}
