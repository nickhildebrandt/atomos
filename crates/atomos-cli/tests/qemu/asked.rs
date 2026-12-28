// SPDX-License-Identifier: Apache-2.0

//! The serial line's password agent (Q-115) on a machine whose console is
//! its screen, booted by its test as it ships (archreview-r9 item 3): the
//! installed machine of `data/machines/mirrored`, whose test image keeps
//! its line's words -- no `console=ttyS0` -- and names the harness's line,
//! the second, a console, its screen staying `/dev/console`, so that the
//! first serial line is the machine's own and the agent's condition holds
//! as where the machine stands. The
//! agent starts by itself, asks the vault's passphrase there, and what is
//! typed there opens the vault; it asks there what any program asks through
//! systemd's password agents, under the confinement the unit builder gives
//! it -- root's case `PasswordAgent`, no capability, the line its one
//! device, local sockets alone -- and the line, the vault opened there,
//! answers a carriage return with no login (D-20261226-1715).

use std::path::Path;

use atomos_testkit::qemu::workspace;

use crate::acceptance::kept::said_times;
use crate::acceptance::mirrored::{MirrorLaid, mirror_laid, started, typed_once_read};
use crate::{Machine, Timeout, logged_in_as, plain, reported, tail};

/// The agent's unit, as the keyring module writes it.
const AGENT: &str = "atomos-ask-password-serial.service";

/// What the keyring asks through systemd's password agents at boot.
const ASKED_AT_BOOT: &str = "the passphrase of this machine's vault";

/// What the test asks through systemd's password agents, once the vault
/// is open.
const QUESTION: &str = "the question of the serial line agent";

/// What is typed on the serial line in answer.
const ANSWER: &str = "typed-on-the-serial-line";

/// What root writes on the serial line once a carriage return was typed
/// there: the end of what the line is read for in answer to it.
const MARK: &str = "atomos-mark-after-the-carriage-return";

/// Requirement: REQ-LOGIN-169 -- no text login on any console, the serial
/// line among them (D-20261226-1715). Technique: scenario -- after the whole
/// boot, its vault opened by the passphrase typed on this line, a carriage
/// return typed there, as a person at the line would to wake a login
/// prompt; the window it is read for ends at a mark root writes on the line
/// over SSH, an event after any answer a program reading the line would
/// have given (a getty answers at once with its prompt). The window begins
/// with the whole line the carriage return was typed on, so that a line
/// half printed then is read whole. Oracle: every line the line says in
/// that window, if any, is a message led by its time since the start, as
/// a kernel's console prints the kernel's and journald forwards the
/// journal's where the line is the console, a virtual machine's, or
/// systemd's status of a unit there ([`a_status_line`]) -- no
/// prompt, which a getty writes on the line as it is, and nothing else of a
/// program reading the line. Asked of a machine whose console is its
/// screen, where the line is no console, and of a virtual machine, whose
/// console it is (`vault_opened`), where a getty would start if the
/// generator's mask were lost.
pub(crate) fn nothing_answers_on_the_line(machine: &Machine, port: u16, key: &Path) {
    let said = machine.said_on_its_own_line();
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
    let said = machine.until_on_its_own_line(&[MARK], Timeout::Boot.duration());
    let window = plain(&said[before..]);
    let answered = window.split(MARK).next().unwrap_or_default();
    let words: Vec<&str> = answered
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    assert!(
        words
            .iter()
            .all(|line| a_timed_message(line) || a_status_line(line)),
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

/// Whether `line` is systemd's word of a unit on its console, its status
/// led by a word in capitals in brackets -- `[  OK  ] `, `[FAILED] `,
/// `[ TIME ] ` -- or the stars of a job still running (`[ *** ] `): what
/// systemd prints on a virtual machine's console, its first serial line,
/// for as long as its start has not ended, and no answer of a program
/// reading the line.
fn a_status_line(line: &str) -> bool {
    line.strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .is_some_and(|(status, _)| {
            !status.trim().is_empty()
                && status
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte == b'*' || byte == b' ')
        })
}

/// Verifies: REQ-TESTIMAGE-14. Technique: scenario. Oracle: as below.
///
/// Requirement: decision 0031 and Q-115 -- where the kernel's console is
/// not the first serial line, the keyring's passphrase is asked on that line
/// as well, by systemd's agent in its unit of root's: no capability, the
/// line its one device, local sockets alone, a read-only system -- and
/// REQ-TESTIMAGE-12, the test's line keeping the image's own words, so that
/// the agent's condition (`!console=ttyS0`) holds in a test as on the
/// machine that ships. Technique: scenario -- the installed machine booted
/// as its test boots it, its passphrase typed on its own serial line once
/// asked; then, the vault open, a question asked through systemd's password
/// protocol and answered on the line, the console's agents running as they
/// ship. Oracle: the line itself, which shows the keyring's question there;
/// the vault opened by what was typed there alone, and the claim
/// `vault:asked_on_the_serial_line/passphrase` held of the agent's unit;
/// systemd's password agent protocol (systemd-ask-password(1)): the asking
/// process is given what was typed, and the agent's unit is still active,
/// so neither its sandbox nor its device policy refused the line, the
/// question's socket or the asker's process.
#[test]
fn the_serial_line_s_agent_asks_and_answers_on_a_machine_whose_console_is_its_screen() {
    let at = workspace();
    let MirrorLaid { disk, members, own } = mirror_laid(&at);
    let start = started((&at, &disk, &own), &members, "whole", &[]);
    let machine = &start.machine;
    let line = plain(&machine.said_on_its_own_line());
    assert!(
        line.contains(ASKED_AT_BOOT),
        "the vault's passphrase was not asked on the serial line:\n{}",
        tail(&line)
    );
    for claim in [
        "vault:opened_by/passphrase",
        "vault:asked_on_the_serial_line/passphrase",
    ] {
        assert!(
            reported(&start.said)
                .iter()
                .any(|said| said.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&start.said)
        );
    }

    nothing_answers_on_the_line(machine, start.port, &start.root);
    let (asking, why) = logged_in_as(
        "root",
        start.port,
        &start.root,
        &format!(
            "systemctl is-active {AGENT} && \
             systemd-run --unit=atomos-test-question --description=atomos-test-question \
             --property=Type=oneshot --no-block \
             /bin/sh -c 'systemd-ask-password --no-tty --timeout=120 \"{QUESTION}\" \
             >/run/atomos-test-answer'"
        ),
    );
    assert!(asking, "the agent was not active, or nothing asked:\n{why}");
    // The line's agent asks it on the line, as its journal says on the
    // harness's -- a second time, the vault's passphrase the first: the
    // console's agents are gone by now, ended by the agent of the people
    // logged in (systemd-ask-password-wall), as they ship.
    let query = "Starting password query on /dev/ttyS0";
    let asked = said_times(machine, query, 2, Timeout::Boot.duration());
    assert!(
        plain(&asked).matches(query).count() >= 2,
        "the line's agent did not ask:\n{}",
        tail(&plain(&asked))
    );
    typed_once_read(machine, ANSWER);
    // The asker's unit ends once it was given an answer, or failed, as the
    // journal says on the harness's line: then what it was given is read.
    let ended = machine.until_any(
        &[
            "Finished atomos-test-question.service",
            "Failed to start atomos-test-question.service",
        ],
        Timeout::Boot.duration(),
    );
    let (_, answered) = logged_in_as(
        "root",
        start.port,
        &start.root,
        "cat /run/atomos-test-answer",
    );
    assert_eq!(
        answered.trim(),
        ANSWER,
        "the asker was not given what was typed:\n{}\n{}",
        tail(&plain(&asked)),
        tail(&plain(&ended))
    );
    let own = plain(&machine.said_on_its_own_line());
    assert!(
        own.contains(QUESTION),
        "the question was not asked on the serial line:\n{}",
        tail(&own)
    );
    let (active, state) = logged_in_as(
        "root",
        start.port,
        &start.root,
        &format!("systemctl is-active {AGENT}"),
    );
    assert!(active, "the agent did not stay active: {state}");
}
