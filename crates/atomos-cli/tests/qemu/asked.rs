// SPDX-License-Identifier: Apache-2.0

//! The serial line's password agent (Q-115) under the confinement the unit
//! builder gives it: root's case `PasswordAgent`, no capability, the line its
//! one device, local sockets alone, a `/run` of its own -- asked a question
//! on a booted machine and answering it from the serial line; the line, the
//! vault opened there, answering a carriage return with no login
//! (D-20261226-1715); and systemd's manager out of its reach and the
//! keyring's (decision 0327).

use std::time::Duration;

use atomos_testkit::qemu::{self, Machines, workspace};

use crate::{
    Machine, PASSPHRASE, Timeout, booted_from, built_answering, card, described, edited,
    enrolled_firmware, every_claim_it_makes_about_itself, kept_in_its_project, logged_in_as,
    machine, plain, reported, root_logs_in, said_times, setup_credential, signing_keys,
    started_from, tail, vault_secret, with_ssh_forwarded,
};

/// The memory the asking machine is given, in mebibytes: what the test
/// declares it at.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// The agent's unit, as the keyring module writes it.
const AGENT: &str = "atomos-ask-password-serial.service";

/// Its path unit, which starts it while a question is there.
const WATCH: &str = "atomos-ask-password-serial.path";

/// How long the question waits for its answer, in seconds: past the
/// manager's questions asked while the agent waits.
const ASKED_FOR: u32 = 600;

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
/// journal's to it (`ForwardToConsole=yes`, a drop-in of a test
/// image's) -- no prompt, which a getty writes on the line as it is, and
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
/// its one device, local sockets alone, a read-only system, and of `/run`
/// one of its own with the questions and the keyring's answering sockets
/// in it (decision 0327); started by its path unit while a question is
/// there, it answers the questions there are and ends (Q-499, `--query`).
/// Technique: scenario -- the passphrase machine booted, its passphrase
/// typed, then a question asked through systemd's password protocol with
/// the agent the one left that answers. A test image's console is the
/// serial line, where the path unit's condition (`!console=ttyS0`) keeps it
/// stopped, so its condition is lifted by a drop-in of the test's and the
/// console's own agents stopped: what is exercised is the agent's
/// confinement, which the unit builder writes. While the agent waits on the
/// line, the manager is asked out of its reach and the keyring's, below;
/// then the answer is typed. Oracle: systemd's password agent protocol
/// (systemd-ask-password(1)): the asking process is given what was typed,
/// and the agent's unit ended with success, so neither its sandbox nor its
/// device policy refused the line, the question's socket or the asker's
/// process.
#[test]
fn the_serial_line_s_agent_answers_a_question_under_its_confinement() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::None));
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
                memory: MEMORY,
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![card("52:54:00:00:04:07", Some(0x10), network)],
                // Nothing that opens its vault, which it asks for: the
                // image's key alone, which the stand-in for atomos Setup
                // installs its vault with at the first start
                // (D-20261224-0120).
                credentials: vec![setup_credential(&at, &own)],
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
    asked_with_the_agent_watching(&machine, port, &key);
    // Asked while the agent waits on the line: it runs only then.
    the_manager_is_out_of_reach_of_the_agent_and_the_keyring(port, &key);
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
        "the asker was not given what was typed:\n{}\n{}",
        tail(&plain(&machine.said())),
        unit_said(port, &key, AGENT)
    );
    let (_, result) = logged_in_as(
        "root",
        port,
        &key,
        &format!("systemctl show -p Result --value {AGENT}"),
    );
    assert_eq!(
        result.trim(),
        "success",
        "the agent did not end with success:\n{}",
        unit_said(port, &key, AGENT)
    );
}

/// The serial line's agent made the one left that reads the line, its path
/// unit's condition lifted and the path unit started, and a question asked
/// that it asks on the line.
fn asked_with_the_agent_watching(machine: &Machine, port: u16, key: &std::path::Path) {
    // The console's agents stopped, so that the serial line's agent is the
    // one left that reads it; its path unit's condition lifted, and the
    // path unit started.
    let (watching, why) = logged_in_as(
        "root",
        port,
        key,
        &format!(
            "systemctl stop systemd-ask-password-console.path \
             systemd-ask-password-console.service systemd-ask-password-wall.path \
             systemd-ask-password-wall.service 2>/dev/null; \
             mkdir -p /run/systemd/system/{WATCH}.d && \
             printf '[Unit]\\nConditionKernelCommandLine=\\n' \
             >/run/systemd/system/{WATCH}.d/10-test.conf && \
             systemctl daemon-reload && systemctl start {WATCH} && \
             systemctl is-active {WATCH}"
        ),
    );
    assert!(
        watching,
        "the agent's path unit was not started:\n{why}\n{}",
        unit_said(port, key, WATCH)
    );
    let (asked, why) = logged_in_as(
        "root",
        port,
        key,
        &format!(
            "systemd-run --unit=atomos-test-question --description=atomos-test-question \
             --property=Type=oneshot --no-block \
             /bin/sh -c 'systemd-ask-password --no-tty --timeout={ASKED_FOR} \"{QUESTION}\" \
             >/run/atomos-test-answer'"
        ),
    );
    assert!(asked, "the question was not asked:\n{why}");
    let said = said_times(machine, QUESTION, 1, Timeout::Boot.duration());
    assert!(
        said.contains(QUESTION),
        "the agent did not ask on the serial line:\n{}\n{}",
        tail(&said),
        unit_said(port, key, AGENT)
    );
}

/// What the machine says of `unit`, for a message where it is not as the
/// test wants it: its result, its main process's exit status and its
/// states, and its journal of this start -- so that a unit that is not
/// running says why.
fn unit_said(port: u16, key: &std::path::Path, unit: &str) -> String {
    let (_, said) = logged_in_as(
        "root",
        port,
        key,
        &format!(
            "systemctl show -p Result,ExecMainStatus,ActiveState,SubState {unit}; \
             journalctl -b -u {unit} --no-pager -n 40"
        ),
    );
    format!("{unit}:\n{said}")
}

/// Requirement: decision 0327 -- no unit of root's that may open a local
/// socket reaches systemd's manager, and the bus only where its unit says
/// why: asked of the running agent and keyring from inside each one's own
/// confinement, by the claim's own command; and broken by the claim's own
/// breaker -- a unit of root's with a local socket and the machine's
/// `/run`, which it names reaching the private socket -- then mended by its
/// mender. The command, the breaker and the mender are the claim's as the
/// configuration derives it, never a copy. Technique: scenario with a
/// breaker. Oracle: systemd 257's own refusal by path -- a socket that is
/// not there takes no connection -- and its acceptance of any process of
/// root's that reaches one (`bus_check_peercred`).
fn the_manager_is_out_of_reach_of_the_agent_and_the_keyring(port: u16, key: &std::path::Path) {
    let (asked, breaks, mends) = the_claim();
    let (held, said) = logged_in_as("root", port, key, &asked);
    assert!(held, "the manager was in reach:\n{said}");
    for unit in [AGENT, "atomos-keyring.service"] {
        assert!(said.contains(unit), "{unit} was not asked:\n{said}");
    }
    let (broke, why) = logged_in_as("root", port, key, &breaks);
    assert!(broke, "the breaker was not started:\n{why}");
    let (held, said) = logged_in_as("root", port, key, &asked);
    assert!(
        !held
            && said.contains(
                "atomos-broken-manager.service reaches the manager at /run/systemd/private \
                 (by its path)"
            ),
        "a unit of root's with the machine's /run was not found reaching the manager:\n{said}"
    );
    let (mended, why) = logged_in_as("root", port, key, &mends);
    assert!(mended, "the breaker was not taken away:\n{why}");
    let (held, said) = logged_in_as("root", port, key, &asked);
    assert!(held, "the manager was in reach once mended:\n{said}");
}

/// The claim `hardening:manager_out_of_reach` as the configuration derives
/// it for every image: its command, as the machine's daemon runs it, its
/// breaker and its mender.
fn the_claim() -> (String, String, String) {
    use atomos_config::expectations::{Breaker, Check, derive};

    let source = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
                  - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n";
    let machine = "networks:\n  - network: wan\n    pppoe:\n      \
                   username: ISP-user\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
    let gw = atomos_config::recommended::machine(source, "gw", machine).expect("assembled");
    let claim = derive(&gw)
        .into_iter()
        .find(|claim| claim.id == "hardening:manager_out_of_reach")
        .expect("every image claims it");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{}: {:?}", claim.id, claim.check);
    };
    let Breaker::Commands { breaks, mends } = claim.breaker else {
        panic!("{}: {:?}", claim.id, claim.breaker);
    };
    let asked = argv
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    (asked, breaks, mends)
}
