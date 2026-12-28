// SPDX-License-Identifier: Apache-2.0

//! A service that hangs, said on a booted machine (D-20261224-1434-20):
//! the pooled machine, whose journal is kept on its pool.
//!
//! - **A hung service** -- the time service's process stopped, as a
//!   process caught in a loop or a lock tells systemd nothing more -- is
//!   taken for hung once its watchdog ran out (`WatchdogSec=`), said as
//!   systemd says a unit's failure, `UNIT_RESULT=watchdog` in the same
//!   entry, and started again; its own last entry before it, what it was
//!   doing, is in the journal. And the breaker: the same unit with no
//!   watchdog written (`WatchdogSec=0`) is left hung for as long. A service
//!   restarted in debug -- the health watch, killed -- runs again with
//!   `DEBUG_INVOCATION=1`, its first run without.

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::login::ssh_as;
use crate::acceptance::pooled::{as_root, booted_on_its_pool};

/// The unit the hung test stops: the time service, watched and started
/// again after a failure.
const HUNG: &str = "atomos-time.service";

/// systemd's `SD_MESSAGE_UNIT_FAILURE_RESULT`: a unit failed, and why.
const FAILED: &str = "d9b373ed55a64feb8242e02dbe79a49c";

/// systemd's `SD_MESSAGE_UNIT_STARTED`: a unit's start job done.
const STARTED: &str = "39f53479d3a045ac8e11786248231fbf";

/// How long past the unit's watchdog the test waits for the failure said
/// and the start after it: a program's start, as long as the test kit
/// gives one ([`Timeout::Start`]).
const PAST_THE_WATCHDOG: Duration = Timeout::Start.duration();

/// The fields of an entry the claims read, the only ones asked of
/// journalctl (`--output-fields=`; its cursor, both timestamps and the
/// boot's id come with every entry): its export writes a field that holds
/// a byte which is no text in binary form (journalctl(1), "export") --
/// `_SELINUX_CONTEXT`, the security label `unconfined` and its newline,
/// is one -- and a newline at the end of such a value is an empty line in
/// the text, where [`exported`] parts the entries.
const READ: &str = "MESSAGE_ID,MESSAGE,UNIT,UNIT_RESULT,INVOCATION_ID";

/// A service started again after a failure, in debug (`RestartMode=debug`):
/// the watch of the temperatures, the fans and the memory's errors, which
/// every machine runs (the sensors' watch until joint tip 1 folded it into
/// `atomos-node-health`).
const DEBUGGED: &str = "atomos-node-health.service";

#[test]
fn a_hung_service_is_restarted_and_said() {
    let at = workspace();
    let (machine, port, root, _) = booted_on_its_pool(&at);
    let watchdog = as_root(
        port,
        &root,
        &format!("systemctl show -P WatchdogUSec {HUNG}"),
    );
    let watchdog = systemd_span(watchdog.trim());
    assert!(watchdog > Duration::ZERO, "{HUNG} is not watched");

    // Hung: its process stopped, and the failure waited for, as systemd
    // says it, with its result -- then its start again, done.
    let before = main_pid(port, &root);
    let invoked = invocation(port, &root);
    as_root(port, &root, &format!("kill -STOP {before}"));
    let said = followed_until(
        port,
        &root,
        &format!("_PID=1 UNIT={HUNG}"),
        |followed| {
            followed
                .split_once(&format!("INVOCATION_ID={invoked}\n"))
                .and_then(|(_, after)| after.split_once("UNIT_RESULT=watchdog\n"))
                .is_some_and(|(_, after)| after.contains(&format!("MESSAGE_ID={STARTED}\n")))
        },
        watchdog + PAST_THE_WATCHDOG,
    )
    .unwrap_or_else(|why| {
        panic!(
            "{HUNG} hung was not said and started again within its watchdog:\n{why}\n{}",
            tail(&machine.said())
        )
    });
    eprintln!("said as it hung:\n{said}");
    let own = said_as_hung(port, &root, &said, (&invoked, before));
    eprintln!("its last own entry:\n{own}");
    let after = main_pid(port, &root);
    assert_ne!(after, before, "{HUNG} runs the hung process still");

    // Broken: no watchdog written, the same hang is left as it is.
    as_root(
        port,
        &root,
        &format!(
            "mkdir -p /run/systemd/system/{HUNG}.d && printf '[Service]\\nWatchdogSec=0\\n' > \
             /run/systemd/system/{HUNG}.d/90-unwatched.conf && systemctl daemon-reload && \
             systemctl restart {HUNG}"
        ),
    );
    let unwatched = main_pid(port, &root);
    as_root(port, &root, &format!("kill -STOP {unwatched}"));
    let left = followed_until(
        port,
        &root,
        &format!(
            "_PID=1 UNIT={HUNG} INVOCATION_ID={}",
            invocation(port, &root)
        ),
        |followed| followed.contains("UNIT_RESULT="),
        watchdog + PAST_THE_WATCHDOG,
    );
    assert!(
        left.is_err(),
        "{HUNG} was taken for hung with no watchdog:\n{left:?}"
    );
    assert_eq!(
        main_pid(port, &root),
        unwatched,
        "{HUNG} was started again with no watchdog"
    );
    as_root(port, &root, &format!("kill -CONT {unwatched}"));

    restarted_in_debug(port, &root);
    drop(machine);
}

/// What `said` -- PID 1's entries of [`HUNG`] as it hung, followed -- holds
/// of the hung invocation `invoked`, whose process was `before`: the
/// failure said as one, its result in the same entry; and what the program
/// was doing, its own last entry, before the failure, which is returned.
fn said_as_hung(port: u16, root: &Path, said: &str, (invoked, before): (&str, u32)) -> String {
    // The failure said as one, its result in the same entry, of the hung
    // invocation.
    let failure = exported(
        said,
        &[
            &format!("MESSAGE_ID={FAILED}"),
            "UNIT_RESULT=watchdog",
            &format!("INVOCATION_ID={invoked}"),
        ],
    )
    .unwrap_or_else(|| panic!("the failure was not said as one:\n{said}"));
    // What the program was doing: its own last entry, before the failure.
    let own = as_root(
        port,
        root,
        &format!(
            "journalctl --boot --no-pager --output=export --output-fields=MESSAGE \
             --lines=1 _PID={before}"
        ),
    );
    let moment = |entry: &str| -> u64 {
        entry
            .lines()
            .find_map(|line| line.strip_prefix("__MONOTONIC_TIMESTAMP="))
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("an entry with no moment:\n{entry}"))
    };
    assert!(
        own.lines()
            .any(|line| line.starts_with("MESSAGE=") && line.len() > "MESSAGE=".len()),
        "{HUNG}'s process said nothing of its own:\n{own}"
    );
    assert!(
        moment(&own) < moment(failure),
        "{HUNG}'s last own entry is not before its failure:\n{own}\n{failure}"
    );
    own
}

/// The run after a failure started in debug (item 3): [`DEBUGGED`]'s first
/// run without `DEBUG_INVOCATION`, the one after it killed with it.
fn restarted_in_debug(port: u16, root: &Path) {
    // And the run after a failure started in debug (item 3): the first run
    // without `DEBUG_INVOCATION`, the one after it killed with it.
    let first = main_pid_of(port, root, DEBUGGED);
    assert_eq!(
        debug_of(port, root, first),
        "",
        "{DEBUGGED}'s first run is in debug"
    );
    let invoked = invocation_of(port, root, DEBUGGED);
    as_root(port, root, &format!("kill -KILL {first}"));
    followed_until(
        port,
        root,
        &format!("_PID=1 UNIT={DEBUGGED}"),
        |followed| {
            followed
                .split_once(&format!("INVOCATION_ID={invoked}\n"))
                .and_then(|(_, after)| after.split_once(&format!("MESSAGE_ID={FAILED}\n")))
                .is_some_and(|(_, after)| after.contains(&format!("MESSAGE_ID={STARTED}\n")))
        },
        Timeout::Start.duration(),
    )
    .unwrap_or_else(|why| panic!("{DEBUGGED} was not started again:\n{why}"));
    let again = main_pid_of(port, root, DEBUGGED);
    assert_ne!(again, first, "{DEBUGGED} runs the killed process still");
    assert_eq!(
        debug_of(port, root, again),
        "DEBUG_INVOCATION=1",
        "{DEBUGGED}'s run after its failure is not in debug"
    );
}

/// What of `pid`'s environment says it runs in debug: `DEBUG_INVOCATION=1`,
/// or nothing.
fn debug_of(port: u16, root: &Path, pid: u32) -> String {
    as_root(
        port,
        root,
        &format!("tr '\\0' '\\n' < /proc/{pid}/environ | grep -x 'DEBUG_INVOCATION=.*' || true"),
    )
    .trim()
    .to_owned()
}

/// The time service's main process.
fn main_pid(port: u16, root: &Path) -> u32 {
    main_pid_of(port, root, HUNG)
}

/// `unit`'s main process.
fn main_pid_of(port: u16, root: &Path, unit: &str) -> u32 {
    let said = as_root(port, root, &format!("systemctl show -P MainPID {unit}"));
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("{unit} has no main process: {said}"))
}

/// The time service's invocation.
fn invocation(port: u16, root: &Path) -> String {
    invocation_of(port, root, HUNG)
}

/// `unit`'s invocation.
fn invocation_of(port: u16, root: &Path, unit: &str) -> String {
    as_root(
        port,
        root,
        &format!("systemctl show -P InvocationID {unit}"),
    )
    .trim()
    .to_owned()
}

/// `span` as systemd shows one (`2min`, `20s`, `1min 30s`).
fn systemd_span(span: &str) -> Duration {
    span.split(' ')
        .map(|part| {
            let (number, unit) = part.split_at(
                part.find(|character: char| !character.is_ascii_digit())
                    .unwrap_or(part.len()),
            );
            let number: u64 = number.parse().unwrap_or_else(|_| panic!("a span: {span}"));
            match unit {
                "min" => Duration::from_secs(number * 60),
                "s" => Duration::from_secs(number),
                "ms" => Duration::from_millis(number),
                _ => panic!("a span systemd does not show: {span}"),
            }
        })
        .sum()
}

/// The first whole entry of `followed` -- journald's export, an empty line
/// after each entry, its fields in no fixed order -- with every field of
/// `lines`: one whose empty line has come, never one still coming.
fn exported<'a>(followed: &'a str, lines: &[&str]) -> Option<&'a str> {
    let mut entries: Vec<&str> = followed.split("\n\n").collect();
    // What follows the last empty line is an entry still coming.
    entries.pop();
    entries.into_iter().find(|entry| {
        lines
            .iter()
            .all(|line| entry.lines().any(|field| field == *line))
    })
}

/// The entries of this boot `selection` matches, as journald exports them,
/// their fields the claims [`READ`], followed over one login as they come
/// until what was followed is `enough`: what was followed, or -- where it
/// was not within `within` -- what was, as the error.
fn followed_until(
    port: u16,
    root: &Path,
    selection: &str,
    enough: impl Fn(&str) -> bool,
    within: Duration,
) -> Result<String, String> {
    let mut journal = ssh_as(
        "root",
        port,
        root,
        &format!(
            "journalctl --boot --follow --lines=all --no-pager --output=export \
             --output-fields={READ} {selection}"
        ),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .expect("ssh runs; the effect stage checks that it is installed");
    let out = journal.stdout.take().expect("its output");
    let (line, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for read in BufReader::new(out).lines().map_while(Result::ok) {
            if line.send(read).is_err() {
                return;
            }
        }
    });
    let deadline = Instant::now() + within;
    let mut followed = String::new();
    let found = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(left) {
            Ok(read) => {
                followed.push_str(&read);
                followed.push('\n');
                if enough(&followed) {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    let _ = journal.kill();
    let _ = journal.wait();
    if found { Ok(followed) } else { Err(followed) }
}
