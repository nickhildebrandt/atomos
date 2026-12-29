// SPDX-License-Identifier: Apache-2.0

//! An app that hangs, recorded in the machine's journal (roadmap M7.81; the
//! desktop's rulebook, R16.4 and R16.5): the compositor says a client that
//! answers its ping late, and one that never answers it; an app of atomos's
//! own says its main loop held up, with the work it was doing and where its
//! main thread waited. Each entry is followed as journald writes it, by one
//! `journalctl --follow` over SSH, never read again on a timer.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Instant;

use atomos_journal::message::compositor::APP_DID_NOT_ANSWER;
use atomos_journal::message::desktop::{
    ANSWERED, APP_ID, AWAITED, HANDLER, MAIN_LOOP_DID_NOT_ANSWER, SYSTEM_CALL, UNANSWERED,
    UNANSWERED_LONG, UNANSWERED_MS, VISIBLE, WAIT_CHANNEL,
};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{SCREEN, as_ada, every_app_stopped, first_screen_that};
use super::desktop_apps::{every_app_opened, focused_by_the_person, opened};
use super::login::ssh_as;
use super::pooled::as_root;

/// The app made to hang: one of atomos's own, which keys reach.
const APP: &str = "de.ts13.atomos.Calculator";

/// The key pressed in it: a digit, which it takes.
const KEY: &str = "1";

/// The share of the processor its unit is held to while its own main loop
/// is to hang: a hundredth, so that its window, maximised, laid out and
/// drawn anew whole in one frame, takes longer than [`UNANSWERED`] -- a
/// machine too busy for the app, as a person meets one. A key alone is no
/// hang there: its work and its small frame each fit the hundredth of a
/// tenth of a second, and the loop returns between (measured on the build
/// VMs, 2026-12-25).
const STARVED: &str = "1%";

/// The words an app's main loop names its work by.
const HANDLERS: &[&str] = &["key", "button", "scroll", "touch", "frame", "worker-report"];

/// The fields of ours a compositor's entry holds, and nothing else of ours:
/// no title, no contents, no key.
const THE_COMPOSITOR_S: &[&str] = &[
    "ATOMOS_ANSWERED",
    "ATOMOS_APP_ID",
    "ATOMOS_AWAITED",
    "ATOMOS_UNANSWERED_MS",
    "ATOMOS_VISIBLE",
];

/// One entry of the journal, as `journalctl --output=export` writes it: its
/// fields by their names, a field that is not text -- journald's own
/// `_SELINUX_CONTEXT` ends in a newline -- read lossily.
type Entry = BTreeMap<String, String>;

/// The entries of [`APP_DID_NOT_ANSWER`] and [`MAIN_LOOP_DID_NOT_ANSWER`]
/// of the machine's boot, every one written so far and then each as
/// journald writes it, read by root.
struct HangJournal {
    /// SSH, running `journalctl --follow`; ended with the test.
    ssh: Child,
    /// The entries, as the reader thread parsed them.
    entries: mpsc::Receiver<Entry>,
    /// The entries read that were not the one asked for, for a failure to
    /// name.
    passed: Vec<Entry>,
}

impl HangJournal {
    /// The journal followed through `port`, by root's key `root`.
    fn started(port: u16, root: &Path) -> Self {
        let mut ssh = ssh_as(
            "root",
            port,
            root,
            &format!(
                "exec journalctl --boot --follow --lines=all --output=export \
                 MESSAGE_ID={} MESSAGE_ID={}",
                atomos_journal::message::id(&APP_DID_NOT_ANSWER),
                atomos_journal::message::id(&MAIN_LOOP_DID_NOT_ANSWER)
            ),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
        let output = ssh.stdout.take().expect("its output");
        let (send, entries) = mpsc::channel();
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            let mut entry = Entry::new();
            while let Some(line) = exported_line(&mut output) {
                if line.is_empty() {
                    if send.send(std::mem::take(&mut entry)).is_err() {
                        return;
                    }
                    continue;
                }
                let line = String::from_utf8_lossy(&line).into_owned();
                if let Some((field, value)) = line.split_once('=') {
                    entry.insert(field.to_owned(), value.to_owned());
                } else if let Some(value) = binary_value(&mut output) {
                    entry.insert(line, value);
                } else {
                    return;
                }
            }
        });
        Self {
            ssh,
            entries,
            passed: Vec::new(),
        }
    }

    /// The first entry written after `after` -- the machine's monotonic
    /// clock, in microseconds ([`since_boot`]) -- that `wanted` holds of, within
    /// [`Timeout::Scenario`]; fails naming `what` and the entries passed.
    fn until(&mut self, what: &str, after: u64, wanted: impl Fn(&Entry) -> bool) -> Entry {
        let deadline = Instant::now() + Timeout::Scenario.duration();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(entry) = self.entries.recv_timeout(left) else {
                panic!(
                    "{what}: no entry in the journal; those read before: {:#?}",
                    self.passed
                );
            };
            let written = entry
                .get("__MONOTONIC_TIMESTAMP")
                .and_then(|micros| micros.parse::<u64>().ok());
            if written.is_some_and(|written| written > after) && wanted(&entry) {
                return entry;
            }
            self.passed.push(entry);
        }
    }
}

impl Drop for HangJournal {
    /// `journalctl` ended with its login.
    fn drop(&mut self) {
        let _ = self.ssh.kill();
        let _ = self.ssh.wait();
    }
}

/// The next line of `export`, without its newline; `None` at its end.
fn exported_line(export: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let read = export.read_until(b'\n', &mut line).ok()?;
    (read > 0 && line.pop() == Some(b'\n')).then_some(line)
}

/// The value of a field that is not text, read from `export` after its
/// name's line: its size, eight bytes little-endian, its bytes and a
/// newline (systemd's journal export format); `None` where it is cut off.
fn binary_value(export: &mut impl Read) -> Option<String> {
    let mut size = [0; 8];
    export.read_exact(&mut size).ok()?;
    let size = usize::try_from(u64::from_le_bytes(size)).ok()?;
    let mut value = vec![0; size.checked_add(1)?];
    export.read_exact(&mut value).ok()?;
    (value.pop() == Some(b'\n')).then(|| String::from_utf8_lossy(&value).into_owned())
}

/// Whether `word` names a system call of the machine's table, or none --
/// a main thread computing, as one held to a hundredth of the processor
/// mostly is. What the kernel says of a thread blocked in a call, and the
/// file it names, is held to a pipe read by the kit's own tests.
fn a_system_call_or_none(word: &str) -> bool {
    word == "none"
        || (0..1024)
            .filter_map(atomos_syscall::seccomp::SystemCall::from_number)
            .any(|call| call.word() == word)
}

/// The value of `field` in `entry`, or the empty word.
fn entry_field<'a>(entry: &'a Entry, field: &atomos_journal::entry::FieldName) -> &'a str {
    entry.get(field.word()).map_or("", String::as_str)
}

/// How long `entry` says its app did not answer.
fn unanswered(entry: &Entry) -> u128 {
    entry_field(entry, &UNANSWERED_MS)
        .parse()
        .unwrap_or_default()
}

/// Whether `entry` was said as `message`.
fn said_as(entry: &Entry, message: &atomos_catalogue::Entry) -> bool {
    entry.get("MESSAGE_ID") == Some(&atomos_journal::message::id(message))
}

/// The time `entry` says its app stood still, in microseconds of the
/// machine's monotonic clock: from its writing back by how long it did not
/// answer.
fn stood(entry: &Entry) -> std::ops::RangeInclusive<u128> {
    let written = entry
        .get("__MONOTONIC_TIMESTAMP")
        .and_then(|micros| micros.parse::<u128>().ok())
        .unwrap_or_default();
    written.saturating_sub(unanswered(entry) * 1000)..=written
}

/// Whether `outside`, the compositor's [`APP_DID_NOT_ANSWER`], and
/// `inside`, the app's own [`MAIN_LOOP_DID_NOT_ANSWER`], are one hang: of
/// the same app, at times that overlap. One hang the compositor saw from
/// outside and the app from inside leaves an entry of each, and counts once.
fn one_hang(outside: &Entry, inside: &Entry) -> bool {
    let (seen, felt) = (stood(outside), stood(inside));
    said_as(outside, &APP_DID_NOT_ANSWER)
        && said_as(inside, &MAIN_LOOP_DID_NOT_ANSWER)
        && entry_field(outside, &APP_ID) == entry_field(inside, &APP_ID)
        && seen.start() <= felt.end()
        && felt.start() <= seen.end()
}

/// The hangs `entries` say, an entry of each message that are
/// [`one_hang`] counted once.
fn hangs(entries: &[Entry]) -> usize {
    let outside: Vec<&Entry> = entries
        .iter()
        .filter(|entry| said_as(entry, &APP_DID_NOT_ANSWER))
        .collect();
    let inside_alone = entries
        .iter()
        .filter(|entry| said_as(entry, &MAIN_LOOP_DID_NOT_ANSWER))
        .filter(|inside| !outside.iter().any(|seen| one_hang(seen, inside)))
        .count();
    outside.len() + inside_alone
}

/// Whether `entry` is the compositor's of the Calculator, said as its wait
/// reached the quarter second open: not answered yet, and said then, not
/// as late as a second.
fn said_open(entry: &Entry) -> bool {
    entry_field(entry, &APP_ID) == APP
        && said_as(entry, &APP_DID_NOT_ANSWER)
        && entry_field(entry, &ANSWERED) == "no"
        && (UNANSWERED.as_millis()..UNANSWERED_LONG.as_millis()).contains(&unanswered(entry))
}

/// The machine's time since its boot, in microseconds, as root reads it
/// from `/proc/uptime` (in hundredths of a second): what an entry's
/// `__MONOTONIC_TIMESTAMP` is held to. Not the real-time clock, which the
/// time service may step while the test runs; the monotonic clock and the
/// boot's clock that file reads differ only by a suspend, which this test
/// makes none of.
fn since_boot(port: u16, root: &Path) -> u64 {
    let said = as_root(port, root, "cat /proc/uptime");
    said.split_whitespace()
        .next()
        .and_then(|uptime| uptime.split_once('.'))
        .and_then(|(seconds, hundredths)| {
            Some(
                seconds.parse::<u64>().ok()? * 1_000_000 + hundredths.parse::<u64>().ok()? * 10_000,
            )
        })
        .unwrap_or_else(|| panic!("the machine's time since its boot: {said}"))
}

/// `signal` sent to every process of the app's unit by `ada`'s service
/// manager, a second from now: its timer runs on the machine, so that the
/// second is the machine's, however long SSH takes.
fn in_a_second(port: u16, key: &Path, unit: &str, signal: &str) {
    as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --quiet --collect --on-active=1 \
             --timer-property=AccuracySec=1ms \
             systemctl --user kill --signal={signal} {unit}"
        ),
        &format!("{signal} could not be planned for {unit}"),
    );
}

/// What the person gives the Calculator while it is stopped, and the word
/// the compositor's entry names it by (`ATOMOS_AWAITED`).
#[derive(Debug, Clone, Copy)]
enum Given {
    /// A key: a press.
    Key,
    /// The wheel turned one notch over its window, maximised: a frame of
    /// scrolling.
    Wheel,
    /// Super and Down, its window maximised: restored, a configure the
    /// person caused.
    Restored,
}

impl Given {
    /// The word of `ATOMOS_AWAITED` it is asked for by.
    const fn word(self) -> &'static str {
        match self {
            Self::Key => "press",
            Self::Wheel => "scroll",
            Self::Restored => "configure",
        }
    }

    /// Gives it on `machine`.
    fn give(self, machine: &Machine) {
        use atomos_testkit::screen::{Button, click};

        let given = match self {
            Self::Key => machine.press(&[KEY]),
            Self::Wheel => machine.monitor().map_err(Into::into).and_then(|mut qmp| {
                // The middle of the screen, which the maximised window covers.
                click(
                    &mut qmp,
                    (SCREEN.0 / 2, SCREEN.1 / 2),
                    SCREEN,
                    Button::WheelDown,
                    1,
                )
            }),
            Self::Restored => machine.press_together(&["meta_l", "down"]),
        };
        given.unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    }
}

/// Stops the Calculator, its unit `unit`, and gives it `given`: the
/// compositor says, as the quarter second passes, that it has not answered
/// yet, given that, a notice. When it was stopped, on the machine's
/// monotonic clock ([`since_boot`]).
fn stopped_and_given(
    machine: &Machine,
    journal: &mut HangJournal,
    (port, key, root): (u16, &Path, &Path),
    unit: &str,
    given: Given,
) -> u64 {
    let since = since_boot(port, root);
    as_ada(
        port,
        key,
        &format!("systemctl --user kill --signal=SIGSTOP {unit}"),
        "the Calculator could not be stopped",
    );
    given.give(machine);
    let open = journal.until("the Calculator's hang, said open", since, said_open);
    assert!(
        entry_field(&open, &AWAITED)
            .split(' ')
            .any(|awaited| awaited == given.word())
            && open.get("PRIORITY").map(String::as_str) == Some("5"),
        "the compositor said the Calculator's hang open otherwise, given {given:?}: {open:#?}"
    );
    since
}

/// Stops the Calculator, gives it `given` and continues it a second later:
/// the compositor says it answered late, given that, a warning.
fn stopped_given_and_continued(
    machine: &Machine,
    journal: &mut HangJournal,
    (port, key, root): (u16, &Path, &Path),
    unit: &str,
    given: Given,
) {
    let since = stopped_and_given(machine, journal, (port, key, root), unit, given);
    in_a_second(port, key, unit, "SIGCONT");
    let late = journal.until("the Calculator's late answer", since, |entry| {
        entry_field(entry, &APP_ID) == APP
            && said_as(entry, &APP_DID_NOT_ANSWER)
            && entry_field(entry, &ANSWERED) == "yes"
    });
    assert!(
        entry_field(&late, &AWAITED)
            .split(' ')
            .any(|awaited| awaited == given.word())
            && unanswered(&late) >= UNANSWERED_LONG.as_millis(),
        "the compositor said the Calculator's late answer otherwise, given {given:?}: {late:#?}"
    );
}

/// An app that hangs, recorded: the Calculator, alone in `ada`'s session,
/// is stopped and given a key -- the compositor says it has not answered
/// yet as the quarter second passes, a notice --, and continued a second
/// later -- the compositor says it answered its ping after a second or
/// more, given a press, its window shown, a warning, and nothing of ours but
/// those fields; then, held to a hundredth of the processor, maximised
/// (Super and Up) -- the app's own watchdog says its main loop held up
/// drawing the frame, naming the work and the system call its main thread
/// was in; then, stopped and scrolled, and stopped and restored (Super and
/// Down), each continued a second later -- the compositor says each open,
/// and late, given the scroll and the configure (roadmap M22.446); then,
/// stopped and given a key again -- said open again --, it is killed a
/// second later -- the compositor says it never answered.
pub(crate) fn an_app_that_hangs_is_recorded(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    use atomos_palette::BACKGROUND;

    every_app_opened(machine, port, key);
    every_app_stopped(machine, port, key);
    let unit = format!("app-{APP}.service");
    // Opened as a launcher opens it: its unit runs it as the session bus's
    // service, which shows a window for the call it was started for alone.
    opened(port, key, &[APP]);
    first_screen_that(machine, "the Calculator", |shown| {
        shown.share_of(BACKGROUND, 2) < 0.95
    });
    // Shown without the focus, as a window an app shows of its own: the
    // person's act gives it, as the key and Super's moves given it ask.
    focused_by_the_person(machine, port, key, APP);
    let mut journal = HangJournal::started(port, root);

    // Stopped, given a key, continued a second later: answered late.
    let since = stopped_and_given(machine, &mut journal, (port, key, root), &unit, Given::Key);
    in_a_second(port, key, &unit, "SIGCONT");
    let late = journal.until("the Calculator's late answer", since, |entry| {
        entry_field(entry, &APP_ID) == APP
            && said_as(entry, &APP_DID_NOT_ANSWER)
            && entry_field(entry, &ANSWERED) == "yes"
    });
    assert!(
        entry_field(&late, &ANSWERED) == "yes"
            && entry_field(&late, &AWAITED)
                .split(' ')
                .any(|given| given == "press")
            && entry_field(&late, &VISIBLE) == "yes"
            && unanswered(&late) >= UNANSWERED_LONG.as_millis()
            && late.get("PRIORITY").map(String::as_str) == Some("4"),
        "the compositor said the Calculator's hang otherwise: {late:#?}"
    );
    let ours: Vec<&str> = late
        .keys()
        .filter(|field| field.starts_with("ATOMOS_"))
        .map(String::as_str)
        .collect();
    assert_eq!(ours, THE_COMPOSITOR_S, "{late:#?}");

    // Starved of the processor and maximised, its whole window drawn anew
    // in one frame: its own main loop held up.
    let since = since_boot(port, root);
    as_ada(
        port,
        key,
        &format!("systemctl --user set-property --runtime {unit} CPUQuota={STARVED}"),
        "the Calculator could not be held to a hundredth of the processor",
    );
    machine
        .press_together(&["meta_l", "up"])
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let held = journal.until(
        "the Calculator's own word of its main loop",
        since,
        |entry| entry_field(entry, &APP_ID) == APP && said_as(entry, &MAIN_LOOP_DID_NOT_ANSWER),
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user set-property --runtime {unit} CPUQuota="),
        "the Calculator could not be given the processor again",
    );
    assert!(
        HANDLERS.contains(&entry_field(&held, &HANDLER))
            && a_system_call_or_none(entry_field(&held, &SYSTEM_CALL))
            && !entry_field(&held, &WAIT_CHANNEL).is_empty()
            && unanswered(&held) >= UNANSWERED.as_millis()
            && held.get("_SYSTEMD_USER_UNIT") == Some(&unit)
            && !held.contains_key(AWAITED.word()),
        "the Calculator said its hang otherwise: {held:#?}"
    );

    // Stopped, the wheel turned over its window, continued a second later;
    // stopped, restored by Super and Down, continued: each answered late,
    // given the scroll and the configure the person caused.
    for given in [Given::Wheel, Given::Restored] {
        stopped_given_and_continued(machine, &mut journal, (port, key, root), &unit, given);
    }

    // Stopped, given a key, killed a second later: never answered.
    let since = stopped_and_given(machine, &mut journal, (port, key, root), &unit, Given::Key);
    in_a_second(port, key, &unit, "SIGKILL");
    let never = journal.until("the Calculator's unanswered ping", since, |entry| {
        entry_field(entry, &APP_ID) == APP
            && entry_field(entry, &ANSWERED) == "no"
            && said_as(entry, &APP_DID_NOT_ANSWER)
            && unanswered(entry) >= UNANSWERED_LONG.as_millis()
    });
    assert!(
        entry_field(&never, &AWAITED)
            .split(' ')
            .any(|given| given == "press")
            && unanswered(&never) >= UNANSWERED_LONG.as_millis(),
        "the compositor said the Calculator's end otherwise: {never:#?}"
    );
}

/// Verifies: R16.4, R16.5. Technique: partition. Oracle: specification.
///
/// One hang the compositor saw and the app felt counts once: an entry of
/// each message, of the same app at overlapping times, is one hang; one of
/// another app, or at a time that does not overlap, or two of one message,
/// are two.
#[test]
fn a_hang_said_from_outside_and_inside_counts_once() {
    let entry = |message: &atomos_catalogue::Entry, app: &str, written: u64, ms: u64| {
        Entry::from([
            (
                "MESSAGE_ID".to_owned(),
                atomos_journal::message::id(message),
            ),
            (APP_ID.word().to_owned(), app.to_owned()),
            ("__MONOTONIC_TIMESTAMP".to_owned(), written.to_string()),
            (UNANSWERED_MS.word().to_owned(), ms.to_string()),
        ])
    };
    let seen = entry(&APP_DID_NOT_ANSWER, APP, 10_000_000, 1_200);
    let felt = entry(&MAIN_LOOP_DID_NOT_ANSWER, APP, 9_500_000, 300);
    assert!(one_hang(&seen, &felt));
    assert_eq!(hangs(&[seen.clone(), felt]), 1);
    let other_app = entry(
        &MAIN_LOOP_DID_NOT_ANSWER,
        "de.ts13.atomos.Clocks",
        9_500_000,
        300,
    );
    assert!(!one_hang(&seen, &other_app));
    let earlier = entry(&MAIN_LOOP_DID_NOT_ANSWER, APP, 5_000_000, 300);
    assert!(!one_hang(&seen, &earlier));
    assert_eq!(hangs(&[seen.clone(), other_app, earlier]), 3);
    assert!(!one_hang(&seen, &seen));
    assert_eq!(hangs(&[seen.clone(), seen]), 2);
}
