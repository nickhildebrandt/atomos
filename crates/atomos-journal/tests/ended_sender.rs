// SPDX-License-Identifier: Apache-2.0

//! Whose an entry is, where its sender ended before journald read it:
//! journald learns a datagram's unit from its sender's `/proc`, which a
//! process that has ended no longer has, and a stream's as the stream says
//! it -- the unit systemd names in the stream's header as it opens it, for
//! the program's standard error, which a program says its entries on where
//! its unit withholds `JOURNAL_STREAM` ([`atomos_journal::STREAM`]), as
//! every unit whose processes end by themselves does. A short program that
//! says its line by the socket and ends at once loses its unit by chance,
//! and `journalctl -u` does not find the line (the cluster's QEMU run of
//! 2026-12-25: node2's `atomos-node: k3s starts:` was said at boot and not
//! found under `k3s.service`); said by the stream of a root unit, it never
//! does. journald takes the header's unit from a peer that is root alone
//! (`journald-stream.c`): a unit of another user's stream is attributed by
//! its `/proc` as well, and loses its unit rarely rather than never
//! (measurement 0431). A program whose unit names it the stream says its
//! entries by the socket while it serves, and by the stream once it told
//! systemd it stops, as its last words do (`notify::last_words`, decision
//! 0256 §1) -- each such sender here a process of that journal, its
//! standard error the stream its `JOURNAL_STREAM` names.
//!
//! Technique: fault injection of the race -- journald of Debian's systemd,
//! held by the test kit's [`atomos_testkit_oracles::held_journald`], where the test
//! and its senders are root as systemd is, while each
//! sender says its line and ends, and let go after: what a loaded machine
//! does by chance, every time. A datagram of the living test is the
//! control: journald names its group where its sender is there to read.
//! Oracle: journald's own fields, `_SYSTEMD_CGROUP` and `_SYSTEMD_UNIT`,
//! as `journalctl -o export` gives them, read by the one reader of the
//! export format ([`atomos_journal_export`]).

use std::io::Write as _;
use std::os::linux::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use atomos_journal::entry::Entry;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal as _, Priority, SOCKET, STREAM, System, notify, say};
use atomos_testkit::processes::Followed;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::held_journald::{Held, field_of};

/// The variable that makes this test's own run a sender that says its
/// line by journald's socket, named in it, and ends.
const BY_THE_SOCKET: &str = "ATOMOS_JOURNAL_ENDED_BY_THE_SOCKET";

/// The variable that makes this test's own run a sender that says its
/// line by the process's journal and ends: `withheld`, one on the stream
/// it was handed as its standard error, which no `JOURNAL_STREAM` names to
/// it; `serving`, one the stream is named to that told systemd no stop; or
/// `stopping`, one the stream is named to whose line is its last words.
const BY_THE_STREAM: &str = "ATOMOS_JOURNAL_ENDED_BY_THE_STREAM";

/// The unit the stream's header names, as systemd names the unit whose
/// standard error it opens.
const STREAM_UNIT: &str = "atomos-ended.service";

/// What every entry of the test is said by.
const IDENTIFIER: &str = "atomos-oracle";

/// This test's own program, run as a sender by `variable` set to `value`,
/// its standard error `stderr`, and no `JOURNAL_STREAM`, as a unit whose
/// processes end by themselves withholds it: ended once this returns.
fn sent_by_a_short_program(variable: &str, value: &Path, stderr: Stdio) {
    sent_by_a_short_program_on(variable, value, stderr, None);
}

/// [`sent_by_a_short_program`], the sender told by `JOURNAL_STREAM` that
/// its standard error is journald's stream `named`, as systemd tells a
/// unit's program, where `named` is given.
fn sent_by_a_short_program_on(variable: &str, value: &Path, stderr: Stdio, named: Option<&str>) {
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's program: {}", atomos_error::said(&error)));
    let mut command = atomos_testkit::run::command(program);
    match named {
        Some(named) => command.env(STREAM, named),
        None => command.env_remove(STREAM),
    };
    let ran = command
        .args([
            "--exact",
            "a_line_said_by_the_stream_keeps_its_unit_where_its_sender_ended_and_one_by_the_socket_does_not",
            "--ignored",
            "--nocapture",
        ])
        .env(variable, value)
        .stdout(Stdio::null())
        .stderr(stderr)
        .status()
        .expect("the sender runs");
    assert!(ran.success(), "the sender ended {ran:?}");
}

/// A stream to journald at `streams` as systemd opens one for a unit's
/// standard error: its header -- the identifier, the unit, the priority, a
/// level prefix read, and nothing forwarded (journald's stdout-stream
/// protocol).
fn a_unit_s_stream(streams: &Path) -> UnixStream {
    let mut stream = UnixStream::connect(streams).expect("journald's stream");
    stream
        .write_all(format!("{IDENTIFIER}\n{STREAM_UNIT}\n6\n1\n0\n0\n0\n").as_bytes())
        .expect("the stream's header");
    stream
}

/// The test's binary started again as one of its senders, by
/// [`BY_THE_SOCKET`] or [`BY_THE_STREAM`]: it says its line and is done.
/// False where it runs as the test itself.
fn said_as_a_sender() -> bool {
    if let Some(socket) = std::env::var_os(BY_THE_SOCKET) {
        let mut journal = System::to(Path::new(&socket), IDENTIFIER).expect("journald's socket");
        journal.record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "said by the socket, then ended",
        ));
        return true;
    }
    if let Some(life) = std::env::var_os(BY_THE_STREAM) {
        if life == "stopping" {
            notify::last_words(&mut notify::Systemd::default(), || {
                say(
                    Priority::Info,
                    &ENTRIES_LEFT_OUT,
                    "said by the stream as it stops, then ended",
                );
            });
        } else if life == "serving" {
            say(
                Priority::Info,
                &ENTRIES_LEFT_OUT,
                "said natively while it serves, then ended",
            );
        } else {
            assert!(std::env::var_os(STREAM).is_none(), "the variable withheld");
            say(
                Priority::Info,
                &ENTRIES_LEFT_OUT,
                "said by the stream, then ended",
            );
        }
        return true;
    }
    false
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald, systemd-notify, unshare and timeout, and the mechanism stage runs it"]
fn a_line_said_by_the_stream_keeps_its_unit_where_its_sender_ended_and_one_by_the_socket_does_not()
{
    if said_as_a_sender() {
        return;
    }
    // Without journald's own socket the process's journal writes every
    // line to its stream, and the senders' two ways could not be told
    // apart: the oracle needs the machine's journald, as the mechanism
    // stage's machines have it.
    assert!(
        Path::new(SOCKET).exists(),
        "{SOCKET} is not there: a sender's journal would say its serving line by the stream too"
    );
    let mut journald = Held::started(&[
        "journalctl",
        "--output=export",
        &format!("SYSLOG_IDENTIFIER={IDENTIFIER}"),
    ]);
    // The control: said by the living test, while journald reads.
    let datagram = journald.datagrams();
    System::to(&datagram, IDENTIFIER)
        .expect("journald takes entries")
        .record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "said by the socket, still there",
        ));
    journald.stop();
    sent_by_a_short_program(BY_THE_SOCKET, &datagram, Stdio::null());
    // The stream as systemd opens it for a unit's standard error.
    let stream = a_unit_s_stream(&journald.streams());
    sent_by_a_short_program(
        BY_THE_STREAM,
        Path::new("withheld"),
        Stdio::from(std::os::fd::OwnedFd::from(stream)),
    );
    // The same stream named to the sender by its device and inode, as
    // `JOURNAL_STREAM` names it. Its journal sends its line to journald's
    // own socket, not the held one, where it does not take the stream:
    // before its process stops.
    for life in ["serving", "stopping"] {
        let stream = a_unit_s_stream(&journald.streams());
        let metadata = std::fs::File::from(std::os::fd::OwnedFd::from(
            stream.try_clone().expect("the stream, twice"),
        ))
        .metadata()
        .expect("the stream's device and inode");
        let named = format!("{}:{}", metadata.st_dev(), metadata.st_ino());
        sent_by_a_short_program_on(
            BY_THE_STREAM,
            Path::new(life),
            Stdio::from(std::os::fd::OwnedFd::from(stream)),
            Some(&named),
        );
    }
    let export = journald.released();
    let entries = atomos_journal_export::entries(&export);
    let shown = String::from_utf8_lossy(&export);
    let said = |message: &str, field: &str| field_of(&entries, message, field);
    assert!(
        said("said by the socket, still there", "_SYSTEMD_CGROUP").is_some(),
        "a living sender's group is named:\n{shown}"
    );
    assert_eq!(
        (
            said("said by the socket, then ended", "_SYSTEMD_CGROUP"),
            said("said by the socket, then ended", "_SYSTEMD_UNIT")
        ),
        (None, None),
        "an ended sender's datagram has nobody's unit:\n{shown}"
    );
    // A stream carries the message by its name before the text
    // (decision 0256 as amended 2026-12-25).
    let streamed = format!("[{}] said by the stream, then ended", ENTRIES_LEFT_OUT.name);
    assert_eq!(
        said(&streamed, "_SYSTEMD_UNIT").as_deref(),
        Some(STREAM_UNIT),
        "an ended sender's stream keeps the unit its header named:\n{shown}"
    );
    let last = format!(
        "[{}] said by the stream as it stops, then ended",
        ENTRIES_LEFT_OUT.name
    );
    assert_eq!(
        said(&last, "_SYSTEMD_UNIT").as_deref(),
        Some(STREAM_UNIT),
        "an ended sender's last words keep the unit their stream's header named:\n{shown}"
    );
    // The breaker: the serving sender's line went to the machine's
    // journald by the socket, and never reached the held one's stream.
    assert!(
        !entries.iter().any(|entry| {
            entry
                .text("MESSAGE")
                .is_some_and(|value| value.ends_with("said natively while it serves, then ended"))
        }),
        "a serving process says its line by the socket:\n{shown}"
    );
    // Whose a line is, where its sender is gone and no `/proc` says it:
    // the user the socket's own credentials gave journald -- here the
    // test's, root in journald's namespace -- by either way, and a stream's
    // line said by its stream. A header names any unit, one no machine
    // has among them; the user it cannot name (journald-stream.c of
    // systemd 257.13, lines 391-394 and 618-635).
    for message in [
        "said by the socket, then ended",
        streamed.as_str(),
        last.as_str(),
    ] {
        assert_eq!(
            said(message, "_UID").as_deref(),
            Some("0"),
            "{message}: the sender's user, from the socket:\n{shown}"
        );
    }
    assert_eq!(
        said(&streamed, "_TRANSPORT").as_deref(),
        Some("stdout"),
        "{shown}"
    );
}

/// What the held journald's reader leaves behind holds the test no longer
/// than the script: [`Held::released`] waits for the script alone, so that
/// a process its timeout's signal did not end -- one holding the script's
/// output, as a pipe's writer would -- cannot keep the test past it (the
/// mechanism stage of 2026-12-26, journalreaders' first fix round: the
/// testd oracle's reader had said its answers, and the test ran on to its
/// deadline of 1800 s). Technique: a reader that leaves a process behind,
/// its standard output the script's, until the test lets it go. Oracle:
/// the process left behind still running when `released` has returned --
/// waiting for every holder of the output, it never would. The test then
/// lets it go and waits for its end by the process itself, so that it
/// leaves nothing running: an orphan, it is the reaper's, not the
/// test's, and ending a moment after the test's program it was named as
/// left running (train Y's coverage stage, 2026-12-27: "the program left
/// a process running as it ended, ended now: cat (... cat
/// /tmp/.tmpR7ndcO/left)").
#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald, systemd-notify, unshare, timeout, mkfifo and cat, and the mechanism stage runs it"]
fn a_process_the_reader_leaves_behind_does_not_hold_the_test() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let fifo = scratch.path().join("left");
    let made = atomos_testkit::run::Run::new("mkfifo")
        .args([&fifo])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("asked");
    assert!(made.status.success(), "mkfifo: {made:?}");
    // The process left behind: `cat`, its standard output the script's,
    // reading the FIFO until its writer closes it; its ID the reader's
    // one word.
    let mut journald = Held::started(&[
        "sh".as_ref(),
        "-c".as_ref(),
        "cat \"$0\" & echo $!".as_ref(),
        fifo.as_os_str(),
    ]);
    journald.stop();
    let said = String::from_utf8_lossy(&journald.released()).into_owned();
    let left: u32 = said
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the reader said the process it left: {said:?}"));
    // Taken while it waits for its writer: still running as `released`
    // has returned.
    let followed = Followed::of(left).expect("the process left behind, taken");
    assert_eq!(
        followed.ended_within(Duration::ZERO),
        Ok(false),
        "released waited for the process it left"
    );
    // Let go: the FIFO's writer opened and closed, `cat` reads it to its end.
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&fifo)
            .expect("the FIFO the process left behind reads"),
    );
    assert_eq!(
        followed.ended_within(Timeout::Answer.duration()),
        Ok(true),
        "the process left behind ended once let go"
    );
}

/// The reader is not given the test's notification socket: systemd 257's
/// tools say their exit there as they end (`EXIT_STATUS=0`), the test reads
/// it only while it waits for a word, and in a network namespace of the
/// test program's own -- where the mechanism stage runs it -- the socket's
/// queue holds 10, so that the eleventh `journalctl` a reader ran waited
/// unended until the script's timeout (journalreaders' first fix round,
/// 2026-12-26). Technique: the reader `env`, printing what it was given.
/// Oracle: no `NOTIFY_SOCKET` among it.
#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald, systemd-notify, unshare, timeout and env, and the mechanism stage runs it"]
fn the_reader_is_not_given_the_test_s_notification_socket() {
    let mut journald = Held::started(&["env"]);
    journald.stop();
    let given = String::from_utf8_lossy(&journald.released()).into_owned();
    assert!(
        !given.lines().any(|line| line.starts_with("NOTIFY_SOCKET=")),
        "the reader was given the notification socket:\n{given}"
    );
}
