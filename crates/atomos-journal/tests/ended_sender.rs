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
//! (measurement 0431).
//!
//! Technique: fault injection of the race -- journald of Debian's systemd,
//! in user and mount namespaces of the test's own, where the test and its
//! senders are root as systemd is, and in the test's process
//! namespace, so that it reads the senders' `/proc`, stopped while each
//! sender says its line and ends, and let go after: what a loaded machine
//! does by chance, every time. A datagram of the living test is the
//! control: journald names its group where its sender is there to read.
//! Oracle: journald's own fields, `_SYSTEMD_CGROUP` and `_SYSTEMD_UNIT`,
//! as `journalctl -o export` gives them.

use std::io::Write as _;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, Stdio};

use atomos_journal::entry::Entry;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal as _, Priority, STREAM, System, say};
use atomos_testkit::timeout::Timeout;

/// The variable that makes this test's own run a sender that says its
/// line by journald's socket, named in it, and ends.
const BY_THE_SOCKET: &str = "ATOMOS_JOURNAL_ENDED_BY_THE_SOCKET";

/// The variable that makes this test's own run a sender that says its
/// line on the stream it was handed as its standard error, which no
/// `JOURNAL_STREAM` names to it, and ends.
const BY_THE_STREAM: &str = "ATOMOS_JOURNAL_ENDED_BY_THE_STREAM";

/// The unit the stream's header names, as systemd names the unit whose
/// standard error it opens.
const STREAM_UNIT: &str = "atomos-ended.service";

/// What every entry of the test is said by.
const IDENTIFIER: &str = "atomos-oracle";

/// Runs journald with its socket in `socket`; once `stop` is in `out`,
/// stops it and says so to the test's notification socket
/// (`STATUS=stopped`); once `sent` is, lets it go and leaves in `out` what
/// journalctl exported.
const STOPPED_BETWEEN: &str = "set -e; socket=\"$1\"; out=\"$2\"; \
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd; \
    mount -t tmpfs atomos /var/log; mount -t tmpfs atomos /var/lib/systemd; \
    mkdir -p /var/log/journal/$(cat /etc/machine-id) /etc/systemd/journald.conf.d; \
    printf '[Journal]\\nStorage=persistent\\nSeal=no\\n' > /etc/systemd/journald.conf.d/atomos.conf; \
    mkdir -p /run/systemd/journal; mount --bind \"$socket\" /run/systemd/journal; \
    : > /run/systemd/journal/flushed; \
    /usr/lib/systemd/systemd-journald & journald=$!; \
    while [ ! -e \"$out/stop\" ]; do sleep 0.1; done; \
    kill -STOP $journald; systemd-notify --no-block STATUS=stopped; \
    while [ ! -e \"$out/sent\" ]; do sleep 0.1; done; \
    kill -CONT $journald; journalctl --sync; \
    journalctl -o export SYSLOG_IDENTIFIER=atomos-oracle > \"$out/export\"; \
    kill $journald; wait $journald || true";

/// journald, started in user and mount namespaces of its own -- in the
/// test's process namespace, whose `/proc` it reads -- telling `notify`
/// once it takes entries (`sd_notify(3)`: `READY=1`).
fn stoppable_journald(socket: &Path, out: &Path, notify: &Path) -> Child {
    atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--map-root-user",
            "--mount",
            "--fork",
            "--kill-child",
            "sh",
            "-c",
            STOPPED_BETWEEN,
            "sh",
        ])
        .args([socket, out])
        .env("LANG", "C")
        .env("NOTIFY_SOCKET", notify)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("unshare runs; the mechanism stage checks that it is installed")
}

/// Waits for journald's word, `word`, on `notify`, as long as journald is
/// given to start.
fn heard(notify: &UnixDatagram, word: &[u8]) {
    let mut said = [0_u8; 4096];
    loop {
        assert!(
            atomos_testkit::peers::readable(notify, Timeout::Start),
            "{} was not said within {:?}",
            String::from_utf8_lossy(word),
            Timeout::Start.duration()
        );
        let length = notify.recv(&mut said).expect("journald's word");
        if said[..length]
            .split(|byte| *byte == b'\n')
            .any(|line| line == word)
        {
            return;
        }
    }
}

/// This test's own program, run as a sender by `variable` set to `value`,
/// its standard error `stderr`, and no `JOURNAL_STREAM`, as a unit whose
/// processes end by themselves withholds it: ended once this returns.
fn sent_by_a_short_program(variable: &str, value: &Path, stderr: Stdio) {
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's program: {}", atomos_error::said(&error)));
    let ran = atomos_testkit::run::command(program)
        .args([
            "--exact",
            "a_line_said_by_the_stream_keeps_its_unit_where_its_sender_ended_and_one_by_the_socket_does_not",
            "--ignored",
            "--nocapture",
        ])
        .env(variable, value)
        .env_remove(STREAM)
        .stdout(Stdio::null())
        .stderr(stderr)
        .status()
        .expect("the sender runs");
    assert!(ran.success(), "the sender ended {ran:?}");
}

/// Each entry of journalctl's export, its fields by name.
fn entries(export: &str) -> Vec<Vec<(String, String)>> {
    export
        .split("\n\n")
        .filter(|entry| !entry.trim().is_empty())
        .map(|entry| {
            entry
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect()
        })
        .collect()
}

#[test]
#[ignore = "an oracle: needs journalctl, systemd-journald, unshare and timeout, and the mechanism stage runs it"]
fn a_line_said_by_the_stream_keeps_its_unit_where_its_sender_ended_and_one_by_the_socket_does_not()
{
    if let Some(socket) = std::env::var_os(BY_THE_SOCKET) {
        let mut journal = System::to(Path::new(&socket), IDENTIFIER).expect("journald's socket");
        journal.record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "said by the socket, then ended",
        ));
        return;
    }
    if std::env::var_os(BY_THE_STREAM).is_some() {
        assert!(std::env::var_os(STREAM).is_none(), "the variable withheld");
        say(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "said by the stream, then ended",
        );
        return;
    }
    // Shallow, as the socket journald binds in it has a path of at most
    // 107 bytes (§5d rule 31).
    let scratch =
        atomos_testkit::shallow::directory("ended").expect("a directory of the test's own");
    let (socket, out) = (scratch.path().join("socket"), scratch.path().join("out"));
    for directory in [&socket, &out] {
        std::fs::create_dir(directory).expect("a directory");
    }
    let notified = scratch.path().join("notify");
    let notify = UnixDatagram::bind(&notified).expect("a socket for journald's word");
    let child = stoppable_journald(&socket, &out, &notified);
    heard(&notify, b"READY=1");
    // The control: said by the living test, while journald reads.
    let datagram = socket.join("socket");
    System::to(&datagram, IDENTIFIER)
        .expect("journald takes entries")
        .record(&Entry::new(
            Priority::Info,
            &ENTRIES_LEFT_OUT,
            "said by the socket, still there",
        ));
    std::fs::write(out.join("stop"), "").expect("the mark written");
    heard(&notify, b"STATUS=stopped");
    sent_by_a_short_program(BY_THE_SOCKET, &datagram, Stdio::null());
    // The stream as systemd opens it for a unit's standard error: its
    // header -- the identifier, the unit, the priority, a level prefix
    // read, and nothing forwarded (journald's stdout-stream protocol).
    let mut stream = UnixStream::connect(socket.join("stdout")).expect("journald's stream");
    stream
        .write_all(format!("{IDENTIFIER}\n{STREAM_UNIT}\n6\n1\n0\n0\n0\n").as_bytes())
        .expect("the stream's header");
    sent_by_a_short_program(
        BY_THE_STREAM,
        Path::new("1"),
        Stdio::from(std::os::fd::OwnedFd::from(stream)),
    );
    std::fs::write(out.join("sent"), "").expect("the mark written");
    let ended = child.wait_with_output().expect("journald ended");
    assert!(
        ended.status.success(),
        "journald did not run:\n{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    let export = std::fs::read_to_string(out.join("export")).expect("the export");
    let entries = entries(&export);
    let said = |message: &str, field: &str| -> Option<String> {
        let entry = entries
            .iter()
            .find(|entry| {
                entry
                    .iter()
                    .any(|(name, value)| name == "MESSAGE" && value == message)
            })
            .unwrap_or_else(|| panic!("{message:?} is in the journal:\n{export}"));
        entry
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value.clone())
    };
    assert!(
        said("said by the socket, still there", "_SYSTEMD_CGROUP").is_some(),
        "a living sender's group is named:\n{export}"
    );
    assert_eq!(
        (
            said("said by the socket, then ended", "_SYSTEMD_CGROUP"),
            said("said by the socket, then ended", "_SYSTEMD_UNIT")
        ),
        (None, None),
        "an ended sender's datagram has nobody's unit:\n{export}"
    );
    // A stream carries the message by its name before the text
    // (decision 0256 as amended 2026-12-25).
    let streamed = format!("[{}] said by the stream, then ended", ENTRIES_LEFT_OUT.name);
    assert_eq!(
        said(&streamed, "_SYSTEMD_UNIT").as_deref(),
        Some(STREAM_UNIT),
        "an ended sender's stream keeps the unit its header named:\n{export}"
    );
}
