// SPDX-License-Identifier: Apache-2.0

//! journald held: Debian's `systemd-journald` in user and mount
//! namespaces of a test's own -- in the test's process namespace, so that
//! it reads the senders' `/proc` as the machine's journald does -- stopped
//! while a sender says its lines and ends, and let go after.
//!
//! journald learns a datagram's unit from its sender's `/proc` when it
//! reads the datagram, not when it is sent (decision 0256 §1, "Stated
//! openly"): a sender that ended before then leaves the line under no
//! unit. A loaded machine makes journald late by chance; a held journald
//! makes it late every time, which is fault injection of that race. What
//! journald then wrote is read in its namespace -- its `/run`, its
//! `/var/log` -- by the reader the test names ([`Held::started`]), after
//! `journalctl --sync`, whose return says every entry sent before it is
//! written.
//!
//! The steps are events, never a look at the clock: journald says it takes
//! entries (`sd_notify(3)`, `READY=1`), the test writes a line to the
//! script's standard input to stop journald and another to let it go, and
//! the script says it stopped it (`STATUS=stopped`). What `kill -STOP`
//! leaves open, said: the signal is delivered before journald next returns
//! to user space, so a datagram a sender sends after the word is read only
//! after journald is let go.
//!
//! A test asks programs here (`unshare`, `systemd-journald`, `journalctl`,
//! `systemd-notify`, `timeout`): it is an oracle, ignored, and the
//! mechanism stage runs its group (`ci/oracles.tsv`). This code is reached
//! by those oracles alone, as the TPM crates' by theirs: the coverage stage
//! runs atomos-journal's group in its measurement (`COVERAGE_ORACLES` of
//! `ci/legacy.sh`, the coordinator's ruling of 2026-12-26), so that its
//! lines are measured under the oracles' assertions, not excused as a gap.

use std::ffi::OsStr;
use std::io::Write as _;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Stdio};

use atomos_journal_export::Exported;
use atomos_testkit::timeout::Timeout;

/// Runs journald with its sockets bound at `$1`; stops it at the first line
/// of the standard input and says so to the notification socket
/// (`STATUS=stopped`); lets it go at the second, waits for it to write
/// what it read, and runs the reader, the words after `$1`, in its
/// namespace -- its standard output the script's, and its exit status.
/// However the script ends -- a test that panicked closes its standard
/// input, and `read` ends it --, journald is killed, stopped or not, so
/// that none outlives its test.
///
/// The notification socket is journald's and the script's word alone,
/// taken out of what every other program inherits: systemd 257's tools
/// say their exit to `NOTIFY_SOCKET` as they end (`EXIT_STATUS=0`), which
/// the test reads only while it waits for a word. A datagram socket's
/// queue holds `net.unix.max_dgram_qlen` of them -- 512 on the machine,
/// as systemd raises it at boot (`bump_unix_max_dgram_qlen`, systemd
/// 257's `src/core/main.c`), the kernel's 10 in a network namespace of its own,
/// such as the mechanism stage runs every test program in -- and the
/// eleventh `journalctl` waited, unended, in its `sendmsg` (strace on a
/// build VM, journalreaders' first fix round, 2026-12-26), until the
/// script's timeout ended it.
const HELD: &str = "set -e; socket=\"$1\"; shift; \
    notify=\"$NOTIFY_SOCKET\"; unset NOTIFY_SOCKET; \
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd; \
    mount -t tmpfs atomos /var/log; mount -t tmpfs atomos /var/lib/systemd; \
    machine=$(cat /etc/machine-id); \
    mkdir -p /var/log/journal/$machine /etc/systemd/journald.conf.d; \
    printf '[Journal]\\nStorage=persistent\\nSeal=no\\n' > /etc/systemd/journald.conf.d/atomos.conf; \
    mkdir -p /run/systemd/journal; mount --bind \"$socket\" /run/systemd/journal; \
    : > /run/systemd/journal/flushed; \
    NOTIFY_SOCKET=\"$notify\" /usr/lib/systemd/systemd-journald < /dev/null > /dev/null & journald=$!; \
    trap 'kill -KILL $journald 2> /dev/null || true' EXIT; \
    read -r _; kill -STOP $journald; NOTIFY_SOCKET=\"$notify\" systemd-notify --no-block STATUS=stopped; \
    read -r _; kill -CONT $journald; journalctl --sync; \
    status=0; \"$@\" < /dev/null || status=$?; \
    kill $journald 2> /dev/null || true; wait $journald || true; trap - EXIT; exit $status";

/// The file of the script's standard output, the reader's, in the
/// directory of its sockets.
const SAID: &str = "said";

/// The file of the script's standard error, journald's and the reader's.
const ERRORS: &str = "errors";

/// A journald of the test's own, its sockets in a directory of the test's.
#[derive(Debug)]
pub struct Held {
    /// The script that runs it.
    child: Child,
    /// Its standard input, a line of which is each step.
    steps: ChildStdin,
    /// Where journald and the script say what they did.
    notify: UnixDatagram,
    /// The directory of its sockets and of the notification socket, there
    /// until the test ends: shallow, as a socket's path is 107 bytes at most.
    scratch: tempfile::TempDir,
}

impl Held {
    /// journald started, taking entries once this returns; `reader` the
    /// command, a program and its words, that reads what it wrote, in its
    /// namespace, once it is let go ([`Self::released`]).
    ///
    /// # Panics
    ///
    /// Where a directory, a socket or the script cannot be had, or journald
    /// does not say it takes entries within [`Timeout::Start`]: a test's
    /// failure.
    #[must_use]
    pub fn started<S: AsRef<OsStr>>(reader: &[S]) -> Self {
        let scratch = atomos_testkit::shallow::directory("held")
            .expect("a directory of the test's own for journald");
        let socket = scratch.path().join("socket");
        std::fs::create_dir(&socket).expect("the sockets' directory");
        let notified = scratch.path().join("notify");
        let notify = UnixDatagram::bind(&notified).expect("a socket for journald's word");
        // Files, not pipes: a process the script left behind -- one its
        // timeout's signal did not end -- holds no pipe open, so that
        // [`Self::released`] waits for the script alone, as long as its
        // timeout lets it run.
        let said = std::fs::File::create(scratch.path().join(SAID)).expect("the script's file");
        let errors = std::fs::File::create(scratch.path().join(ERRORS)).expect("the script's file");
        let mut child = atomos_testkit::run::command("timeout")
            .arg(format!(
                "--kill-after={}",
                Timeout::Answer.duration().as_secs()
            ))
            .arg(Timeout::Start.duration().as_secs().to_string())
            .args([
                "unshare",
                "--map-root-user",
                "--mount",
                "--fork",
                "--kill-child",
                "sh",
                "-c",
                HELD,
                "sh",
            ])
            .arg(&socket)
            .args(reader)
            .env("LANG", "C")
            .env("NOTIFY_SOCKET", &notified)
            .stdin(Stdio::piped())
            .stdout(said)
            .stderr(errors)
            .spawn()
            .expect("unshare runs; the mechanism stage checks that it is installed");
        let steps = child.stdin.take().expect("the script's standard input");
        let held = Self {
            child,
            steps,
            notify,
            scratch,
        };
        held.heard(b"READY=1");
        held
    }

    /// journald's socket for datagrams, the native protocol's and
    /// syslog's: `/run/systemd/journal/socket` in its namespace.
    #[must_use]
    pub fn datagrams(&self) -> PathBuf {
        self.scratch.path().join("socket").join("socket")
    }

    /// journald's socket for streams, a unit's standard output's:
    /// `/run/systemd/journal/stdout` in its namespace.
    #[must_use]
    pub fn streams(&self) -> PathBuf {
        self.scratch.path().join("socket").join("stdout")
    }

    /// journald stopped: what is sent from now on is read once it is let go.
    ///
    /// A stream is connected after this, never before: journald sets
    /// `SO_PASSCRED` on a stream only once it has accepted it, and the
    /// kernel gives a write its writer's credentials only where the
    /// receiving socket asks for them or is not yet accepted (Linux 6.12,
    /// `unix_passcred_enabled`). journald stopped between its `accept` and
    /// that option takes what is then written with no writer at all -- no
    /// `_PID`, no `_UID`, no unit --, which the time oracle met, 5 runs of
    /// 30 under load (journalreaders' first fix round, 2026-12-26). A
    /// stream connected while journald is stopped is accepted after, every
    /// write on it carrying its writer's credentials.
    ///
    /// # Panics
    ///
    /// Where the script cannot be told, or does not say it stopped journald
    /// within [`Timeout::Start`].
    pub fn stop(&mut self) {
        self.steps.write_all(b"stop\n").expect("the script told");
        self.heard(b"STATUS=stopped");
    }

    /// journald let go, what it read written, and the reader run: what it
    /// printed, byte for byte -- an export's binary field holds its length
    /// in eight bytes, any of which may be no text, so that what a reader
    /// printed is read as the bytes it is, never as text first.
    ///
    /// # Panics
    ///
    /// Where journald or the reader did not run, or the reader ended with
    /// other than 0: what they said is the panic's.
    #[must_use]
    pub fn released(mut self) -> Vec<u8> {
        self.steps.write_all(b"go\n").expect("the script told");
        drop(self.steps);
        let ended = self
            .child
            .wait()
            .expect("the script ended, within its timeout");
        let read =
            |name: &str| std::fs::read(self.scratch.path().join(name)).expect("the script's file");
        let said = read(SAID);
        assert!(
            ended.success(),
            "journald or its reader did not run ({ended}):\n{}{}",
            String::from_utf8_lossy(&said),
            String::from_utf8_lossy(&read(ERRORS))
        );
        said
    }

    /// Waits for `word` on the notification socket, as long as journald is
    /// given to start.
    fn heard(&self, word: &[u8]) {
        let mut said = [0_u8; 4096];
        loop {
            assert!(
                atomos_testkit_bus::peers::readable(&self.notify, Timeout::Start),
                "{} was not said within {:?}",
                String::from_utf8_lossy(word),
                Timeout::Start.duration()
            );
            let length = self.notify.recv(&mut said).expect("journald's word");
            if said[..length]
                .split(|byte| *byte == b'\n')
                .any(|line| line == word)
            {
                return;
            }
        }
    }
}

/// The value, as text, of `field` in the entry of `entries` -- what the
/// journal's reader of the export format read of journalctl's
/// ([`atomos_journal_export::entries`]) -- whose `MESSAGE` is `message`:
/// none where it has no such field.
///
/// # Panics
///
/// Where no entry says `message`.
#[must_use]
pub fn field_of(entries: &[Exported], message: &str, field: &str) -> Option<String> {
    entries
        .iter()
        .find(|entry| entry.text("MESSAGE") == Some(message))
        .unwrap_or_else(|| panic!("{message:?} is in the journal: {entries:?}"))
        .text(field)
        .map(str::to_owned)
}

/// The first value of the field `name` of `entry`, one entry of
/// [`atomos_testkit_machines::evidence::journal_entries`]'s: none where it has no such field.
#[must_use]
pub fn field<'a>(entry: &'a [(String, String)], name: &str) -> Option<&'a str> {
    entry
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::process::Stdio;

    use atomos_journal_export::entries;

    use super::{Held, field_of};

    /// Equivalence partition of what comes on the notification socket
    /// before the word waited for: another word, or several in one
    /// datagram, is passed; the word, alone or among others, ends the wait.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the held journald's test says READY=1 as a service does, to the notify socket the stand-in watches (ci/datagram-senders.tsv)"
    )]
    fn a_word_other_than_the_one_waited_for_is_passed() {
        let scratch =
            atomos_testkit::shallow::directory("heard").expect("a directory of the test's own");
        let notified = scratch.path().join("notify");
        let notify = UnixDatagram::bind(&notified).expect("a socket for the word");
        let mut child = atomos_testkit::run::command("true")
            .stdin(Stdio::piped())
            .spawn()
            .expect("true runs");
        let steps = child.stdin.take().expect("its standard input");
        let held = Held {
            child,
            steps,
            notify,
            scratch,
        };
        let sender = UnixDatagram::unbound().expect("a socket to say words by");
        for said in [&b"STATUS=Processing requests..."[..], b"MAINPID=7\nREADY=1"] {
            sender.send_to(said, &notified).expect("said");
        }
        held.heard(b"READY=1");
        let ended = held.child.wait_with_output().expect("true ended");
        assert!(ended.status.success(), "{ended:?}");
    }

    /// What the reader printed is handed back byte for byte: an export
    /// whose binary field's length holds a byte of 0x80 or more, no UTF-8
    /// alone, is read whole, the entry after it too (the review of
    /// journalexportread, finding 4: read as text first, the byte became
    /// three, the length was wrong and the entries after it lost).
    /// Technique: boundary value of a length's byte (0xc8, a message of
    /// 200 bytes). Oracle: the export format's framing.
    #[test]
    fn what_the_reader_printed_is_handed_back_as_its_bytes() {
        let scratch =
            atomos_testkit::shallow::directory("released").expect("a directory of the test's own");
        let message = format!("{}\n{}", "a".repeat(100), "b".repeat(99));
        let mut printed = b"MESSAGE\n".to_vec();
        printed.extend_from_slice(&u64::try_from(message.len()).expect("short").to_le_bytes());
        printed.extend_from_slice(message.as_bytes());
        printed.extend_from_slice(b"\n\nMESSAGE=after it\n_UID=0\n\n");
        std::fs::write(scratch.path().join(super::SAID), &printed).expect("printed");
        std::fs::write(scratch.path().join(super::ERRORS), "").expect("said nothing");
        let notify = UnixDatagram::bind(scratch.path().join("notify")).expect("a socket");
        // The script, past its steps: it reads them to their end, and ends.
        let mut child = atomos_testkit::run::command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("cat runs");
        let steps = child.stdin.take().expect("its standard input");
        let held = Held {
            child,
            steps,
            notify,
            scratch,
        };
        let released = held.released();
        assert_eq!(released, printed);
        let read = entries(&released);
        assert_eq!(field_of(&read, &message, "MESSAGE"), Some(message.clone()));
        assert_eq!(field_of(&read, "after it", "_UID").as_deref(), Some("0"));
    }

    /// The export format's oracle, journalctl(1)'s "export": an entry's
    /// fields a line each, entries parted by an empty line; a field asked
    /// of the entry that says the message, none where it has no such field.
    #[test]
    fn a_field_is_asked_of_the_entry_that_says_the_message() {
        let read = entries(b"MESSAGE=one\n_UID=0\n\nMESSAGE=two\n_TRANSPORT=stdout\n_UID=469\n\n");
        assert_eq!(field_of(&read, "two", "_UID").as_deref(), Some("469"));
        assert_eq!(field_of(&read, "one", "_TRANSPORT"), None);
    }

    /// A message no entry says is the test's failure, said with what the
    /// journal held.
    #[test]
    #[should_panic(expected = "\"three\" is in the journal")]
    fn a_message_no_entry_says_fails_the_test() {
        let _ = field_of(&entries(b"MESSAGE=one\n"), "three", "_UID");
    }
}
