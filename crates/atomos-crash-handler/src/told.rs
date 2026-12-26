// SPDX-License-Identifier: Apache-2.0

//! Where the handler says the crash: journald's socket, by its native
//! protocol, without waiting; and where journald does not take it at once
//! -- stopped, its queue full, its socket gone -- the kernel's log,
//! `/dev/kmsg`, as one line, which journald reads into the journal once it
//! runs again (`systemd-journald.service(8)`, "kernel log messages").
//!
//! The handler waits on nothing because the crashed process waits on it:
//! the kernel holds the process, and one of the `kernel.core_pipe_limit`
//! handlers that may run at once, until the handler ends, so a handler
//! that waited on journald for ever would hold both. The send is made
//! without blocking rather than with a timeout of the socket's own, which
//! a stop and a continue would interrupt (CONTRIBUTING.md §5d rule 38): a
//! queue of journald's that is full now goes to the kernel's log now. The
//! library's journal ([`atomos_journal::System`]) falls back to standard
//! error, which a handler the kernel starts does not have open: the
//! kernel's log is the one place left that the journal reads.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use atomos_journal::Journal;
use atomos_journal::entry::Entry;

/// The kernel's log, which takes a line from a process that writes it.
pub const KERNEL_LOG: &str = "/dev/kmsg";

/// The longest line the kernel's log takes, in bytes: a write longer than
/// its record's limit (1024 bytes, `kernel/printk`, `devkmsg_write`) is
/// refused whole, so a line is cut to fit with room to spare.
const LONGEST_LINE: usize = 1000;

/// journald, and the kernel's log behind it.
#[derive(Debug)]
pub struct Told {
    /// journald's socket, connected, its sends never waiting; none where
    /// it could not be reached.
    socket: Option<UnixDatagram>,
    /// The kernel's log, opened to be written while the handler is root:
    /// `/dev/kmsg` is root's alone, and the handler is its own account's
    /// by the time it says the crash. None where it could not be opened.
    kernel_log: Option<File>,
    /// `SYSLOG_IDENTIFIER`, and the name before the kernel log's line.
    identifier: &'static str,
    /// Whether an entry went to neither.
    lost: bool,
}

impl Told {
    /// journald at `socket`, the kernel's log at `kernel_log`, both opened
    /// now, the entries said as `identifier`'s.
    #[must_use]
    pub fn to(socket: &Path, kernel_log: &Path, identifier: &'static str) -> Self {
        let socket = UnixDatagram::unbound()
            .and_then(|datagram| {
                datagram.connect(socket)?;
                datagram.set_nonblocking(true)?;
                Ok(datagram)
            })
            .ok();
        Self {
            socket,
            kernel_log: std::fs::OpenOptions::new()
                .append(true)
                .open(kernel_log)
                .ok(),
            identifier,
            lost: false,
        }
    }

    /// Whether an entry went neither to journald nor to the kernel's log.
    #[must_use]
    pub fn lost(&self) -> bool {
        self.lost
    }

    /// `entry` as the kernel's log takes it: its priority, the identifier,
    /// and its text, cut to [`LONGEST_LINE`] on a character's boundary.
    fn line(&self, entry: &Entry<'_>) -> String {
        let text = entry.text();
        let (priority, rest) = text.split_once('>').unwrap_or(("", &text));
        let mut line = format!("{priority}>{}: {rest}", self.identifier);
        if line.len() > LONGEST_LINE {
            let mut end = LONGEST_LINE - 1;
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
            line.push('\n');
        }
        line
    }
}

impl Journal for Told {
    fn record(&mut self, entry: &Entry<'_>) {
        if let Some(socket) = &self.socket
            && socket.send(&entry.native(self.identifier)).is_ok()
        {
            return;
        }
        let line = self.line(entry);
        let written = self
            .kernel_log
            .as_ref()
            .is_some_and(|mut log| log.write_all(line.as_bytes()).is_ok());
        self.lost |= !written;
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::entry::Entry;
    use atomos_journal::{Journal as _, Priority};

    use super::{LONGEST_LINE, Told};

    #[test]
    fn an_entry_journald_takes_goes_to_it_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let journal = UnixDatagram::bind(directory.path().join("journal")).expect("bound");
        let log = directory.path().join("kmsg");
        std::fs::write(&log, "").expect("the log");
        let mut told = Told::to(&directory.path().join("journal"), &log, "handler");
        told.record(&Entry::new(Priority::Critical, "said"));
        let mut datagram = [0_u8; 512];
        let length = journal.recv(&mut datagram).expect("sent");
        assert!(
            String::from_utf8_lossy(&datagram[..length]).contains("MESSAGE=said\n"),
            "{:?}",
            &datagram[..length]
        );
        assert_eq!(std::fs::read_to_string(&log).expect("read"), "");
        assert!(!told.lost());
    }

    #[test]
    fn an_entry_journald_does_not_take_goes_to_the_kernel_s_log_cut_to_its_line() {
        let directory = tempfile::tempdir().expect("a directory");
        let gone = UnixDatagram::bind(directory.path().join("journal")).expect("bound");
        let log = directory.path().join("kmsg");
        std::fs::write(&log, "").expect("the log");
        let mut told = Told::to(&directory.path().join("journal"), &log, "handler");
        drop(gone);
        told.record(&Entry::new(Priority::Critical, "said"));
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "<2>handler: said\n"
        );
        let lengthy = format!("{}\u{e9}", "a".repeat(LONGEST_LINE - 14));
        told.record(&Entry::new(Priority::Critical, &lengthy));
        let lines = std::fs::read_to_string(&log).expect("read");
        let last = lines.lines().last().expect("a line");
        assert_eq!(last.len(), LONGEST_LINE - 2, "{last}");
        assert!(last.ends_with('a'), "{last}");
        assert!(!told.lost());
    }

    #[test]
    fn an_entry_journald_s_full_queue_does_not_take_goes_to_the_kernel_s_log_at_once() {
        // journald stalled: its socket bound and never read, so its queue
        // fills (`net.unix.max_dgram_qlen`, 512 by default) and a send
        // that waited would wait for ever.
        let directory = tempfile::tempdir().expect("a directory");
        let _stalled = UnixDatagram::bind(directory.path().join("journal")).expect("bound");
        let log = directory.path().join("kmsg");
        std::fs::write(&log, "").expect("the log");
        let mut told = Told::to(&directory.path().join("journal"), &log, "handler");
        let filled = (0..100_000).any(|_| {
            told.record(&Entry::new(Priority::Critical, "said"));
            std::fs::metadata(&log).is_ok_and(|log| log.len() > 0)
        });
        assert!(filled, "every entry was taken by a queue never read");
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "<2>handler: said\n"
        );
        assert!(!told.lost());
    }

    #[test]
    fn the_kernel_s_log_is_opened_when_it_is_made_and_written_after_it_is_closed_to_the_writer() {
        // Requirement (crashsecrets, review finding 1): the handler opens
        // the kernel's log while it is root, and writes it once it is its
        // own account's, which may not open it. Technique: the log made
        // unopenable between the two. Oracle: the log's text.
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let log = directory.path().join("kmsg");
        std::fs::write(&log, "").expect("the log");
        let mut told = Told::to(&directory.path().join("journal"), &log, "handler");
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).expect("closed");
        told.record(&Entry::new(Priority::Critical, "said"));
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).expect("opened");
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "<2>handler: said\n"
        );
        assert!(!told.lost());
    }

    #[test]
    fn an_entry_neither_takes_is_lost() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut told = Told::to(
            &directory.path().join("journal"),
            &directory.path().join("kmsg"),
            "handler",
        );
        told.record(&Entry::new(Priority::Critical, "said"));
        assert!(told.lost());
    }
}
