// SPDX-License-Identifier: Apache-2.0

//! Telling systemd how a service is (`sd_notify(3)`, of `sd-daemon(3)`
//! like the priorities): ready once it does what it is for -- the keyring
//! once the vault is open, the ingress program's clients once the table is
//! told -- so that whatever waits for it waits for that; alive, for a
//! service systemd watches (`WATCHDOG=1`); and a status line `systemctl
//! status` shows. [`Systemd`] is systemd as a service's unit names it, the
//! [`Supervisor`] each service tells; a test tells one of its own.
//!
//! The protocol is one datagram to the socket systemd names in
//! `NOTIFY_SOCKET`, a path or, after an `@`, a name in the abstract
//! namespace: the one thing this crate writes itself ([`notify_with`]),
//! with the descriptors that go beside it where systemd is to keep them
//! across a restart (`FDSTORE=1`). What it kept is handed back at the
//! next start, read by [`inherited`]: the one reader of
//! `sd_listen_fds_with_names(3)`'s variables.
//!
//! What a process tells of its life, it tells its own journal as well:
//! once it told `STOPPING=1`, it may end at once, and its plain lines go by
//! its stream, where journald keeps their unit (decision 0256 §1); before,
//! by journald's native protocol. The journal hears it whether systemd
//! listens or not. A program tells it stops by [`last_words`] alone, which
//! says its last lines after (C-JOURNAL-2).

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use atomos_syscall::net::SocketAddrUnix;

/// Sends `state` -- lines such as `READY=1` or `STATUS=...` -- to `socket`,
/// the value of `NOTIFY_SOCKET`. Without one, as when the program is not run
/// by systemd, there is nobody to tell and nothing is sent.
///
/// # Errors
///
/// Where the socket is not one, or the datagram was not sent.
pub fn notify(socket: Option<&str>, state: &str) -> Result<(), io::Error> {
    notify_with(socket, state, &[])
}

/// Sends `state` to `socket`, as [`notify`], with `descriptors` beside it
/// -- what systemd is to keep in the unit's store, where `state` says
/// `FDSTORE=1` and the name they are kept under (`FDNAME=`). The process's
/// journal hears `state` first, socket or none: `STOPPING=1` is the
/// process's, whoever listens.
///
/// # Errors
///
/// Where the socket is not one, or the datagram was not sent. A datagram
/// sent is not a descriptor kept: systemd lets one go unsaid where the
/// unit keeps none, or no more, or where the sender is not a process the
/// unit lets tell it (`NotifyAccess=`).
pub fn notify_with(
    socket: Option<&str>,
    state: &str,
    descriptors: &[BorrowedFd<'_>],
) -> Result<(), io::Error> {
    crate::life::PROCESS.told(state);
    let Some(socket) = socket.filter(|socket| !socket.is_empty()) else {
        return Ok(());
    };
    let address = match socket.strip_prefix('@') {
        Some(name) => SocketAddrUnix::new_abstract_name(name.as_bytes())?,
        None => SocketAddrUnix::new(socket)?,
    };
    atomos_syscall::net::sendmsg_to(
        &UnixDatagram::unbound()?,
        state.as_bytes(),
        descriptors,
        &address,
    )?;
    Ok(())
}

/// Why the descriptors systemd handed in could not be taken: the names
/// they were handed under, and what the kernel answered.
#[derive(Debug, thiserror::Error)]
#[error("the descriptors systemd handed in could not be taken")]
pub struct NotTaken {
    /// The names `LISTEN_FDNAMES` gave them, one a descriptor.
    pub names: Vec<String>,
    /// What the kernel answered.
    #[source]
    pub error: io::Error,
}

/// The descriptors systemd handed in at the start, each with its name, as
/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` say them
/// (`sd_listen_fds_with_names(3)`): none where they name another process
/// than `ours`, or no count. Taken by `atomos-syscall`'s `take_inherited`,
/// which a program calls once, before it opens any descriptor of its own;
/// a name not given is empty.
///
/// # Errors
///
/// [`NotTaken`], with the names, where they cannot be taken: what systemd
/// holds is then not known, and the caller decides what that means.
pub fn inherited(
    pid: Option<&str>,
    count: Option<&str>,
    names: Option<&str>,
    ours: u32,
) -> Result<Vec<(String, OwnedFd)>, NotTaken> {
    if pid != Some(ours.to_string().as_str()) {
        return Ok(Vec::new());
    }
    let Some(count) = count.and_then(|count| count.parse::<usize>().ok()) else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = names
        .unwrap_or_default()
        .split(':')
        .take(count)
        .map(str::to_owned)
        .collect();
    match atomos_syscall::io::take_inherited(count) {
        Ok(descriptors) => Ok(descriptors
            .into_iter()
            .enumerate()
            .map(|(index, descriptor)| (names.get(index).cloned().unwrap_or_default(), descriptor))
            .collect()),
        Err(errno) => Err(NotTaken {
            names,
            error: io::Error::from(errno),
        }),
    }
}

/// What systemd is told of a service, and how often it is to hear that
/// the service is alive: [`Systemd`] in the service, what a test reads in a
/// test.
pub trait Supervisor {
    /// `state` told: `READY=1`, `WATCHDOG=1`.
    fn tell(&mut self, state: &str);

    /// How long systemd waits to hear that it is alive, where it watches:
    /// none, for a supervisor that does not watch.
    fn watchdog(&self) -> Option<Duration> {
        None
    }
}

/// systemd, as the service's unit names it: `NOTIFY_SOCKET` and
/// `WATCHDOG_USEC`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Systemd {
    /// The socket it is told on, none where nobody listens.
    pub socket: Option<String>,
    /// How long it waits to hear that the service is alive.
    pub watchdog: Option<Duration>,
}

impl Systemd {
    /// As the environment the process was started in names it.
    #[must_use]
    pub fn of_the_process() -> Self {
        Self::named(
            std::env::var("NOTIFY_SOCKET").ok(),
            std::env::var("WATCHDOG_USEC").ok().as_deref(),
        )
    }

    /// As `socket` and `watchdog`, `NOTIFY_SOCKET`'s and `WATCHDOG_USEC`'s
    /// values, name it: a watchdog of microseconds, none where it is not a
    /// number above nought.
    fn named(socket: Option<String>, watchdog: Option<&str>) -> Self {
        Self {
            socket,
            watchdog: watchdog
                .and_then(|micros| micros.parse().ok())
                .filter(|micros| *micros > 0)
                .map(Duration::from_micros),
        }
    }
}

impl Supervisor for Systemd {
    fn tell(&mut self, state: &str) {
        // A word systemd does not take is the watchdog's to notice.
        let _ = notify(self.socket.as_deref(), state);
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

/// Tells `supervisor` that the process stops (`STOPPING=1`), then says
/// its last words by `saying`, and hands back what `saying` gave: the one
/// way a program tells it stops (the repository's rule C-JOURNAL-2). Told
/// to [`Systemd`], it is told to the process's journal as well
/// ([`notify_with`]), which says the plain lines of `saying`, and every
/// one after, by its stream: journald keeps their unit though the process
/// ends right after (decision 0256 §1). A main calls it on the error it
/// ends with, whether it told `READY=1` before or not; a service where it
/// ends, asked to or of itself; a program whose whole work is short and
/// ends right after it -- a timer's oneshot, an instance for one
/// connection -- around that work, told to `Systemd::default()`, which
/// tells the process's journal alone, as no service manager waits for its
/// stop.
pub fn last_words<S: Supervisor + ?Sized, T>(supervisor: &mut S, saying: impl FnOnce() -> T) -> T {
    supervisor.tell("STOPPING=1");
    saying()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::time::Duration;

    use super::{Supervisor, Systemd, inherited, last_words, notify, notify_with};

    /// A supervisor that writes down what it is told, beside what is said.
    struct Heard<'a>(&'a RefCell<Vec<String>>);

    impl Supervisor for Heard<'_> {
        fn tell(&mut self, state: &str) {
            self.0.borrow_mut().push(format!("told {state}"));
        }
    }

    /// A program's last words come after it told it stops, and what saying
    /// them gives is handed back. Oracle: the order of the telling and the
    /// saying, `sd_notify(3)`'s `STOPPING=1` (decision 0256 §1).
    #[test]
    fn last_words_are_said_after_the_stop_is_told() {
        let heard = RefCell::new(Vec::new());
        let status = last_words(&mut Heard(&heard), || {
            heard.borrow_mut().push("said its last line".to_owned());
            7
        });
        assert_eq!(status, 7);
        assert_eq!(*heard.borrow(), ["told STOPPING=1", "said its last line"]);
        // A supervisor that does not watch has no watchdog to tell.
        assert_eq!(Heard(&heard).watchdog(), None);
    }

    #[test]
    fn nobody_to_tell_is_nothing_sent() {
        notify(None, "READY=1").expect("nothing to do");
        notify(Some(""), "READY=1").expect("nothing to do");
    }

    #[test]
    fn the_state_reaches_a_socket_by_its_path() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-journal-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket to tell");
        notify(path.to_str(), "READY=1\nSTATUS=open").expect("told");
        let mut said = [0u8; 64];
        let read = listening.recv(&mut said).expect("heard");
        assert_eq!(&said[..read], b"READY=1\nSTATUS=open");
    }

    #[test]
    fn the_state_reaches_a_socket_by_its_abstract_name() {
        use std::os::linux::net::SocketAddrExt as _;
        let name = format!("atomos-journal-notify-{}", std::process::id());
        let listening = UnixDatagram::bind_addr(
            &SocketAddr::from_abstract_name(name.as_bytes()).expect("a name"),
        )
        .expect("a socket to tell");
        notify(Some(&format!("@{name}")), "READY=1").expect("told");
        let mut said = [0u8; 16];
        let read = listening.recv(&mut said).expect("heard");
        assert_eq!(&said[..read], b"READY=1");
    }

    #[test]
    fn systemd_is_told_on_its_socket_and_its_watchdog_read_from_the_environment() {
        let root = tempfile::Builder::new()
            .prefix("atomos-journal-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = root.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket");
        let mut systemd = Systemd {
            socket: path.to_str().map(str::to_owned),
            watchdog: Some(Duration::from_secs(1)),
        };
        systemd.tell("READY=1");
        let mut heard = [0_u8; 16];
        let length = listening.recv(&mut heard).expect("heard");
        assert_eq!(&heard[..length], b"READY=1");
        assert_eq!(systemd.watchdog(), Some(Duration::from_secs(1)));
        // Nobody to tell: nothing is.
        Systemd::default().tell("READY=1");
        // The test runner is no unit of systemd's: neither is named.
        let process = Systemd::of_the_process();
        assert_eq!(process.watchdog, None);
        // Named as systemd names them: microseconds, and none of nought or
        // of what is no number.
        let named = Systemd::named(Some("/run/notify".to_owned()), Some("60000000"));
        assert_eq!(named.socket.as_deref(), Some("/run/notify"));
        assert_eq!(named.watchdog, Some(Duration::from_mins(1)));
        for unwatched in [Some("0"), Some("soon"), None] {
            assert_eq!(
                Systemd::named(None, unwatched).watchdog,
                None,
                "{unwatched:?}"
            );
        }
    }

    #[test]
    fn descriptors_go_beside_the_state_as_one_datagram() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-journal-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket to tell");
        let kept = tempfile::tempfile().expect("a file to keep");
        notify_with(
            path.to_str(),
            "FDSTORE=1\nFDNAME=kept",
            &[std::os::fd::AsFd::as_fd(&kept)],
        )
        .expect("told");
        let mut said = [0u8; 64];
        let received = atomos_syscall::net::recvmsg(
            &listening,
            &mut said,
            atomos_syscall::net::RecvFlags::DONTWAIT,
        )
        .expect("heard");
        assert_eq!(&said[..received.length], b"FDSTORE=1\nFDNAME=kept");
        assert_eq!(received.descriptors.len(), 1);
        // A socket that is no path is said, and nothing sent.
        let long = format!("/{}", "x".repeat(200));
        let refused = notify_with(Some(&long), "FDSTORE=1", &[]).expect_err("no such socket");
        assert_eq!(
            refused.raw_os_error(),
            Some(36),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn descriptors_handed_to_another_process_or_uncounted_are_none() {
        // Partition of what the variables may say before anything is
        // taken: another process's, none, no count, a count that is none.
        let ours = std::process::id();
        let theirs = (ours + 1).to_string();
        let pid = ours.to_string();
        for (listening, count) in [
            (None, Some("1")),
            (Some(theirs.as_str()), Some("1")),
            (Some(pid.as_str()), None),
            (Some(pid.as_str()), Some("one")),
        ] {
            let handed = inherited(listening, count, Some("kept"), ours).expect("none to take");
            assert!(handed.is_empty(), "{listening:?} {count:?}");
        }
    }

    #[test]
    fn descriptors_that_cannot_be_taken_are_said_with_their_names() {
        // This process was handed no thousand descriptors: none is taken,
        // and the names say what systemd held.
        let ours = std::process::id();
        let refused = inherited(Some(&ours.to_string()), Some("1000"), Some("a:b"), ours)
            .expect_err("not taken");
        assert_eq!(refused.names, ["a", "b"]);
        assert_eq!(
            refused.to_string(),
            "the descriptors systemd handed in could not be taken"
        );
        assert!(
            refused.error.raw_os_error().is_some(),
            "{:?}",
            refused.error
        );
    }
}
