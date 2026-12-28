// SPDX-License-Identifier: Apache-2.0

//! The service at work (decision 0224): systemd's socket, a thread for
//! each connection, and the end of the process once nobody asks.
//!
//! - **The socket** is systemd's (`atomos-scand.socket`, a stream socket,
//!   `Accept=no`), handed to the service as its standard input
//!   (`StandardInput=socket`), so that no descriptor number is taken on
//!   trust; systemd starts the service at the first connection (SC-17).
//! - **A connection** is answered on a thread of its own, its calls in the
//!   order they came, synchronously -- no runtime of tasks (R22.60). At
//!   most [`MOST_CONNECTIONS`] are answered at once; one past them is
//!   closed as it is accepted, and said. Each one's end is said once its
//!   place is free again: why it failed, or that the app closed it.
//! - **The end**: with no connection, the service waits [`IDLE`] for the
//!   next and then ends, its socket kept by systemd for the one after
//!   (SC-17). While nobody asks, it waits on nothing else: no timer and no
//!   listener of the network stays (R22.5, SC-16).
//! - **The machine's USB** is followed while the service runs
//!   ([`followed`]): udev's announcements of a device on USB, on a thread
//!   of their own, have each new plug asked at once whether it scans
//!   (SC-1). They end with the service.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor, Watch, last_words};
use atomos_serving::accepting::Failures;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::Info;

use crate::interface::{self, Request};
use crate::service::{Answering, Discovery, Service};
use crate::usb::Following;

/// Where the service's socket is: systemd's, `atomos-scand.socket`, and
/// the one place an app connects to.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-scand", "Scanner");

/// Where the build puts the service, beside atomos's other programs.
pub const PROGRAM: &str = atomos_programs::SCAND.path;

/// How long the service waits for a connection, with none open, before it
/// ends (SC-17).
pub const IDLE: Duration = Duration::from_secs(60);

/// How many connections are answered at once at most.
pub const MOST_CONNECTIONS: usize = 16;

/// The longest message a connection takes: a call of the interface is a
/// few hundred bytes.
pub const LIMIT: usize = 64 * 1024;

/// How many threads the service runs at most: its own, which accepts; for
/// each connection it answers at once, the connection's and the one beside
/// its scan that watches for the app's going; and those that tell a
/// scanner to stop a job, [`crate::service::MOST_STOPPING`] -- counted
/// while they run, a stop past them made on the thread that asks for it,
/// one of those already counted. A count, not the scanners claimed: a
/// stop holds a scanner of the browse its scan began in, which a later
/// browse may have replaced, so the claims alone bound nothing.
pub const MOST_THREADS: usize = 1 + 2 * MOST_CONNECTIONS + crate::service::MOST_STOPPING;

/// How many connections one user's apps hold at once at most: a user's
/// apps cannot crowd out another's.
pub const MOST_PER_USER: usize = 4;

/// `text` said on `journal` at `priority`, as every line of the service's:
/// on one line, whatever a device or an app put into it -- a control
/// character, a line's end among them, written as a space.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    let text: String = text
        .to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-scand: {text}"),
    ));
}

/// systemd's socket, as the service is handed it: a Unix socket, or an
/// error saying what it is not.
///
/// # Errors
///
/// What the kernel said of `socket`, or that it is no Unix socket.
pub fn listener(socket: OwnedFd) -> Result<UnixListener, std::io::Error> {
    let family = atomos_syscall::net::sockopt::socket_domain(&socket)?;
    if family != atomos_syscall::net::AddressFamily::UNIX {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "it is no Unix socket",
        ));
    }
    Ok(UnixListener::from(socket))
}

/// Why the service ended, where its socket did not fail.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// Nobody asked for [`IDLE`].
    Idle,
    /// Its socket was shut down or closed.
    Closed,
}

/// How the program ends for `ended` -- or for waiting on its socket that
/// failed: systemd told where it stops of itself, the failure said; its
/// exit status.
pub fn ended(
    ended: &Result<Ended, atomos_syscall_process::Errno>,
    journal: &mut dyn atomos_journal::Journal,
    systemd: &mut dyn Supervisor,
) -> u8 {
    // Every end tells systemd it stops first: its last line, where it says
    // one, goes by its stream and keeps its unit (decision 0256 §1).
    last_words(systemd, || match ended {
        Ok(Ended::Idle) => 0,
        Ok(Ended::Closed) => {
            say(journal, Priority::Error, "its socket was shut down");
            1
        }
        Err(errno) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "its socket could not be waited on: {}",
                    said(&std::io::Error::from(*errno))
                ),
            );
            1
        }
    })
}

/// The connections being answered, by their user, and when the last of
/// them ended.
#[derive(Debug)]
struct Open {
    by_user: BTreeMap<u32, usize>,
    ended: Instant,
}

/// Why a connection is closed as it is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Crowded {
    /// [`MOST_CONNECTIONS`] are answered already.
    #[error("{MOST_CONNECTIONS} connections are answered already")]
    Service,
    /// The user's apps hold [`MOST_PER_USER`] already.
    #[error("the user {0}'s apps hold {MOST_PER_USER} connections already")]
    User(u32),
    /// The kernel could not say who connected.
    #[error("the kernel could not say who connected")]
    Unknown,
}

/// A connection of `user`, as the kernel named it, admitted to `open`, or
/// why not.
fn admission(
    open: &mut Open,
    user: Result<atomos_peer::User, atomos_peer::Refusal>,
) -> Result<atomos_peer::User, Crowded> {
    let user = user.map_err(|_| Crowded::Unknown)?;
    admitted(open, user.uid())?;
    Ok(user)
}

/// A connection of user `user` admitted to `open`, or why not.
fn admitted(open: &mut Open, user: u32) -> Result<u32, Crowded> {
    if open.by_user.values().sum::<usize>() >= MOST_CONNECTIONS {
        return Err(Crowded::Service);
    }
    let held = open.by_user.entry(user).or_default();
    if *held >= MOST_PER_USER {
        return Err(Crowded::User(user));
    }
    *held += 1;
    Ok(user)
}

/// A connection of `user` that ended: let go of in `open`.
fn left(open: &mut Open, user: u32) {
    if let Some(held) = open.by_user.get_mut(&user) {
        *held -= 1;
        if *held == 0 {
            open.by_user.remove(&user);
        }
    }
    open.ended = Instant::now();
}

/// A connection admitted, let go of when its thread ends however it ends.
struct Leaving {
    open: Arc<Mutex<Open>>,
    user: u32,
}

impl Drop for Leaving {
    fn drop(&mut self) {
        left(
            &mut self.open.lock().unwrap_or_else(PoisonError::into_inner),
            self.user,
        );
    }
}

/// The machine's USB followed by `service` while it runs, on a thread of
/// its own: at each of `announcements` that may be of a device on USB, the
/// service told ([`Service::usb_changed`]). Where udev's announcements
/// cannot be listened to, or end, it is said: a scanner on USB is then
/// found as it is listed, and named as being asked until it answered.
pub fn followed<D: Discovery + 'static, F: Following>(
    service: &Arc<Service<D>>,
    announcements: Result<F, atomos_syscall_process::Errno>,
) -> Option<std::thread::JoinHandle<()>> {
    let mut announcements = match announcements {
        Ok(announcements) => announcements,
        Err(errno) => {
            service.say(
                Priority::Warning,
                format_args!(
                    "udev's announcements of the machine's USB could not be listened to, \
                     so a scanner on USB is found only as it is listed: {}",
                    said(&std::io::Error::from(errno))
                ),
            );
            return None;
        }
    };
    let service = Arc::clone(service);
    Some(std::thread::spawn(move || {
        loop {
            match announcements.next() {
                Ok(true) => service.usb_changed(),
                Ok(false) => {}
                Err(errno) => {
                    service.say(
                        Priority::Warning,
                        format_args!(
                            "udev's announcements of the machine's USB ended, so a \
                             scanner on USB is found only as it is listed: {}",
                            said(&std::io::Error::from(errno))
                        ),
                    );
                    return;
                }
            }
        }
    }))
}

/// The service's answers to the connections on `listener` until nobody
/// asked for `idle` since the last ended, or the socket is shut down;
/// `supervisor` told it is alive at every half of its watchdog's time
/// ([`Watch`]), by the loop that accepts -- which waits no longer
/// (D-20261224-1434-20).
///
/// # Errors
///
/// What the kernel said where the socket could not be waited on.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 03-servingusers3's to move (decision 0381)"
)]
pub fn serve<D: Discovery + 'static>(
    listener: &UnixListener,
    service: &Arc<Service<D>>,
    idle: Duration,
    supervisor: &mut dyn Supervisor,
) -> Result<Ended, atomos_syscall_process::Errno> {
    let open = Arc::new(Mutex::new(Open {
        by_user: BTreeMap::new(),
        ended: Instant::now(),
    }));
    let mut backoff = Failures::default();
    let mut watch = Watch::of(&*supervisor, Instant::now());
    loop {
        let now = Instant::now();
        let beat = watch.until(supervisor, now, None);
        let waiting = {
            let open = open.lock().unwrap_or_else(PoisonError::into_inner);
            match idle.checked_sub(open.ended.elapsed()) {
                // A connection open keeps the service; it looks again once
                // a period, as one ends.
                _ if !open.by_user.is_empty() => idle,
                Some(left) if !left.is_zero() => left,
                _ => return Ok(Ended::Idle),
            }
        };
        let mut waited = [PollFd::new(listener, PollFlags::IN)];
        let now = Instant::now();
        let within = beat.map_or(waiting, |beat| {
            beat.saturating_duration_since(now).min(waiting)
        });
        if polled(&mut waited, within)? == 0 {
            continue;
        }
        if waited[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL)
        {
            return Ok(Ended::Closed);
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => {
                if let Some((priority, _, line)) = backoff.accepted(SOCKET) {
                    service.say(priority, line);
                }
                stream
            }
            Err(error) => {
                let (pause, line) = backoff.failed(SOCKET, &error);
                if let Some((priority, _, line)) = line {
                    service.say(priority, line);
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                              memory it wanted comes back when something is closed, which no event says"
                )]
                std::thread::sleep(pause);
                continue;
            }
        };
        // Who connected, as the kernel says (`atomos-peer`, decision 0216):
        // the user the connections are counted by, and the calls answered
        // for.
        let admission = admission(
            &mut open.lock().unwrap_or_else(PoisonError::into_inner),
            atomos_peer::User::of(&stream),
        );
        let user = match admission {
            Ok(user) => user,
            Err(crowded) => {
                service.say(
                    Priority::Warning,
                    format_args!("a connection is closed: {crowded}"),
                );
                continue;
            }
        };
        let leaving = Leaving {
            open: Arc::clone(&open),
            user: user.uid(),
        };
        let answering = Arc::clone(service);
        // A thread the machine cannot make is a panic, and the service's
        // end: systemd starts it again at the next connection.
        std::thread::spawn(move || {
            let conversed = converse(&answering, stream, user);
            // Its place given back before its end is said: whoever learns
            // of the end from the journal finds the room it left.
            drop(leaving);
            match conversed {
                Ok(()) => answering.say(Priority::Info, "a connection ended: the app closed it"),
                Err(error) => answering.say(
                    Priority::Info,
                    format_args!("a connection ended: {}", said(&error)),
                ),
            }
        });
    }
}

/// `waited` polled for `within` at most.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until lane servingusers3 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn polled(
    waited: &mut [PollFd<'_>],
    within: Duration,
) -> Result<usize, atomos_syscall_process::Errno> {
    atomos_syscall::event::poll(waited, Some(&Timespec::from(within)))
}

/// One connection, its replies sent within the service's patience with
/// an app that takes nothing ([`crate::service::READER_PATIENCE`]).
struct Conversation {
    connection: Connection,
    patience: Duration,
}

impl Answering for Conversation {
    fn send(&mut self, reply: &Reply, descriptors: Vec<OwnedFd>) -> Result<(), std::io::Error> {
        self.connection.send(&reply.json(), descriptors);
        let deadline = Instant::now() + self.patience;
        while !self.connection.flush().map_err(std::io::Error::other)? {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut waited = [PollFd::new(&self.connection, PollFlags::OUT)];
            if polled(&mut waited, left).map_err(std::io::Error::from)? == 0 {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
        }
        Ok(())
    }

    fn watched(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}

/// Why a connection ended otherwise than by the app's closing it.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// The connection failed: the app sent what is no Varlink.
    #[error("the connection failed")]
    Connection(#[from] atomos_varlink::connection::Error),
    /// A reply could not be sent.
    #[error("a reply could not be sent")]
    Sending(#[from] std::io::Error),
}

/// The calls of the app at `stream`, each answered in turn for `user` --
/// the user the kernel named at its other end as the connection was
/// admitted (`atomos_peer::User::of`, decision 0216) -- until it closes
/// the connection.
///
/// # Errors
///
/// [`Unanswered`], which ends the connection.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until lane servingusers3 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
pub fn converse<D: Discovery>(
    service: &Service<D>,
    stream: UnixStream,
    user: atomos_peer::User,
) -> Result<(), Unanswered> {
    let mut conversation = Conversation {
        connection: Connection::new(stream, LIMIT, Descriptors::Refused),
        patience: service.patience(),
    };
    let info = Info::of("atomos-scand", &[interface::DEFINITION]);
    loop {
        let Some(received) = conversation.connection.received()? else {
            match conversation.connection.fill()? {
                Filled::Read => {}
                Filled::Ended => return Ok(()),
                Filled::Waiting => {
                    // The app's next call is awaited for as long as it
                    // keeps its connection: an idle app asks nothing.
                    let mut waited = [PollFd::new(&conversation.connection, PollFlags::IN)];
                    atomos_syscall::event::poll(&mut waited, None).map_err(std::io::Error::from)?;
                }
            }
            continue;
        };
        let Message::Call(call) = received.message else {
            return Err(atomos_varlink::connection::Error::Unexpected("reply").into());
        };
        // The service interface's calls are the protocol's, answered as
        // it says; every other is the interface's.
        let (reply, oneway) = match info.answer(&call) {
            Some(reply) => (reply, call.oneway),
            None => match interface::called(&call) {
                Err(failure) => (failure.reply(), call.oneway),
                Ok(called) => (
                    answered(service, &called.request, user, &mut conversation),
                    called.oneway,
                ),
            },
        };
        if !oneway {
            conversation.send(&reply, Vec::new())?;
        }
    }
}

/// The last reply to `request`, of `user`, whose streamed replies go
/// through `conversation`.
fn answered<D: Discovery>(
    service: &Service<D>,
    request: &Request,
    user: atomos_peer::User,
    conversation: &mut Conversation,
) -> Reply {
    let answered = match request {
        Request::List => Ok(service.list()),
        Request::Capabilities(scanner) => service.described(scanner, conversation),
        Request::Scan(asked) => service.scan(asked, user.uid(), conversation),
        Request::Confirm(scanner, fingerprint) => {
            service.confirm(scanner, *fingerprint, user.uid(), conversation)
        }
    };
    answered.unwrap_or_else(|refusal| refusal.reply())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Instant;

    use atomos_journal::Priority;
    use atomos_journal::notify::Told;

    use super::{
        Crowded, Ended, MOST_CONNECTIONS, MOST_PER_USER, Open, admission, admitted, ended, left,
        say,
    };

    #[test]
    fn each_end_is_told_or_said_with_its_status() {
        let mut journal = Vec::new();
        let mut told = Told::default();
        assert_eq!(ended(&Ok(Ended::Idle), &mut journal, &mut told), 0);
        assert_eq!(told.states(), ["STOPPING=1"]);
        assert_eq!(journal, b"");
        assert_eq!(ended(&Ok(Ended::Closed), &mut journal, &mut told), 1);
        assert_eq!(
            ended(
                &Err(atomos_syscall_process::Errno::BADF),
                &mut journal,
                &mut told
            ),
            1
        );
        assert_eq!(
            told.states(),
            ["STOPPING=1"; 3],
            "every end tells systemd it stops, before its line"
        );
        let journal = String::from_utf8(journal).expect("text");
        assert_eq!(
            journal.lines().collect::<Vec<_>>(),
            [
                "<3>atomos-scand: its socket was shut down",
                "<3>atomos-scand: its socket could not be waited on: Bad file descriptor (os error 9)",
            ]
        );
    }

    #[test]
    fn a_line_said_stays_one_line_whatever_was_put_into_it() {
        let mut journal = Vec::new();
        say(
            &mut journal,
            Priority::Warning,
            "a scanner named \"evil\nline\" with a\ttab and \u{1b}[2J",
        );
        assert_eq!(
            String::from_utf8(journal).expect("text"),
            "<4>atomos-scand: a scanner named \"evil line\" with a tab and  [2J\n"
        );
    }

    #[test]
    fn connections_are_admitted_up_to_the_service_s_and_each_user_s_bound() {
        let mut open = Open {
            by_user: BTreeMap::new(),
            ended: Instant::now(),
        };
        for _ in 0..MOST_PER_USER {
            assert_eq!(admitted(&mut open, 1000), Ok(1000));
        }
        assert_eq!(admitted(&mut open, 1000), Err(Crowded::User(1000)));
        let mut user = 2000;
        while open.by_user.values().sum::<usize>() < MOST_CONNECTIONS {
            assert_eq!(admitted(&mut open, user), Ok(user));
            user += 1;
        }
        assert_eq!(admitted(&mut open, user), Err(Crowded::Service));
        assert_eq!(
            Crowded::Service.to_string(),
            format!("{MOST_CONNECTIONS} connections are answered already")
        );
        assert_eq!(
            Crowded::User(1000).to_string(),
            format!("the user 1000's apps hold {MOST_PER_USER} connections already")
        );
        assert_eq!(
            Crowded::Unknown.to_string(),
            "the kernel could not say who connected"
        );
        // One that ends makes room, and a user with none left is forgotten.
        let before = open.ended;
        left(&mut open, 2000);
        assert!(!open.by_user.contains_key(&2000));
        assert!(open.ended >= before);
        assert_eq!(admitted(&mut open, user), Ok(user));
        left(&mut open, 1000);
        assert_eq!(open.by_user.get(&1000), Some(&(MOST_PER_USER - 1)));
        // A user unknown to it changes nothing but the time.
        left(&mut open, 7);
        assert_eq!(open.by_user.values().sum::<usize>(), MOST_CONNECTIONS - 1);
    }

    // Requirement: a connection is admitted as the user the kernel names
    // at its other end, and one the kernel names nobody at is closed
    // (decision 0224, decision 0216 amended 2026-12-22). Technique:
    // equivalence classes -- a socket of this process's, a descriptor that
    // is no socket; oracle: getuid(2), and socket(7)'s ENOTSOCK.
    #[test]
    fn a_connection_is_admitted_as_the_user_the_kernel_names() {
        let mut open = Open {
            by_user: BTreeMap::new(),
            ended: Instant::now(),
        };
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let own = atomos_syscall::process::getuid().as_raw();
        assert_eq!(
            admission(&mut open, atomos_peer::User::of(&ours)).map(atomos_peer::User::uid),
            Ok(own)
        );
        assert_eq!(open.by_user.get(&own), Some(&1));
        let file = std::fs::File::open("/dev/null").expect("a file");
        assert_eq!(
            admission(&mut open, atomos_peer::User::of(&file)).map(atomos_peer::User::uid),
            Err(Crowded::Unknown)
        );
        assert_eq!(open.by_user.values().sum::<usize>(), 1);
    }
}
