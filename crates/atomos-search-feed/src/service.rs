// SPDX-License-Identifier: Apache-2.0

//! One connection served: the grant's call read within [`PATIENCE`] of the
//! connection, whatever the peer asked before it, and answered -- the
//! service interface's calls as every Varlink service answers them,
//! `Grant` with the datasets granted or a typed refusal -- then, where the
//! home was granted, the capabilities shed and the group's events relayed
//! for as long as the person's service keeps the connection.
//!
//! **Nothing is held after the grant.** The group is made and marked while
//! the service holds `CAP_SYS_ADMIN`; before a byte of the feed is read
//! from the peer, the service gives up every capability -- effective,
//! permitted, inheritable, and so the ambient set -- and sets
//! `no_new_privs`, so that no program it could execute regains one: the
//! bounding set's work, which itself would need `CAP_SETPCAP`. The relay
//! runs as a process that may do nothing its user may not, for as long as
//! a session lasts -- which is why its unit runs it as a user of its own,
//! never root, the capability given as an ambient one (M22.48). The
//! service has one thread: the sets are its.
//!
//! **The relay** passes on each read of the group as a frame -- its length
//! in four bytes, little-endian, then the events, each one's process
//! cleared ([`fanotify::without_pids`]), as the kernel clears them for a
//! group made without privilege. A `?` from the peer is answered with every
//! event that waits -- 256 reads of the group at most, a full queue and more,
//! so that an answer ends however fast the home changes -- and an empty
//! frame; after the first,
//! events are passed
//! on as they are read, so that the kernel's bounded queue drains into the
//! connection. Before the first `?` nothing is sent, so that no frame
//! comes before the peer has taken the connection from Varlink. It ends
//! where the peer ends the connection or sends anything else, or the group
//! ends.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_mounts::Mount;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::fs::fanotify::{self, InitFlags, MarkFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::thread::{CapabilitySet, CapabilitySets};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{self, Connection, Descriptors, Filled, Received};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_varlink::service::{Failure, Info};
use serde_json::{Map, Value};

use crate::grant::{self, Dataset, Refusal};
use crate::{ASK, BATCH, DESCRIPTION, EVENTS, Error, GRANT, INTERFACE, LIMIT, PATIENCE, REPORTS};

/// The most reads of the group one answer holds: 16 MiB, more than the
/// kernel's queue holds when full -- 16384 events of at most some 600 bytes
/// each, the two handles and the name -- so that an answer takes a full
/// queue whole, its overflow last, and still ends where a group never runs
/// dry, a build writing beneath the home: what it holds beyond is passed
/// on after the answer.
const ANSWER: usize = 256;

/// What a group marks of the home and of each dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The whole file system (`FAN_MARK_FILESYSTEM`): the service's, which
    /// `CAP_SYS_ADMIN` alone may mark.
    FileSystem,
    /// The directory alone and the names in it (an inode's mark with
    /// `FAN_EVENT_ON_CHILD`), which any user may make: what the tests mark,
    /// where they may not mark a file system.
    Directory,
}

/// The one connection `stream` served, its peer's user named by the kernel
/// (`atomos-peer`, decision 0216) and its home against the mount table `table` reads once
/// the home came, the group marking `scope`: answered and, where granted,
/// relayed until the peer ends it.
///
/// # Errors
///
/// [`Error`]: the exchange failed, the peer called what is not answered,
/// the table could not be read, the home was refused, the capabilities
/// could not be shed, or the events could not be passed on. Each was said
/// to the peer where it could be.
pub fn serve(
    stream: UnixStream,
    table: impl FnOnce() -> Result<Vec<Mount>, atomos_mounts::Error>,
    scope: Scope,
) -> Result<(), Error> {
    served(stream, table, scope, PATIENCE)
}

/// [`serve`], the grant's call to come within `patience` of the
/// connection, whatever came before it.
fn served(
    stream: UnixStream,
    table: impl FnOnce() -> Result<Vec<Mount>, atomos_mounts::Error>,
    scope: Scope,
    patience: Duration,
) -> Result<(), Error> {
    // One deadline for all that comes before the grant: a peer that keeps
    // asking what the service is keeps no privileged process.
    let deadline = Instant::now() + patience;
    let mut connection = Connection::new(stream, LIMIT, Descriptors::Taken);
    // Who connected, as the kernel says (decision 0216): the user the grant
    // is judged for.
    let peer = atomos_peer::User::of(&connection).map_err(Error::Caller)?;
    let info = info();
    let (call, descriptors) = loop {
        let received = next(&mut connection, deadline)?;
        let Message::Call(call) = received.message else {
            return Err(Error::Varlink(connection::Error::Unexpected("reply")));
        };
        if let Some(reply) = info.answer(&call) {
            send(&mut connection, &reply)?;
            continue;
        }
        if call.method != GRANT {
            let failure = if call.method.starts_with(&format!("{INTERFACE}.")) {
                Failure::MethodNotFound(call.method.clone())
            } else {
                Failure::InterfaceNotFound(interface_of(&call.method).to_owned())
            };
            send(&mut connection, &failure.reply())?;
            return Err(Error::Called {
                method: call.method,
            });
        }
        break (call, received.descriptors);
    };
    let (group, datasets) = match granting(&call, descriptors, peer, table, scope) {
        Ok(granted) => granted,
        Err((refusal, error)) => {
            // A peer gone before it hears why is no further error.
            let _ = send(&mut connection, &refusal.reply());
            return Err(error);
        }
    };
    let names = datasets
        .iter()
        .map(|dataset| Value::String(dataset.path.clone()))
        .collect();
    drop(datasets);
    let mut parameters = Map::new();
    parameters.insert("datasets".to_owned(), Value::Array(names));
    send(&mut connection, &Reply::new(parameters))?;
    shed().map_err(Error::Shed)?;
    let (stream, read) = connection.upgraded();
    relay(&group, &stream, &read)
}

/// What the service says of itself (`org.varlink.service.GetInfo`).
fn info() -> Info {
    Info {
        vendor: "atomos".to_owned(),
        product: "atomos-search-feed".to_owned(),
        version: atomos_version::STATED.to_owned(),
        url: env!("CARGO_PKG_REPOSITORY").to_owned(),
        interfaces: vec![(INTERFACE.to_owned(), DESCRIPTION.to_owned())],
    }
}

/// The interface of a method's whole name.
fn interface_of(method: &str) -> &str {
    method
        .rsplit_once('.')
        .map_or(method, |(interface, _)| interface)
}

/// The call `call`, its descriptors `descriptors`, of the user `peer`
/// granted: the group, made and marking the home and its datasets by
/// `scope`, and the datasets; or the refusal to answer, with the error it
/// is.
fn granting(
    call: &Call,
    mut descriptors: Vec<OwnedFd>,
    peer: atomos_peer::User,
    table: impl FnOnce() -> Result<Vec<Mount>, atomos_mounts::Error>,
    scope: Scope,
) -> Result<(OwnedFd, Vec<Dataset>), (Refusal, Error)> {
    let refused = |refusal: Refusal| (refusal.clone(), Error::Refused(refusal));
    if descriptors.len() != 1 {
        return Err(refused(Refusal::NoHome {
            passed: descriptors.len(),
        }));
    }
    if !call.upgrade {
        return Err(refused(Refusal::ExpectedUpgrade));
    }
    let home = descriptors.remove(0);
    let mounts = table().map_err(|error| (Refusal::MountsUnreadable, Error::Mounts(error)))?;
    let datasets = grant::granted(peer.uid(), &home, &mounts).map_err(refused)?;
    let group = marked(&home, &datasets, scope).map_err(|errno| refused(Refusal::Kernel(errno)))?;
    Ok((group, datasets))
}

/// A notification group marking `home` and each of `datasets` by `scope`.
fn marked(home: &OwnedFd, datasets: &[Dataset], scope: Scope) -> Result<OwnedFd, Errno> {
    let group = fanotify::init(
        InitFlags::CLOEXEC | InitFlags::NONBLOCK | REPORTS,
        OFlags::RDONLY | OFlags::CLOEXEC,
    )?;
    let (flags, events) = match scope {
        Scope::FileSystem => (MarkFlags::ADD | MarkFlags::FILESYSTEM, EVENTS),
        Scope::Directory => (
            MarkFlags::ADD,
            EVENTS | fanotify::EventFlags::EVENT_ON_CHILD,
        ),
    };
    fanotify::mark(&group, flags, events, home)?;
    for dataset in datasets {
        fanotify::mark(&group, flags, events, &dataset.root)?;
    }
    Ok(group)
}

/// The thread's capabilities given up, every set emptied, and
/// `no_new_privs` set, so that no program it executes regains one.
///
/// # Errors
///
/// What the kernel answered.
pub fn shed() -> Result<(), Errno> {
    atomos_syscall::thread::set_no_new_privs(true)?;
    let none = CapabilitySet::empty();
    atomos_syscall::thread::set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
}

/// The next message, waited for until `deadline` at most.
fn next(connection: &mut Connection, deadline: Instant) -> Result<Received, Error> {
    waited(connection, PollFlags::IN, deadline, |connection| {
        loop {
            if let Some(received) = connection.received().map_err(Error::Varlink)? {
                return Ok(Some(received));
            }
            match connection.fill().map_err(Error::Varlink)? {
                Filled::Read => {}
                Filled::Ended => return Err(Error::Varlink(connection::Error::Ended)),
                Filled::Waiting => return Ok(None),
            }
        }
    })
}

/// `reply` sent whole, waited for [`PATIENCE`] at most.
fn send(connection: &mut Connection, reply: &Reply) -> Result<(), Error> {
    connection.send(&reply.json(), Vec::new());
    waited(
        connection,
        PollFlags::OUT,
        Instant::now() + PATIENCE,
        |connection| Ok(connection.flush().map_err(Error::Varlink)?.then_some(())),
    )
}

/// What `step` gives once it gives it, `connection` waited on for
/// `events` between its tries, until `deadline` at most.
fn waited<T>(
    connection: &mut Connection,
    events: PollFlags,
    deadline: Instant,
    mut step: impl FnMut(&mut Connection) -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    loop {
        if let Some(done) = step(connection)? {
            return Ok(done);
        }
        ready(connection.as_fd(), events, deadline)?;
    }
}

/// Waits until `socket` is ready for `events`, or `deadline` passed; a
/// signal makes it wait again for what is left.
pub(crate) fn ready(
    socket: BorrowedFd<'_>,
    events: PollFlags,
    deadline: Instant,
) -> Result<(), Error> {
    let ready = retry_on_intr(|| {
        let left = deadline.saturating_duration_since(Instant::now());
        let left = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        atomos_syscall::event::poll(&mut [PollFd::new(&socket, events)], Some(&left))
    })
    .map_err(Error::Exchange)?;
    if ready == 0 {
        return Err(Error::Varlink(connection::Error::TimedOut(PATIENCE)));
    }
    Ok(())
}

/// The events of `group` relayed over `connection`, `read` the bytes the
/// peer sent before the connection was taken from Varlink: the frames of
/// each `?`, and after the first, each read as it comes.
///
/// # Errors
///
/// [`Error`] where the group could not be read or what it gave is no
/// events, or a frame could not be sent.
pub fn relay(group: &impl AsFd, connection: &UnixStream, read: &[u8]) -> Result<(), Error> {
    let mut buffer = vec![0_u8; BATCH];
    for &byte in read {
        if byte != ASK {
            return Ok(());
        }
        answered(group.as_fd(), &mut buffer, connection)?;
    }
    let mut asked = !read.is_empty();
    loop {
        let group_events = if asked {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        let mut ready = [
            PollFd::new(&connection, PollFlags::IN),
            PollFd::new(group, group_events),
        ];
        retry_on_intr(|| atomos_syscall::event::poll(&mut ready, None)).map_err(Error::Exchange)?;
        if !ready[0].revents().is_empty() {
            let mut byte = [0_u8; 1];
            if !matches!((&*connection).read(&mut byte), Ok(1)) || byte[0] != ASK {
                return Ok(());
            }
            answered(group.as_fd(), &mut buffer, connection)?;
            asked = true;
        } else if !ready[1].revents().is_empty()
            && !passed_on(group.as_fd(), &mut buffer, connection)?
        {
            // Readable, and nothing to read: the group is gone.
            return Ok(());
        }
    }
}

/// A `?` answered: every event that waits, [`ANSWER`] reads at most, then
/// an empty frame.
fn answered(
    group: BorrowedFd<'_>,
    buffer: &mut [u8],
    connection: &UnixStream,
) -> Result<(), Error> {
    for _ in 0..ANSWER {
        if !passed_on(group, buffer, connection)? {
            break;
        }
    }
    framed(connection, &[])
}

/// One read of `group` passed on as a frame; whether there was one.
fn passed_on(
    group: BorrowedFd<'_>,
    buffer: &mut [u8],
    connection: &UnixStream,
) -> Result<bool, Error> {
    let length = match atomos_syscall::io::read(group, buffer) {
        Ok(length) => length,
        Err(Errno::AGAIN) => return Ok(false),
        Err(error) => return Err(Error::Exchange(error)),
    };
    if length == 0 {
        return Ok(false);
    }
    let events = &mut buffer[..length];
    fanotify::without_pids(events).map_err(Error::Malformed)?;
    framed(connection, events)?;
    Ok(true)
}

/// `bytes` sent as one frame: their length, then them.
fn framed(mut connection: &UnixStream, bytes: &[u8]) -> Result<(), Error> {
    // A frame is a read of a group: at most a batch.
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    connection
        .write_all(&length.to_le_bytes())
        .and_then(|()| connection.write_all(bytes))
        .map_err(Error::Framing)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use atomos_syscall::event::PollFlags;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::client::Client;
    use atomos_varlink::connection;
    use atomos_varlink::message::Call;
    use serde_json::Map;

    use super::{Scope, ready, served};
    use crate::{Error, LIMIT, PATIENCE};

    #[test]
    fn a_wait_past_its_deadline_is_said_as_the_patience_it_had() {
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let late = ready(ours.as_fd(), PollFlags::IN, Instant::now()).expect_err("nothing came");
        assert!(
            matches!(late, Error::Varlink(connection::Error::TimedOut(patience)) if patience == PATIENCE),
            "{late:?}"
        );
        ready(ours.as_fd(), PollFlags::OUT, Instant::now()).expect("writable at once");
    }

    #[test]
    fn a_peer_that_asks_what_the_service_is_but_never_for_a_grant_is_ended() {
        // Each answer comes at once, and the next call at once after it,
        // long before the patience is out: the patience is the
        // connection's, not each call's, so the asking ends -- were it each
        // call's, it would go on to the test's bound.
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let patience = Duration::from_millis(200);
        let served = std::thread::spawn(move || {
            served(theirs, || Ok(Vec::new()), Scope::Directory, patience)
        });
        let mut client = Client::over(ours, LIMIT);
        let asked = Call::new("org.varlink.service.GetInfo", Map::new());
        let deadline = Instant::now() + Timeout::Answer.duration();
        while client.call(&asked, Vec::new(), PATIENCE).is_ok() {
            assert!(
                Instant::now() < deadline,
                "still answered after {:?}",
                Timeout::Answer.duration()
            );
        }
        let ended = served.join().expect("served").expect_err("ended");
        assert!(
            matches!(ended, Error::Varlink(connection::Error::TimedOut(_))),
            "{ended:?}"
        );
    }
}
