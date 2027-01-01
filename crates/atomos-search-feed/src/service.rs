// SPDX-License-Identifier: Apache-2.0

//! One connection served: the grant's call read within [`PATIENCE`] of the
//! connection, whatever the peer asked before it, and answered -- the
//! service interface's calls as every Varlink service answers them,
//! `Grant` with the datasets granted or a typed refusal -- then, where the
//! home was granted, the capabilities shed and the group's events relayed
//! for as long as the person's service keeps the connection.
//!
//! **Nothing of the peer is read with a capability effective.** The service's
//! first act, before the connection is read, empties its effective set and
//! keeps `CAP_SYS_ADMIN` permitted
//! ([`atomos_syscall::thread::set_effective_capabilities`]): every call of the
//! peer's -- the service interface's, asked in a loop until the deadline, and
//! the grant's with its descriptor -- is read and parsed, its home judged and
//! the mount table read, by a process that may do nothing its user may not. The
//! capability is raised for one step alone, the group's creation and all its
//! marks ([`raised`]), and lowered again on every way that step ends, its
//! errors among them; a raise the thread is refused answers [`Refusal::Kernel`]
//! with `EPERM`, as a refused mark does, and a lowering refused ends the
//! service as [`Error::Lowered`]. The step takes the events it marks as an
//! argument: a mask a later `Grant` names (the drive's, its own per consumer)
//! is read with nothing effective, as every other parameter, and marked inside
//! the same step, refused the same way. [`Scope::Directory`] raises nothing:
//! any user may make its marks (coretech-r75; D-20261227-1526-6).
//!
//! **Nothing is held after the grant.** Once the reply is sent, and before
//! a byte of the feed is read from the peer, the service gives up every
//! capability -- effective, permitted, inheritable, and so the ambient set
//! -- and sets `no_new_privs`, so that no program it could execute regains
//! one: the bounding set's work, which itself would need `CAP_SETPCAP`.
//! The relay runs as a process that may do nothing its user may not, for
//! as long as a session lasts -- which is why its unit runs it as a user of
//! its own, never root, the capability given as an ambient one (M22.48).
//! The service has one thread: the sets are its.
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

use std::io::Read as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_json::{Map, Value};
use atomos_mounts::Mount;
use atomos_search_feed_interface::refusal::Refusal;
use atomos_search_feed_interface::{
    ASK, BATCH, DEFINITION, EVENTS, GRANT, INTERFACE, LIMIT, PATIENCE, READS, REPORTS, frame,
};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::fanotify::{self, EventFlags, InitFlags, MarkFlags};
use atomos_syscall::thread::CapabilitySet;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{self, Connection, Descriptors, Filled, Received};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::Error;
use crate::grant::{self, Dataset};

/// The one capability the service holds: what a mark of a whole file
/// system takes, raised for the group's creation and its marks alone.
const MARKING: CapabilitySet = CapabilitySet::SYS_ADMIN;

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
/// [`Error`]: the capabilities could not be lowered, before the peer was read
/// or after the marks, the exchange failed, the peer called what is not
/// answered, the table could not be read, the home was refused, the
/// capabilities could not be shed, or the events could not be passed on. Each
/// was said to the peer where it could be.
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
    // Nothing of the peer is read with a capability effective: the one the
    // marks take stays permitted, raised for them alone.
    effective(CapabilitySet::empty()).map_err(Error::Lowered)?;
    // One deadline for all that comes before the grant: a peer that keeps
    // asking what the service is keeps no privileged process.
    let deadline = Instant::now() + patience;
    let mut connection = Connection::new(stream, LIMIT, Descriptors::Taken);
    // Who connected, as the kernel says (decision 0216): the user the grant
    // is judged for.
    let peer = atomos_peer::User::of(&connection).map_err(Error::Caller)?;
    let info = info();
    let (call, descriptors) = loop {
        let received = next(&mut connection, deadline, patience)?;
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
    Info::of("atomos-search-feed", &[DEFINITION])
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
    let group = marked(&home, &datasets, scope, EVENTS).map_err(unmarked)?;
    Ok((group, datasets))
}

/// What a group not made or not marked answers the peer, and the error it
/// is: the kernel's refusal of the raise or of a call of the step, or the
/// capability not lowered after it, which the peer hears as the kernel's
/// refusal too -- that is what it is to them -- while the service ends by
/// its own name for it.
fn unmarked(raising: Raising) -> (Refusal, Error) {
    match raising {
        Raising::Refused(errno) => (
            Refusal::Kernel(errno),
            Error::Refused(Refusal::Kernel(errno)),
        ),
        Raising::Unlowered(errno) => (Refusal::Kernel(errno), Error::Lowered(errno)),
    }
}

/// A notification group marking `home` and each of `datasets` for
/// `events` by `scope`: under [`Scope::FileSystem`] made and marked with
/// [`MARKING`] effective for that step alone ([`raised`]).
fn marked(
    home: &OwnedFd,
    datasets: &[Dataset],
    scope: Scope,
    events: EventFlags,
) -> Result<OwnedFd, Raising> {
    match scope {
        Scope::FileSystem => raised(MARKING, || {
            grouped(
                home,
                datasets,
                MarkFlags::ADD | MarkFlags::FILESYSTEM,
                events,
            )
        }),
        Scope::Directory => grouped(
            home,
            datasets,
            MarkFlags::ADD,
            events | EventFlags::EVENT_ON_CHILD,
        )
        .map_err(Raising::Refused),
    }
}

/// A notification group made, marking `home` and each of `datasets` for
/// `events` by `flags`.
fn grouped(
    home: &OwnedFd,
    datasets: &[Dataset],
    flags: MarkFlags,
    events: EventFlags,
) -> Result<OwnedFd, Errno> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the feed's notification group, which tells what inotify cannot (decision 0205, ci/owners.tsv)"
    )]
    let group = fanotify::init(InitFlags::NONBLOCK | REPORTS)?;
    fanotify::mark(&group, flags, events, home)?;
    for dataset in datasets {
        fanotify::mark(&group, flags, events, &dataset.root)?;
    }
    Ok(group)
}

/// Why a step made with a capability raised ([`raised`]) gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Raising {
    /// The kernel refused the raise -- `EPERM` where the thread does not
    /// hold the capability permitted -- or a call of the step.
    Refused(Errno),
    /// The capability could not be lowered again after the step.
    Unlowered(Errno),
}

/// What `step` gives, made with `capability` alone effective: raised
/// before it -- and `step` not made where the raise is refused -- and
/// lowered again however `step` ends, its errors and early returns all
/// coming back here: the service's one way to make a capability
/// effective. A lowering refused is the error, whatever `step` gave: the
/// service ends rather than go on with a capability effective. The
/// service's `step` makes system calls alone, none of which panics.
///
/// # Errors
///
/// [`Raising`]: the raise or a call of `step` refused, or the capability
/// not lowered after it.
pub fn raised<T>(
    capability: CapabilitySet,
    step: impl FnOnce() -> Result<T, Errno>,
) -> Result<T, Raising> {
    effective(capability).map_err(Raising::Refused)?;
    let made = step();
    effective(CapabilitySet::empty()).map_err(Raising::Unlowered)?;
    made.map_err(Raising::Refused)
}

/// The thread's effective set made `set`, what it permits kept: emptied
/// before the peer is read, and raised and lowered around the marks alone.
#[expect(
    clippy::disallowed_methods,
    reason = "the search feed reads its peer with no capability effective and raises CAP_SYS_ADMIN for its marks alone (ci/owners.tsv)"
)]
fn effective(set: CapabilitySet) -> Result<(), Errno> {
    atomos_syscall::thread::set_effective_capabilities(set)
}

/// `no_new_privs` set, and the thread's capabilities given up --
/// [`atomos_syscall::thread::give_up_capabilities`]: every set emptied, the
/// bounding set too where the thread holds `CAP_SETPCAP` -- so that no
/// program it executes regains one.
///
/// # Errors
///
/// What the kernel answered.
pub fn shed() -> Result<(), Errno> {
    atomos_syscall::thread::set_no_new_privs(true)?;
    atomos_syscall::thread::give_up_capabilities()
}

/// The next message, waited for until `deadline`, the end of `patience`,
/// at most.
fn next(
    connection: &mut Connection,
    deadline: Instant,
    patience: Duration,
) -> Result<Received, Error> {
    waited(
        connection,
        PollFlags::IN,
        (deadline, patience),
        |connection| {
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
        },
    )
}

/// `reply` sent whole, waited for [`PATIENCE`] at most.
fn send(connection: &mut Connection, reply: &Reply) -> Result<(), Error> {
    connection.send(&reply.json(), Vec::new());
    waited(
        connection,
        PollFlags::OUT,
        (Instant::now() + PATIENCE, PATIENCE),
        |connection| Ok(connection.flush().map_err(Error::Varlink)?.then_some(())),
    )
}

/// What `step` gives once it gives it, `connection` waited on for
/// `events` between its tries, until `deadline` -- the end of `patience`
/// -- at most: a wait past it is said as the patience it had.
fn waited<T>(
    connection: &mut Connection,
    events: PollFlags,
    (deadline, patience): (Instant, Duration),
    mut step: impl FnMut(&mut Connection) -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    loop {
        if let Some(done) = step(connection)? {
            return Ok(done);
        }
        atomos_varlink::client::ready(connection.as_fd(), events, deadline, patience)
            .map_err(Error::Varlink)?;
    }
}

/// The events of `group` relayed over `connection`, `read` the bytes the
/// peer sent before the connection was taken from Varlink: the frames of
/// each `?`, and after the first, each read as it comes.
///
/// # Errors
///
/// [`Error`] where the group could not be read or what it gave is no
/// events, or a frame could not be sent.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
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
        atomos_syscall::event::poll(&mut ready, None).map_err(Error::Exchange)?;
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

/// A `?` answered: every event that waits, [`READS`] reads at most, then
/// an empty frame.
fn answered(
    group: BorrowedFd<'_>,
    buffer: &mut [u8],
    connection: &UnixStream,
) -> Result<(), Error> {
    for _ in 0..READS {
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

/// `bytes` sent as one frame of the interface's.
fn framed(connection: &UnixStream, bytes: &[u8]) -> Result<(), Error> {
    frame::write(connection, bytes).map_err(Error::Framing)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use atomos_json::Map;
    use atomos_search_feed_interface::refusal::Refusal;
    use atomos_search_feed_interface::{LIMIT, PATIENCE};
    use atomos_syscall::thread::CapabilitySet;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::client::Client;
    use atomos_varlink::connection;
    use atomos_varlink::message::Call;

    use super::{MARKING, Raising, Scope, raised, served, unmarked};
    use crate::Error;

    /// Verifies: REQ-PERM-292. Technique: partition. Oracle: specification.
    ///
    /// A capability the thread may not raise, and none asked, on a thread
    /// of its own, which gives up what it holds: capabilities(7) -- a
    /// capability the permitted set does not hold is never made effective
    /// -- and the guard's contract: the step is not made where the raise is
    /// refused, and its own error is what it gives where it is made.
    #[test]
    fn a_raise_the_thread_is_not_permitted_is_refused_before_the_step_and_a_step_s_error_is_its_own()
     {
        std::thread::spawn(|| {
            atomos_syscall::thread::give_up_capabilities().expect("every capability given up");
            let made = std::cell::Cell::new(false);
            let step = || {
                made.set(true);
                Ok(())
            };
            let refused = raised(MARKING, step);
            assert_eq!(refused, Err(Raising::Refused(Errno::PERM)));
            assert!(
                !made.get(),
                "the step was made though its capability was refused"
            );
            // The same step, its capability one the thread holds -- none:
            // made.
            assert_eq!(raised(CapabilitySet::empty(), step), Ok(()));
            assert!(
                made.get(),
                "the step was not made though nothing was refused"
            );
            let failed = raised(CapabilitySet::empty(), || Err::<(), _>(Errno::NOENT));
            assert_eq!(failed, Err(Raising::Refused(Errno::NOENT)));
            let held = atomos_syscall::thread::capabilities().expect("the capabilities");
            assert!(held.effective.is_empty(), "{held:?}");
        })
        .join()
        .expect("the thread ran");
    }

    /// Verifies: REQ-PERM-292. Technique: partition. Oracle: specification.
    ///
    /// Each way a raised step gives nothing: the peer hears the kernel's
    /// refusal for both, and the service ends by the kernel's refusal of
    /// the marks or by the capability not lowered.
    #[test]
    fn a_step_refused_is_the_kernel_s_refusal_and_a_lowering_refused_the_service_s_own() {
        let refused = unmarked(Raising::Refused(Errno::PERM));
        assert_eq!(refused.0, Refusal::Kernel(Errno::PERM));
        assert!(
            matches!(refused.1, Error::Refused(Refusal::Kernel(Errno::PERM))),
            "{:?}",
            refused.1
        );
        let unlowered = unmarked(Raising::Unlowered(Errno::NOSYS));
        assert_eq!(unlowered.0, Refusal::Kernel(Errno::NOSYS));
        assert!(
            matches!(unlowered.1, Error::Lowered(Errno::NOSYS)),
            "{:?}",
            unlowered.1
        );
    }

    /// Technique: boundary, a peer that keeps the connection busy past its
    /// patience (CONTRIBUTING.md §5d rule 38). Oracle: specification, the
    /// patience is the connection's, not each call's: the asking ends as a
    /// timeout of the patience the connection was given.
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
            matches!(ended, Error::Varlink(connection::Error::TimedOut(within)) if within == patience),
            "{ended:?}"
        );
    }
}
