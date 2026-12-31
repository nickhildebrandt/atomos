// SPDX-License-Identifier: Apache-2.0

//! One instance's work: one connection, one request, one map or one
//! refusal, then the end (`Accept=yes`, `REQ-ENV-9`). Each step must hold
//! before the next:
//!
//! 1. **The caller** -- the user and group the kernel named when it
//!    connected (`atomos_peer::Caller`): admitted by `atomos-peer`'s
//!    admission as never the machine's root ([`ADMISSION`]; refused as
//!    the interface's `Administrator`), and one with a range recorded
//!    ([`Recorded`], read here, before the instance is confined: what it
//!    reads depends on who called alone).
//! 2. **The instance confined for that caller** ([`confinement`]): from
//!    here on it can take no id but the caller's, make no socket and run
//!    no program.
//! 3. **The call** read within [`PATIENCE`] and parsed
//!    ([`request::read`]); its one descriptor, a pidfd, named by its
//!    information in the instance's own `/proc/self/fdinfo` -- a number,
//!    or it is no pidfd -- while that is the instance's own to read; then
//!    the caller's effective group and user taken (`setresgid(-1, <group>, -1)`, `setresuid(-1, <user>, -1)`),
//!    which makes the instance privileged over the caller's namespaces
//!    -- the kernel asks `CAP_SYS_ADMIN` over the target of whoever writes
//!    a map, which the namespace's owner has -- and lets it see the
//!    caller's processes under `ProtectProc=invisible`. Its real and saved
//!    ids stay its own account's, so no process of the caller's may trace
//!    or signal it, and the kernel made it undumpable.
//! 4. **The process**: its directory under `/proc` opened, and the pidfd
//!    still open on a live process after that, so that the directory is
//!    that process's and no later one's of its number; a live process
//!    without one is another's, or hidden from its own user.
//! 5. **Every judgement through that directory**: its users and groups,
//!    real, effective, saved and file system, all the caller's; its user
//!    namespace owned by the caller (`NS_GET_OWNER_UID`) and a direct
//!    child of the machine's first (`NS_GET_PARENT`, the parent told by
//!    the kernel's own number of the first namespace,
//!    `atomos_syscall::namespace::initial` -- not by `/proc/1`, which
//!    `ProtectProc=invisible` hides from an instance); its map of that kind
//!    empty; and the map itself ([`Map::judged`]).
//! 6. **`setgroups`** written `deny` before a map of groups that holds no
//!    extent of the caller's range ([`Map::denies_setgroups`]).
//! 7. **The map** written through the same directory, in one write, by
//!    the judged map itself ([`Map::write`]); the empty reply sent; the
//!    instance ends.
//!
//! A refusal is said to the caller as the interface's error, and the
//! instance ends with it: what the caller asked or is never fails the unit
//! (`atomos_journal::per_connection`).

use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_confinement::layers;
use atomos_idmap_interface::refusal::{Refusal, Step};
use atomos_idmap_interface::{DEFINITION, INTERFACE, LIMIT, MAP, PATIENCE, request};
use atomos_json::Map as Parameters;
use atomos_peer::status::{self, Line};
use atomos_syscall::event::PollFlags;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::path::Argument;
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::Ids;
use atomos_varlink::connection::{self, Connection, Descriptors, Filled, Received};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::confinement;
use crate::judgement::{ADMISSION, Caller, Map, Recorded, Texts};

/// What an instance reads of the machine.
pub struct Machine<'a> {
    /// The texts the caller's ranges are read from.
    pub texts: Texts<'a>,
    /// Where the kernel shows its processes: `/proc`.
    pub processes: &'a Path,
    /// Whether a user namespace's descriptor names the machine's first:
    /// `atomos_syscall::namespace::initial`, in the program.
    pub initial: &'a dyn Fn(BorrowedFd<'_>) -> Result<bool, Errno>,
}

impl std::fmt::Debug for Machine<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Machine")
            .field("texts", &self.texts)
            .field("processes", &self.processes)
            .finish_non_exhaustive()
    }
}

/// Why a connection was not served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel could not say who connected, or what `atomos-peer`
    /// asked of it to admit the caller.
    #[error(transparent)]
    Caller(atomos_peer::Refusal),
    /// The instance could not be confined: it served nothing.
    #[error("the instance could not be confined")]
    Unconfined(#[source] layers::Error),
    /// The Varlink exchange failed: the socket, a message, or the peer
    /// gone or silent.
    #[error("the Varlink exchange failed")]
    Varlink(#[source] connection::Error),
    /// The peer called what the service does not answer.
    #[error("the peer called {method}, which the service does not answer")]
    Called {
        /// The method it called.
        method: String,
    },
    /// The map was refused: what the service answered the peer.
    #[error("the map was refused")]
    Refused(#[source] Refusal),
}

impl atomos_error::Sided for Error {
    /// The service's own: who connected not said, the instance not
    /// confined, and a refusal of a step of its own by the kernel. The
    /// peer's: what it called or asked and was refused, and its going or
    /// silence.
    fn side(&self) -> atomos_error::Side {
        use atomos_error::Side;
        match self {
            Self::Varlink(error) => error.side(),
            Self::Refused(refusal) => refusal.side(),
            Self::Called { .. } => Side::Peer,
            Self::Caller(_) | Self::Unconfined(_) => Side::Own,
        }
    }
}

/// The one connection `stream` served on `machine`, in the order the
/// module's documentation says.
///
/// # Errors
///
/// [`Error`]: who connected could not be said, the instance could not be
/// confined, the exchange failed, the peer called what is not answered,
/// or the map was refused. Each was said to the peer where it could be.
pub fn serve(stream: UnixStream, machine: &Machine<'_>) -> Result<(), Error> {
    served(stream, machine, &confinement::confine, PATIENCE)
}

/// What confines an instance for its caller: [`confinement::confine`].
type Confine<'a> = &'a dyn Fn(Caller) -> Result<(), layers::Error>;

/// [`serve`], the instance confined by `confine`, the call to come within
/// `patience` of the connection.
fn served(
    stream: UnixStream,
    machine: &Machine<'_>,
    confine: Confine<'_>,
    patience: Duration,
) -> Result<(), Error> {
    let deadline = Instant::now() + patience;
    // 1. The caller, admitted by `atomos-peer` -- a rule of the user
    // alone, which reads nothing of the process; its pidfd closed with the
    // judgment --, and what is recorded for them.
    let admitted = atomos_peer::Caller::of(&stream)
        .map_err(Error::Caller)?
        .admitted(&atomos_peer::Roots::machine(), ADMISSION);
    let mut connection = Connection::new(stream, LIMIT, Descriptors::Taken);
    let judged = admitted.map_err(unadmitted).and_then(|admitted| {
        let user = admitted.user();
        let caller = Caller::new(user.uid(), user.gid());
        Recorded::read(caller, machine.texts)
            .map(|recorded| (user, caller, recorded))
            .map_err(Error::Refused)
    });
    let (user, caller, recorded) = match judged {
        Ok(judged) => judged,
        Err(error) => return answered(&mut connection, error),
    };
    let (uid, gid) = user.ids();
    // 2. Confined for that caller.
    confine(caller).map_err(Error::Unconfined)?;
    // 3. The call; then the caller's ids taken.
    let (call, descriptors) = called(&mut connection, deadline, patience)?;
    let asked = match request::read(&call) {
        Ok(asked) => asked,
        Err(failure) => {
            send(&mut connection, &failure.reply())?;
            return Err(Error::Called {
                method: call.method,
            });
        }
    };
    // 4. to 7.: the process named by the pidfd's information while the
    // instance's ids are its own -- its files under /proc are root's since
    // confinement made it undumpable, which its profile grants it to read
    // as no `owner` rule could -- then the caller's ids taken, then the
    // rest.
    let named = named(machine.processes, descriptors).and_then(|named| {
        atomos_syscall::process::setresgid(None, Some(gid), None)
            .and_then(|()| atomos_syscall::process::setresuid(None, Some(uid), None))
            .map_err(kernel(Step::TakeIds))
            .map(|()| named)
    });
    match named.and_then(|(pidfd, pid)| mapped(machine, caller, &recorded, asked, &pidfd, pid)) {
        Ok(()) => send(&mut connection, &Reply::new(Parameters::new())),
        Err(refusal) => refused(&mut connection, refusal),
    }
}

/// `refusal` said to the peer -- a peer gone before it hears why is no
/// further error -- and returned.
fn refused(connection: &mut Connection, refusal: Refusal) -> Result<(), Error> {
    answered(connection, Error::Refused(refusal))
}

/// `error` returned, a refusal among them said to the peer first -- a peer
/// gone before it hears why is no further error.
fn answered(connection: &mut Connection, error: Error) -> Result<(), Error> {
    if let Error::Refused(refusal) = &error {
        let _ = send(connection, &refusal.reply());
    }
    Err(error)
}

/// What `atomos-peer` refused of a caller, as the instance answers it: a
/// caller [`ADMISSION`] does not admit -- root, whose maps need no
/// service -- refused as [`Refusal::Administrator`], which the peer is
/// told; anything else the instance's own failure to say who connected.
fn unadmitted(refusal: atomos_peer::Refusal) -> Error {
    match refusal {
        atomos_peer::Refusal::Unadmitted { .. } => Error::Refused(Refusal::Administrator),
        refusal => Error::Caller(refusal),
    }
}

/// What the service says of itself (`org.varlink.service.GetInfo`).
fn info() -> Info {
    Info::of("atomos-idmap", &[DEFINITION])
}

/// The call of `Map` and its descriptors, the service interface's calls
/// before it answered, all within `deadline`.
fn called(
    connection: &mut Connection,
    deadline: Instant,
    patience: Duration,
) -> Result<(Call, Vec<OwnedFd>), Error> {
    let info = info();
    loop {
        let received = next(connection, deadline, patience)?;
        let Message::Call(call) = received.message else {
            return Err(Error::Varlink(connection::Error::Unexpected("reply")));
        };
        if let Some(reply) = info.answer(&call) {
            send(connection, &reply)?;
            continue;
        }
        if call.method != MAP {
            let failure = match call.method.rsplit_once('.') {
                Some((interface, _)) if interface != INTERFACE => {
                    Failure::InterfaceNotFound(interface.to_owned())
                }
                _ => Failure::MethodNotFound(call.method.clone()),
            };
            send(connection, &failure.reply())?;
            return Err(Error::Called {
                method: call.method,
            });
        }
        return Ok((call, received.descriptors));
    }
}

/// Step 4's start: the process the call's one descriptor names, a pidfd,
/// and its number.
///
/// # Errors
///
/// [`Refusal::NoProcess`] for none or more than one descriptor, and as
/// [`pid_of`] refuses.
fn named(processes: &Path, mut descriptors: Vec<OwnedFd>) -> Result<(OwnedFd, u32), Refusal> {
    if descriptors.len() != 1 {
        return Err(Refusal::NoProcess {
            passed: descriptors.len(),
        });
    }
    let pidfd = descriptors.remove(0);
    let pid = pid_of(processes, &pidfd)?;
    Ok((pidfd, pid))
}

/// Steps 4 to 7: the process `pidfd` names, number `pid`, judged for
/// `caller`, and the map `asked` written into its namespace.
fn mapped(
    machine: &Machine<'_>,
    caller: Caller,
    recorded: &Recorded,
    asked: request::Asked,
    pidfd: &OwnedFd,
    pid: u32,
) -> Result<(), Refusal> {
    // 4. The process's directory.
    let opened = atomos_syscall::fs::open(
        machine.processes.join(pid.to_string()),
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    );
    // The pidfd asked after the directory is open: a directory opened
    // while it names a live process is that process's, and no later one's
    // of its number.
    let ended = atomos_syscall::process::pidfd_ended(pidfd).map_err(kernel(Step::Read))?;
    let directory = seen(opened, ended)?;
    // 5. Every judgement through its directory.
    let status = text_beneath(&directory, "status")?;
    for (line, ids) in [(Line::Uid, Ids::Users), (Line::Gid, Ids::Groups)] {
        let held = status::read_line(status.as_bytes(), line)
            .map_err(|_| kernel(Step::Read)(Errno::IO))?;
        if !held.all(caller.own(ids)) {
            return Err(Refusal::Stranger {
                ids,
                real: held.real,
                effective: held.effective,
                saved: held.saved,
            });
        }
    }
    let namespace = beneath(&directory, "ns/user")?;
    let owner = atomos_syscall::namespace::owner(&namespace).map_err(kernel(Step::Owner))?;
    if owner.as_raw() != caller.uid() {
        return Err(Refusal::Foreign {
            owner: owner.as_raw(),
        });
    }
    let parent = atomos_syscall::namespace::parent(&namespace).map_err(parentless)?;
    if !(machine.initial)(parent.as_fd()).map_err(kernel(Step::Parent))? {
        return Err(Refusal::Nested);
    }
    if !text_beneath(&directory, asked.ids.file())?.is_empty() {
        return Err(Refusal::Mapped);
    }
    // 6. and 7. setgroups denied where no range is mapped, and the map
    // written: by the judged map alone.
    Map::judged(caller, recorded, asked.ids, asked.extents)?.write(directory.as_fd())
}

/// The refusal of `step` by the kernel, with what it answered.
fn kernel(step: Step) -> impl Fn(Errno) -> Refusal {
    move |errno| Refusal::Kernel { step, errno }
}

/// The process `pidfd` names, by its number, as its information under
/// `processes` says it (`/proc/self/fdinfo/<n>`'s `Pid:`).
///
/// # Errors
///
/// [`Refusal::NotAProcess`] for a descriptor whose information names no
/// process -- no pidfd; [`Refusal::Gone`] for a pidfd of a process that
/// ended and was reaped, which its information says as `-1`;
/// [`Refusal::Kernel`] where the information could not be read.
fn pid_of(processes: &Path, pidfd: &OwnedFd) -> Result<u32, Refusal> {
    let information = processes
        .join("self/fdinfo")
        .join(pidfd.as_raw_fd().to_string());
    let text = std::fs::read_to_string(&information)
        .map_err(|error| kernel(Step::Read)(Errno::from_io_error(&error).unwrap_or(Errno::IO)))?;
    match atomos_peer::fdinfo::read(&text) {
        Ok(pid) => Ok(pid),
        Err(atomos_peer::fdinfo::Error::Ended) => Err(Refusal::Gone),
        Err(_) => Err(Refusal::NotAProcess),
    }
}

/// The file `name` beneath `directory`, opened to be read, through no link
/// at its end -- but `ns/user`, which is the kernel's own link to the
/// namespace and is followed by the open.
fn beneath(directory: &OwnedFd, name: impl Argument) -> Result<OwnedFd, Refusal> {
    atomos_syscall::fs::openat(directory, name, OFlags::RDONLY, Mode::empty()).map_err(unopened)
}

/// The text of the file `name` beneath `directory`, read whole.
fn text_beneath(directory: &OwnedFd, name: impl Argument) -> Result<String, Refusal> {
    let mut text = String::new();
    let file = &mut std::fs::File::from(beneath(directory, name)?);
    unread(std::io::Read::read_to_string(file, &mut text))?;
    Ok(text)
}

/// The directory of the process a pidfd names, as it was `opened` and
/// whether the pidfd says its process `ended` since: a process that ended
/// is gone, whatever was opened; a live process without a directory --
/// under `ProtectProc=invisible`, the instance's ids the caller's -- one
/// that runs as another or hides itself from its own user.
fn seen(opened: Result<OwnedFd, Errno>, ended: bool) -> Result<OwnedFd, Refusal> {
    match (opened, ended) {
        (_, true) => Err(Refusal::Gone),
        (Ok(directory), false) => Ok(directory),
        (Err(Errno::NOENT), false) => Err(Refusal::Unseen),
        (Err(errno), false) => Err(kernel(Step::OpenProcess)(errno)),
    }
}

/// Why the parent of a namespace could not be told: a namespace whose
/// parent the instance's own cannot name (`NS_GET_PARENT`'s `EPERM`) is no
/// direct child of the machine's first; anything else is the kernel's.
fn parentless(errno: Errno) -> Refusal {
    match errno {
        Errno::PERM => Refusal::Nested,
        errno => kernel(Step::Parent)(errno),
    }
}

/// Why a file beneath a process's directory did not open: a process gone
/// takes its files with it; anything else is the kernel's.
fn unopened(errno: Errno) -> Refusal {
    match errno {
        Errno::SRCH | Errno::NOENT => Refusal::Gone,
        errno => kernel(Step::Read)(errno),
    }
}

/// What the `read` of an open file of a process's came to: read, or why
/// not -- a process gone since (`ESRCH`); anything else is the kernel's.
fn unread(read: Result<usize, std::io::Error>) -> Result<(), Refusal> {
    match read {
        Ok(_) => Ok(()),
        Err(error) => Err(match Errno::from_io_error(&error) {
            Some(Errno::SRCH) => Refusal::Gone,
            other => kernel(Step::Read)(other.unwrap_or(Errno::IO)),
        }),
    }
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
/// -- at most.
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

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::time::Duration;

    use atomos_confinement::layers;
    use atomos_idmap_interface::refusal::{ExtentFault, Refusal, Step};
    use atomos_idmap_interface::{LIMIT, MAP, request};
    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::{Pid, Signal};
    use atomos_syscall_process::thread::{Extent, Ids};
    use atomos_testkit::run::watched;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::connection::{self, Connection, Descriptors, Filled, Received};
    use atomos_varlink::message::{Message, Reply};

    use super::{Error, Machine, serve, served};
    use crate::judgement::{Caller, Texts};

    /// The first id of the test's range, a block of the persons' blocks.
    const FIRST: u32 = 1_879_048_192;

    /// The test's own user and group: the caller of every exchange here.
    fn own() -> (u32, u32) {
        (
            atomos_syscall::process::getuid().as_raw(),
            atomos_syscall::process::getgid().as_raw(),
        )
    }

    /// The account files of a machine where the test's own user is
    /// `tester`, and -- where `ranged` -- has a range of each kind.
    struct Files {
        passwd: String,
        subid: String,
    }

    impl Files {
        fn of(ranged: bool) -> Self {
            let (uid, gid) = own();
            Self {
                passwd: format!("tester:x:{uid}:{gid}::/:/bin/sh\n"),
                subid: if ranged {
                    format!("tester:{FIRST}:65536\n")
                } else {
                    String::new()
                },
            }
        }

        fn texts(&self) -> Texts<'_> {
            Texts {
                nsswitch: "",
                passwd: &self.passwd,
                subuid: &self.subid,
                subgid: &self.subid,
            }
        }
    }

    /// Whether a namespace is the test's own, which the tests take as the
    /// machine's first: a build machine runs them in the machine's first,
    /// the gate in a namespace of its own, whose parent no process in it
    /// can name (`NS_GET_PARENT`'s `EPERM`). The program asks the kernel's
    /// number for the first (`atomos_syscall::namespace::initial`, held by
    /// that crate's tests).
    fn initial(namespace: BorrowedFd<'_>) -> Result<bool, Errno> {
        let own = atomos_syscall::fs::stat("/proc/self/ns/user")?;
        let asked = atomos_syscall::fs::fstat(namespace)?;
        Ok((asked.st_dev, asked.st_ino) == (own.st_dev, own.st_ino))
    }

    /// The machine as the program reads it, with `files`.
    fn machine(files: &Files) -> Machine<'_> {
        Machine {
            texts: files.texts(),
            processes: Path::new("/proc"),
            initial: &initial,
        }
    }

    /// A call of `Map` for `ids` and `extents`, as a client writes it.
    fn map(ids: Ids, extents: &[Extent]) -> Vec<u8> {
        request::call(ids, extents).json()
    }

    /// `messages`, each with its descriptors, sent to an instance served on
    /// `machine` within `patience`: what it ended with, and every reply it
    /// sent.
    fn exchanged(
        machine: &Machine<'_>,
        messages: Vec<(Vec<u8>, Vec<OwnedFd>)>,
        patience: Duration,
    ) -> (Result<(), Error>, Vec<Reply>) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let mut client = Connection::new(ours, LIMIT, Descriptors::Refused);
        for (message, descriptors) in messages {
            client.send(&message, descriptors);
            while !client.flush().expect("sent") {}
        }
        // No confinement: the test's threads are not the instance's.
        let unconfined = |_: Caller| Ok::<(), layers::Error>(());
        let ended = served(theirs, machine, &unconfined, patience);
        let mut replies = Vec::new();
        loop {
            // Every message the instance sends is a reply: a call would end
            // the draining, and the test's count of replies with it.
            while let Some(Received {
                message: Message::Reply(reply),
                ..
            }) = client.received().expect("a message")
            {
                replies.push(reply);
            }
            // An instance that ended before it read all that was sent --
            // a caller refused before the call -- ends the connection with
            // `ECONNRESET` once its replies are read (unix(7)).
            let filled = client.fill();
            if matches!(
                filled,
                Ok(Filled::Ended | Filled::Waiting)
                    | Err(connection::Error::Socket(Errno::CONNRESET))
            ) {
                break;
            }
            assert!(matches!(filled, Ok(Filled::Read)), "read: {filled:?}");
        }
        (ended, replies)
    }

    /// [`exchanged`] of one call of `Map` with `descriptors`: what the
    /// instance ended with, and its one reply.
    fn asked(
        machine: &Machine<'_>,
        ids: Ids,
        extents: &[Extent],
        descriptors: Vec<OwnedFd>,
    ) -> (Result<(), Error>, Reply) {
        let (ended, mut replies) = exchanged(
            machine,
            vec![(map(ids, extents), descriptors)],
            Timeout::Answer.duration(),
        );
        assert_eq!(replies.len(), 1, "{replies:?}");
        (ended, replies.remove(0))
    }

    /// The refusal `ended` and `reply` say, which must be one.
    fn refusal((ended, reply): (Result<(), Error>, Reply)) -> Refusal {
        let said = Refusal::of(&reply);
        assert!(
            matches!(&ended, Err(Error::Refused(refusal)) if *refusal == said),
            "not refused as said: {ended:?}, {reply:?}"
        );
        said
    }

    /// The extent of the caller's own id of `ids` at 0 inside.
    fn own_id(ids: Ids) -> Extent {
        let (uid, gid) = own();
        Extent {
            inside: 0,
            outside: match ids {
                Ids::Users => uid,
                Ids::Groups => gid,
            },
            count: 1,
        }
    }

    /// A child of the test's in user namespaces of its own, `depth` of
    /// them one in the other, made by util-linux's `unshare` -- each but
    /// the last mapped to the test's own user, as the kernel makes a
    /// namespace only for a user its parent maps: known by its pidfd, and
    /// ended by it as the test ends.
    struct Namespaced {
        child: Child,
        process: OwnedFd,
    }

    impl Namespaced {
        /// The child started, and waited for until its namespaces are
        /// made: it says so once the last `unshare` made its own.
        fn started(depth: usize) -> Self {
            let mut arguments: Vec<&str> = Vec::new();
            for layer in 1..=depth {
                arguments.extend(["unshare", "--user"]);
                if layer < depth {
                    arguments.push("--map-current-user");
                }
                arguments.push("--");
            }
            arguments.extend(["sh", "-c", "echo made; exec sleep 60"]);
            let mut child = atomos_testkit::run::command(arguments[0])
                .args(&arguments[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .expect("unshare started");
            let pid = Pid::from_child(child.id()).expect("a child's ID");
            let process = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
            let output = child.stdout.take().expect("its output");
            let mut said = String::new();
            watched(process.as_fd(), Timeout::Start, || {
                BufReader::new(output).read_line(&mut said)
            })
            .expect("watched")
            .expect("read");
            assert_eq!(said, "made\n", "the namespace was not made");
            Self { child, process }
        }

        /// A pidfd of the process that runs in the last namespace: each
        /// `unshare` executes the next, and `sh` becomes `sleep`, in one
        /// process.
        fn pidfd(&self) -> OwnedFd {
            self.process.try_clone().expect("a pidfd")
        }

        /// Its file `name` beneath `/proc/<pid>`.
        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(format!("/proc/{}/{name}", self.child.id())).expect(name)
        }
    }

    impl Drop for Namespaced {
        fn drop(&mut self) {
            let _ended = pidfd_send_signal(&self.process, Signal::KILL);
            let _reaped = self.child.wait();
        }
    }

    /// Verifies: REQ-ENV-9, REQ-ENV-30, REQ-ENV-44. Technique: scenario. Oracle:
    /// observation.
    ///
    /// A map of the caller's own id is written into a namespace of theirs,
    /// a groups map after `setgroups` is denied, and a map is written once:
    /// the successful path for each kind, then each kind again, read in the
    /// kernel's `uid_map`, `gid_map` and `setgroups` of the process
    /// (`user_namespaces(7)`).
    #[test]
    fn the_caller_s_own_id_is_mapped_once_into_a_namespace_of_theirs() {
        let files = Files::of(true);
        let machine = machine(&files);
        let child = Namespaced::started(1);
        let (uid, gid) = own();
        for ids in Ids::ALL {
            let (ended, reply) = asked(&machine, ids, &[own_id(ids)], vec![child.pidfd()]);
            assert!(ended.is_ok(), "{ended:?}");
            assert!(
                reply.error.is_none() && reply.parameters.is_empty(),
                "{reply:?}"
            );
        }
        let map = |file: &str| {
            child
                .read(file)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(map("uid_map"), format!("0 {uid} 1"));
        assert_eq!(map("gid_map"), format!("0 {gid} 1"));
        assert_eq!(child.read("setgroups"), "deny\n");
        for ids in Ids::ALL {
            assert_eq!(
                refusal(asked(&machine, ids, &[own_id(ids)], vec![child.pidfd()])),
                Refusal::Mapped
            );
        }
    }

    /// Verifies: REQ-ENV-30. Technique: partition, fault-injection. Oracle:
    /// observation.
    ///
    /// An extent neither the caller's own id nor in their range is refused
    /// before anything is written, and a range the kernel will not map for
    /// a writer without the capabilities is said as the kernel's refusal of
    /// the write: another's id; and the caller's range, asked of an
    /// instance that, being the test, holds no `CAP_SETUID` -- the
    /// kernel's `EPERM` (`new_idmap_permitted`), and the map left empty.
    #[test]
    fn an_extent_not_the_caller_s_is_refused_and_the_kernel_s_refusal_is_said() {
        let files = Files::of(true);
        let machine = machine(&files);
        let child = Namespaced::started(1);
        let (uid, _) = own();
        let another = Extent {
            inside: 0,
            outside: uid.wrapping_add(1).max(1),
            count: 1,
        };
        assert_eq!(
            refusal(asked(&machine, Ids::Users, &[another], vec![child.pidfd()])),
            Refusal::Extent {
                index: 0,
                fault: ExtentFault::Unowned
            }
        );
        let range = Extent {
            inside: 0,
            outside: FIRST,
            count: 65536,
        };
        assert_eq!(
            refusal(asked(&machine, Ids::Users, &[range], vec![child.pidfd()])),
            Refusal::Kernel {
                step: Step::Write,
                errno: Errno::PERM
            }
        );
        assert_eq!(child.read("uid_map"), "");
    }

    /// Verifies: REQ-ENV-30. Technique: partition. Oracle: observation.
    ///
    /// Only a namespace of the caller's that is a direct child of the
    /// machine's first is mapped: a namespace in another of the caller's (a
    /// grandchild), and the first itself (the test's own process's: root's
    /// on a build machine, the gate's beneath it), as `ioctl_ns(2)`'s
    /// `NS_GET_OWNER_UID` and `NS_GET_PARENT` answer for them.
    #[test]
    fn a_grandchild_namespace_and_the_machine_s_first_are_refused() {
        let files = Files::of(true);
        let machine = machine(&files);
        let grandchild = Namespaced::started(2);
        assert_eq!(
            refusal(asked(
                &machine,
                Ids::Users,
                &[own_id(Ids::Users)],
                vec![grandchild.pidfd()]
            )),
            Refusal::Nested
        );
        let pid = Pid::from_child(std::process::id()).expect("this process");
        let this = pidfd_open(pid, PidfdFlags::empty()).expect("this process's pidfd");
        assert!(
            matches!(
                refusal(asked(
                    &machine,
                    Ids::Users,
                    &[own_id(Ids::Users)],
                    vec![this]
                )),
                Refusal::Foreign { .. } | Refusal::Nested
            ),
            "the test's own namespace is refused: the machine's first, root's, or the \
             gate's, whose parent is none the instance may name"
        );
    }

    /// Verifies: REQ-ENV-30. Technique: partition. Oracle: specification.
    ///
    /// The call's one descriptor names a live process by a pidfd, or
    /// nothing is judged: none, two, a descriptor of a file, and a pidfd of
    /// a process ended and reaped -- the kernel's fdinfo of a pidfd
    /// (`Pid:`, `-1` once the process is reaped).
    #[test]
    fn the_process_is_one_live_pidfd_or_nothing_is_judged() {
        let files = Files::of(true);
        let machine = machine(&files);
        let extents = [own_id(Ids::Users)];
        assert_eq!(
            refusal(asked(&machine, Ids::Users, &extents, Vec::new())),
            Refusal::NoProcess { passed: 0 }
        );
        let null = || OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"));
        assert_eq!(
            refusal(asked(&machine, Ids::Users, &extents, vec![null(), null()])),
            Refusal::NoProcess { passed: 2 }
        );
        assert_eq!(
            refusal(asked(&machine, Ids::Users, &extents, vec![null()])),
            Refusal::NotAProcess
        );
        let mut ended = atomos_testkit::run::command("true")
            .spawn()
            .expect("true started");
        let pid = Pid::from_child(ended.id()).expect("a child's ID");
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
        ended.wait().expect("reaped");
        assert_eq!(
            refusal(asked(&machine, Ids::Users, &extents, vec![pidfd])),
            Refusal::Gone
        );
    }

    /// Verifies: REQ-ENV-9, REQ-ENV-10. Technique: partition. Oracle:
    /// specification.
    ///
    /// A caller with no range recorded is refused before the call is read;
    /// one that asks what the service does not answer is told so; its info
    /// is answered before its map. The classes of the exchange: no range;
    /// `GetInfo` then a `Map` of no descriptor; a method of the interface
    /// it lacks, one of another interface; parameters that are not `Map`'s;
    /// a reply where a call belongs; silence -- held to the Varlink service
    /// interface's errors (varlink.org's `org.varlink.service`) and the
    /// interface's description.
    #[test]
    fn what_is_not_a_call_of_map_is_answered_as_the_interface_says_and_ends_the_instance() {
        let unranged = Files::of(false);
        let (ended, reply) = asked(
            &machine(&unranged),
            Ids::Users,
            &[own_id(Ids::Users)],
            Vec::new(),
        );
        assert!(
            matches!(refusal((ended, reply)), Refusal::Unrecorded { .. }),
            "no range"
        );
        let files = Files::of(true);
        let machine = machine(&files);
        let patience = Timeout::Answer.duration();
        let info = br#"{"method":"org.varlink.service.GetInfo"}"#.to_vec();
        let (ended, replies) = exchanged(
            &machine,
            vec![
                (info, Vec::new()),
                (map(Ids::Users, &[own_id(Ids::Users)]), Vec::new()),
            ],
            patience,
        );
        assert_eq!(replies.len(), 2, "{replies:?}");
        assert_eq!(
            replies[0].parameters.get("product"),
            Some(&atomos_json::Value::String("atomos-idmap".to_owned()))
        );
        assert!(matches!(
            ended,
            Err(Error::Refused(Refusal::NoProcess { passed: 0 }))
        ));
        for (method, error) in [
            (
                "de.ts13.atomos.IdMap.Unmap",
                "org.varlink.service.MethodNotFound",
            ),
            (
                "org.example.Other.Map",
                "org.varlink.service.InterfaceNotFound",
            ),
        ] {
            let call = format!(r#"{{"method":"{method}"}}"#).into_bytes();
            let (ended, replies) = exchanged(&machine, vec![(call, Vec::new())], patience);
            assert_eq!(replies[0].error.as_deref(), Some(error), "{method}");
            assert!(
                matches!(&ended, Err(Error::Called { method: called }) if called == method),
                "{ended:?}"
            );
        }
        let wrong = format!(r#"{{"method":"{MAP}","parameters":{{"ids":"persons"}}}}"#);
        let (ended, replies) =
            exchanged(&machine, vec![(wrong.into_bytes(), Vec::new())], patience);
        assert_eq!(
            replies[0].error.as_deref(),
            Some("org.varlink.service.InvalidParameter")
        );
        assert!(matches!(ended, Err(Error::Called { .. })), "{ended:?}");
        let reply = br#"{"parameters":{}}"#.to_vec();
        let (ended, replies) = exchanged(&machine, vec![(reply, Vec::new())], patience);
        assert_eq!(replies.len(), 0, "no reply");
        assert!(
            matches!(
                ended,
                Err(Error::Varlink(connection::Error::Unexpected("reply")))
            ),
            "{ended:?}"
        );
        // A peer that says nothing, with no patience at all: ended at once.
        let (ended, _) = exchanged(&machine, Vec::new(), Duration::ZERO);
        assert!(matches!(ended, Err(Error::Varlink(_))), "{ended:?}");
    }

    /// A stand-in for `/proc` beneath a directory of the test's: the
    /// descriptors' information the kernel's own (`self`, a link to
    /// `/proc/self`), and the directory of the process `pid` holding
    /// `status` and, where given, `ns/user` -- a link to `user`, or a file
    /// where that is none. Without `status`, no `self` either: the
    /// information of no descriptor can be read.
    fn processes(pid: u32, status: Option<&str>, user: Option<&Path>) -> tempfile::TempDir {
        let place = tempfile::tempdir().expect("a place");
        let Some(status) = status else {
            return place;
        };
        std::os::unix::fs::symlink("/proc/self", place.path().join("self")).expect("linked");
        let process = place.path().join(pid.to_string());
        std::fs::create_dir_all(process.join("ns")).expect("made");
        std::fs::write(process.join("status"), status).expect("written");
        match user {
            Some(link) => {
                std::os::unix::fs::symlink(link, process.join("ns/user")).expect("linked");
            }
            None => std::fs::write(process.join("ns/user"), "").expect("written"),
        }
        place
    }

    /// What an instance refuses of a map of the caller's own user id in
    /// `child`'s namespace, on a machine whose `/proc` is
    /// [`processes`]`(status, user)`, its first namespace told by
    /// `initial`.
    fn refused_on(
        child: &Namespaced,
        status: Option<&str>,
        user: Option<&Path>,
        initial: &dyn Fn(BorrowedFd<'_>) -> Result<bool, Errno>,
    ) -> Refusal {
        let files = Files::of(true);
        let place = processes(child.child.id(), status, user);
        let machine = Machine {
            texts: files.texts(),
            processes: place.path(),
            initial,
        };
        refusal(asked(
            &machine,
            Ids::Users,
            &[own_id(Ids::Users)],
            vec![child.pidfd()],
        ))
    }

    /// Verifies: REQ-ENV-30. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// Every id of the process is the caller's, and what the kernel shows
    /// of it is read or the map refused, never guessed, through a stand-in
    /// for `/proc`: a process of another's group; a status of no group
    /// line; a namespace that is no namespace; a namespace whose parent
    /// cannot be told the first or not; a process whose namespace is gone;
    /// a descriptor whose information cannot be read -- proc(5)'s `status`
    /// and fdinfo, and `ioctl_ns(2)`.
    #[test]
    fn a_process_of_another_s_ids_and_what_cannot_be_read_of_it_are_refused() {
        let (uid, gid) = own();
        let child = Namespaced::started(1);
        let users = format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n");
        let other = gid.wrapping_add(1);
        assert_eq!(
            refused_on(
                &child,
                Some(&format!("{users}Gid:\t{gid}\t{other}\t{gid}\t{gid}\n")),
                None,
                &initial
            ),
            Refusal::Stranger {
                ids: Ids::Groups,
                real: gid,
                effective: other,
                saved: gid
            }
        );
        assert!(matches!(
            refused_on(&child, Some(&users), None, &initial),
            Refusal::Kernel {
                step: Step::Read,
                ..
            }
        ));
        let status = format!("{users}Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n");
        assert!(matches!(
            refused_on(&child, Some(&status), None, &initial),
            Refusal::Kernel {
                step: Step::Owner,
                ..
            }
        ));
        let namespace = format!("/proc/{}/ns/user", child.child.id());
        assert_eq!(
            refused_on(&child, Some(&status), Some(Path::new(&namespace)), &|_| {
                Err(Errno::IO)
            }),
            Refusal::Kernel {
                step: Step::Parent,
                errno: Errno::IO
            }
        );
        assert_eq!(
            refused_on(
                &child,
                Some(&status),
                Some(Path::new("/nonexistent")),
                &initial
            ),
            Refusal::Gone
        );
        assert_eq!(
            refused_on(&child, None, None, &initial),
            Refusal::Kernel {
                step: Step::Read,
                errno: Errno::NOENT
            }
        );
    }

    /// Verifies: REQ-ENV-30. Technique: fault-injection, a stand-in for
    /// `/proc`. Oracle: proc(5) -- `ProtectProc=invisible` hides another's
    /// process from the instance, and a pidfd is readable once its process
    /// ended.
    ///
    /// A live process whose directory the instance does not see is one the
    /// caller may not show it; one that has ended, not yet reaped, is gone.
    #[test]
    fn a_process_hidden_from_the_instance_or_ended_is_refused() {
        let child = Namespaced::started(1);
        // A live process whose directory the instance does not see, as
        // `ProtectProc=invisible` hides another's: the kernel's own
        // descriptors' information, and no directory of the process.
        let hidden = tempfile::tempdir().expect("a place");
        std::os::unix::fs::symlink("/proc/self", hidden.path().join("self")).expect("linked");
        let files = Files::of(true);
        let machine = Machine {
            texts: files.texts(),
            processes: hidden.path(),
            initial: &initial,
        };
        assert_eq!(
            refusal(asked(
                &machine,
                Ids::Users,
                &[own_id(Ids::Users)],
                vec![child.pidfd()]
            )),
            Refusal::Unseen
        );
        // One that has ended, not yet reaped: its number still named, its
        // pidfd readable.
        let mut ended = atomos_testkit::run::command("true")
            .spawn()
            .expect("true started");
        let pid = Pid::from_child(ended.id()).expect("a child's ID");
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
        let patience = atomos_syscall::time::Timespec {
            tv_sec: i64::try_from(Timeout::Start.duration().as_secs()).expect("seconds"),
            tv_nsec: 0,
        };
        let mut ending = [atomos_syscall::event::PollFd::new(
            &pidfd,
            atomos_syscall::event::PollFlags::IN,
        )];
        assert_eq!(
            atomos_syscall::event::poll(&mut ending, Some(&patience)),
            Ok(1),
            "true ended"
        );
        assert_eq!(
            refusal(asked(
                &machine,
                Ids::Users,
                &[own_id(Ids::Users)],
                vec![pidfd]
            )),
            Refusal::Gone
        );
        ended.wait().expect("reaped");
    }

    /// Verifies: REQ-ENV-9, REQ-ENV-40. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// An instance that cannot be confined serves nothing, and says so as
    /// its own fault: the program's own `serve`, called in a test harness
    /// of many threads, which `atomos_confinement::layers::single_threaded`
    /// refuses -- the layer's refusal, and no reply: the client reads the
    /// connection's end, waiting for it, since a program another test of
    /// the harness starts holds a copy of the instance's end until it
    /// executes.
    #[test]
    fn an_instance_that_cannot_be_confined_serves_nothing() {
        let files = Files::of(true);
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let ended = serve(theirs, &machine(&files));
        assert!(matches!(ended, Err(Error::Unconfined(_))), "{ended:?}");
        assert_eq!(
            atomos_error::Sided::side(&ended.expect_err("unconfined")),
            atomos_error::Side::Own
        );
        let mut first = [0_u8; 1];
        let read = std::io::Read::read(&mut &ours, &mut first).map_err(|error| error.kind());
        assert_eq!(read, Ok(0), "no reply, the end");
    }

    /// Verifies: REQ-ENV-30. Technique: partition -- each answer the
    /// kernel can give where the instance opens a process's directory,
    /// asks a namespace's parent, opens and reads a file beneath the
    /// directory. Oracle: specification -- proc(5), `pidfd_open(2)` and
    /// `ioctl_ns(2)`: a process ended is gone whatever was opened, a live one
    /// without a directory is unseen, `EPERM` of `NS_GET_PARENT` a namespace
    /// nested, a process gone takes its files with it, and anything else
    /// the kernel's refusal of that step.
    #[test]
    fn each_answer_of_the_kernel_about_a_process_is_its_own_refusal() {
        let directory = || -> Result<OwnedFd, Errno> {
            Ok(std::fs::File::open("/dev/null").expect("/dev/null").into())
        };
        assert_eq!(super::seen(directory(), true).err(), Some(Refusal::Gone));
        assert_eq!(
            super::seen(Err(Errno::ACCESS), true).err(),
            Some(Refusal::Gone)
        );
        assert!(super::seen(directory(), false).is_ok());
        assert_eq!(
            super::seen(Err(Errno::NOENT), false).err(),
            Some(Refusal::Unseen)
        );
        assert_eq!(
            super::seen(Err(Errno::ACCESS), false).err(),
            Some(Refusal::Kernel {
                step: Step::OpenProcess,
                errno: Errno::ACCESS
            })
        );
        assert_eq!(super::parentless(Errno::PERM), Refusal::Nested);
        assert_eq!(
            super::parentless(Errno::IO),
            Refusal::Kernel {
                step: Step::Parent,
                errno: Errno::IO
            }
        );
        for gone in [Errno::SRCH, Errno::NOENT] {
            assert_eq!(super::unopened(gone), Refusal::Gone);
        }
        assert_eq!(
            super::unopened(Errno::ACCESS),
            Refusal::Kernel {
                step: Step::Read,
                errno: Errno::ACCESS
            }
        );
        assert_eq!(super::unread(Ok(3)), Ok(()));
        assert_eq!(super::unread(Err(Errno::SRCH.into())), Err(Refusal::Gone));
        assert_eq!(
            super::unread(Err(Errno::IO.into())),
            Err(Refusal::Kernel {
                step: Step::Read,
                errno: Errno::IO
            })
        );
        assert_eq!(
            super::unread(Err(std::io::Error::other("no number"))),
            Err(Refusal::Kernel {
                step: Step::Read,
                errno: Errno::IO
            })
        );
    }

    /// Verifies: REQ-ENV-30. Technique: partition -- each refusal
    /// `atomos-peer` can give the instance's admission. Oracle:
    /// specification (decision 0325 point 7): a caller the rule does not
    /// admit -- root -- is refused as the interface's `Administrator`, said
    /// to the peer and the peer's side; a caller the kernel could not name
    /// is the instance's own failure, said to nobody.
    #[test]
    fn a_caller_not_admitted_is_refused_and_one_not_named_is_the_instance_s_failure() {
        use atomos_error::{Side, Sided as _};
        let root = super::unadmitted(atomos_peer::Refusal::Unadmitted {
            uid: 0,
            pid: None,
            why: "root".to_owned(),
        });
        assert!(
            matches!(root, Error::Refused(Refusal::Administrator)),
            "{root:?}"
        );
        assert_eq!(root.side(), Side::Peer);
        let unnamed = super::unadmitted(atomos_peer::Refusal::Gone);
        assert!(
            matches!(unnamed, Error::Caller(atomos_peer::Refusal::Gone)),
            "{unnamed:?}"
        );
        assert_eq!(unnamed.side(), Side::Own);
        let called = Error::Called {
            method: "org.example.Other".to_owned(),
        };
        assert_eq!(called.side(), Side::Peer);
        // The refusal said to the peer, which reads it as sent.
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(theirs, LIMIT, Descriptors::Taken);
        let answered = super::answered(&mut connection, root);
        assert!(matches!(
            answered,
            Err(Error::Refused(Refusal::Administrator))
        ));
        // Any other error is the instance's to return, said to nobody.
        let (_, unheard) = UnixStream::pair().expect("a pair");
        let mut unheard = Connection::new(unheard, LIMIT, Descriptors::Taken);
        assert!(matches!(
            super::answered(
                &mut unheard,
                Error::Called {
                    method: "org.example.Other".to_owned(),
                },
            ),
            Err(Error::Called { .. })
        ));
        drop(connection);
        let mut client = Connection::new(ours, LIMIT, Descriptors::Refused);
        while client.received().expect("a message").is_none() {
            assert_eq!(client.fill().expect("read"), Filled::Read);
        }
    }

    /// Verifies: REQ-ENV-9. Technique: fault-injection -- a peer gone
    /// before it called. Oracle: specification: an instance whose peer
    /// ended the connection unasked ends too, with the exchange's end as
    /// the peer's, writing nothing.
    #[test]
    fn a_peer_gone_before_its_call_ends_the_instance() {
        use atomos_error::{Side, Sided as _};
        let files = Files::of(true);
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        drop(ours);
        let unconfined = |_: Caller| Ok::<(), layers::Error>(());
        let ended = served(
            theirs,
            &machine(&files),
            &unconfined,
            Timeout::Answer.duration(),
        );
        assert!(
            matches!(ended, Err(Error::Varlink(connection::Error::Ended))),
            "{ended:?}"
        );
        assert_eq!(ended.expect_err("ended").side(), Side::Peer);
    }

    /// Verifies: REQ-ENV-30. Technique: example. Oracle: specification:
    /// what an instance reads of the machine says itself in its debugging
    /// form, the first namespace's test, a function, left out.
    #[test]
    fn the_machine_an_instance_reads_says_itself() {
        let files = Files::of(true);
        let said = format!("{:?}", machine(&files));
        assert!(
            said.starts_with("Machine {") && said.contains("processes: \"/proc\""),
            "{said}"
        );
    }
}
