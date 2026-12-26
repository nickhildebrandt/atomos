// SPDX-License-Identifier: Apache-2.0

//! `atomos-holder`'s three roles, each a unit's (decision 0127,
//! Consequences): [`hold`], the guard Leases held with the network and no
//! privilege, ticked on the boot clock's timer and pinging systemd's
//! watchdog; [`serve_fence`], the fence that stops a workload, with no
//! network; and [`stop`], what the holding unit runs once it stopped --
//! however it stopped, its watchdog's kill among the ways -- to have the
//! fence stop every pod it recorded as guarded.
//!
//! The holding process waits on one `epoll(7)` set: its timer
//! (`timerfd` of `CLOCK_BOOTTIME`, set to the moment [`Holder::next`]
//! names), the answers of its one thread that asks the API -- so that a
//! request the API is slow to answer never holds a tick back past the
//! watchdog -- and its word to stop. A fence, a local socket's answer bound
//! by the holder's margin, it waits for itself.

use std::collections::VecDeque;
use std::io::{Read, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::tls::{self, Uninterrupted};
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_kubernetes::node::Node;
use atomos_kubernetes::object::{self, Object};
use atomos_kubernetes::pod::{Pod, Uid};
use atomos_kubernetes::{Client, lease};
use atomos_replication::clock::Moment;
use atomos_replication::timing::Timing;
use atomos_secret::credential;
use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
use atomos_syscall::signal::{Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd};
use atomos_syscall::system::{RebootCommand, reboot};
use atomos_syscall::time::{
    self, ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::fence::{Fenced, Pods, REQUEST_LENGTH, Reply, Request, Unanswered};
use crate::guard;
use crate::held::{Ask, Effect, Holder, Key};

/// The holding unit's directory under `/run`, gone once the unit stopped.
pub const RUNTIME: &str = "/run/atomos-holder";

/// Where the holding process records each pod it guards, a file named by
/// its uid that holds the pod's path: what its unit's stop has the fence
/// stop, and what its next run fences again until the API says each pod
/// is gone -- kept past a run (`RuntimeDirectoryPreserve=yes`).
pub const GUARDED: &str = "/run/atomos-holder/guarded";

/// Where the fence listens: a stream socket systemd makes for it, the
/// holding process's account's alone, and accepts each connection on --
/// the fence started for it alone, in a namespace made as it starts.
pub const FENCE_SOCKET: &str = "/run/atomos-holder-fence";

/// How long a request of the API's is given, its answer whole: two seconds,
/// the review's request timeout (replication-review §2.4.2), which the
/// standard timing's tolerated outage of almost seven seconds rides out
/// twice and more.
pub const ANSWERED_WITHIN: Duration = Duration::from_secs(2);

/// How long the fence is given besides the stop asked of it: its start for
/// the connection, the request read and the reply -- a thaw whole, and a
/// fence past its deadline, by which it stopped its pods or reset the
/// machine. Half the watchdog's interval: below the interval less a tick's
/// period, the most that may have passed since the last ping, so that a
/// fence slow to start does not cost the holding process its watchdog
/// while it promotes.
pub const ASKED_WITHIN: Duration = match TIMING.watchdog.checked_div(2) {
    Some(half) => half,
    None => Duration::ZERO,
};

/// The boot clock: how long the machine has been up, the time suspended
/// included -- the one clock a belief rests on.
#[must_use]
pub fn boot_clock() -> Moment {
    // The kernel reads CLOCK_BOOTTIME for every process, and only a clock
    // it does not know fails; a machine whose kernel did not know it would
    // read nought, and hold nothing it believes long.
    let read = time::clock_gettime(ClockId::Boottime).unwrap_or(Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    });
    Moment::since_boot(Duration::new(
        u64::try_from(read.tv_sec).unwrap_or(0),
        u32::try_from(read.tv_nsec).unwrap_or(0),
    ))
}

/// The API, as the holding process asks it.
pub trait Api: Send {
    /// The object or list at `path`.
    ///
    /// # Errors
    ///
    /// The client's [`atomos_kubernetes::Error`].
    fn get(&self, path: &str) -> Result<Vec<u8>, atomos_kubernetes::Error>;

    /// `body` written over the object at `path`.
    ///
    /// # Errors
    ///
    /// The client's [`atomos_kubernetes::Error`].
    fn replace(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, atomos_kubernetes::Error>;
}

impl Api for Client {
    fn get(&self, path: &str) -> Result<Vec<u8>, atomos_kubernetes::Error> {
        Client::get(self, path)
    }

    fn replace(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, atomos_kubernetes::Error> {
        Client::replace(self, path, body)
    }
}

/// What came of an [`Ask`].
#[derive(Debug)]
pub enum Answered {
    /// The guard Leases.
    Leases(Result<Vec<Object>, String>),
    /// A write of a Lease: the Lease after it, or whether it was surely not
    /// made ([`atomos_kubernetes::Error::rejected`]).
    Written {
        /// The Lease.
        key: Key,
        /// When it was asked for.
        sent: Moment,
        /// What came of it.
        read: Result<Vec<Object>, bool>,
    },
    /// A pod: none where the API has none.
    Pod {
        /// The Lease that guards it.
        key: Key,
        /// What came of it.
        read: Result<Option<Pod>, String>,
    },
    /// A pod not there yet when it was fenced: the one at its path now.
    Lingering {
        /// Its uid.
        uid: Uid,
        /// What came of it.
        read: Result<Option<Pod>, String>,
    },
    /// A pod's release.
    Released {
        /// The Lease that guards it.
        key: Key,
        /// What came of it.
        read: Result<(), String>,
    },
    /// A node.
    Node {
        /// Its name.
        name: String,
        /// What came of it.
        read: Result<Node, String>,
    },
}

/// `ask` made of `api`, and what came of it.
#[must_use]
pub fn answered(ask: Ask, api: &dyn Api) -> Answered {
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    match ask {
        Ask::Leases => Answered::Leases(
            api.get(&lease::labelled(guard::LABEL))
                .map_err(|error| said(&error))
                .and_then(|body| object::read(&body).map_err(|error| said(&error))),
        ),
        Ask::Write {
            key,
            sent,
            path,
            body,
        } => Answered::Written {
            key,
            sent,
            read: match api.replace(&path, &body) {
                Ok(written) => object::read(&written).map_err(|_| false),
                Err(error) => Err(error.rejected()),
            },
        },
        Ask::Pod { key, path } => Answered::Pod {
            key,
            read: pod_at(&path, api).map_err(|error| said(&error)),
        },
        Ask::Lingering { uid, path } => Answered::Lingering {
            uid,
            read: pod_at(&path, api).map_err(|error| said(&error)),
        },
        Ask::Release { key, path, body } => Answered::Released {
            key,
            read: api
                .replace(&path, &body)
                .map(|_| ())
                .map_err(|error| said(&error)),
        },
        Ask::Node { name } => Answered::Node {
            read: api
                .get(&atomos_kubernetes::node::path(&name))
                .map_err(|error| said(&error))
                .and_then(|body| object::read(&body).map_err(|error| said(&error)))
                .and_then(|objects| match objects.first() {
                    Some(object) => Node::of(object).map_err(|error| said(&error)),
                    None => Err("no node was answered".to_owned()),
                }),
            name,
        },
    }
}

/// Why the pod a listing asks for could not be read.
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// The API failed it.
    #[error("the API failed the pod's read")]
    Failed(#[source] atomos_kubernetes::Error),
    /// What the API answered is no object.
    #[error("the API's answer could not be read")]
    Garbled(#[from] object::Error),
    /// The object the API answered is no pod.
    #[error("the object the API answered is no pod")]
    Unlike(#[from] atomos_kubernetes::pod::Error),
    /// The API answered some number of objects but one.
    #[error("{0} objects where one pod was asked for")]
    Count(usize),
}

/// The pod at `path`: none where the API has none, or why it could not be
/// read.
fn pod_at(path: &str, api: &dyn Api) -> Result<Option<Pod>, Unread> {
    match api.get(path) {
        Ok(body) => {
            let mut objects = object::read(&body)?;
            match objects.len() {
                1 => Ok(Some(Pod::of(objects.remove(0))?)),
                count => Err(Unread::Count(count)),
            }
        }
        Err(error) if error.absent() => Ok(None),
        Err(error) => Err(Unread::Failed(error)),
    }
}

/// `answered` handed to `holder` at `now`: what it does next.
#[must_use]
pub fn handed(
    holder: &mut Holder,
    answered: Answered,
    clocks: (Moment, jiff::Timestamp),
) -> Vec<Effect> {
    match answered {
        Answered::Leases(read) => holder.leases(read, clocks),
        Answered::Written { key, sent, read } => holder.written(&key, sent, read, clocks),
        Answered::Pod { key, read } => holder.pod(&key, read),
        Answered::Lingering { uid, read } => holder.lingered(&uid, read),
        Answered::Released { key, read } => holder.released(&key, read),
        Answered::Node { name, read } => {
            holder.node(&name, read);
            Vec::new()
        }
    }
}

/// The fence, as the holding process and its unit's stop ask it.
pub trait Fence {
    /// `request` made: the fence's reply, or why none came.
    ///
    /// # Errors
    ///
    /// Why no reply came: the socket not reached, the request not sent, or
    /// no answer in time -- a fence not confirmed resets the machine, and
    /// answers nothing.
    fn ask(&mut self, request: &Request) -> Result<Reply, Unanswered>;
}

/// The fence's socket, connected to for each request.
#[derive(Debug)]
pub struct FenceSocket {
    path: PathBuf,
    within: Duration,
}

impl FenceSocket {
    /// The fence listening at `path`, given `within` to answer a thaw, and
    /// a fence past its deadline.
    #[must_use]
    pub fn new(path: &Path, within: Duration) -> Self {
        Self {
            path: path.to_owned(),
            within,
        }
    }
}

impl Fence for FenceSocket {
    fn ask(&mut self, request: &Request) -> Result<Reply, Unanswered> {
        let within = match request {
            Request::Fence { deadline, .. } => deadline
                .saturating_sub(boot_clock().uptime())
                .saturating_add(self.within),
            Request::Thaw(_) => self.within,
        };
        let connection = UnixStream::connect(&self.path).map_err(Unanswered::Unreached)?;
        // The whole exchange within the fence's time, each read and write
        // of it too.
        let mut connection = Uninterrupted::new(connection, within);
        connection.set_deadline(Instant::now().checked_add(within));
        // The request whole, then the end of it: the fence reads to the end.
        connection
            .write_all(&request.written())
            .and_then(|()| connection.get_ref().shutdown(std::net::Shutdown::Write))
            .map_err(Unanswered::Unsent)?;
        let reply = bounded(&mut connection, 1).map_err(|error| {
            if error.kind() == std::io::ErrorKind::TimedOut {
                Unanswered::Late(within)
            } else {
                Unanswered::Broken(error)
            }
        })?;
        Reply::read(&reply).map_err(Unanswered::Unreadable)
    }
}

/// What the fence answered, or why it did not, as the journal says it.
fn fence_said(reply: &Result<Reply, Unanswered>) -> String {
    match reply {
        Ok(reply) => format!("the fence answered {reply:?}"),
        Err(why) => atomos_error::said(why),
    }
}

/// What `connection` says to its end, `most` bytes and one more at most:
/// one more is enough to tell a record too long.
fn bounded(connection: &mut impl Read, most: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut read = Vec::with_capacity(most + 1);
    connection
        .take(u64::try_from(most + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut read)?;
    Ok(read)
}

/// `span` as the kernel reads one.
fn timespec(span: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(span.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(span.subsec_nanos()),
    }
}

/// What the holding process does besides deciding: the journal, the
/// records of the pods it guards, systemd's watchdog, the fence.
pub struct World<'a> {
    /// The fence.
    pub fence: &'a mut dyn Fence,
    /// systemd.
    pub supervisor: &'a mut dyn Supervisor,
    /// Where each guarded pod is recorded.
    pub guarded: &'a Path,
    /// Where a journal line goes.
    pub journal: &'a mut dyn FnMut(Priority, &str),
}

impl std::fmt::Debug for World<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("World")
            .field("guarded", &self.guarded)
            .finish_non_exhaustive()
    }
}

/// The numbers the holding process's descriptors are watched by.
const TIMER: u64 = 0;
const ANSWERS: u64 = 1;
const STOP: u64 = 2;

/// `atomos-holder hold`: `holder`'s guard Leases held, the API asked through
/// `api` on a thread of its own, until `stop` -- the signalfd of the word to
/// stop, or any descriptor that becomes readable -- is.
pub fn hold(
    holder: Holder,
    api: impl Api + 'static,
    stop: &impl AsFd,
    world: &mut World<'_>,
) -> ExitCode {
    match holding(holder, api, stop, world) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => failed(world, &why),
    }
}

/// [`hold`]'s work: done once told to stop, or why it could not go on.
fn holding(
    mut holder: Holder,
    api: impl Api + 'static,
    stop: &impl AsFd,
    world: &mut World<'_>,
) -> Result<(), Failure> {
    let (asks, asked) = mpsc::channel::<Ask>();
    let (answers, heard) = mpsc::channel::<Answered>();
    let (mut wake, woken) =
        UnixStream::pair().map_err(unmade("no socket pair for the API's answers"))?;
    let _asking = std::thread::spawn(move || {
        let mut waiting = VecDeque::new();
        // Each answer wakes the holding process; one it no longer waits for
        // -- it is stopping -- is nobody's, and ends the asking.
        std::iter::from_fn(|| next_asked(&asked, &mut waiting)).try_for_each(|ask| {
            answers.send(answered(ask, &api)).ok()?;
            wake.write_all(&[1]).ok()
        })
    });
    let set = watched(&woken, stop)?;
    // What a run before left recorded is fenced again until the API says
    // it is gone, or this machine guards it again.
    for (uid, path) in records(world.guarded, world.journal) {
        holder.linger(uid, path);
    }
    world.supervisor.tell("READY=1");
    let mut events = Events::with_capacity(4);
    loop {
        let now = boot_clock();
        let effects = holder.tick(now, jiff::Timestamp::now());
        done(&mut holder, effects, &asks, world);
        let next = holder.next(now);
        let setting = Itimerspec {
            it_interval: timespec(Duration::ZERO),
            it_value: timespec(next.uptime().max(Duration::from_nanos(1))),
        };
        time::timerfd_settime(&set.timer, TimerfdTimerFlags::ABSTIME, &setting)
            .map_err(refused("the timer could not be set"))?;
        // A stop and a continue end a wait with nothing ready: the tick
        // follows at once.
        epoll::wait(&set.epoll, &mut events, None)
            .or_else(interrupted)
            .map_err(refused("the wait failed"))?;
        let mut stopping = false;
        for event in events.iter() {
            match event.data {
                ANSWERS => {
                    let mut drained = [0_u8; 64];
                    let _ = (&woken).read(&mut drained);
                    while let Ok(answer) = heard.try_recv() {
                        let effects =
                            handed(&mut holder, answer, (boot_clock(), jiff::Timestamp::now()));
                        done(&mut holder, effects, &asks, world);
                    }
                }
                STOP => stopping = true,
                _ => {
                    let mut expirations = [0_u8; 8];
                    let _ = expirations_read(&set.timer, &mut expirations);
                }
            }
        }
        if stopping {
            (world.journal)(
                Priority::Notice,
                "stopping: the guarded pods are stopped by the unit's stop",
            );
            return Ok(());
        }
    }
}

/// The next ask the API is asked, of those `asked` waiting with those
/// already `waiting`: a write first -- a renewal, or a release -- then
/// each read in the order it was asked; none once the holding process
/// asks no more. A renewal queued behind a list's reads of nodes, each of
/// which may take its two seconds, could outlast the belief it renews.
fn next_asked(asked: &mpsc::Receiver<Ask>, waiting: &mut VecDeque<Ask>) -> Option<Ask> {
    if waiting.is_empty() {
        waiting.push_back(asked.recv().ok()?);
    }
    waiting.extend(asked.try_iter());
    let first = waiting
        .iter()
        .position(|ask| matches!(ask, Ask::Write { .. } | Ask::Release { .. }))
        .unwrap_or(0);
    waiting.remove(first)
}

/// The pods a run before recorded under `guarded`, each with its path; a
/// record that cannot be read said, and fenced as a pod whose path is not
/// known -- fenced until this machine guards it again.
fn records(guarded: &Path, journal: &mut dyn FnMut(Priority, &str)) -> Vec<(Uid, String)> {
    let entries = match std::fs::read_dir(guarded) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            journal(
                Priority::Critical,
                &format!(
                    "the pods a run before guarded could not be listed: {}",
                    atomos_error::said(&error)
                ),
            );
            return Vec::new();
        }
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let uid = entry.file_name().to_str().and_then(Uid::read)?;
            let path = std::fs::read_to_string(entry.path()).unwrap_or_default();
            Some((uid, path))
        })
        .collect()
}

/// What a wait the kernel ended for a stop and a continue (`EINTR`) is: a
/// wait with nothing ready -- [`Events`] then holds none.
fn interrupted(error: Errno) -> Result<usize, Errno> {
    if error == Errno::INTR {
        Ok(0)
    } else {
        Err(error)
    }
}

/// Why a role of the program could not start, or the holding process could
/// not go on.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The kernel refused a call it needs.
    #[error("{doing}")]
    Refused {
        /// What it was doing.
        doing: &'static str,
        /// The kernel's answer.
        #[source]
        errno: Errno,
    },
    /// A socket of its own could not be made, looked at or taken.
    #[error("{doing}")]
    Unmade {
        /// What it was doing.
        doing: &'static str,
        /// Why.
        #[source]
        error: std::io::Error,
    },
    /// A credential systemd hands it could not be read.
    #[error("no client of the API server: its credential {credential:?} could not be read")]
    Unread {
        /// The credential's name.
        credential: &'static str,
        /// Why.
        #[source]
        error: credential::Error,
    },
    /// Its certificate and key do not read as TLS takes them.
    #[error("no client of the API server: its certificate does not read")]
    Uncertified(#[source] tls::Error),
    /// Its certificate names no holder's user.
    #[error("no client of the API server: its certificate names {named:?}, no holder's user")]
    NoHolder {
        /// The name it names.
        named: String,
    },
    /// The client could not be made of them.
    #[error("no client of the API server")]
    NoClient(#[source] atomos_kubernetes::Error),
}

/// What makes of the kernel's refusal while `doing` a [`Failure`]: made
/// before the call whose error it maps, on that call's line.
fn refused(doing: &'static str) -> impl FnOnce(Errno) -> Failure {
    move |errno| Failure::Refused { doing, errno }
}

/// What makes of an I/O error while `doing` a [`Failure`], as [`refused`].
fn unmade(doing: &'static str) -> impl FnOnce(std::io::Error) -> Failure {
    move |error| Failure::Unmade { doing, error }
}

/// What makes of a credential's error a [`Failure`], as [`refused`].
fn unread(credential: &'static str) -> impl FnOnce(credential::Error) -> Failure {
    move |error| Failure::Unread { credential, error }
}

/// `atomos-holder hold SERVER`, as its unit runs it: its word to stop
/// blocked and read from a signalfd before any thread starts, its client
/// made of the credentials in `credentials` -- and the machine it holds
/// for, which its certificate names ([`guard::USER`]) -- and [`hold`] run
/// against the fence's socket and systemd.
pub fn hold_main(
    server: &str,
    credentials: Option<&Path>,
    journal: &mut dyn FnMut(Priority, &str),
) -> ExitCode {
    let ready = SignalSet::empty()
        .with(Signal::TERM)
        .and_then(|set| pthread_sigmask(Masking::Block, set).map(|()| set))
        .and_then(|set| signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC))
        .map_err(refused("the word to stop cannot be read"))
        .and_then(|stop| {
            client_of(server, credentials).map(|(machine, client)| (stop, machine, client))
        });
    match ready {
        Ok((stop, (machine, until), client)) => hold(
            {
                let mut holder = Holder::new(&machine, TIMING);
                holder.certified_until(until);
                holder
            },
            client,
            &stop,
            &mut World {
                fence: &mut FenceSocket::new(Path::new(FENCE_SOCKET), ASKED_WITHIN),
                supervisor: &mut Systemd::of_the_process(),
                guarded: Path::new(GUARDED),
                journal,
            },
        ),
        Err(why) => {
            journal(Priority::Error, &atomos_error::said(&why));
            ExitCode::FAILURE
        }
    }
}

/// The credential naming the cluster's servers' authority (PEM).
pub const AUTHORITY: &str = "authority";

/// The credential holding the holding process's certificate, its chain and
/// its key (PEM), which the cluster's client authority issued.
pub const CLIENT: &str = "client";

/// The client of `server` the credentials in `credentials` make, the
/// machine its certificate names, and when the certificate ends.
fn client_of(
    server: &str,
    credentials: Option<&Path>,
) -> Result<((String, Option<jiff::Timestamp>), Client), Failure> {
    let authority = credential::text(credentials, AUTHORITY).map_err(unread(AUTHORITY))?;
    let pem = credential::bytes(credentials, CLIENT).map_err(unread(CLIENT))?;
    let certified =
        tls::Certified::read(pem.expose_secret(), &pem).map_err(Failure::Uncertified)?;
    let certificate = Certificate::read_pem(pem.expose_secret()).ok();
    let named = certificate
        .as_ref()
        .and_then(Certificate::subject_common_name)
        .unwrap_or_default();
    let until = certificate
        .as_ref()
        .and_then(|certificate| certificate.not_after().ok())
        .and_then(|second| jiff::Timestamp::from_second(second).ok());
    let machine = guard::machine_of(&named)
        .ok_or_else(|| Failure::NoHolder {
            named: named.clone(),
        })?
        .to_owned();
    let client = Client::new(
        server,
        authority.expose_secret(),
        &certified,
        ANSWERED_WITHIN,
    )
    .map_err(Failure::NoClient)?;
    Ok(((machine, until), client))
}

/// `atomos-holder fence PODS-SLICE`, as its unit runs it: the one
/// connection systemd accepted on the socket at `socket` -- `connection`,
/// the standard input -- answered by [`serve_fence`] over the pods below
/// `pods`, on the boot clock, by the machine's reset.
pub fn fence_main(
    socket: &Path,
    pods: &Path,
    connection: BorrowedFd<'_>,
    journal: &mut dyn FnMut(Priority, &str),
) -> ExitCode {
    let taken = owner(socket)
        .map_err(unmade("the fence's socket's owner is not known"))
        .and_then(|owner| {
            connection
                .try_clone_to_owned()
                .map(|connection| (owner, UnixStream::from(connection)))
                .map_err(unmade("the connection systemd accepted cannot be taken"))
        });
    match taken {
        Ok((owner, connection)) => serve_fence(
            &connection,
            owner,
            &mut Fencing {
                pods: &Pods::new(pods),
                margin: TIMING.holder_margin,
                clock: &mut || boot_clock().uptime(),
                reset: &mut || reboot(RebootCommand::Restart),
                journal,
            },
        ),
        Err(why) => {
            journal(Priority::Error, &atomos_error::said(&why));
            ExitCode::FAILURE
        }
    }
}

/// The holding process's descriptors: its timer, and the set that watches
/// it, the answers and the word to stop.
struct Watched {
    epoll: OwnedFd,
    timer: OwnedFd,
}

/// The set that watches `answers`, `stop` and a timer of the boot clock.
fn watched(answers: &impl AsFd, stop: &impl AsFd) -> Result<Watched, Failure> {
    let timer = time::timerfd_create(
        TimerfdClockId::Boottime,
        TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
    )
    .map_err(refused("no timer of the boot clock"))?;
    let set = epoll::create().map_err(refused("no epoll set"))?;
    for (file, data) in [
        (timer.as_fd(), TIMER),
        (answers.as_fd(), ANSWERS),
        (stop.as_fd(), STOP),
    ] {
        epoll::add(
            &set,
            file,
            Event {
                flags: EventFlags::IN,
                data,
            },
        )
        .map_err(refused("a descriptor could not be watched"))?;
    }
    Ok(Watched { epoll: set, timer })
}

/// The timer's count of expirations read, so that it is not ready again
/// until it next expires.
fn expirations_read(timer: &OwnedFd, into: &mut [u8; 8]) -> Result<usize, std::io::Error> {
    std::fs::File::from(timer.try_clone()?).read(into)
}

/// `effects` done, in order, and what each one's outcome makes the holder
/// do next.
fn done(
    holder: &mut Holder,
    effects: Vec<Effect>,
    asks: &mpsc::Sender<Ask>,
    world: &mut World<'_>,
) {
    let mut effects: VecDeque<Effect> = effects.into();
    while let Some(effect) = effects.pop_front() {
        match effect {
            Effect::Ask(ask) => {
                // The thread that asks ends only with the process.
                let _ = asks.send(ask);
            }
            Effect::Fence {
                key,
                uids,
                deadline,
            } => {
                let reply = world.fence.ask(&Request::Fence {
                    uids: uids.clone(),
                    deadline: deadline.uptime(),
                });
                effects.extend(holder.fenced(
                    &key,
                    uids,
                    reply,
                    (boot_clock(), jiff::Timestamp::now()),
                ));
            }
            Effect::Refence { uids, deadline } => {
                let reply = world.fence.ask(&Request::Fence {
                    uids,
                    deadline: deadline.uptime(),
                });
                effects.extend(holder.refenced(reply));
            }
            Effect::Thaw(uid) => match world.fence.ask(&Request::Thaw(uid.clone())) {
                Ok(Reply::Thawed) => {}
                other => (world.journal)(
                    Priority::Warning,
                    &format!(
                        "the pod {} could not be thawed: {}",
                        uid.as_str(),
                        fence_said(&other)
                    ),
                ),
            },
            Effect::Guard { uid, path } => {
                if let Err(error) = recorded(world.guarded, &uid, &path) {
                    (world.journal)(
                        Priority::Error,
                        &format!(
                            "the pod {} could not be recorded as guarded, and is neither thawed \
                             nor released: {}",
                            uid.as_str(),
                            atomos_error::said(&error)
                        ),
                    );
                    // A pod not recorded is one the unit's stop would not
                    // fence: it is neither thawed nor released.
                    while matches!(
                        effects.front(),
                        Some(Effect::Thaw(thawed)) if *thawed == uid
                    ) || matches!(effects.front(), Some(Effect::Ask(Ask::Release { .. })))
                    {
                        effects.pop_front();
                    }
                }
            }
            Effect::Unguard(uid) => {
                let _ = std::fs::remove_file(world.guarded.join(uid.as_str()));
            }
            Effect::Ping => world.supervisor.tell("WATCHDOG=1"),
            Effect::Say(priority, text) => (world.journal)(priority, &text),
        }
    }
}

/// `uid` recorded under `guarded`, its pod's `path` in it.
fn recorded(guarded: &Path, uid: &Uid, path: &str) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(guarded)?;
    std::fs::write(guarded.join(uid.as_str()), path)
}

/// The holding process's failure to go on: said, and its exit code.
fn failed(world: &mut World<'_>, why: &Failure) -> ExitCode {
    (world.journal)(Priority::Error, &atomos_error::said(why));
    ExitCode::FAILURE
}

/// What the fence needs.
pub struct Fencing<'a> {
    /// The pods' control groups.
    pub pods: &'a Pods,
    /// The holder's margin: how long a kill may take to be confirmed.
    pub margin: Duration,
    /// The boot clock.
    pub clock: &'a mut dyn FnMut() -> Duration,
    /// The machine's reset, which returns only where the kernel refused it.
    pub reset: &'a mut dyn FnMut() -> Errno,
    /// Where a journal line goes.
    pub journal: &'a mut dyn FnMut(Priority, &str),
}

impl std::fmt::Debug for Fencing<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Fencing")
            .field("pods", &self.pods)
            .field("margin", &self.margin)
            .finish_non_exhaustive()
    }
}

/// `atomos-holder fence`: the one connection systemd accepted for it
/// answered -- where it is `owner`'s, the holding process's account's,
/// which systemd gave the socket to, and its request came whole within the
/// fence's time ([`ASKED_WITHIN`]). It fails only where it could not do
/// what it is for -- a kill not confirmed, and the reset refused -- which
/// its unit answers with the machine's reset; a stranger, a request that
/// is none and a reply nobody waits for any more are said, and no failure.
pub fn serve_fence(connection: &UnixStream, owner: u32, fencing: &mut Fencing<'_>) -> ExitCode {
    // The kernel recorded the peer as it connected (decision 0216).
    match atomos_peer::User::of(connection).map(atomos_peer::User::uid) {
        Ok(uid) if uid == owner => {
            let mut connection = Uninterrupted::new(connection, ASKED_WITHIN);
            connection.set_deadline(Instant::now().checked_add(ASKED_WITHIN));
            let request = bounded(&mut connection, REQUEST_LENGTH);
            let reply = match request {
                Ok(record) => fence_answer(Request::read(&record), fencing),
                Err(error) => {
                    (fencing.journal)(
                        Priority::Warning,
                        &format!("no request came whole: {}", atomos_error::said(&error)),
                    );
                    Reply::Refused
                }
            };
            // The answer, however long the fence took: within its own bound.
            connection.set_deadline(None);
            if let Err(error) = connection.write_all(&reply.written()) {
                (fencing.journal)(
                    Priority::Warning,
                    &format!(
                        "the reply {reply:?} could not be sent: {}",
                        atomos_error::said(&error)
                    ),
                );
            }
            if reply == Reply::Unconfirmed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        peer => {
            (fencing.journal)(
                Priority::Warning,
                &format!(
                    "a connection from {}, not the socket's owner {owner}, is closed unanswered",
                    peer_said(peer)
                ),
            );
            ExitCode::SUCCESS
        }
    }
}

/// Whom the kernel named as a connection's peer, or why it named nobody.
fn peer_said(peer: Result<u32, atomos_peer::Refusal>) -> String {
    match peer {
        Ok(uid) => format!("user {uid}"),
        Err(error) => atomos_error::said(&error),
    }
}

/// What the fence answers `request`: a fence confirmed, or the machine
/// reset -- an answer only where the kernel refused the reset; a pod
/// thawed.
fn fence_answer(
    request: Result<Request, crate::fence::Malformed>,
    fencing: &mut Fencing<'_>,
) -> Reply {
    match request {
        Ok(Request::Fence { uids, deadline }) => {
            // The asker's deadline, or the holder's margin from now where
            // that comes first: a kill that takes longer is no stop.
            let deadline = deadline.min((fencing.clock)().saturating_add(fencing.margin));
            match fencing.pods.fence(&uids, deadline, fencing.clock) {
                Fenced::Stopped => Reply::Stopped,
                Fenced::Absent => Reply::Absent,
                Fenced::Unconfirmed { group, why } => {
                    // The reset first: a kill not confirmed is most often
                    // a device that does not answer, and the journal may
                    // wait on the same stall -- a line written before the
                    // reset could hold it back past the margin.
                    let refused = (fencing.reset)();
                    (fencing.journal)(
                        Priority::Emergency,
                        &format!(
                            "the kill of {} was not confirmed by {:?} of the boot clock ({}), \
                             and the machine's reset was refused: {refused}",
                            group.display(),
                            deadline,
                            atomos_error::said(&why)
                        ),
                    );
                    Reply::Unconfirmed
                }
            }
        }
        Ok(Request::Thaw(uid)) => match fencing.pods.thaw(&uid) {
            Ok(()) => Reply::Thawed,
            Err(error) => {
                (fencing.journal)(
                    Priority::Warning,
                    &format!(
                        "the pod {} could not be thawed: {}",
                        uid.as_str(),
                        atomos_error::said(&error)
                    ),
                );
                Reply::Refused
            }
        },
        Err(malformed) => {
            (fencing.journal)(
                Priority::Warning,
                &format!("a request that is none: {}", atomos_error::said(&malformed)),
            );
            Reply::Refused
        }
    }
}

/// `atomos-holder stop`, the holding unit's `ExecStopPost=`: every pod
/// recorded under `guarded` stopped by `fence`, each kill confirmed by
/// `deadline` of the boot clock -- the holder's margin from the stop's
/// start, which comes at most a watchdog's interval after the last ping,
/// itself sent no later than a watchdog's interval before every belief's
/// end. Their records are kept: the next run fences again each pod not
/// there yet, until the API says it is gone.
pub fn stop(
    guarded: &Path,
    fence: &mut dyn Fence,
    deadline: Duration,
    journal: &mut dyn FnMut(Priority, &str),
) -> ExitCode {
    let uids: Vec<Uid> = match std::fs::read_dir(guarded) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str().and_then(Uid::read))
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            journal(
                Priority::Critical,
                &format!(
                    "the guarded pods could not be listed: {}; nothing was stopped",
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::FAILURE;
        }
    };
    if uids.is_empty() {
        return ExitCode::SUCCESS;
    }
    let mut failures = 0_usize;
    for chunk in uids.chunks(crate::fence::MOST_PODS) {
        match fence.ask(&Request::Fence {
            uids: chunk.to_vec(),
            deadline,
        }) {
            Ok(Reply::Stopped) => journal(
                Priority::Notice,
                &format!("{} guarded pods stopped", chunk.len()),
            ),
            Ok(Reply::Absent) => journal(
                Priority::Notice,
                &format!(
                    "{} guarded pods stopped, or not there yet: those are fenced again by the \
                     next run",
                    chunk.len()
                ),
            ),
            other => {
                failures += 1;
                journal(
                    Priority::Critical,
                    &format!("the guarded pods were not stopped: {}", fence_said(&other)),
                );
            }
        }
    }
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The fence's socket's owner at `path`: whom it answers.
///
/// # Errors
///
/// Where it cannot be looked at, or is no socket.
pub fn owner(path: &Path) -> Result<u32, std::io::Error> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is no socket", path.display()),
        ));
    }
    Ok(metadata.uid())
}

/// The standard timing a guard Lease is held by (decision 0127 rule 3).
pub const TIMING: Timing = Timing::STANDARD;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use atomos_replication::clock::Moment;
    use atomos_syscall_process::Errno;

    use super::{interrupted, next_asked, peer_said};
    use crate::held::Ask;

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_wait_ended_by_a_stop_and_a_continue_is_one_with_nothing_ready_and_no_other_error() {
        assert_eq!(interrupted(Errno::INTR), Ok(0));
        assert_eq!(interrupted(Errno::BADF), Err(Errno::BADF));
    }

    /// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
    #[test]
    fn a_peer_is_said_by_its_user_or_by_why_the_kernel_named_none() {
        assert_eq!(peer_said(Ok(1000)), "user 1000");
        assert!(
            peer_said(Err(atomos_peer::Refusal::Untold(std::io::Error::other(
                "no credentials"
            ))))
            .starts_with("the kernel could not say who connected"),
        );
    }

    /// Verifies: REQ-REPLICATION-15. Technique: scenario. Oracle: specification.
    #[test]
    fn a_write_is_asked_before_the_reads_waiting_and_none_once_nobody_asks() {
        let (asks, asked) = std::sync::mpsc::channel();
        let node = |name: &str| Ask::Node {
            name: name.to_owned(),
        };
        let write = Ask::Write {
            key: (String::new(), String::new(), String::new()),
            sent: Moment::default(),
            path: String::new(),
            body: Vec::new(),
        };
        for ask in [node("a"), node("b"), write.clone(), node("c")] {
            asks.send(ask).expect("sent");
        }
        let mut waiting = VecDeque::new();
        let order: Vec<Ask> = (0..4)
            .filter_map(|_| next_asked(&asked, &mut waiting))
            .collect();
        assert_eq!(order, [write, node("a"), node("b"), node("c")]);
        drop(asks);
        assert_eq!(next_asked(&asked, &mut waiting), None);
    }
}
