// SPDX-License-Identifier: Apache-2.0

//! The broker at work: systemd's socket, the people's timers, and the one
//! loop that waits on all of them (decision 0138).
//!
//! - **The socket** is systemd's (`atomos-wake.socket`, `SOCK_SEQPACKET`,
//!   `Accept=no`), handed to the service as its standard input
//!   (`StandardInput=socket`), so that no descriptor number is taken on
//!   trust. Each connection is judged as it is accepted ([`crate::peer`])
//!   and kept for as long as its person's wake. Its answers never wait: it
//!   is non-blocking, its send buffer the kernel's least, and one that
//!   leaves them unread until no other fits is ended, its wake with it --
//!   one service that never reads stops nobody else's.
//! - **The timers** are one `timerfd` on `CLOCK_BOOTTIME_ALARM` per person,
//!   set absolute to the moment asked for and disarmed by closing it. The
//!   kernel's `alarmtimer` programs the real-time clock with the earliest of
//!   them as the machine suspends; the broker reads one that expired only so
//!   that its descriptor stops being ready.
//! - **The loop** waits in `poll(2)` for a connection, a record or a timer,
//!   and nothing else: idle, it never wakes (rulebook R22.5). Of what one
//!   wait finds, the timers come first: a request read in the same wait
//!   may arm a new timer for the same person, which the old one's expiry
//!   must not spend.
//! - **An answer** follows what it says: the timer is set before `Held` is
//!   sent, and one the kernel will not set is answered `Unset`, no wake
//!   held.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::accepting::Backoff;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::net::{AddressFamily, RecvFlags};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;

use crate::peer::{self, Refusal, Roots, fdinfo};
use crate::protocol::{Answer, REQUEST_LENGTH};
use crate::wakes::{Connection, Crowded, Effect, Table};

/// The broker: its socket, its connections, its timers and its table.
#[derive(Debug)]
pub struct Broker {
    /// The listening socket.
    listener: OwnedFd,
    /// Where it reads who asks.
    roots: Roots,
    /// The wakes and the bounds.
    table: Table,
    /// The connections taken, by their number.
    connections: BTreeMap<Connection, UnixStream>,
    /// Each person's timer, while it is armed.
    timers: BTreeMap<u32, OwnedFd>,
    /// The number of the next connection.
    next: Connection,
    /// The clock a person's timer counts by: `CLOCK_BOOTTIME_ALARM`, which
    /// wakes the machine; the boot clock alone in a test, which holds no
    /// `CAP_WAKE_ALARM`.
    clock: TimerfdClockId,
    /// A run of failures to accept, as every serving loop of atomos's waits
    /// one out.
    backoff: Backoff,
}

/// Where the broker's socket is: systemd's, `atomos-wake.socket`, and the
/// one place a person's alarm service connects to.
pub const SOCKET: &str = "/run/atomos-wake/socket";

/// Where the build puts the broker, beside atomos's other programs.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-wake";

/// The send buffer asked for each connection: the kernel keeps twice it,
/// no less than its least, room for a few one-byte answers with their
/// bookkeeping -- a service reads each before it asks again.
const SEND_BUFFER: usize = 1;

/// What became ready in one wait.
enum Ready {
    /// A connection waits to be accepted.
    Listener,
    /// A record came on a connection, or it ended.
    Connection(Connection),
    /// A person's timer expired.
    Timer(u32),
}

impl Broker {
    /// The machine's broker on systemd's `listener`: who asks read under
    /// the control groups' file system and logind's directory, every wake on
    /// `CLOCK_BOOTTIME_ALARM`.
    ///
    /// # Errors
    ///
    /// What the kernel answered asked what `listener` is --
    /// `ENOTSOCK` for no socket -- or [`std::io::ErrorKind::InvalidInput`]
    /// for a socket of another family than the Unix one.
    pub fn of_the_machine(listener: OwnedFd) -> std::io::Result<Self> {
        let family = atomos_syscall::net::sockopt::socket_domain(&listener)?;
        if family != AddressFamily::UNIX {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "it is no Unix socket",
            ));
        }
        Ok(Self::new(
            listener,
            Roots::machine(),
            TimerfdClockId::BoottimeAlarm,
        ))
    }

    /// A broker on `listener`, reading who asks under `roots`, its timers
    /// counting by `clock`.
    #[must_use]
    pub fn new(listener: OwnedFd, roots: Roots, clock: TimerfdClockId) -> Self {
        Self {
            listener,
            roots,
            table: Table::new(),
            connections: BTreeMap::new(),
            timers: BTreeMap::new(),
            next: 0,
            clock,
            backoff: Backoff::default(),
        }
    }

    /// The wake a person holds, as the table keeps it.
    #[must_use]
    pub fn held(&self, uid: u32) -> Option<Duration> {
        self.table.held(uid)
    }

    /// Whether a person's timer is armed.
    #[must_use]
    pub fn armed(&self, uid: u32) -> bool {
        self.timers.contains_key(&uid)
    }

    /// Waits for what comes next and answers it, saying what it did to
    /// `journal`.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait itself, or that the socket was
    /// shut down -- after which nothing can connect, and systemd starts the
    /// broker again. A failure of one connection or one timer is said, and
    /// ends that alone.
    pub fn serve_once(&mut self, journal: &mut dyn Write) -> std::io::Result<()> {
        for ready in self.wait()? {
            match ready {
                Ready::Listener => self.accept(journal),
                Ready::Connection(connection) => self.receive(connection, journal),
                Ready::Timer(uid) => self.expired(uid, journal),
            }
        }
        Ok(())
    }

    /// Waits until the listener, a connection or a timer is ready.
    fn wait(&self) -> std::io::Result<Vec<Ready>> {
        let mut watched = vec![PollFd::new(&self.listener, PollFlags::IN)];
        let connections: Vec<Connection> = self.connections.keys().copied().collect();
        watched.extend(
            self.connections
                .values()
                .map(|stream| PollFd::new(stream, PollFlags::IN)),
        );
        let people: Vec<u32> = self.timers.keys().copied().collect();
        watched.extend(
            self.timers
                .values()
                .map(|timer| PollFd::new(timer, PollFlags::IN)),
        );
        atomos_syscall::io::retry_on_intr(|| atomos_syscall::event::poll(&mut watched, None))?;
        if watched[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "it was shut down",
            ));
        }
        let mut answered = watched.iter().map(|watched| !watched.revents().is_empty());
        let listener = answered.next() == Some(true);
        let records: Vec<Ready> = connections
            .into_iter()
            .filter(|_| answered.next() == Some(true))
            .map(Ready::Connection)
            .collect();
        // The timers first: a request read in this wait may arm a new timer
        // for the same person, which the old one's expiry must not spend.
        let mut ready: Vec<Ready> = people
            .into_iter()
            .filter(|_| answered.next() == Some(true))
            .map(Ready::Timer)
            .collect();
        if listener {
            ready.push(Ready::Listener);
        }
        ready.extend(records);
        Ok(ready)
    }

    /// A connection accepted, judged, and taken or closed.
    fn accept(&mut self, journal: &mut dyn Write) {
        let stream = match atomos_syscall::net::accept(&self.listener).and_then(readied) {
            Ok(stream) => {
                if let Some((priority, line)) = self.backoff.accepted(SOCKET) {
                    say(journal, priority, line);
                }
                stream
            }
            Err(errno) => {
                let (pause, line) = self.backoff.failed(SOCKET, &errno.into());
                if let Some((priority, line)) = line {
                    say(journal, priority, line);
                }
                std::thread::sleep(pause);
                return;
            }
        };
        let uid = match self.admitted(&stream) {
            Ok(uid) => uid,
            Err(refused) => {
                say(
                    journal,
                    Priority::Warning,
                    format_args!("a connection is refused: {}", said(&refused)),
                );
                return;
            }
        };
        let connection = self.next;
        self.next += 1;
        let effects = self.table.take(uid, connection);
        self.connections.insert(connection, stream);
        say(
            journal,
            Priority::Info,
            format_args!("user {uid}'s alarm service connected"),
        );
        self.carry_out(effects, journal);
    }

    /// The user of a connection just accepted, where the bounds admit
    /// another of theirs and the process that connected may ask.
    fn admitted(&mut self, stream: &UnixStream) -> Result<u32, Refused> {
        let uid = atomos_syscall::net::sockopt::socket_peercred(stream)
            .map_err(untold)?
            .uid
            .as_raw();
        self.table.may_connect(uid, boot_time())?;
        judged(stream, uid, &self.roots)?;
        Ok(uid)
    }

    /// A record that came on a connection, answered; or the connection's
    /// end.
    fn receive(&mut self, connection: Connection, journal: &mut dyn Write) {
        let Some(stream) = self.connections.get(&connection) else {
            return;
        };
        // One byte more than a request, so that a longer record reads as
        // one; `MSG_TRUNC` says how long it really was.
        let mut buffer = [0_u8; REQUEST_LENGTH + 1];
        let came = match atomos_syscall::net::recv(
            stream,
            &mut buffer,
            RecvFlags::TRUNC | RecvFlags::DONTWAIT,
        ) {
            Ok((_, 0)) | Err(_) => {
                self.end(connection, journal);
                return;
            }
            Ok((_, came)) => came,
        };
        // A record longer than the buffer reads as the buffer whole: its
        // length, not its bytes, is what makes it no request.
        let record = &buffer[..came.min(buffer.len())];
        let (mut answer, effects) = self.table.ask(connection, record, boot_time());
        // The timer before the answer, so that `Held` is said of a wake the
        // kernel holds; the connection's end after it, so that the answer
        // that ends it is sent.
        let (ends, effects): (Vec<Effect>, Vec<Effect>) = effects
            .into_iter()
            .partition(|effect| matches!(effect, Effect::Close(_)));
        for effect in effects {
            if !self.carry_out_one(effect, journal) {
                answer = Answer::Unset;
            }
        }
        if answer != Answer::Held {
            say(
                journal,
                Priority::Notice,
                format_args!("a request is {answer}"),
            );
        }
        let sent = self.connections.get(&connection).map(|stream| {
            let mut writer = stream;
            writer.write_all(&[answer.byte()])
        });
        if let Some(Err(error)) = sent {
            // Never waited for: a service that leaves its answers unread
            // until none fits is ended, and the broker serves the others.
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "an answer could not be sent, and the connection is ended: {}",
                    said(&error)
                ),
            );
            self.end(connection, journal);
        }
        self.carry_out(ends, journal);
    }

    /// A connection that ended, from its end or the broker's: forgotten,
    /// and its wake with it.
    fn end(&mut self, connection: Connection, journal: &mut dyn Write) {
        let effects = self.table.closed(connection);
        self.connections.remove(&connection);
        self.carry_out(effects, journal);
    }

    /// A person's timer expired: closed, and the wake spent. The timers
    /// come first in a wait, so the one that expired is the one armed: no
    /// record or end of a connection read since replaced or closed it.
    fn expired(&mut self, uid: u32, journal: &mut dyn Write) {
        self.timers.remove(&uid);
        self.table.spent(uid);
        say(
            journal,
            Priority::Info,
            format_args!("user {uid}'s wake is due"),
        );
    }

    /// Does what the table asks, where it asks for no timer -- or where
    /// one the kernel will not set is said and spent, and nothing more.
    fn carry_out(&mut self, effects: Vec<Effect>, journal: &mut dyn Write) {
        for effect in effects {
            self.carry_out_one(effect, journal);
        }
    }

    /// Does one thing the table asks: false for a timer the kernel would
    /// not set, said, its person's wake spent and their earlier timer
    /// closed -- no wake is held that the kernel does not hold.
    fn carry_out_one(&mut self, effect: Effect, journal: &mut dyn Write) -> bool {
        match effect {
            Effect::Arm { uid, at } => match armed(at, self.clock) {
                Ok(timer) => {
                    self.timers.insert(uid, timer);
                    say(
                        journal,
                        Priority::Info,
                        format_args!(
                            "user {uid}'s alarm service asks to wake the machine at {:.3} s \
                             of the boot clock, {} s from now",
                            at.as_secs_f64(),
                            at.saturating_sub(boot_time()).as_secs()
                        ),
                    );
                }
                Err(errno) => {
                    say(
                        journal,
                        Priority::Error,
                        format_args!(
                            "user {uid}'s wake could not be set: {}",
                            said(&std::io::Error::from(errno))
                        ),
                    );
                    self.timers.remove(&uid);
                    self.table.spent(uid);
                    return false;
                }
            },
            Effect::Disarm { uid } => {
                // Closed, the timer is gone, and with it the wake.
                self.timers.remove(&uid);
            }
            Effect::Close(connection) => {
                self.connections.remove(&connection);
            }
        }
        true
    }
}

/// Whether the process at the other end of `stream`, running as `uid`,
/// may ask: named by its pidfd, judged under `roots`, and still there.
///
/// # Errors
///
/// [`Refusal`] for anything that is not the alarm service of a person who
/// is logged in, or that cannot be told.
pub fn judged(stream: &impl AsFd, uid: u32, roots: &Roots) -> Result<(), Refusal> {
    let pidfd = atomos_syscall::net::sockopt::socket_peerpidfd(stream).map_err(untold)?;
    let text = peer::read(&Path::new("/proc/self/fdinfo").join(pidfd.as_raw_fd().to_string()))?;
    let pid = fdinfo::read(&text).map_err(Refusal::Unnamed)?;
    peer::judged(uid, pid, roots)?;
    // The pidfd is readable once its process ended: what was judged was the
    // process that connected only if it is still there now.
    let mut watched = [PollFd::new(&pidfd, PollFlags::IN)];
    let nought = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut watched, Some(&nought)).map_err(untold)?;
    if watched[0].revents().is_empty() {
        Ok(())
    } else {
        Err(Refusal::Gone)
    }
}

/// A connection just accepted, made one whose answers never wait:
/// non-blocking, its send buffer the least the kernel keeps.
fn readied(stream: OwnedFd) -> Result<UnixStream, Errno> {
    let flags = atomos_syscall::fs::fcntl_getfl(&stream)?;
    atomos_syscall::fs::fcntl_setfl(&stream, flags | OFlags::NONBLOCK)?;
    atomos_syscall::net::sockopt::set_socket_send_buffer_size(&stream, SEND_BUFFER)?;
    Ok(UnixStream::from(stream))
}

/// A timer on `clock` set to the moment `at` of the boot clock.
fn armed(at: Duration, clock: TimerfdClockId) -> Result<OwnedFd, Errno> {
    let timer = atomos_syscall::time::timerfd_create(
        clock,
        TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
    )?;
    let setting = Itimerspec {
        it_interval: Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: Timespec {
            tv_sec: i64::try_from(at.as_secs()).map_err(|_| Errno::INVAL)?,
            tv_nsec: i64::from(at.subsec_nanos()),
        },
    };
    atomos_syscall::time::timerfd_settime(&timer, TimerfdTimerFlags::ABSTIME, &setting)?;
    Ok(timer)
}

/// The boot clock now; the boot's first moment where the kernel does not
/// say, which no wake is before.
fn boot_time() -> Duration {
    atomos_syscall::time::clock_gettime(ClockId::Boottime).map_or(Duration::ZERO, |now| {
        Duration::new(
            u64::try_from(now.tv_sec).unwrap_or(0),
            u32::try_from(now.tv_nsec).unwrap_or(0),
        )
    })
}

/// What the kernel answered where it was asked who connected.
fn untold(errno: Errno) -> Refusal {
    Refusal::Untold(errno.into())
}

/// Why a connection is not taken.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// The bounds admit no other connection now.
    #[error(transparent)]
    Crowded(#[from] Crowded),
    /// The process that connected may not ask.
    #[error(transparent)]
    Refusal(#[from] Refusal),
}

/// Says `text` to the journal at `priority`: the one place the broker
/// writes a line (§5d rule 27).
pub fn say(journal: &mut dyn Write, priority: Priority, text: impl std::fmt::Display) {
    let _ = writeln!(journal, "{priority}atomos-wake: {text}");
}
