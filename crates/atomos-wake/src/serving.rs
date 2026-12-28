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
//!   and until systemd's watchdog is due its sign of life
//!   (D-20261224-1434-20): idle, it wakes once a minute for that alone
//!   (rulebook R22.5). Of what one
//!   wait finds, the timers come first: a request read in the same wait
//!   may arm a new timer for the same person, which the old one's expiry
//!   must not spend.
//! - **An answer** follows what it says: the timer is set before `Held` is
//!   sent, and one the kernel will not set is answered `Unset`, no wake
//!   held.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::accepting::Backoff;
use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_peer::{Refusal, Roots};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::net::{AddressFamily, RecvFlags};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use atomos_wake_interface::SOCKET;
use atomos_wake_interface::protocol::{Answer, REQUEST_LENGTH};

use crate::peer;
use crate::wakes::{Connection, Crowded, Effect, Table};

/// How a wait is asked: `poll(2)` (`atomos_syscall::event::poll`), or a
/// test's.
type Polling<'a> = dyn FnMut(&mut [PollFd<'_>], Option<&Timespec>) -> Result<usize, Errno> + 'a;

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
    pub fn of_the_machine(listener: OwnedFd) -> Result<Self, std::io::Error> {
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

    /// Serves for ever -- or for `rounds`, a test's -- telling `supervisor`
    /// it is alive every beat of its watchdog
    /// ([`atomos_journal::notify::Heartbeat`]): the one wake of an idle
    /// broker is the watchdog's, once a minute.
    ///
    /// # Errors
    ///
    /// As [`Broker::serve_once`].
    pub fn serve(
        &mut self,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn atomos_journal::Journal,
        rounds: Option<u64>,
    ) -> Result<(), std::io::Error> {
        self.serve_by(
            supervisor,
            journal,
            rounds,
            &mut atomos_syscall::event::poll,
        )
    }

    /// [`Self::serve`], each wait asked of `poll`: `poll(2)` but in a test.
    fn serve_by(
        &mut self,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn atomos_journal::Journal,
        rounds: Option<u64>,
        poll: &mut Polling<'_>,
    ) -> Result<(), std::io::Error> {
        let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
        let mut round = 0_u64;
        while rounds.is_none_or(|rounds| round < rounds) {
            self.serve_once_by(journal, heartbeat.due_in(Instant::now()), poll)?;
            heartbeat.beat(supervisor, Instant::now());
            round += 1;
        }
        Ok(())
    }

    /// Waits for what comes next, `longest` at most where it is given, and
    /// answers it, saying what it did to `journal`.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait itself, or that the socket was
    /// shut down -- after which nothing can connect, and systemd starts the
    /// broker again. A failure of one connection or one timer is said, and
    /// ends that alone.
    pub fn serve_once(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
        longest: Option<Duration>,
    ) -> Result<(), std::io::Error> {
        self.serve_once_by(journal, longest, &mut atomos_syscall::event::poll)
    }

    /// [`Self::serve_once`], its wait asked of `poll`.
    fn serve_once_by(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
        longest: Option<Duration>,
        poll: &mut Polling<'_>,
    ) -> Result<(), std::io::Error> {
        for ready in self.wait(longest, poll)? {
            match ready {
                Ready::Listener => self.accept(journal),
                Ready::Connection(connection) => self.receive(connection, journal),
                Ready::Timer(uid) => self.expired(uid, journal),
            }
        }
        Ok(())
    }

    /// Waits by `poll` until the listener, a connection or a timer is
    /// ready, or `longest` has passed, or a signal's handler interrupted
    /// the wait (`EINTR`): nothing is then. An interrupted wait goes back to
    /// the loop, which beats where the beat is due and waits again with the
    /// time left to it -- never the whole of it again, which a run of
    /// signals would put the beat off by past the watchdog (coretech-r23).
    fn wait(
        &self,
        longest: Option<Duration>,
        poll: &mut Polling<'_>,
    ) -> Result<Vec<Ready>, std::io::Error> {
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
        let longest = longest.map(Timespec::from);
        match poll(&mut watched, longest.as_ref()) {
            Err(Errno::INTR) => return Ok(Vec::new()),
            answered => answered?,
        };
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
    fn accept(&mut self, journal: &mut dyn atomos_journal::Journal) {
        let stream = match atomos_syscall::net::accept(&self.listener).and_then(readied) {
            Ok(stream) => {
                if let Some((priority, _, line)) = self.backoff.accepted(SOCKET) {
                    say(journal, priority, line);
                }
                stream
            }
            Err(errno) => {
                let (pause, line) = self.backoff.failed(SOCKET, &errno.into());
                if let Some((priority, _, line)) = line {
                    say(journal, priority, line);
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a failed accept's backoff (atomos_journal::accepting): the descriptor or the \
                              memory it wanted comes back when something is closed, which no event says"
                )]
                std::thread::sleep(pause);
                return;
            }
        };
        match self.admitted(&stream) {
            Ok(judged) => self.took(&judged, stream, journal),
            Err(refused) => say(
                journal,
                Priority::Warning,
                format_args!("a connection is refused: {}", said(&refused)),
            ),
        }
    }

    /// A connection of a caller `judged`, taken: its user's alarms are
    /// its to set from now on.
    fn took(
        &mut self,
        judged: &atomos_peer::Judged<usize>,
        stream: UnixStream,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        let uid = judged.user().uid();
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

    /// The caller of a connection just accepted, judged, where the bounds
    /// admit another of its user's and the process that connected may ask
    /// -- as the one unit allowed, which tells nothing more.
    fn admitted(&mut self, stream: &UnixStream) -> Result<atomos_peer::Judged<usize>, Refused> {
        let caller = atomos_peer::Caller::of(stream)?;
        self.table.may_connect(caller.user().uid(), boot_time())?;
        Ok(caller.judged(&self.roots, &[peer::UNIT])?)
    }

    /// A record that came on a connection, answered; or the connection's
    /// end.
    fn receive(&mut self, connection: Connection, journal: &mut dyn atomos_journal::Journal) {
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
    fn end(&mut self, connection: Connection, journal: &mut dyn atomos_journal::Journal) {
        let effects = self.table.closed(connection);
        self.connections.remove(&connection);
        self.carry_out(effects, journal);
    }

    /// A person's timer expired: closed, and the wake spent. The timers
    /// come first in a wait, so the one that expired is the one armed: no
    /// record or end of a connection read since replaced or closed it.
    fn expired(&mut self, uid: u32, journal: &mut dyn atomos_journal::Journal) {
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
    fn carry_out(&mut self, effects: Vec<Effect>, journal: &mut dyn atomos_journal::Journal) {
        for effect in effects {
            self.carry_out_one(effect, journal);
        }
    }

    /// Does one thing the table asks: false for a timer the kernel would
    /// not set, said, its person's wake spent and their earlier timer
    /// closed -- no wake is held that the kernel does not hold.
    fn carry_out_one(&mut self, effect: Effect, journal: &mut dyn atomos_journal::Journal) -> bool {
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
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-wake: {text}"),
    ));
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Instant;

    use atomos_journal::notify::{SHORTEST_BEAT, Systemd};
    use atomos_peer::Roots;
    use atomos_syscall::time::TimerfdClockId;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::Broker;

    /// The beats `heard` holds, told since it was last read.
    fn beats_in(heard: &UnixDatagram) -> usize {
        let mut said = [0_u8; 64];
        let mut beats = 0;
        while let Ok(length) = heard.recv(&mut said) {
            beats += usize::from(said.get(..length) == Some(&b"WATCHDOG=1"[..]));
        }
        beats
    }

    /// Requirement: D-20261224-1434-20 item 1 -- the broker's wait, cut by
    /// signals, beats at every beat still (coretech-r23). Technique: fault
    /// injection, a storm of signals -- every wait ended by a handler
    /// (`EINTR`) at once -- until three beats were heard, or
    /// `Timeout::Answer` passed, then a failure that ends the loop; systemd
    /// heard on a socket of the test's own. Oracle: `signal(7)`, a `poll(2)`
    /// a handler interrupted is never restarted; `sd_notify(3)` and
    /// `sd_watchdog_enabled(3)`, told every half of the watchdog's time.
    /// Asked again with the whole beat, the wait would tell nothing until
    /// the bound.
    #[test]
    fn a_storm_of_signals_puts_off_no_beat_of_the_broker() {
        let place = atomos_testkit::shallow::directory("wake").expect("a directory");
        let notify = place.path().join("notify");
        let heard = UnixDatagram::bind(&notify).expect("systemd's socket");
        heard.set_nonblocking(true).expect("read without waiting");
        let mut systemd = Systemd {
            socket: Some(notify.display().to_string()),
            watchdog: Some(SHORTEST_BEAT * 20),
        };
        // Never waited on: every wait is the storm's.
        let (listener, _peer) = UnixDatagram::pair().expect("a socket");
        let mut broker = Broker::new(
            OwnedFd::from(listener),
            Roots {
                groups: place.path().join("groups"),
                users: place.path().join("users"),
                sessions: place.path().join("sessions"),
            },
            TimerfdClockId::Boottime,
        );
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut beats = 0;
        let ended = broker.serve_by(&mut systemd, &mut Vec::new(), None, &mut |_, _| {
            beats += beats_in(&heard);
            if beats < 3 && Instant::now() < deadline {
                Err(Errno::INTR)
            } else {
                Err(Errno::IO)
            }
        });
        assert!(ended.is_err(), "{ended:?}");
        assert!(
            beats >= 3,
            "{beats} beats within {:?}",
            Timeout::Answer.duration()
        );
    }
}
