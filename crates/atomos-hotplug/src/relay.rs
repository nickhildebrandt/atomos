// SPDX-License-Identifier: Apache-2.0

//! The relay (roadmap M4.176; decision 0310, "The unit"): logind heard on
//! the system bus by a process of an account of its own, [`ACCOUNT`],
//! without capability, and told to the USB admission service on its
//! socket ([`crate::presence::interface`]) -- so that the service, root
//! with no capability, reaches no system bus: systemd and D-Bus take any
//! process of root's for an administrator, whatever its capabilities
//! (CONTRIBUTING §12b).
//!
//! **What it tells.** At every wake it asks logind afresh for the seat's
//! active session and whether the machine is going to sleep (the study's
//! B5.3), and tells the service the state in full and what logind said
//! since the last call answered, in order, whenever either is new: a
//! service that starts again needs no history of the relay's, and a relay
//! that starts again none of the service's, whose latch is kept in its
//! runtime directory. What it told and was not answered -- the service
//! ended before its round -- is told again, first, on the next
//! connection; what logind said while the service could not be told is
//! told then too, at most [`HELD`] things, the oldest beyond them told as
//! a loss, which latches every session.
//!
//! **What wakes it**, each an event, never a time: logind's signals; logind
//! writing a session's file in its sessions' directory -- the one trace of
//! a session that stops `opening`, whose `State` logind changes by no
//! signal (systemd 257.13 and 263: `session_send_changed` names `State`
//! nowhere; `session_save` writes `STATE=` at the end of the session's
//! scope job, `match_job_removed`), watched by inotify as `sd_login_monitor`
//! watches it; the service's socket made in its directory, after the
//! service started again; the service's answers; and systemd's stop.
//!
//! **It holds no inhibitor of sleep.** logind grants a `delay` inhibitor to
//! a process that is not root through polkit alone, which no image has
//! (decision 0209; measured in QEMU, 2026-12-25): the sleep waits for the
//! service's round through the sleep's unit instead ([`crate::sleep`]), and
//! the relay tells the sleep as logind says it.
//!
//! **It ends** where logind's bus cannot be heard, or its watches cannot be
//! made: its unit starts it again, and until then the service counts
//! nobody present, as it does without a relay.

use std::collections::VecDeque;
use std::io::Write;
use std::num::NonZeroU64;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use atomos_dbus::address::{self, Address};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;

use crate::presence::interface::{HEARD, LONGEST, Told};
use crate::presence::logind::Logind;
use crate::presence::{Heard, Session};
use crate::program::{Stop, Unstarted};
use crate::say;

/// The relay's account: a system account of its own, whose group -- made
/// with it, holding nobody else (CONTRIBUTING §12b) -- the service runs in
/// and judges each connection by.
pub const ACCOUNT: &str = "atomos-hotplug-relay";

/// How many calls the relay tells ahead of their answers at most: what
/// logind says meanwhile waits for the next.
pub const IN_FLIGHT: usize = 4;

/// How many things heard the relay holds while the service cannot be told
/// at most: beyond them the oldest are told as one loss.
pub const HELD: usize = IN_FLIGHT * HEARD;

/// Where the relay finds what it acts on.
#[derive(Debug, Clone)]
pub struct Places {
    /// The system bus's address.
    pub bus: String,
    /// logind's sessions' directory: `/run/systemd/sessions`.
    pub sessions: PathBuf,
    /// The service's socket.
    pub socket: PathBuf,
}

/// Where logind keeps its sessions' files, below `/run`.
const SESSIONS: &str = "systemd/sessions";

/// How a relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// A stop was asked.
    Stopped,
    /// It could not go on, said.
    Failed,
}

/// The system bus's address on the machine whose root is `root`: its
/// socket, [`address::SYSTEM_BUS`]'s, below the root, written as a D-Bus
/// address writes any path.
fn system_bus(root: &Path) -> String {
    let socket = address::SYSTEM_BUS.trim_start_matches("unix:path=/");
    Address::of_socket(&root.join(socket)).to_string()
}

/// `atomos-hotplug relay --seat <seat>` on the machine whose root is
/// `root`, stopped as `stopped` makes it -- systemd's `SIGTERM`, read from
/// a descriptor ([`crate::program::Terminated`]) on a machine. Its exit
/// status: 0 where it was asked to stop, 1 where it could not start or go
/// on, said.
pub fn started<S: Stop>(
    seat: &str,
    root: &Path,
    stopped: impl FnOnce() -> Result<S, Unstarted>,
    journal: &mut dyn Write,
) -> u8 {
    let run = root.join("run");
    let places = Places {
        bus: system_bus(root),
        sessions: run.join(SESSIONS),
        socket: run.join(crate::presence::interface::SOCKET),
    };
    let stop = match stopped() {
        Ok(stop) => stop,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    match relay(&places, seat, &stop, journal) {
        Ended::Stopped => 0,
        Ended::Failed => 1,
    }
}

/// One call told and not answered yet: what logind said in it.
#[derive(Debug)]
struct Sent {
    heard: Vec<Heard>,
}

/// The relay's state between its wakes.
struct Relay<'a> {
    seat: &'a str,
    logind: Logind,
    /// The service's connection, while it can be told.
    service: Option<Connection>,
    /// The calls told on it and not answered, oldest first.
    unanswered: VecDeque<Sent>,
    /// What logind said and the service was not told yet, in order.
    pending: Vec<Heard>,
    /// The state last told on this connection; none before the first.
    last: Option<(Option<Session>, bool)>,
    /// Whether the service could not be told, said once.
    untold: Untold,
}

/// Whether the service could not be told: said once, and again only after
/// it was told since.
#[derive(Debug, Default)]
struct Untold {
    said: bool,
}

impl Untold {
    /// That the service cannot be told, for `why`, said where it was not
    /// since the service was last told.
    fn say(&mut self, why: &str, journal: &mut dyn Write) {
        if !std::mem::replace(&mut self.said, true) {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "the USB admission service cannot be told logind's state, so it counts \
                     nobody present until it can: {why}"
                ),
            );
        }
    }

    /// The service told again: said where it could not be before.
    fn told(&mut self, journal: &mut dyn Write) {
        if std::mem::take(&mut self.said) {
            say(
                journal,
                Priority::Info,
                "the USB admission service is told logind's state again",
            );
        }
    }
}

/// The relay for the seat `seat` at `places`, until `stop` asks it to end:
/// logind heard and told to the service ([`Ended`]).
pub fn relay(places: &Places, seat: &str, stop: &impl Stop, journal: &mut dyn Write) -> Ended {
    let logind = match Logind::connect(&places.bus, seat) {
        Ok(logind) => logind,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "the system bus cannot be reached, so the USB admission service counts \
                     nobody present until the relay starts again: {}",
                    said(&error)
                ),
            );
            return Ended::Failed;
        }
    };
    let watches = match Watches::made(&places.sessions, &places.socket) {
        Ok(watches) => watches,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "the USB admission service counts nobody present until the relay starts \
                     again: {}",
                    said(&error)
                ),
            );
            return Ended::Failed;
        }
    };
    let mut relay = Relay {
        seat,
        logind,
        service: None,
        unanswered: VecDeque::new(),
        pending: Vec::new(),
        last: None,
        untold: Untold::default(),
    };
    match relay.relayed(places, stop, &watches, journal) {
        Ok(()) => Ended::Stopped,
        Err(why) => {
            say(journal, Priority::Error, said(&why));
            Ended::Failed
        }
    }
}

/// Why a relay that started could not go on.
#[derive(Debug, thiserror::Error)]
enum Unrelayed {
    /// logind's state could not be asked.
    #[error(
        "logind cannot be heard, so the USB admission service counts nobody present until the \
         relay starts again"
    )]
    Unheard(#[source] crate::presence::logind::Error),
    /// The wait for what wakes it failed.
    #[error("the relay cannot wait")]
    Unwaited(#[source] Errno),
}

impl Relay<'_> {
    /// The relay's run at `places` until `stop` asks it to end, watching
    /// `watches`: logind asked at every wake and told the service.
    fn relayed(
        &mut self,
        places: &Places,
        stop: &impl Stop,
        watches: &Watches,
        journal: &mut dyn Write,
    ) -> Result<(), Unrelayed> {
        self.reach(&places.socket, journal);
        loop {
            // What logind sent while the state was asked is read already by
            // [`Logind::state`], which asks again until nothing came
            // meanwhile.
            let now = self
                .logind
                .state(&mut self.pending)
                .map_err(Unrelayed::Unheard)?;
            bound(&mut self.pending);
            self.tell(&now, journal);
            let woke = wait(stop, &self.logind, watches, self.service.as_ref())
                .map_err(Unrelayed::Unwaited)?;
            if woke.stopped && stop.asked() {
                return Ok(());
            }
            // The service's end read before its socket made again: a
            // service started again is reached by the watch that woke with
            // it.
            if woke.service
                && let Some(service) = self.service.take()
            {
                self.answered(service, journal);
            }
            if woke.watched && watches.drained() {
                self.reach(&places.socket, journal);
            }
        }
    }

    /// The service's socket at `socket` connected to, where the service is
    /// not told yet: nothing where it listens on none -- its socket made
    /// again wakes the relay.
    fn reach(&mut self, socket: &Path, journal: &mut dyn Write) {
        if self.service.is_some() {
            return;
        }
        match UnixStream::connect(socket) {
            Ok(stream) => {
                self.service = Some(Connection::new(stream, LONGEST, Descriptors::Refused));
                self.untold.told(journal);
            }
            Err(error) => self.untold.say(&error.to_string(), journal),
        }
    }

    /// The state `now` and what logind said, told where either is new and
    /// fewer than [`IN_FLIGHT`] calls wait for their answers.
    fn tell(&mut self, now: &(Option<Session>, bool), journal: &mut dyn Write) {
        let Some(service) = self.service.as_mut() else {
            return;
        };
        while (self.last.as_ref() != Some(now) || !self.pending.is_empty())
            && self.unanswered.len() < IN_FLIGHT
        {
            let heard: Vec<Heard> = self
                .pending
                .drain(..self.pending.len().min(HEARD))
                .collect();
            let told = Told {
                seat: self.seat.to_owned(),
                session: now.0.clone(),
                sleeping: now.1,
                heard,
            };
            service.send(&told.call().json(), Vec::new());
            self.unanswered.push_back(Sent { heard: told.heard });
            self.last = Some(now.clone());
        }
        if let Err(error) = service.flush() {
            self.lose(&said(&error), journal);
        }
    }

    /// The service's answers read on `service`, its connection: each
    /// answers the oldest call told. The connection is kept where it goes
    /// on.
    fn answered(&mut self, mut service: Connection, journal: &mut dyn Write) {
        let mut read =
            || -> Result<(Vec<Option<String>>, bool), atomos_varlink::connection::Error> {
                let mut ended = false;
                loop {
                    match service.fill()? {
                        Filled::Read => {}
                        Filled::Waiting => break,
                        Filled::Ended => {
                            ended = true;
                            break;
                        }
                    }
                }
                let mut answers = Vec::new();
                while let Some(received) = service.received()? {
                    answers.push(answer(received.message)?);
                }
                Ok((answers, ended))
            };
        let (answers, ended) = match read() {
            Ok((answers, ended)) => (
                answers,
                ended.then(|| said(&atomos_varlink::connection::Error::Ended)),
            ),
            Err(error) => (Vec::new(), Some(said(&error))),
        };
        for refusal in answers {
            if self.unanswered.pop_front().is_none() {
                self.lose("it answered a call the relay did not make", journal);
                return;
            }
            if let Some(refusal) = refusal {
                say(
                    journal,
                    Priority::Error,
                    format_args!("the USB admission service refused what logind said: {refusal}"),
                );
            }
        }
        match ended {
            Some(why) => self.lose(&why, journal),
            None => self.service = Some(service),
        }
    }

    /// The service no longer told, for `why`, said once: what it was told
    /// and did not answer is held to be told again first.
    fn lose(&mut self, why: &str, journal: &mut dyn Write) {
        self.service = None;
        self.last = None;
        let mut held: Vec<Heard> = self
            .unanswered
            .drain(..)
            .flat_map(|sent| sent.heard)
            .collect();
        held.append(&mut self.pending);
        self.pending = held;
        bound(&mut self.pending);
        self.untold.say(why, journal);
    }
}

/// An answer of the service's: its error's name, where it refused.
fn answer(message: Message) -> Result<Option<String>, atomos_varlink::connection::Error> {
    match message {
        Message::Reply(reply) => Ok(reply.error),
        Message::Call(_) => Err(atomos_varlink::connection::Error::Unexpected("call")),
    }
}

/// The relay's watches: logind's sessions' directory, and the directory of
/// the service's socket.
struct Watches {
    inotify: OwnedFd,
}

/// A watch that could not be made: its place, and the kernel's answer.
#[derive(Debug, thiserror::Error)]
#[error("{place} cannot be watched")]
struct Unwatched {
    place: String,
    #[source]
    source: Errno,
}

impl Watches {
    /// Watches of `sessions` for a session's file written or removed, and
    /// of `socket`'s directory for a socket made there.
    fn made(sessions: &Path, socket: &Path) -> Result<Self, Unwatched> {
        let unwatched = |place: &Path| {
            let place = place.display().to_string();
            move |source| Unwatched { place, source }
        };
        let inotify = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(unwatched(Path::new("inotify")))?;
        inotify::add_watch(
            &inotify,
            sessions,
            WatchFlags::MOVED_TO | WatchFlags::CREATE | WatchFlags::DELETE,
        )
        .map_err(unwatched(sessions))?;
        let directory = socket.parent().unwrap_or(socket);
        inotify::add_watch(
            &inotify,
            directory,
            WatchFlags::MOVED_TO | WatchFlags::CREATE,
        )
        .map_err(unwatched(directory))?;
        Ok(Self { inotify })
    }

    /// Everything the watches told read; whether anything was.
    fn drained(&self) -> bool {
        let mut buffer = [0_u8; 4096];
        let mut told = false;
        while inotify::read_events(&self.inotify, &mut buffer)
            .is_ok_and(|events| !events.is_empty())
        {
            told = true;
        }
        told
    }
}

/// What woke a wait.
struct Woke {
    stopped: bool,
    watched: bool,
    service: bool,
}

/// Waits for `stop`, logind, the watches or the service.
fn wait(
    stop: &impl Stop,
    logind: &Logind,
    watches: &Watches,
    service: Option<&Connection>,
) -> Result<Woke, Errno> {
    let mut fds = vec![
        PollFd::new(stop, PollFlags::IN),
        PollFd::new(logind, PollFlags::IN),
        PollFd::new(&watches.inotify, PollFlags::IN),
    ];
    if let Some(service) = service {
        fds.push(PollFd::new(service, service.interest()));
    }
    atomos_syscall::io::retry_on_intr(|| atomos_syscall::event::poll(&mut fds, None))?;
    let woke = |at: usize| fds.get(at).is_some_and(|fd| !fd.revents().is_empty());
    Ok(Woke {
        stopped: woke(0),
        watched: woke(2),
        service: woke(3),
    })
}

/// What logind said and is held, `pending`, bounded: beyond [`HELD`], the
/// oldest told as one loss of as many signals -- each may have been a
/// lock -- ahead of the rest, in their order.
fn bound(pending: &mut Vec<Heard>) {
    if pending.len() <= HELD {
        return;
    }
    let excess = pending.len() - (HELD - 1);
    let lost: u64 = pending
        .drain(..excess)
        .map(|heard| match heard {
            Heard::Lost(count) => count.get(),
            _ => 1,
        })
        .fold(0, u64::saturating_add);
    pending.insert(
        0,
        Heard::Lost(NonZeroU64::new(lost).unwrap_or(NonZeroU64::MIN)),
    );
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use proptest::prelude::*;

    use super::{HELD, Untold, bound};
    use crate::presence::Heard;

    /// How many signals of logind's `heard` stands for: a loss its count,
    /// anything else one.
    fn signals(heard: &[Heard]) -> u64 {
        heard
            .iter()
            .map(|each| match each {
                Heard::Lost(count) => count.get(),
                _ => 1,
            })
            .sum()
    }

    /// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-132. Technique: boundary
    /// values -- [`HELD`] things heard, and one more, a loss among those
    /// told as one. Oracle: decision 0310: a signal lost latches, said with
    /// how many; what is held stays in order.
    #[test]
    fn what_is_held_beyond_its_bound_is_told_as_one_loss_of_as_many() {
        let session = "/org/freedesktop/login1/session/c1".to_owned();
        let mut held: Vec<Heard> = (0..HELD).map(|_| Heard::Sleep(true)).collect();
        bound(&mut held);
        assert_eq!(held.len(), HELD);
        assert_eq!(held.first(), Some(&Heard::Sleep(true)));
        let mut held = vec![Heard::Lost(NonZeroU64::new(5).expect("five"))];
        held.extend((1..HELD).map(|_| Heard::Sleep(false)));
        held.push(Heard::Lock(session.clone()));
        bound(&mut held);
        assert_eq!(held.len(), HELD);
        assert_eq!(
            held.first(),
            Some(&Heard::Lost(NonZeroU64::new(6).expect("six")))
        );
        assert_eq!(held.last(), Some(&Heard::Lock(session)));
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: state transition -- untold
    /// twice, told, untold again. Oracle: the relay's description: that the
    /// service cannot be told is said once until it is told again, and that
    /// it is told again only where it could not be before.
    #[test]
    fn that_the_service_cannot_be_told_is_said_once_until_it_is_told_again() {
        let mut untold = Untold::default();
        let mut journal = Vec::new();
        untold.told(&mut journal);
        untold.say("first", &mut journal);
        untold.say("second", &mut journal);
        untold.told(&mut journal);
        untold.say("third", &mut journal);
        let cannot = "<4>atomos-hotplug: the USB admission service cannot be told logind's \
                      state, so it counts nobody present until it can: ";
        assert_eq!(
            String::from_utf8(journal).expect("text"),
            format!(
                "{cannot}first\n<6>atomos-hotplug: the USB admission service is told logind's \
                 state again\n{cannot}third\n"
            )
        );
    }

    fn heard_strategy() -> impl Strategy<Value = Heard> {
        prop_oneof![
            Just(Heard::Lock("/org/freedesktop/login1/session/c1".to_owned())),
            any::<bool>().prop_map(Heard::Sleep),
            (1..1_000_u64)
                .prop_map(|count| Heard::Lost(NonZeroU64::new(count).unwrap_or(NonZeroU64::MIN))),
        ]
    }

    #[test]
    fn the_system_bus_below_a_root_is_written_whatever_the_root_s_path_holds() {
        // Requirement: the system bus below any root is reached at its
        // socket. Technique: error guessing (a comma, which ends a value of
        // an address unescaped). Oracle: the D-Bus Specification's
        // escaping, `%2c`.
        assert_eq!(
            super::system_bus(std::path::Path::new("/")),
            "unix:path=/run/dbus/system_bus_socket"
        );
        assert_eq!(
            super::system_bus(std::path::Path::new("/tmp/a,root")),
            "unix:path=/tmp/a%2croot/run/dbus/system_bus_socket"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-132. Technique:
        /// property -- any run of things heard, bounded. Oracle: decision
        /// 0310: no more than [`HELD`] are held, no signal goes uncounted,
        /// and the newest are kept as they came.
        #[test]
        fn bounded_none_is_uncounted_and_the_newest_are_kept(
            heard in prop::collection::vec(heard_strategy(), 0..(3 * HELD)),
        ) {
            let mut held = heard.clone();
            bound(&mut held);
            prop_assert!(held.len() <= HELD);
            prop_assert_eq!(signals(&held), signals(&heard));
            let kept = held.len().min(HELD - 1);
            prop_assert_eq!(
                held.get(held.len() - kept..),
                heard.get(heard.len() - kept..)
            );
        }
    }
}
