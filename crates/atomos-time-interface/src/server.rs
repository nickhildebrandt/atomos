// SPDX-License-Identifier: Apache-2.0

//! The one server of the interface: the socket systemd hands its owner,
//! its connections taken through atomos-serving's one core
//! ([`atomos_serving::Serving`], decision 0381) and held to its [`caps`],
//! their calls read and answered with the synchronisation last published,
//! and each new one sent to the watchers ([`Server::publish`]). Its owner's
//! loop waits on [`Server::watched`] beside its own descriptors, at most
//! [`Server::within`], and calls [`Server::served`] when any is ready or
//! that time is up: the synchronising process's round, atomos-testd's
//! thread of its world's clock.
//!
//! **No accept of its own.** The socket is a source of the serving core's
//! own loop, held by the server: the core accepts, names each connection's
//! user as the kernel does, holds it to the caps or closes it as it comes,
//! and waits out a failure to accept -- a process out of descriptors -- by
//! its one backoff, the socket out of the wait meanwhile, so that its
//! owner's loop never turns without an event; what it has to say comes
//! with its message ([`Server::notes`]).
//!
//! **Nothing waits on a caller.** Every socket is read and written without
//! waiting; a connection's calls are answered in order, and while it
//! watches the next is not read. A connection whose peer sends what is no
//! call, a message longer than [`LONGEST_CALL`], or descriptors, is ended;
//! a watcher more than [`BEHIND`] replies behind is cut off, never waited
//! for. At most [`CALLS`] calls of a connection are read at a time:
//! [`Server::pending`] says when more wait, and its owner then looks again
//! at once.

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_event_loop::EventLoop;
use atomos_journal::message::time::{TIME_INTERFACE_CONNECTION_ENDED, TIME_INTERFACE_UNSERVED};
use atomos_journal::{Priority, Said};
use atomos_serving::{Caps, Place, Served, Serving};
use atomos_syscall::event::PollFlags;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply, split};
use atomos_varlink::service::{Failure, Info};

use crate::{DEFINITION, INTERFACE, STATUS, Synchronisation, WATCH};

/// The longest call read, NUL not counted: `Status` and `Watch` take no
/// parameter.
pub const LONGEST_CALL: usize = 4096;

/// The most connections held at once.
pub const CONNECTIONS: u32 = 64;

/// The most connections the people of the machine hold together: half.
/// The rest are kept for the system's own accounts, which no person
/// crowds out.
pub const PEOPLE: u32 = CONNECTIONS / 2;

/// The most connections of one account's held at once.
pub const PER_USER: u32 = 8;

/// The first user ID of a person's account (`UID_MIN`, login.defs(5), as
/// Debian sets it): every account from it on -- a person's, or a
/// subordinate ID a person maps in a namespace of its own -- is among the
/// people, but for [`DYNAMIC`]; every one below it is the system's.
pub const FIRST_PERSON: u32 = 1000;

/// The user IDs systemd hands a service of `DynamicUser=yes` (systemd's
/// "Users, Groups, UIDs and GIDs on systemd Systems": 61184 to 65519) --
/// the system's, as the waiter `atomos-time-wait.service` is: no person
/// holds one, and none is counted among the people.
pub const DYNAMIC: std::ops::RangeInclusive<u32> = 61184..=65519;

/// The most calls of one connection read at a time.
pub const CALLS: usize = 8;

/// How many replies a connection may have waiting to be sent: a watcher
/// more than four behind is cut off (decision 0207), and a caller's next
/// call is not read while four wait.
pub const BEHIND: usize = 4;

/// Whether `uid` is a person's: from [`FIRST_PERSON`] on, and not one of
/// systemd's [`DYNAMIC`] users.
#[must_use]
pub fn person(uid: u32) -> bool {
    uid >= FIRST_PERSON && !DYNAMIC.contains(&uid)
}

/// `count`, which is above nought.
const fn above_nought(count: u32) -> NonZeroU32 {
    match NonZeroU32::new(count) {
        Some(count) => count,
        None => NonZeroU32::MIN,
    }
}

/// The caps the serving core holds the interface's connections to: anyone
/// is admitted while fewer than [`PEOPLE`] are held in all, and fewer than
/// [`PER_USER`] of its own account's; the rest up to [`CONNECTIONS`] is a
/// reserve kept for the system's own callers -- every account that is no
/// [`person`]'s ([`system`]) -- so that the people of the machine together
/// hold half at most, and no stranger crowds out the waiter, the updater
/// or the server of the clock. Anyone may ask.
#[must_use]
pub const fn caps() -> Caps {
    Caps::new(above_nought(PEOPLE), above_nought(PER_USER)).with_reserve(CONNECTIONS - PEOPLE)
}

/// Whether the caller at the other end of `stream` is one of the system's
/// own accounts, which the reserve is kept for: the user the kernel names
/// no [`person`]'s, whatever the caller was judged. One the kernel would
/// not name is none.
#[must_use]
pub fn system<Judged>(stream: &UnixStream, _judged: &Judged) -> bool {
    atomos_peer::User::of(stream).is_ok_and(|user| !person(user.uid()))
}

/// What the server says it is (`org.varlink.service.GetInfo`): its
/// program, and that program's version, which the program says as its own
/// (`--version`); `GetInfo` says the version atomos states, as every
/// service of atomos's own (`atomos_varlink::service::Info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Product {
    /// The program that serves.
    pub name: &'static str,
    /// Its version.
    pub version: &'static str,
}

/// One connection, of the user the kernel names (decision 0216), and its
/// place among those the caps allow, given back as it ends.
#[derive(Debug)]
struct Caller {
    connection: Connection,
    uid: u32,
    watching: bool,
    _place: Place,
}

impl Caller {
    /// Whether its next call may be read: not watching, and fewer than
    /// [`BEHIND`] replies waiting to be sent.
    fn idle(&self) -> bool {
        !self.watching && self.connection.queued_messages() < BEHIND
    }
}

/// Why a connection was ended.
#[derive(Debug, thiserror::Error)]
enum Ended {
    /// It failed.
    #[error(transparent)]
    Connection(#[from] atomos_varlink::connection::Error),
    /// Its peer sent a reply where calls are answered.
    #[error("it sent a reply where calls are answered")]
    Reply,
}

/// The interface's socket, in the serving core's loop, and its
/// connections.
#[derive(Debug)]
pub struct Server {
    /// The serving core's loop, which holds the socket alone: what it
    /// accepted and said waits in the list it is dispatched with.
    accepting: EventLoop<Vec<Served>>,
    /// Whether that loop failed, which ends it: said once, and no longer
    /// waited on.
    failed: bool,
    info: Info,
    callers: BTreeMap<u64, Caller>,
    next: u64,
    published: Synchronisation,
    /// What happened that the journal is to hear.
    notes: Vec<Said>,
}

impl Server {
    /// The server of `listener` -- the socket systemd hands its owner, or a
    /// test's -- for `product`, answering with `now` until another is
    /// published.
    ///
    /// # Errors
    ///
    /// Where it cannot be made not to wait, or the serving core's loop not
    /// made or the socket not put in it.
    pub fn listening(
        listener: UnixListener,
        product: Product,
        now: Synchronisation,
    ) -> Result<Self, io::Error> {
        let serving = Serving::new(listener, INTERFACE, caps())?
            .reserved_for(system);
        let accepting = EventLoop::new().map_err(io::Error::other)?;
        accepting
            .handle()
            .insert_source(serving, |served, taken: &mut Vec<Served>| {
                taken.push(served);
            })
            .map_err(io::Error::other)?;
        Ok(Self {
            accepting,
            failed: false,
            info: Info::of(product.name, &[DEFINITION]),
            callers: BTreeMap::new(),
            next: 0,
            published: now,
            notes: Vec::new(),
        })
    }

    /// The descriptors to wait on, and for what: the serving core's loop,
    /// ready as a connection waits on the socket -- never while the core
    /// waits out a failure to accept -- each connection for what it sends,
    /// and each with bytes queued for room to send them.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        let mut watched = Vec::with_capacity(self.callers.len() + 1);
        if !self.failed {
            watched.push((self.accepting.as_fd(), PollFlags::IN));
        }
        for caller in self.callers.values() {
            let mut events = PollFlags::IN;
            if caller.connection.queued() > 0 {
                events |= PollFlags::OUT;
            }
            watched.push((caller.connection.as_fd(), events));
        }
        watched
    }

    /// Whether a connection holds a call read whole and not yet answered:
    /// its owner then serves again without waiting.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.callers
            .values()
            .any(|caller| caller.idle() && caller.connection.holds_message())
    }

    /// The longest its owner may wait on [`Server::watched`] before it
    /// serves again: nought where a call is pending, what is left of the
    /// serving core's pause after a failure to accept, and none -- an event
    /// alone brings work -- otherwise.
    #[must_use]
    pub fn within(&self) -> Option<Duration> {
        if self.pending() {
            return Some(Duration::ZERO);
        }
        if self.failed {
            return None;
        }
        self.accepting
            .next_deadline()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// What happened that the journal is to hear, since the last call,
    /// each with its message: the serving core's lines, and the server's.
    pub fn notes(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.notes)
    }

    /// Every call that came read and answered, what is queued sent as far
    /// as each socket takes it, and the connections that ended or failed
    /// let go -- their places given back first -- and then the new
    /// connections taken from the serving core, and served alike.
    pub fn served(&mut self) {
        self.answered();
        if self.accepted() {
            self.answered();
        }
    }

    /// Every call that came on a held connection read and answered, what
    /// is queued sent, and the connections that ended let go.
    fn answered(&mut self) {
        let mut gone = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            match read(caller, &self.info, &self.published) {
                Ok(true) => {}
                Ok(false) => {
                    gone.insert(*id, None);
                }
                Err(error) => {
                    gone.insert(*id, Some(said(&error)));
                }
            }
        }
        for (id, caller) in &mut self.callers {
            if let Err(error) = caller.connection.flush() {
                gone.entry(*id).or_insert_with(|| Some(said(&error)));
            }
        }
        self.end(&gone);
    }

    /// `now` sent to every watcher where it differs from the
    /// synchronisation last published; a watcher too far behind is cut
    /// off. What is queued is sent at the next [`Server::served`], or
    /// here as far as each socket takes it now.
    pub fn publish(&mut self, now: Synchronisation) {
        if now == self.published {
            return;
        }
        self.published = now;
        let reply = self.published.reply(true).json();
        let mut behind = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            if !caller.watching {
                continue;
            }
            if caller.connection.queued_messages() >= BEHIND {
                behind.insert(
                    *id,
                    Some(format!("its watcher was more than {BEHIND} replies behind")),
                );
                continue;
            }
            caller.connection.send(&reply, Vec::new());
            if let Err(error) = caller.connection.flush() {
                behind.insert(*id, Some(said(&error)));
            }
        }
        self.end(&behind);
    }

    /// What the serving core took since the last look, without a wait: the
    /// connections it admitted, held, and its lines, kept to be said;
    /// whether it took any. A loop that failed is said once, and waited on
    /// no more.
    fn accepted(&mut self) -> bool {
        if self.failed {
            return false;
        }
        let mut taken = Vec::new();
        if let Err(error) = self.accepting.dispatch(Some(Duration::ZERO), &mut taken) {
            self.failed = true;
            self.notes.push(unserved(format!(
                "{INTERFACE}: its connections are taken no more: {}",
                said(&error)
            )));
        }
        let mut any = false;
        for served in taken {
            match served {
                Served::Connection(held) => {
                    any = true;
                    self.held(held.stream, held.place);
                }
                Served::Said(line) => self.notes.push(line),
            }
        }
        any
    }

    /// A connection the serving core admitted, at `place`, held with the
    /// user the kernel names: one it would not name now is ended, and said.
    fn held(&mut self, stream: UnixStream, place: Place) {
        let uid = match atomos_peer::User::of(&stream) {
            Ok(user) => user.uid(),
            Err(error) => {
                self.notes.push(connection_ended(format!(
                    "{INTERFACE}: a connection was ended at once: {}",
                    said(&error)
                )));
                return;
            }
        };
        self.next += 1;
        self.callers.insert(
            self.next,
            Caller {
                connection: Connection::new(stream, LONGEST_CALL, Descriptors::Refused),
                uid,
                watching: false,
                _place: place,
            },
        );
    }

    /// The connections of `ended` let go -- each giving its place back --
    /// each said with why where it has one: one whose peer hung up has
    /// nothing to say.
    fn end(&mut self, ended: &BTreeMap<u64, Option<String>>) {
        let callers = &mut self.callers;
        for (mut caller, why) in ended
            .iter()
            .filter_map(|(id, why)| Some((callers.remove(id)?, why)))
        {
            // A peer that sent its call and closed its side is sent what
            // waits for it, as far as its socket takes it now.
            let _ = caller.connection.flush();
            if let Some(why) = why {
                self.notes.push(connection_ended(format!(
                    "{INTERFACE}: a connection of uid {} was ended: {why}",
                    caller.uid
                )));
            }
        }
    }
}

/// What came on `caller`'s connection, read, and each call it may make now
/// answered from `published`, [`CALLS`] at most; whether it is still open.
fn read(caller: &mut Caller, info: &Info, published: &Synchronisation) -> Result<bool, Ended> {
    let mut calls = 0;
    loop {
        if calls == CALLS {
            return Ok(true);
        }
        if caller.idle()
            && let Some(received) = caller.connection.received()?
        {
            calls += 1;
            let Message::Call(call) = received.message else {
                return Err(Ended::Reply);
            };
            let reply = answer(&call, info, published);
            if call.oneway {
                continue;
            }
            // A watch stands from its first reply on.
            caller.watching = reply.continues;
            caller.connection.send(&reply.json(), Vec::new());
            continue;
        }
        match caller.connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => return Ok(true),
            Filled::Ended => return Ok(false),
        }
    }
}

/// The reply to `call`, from `published`: `Status` and `Watch`, which take
/// no parameter -- `Watch` with more alone, its reply continuing -- and
/// the service interface's.
fn answer(call: &Call, info: &Info, published: &Synchronisation) -> Reply {
    if let Some(reply) = info.answer(call) {
        return reply;
    }
    let method = call.method.as_str();
    if method != STATUS && method != WATCH {
        return match split(method) {
            Some((interface, _)) if interface == INTERFACE => {
                Failure::MethodNotFound(method.to_owned()).reply()
            }
            Some((interface, _)) => Failure::InterfaceNotFound(interface.to_owned()).reply(),
            None => Failure::MethodNotFound(method.to_owned()).reply(),
        };
    }
    if let Some(parameter) = call.parameters.keys().next() {
        return Failure::InvalidParameter(parameter.clone()).reply();
    }
    if method == STATUS {
        return published.reply(false);
    }
    if !call.more || call.oneway {
        return Failure::ExpectedMore.reply();
    }
    published.reply(true)
}

/// What the interface not served says, `why`, an error: the one place
/// `TIME_INTERFACE_UNSERVED` is said (C-WARNINGS-2) -- for the server's
/// core, the thread that serves it, and a process that could not begin to
/// serve it.
#[must_use]
pub fn unserved(why: impl std::fmt::Display) -> Said {
    (Priority::Error, &TIME_INTERFACE_UNSERVED, why.to_string())
}

/// What a connection ended says, `why`, a warning: the one place
/// `TIME_INTERFACE_CONNECTION_ENDED` is said (C-WARNINGS-2).
fn connection_ended(why: impl std::fmt::Display) -> Said {
    (
        Priority::Warning,
        &TIME_INTERFACE_CONNECTION_ENDED,
        why.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::num::NonZeroU32;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_event_loop::EventLoop;
    use atomos_journal::message::journal::{CONNECTION_CLOSED_AS_IT_CAME, HOLDING_AGAIN};
    use atomos_journal::message::time::TIME_INTERFACE_CONNECTION_ENDED;
    use atomos_json::{Map, json};
    use atomos_serving::Caps;
    use atomos_serving::accepting::{Accepted, Accepting, Polled};
    use atomos_syscall::event::PollFlags;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Info;

    use super::{
        BEHIND, CALLS, CONNECTIONS, DYNAMIC, FIRST_PERSON, PEOPLE, PER_USER, Product, Server,
        answer, caps, person, system,
    };
    use crate::client::{self, Client, Waited};
    use crate::{DEFINITION, INTERFACE, STATUS, Standing, Synchronisation, WATCH};

    fn info() -> Info {
        Info::of("a test", &[DEFINITION])
    }

    #[test]
    fn anyone_is_admitted_within_a_share_that_crowds_out_no_system_caller() {
        // People, subordinate IDs mapped in a namespace among them: from
        // the first person's ID on, but for systemd's dynamic users -- the
        // waiter's -- at both ends of their range.
        assert!(person(FIRST_PERSON));
        assert!(person(100_000));
        assert!(!person(0));
        assert!(!person(FIRST_PERSON - 1));
        assert!(!person(*DYNAMIC.start()));
        assert!(!person(*DYNAMIC.end()));
        assert!(person(DYNAMIC.end() + 1));
        // The serving core holds anyone to its own share and everyone to
        // half of the connections; the other half is a reserve for the
        // system's own callers alone.
        let cap = |count: u32| NonZeroU32::new(count).expect("above nought");
        assert_eq!(
            caps(),
            Caps::new(cap(PEOPLE), cap(PER_USER)).with_reserve(CONNECTIONS - PEOPLE)
        );
        assert_eq!(PEOPLE * 2, CONNECTIONS);
        // The test's own connection: its user is named, and judged as the
        // kernel names it.
        let (one, _other) = UnixStream::pair().expect("a pair");
        let uid = atomos_peer::User::of(&one).expect("named").uid();
        assert_eq!(system(&one, &()), !person(uid));
    }

    #[test]
    fn status_and_watch_are_answered_and_every_other_call_refused_by_the_protocol() {
        let published = Synchronisation::default();
        let called = |method: &str, more: bool, parameters: atomos_json::Value| {
            let mut call = Call::new(
                method,
                atomos_json::from_value::<Map<_, _>>(parameters).expect("an object"),
            );
            call.more = more;
            answer(&call, &info(), &published)
        };
        let status = called(STATUS, false, json!({}));
        assert_eq!(status.error, None);
        assert!(!status.continues);
        assert_eq!(
            Synchronisation::replied(&status.parameters),
            Ok(Synchronisation::default())
        );
        // Asked with more, Status is answered once all the same.
        assert!(!called(STATUS, true, json!({})).continues);
        let watch = called(WATCH, true, json!({}));
        assert_eq!(watch.error, None);
        assert!(watch.continues);
        for (reply, error) in [
            (
                called(WATCH, false, json!({})),
                "org.varlink.service.ExpectedMore",
            ),
            (
                called(STATUS, false, json!({"now": true})),
                "org.varlink.service.InvalidParameter",
            ),
            (
                called("de.ts13.atomos.Time.Set", false, json!({})),
                "org.varlink.service.MethodNotFound",
            ),
            (
                called("org.example.Clock.Status", false, json!({})),
                "org.varlink.service.InterfaceNotFound",
            ),
            (
                called("nothing", false, json!({})),
                "org.varlink.service.MethodNotFound",
            ),
        ] {
            assert_eq!(reply.error.as_deref(), Some(error), "{reply:?}");
        }
        let described = called("org.varlink.service.GetInfo", false, json!({}));
        assert_eq!(described.parameters["interfaces"][1], INTERFACE);
        let mut oneway = Call::new(WATCH, Map::new());
        oneway.more = true;
        oneway.oneway = true;
        assert_eq!(
            answer(&oneway, &info(), &published).error.as_deref(),
            Some("org.varlink.service.ExpectedMore")
        );
    }

    /// A server of the test's on `listener`, answering with `now`.
    fn server(listener: UnixListener, now: Synchronisation) -> Server {
        Server::listening(
            listener,
            Product {
                name: "a test",
                version: "0",
            },
            now,
        )
        .expect("served")
    }

    /// `server`'s connections served until `done` holds of it, within an
    /// answer's bound.
    fn served_until(server: &mut Server, done: impl Fn(&Server) -> bool) {
        let bound = Timeout::Answer.duration();
        let deadline = Instant::now() + bound;
        // Waited on as the serving thread waits on them.
        let mut event_loop = EventLoop::<()>::new().expect("a loop");
        while !done(server) {
            assert!(Instant::now() < deadline, "not done in time");
            let within = server.within().map_or(bound, |within| within.min(bound));
            crate::serving::waited_in(&mut event_loop, server, Some(within), &mut ())
                .expect("waited");
            server.served();
        }
    }

    /// Whether `server` holds a watcher told all it was sent.
    fn watched_and_told(server: &Server) -> bool {
        server
            .callers
            .values()
            .any(|caller| caller.watching && caller.connection.queued() == 0)
    }

    /// A clock that stands as `standing`, and nothing else known.
    fn standing(standing: Standing) -> Synchronisation {
        Synchronisation {
            standing,
            ..Synchronisation::default()
        }
    }

    #[test]
    fn a_watcher_is_told_each_change_of_the_clock_once_and_nothing_where_none_came() {
        // State transitions: unset, synchronised, lost into holdover,
        // unsettable, and set back to unset at the end -- each published
        // twice, the second no change: each told once, as the next told is
        // the next change, never the same again.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut server = server(
            UnixListener::bind(&path).expect("bound"),
            Synchronisation::default(),
        );
        let within = Timeout::Answer.duration();
        let mut watching = Client::connect(&path)
            .expect("connected")
            .watch(within)
            .expect("watched");
        served_until(&mut server, watched_and_told);
        assert_eq!(
            watching.next(within).expect("now").standing,
            Standing::Unset
        );
        for next in [
            Standing::Synchronised,
            Standing::Holdover,
            Standing::Unsettable {
                reason: "no server to ask".to_owned(),
            },
            Standing::Unset,
        ] {
            server.publish(standing(next.clone()));
            server.publish(standing(next.clone()));
            served_until(&mut server, watched_and_told);
            assert_eq!(watching.next(within).expect("told").standing, next);
        }
        assert_eq!(server.published, standing(Standing::Unset));
        let notes = server.notes();
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// Verifies: REQ-TIME-164. Technique: scenario, state-transition. Oracle: specification.
    #[test]
    fn a_waiter_follows_the_service_started_again_on_the_socket_it_keeps() {
        // Socket activation: systemd keeps the socket, and the service is
        // started again under the waiter -- its connection ended after it
        // was answered, its next held until the new service answers.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let kept = UnixListener::bind(&path).expect("bound");
        let mut first = server(kept.try_clone().expect("a copy"), standing(Standing::Unset));
        let (waited, ()) = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                client::wait(
                    &path,
                    Timeout::Answer.duration(),
                    Timeout::Answer.duration(),
                )
            });
            served_until(&mut first, watched_and_told);
            drop(first);
            // The new service: answering a watch again, and then saying
            // the clock synchronised.
            let mut again = server(
                kept.try_clone().expect("a copy"),
                standing(Standing::Holdover),
            );
            served_until(&mut again, watched_and_told);
            again.publish(standing(Standing::Synchronised));
            served_until(&mut again, |_| waiter.is_finished());
            (waiter.join().expect("waited"), ())
        });
        assert_eq!(
            waited.expect("waited"),
            Waited::Synchronised(standing(Standing::Synchronised))
        );
    }

    #[test]
    fn a_wait_with_no_bound_waits_past_holdover_and_unsettable_and_ends_synchronised_alone() {
        // Requirement: the coordinator's ruling of 2026-12-26 on the target
        // of the clock synchronised -- its waiter waits with no bound and
        // ends well only once the clock is synchronised. Technique: state
        // transitions under the wait -- holdover, unsettable, which ends a
        // bounded wait at once, unset again -- then synchronised. Oracle:
        // the interface's states (decision 0207, *The interface*): a wait
        // that ended short of synchronised would have answered before the
        // last publish, never with what it says; and nothing said of a
        // socket that was there throughout.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut serving = server(
            UnixListener::bind(&path).expect("bound"),
            standing(Standing::Holdover),
        );
        let mut told = Vec::new();
        let waited = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                client::synchronised(
                    &path,
                    Timeout::Answer.duration(),
                    &mut |presence: &client::Presence| {
                        told.push(format!("{presence:?}"));
                    },
                )
            });
            served_until(&mut serving, watched_and_told);
            for next in [
                Standing::Unsettable {
                    reason: "no clock".to_owned(),
                },
                Standing::Unset,
            ] {
                serving.publish(standing(next));
                served_until(&mut serving, watched_and_told);
            }
            serving.publish(standing(Standing::Synchronised));
            served_until(&mut serving, |_| waiter.is_finished());
            waiter.join().expect("waited")
        });
        assert_eq!(
            waited.expect("synchronised"),
            standing(Standing::Synchronised)
        );
        // Its socket there throughout: nothing said of it.
        assert_eq!(told, Vec::<String>::new());
    }

    #[test]
    fn a_socket_gone_away_is_said_once_waited_for_by_its_directory_and_said_back_once() {
        // Requirement: the coordinator's follow-up of 2026-12-26 -- a waiter
        // with no bound whose service's socket is stopped (the breakers of
        // `time:kept` and `time:nts_served` stop it) does not end, nor say a
        // line at each turn: it says once that the service is away, waits
        // for the socket's directory to change, and says once that it is
        // back. Technique: state transitions as systemd makes them -- the
        // service stopped with its socket, which leaves the file and refuses
        // (`RemoveOnStop=` unset, systemd.socket(5)); names made and changed
        // in the directory meanwhile, none of them the socket; the file taken
        // away and bound again, as a socket unit started again does. Oracle:
        // what the waiter told, in order, and its end, synchronised.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut first = server(
            UnixListener::bind(&path).expect("bound"),
            standing(Standing::Holdover),
        );
        let (said, presences) = std::sync::mpsc::channel();
        let waited = std::thread::scope(|scope| {
            let waiter = scope.spawn(move || {
                client::synchronised(
                    &path,
                    Timeout::Answer.duration(),
                    &mut |presence: &client::Presence| {
                        said.send(match presence {
                            client::Presence::Away(_) => "away",
                            client::Presence::Back => "back",
                        })
                        .expect("heard");
                    },
                )
            });
            served_until(&mut first, watched_and_told);
            // Stopped with its socket: the connection ended, the file left.
            drop(first);
            assert_eq!(
                presences
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("away said"),
                "away"
            );
            // The directory changes, the socket stays away: nothing more is
            // said.
            for name in ["steer", "other", "steer"] {
                std::fs::write(directory.path().join(name), b"").expect("written");
            }
            assert!(!waiter.is_finished());
            // Started again: the file taken away and bound anew.
            let path = directory.path().join(INTERFACE);
            std::fs::remove_file(&path).expect("removed");
            let mut again = server(
                UnixListener::bind(&path).expect("bound again"),
                standing(Standing::Holdover),
            );
            served_until(&mut again, watched_and_told);
            again.publish(standing(Standing::Synchronised));
            served_until(&mut again, |_| waiter.is_finished());
            waiter.join().expect("waited")
        });
        assert_eq!(
            waited.expect("synchronised"),
            standing(Standing::Synchronised)
        );
        assert_eq!(presences.try_iter().collect::<Vec<_>>(), ["back"]);
    }

    #[test]
    fn a_socket_that_is_not_there_at_first_is_said_away_once_and_back_once_it_is_bound() {
        // The waiter started before its service's socket was ever bound --
        // the file not there at all: said away once, back once it is.
        // Technique: state transition, not there to bound. Oracle: what it
        // told, and its end.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let (said, presences) = std::sync::mpsc::channel();
        let waited = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                client::synchronised(
                    &path,
                    Timeout::Answer.duration(),
                    &mut |presence: &client::Presence| {
                        said.send(matches!(presence, client::Presence::Back))
                            .expect("heard");
                    },
                )
            });
            assert!(
                !presences
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("away said")
            );
            let mut serving = server(
                UnixListener::bind(&path).expect("bound"),
                standing(Standing::Synchronised),
            );
            served_until(&mut serving, |_| waiter.is_finished());
            waiter.join().expect("waited")
        });
        assert_eq!(
            waited.expect("synchronised"),
            standing(Standing::Synchronised)
        );
        assert_eq!(presences.try_iter().collect::<Vec<_>>(), [true]);
    }

    /// Verifies: REQ-TIME-164, REQ-TIME-200. Technique: boundary, fault-injection.
    /// Oracle: specification.
    #[test]
    fn a_service_that_ends_a_connection_before_it_answers_is_a_failure_and_none_a_wait_unmet() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        // Nothing listens: no service.
        assert!(client::wait(&path, Duration::ZERO, Timeout::Answer.duration()).is_err());
        let listener = UnixListener::bind(&path).expect("bound");
        // Accepted, its call read, and closed unanswered.
        let ended = std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                client::wait(
                    &path,
                    Timeout::Answer.duration(),
                    Timeout::Answer.duration(),
                )
            });
            let mut accepted = taken_once(&listener);
            assert_eq!(message(&mut accepted)["method"], WATCH);
            drop(accepted);
            asking.join().expect("waited")
        });
        assert!(ended.is_err(), "{ended:?}");
        // Answered, never synchronised, and no time to wait: not yet, as
        // told.
        let mut unset = server(listener, standing(Standing::Holdover));
        let waited = std::thread::scope(|scope| {
            let asking =
                scope.spawn(|| client::wait(&path, Duration::ZERO, Timeout::Answer.duration()));
            served_until(&mut unset, |_| asking.is_finished());
            asking.join().expect("waited")
        });
        assert_eq!(
            waited.expect("waited"),
            Waited::NotYet(standing(Standing::Holdover))
        );
        // Unsettable: ended at once, with why.
        unset.publish(standing(Standing::Unsettable {
            reason: "no clock".to_owned(),
        }));
        let waited = std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                client::wait(
                    &path,
                    Timeout::Answer.duration(),
                    Timeout::Answer.duration(),
                )
            });
            served_until(&mut unset, |_| asking.is_finished());
            asking.join().expect("waited")
        });
        assert_eq!(
            waited.expect("waited"),
            Waited::Unsettable {
                reason: "no clock".to_owned()
            }
        );
    }

    #[test]
    fn a_stranger_holds_its_share_and_the_next_connection_is_ended_at_once() {
        // Whoever the test runs as is judged as anyone is: its share of
        // the connections taken, the next one is ended unanswered, said
        // once; one of its connections ended, it is admitted again.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut server = server(
            UnixListener::bind(&path).expect("bound"),
            Synchronisation::default(),
        );
        let within = Timeout::Answer.duration();
        let mut held: Vec<_> = (0..PER_USER)
            .map(|_| {
                Client::connect(&path)
                    .expect("connected")
                    .watch(within)
                    .expect("watched")
            })
            .collect();
        served_until(&mut server, |server| {
            u32::try_from(server.callers.len()) == Ok(PER_USER)
                && server
                    .callers
                    .values()
                    .all(|caller| caller.watching && caller.connection.queued() == 0)
        });
        // Refused twice while the share is held: closed as it came, said at
        // the first and the second of the run, as the serving core says a
        // run at each doubling.
        for _ in 0..2 {
            let refused = std::thread::scope(|scope| {
                let asking =
                    scope.spawn(|| Client::connect(&path).expect("connected").status(within));
                served_until(&mut server, |_| asking.is_finished());
                asking.join().expect("asked")
            });
            assert!(refused.is_err(), "{refused:?}");
        }
        let notes = server.notes();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes
                .iter()
                .all(|(_, message, _)| message.id == CONNECTION_CLOSED_AS_IT_CAME.id),
            "{notes:?}"
        );
        // One let go: admitted again, and the run's end said.
        drop(held.pop());
        let asked = std::thread::scope(|scope| {
            let asking = scope.spawn(|| Client::connect(&path).expect("connected").status(within));
            served_until(&mut server, |_| asking.is_finished());
            asking.join().expect("asked")
        });
        assert_eq!(asked.expect("answered"), Synchronisation::default());
        let notes = server.notes();
        assert!(
            notes
                .iter()
                .any(|(_, message, _)| message.id == HOLDING_AGAIN.id),
            "{notes:?}"
        );
        for watching in &mut held {
            assert_eq!(
                watching.next(within).expect("now").standing,
                Standing::Unset
            );
        }
    }

    #[test]
    fn a_watcher_that_reads_nothing_is_cut_off_once_too_far_behind() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut server = server(
            UnixListener::bind(&path).expect("bound"),
            Synchronisation::default(),
        );
        let _watching = Client::connect(&path)
            .expect("connected")
            .watch(Timeout::Answer.duration())
            .expect("watched");
        served_until(&mut server, watched_and_told);
        // Changes published faster than they are read, each of a reason
        // as long as the interface takes: once the socket takes no more,
        // they wait -- four at most, as decision 0207 says, by count.
        let mut published = 0_u32;
        let mut waited_for_room = false;
        let mut most = 0;
        while !server.callers.is_empty() {
            assert!(published < 100_000, "never cut off");
            published += 1;
            server.publish(standing(Standing::Unsettable {
                reason: format!("{published}{}", "r".repeat(crate::wire::TEXT - 8)),
            }));
            most = server
                .callers
                .values()
                .map(|caller| caller.connection.queued_messages())
                .fold(most, usize::max);
            // What is queued is waited on for room to send it.
            waited_for_room |= server
                .watched()
                .iter()
                .any(|(_, events)| events.contains(PollFlags::OUT));
        }
        assert!(waited_for_room);
        assert_eq!(most, BEHIND);
        let notes = server.notes();
        assert!(
            notes.iter().any(|(_, message, note)| {
                message.id == TIME_INTERFACE_CONNECTION_ENDED.id
                    && note.contains("its watcher was more than 4 replies behind")
            }),
            "{notes:?}"
        );
    }

    /// The next connection `listener` takes, accepted by the serving core
    /// as the server's own are -- a test's stand-in for a service that
    /// answers nothing -- within an answer's bound.
    fn taken_once(listener: &UnixListener) -> UnixStream {
        let copy = listener.try_clone().expect("a copy");
        copy.set_nonblocking(true).expect("not waiting");
        let mut polled = Polled::new(Accepting::new(copy, "a test")).expect("polled");
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            assert!(Instant::now() < deadline, "no connection in time");
            // The test kit's look: until a connection waits, an answer's
            // bound at most.
            let _ = atomos_testkit::peers::readable(&polled, Timeout::Answer);
            for taken in polled.taken().expect("taken") {
                if let Accepted::Connection(stream) = taken {
                    stream.set_nonblocking(false).expect("waiting");
                    return stream;
                }
            }
        }
    }

    /// What came on `stream` up to its first NUL, a message.
    fn message(stream: &mut UnixStream) -> atomos_json::Value {
        let mut read = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            stream.read_exact(&mut byte).expect("a message");
            if byte[0] == 0 {
                break;
            }
            read.push(byte[0]);
        }
        atomos_json::from_slice(&read).expect("JSON")
    }

    #[test]
    fn a_one_way_call_is_unanswered_a_reply_ends_its_sender_and_a_shut_socket_is_let_go() {
        // The varlink specification: a call with `oneway` is answered
        // with nothing -- a one-way `Watch`, which is refused, too -- and
        // a caller sends no reply.
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut server = server(
            UnixListener::bind(&path).expect("bound"),
            Synchronisation::default(),
        );
        // More one-way calls at once than are read at a time, then a call:
        // its answer the first that comes.
        let mut asking = UnixStream::connect(&path).expect("connected");
        let one_way = format!("{{\"method\":\"{WATCH}\",\"oneway\":true}}\0");
        let calls = format!("{}{{\"method\":\"{STATUS}\"}}\0", one_way.repeat(CALLS + 1));
        asking.write_all(calls.as_bytes()).expect("sent");
        let answer = std::thread::scope(|scope| {
            let reading = scope.spawn(|| message(&mut asking));
            served_until(&mut server, |_| reading.is_finished());
            reading.join().expect("read")
        });
        assert_eq!(answer.get("error"), None, "{answer}");
        // Published while it watches nothing: told nothing, still held.
        server.publish(standing(Standing::Synchronised));
        assert_eq!(server.callers.len(), 1);
        // A reply sent: ended, and said.
        let mut replying = UnixStream::connect(&path).expect("connected");
        replying.write_all(b"{\"parameters\":{}}\0").expect("sent");
        served_until(&mut server, |server| !server.notes.is_empty());
        let notes = server.notes();
        assert!(notes[0].2.contains("was ended"), "{notes:?}");
        // A caller shut for reading, asking: its answer cannot be sent --
        // let go, said.
        let deaf = UnixStream::connect(&path).expect("connected");
        deaf.shutdown(Shutdown::Read).expect("shut");
        (&deaf)
            .write_all(format!("{{\"method\":\"{STATUS}\"}}\0").as_bytes())
            .expect("sent");
        served_until(&mut server, |server| !server.notes.is_empty());
        let notes = server.notes();
        assert!(notes[0].2.contains("was ended"), "{notes:?}");
        // A watcher shut for reading once told: what is published next
        // cannot be sent -- let go, said.
        let mut watching = UnixStream::connect(&path).expect("connected");
        watching
            .write_all(format!("{{\"method\":\"{WATCH}\",\"more\":true}}\0").as_bytes())
            .expect("sent");
        let told = std::thread::scope(|scope| {
            let reading = scope.spawn(|| message(&mut watching));
            served_until(&mut server, |_| reading.is_finished());
            reading.join().expect("read")
        });
        assert_eq!(told.get("continues"), Some(&atomos_json::Value::Bool(true)));
        watching.shutdown(Shutdown::Read).expect("shut");
        server.publish(standing(Standing::Holdover));
        let notes = server.notes();
        assert!(
            notes.iter().any(|(_, _, note)| note.contains("was ended")),
            "{notes:?}"
        );
        assert_eq!(server.callers.len(), 1, "the one asking alone is held");
    }
}
