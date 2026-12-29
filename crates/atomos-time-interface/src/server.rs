// SPDX-License-Identifier: Apache-2.0

//! The one server of the interface: the socket systemd hands its owner,
//! its connections accepted and judged ([`admits`]), their calls read and
//! answered with the synchronisation last published, and each new one
//! sent to the watchers ([`Server::publish`]). Its owner's loop waits on
//! [`Server::watched`] beside its own descriptors and calls
//! [`Server::served`] when any is ready: the synchronising process's round,
//! atomos-testd's thread of its world's clock.
//!
//! **Nothing waits on a caller.** Every socket is read and written without
//! waiting; a connection's calls are answered in order, and while it
//! watches the next is not read. A connection whose peer sends what is no
//! call, a message longer than [`LONGEST_CALL`], or descriptors, is ended;
//! a watcher more than [`BEHIND`] replies behind is cut off, never waited
//! for. At most [`CALLS`] calls of a connection are read at a time:
//! [`Server::pending`] says when more wait, and its owner then looks again
//! at once. A connection the kernel would not hand over -- no descriptor
//! left for it -- rests the socket: it is not waited on again until a held
//! connection ends or its owner publishes, so that its owner's loop never
//! turns without an event.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixListener;

use atomos_error::said;
use atomos_syscall::event::PollFlags;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply, split};
use atomos_varlink::service::{Failure, Info};

use crate::{DEFINITION, INTERFACE, STATUS, Synchronisation, WATCH};

/// The longest call read, NUL not counted: `Status` and `Watch` take no
/// parameter.
pub const LONGEST_CALL: usize = 4096;

/// The most connections held at once.
pub const CONNECTIONS: usize = 64;

/// The most connections the people of the machine hold together: half.
/// The rest are the system's own accounts', which no person crowds out.
pub const PEOPLE: usize = CONNECTIONS / 2;

/// The most connections of one account's held at once.
pub const PER_USER: usize = 8;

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

/// Whether a connection of `uid` is admitted while `held` connections are
/// held, by their users: fewer than [`CONNECTIONS`] held, fewer than
/// [`PER_USER`] of `uid`'s, and -- where `uid` is a [`person`]'s -- fewer
/// than [`PEOPLE`] of all people's. Anyone may ask; nobody may crowd out
/// the system's own callers.
#[must_use]
pub fn admits(held: &[u32], uid: u32) -> bool {
    let own = held.iter().filter(|held| **held == uid).count();
    let people = held.iter().filter(|held| person(**held)).count();
    held.len() < CONNECTIONS && own < PER_USER && (!person(uid) || people < PEOPLE)
}

/// What the server says it is (`org.varlink.service.GetInfo`): its program
/// and that program's version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Product {
    /// The program that serves.
    pub name: &'static str,
    /// Its version.
    pub version: &'static str,
}

/// One connection, of the user the kernel names (decision 0216).
#[derive(Debug)]
struct Caller {
    connection: Connection,
    uid: u32,
    watching: bool,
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

/// The interface's socket and its connections.
#[derive(Debug)]
pub struct Server {
    listener: UnixListener,
    info: Info,
    callers: BTreeMap<u64, Caller>,
    next: u64,
    published: Synchronisation,
    /// The users a refusal was said of, until a connection ends: a
    /// refusal is said once, not at each connection refused.
    refused: BTreeSet<u32>,
    /// Whether the last connection could not be accepted, said once until
    /// one is.
    unaccepted: bool,
    /// Whether the socket is waited on: not from a connection the kernel
    /// would not hand over until a held one ends or something is published.
    accepting: bool,
    /// What happened that the journal is to hear.
    notes: Vec<String>,
}

impl Server {
    /// The server of `listener` -- the socket systemd hands its owner, or a
    /// test's -- for `product`, answering with `now` until another is
    /// published.
    ///
    /// # Errors
    ///
    /// Where it cannot be made not to wait.
    pub fn listening(
        listener: UnixListener,
        product: Product,
        now: Synchronisation,
    ) -> Result<Self, io::Error> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            info: Info {
                vendor: "atomos".to_owned(),
                product: product.name.to_owned(),
                version: product.version.to_owned(),
                url: env!("CARGO_PKG_REPOSITORY").to_owned(),
                interfaces: vec![DEFINITION],
            },
            callers: BTreeMap::new(),
            next: 0,
            published: now,
            refused: BTreeSet::new(),
            unaccepted: false,
            accepting: true,
            notes: Vec::new(),
        })
    }

    /// The descriptors to wait on, and for what: the socket for a
    /// connection -- but while it rests -- each connection for what it
    /// sends, and each with bytes queued for room to send them.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        let mut watched = Vec::with_capacity(self.callers.len() + 1);
        if self.accepting {
            watched.push((self.listener.as_fd(), PollFlags::IN));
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

    /// What happened that the journal is to hear, since the last call.
    pub fn notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// New connections taken and judged, every call that came read and
    /// answered, what is queued sent as far as each socket takes it, and
    /// the connections that ended or failed let go.
    pub fn served(&mut self) {
        self.accepted();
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
    /// here as far as each socket takes it now. A resting socket is waited
    /// on again: the owner's round is an event of its own.
    pub fn publish(&mut self, now: Synchronisation) {
        self.accepting = true;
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

    /// The connections waiting, [`CONNECTIONS`] at most at a time -- so
    /// that callers connecting without end hold up its owner's other work
    /// no longer than that -- taken and judged by its user ([`admits`]):
    /// one the judgement refuses -- over its account's share, or of a user
    /// the kernel would not name -- is answered `PermissionDenied` and
    /// ended at once, and said once for its user. One the kernel would not
    /// hand over is said once until one is.
    fn accepted(&mut self) {
        for _ in 0..CONNECTIONS {
            let stream = match self.listener.accept() {
                Ok((stream, _)) => {
                    self.unaccepted = false;
                    stream
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) => {
                    self.accepting = false;
                    if !std::mem::replace(&mut self.unaccepted, true) {
                        self.notes.push(format!(
                            "a connection could not be accepted: {}",
                            said(&error)
                        ));
                    }
                    return;
                }
            };
            let mut connection = Connection::new(stream, LONGEST_CALL, Descriptors::Refused);
            let named = atomos_peer::User::of(&connection).map_err(|error| said(&error));
            let Some(uid) = self.admitted(named.map(atomos_peer::User::uid)) else {
                // Told why before it is ended: the varlink protocol's
                // `PermissionDenied`, the answer to the call it sends --
                // which its caller says as a refusal, not as a service
                // that does not answer -- sent as far as its socket takes
                // it now, a reply of some sixty bytes into an empty
                // socket. Nothing is waited for: a caller that sends its
                // call after the end finds the connection ended, and the
                // varlink client then reads the answer left before it
                // (`atomos_varlink::client::Client::send`); one gone
                // already hears nothing, which is no fault of the server's.
                connection.send(&Failure::PermissionDenied.reply().json(), Vec::new());
                let _ = connection.flush();
                continue;
            };
            self.next += 1;
            self.callers.insert(
                self.next,
                Caller {
                    connection,
                    uid,
                    watching: false,
                },
            );
        }
    }

    /// The user of a connection taken, `named` by the kernel -- or why it
    /// could not say -- where it is admitted ([`admits`]); a connection
    /// refused is said, once for its user while its share is held.
    fn admitted(&mut self, named: Result<u32, String>) -> Option<u32> {
        let uid = match named {
            Ok(uid) => uid,
            Err(why) => {
                self.notes
                    .push(format!("a connection was ended at once: {why}"));
                return None;
            }
        };
        let held: Vec<u32> = self.callers.values().map(|caller| caller.uid).collect();
        if admits(&held, uid) {
            return Some(uid);
        }
        if self.refused.insert(uid) {
            self.notes.push(format!(
                "a connection of uid {uid} was ended at once, and the next are while it \
                 holds its share: {} are held, {} of them its",
                held.len(),
                held.iter().filter(|held| **held == uid).count()
            ));
        }
        None
    }

    /// The connections of `ended` let go, each said with why where it has
    /// one -- one whose peer hung up has nothing to say -- and, where any
    /// was, every user's refusal said again from then on: a share is free.
    fn end(&mut self, ended: &BTreeMap<u64, Option<String>>) {
        let callers = &mut self.callers;
        for (mut caller, why) in ended
            .iter()
            .filter_map(|(id, why)| Some((callers.remove(id)?, why)))
        {
            // A peer that sent its call and closed its side is sent what
            // waits for it, as far as its socket takes it now.
            let _ = caller.connection.flush();
            self.refused.clear();
            self.accepting = true;
            if let Some(why) = why {
                self.notes.push(format!(
                    "a connection of uid {} was ended: {why}",
                    caller.uid
                ));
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_json::{Map, json};
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Info;

    use super::{
        BEHIND, CALLS, CONNECTIONS, DYNAMIC, FIRST_PERSON, PEOPLE, PER_USER, Product, Server,
        admits, answer,
    };
    use crate::client::{self, Client, Waited};
    use crate::{DEFINITION, INTERFACE, STATUS, Standing, Synchronisation, WATCH};

    fn info() -> Info {
        Info {
            vendor: "atomos".to_owned(),
            product: "a test".to_owned(),
            version: "0".to_owned(),
            url: "the url".to_owned(),
            interfaces: vec![DEFINITION],
        }
    }

    #[test]
    fn anyone_is_admitted_within_a_share_that_crowds_out_no_system_caller() {
        let person = FIRST_PERSON;
        let stranger = FIRST_PERSON + 1;
        // An account holds its own share and no more.
        let own = vec![person; PER_USER - 1];
        assert!(admits(&own, person));
        assert!(!admits(&[person; PER_USER], person));
        assert!(admits(&[person; PER_USER], stranger));
        // People together hold half, however many accounts -- subordinate
        // IDs mapped in a namespace among them.
        let people: Vec<u32> = (0..PEOPLE)
            .map(|index| FIRST_PERSON + u32::try_from(index).expect("small"))
            .collect();
        assert!(!admits(&people, 100_000));
        assert!(!admits(&people, stranger + 1000));
        // The system's accounts keep the other half: root and a service
        // account are admitted beside them.
        assert!(admits(&people, 0));
        assert!(admits(&people, FIRST_PERSON - 1));
        // The waiter, a service of systemd's dynamic users: the system's,
        // at both ends of their range -- and not counted among the people
        // where it holds connections itself.
        assert!(admits(&people, *DYNAMIC.start()));
        assert!(admits(&people, *DYNAMIC.end()));
        assert!(!admits(&people, DYNAMIC.end() + 1));
        let mut waiters = people[..PEOPLE - 1].to_vec();
        waiters.extend([*DYNAMIC.start(); PER_USER - 1]);
        assert!(admits(&waiters, 100_001));
        // And nobody past every connection.
        let full: Vec<u32> = (0..CONNECTIONS)
            .map(|index| u32::try_from(index).expect("small"))
            .collect();
        assert!(!admits(&full, 0));
        assert!(!admits(&[0; PER_USER], 0));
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
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !done(server) {
            assert!(Instant::now() < deadline, "not done in time");
            {
                let watched = server.watched();
                let mut descriptors: Vec<PollFd<'_>> = watched
                    .iter()
                    .map(|(descriptor, events)| PollFd::new(descriptor, *events))
                    .collect();
                let a_moment = Timespec {
                    tv_sec: 0,
                    tv_nsec: 5_000_000,
                };
                poll(&mut descriptors, Some(&a_moment)).expect("waited");
            }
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
        let directory = tempfile::tempdir().expect("a directory");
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
        assert_eq!(server.notes(), Vec::<String>::new());
    }

    /// Verifies: REQ-TIME-164. Technique: scenario, state-transition. Oracle: specification.
    #[test]
    fn a_waiter_follows_the_service_started_again_on_the_socket_it_keeps() {
        // Socket activation: systemd keeps the socket, and the service is
        // started again under the waiter -- its connection ended after it
        // was answered, its next held until the new service answers.
        let directory = tempfile::tempdir().expect("a directory");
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
        let directory = tempfile::tempdir().expect("a directory");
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
        let directory = tempfile::tempdir().expect("a directory");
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
                atomos_testkit::waited::received(&presences, Timeout::Answer).expect("away said"),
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
        let directory = tempfile::tempdir().expect("a directory");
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
                !atomos_testkit::waited::received(&presences, Timeout::Answer).expect("away said")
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
        let directory = tempfile::tempdir().expect("a directory");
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
            let (mut accepted, _) = listener.accept().expect("accepted");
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
            Waited::NotYet(Some(standing(Standing::Holdover)))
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

    /// Verifies: REQ-TIME-261. Technique: state-transition. Oracle: specification.
    ///
    /// Whoever the test runs as is judged as anyone is: its share of the
    /// connections taken, the next is answered `PermissionDenied` and
    /// ended, said once -- the answer read even by a call sent after the
    /// end --; one of its connections ended, it is admitted
    /// again and answered.
    #[test]
    fn a_stranger_holds_its_share_and_the_next_connection_is_denied_at_once() {
        let directory = tempfile::tempdir().expect("a directory");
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
            server.callers.len() == PER_USER
                && server
                    .callers
                    .values()
                    .all(|caller| caller.watching && caller.connection.queued() == 0)
        });
        // Refused twice while the share is held: said once. The first
        // caller asks only once the server has refused it and ended its
        // connection -- the answer left before the end is read all the
        // same --, the second while the server serves.
        for first in [true, false] {
            let refused = if first {
                let mut asking = Client::connect(&path).expect("connected");
                served_until(&mut server, |server| !server.notes.is_empty());
                asking.status(within)
            } else {
                std::thread::scope(|scope| {
                    let asking =
                        scope.spawn(|| Client::connect(&path).expect("connected").status(within));
                    served_until(&mut server, |_| asking.is_finished());
                    asking.join().expect("asked")
                })
            };
            assert!(
                matches!(
                    &refused,
                    Err(client::Error::Failed { error })
                        if error == "org.varlink.service.PermissionDenied"
                ),
                "{refused:?}"
            );
        }
        let notes = server.notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("was ended at once, and the next are while it holds its share"),
            "{notes:?}"
        );
        // One let go: admitted again.
        drop(held.pop());
        let asked = std::thread::scope(|scope| {
            let asking = scope.spawn(|| Client::connect(&path).expect("connected").status(within));
            served_until(&mut server, |_| asking.is_finished());
            asking.join().expect("asked")
        });
        assert_eq!(asked.expect("answered"), Synchronisation::default());
        for watching in &mut held {
            assert_eq!(
                watching.next(within).expect("now").standing,
                Standing::Unset
            );
        }
    }

    #[test]
    fn a_watcher_that_reads_nothing_is_cut_off_once_too_far_behind() {
        let directory = tempfile::tempdir().expect("a directory");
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
            notes
                .iter()
                .any(|note| note.contains("its watcher was more than 4 replies behind")),
            "{notes:?}"
        );
    }

    #[test]
    fn a_connection_never_taken_or_of_no_user_named_is_said_once() {
        // A socket that takes no connection -- a datagram socket's accept
        // fails -- said once, however often it is served.
        let datagram = UnixDatagram::unbound().expect("a socket");
        let mut server = server(
            UnixListener::from(OwnedFd::from(datagram)),
            Synchronisation::default(),
        );
        server.served();
        server.served();
        let notes = server.notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("a connection could not be accepted: "),
            "{notes:?}"
        );
        // A connection whose user the kernel would not name: refused, said.
        assert_eq!(server.admitted(Err("no socket".to_owned())), None);
        assert_eq!(
            server.notes(),
            ["a connection was ended at once: no socket".to_owned()]
        );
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
        let directory = tempfile::tempdir().expect("a directory");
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
        assert!(notes[0].contains("was ended"), "{notes:?}");
        // A caller shut for reading, asking: its answer cannot be sent --
        // let go, said.
        let deaf = UnixStream::connect(&path).expect("connected");
        deaf.shutdown(Shutdown::Read).expect("shut");
        (&deaf)
            .write_all(format!("{{\"method\":\"{STATUS}\"}}\0").as_bytes())
            .expect("sent");
        served_until(&mut server, |server| !server.notes.is_empty());
        let notes = server.notes();
        assert!(notes[0].contains("was ended"), "{notes:?}");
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
            notes.iter().any(|note| note.contains("was ended")),
            "{notes:?}"
        );
        assert_eq!(server.callers.len(), 1, "the one asking alone is held");
    }
}
