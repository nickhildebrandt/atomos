// SPDX-License-Identifier: Apache-2.0

//! The owner's socket, `de.ts13.atomos.Firewall`: its connections,
//! accepted on the serving loop ([`atomos_serving::Serving`]) and each a
//! source of it ([`atomos_serving::Conversation`]), their calls read by the
//! interface ([`atomos_firewall_interface::call::read`]), judged by the
//! caller's user and the build's declaration ([`crate::admission`]) and
//! applied by the owner ([`crate::owner::Owner::apply`]).
//!
//! **Who the caller is, by the kernel's word** (REQ-FIREWALL-157): the
//! user of the process at the other end as it connected (`SO_PEERCRED`,
//! fixed at `connect`; `atomos-peer`, decision 0216), read once as the
//! connection is held; nothing the caller sends names it. A request is
//! admitted only for a set whose writers the build names that user among
//! -- root is no set's writer --, so every other caller is answered
//! `PermissionDenied` before the set is looked for, and learns no set's
//! name.
//!
//! **One call at a time, answered at once.** `nf_tables` answers a
//! transaction within the `sendmsg` that carries it, so a call is answered
//! in the round that reads it: held where the kernel's read-back holds it,
//! else with the interface's refusal. A connection's calls are answered in
//! order, at most [`CALLS`] a round; one whose peer sends what is no call,
//! a message longer than [`LONGEST`], or descriptors, is ended; one with
//! [`QUEUE`] bytes queued unread is read no further until it drains.
//!
//! **Bounds.** At most [`CONNECTIONS`] connections at once and
//! [`PER_USER`] of one user's ([`caps`]), so that no user's connections
//! keep a writer out.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::unix::net::UnixStream;

use atomos_error::said;
use atomos_event_loop::RegistrationToken;
use atomos_firewall_interface::DEFINITION;
use atomos_firewall_interface::call;
use atomos_firewall_interface::reply::{self, Refusal};
use atomos_journal::message::firewall::{FIREWALL_CHANGE_HELD, FIREWALL_CHANGE_REFUSED};
use atomos_journal::{Priority, Said};
use atomos_serving::{Caps, Conversation, HighWater, Place, Queued, Turn};
use atomos_terminal_text::Foreign;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message as Sent, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::admission::{Denied, admitted};
use crate::owner::{Failed, Owner};

/// The longest message read: a call of [`call::MOST_ELEMENTS`] elements of
/// [`call::MOST_VALUES`] texts each of [`call::LONGEST_VALUE`] bytes, with
/// room for its JSON, well within.
pub const LONGEST: usize = 64 * 1024;

/// The most connections held at once.
pub const CONNECTIONS: NonZeroU32 = match NonZeroU32::new(64) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// The most connections of one user's held at once.
pub const PER_USER: NonZeroU32 = match NonZeroU32::new(8) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// The most calls of one connection read in a round.
pub const CALLS: usize = 16;

/// How many bytes of answers a connection may leave unread before it is
/// read no further.
pub const QUEUE: usize = 64 * 1024;

/// A connection with [`QUEUE`] bytes queued is read no further until it
/// drains below.
const HIGH_WATER: HighWater = HighWater::new(match NonZeroUsize::new(QUEUE) {
    Some(bytes) => bytes,
    None => panic!("a queue is more than none"),
});

/// The socket's caps: [`CONNECTIONS`] in all and [`PER_USER`] of one
/// user's.
#[must_use]
pub const fn caps() -> Caps {
    Caps::new(CONNECTIONS, PER_USER)
}

/// The service interface's answer of the owner's.
fn info() -> Info {
    Info::of("atomos-firewall", &[DEFINITION])
}

/// One connection: its calls are answered for its user, whom only the
/// kernel names.
#[derive(Debug)]
struct Caller {
    connection: Connection,
    uid: u32,
    /// What its source waits for room to send.
    waiting: Queued,
    /// Its source's registration in the loop.
    token: RegistrationToken,
    /// Its place in the socket's census, given back with it.
    _place: Place,
}

atomos_error::error! {
    /// Why a connection could not be held or went on no further.
    #[derive(Debug)]
    enum Error {
        /// Its descriptor could not be duplicated for its source.
        #[error("a connection could not be waited for")]
        Watched(#[source] std::io::Error),
        /// The loop refused its source.
        #[error("a connection could not be waited for")]
        Loop(#[from] atomos_event_loop::Error),
        /// The connection failed.
        #[error("the connection failed")]
        Connection(#[from] atomos_varlink::connection::Error),
        /// The peer sent a reply where calls are answered.
        #[error("it sent a reply where calls are answered")]
        Reply,
        /// The kernel could not say who connected.
        #[error(transparent)]
        Caller(#[from] atomos_peer::Refusal),
    }
}

/// What a call came to: its reply, and what the journal is to hear of it.
#[derive(Debug)]
pub struct Answered {
    /// The reply.
    pub reply: Reply,
    /// What is said of it, where something is.
    pub said: Option<Said>,
    /// Whether it refused the caller's change for the caller's own cause
    /// -- the declaration's, the interface's or the kernel's refusal of
    /// the change itself --, counted per user by [`Refusals`] and said at
    /// its first, second, fourth refusal and on.
    pub refused: bool,
}

/// The answer to `call` of the user `uid`: a call of Varlink's own service
/// interface answered by it; a `Change` read, admitted and applied by
/// `owner`, or refused -- by the interface's reader with Varlink's error,
/// by the declaration with `PermissionDenied` or the interface's refusal,
/// by the kernel with `NotApplied` and its errno.
pub fn answered(call: &Call, uid: u32, owner: &mut Owner) -> Answered {
    if let Some(reply) = info().answer(call) {
        return Answered {
            reply,
            said: None,
            refused: false,
        };
    }
    let refused = |reply: Reply, why: &dyn std::fmt::Display| Answered {
        reply,
        said: Some((
            Priority::Notice,
            &FIREWALL_CHANGE_REFUSED,
            format!("a change asked by uid {uid} was refused: {why}"),
        )),
        refused: true,
    };
    let change = match call::read(call) {
        Ok(change) => change,
        // Said by the error's name alone: what it names -- a method or an
        // interface -- is the caller's text, which may be anything, a
        // password sent in its place among it; the reply carries it back.
        Err(failure) => return refused(failure.reply(), &failure.word()),
    };
    let set = Foreign::new(change.set.as_bytes()).quoted();
    let admitted = match admitted(&change, uid, owner.declaration()) {
        Ok(admitted) => admitted,
        Err(Denied::NotAllowed) => {
            return refused(
                Failure::PermissionDenied.reply(),
                &format!("uid {uid} writes no set the build declares, or not set {set}"),
            );
        }
        Err(Denied::Refusal(refusal)) => return refused(refusal.reply(), &refusal),
    };
    match owner.apply(&admitted) {
        Ok(()) => Answered {
            reply: reply::held(),
            said: Some((
                Priority::Info,
                &FIREWALL_CHANGE_HELD,
                format!(
                    "set {set} holds the change uid {uid} asked: {} added, {} taken away",
                    admitted.add().len(),
                    admitted.remove().len()
                ),
            )),
            refused: false,
        },
        Err(failed) => {
            let (errno, priority, callers) = not_applied(&failed);
            let mut answered = refused(Refusal::NotApplied(errno).reply(), &said(&failed));
            if let Some(said) = &mut answered.said {
                said.0 = priority;
            }
            answered.refused = callers;
            answered
        }
    }
}

/// What a failure of the owner's to apply a change carries to the caller
/// -- the kernel's refusal's errno, or the socket's; none where the
/// read-back did not hold the change, or nothing of the kernel's said why
/// -- and the priority it is said at: a refusal of the change itself --
/// the kernel's, a read-back that did not hold it -- is the caller's
/// notice, and the caller's refusal ([`Answered::refused`]), counted;
/// every other is the owner's own failure, said as an error each time.
fn not_applied(failed: &Failed) -> (Option<i32>, Priority, bool) {
    match failed {
        Failed::Refused(refused) => (refused.error().errno(), Priority::Notice, true),
        Failed::NotApplied(_) => (None, Priority::Notice, true),
        Failed::Socket(errno) | Failed::Room(errno) => {
            (Some(errno.raw_os_error()), Priority::Error, false)
        }
        _ => (None, Priority::Error, false),
    }
}

/// The refusals of each user's changes so far, across all its
/// connections: each user's said at its first, second, fourth refusal and
/// on, with the count -- a line for every doubling, so that no caller,
/// however often it connects again, outnumbers what the owner says in the
/// journal's limit of the unit's lines (REQ-SERVING-12's form).
#[derive(Debug, Default)]
pub struct Refusals {
    counts: BTreeMap<u32, u64>,
}

impl Refusals {
    /// What is said of `answer`, the answer to a call of the user `uid`:
    /// all but a refusal of the caller's; that one at its user's first,
    /// second, fourth refusal and on, the count beside it.
    pub fn said(&mut self, uid: u32, answer: Answered) -> Option<Said> {
        if !answer.refused {
            return answer.said;
        }
        let count = self.counts.entry(uid).or_insert(0);
        *count = count.saturating_add(1);
        let count = *count;
        answer
            .said
            .filter(|_| count.is_power_of_two())
            .map(|(priority, message, line)| {
                (
                    priority,
                    message,
                    format!(
                        "{line}; refusals of uid {uid} so far: {count}, said at the first, \
                         second, fourth and on"
                    ),
                )
            })
    }
}

/// The socket's connections.
#[derive(Debug, Default)]
pub struct Server {
    callers: BTreeMap<u64, Caller>,
    next: u64,
    /// What the journal is to hear.
    said: Vec<Said>,
    /// What happened that the journal is to hear without a message of its
    /// own: a connection that failed, a caller the kernel could not name.
    notes: Vec<(Priority, String)>,
    /// The sources of the connections ended, which the loop is to remove.
    left: Vec<RegistrationToken>,
    /// The refusals of each user's changes so far.
    refusals: Refusals,
}

/// What the loop is to do with the connections' sources.
#[derive(Debug, Default)]
pub struct Registrations {
    /// The sources of the connections ended, to remove.
    pub left: Vec<RegistrationToken>,
    /// The sources of those whose queue changed what they are waited for,
    /// to register again.
    pub changed: Vec<RegistrationToken>,
}

impl Server {
    /// A connection `held` by the socket, its caller's user named by the
    /// kernel, kept; its stream a source of the loop, which `insert` puts
    /// in with the connection's number. Said where it could not be.
    pub fn admit(
        &mut self,
        held: atomos_serving::Connection,
        insert: impl FnOnce(
            Conversation<UnixStream>,
            u64,
        ) -> Result<RegistrationToken, atomos_event_loop::Error>,
    ) {
        if let Err(error) = self.admitted(held, insert) {
            self.notes.push((
                Priority::Warning,
                format!("a connection was not served: {}", said(&error)),
            ));
        }
    }

    /// [`admit`](Self::admit), which may fail.
    fn admitted(
        &mut self,
        held: atomos_serving::Connection,
        insert: impl FnOnce(
            Conversation<UnixStream>,
            u64,
        ) -> Result<RegistrationToken, atomos_event_loop::Error>,
    ) -> Result<(), Error> {
        let atomos_serving::Connection { stream, place } = held;
        let watched = stream.try_clone().map_err(Error::Watched)?;
        let connection = Connection::new(stream, LONGEST, Descriptors::Refused);
        let uid = atomos_peer::User::of(&connection)?.uid();
        let waiting = Queued::new(HIGH_WATER);
        self.next += 1;
        let token = insert(Conversation::new(watched, waiting.clone()), self.next)?;
        self.callers.insert(
            self.next,
            Caller {
                connection,
                uid,
                waiting,
                token,
                _place: place,
            },
        );
        Ok(())
    }

    /// What the source of connection `id` says after a readiness.
    #[must_use]
    pub fn turn(&self, id: u64) -> Turn {
        self.callers
            .get(&id)
            .map_or(Turn::Ended, |caller| Turn::Going {
                queued: caller.connection.queued(),
            })
    }

    /// Every call that came read and answered by `owner`.
    pub fn serve(&mut self, owner: &mut Owner) {
        let mut gone = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            match read(caller, owner, &mut self.refusals, &mut self.said) {
                Ok(true) => {}
                Ok(false) => {
                    gone.insert(*id, None);
                }
                Err(error) => {
                    gone.insert(*id, Some(said(&error)));
                }
            }
        }
        self.end(&gone);
    }

    /// Whether a connection may make a call it has sent whole: the next
    /// round is then made at once, without waiting.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.callers
            .values()
            .any(|caller| caller.connection.queued() < QUEUE && caller.connection.holds_message())
    }

    /// What is queued sent as far as each socket takes it; a connection
    /// whose socket failed ended.
    pub fn flush(&mut self) {
        let failed = self
            .callers
            .iter_mut()
            .filter_map(|(id, caller)| {
                caller
                    .connection
                    .flush()
                    .err()
                    .map(|error| (*id, Some(said(&error))))
            })
            .collect();
        self.end(&failed);
    }

    /// What the loop is to do with the connections' sources since the last
    /// call.
    pub fn registrations(&mut self) -> Registrations {
        Registrations {
            left: std::mem::take(&mut self.left),
            changed: self
                .callers
                .values()
                .filter(|caller| caller.waiting.set(caller.connection.queued()))
                .map(|caller| caller.token)
                .collect(),
        }
    }

    /// What the journal is to hear since the last call: each call's entry,
    /// and the notes without a message of their own.
    pub fn said(&mut self) -> (Vec<Said>, Vec<(Priority, String)>) {
        (
            std::mem::take(&mut self.said),
            std::mem::take(&mut self.notes),
        )
    }

    /// The connections of `ended` ended, each said with why where it has
    /// one -- one whose peer hung up has nothing to say.
    fn end(&mut self, ended: &BTreeMap<u64, Option<String>>) {
        let (gone, kept): (BTreeMap<u64, Caller>, BTreeMap<u64, Caller>) =
            std::mem::take(&mut self.callers)
                .into_iter()
                .partition(|(id, _)| ended.contains_key(id));
        self.callers = kept;
        for (id, mut caller) in gone {
            self.left.push(caller.token);
            // A peer that sent its call and closed its side is sent what
            // waits for it, as far as its socket takes it now.
            let _ = caller.connection.flush();
            if let Some(Some(why)) = ended.get(&id) {
                self.notes.push((
                    Priority::Notice,
                    format!("a connection of uid {} was ended: {why}", caller.uid),
                ));
            }
        }
    }
}

/// What came on `caller`'s connection read, and each call answered by
/// `owner`, what is said of it kept in `said` as `refusals` let it;
/// whether the connection is still open.
fn read(
    caller: &mut Caller,
    owner: &mut Owner,
    refusals: &mut Refusals,
    said: &mut Vec<Said>,
) -> Result<bool, Error> {
    let mut calls = 0;
    loop {
        // A connection whose caller does not read its answers is read no
        // further: what it sent waits in the kernel's queue.
        if calls == CALLS || caller.connection.queued() >= QUEUE {
            return Ok(true);
        }
        if let Some(received) = caller.connection.received()? {
            calls += 1;
            let Sent::Call(call) = received.message else {
                return Err(Error::Reply);
            };
            let answer = answered(&call, caller.uid, owner);
            if !call.oneway {
                caller.connection.send(&answer.reply.json(), Vec::new());
            }
            said.extend(refusals.said(caller.uid, answer));
            continue;
        }
        match caller.connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => return Ok(true),
            Filled::Ended => return Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::firewall::FIREWALL_CHANGE_REFUSED;
    use atomos_syscall_process::Errno;
    use atomos_varlink::message::Reply;

    use super::{Answered, Error, Refusals, caps, not_applied};
    use crate::owner::Failed;

    /// Verifies: REQ-FIREWALL-157. Technique: boundary, a user's refusals
    /// across connections, a second user's, and what is no refusal.
    /// Oracle: specification, REQ-SERVING-12's form and the coordinator's
    /// ruling on the interdiff review's decision 1 (refusals counted per
    /// user, said at powers of two).
    /// A caller that connects again for every change and is refused a
    /// thousand times is said ten times -- at its 1st, 2nd, 4th ... 512th
    /// refusal, each with its count --; another user's refusals are counted
    /// apart; a change held, and an owner's own failure, are said each time.
    #[test]
    fn a_user_s_refusals_are_said_at_each_doubling_with_their_count() {
        let refusal = |refused: bool, priority: Priority| Answered {
            reply: Reply::default(),
            said: Some((priority, &FIREWALL_CHANGE_REFUSED, "refused".to_owned())),
            refused,
        };
        let mut refusals = Refusals::default();
        let said: Vec<String> = (0..1000)
            .filter_map(|_| refusals.said(1000, refusal(true, Priority::Notice)))
            .map(|(_, _, line)| line)
            .collect();
        assert!(said.len() <= 11, "{said:?}");
        assert_eq!(said.len(), 10);
        assert_eq!(
            said[0],
            "refused; refusals of uid 1000 so far: 1, said at the first, second, fourth and on"
        );
        assert!(said[9].contains("so far: 512,"), "{}", said[9]);
        assert!(
            refusals
                .said(1001, refusal(true, Priority::Notice))
                .is_some()
        );
        for _ in 0..3 {
            assert_eq!(
                refusals
                    .said(1000, refusal(false, Priority::Error))
                    .map(|(_, _, line)| line),
                Some("refused".to_owned())
            );
        }
    }

    /// Verifies: REQ-FIREWALL-157. Technique: partition, each failure of a
    /// connection's that the server says. Oracle: specification, the
    /// catalogue's `firewall-connection-ended` (the entry says why).
    /// Each way a connection goes no further is said as its sentence.
    #[test]
    fn each_failure_of_a_connection_is_said_as_its_sentence() {
        let looped = atomos_event_loop::Error::Kernel {
            call: "epoll_ctl",
            errno: Errno::PERM,
        };
        for (error, sentence) in [
            (
                Error::Watched(std::io::Error::from(std::io::ErrorKind::Other)),
                "a connection could not be waited for",
            ),
            (Error::Loop(looped), "a connection could not be waited for"),
            (Error::Reply, "it sent a reply where calls are answered"),
        ] {
            assert_eq!(error.to_string(), sentence);
        }
    }

    /// Verifies: REQ-FIREWALL-157. Technique: partition, each failure of
    /// the owner's. Oracle: specification, the interface's `NotApplied`
    /// (its errno where the kernel said one).
    /// A change the read-back did not hold is the caller's notice with no
    /// errno, and the caller's refusal; the socket's failures carry their
    /// errno and are the owner's errors; every other failure is an error
    /// with none -- the owner's, never counted with a caller's refusals.
    #[test]
    fn each_failure_of_the_owner_s_is_answered_with_its_errno_and_said_at_its_priority() {
        assert_eq!(
            not_applied(&Failed::NotApplied("steer".to_owned())),
            (None, Priority::Notice, true)
        );
        assert_eq!(
            not_applied(&Failed::Socket(Errno::NOBUFS)),
            (Some(Errno::NOBUFS.raw_os_error()), Priority::Error, false)
        );
        assert_eq!(
            not_applied(&Failed::Room(Errno::PERM)),
            (Some(Errno::PERM.raw_os_error()), Priority::Error, false)
        );
        for failed in [
            Failed::Unanswered,
            Failed::Undeclared("steer".to_owned()),
            Failed::Adopted { port: 7 },
        ] {
            assert_eq!(not_applied(&failed), (None, Priority::Error, false));
        }
        assert_eq!(
            caps(),
            atomos_serving::Caps::new(super::CONNECTIONS, super::PER_USER)
        );
    }
}
