// SPDX-License-Identifier: Apache-2.0

//! The status socket (decision 0302): its connections, which the serving
//! loop's one accepting path takes ([`atomos_serving::accepting`]) and
//! waits for ([`atomos_serving::Conversation`]), held, each
//! caller's tier taken from the kernel ([`super::tier`]), its calls read by
//! [`super::interface`] and answered from the last evaluation, as the
//! caller's tier reads it -- a value above that tier is never written for
//! it -- each change sent to the subscribers, and root's checks handed to
//! the evaluator.
//!
//! **One call at a time.** A connection's calls are answered in order;
//! while it holds a stream -- a subscription, or root's check waiting for
//! its evaluation -- the next is not read. A connection whose peer sends
//! what is no call, a message longer than [`LONGEST`], or descriptors, is
//! ended.
//!
//! **A check.** Root's `Check` waits for the evaluation made for it, at the
//! earliest [`CHECKED`] after the last one, which answers every check
//! waiting then, once: however often root asks, the machine is evaluated
//! at most once in that time. Anyone else's is answered with the last
//! evaluation at once: no person's call makes root's work run, and the
//! agent asks nobody's leave for it.
//!
//! **Bounds** (decision 0302, as 0202 bounds the power service's): at most
//! [`PER_USER`] connections of one user, and [`CONNECTIONS`] of all but
//! root, which is never shut out by them; [`CALLS`] calls of a connection
//! read in a round; a subscriber more than [`QUEUE`] bytes behind is cut
//! off, never waited for. A connection past a bound is ended at once and
//! said; the others are served. A connection that holds no stream and
//! asked nothing for [`QUIET`] is ended; and where all [`CONNECTIONS`] are
//! held, the longest quiet of those that hold no stream of the users who
//! hold the most gives way to a newcomer before the newcomer is refused
//! -- a person's subordinate uids make several users cheap, so that a
//! slot held and never used is freed rather than kept. A subscriber is
//! never ended for its quiet.

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::RegistrationToken;
use atomos_journal::Priority;
use atomos_json::Value;
use atomos_serving::{Conversation, HighWater, Queued, Turn};
use atomos_status::{Status, Tier, Timestamp};
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::Info;

use super::interface::{self, Called, DEFINITION, LONGEST, Request, Selection};
use super::tier::{self, Grant};

/// The most connections held at once of every user but root.
pub const CONNECTIONS: usize = 64;

/// The most connections of one user's held at once.
pub const PER_USER: usize = 16;

/// The most calls of one connection read in a round.
pub const CALLS: usize = 16;

/// How long a connection that holds no stream may ask nothing before it is
/// ended.
pub const QUIET: Duration = Duration::from_secs(30);

/// How many bytes a subscriber may be behind before it is cut off: a few
/// whole statuses.
pub const QUEUE: usize = 1024 * 1024;

/// A connection with [`QUEUE`] bytes queued is read no further until it
/// drains below: its source waits for room to write alone.
const HIGH_WATER: HighWater = HighWater::new(match NonZeroUsize::new(QUEUE) {
    Some(bytes) => bytes,
    None => panic!("a queue is more than none"),
});

/// How soon after an evaluation root's check is answered with it, rather
/// than with one made for it.
pub const CHECKED: Duration = Duration::from_secs(10);

/// What a subscriber was told last of each item it is told of, by the
/// identifier its tier reads -- several items of a row whose subjects it
/// does not see share one --, each without the moment it was read.
type Told = BTreeMap<String, Vec<Value>>;

/// A stream a connection's last call holds open.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stream {
    /// The selection, at every change.
    Subscribed {
        /// What it selects.
        selection: Selection,
        /// What it was told last.
        told: Told,
    },
    /// Root's check, waiting for the evaluation made for it.
    Checking,
}

/// One connection: its calls are answered for its user, whom only the
/// kernel names ([`atomos_peer::User`], decision 0216), at the tier the
/// table gives that user: no call is served of a connection whose caller
/// was not named.
#[derive(Debug)]
struct Caller {
    connection: Connection,
    user: atomos_peer::User,
    grant: Grant,
    stream: Option<Stream>,
    /// How much it has queued, shared with its source in the loop.
    waiting: Queued,
    /// Its source in the loop, once the loop took it.
    token: Option<RegistrationToken>,
    /// When it last made a call, or connected.
    asked: Timestamp,
}

impl Caller {
    /// Whether its next call may be read: no stream open, and what it was
    /// sent read but for [`QUEUE`] bytes -- one that calls and never reads
    /// its answers is read no further, until what it sends ahead ends it.
    fn idle(&self) -> bool {
        self.stream.is_none() && self.connection.queued() < QUEUE
    }

    /// Whether it holds no stream, has no call waiting, and asked nothing
    /// for [`QUIET`] by `now`.
    fn quiet(&self, now: Timestamp) -> bool {
        self.stream.is_none()
            && !self.connection.holds_message()
            && quiet_for(now, self.asked) >= QUIET
    }

    /// `reply` queued, the last to its call unless `continues`.
    fn reply(&mut self, mut reply: Reply, continues: bool) {
        reply.continues = continues;
        self.connection.send(&reply.json(), Vec::new());
    }
}

/// The service interface's answer of the agent's.
fn info() -> Info {
    Info {
        vendor: "atomos".to_owned(),
        product: "atomos-node".to_owned(),
        version: atomos_version::STATED.to_owned(),
        url: env!("CARGO_PKG_REPOSITORY").to_owned(),
        interfaces: vec![DEFINITION],
    }
}

/// Why a connection could not be taken or went on no further.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// A connection's stream could not be had a second time, for the loop
    /// to wait on.
    #[error("the connection could not be waited for")]
    Watched(#[source] io::Error),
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

/// The connection `stream`, and the user on its other end, as the kernel
/// says it (`atomos-peer`, decision 0216). As atomos-power's service takes
/// its callers.
fn taken(stream: UnixStream) -> Result<(atomos_peer::User, Connection), Error> {
    let connection = Connection::new(stream, LONGEST, Descriptors::Refused);
    let user = atomos_peer::User::of(&connection)?;
    Ok((user, connection))
}

/// What `status` says of `selection` to a caller of `tier`: the view of
/// its tier, of the items selected.
fn view(status: &Status, tier: Tier, selection: &Selection) -> Value {
    let seen = Status {
        tier,
        items: status
            .items
            .iter()
            .filter(|item| selection.holds(item, tier))
            .cloned()
            .collect(),
        ..status.clone()
    };
    // A status of the model's own types writes itself: nothing in it is
    // a map with keys other than strings.
    atomos_status::wire::view(&seen).unwrap_or(Value::Null)
}

/// What a view tells of each item, without the moment it was read.
fn told_of(view: &Value) -> Told {
    let mut told = Told::new();
    for item in view
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        // Each item of a view is an object: what it tells, less its moment.
        let mut fields = item.as_object().cloned().unwrap_or_default();
        fields.remove("read_at");
        let id = fields
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        told.entry(id).or_default().push(Value::Object(fields));
    }
    told
}

/// The items whose telling differs between `before` and `now`.
fn changed(before: &Told, now: &Told) -> Vec<String> {
    let mut changed: Vec<String> = now
        .iter()
        .filter(|(id, told)| before.get(*id) != Some(told))
        .map(|(id, _)| id.clone())
        .collect();
    changed.extend(before.keys().filter(|id| !now.contains_key(*id)).cloned());
    changed.sort_unstable();
    changed
}

/// What one round reads besides the connection it reads.
struct Round<'a> {
    /// The last evaluation.
    status: &'a Status,
    /// When it is read.
    now: Timestamp,
    /// Whether root asked for a check one way, answered by nothing.
    asked: bool,
    notes: &'a mut Notes,
}

/// What came on `caller`, read, and each call it may make now answered;
/// whether the connection is still open.
fn read(caller: &mut Caller, round: &mut Round<'_>) -> Result<bool, Error> {
    let mut calls = 0;
    loop {
        if calls == CALLS {
            return Ok(true);
        }
        if caller.idle()
            && let Some(received) = caller.connection.received()?
        {
            calls += 1;
            caller.asked = round.now;
            let Message::Call(call) = received.message else {
                return Err(Error::Reply);
            };
            match interface::called(&call) {
                Ok(incoming) => dispatch(caller, incoming, round),
                Err(failure) if call.oneway => round.notes.push((
                    Priority::Notice,
                    format!(
                        "a call of uid {} was refused: {}",
                        caller.user.uid(),
                        said(&failure)
                    ),
                )),
                Err(failure) => caller.reply(failure.reply(), false),
            }
            continue;
        }
        match caller.connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => return Ok(true),
            Filled::Ended => return Ok(false),
        }
    }
}

/// One call of `caller`, answered.
fn dispatch(caller: &mut Caller, incoming: Called, round: &mut Round<'_>) {
    let Called {
        request,
        more,
        oneway,
    } = incoming;
    let tier = caller.grant.tier;
    let reply = match request {
        Request::Service(call) => info().answer(&call),
        Request::Get(selection) => Some(interface::got(view(round.status, tier, &selection))),
        Request::Subscribe(selection) => {
            let view = view(round.status, tier, &selection);
            if more {
                caller.stream = Some(Stream::Subscribed {
                    selection,
                    told: told_of(&view),
                });
            }
            let mut reply = interface::subscribed(view, Vec::new());
            reply.continues = more;
            Some(reply)
        }
        Request::Check => {
            if caller.grant.checks {
                if oneway {
                    round.asked = true;
                } else {
                    caller.stream = Some(Stream::Checking);
                }
                None
            } else {
                Some(interface::checked(
                    view(round.status, tier, &Selection::Whole),
                    false,
                ))
            }
        }
    };
    if let Some(reply) = reply.filter(|_| !oneway) {
        let continues = reply.continues;
        caller.reply(reply, continues);
    }
}

/// The most lines of the socket's said at once ([`Server::notes`]): what
/// any user's connections make it say is bounded, so that no caller
/// floods the journal and drowns the findings in it; past the bound, how
/// many more there were is said.
pub const NOTES: usize = 32;

/// What happened that the journal is to hear, within [`NOTES`].
#[derive(Debug, Default)]
struct Notes {
    /// The lines to say.
    said: Vec<(Priority, String)>,
    /// How many more there were.
    unsaid: usize,
}

impl Notes {
    /// `note` to say, or counted past the bound.
    fn push(&mut self, note: (Priority, String)) {
        if self.said.len() < NOTES {
            self.said.push(note);
        } else {
            self.unsaid += 1;
        }
    }
}

/// Why what systemd handed the agent is not its socket.
#[derive(Debug, thiserror::Error)]
pub enum Handed {
    /// The kernel could not say what it is: `ENOTSOCK` for a descriptor of
    /// no socket, `EBADF` for none open.
    #[error("what it is could not be asked")]
    Asked(#[source] Errno),
    /// A socket, but no Unix stream socket that listens.
    #[error("it is no Unix stream socket that listens")]
    Other,
    /// It could not be made not to wait.
    #[error("it could not be made not to wait")]
    Waiting(#[source] io::Error),
}

/// The socket systemd listens on for the agent and hands it, `socket`,
/// taken: a Unix stream socket that listens, and nothing else, made not to
/// wait. systemd binds it, mode 0666, and keeps it while the agent is
/// started again, so that a connection made meanwhile waits for it rather
/// than fails (systemd.socket(5)); the agent binds nothing itself, and
/// listens on no network.
///
/// # Errors
///
/// [`Handed`], where `socket` is not such a socket or cannot be made not to
/// wait.
pub fn handed(socket: OwnedFd) -> Result<UnixListener, Handed> {
    let family = sockopt::socket_domain(&socket).map_err(Handed::Asked)?;
    let kind = sockopt::socket_type(&socket).map_err(Handed::Asked)?;
    let listens = sockopt::socket_is_listening(&socket).map_err(Handed::Asked)?;
    if family != AddressFamily::UNIX || kind != SocketType::STREAM || !listens {
        return Err(Handed::Other);
    }
    let listener = UnixListener::from(socket);
    listener.set_nonblocking(true).map_err(Handed::Waiting)?;
    Ok(listener)
}

/// What the loop is to do with the connections' sources since the last
/// call.
#[derive(Debug, Default)]
pub struct Registrations {
    /// The sources of the connections ended, to remove.
    pub left: Vec<RegistrationToken>,
    /// The sources of those whose queue changed what they are waited for,
    /// to register again.
    pub changed: Vec<RegistrationToken>,
}

/// The socket's connections.
#[derive(Debug, Default)]
pub struct Server {
    callers: BTreeMap<u64, Caller>,
    next: u64,
    /// Whether root asked for a check one way since the last evaluation.
    asked: bool,
    /// What happened that the journal is to hear.
    notes: Notes,
    /// The sources of the connections ended since the last
    /// [`registrations`](Server::registrations).
    left: Vec<RegistrationToken>,
}

impl Server {
    /// The connection `stream`, which the loop's accepting path took at
    /// `now`, held -- unless it is past [`PER_USER`] of its user's, or past
    /// [`CONNECTIONS`] of every user but root where no quiet one gives way
    /// ([`giving_way`]), ended at once and said --: its number, and its
    /// stream as a source of the loop, which the loop is to take and name
    /// back ([`watched_by`](Server::watched_by)).
    pub fn admit(
        &mut self,
        stream: UnixStream,
        now: Timestamp,
    ) -> Option<(u64, Conversation<UnixStream>)> {
        let held = stream
            .try_clone()
            .map_err(Error::Watched)
            .and_then(|watched| Ok((taken(stream)?, watched)));
        let ((user, connection), watched) = match held {
            Ok(held) => held,
            Err(error) => {
                self.notes.push((Priority::Error, said(&error)));
                return None;
            }
        };
        let uid = user.uid();
        let grant = tier::of(uid);
        let own = self
            .callers
            .values()
            .filter(|caller| caller.user == user)
            .count();
        let others = self
            .callers
            .values()
            .filter(|caller| caller.grant != tier::ROOT)
            .count();
        let full = grant != tier::ROOT && others >= CONNECTIONS;
        let yielded = if full && own < PER_USER {
            giving_way(
                self.callers
                    .iter()
                    .filter(|(_, caller)| caller.grant != tier::ROOT)
                    .map(|(id, caller)| Held {
                        id: *id,
                        uid: caller.user.uid(),
                        asked: caller.asked,
                        streams: caller.stream.is_some() || caller.connection.holds_message(),
                    }),
            )
        } else {
            None
        };
        if own >= PER_USER || (full && yielded.is_none()) {
            self.notes.push((
                Priority::Warning,
                format!(
                    "a connection of uid {uid} was ended at once: {} are held, {own} of them \
                     its user's",
                    self.callers.len()
                ),
            ));
            return None;
        }
        let yielding: BTreeMap<u64, Option<String>> = yielded
            .map(|id| {
                let why = format!(
                    "it gave way to a connection of uid {uid}: all {CONNECTIONS} were held"
                );
                (id, Some(why))
            })
            .into_iter()
            .collect();
        self.end(&yielding);
        let waiting = Queued::new(HIGH_WATER);
        self.next += 1;
        self.callers.insert(
            self.next,
            Caller {
                connection,
                user,
                grant,
                stream: None,
                waiting: waiting.clone(),
                token: None,
                asked: now,
            },
        );
        Some((self.next, Conversation::new(watched, waiting)))
    }

    /// The connection `id`'s source, as the loop took it.
    pub fn watched_by(&mut self, id: u64, token: RegistrationToken) {
        if let Some(caller) = self.callers.get_mut(&id) {
            caller.token = Some(token);
        }
    }

    /// What the source of connection `id` says after a readiness: how much
    /// it has queued -- what it sent and was sent is read and written by
    /// the round ([`serve`](Self::serve), [`flush`](Self::flush)).
    #[must_use]
    pub fn turn(&self, id: u64) -> Turn {
        self.callers
            .get(&id)
            .map_or(Turn::Ended, |caller| Turn::Going {
                queued: caller.connection.queued(),
            })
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
                .filter_map(|caller| caller.token)
                .collect(),
        }
    }

    /// What happened that the journal is to hear, since the last call.
    pub fn notes(&mut self) -> Vec<(Priority, String)> {
        let Notes { mut said, unsaid } = std::mem::take(&mut self.notes);
        if unsaid > 0 {
            said.push((
                Priority::Warning,
                format!(
                    "{unsaid} more lines of the socket's were not said: at most {NOTES} are \
                     between two of their sayings"
                ),
            ));
        }
        said
    }

    /// Every call that came on the connections held read and answered from
    /// `status`, the last evaluation, at `now`; whether a check is
    /// due an evaluation now: one waits, and the last is [`CHECKED`] old.
    pub fn serve(&mut self, status: &Status, now: Timestamp) -> bool {
        let mut round = Round {
            status,
            now,
            asked: false,
            notes: &mut self.notes,
        };
        let mut gone = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            match read(caller, &mut round) {
                Ok(true) => {}
                Ok(false) => {
                    gone.insert(*id, None);
                }
                Err(error) => {
                    gone.insert(*id, Some(said(&error)));
                }
            }
        }
        self.asked |= round.asked;
        for (id, caller) in &self.callers {
            if caller.quiet(now) {
                gone.entry(*id)
                    .or_insert_with(|| Some(format!("it asked nothing for {} s", QUIET.as_secs())));
            }
        }
        self.end(&gone);
        self.checking() && now.duration_since(status.at).unsigned_abs() >= CHECKED
    }

    /// How long from `now` until the first connection's quiet ends it, at
    /// most `longest`: that where none could be -- each holds a stream, or
    /// a call waits on it.
    #[must_use]
    pub fn quiet_until(&self, now: Timestamp, longest: Duration) -> Duration {
        self.callers
            .values()
            .filter(|caller| caller.stream.is_none() && !caller.connection.holds_message())
            .map(|caller| QUIET.saturating_sub(quiet_for(now, caller.asked)))
            .fold(longest, Duration::min)
    }

    /// Whether a check of root's waits for an evaluation.
    #[must_use]
    pub fn checking(&self) -> bool {
        self.asked
            || self
                .callers
                .values()
                .any(|caller| matches!(caller.stream, Some(Stream::Checking)))
    }

    /// `status`, a new evaluation, told: each check waiting answered with
    /// it, and each subscriber sent its selection where an item of it
    /// changed for its tier -- one too far behind is cut off.
    pub fn evaluated(&mut self, status: &Status) {
        self.asked = false;
        let mut behind = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            let tier = caller.grant.tier;
            match caller.stream.take() {
                Some(Stream::Checking) => {
                    caller.reply(
                        interface::checked(view(status, tier, &Selection::Whole), true),
                        false,
                    );
                }
                Some(Stream::Subscribed { selection, told }) => {
                    let view = view(status, tier, &selection);
                    let now = told_of(&view);
                    let changed = changed(&told, &now);
                    if !changed.is_empty() {
                        let reply = interface::subscribed(view, changed);
                        if caller.connection.queued() + reply.json().len() > QUEUE {
                            behind.insert(
                                *id,
                                Some(format!("its subscriber was more than {QUEUE} bytes behind")),
                            );
                        } else {
                            caller.reply(reply, true);
                        }
                    }
                    caller.stream = Some(Stream::Subscribed {
                        selection,
                        told: now,
                    });
                }
                None => {}
            }
        }
        self.end(&behind);
    }

    /// Whether a connection may make a call it has sent whole: the next
    /// round is then made at once, without waiting.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.callers
            .values()
            .any(|caller| caller.idle() && caller.connection.holds_message())
    }

    /// What is queued sent as far as each socket takes it; a connection
    /// whose socket failed is ended.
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

    /// The connections of `ended` ended, each said with why where it has
    /// one -- one whose peer hung up has nothing to say.
    fn end(&mut self, ended: &BTreeMap<u64, Option<String>>) {
        let (gone, kept): (BTreeMap<u64, Caller>, BTreeMap<u64, Caller>) =
            std::mem::take(&mut self.callers)
                .into_iter()
                .partition(|(id, _)| ended.contains_key(id));
        self.callers = kept;
        for (id, mut caller) in gone {
            // A peer that sent its call and closed its side is sent what
            // waits for it, as far as its socket takes it now.
            let _ = caller.connection.flush();
            self.left.extend(caller.token);
            if let Some(Some(why)) = ended.get(&id) {
                self.notes.push((
                    Priority::Notice,
                    format!("a connection of uid {} was ended: {why}", caller.user.uid()),
                ));
            }
        }
    }
}

/// How long a connection that last asked at `asked` has been quiet at
/// `now`: nothing where the clock was set back past it, so that a step of
/// the clock never makes a connection quiet.
fn quiet_for(now: Timestamp, asked: Timestamp) -> Duration {
    let since = now.duration_since(asked);
    if since.is_negative() {
        Duration::ZERO
    } else {
        since.unsigned_abs()
    }
}

/// A connection held, as [`giving_way`] weighs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    /// Its number among the server's.
    id: u64,
    /// Its user's.
    uid: u32,
    /// When it last made a call, or connected.
    asked: Timestamp,
    /// Whether it holds a stream -- a subscriber's, or a check's -- or a
    /// call of it waits to be read: not quiet, so it never gives way.
    streams: bool,
}

/// Which of the connections `held` gives way to a newcomer, all of them
/// held: of the users who hold the most, the connection that asked nothing
/// for the longest and holds no stream -- whichever of those users it is,
/// so that no uid is preferred for its number; none where all theirs hold
/// streams.
fn giving_way(held: impl Iterator<Item = Held>) -> Option<u64> {
    let held: Vec<Held> = held.collect();
    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    for connection in &held {
        *counts.entry(connection.uid).or_default() += 1;
    }
    let most = *counts.values().max()?;
    held.iter()
        .filter(|connection| counts.get(&connection.uid) == Some(&most) && !connection.streams)
        .min_by_key(|connection| (connection.asked, connection.id))
        .map(|connection| connection.id)
}

#[cfg(test)]
mod tests {
    use super::{Held, Timestamp, giving_way};

    /// The connection `id` of `uid`'s that last asked `seconds` after the
    /// epoch.
    fn connection(id: u64, uid: u32, seconds: i64, streams: bool) -> Held {
        Held {
            id,
            uid,
            asked: Timestamp::from_second(seconds).expect("a moment"),
            streams,
        }
    }

    #[test]
    fn the_longest_quiet_of_the_user_holding_the_most_gives_way() {
        let held = [
            connection(1, 1000, 5, false),
            connection(2, 100_000, 9, false),
            connection(3, 100_001, 1, false),
            connection(4, 100_000, 3, false),
            connection(5, 100_000, 7, false),
            connection(6, 100_001, 2, false),
        ];
        // 100000 holds three, 100001 two: its quietest gives way, though
        // 100001's are quieter still.
        assert_eq!(giving_way(held.into_iter()), Some(4));
        // As many held by two users: the quietest of either's, whatever
        // its uid.
        let even = [
            connection(1, 7, 4, false),
            connection(2, 8, 1, false),
            connection(3, 7, 3, false),
            connection(4, 8, 2, false),
        ];
        assert_eq!(giving_way(even.into_iter()), Some(2));
        // Of as quiet, the one connected first.
        let tied = [connection(9, 7, 3, false), connection(2, 7, 3, false)];
        assert_eq!(giving_way(tied.into_iter()), Some(2));
    }

    #[test]
    fn a_clock_set_back_makes_no_connection_quiet() {
        let asked = Timestamp::from_second(100).expect("a moment");
        let before = Timestamp::from_second(40).expect("a moment");
        assert_eq!(super::quiet_for(before, asked), std::time::Duration::ZERO);
        let after = asked + super::QUIET;
        assert_eq!(super::quiet_for(after, asked), super::QUIET);
    }

    #[test]
    fn a_subscriber_never_gives_way_and_none_is_found_where_all_stream() {
        let held = [
            connection(1, 7, 1, true),
            connection(2, 7, 5, false),
            connection(3, 8, 0, false),
        ];
        assert_eq!(giving_way(held.into_iter()), Some(2));
        let streaming = [
            connection(1, 7, 1, true),
            connection(2, 7, 5, true),
            connection(3, 8, 0, false),
        ];
        assert_eq!(giving_way(streaming.into_iter()), None);
        assert_eq!(giving_way(std::iter::empty()), None);
    }
}
