// SPDX-License-Identifier: Apache-2.0

//! The model's socket (research atomos-network-manager, section 4.7): its
//! connections accepted, their calls read by [`crate::control`] and held
//! to the caller's [`Scope`], answered from the model where they read it,
//! and handed to the service where they ask for a transaction; each
//! generation's changes sent to the subscribers of their kinds.
//!
//! **List and watch.** `Subscribe` answers with every object of the kinds
//! asked for, at the model's generation; with `more`, then with each later
//! generation's changes of those kinds, in order -- whole objects, and the
//! keys taken away. A subscriber more than [`QUEUE`] bytes behind is not
//! waited for: it is told `ResyncRequired` and its stream ends, and it
//! subscribes again for a fresh snapshot. The reconciler never waits on a
//! subscriber. Every answer names the model's lineage: a snapshot of the
//! lineage a subscriber follows, at a generation not below the last it
//! saw, is the whole truth of its kinds; one of another lineage, or of an
//! earlier generation, follows a start that lost what it saw.
//!
//! **One call at a time.** A connection's calls are answered in order;
//! while one is answered later -- a stream, or a transaction's -- the next
//! is not read. A connection whose peer sends what is no call, a message
//! longer than [`LONGEST`], or descriptors, is ended.
//!
//! **Each caller is named and admitted once**, as its connection is
//! accepted, and held to the socket's caps by the serving core's census
//! ([`caps`], decision 0136 item 8 as amended 2026-12-31): one over a cap,
//! or whom no rule admits, is ended at once, and said.
//!
//! **A failure to accept rests the socket** (atomos-serving's accepting,
//! decision 0381). A connection the process cannot take -- out of
//! descriptors, say -- leaves the socket ready at every wait, and the loop
//! would turn without end: the socket leaves the loop's wait for a pause
//! that doubles from 10 ms to a second and bounds that wait
//! ([`Server::resting`]), the connections held are served all the while,
//! and a run of failures is said at each doubling and at its end.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_CALL_REFUSED, NETWORK_MANAGER_CONNECTION_ENDED,
};
use atomos_journal::{Priority, Said};
use atomos_json::{Map, Value, json};
use atomos_network_plan::{InterfaceName, Plan};
use atomos_serving::accepting::{Accepted, Accepting, Polled};
use atomos_serving::{Caps, Census, Place};
use atomos_syscall::event::PollFlags;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::control::{
    self, DEFINITION, ElementRequest, Fact, LONGEST, REFUSED, RESYNC_REQUIRED, Request, TOO_MANY,
};
use crate::explain::packet::{self, Packet};
use crate::explain::{origin, provenance};
use crate::model::{Delta, Entry, Key, Kind, Model, Object, configured};
use crate::profile::layer::Change;
use crate::scope::{
    ACCOUNTS, CONNECTIONS, PER_ACCOUNT, QUEUE, SUBSCRIPTIONS, Scope, Scopes, enforced_sets,
};
use crate::support::{self, BOUND, Pseudonyms, Served};

/// What a caller asks the service to make a transaction of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asking {
    /// Facts it learnt.
    Facts(Vec<Fact>),
    /// Enforcement it asks for.
    Elements(Vec<ElementRequest>),
    /// Changes of a person's profiles and what they are joined on (layer
    /// U), under a checkpoint rolled back unless confirmed within
    /// `rollback` where it names one (research section 4.10).
    Profiles {
        /// The changes, made whole or not at all.
        changes: Vec<Change>,
        /// How long the checkpoint they are taken under waits to be
        /// confirmed; none for changes made at once.
        rollback: Option<Duration>,
    },
    /// The open checkpoint of this number confirmed: what was changed
    /// under it kept.
    Confirm(u64),
    /// The open checkpoint of this number rolled back at once.
    RollBack(u64),
}

/// A call answered once its transaction is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The connection it came on.
    pub caller: u64,
    /// Who asked: an account's name, `root`, or a uid.
    pub who: String,
    /// The uid on the connection's other end, as the kernel says it.
    pub uid: u32,
    /// What.
    pub asking: Asking,
    /// Whether no reply is wanted.
    pub oneway: bool,
}

/// A stream a connection's last call asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stream {
    /// The changes of these kinds.
    Subscribed(BTreeSet<Kind>),
    /// Whether these networks are configured, and what was said last.
    Configured {
        networks: Vec<InterfaceName>,
        said: Value,
    },
}

/// Why a connection was ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection failed, or its peer sent what it may not.
    #[error(transparent)]
    Connection(#[from] atomos_varlink::connection::Error),
    /// A reply came where calls are answered.
    #[error("a reply came where calls are answered")]
    Reply,
}

/// The calls of one connection read in one round at most: the others wait
/// for the next, which comes at once.
pub const CALLS: usize = 16;

/// One connection, and who is on its other end: its user, whom only the
/// kernel names, admitted by the table's rules ([`Scopes::rules`],
/// [`atomos_peer::Admitted`], decision 0216), so that no call is served of
/// a connection whose caller was not named.
#[derive(Debug)]
struct Caller {
    connection: Connection,
    /// Its place among the socket's caps, given back as it is dropped.
    _place: Place,
    user: atomos_peer::User,
    who: String,
    scope: Scope,
    stream: Option<Stream>,
    /// Whether a call of its waits for a transaction.
    waiting: bool,
    /// How many bytes its stream may be behind before it is cut off: the
    /// snapshot's, and [`QUEUE`].
    allowance: usize,
}

impl Caller {
    /// What the model's document says of it.
    fn described(&self) -> support::Connection {
        support::Connection {
            who: self.who.clone(),
            uid: self.user.uid(),
            subscribed: match &self.stream {
                Some(Stream::Subscribed(kinds)) => kinds.iter().map(|kind| kind.word()).collect(),
                _ => Vec::new(),
            },
            waiting: self.waiting,
        }
    }

    /// Whether its next call may be read: no stream open, no call waiting,
    /// and what it was sent read, but for [`QUEUE`] bytes.
    fn idle(&self) -> bool {
        self.stream.is_none() && !self.waiting && self.connection.queued() < QUEUE
    }

    /// `reply` queued, the last to its call unless `continues`.
    fn reply(&mut self, mut reply: Reply, continues: bool) {
        reply.continues = continues;
        self.connection.send(&reply.json(), Vec::new());
    }
}

/// A caller as the table's rules admitted it, as its connection was
/// accepted: its user, who it is, what it may do, and whether it is
/// listed -- root or an account of the table, for whom the socket's
/// reserve is kept ([`caps`]).
#[derive(Debug)]
struct Row {
    user: atomos_peer::User,
    who: String,
    scope: Scope,
    listed: bool,
}

/// The socket and its connections.
#[derive(Debug)]
pub struct Server {
    /// The socket's accepting, for the loop's own wait: a failure to
    /// accept rests it out of that wait.
    polled: Polled<UnixListener>,
    /// The connections held, counted against the socket's caps.
    census: Census<atomos_peer::User>,
    scopes: Scopes,
    /// Who may ask: the table's rules ([`Scopes::rules`]).
    rules: Vec<atomos_peer::Rule<'static>>,
    callers: BTreeMap<u64, Caller>,
    next: u64,
    acknowledged: Option<u64>,
    /// The latest generation each uid was sent since the start.
    seen: BTreeMap<u32, u64>,
    /// What happened that the journal is to hear.
    notes: Vec<Said>,
    /// The machine's root, under which the image's ruleset is read.
    root: PathBuf,
    /// The SHA-256 of the plan the service read, in hexadecimal.
    plan: Option<String>,
}

/// The service interface's answer of the Network Manager's.
fn info() -> Info {
    Info::of("atomos-network-manager", &[DEFINITION])
}

/// An object as the interface carries it: its kind, its key, the
/// generation it last changed in and, in the field of its kind, the
/// object; none for one taken away.
#[must_use]
pub fn wire(key: &Key, generation: u64, object: Option<&Object>) -> Value {
    let mut wired = Map::new();
    wired.insert("kind".to_owned(), json!(key.0.word()));
    wired.insert("key".to_owned(), json!(key.1));
    wired.insert("generation".to_owned(), json!(generation));
    if let Some(Value::Object(fields)) =
        object.and_then(|object| atomos_json::to_value(object).ok())
    {
        wired.extend(fields);
    }
    Value::Object(wired)
}

/// An entry of the model as the interface carries it.
fn wired(key: &Key, entry: &Entry) -> Value {
    wire(key, entry.generation(), Some(&entry.object))
}

/// The parameters of `pairs`, each a field's name and its value.
fn fields<const N: usize>(pairs: [(&str, Value); N]) -> Map<String, Value> {
    pairs
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

/// Whether each of `networks` is configured, as the model says.
fn readiness(model: &Model, networks: &[InterfaceName]) -> Value {
    Value::Array(
        networks
            .iter()
            .map(|network| {
                let state = configured(&model.entries, network.word());
                json!({
                    "name": network.word(),
                    "known": state.is_some(),
                    "configured": state == Some(true),
                })
            })
            .collect(),
    )
}

/// The answer to `Subscribe` of `kinds` by `caller`, whose account holds
/// the subscriptions `held` counts: the snapshot, and the stream where
/// `more` asks for it.
fn subscribed(
    caller: &mut Caller,
    (kinds, more): (BTreeSet<Kind>, bool),
    held: &mut Held,
    model: &Model,
) -> Reply {
    if !kinds.iter().all(|kind| caller.scope.reads(*kind)) {
        return Failure::PermissionDenied.reply();
    }
    if more && !held.open(caller.user.uid()) {
        return too_many();
    }
    let objects: Vec<Value> = model
        .entries
        .iter()
        .filter(|(key, _)| kinds.contains(&key.0))
        .map(|(key, entry)| wired(key, entry))
        .collect();
    if more {
        held.opened(caller.user.uid());
        caller.stream = Some(Stream::Subscribed(kinds));
    }
    let mut reply = Reply::new(fields([
        ("generation", json!(model.generation)),
        ("lineage", json!(model.lineage)),
        ("snapshot", json!(true)),
        ("objects", json!(objects)),
    ]));
    reply.continues = more;
    // The snapshot is sent whole; the stream may then fall behind by
    // [`QUEUE`] more.
    caller.allowance = reply.json().len() + QUEUE;
    reply
}

/// The streams each uid holds.
#[derive(Debug, Default)]
struct Held(BTreeMap<u32, usize>);

impl Held {
    /// Whether `uid` may open another stream.
    fn open(&self, uid: u32) -> bool {
        self.0.get(&uid).copied().unwrap_or(0) < SUBSCRIPTIONS
    }

    /// Another stream of `uid`'s counted.
    fn opened(&mut self, uid: u32) {
        *self.0.entry(uid).or_default() += 1;
    }
}

/// `generation` sent to a connection of `uid`'s, in `seen`: the latest an
/// account was sent is what it may acknowledge -- the firewall's writer
/// reads its stream on one connection and acknowledges on another.
fn seen(seen: &mut BTreeMap<u32, u64>, uid: u32, generation: u64) {
    let latest = seen.entry(uid).or_default();
    *latest = (*latest).max(generation);
}

/// The socket's caps: [`CONNECTIONS`] of everyone's and [`PER_ACCOUNT`] of
/// one uid's, and [`PER_ACCOUNT`] past the total for each of the `listed`
/// -- root and the accounts of the table --, whom no other caller keeps
/// out: the reserve is theirs alone, and none of them holds more of it than
/// its own.
#[must_use]
pub fn caps(listed: u32) -> Caps {
    Caps::new(CONNECTIONS, PER_ACCOUNT).with_reserve(PER_ACCOUNT.get().saturating_mul(listed))
}

/// The caller on the other end of `stream`, as the kernel names it
/// (`atomos-peer`, decision 0216) and the table's `rules` admit it -- the
/// rules of the user alone, so that no file of the machine is read --, its
/// row in `scopes`; why not where no rule admits it.
fn row(
    stream: &UnixStream,
    scopes: &Scopes,
    rules: &[atomos_peer::Rule<'static>],
) -> Result<Row, atomos_peer::Refusal> {
    let admitted = atomos_peer::Caller::of(stream)
        .and_then(|peer| peer.admitted(&atomos_peer::Roots::machine(), rules))?;
    Ok(row_of(admitted.user(), admitted.rule(), scopes))
}

/// The caller `user` whom the rule at `rule` of [`Scopes::rules`]
/// admitted: its row in `scopes`.
fn row_of(user: atomos_peer::User, rule: usize, scopes: &Scopes) -> Row {
    let (who, scope, listed) = scopes.row(rule, user.uid());
    Row {
        user,
        who,
        scope,
        listed,
    }
}

/// Whether the caller of `row` may take a place of the socket's reserve
/// ([`caps`]): where it is listed -- root or an account of the table.
fn reserved(row: &Row) -> bool {
    row.listed
}

/// The refusal of a stream past [`SUBSCRIPTIONS`].
fn too_many() -> Reply {
    Reply::failed(TOO_MANY, fields([("limit", json!(SUBSCRIPTIONS))]))
}

/// The transactions that made the object of `key`, as the interface
/// carries them.
fn transactions_of(model: &Model, key: &Key) -> Value {
    json!(model.explained(key))
}

/// The answer to `Explain` of `key` for a caller of `scope`: the object,
/// the layer it comes from and the transactions that made it, and the
/// chain of what it is made from (`crate::explain`), each with its layer and
/// its transactions -- of the kinds the caller reads, where it reads the
/// object's.
fn explained(scope: Scope, key: &Key, model: &Model) -> Reply {
    let readable = |kind: Kind| scope.administers || scope.reads(kind);
    if !readable(key.0) {
        return Failure::PermissionDenied.reply();
    }
    let entry = model.entries.get(key);
    let chain: Vec<Value> = provenance(model, key, readable)
        .iter()
        .filter_map(|made| Some((made, model.entries.get(made)?)))
        .map(|(made, entry)| {
            json!({
                "object": wired(made, entry),
                "origin": origin(&entry.object),
                "transactions": transactions_of(model, made),
            })
        })
        .collect();
    Reply::new(fields([
        ("object", json!(entry.map(|entry| wired(key, entry)))),
        ("origin", json!(entry.map(|entry| origin(&entry.object)))),
        ("transactions", transactions_of(model, key)),
        ("provenance", json!(chain)),
    ]))
}

/// The answer to `ExplainPacket` of `packet`: every fate the image's
/// ruleset under `root` gives it against `model`'s enforcement; refused
/// with why where it cannot be told.
fn packet_explained(packet: &Packet, model: &Model, root: &Path) -> Reply {
    let fates = packet::load(root)
        .and_then(|loaded| packet::fates(&loaded, packet, model, &enforced_sets(ACCOUNTS)));
    match fates {
        Ok(fates) => Reply::new(fields([("fates", json!(fates))])),
        Err(unexplained) => Reply::failed(REFUSED, fields([("reason", json!(said(&unexplained)))])),
    }
}

/// The answer to `Snapshot` of `round`'s model: the support document,
/// pseudonymised under a key drawn for it unless `full` asks for the full
/// form (`crate::support`); refused with why where it cannot be made.
fn snapshot(round: &Round<'_>, full: bool) -> Reply {
    let served = Served {
        machine: round.plan.machine.clone(),
        plan: round.digest.map(str::to_owned),
        connections: round.connections.clone(),
        acknowledged: *round.acknowledged,
    };
    let made = if full {
        support::document(round.model, served, None, BOUND)
    } else {
        Pseudonyms::drawn()
            .and_then(|pseudonyms| support::document(round.model, served, Some(&pseudonyms), BOUND))
    };
    replied(made)
}

/// The reply of a snapshot `made`: the document, or why there is none --
/// randomness or a MAC OpenSSL would not give, which no test can cause, so
/// that it is said apart, for any error.
fn replied<E: std::error::Error>(made: Result<support::Document, E>) -> Reply {
    match made {
        Ok(document) => Reply::new(fields([("document", json!(document))])),
        Err(withheld) => Reply::failed(REFUSED, fields([("reason", json!(said(&withheld)))])),
    }
}

/// A call of `caller` -- its connection, and whether it is one-way -- that
/// asks for a transaction: refused at once with `refusal` where its scope
/// does not cover it, handed on as `asking` where it does.
fn handed(
    caller: &mut Caller,
    (id, oneway): (u64, bool),
    refusal: Option<String>,
    asking: Asking,
    asked: &mut Vec<Asked>,
) -> Option<Reply> {
    if let Some(reason) = refusal {
        return Some(Reply::failed(REFUSED, fields([("reason", json!(reason))])));
    }
    asked.push(Asked {
        caller: id,
        who: caller.who.clone(),
        uid: caller.user.uid(),
        asking,
        oneway,
    });
    caller.waiting = !oneway;
    None
}

/// What one round of serving reads and changes besides the connection it
/// reads: the model and the plan, each account's subscriptions, the
/// connections as the round began, the latest acknowledgement, what the
/// journal is to hear, and the calls that ask for a transaction.
struct Round<'a> {
    model: &'a Model,
    plan: &'a Plan,
    held: Held,
    seen: &'a mut BTreeMap<u32, u64>,
    /// Whether the image has a firewall's writer to hold enforcement.
    firewall: bool,
    /// The machine's root, under which the image's ruleset is read.
    root: &'a Path,
    /// The SHA-256 of the plan the service read.
    digest: Option<&'a str>,
    connections: Vec<support::Connection>,
    acknowledged: &'a mut Option<u64>,
    notes: &'a mut Vec<Said>,
    asked: Vec<Asked>,
}

/// What came on connection `id`, read, and each call it may make now
/// answered or handed on; whether the connection is still open.
fn read(id: u64, caller: &mut Caller, round: &mut Round<'_>) -> Result<bool, Error> {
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
                return Err(Error::Reply);
            };
            match control::called(&call) {
                Ok(incoming) => dispatch(id, caller, incoming, round),
                Err(failure) if call.oneway => {
                    round.notes.push((
                        Priority::Notice,
                        &NETWORK_MANAGER_CALL_REFUSED,
                        format!("a call of {} was refused: {}", caller.who, said(&failure)),
                    ));
                }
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

/// One call of connection `id`, answered or handed on.
fn dispatch(id: u64, caller: &mut Caller, incoming: control::Called, round: &mut Round<'_>) {
    let (model, plan) = (round.model, round.plan);
    let scope = caller.scope;
    let (more, oneway) = (incoming.more, incoming.oneway);
    let reply = match incoming.request {
        Request::Service(call) => info().answer(&call),
        Request::Subscribe(kinds) => {
            let reply = subscribed(caller, (kinds, more), &mut round.held, model);
            if reply.error.is_none() {
                seen(round.seen, caller.user.uid(), model.generation);
            }
            Some(reply)
        }
        Request::Configured(networks) => Some(if more && !round.held.open(caller.user.uid()) {
            too_many()
        } else {
            let said = readiness(model, &networks);
            let mut reply = Reply::new(fields([
                ("generation", json!(model.generation)),
                ("networks", said.clone()),
            ]));
            if more {
                round.held.opened(caller.user.uid());
                caller.stream = Some(Stream::Configured { networks, said });
                caller.allowance = QUEUE;
                reply.continues = true;
            }
            reply
        }),
        Request::Explain(key) => Some(explained(scope, &key, model)),
        Request::ExplainPacket(packet) => Some(if scope.explains_packets() {
            packet_explained(&packet, model, round.root)
        } else {
            Failure::PermissionDenied.reply()
        }),
        Request::Snapshot { full } => Some(if scope.administers {
            snapshot(round, full)
        } else {
            Failure::PermissionDenied.reply()
        }),
        Request::Acknowledge(generation) => Some(if !scope.acknowledges {
            Failure::PermissionDenied.reply()
        } else if generation > round.seen.get(&caller.user.uid()).copied().unwrap_or(0) {
            // Only what its account was sent since the start: a generation
            // of before a restart, or of a stream never sent, holds nothing.
            Failure::InvalidParameter("generation".to_owned()).reply()
        } else {
            *round.acknowledged = (*round.acknowledged).max(Some(generation));
            Reply::new(Map::new())
        }),
        Request::Ingest(facts) => {
            let refusal = facts
                .iter()
                .find_map(|fact| scope.refusal_of_fact(fact, plan));
            handed(
                caller,
                (id, oneway),
                refusal,
                Asking::Facts(facts),
                &mut round.asked,
            )
        }
        Request::Enforce(elements) => {
            let refusal = elements
                .iter()
                .find_map(|element| scope.refusal_of_element(element))
                .or_else(|| {
                    (!round.firewall).then(|| {
                        "the image has no firewall's writer (atomos-firewall) to hold it".to_owned()
                    })
                });
            handed(
                caller,
                (id, oneway),
                refusal,
                Asking::Elements(elements),
                &mut round.asked,
            )
        }
    };
    if let Some(reply) = reply.filter(|_| !oneway) {
        let continues = reply.continues;
        caller.reply(reply, continues);
    }
}

impl Server {
    /// The socket bound at `path`, mode 0660, whose callers `scopes` holds:
    /// "the model's socket" and its path, in what is said of it.
    ///
    /// # Errors
    ///
    /// Where it cannot be bound, made not to wait, or watched.
    pub fn bind(path: &Path, scopes: Scopes) -> Result<Self, io::Error> {
        // A socket a stop left behind is replaced: nothing listens on it.
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let listener = UnixListener::bind(path)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the socket bound just above, its group's to connect to"
        )]
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        let socket = format!("the model's socket {}", path.display());
        Self::listening(listener, &socket, scopes)
    }

    /// The socket `listener` listens on, called `socket` in what is said of
    /// it: each caller named and admitted as it is accepted, by the
    /// table's rules ([`Scopes::rules`]), and held to [`caps`].
    ///
    /// # Errors
    ///
    /// Where it cannot be made not to wait, or watched.
    pub fn listening(
        listener: UnixListener,
        socket: &str,
        scopes: Scopes,
    ) -> Result<Self, io::Error> {
        listener.set_nonblocking(true)?;
        let polled = Polled::new(Accepting::new(listener, socket)).map_err(io::Error::other)?;
        Ok(Self {
            polled,
            census: Census::new(caps(scopes.listed())),
            rules: scopes.rules(),
            scopes,
            callers: BTreeMap::new(),
            next: 0,
            acknowledged: None,
            seen: BTreeMap::new(),
            notes: Vec::new(),
            root: PathBuf::from("/"),
            plan: None,
        })
    }

    /// The server of the plan whose file's SHA-256 is `digest`, which the
    /// support snapshot names it by.
    #[must_use]
    pub fn of_plan(mut self, digest: String) -> Self {
        self.plan = Some(digest);
        self
    }

    /// The server, the image's ruleset read under `root`: the root
    /// [`crate::program::Places`] name ([`crate::program::bound`]).
    #[must_use]
    pub fn rooted(mut self, root: PathBuf) -> Self {
        self.root = root;
        self
    }

    /// The descriptors to wait on, and for what: the socket's accepting for
    /// a connection -- never ready while it rests --, each connection for
    /// what it sends, and each with bytes queued for room to send them.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        let mut watched = vec![(self.polled.as_fd(), PollFlags::IN)];
        for caller in self.callers.values() {
            watched.push((caller.connection.as_fd(), caller.connection.interest()));
        }
        watched
    }

    /// What is left, from now, of the pause a failure to accept began: the
    /// longest a wait on [`Server::watched`] may last, as the pause's end
    /// makes no descriptor ready. None where the socket accepts.
    #[must_use]
    pub fn resting(&self) -> Option<Duration> {
        self.polled.left(Instant::now())
    }

    /// The latest generation the firewall's writer acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> Option<u64> {
        self.acknowledged
    }

    /// What happened that the journal is to hear, since the last call.
    pub fn notes(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.notes)
    }

    /// New connections taken, every call that came read and answered where
    /// the model answers it; the calls that ask for a transaction.
    ///
    /// # Errors
    ///
    /// Where the socket's accepting could not be looked at: its loop
    /// failed, and no connection is taken any more.
    pub fn serve(
        &mut self,
        model: &Model,
        plan: &Plan,
    ) -> Result<Vec<Asked>, atomos_serving::Error> {
        self.accept()?;
        let mut held = Held::default();
        for caller in self.callers.values() {
            if caller.stream.is_some() {
                held.opened(caller.user.uid());
            }
        }
        let mut round = Round {
            model,
            plan,
            held,
            seen: &mut self.seen,
            firewall: self.scopes.holds("atomos-firewall"),
            root: &self.root,
            digest: self.plan.as_deref(),
            connections: self.callers.values().map(Caller::described).collect(),
            acknowledged: &mut self.acknowledged,
            notes: &mut self.notes,
            asked: Vec::new(),
        };
        let mut ended = BTreeMap::new();
        for (id, caller) in &mut self.callers {
            match read(*id, caller, &mut round) {
                Ok(true) => {}
                Ok(false) => {
                    ended.insert(*id, None);
                }
                Err(error) => {
                    ended.insert(*id, Some(said(&error)));
                }
            }
        }
        let asked = round.asked;
        self.end(&ended);
        Ok(asked)
    }

    /// What the socket brought since the last look, without a wait: each
    /// connection accepted, held or ended ([`Server::held`]); each line of
    /// its accepting -- a failure, a run's end, the socket shut -- noted.
    fn accept(&mut self) -> Result<(), atomos_serving::Error> {
        for accepted in self.polled.taken()? {
            match accepted {
                Accepted::Connection(stream) => self.held(stream),
                // Noted by its words, as the server's every note is.
                Accepted::Resumed(said)
                | Accepted::Refused {
                    said: Some(said), ..
                }
                | Accepted::Shut(said) => self.notes.push(said),
                Accepted::Refused { said: None, .. } => {}
            }
        }
        Ok(())
    }

    /// The connection `stream`, its caller named and admitted, and held to
    /// the socket's caps ([`caps`]): one whom no rule admits, or past a
    /// cap, ended at once, and said.
    fn held(&mut self, stream: UnixStream) {
        let row = match row(&stream, &self.scopes, &self.rules) {
            Ok(row) => row,
            Err(refusal) => {
                self.notes.push((
                    Priority::Error,
                    crate::journal::connection_refused(),
                    said(&refusal),
                ));
                return;
            }
        };
        let place = match self.census.admit(&row.user, || reserved(&row)) {
            Ok(place) => place,
            Err(full) => {
                self.notes.push((
                    Priority::Warning,
                    crate::journal::connection_refused(),
                    format!(
                        "a connection of {} was ended at once: {}",
                        row.who,
                        said(&full)
                    ),
                ));
                return;
            }
        };
        let Row {
            user, who, scope, ..
        } = row;
        self.next += 1;
        self.callers.insert(
            self.next,
            Caller {
                connection: Connection::new(stream, LONGEST, Descriptors::Refused),
                _place: place,
                user,
                who,
                scope,
                stream: None,
                waiting: false,
                allowance: QUEUE,
            },
        );
    }

    /// Whether a connection may make a call it has sent whole: the next
    /// round is then made at once, without waiting.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.callers
            .values()
            .any(|caller| caller.idle() && caller.connection.holds_message())
    }

    /// `delta` sent to every subscriber of its kinds, and every stream of
    /// readiness whose answer changed told it.
    pub fn publish(&mut self, model: &Model, delta: &Delta) {
        for caller in self.callers.values_mut() {
            let parameters = match &caller.stream {
                Some(Stream::Subscribed(kinds)) => {
                    // Each object as this generation made it.
                    let objects: Vec<Value> = delta
                        .changes
                        .iter()
                        .filter(|change| kinds.contains(&change.key.0))
                        .map(|change| wire(&change.key, delta.generation, change.object.as_ref()))
                        .collect();
                    if objects.is_empty() {
                        continue;
                    }
                    fields([
                        ("generation", json!(delta.generation)),
                        ("lineage", json!(model.lineage)),
                        ("snapshot", json!(false)),
                        ("objects", json!(objects)),
                    ])
                }
                Some(Stream::Configured { networks, said }) => {
                    let now = readiness(model, networks);
                    if now == *said {
                        continue;
                    }
                    caller.stream = Some(Stream::Configured {
                        networks: networks.clone(),
                        said: now.clone(),
                    });
                    fields([("generation", json!(delta.generation)), ("networks", now)])
                }
                None => continue,
            };
            let reply = Reply::new(parameters);
            if caller.connection.queued() + reply.json().len() > caller.allowance {
                caller.stream = None;
                caller.reply(
                    Reply::failed(
                        RESYNC_REQUIRED,
                        fields([("generation", json!(delta.generation))]),
                    ),
                    false,
                );
                continue;
            }
            seen(&mut self.seen, caller.user.uid(), delta.generation);
            caller.reply(reply, true);
        }
    }

    /// The call of connection `caller` that waited for a transaction,
    /// answered with `reply`; nothing where the caller is gone.
    pub fn answer(&mut self, caller: u64, reply: Reply) {
        if let Some(caller) = self.callers.get_mut(&caller) {
            caller.waiting = false;
            caller.reply(reply, false);
        }
    }

    /// What is queued sent as far as each socket takes it; a connection
    /// whose socket failed, ended.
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
        for (id, caller) in gone {
            if let Some(Some(why)) = ended.get(&id) {
                self.notes.push((
                    Priority::Notice,
                    &NETWORK_MANAGER_CONNECTION_ENDED,
                    format!("the connection of {} was ended: {why}", caller.who),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use atomos_serving::{Census, Full, Source};

    use super::{REFUSED, caps, replied, reserved, row_of};
    use crate::scope::{ACCOUNTS, CONNECTIONS, PER_ACCOUNT, Scopes};

    /// A user by its ID alone: the kernel names the socket's callers, and
    /// a test is one user.
    #[derive(Debug, Clone, Copy)]
    struct Uid(u32);

    impl Source for Uid {
        /// Wide enough that no two of the test's users share both their
        /// counters, as the socket's census's users seldom do.
        const COUNTERS: usize = 1 << 16;

        const NAME: &'static str = "user";

        fn number(&self) -> u128 {
            u128::from(self.0)
        }
    }

    /// An image's accounts: three of the table, and root.
    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
atomos-firewall:x:961:961::/:/usr/sbin/nologin
atomos-kea-leases:x:962:962::/:/usr/sbin/nologin
atomos-node:x:963:963::/:/usr/sbin/nologin
";

    /// Verifies: REQ-NET-298. Technique: boundary. Oracle: specification.
    ///
    /// The socket's census, held to the caps of the table's listed callers,
    /// each place asked by the server's own row and rule for its reserve:
    /// 64 connections of uids of no row fill it, and such a uid is refused
    /// past them; the firewall's writer still holds its 8, and no ninth,
    /// and so do the other accounts of the table and root -- root's 8 the
    /// reserve's last.
    #[test]
    fn the_listed_hold_their_reserve_past_everyone_s_total_and_no_more() {
        let scopes = Scopes::of(PASSWD, ACCOUNTS);
        assert_eq!(scopes.listed(), 4, "three accounts of the table, and root");
        let census = Census::new(caps(scopes.listed()));
        let (stream, _peer) = UnixStream::pair().expect("a pair");
        let user = atomos_peer::User::of(&stream).expect("the test's user");
        let rules = scopes.rules();
        let admit = |uid: u32| {
            let rule = atomos_peer::judged_process(uid, 0, &atomos_peer::Roots::machine(), &rules)
                .expect("anyone is admitted");
            let row = row_of(user, rule, &scopes);
            census.admit(&Uid(uid), || reserved(&row))
        };
        let per = PER_ACCOUNT.get();
        let mut held = Vec::new();
        for uid in 1000..1008 {
            for _ in 0..per {
                held.push(admit(uid).expect("a place of the total"));
            }
        }
        assert_eq!(
            held.len(),
            usize::try_from(CONNECTIONS.get()).expect("a count")
        );
        for uid in [1008, 1000] {
            assert_eq!(admit(uid).err(), Some(Full::Total(CONNECTIONS)));
        }
        // The firewall's writer is never kept out by anyone's connections.
        for _ in 0..per {
            held.push(admit(961).expect("a place of the reserve"));
        }
        assert_eq!(
            admit(961).err(),
            Some(Full::Source {
                source_name: "user",
                cap: PER_ACCOUNT,
            })
        );
        for uid in [962, 963, 0] {
            for _ in 0..per {
                held.push(admit(uid).expect("a place of the reserve"));
            }
        }
        // The reserve is held whole: nobody more, listed or not.
        for uid in [0, 961, 1008] {
            assert_eq!(admit(uid).err(), Some(Full::Total(CONNECTIONS)));
        }
        assert_eq!(held.len(), 64 + 4 * 8);
    }

    /// Verifies: REQ-OBSERVE-286. Technique: fault injection. Oracle:
    /// specification.
    ///
    /// A snapshot that could not be made is refused, and says why.
    #[test]
    fn a_snapshot_not_made_is_refused_with_its_reason() {
        let reply = replied::<std::io::Error>(Err(std::io::Error::other("no randomness")));
        assert_eq!(reply.error.as_deref(), Some(REFUSED));
        assert_eq!(
            reply
                .parameters
                .get("reason")
                .and_then(|reason| reason.as_str()),
            Some("no randomness")
        );
    }
}
