// SPDX-License-Identifier: Apache-2.0

//! The Secret Service API answered: every method of the freedesktop.org
//! Secret Service specification on the objects of [`crate::objects`], as a
//! core without a connection -- a call and who made it in, the answer, the
//! signals it causes and whether the store changed out ([`Outcome`]). The
//! program ([`crate::program`]) moves the messages; the tests, the afl
//! target `drive_secret_service` and the program drive this same code.
//!
//! Where the specification is silent, the provider answers as
//! gnome-keyring 48 does -- recorded once from it, on a bus of its own, in
//! `tests/fixtures/gnome-keyring/answers.txt` and held there by
//! `tests/service.rs` -- with the departures decision 0242 names, each for
//! its reason:
//!
//! - **No prompt.** The store is unlocked with the session, so nothing
//!   asks the person anything: `CreateCollection`, `Unlock` and every
//!   `Delete` answer with the path `/`, no prompt needed.
//! - **Nothing is locked.** `Lock` answers that it locked nothing and
//!   `Locked` is always false: the key stays the session's while it lasts,
//!   and an unlock that asked nobody would protect nothing -- a collection
//!   shown as locked would claim a protection it does not have.
//! - **A public value outside the group is refused**, where gnome-keyring
//!   takes 0 and 1, which make the session's key known to any watcher.
//! - **`plain` is refused** ([`crate::transfer`]).
//! - **A session is its opener's** alone; another connection that names it
//!   is told there is no such session.
//!
//! **A change is on disk before it is answered.** Every call that changes
//! the store has it kept ([`Service::new`]'s `keep`) before its answer is
//! made, so that nothing a caller is told of is lost to a crash. A change
//! that cannot be kept is undone, the store again what the disk holds, and
//! the call is answered `Failed`.

pub mod introspection;

use std::collections::BTreeMap;

use atomos_catalogue::Entry as Catalogued;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    ACCESS_DENIED, FAILED, INTROSPECTABLE, INVALID_ARGS, LIMITS_EXCEEDED, NOT_SUPPORTED, PEER,
    PROPERTIES, UNKNOWN_METHOD,
};
use atomos_dbus::value::{Array, Value};
use atomos_error::said;
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::secret_service::{
    COLLECTION as COLLECTION_FIELD, CONNECTION, ITEM as ITEM_FIELD, PROGRAM,
    SECRET_SERVICE_CALLER_REFUSED, SECRET_SERVICE_SECRET_GIVEN, SECRET_SERVICE_SECRET_KEPT,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_secret::Key;

use crate::objects::{NOTHING, Object};
use crate::store::{
    self, Collection, Item, LONGEST_SECRET, LONGEST_TEXT, MOST_ATTRIBUTES, MOST_COLLECTIONS,
    MOST_ITEMS, Sealed, Store,
};
use crate::transfer::{self, Carried, Peer, Session, byte_array};

/// The interface of the service object.
pub const SERVICE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Secret.Service");

/// The interface of a collection.
pub const COLLECTION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Secret.Collection");

/// The interface of an item.
pub const ITEM: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Secret.Item");

/// The interface of a session.
pub const SESSION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Secret.Session");

/// The specification's error of a session that is not the caller's or
/// not there.
pub const NO_SESSION: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.Secret.Error.NoSession",
);

/// The specification's error of an object that is not there.
pub const NO_SUCH_OBJECT: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.Secret.Error.NoSuchObject",
);

/// A label's key in the properties of `CreateItem`.
const ITEM_LABEL: &str = "org.freedesktop.Secret.Item.Label";

/// The attributes' key in the properties of `CreateItem`.
const ITEM_ATTRIBUTES: &str = "org.freedesktop.Secret.Item.Attributes";

/// A label's key in the properties of `CreateCollection`.
const COLLECTION_LABEL: &str = "org.freedesktop.Secret.Collection.Label";

/// The most sessions one peer holds open.
pub const MOST_SESSIONS_PER_PEER: usize = 64;

/// The most sessions open together.
pub const MOST_SESSIONS: usize = 1024;

/// The most secret bytes one `GetSecrets` hands out: a megabyte, which
/// atomos-dbus holds as values of some forty times its size while the
/// answer is made.
pub const MOST_HANDED_OUT: usize = 1 << 20;

/// Who made a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The connection: whose sessions are whose.
    pub peer: Peer,
    /// The program behind it, as the kernel and the person's service
    /// manager place its process ([`crate::program`]): what the journal
    /// names.
    pub program: Program,
}

/// The program a caller is: told by the unit its process runs in, which the
/// program reads from the pidfd the bus hands over -- never by what the
/// caller says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Program {
    /// A process in a unit of the person's service manager.
    Unit(Placement),
    /// A process outside the person's service manager.
    Outside,
    /// A process that could not be told, and why.
    Untold(String),
    /// A process the provider does not serve -- of another user than the
    /// person ([`atomos_peer::PersonService`]), or one whose user the bus
    /// did not say --, and why: every call of it is refused, and recorded.
    Unadmitted(String),
}

impl Caller {
    /// Its fields of an audit record: the program and the connection, each
    /// as data a reader selects by ([`Program::field`], [`Peer::field`]) --
    /// the program, an application a person ran, personal detail.
    #[must_use]
    pub fn fields(&self) -> Vec<Field> {
        vec![
            Field::new(PROGRAM, &Personal(&self.program.field())),
            Field::new(CONNECTION, &Technical(&self.peer.field())),
        ]
    }
}

impl Program {
    /// What a record's field names it by: its unit's path below the
    /// person's service manager, `app.slice/app-org.example.App.service`;
    /// `outside` for a process outside that manager; `untold` for one that
    /// could not be told; `unadmitted` for one the provider does not serve
    /// -- why stays in the record's text.
    #[must_use]
    pub fn field(&self) -> String {
        match self {
            Self::Unit(_) => self.to_string(),
            Self::Outside => "outside".to_owned(),
            Self::Untold(_) => "untold".to_owned(),
            Self::Unadmitted(_) => "unadmitted".to_owned(),
        }
    }
}

impl std::fmt::Display for Program {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unit(placement) => {
                for slice in &placement.slices {
                    write!(formatter, "{slice}/")?;
                }
                formatter.write_str(&placement.unit)
            }
            Self::Outside => formatter.write_str("a process outside the person's service manager"),
            Self::Untold(why) => write!(formatter, "a process that could not be told ({why})"),
            Self::Unadmitted(why) => {
                write!(formatter, "a process the provider does not serve ({why})")
            }
        }
    }
}

impl std::fmt::Display for Caller {
    /// The program, and the connection: `app.slice/app-<id>.service
    /// as :1.42 on the session bus`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} as {}", self.program, self.peer)
    }
}

/// What a call came to.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The answer, to its caller.
    pub reply: Option<Message>,
    /// The signals it causes, to the session bus.
    pub signals: Vec<Message>,
    /// Whether the store changed -- and was kept, as its answer is made
    /// only then.
    pub changed: bool,
    /// What it says to the journal, each an audit record: never a secret,
    /// only what was handed out or kept, and to whom.
    pub said: Vec<Audit>,
    /// What could not be done, said to the journal as an error: a change
    /// that could not be kept, and was undone.
    pub failed: Option<String>,
}

/// An audit record a call says (decision 0256 §3): an instance of a
/// message of the journal's catalogue, its text, and its fields -- who
/// asked, and which item, never a secret -- said whole however many there
/// are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    /// The catalogue's message it is an instance of.
    pub message: &'static Catalogued,
    /// What it says, for a person.
    pub text: String,
    /// Its fields.
    pub fields: Vec<Field>,
}

impl Audit {
    /// A record of `message` saying `text`, with `fields`.
    #[must_use]
    pub fn new(message: &'static Catalogued, text: String, fields: Vec<Field>) -> Self {
        Self {
            message,
            text,
            fields,
        }
    }
}

/// Where the store is kept: handed the store's bytes ([`Store::bytes`])
/// after each change, before the change is answered.
pub type Keep = Box<dyn FnMut(&[u8]) -> Result<(), store::Error>>;

atomos_error::error! {
    /// Why a call is refused: the error it is answered with.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// No such object or method; gnome-keyring answers an object that is
        /// not there so too, and libsecret makes the default collection on it.
        #[error("{0}")]
        UnknownMethod(String),
        /// Arguments of another shape or value than the method's.
        #[error("{0}")]
        InvalidArgs(String),
        /// Something the provider does not do.
        #[error("{0}")]
        NotSupported(String),
        /// What could not be done.
        #[error("{0}")]
        Failed(String),
        /// The caller may not.
        #[error("{0}")]
        AccessDenied(String),
        /// Beyond a bound of the provider's.
        #[error("{0}")]
        LimitsExceeded(String),
        /// The session named is none of the caller's.
        #[error("{0}")]
        NoSession(String),
        /// The object named is not there.
        #[error("{0}")]
        NoSuchObject(String),
    }
}

impl Refusal {
    /// Arguments that could not be read, with what was wrong with them.
    #[must_use]
    pub fn invalid(error: impl std::error::Error) -> Self {
        Self::InvalidArgs(said(&error))
    }

    /// What could not be done, with why.
    #[must_use]
    pub fn failed(error: impl std::error::Error) -> Self {
        Self::Failed(said(&error))
    }

    /// The error's name on the bus.
    #[must_use]
    pub const fn name(&self) -> ReverseDomainName {
        match self {
            Self::UnknownMethod(_) => UNKNOWN_METHOD,
            Self::InvalidArgs(_) => INVALID_ARGS,
            Self::NotSupported(_) => NOT_SUPPORTED,
            Self::Failed(_) => FAILED,
            Self::AccessDenied(_) => ACCESS_DENIED,
            Self::LimitsExceeded(_) => LIMITS_EXCEEDED,
            Self::NoSession(_) => NO_SESSION,
            Self::NoSuchObject(_) => NO_SUCH_OBJECT,
        }
    }
}

impl From<transfer::Refusal> for Refusal {
    fn from(refusal: transfer::Refusal) -> Self {
        match refusal {
            transfer::Refusal::NotSupported(why) => Self::NotSupported(why),
            transfer::Refusal::InvalidArgs(why) => Self::InvalidArgs(why),
            transfer::Refusal::Failed(why) => Self::Failed(why),
        }
    }
}

/// An object that is there, resolved: an alias to its collection.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolved {
    Service,
    Collection(String),
    Item(String, u32),
    Session(u32),
}

/// The provider's state: the store, where it is kept, and the open
/// sessions.
pub struct Service {
    store: Store,
    sessions: BTreeMap<u32, Session>,
    next_session: u32,
    keep: Keep,
    /// The key each secret of the store is sealed under on its own.
    key: Key,
    /// The bytes last kept: what a change that cannot be kept is undone
    /// to. Ordinary memory: each secret in them is sealed.
    kept: Vec<u8>,
}

impl std::fmt::Debug for Service {
    /// Its state, never its secrets.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("collections", &self.store.collections.len())
            .field("items", &self.store.items())
            .field("sessions", &self.sessions.len())
            .field("next_session", &self.next_session)
            .finish_non_exhaustive()
    }
}

/// What a method answers, and what it causes.
type Answered = Result<Vec<Value>, Refusal>;

/// A call's method and arguments, read once.
#[derive(Debug)]
struct Request {
    interface: String,
    member: String,
    signature: String,
    body: Result<Vec<Value>, Refusal>,
}

impl Request {
    /// The `N` arguments of a method that takes `expected`.
    fn arguments<const N: usize>(&self, expected: &str) -> Result<[Value; N], Refusal> {
        if self.signature != expected {
            return Err(Refusal::InvalidArgs(format!(
                "{}.{} takes {expected}, not {}",
                self.interface, self.member, self.signature
            )));
        }
        // A signature of `N` complete types, as every caller's is, is a
        // body of `N` values.
        let mut values = self.body.clone()?.into_iter();
        Ok(std::array::from_fn(|_| {
            values.next().unwrap_or(Value::Byte(0))
        }))
    }

    /// The refusal of a method the object does not have.
    fn unknown(&self) -> Refusal {
        unknown_method(&self.interface, &self.member)
    }
}

impl Service {
    /// The service over `store` -- as it is kept already, each secret
    /// sealed under `key` -- no session open, each change handed to `keep`
    /// before it is answered.
    #[must_use]
    pub fn new(
        store: Store,
        key: Key,
        keep: impl FnMut(&[u8]) -> Result<(), store::Error> + 'static,
    ) -> Self {
        let kept = store.bytes();
        Self {
            store,
            sessions: BTreeMap::new(),
            next_session: 1,
            keep: Box::new(keep),
            key,
            kept,
        }
    }

    /// The store.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// How many sessions are open.
    #[must_use]
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// `peer` left: its sessions closed.
    pub fn left(&mut self, peer: &Peer) {
        self.sessions.retain(|_, session| session.owner() != peer);
    }

    /// `call`, made by `caller` at `now` (seconds since the epoch),
    /// answered. A message that is no method call is answered by nothing.
    pub fn answer(&mut self, call: &Message, caller: &Caller, now: u64) -> Outcome {
        let mut outcome = Outcome::default();
        if call.kind() != Kind::MethodCall {
            return outcome;
        }
        // A caller the provider does not serve is answered nothing else.
        let answered = if matches!(caller.program, Program::Unadmitted(_)) {
            outcome.said.push(Audit::new(
                &SECRET_SERVICE_CALLER_REFUSED,
                format!("refused {caller}: the person's Secret Service serves the person alone"),
                caller.fields(),
            ));
            Err(Refusal::AccessDenied(format!(
                "the person's Secret Service serves the person alone: {caller}"
            )))
        } else {
            self.dispatch(call, caller, now, &mut outcome)
                .and_then(|body| self.kept(caller, &mut outcome).map(|()| body))
        };
        let reply = match answered {
            Ok(body) => Message::method_return(call).and_then(|reply| reply.with_body(body)),
            Err(refusal) => Message::error(call, refusal.name(), &refusal.to_string()),
        };
        // A call received has a serial, and the answer's names and values
        // are the provider's own: it is always made.
        outcome.reply = reply.ok();
        outcome
    }

    /// The change `outcome` made kept, where it made one: or undone, the
    /// store again the bytes last kept, its signals and its words dropped.
    ///
    /// # Errors
    ///
    /// [`Refusal::Failed`] where the change could not be kept.
    fn kept(&mut self, caller: &Caller, outcome: &mut Outcome) -> Result<(), Refusal> {
        if !outcome.changed {
            return Ok(());
        }
        let bytes = self.store.bytes();
        match (self.keep)(&bytes) {
            Ok(()) => {
                self.kept = bytes;
                Ok(())
            }
            Err(error) => {
                // Nothing of the change goes out, whatever comes next.
                outcome.changed = false;
                outcome.signals.clear();
                outcome.said.clear();
                outcome.failed = Some(format!(
                    "the change {caller} asked for could not be kept on disk, and was undone: {}",
                    said(&error)
                ));
                // What was kept reads: the bytes are the store's own, and
                // the fuzz target `drive_secret_service` holds the store in
                // memory to them after every call.
                self.store = Store::read(&self.kept).map_err(Refusal::failed)?;
                Err(Refusal::Failed(format!(
                    "the change could not be kept on disk, and was undone: {}",
                    said(&error)
                )))
            }
        }
    }

    /// The method `call` names, on its object.
    fn dispatch(
        &mut self,
        call: &Message,
        caller: &Caller,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        let path = call.path().map_or_else(String::new, ToString::to_string);
        let member = call.member().map_or_else(String::new, ToString::to_string);
        let interface = call.interface().map(ToString::to_string);
        // Whether the call names `name`, or no interface at all.
        let names = |name: ReverseDomainName| {
            interface
                .as_deref()
                .is_none_or(|interface| interface == name.word())
        };
        match member.as_str() {
            "Ping" if names(PEER) => return Ok(Vec::new()),
            "Introspect" if names(INTROSPECTABLE) => {
                return introspection::of(self, &path, &caller.peer)
                    .map(|xml| vec![Value::from(xml)])
                    .ok_or_else(|| no_object(&path));
            }
            _ => {}
        }
        let object = self
            .resolve(&path, &caller.peer)
            .ok_or_else(|| no_object(&path))?;
        let own = interface_of(&object);
        let interface = interface.unwrap_or_else(|| {
            if PROPERTY_METHODS.contains(&member.as_str()) {
                PROPERTIES.word().to_owned()
            } else {
                own.word().to_owned()
            }
        });
        if interface == PROPERTIES.word() {
            return self.properties(&object, &member, call, now, outcome);
        }
        if interface != own.word() {
            return Err(unknown_method(&interface, &member));
        }
        let request = Request {
            signature: call.signature().as_ref().to_owned(),
            body: call.body().map(<[Value]>::to_vec).map_err(Refusal::invalid),
            interface,
            member,
        };
        match object {
            Resolved::Service => self.on_the_service(&request, caller, now, outcome),
            Resolved::Collection(id) => self.on_a_collection(&id, &request, caller, now, outcome),
            Resolved::Item(id, number) => {
                self.on_an_item(&id, number, &request, caller, now, outcome)
            }
            Resolved::Session(number) if request.member == "Close" => {
                request.arguments::<0>("")?;
                self.sessions.remove(&number);
                Ok(Vec::new())
            }
            Resolved::Session(_) => Err(request.unknown()),
        }
    }

    /// A method of the service.
    fn on_the_service(
        &mut self,
        request: &Request,
        caller: &Caller,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        match request.member.as_str() {
            "OpenSession" => {
                let [algorithm, input] = request.arguments("sv")?;
                self.open_session(&algorithm, &input, &caller.peer)
            }
            "CreateCollection" => {
                let [properties, alias] = request.arguments("a{sv}s")?;
                self.create_collection(&properties, &alias, now, outcome)
            }
            "SearchItems" => {
                let [attributes] = request.arguments("a{ss}")?;
                let found = self.search(None, &string_dictionary(&attributes));
                Ok(vec![paths(&found), paths(&[])])
            }
            "Unlock" => {
                let [objects] = request.arguments("ao")?;
                let unlocked: Vec<String> = path_list(&objects)
                    .into_iter()
                    .filter(|path| {
                        matches!(
                            self.resolve(path, &caller.peer),
                            Some(Resolved::Collection(_) | Resolved::Item(..))
                        )
                    })
                    .collect();
                Ok(vec![paths(&unlocked), nothing()])
            }
            "Lock" => {
                request.arguments::<1>("ao")?;
                Ok(vec![paths(&[]), nothing()])
            }
            "GetSecrets" => {
                let [items, session] = request.arguments("aoo")?;
                self.get_secrets(&items, &session, caller, outcome)
            }
            "ReadAlias" => {
                let [alias] = request.arguments("s")?;
                let named = alias
                    .string()
                    .and_then(|alias| self.store.aliases.get(alias))
                    .map_or_else(
                        || NOTHING.to_owned(),
                        |id| Object::Collection(id.clone()).path(),
                    );
                Ok(vec![object_path(&named)])
            }
            "SetAlias" => {
                let [alias, collection] = request.arguments("so")?;
                self.set_alias(&alias, &collection, &caller.peer, outcome)
            }
            _ => Err(request.unknown()),
        }
    }

    /// A method of the collection `id`.
    fn on_a_collection(
        &mut self,
        id: &str,
        request: &Request,
        caller: &Caller,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        match request.member.as_str() {
            "Delete" => {
                request.arguments::<0>("")?;
                self.delete_collection(id, outcome);
                Ok(vec![nothing()])
            }
            "SearchItems" => {
                let [attributes] = request.arguments("a{ss}")?;
                Ok(vec![paths(
                    &self.search(Some(id), &string_dictionary(&attributes)),
                )])
            }
            "CreateItem" => {
                let created = request.arguments("a{sv}(oayays)b")?;
                self.create_item(id, &created, caller, now, outcome)
            }
            _ => Err(request.unknown()),
        }
    }

    /// A method of the item `number` of the collection `id`.
    fn on_an_item(
        &mut self,
        id: &str,
        number: u32,
        request: &Request,
        caller: &Caller,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        match request.member.as_str() {
            "Delete" => {
                request.arguments::<0>("")?;
                self.delete_item(id, number, now, outcome)?;
                Ok(vec![nothing()])
            }
            "GetSecret" => {
                let [session] = request.arguments("o")?;
                let session = self.session_of(text(&session), &caller.peer)?;
                let carried = self.carried(id, number, session)?;
                outcome
                    .said
                    .extend(gave(&[(id.to_owned(), number)], caller));
                Ok(vec![carried])
            }
            "SetSecret" => {
                let [secret] = request.arguments("(oayays)")?;
                self.set_secret(id, number, &secret, caller, now, outcome)
            }
            _ => Err(request.unknown()),
        }
    }

    /// The object at `path` that is there, as `peer` may see it: a
    /// session only its owner's.
    fn resolve(&self, path: &str, peer: &Peer) -> Option<Resolved> {
        match Object::read(path)? {
            Object::Service => Some(Resolved::Service),
            Object::Collection(id) => self
                .store
                .collections
                .contains_key(&id)
                .then_some(Resolved::Collection(id)),
            Object::Alias(alias) => self
                .store
                .aliases
                .get(&alias)
                .map(|id| Resolved::Collection(id.clone())),
            Object::Item { collection, number } => self
                .store
                .collections
                .get(&collection)
                .is_some_and(|items| items.items.contains_key(&number))
                .then_some(Resolved::Item(collection, number)),
            Object::Session(number) => self
                .sessions
                .get(&number)
                .is_some_and(|session| session.owner() == peer)
                .then_some(Resolved::Session(number)),
        }
    }

    /// A session opened for `peer`.
    fn open_session(&mut self, algorithm: &Value, input: &Value, peer: &Peer) -> Answered {
        let algorithm = algorithm.string().unwrap_or_default();
        let input = input.variant().unwrap_or(input);
        let owned = self
            .sessions
            .values()
            .filter(|session| session.owner() == peer)
            .count();
        if owned >= MOST_SESSIONS_PER_PEER || self.sessions.len() >= MOST_SESSIONS {
            return Err(Refusal::LimitsExceeded(format!(
                "{peer} holds {owned} sessions open, and {} are open together: close one first \
                 (at most {MOST_SESSIONS_PER_PEER} each, {MOST_SESSIONS} together)",
                self.sessions.len()
            )));
        }
        let (session, output) = Session::open(algorithm, input, peer.clone())?;
        // The next number no open session holds, past 0: at most
        // MOST_SESSIONS are open, so a free one is near once the numbers
        // wrapped, and no session is replaced by another's.
        let mut number = self.next_session;
        while number == 0 || self.sessions.contains_key(&number) {
            number = number.wrapping_add(1);
        }
        self.next_session = number.wrapping_add(1);
        self.sessions.insert(number, session);
        Ok(vec![
            Value::Variant(Box::new(output)),
            object_path(&Object::Session(number).path()),
        ])
    }

    /// The session at the path `session` names, if it is `peer`'s, and its
    /// number.
    fn session_of(&self, path: &str, peer: &Peer) -> Result<(u32, &Session), Refusal> {
        if let Some(Resolved::Session(number)) = self.resolve(path, peer)
            && let Some(session) = self.sessions.get(&number)
        {
            return Ok((number, session));
        }
        Err(no_session(path))
    }

    /// A collection made, or the one `alias` names already.
    fn create_collection(
        &mut self,
        properties: &Value,
        alias: &Value,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        let alias = alias.string().unwrap_or_default();
        if let Some(id) = self.store.aliases.get(alias) {
            return Ok(vec![
                object_path(&Object::Collection(id.clone()).path()),
                nothing(),
            ]);
        }
        if !alias.is_empty() && !store::path_name(alias) {
            return Err(Refusal::InvalidArgs(format!(
                "the alias {alias:?} is no element of an object path"
            )));
        }
        let label = property(properties, COLLECTION_LABEL, &Type::String)?
            .and_then(|label| label.string().map(str::to_owned))
            .unwrap_or_default();
        bounded_text("a label", &label)?;
        if !alias.is_empty() {
            self.room_for_an_alias()?;
        }
        if self.store.collections.len() >= MOST_COLLECTIONS {
            return Err(Refusal::LimitsExceeded(format!(
                "the person keeps {MOST_COLLECTIONS} collections, the most there may be"
            )));
        }
        let id = self.new_id(&label);
        self.store
            .collections
            .insert(id.clone(), Collection::new(label, now));
        if !alias.is_empty() {
            self.store.aliases.insert(alias.to_owned(), id.clone());
        }
        let path = Object::Collection(id).path();
        outcome.changed = true;
        outcome
            .signals
            .extend(self.collections_changed("CollectionCreated", &path));
        Ok(vec![object_path(&path), nothing()])
    }

    /// An id for a new collection labelled `label`: its letters and digits,
    /// lower case, the rest `_`, made unique by a number after it.
    fn new_id(&self, label: &str) -> String {
        let mut stem: String = label
            .chars()
            .take(48)
            .map(|letter| {
                if letter.is_ascii_alphanumeric() {
                    letter.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        if stem.is_empty() {
            stem.push_str("collection");
        }
        let mut id = stem.clone();
        let mut number = 2_u32;
        while self.store.collections.contains_key(&id) {
            id = format!("{stem}_{number}");
            number += 1;
        }
        id
    }

    /// The signals of a collection made or deleted: the service's, and its
    /// property.
    fn collections_changed(&self, member: &str, path: &str) -> Vec<Message> {
        let collections: Vec<String> = self
            .store
            .collections
            .keys()
            .map(|id| Object::Collection(id.clone()).path())
            .collect();
        [
            signal(
                crate::objects::SERVICE,
                SERVICE,
                member,
                vec![object_path(path)],
            ),
            properties_changed(
                crate::objects::SERVICE,
                SERVICE,
                vec![("Collections", paths(&collections))],
            ),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The collection `id` deleted, with its items and the aliases that
    /// named it.
    fn delete_collection(&mut self, id: &str, outcome: &mut Outcome) {
        self.store.collections.remove(id);
        self.store.aliases.retain(|_, named| named != id);
        outcome.changed = true;
        let path = Object::Collection(id.to_owned()).path();
        outcome
            .signals
            .extend(self.collections_changed("CollectionDeleted", &path));
    }

    /// The paths of the items of `collection`, or of every collection, whose
    /// attributes include every one of `wanted`'s.
    fn search(&self, collection: Option<&str>, wanted: &BTreeMap<String, String>) -> Vec<String> {
        self.store
            .collections
            .iter()
            .filter(|(id, _)| collection.is_none_or(|only| only == id.as_str()))
            .flat_map(|(id, collection)| {
                collection
                    .items
                    .iter()
                    .filter(|(_, item)| {
                        wanted
                            .iter()
                            .all(|(name, value)| item.attributes.get(name) == Some(value))
                    })
                    .map(|(number, _)| {
                        Object::Item {
                            collection: id.clone(),
                            number: *number,
                        }
                        .path()
                    })
            })
            .collect()
    }

    /// The secrets of `items` that are there, through `session`.
    fn get_secrets(
        &self,
        items: &Value,
        session: &Value,
        caller: &Caller,
        outcome: &mut Outcome,
    ) -> Answered {
        let session = self.session_of(text(session), &caller.peer)?;
        let mut entries = Vec::new();
        let mut given = Vec::new();
        let mut handed_out = 0_usize;
        for path in path_list(items) {
            let Some(Resolved::Item(id, number)) = self.resolve(&path, &caller.peer) else {
                continue;
            };
            if given.contains(&(id.clone(), number)) {
                continue;
            }
            handed_out += self.store.collections[&id].items[&number].secret.length();
            if handed_out > MOST_HANDED_OUT {
                return Err(Refusal::LimitsExceeded(format!(
                    "the secrets asked for are more than the {MOST_HANDED_OUT} bytes one answer \
                     carries: ask for fewer at a time"
                )));
            }
            entries.push((object_path(&path), self.carried(&id, number, session)?));
            given.push((id, number));
        }
        if !given.is_empty() {
            outcome.said.extend(gave(&given, caller));
        }
        let element = Type::Struct(vec![
            Type::ObjectPath,
            Type::Array(Box::new(Type::Byte)),
            Type::Array(Box::new(Type::Byte)),
            Type::String,
        ]);
        let secrets =
            Array::dictionary(Type::ObjectPath, element, entries).map_err(Refusal::failed)?;
        Ok(vec![Value::Array(secrets)])
    }

    /// The item's secret as the API carries it through `session`, the
    /// session numbered `opened`.
    fn carried(
        &self,
        id: &str,
        number: u32,
        (opened, session): (u32, &Session),
    ) -> Result<Value, Refusal> {
        let item = &self.store.collections[id].items[&number];
        // Opened into secret memory for as long as it is carried.
        let secret = item.secret.opened(&self.key).map_err(Refusal::failed)?;
        Ok(session.carry(
            &Object::Session(opened).path(),
            secret.expose_secret(),
            &item.content_type,
        )?)
    }

    /// `alias` set to name `collection`, or taken away where it is `/`.
    fn set_alias(
        &mut self,
        alias: &Value,
        collection: &Value,
        peer: &Peer,
        outcome: &mut Outcome,
    ) -> Answered {
        let alias = alias.string().unwrap_or_default();
        if !store::path_name(alias) {
            return Err(Refusal::InvalidArgs(format!(
                "the alias {alias:?} is no element of an object path"
            )));
        }
        let path = collection.string_or_path().unwrap_or_default();
        if path == NOTHING {
            outcome.changed = self.store.aliases.remove(alias).is_some();
            return Ok(Vec::new());
        }
        let Some(Resolved::Collection(id)) = self.resolve(path, peer) else {
            return Err(Refusal::NoSuchObject(format!("{path} is no collection")));
        };
        if !self.store.aliases.contains_key(alias) {
            self.room_for_an_alias()?;
        }
        outcome.changed = self.store.aliases.insert(alias.to_owned(), id.clone()) != Some(id);
        Ok(Vec::new())
    }

    /// Room for one more alias: the store holds as many as it holds
    /// collections at most, and a store with more would not read again.
    fn room_for_an_alias(&self) -> Result<(), Refusal> {
        if self.store.aliases.len() >= MOST_COLLECTIONS {
            return Err(Refusal::LimitsExceeded(format!(
                "the person keeps {MOST_COLLECTIONS} aliases, the most there may be"
            )));
        }
        Ok(())
    }

    /// The secret a call carries, through one of `caller`'s sessions, held
    /// to the store's bounds.
    fn secret_of(&self, secret: &Value, caller: &Caller) -> Result<(Sealed, String), Refusal> {
        // Of the shape (oayays): the signature was checked.
        let fields = secret.fields().unwrap_or_default();
        let field = |at: usize| fields.get(at).unwrap_or(ABSENT);
        let session_path = text(field(0));
        let content_type = text(field(3));
        let (_, session) = self.session_of(session_path, &caller.peer)?;
        let taken = session.take(&Carried {
            session: session_path,
            parameters: &byte_array(field(1)).unwrap_or_default(),
            value: &byte_array(field(2)).unwrap_or_default(),
            content_type,
        })?;
        if taken.expose_secret().len() > LONGEST_SECRET {
            return Err(Refusal::LimitsExceeded(format!(
                "a secret is at most {LONGEST_SECRET} bytes long, and this one is {}",
                taken.expose_secret().len()
            )));
        }
        bounded_text("a content type", content_type)?;
        // Sealed on its own at once: the store holds no secret in the clear.
        let sealed = Sealed::new(&self.key, taken.expose_secret()).map_err(Refusal::failed)?;
        Ok((sealed, content_type.to_owned()))
    }

    /// An item made in the collection `id`, or the one with the same
    /// attributes replaced where the call says to: `CreateItem`'s
    /// properties, secret and whether to replace.
    fn create_item(
        &mut self,
        id: &str,
        [properties, secret, replace]: &[Value; 3],
        caller: &Caller,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        let replace = replace.boolean() == Some(true);
        let label = property(properties, ITEM_LABEL, &Type::String)?
            .and_then(|label| label.string().map(str::to_owned))
            .unwrap_or_default();
        let attributes = property(properties, ITEM_ATTRIBUTES, &string_dictionary_type())?
            .map_or_else(BTreeMap::new, string_dictionary);
        bounded_text("a label", &label)?;
        bounded_attributes(&attributes)?;
        let (taken, content_type) = self.secret_of(secret, caller)?;
        let collection = self.store.collections.get_mut(id).ok_or(no_object(id))?;
        let replaced = replace
            .then(|| {
                collection
                    .items
                    .iter()
                    .find(|(_, item)| item.attributes == attributes)
                    .map(|(number, _)| *number)
            })
            .flatten();
        let number = if let Some(number) = replaced {
            let item = collection.items.get_mut(&number).ok_or(no_object(id))?;
            item.label = label;
            item.secret = taken;
            item.content_type = content_type;
            item.modified = now;
            number
        } else {
            let total: usize = self.store.items();
            if total >= MOST_ITEMS {
                return Err(Refusal::LimitsExceeded(format!(
                    "the person keeps {MOST_ITEMS} items, the most there may be"
                )));
            }
            let collection = self.store.collections.get_mut(id).ok_or(no_object(id))?;
            let number = collection.next;
            collection.next = collection.next.checked_add(1).ok_or_else(|| {
                Refusal::LimitsExceeded("the collection has numbered every item it may".to_owned())
            })?;
            collection.items.insert(
                number,
                Item {
                    label,
                    attributes,
                    secret: taken,
                    content_type,
                    created: now,
                    modified: now,
                },
            );
            number
        };
        self.store
            .collections
            .get_mut(id)
            .into_iter()
            .for_each(|collection| collection.modified = now);
        outcome.changed = true;
        let path = Object::Item {
            collection: id.to_owned(),
            number,
        }
        .path();
        outcome.said.push(kept(id, number, caller));
        let member = if replaced.is_some() {
            "ItemChanged"
        } else {
            "ItemCreated"
        };
        outcome
            .signals
            .extend(self.items_changed(id, member, &path, now));
        if replaced.is_some() {
            outcome.signals.extend(self.item_properties(id, number));
        }
        Ok(vec![object_path(&path), nothing()])
    }

    /// The signals of an item made, changed or deleted in collection `id`:
    /// the collection's, and its properties.
    fn items_changed(&self, id: &str, member: &str, path: &str, now: u64) -> Vec<Message> {
        let collection = Object::Collection(id.to_owned()).path();
        let items = self.search(Some(id), &BTreeMap::new());
        [
            signal(&collection, COLLECTION, member, vec![object_path(path)]),
            properties_changed(
                &collection,
                COLLECTION,
                vec![("Items", paths(&items)), ("Modified", Value::from(now))],
            ),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The signal of an item's properties changed.
    fn item_properties(&self, id: &str, number: u32) -> Option<Message> {
        let item = &self.store.collections[id].items[&number];
        properties_changed(
            &Object::Item {
                collection: id.to_owned(),
                number,
            }
            .path(),
            ITEM,
            vec![
                ("Label", Value::from(item.label.as_str())),
                ("Attributes", attributes_value(&item.attributes)),
                ("Modified", Value::from(item.modified)),
            ],
        )
    }

    /// The item `number` of collection `id` deleted.
    fn delete_item(
        &mut self,
        id: &str,
        number: u32,
        now: u64,
        outcome: &mut Outcome,
    ) -> Result<(), Refusal> {
        let collection = self.store.collections.get_mut(id).ok_or(no_object(id))?;
        collection.items.remove(&number);
        collection.modified = now;
        outcome.changed = true;
        let path = Object::Item {
            collection: id.to_owned(),
            number,
        }
        .path();
        outcome
            .signals
            .extend(self.items_changed(id, "ItemDeleted", &path, now));
        Ok(())
    }

    /// The item's secret replaced by what `secret` carries.
    fn set_secret(
        &mut self,
        id: &str,
        number: u32,
        secret: &Value,
        caller: &Caller,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        let (taken, content_type) = self.secret_of(secret, caller)?;
        let item = self
            .store
            .collections
            .get_mut(id)
            .and_then(|collection| collection.items.get_mut(&number))
            .ok_or(no_object(id))?;
        item.secret = taken;
        item.content_type = content_type;
        item.modified = now;
        outcome.said.push(kept(id, number, caller));
        self.item_changed(id, number, now, outcome);
        Ok(Vec::new())
    }

    /// What an item's change causes.
    fn item_changed(&mut self, id: &str, number: u32, now: u64, outcome: &mut Outcome) {
        self.store
            .collections
            .get_mut(id)
            .into_iter()
            .for_each(|collection| collection.modified = now);
        outcome.changed = true;
        let path = Object::Item {
            collection: id.to_owned(),
            number,
        }
        .path();
        outcome
            .signals
            .extend(self.items_changed(id, "ItemChanged", &path, now));
        outcome.signals.extend(self.item_properties(id, number));
    }

    /// A method of `org.freedesktop.DBus.Properties` on `object`.
    fn properties(
        &mut self,
        object: &Resolved,
        member: &str,
        call: &Message,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        let body = call
            .body()
            .map(<[Value]>::to_vec)
            .map_err(Refusal::invalid)?;
        let signature = call.signature().as_ref().to_owned();
        let interface = interface_of(object);
        let named = |asked: &Value| -> Result<(), Refusal> {
            let asked = asked.string().unwrap_or_default();
            if asked == interface.word() || asked.is_empty() {
                Ok(())
            } else {
                Err(Refusal::InvalidArgs(format!(
                    "the object has no properties of {asked:?}"
                )))
            }
        };
        match (member, signature.as_str(), body.as_slice()) {
            ("GetAll", "s", [asked]) => {
                named(asked)?;
                let all = self
                    .all_properties(object)
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value));
                Ok(vec![Value::Array(Array::variant_dictionary(all))])
            }
            ("Get", "ss", [asked, property]) => {
                named(asked)?;
                let property = property.string().unwrap_or_default();
                self.all_properties(object)
                    .into_iter()
                    .find(|(name, _)| *name == property)
                    .map(|(_, value)| vec![Value::Variant(Box::new(value))])
                    .ok_or_else(|| no_property(interface.word(), property))
            }
            ("Set", "ssv", [asked, property, value]) => {
                named(asked)?;
                let property = property.string().unwrap_or_default();
                let value = value.variant().unwrap_or(value);
                self.set_property(object, property, value, now, outcome)
            }
            ("GetAll" | "Get" | "Set", ..) => Err(Refusal::InvalidArgs(format!(
                "{PROPERTIES}.{member} was called with {signature}"
            ))),
            _ => Err(unknown_method(PROPERTIES.word(), member)),
        }
    }

    /// Every property of `object`, by name.
    fn all_properties(&self, object: &Resolved) -> Vec<(&'static str, Value)> {
        match object {
            Resolved::Service => {
                let collections: Vec<String> = self
                    .store
                    .collections
                    .keys()
                    .map(|id| Object::Collection(id.clone()).path())
                    .collect();
                vec![("Collections", paths(&collections))]
            }
            Resolved::Collection(id) => {
                let collection = &self.store.collections[id];
                vec![
                    ("Items", paths(&self.search(Some(id), &BTreeMap::new()))),
                    ("Label", Value::from(collection.label.as_str())),
                    ("Locked", Value::from(false)),
                    ("Created", Value::from(collection.created)),
                    ("Modified", Value::from(collection.modified)),
                ]
            }
            Resolved::Item(id, number) => {
                let item = &self.store.collections[id].items[number];
                vec![
                    ("Locked", Value::from(false)),
                    ("Attributes", attributes_value(&item.attributes)),
                    ("Label", Value::from(item.label.as_str())),
                    ("Created", Value::from(item.created)),
                    ("Modified", Value::from(item.modified)),
                ]
            }
            Resolved::Session(_) => Vec::new(),
        }
    }

    /// The property `property` of `object` set to `value`: a collection's
    /// or an item's label, an item's attributes.
    fn set_property(
        &mut self,
        object: &Resolved,
        property: &str,
        value: &Value,
        now: u64,
        outcome: &mut Outcome,
    ) -> Answered {
        match (object, property) {
            (Resolved::Collection(id), "Label") => {
                let label = typed_string(value, property)?;
                bounded_text("a label", &label)?;
                let collection = self.store.collections.get_mut(id).ok_or(no_object(id))?;
                collection.label = label;
                collection.modified = now;
                outcome.changed = true;
                let path = Object::Collection(id.clone()).path();
                outcome.signals.extend(signal(
                    crate::objects::SERVICE,
                    SERVICE,
                    "CollectionChanged",
                    vec![object_path(&path)],
                ));
                let collection = &self.store.collections[id];
                outcome.signals.extend(properties_changed(
                    &path,
                    COLLECTION,
                    vec![
                        ("Label", Value::from(collection.label.as_str())),
                        ("Modified", Value::from(now)),
                    ],
                ));
                Ok(Vec::new())
            }
            (Resolved::Item(id, number), "Label" | "Attributes") => {
                let item = self
                    .store
                    .collections
                    .get_mut(id)
                    .and_then(|collection| collection.items.get_mut(number))
                    .ok_or(no_object(id))?;
                if property == "Label" {
                    let label = typed_string(value, property)?;
                    bounded_text("a label", &label)?;
                    item.label = label;
                } else {
                    if value.type_of() != string_dictionary_type() {
                        return Err(Refusal::InvalidArgs(
                            "the property Attributes is a{ss}".to_owned(),
                        ));
                    }
                    let attributes = string_dictionary(value);
                    bounded_attributes(&attributes)?;
                    item.attributes = attributes;
                }
                item.modified = now;
                let (id, number) = (id.clone(), *number);
                self.item_changed(&id, number, now, outcome);
                Ok(Vec::new())
            }
            _ if self
                .all_properties(object)
                .iter()
                .any(|(name, _)| *name == property) =>
            {
                Err(Refusal::InvalidArgs(format!(
                    "the property {property} is read-only"
                )))
            }
            _ => Err(no_property(interface_of(object).word(), property)),
        }
    }
}

/// The methods of `org.freedesktop.DBus.Properties`, which a call without
/// an interface names on any object.
const PROPERTY_METHODS: [&str; 3] = ["Get", "GetAll", "Set"];

/// The interface an object serves its methods by.
const fn interface_of(object: &Resolved) -> ReverseDomainName {
    match object {
        Resolved::Service => SERVICE,
        Resolved::Collection(_) => COLLECTION,
        Resolved::Item(..) => ITEM,
        Resolved::Session(_) => SESSION,
    }
}

/// The refusal of a path that names no object.
fn no_object(path: &str) -> Refusal {
    Refusal::UnknownMethod(format!("no object is at {path}"))
}

/// The refusal of a method the object does not have.
fn unknown_method(interface: &str, member: &str) -> Refusal {
    Refusal::UnknownMethod(format!("the object has no method {interface}.{member}"))
}

/// The refusal of a session that is none of the caller's.
fn no_session(path: &str) -> Refusal {
    Refusal::NoSession(format!("{path} is no session of the caller's"))
}

/// The refusal of a property the object does not have.
fn no_property(interface: &str, property: &str) -> Refusal {
    Refusal::InvalidArgs(format!("{interface} has no property {property:?}"))
}

/// The text of a `s`, or the refusal of another type.
fn typed_string(value: &Value, property: &str) -> Result<String, Refusal> {
    value
        .string()
        .map(str::to_owned)
        .ok_or_else(|| Refusal::InvalidArgs(format!("the property {property} is s")))
}

/// `text` held to the store's longest text.
fn bounded_text(what: &str, text: &str) -> Result<(), Refusal> {
    if text.len() > LONGEST_TEXT {
        return Err(Refusal::LimitsExceeded(format!(
            "{what} is at most {LONGEST_TEXT} bytes long, and this one is {}",
            text.len()
        )));
    }
    Ok(())
}

/// `attributes` held to the store's bounds.
fn bounded_attributes(attributes: &BTreeMap<String, String>) -> Result<(), Refusal> {
    if attributes.len() > MOST_ATTRIBUTES {
        return Err(Refusal::LimitsExceeded(format!(
            "an item has at most {MOST_ATTRIBUTES} attributes, and this one {}",
            attributes.len()
        )));
    }
    attributes.iter().try_for_each(|(name, value)| {
        bounded_text("an attribute's name", name)?;
        bounded_text("an attribute's value", value)
    })
}

/// The value of `key` in the properties `properties` (`a{sv}`), held to be
/// of `kind`: none where it is not there.
fn property<'a>(
    properties: &'a Value,
    key: &str,
    kind: &Type,
) -> Result<Option<&'a Value>, Refusal> {
    let Some(value) = properties
        .array()
        .and_then(|properties| properties.entry(key))
        .map(|value| value.variant().unwrap_or(value))
    else {
        return Ok(None);
    };
    if value.type_of() == *kind {
        Ok(Some(value))
    } else {
        Err(Refusal::InvalidArgs(format!(
            "the property {key} is of another type than the specification's"
        )))
    }
}

/// `a{ss}`.
fn string_dictionary_type() -> Type {
    Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::String),
    )))
}

/// The entries of an `a{ss}`.
fn string_dictionary(value: &Value) -> BTreeMap<String, String> {
    value
        .array()
        .map_or(&[][..], Array::items)
        .iter()
        .filter_map(Value::pair)
        .map(|(name, value)| (text(name).to_owned(), text(value).to_owned()))
        .collect()
}

/// What a field a checked signature rules out stands in for.
const ABSENT: &Value = &Value::Byte(0);

/// The text of an `s` or an `o`: empty for any other value, which a
/// checked signature rules out.
fn text(value: &Value) -> &str {
    value.string_or_path().unwrap_or_default()
}

/// The paths an `ao` lists.
fn path_list(value: &Value) -> Vec<String> {
    value
        .array()
        .map_or(&[][..], Array::items)
        .iter()
        .filter_map(|path| path.object_path().map(ToString::to_string))
        .collect()
}

/// An `o`: every path the provider writes is one, and `/` stands for one
/// that would not be.
fn object_path(path: &str) -> Value {
    Value::from(path_of(path))
}

/// The object path `path` is, `/` for one that would not be.
fn path_of(path: &str) -> ObjectPath {
    ObjectPath::read(path).unwrap_or_else(|_| ObjectPath::root())
}

/// The path of no prompt.
fn nothing() -> Value {
    object_path(NOTHING)
}

/// An `ao`.
fn paths(paths: &[String]) -> Value {
    Value::Array(Array::of_paths(
        paths.iter().map(|path| path_of(path)).collect(),
    ))
}

/// An item's attributes, `a{ss}`.
fn attributes_value(attributes: &BTreeMap<String, String>) -> Value {
    Value::Array(Array::string_dictionary(
        attributes
            .iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    ))
}

/// The signal `member` of `interface` from `path`, carrying `body`.
fn signal(
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Option<Message> {
    Message::signal(path, interface, member)
        .and_then(|signal| signal.with_body(body))
        .ok()
}

/// `org.freedesktop.DBus.Properties.PropertiesChanged` of `interface` on
/// `path`: what GDBus's proxies, libsecret's among them, keep their copies
/// by.
fn properties_changed(
    path: &str,
    interface: ReverseDomainName,
    changed: Vec<(&str, Value)>,
) -> Option<Message> {
    let changed = Array::variant_dictionary(
        changed
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value)),
    );
    let invalidated = Array::new(Type::String, Vec::new()).ok()?;
    signal(
        path,
        PROPERTIES,
        "PropertiesChanged",
        vec![
            Value::from(interface.word()),
            Value::Array(changed),
            Value::Array(invalidated),
        ],
    )
}

/// What handing out the secrets of `items` to `caller` says: an audit
/// record of each, by its number in its collection, as its object's path
/// names it -- never its label, which an app writes for the person
/// ("ada@example.org on the mail server") and is a person's content
/// (CONTRIBUTING §12d, decision 0242) -- and never its secret.
fn gave(items: &[(String, u32)], caller: &Caller) -> Vec<Audit> {
    items
        .iter()
        .map(|(id, number)| {
            Audit::new(
                &SECRET_SERVICE_SECRET_GIVEN,
                format!("gave the secret of item {number} in {id} to {caller}"),
                item_fields(id, *number, caller),
            )
        })
        .collect()
}

/// The audit record of the secret of the item `number` in the collection
/// `id` kept for `caller`: by its number, never its label (as [`gave`]).
fn kept(id: &str, number: u32, caller: &Caller) -> Audit {
    Audit::new(
        &SECRET_SERVICE_SECRET_KEPT,
        format!("kept the secret of item {number} in {id} for {caller}"),
        item_fields(id, number, caller),
    )
}

/// The fields of a record of the item `number` in the collection `id`:
/// the caller's, its collection and its number.
fn item_fields(id: &str, number: u32, caller: &Caller) -> Vec<Field> {
    let mut fields = caller.fields();
    fields.push(Field::new(COLLECTION_FIELD, &Personal(id)));
    fields.push(Field::new(ITEM_FIELD, &Technical(&number.to_string())));
    fields
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::secret_service::{ALGORITHM, Exchange};
    use atomos_dbus::value::Value;

    use super::{Refusal, Resolved, Service};
    use crate::store::Store;
    use crate::transfer::{Peer, bytes_value};

    /// An encrypted session opened for `peer`: its number.
    fn opened(service: &mut Service, peer: &Peer) -> u32 {
        let client = Exchange::new().expect("a pair");
        let answered = service
            .open_session(
                &Value::from(ALGORITHM),
                &bytes_value(&client.public().expect("public")),
                peer,
            )
            .expect("opened");
        answered[1]
            .string_or_path()
            .and_then(|path| path.rsplit('/').next())
            .and_then(|number| number.parse().ok())
            .expect("a session's path")
    }

    #[test]
    fn a_session_s_number_is_one_no_open_session_holds_once_the_numbers_wrapped() {
        let mut service = Service::new(
            Store::first(1),
            atomos_secret::SecretBox::new(Box::new([1; 32])),
            |_| Ok(()),
        );
        let (ada, grace) = (Peer(":1.1".to_owned()), Peer(":1.2".to_owned()));
        assert_eq!(opened(&mut service, &ada), 1);
        service.next_session = u32::MAX;
        assert_eq!(opened(&mut service, &grace), u32::MAX);
        // Past the last number: not 0, and not 1, which ada's session
        // holds -- it would be replaced by grace's.
        assert_eq!(opened(&mut service, &grace), 2);
        assert_eq!(service.next_session, 3);
        assert_eq!(service.sessions(), 3);
        assert_eq!(
            service.resolve("/org/freedesktop/secrets/session/1", &ada),
            Some(Resolved::Session(1))
        );
        assert_eq!(
            service.resolve("/org/freedesktop/secrets/session/1", &grace),
            None
        );
    }

    /// Verifies: REQ-SECRETS-5, REQ-SECRETS-73. Technique: partition --
    /// `plain`, an algorithm not spoken, and the one spoken given no public
    /// value. Oracle: specification (the transfer's refusals, answered as
    /// the API's errors of the same name).
    #[test]
    fn a_session_the_transfer_refuses_is_answered_with_its_refusal() {
        let mut service = Service::new(
            Store::first(1),
            atomos_secret::SecretBox::new(Box::new([1; 32])),
            |_| Ok(()),
        );
        let ada = Peer(":1.1".to_owned());
        let refused = |service: &mut Service, algorithm: &str, input: Value| {
            service
                .open_session(&Value::from(algorithm), &input, &ada)
                .expect_err("refused")
        };
        assert!(matches!(
            refused(&mut service, "plain", Value::from("")),
            Refusal::NotSupported(why) if why.contains(ALGORITHM)
        ));
        assert!(matches!(
            refused(&mut service, "rot13", Value::from("")),
            Refusal::NotSupported(why) if why.contains(ALGORITHM)
        ));
        assert!(matches!(
            refused(&mut service, ALGORITHM, Value::from("not bytes")),
            Refusal::InvalidArgs(why) if why.contains("array of bytes")
        ));
        assert_eq!(service.sessions(), 0);
        // A key the transfer could not make is answered as a failure, its
        // words kept.
        assert!(matches!(
            Refusal::from(crate::transfer::Refusal::Failed("no key".to_owned())),
            Refusal::Failed(why) if why == "no key"
        ));
    }
}
