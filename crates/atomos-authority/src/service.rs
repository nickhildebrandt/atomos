// SPDX-License-Identifier: Apache-2.0

//! The authority on the system bus: `org.freedesktop.PolicyKit1.Authority`
//! answered as polkit's interface describes it, by atomos's own model
//! (`atomos_authority_model`, decision 0297 point 4).
//!
//! - `CheckAuthorization`: the caller, as the bus names it, and the subject
//!   it names, each resolved through the kernel ([`crate::resolve`]); the
//!   check decided by the table ([`atomos_authority_model::decide::check`],
//!   every failure on the way a refusal); its answer `(bba{ss})`, the
//!   reason of a refusal under [`REASON`]; and one access record
//!   ([`atomos_access::record`]) of every check, whatever it answered.
//! - **No question is asked yet** (decision 0297 point 4; the protected
//!   dialog comes with roadmap M22.229): a check that would challenge a
//!   person -- `auth_self*`; `auth_admin*` the model refuses already -- is
//!   refused at once, its reason
//!   saying that the protected dialog is not there. Never a hang: no check
//!   waits, so `CancelCheckAuthorization` finds none of its caller's
//!   pending, whatever identifier it names.
//! - `EnumerateActions`: every action of the table, its texts in the
//!   locale asked where the action's file translated them.
//! - `EnumerateTemporaryAuthorizations`, `RevokeTemporaryAuthorizations`
//!   and `RevokeTemporaryAuthorizationById`: the authorisations kept, each
//!   its own person's to list and end; `Changed` is sent once one ended.
//! - The agents' methods (`RegisterAuthenticationAgent` and its
//!   `WithOptions` form, `UnregisterAuthenticationAgent`,
//!   `AuthenticationAgentResponse` and its second form) are answered
//!   `NotSupported`: there are no agents (decision 0297 point 4).
//! - The properties `BackendName`, `BackendVersion` and `BackendFeatures`;
//!   `Peer.Ping`; and `Introspectable.Introspect`.
//!
//! One thread answers every call in the order it came: a check never waits,
//! so no caller holds another up for longer than its own resolution.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_access::presence::Absence;
use atomos_access::record::{Record, Source};
use atomos_access::verdict::Grade;
use atomos_authority_model::action::{self, Action, Texts};
use atomos_authority_model::bus::NAME;
use atomos_authority_model::decide::{self, Asked, Caller, Subject};
use atomos_authority_model::subject::{self as claimed, Claim};
use atomos_authority_model::table::Table;
use atomos_authority_model::temporary::{Kept, Temporary};
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified;
use atomos_dbus::value::{Array, Value};
use atomos_journal::Journal;
use atomos_journal::message::authority::AUTHORITY_SUBJECT_REFUSED;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_user_database::accounts::Accounts;

use crate::interface::{DESCRIBED, FEATURES, INTERFACE, PATH, REASON, error, implicit};
use crate::resolve::{Machine, Process, Unresolved};

/// `RequestName`'s flag that refuses to queue behind an owner.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer of the primary owner.
const PRIMARY_OWNER: u32 = 1;

/// The characters of a caller's text an error repeats at most.
pub const QUOTED: usize = 64;

/// What the access record says the authority was asked to do.
pub const VERB: &str = "authorise";

/// What the access record names an action by that is no action's
/// identifier ([`action::identifier`]): the caller's text is never
/// repeated, so that it cannot write a record of its own into the
/// journal's line (finding foldtrainx2-auth-1).
pub const UNNAMED: &str = "an action no identifier names";

/// The name the authority says of itself, `BackendName`.
pub const BACKEND: &str = "atomos-authority";

/// Why the service ended otherwise than with its bus.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus failed.
    #[error("the system bus failed")]
    Bus(#[from] connection::Error),
    /// Another process owns the authority's name.
    #[error("{NAME} is owned by another process")]
    Taken,
    /// An answer could not be made.
    #[error("an answer could not be made")]
    Message(#[from] atomos_dbus::message::Error),
}

/// What the service decides by and reads.
#[derive(Debug)]
pub struct Settings {
    /// The image's table, as its build compiled it.
    pub table: Table,
    /// The machine's accounts, which a record names a subject's user by, as
    /// systemd's user database listed them at the start.
    pub accounts: Accounts,
    /// Where processes are read.
    pub machine: Machine,
    /// How long a call of the service's own to the bus is waited for.
    pub patience: Duration,
    /// How many calls wait on the bus, and how long ([`Bounds::SERVICE`]).
    pub bounds: Bounds,
    /// The clock of the temporary authorisations, in seconds since the
    /// epoch, as the interface says their times.
    pub clock: fn() -> u64,
}

/// Serves on `connection` until the bus closes it, `temporary` the
/// authorisations it keeps, every check's record and every refusal of the
/// bus's said to `journal`; `ready` is told once the name is the service's.
///
/// # Errors
///
/// [`Error`] where the bus failed or the name is another's.
pub fn serve(
    connection: &mut Connection,
    settings: &Settings,
    temporary: &mut Temporary<Process>,
    journal: &mut dyn Journal,
    ready: impl FnOnce(),
) -> Result<(), Error> {
    match serving(connection, settings, temporary, journal, ready) {
        // The bus ended, as it does when the machine stops: so does the
        // service, which the bus starts again on the next call.
        Err(Error::Bus(connection::Error::Closed)) => Ok(()),
        served => served,
    }
}

/// [`serve`], a closed bus one of its errors.
fn serving(
    connection: &mut Connection,
    settings: &Settings,
    temporary: &mut Temporary<Process>,
    journal: &mut dyn Journal,
    ready: impl FnOnce(),
) -> Result<(), Error> {
    if connection.request_name(
        const { ReverseDomainName::standard(Standard::FreeDesktop, NAME) },
        DO_NOT_QUEUE,
        settings.patience,
    )? != PRIMARY_OWNER
    {
        return Err(Error::Taken);
    }
    ready();
    let mut waiting = Waiting::default();
    loop {
        let mut service = Service {
            connection,
            settings,
            temporary,
            journal,
        };
        // A call waited for past its bound is answered as one whose caller
        // the bus did not tell.
        waiting
            .expired(Instant::now(), settings.bounds.within)
            .into_iter()
            .try_for_each(|parked| service.finish(parked))?;
        // A call is answered, at once or once the bus told who made it; a
        // signal, or nothing until the first waiting call's bound or within
        // the hour, is passed over, and the service waits on.
        let within = waiting
            .next_bound(settings.bounds.within)
            .map_or(IDLE, |until| {
                until.saturating_duration_since(Instant::now())
            });
        let Some(mut message) = service.connection.receive(within)? else {
            continue;
        };
        if message.kind() == Kind::MethodCall {
            service.arrived(message, &mut waiting)?;
        } else if let Some(parked) = waiting.told(&mut message) {
            service.finish(parked)?;
        }
    }
}

/// How long the service waits on its bus with no call waiting before it
/// waits again: the bound of a wait that has nothing to bound.
const IDLE: Duration = Duration::from_secs(3600);

/// How many calls wait on the bus's word of who made them and of the
/// connections they name, how large each may be, and how long: past any
/// bound a call is refused, as a bus refuses what its bounds do not hold,
/// so that no flood holds more of the service than this -- in calls and
/// in bytes -- and none holds its loop.
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// How many calls wait at most, together.
    pub calls: usize,
    /// How many of them may be one connection's.
    pub of_one: usize,
    /// How many bytes one call's body may be to wait: with [`Bounds::calls`]
    /// the most the waiting calls hold together (finding
    /// foldtrainx2-auth-2).
    pub bytes: usize,
    /// How long a call waits at most.
    pub within: Duration,
}

impl Bounds {
    /// The service's: 256 calls, 16 of one connection's, each of at most
    /// 64 KiB -- twice the most a check's details may be
    /// ([`atomos_authority_model::subject::TOTAL`]), so 16 MiB in all --,
    /// each for as long as a bus's client waits for its answer
    /// ([`connection::REPLY_TIMEOUT`]).
    pub const SERVICE: Self = Self {
        calls: 256,
        of_one: 16,
        bytes: 2 * atomos_authority_model::subject::TOTAL,
        within: connection::REPLY_TIMEOUT,
    };
}

/// What the bus said of a connection: the user it connected as and its
/// process's pidfd ([`told`]), or why not.
type Told = Result<(u32, OwnedFd), Untold>;

/// Which of a call's connections a question to the bus is of.
#[derive(Debug, Clone, Copy)]
enum Whose {
    /// The caller's.
    Caller,
    /// The one its subject names.
    Named,
}

/// A call waiting on the bus's word.
#[derive(Debug)]
struct Parked {
    /// The call.
    call: Message,
    /// Its sender, which it is counted to.
    sender: String,
    /// When it was parked, which its bound counts from.
    since: Instant,
    /// What the bus said of its caller: `None` while asked.
    caller: Option<Told>,
    /// What the bus said of the connection its subject names: `None` where
    /// nothing was asked, or while asked; a time-out once the call waited
    /// past its bound, read only where it was asked.
    named: Option<Told>,
    /// The questions to the bus not answered yet.
    asked: usize,
}

/// A waiting call's key: its sender's unique name and its number.
type Key = (String, u64);

/// The calls waiting on the bus's word, and the questions asked of it.
#[derive(Debug, Default)]
struct Waiting {
    /// The calls, by their sender and number: a sender's calls are one
    /// range of the keys.
    parked: BTreeMap<Key, Parked>,
    /// Each question's serial: the call's key and whose connection.
    asked: BTreeMap<NonZeroU32, (Key, Whose)>,
    /// The next call's number.
    next: u64,
}

impl Waiting {
    /// Whether one more call of `sender` may wait within `bounds`.
    fn admits(&self, sender: &str, bounds: Bounds) -> bool {
        self.parked.len() < bounds.calls
            && self
                .parked
                .range((sender.to_owned(), 0)..=(sender.to_owned(), u64::MAX))
                .count()
                < bounds.of_one
    }

    /// `parked` kept until the bus answered the questions of `serials`.
    fn park(&mut self, parked: Parked, serials: &[(NonZeroU32, Whose)]) {
        let key = (parked.sender.clone(), self.next);
        self.next += 1;
        for (serial, whose) in serials {
            self.asked.insert(*serial, (key.clone(), *whose));
        }
        self.parked.insert(key, parked);
    }

    /// When the first call waiting has waited `within`.
    fn next_bound(&self, within: Duration) -> Option<Instant> {
        self.parked
            .values()
            .map(|parked| parked.since + within)
            .min()
    }

    /// What `answer` tells, where it is the bus's answer to one of the
    /// questions: the call it completes, if it does.
    fn told(&mut self, answer: &mut Message) -> Option<Parked> {
        let from_bus = answer
            .sender()
            .is_some_and(|sender| *sender == specified::BUS.word());
        let serial = answer.reply_serial().filter(|_| from_bus)?;
        let (key, whose) = self.asked.remove(&serial)?;
        let parked = self.parked.get_mut(&key)?;
        let said = told(answer);
        match whose {
            Whose::Caller => parked.caller = Some(said),
            Whose::Named => parked.named = Some(said),
        }
        parked.asked -= 1;
        if parked.asked > 0 {
            return None;
        }
        self.parked.remove(&key)
    }

    /// The calls parked for `within` or longer by `now`, each question not
    /// answered said to have timed out.
    fn expired(&mut self, now: Instant, within: Duration) -> Vec<Parked> {
        let keys: Vec<Key> = self
            .parked
            .iter()
            .filter(|(_, parked)| now.saturating_duration_since(parked.since) >= within)
            .map(|(key, _)| key.clone())
            .collect();
        self.asked.retain(|_, (key, _)| !keys.contains(key));
        keys.into_iter()
            .filter_map(|key| self.parked.remove(&key))
            .map(|mut parked| {
                let timed_out = || Err(Untold::Asked(connection::Error::TimedOut(within)));
                // What of a subject's connection the bus never said is read
                // only for a subject named by its bus name, the one kind
                // asked of.
                parked.caller.get_or_insert_with(timed_out);
                parked.named.get_or_insert_with(timed_out);
                parked
            })
            .collect()
    }
}

/// Whether `call` is to the authority's object and interface.
fn to_authority(call: &Message) -> bool {
    call.path().is_some_and(|path| *path == PATH)
        && call
            .interface()
            .is_none_or(|interface| *interface == INTERFACE)
}

/// Whether the bus is asked for `call`'s caller's credentials before it
/// is answered: by its object, interface and member alone, its body not
/// read.
fn asks(call: &Message) -> bool {
    let member = call.member().map(ToString::to_string);
    to_authority(call)
        && matches!(
            member.as_deref(),
            Some(
                "CheckAuthorization"
                    | "EnumerateTemporaryAuthorizations"
                    | "RevokeTemporaryAuthorizations"
                    | "RevokeTemporaryAuthorizationById"
            )
        )
}

/// The connection `call`'s subject names, where it names one by its
/// unique name, whose credentials the bus is asked for too: read from the
/// body only once [`asks`] holds and the body is within the bound.
fn names(call: &Message) -> Option<String> {
    call.body()
        .ok()
        .and_then(<[Value]>::first)
        .and_then(|subject| claimed::read(subject).ok())
        .and_then(|claim| match claim {
            Claim::BusName(name) => Some(name.to_owned()),
            Claim::Pidfd { .. } | Claim::Started { .. } => None,
        })
}

/// The bus asked for the credentials of the connection `name`
/// (`GetConnectionCredentials`): the question's serial.
fn ask(connection: &mut Connection, name: &str, patience: Duration) -> Result<NonZeroU32, Error> {
    let asked = Message::method_call(specified::BUS_PATH, "GetConnectionCredentials")?
        .with_interface(specified::BUS)?
        .with_destination(specified::BUS.word())?
        .with_body(vec![name.into()])?;
    Ok(connection.send(&asked, patience)?)
}

/// What the service answers by.
struct Service<'a, 'j> {
    /// Its bus.
    connection: &'a mut Connection,
    /// What it decides by.
    settings: &'a Settings,
    /// The authorisations kept.
    temporary: &'a mut Temporary<Process>,
    /// Where the records go.
    journal: &'a mut (dyn Journal + 'j),
}

impl Service<'_, '_> {
    /// `call`, which came: answered at once where it needs nothing of the
    /// bus or cannot wait, else parked in `waiting` once the bus was asked.
    fn arrived(&mut self, call: Message, waiting: &mut Waiting) -> Result<(), Error> {
        let caller = asks(&call);
        let sender = call.sender().map(ToString::to_string);
        let (true, Some(sender)) = (caller, sender) else {
            // Nothing asked of the bus; a call with no sender -- one no bus
            // delivered -- is answered as one whose caller is untold.
            let untold = caller.then_some(Err(Untold::NoSender));
            return self.finish(Parked {
                call,
                sender: String::new(),
                since: Instant::now(),
                caller: untold,
                named: None,
                asked: 0,
            });
        };
        let bounds = self.settings.bounds;
        // A body that does not encode is held as too large: it is no check.
        let length = call.body_length().unwrap_or(usize::MAX);
        if length > bounds.bytes {
            let refused = Message::error(
                &call,
                specified::LIMITS_EXCEEDED,
                &format!(
                    "the call's body is larger than the {} bytes a call that waits may be",
                    bounds.bytes
                ),
            )?;
            self.send_answer(&call, &refused)?;
            return Ok(());
        }
        if !waiting.admits(&sender, bounds) {
            let refused = Message::error(
                &call,
                specified::LIMITS_EXCEEDED,
                &format!(
                    "{} calls of the connection's, or {} in all, wait on the bus already",
                    bounds.of_one, bounds.calls
                ),
            )?;
            self.send_answer(&call, &refused)?;
            return Ok(());
        }
        let named = names(&call);
        let mut parked = Parked {
            call,
            sender,
            since: Instant::now(),
            caller: None,
            named: None,
            asked: 0,
        };
        let mut serials = vec![(
            ask(self.connection, &parked.sender, self.settings.patience)?,
            Whose::Caller,
        )];
        if let Some(name) = named {
            serials.push((
                ask(self.connection, &name, self.settings.patience)?,
                Whose::Named,
            ));
        }
        parked.asked = serials.len();
        waiting.park(parked, &serials);
        Ok(())
    }

    /// `parked` answered, by what the bus told of it, and `Changed` sent
    /// where the authorisations changed.
    fn finish(&mut self, parked: Parked) -> Result<(), Error> {
        let mut served = Served {
            settings: self.settings,
            temporary: self.temporary,
            journal: self.journal,
            caller: parked.caller,
            named: parked.named,
        };
        let (answer, changed) = served.answer(&parked.call)?;
        self.send_answer(&parked.call, &answer)?;
        if changed {
            let signal = Message::signal(PATH, INTERFACE, "Changed")?;
            self.connection.send(&signal, self.settings.patience)?;
        }
        Ok(())
    }

    /// `answer` sent, where `call` expects one.
    fn send_answer(&mut self, call: &Message, answer: &Message) -> Result<(), Error> {
        if !call.flags().contains(Flags::NO_REPLY_EXPECTED) {
            self.connection.send(answer, self.settings.patience)?;
        }
        Ok(())
    }
}

/// A call's error: its name and its text.
type Refused = (ReverseDomainName, String);

/// What a call is answered with: its body, or its error; and whether the
/// authorisations changed.
type Answered = (Result<Vec<Value>, Refused>, bool);

/// `text` as an error repeats it: its first [`QUOTED`] characters, quoted.
fn quoted(text: &str) -> String {
    format!("{:?}", text.chars().take(QUOTED).collect::<String>())
}

/// Arguments of another signature than `expected`.
fn mistyped(signature: &str, expected: &str) -> Refused {
    (
        specified::INVALID_ARGS,
        format!(
            "the call's arguments are {}, not ({expected})",
            quoted(&format!("({signature})"))
        ),
    )
}

/// What one call is answered by.
struct Served<'a, 'j> {
    /// What the service decides by.
    settings: &'a Settings,
    /// The authorisations kept.
    temporary: &'a mut Temporary<Process>,
    /// Where the records go.
    journal: &'a mut (dyn Journal + 'j),
    /// What the bus told of the caller, where it was asked ([`asks`]).
    caller: Option<Told>,
    /// What the bus told of the connection the subject names, where it was
    /// asked.
    named: Option<Told>,
}

impl Served<'_, '_> {
    /// The answer to `call`, and whether the authorisations changed.
    fn answer(&mut self, call: &Message) -> Result<(Message, bool), Error> {
        let on_path = call.path().is_some_and(|path| *path == PATH);
        let interface = call.interface().map(ToString::to_string);
        let member = call.member().map_or_default(ToString::to_string);
        let of = |name: &str| {
            interface
                .as_deref()
                .is_none_or(|interface| interface == name)
        };
        let signature = call.signature().to_string();
        let authority = to_authority(call);
        let (answered, changed): Answered = match member.as_str() {
            "CheckAuthorization" if authority => (self.checked(call, &signature), false),
            "CancelCheckAuthorization" if authority => (cancelled(call, &signature), false),
            "EnumerateActions" if authority => (self.actions(call, &signature), false),
            "EnumerateTemporaryAuthorizations" if authority => {
                (self.enumerated(call, &signature), false)
            }
            "RevokeTemporaryAuthorizations" if authority => self.revoked(call, &signature),
            "RevokeTemporaryAuthorizationById" if authority => self.revoked_by_id(call, &signature),
            "RegisterAuthenticationAgent"
            | "RegisterAuthenticationAgentWithOptions"
            | "UnregisterAuthenticationAgent"
            | "AuthenticationAgentResponse"
            | "AuthenticationAgentResponse2"
                if authority =>
            {
                (
                    Err((
                        error::NOT_SUPPORTED,
                        "atomos's authority has no authentication agents: a person is asked in \
                         the protected dialog alone (decision 0297)"
                            .to_owned(),
                    )),
                    false,
                )
            }
            "Ping" if interface.as_deref() == Some(specified::PEER.word()) => {
                (Ok(Vec::new()), false)
            }
            "Introspect" if on_path && of(specified::INTROSPECTABLE.word()) => {
                (Ok(vec![DESCRIBED.into()]), false)
            }
            "Get" if on_path && of(specified::PROPERTIES.word()) => {
                (property(call, &signature), false)
            }
            "GetAll" if on_path && of(specified::PROPERTIES.word()) => {
                (every_property(call, &signature), false)
            }
            "Set" if on_path && of(specified::PROPERTIES.word()) => (
                Err((
                    specified::PROPERTY_READ_ONLY,
                    "the authority's properties are read alone".to_owned(),
                )),
                false,
            ),
            _ => (
                Err((
                    specified::UNKNOWN_METHOD,
                    format!("there is no method {} here", quoted(&member)),
                )),
                false,
            ),
        };
        let answer = match answered {
            Ok(body) => Message::method_return(call)?.with_body(body)?,
            Err((name, text)) => Message::error(call, name, &text)?,
        };
        Ok((answer, changed))
    }

    /// The caller, as the bus and the kernel name it: its process as it is
    /// now, refused where it runs as another user than it connected as --
    /// one that changed who it runs as since, as a set-user-ID program's
    /// does across its exec -- or as more than one.
    fn caller(&mut self) -> Result<Subject<Process>, Untold> {
        let (uid, pidfd) = self.caller.take().ok_or(Untold::NoSender)??;
        Ok(self.settings.machine.connected(&pidfd, uid)?)
    }

    /// The subject `value` names in `call`, resolved through the kernel and
    /// the bus; a subject refused is said in the journal by its reason --
    /// never by the process's command line, which the authority does not
    /// read.
    fn subject(&mut self, call: &Message, value: &Value) -> Result<Subject<Process>, Untold> {
        let resolved = self.resolved(call, value);
        if let Err(untold) = &resolved {
            self.journal.say(
                atomos_journal::Priority::Warning,
                &AUTHORITY_SUBJECT_REFUSED,
                format_args!("a check's subject refused: {}", atomos_error::said(untold)),
            );
        }
        resolved
    }

    /// The subject `value` names in `call`, resolved through the kernel and
    /// the bus ([`Served::subject`]).
    fn resolved(&mut self, call: &Message, value: &Value) -> Result<Subject<Process>, Untold> {
        match claimed::read(value)? {
            Claim::Pidfd { index, uid } => {
                // The bus's reader refuses an index past the descriptors a
                // message carries, before the message is the authority's.
                let pidfd = usize::try_from(index)
                    .ok()
                    .and_then(|index| call.fds().get(index))
                    .ok_or(Untold::Unhanded)?;
                Ok(self.settings.machine.handed(pidfd, uid)?)
            }
            Claim::Started { pid, start, uid } => {
                Ok(self.settings.machine.started(pid, start, uid)?)
            }
            // The connection [`names`] named, whose credentials the bus told.
            Claim::BusName(_) => {
                let (uid, pidfd) = self.named.take().ok_or(Untold::Unhanded)??;
                Ok(self.settings.machine.connected(&pidfd, uid)?)
            }
        }
    }

    /// The answer to `CheckAuthorization`: the check decided and recorded.
    fn checked(&mut self, call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
        let [subject, action, details, _, _] = arguments(call, signature, "(sa{sv})sa{ss}us")?;
        // A string, as the signature says.
        let action = action.string().unwrap_or_default();
        let now = (self.settings.clock)();
        let caller = self.caller();
        let subject = self.subject(call, subject);
        let named = subject.as_ref().map_or_else(
            |_| "an unresolved subject".to_owned(),
            |subject| self.named(subject),
        );
        let checked = match caller {
            Ok(caller) => decide::check(
                &self.settings.table,
                self.temporary,
                Asked {
                    caller: &Caller {
                        process: caller.process,
                        uid: caller.uid,
                    },
                    subject,
                    action,
                    details,
                    // No protected dialog yet (M22.229): nobody is asked.
                    presence: Err(Absence::NoDialog),
                    now,
                },
            ),
            Err(untold) => decide::Checked {
                verdict: atomos_access::verdict::Verdict::of(Err(Who(untold))),
                source: Source::Failure,
                mechanism: None,
            },
        };
        let authorised = checked.verdict.grade() >= Grade::Once;
        Record {
            subject: named,
            object: if action::identifier(action) {
                action.to_owned()
            } else {
                UNNAMED.to_owned()
            },
            verb: VERB.to_owned(),
            verdict: checked.verdict.grade(),
            source: checked.source,
            present: false,
        }
        .say(self.journal);
        let details = if authorised {
            Vec::new()
        } else {
            vec![(REASON.to_owned(), checked.verdict.reason().to_owned())]
        };
        Ok(vec![Value::Struct(vec![
            Value::Boolean(authorised),
            Value::Boolean(false),
            Value::Array(Array::string_dictionary(details)),
        ])])
    }

    /// How a record names `subject`: its account, where the machine has
    /// one, its user and its process.
    fn named(&self, subject: &Subject<Process>) -> String {
        let account = self.settings.accounts.name(subject.uid).unwrap_or("-");
        format!(
            "{account} (uid {}), process {}",
            subject.uid, subject.process.pid
        )
    }

    /// The answer to `EnumerateActions`: every action, its texts in
    /// `locale`'s language where its file has them.
    fn actions(&self, call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
        let [locale] = strings(call, signature, "s")?;
        let element = Type::Struct(vec![
            Type::String,
            Type::String,
            Type::String,
            Type::String,
            Type::String,
            Type::String,
            Type::Uint32,
            Type::Uint32,
            Type::Uint32,
            Type::Array(Box::new(Type::DictEntry(
                Box::new(Type::String),
                Box::new(Type::String),
            ))),
        ]);
        let items = self
            .settings
            .table
            .actions
            .iter()
            .map(|(identifier, action)| described(identifier, action, locale))
            .collect();
        let array = Array::new(element, items).map_err(|why| mistyped_body(&why))?;
        Ok(vec![Value::Array(array)])
    }

    /// The caller of `call` and the subject its first argument names, the
    /// caller's own user's: whose temporary authorisations it may list and
    /// end.
    fn own_subject(&mut self, call: &Message, signature: &str) -> Result<u32, Refused> {
        let [value] = arguments(call, signature, "(sa{sv})")?;
        let subject = self
            .subject(call, value)
            .map_err(|untold| not_authorised(&untold))?;
        let caller = self.caller().map_err(|untold| not_authorised(&untold))?;
        if caller.uid != subject.uid {
            return Err((
                error::NOT_AUTHORISED,
                "only the subject's own user lists and ends its temporary authorisations"
                    .to_owned(),
            ));
        }
        Ok(subject.uid)
    }

    /// The answer to `EnumerateTemporaryAuthorizations`.
    fn enumerated(&mut self, call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
        let uid = self.own_subject(call, signature)?;
        let now = (self.settings.clock)();
        let items = self.temporary.of_user(uid, now).map(listed).collect();
        let array = Array::new(temporary_type(), items).map_err(|why| mistyped_body(&why))?;
        Ok(vec![Value::Array(array)])
    }

    /// The answer to `RevokeTemporaryAuthorizations`.
    fn revoked(&mut self, call: &Message, signature: &str) -> Answered {
        match self.own_subject(call, signature) {
            Ok(uid) => (Ok(Vec::new()), self.temporary.revoke_user(uid) > 0),
            Err(refused) => (Err(refused), false),
        }
    }

    /// The answer to `RevokeTemporaryAuthorizationById`.
    fn revoked_by_id(&mut self, call: &Message, signature: &str) -> Answered {
        let revoked = strings(call, signature, "s").and_then(|[identifier]| {
            let caller = self.caller().map_err(|untold| not_authorised(&untold))?;
            if self.temporary.revoke(identifier, caller.uid) {
                Ok(Vec::new())
            } else {
                Err((
                    error::FAILED,
                    format!(
                        "no temporary authorisation {} is the caller's",
                        quoted(identifier)
                    ),
                ))
            }
        });
        let changed = revoked.is_ok();
        (revoked, changed)
    }
}

/// The answer to `CancelCheckAuthorization`: no check of its caller's is
/// pending, as no check waits.
fn cancelled(call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
    let [identifier] = strings(call, signature, "s")?;
    Err((
        error::FAILED,
        format!(
            "no check of the caller's is pending as {}: every check is answered at once",
            quoted(identifier)
        ),
    ))
}

/// The type of a temporary authorisation, as the interface lists one:
/// `(ss(sa{sv})tt)`.
fn temporary_type() -> Type {
    Type::Struct(vec![
        Type::String,
        Type::String,
        Type::Struct(vec![
            Type::String,
            Type::Array(Box::new(Type::DictEntry(
                Box::new(Type::String),
                Box::new(Type::Variant),
            ))),
        ]),
        Type::Uint64,
        Type::Uint64,
    ])
}

/// A temporary authorisation, as the interface lists one: its identifier,
/// its action, its subject as a `unix-process`, when it was kept and when
/// it ends.
fn listed(kept: &Kept<Process>) -> Value {
    Value::Struct(vec![
        Value::String(kept.identifier.clone()),
        Value::String(kept.action.clone()),
        Value::Struct(vec![
            Value::String("unix-process".to_owned()),
            Value::Array(Array::variant_dictionary([
                ("pid".to_owned(), Value::Uint32(kept.process.pid)),
                ("start-time".to_owned(), Value::Uint64(kept.process.start)),
                ("uid".to_owned(), Value::Int32(kept.uid.cast_signed())),
            ])),
        ]),
        Value::Uint64(kept.since),
        Value::Uint64(kept.until()),
    ])
}

/// `action`, as `EnumerateActions` describes it, its texts in `locale`.
fn described(identifier: &str, action: &Action, locale: &str) -> Value {
    Value::Struct(vec![
        Value::String(identifier.to_owned()),
        Value::String(localised(&action.description, locale)),
        Value::String(localised(&action.message, locale)),
        Value::String(action.vendor.clone()),
        Value::String(action.vendor_url.clone()),
        Value::String(action.icon_name.clone()),
        Value::Uint32(implicit(action.defaults.any)),
        Value::Uint32(implicit(action.defaults.inactive)),
        Value::Uint32(implicit(action.defaults.active)),
        Value::Array(Array::string_dictionary(action.annotations.clone())),
    ])
}

/// `texts` in `locale`: its translation into the locale, else into the
/// locale's language (`de` of `de_DE.UTF-8`), else as written.
fn localised(texts: &Texts, locale: &str) -> String {
    let language = locale.split(['_', '.', '@']).next().unwrap_or_default();
    texts
        .translated
        .get(locale)
        .or_else(|| texts.translated.get(language))
        .unwrap_or(&texts.text)
        .clone()
}

/// The `N` values a call's body holds, where its signature is `expected`:
/// arguments of another signature are refused before the body is read.
fn arguments<'a, const N: usize>(
    call: &'a Message,
    signature: &str,
    expected: &str,
) -> Result<&'a [Value; N], Refused> {
    if signature != expected {
        return Err(mistyped(signature, expected));
    }
    let body = call.body().map_err(|why| mistyped_body(&why))?;
    <&[Value; N]>::try_from(body).map_err(|_| mistyped(signature, expected))
}

/// The `N` strings a call's body holds, where its signature is `expected`
/// and says them alone.
fn strings<'a, const N: usize>(
    call: &'a Message,
    signature: &str,
    expected: &str,
) -> Result<[&'a str; N], Refused> {
    let values = arguments::<N>(call, signature, expected)?;
    // Each a string, as the signature says.
    Ok(values
        .each_ref()
        .map(|value| value.string().unwrap_or_default()))
}

/// A body that does not read, as its error says it.
fn mistyped_body(why: &dyn std::error::Error) -> Refused {
    (specified::INVALID_ARGS, atomos_error::said(why))
}

/// The service's properties, by name.
fn properties() -> [(&'static str, Value); 3] {
    [
        ("BackendName", Value::from(BACKEND)),
        ("BackendVersion", Value::from(atomos_version::VERSION)),
        ("BackendFeatures", Value::Uint32(FEATURES)),
    ]
}

/// The answer to `Properties.Get`.
fn property(call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
    let [interface, name] = strings(call, signature, "ss")?;
    properties()
        .into_iter()
        .find(|(known, _)| interface == INTERFACE.word() && known == &name)
        .map(|(_, value)| vec![Value::Variant(Box::new(value))])
        .ok_or_else(|| {
            (
                specified::UNKNOWN_PROPERTY,
                format!(
                    "there is no property {} of {} here",
                    quoted(name),
                    quoted(interface)
                ),
            )
        })
}

/// The answer to `Properties.GetAll`.
fn every_property(call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
    let [interface] = strings(call, signature, "s")?;
    let entries = if interface == INTERFACE.word() {
        properties()
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect()
    } else {
        Vec::new()
    };
    Ok(vec![Value::Array(Array::variant_dictionary(entries))])
}

/// Why a process the bus or the caller named could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Untold {
    /// The call names no sender: a message no bus delivered.
    #[error("the call names no sender")]
    NoSender,
    /// The bus could not be asked.
    #[error("the bus could not be asked who it is")]
    Asked(#[from] connection::Error),
    /// A message to or from the bus does not read.
    #[error("the bus's message does not read")]
    Message(#[from] atomos_dbus::message::Error),
    /// The bus's answer holds no user or no descriptor of the process, or
    /// the call no descriptor its subject names.
    #[error("the bus handed no user or no descriptor of the process")]
    Unhanded,
    /// The subject does not read.
    #[error("the subject does not read")]
    Claim(#[from] claimed::Error),
    /// The process does not resolve.
    #[error(transparent)]
    Unresolved(#[from] Unresolved),
}

/// Who asks, untold: the reason of a check refused before it was decided.
#[derive(Debug, thiserror::Error)]
#[error("who asks could not be told")]
struct Who(#[source] Untold);

/// A refusal of a caller or a subject that could not be told.
fn not_authorised(untold: &Untold) -> Refused {
    (error::NOT_AUTHORISED, atomos_error::said(untold))
}

/// What the bus's `answer` to `GetConnectionCredentials` tells: the user
/// that made the connection, as it connected (`UnixUserID`), and the pidfd
/// of its process (`ProcessFD`). A bus that hands no pidfd is refused, as a
/// number read from it could name another process by the time it is used;
/// a refusal of the bus's is said as it said it.
fn told(answer: &mut Message) -> Told {
    if let Some(name) = answer.error_name() {
        return Err(Untold::Asked(connection::Error::Refused {
            name: name.to_string(),
            text: answer.error_text().unwrap_or_default().to_owned(),
        }));
    }
    let said = answer.body()?.first().and_then(Value::array);
    let entry = |name: &str| {
        said.and_then(|said| said.entry(name))
            .and_then(Value::variant)
    };
    let uid = entry("UnixUserID")
        .and_then(Value::uint32)
        .ok_or(Untold::Unhanded)?;
    let index = entry("ProcessFD")
        .and_then(Value::unix_fd)
        .and_then(|index| usize::try_from(index).ok())
        .ok_or(Untold::Unhanded)?;
    let pidfd = answer
        .take_fds()
        .into_iter()
        .nth(index)
        .ok_or(Untold::Unhanded)?;
    Ok((uid, pidfd))
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::specified;
    use atomos_dbus::value::Value;

    use super::{arguments, strings};
    use crate::interface::PATH;

    /// `call` as a message read off the wire, its body cut short by four
    /// bytes: a body that breaks the wire's rules, which a bus would not
    /// pass on.
    fn cut_short(call: &Message) -> Message {
        let mut bytes = call.encode(std::num::NonZeroU32::MIN).expect("encoded");
        let length = u32::from_le_bytes(bytes[4..8].try_into().expect("four bytes"));
        bytes[4..8].copy_from_slice(&(length - 4).to_le_bytes());
        bytes.truncate(bytes.len() - 4);
        Message::read(&bytes).expect("read, its body checked only when it is asked")
    }

    #[test]
    fn arguments_that_break_the_wire_s_rules_are_refused_as_invalid() {
        let call = Message::method_call(PATH, "EnumerateActions")
            .and_then(|call| call.with_body(vec![Value::from("de_DE.UTF-8")]))
            .expect("a call");
        let (name, text) = strings::<1>(&cut_short(&call), "s", "s").expect_err("refused");
        assert_eq!(name, specified::INVALID_ARGS);
        assert_ne!(text, "");
        // A body of other values than the signature it says.
        let two = Message::method_call(PATH, "Get")
            .and_then(|call| call.with_body(vec![Value::from("a"), Value::from("b")]))
            .expect("a call");
        let (name, _) = arguments::<1>(&two, "s", "s").expect_err("refused");
        assert_eq!(name, specified::INVALID_ARGS);
    }
}
