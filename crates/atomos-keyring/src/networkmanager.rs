// SPDX-License-Identifier: Apache-2.0

//! NetworkManager's secret agent (decision 0032): the vault answering for the
//! secrets a profile leaves to an agent, and to NetworkManager alone.
//!
//! NetworkManager asks over D-Bus, and only there: atomos's own client,
//! `atomos-dbus` ([decision 0150](../../../docs/decisions/0150-atomos-dbus.md),
//! amending [0041](../../../docs/decisions/0041-libdbus.md)), synchronous,
//! on this thread. One connection, one loop: a question is answered as it
//! comes, NetworkManager coming and going is followed by the bus's own
//! signal -- atomos-dbus's follower of a name's owner
//! ([`atomos_dbus::owner::Followed`]), which also says whether a question
//! comes from NetworkManager --, and the keyring makes itself known to
//! NetworkManager each time it is there. **Its one reaction to
//! NetworkManager's name changing hands**: where somebody new holds it, the
//! keyring registers with it, and answers its questions alone from then on;
//! while nobody does, nobody's. Where the bus does not say who holds the
//! name -- at the start, or asked again after messages were let go --,
//! [`answer`] ends with the bus's error, as where the bus failed otherwise: a
//! bus that answers no `GetNameOwner` is no bus to answer NetworkManager
//! on, and guessing nobody would leave NetworkManager unanswered unsaid.
//!
//! Each answer goes to the journal by network and setting, never with the
//! secret: what a person reads to know which network got its password, and
//! what the claim `networks:secret_from_vault` looks for.
//!
//! A `PPPoE` session is let dial by the keyring, once it is registered: its
//! profile is written not to dial by itself, as NetworkManager asks for its
//! password only while the provider waits for it, and dials again at once
//! where no agent gives it -- a session the provider refuses, again and
//! again, until the vault is open. That the
//! session waits for its password, and comes up once it is there, is the
//! claim `networks:pppoe_dials_with_its_password`.
//!
//! The bus is asked once ([`agent`]), once it is there. The keyring may
//! start before it -- where the TPM opens the vault, the keyring is ready
//! before `sysinit.target`, and the system bus's socket listens after it --,
//! and is ready all the same, before its agent opens the bus: the agent
//! opens it as systemd-networkd and systemd-resolved open theirs, sd-bus's
//! "watch bind", its socket waited for by an inotify(7) event on its path
//! and tried again on that event alone
//! ([`Connection::open_when_listening`]; decision 0032 as amended
//! 2026-12-28). It says once at info that it waits, and at info each time
//! NetworkManager took the keyring. It ends where the connection to the
//! bus ended or failed. Where the bus closed it between two whole messages,
//! it ended in order, and that is all the agent knows: a bus that stops
//! before the keyring -- at a machine's stop, where the TPM opens the vault
//! and the keyring cannot be ordered after the bus -- or one whose daemon
//! died, which systemd says as `dbus.service`'s own failure. It is said once
//! at notice. Anything else -- a message that could not be read or an answer
//! not sent, the bus gone within a message -- is the agent's fault, warned
//! of at error with what answers NetworkManager again. Either way the agent
//! is not asked again -- Debian's `dbus.service` names no `Restart=`, and a
//! daemon its socket starts again holds none of the names the machine's
//! services held -- its end is shown as the unit's status, never mended by
//! itself, and the vault is held for its other callers all the same. The
//! keyring handles no signal of its own: systemd's `SIGTERM` ends it as it
//! stops it, before or after the bus's end alike.

use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{Connection, Error, REPLY_TIMEOUT};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::owner::{Followed, Heard};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{PEER, UNKNOWN_METHOD};
use atomos_dbus::value::{Array, Value};
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_AGENT_BUS_ENDED, KEYRING_AGENT_ENDED, KEYRING_AGENT_NOT_TAKEN, KEYRING_AGENT_TAKEN,
    KEYRING_AGENT_WAITS_FOR_BUS, KEYRING_BUS_MESSAGES_LET_GO, KEYRING_DIAL_HELD, KEYRING_DIAL_LET,
    KEYRING_DIAL_NOT_LET, KEYRING_NETWORK_SECRET_GIVEN,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_settings::secrets::Table;
use atomos_vault::Vault;

use crate::state::Cause;

/// NetworkManager's name on the bus.
const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";

/// Where NetworkManager asks every agent it knows.
const AGENT: &str = "/org/freedesktop/NetworkManager/SecretAgent";

/// What it asks there.
const AGENT_INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.SecretAgent",
);

/// The secret agent's refusal of an asker that is not NetworkManager.
const PERMISSION_DENIED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.SecretAgent.PermissionDenied",
);

/// The secret agent's word that the secret is not its to give.
const NO_SECRETS: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.SecretAgent.NoSecrets",
);

/// The secret agent's word that what it was asked failed.
const FAILED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.SecretAgent.Failed",
);

/// Where an agent makes itself known.
const AGENT_MANAGER: &str = "/org/freedesktop/NetworkManager/AgentManager";

/// The interface it is made known through.
const AGENT_MANAGER_INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.AgentManager",
);

/// The arguments of `GetSecrets`.
const GET_SECRETS: &str = "a{sa{sv}}osasu";

/// The name the keyring is known by: what NetworkManager allows one, three to
/// 255 letters, digits, dots, dashes and underscores.
pub const IDENTIFIER: atomos_namespace::ReverseDomainName = atomos_namespace::name!("vault");

/// How long a question to the bus or to NetworkManager is waited on:
/// every D-Bus library's patience by default, [`REPLY_TIMEOUT`].
const PATIENCE: Duration = REPLY_TIMEOUT;

/// How long the bus is given to authenticate and greet the agent once its
/// socket listens: sd-bus's own bound on a bus's authentication
/// (`BUS_AUTH_TIMEOUT`, src/libsystemd/sd-bus/bus-internal.h:337 of systemd
/// v257.13: `DEFAULT_TIMEOUT_USEC`, 90 s by Debian's build), since the
/// agent connects the moment systemd's socket listens, and the daemon
/// behind it starts only once the boot reaches `basic.target`.
const GREETED: Duration = Duration::from_secs(90);

/// How long the loop waits for a message before it looks again.
const IDLE: Duration = Duration::from_secs(60);

/// What a caller is told when it is not answered: NetworkManager by the
/// secret agent's own names, anybody else by the bus's.
#[derive(Debug, thiserror::Error)]
enum Refusal {
    /// The asker is not NetworkManager.
    #[error("{0}")]
    PermissionDenied(String),
    /// The secret is not this agent's to give.
    #[error("{0}")]
    NoSecrets(String),
    /// What it is asked to do, it does not do.
    #[error("{0}")]
    Failed(String),
    /// A method of no interface the keyring serves.
    #[error("the keyring serves the secret agent's interface alone")]
    UnknownMethod,
    /// The answer could not be made.
    #[error("the answer could not be made")]
    Unmade(#[from] atomos_dbus::value::Error),
}

impl Refusal {
    /// The error it is on the bus.
    fn reply(self, to: &Message) -> Result<Message, message::Error> {
        let name = match self {
            Self::PermissionDenied(_) => PERMISSION_DENIED,
            Self::NoSecrets(_) => NO_SECRETS,
            Self::Failed(_) | Self::Unmade(_) => FAILED,
            Self::UnknownMethod => UNKNOWN_METHOD,
        };
        Message::error(to, name, &self.to_string())
    }
}

/// What the agent answers from: the open vault, or the cause it did not
/// open at this start, which every question is answered with (Q-499,
/// roadmap M7.34).
#[derive(Debug, Clone)]
pub enum Secrets {
    /// The vault, open.
    Open(Arc<Vault>),
    /// None: the vault did not open, for this cause.
    Shut(Cause),
}

/// What answers: the secrets, the table of what it may answer, and who
/// NetworkManager is on the bus now, followed.
struct Agent {
    secrets: Secrets,
    table: Table,
    network_manager: Followed,
}

impl Agent {
    /// A question to the keyring, answered: `Ping` of every peer's
    /// interface from anybody, as every connection answers it; the secret
    /// agent's methods from NetworkManager alone -- where the question is
    /// `from_network_manager`, as the follower of its name heard it --;
    /// anything else as no method the keyring has.
    fn answer(
        &self,
        question: &Message,
        from_network_manager: bool,
        journal: &mut dyn Journal,
    ) -> Result<Message, message::Error> {
        let ours = question.path().is_some_and(|path| *path == AGENT)
            && question
                .interface()
                .is_some_and(|interface| *interface == AGENT_INTERFACE);
        let pinged = question
            .interface()
            .is_some_and(|interface| *interface == PEER)
            && question.member().is_some_and(|member| *member == "Ping");
        let answered = match (pinged, ours) {
            (true, _) => Ok(Vec::new()),
            (false, false) => Err(Refusal::UnknownMethod),
            (false, true) if from_network_manager => self.agent(question, journal),
            (false, true) => Err(Refusal::PermissionDenied(
                "the vault answers NetworkManager alone".to_owned(),
            )),
        };
        match answered {
            Ok(body) => Message::method_return(question)?.with_body(body),
            Err(refusal) => refusal.reply(question),
        }
    }

    /// A method of the secret agent's interface, asked by NetworkManager.
    fn agent(&self, question: &Message, journal: &mut dyn Journal) -> Result<Vec<Value>, Refusal> {
        match question.member().map(AsRef::as_ref) {
            Some("GetSecrets") => self.get_secrets(question, journal),
            // Nothing is waiting to be cancelled: every question is
            // answered at once.
            Some("CancelGetSecrets") => Ok(Vec::new()),
            // The vault is written where the configuration is, not on
            // the machine.
            Some("SaveSecrets" | "DeleteSecrets") => Err(Refusal::Failed(
                "the vault is written where the configuration is, not on the machine".to_owned(),
            )),
            _ => Err(Refusal::Failed(
                "the secret agent's interface has no such method".to_owned(),
            )),
        }
    }

    /// The secrets of one setting of a connection: only for a profile and
    /// setting the table names, and with that setting's secret alone.
    ///
    /// Asked again with `REQUEST_NEW` -- the secret given was refused -- it
    /// answers the same: the vault holds the one there is, and how often a
    /// refused password is tried again is NetworkManager's to say. What
    /// it gives is said in `journal` as an audit record, never the secret.
    fn get_secrets(
        &self,
        question: &Message,
        journal: &mut dyn Journal,
    ) -> Result<Vec<Value>, Refusal> {
        // a{sa{sv}} the connection, o its path, s the setting, as hints,
        // u flags: of that signature, and a body that reads as it.
        let shaped = question.signature().as_ref() == GET_SECRETS;
        let (
            true,
            Ok(
                [
                    connection,
                    _path,
                    Value::String(setting_name),
                    _hints,
                    _flags,
                ],
            ),
        ) = (shaped, question.body())
        else {
            return Err(Refusal::Failed(format!(
                "not a question this answers: its arguments are {}, not {GET_SECRETS}",
                question.signature()
            )));
        };
        let uuid = connection
            .array()
            .and_then(|settings| settings.entry("connection"))
            .and_then(Value::array)
            .and_then(|identity| identity.entry("uuid"))
            .and_then(Value::variant)
            .and_then(Value::string)
            .ok_or_else(|| Refusal::NoSecrets("a connection without a uuid".to_owned()))?;
        let secret = self
            .table
            .get(&(uuid.to_owned(), setting_name.to_owned()))
            .ok_or_else(|| {
                Refusal::NoSecrets(format!(
                    "no {setting_name} secret of this connection is held"
                ))
            })?;
        let vault = match &self.secrets {
            Secrets::Open(vault) => vault,
            Secrets::Shut(cause) => {
                return Err(Refusal::NoSecrets(format!(
                    "the vault is not open at this start, so the secret of {} is not given: \
                     {cause}",
                    secret.network
                )));
            }
        };
        let held = vault.get(&secret.entry).map_err(|_| {
            Refusal::NoSecrets(format!("the vault holds no entry {}", secret.entry))
        })?;
        // Text, as NetworkManager takes every secret. It passes through the
        // message's buffers on its way, which nothing here wipes -- and is in
        // NetworkManager's memory afterwards anyway.
        let text = String::from_utf8(held.expose_secret().to_vec()).map_err(|_| {
            Refusal::Failed(format!("the vault entry {} is not text", secret.entry))
        })?;
        // The network and the setting first, as the stream's reader -- the
        // claim that the secret came from the vault -- finds them after the
        // message's name.
        let given = format!(
            "{}, {setting_name}.{}: NetworkManager was given its secret",
            secret.network, secret.key
        );
        journal
            .record(&Entry::new(Priority::Info, &KEYRING_NETWORK_SECRET_GIVEN, &given).audited());
        // a{sa{sv}}: the setting, and its one secret.
        let keys = Value::from(Array::dictionary(
            Type::String,
            Type::Variant,
            vec![(secret.key.into(), Value::Variant(Box::new(text.into())))],
        )?);
        let secrets = Array::dictionary(
            Type::String,
            keys.type_of(),
            vec![(setting_name.as_str().into(), keys)],
        )?;
        Ok(vec![secrets.into()])
    }

    /// `message` handled: a question answered on `connection`, or the
    /// bus's word of NetworkManager's name followed -- whether somebody new
    /// holds it, to be registered with.
    fn handle(
        &mut self,
        connection: &mut Connection,
        message: &Message,
        journal: &mut dyn Journal,
    ) -> Result<bool, Error> {
        match (self.network_manager.heard(message), message.kind()) {
            (Heard::Owner(holder), _) => Ok(holder.is_some()),
            (heard, Kind::MethodCall) => {
                let answer = self.answer(message, heard == Heard::FromOwner, journal)?;
                connection.send(&answer, PATIENCE)?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// Who holds NetworkManager's name now, asked of the bus on
    /// `connection` after `lost` messages were let go: whether somebody
    /// new does.
    fn ask_again(
        &mut self,
        connection: &mut Connection,
        lost: u64,
        journal: &mut dyn Journal,
    ) -> Result<bool, Error> {
        journal.say(
            Priority::Warning,
            &KEYRING_BUS_MESSAGES_LET_GO,
            format_args!(
                "{lost} messages that came while the keyring waited were let go; who holds \
                 NetworkManager's name is asked again"
            ),
        );
        let asked = self.network_manager.ask_again(connection, PATIENCE)?;
        Ok(matches!(asked, Heard::Owner(Some(_))))
    }
}

/// Why NetworkManager is no longer answered: the connection to the bus could
/// not be made, or it ended or failed.
#[derive(Debug, thiserror::Error)]
#[error("NetworkManager is no longer answered")]
struct Unanswered(#[source] Error);

/// The secret agent for as long as it lasts: [`answer`] on the bus at
/// `address` -- the system bus where none is named -- from `secrets`, with
/// `systemd` told, each time NetworkManager took the keyring, the unit's
/// status after `open`, what it says as it stands -- which the start's word
/// on the device vault may change while the agent runs; and, once it ended,
/// why: told `systemd` after `open`, and said once in `journal`: at
/// [`Priority::Notice`] where the bus closed the connection in order, at
/// [`Priority::Error`] with what answers NetworkManager again otherwise.
/// What it says while it answers goes to `journal` too.
/// Said in `journal` at [`Priority::Info`] besides: once, where the bus
/// did not listen yet, that the agent waits for it, and each time
/// NetworkManager took the keyring, that it did.
///
/// Asked once: an end is not mended by the keyring (the module's
/// documentation). NetworkManager's own restarts are followed within
/// [`answer`].
pub fn agent(
    address: Option<&str>,
    secrets: Secrets,
    table: Table,
    open: &Mutex<String>,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) {
    let standing = || open.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let Err(ended) = answer(
        address,
        secrets,
        table,
        &mut || {
            systemd.tell(&format!(
                "STATUS={}; NetworkManager asks it for its networks' secrets",
                standing()
            ));
        },
        journal,
    );
    let (priority, message, status, line) = ending(ended);
    systemd.tell(&format!("STATUS={}; {status}", standing()));
    journal.say(priority, message, line);
}

/// What the agent says of its end `ended`: at which priority, as which
/// message, as the unit's status, and as its line. The bus that closed the
/// connection between two whole messages ended it in order, said at notice;
/// anything else is a fault, said at error with what answers NetworkManager
/// again.
fn ending(
    ended: Error,
) -> (
    Priority,
    &'static atomos_journal::message::Message,
    String,
    String,
) {
    if matches!(ended, Error::Closed) {
        let status = "the bus ended its connection, and NetworkManager is no longer answered";
        return (
            Priority::Notice,
            &KEYRING_AGENT_BUS_ENDED,
            status.to_owned(),
            format!("{status} until the keyring starts anew"),
        );
    }
    let unanswered = atomos_error::said(&Unanswered(ended));
    let line = format!(
        "{unanswered}; the keyring does not ask the bus again, and a restart of the machine \
         (`systemctl reboot`) answers NetworkManager again"
    );
    (Priority::Error, &KEYRING_AGENT_ENDED, unanswered, line)
}

/// Answers NetworkManager on the bus at `address` -- the system bus where
/// none is named -- from `secrets`, for as long as that bus is there: makes the keyring known
/// to NetworkManager when it is there, and again each time it comes back,
/// calling `known` each time it was; what it says, in `journal`. A bus
/// whose socket does not listen yet is waited for by its event, said once
/// before the wait ([`Connection::open_when_listening`]).
///
/// # Errors
///
/// What ended it: the bus could not be reached, or it went away.
pub fn answer(
    address: Option<&str>,
    secrets: Secrets,
    table: Table,
    known: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) -> Result<Infallible, Error> {
    let mut connection =
        Connection::open_when_listening(address.unwrap_or(SYSTEM_BUS), GREETED, |why| {
            journal.say(
                Priority::Info,
                &KEYRING_AGENT_WAITS_FOR_BUS,
                format_args!(
                    "the keyring answers NetworkManager once the system bus listens, and waits \
                     for it: {}",
                    atomos_error::said(why)
                ),
            );
        })?;
    let mut agent = Agent {
        secrets,
        table,
        network_manager: Followed::follow(&mut connection, NETWORK_MANAGER, PATIENCE)?,
    };
    let mut arrived = agent.network_manager.owner().is_some();
    let mut lost = 0;
    loop {
        if std::mem::take(&mut arrived) {
            let open = matches!(agent.secrets, Secrets::Open(_));
            register(&mut connection, (&agent.table, open), known, journal)?;
        }
        // Messages let go while a call waited -- a stranger's flood -- may
        // have said NetworkManager went or came: the bus is asked again,
        // once what was kept is handled, so that the question does not wait
        // behind a full queue and lose more.
        lost += connection.let_go();
        if lost > 0 && !connection.pending() {
            arrived = agent.ask_again(&mut connection, std::mem::take(&mut lost), journal)?;
            continue;
        }
        // Nothing, where nothing came within IDLE: the loop looks again.
        let received = connection.receive(IDLE)?;
        let handled = received.map(|message| agent.handle(&mut connection, &message, journal));
        arrived = handled.transpose()?.unwrap_or(false);
    }
}

/// The keyring made known to NetworkManager, `known` called where it took
/// it -- and then, where the vault is `open`, each `PPPoE` session `table`
/// holds the password of let dial (`dialled`). Where it is shut, none is:
/// a session no password can be given for would be refused by its
/// provider and dialled again at once, without end (Q-499), so each stays
/// as its profile was written, off, and says so.
///
/// # Errors
///
/// What failed but NetworkManager's refusal or silence, which is said: it
/// may be going again already, and whoever holds the name next is asked as
/// well.
fn register(
    connection: &mut Connection,
    (table, open): (&Table, bool),
    known: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) -> Result<(), Error> {
    let register = Message::method_call(AGENT_MANAGER, "RegisterWithCapabilities")?
        .with_interface(AGENT_MANAGER_INTERFACE)?
        .with_destination(NETWORK_MANAGER)?
        .with_body(vec![IDENTIFIER.word().into(), 0_u32.into()])?;
    match connection.call(&register, PATIENCE) {
        Ok(_) => {
            journal.say(
                Priority::Info,
                &KEYRING_AGENT_TAKEN,
                "NetworkManager took the keyring, and asks it for its networks' secrets",
            );
            known();
        }
        Err(error @ (Error::Refused { .. } | Error::TimedOut(_))) => {
            journal.say(
                Priority::Error,
                &KEYRING_AGENT_NOT_TAKEN,
                format_args!(
                    "NetworkManager did not take the keyring: {}",
                    atomos_error::said(&error)
                ),
            );
            return Ok(());
        }
        Err(error) => return Err(error),
    }
    for ((uuid, setting), secret) in table {
        if setting != PPPOE {
            continue;
        }
        if !open {
            journal.say(
                Priority::Notice,
                &KEYRING_DIAL_HELD,
                format_args!(
                    "NetworkManager does not dial {}: its password is in the vault, which is not \
                     open at this start",
                    secret.network
                ),
            );
            continue;
        }
        match dialled(connection, uuid) {
            Ok(()) => journal.say(
                Priority::Info,
                &KEYRING_DIAL_LET,
                format_args!(
                    "{}: NetworkManager dials it now, its password being there",
                    secret.network
                ),
            ),
            Err(
                error @ (Error::Refused { .. } | Error::TimedOut(_) | Error::Unexpected { .. }),
            ) => {
                journal.say(
                    Priority::Error,
                    &KEYRING_DIAL_NOT_LET,
                    format_args!(
                        "{}: NetworkManager was not let dial it, whose password is there: {}",
                        secret.network,
                        atomos_error::said(&error)
                    ),
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// The setting of a `PPPoE` session's profile, which its password is in.
const PPPOE: &str = "pppoe";

/// Where NetworkManager keeps its profiles, and the interfaces of the
/// whole and of one.
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS_INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.Settings",
);
const PROFILE_INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.Settings.Connection",
);

/// `Update2`'s flag for a change in NetworkManager's memory alone
/// (`NM_SETTINGS_UPDATE2_FLAG_IN_MEMORY`): the profile's file is the
/// image's, and at the next start the session waits for the keyring again.
const IN_MEMORY: u32 = 0x2;

/// The `PPPoE` session of the profile `uuid` let dial, from now on and
/// every time its line is gone, by `connection.autoconnect` turned on in
/// NetworkManager's memory -- its profile written with it off.
///
/// NetworkManager asks a session's password of its agent only once the
/// session is dialled -- pppd's plugin asks while the provider waits for
/// its CHAP response -- and a password no agent gives is a failed session,
/// dialled again at once, not one that waits for an agent: the session
/// dialled before the keyring is there is refused by the provider, again
/// and again, until it is (the QEMU run of 2026-12-25, twenty sessions
/// refused at CHAP). So the profile does not dial by itself, and is let
/// dial here, once the password it needs is there: the keyring is
/// registered, its vault open. Every other setting of the profile as
/// NetworkManager holds it, read and written back whole, as `Update2`
/// takes a profile.
///
/// # Errors
///
/// What the calls fail with: NetworkManager's refusal or silence, and
/// `Unexpected` for an answer of another shape than its method's.
fn dialled(connection: &mut Connection, uuid: &str) -> Result<(), Error> {
    let found = Message::method_call(SETTINGS, "GetConnectionByUuid")?
        .with_interface(SETTINGS_INTERFACE)?
        .with_destination(NETWORK_MANAGER)?
        .with_body(vec![uuid.into()])?;
    let found = connection.call(&found, PATIENCE)?;
    let profile = found
        .body()?
        .first()
        .and_then(Value::object_path)
        .cloned()
        .ok_or(Error::Unexpected {
            method: "GetConnectionByUuid",
        })?;
    let read = Message::method_call(&profile, "GetSettings")?
        .with_interface(PROFILE_INTERFACE)?
        .with_destination(NETWORK_MANAGER)?;
    let read = connection.call(&read, PATIENCE)?;
    let settings = read
        .body()?
        .first()
        .and_then(autoconnecting)
        .ok_or(Error::Unexpected {
            method: "GetSettings",
        })?;
    let none = Array::variant_dictionary(Vec::new());
    let update = Message::method_call(&profile, "Update2")?
        .with_interface(PROFILE_INTERFACE)?
        .with_destination(NETWORK_MANAGER)?
        .with_body(vec![settings, IN_MEMORY.into(), none.into()])?;
    connection.call(&update, PATIENCE).map(drop)
}

/// A profile's `settings` as `GetSettings` answers them, `a{sa{sv}}`, with
/// `connection.autoconnect` on: every other setting and key as it was.
/// None where they are not of that shape, or hold no `connection` setting.
fn autoconnecting(settings: &Value) -> Option<Value> {
    let settings = settings.array()?;
    let mut identified = false;
    let items = settings
        .items()
        .iter()
        .map(|item| {
            let (name, keys) = item.pair()?;
            if name.string() != Some("connection") {
                return Some(item.clone());
            }
            identified = true;
            // In its place where it is there, last where it is not --
            // NetworkManager leaves out a key at its default.
            let on = || Value::Variant(Box::new(true.into()));
            let mut entries: Vec<(Value, Value)> = keys
                .array()?
                .entries()
                .map(|(key, value)| match key.string() {
                    Some("autoconnect") => (key.clone(), on()),
                    _ => (key.clone(), value.clone()),
                })
                .collect();
            if !entries
                .iter()
                .any(|(key, _)| key.string() == Some("autoconnect"))
            {
                entries.push(("autoconnect".into(), on()));
            }
            let keys = Array::dictionary(Type::String, Type::Variant, entries).ok()?;
            Some(Value::DictEntry(Box::new((name.clone(), keys.into()))))
        })
        .collect::<Option<Vec<Value>>>()?;
    if !identified {
        return None;
    }
    Array::new(settings.element().clone(), items)
        .ok()
        .map(Value::from)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::connection::Error;
    use atomos_dbus::value;
    use atomos_journal::Priority;
    use atomos_journal::message::keyring::{KEYRING_AGENT_BUS_ENDED, KEYRING_AGENT_ENDED};
    use atomos_syscall_process::Errno;

    use super::{Refusal, ending};

    #[test]
    fn a_bus_that_ended_in_order_is_said_at_notice_and_every_other_end_at_error() {
        // Between two whole messages: an end in order, whether the bus
        // stopped first or died, which systemd says of `dbus.service`.
        let (priority, message, status, line) = ending(Error::Closed);
        assert_eq!(priority, Priority::Notice);
        assert_eq!(message, &KEYRING_AGENT_BUS_ENDED);
        assert_eq!(
            status,
            "the bus ended its connection, and NetworkManager is no longer answered"
        );
        assert_eq!(line, format!("{status} until the keyring starts anew"));
        // Within a message, or the socket's own failure: the agent's fault.
        for ended in [Error::Cut, Error::Socket(Errno::IO)] {
            let said = ended.to_string();
            let (priority, message, status, line) = ending(ended);
            assert_eq!(priority, Priority::Error, "{said}");
            assert_eq!(message, &KEYRING_AGENT_ENDED, "{said}");
            assert!(
                status.starts_with("NetworkManager is no longer answered: "),
                "{status}"
            );
            assert!(line.contains("`systemctl reboot`"), "{line}");
        }
    }

    /// Requirement: a `PPPoE` session dials once its password is there, and
    /// nothing else of its profile changes -- `Update2` takes the profile
    /// whole. Technique: equivalence partitioning -- a profile with
    /// `autoconnect` off, one that names none (NetworkManager leaves out a
    /// key at its default), and settings of no profile's shape. Oracle:
    /// NetworkManager's D-Bus API, `GetSettings` and `Update2` of
    /// `org.freedesktop.NetworkManager.Settings.Connection`, `a{sa{sv}}`.
    #[test]
    fn a_profile_is_written_back_whole_with_autoconnect_on() {
        use atomos_dbus::signature::Type;
        use atomos_dbus::value::{Array, Value};

        use super::autoconnecting;

        let keys = |entries: Vec<(&str, Value)>| {
            Value::from(Array::variant_dictionary(
                entries
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value)),
            ))
        };
        let profile = |identity: Value| {
            let pppoe = keys(vec![("username", "office@isp.example".into())]);
            Value::from(
                Array::dictionary(
                    Type::String,
                    identity.type_of(),
                    vec![("connection".into(), identity), ("pppoe".into(), pppoe)],
                )
                .expect("settings"),
            )
        };
        let read = |settings: &Value, setting: &str, key: &str| {
            settings
                .array()
                .and_then(|settings| settings.entry(setting))
                .and_then(Value::array)
                .and_then(|keys| keys.entry(key))
                .and_then(Value::variant)
                .cloned()
        };
        for identity in [
            keys(vec![
                ("id", "wan".into()),
                ("autoconnect", false.into()),
                ("uuid", "3d0d1c9b-6892-8022-bd47-be711f58b39b".into()),
            ]),
            keys(vec![
                ("id", "wan".into()),
                ("uuid", "3d0d1c9b-6892-8022-bd47-be711f58b39b".into()),
            ]),
        ] {
            let settings = profile(identity);
            let on = autoconnecting(&settings).expect("a profile's settings");
            assert_eq!(on.type_of(), settings.type_of());
            assert_eq!(
                read(&on, "connection", "autoconnect"),
                Some(Value::Boolean(true))
            );
            assert_eq!(read(&on, "connection", "id"), Some("wan".into()));
            assert_eq!(
                read(&on, "pppoe", "username"),
                Some("office@isp.example".into())
            );
            assert_eq!(
                on.array()
                    .and_then(|settings| settings.entry("connection"))
                    .and_then(Value::array)
                    .map(|keys| keys.items().len()),
                Some(3),
                "each key once: {on:?}"
            );
        }
        // No profile's: no connection setting, no dictionary at all, an
        // array of no settings, or a connection setting of no keys.
        assert_eq!(autoconnecting(&keys(Vec::new())), None);
        assert_eq!(autoconnecting(&Value::from("wan")), None);
        let named = Array::new(Type::String, vec!["connection".into()]).expect("names");
        assert_eq!(autoconnecting(&Value::from(named)), None);
        assert_eq!(
            autoconnecting(&keys(vec![("connection", "wan".into())])),
            None
        );
    }

    #[test]
    fn each_refusal_says_why_to_whoever_asked() {
        let said: Vec<String> = [
            Refusal::PermissionDenied("not you".to_owned()),
            Refusal::NoSecrets("none".to_owned()),
            Refusal::Failed("not done".to_owned()),
            Refusal::UnknownMethod,
            Refusal::Unmade(value::Error::Key {
                key: "v".to_owned(),
            }),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "not you",
                "none",
                "not done",
                "the keyring serves the secret agent's interface alone",
                "the answer could not be made",
            ]
        );
    }
}
