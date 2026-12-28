// SPDX-License-Identifier: Apache-2.0

//! NetworkManager's secret agent (decision 0032): the vault answering for the
//! secrets a profile leaves to an agent, and to NetworkManager alone.
//!
//! NetworkManager asks over D-Bus, and only there: atomos's own client,
//! `atomos-dbus` ([decision 0150](../../../docs/decisions/0150-atomos-dbus.md),
//! amending [0041](../../../docs/decisions/0041-libdbus.md)), synchronous,
//! on this thread. One connection, one loop: a question is answered as it
//! comes, NetworkManager coming and going is followed by the bus's own
//! signal, and the keyring makes itself known to NetworkManager each time it
//! is there.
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
//! The bus is asked once ([`agent`]). It ends where the connection to the
//! bus ended or failed: the bus's daemon died -- the keyring's unit stops
//! before the system bus, so a machine that stops is not it -- or a message
//! could not be read or an answer not sent on it. Each is a fault: Debian's
//! `dbus.service` names no `Restart=`, and a daemon its socket starts again
//! holds none of the names the machine's services held. The agent is not
//! asked again then: its end is detected and warned of -- said once, with
//! what answers NetworkManager again, and shown as the unit's status --
//! never mended by itself, and the vault is held for its other callers all
//! the same.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{Connection, Error, REPLY_TIMEOUT};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH, PEER, UNKNOWN_METHOD};
use atomos_dbus::value::{Array, Value};
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_AGENT_ENDED, KEYRING_AGENT_NOT_TAKEN, KEYRING_BUS_MESSAGES_LET_GO, KEYRING_DIAL_LET,
    KEYRING_DIAL_NOT_LET, KEYRING_NETWORK_SECRET_GIVEN,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_settings::secrets::Table;
use atomos_vault::Vault;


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

/// What answers: the open vault, the table of what it may answer, and who
/// NetworkManager is on the bus now -- nobody, while it is not there.
struct Agent {
    vault: Arc<Vault>,
    table: Table,
    network_manager: Option<String>,
}

impl Agent {
    /// A question to the keyring, answered: `Ping` of every peer's
    /// interface from anybody, as every connection answers it; the secret
    /// agent's methods from NetworkManager alone; anything else as no
    /// method the keyring has.
    fn answer(
        &self,
        question: &Message,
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
            (false, true) => self
                .only_network_manager(question)
                .and_then(|()| self.agent(question, journal)),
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
        let held = self.vault.get(&secret.entry).map_err(|_| {
            Refusal::NoSecrets(format!("the vault holds no entry {}", secret.entry))
        })?;
        // Text, as NetworkManager takes every secret. It passes through the
        // message's buffers on its way, which nothing here wipes -- and is in
        // NetworkManager's memory afterwards anyway.
        let text = String::from_utf8(held.expose_secret().clone()).map_err(|_| {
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

    /// Whether the question came from the name NetworkManager holds now.
    fn only_network_manager(&self, question: &Message) -> Result<(), Refusal> {
        match (question.sender(), self.network_manager.as_deref()) {
            (Some(sender), Some(holder)) if *sender == holder => Ok(()),
            _ => Err(Refusal::PermissionDenied(
                "the vault answers NetworkManager alone".to_owned(),
            )),
        }
    }

    /// `message` handled: a question answered on `connection`, or
    /// NetworkManager followed where it is the bus's word of it that
    /// `changes` asked for -- whether it arrived.
    fn handle(
        &mut self,
        connection: &mut Connection,
        changes: &MatchRule,
        message: &Message,
        journal: &mut dyn Journal,
    ) -> Result<bool, Error> {
        match message.kind() {
            Kind::Signal if changes.matches(message) => Ok(self.follow(message)),
            Kind::MethodCall => {
                connection.send(&self.answer(message, journal)?, PATIENCE)?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// Who holds NetworkManager's name now, asked of the bus on
    /// `connection` after `lost` messages were let go: whether somebody
    /// new does. Nobody, where the bus does not say in time.
    fn ask_again(
        &mut self,
        connection: &mut Connection,
        lost: u64,
        journal: &mut dyn Journal,
    ) -> bool {
        journal.say(
            Priority::Warning,
            &KEYRING_BUS_MESSAGES_LET_GO,
            format_args!(
                "{lost} messages that came while the keyring waited were let go; who holds \
                 NetworkManager's name is asked again"
            ),
        );
        let holder = connection
            .name_owner(NETWORK_MANAGER, PATIENCE)
            .ok()
            .flatten();
        self.held_by(holder.as_ref().map(ToString::to_string))
    }

    /// Who holds NetworkManager's name now, as `change` -- the bus's
    /// `NameOwnerChanged` of it, name, old and new holder -- says: whether
    /// somebody new does. The holder the bus named when it was asked, its
    /// word of that holder's arrival queued behind the answer, is no new
    /// one, and is not registered with twice.
    fn follow(&mut self, change: &Message) -> bool {
        // A body that breaks the rules says nobody holds it.
        let holder = change
            .body()
            .unwrap_or_default()
            .get(2)
            .and_then(Value::string)
            .filter(|holder| !holder.is_empty())
            .map(str::to_owned);
        self.held_by(holder)
    }

    /// NetworkManager's name held by `holder` now, nobody where none:
    /// whether that is somebody new, to be registered with.
    fn held_by(&mut self, holder: Option<String>) -> bool {
        let new = holder.is_some() && holder != self.network_manager;
        self.network_manager = holder;
        new
    }
}

/// Why NetworkManager is no longer answered: the connection to the bus could
/// not be made, or it ended or failed.
#[derive(Debug, thiserror::Error)]
#[error("NetworkManager is no longer answered")]
struct Unanswered(#[source] Error);

/// The secret agent for as long as it lasts: [`answer`] on the bus at
/// `address` -- the system bus where none is named -- with `systemd` told,
/// each time NetworkManager took the keyring, the unit's status after
/// `open`, what it said before; and, once it ended, why: told `systemd`
/// after `open`, and said once in `journal` at [`Priority::Error`], with
/// what answers NetworkManager again. What it says while it answers goes
/// to `journal` too.
///
/// Asked once: an end is a fault to be warned of, not mended by the keyring
/// (the module's documentation). NetworkManager's own restarts are followed
/// within [`answer`].
pub fn agent(
    address: Option<&str>,
    vault: Arc<Vault>,
    table: Table,
    open: &str,
    systemd: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) {
    let Err(ended) = answer(
        address,
        vault,
        table,
        &mut || {
            systemd.tell(&format!(
                "STATUS={open}; NetworkManager asks it for its networks' secrets"
            ));
        },
        journal,
    );
    let unanswered = atomos_error::said(&Unanswered(ended));
    systemd.tell(&format!("STATUS={open}; {unanswered}"));
    journal.say(
        Priority::Error,
        &KEYRING_AGENT_ENDED,
        format_args!(
            "{unanswered}; the keyring does not ask the bus again, and a restart of the \
             machine (`systemctl reboot`) answers NetworkManager again"
        ),
    );
}

/// Answers NetworkManager on the bus at `address` -- the system bus where
/// none is named -- for as long as that bus is there: makes the keyring known
/// to NetworkManager when it is there, and again each time it comes back,
/// calling `known` each time it was; what it says, in `journal`.
///
/// # Errors
///
/// What ended it: the bus could not be reached, or it went away.
pub fn answer(
    address: Option<&str>,
    vault: Arc<Vault>,
    table: Table,
    known: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) -> Result<Infallible, Error> {
    let mut connection = Connection::open(address.unwrap_or(SYSTEM_BUS), PATIENCE)?;
    // Listened for before asking who holds the name now, so that nothing
    // that happens in between is missed.
    let changes = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())?
        .interface(BUS.word())?
        .member("NameOwnerChanged")?
        .path(BUS_PATH)?
        .argument(0, NETWORK_MANAGER)?;
    connection.add_match(&changes, PATIENCE)?;
    let mut agent = Agent {
        vault,
        table,
        // Nobody, where the bus does not say in time: NetworkManager's
        // arrival is the bus's signal then.
        network_manager: connection
            .name_owner(NETWORK_MANAGER, PATIENCE)
            .ok()
            .flatten()
            .as_deref()
            .map(str::to_owned),
    };
    let mut arrived = agent.network_manager.is_some();
    let mut lost = 0;
    loop {
        if std::mem::take(&mut arrived) {
            register(&mut connection, &agent.table, known, journal)?;
        }
        // Messages let go while a call waited -- a stranger's flood -- may
        // have said NetworkManager went or came: the bus is asked again,
        // once what was kept is handled, so that the question does not wait
        // behind a full queue and lose more.
        lost += connection.let_go();
        if lost > 0 && !connection.pending() {
            arrived = agent.ask_again(&mut connection, std::mem::take(&mut lost), journal);
            continue;
        }
        // Nothing, where nothing came within IDLE: the loop looks again.
        let received = connection.receive(IDLE)?;
        let handled =
            received.map(|message| agent.handle(&mut connection, &changes, &message, journal));
        arrived = handled.transpose()?.unwrap_or(false);
    }
}

/// The keyring made known to NetworkManager, `known` called where it took
/// it -- and then each `PPPoE` session `table` holds the password of let
/// dial (`dialled`).
///
/// # Errors
///
/// What failed but NetworkManager's refusal or silence, which is said: it
/// may be going again already, and whoever holds the name next is asked as
/// well.
fn register(
    connection: &mut Connection,
    table: &Table,
    known: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) -> Result<(), Error> {
    let register = Message::method_call(AGENT_MANAGER, "RegisterWithCapabilities")?
        .with_interface(AGENT_MANAGER_INTERFACE)?
        .with_destination(NETWORK_MANAGER)?
        .with_body(vec![IDENTIFIER.word().into(), 0_u32.into()])?;
    match connection.call(&register, PATIENCE) {
        Ok(_) => known(),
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
    use std::sync::Arc;

    use atomos_cryptography::password::Cost;
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::{BUS, BUS_PATH};
    use atomos_dbus::value;
    use atomos_secret::SecretBox;
    use atomos_settings::secrets::Table;
    use atomos_vault::Vault;

    use super::{Agent, NETWORK_MANAGER, Refusal};

    /// Requirement: decision 0032 -- the keyring registers with each
    /// NetworkManager once, and again whenever another holds its name.
    /// Technique: state transition over the bus's word of the name, the
    /// holder the bus named when it was asked arriving after the answer.
    /// Oracle: the D-Bus specification's `NameOwnerChanged` -- the name, its
    /// old and its new holder, empty for none.
    #[test]
    fn only_a_new_holder_of_network_manager_s_name_is_registered_with() {
        let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
        let mut agent = Agent {
            vault: Arc::new(Vault::create(&passphrase, Cost::FLOOR).expect("a vault")),
            table: Table::new(),
            network_manager: Some(":1.5".to_owned()),
        };
        let change = |old: &str, new: &str| {
            Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
                .and_then(|signal| {
                    signal.with_body(vec![NETWORK_MANAGER.into(), old.into(), new.into()])
                })
                .expect("a signal")
        };
        // The holder the bus named: registered with already.
        assert!(!agent.follow(&change("", ":1.5")));
        assert_eq!(agent.network_manager.as_deref(), Some(":1.5"));
        // Gone, and nobody to register with.
        assert!(!agent.follow(&change(":1.5", "")));
        assert_eq!(agent.network_manager, None);
        // Another: registered with.
        assert!(agent.follow(&change("", ":1.7")));
        assert_eq!(agent.network_manager.as_deref(), Some(":1.7"));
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
