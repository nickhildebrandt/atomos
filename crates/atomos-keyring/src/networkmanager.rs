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

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use atomos_dbus::address::SYSTEM_BUS;
use atomos_dbus::connection::{BUS, BUS_PATH, Connection, Error, REPLY_TIMEOUT};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_journal::Priority;
use atomos_vault::Vault;

use crate::say;
use crate::secrets::Table;

/// NetworkManager's name on the bus.
const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";

/// Where NetworkManager asks every agent it knows.
const AGENT: &str = "/org/freedesktop/NetworkManager/SecretAgent";

/// What it asks there.
const AGENT_INTERFACE: &str = "org.freedesktop.NetworkManager.SecretAgent";

/// Where an agent makes itself known.
const AGENT_MANAGER: &str = "/org/freedesktop/NetworkManager/AgentManager";

/// The interface it is made known through.
const AGENT_MANAGER_INTERFACE: &str = "org.freedesktop.NetworkManager.AgentManager";

/// Every peer's interface, whose `Ping` every connection answers.
const PEER: &str = "org.freedesktop.DBus.Peer";

/// The arguments of `GetSecrets`.
const GET_SECRETS: &str = "a{sa{sv}}osasu";

/// What a call of anything but the agent's methods is answered with.
const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// The name the keyring is known by: what NetworkManager allows one, three to
/// 255 letters, digits, dots, dashes and underscores.
pub const IDENTIFIER: &str = "org.atomos.vault";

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
            Self::PermissionDenied(_) => "PermissionDenied",
            Self::NoSecrets(_) => "NoSecrets",
            Self::Failed(_) | Self::Unmade(_) => "Failed",
            Self::UnknownMethod => {
                return Message::error(to, UNKNOWN_METHOD, &self.to_string());
            }
        };
        Message::error(to, &format!("{AGENT_INTERFACE}.{name}"), &self.to_string())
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
    fn answer(&self, question: &Message) -> Result<Message, message::Error> {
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
                .and_then(|()| self.agent(question)),
        };
        match answered {
            Ok(body) => Message::method_return(question)?.with_body(body),
            Err(refusal) => refusal.reply(question),
        }
    }

    /// A method of the secret agent's interface, asked by NetworkManager.
    fn agent(&self, question: &Message) -> Result<Vec<Value>, Refusal> {
        match question.member().map(AsRef::as_ref) {
            Some("GetSecrets") => self.get_secrets(question),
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
    /// refused password is tried again is NetworkManager's to say.
    fn get_secrets(&self, question: &Message) -> Result<Vec<Value>, Refusal> {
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
        say!(
            Priority::Info,
            "NetworkManager was given the secret of {}, {setting_name}.{}",
            secret.network,
            secret.key
        );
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
    ) -> Result<bool, Error> {
        match message.kind() {
            Kind::Signal if changes.matches(message) => Ok(self.follow(message)),
            Kind::MethodCall => {
                connection.send(&self.answer(message)?, PATIENCE)?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// Who holds NetworkManager's name now, asked of the bus on
    /// `connection` after `lost` messages were let go: whether somebody
    /// new does. Nobody, where the bus does not say in time.
    fn ask_again(&mut self, connection: &mut Connection, lost: u64) -> bool {
        say!(
            Priority::Warning,
            "{lost} messages that came while the keyring waited were let go; who holds NetworkManager's name is asked again"
        );
        let holder = connection
            .name_owner(NETWORK_MANAGER, PATIENCE)
            .ok()
            .flatten()
            .map(|holder| holder.to_string());
        let new = holder.is_some() && holder != self.network_manager;
        self.network_manager = holder;
        new
    }

    /// Who holds NetworkManager's name now, as `change` -- the bus's
    /// `NameOwnerChanged` of it, name, old and new holder -- says: whether
    /// somebody does.
    fn follow(&mut self, change: &Message) -> bool {
        // A body that breaks the rules says nobody holds it.
        let holder = change
            .body()
            .unwrap_or_default()
            .get(2)
            .and_then(Value::string)
            .filter(|holder| !holder.is_empty());
        self.network_manager = holder.map(str::to_owned);
        self.network_manager.is_some()
    }
}

/// Answers NetworkManager on the bus at `address` -- the system bus where
/// none is named -- for as long as that bus is there: makes the keyring known
/// to NetworkManager when it is there, and again each time it comes back,
/// calling `known` each time it was.
///
/// # Errors
///
/// What ended it: the bus could not be reached, or it went away.
pub fn answer(
    address: Option<&str>,
    vault: Arc<Vault>,
    table: Table,
    known: &dyn Fn(),
) -> Result<Infallible, Error> {
    let mut connection = Connection::open(address.unwrap_or(SYSTEM_BUS), PATIENCE)?;
    // Listened for before asking who holds the name now, so that nothing
    // that happens in between is missed.
    let changes = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS)?
        .interface(BUS)?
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
            register(&mut connection, known)?;
        }
        // Messages let go while a call waited -- a stranger's flood -- may
        // have said NetworkManager went or came: the bus is asked again,
        // once what was kept is handled, so that the question does not wait
        // behind a full queue and lose more.
        lost += connection.let_go();
        if lost > 0 && !connection.pending() {
            arrived = agent.ask_again(&mut connection, std::mem::take(&mut lost));
            continue;
        }
        // Nothing, where nothing came within IDLE: the loop looks again.
        let received = connection.receive(IDLE)?;
        let handled = received.map(|message| agent.handle(&mut connection, &changes, &message));
        arrived = handled.transpose()?.unwrap_or(false);
    }
}

/// [`answer`], systemd told through `notify_socket` each time NetworkManager
/// took the keyring (`sd_notify(3)`): the keyring's status `open`, and that
/// NetworkManager asks it. Until the bus goes; what ended it is said, and
/// the keyring asks the bus again a second later.
pub fn answered(
    address: Option<&str>,
    vault: Arc<Vault>,
    table: Table,
    open: &str,
    notify_socket: Option<&str>,
) {
    let known = || {
        // A status nobody reads is no reason to stop.
        let _ = atomos_journal::notify::notify(
            notify_socket,
            &format!("STATUS={open}; NetworkManager asks it for its networks' secrets"),
        );
    };
    let Err(ended) = answer(address, vault, table, &known);
    say!(
        Priority::Warning,
        "the system bus: {}; asked again in a second",
        atomos_error::said(&ended)
    );
}

/// The keyring made known to NetworkManager, `known` called where it took
/// it.
///
/// # Errors
///
/// What failed but NetworkManager's refusal or silence, which is said: it
/// may be going again already, and whoever holds the name next is asked as
/// well.
fn register(connection: &mut Connection, known: &dyn Fn()) -> Result<(), Error> {
    let register = Message::method_call(AGENT_MANAGER, "RegisterWithCapabilities")?
        .with_interface(AGENT_MANAGER_INTERFACE)?
        .with_destination(NETWORK_MANAGER)?
        .with_body(vec![IDENTIFIER.into(), 0_u32.into()])?;
    match connection.call(&register, PATIENCE) {
        Ok(_) => known(),
        Err(error @ (Error::Refused { .. } | Error::TimedOut(_))) => say!(
            Priority::Error,
            "NetworkManager did not take the keyring: {}",
            atomos_error::said(&error)
        ),
        Err(error) => return Err(error),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value;

    use super::Refusal;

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
