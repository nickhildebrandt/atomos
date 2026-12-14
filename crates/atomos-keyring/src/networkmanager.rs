// SPDX-License-Identifier: Apache-2.0

//! NetworkManager's secret agent (decision 0032): the vault answering for the
//! secrets a profile leaves to an agent, and to NetworkManager alone.
//!
//! NetworkManager asks over D-Bus, and only there: the `dbus` crate over
//! Debian's libdbus ([decision 0041](../../../docs/decisions/0041-libdbus.md)),
//! synchronous, on this thread. One connection, one loop: a question is
//! answered as it comes, NetworkManager coming and going is followed by the
//! bus's own signal, and the keyring makes itself known to NetworkManager
//! each time it is there.
//!
//! Each answer goes to the journal by network and setting, never with the
//! secret: what a person reads to know which network got its password, and
//! what the claim `networks:secret_from_vault` looks for.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::convert::Infallible;
use std::ffi::CString;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_vault::Vault;
use dbus::Message;
use dbus::arg::{PropMap, RefArg as _, Variant};
use dbus::blocking::LocalConnection;
use dbus::channel::{MatchingReceiver as _, Sender as _};
use dbus::message::MatchRule;
use secrecy::ExposeSecret as _;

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

/// The bus itself, which says who holds a name.
const BUS: &str = "org.freedesktop.DBus";

/// The name the keyring is known by: what NetworkManager allows one, three to
/// 255 letters, digits, dots, dashes and underscores.
pub const IDENTIFIER: &str = "org.atomos.vault";

/// How long a question to the bus or to NetworkManager is waited on.
const PATIENCE: Duration = Duration::from_secs(25);

/// A connection's settings as NetworkManager sends them: by setting, then by
/// key.
type Settings = HashMap<String, PropMap>;

/// Its secrets as it wants them back.
type Secrets = HashMap<String, HashMap<String, Variant<String>>>;

/// What NetworkManager is told when it is not answered, by its own names.
#[derive(Debug)]
enum Refusal {
    /// The asker is not NetworkManager.
    PermissionDenied(String),
    /// The secret is not this agent's to give.
    NoSecrets(String),
    /// What it is asked to do, it does not do.
    Failed(String),
}

impl Refusal {
    /// The error it is on the bus.
    fn reply(self, to: &Message) -> Message {
        let (name, text) = match self {
            Self::PermissionDenied(text) => ("PermissionDenied", text),
            Self::NoSecrets(text) => ("NoSecrets", text),
            Self::Failed(text) => ("Failed", text),
        };
        let text = CString::new(text.replace('\0', " ")).unwrap_or_default();
        to.error(&format!("{AGENT_INTERFACE}.{name}").into(), &text)
    }
}

/// What answers: the open vault, the table of what it may answer, and who
/// NetworkManager is on the bus now -- nobody, while it is not there.
struct Agent {
    vault: Arc<Vault>,
    table: Table,
    network_manager: Rc<RefCell<Option<String>>>,
}

impl Agent {
    /// A question to the agent, answered: only from NetworkManager, and by
    /// the methods the secret agent's interface has.
    fn answer(&self, question: &Message) -> Message {
        if let Err(refusal) = self.only_network_manager(question) {
            return refusal.reply(question);
        }
        let answered = match question.member().as_deref() {
            Some("GetSecrets") => self.get_secrets(question),
            // Nothing is waiting to be cancelled: every question is answered
            // at once.
            Some("CancelGetSecrets") => Ok(question.method_return()),
            // The vault is written where the configuration is, not on the
            // machine.
            Some("SaveSecrets" | "DeleteSecrets") => Err(Refusal::Failed(
                "the vault is written where the configuration is, not on the machine".to_owned(),
            )),
            _ => Err(Refusal::Failed(
                "the secret agent's interface has no such method".to_owned(),
            )),
        };
        answered.unwrap_or_else(|refusal| refusal.reply(question))
    }

    /// The secrets of one setting of a connection: only for a profile and
    /// setting the table names, and with that setting's secret alone.
    ///
    /// Asked again with `REQUEST_NEW` -- the secret given was refused -- it
    /// answers the same: the vault holds the one there is, and how often a
    /// refused password is tried again is NetworkManager's to say.
    fn get_secrets(&self, question: &Message) -> Result<Message, Refusal> {
        let (connection, _path, setting_name, _hints, _flags): (
            Settings,
            dbus::Path<'_>,
            String,
            Vec<String>,
            u32,
        ) = question.read5().map_err(|error| {
            Refusal::Failed(format!(
                "not a question this answers: {}",
                atomos_journal::said(&error)
            ))
        })?;
        let uuid = connection
            .get("connection")
            .and_then(|identity| identity.get("uuid"))
            .and_then(|uuid| uuid.0.as_str())
            .ok_or_else(|| Refusal::NoSecrets("a connection without a uuid".to_owned()))?;
        let secret = self
            .table
            .get(&(uuid.to_owned(), setting_name.clone()))
            .ok_or_else(|| {
                Refusal::NoSecrets(format!(
                    "no {setting_name} secret of this connection is held"
                ))
            })?;
        let held = self.vault.get(&secret.entry).map_err(|_| {
            Refusal::NoSecrets(format!("the vault holds no entry {}", secret.entry))
        })?;
        // Text, as NetworkManager takes every secret. It passes through
        // libdbus's buffers on its way, which nothing here can wipe -- and is
        // in NetworkManager's memory afterwards anyway.
        let text = String::from_utf8(held.expose_secret().clone()).map_err(|_| {
            Refusal::Failed(format!("the vault entry {} is not text", secret.entry))
        })?;
        say!(
            Priority::Info,
            "NetworkManager was given the secret of {}, {setting_name}.{}",
            secret.network,
            secret.key
        );
        let secrets: Secrets = HashMap::from([(
            setting_name,
            HashMap::from([(secret.key.to_owned(), Variant(text))]),
        )]);
        Ok(question.method_return().append1(secrets))
    }

    /// Whether the question came from the name NetworkManager holds now.
    fn only_network_manager(&self, question: &Message) -> Result<(), Refusal> {
        match (question.sender(), self.network_manager.borrow().as_deref()) {
            (Some(sender), Some(holder)) if &*sender == holder => Ok(()),
            _ => Err(Refusal::PermissionDenied(
                "the vault answers NetworkManager alone".to_owned(),
            )),
        }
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
) -> Result<Infallible, dbus::Error> {
    let connection = match address {
        Some(address) => LocalConnection::new_address(address)?,
        None => LocalConnection::new_system()?,
    };
    let network_manager = Rc::new(RefCell::new(None));
    // Whether NetworkManager has arrived and not been asked to take the
    // keyring yet: asked from the loop, not from inside a callback, which
    // is answering a message of the same connection.
    let arrived = Rc::new(Cell::new(false));

    // Listened for before asking who holds the name now, so that nothing
    // that happens in between is missed.
    let changes = MatchRule::new_signal(BUS, "NameOwnerChanged")
        .with_sender(BUS)
        .with_path("/org/freedesktop/DBus");
    connection.add_match_no_cb(&format!("{},arg0='{NETWORK_MANAGER}'", changes.match_str()))?;
    connection.start_receive(changes, {
        let (network_manager, arrived) = (Rc::clone(&network_manager), Rc::clone(&arrived));
        Box::new(move |change: Message, _| {
            if let Ok((name, _, holder)) = change.read3::<&str, &str, &str>()
                && name == NETWORK_MANAGER
            {
                *network_manager.borrow_mut() = (!holder.is_empty()).then(|| holder.to_owned());
                arrived.set(!holder.is_empty());
            }
            true
        })
    });
    let agent = Agent {
        vault,
        table,
        network_manager: Rc::clone(&network_manager),
    };
    connection.start_receive(
        MatchRule::new_method_call()
            .with_path(AGENT)
            .with_interface(AGENT_INTERFACE),
        Box::new(move |question: Message, connection| {
            // A reply that cannot be sent is the bus gone, which the loop
            // learns from its next wait.
            let _ = connection.send(agent.answer(&question));
            true
        }),
    );

    let holder: Result<(String,), dbus::Error> = connection
        .with_proxy(BUS, "/org/freedesktop/DBus", PATIENCE)
        .method_call(BUS, "GetNameOwner", (NETWORK_MANAGER,));
    if let Ok((holder,)) = holder {
        *network_manager.borrow_mut() = Some(holder);
        arrived.set(true);
    }
    loop {
        if arrived.replace(false) {
            let taken: Result<(), dbus::Error> = connection
                .with_proxy(NETWORK_MANAGER, AGENT_MANAGER, PATIENCE)
                .method_call(
                    AGENT_MANAGER_INTERFACE,
                    "RegisterWithCapabilities",
                    (IDENTIFIER, 0_u32),
                );
            match taken {
                Ok(()) => known(),
                // It may be going again already; whoever holds the name next
                // is asked as well.
                Err(error) => say!(
                    Priority::Error,
                    "NetworkManager did not take the keyring: {}",
                    error.message().unwrap_or("no reason given")
                ),
            }
        }
        connection.process(Duration::from_secs(60))?;
    }
}
