// SPDX-License-Identifier: Apache-2.0

//! NetworkManager's secret agent (decision 0032): the vault answering for the
//! secrets a profile leaves to an agent, and to NetworkManager alone.
//!
//! NetworkManager asks over D-Bus, and only there, so this is where `zbus`
//! comes in -- the §15 exception Q-120 grants, in this crate alone. Its
//! blocking API keeps the code here synchronous: the keyring's object answers on
//! zbus's own executor, and the program waits on the bus for NetworkManager to
//! come and go.
//!
//! Each answer goes to the journal by network and setting, never with the
//! secret: what a person reads to know which network got its password, and
//! what the claim `networks:secret_from_vault` looks for.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_vault::Vault;
use secrecy::ExposeSecret as _;
use zbus::blocking::Connection;
use zbus::message::Header;
use zbus::names::{BusName, OwnedUniqueName};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::secrets::Table;

/// NetworkManager's name on the bus.
const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";

/// Where NetworkManager asks every agent it knows.
const AGENT: &str = "/org/freedesktop/NetworkManager/SecretAgent";

/// Where an agent makes itself known.
const AGENT_MANAGER: &str = "/org/freedesktop/NetworkManager/AgentManager";

/// The interface it is made known through.
const AGENT_MANAGER_INTERFACE: &str = "org.freedesktop.NetworkManager.AgentManager";

/// The name the keyring is known by: what NetworkManager allows one, three to
/// 255 letters, digits, dots, dashes and underscores.
pub const IDENTIFIER: &str = "org.atomos.vault";

/// A connection's settings as NetworkManager sends them, and its secrets as
/// it wants them back: by setting, then by key.
type Settings = HashMap<String, HashMap<String, OwnedValue>>;

/// What NetworkManager is told when it is not answered, by its own names.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.SecretAgent")]
enum Refusal {
    /// The bus's own failure.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The asker is not NetworkManager.
    PermissionDenied(String),
    /// The secret is not this agent's to give.
    NoSecrets(String),
    /// What it is asked to do, it does not do.
    Failed(String),
}

/// What answers: the open vault, the table of what it may answer, and who
/// NetworkManager is on the bus now -- nobody, while it is not there.
struct Agent {
    vault: Arc<Vault>,
    table: Table,
    network_manager: Arc<Mutex<Option<OwnedUniqueName>>>,
}

#[allow(clippy::needless_pass_by_value, clippy::unused_self)] // the interface's methods and arguments, as zbus hands them over
#[zbus::interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl Agent {
    /// The secrets of one setting of a connection: answered only to
    /// NetworkManager, only for a profile and setting the table names, and
    /// with that setting's secret alone.
    ///
    /// Asked again with `REQUEST_NEW` -- the secret given was refused -- it
    /// answers the same: the vault holds the one there is, and how often a
    /// refused password is tried again is NetworkManager's to say.
    fn get_secrets(
        &self,
        #[zbus(header)] header: Header<'_>,
        connection: Settings,
        connection_path: OwnedObjectPath,
        setting_name: String,
        hints: Vec<String>,
        flags: u32,
    ) -> Result<Settings, Refusal> {
        let _ = (connection_path, hints, flags);
        self.only_network_manager(&header)?;
        let uuid = connection
            .get("connection")
            .and_then(|identity| identity.get("uuid"))
            .and_then(|uuid| uuid.downcast_ref::<&str>().ok())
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
        // zbus's buffers on its way, which nothing here can wipe -- and is in
        // NetworkManager's memory afterwards anyway.
        let text = String::from_utf8(held.expose_secret().clone()).map_err(|_| {
            Refusal::Failed(format!("the vault entry {} is not text", secret.entry))
        })?;
        let value = OwnedValue::try_from(Value::from(text))
            .map_err(|error| Refusal::Failed(error.to_string()))?;
        eprintln!(
            "<6>atomos-keyring: NetworkManager was given the secret of {}, {setting_name}.{}",
            secret.network, secret.key
        );
        Ok(HashMap::from([(
            setting_name,
            HashMap::from([(secret.key.to_owned(), value)]),
        )]))
    }

    /// Nothing is waiting to be cancelled: every question is answered at once.
    fn cancel_get_secrets(&self, connection_path: OwnedObjectPath, setting_name: String) {
        let _ = (connection_path, setting_name);
    }

    /// Refused: the vault is written where the configuration is, not on the
    /// machine.
    fn save_secrets(
        &self,
        connection: Settings,
        connection_path: OwnedObjectPath,
    ) -> Result<(), Refusal> {
        let _ = (connection, connection_path);
        Err(Refusal::Failed(
            "the vault is written where the configuration is, not on the machine".to_owned(),
        ))
    }

    /// Refused, as saving is.
    fn delete_secrets(
        &self,
        connection: Settings,
        connection_path: OwnedObjectPath,
    ) -> Result<(), Refusal> {
        let _ = (connection, connection_path);
        Err(Refusal::Failed(
            "the vault is written where the configuration is, not on the machine".to_owned(),
        ))
    }
}

impl Agent {
    /// Whether the question came from the name NetworkManager holds now.
    fn only_network_manager(&self, header: &Header<'_>) -> Result<(), Refusal> {
        let network_manager = self
            .network_manager
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match (header.sender(), network_manager.as_ref()) {
            (Some(sender), Some(holder)) if sender.as_str() == holder.as_str() => Ok(()),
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
) -> zbus::Result<Infallible> {
    let network_manager = Arc::new(Mutex::new(None));
    let agent = Agent {
        vault,
        table,
        network_manager: Arc::clone(&network_manager),
    };
    let builder = match address {
        Some(address) => zbus::blocking::connection::Builder::address(address)?,
        None => zbus::blocking::connection::Builder::system()?,
    };
    let connection = builder.serve_at(AGENT, agent)?.build()?;
    let bus = zbus::blocking::fdo::DBusProxy::new(&connection)?;
    // Listened for before asking who holds the name now, so that nothing
    // that happens in between is missed.
    let changes = bus.receive_name_owner_changed_with_args(&[(0, NETWORK_MANAGER)])?;
    let holder = bus.get_name_owner(BusName::try_from(NETWORK_MANAGER)?).ok();
    arrived(&connection, &network_manager, holder, known);
    for change in changes {
        let holder = change
            .args()?
            .new_owner()
            .as_ref()
            .map(|name| OwnedUniqueName::from(name.to_owned()));
        arrived(&connection, &network_manager, holder, known);
    }
    Err(zbus::Error::Failure("the bus went away".to_owned()))
}

/// NetworkManager is `holder` now -- or nobody: answered as that, and made
/// known the keyring where it is somebody.
fn arrived(
    connection: &Connection,
    network_manager: &Mutex<Option<OwnedUniqueName>>,
    holder: Option<OwnedUniqueName>,
    known: &dyn Fn(),
) {
    let somebody = holder.is_some();
    *network_manager
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = holder;
    if !somebody {
        return;
    }
    match connection.call_method(
        Some(NETWORK_MANAGER),
        AGENT_MANAGER,
        Some(AGENT_MANAGER_INTERFACE),
        "RegisterWithCapabilities",
        &(IDENTIFIER, 0_u32),
    ) {
        Ok(_) => known(),
        // It may be going again already; whoever holds the name next is
        // asked as well.
        Err(error) => {
            eprintln!("<3>atomos-keyring: NetworkManager did not take the keyring: {error}");
        }
    }
}
