// SPDX-License-Identifier: Apache-2.0

//! The keyring on a bus of its own, asked by a NetworkManager of its own: the
//! secret agent's protocol from the other end, with no NetworkManager -- and
//! no machine's bus -- anywhere near.
//!
//! The bus is `dbus-daemon`, started for each test on a socket in a directory
//! of its own; the NetworkManager is a connection that holds the name and
//! answers `RegisterWithCapabilities`, as NetworkManager does, and asks
//! `GetSecrets`, as it does -- on the test's own thread, which waits on the
//! bus for the keyring to register before it asks.

mod common;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use atomos_cryptography::password::Cost;
use atomos_keyring::networkmanager::{self, IDENTIFIER};
use atomos_keyring::secrets::{self, Table};
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;
use dbus::Message;
use dbus::arg::{RefArg, Variant};
use dbus::blocking::LocalConnection;
use dbus::channel::{MatchingReceiver as _, Sender as _};
use dbus::message::MatchRule;
use secrecy::SecretBox;

use common::Bus;

/// The profiles' uuids, as the table names them.
const EXTERNAL: &str = "0f4e3c2a-1b2c-8d3e-9f40-112233445566";
const OFFICE: &str = "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff";
const BROKEN: &str = "0f4e3c2a-1b2c-8d3e-9f40-000000000000";
const GONE: &str = "0f4e3c2a-1b2c-8d3e-9f40-0000000000ff";

/// Where the keyring is asked, and what.
const AGENT: &str = "/org/freedesktop/NetworkManager/SecretAgent";
const AGENT_INTERFACE: &str = "org.freedesktop.NetworkManager.SecretAgent";

/// How long anything here is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// A NetworkManager on `bus`: the name held, and the agent manager as much
/// as an agent meets of it -- who registered, under which name.
struct NetworkManager {
    connection: LocalConnection,
    registered: Rc<RefCell<Vec<(String, String)>>>,
}

impl NetworkManager {
    fn start(bus: &Bus) -> Self {
        let connection = common::connected(&bus.address);
        connection
            .request_name("org.freedesktop.NetworkManager", false, true, true)
            .expect("the name");
        let registered = Rc::new(RefCell::new(Vec::new()));
        connection.start_receive(
            MatchRule::new_method_call()
                .with_path("/org/freedesktop/NetworkManager/AgentManager")
                .with_interface("org.freedesktop.NetworkManager.AgentManager"),
            {
                let registered = Rc::clone(&registered);
                Box::new(move |call: Message, connection| {
                    let (identifier, capabilities) = call
                        .read2::<String, u32>()
                        .expect("an identifier and capabilities");
                    assert_eq!(
                        capabilities, 0,
                        "an agent with no capabilities beyond secrets"
                    );
                    let sender = call.sender().map_or_default(|name| name.to_string());
                    registered.borrow_mut().push((sender, identifier));
                    let _ = connection.send(call.method_return());
                    true
                })
            },
        );
        Self {
            connection,
            registered,
        }
    }

    /// The next agent to register, by its name on the bus and the identifier
    /// it gave.
    fn registration(&self) -> (String, String) {
        let started = Instant::now();
        loop {
            if let Some(registered) = self.registered.borrow_mut().pop() {
                return registered;
            }
            assert!(started.elapsed() < PATIENCE, "the keyring did not register");
            self.connection
                .process(Duration::from_millis(100))
                .expect("the bus");
        }
    }
}
/// A vault holding a PPPoE password, a WLAN's passphrase, and an entry that
/// is not text.
fn vault_of_secrets() -> Arc<Vault> {
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    for (name, secret) in [
        ("isp", b"the ISP's password".to_vec()),
        ("office-wlan", b"a wireless passphrase".to_vec()),
        ("binary", vec![0xff, 0xfe]),
    ] {
        vault
            .put(name, &SecretBox::new(Box::new(secret)))
            .expect("an entry");
    }
    Arc::new(vault)
}

/// The table beside the profiles of a machine with those three -- and one
/// whose entry the vault does not hold.
fn secrets_table() -> Table {
    secrets::read(&format!(
        "{EXTERNAL}\texternal\tpppoe\tpassword\tisp\n\
         {OFFICE}\toffice\t802-11-wireless-security\tpsk\toffice-wlan\n\
         {BROKEN}\tbroken\tpppoe\tpassword\tbinary\n\
         {GONE}\tgone\tpppoe\tpassword\tno-such-entry\n"
    ))
    .expect("a table")
}

/// A monitor of `bus` for anybody asking it who holds a name: made before
/// whoever asks starts, so that the question cannot go by unseen.
struct Watching(dbus::channel::Channel);

impl Watching {
    fn who_holds(bus: &Bus) -> Self {
        let mut channel =
            dbus::channel::Channel::open_private(&bus.address).expect("a connection to the bus");
        channel.register().expect("on the bus");
        let monitor = Message::new_method_call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Monitoring",
            "BecomeMonitor",
        )
        .expect("a call")
        .append2(vec!["type='method_call',member='GetNameOwner'"], 0u32);
        channel
            .send_with_reply_and_block(monitor, PATIENCE)
            .expect("a monitor of the bus");
        Self(channel)
    }

    /// Until somebody has asked who holds `name`.
    fn asked(&self, name: &str) {
        let started = Instant::now();
        loop {
            while let Some(message) = self.0.pop_message() {
                if message.read1::<&str>().is_ok_and(|asked| asked == name) {
                    return;
                }
            }
            let left = PATIENCE
                .checked_sub(started.elapsed())
                .unwrap_or_else(|| panic!("nobody asked who holds {name}"));
            self.0.read_write(Some(left)).expect("the bus");
        }
    }
}

/// The keyring, answering on `bus` from its own thread; `known` is told each
/// time NetworkManager took it.
fn agent(bus: &Bus, known: mpsc::Sender<()>) {
    let address = bus.address.clone();
    std::thread::spawn(move || {
        let _ =
            networkmanager::answer(Some(&address), vault_of_secrets(), secrets_table(), &|| {
                let _ = known.send(());
            });
    });
}

/// The secrets of an answer: by setting, then by key.
type Secrets = HashMap<String, HashMap<String, Variant<String>>>;

/// A connection's settings as NetworkManager sends them: by setting, then by
/// key, each value as the bus carries it.
type Settings<'a> = HashMap<&'a str, HashMap<&'a str, Variant<Box<dyn RefArg>>>>;

/// What `asker` is answered when it asks the keyring at `agent` for the
/// `setting` secrets of the profile `uuid`: the secrets, or the error's name.
fn ask(asker: &LocalConnection, agent: &str, uuid: &str, setting: &str) -> Result<Secrets, String> {
    let text = |text: &str| Variant(Box::new(text.to_owned()) as Box<dyn RefArg>);
    let connection: Settings<'_> = HashMap::from([(
        "connection",
        HashMap::from([("uuid", text(uuid)), ("id", text("a profile"))]),
    )]);
    let path = dbus::Path::new("/org/freedesktop/NetworkManager/Settings/1").expect("a path");
    asker
        .with_proxy(agent, AGENT, PATIENCE)
        .method_call(
            AGENT_INTERFACE,
            "GetSecrets",
            (connection, path, setting, Vec::<String>::new(), 1_u32),
        )
        .map(|(answer,): (Secrets,)| answer)
        .map_err(|error: dbus::Error| error.name().unwrap_or_default().to_owned())
}

/// The one secret an answer holds, as text.
fn secret(answer: &Secrets, setting: &str, key: &str) -> String {
    answer
        .get(setting)
        .and_then(|keys| keys.get(key))
        .map_or_else(
            || panic!("no {setting}.{key} in {answer:?}"),
            |value| value.0.clone(),
        )
}

#[test]
fn network_manager_is_answered_for_the_secrets_the_table_names() {
    let bus = Bus::start("answered");
    let (known, taken) = mpsc::channel();
    // The keyring is there before NetworkManager, as at boot: it asked who
    // holds the name, nobody did, and it waits.
    let watching = Watching::who_holds(&bus);
    agent(&bus, known);
    watching.asked("org.freedesktop.NetworkManager");
    let nm = NetworkManager::start(&bus);
    let (agent_name, identifier) = nm.registration();
    assert_eq!(identifier, IDENTIFIER);
    taken.recv_timeout(PATIENCE).expect("and says it was taken");
    let nm = nm.connection;

    let answer = ask(&nm, &agent_name, EXTERNAL, "pppoe").expect("the PPPoE password");
    assert_eq!(answer.len(), 1, "that setting alone: {answer:?}");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
    let answer =
        ask(&nm, &agent_name, OFFICE, "802-11-wireless-security").expect("the wireless passphrase");
    assert_eq!(
        secret(&answer, "802-11-wireless-security", "psk"),
        "a wireless passphrase"
    );

    // What the table does not name is nobody's here.
    let no_secrets = "org.freedesktop.NetworkManager.SecretAgent.NoSecrets";
    assert_eq!(
        ask(&nm, &agent_name, EXTERNAL, "802-11-wireless-security").expect_err("not its setting"),
        no_secrets
    );
    assert_eq!(
        ask(
            &nm,
            &agent_name,
            "0f4e3c2a-1b2c-8d3e-9f40-ffffffffffff",
            "pppoe"
        )
        .expect_err("a profile the table does not name"),
        no_secrets
    );
    assert_eq!(
        ask(&nm, &agent_name, GONE, "pppoe").expect_err("no entry in the vault"),
        no_secrets
    );
    assert_eq!(
        ask(&nm, &agent_name, BROKEN, "pppoe").expect_err("not text"),
        "org.freedesktop.NetworkManager.SecretAgent.Failed"
    );
    // A connection with no uuid names no profile: nothing; a question that
    // is not the interface's is refused.
    let no_uuid: Settings<'_> = HashMap::from([(
        "connection",
        HashMap::from([(
            "id",
            Variant(Box::new("a profile".to_owned()) as Box<dyn RefArg>),
        )]),
    )]);
    let path = dbus::Path::new("/org/freedesktop/NetworkManager/Settings/1").expect("a path");
    let proxy = nm.with_proxy(agent_name.as_str(), AGENT, PATIENCE);
    let unnamed: Result<(Secrets,), dbus::Error> = proxy.method_call(
        AGENT_INTERFACE,
        "GetSecrets",
        (no_uuid, &path, "pppoe", Vec::<String>::new(), 1_u32),
    );
    assert_eq!(unnamed.expect_err("no uuid").name(), Some(no_secrets));
    let failed = "org.freedesktop.NetworkManager.SecretAgent.Failed";
    let malformed: Result<(Secrets,), dbus::Error> =
        proxy.method_call(AGENT_INTERFACE, "GetSecrets", ("pppoe",));
    assert_eq!(
        malformed.expect_err("not its arguments").name(),
        Some(failed)
    );
    let unknown: Result<(), dbus::Error> = proxy.method_call(AGENT_INTERFACE, "Forget", ());
    assert_eq!(unknown.expect_err("no such method").name(), Some(failed));

    // Saving and deleting are refused; cancelling has nothing to cancel.
    let empty: Settings<'_> = HashMap::new();
    for method in ["SaveSecrets", "DeleteSecrets"] {
        let refused: Result<(), dbus::Error> =
            proxy.method_call(AGENT_INTERFACE, method, (&empty, &path));
        let error = refused.expect_err(method);
        assert_eq!(
            error.name(),
            Some(failed),
            "{method}: {}",
            atomos_journal::said(&error)
        );
    }
    let cancelled: Result<(), dbus::Error> =
        proxy.method_call(AGENT_INTERFACE, "CancelGetSecrets", (&path, "pppoe"));
    cancelled.expect("nothing to cancel");
}

#[test]
fn nobody_but_network_manager_is_answered() {
    let bus = Bus::start("stranger");
    let (known, _taken) = mpsc::channel();
    agent(&bus, known);
    let nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    let stranger = common::connected(&bus.address);
    assert_eq!(
        ask(&stranger, &agent_name, EXTERNAL, "pppoe").expect_err("a stranger"),
        "org.freedesktop.NetworkManager.SecretAgent.PermissionDenied"
    );
}

#[test]
fn network_manager_coming_back_is_registered_with_again() {
    let bus = Bus::start("restarted");
    let (known, taken) = mpsc::channel();
    agent(&bus, known);
    let first = NetworkManager::start(&bus);
    first.registration();
    taken.recv_timeout(PATIENCE).expect("taken the first time");
    let gone = first.connection.unique_name().to_string();
    drop(first);

    // Another NetworkManager -- a restart -- knows nothing of the keyring until
    // it registers again; the one that went is no longer answered.
    let second = NetworkManager::start(&bus);
    let (agent_name, _) = second.registration();
    taken.recv_timeout(PATIENCE).expect("taken again");
    assert_ne!(second.connection.unique_name().to_string(), gone);
    let answer =
        ask(&second.connection, &agent_name, EXTERNAL, "pppoe").expect("the PPPoE password");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
}
