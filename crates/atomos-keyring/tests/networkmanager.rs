// SPDX-License-Identifier: Apache-2.0

//! The keyring on a bus of its own, asked by a NetworkManager of its own: the
//! secret agent's protocol from the other end, with no NetworkManager -- and
//! no machine's bus -- anywhere near.
//!
//! The bus is `dbus-daemon`, started for each test on a socket in a directory
//! of its own; the NetworkManager is a connection that holds the name and
//! answers `RegisterWithCapabilities`, as NetworkManager does, and asks
//! `GetSecrets`, as it does.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use atomos_keyring::networkmanager::{self, IDENTIFIER};
use atomos_keyring::secrets::{self, Table};
use atomos_vault::{Cost, Vault};
use secrecy::SecretBox;
use zbus::blocking::Connection;
use zbus::message::Header;
use zbus::zvariant::{ObjectPath, OwnedValue, Value};

/// The profiles' uuids, as the table names them.
const EXTERNAL: &str = "0f4e3c2a-1b2c-8d3e-9f40-112233445566";
const OFFICE: &str = "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff";
const BROKEN: &str = "0f4e3c2a-1b2c-8d3e-9f40-000000000000";

/// How long anything here is waited for.
const PATIENCE: Duration = Duration::from_secs(10);

/// A bus of the test's own, gone when the test is.
struct Bus {
    daemon: Child,
    directory: PathBuf,
    address: String,
}

impl Bus {
    fn start(name: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("atomos-keyring-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("a directory for the bus");
        let socket = directory.join("bus");
        let daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg(format!("--address=unix:path={}", socket.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("dbus-daemon: {error}"));
        let started = Instant::now();
        while !socket.exists() {
            assert!(started.elapsed() < PATIENCE, "the bus did not come up");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            daemon,
            directory,
            address: format!("unix:path={}", socket.display()),
        }
    }

    fn connect(&self) -> Connection {
        zbus::blocking::connection::Builder::address(self.address.as_str())
            .and_then(zbus::blocking::connection::Builder::build)
            .unwrap_or_else(|error| panic!("a connection to the bus: {error}"))
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// NetworkManager's agent manager, as much of it as an agent meets: who
/// registered, under which name.
struct AgentManager {
    registered: mpsc::Sender<(String, String)>,
}

#[allow(clippy::needless_pass_by_value)] // the interface's arguments, as zbus hands them over
#[zbus::interface(name = "org.freedesktop.NetworkManager.AgentManager")]
impl AgentManager {
    fn register_with_capabilities(
        &self,
        #[zbus(header)] header: Header<'_>,
        identifier: String,
        capabilities: u32,
    ) {
        assert_eq!(
            capabilities, 0,
            "an agent with no capabilities beyond secrets"
        );
        let sender = header.sender().map(ToString::to_string).unwrap_or_default();
        let _ = self.registered.send((sender, identifier));
    }
}

/// A NetworkManager on `bus`: the name held, the keyring manager served.
fn network_manager(bus: &Bus, registered: mpsc::Sender<(String, String)>) -> Connection {
    zbus::blocking::connection::Builder::address(bus.address.as_str())
        .and_then(|builder| {
            builder.serve_at(
                "/org/freedesktop/NetworkManager/AgentManager",
                AgentManager { registered },
            )
        })
        .and_then(|builder| builder.name("org.freedesktop.NetworkManager"))
        .and_then(zbus::blocking::connection::Builder::build)
        .unwrap_or_else(|error| panic!("a NetworkManager: {error}"))
}

/// A vault holding a PPPoE password, a WLAN's passphrase, and an entry that
/// is not text.
fn vault() -> Arc<Vault> {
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

/// The table beside the profiles of a machine with those three.
fn table() -> Table {
    secrets::read(&format!(
        "{EXTERNAL}\texternal\tpppoe\tpassword\tisp\n\
         {OFFICE}\toffice\t802-11-wireless-security\tpsk\toffice-wlan\n\
         {BROKEN}\tbroken\tpppoe\tpassword\tbinary\n"
    ))
    .expect("a table")
}

/// The keyring, answering on `bus` from its own thread; `known` is told each
/// time NetworkManager took it.
fn agent(bus: &Bus, known: mpsc::Sender<()>) {
    let address = bus.address.clone();
    std::thread::spawn(move || {
        let _ = networkmanager::answer(Some(&address), vault(), table(), &|| {
            let _ = known.send(());
        });
    });
}

/// What `asker` is answered when it asks the keyring at `agent` for the
/// `setting` secrets of the profile `uuid`.
fn ask(
    asker: &Connection,
    agent: &str,
    uuid: &str,
    setting: &str,
) -> Result<HashMap<String, HashMap<String, OwnedValue>>, String> {
    let connection: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::from([(
        "connection",
        HashMap::from([
            ("uuid", Value::from(uuid)),
            ("id", Value::from("a profile")),
        ]),
    )]);
    let path = ObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/1").expect("a path");
    asker
        .call_method(
            Some(agent),
            "/org/freedesktop/NetworkManager/SecretAgent",
            Some("org.freedesktop.NetworkManager.SecretAgent"),
            "GetSecrets",
            &(connection, path, setting, Vec::<String>::new(), 1_u32),
        )
        .map_err(|error| match error {
            zbus::Error::MethodError(name, ..) => name.to_string(),
            other => other.to_string(),
        })
        .and_then(|reply| {
            reply
                .body()
                .deserialize()
                .map_err(|error| error.to_string())
        })
}

/// The one secret an answer holds, as text.
fn secret(
    answer: &HashMap<String, HashMap<String, OwnedValue>>,
    setting: &str,
    key: &str,
) -> String {
    let value = answer
        .get(setting)
        .and_then(|keys| keys.get(key))
        .unwrap_or_else(|| panic!("no {setting}.{key} in {answer:?}"));
    value.downcast_ref::<&str>().map_or_else(
        |error| panic!("{setting}.{key} is not text: {error}"),
        str::to_owned,
    )
}

#[test]
fn network_manager_is_answered_for_the_secrets_the_table_names() {
    let bus = Bus::start("answered");
    let (known, taken) = mpsc::channel();
    agent(&bus, known);
    // The keyring is there before NetworkManager, as at boot: it waits.
    std::thread::sleep(Duration::from_millis(300));
    let (registered, registrations) = mpsc::channel();
    let nm = network_manager(&bus, registered);
    let (agent_name, identifier) = registrations
        .recv_timeout(PATIENCE)
        .expect("the keyring registers once NetworkManager is there");
    assert_eq!(identifier, IDENTIFIER);
    taken.recv_timeout(PATIENCE).expect("and says it was taken");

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
        ask(&nm, &agent_name, BROKEN, "pppoe").expect_err("not text"),
        "org.freedesktop.NetworkManager.SecretAgent.Failed"
    );

    // Saving and deleting are refused; cancelling has nothing to cancel.
    let path = ObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/1").expect("a path");
    let empty: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();
    for method in ["SaveSecrets", "DeleteSecrets"] {
        let error = nm
            .call_method(
                Some(agent_name.as_str()),
                "/org/freedesktop/NetworkManager/SecretAgent",
                Some("org.freedesktop.NetworkManager.SecretAgent"),
                method,
                &(&empty, &path),
            )
            .expect_err(method);
        assert!(
            matches!(&error, zbus::Error::MethodError(name, ..)
                if name.as_str() == "org.freedesktop.NetworkManager.SecretAgent.Failed"),
            "{method}: {error}"
        );
    }
    nm.call_method(
        Some(agent_name.as_str()),
        "/org/freedesktop/NetworkManager/SecretAgent",
        Some("org.freedesktop.NetworkManager.SecretAgent"),
        "CancelGetSecrets",
        &(&path, "pppoe"),
    )
    .expect("nothing to cancel");
}

#[test]
fn nobody_but_network_manager_is_answered() {
    let bus = Bus::start("stranger");
    let (known, _taken) = mpsc::channel();
    agent(&bus, known);
    let (registered, registrations) = mpsc::channel();
    let _nm = network_manager(&bus, registered);
    let (agent_name, _) = registrations
        .recv_timeout(PATIENCE)
        .expect("the keyring registers");
    let stranger = bus.connect();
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
    let (registered, registrations) = mpsc::channel();
    let first = network_manager(&bus, registered.clone());
    registrations
        .recv_timeout(PATIENCE)
        .expect("registered the first time");
    taken.recv_timeout(PATIENCE).expect("taken the first time");
    let gone = first.unique_name().map(ToString::to_string);
    drop(first);

    // Another NetworkManager -- a restart -- knows nothing of the keyring until
    // it registers again; the one that went is no longer answered.
    let second = network_manager(&bus, registered);
    let (agent_name, _) = registrations
        .recv_timeout(PATIENCE)
        .expect("registered again");
    taken.recv_timeout(PATIENCE).expect("taken again");
    assert_ne!(second.unique_name().map(ToString::to_string), gone);
    let answer = ask(&second, &agent_name, EXTERNAL, "pppoe").expect("the PPPoE password");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
}
