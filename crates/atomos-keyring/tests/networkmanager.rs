// SPDX-License-Identifier: Apache-2.0

//! The keyring on a bus of its own, asked by a NetworkManager of its own: the
//! secret agent's protocol from the other end, with no NetworkManager -- and
//! no machine's bus -- anywhere near.
//!
//! The bus is a system bus of atomos's own broker, started for each test on a
//! socket in a directory of its own, whose policy lets the test's
//! NetworkManager alone own NetworkManager's name, and every connection
//! watch it; the NetworkManager is a connection that holds the name and
//! answers `RegisterWithCapabilities`, as NetworkManager does, and asks
//! `GetSecrets`, as it does -- through atomos-dbus, on the test's own
//! thread, which waits on the bus for the keyring to register before it
//! asks.
//!
//! And the agent's end: the bus gone under it, said once and shown as the
//! unit's status, while the keyring's own socket goes on giving from the
//! same vault.
//!
//! And the pace of a `PPPoE` session (decision 0032, amended 2026-12-27):
//! held back once its password was given, let dial again at once where its
//! activation came up, and only after a wait that doubles where one after
//! another ended without coming up -- NetworkManager's word of each
//! activation's state, and nobody else's, followed.

mod common;
mod made;

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::password::Cost;
use atomos_dbus::connection::{Connection, Error, QUEUED_BYTES};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{ACCESS_DENIED, BUS, BUS_PATH, INTROSPECTABLE, MONITORING, PEER};
use atomos_dbus::value::{Array, Value};
use atomos_journal::message::keyring::{
    KEYRING_AGENT_BUS_ENDED, KEYRING_AGENT_NOT_TAKEN, KEYRING_AGENT_TAKEN,
    KEYRING_AGENT_WAITS_FOR_BUS, KEYRING_BUS_MESSAGES_LET_GO, KEYRING_DIAL_LET,
    KEYRING_DIAL_NOT_LET, KEYRING_NETWORK_SECRET_GIVEN,
};
use atomos_journal::notify::Told;
use atomos_journal::{Journal, Priority, Recorded, Recording, Sending};
use atomos_keyring::credentials;
use atomos_keyring::device_vault::{Place, Status};
use atomos_keyring::give::{self, Giver};
use atomos_keyring::issue::Issued;
use atomos_keyring::networkmanager::{self, IDENTIFIER, Secrets};
use atomos_keyring::secrets::{self, Table};
use atomos_keyring::state::Cause;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_pppoe::redial::{REFUSED_FIRST, REFUSED_LONGEST, SPREAD};
use atomos_secret::{Buffer, SecretBox};
use atomos_serving::Backoff;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;

use common::Bus;
use made::opened_or_made;

/// The name the test's NetworkManager holds.
const NETWORK_MANAGER: &str = "org.freedesktop.NetworkManager";

/// What NetworkManager's policy file adds to let it ask a secret agent --
/// a connection known by its unique name alone -- which it grants to
/// NetworkManager's user, root; the test's connections are all its own
/// user, so the default context's here, and the agent judges who asks.
/// And, the test's own, the two interfaces of the bus's that it asks the
/// agent outside the agent's: an image's bus refuses those calls before
/// they reach the keyring, whose own answers the tests read.
const SECRET_AGENTS: &str = r#"<busconfig>
  <policy context="default">
    <allow send_interface="org.freedesktop.NetworkManager.SecretAgent"/>
    <allow send_interface="org.freedesktop.DBus.Introspectable"/>
    <allow send_interface="org.freedesktop.DBus.Peer"/>
  </policy>
</busconfig>
"#;

/// The system bus, of the test's own, named after `topic`: its policy lets
/// the test alone own NetworkManager's name, as an image's lets
/// NetworkManager, and ask a secret agent ([`SECRET_AGENTS`]), and every
/// connection watch it (`BecomeMonitor`), as on a test image's -- for the
/// tests that watch who asks the bus what.
fn network_manager_s_bus(topic: &str) -> Bus {
    Bus::configured(
        topic,
        Configuration::system()
            .owning(NETWORK_MANAGER)
            .policy(SECRET_AGENTS)
            .monitored(),
    )
}

/// [`network_manager_s_bus`] with room for a flood of more than the keyring's
/// connection keeps while a call waits: eight times [`QUEUED_BYTES`], a lone
/// sender's quarter of it twice what the keyring keeps, where the images'
/// budget lets one sender fill no more than a quarter of 8 MiB, and
/// passes over the rest -- for the test of what the keyring does with a
/// flood all the same.
fn flooded_network_manager_s_bus(topic: &str) -> Bus {
    Bus::configured(
        topic,
        Configuration::system()
            .owning(NETWORK_MANAGER)
            .policy(SECRET_AGENTS)
            .monitored()
            .outbox_budget(8 * QUEUED_BYTES),
    )
}

/// The profiles' uuids, as the table names them.
const EXTERNAL: &str = "0f4e3c2a-1b2c-8d3e-9f40-112233445566";
const OFFICE: &str = "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff";
const BROKEN: &str = "0f4e3c2a-1b2c-8d3e-9f40-000000000000";
const GONE: &str = "0f4e3c2a-1b2c-8d3e-9f40-0000000000ff";
/// A `WireGuard` access's profile, with two foreign devices.
const TUNNEL: &str = "0f4e3c2a-1b2c-8d3e-9f40-ffeeddccbbaa";
/// A `WireGuard` access's profile with no foreign device: a site link's,
/// whose peers are atomos machines and keep no preshared key in the vault.
const LINKED: &str = "0f4e3c2a-1b2c-8d3e-9f40-ffeeddcc0001";
/// The foreign devices' public keys, one with a slash and a plus in it.
const PHONE: &str = "A/XkExx6MBEb8xo1qz06XPX6fpOQPIY9wPIPjPEHXwM=";
const ROAMING: &str = "oxWbvadMfZ9DItWGkShLdoHDV6eu+piFrTkatnUOFG4=";

/// Where the keyring is asked, and what.
const AGENT: &str = "/org/freedesktop/NetworkManager/SecretAgent";
const AGENT_INTERFACE: ReverseDomainName =
    freedesktop("org.freedesktop.NetworkManager.SecretAgent");

/// The secret agent's errors, by their names on the bus.
const NO_SECRETS: &str = "org.freedesktop.NetworkManager.SecretAgent.NoSecrets";
const FAILED: &str = "org.freedesktop.NetworkManager.SecretAgent.Failed";
const PERMISSION_DENIED: &str = "org.freedesktop.NetworkManager.SecretAgent.PermissionDenied";

/// How long anything here is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// `name`, one of freedesktop.org's: NetworkManager's and the bus's.
const fn freedesktop(name: &'static str) -> ReverseDomainName {
    ReverseDomainName::standard(Standard::FreeDesktop, name)
}

/// A NetworkManager on `bus`: the name held, and the agent manager as much
/// as an agent meets of it.
struct NetworkManager {
    connection: Connection,
    /// What the keyring last wrote back of the PPPoE session's profile it
    /// let dial: its settings, and `Update2`'s flags.
    updated: Option<(Value, u32)>,
    /// Whether the keyring, taken, lets the PPPoE sessions dial: where its
    /// vault is open.
    dials: bool,
    /// Its activations, by path, the uuid of their profile and their state.
    activations: Vec<(String, String, u32)>,
    /// The PPPoE session's `connection.autoconnect` in its memory.
    autoconnect: bool,
    /// The method or property it refuses to answer, where one.
    refusing: Option<&'static str>,
}

impl NetworkManager {
    fn start(bus: &Bus) -> Self {
        let mut connection = common::connected(bus.address());
        // Replacing whoever holds it, and not queued: the primary owner.
        assert_eq!(
            connection
                .request_name(
                    ReverseDomainName::standard(Standard::FreeDesktop, NETWORK_MANAGER),
                    2 | 4,
                    PATIENCE,
                )
                .expect("the name"),
            1
        );
        Self {
            connection,
            updated: None,
            dials: true,
            activations: Vec::new(),
            autoconnect: false,
            refusing: None,
        }
    }

    /// One on `bus` for a keyring whose vault is shut: taken, it lets no
    /// session dial.
    fn start_for_a_shut_vault(bus: &Bus) -> Self {
        Self {
            dials: false,
            ..Self::start(bus)
        }
    }

    /// The next agent to register: by its name on the bus and the
    /// identifier it gave, answered as `answer` makes the answer to it.
    fn registration_answered(
        &mut self,
        answer: impl Fn(&Message) -> Option<Message>,
    ) -> (String, String) {
        loop {
            let call = self
                .connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the keyring registers");
            let registers = call.kind() == Kind::MethodCall
                && call
                    .path()
                    .is_some_and(|path| *path == "/org/freedesktop/NetworkManager/AgentManager")
                && call.interface().is_some_and(|interface| {
                    *interface == "org.freedesktop.NetworkManager.AgentManager"
                })
                && call
                    .member()
                    .is_some_and(|member| *member == "RegisterWithCapabilities");
            if !registers {
                continue;
            }
            let [identifier, capabilities] = call.body().expect("its body") else {
                panic!(
                    "an identifier and capabilities: {:?}",
                    call.body().expect("its body")
                );
            };
            assert_eq!(
                capabilities.uint32(),
                Some(0),
                "an agent with no capabilities beyond secrets"
            );
            let answered = answer(&call);
            if let Some(answered) = &answered {
                self.connection.send(answered, PATIENCE).expect("answered");
            }
            // Taken, the keyring lets each PPPoE session the table names
            // dial: asked for here as NetworkManager is asked.
            if self.dials && answered.is_some_and(|answered| answered.kind() == Kind::MethodReturn)
            {
                self.updated = Some(self.sessions_let_dial());
            }
            return (
                call.sender().map(ToString::to_string).expect("a sender"),
                identifier.string().expect("an identifier").to_owned(),
            );
        }
    }

    /// The keyring's letting the PPPoE sessions of [`secrets_table`] dial,
    /// or holding them back, answered as NetworkManager answers it: the
    /// profile of [`EXTERNAL`] found, its settings read, and written back
    /// -- the others, of no profile this NetworkManager holds, refused as it
    /// refuses them. What the keyring wrote back, once it did: its settings
    /// and flags.
    fn sessions_let_dial(&mut self) -> (Value, u32) {
        loop {
            let call = self
                .connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the keyring lets the sessions dial");
            if let Some(written) = self.serve(&call) {
                return written;
            }
        }
    }

    /// `call` of the keyring's answered as NetworkManager answers it: a
    /// profile looked up, read and written back -- what was written, its
    /// settings and flags, returned -- and the activations and their
    /// profiles' uuids asked for; refused where it asks for what
    /// [`Self::refusing`] names. Anything but a call is let be.
    fn serve(&mut self, call: &Message) -> Option<(Value, u32)> {
        if call.kind() != Kind::MethodCall {
            return None;
        }
        let body = call.body().expect("its body").to_vec();
        let member = call.member().map_or_else(String::new, ToString::to_string);
        let path = call.path().map_or_else(String::new, ToString::to_string);
        let answered = |values: Vec<Value>| {
            Message::method_return(call)
                .and_then(|answer| answer.with_body(values))
                .expect("an answer")
        };
        let asked = match (member.as_str(), &body[..]) {
            ("Get", [_, property]) => property.string().map(ToOwned::to_owned),
            _ => Some(member.clone()),
        };
        let mut written = None;
        let answer = match (member.as_str(), &body[..]) {
            _ if asked
                .as_deref()
                .is_some_and(|asked| self.refusing == Some(asked)) =>
            {
                Message::error(call, ACCESS_DENIED, "refused").expect("a refusal")
            }
            ("GetConnectionByUuid", [uuid]) if uuid.string() == Some(EXTERNAL) => {
                answered(vec![profile()])
            }
            ("GetConnectionByUuid", [_]) => Message::error(
                call,
                freedesktop("org.freedesktop.NetworkManager.Settings.InvalidConnection"),
                "No connection with the UUID was found.",
            )
            .expect("a refusal"),
            ("GetSettings", []) => {
                assert_eq!(
                    Some(path.as_str()),
                    profile().string_or_path(),
                    "the profile found"
                );
                answered(vec![session_settings(self.autoconnect)])
            }
            ("Update2", [settings, flags, _]) => {
                self.autoconnect = autoconnect_of(settings);
                written = Some((settings.clone(), flags.uint32().expect("flags of a number")));
                answered(vec![Array::variant_dictionary(Vec::new()).into()])
            }
            ("Get", [interface, property]) => {
                let value: Value = match (interface.string(), property.string()) {
                    (Some("org.freedesktop.NetworkManager"), Some("ActiveConnections")) => {
                        let paths = self
                            .activations
                            .iter()
                            .map(|(path, _, _)| ObjectPath::read(path).expect("a path").into())
                            .collect();
                        Array::new(Type::ObjectPath, paths).expect("paths").into()
                    }
                    (Some("org.freedesktop.NetworkManager.Connection.Active"), Some(property)) => {
                        let (_, uuid, state) = self
                            .activations
                            .iter()
                            .find(|(activation, _, _)| *activation == path)
                            .expect("an activation of this NetworkManager's");
                        match property {
                            "Uuid" => uuid.as_str().into(),
                            "State" => (*state).into(),
                            _ => panic!("not a property of an activation asked here: {property}"),
                        }
                    }
                    _ => panic!("not a property NetworkManager is asked here: {body:?}"),
                };
                answered(vec![Value::Variant(Box::new(value))])
            }
            _ => panic!("not a question NetworkManager answers here: {member} {body:?}"),
        };
        self.connection.send(&answer, PATIENCE).expect("answered");
        written
    }

    /// [`EXTERNAL`]'s PPPoE password asked of the keyring at `agent`, as
    /// NetworkManager asks it while its activation `activation` waits for
    /// it -- the activation known from now on --, the keyring's questions
    /// meanwhile answered: the password, or the error's name.
    fn asked_for_the_session(&mut self, agent: &str, activation: &str) -> Result<Value, String> {
        let serial = self.asking(agent, activation);
        loop {
            let message = self
                .connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the keyring answers");
            if message.reply_serial() == Some(serial) {
                return match message.kind() {
                    Kind::MethodReturn => Ok(message.body().expect("its body")[0].clone()),
                    _ => Err(message
                        .error_name()
                        .map_or_else(String::new, ToString::to_string)),
                };
            }
            assert_eq!(
                self.serve(&message),
                None,
                "nothing written before the answer"
            );
        }
    }

    /// [`Self::asked_for_the_session`]'s question sent, and not waited on:
    /// its serial.
    fn asking(&mut self, agent: &str, activation: &str) -> NonZeroU32 {
        self.activations
            .push((activation.to_owned(), EXTERNAL.to_owned(), ACTIVATING));
        let hints = Array::new(Type::String, Vec::new()).expect("no hints");
        let call = get_secrets(
            agent,
            vec![
                settings(Some(EXTERNAL)),
                profile(),
                "pppoe".into(),
                hints.into(),
                1_u32.into(),
            ],
        );
        self.connection.send(&call, PATIENCE).expect("asked")
    }

    /// The keyring's next call, of `member`, answered as [`Self::serve`]
    /// answers it, writing nothing.
    fn served(&mut self, member: &str) {
        let call = self.next_call();
        assert_eq!(
            call.member().map(ToString::to_string).as_deref(),
            Some(member)
        );
        assert_eq!(self.serve(&call), None, "nothing written");
    }

    /// The keyring's next call to NetworkManager, whatever else came first
    /// let be.
    fn next_call(&mut self) -> Message {
        loop {
            let message = self
                .connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the keyring asks");
            if message.kind() == Kind::MethodCall {
                return message;
            }
        }
    }

    /// The activation at `path` said to be in `state` now, as
    /// NetworkManager says it: `StateChanged` of its interface, with a
    /// reason.
    fn activation_is(&mut self, path: &str, state: u32) {
        for activation in &mut self.activations {
            if activation.0 == path {
                activation.2 = state;
            }
        }
        state_changed(&mut self.connection, path, state);
    }

    /// What the keyring writes next of the PPPoE session's
    /// `connection.autoconnect`, and how long it took to.
    fn written_next(&mut self) -> (bool, Duration) {
        let asked = Instant::now();
        let (settings, flags) = self.sessions_let_dial();
        assert_eq!(flags, 0x2, "in NetworkManager's memory alone");
        (autoconnect_of(&settings), asked.elapsed())
    }

    /// The next agent to register, taken.
    fn registration(&mut self) -> (String, String) {
        self.registration_answered(|call| Some(Message::method_return(call).expect("an answer")))
    }
}

/// The `connection.autoconnect` written in `settings`, `a{sa{sv}}`.
fn autoconnect_of(settings: &Value) -> bool {
    settings
        .array()
        .and_then(|settings| settings.entry("connection"))
        .and_then(Value::array)
        .and_then(|identity| identity.entry("autoconnect"))
        .and_then(Value::variant)
        .and_then(Value::boolean)
        .expect("connection.autoconnect written")
}

/// An activation's state, as NetworkManager's `StateChanged` of it says
/// it: under way, activated, and ended.
const ACTIVATING: u32 = 1;
const ACTIVATED: u32 = 2;
const DEACTIVATED: u32 = 4;

/// `StateChanged` of the activation at `path`, in `state`, sent on `on`.
fn state_changed(on: &mut Connection, path: &str, state: u32) {
    let signal = Message::signal(
        path,
        freedesktop("org.freedesktop.NetworkManager.Connection.Active"),
        "StateChanged",
    )
    .and_then(|signal| signal.with_body(vec![state.into(), 1_u32.into()]))
    .expect("a signal");
    on.send(&signal, PATIENCE).expect("said");
}

/// A vault holding a PPPoE password, a WLAN's passphrase, two `WireGuard`
/// accesses' private keys and one's two devices' preshared keys, and an
/// entry that is not text.
fn vault_of_secrets() -> Arc<Vault> {
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    for (name, secret) in [
        ("isp", b"the ISP's password".to_vec()),
        ("office-wlan", b"a wireless passphrase".to_vec()),
        ("binary", vec![0xff, 0xfe]),
        ("wireguard_vpn", b"the access's private key".to_vec()),
        ("wireguard_site", b"the link's private key".to_vec()),
        (
            "wireguard_preshared_vpn_phone",
            b"the phone's preshared key".to_vec(),
        ),
        (
            "wireguard_preshared_vpn_roaming",
            b"the laptop's preshared key".to_vec(),
        ),
    ] {
        vault.put(name, &Buffer::from(secret)).expect("an entry");
    }
    Arc::new(vault)
}

/// The table beside the profiles of a machine with those -- and one whose
/// entry the vault does not hold.
fn secrets_table() -> Table {
    secrets::read(&format!(
        "{EXTERNAL}\texternal\tpppoe\tpassword\tisp\n\
         {OFFICE}\toffice\t802-11-wireless-security\tpsk\toffice-wlan\n\
         {BROKEN}\tbroken\tpppoe\tpassword\tbinary\n\
         {GONE}\tgone\tpppoe\tpassword\tno-such-entry\n\
         {LINKED}\tsite\twireguard\tprivate-key\twireguard_site\n\
         {TUNNEL}\tvpn\twireguard\tprivate-key\twireguard_vpn\n\
         {TUNNEL}\tvpn\twireguard-peer.{PHONE}\tpreshared-key\twireguard_preshared_vpn_phone\n\
         {TUNNEL}\tvpn\twireguard-peer.{ROAMING}\tpreshared-key\t\
         wireguard_preshared_vpn_roaming\n"
    ))
    .expect("a table")
}

/// A monitor of `bus` for anybody asking it who holds a name: made before
/// whoever asks starts, so that the question cannot go by unseen.
struct Watching(Connection);

impl Watching {
    fn who_holds(bus: &Bus) -> Self {
        let mut connection = common::connected(bus.address());
        let rules = Array::new(
            Type::String,
            vec!["type='method_call',member='GetNameOwner'".into()],
        )
        .expect("rules");
        let monitor = Message::method_call(BUS_PATH, "BecomeMonitor")
            .and_then(|call| call.with_interface(MONITORING))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![rules.into(), 0_u32.into()]))
            .expect("a call");
        connection
            .call(&monitor, PATIENCE)
            .expect("a monitor of the bus");
        Self(connection)
    }

    /// Until somebody has asked who holds `name`.
    fn asked(&mut self, name: &str) {
        loop {
            let message = self
                .0
                .receive(PATIENCE)
                .expect("the bus")
                .unwrap_or_else(|| panic!("nobody asked who holds {name}"));
            if message
                .body()
                .expect("its body")
                .first()
                .and_then(Value::string)
                == Some(name)
            {
                return;
            }
        }
    }
}

/// The one rule's waits after a refused session (quirk Q-11), as atomos
/// waits them out.
const REFUSED: Backoff = Backoff::new(REFUSED_FIRST, REFUSED_LONGEST).spread(SPREAD);

/// The keyring, answering on `bus` from its own thread from the open vault,
/// a refused session waited out as atomos waits it out; `known` is told each
/// status it gives, once NetworkManager took it. What ended it, once it
/// ended.
fn agent(bus: &Bus, known: mpsc::Sender<String>) -> JoinHandle<Error> {
    pacing(bus, known, REFUSED)
}

/// [`agent`], a refused session waited out by `refused`.
fn pacing(bus: &Bus, known: mpsc::Sender<String>, refused: Backoff) -> JoinHandle<Error> {
    answering(bus, known, Secrets::Open(vault_of_secrets()), refused)
}

/// [`agent`], answering from `secrets`, a refused session waited out by
/// `refused`.
fn answering(
    bus: &Bus,
    known: mpsc::Sender<String>,
    secrets: Secrets,
    refused: Backoff,
) -> JoinHandle<Error> {
    heard_pacing(bus, known, (secrets, refused), Recording::default())
}

/// [`agent`], answering from `secrets` and saying what it says into
/// `heard`.
fn heard_agent(
    bus: &Bus,
    known: mpsc::Sender<String>,
    secrets: Secrets,
    heard: impl Journal + Send + 'static,
) -> JoinHandle<Error> {
    heard_pacing(bus, known, (secrets, REFUSED), heard)
}

/// [`agent`], answering from `secrets`, a refused session waited out by
/// `refused`, and saying what it says into `heard`.
fn heard_pacing(
    bus: &Bus,
    known: mpsc::Sender<String>,
    (secrets, refused): (Secrets, Backoff),
    mut heard: impl Journal + Send + 'static,
) -> JoinHandle<Error> {
    let address = bus.address().to_owned();
    std::thread::spawn(move || {
        let Err(ended) = networkmanager::answer(
            Some(&address),
            secrets,
            secrets_table(),
            refused,
            (&mut || {}, &mut |status| {
                let _ = known.send(status.to_owned());
            }),
            &mut heard,
        );
        ended
    })
}

/// The `GetSecrets` call of `body` to the keyring at `agent`.
fn get_secrets(agent: &str, body: Vec<Value>) -> Message {
    Message::method_call(AGENT, "GetSecrets")
        .and_then(|call| call.with_interface(AGENT_INTERFACE))
        .and_then(|call| call.with_destination(agent))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// A connection's settings as NetworkManager sends them, a{sa{sv}}: its
/// identity, `id` and -- where there is one -- `uuid`.
fn settings(uuid: Option<&str>) -> Value {
    let mut identity = vec![("id".into(), Value::Variant(Box::new("a profile".into())))];
    if let Some(uuid) = uuid {
        identity.push(("uuid".into(), Value::Variant(Box::new(uuid.into()))));
    }
    let identity =
        Value::from(Array::dictionary(Type::String, Type::Variant, identity).expect("an identity"));
    Array::dictionary(
        Type::String,
        identity.type_of(),
        vec![("connection".into(), identity)],
    )
    .expect("settings")
    .into()
}

/// The settings of [`EXTERNAL`]'s profile, a PPPoE session's, as
/// `GetSettings` answers them: its identity, `autoconnect` as given, and
/// its `pppoe` setting -- the password left to an agent.
fn session_settings(autoconnect: bool) -> Value {
    let keys = |entries: Vec<(&str, Value)>| {
        Value::from(Array::variant_dictionary(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        ))
    };
    let identity = keys(vec![
        ("id", "external".into()),
        ("uuid", EXTERNAL.into()),
        ("type", "pppoe".into()),
        ("autoconnect", autoconnect.into()),
        ("autoconnect-retries", 0_i32.into()),
    ]);
    let pppoe = keys(vec![
        ("parent", "external_port".into()),
        ("username", "office@isp.example".into()),
        ("password-flags", 1_u32.into()),
    ]);
    Array::dictionary(
        Type::String,
        identity.type_of(),
        vec![("connection".into(), identity), ("pppoe".into(), pppoe)],
    )
    .expect("settings")
    .into()
}

/// An activation's path, as NetworkManager names it.
const ACTIVATION: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";

/// The profile's path, as NetworkManager names it.
fn profile() -> Value {
    ObjectPath::read("/org/freedesktop/NetworkManager/Settings/1")
        .expect("a path")
        .into()
}

/// What `asker` is answered when it asks the keyring at `agent` for the
/// `setting` secrets of the profile `uuid`: the secrets, by setting and
/// then by key -- or the error's name.
fn ask(asker: &mut Connection, agent: &str, uuid: &str, setting: &str) -> Result<Value, String> {
    let hints = Array::new(Type::String, Vec::new()).expect("no hints");
    let call = get_secrets(
        agent,
        vec![
            settings(Some(uuid)),
            profile(),
            setting.into(),
            hints.into(),
            1_u32.into(),
        ],
    );
    called(asker, &call).map(|answer| answer.body().expect("its body")[0].clone())
}

/// What `asker` is answered to `call`: the answer, or the error's name.
fn called(asker: &mut Connection, call: &Message) -> Result<Message, String> {
    asker.call(call, PATIENCE).map_err(|error| match error {
        Error::Refused { name, .. } => name,
        other => panic!("an answer: {}", atomos_error::said(&other)),
    })
}

/// The one secret an answer holds, as text.
fn secret(answer: &Value, setting: &str, key: &str) -> String {
    answer
        .array()
        .and_then(|settings| settings.entry(setting))
        .and_then(Value::array)
        .and_then(|keys| keys.entry(key))
        .and_then(Value::variant)
        .and_then(Value::string)
        .map_or_else(
            || panic!("no {setting}.{key} in {answer:?}"),
            ToOwned::to_owned,
        )
}

/// The preshared keys a `wireguard` answer holds, by each peer's public
/// key: its `peers`, `aa{sv}`.
fn preshared(answer: &Value) -> BTreeMap<String, String> {
    let peers = answer
        .array()
        .and_then(|settings| settings.entry("wireguard"))
        .and_then(Value::array)
        .and_then(|keys| keys.entry("peers"))
        .and_then(Value::variant)
        .and_then(Value::array)
        .unwrap_or_else(|| panic!("no wireguard.peers in {answer:?}"));
    peers
        .items()
        .iter()
        .map(|peer| {
            let text = |key: &str| {
                peer.array()
                    .and_then(|keys| keys.entry(key))
                    .and_then(Value::variant)
                    .and_then(Value::string)
                    .map_or_else(|| panic!("no {key} in {peer:?}"), ToOwned::to_owned)
            };
            (text("public-key"), text("preshared-key"))
        })
        .collect()
}

/// The call of `member` with `body` on the agent's interface, or on
/// `interface`, to the keyring at `agent`.
fn agent_call(
    agent: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Message {
    Message::method_call(AGENT, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(agent))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The `WireGuard` access's secrets, as `nm` asks the keyring at `agent`
/// for them: its private key, and each foreign device's preshared key in
/// `peers` -- by its public key, as NetworkManager matches it to the peer
/// its profile writes (decision 0066).
fn the_access_is_answered_with_its_peers_preshared_keys(nm: &mut Connection, agent: &str) {
    let answer = ask(nm, agent, TUNNEL, "wireguard").expect("the access's secrets");
    assert_eq!(
        secret(&answer, "wireguard", "private-key"),
        "the access's private key"
    );
    assert_eq!(
        preshared(&answer),
        [
            (PHONE.to_owned(), "the phone's preshared key".to_owned()),
            (ROAMING.to_owned(), "the laptop's preshared key".to_owned()),
        ]
        .into_iter()
        .collect::<BTreeMap<_, _>>(),
        "{answer:?}"
    );
    // An access with no foreign device is answered its private key alone,
    // and no `peers`: its peers are atomos machines, whose preshared key no
    // vault keeps (D-20261222-2218).
    let linked = ask(nm, agent, LINKED, "wireguard").expect("the link's secrets");
    assert_eq!(
        secret(&linked, "wireguard", "private-key"),
        "the link's private key"
    );
    assert_eq!(
        linked
            .array()
            .and_then(|settings| settings.entry("wireguard"))
            .and_then(Value::array)
            .map(|keys| keys.items().len()),
        Some(1),
        "the private key alone: {linked:?}"
    );
}

/// Each secret the keyring gave, said in `said` as an audit record that
/// names the network and the setting, in the order asked -- never the
/// secret.
fn secrets_given_said_by_their_network_and_setting(said: &Recording) {
    let given = said.of(&KEYRING_NETWORK_SECRET_GIVEN);
    for (record, (network, setting)) in given.iter().zip([
        ("external", "pppoe.password"),
        ("office", "802-11-wireless-security.psk"),
        ("vpn", "wireguard.private-key"),
        ("vpn", &format!("wireguard-peer.{PHONE}.preshared-key")),
        ("vpn", &format!("wireguard-peer.{ROAMING}.preshared-key")),
        ("site", "wireguard.private-key"),
    ]) {
        assert_eq!(record.priority, Priority::Info);
        assert!(record.audit, "{record:?}");
        // The network and the setting first: what the claim
        // `networks:secret_from_vault` finds; never the secret.
        assert!(
            record.text.starts_with(&format!("{network}, {setting}: ")),
            "{record:?}"
        );
        assert!(
            ["the ISP's", "a wireless", "private key", "preshared key"]
                .iter()
                .all(|secret| !record.text.contains(secret)),
            "{record:?}"
        );
    }
}

#[test]
fn network_manager_is_answered_for_the_secrets_the_table_names() {
    let bus = network_manager_s_bus("answered");
    let (known, taken) = mpsc::channel();
    // The keyring is there before NetworkManager, as at boot: it asked who
    // holds the name, nobody did, and it waits.
    let mut watching = Watching::who_holds(&bus);
    let (sender, heard) = mpsc::channel::<Recorded>();
    heard_agent(
        &bus,
        known,
        Secrets::Open(vault_of_secrets()),
        Sending(sender),
    );
    watching.asked(NETWORK_MANAGER);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, identifier) = nm.registration();
    assert_eq!(identifier, IDENTIFIER.word());
    taken.recv_timeout(PATIENCE).expect("and says it was taken");
    // Taken, it let the PPPoE session dial whose profile NetworkManager
    // holds -- `connection.autoconnect` on, in NetworkManager's memory
    // alone (`NM_SETTINGS_UPDATE2_FLAG_IN_MEMORY`), and every other key as
    // it was -- having said the two it does not hold.
    assert_eq!(nm.updated, Some((session_settings(true), 0x2)));

    let answer = nm
        .asked_for_the_session(&agent_name, ACTIVATION)
        .expect("the PPPoE password");
    assert_eq!(
        answer.array().map(|settings| settings.items().len()),
        Some(1),
        "that setting alone: {answer:?}"
    );
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
    // Given, the session is held back until its activation ended.
    assert!(!nm.written_next().0, "held back");
    let mut nm = nm.connection;
    let answer = ask(&mut nm, &agent_name, OFFICE, "802-11-wireless-security")
        .expect("the wireless passphrase");
    assert_eq!(
        secret(&answer, "802-11-wireless-security", "psk"),
        "a wireless passphrase"
    );
    the_access_is_answered_with_its_peers_preshared_keys(&mut nm, &agent_name);

    // What the table does not name is nobody's here.
    assert_eq!(
        ask(&mut nm, &agent_name, EXTERNAL, "802-11-wireless-security")
            .expect_err("not its setting"),
        NO_SECRETS
    );
    assert_eq!(
        ask(
            &mut nm,
            &agent_name,
            "0f4e3c2a-1b2c-8d3e-9f40-ffffffffffff",
            "pppoe"
        )
        .expect_err("a profile the table does not name"),
        NO_SECRETS
    );
    assert_eq!(
        ask(&mut nm, &agent_name, GONE, "pppoe").expect_err("no entry in the vault"),
        NO_SECRETS
    );
    assert_eq!(
        ask(&mut nm, &agent_name, BROKEN, "pppoe").expect_err("not text"),
        FAILED
    );
    // Said, in the table's order: the two sessions of no profile this
    // NetworkManager holds not let dial, the one it holds let dial, and
    // each secret given as an audit record that names the network and the
    // setting, never the secret; nothing of what was refused.
    let said = Recording {
        entries: heard.try_iter().collect(),
    };
    assert_eq!(
        said.said(),
        [
            KEYRING_AGENT_TAKEN.id,
            KEYRING_DIAL_NOT_LET.id,
            KEYRING_DIAL_NOT_LET.id,
            KEYRING_DIAL_LET.id,
            KEYRING_NETWORK_SECRET_GIVEN.id,
            KEYRING_NETWORK_SECRET_GIVEN.id,
            KEYRING_NETWORK_SECRET_GIVEN.id,
            KEYRING_NETWORK_SECRET_GIVEN.id,
            KEYRING_NETWORK_SECRET_GIVEN.id,
            KEYRING_NETWORK_SECRET_GIVEN.id
        ],
        "{said:?}"
    );
    for (record, network) in said
        .of(&KEYRING_DIAL_NOT_LET)
        .iter()
        .zip(["broken", "gone"])
    {
        assert_eq!(record.priority, Priority::Error);
        assert!(
            record.text.starts_with(&format!("{network}: ")),
            "{record:?}"
        );
    }
    // The network's name first, after the message's on the keyring's
    // stream: what the claim `networks:pppoe_dials_with_its_password` finds.
    let dialled = &said.of(&KEYRING_DIAL_LET)[0];
    assert_eq!(dialled.priority, Priority::Info);
    assert!(dialled.text.starts_with("external: "), "{dialled:?}");
    secrets_given_said_by_their_network_and_setting(&said);
}

/// Why a vault its TPM opens stays shut at a start: no seal on the boot set
/// that its TPM opens, as the keyring says it.
fn shut_by_its_tpm() -> Cause {
    Cause::Unsealed("no ESP of the boot set keeps a seal this TPM opens".to_owned())
}

/// Requirement: Q-499 and roadmap M7.34 -- where the vault did not open,
/// the keyring still makes itself known and answers NetworkManager at
/// once, for every network the table names, that it has no secret and
/// why, so that exactly the networks needing a secret stay down -- and
/// lets no `PPPoE` session dial, which would be refused and dialled again
/// without end (the QEMU run of 2026-12-28: 967 sessions in 290 s). Technique:
/// state transition (the shut vault) over the questions the open vault
/// answers. Oracle: the secret agent's `NoSecrets` error, carrying the
/// cause.
#[test]
fn a_shut_vault_answers_network_manager_at_once_that_it_has_no_secret_and_why() {
    let bus = network_manager_s_bus("shut");
    let (known, taken) = mpsc::channel();
    answering(&bus, known, Secrets::Shut(shut_by_its_tpm()), REFUSED);
    let mut nm = NetworkManager::start_for_a_shut_vault(&bus);
    let (agent_name, _) = nm.registration();
    taken.recv_timeout(PATIENCE).expect("taken");
    let mut nm = nm.connection;
    for (uuid, setting) in [(EXTERNAL, "pppoe"), (OFFICE, "802-11-wireless-security")] {
        let hints = Array::new(Type::String, Vec::new()).expect("no hints");
        let call = get_secrets(
            &agent_name,
            vec![
                settings(Some(uuid)),
                profile(),
                setting.into(),
                hints.into(),
                1_u32.into(),
            ],
        );
        match nm.call(&call, PATIENCE) {
            Err(Error::Refused { name, text }) => {
                assert_eq!(name, NO_SECRETS);
                assert!(
                    text.contains("the vault is not open at this start"),
                    "{text}"
                );
                assert!(text.contains(&shut_by_its_tpm().to_string()), "{text}");
            }
            other => panic!("{setting}: refused, not {other:?}"),
        }
    }
    // Nor does it let a session dial whose password it cannot give, which
    // its provider would refuse and NetworkManager dial again without end:
    // it answers in turn, and would have asked for the profile before it
    // answered the questions above.
    while let Some(message) = nm.receive(Duration::ZERO).expect("the bus") {
        assert_ne!(
            message.kind(),
            Kind::MethodCall,
            "NetworkManager asked {:?}",
            message.member()
        );
    }
}

#[test]
fn questions_the_agent_does_not_answer_are_refused_by_name() {
    let bus = network_manager_s_bus("refusals");
    let (known, _taken) = mpsc::channel();
    agent(&bus, known);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    let mut nm = nm.connection;
    // A connection with no uuid names no profile: nothing; a question that
    // is not the interface's is refused.
    let hints = || Value::from(Array::new(Type::String, Vec::new()).expect("no hints"));
    let unnamed = get_secrets(
        &agent_name,
        vec![
            settings(None),
            profile(),
            "pppoe".into(),
            hints(),
            1_u32.into(),
        ],
    );
    assert_eq!(called(&mut nm, &unnamed).expect_err("no uuid"), NO_SECRETS);
    let malformed = get_secrets(&agent_name, vec!["pppoe".into()]);
    assert_eq!(
        called(&mut nm, &malformed).expect_err("not its arguments"),
        FAILED
    );
    let untyped = get_secrets(
        &agent_name,
        vec![
            settings(Some(EXTERNAL)),
            profile(),
            7_u32.into(),
            hints(),
            1_u32.into(),
        ],
    );
    assert_eq!(
        called(&mut nm, &untyped).expect_err("a setting that is no text"),
        FAILED
    );
    let unknown = agent_call(&agent_name, AGENT_INTERFACE, "Forget", Vec::new());
    assert_eq!(
        called(&mut nm, &unknown).expect_err("no such method"),
        FAILED
    );
    // A method of another interface is none the keyring has.
    let elsewhere = agent_call(&agent_name, INTROSPECTABLE, "Introspect", Vec::new());
    assert_eq!(
        called(&mut nm, &elsewhere).expect_err("not the agent's"),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );

    // Saving and deleting are refused; cancelling has nothing to cancel.
    for method in ["SaveSecrets", "DeleteSecrets"] {
        let call = agent_call(
            &agent_name,
            AGENT_INTERFACE,
            method,
            vec![settings(None), profile()],
        );
        assert_eq!(
            called(&mut nm, &call).expect_err(method),
            FAILED,
            "{method}"
        );
    }
    let cancel = agent_call(
        &agent_name,
        AGENT_INTERFACE,
        "CancelGetSecrets",
        vec![profile(), "pppoe".into()],
    );
    let cancelled = called(&mut nm, &cancel).expect("nothing to cancel");
    assert_eq!(cancelled.body().expect("its body"), []);
}

#[test]
fn nobody_but_network_manager_is_answered() {
    let bus = network_manager_s_bus("stranger");
    let (known, _taken) = mpsc::channel();
    agent(&bus, known);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    let mut stranger = common::connected(bus.address());
    assert_eq!(
        ask(&mut stranger, &agent_name, EXTERNAL, "pppoe").expect_err("a stranger"),
        PERMISSION_DENIED
    );
    // A method of no interface the keyring serves is none it has, to
    // anybody; and every peer's Ping is answered, as every connection
    // answers it.
    let elsewhere = agent_call(&agent_name, INTROSPECTABLE, "Introspect", Vec::new());
    assert_eq!(
        called(&mut stranger, &elsewhere).expect_err("not the keyring's"),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    let ping = agent_call(&agent_name, PEER, "Ping", Vec::new());
    let answer = called(&mut stranger, &ping).expect("answered");
    assert_eq!(answer.body().expect("its body"), []);
    // The machine's identity is told to nobody (REQ-VAULT-289).
    let identity = agent_call(&agent_name, PEER, "GetMachineId", Vec::new());
    assert_eq!(
        called(&mut stranger, &identity).expect_err("kept"),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
}

/// Verifies: REQ-BUS-1, REQ-BUS-2. Technique: scenario. Oracle: specification.
///
/// A stranger saying, as the bus would, that it holds NetworkManager's name
/// -- broadcast, and to the keyring alone -- is no NetworkManager: its
/// question for a secret is refused, and NetworkManager's is answered still.
#[test]
fn a_stranger_s_word_that_it_holds_network_manager_s_name_gives_it_no_secret() {
    let bus = network_manager_s_bus("forged");
    let (known, taken) = mpsc::channel();
    agent(&bus, known);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    taken.recv_timeout(PATIENCE).expect("taken");
    let mut stranger = common::connected(bus.address());
    let forged = || {
        Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    NETWORK_MANAGER.into(),
                    nm.connection.unique_name().as_ref().into(),
                    stranger.unique_name().as_ref().into(),
                ])
            })
            .expect("a signal")
    };
    for signal in [
        forged(),
        forged().with_destination(&agent_name).expect("addressed"),
    ] {
        stranger.send(&signal, PATIENCE).expect("sent");
    }
    // Its question comes after its signals: by then the keyring has read
    // them.
    assert_eq!(
        ask(&mut stranger, &agent_name, EXTERNAL, "pppoe").expect_err("a stranger"),
        PERMISSION_DENIED
    );
    // Asked as NetworkManager asks for a session's password, the keyring's
    // questions meanwhile answered: it asks what activations NetworkManager
    // holds before it answers, which a NetworkManager waiting on its own
    // question alone would leave unanswered until the keyring gave up on
    // it (R155-9).
    assert!(nm.asked_for_the_session(&agent_name, ACTIVATION).is_ok());
}

#[test]
fn a_stranger_s_message_that_breaks_the_rules_ends_the_stranger_and_never_the_keyring() {
    let bus = network_manager_s_bus("junk");
    let (known, _taken) = mpsc::channel();
    agent(&bus, known);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    // A signal to the keyring whose body is a descriptor's index, 5, and
    // that carries none: the bus reads every message whole before it
    // passes it on (decision 0228), and ends the connection that sent it.
    // Such a body never reaches the keyring through the bus atomos ships;
    // its client's own refusal of one, on a connection of its own, is
    // atomos-dbus's (`tests/refusals.rs`).
    let mut stranger = common::connected(bus.address());
    let signal = Message::signal("/a", atomos_namespace::name!("Test", "Junk"), "Junk")
        .and_then(|signal| signal.with_destination(&agent_name))
        .and_then(|signal| signal.with_body(vec![Value::Uint32(5)]))
        .expect("a signal");
    let mut bytes = signal
        .encode(std::num::NonZeroU32::new(7).expect("a serial"))
        .expect("written");
    // The signature `u` made `h`: one byte of the header's.
    let at = bytes
        .windows(3)
        .position(|window| window == [1, b'u', 0])
        .expect("the signature's field");
    bytes[at + 1] = b'h';
    atomos_syscall::net::sendmsg(
        &stranger,
        &bytes,
        &[],
        atomos_syscall::net::SendFlags::NOSIGNAL,
    )
    .expect("sent");
    let (_, why) = bus.ending().expect("the stranger ended");
    assert_eq!(why.to_string(), "it broke the protocol");
    let ping = agent_call(&agent_name, PEER, "Ping", Vec::new());
    assert!(
        matches!(stranger.call(&ping, PATIENCE), Err(Error::Closed)),
        "the stranger's connection outlived its message"
    );
    // The keyring is still there: it answers another's Ping, and
    // NetworkManager.
    called(&mut common::connected(bus.address()), &ping).expect("answered after the signal");
    let answer = nm
        .asked_for_the_session(&agent_name, ACTIVATION)
        .expect("answered");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
}

#[test]
fn network_manager_there_first_is_registered_with_at_once() {
    let bus = network_manager_s_bus("there-first");
    let mut nm = NetworkManager::start(&bus);
    let (known, taken) = mpsc::channel();
    agent(&bus, known);
    let (agent_name, identifier) = nm.registration();
    assert_eq!(identifier, IDENTIFIER.word());
    taken.recv_timeout(PATIENCE).expect("taken");
    let answer = nm
        .asked_for_the_session(&agent_name, ACTIVATION)
        .expect("answered");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
}

/// Verifies: REQ-VAULT-291. Technique: fault-injection -- a stranger on
/// the bus flooding the keyring's connection with more than it keeps
/// while NetworkManager holds back its answer to the registration, and
/// small signals after. Oracle: specification (decision 0150 as amended
/// 2026-12-21): the connection lets messages go and says so at the warning
/// level, the keyring asks again who holds NetworkManager's name, and
/// NetworkManager is answered after.
#[test]
fn a_stranger_s_flood_during_the_registration_is_let_go_and_the_bus_asked_again() {
    let bus = flooded_network_manager_s_bus("flood");
    let mut watching = Watching::who_holds(&bus);
    let mut nm = NetworkManager::start(&bus);
    let (known, taken) = mpsc::channel();
    let (sender, heard) = mpsc::channel::<Recorded>();
    heard_agent(
        &bus,
        known,
        Secrets::Open(vault_of_secrets()),
        Sending(sender),
    );
    watching.asked(NETWORK_MANAGER);
    // While NetworkManager holds back its answer, a stranger sends the
    // keyring more than it keeps -- asking the bus something after, so that
    // the bus has passed the flood on before the answer -- and goes on in
    // small signals, from before the answer until NetworkManager has asked
    // for a secret: what comes while the keyring asks the bus again.
    let stranger = std::cell::RefCell::new(Some(common::connected(bus.address())));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trickle = std::cell::RefCell::new(None);
    let (agent_name, _) = nm.registration_answered(|call| {
        let mut stranger = stranger.borrow_mut().take().expect("the stranger");
        let agent_name = call.sender().map(ToString::to_string).expect("a sender");
        let signal = |member: &str, body: Vec<Value>| {
            Message::signal("/a", atomos_namespace::name!("Test", "Flood"), member)
                .and_then(|signal| signal.with_destination(&agent_name))
                .and_then(|signal| signal.with_body(body))
                .expect("a signal")
        };
        let mebibyte = signal("Flood", vec!["a".repeat(1 << 20).into()]);
        for _ in 0..=QUEUED_BYTES >> 20 {
            stranger.send(&mebibyte, PATIENCE).expect("sent");
        }
        stranger
            .name_owner(BUS.word(), PATIENCE)
            .expect("the bus passed the flood on");
        let small = signal("Trickle", Vec::new());
        let (started, starting) = mpsc::channel();
        let stop = Arc::clone(&stop);
        *trickle.borrow_mut() = Some(std::thread::spawn(move || {
            let mut sent = 0_u32;
            // Ordering: Relaxed -- a stop flag only polled; what the thread does after seeing it
            // reads nothing the test wrote before setting it, and the join after the store
            // synchronises.
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                stranger.send(&small, PATIENCE).expect("sent");
                sent += 1;
                if sent == 100 {
                    let _ = started.send(());
                }
            }
        }));
        starting.recv_timeout(PATIENCE).expect("the trickle runs");
        Some(Message::method_return(call).expect("an answer"))
    });
    taken.recv_timeout(PATIENCE).expect("taken");
    let answer = nm.asked_for_the_session(&agent_name, ACTIVATION);
    // Ordering: Relaxed -- the stop flag publishes no data; the trickle thread is joined below,
    // which synchronises.
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    trickle
        .into_inner()
        .expect("the trickle")
        .join()
        .expect("the trickle ran");
    assert_eq!(
        secret(&answer.expect("answered"), "pppoe", "password"),
        "the ISP's password"
    );
    assert!(!nm.written_next().0, "held back once given");
    // What was let go is asked again of the bus, and said, counted; and the
    // keyring goes on past the question: a secret asked after it is
    // answered, which its one loop does only once it has taken the bus's
    // answer.
    watching.asked(NETWORK_MANAGER);
    let again = nm.asked_for_the_session(&agent_name, &activation(2));
    assert_eq!(
        secret(&again.expect("answered after"), "pppoe", "password"),
        "the ISP's password"
    );
    let said = Recording {
        entries: heard.try_iter().collect(),
    };
    let let_go = said.of(&KEYRING_BUS_MESSAGES_LET_GO);
    assert!(!let_go.is_empty(), "{said:?}");
    assert_eq!(let_go[0].priority, Priority::Warning);
}

/// Verifies: REQ-VAULT-131. Technique: fault-injection, state-transition
/// -- NetworkManager gone from the bus after the registration, and another
/// in its place, as a restart leaves it. Oracle: specification (decision
/// 0150 as amended 2026-12-21): the keyring registers with the new one and
/// answers it, and the one that went is no longer answered.
#[test]
fn network_manager_coming_back_is_registered_with_again() {
    let bus = network_manager_s_bus("restarted");
    let (known, taken) = mpsc::channel();
    agent(&bus, known);
    let mut first = NetworkManager::start(&bus);
    first.registration();
    taken.recv_timeout(PATIENCE).expect("taken the first time");
    let gone = first.connection.unique_name().to_string();
    drop(first);

    // Another NetworkManager -- a restart -- knows nothing of the keyring until
    // it registers again; the one that went is no longer answered.
    let mut second = NetworkManager::start(&bus);
    let (agent_name, _) = second.registration();
    taken.recv_timeout(PATIENCE).expect("taken again");
    assert_ne!(second.connection.unique_name().to_string(), gone);
    let answer = second
        .asked_for_the_session(&agent_name, ACTIVATION)
        .expect("the PPPoE password");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
}

/// Verifies: REQ-VAULT-131. Technique: fault-injection -- NetworkManager's
/// agent manager refusing the registration with an error, then going, and
/// another in its place. Oracle: specification (decision 0150 as amended
/// 2026-12-21): the refusal is no taking, said once at the error level,
/// and the next NetworkManager is registered with.
#[test]
fn a_registration_refused_is_said_and_the_next_network_manager_asked_again() {
    let bus = network_manager_s_bus("refused");
    let (known, taken) = mpsc::channel();
    let (sender, heard) = mpsc::channel::<Recorded>();
    heard_agent(
        &bus,
        known,
        Secrets::Open(vault_of_secrets()),
        Sending(sender),
    );
    let mut first = NetworkManager::start(&bus);
    first.registration_answered(|call| {
        Some(
            Message::error(
                call,
                freedesktop("org.freedesktop.NetworkManager.AgentManager.Failed"),
                "no",
            )
            .expect("a refusal"),
        )
    });
    drop(first);
    let mut second = NetworkManager::start(&bus);
    second.registration();
    // Told once: the refusal was no taking, and said, at error.
    taken.recv_timeout(PATIENCE).expect("taken by the second");
    assert!(taken.try_recv().is_err());
    let said = Recording {
        entries: heard.try_iter().collect(),
    };
    let refused = said.of(&KEYRING_AGENT_NOT_TAKEN);
    assert_eq!(refused.len(), 1, "{said:?}");
    assert_eq!(refused[0].priority, Priority::Error);
}

#[test]
fn the_bus_going_while_network_manager_is_asked_ends_the_answering() {
    let bus = network_manager_s_bus("gone");
    let (known, _taken) = mpsc::channel();
    let answering = agent(&bus, known);
    let mut nm = NetworkManager::start(&bus);
    // Asked, and never answered: the bus goes first.
    nm.registration_answered(|_| None);
    drop(bus);
    let ended = answering.join().expect("the keyring's thread");
    // The bus's end, whether the socket was read to its end or reset with
    // data still in flight: atomos-dbus says both as `Closed`.
    assert!(
        matches!(ended, Error::Closed),
        "{}",
        atomos_error::said(&ended)
    );
}

/// Technique: error guessing over the keyring's letting a session dial
/// once NetworkManager took it. Oracle: the registration's own rule --
/// NetworkManager's refusal or silence is said and gone on from, and the
/// bus going while it is asked for the session's profile ends the
/// answering as `Closed`, never said as a session not let dial.
#[test]
fn the_bus_going_while_a_session_is_let_dial_ends_the_answering() {
    let bus = network_manager_s_bus("gone-dialling");
    let (known, taken) = mpsc::channel();
    let answering = agent(&bus, known);
    let mut nm = NetworkManager::start(&bus);
    // Taken, its answer sent here rather than the sessions answered.
    let taking = std::cell::RefCell::new(None);
    nm.registration_answered(|call| {
        taking.replace(Some(Message::method_return(call).expect("an answer")));
        None
    });
    let taking = taking.into_inner().expect("the registration answered");
    nm.connection.send(&taking, PATIENCE).expect("answered");
    taken.recv_timeout(PATIENCE).expect("taken");
    // Asked for the session's profile, and never answered: the bus goes
    // first.
    loop {
        let call = nm
            .connection
            .receive(PATIENCE)
            .expect("the bus")
            .expect("the keyring lets the session dial");
        if call
            .member()
            .is_some_and(|member| *member == "GetConnectionByUuid")
        {
            break;
        }
    }
    drop(bus);
    let ended = answering.join().expect("the keyring's thread");
    assert!(
        matches!(ended, Error::Closed),
        "{}",
        atomos_error::said(&ended)
    );
}

/// What the keyring's status says while NetworkManager takes it.
const ASKED: &str = "NetworkManager asks it for its networks' secrets";

/// The waits a refused session is waited out by in these tests: the
/// rule's shape, in a test's time.
const SHORT: Backoff =
    Backoff::new(Duration::from_millis(400), Duration::from_millis(800)).spread(SPREAD);

/// The activation of [`EXTERNAL`] numbered `number`.
fn activation(number: u32) -> String {
    format!("/org/freedesktop/NetworkManager/ActiveConnection/{number}")
}

/// What the keyring's status says of [`EXTERNAL`] after `count` activations
/// in a row that did not come up, `waiting` to be dialled again or not, and
/// what to do where its password is refused.
fn refused(count: u32, waiting: bool) -> String {
    let waits = if waiting {
        ", and waits to be dialled again"
    } else {
        ""
    };
    format!(
        "{ASKED}; the provider took no session of external in {count} activations in a \
         row{waits} (where it refuses the password: `atomos vault set isp`)"
    )
}

/// The session asked for as activation `number`, held back, and that
/// activation ended without coming up: how long after its end the session
/// was let dial again.
fn refused_once(nm: &mut NetworkManager, agent_name: &str, number: u32) -> Duration {
    let path = activation(number);
    nm.asked_for_the_session(agent_name, &path)
        .expect("the PPPoE password");
    assert!(!nm.written_next().0, "held back once given");
    let ended = Instant::now();
    nm.activation_is(&path, DEACTIVATED);
    let (on, _) = nm.written_next();
    assert!(on, "let dial again");
    ended.elapsed()
}

/// Verifies: REQ-VAULT-354. Technique: state-transition. Oracle:
/// specification. A `PPPoE` session NetworkManager was given the password
/// of is held back until its activation ends; one that ended without coming
/// up is let dial again only after a wait that doubles with each one in a
/// row up to the last, which each one past it waits, shown as the keyring's
/// status while it lasts; one that came up is let dial again at once, and
/// its line's later end counts for nothing -- over NetworkManager's
/// `StateChanged` of each activation, beside another profile's activation.
/// Each wait is at least its stated length less the spread; a loaded host
/// judges liveness only, so no wait is bounded from above (the waits' exact
/// lengths past the last doubling are the `dials` unit test's).
#[test]
fn a_session_that_does_not_come_up_is_dialled_again_only_after_a_wait_that_doubles() {
    let bus = network_manager_s_bus("paced");
    let (known, told) = mpsc::channel();
    pacing(&bus, known, SHORT);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    assert_eq!(told.recv_timeout(PATIENCE).expect("taken"), ASKED);
    assert!(nm.autoconnect, "let dial once taken");
    // Another profile's activation, which is passed over.
    nm.activations
        .push((activation(1), OFFICE.to_owned(), ACTIVATED));

    // Past the last doubling: the third and fourth refusals in a row wait
    // the last wait, no shorter.
    for (count, number) in [(0, 2), (1, 3), (2, 4), (3, 5)] {
        let waited = refused_once(&mut nm, &agent_name, number);
        let least = SHORT.pause(count) * (100 - SPREAD) / 100;
        assert!(
            waited >= least,
            "dialled again after {waited:?}, before {least:?}"
        );
        assert_eq!(
            told.recv_timeout(PATIENCE).expect("a status"),
            refused(count + 1, true)
        );
        assert_eq!(
            told.recv_timeout(PATIENCE).expect("a status"),
            refused(count + 1, false)
        );
    }

    // The next one comes up: let dial again at once, the refusals
    // forgotten.
    let up = activation(6);
    nm.asked_for_the_session(&agent_name, &up)
        .expect("the PPPoE password");
    assert!(!nm.written_next().0, "held back once given");
    nm.activation_is(&up, ACTIVATED);
    assert!(nm.written_next().0, "let dial again once up");
    assert_eq!(told.recv_timeout(PATIENCE).expect("a status"), ASKED);

    // Its line gone, NetworkManager dials it again at once by itself; that
    // one does not come up, and counts as the first in a row: the line's
    // end counted for nothing -- no status told once the keyring read it,
    // which its answer to NetworkManager's next call proves.
    nm.activation_is(&up, DEACTIVATED);
    let ping = agent_call(&agent_name, PEER, "Ping", Vec::new());
    called(&mut nm.connection, &ping).expect("answered");
    assert_eq!(told.try_recv(), Err(mpsc::TryRecvError::Empty));
    let waited = refused_once(&mut nm, &agent_name, 7);
    assert!(waited >= SHORT.pause(0) * (100 - SPREAD) / 100);
    assert_eq!(
        told.recv_timeout(PATIENCE).expect("a status"),
        refused(1, true)
    );
}

/// Verifies: REQ-VAULT-354, REQ-VAULT-128. Technique: partition. Oracle:
/// specification. The pace follows NetworkManager's word of its
/// activations, and nobody else's -- a stranger who says a refused session
/// came up would have it dialled again at once -- nor a word of no state:
/// the stranger's `StateChanged` sent to the keyring alone, which no match
/// rule keeps away, before NetworkManager's word, and NetworkManager's of a
/// text where its state belongs. The activation ended without coming up,
/// as NetworkManager says, and is waited out.
#[test]
fn a_stranger_s_word_of_an_activation_or_a_word_of_no_state_changes_nothing() {
    let bus = network_manager_s_bus("paced-stranger");
    let (known, told) = mpsc::channel();
    pacing(&bus, known, SHORT);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    assert_eq!(told.recv_timeout(PATIENCE).expect("taken"), ASKED);
    let path = activation(7);
    nm.asked_for_the_session(&agent_name, &path)
        .expect("the PPPoE password");
    assert!(!nm.written_next().0, "held back once given");
    let mut stranger = common::connected(bus.address());
    let lie = Message::signal(
        &path,
        freedesktop("org.freedesktop.NetworkManager.Connection.Active"),
        "StateChanged",
    )
    .and_then(|signal| signal.with_destination(&agent_name))
    .and_then(|signal| signal.with_body(vec![ACTIVATED.into(), 1_u32.into()]))
    .expect("a signal");
    stranger.send(&lie, PATIENCE).expect("said");
    // Its lie handled before NetworkManager's word: the stranger's next
    // call is answered only once the keyring read what came before it.
    let ping = agent_call(&agent_name, PEER, "Ping", Vec::new());
    called(&mut stranger, &ping).expect("answered");
    let wordless = Message::signal(
        &path,
        freedesktop("org.freedesktop.NetworkManager.Connection.Active"),
        "StateChanged",
    )
    .and_then(|signal| signal.with_body(vec!["activated".into()]))
    .expect("a signal");
    nm.connection.send(&wordless, PATIENCE).expect("said");
    let ended = Instant::now();
    nm.activation_is(&path, DEACTIVATED);
    assert_eq!(
        told.recv_timeout(PATIENCE).expect("a status"),
        refused(1, true)
    );
    assert!(nm.written_next().0, "let dial again");
    assert!(ended.elapsed() >= SHORT.pause(0) * (100 - SPREAD) / 100);
}

/// Verifies: REQ-VAULT-354. Technique: fault-injection. Oracle:
/// specification. NetworkManager's refusal of each question the pace asks
/// is said and gone on from: an activation it does not tell of leaves the
/// session to it -- nothing written, which the next password given would
/// meet --, a profile it does not give is said as a session not held back
/// or not let dial, the wait's status told all the same, and the next
/// activation's session is held back once NetworkManager answers again.
#[test]
fn network_manager_refusing_the_pace_s_questions_is_said_and_gone_on_from() {
    let bus = network_manager_s_bus("paced-refused");
    let (known, told) = mpsc::channel();
    pacing(&bus, known, SHORT);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    assert_eq!(told.recv_timeout(PATIENCE).expect("taken"), ASKED);

    // Another profile's activation, and the profile of each not told: no
    // activation of the session's found, and nothing held back.
    nm.activations
        .push((activation(1), OFFICE.to_owned(), ACTIVATED));
    nm.refusing = Some("Uuid");
    nm.asked_for_the_session(&agent_name, &activation(2))
        .expect("the PPPoE password");
    nm.refusing = None;
    nm.activation_is(&activation(2), DEACTIVATED);

    // Its profile not given -- asked before the password is answered --:
    // not held back, said; nor let dial at the wait's end, said, and asked
    // again after another wait, the status the wait's all along.
    nm.refusing = Some("GetConnectionByUuid");
    nm.asked_for_the_session(&agent_name, &activation(3))
        .expect("the PPPoE password");
    nm.activation_is(&activation(3), DEACTIVATED);
    assert_eq!(
        told.recv_timeout(PATIENCE).expect("a status"),
        refused(1, true)
    );
    let tried = Instant::now();
    nm.served("GetConnectionByUuid");
    nm.refusing = None;
    assert!(nm.written_next().0, "let dial on the next try");
    assert!(tried.elapsed() >= SHORT.pause(1) * (100 - SPREAD) / 100);
    assert_eq!(
        told.recv_timeout(PATIENCE).expect("a status"),
        refused(1, false)
    );

    // NetworkManager answering again: the next password given holds the
    // session back, and nothing was written of the first.
    nm.refusing = None;
    nm.asked_for_the_session(&agent_name, &activation(4))
        .expect("the PPPoE password");
    assert!(!nm.written_next().0, "held back once given");
}

/// Verifies: REQ-VAULT-354. Technique: fault-injection. Oracle:
/// specification. The bus going while the pace asks NetworkManager -- for
/// the activation and the profile while it waits for a session's password,
/// to hold the session back once it was given, and for an activation's
/// state again once its word may have been let go in a stranger's flood --
/// ends the answering as `Closed`, as the registration's does, never said
/// as an activation not found or a session not held back.
#[test]
fn the_bus_going_while_the_pace_asks_network_manager_ends_the_answering() {
    for (topic, stage) in [
        ("gone-looking", "Get"),
        ("gone-holding", "Update2"),
        ("gone-asking-again", "State"),
    ] {
        let bus = flooded_network_manager_s_bus(topic);
        let (known, told) = mpsc::channel();
        let answering = pacing(&bus, known, SHORT);
        let mut nm = NetworkManager::start(&bus);
        let (agent_name, _) = nm.registration();
        assert_eq!(told.recv_timeout(PATIENCE).expect("taken"), ASKED);
        if stage == "Get" {
            nm.asking(&agent_name, &activation(1));
        } else {
            nm.asked_for_the_session(&agent_name, &activation(1))
                .expect("the PPPoE password");
        }
        if stage == "State" {
            let hold = nm.next_call();
            flood(&bus, &agent_name);
            nm.serve(&hold);
        }
        // Asked, and never answered: the bus goes first.
        let call = nm.next_call();
        let member = call.member().map(ToString::to_string);
        assert_eq!(
            member.as_deref(),
            Some(if stage == "Update2" { "Update2" } else { "Get" })
        );
        drop(bus);
        let ended = answering.join().expect("the keyring's thread");
        assert!(
            matches!(ended, Error::Closed),
            "{topic}: {}",
            atomos_error::said(&ended)
        );
    }
}

/// More than the keyring keeps while a call waits, sent to it at `agent`
/// by a stranger, and passed on by the bus before whatever NetworkManager
/// says next.
fn flood(bus: &Bus, agent: &str) {
    let mut stranger = common::connected(bus.address());
    let mebibyte = Message::signal("/a", atomos_namespace::name!("Test", "Flood"), "Flood")
        .and_then(|signal| signal.with_destination(agent))
        .and_then(|signal| signal.with_body(vec!["a".repeat(1 << 20).into()]))
        .expect("a signal");
    for _ in 0..=QUEUED_BYTES >> 20 {
        stranger.send(&mebibyte, PATIENCE).expect("sent");
    }
    stranger
        .name_owner(BUS.word(), PATIENCE)
        .expect("the bus passed the flood on");
}

/// Verifies: REQ-VAULT-354. Technique: fault-injection. Oracle:
/// specification. Where messages were let go in a stranger's flood while
/// the keyring held a session back, the state of the activation it waits
/// for is asked again once the flood is handled -- its word may have been
/// among them: an activation that ended without coming up is waited out,
/// and one NetworkManager does not tell of is taken as ended -- the session
/// never held back for good.
#[test]
fn an_activation_s_end_let_go_in_a_flood_is_asked_again_and_waited_out() {
    let bus = flooded_network_manager_s_bus("paced-flood");
    let (known, told) = mpsc::channel();
    pacing(&bus, known, SHORT);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    assert_eq!(told.recv_timeout(PATIENCE).expect("taken"), ASKED);
    for (number, count, telling) in [(1, 1, true), (2, 2, false)] {
        let path = activation(number);
        nm.asked_for_the_session(&agent_name, &path)
            .expect("the PPPoE password");
        // The session's hold waits for NetworkManager while the flood
        // comes; the activation ends, and its word is lost -- never sent
        // here, as a word let go never arrives.
        let hold = nm.next_call();
        flood(&bus, &agent_name);
        if telling {
            for activation in &mut nm.activations {
                if activation.0 == path {
                    activation.2 = DEACTIVATED;
                }
            }
        } else {
            nm.refusing = Some("State");
        }
        let written = nm
            .serve(&hold)
            .map(|(settings, _)| autoconnect_of(&settings));
        assert_eq!(written, Some(false), "held back once given");
        nm.served("Get");
        assert_eq!(
            told.recv_timeout(PATIENCE).expect("a status"),
            refused(count, true)
        );
        nm.refusing = None;
        assert!(nm.written_next().0, "let dial again");
        assert_eq!(
            told.recv_timeout(PATIENCE).expect("a status"),
            refused(count, false)
        );
    }
}

/// Verifies: REQ-VAULT-354. Technique: state-transition. Oracle:
/// specification. A NetworkManager that goes while the keyring holds a
/// session back for an activation of its -- restarted mid-dial -- never
/// tells of that activation's end: the session is not let dial when the
/// next one registers, as one whose activation came up would be, nor held
/// back for good, but let dial after the first wait. Not let dial at the
/// registration is shown by the keyring's answer to the next
/// NetworkManager's call sent right behind its answer to the registration:
/// a session let dial there would be asked of it first, as the table's
/// other sessions are.
#[test]
fn a_session_held_back_when_network_manager_goes_is_let_dial_after_a_wait() {
    let bus = network_manager_s_bus("paced-restarted");
    let (known, told) = mpsc::channel();
    pacing(&bus, known, SHORT);
    let mut first = NetworkManager::start(&bus);
    let (agent_name, _) = first.registration();
    assert_eq!(told.recv_timeout(PATIENCE).expect("taken"), ASKED);
    first
        .asked_for_the_session(&agent_name, &activation(1))
        .expect("the PPPoE password");
    assert!(!first.written_next().0, "held back once given");
    let gone = Instant::now();
    drop(first);

    let mut second = NetworkManager::start(&bus);
    let taking = std::cell::RefCell::new(None);
    second.registration_answered(|call| {
        taking.replace(Some(Message::method_return(call).expect("an answer")));
        None
    });
    let taking = taking.into_inner().expect("the registration answered");
    second.connection.send(&taking, PATIENCE).expect("answered");
    let ping = agent_call(&agent_name, PEER, "Ping", Vec::new());
    let serial = second.connection.send(&ping, PATIENCE).expect("asked");
    loop {
        let message = second
            .connection
            .receive(PATIENCE)
            .expect("the bus")
            .expect("the keyring answers");
        if message.reply_serial() == Some(serial) {
            break;
        }
        // The table's other sessions, never held back, are let dial: their
        // profiles, which this NetworkManager does not hold, refused.
        let external = message
            .body()
            .is_ok_and(|body| body.iter().any(|value| value.string() == Some(EXTERNAL)));
        assert!(!external, "{EXTERNAL} not let dial at the registration");
        assert_eq!(second.serve(&message), None, "nothing written");
    }
    let (on, _) = second.written_next();
    assert!(on, "let dial after the wait");
    let least = SHORT.pause(0) * (100 - SPREAD) / 100;
    let waited = gone.elapsed();
    assert!(
        waited >= least,
        "dialled again {waited:?} after NetworkManager went, before {least:?}"
    );
}

/// The unit the keyring's other socket gives a credential to, and the
/// credential, in the test's table.
const GIVEN_UNIT: &str = "given.service";
const GIVEN_CREDENTIAL: &str = "password";

/// The keyring's socket systemd asks for a unit's credential, in `at`,
/// answered from `vault` on a thread of its own, as the program answers it
/// beside the agent: [`GIVEN_UNIT`] given the PPPoE password as
/// [`GIVEN_CREDENTIAL`], and this process the unit the kernel says asks.
fn giving(at: &Path, vault: &Arc<Vault>) -> PathBuf {
    let socket = at.join("give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let processes = at.join("proc");
    atomos_testkit::peers::placed(
        &processes,
        std::process::id(),
        &format!("/system.slice/{GIVEN_UNIT}"),
    );
    let mut table = credentials::Table::default();
    table
        .read(
            "test",
            &format!("give\t{GIVEN_UNIT}\t{GIVEN_CREDENTIAL}\tisp\n"),
        )
        .expect("a table");
    let (kept, _) = opened_or_made(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        vault,
        None,
    )
    .expect("a device vault");
    let giver = Giver {
        table,
        vault: Arc::clone(vault),
        kept: Arc::new(Mutex::new(kept)),
        issued: Arc::new(RwLock::new(Issued::default())),
        user: atomos_syscall::process::getuid().as_raw(),
        processes,
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    socket
}

/// What the keyring at `socket` gives over a connection whose end is named
/// as systemd names it for [`GIVEN_UNIT`]'s [`GIVEN_CREDENTIAL`].
fn credential_given(socket: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let end = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    // The part systemd makes at random: this process's number, so that no
    // other run of the test shares the abstract name.
    let name = format!(
        "{:016x}/unit/{GIVEN_UNIT}/{GIVEN_CREDENTIAL}",
        std::process::id()
    );
    atomos_syscall::net::bind(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("bound");
    atomos_syscall::net::connect(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new(socket).expect("a path"),
    )
    .expect("connected");
    let mut given = Vec::new();
    UnixStream::from(end).read_to_end(&mut given).expect("read");
    given
}

/// Requirement: the owner, 2026-12-23 07:20 (no makeshift: the keyring's
/// agent asks the system bus once, never again every second) and decision
/// 0031 (the keyring holds the vault for as long as the machine runs) -- an
/// agent whose connection to the bus ended has ended: a bus that ended it
/// between two whole messages ended it in order, which the agent says once
/// at notice, never at error (decision 0032 as amended 2026-12-24: a bus
/// that dies is `dbus.service`'s failure to say, not the keyring's); it
/// shows it as the unit's status too, and the vault goes on answering its
/// other callers.
/// Technique: state transition -- registered and answering, then the bus
/// ended under it. Oracle: systemd.service(5) -- the keyring's `Restart=no`,
/// and Debian's `dbus.service`, which names no `Restart=` -- and the owner's
/// rule of 2026-12-23 that a fault is detected and warned of, never mended
/// by itself: the end is final, and said as such.
#[test]
fn the_bus_going_ends_the_agent_once_said_and_the_vault_still_gives_on_its_socket() {
    let bus = network_manager_s_bus("ended");
    let at = atomos_testkit::shallow::directory("keyring-agent").expect("a directory");
    let vault = vault_of_secrets();
    let socket = giving(at.path(), &vault);
    let told = Told::default();
    let address = bus.address().to_owned();
    // The keyring there before NetworkManager, as at boot: it asked who holds
    // the name before NetworkManager takes it, so that it registers once.
    let mut watching = Watching::who_holds(&bus);
    let agent = {
        let vault = Arc::clone(&vault);
        let mut told = told.clone();
        std::thread::spawn(move || {
            let mut said = Recording::default();
            networkmanager::agent(
                Some(&address),
                Secrets::Open(vault),
                secrets_table(),
                &std::sync::Mutex::new(Status::new("The vault is open, 3 entries".to_owned())),
                &mut told,
                &mut said,
            );
            said
        })
    };
    watching.asked(NETWORK_MANAGER);
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    let answer = nm
        .asked_for_the_session(&agent_name, ACTIVATION)
        .expect("answered");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
    assert!(!nm.written_next().0, "held back");

    drop(bus);
    // Taken, said at info; then ended by the bus's end in order, said once,
    // at notice: no error line.
    let ended = "the bus ended its connection, and NetworkManager is no longer answered";
    let said = agent.join().expect("the agent's thread");
    assert_eq!(
        said.said(),
        [
            KEYRING_AGENT_TAKEN.id,
            KEYRING_DIAL_NOT_LET.id,
            KEYRING_DIAL_NOT_LET.id,
            KEYRING_DIAL_LET.id,
            KEYRING_NETWORK_SECRET_GIVEN.id,
            KEYRING_AGENT_BUS_ENDED.id
        ],
        "{said:?}"
    );
    let end = &said.of(&KEYRING_AGENT_BUS_ENDED)[0];
    assert_eq!(end.priority, Priority::Notice);
    assert_eq!(
        end.text,
        format!("{ended} until the keyring starts anew"),
        "{end:?}"
    );
    // The unit's status: taken by NetworkManager, then the end, once each.
    assert_eq!(
        told.states(),
        [
            "STATUS=The vault is open, 3 entries; NetworkManager asks it for its networks' \
             secrets"
                .to_owned(),
            format!("STATUS=The vault is open, 3 entries; {ended}"),
        ]
    );
    // The vault the agent answered from still gives on the keyring's own
    // socket.
    assert_eq!(credential_given(&socket), b"the ISP's password");
}

/// What the agent says each time NetworkManager took the keyring.
const TAKEN: &str = "NetworkManager took the keyring, and asks it for its networks' secrets";

/// Verifies: REQ-BUS-153, REQ-VAULT-325. Technique: scenario -- the agent
/// started before the system bus's socket and its directory are there, as
/// where the TPM opens the vault before `sysinit.target` and `dbus.socket`
/// listens after it (decision 0032 as amended 2026-12-28), the bus and
/// NetworkManager coming later. Oracle: decision 0032 as amended
/// 2026-12-28 -- that it waits said once at info, the bus asked once it is
/// there, the keyring registered and answering, and that said at info --
/// and connect(2)'s `ENOENT` for the socket not there.
#[test]
fn an_agent_started_before_its_bus_waits_for_it_says_so_once_and_answers_once_it_is_there() {
    // Shallow (§5d rule 31): the agent is given the bus's socket by its
    // path, and watches the way to it by that path, where the bus binds it.
    let directory = atomos_testkit::shallow::directory("keyring-early").expect("a directory");
    let socket = directory.path().join("dbus/bus");
    let address = atomos_dbus::address::Address::of_socket(&socket).to_string();
    let told = Told::default();
    let mut telling = told.clone();
    let (spoke, said) = mpsc::channel::<Recorded>();
    let agent = std::thread::spawn(move || {
        networkmanager::agent(
            Some(&address),
            Secrets::Open(vault_of_secrets()),
            secrets_table(),
            &std::sync::Mutex::new(Status::new("The vault is open, 3 entries".to_owned())),
            &mut telling,
            &mut Sending(spoke),
        );
    });
    let waiting = said.recv_timeout(PATIENCE).expect("that it waits, said");
    assert_eq!(
        (waiting.priority, waiting.message),
        (Priority::Info, Some(&KEYRING_AGENT_WAITS_FOR_BUS))
    );
    assert!(
        waiting.text.starts_with(
            "the keyring answers NetworkManager once the system bus listens, and waits for it: \
             the bus at unix:path="
        ) && waiting
            .text
            .ends_with("could not be connected to: No such file or directory (os error 2)"),
        "{waiting:?}"
    );
    // The bus, later, where it was named; NetworkManager on it.
    std::fs::create_dir(socket.parent().expect("its directory")).expect("made");
    let bus = Bus::at(
        &socket,
        Configuration::system()
            .owning(NETWORK_MANAGER)
            .policy(SECRET_AGENTS)
            .monitored(),
    );
    let mut nm = NetworkManager::start(&bus);
    let (agent_name, _) = nm.registration();
    let answer = nm
        .asked_for_the_session(&agent_name, ACTIVATION)
        .expect("answered");
    assert_eq!(secret(&answer, "pppoe", "password"), "the ISP's password");
    let taken = said.recv_timeout(PATIENCE).expect("taken, said");
    assert_eq!(
        (taken.priority, taken.message, taken.text.as_str()),
        (Priority::Info, Some(&KEYRING_AGENT_TAKEN), TAKEN)
    );
    let status =
        "STATUS=The vault is open, 3 entries; NetworkManager asks it for its networks' secrets";
    told.awaited(status, PATIENCE).expect("the unit's status");
    // Said once that it waited: every word after it is the taking, the
    // secrets given, and the end, once the bus has gone.
    drop(bus);
    agent.join().expect("the agent's thread");
    let after: Vec<Recorded> = said.try_iter().collect();
    let end = after.last().expect("the end, said");
    assert_eq!(
        (end.priority, end.message, end.text.as_str()),
        (
            Priority::Notice,
            Some(&KEYRING_AGENT_BUS_ENDED),
            "the bus ended its connection, and NetworkManager is no longer answered until the \
             keyring starts anew"
        ),
        "{after:?}"
    );
    assert!(
        !after
            .iter()
            .any(|entry| entry.message == Some(&KEYRING_AGENT_WAITS_FOR_BUS)),
        "{after:?}"
    );
}
