// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager's request for a network's secret, held to
//! what the keyring answers over a real socket (roadmap M21.25,
//! REQ-VAULT-138; decision 0032 as amended 2026-12-31): who asks is the test
//! itself, placed by its processes directory in whichever unit the test
//! says the kernel puts it in, as the keyring reads that.

mod made;

use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use atomos_cryptography::password::Cost;
use atomos_journal::message::journal::SOCKET_SHUT;
use atomos_journal::message::keyring::{
    KEYRING_NETWORK_SECRET_ANSWERED, KEYRING_NETWORK_SECRET_REFUSED,
};
use atomos_journal::{Priority, Recorded, Sending};
use atomos_json::{Map, Value, json};
use atomos_keyring::credentials::Table;
use atomos_keyring::device_vault::{Kept, Place, Refusal};
use atomos_keyring::networks::{
    self, ASKER, Answerer, DEFINITION, Holding, METHOD, NO_SECRET, PATIENCE, Request, UNHELD,
    Unread, VAULT_SHUT,
};
use atomos_keyring::state::Cause;
use atomos_network_plan::{
    Addressing, Authentication, Card, InterfaceName, Link, LinkKind, Network, Plan, Renewal,
    Secret, SecretReference, Session, Wlan,
};
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall::event::PollFlags;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::ready;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use atomos_varlink::service::Failure;
use atomos_vault::Vault;

use crate::made::{anchor_beside, kept_open, opened_or_made};

/// Which vault a network's secret is kept in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The vault the image carries: the project's, the uplink's credential
    /// among its entries.
    Project,
    /// The device vault, on the machine's pool.
    Device,
}

/// The networks with a secret, each of every engine's kind in each vault:
/// its name, what its secret is and where it is kept.
const NETWORKS: [(&str, Secret, Kind); 6] = [
    ("dsl", Secret::Password, Kind::Project),
    ("dsl2", Secret::Password, Kind::Device),
    ("wifi", Secret::Passphrase, Kind::Project),
    ("wifi2", Secret::Passphrase, Kind::Device),
    ("wg", Secret::PrivateKey, Kind::Project),
    ("wg2", Secret::PrivateKey, Kind::Device),
];

/// A network whose secret the plan names in an entry neither vault holds.
const GONE: &str = "gone";

/// A network that needs no secret.
const LAN: &str = "lan";

/// Where the device vault stands as the keyring answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pool {
    /// The pool imported, its dataset mounted: the device vault open on it.
    Imported,
    /// The pool's mount not there yet, its record not read: the device
    /// vault's file not there, and nothing said yet whether it is made.
    Pending,
    /// The pool's import failed: the device vault refused at this start,
    /// never one made in memory in its place.
    Failed,
}

fn name(text: &str) -> InterfaceName {
    InterfaceName::try_from(text.to_owned()).expect("a network's name")
}

/// The entry `network`'s secret is in.
fn entry(network: &str) -> String {
    format!("{network}_secret")
}

/// `network`'s secret's bytes, as kept: in words no line of the keyring's
/// says, so that a line that carried them would be seen.
fn secret_of(network: &str) -> Vec<u8> {
    format!("kept-bytes-of-{network}").into_bytes()
}

/// The machine's plan: each of [`NETWORKS`] and [`GONE`] with its secret
/// in its entry, and [`LAN`], which needs none.
fn plan() -> Plan {
    let mut plan = Plan {
        machine: "router".to_owned(),
        ..Plan::default()
    };
    let networks = NETWORKS
        .iter()
        .map(|(network, secret, _)| (*network, *secret))
        .chain([(GONE, Secret::Password)]);
    for (slot, (network, secret)) in (1_u8..).zip(networks) {
        // Its card, which a wired or wireless link is known by.
        let card: Card = format!("pci-0000:00:{slot:02x}.0").parse().expect("a card");
        plan.networks.push(Network {
            name: name(network),
            link: name(network),
            addressing: Addressing::Fixed,
            way_out: None,
        });
        let key = SecretReference::try_from(entry(network)).expect("an entry");
        let kind = match secret {
            Secret::Password => {
                plan.sessions.push(Session {
                    network: name(network),
                    over: name(&format!("{network}-w")),
                    username: "account".to_owned(),
                    authentication: Authentication::Chap,
                    password: key,
                    renewal: Renewal::Never,
                });
                LinkKind::Ethernet { card }
            }
            Secret::Passphrase => {
                plan.wlans.push(Wlan {
                    network: name(network),
                    link: name(network),
                    ssid: network.to_owned(),
                    passphrase: key,
                });
                LinkKind::Wireless { card }
            }
            Secret::PrivateKey => LinkKind::Wireguard {
                port: 51820,
                key,
                peers: Vec::new(),
                beside: None,
            },
        };
        plan.links.push(Link {
            name: name(network),
            kind,
            master: None,
        });
    }
    plan.networks.push(Network {
        name: name(LAN),
        link: name(LAN),
        addressing: Addressing::Fixed,
        way_out: None,
    });
    plan
}

/// A directory of the test's own, shallow enough for a socket's address.
fn shallow() -> atomos_testkit::shallow::Directory {
    atomos_testkit::shallow::directory("networks")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A directory in `at` standing for `/proc`, which says this process runs
/// in `unit` of the system's manager -- in none, a slice's group, for
/// `None`.
fn placed_in(at: &Path, unit: Option<&str>) -> PathBuf {
    let processes = at.join("proc");
    let group = match unit {
        Some(unit) => format!("/system.slice/{unit}"),
        None => "/system.slice".to_owned(),
    };
    atomos_testkit::peers::placed(&processes, std::process::id(), &group);
    processes
}

/// A keyring answering on its socket in a directory of its own, and what
/// it says.
struct Keyring {
    socket: PathBuf,
    heard: mpsc::Receiver<Recorded>,
    /// The device vault it answers from, where the vault is open.
    kept: Option<Arc<Mutex<Kept>>>,
    _at: atomos_testkit::shallow::Directory,
}

/// What a keyring is started with.
struct Started {
    /// Whether the vault opened at this start.
    open: bool,
    /// Where the device vault stands.
    pool: Pool,
    /// The unit the test asks from.
    unit: Option<&'static str>,
    /// How long it waits for a call.
    patience: Duration,
}

impl Default for Started {
    fn default() -> Self {
        Self {
            open: true,
            pool: Pool::Imported,
            unit: Some(ASKER),
            patience: PATIENCE,
        }
    }
}

/// A keyring started as `started` says, its plan [`plan`]'s: the project's
/// secrets in the vault the image carries, the device's in the device
/// vault where that is open, and kept there by the table's word.
fn keyring(started: &Started) -> Keyring {
    let at = shallow();
    let socket = at.path().join("networks");
    let listener = UnixListener::bind(&socket).expect("bound");
    listener.set_nonblocking(true).expect("made not to wait");
    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    let mut table = Table::default();
    for (network, _, kind) in NETWORKS {
        if kind == Kind::Project {
            vault
                .put(&entry(network), &Buffer::from(&secret_of(network)[..]))
                .expect("put");
        }
    }
    let rows = NETWORKS
        .iter()
        .filter(|(.., kind)| *kind == Kind::Device)
        .map(|(network, ..)| format!("keep\tkeeper.service\t{}\n", entry(network)))
        .collect::<Vec<_>>()
        .concat();
    table.read("test", &rows).expect("a table");
    let file = Place::File(at.path().join("device-vault"));
    let key = vault.device_vault_key().expect("a key");
    let kept = match started.pool {
        Pool::Imported => {
            let mut kept = opened_or_made(file, key, &vault, None)
                .expect("a device vault")
                .0;
            for (network, _, kind) in NETWORKS {
                if kind == Kind::Device {
                    kept.keep(&[(entry(network), &Buffer::from(&secret_of(network)[..]))])
                        .expect("kept");
                }
            }
            kept
        }
        Pool::Pending => kept_open(file, key, &vault, None).expect("not decided"),
        Pool::Failed => Kept::refused(
            Refusal::NotOpen {
                directory: at.path().join("pool"),
            },
            None,
            anchor_beside(&Place::Memory),
        ),
    };
    let kept = Arc::new(Mutex::new(kept));
    let holding = if started.open {
        Holding::open(&Arc::new(vault), &kept, &table)
    } else {
        Holding::Shut(Cause::PassphraseRefused)
    };
    let answerer = Answerer {
        plan: Some(plan()),
        holding,
        asker: ASKER.to_owned(),
        processes: placed_in(at.path(), started.unit),
        patience: started.patience,
    };
    let (sender, heard) = mpsc::channel();
    std::thread::spawn(move || networks::serve(listener, answerer, &mut Sending(sender)));
    Keyring {
        socket,
        heard,
        kept: started.open.then_some(kept),
        _at: at,
    }
}

/// What a network's secret is answered: what the secret is and its bytes,
/// or the error's name and its parameters.
type Answer = Result<(String, Vec<u8>), (String, Map<String, Value>)>;

/// How long a test waits for what the keyring does at once.
const WAIT: Duration = Timeout::Answer.duration();

impl Keyring {
    /// The reply to `call`, sent as the bytes they are, and the
    /// descriptors beside it.
    fn asked(&self, call: &[u8]) -> (Reply, Vec<OwnedFd>) {
        let stream = UnixStream::connect(&self.socket).expect("connected");
        let mut connection = Connection::new(stream, 1 << 16, Descriptors::Taken);
        connection.send(call, Vec::new());
        let deadline = Instant::now() + WAIT;
        // A caller the keyring refuses is told so before its call is read,
        // and may find the connection closed before its call is sent whole:
        // what the keyring told it is read all the same.
        while connection.flush().is_ok_and(|whole| !whole) {
            ready(&connection, PollFlags::OUT, deadline, WAIT).expect("room to send");
        }
        loop {
            if let Some(received) = connection.received().expect("a message") {
                let Message::Reply(reply) = received.message else {
                    panic!("a call came where a reply was awaited");
                };
                return (reply, received.descriptors);
            }
            ready(&connection, PollFlags::IN, deadline, WAIT).expect("an answer");
            assert_eq!(connection.fill().expect("read"), Filled::Read, "an answer");
        }
    }

    /// What `network`'s secret is answered: what the secret is and its
    /// bytes, or the error's name and its parameters.
    fn secret(&self, network: &str) -> Answer {
        let (reply, handed) = self.asked(&call(network));
        if let Some(why) = reply.error {
            assert!(handed.is_empty(), "{why}: nothing handed beside");
            return Err((why, reply.parameters));
        }
        assert_eq!(reply.parameters.len(), 1, "{reply:?}");
        let said = reply.parameters["secret"]
            .as_str()
            .expect("what the secret is")
            .to_owned();
        let [memory] = <[OwnedFd; 1]>::try_from(handed).expect("one memory file");
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::fs::File::from(memory), &mut bytes)
            .expect("the secret read");
        Ok((said, bytes))
    }

    /// The next entry the keyring said.
    fn said(&self) -> Recorded {
        self.heard.recv_timeout(WAIT).expect("an entry said")
    }
}

/// The call that asks for `network`'s secret.
fn call(network: &str) -> Vec<u8> {
    let mut parameters = Map::new();
    parameters.insert("network".to_owned(), json!(network));
    Call::new(METHOD, parameters).json()
}

/// Verifies: REQ-VAULT-138. Technique: unit -- a network's secret answered,
/// and one that is not held refused. Oracle: specification (decision 0032
/// as amended 2026-12-31).
///
/// The keyring answers the Network Manager a network's secret in a sealed
/// memory file beside a reply that says what it is, said as an audit
/// record that names the network and never the secret; a network whose
/// entry neither vault holds is refused as unheld, as a warning.
#[test]
fn a_network_s_secret_is_answered_and_one_not_held_is_refused() {
    let keyring = keyring(&Started::default());
    assert_eq!(
        keyring.secret("dsl"),
        Ok(("password".to_owned(), secret_of("dsl")))
    );
    let answered = keyring.said();
    assert_eq!(answered.message, Some(&KEYRING_NETWORK_SECRET_ANSWERED));
    assert_eq!(answered.priority, Priority::Info);
    assert!(answered.audit, "an audit record");
    assert_eq!(
        answered.text,
        "the atomos Network Manager was given the password of dsl"
    );
    let Err((error, parameters)) = keyring.secret(GONE) else {
        panic!("a secret no vault holds is refused");
    };
    assert_eq!(error, UNHELD);
    assert_eq!(parameters["network"], json!(GONE));
    assert!(
        parameters["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{parameters:?}"
    );
    let refused = keyring.said();
    assert_eq!(refused.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
    assert_eq!(refused.priority, Priority::Warning);
    assert!(
        refused
            .text
            .starts_with("a network's secret was not given: the password of gone cannot be had"),
        "{}",
        refused.text
    );
}

/// What a network's secret is answered, as the decision table says: the
/// secret and what it is, or the error's name.
fn expected(open: bool, pool: Pool, network: &str) -> Result<(String, Vec<u8>), String> {
    let Some((_, secret, kind)) = NETWORKS.iter().find(|(name, ..)| *name == network) else {
        return Err(if network == LAN {
            NO_SECRET.to_owned()
        } else if open {
            UNHELD.to_owned()
        } else {
            VAULT_SHUT.to_owned()
        });
    };
    if !open {
        return Err(VAULT_SHUT.to_owned());
    }
    if *kind == Kind::Device && pool != Pool::Imported {
        return Err(UNHELD.to_owned());
    }
    Ok((secret.word().to_owned(), secret_of(network)))
}

/// Verifies: REQ-VAULT-138. Technique: decision table -- (vault open or
/// locked) x (secret held or not, or none named) x (engine kind: PPPoE,
/// Wi-Fi Personal, `WireGuard`) x (vault kind: project, device) x (pool
/// state: imported, pending, failed). Oracle: specification (decision 0032
/// as amended 2026-12-31; the addendum of simpler-r37: the project's
/// secrets at once, whatever the pool; the device's only from the pool's
/// vault, never one made in memory).
///
/// Every row answers as the table says: a project secret wherever the
/// vault is open, a device secret only where the pool is imported, none
/// where the vault is locked, a network that needs none refused as such --
/// each said, the secrets in no entry.
#[test]
fn every_network_s_secret_is_answered_as_the_decision_table_says() {
    for open in [true, false] {
        for pool in [Pool::Imported, Pool::Pending, Pool::Failed] {
            let keyring = keyring(&Started {
                open,
                pool,
                ..Started::default()
            });
            let networks = NETWORKS
                .iter()
                .map(|(network, ..)| *network)
                .chain([GONE, LAN]);
            for network in networks {
                let row = format!("open {open}, pool {pool:?}, network {network}");
                let answered = keyring.secret(network).map_err(|(error, _)| error);
                let expected = expected(open, pool, network);
                assert_eq!(answered, expected, "{row}");
                let said = keyring.said();
                let message = if expected.is_ok() {
                    &KEYRING_NETWORK_SECRET_ANSWERED
                } else {
                    &KEYRING_NETWORK_SECRET_REFUSED
                };
                assert_eq!(said.message, Some(message), "{row}: {}", said.text);
                assert!(said.text.contains(network), "{row}: {}", said.text);
                for (secret, ..) in NETWORKS {
                    let bytes = String::from_utf8(secret_of(secret)).expect("text");
                    assert!(!said.text.contains(&bytes), "{row}: {}", said.text);
                }
            }
        }
    }
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- the device
/// vault's lock held, as a write to a pool that hangs holds it. Oracle:
/// specification (D-20261225-0413-3: the project's secrets are answered
/// whatever the pool does; decision 0032 as amended 2026-12-31).
///
/// While another holds the device vault's lock, a network whose secret the
/// project's vault keeps is answered all the same; a device vault's entry
/// is answered once the lock is let go.
#[test]
fn the_project_s_secret_is_answered_while_the_device_vault_is_held() {
    let keyring = keyring(&Started::default());
    let kept = keyring.kept.as_ref().expect("the vault open");
    let held = kept.lock().expect("the device vault's lock");
    for (network, secret, kind) in NETWORKS {
        if kind == Kind::Project {
            assert_eq!(
                keyring.secret(network),
                Ok((secret.word().to_owned(), secret_of(network))),
                "{network}"
            );
            assert_eq!(
                keyring.said().message,
                Some(&KEYRING_NETWORK_SECRET_ANSWERED)
            );
        }
    }
    drop(held);
    assert_eq!(
        keyring.secret("dsl2"),
        Ok(("password".to_owned(), secret_of("dsl2")))
    );
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- the device
/// vault's lock held, as a write to a pool that hangs holds it, while a
/// device vault's entry is asked. Oracle: specification
/// (D-20261225-0413-3: the project's secrets are answered whatever the pool
/// does; decision 0032 as amended 2026-12-31: a refusal for now is asked
/// again after its wait).
///
/// A device vault's entry asked while another holds its lock is refused
/// for now -- `Unheld`, saying the vault is held -- and does not hold the
/// one answering thread: a project's secret asked after it, on a
/// connection of its own, is answered; once the lock is let go, the device
/// vault's entry is answered.
#[test]
fn a_device_secret_asked_while_its_vault_is_held_is_refused_for_now_and_holds_back_no_other() {
    let keyring = keyring(&Started::default());
    let kept = keyring.kept.as_ref().expect("the vault open");
    let held = kept.lock().expect("the device vault's lock");
    let Err((error, parameters)) = keyring.secret("dsl2") else {
        panic!("a held device vault answers nothing of its own");
    };
    assert_eq!(error, UNHELD);
    assert_eq!(parameters["network"], json!("dsl2"));
    assert!(
        parameters["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains(
                "held by another of the keyring's threads (a credential given, a keep, or a \
                 write to its pool, which may hang)"
            )),
        "{parameters:?}"
    );
    assert_eq!(
        keyring.said().message,
        Some(&KEYRING_NETWORK_SECRET_REFUSED)
    );
    assert_eq!(
        keyring.secret("dsl"),
        Ok(("password".to_owned(), secret_of("dsl")))
    );
    assert_eq!(
        keyring.said().message,
        Some(&KEYRING_NETWORK_SECRET_ANSWERED)
    );
    drop(held);
    assert_eq!(
        keyring.secret("dsl2"),
        Ok(("password".to_owned(), secret_of("dsl2")))
    );
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- the device
/// vault's lock poisoned, its holder ended by a panic. Oracle:
/// specification (decision 0032 as amended 2026-12-31: a fault of one
/// thread of the keyring's stops no other's answering).
///
/// A device vault whose last holder ended by a panic is answered from all
/// the same: the poison is no refusal.
#[test]
fn a_device_vault_its_last_holder_left_poisoned_is_answered_from() {
    let keyring = keyring(&Started::default());
    let kept = Arc::clone(keyring.kept.as_ref().expect("the vault open"));
    let ended = std::thread::spawn(move || {
        let _held = kept.lock().expect("the device vault's lock");
        panic!("the holder ends while it holds the lock");
    })
    .join();
    assert!(ended.is_err(), "the holder panicked");
    assert!(keyring.kept.as_ref().is_some_and(|kept| kept.is_poisoned()));
    assert_eq!(
        keyring.secret("dsl2"),
        Ok(("password".to_owned(), secret_of("dsl2")))
    );
}

/// Verifies: REQ-VAULT-138. Technique: partition -- the vault locked at
/// this start. Oracle: specification (decision 0032 as amended
/// 2026-12-31; Q-499: the shut state says its cause and the way back).
///
/// A locked vault answers every network's secret with its cause and the
/// way back, and a network the plan names none for as having none.
#[test]
fn a_locked_vault_answers_its_cause_and_the_way_back() {
    let keyring = keyring(&Started {
        open: false,
        ..Started::default()
    });
    let Err((error, parameters)) = keyring.secret("dsl") else {
        panic!("nothing is answered from a locked vault");
    };
    assert_eq!(error, VAULT_SHUT);
    let cause = Cause::PassphraseRefused;
    assert_eq!(
        parameters["cause"],
        json!(format!("{cause}: {}", cause.way_back()))
    );
    assert_eq!(
        keyring
            .secret(LAN)
            .map_err(|(error, parameters)| (error, parameters["network"].clone())),
        Err((NO_SECRET.to_owned(), json!(LAN)))
    );
}

/// Verifies: REQ-VAULT-138. Technique: property. Oracle: specification
/// (decision 0032 as amended 2026-12-31: that network's secret alone).
///
/// Whichever networks are asked for, in whatever order and however often,
/// each answer is the secret of the network asked for -- never another
/// network's.
#[test]
fn a_request_for_one_network_never_returns_another_network_s_secret() {
    let keyring = keyring(&Started::default());
    // 64 cases: each is up to five calls over a real socket, and six
    // networks in runs of five meet every pair many times over.
    let cases = atomos_testkit::properties::with_cases(64);
    let mut runner = proptest::test_runner::TestRunner::new(cases);
    runner
        .run(
            &proptest::collection::vec(0..NETWORKS.len(), 1..6),
            |asked| {
                for index in asked {
                    let (network, secret, _) = NETWORKS[index];
                    let answered = keyring.secret(network);
                    proptest::prop_assert_eq!(
                        answered,
                        Ok((secret.word().to_owned(), secret_of(network))),
                        "{}",
                        network
                    );
                }
                Ok(())
            },
        )
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
}

/// Verifies: REQ-VAULT-138, decision 0216. Technique: partition -- a
/// process of another unit, and one of no unit. Oracle: specification
/// (decision 0032 as amended 2026-12-31: the Network Manager's unit alone).
///
/// Anyone but the Network Manager's unit is answered `PermissionDenied`
/// before its call is read, and said as a warning that names the unit.
#[test]
fn a_caller_of_another_unit_is_refused_before_its_call_is_read() {
    for (unit, within) in [
        (Some("other.service"), "other.service"),
        (None, "no unit of the system's manager"),
    ] {
        let keyring = keyring(&Started {
            unit,
            ..Started::default()
        });
        let Err((error, _)) = keyring.secret("dsl") else {
            panic!("{within}: nothing is given to a stranger");
        };
        assert_eq!(error, Failure::PermissionDenied.word(), "{within}");
        let said = keyring.said();
        assert_eq!(said.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
        assert!(
            said.text.contains(&format!("is in {within}, not {ASKER}")),
            "{}",
            said.text
        );
    }
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- the Network
/// Manager's connection ended before its call, and ended halfway through
/// it. Oracle: specification.
///
/// A connection that ends before its call is whole is said and answered
/// nothing, as is one whose message is none the protocol reads, or that
/// hands a descriptor where none is taken; and the next request is
/// answered as ever.
#[test]
fn a_connection_ended_mid_request_is_said_and_the_next_answered() {
    let keyring = keyring(&Started::default());
    drop(UnixStream::connect(&keyring.socket).expect("connected"));
    let mut half = UnixStream::connect(&keyring.socket).expect("connected");
    std::io::Write::write_all(&mut half, &call("dsl")[..10]).expect("half a call");
    drop(half);
    for _ in 0..2 {
        let said = keyring.said();
        assert_eq!(said.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
        assert!(
            said.text
                .ends_with("the Network Manager ended its connection before it asked"),
            "{}",
            said.text
        );
    }
    let unread = |message: &[u8], handed: Vec<OwnedFd>| {
        let stream = UnixStream::connect(&keyring.socket).expect("connected");
        let mut connection = Connection::new(stream, 1 << 16, Descriptors::Taken);
        connection.send(message, handed);
        assert!(connection.flush().expect("sent"), "sent whole");
        let deadline = Instant::now() + WAIT;
        ready(&connection, PollFlags::IN, deadline, WAIT).expect("closed in time");
        assert_eq!(connection.fill().expect("read"), Filled::Ended, "no answer");
        let said = keyring.said();
        assert_eq!(said.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
        said.text
    };
    let mut parameters = Map::new();
    parameters.insert("network".to_owned(), json!("dsl"));
    let nameless = Call::new("NetworkSecret", parameters).json();
    let text = unread(&nameless, Vec::new());
    assert!(
        text.contains("could not be read or answered: a message could not be read"),
        "{text}"
    );
    let handed = OwnedFd::from(std::fs::File::open("/").expect("a descriptor"));
    let text = unread(&call("dsl"), vec![handed]);
    assert!(
        text.ends_with("could not be read or answered: descriptors came where none are taken"),
        "{text}"
    );
    assert_eq!(
        keyring.secret("wifi"),
        Ok(("passphrase".to_owned(), secret_of("wifi")))
    );
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- a call that comes
/// after the keyring's deadline. Oracle: specification (§5d rule 38: every
/// wait has its deadline).
///
/// A caller that sends nothing within the keyring's patience -- none at
/// all, here -- is given up: the connection closed with no answer, and
/// said as a warning.
#[test]
fn a_call_after_the_deadline_is_answered_nothing() {
    let keyring = keyring(&Started {
        patience: Duration::ZERO,
        ..Started::default()
    });
    let mut late = UnixStream::connect(&keyring.socket).expect("connected");
    ready(&late, PollFlags::IN, Instant::now() + WAIT, WAIT).expect("closed in time");
    let mut answer = Vec::new();
    std::io::Read::read_to_end(&mut late, &mut answer).expect("closed");
    assert_eq!(answer, b"", "nothing answered");
    let said = keyring.said();
    assert_eq!(said.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
    assert!(
        said.text
            .contains("the Network Manager's call could not be read or answered"),
        "{}",
        said.text
    );
}

/// Verifies: REQ-VAULT-138. Technique: partition -- the service
/// interface's calls, a reply, and a call the interface refuses. Oracle:
/// specification (the Varlink service interface; decision 0136).
///
/// The service interface is answered, the interface's description among
/// it, and what is no call the interface answers is refused with the
/// protocol's error, said as a warning.
#[test]
fn the_service_interface_is_answered_and_what_is_no_call_refused() {
    let keyring = keyring(&Started::default());
    let (info, _) = keyring.asked(&Call::new("org.varlink.service.GetInfo", Map::new()).json());
    assert_eq!(info.error, None, "{info:?}");
    assert_eq!(
        info.parameters["interfaces"],
        json!(["org.varlink.service", networks::INTERFACE])
    );
    let mut parameters = Map::new();
    parameters.insert("interface".to_owned(), json!(networks::INTERFACE));
    let (description, _) =
        keyring.asked(&Call::new("org.varlink.service.GetInterfaceDescription", parameters).json());
    assert_eq!(
        description.parameters["description"],
        json!(DEFINITION.description())
    );
    let (reply, _) = keyring.asked(br#"{"parameters":{}}"#);
    assert_eq!(
        reply,
        Failure::InvalidParameter("reply".to_owned()).into_reply()
    );
    let refused = keyring.said();
    assert_eq!(refused.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
    let (other, _) = keyring.asked(&Call::new("de.ts13.atomos.Other.Thing", Map::new()).json());
    assert_eq!(
        other,
        Failure::InterfaceNotFound("de.ts13.atomos.Other".to_owned()).into_reply()
    );
    let (unknown, _) = keyring.asked(&Call::new("org.varlink.service.Other", Map::new()).json());
    assert_eq!(
        unknown,
        Failure::MethodNotFound("org.varlink.service.Other".to_owned()).into_reply()
    );
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- a socket the
/// loop cannot wait on. Oracle: specification (decision 0032 as amended
/// 2026-12-31: nothing of the networks stops the vault; what ends their
/// answering is said).
///
/// Where the loop cannot wait on the socket it is handed -- a file, which
/// epoll(7) refuses -- no network's secret is answered any more, said at
/// error, and the serving returns.
#[test]
fn a_socket_the_loop_cannot_wait_on_ends_the_answering_said() {
    let at = shallow();
    let file = std::fs::File::create(at.path().join("no-socket")).expect("a file");
    let listener = UnixListener::from(OwnedFd::from(file));
    let answerer = Answerer {
        plan: None,
        holding: Holding::Shut(Cause::PassphraseRefused),
        asker: ASKER.to_owned(),
        processes: placed_in(at.path(), Some(ASKER)),
        patience: PATIENCE,
    };
    let mut journal = atomos_journal::Recording::default();
    networks::serve(listener, answerer, &mut journal);
    let said = journal.entries.pop().expect("said");
    assert_eq!(said.priority, Priority::Error);
    assert_eq!(said.message, Some(&KEYRING_NETWORK_SECRET_REFUSED));
    assert!(
        said.text
            .contains("no network's secret is answered any more"),
        "{}",
        said.text
    );
}

/// Verifies: REQ-VAULT-138 and Q-499. Technique: state transition, the
/// socket shut for reading before the first wait. Oracle:
/// `atomos_serving::accepting`'s word of a shut socket (`POLLRDHUP` with
/// nothing to accept).
///
/// A socket shut for reading -- by another holder of it -- ends the
/// answering rather than turning without end: said once, at warning, and
/// the serving returns.
#[test]
fn a_socket_shut_for_reading_ends_the_answering_said() {
    let at = shallow();
    let listener = UnixListener::bind(at.path().join("networks")).expect("bound");
    listener.set_nonblocking(true).expect("made not to wait");
    let copy = listener.try_clone().expect("a copy");
    UnixStream::from(OwnedFd::from(copy))
        .shutdown(Shutdown::Read)
        .expect("shut for reading");
    let answerer = Answerer {
        plan: None,
        holding: Holding::Shut(Cause::PassphraseRefused),
        asker: ASKER.to_owned(),
        processes: placed_in(at.path(), Some(ASKER)),
        patience: PATIENCE,
    };
    let mut journal = atomos_journal::Recording::default();
    networks::serve(listener, answerer, &mut journal);
    let said = journal
        .entries
        .iter()
        .map(|said| (said.priority, said.message))
        .collect::<Vec<_>>();
    assert_eq!(said, [(Priority::Warning, Some(&SOCKET_SHUT))]);
}

/// Verifies: REQ-VAULT-138. Technique: partition -- each way a message is
/// no call the interface answers. Oracle: specification (the Varlink
/// protocol; the interface's description).
///
/// The one reader takes a call of `NetworkSecret` with a network's name,
/// and the service interface's calls, and refuses everything else naming
/// what: more answers, none, another protocol, another interface or
/// method, a parameter of another name, a network of no name.
#[test]
fn the_reader_takes_a_request_and_refuses_everything_else_naming_what() {
    assert_eq!(
        networks::read(&call("dsl")).expect("a request"),
        Request::Secret(name("dsl"))
    );
    let info = Call::new("org.varlink.service.GetInfo", Map::new());
    assert_eq!(
        networks::read(&info.json()).expect("a request"),
        Request::Service(info)
    );
    let with = |change: &dyn Fn(&mut Call)| {
        let mut parameters = Map::new();
        parameters.insert("network".to_owned(), json!("dsl"));
        let mut call = Call::new(METHOD, parameters);
        change(&mut call);
        match networks::read(&call.json()) {
            Err(Unread::Refused(failure)) => failure,
            other => panic!("{call:?} read as {other:?}"),
        }
    };
    let parameter = |word: &str| Failure::InvalidParameter(word.to_owned());
    assert_eq!(with(&|call| call.more = true), parameter("more"));
    assert_eq!(with(&|call| call.oneway = true), parameter("oneway"));
    assert_eq!(with(&|call| call.upgrade = true), parameter("upgrade"));
    assert_eq!(
        with(&|call| call.method = "de.ts13.atomos.Login.NetworkSecret".to_owned()),
        Failure::InterfaceNotFound("de.ts13.atomos.Login".to_owned())
    );
    assert_eq!(
        with(&|call| call.method = "de.ts13.atomos.Keyring.Secret".to_owned()),
        Failure::MethodNotFound("de.ts13.atomos.Keyring.Secret".to_owned())
    );
    assert_eq!(
        with(&|call| {
            call.parameters
                .insert("entry".to_owned(), json!("dsl_secret"));
        }),
        parameter("entry")
    );
    for network in [json!(""), json!(7), Value::Null] {
        assert_eq!(
            with(&|call| {
                call.parameters
                    .insert("network".to_owned(), network.clone());
            }),
            parameter("network"),
            "{network}"
        );
    }
    assert_eq!(
        with(&|call| {
            call.parameters.clear();
        }),
        parameter("network")
    );
    assert!(matches!(
        networks::read(br#"{"parameters":{}}"#),
        Err(Unread::Reply)
    ));
    assert!(matches!(
        networks::read(b"no message"),
        Err(Unread::Message(_))
    ));
    // A method of no interface is no message the protocol reads.
    let mut nameless = Call::new(METHOD, Map::new());
    nameless.method = "NetworkSecret".to_owned();
    assert!(matches!(
        networks::read(&nameless.json()),
        Err(Unread::Message(_))
    ));
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- a socket that
/// cannot be made, a plan that is none, and one that cannot be read; and
/// an image without a plan, and with one. Oracle: specification (decision
/// 0032 as amended 2026-12-31: nothing of the networks stops the vault;
/// the image without a plan makes no socket).
///
/// Where the image carries no plan, no socket is made and nothing said.
/// Where it does, the socket is bound -- one a stopped keyring left taken
/// away first -- and the plan read; a plan that cannot be read is said at
/// error and answered as none, and a socket that cannot be made is said
/// and nothing bound -- the keyring goes on either way.
#[test]
fn neither_a_socket_nor_a_plan_that_cannot_be_had_stops_the_keyring() {
    let at = shallow();
    let mut journal = atomos_journal::Recording::default();
    let socket = at.path().join("unplanned");
    assert!(
        networks::bound(&socket, &at.path().join("no-plan"), &mut journal).is_none(),
        "an image without a plan"
    );
    assert!(!socket.exists(), "no socket made");
    // A plan the build writes, read as written: one of no networks, the
    // reader's checks of a whole one being its own crate's.
    let written = Plan {
        machine: "router".to_owned(),
        ..Plan::default()
    };
    let file = at.path().join("plan.json");
    std::fs::write(&file, written.json()).expect("written");
    let planned = at.path().join("planned");
    drop(networks::bound(&planned, &file, &mut journal).expect("bound"));
    // Bound again where the keyring before left its socket's file.
    let again = networks::bound(&planned, &file, &mut journal).expect("bound anew");
    assert_eq!(again.plan, Some(written));
    assert!(journal.entries.is_empty(), "{:?}", journal.entries);
    std::fs::write(&file, b"no plan").expect("written");
    for (what, path) in [("no plan", file.as_path()), ("a directory", at.path())] {
        let bound = networks::bound(&at.path().join(what.replace(' ', "-")), path, &mut journal)
            .expect("bound");
        assert_eq!(bound.plan, None, "{what}");
        let said = journal.entries.pop().expect("said");
        assert_eq!(said.priority, Priority::Error, "{what}");
        assert_eq!(
            said.message,
            Some(&KEYRING_NETWORK_SECRET_REFUSED),
            "{what}"
        );
        assert!(
            said.text
                .contains("cannot be read, so no network's secret is given"),
            "{what}: {}",
            said.text
        );
    }
    assert!(
        networks::bound(
            &at.path().join("nowhere").join("networks"),
            &file,
            &mut journal
        )
        .is_none(),
        "no socket where its directory is not"
    );
    let said = journal.entries.pop().expect("said");
    assert_eq!(said.priority, Priority::Error);
    assert!(
        said.text
            .contains("cannot be made, so no network's secret is given"),
        "{}",
        said.text
    );
}

/// Verifies: REQ-VAULT-138. Technique: specification-based -- the socket's
/// file and its directory. Oracle: specification (the coordinator's ruling
/// of 2026-12-31 on the review: a directory of its own, reachable by the
/// Network Manager's account alone; inode(7): a directory's set-group-ID
/// bit gives what is made in it the directory's group; unix(7): connect
/// asks to write the socket's file).
///
/// Bound in a directory whose group is the Network Manager's, set-group-ID
/// as the image makes it, the socket's file is its owner's and that group's
/// to connect to, and nobody else's: `0660`, its group the directory's.
#[test]
fn the_socket_is_the_network_manager_s_group_s_alone_to_reach() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let at = shallow();
    let directory = at.path().join("networks");
    std::fs::create_dir(&directory).expect("made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own directory, set-group-ID as the image's tmpfiles line makes the keyring's networks directory; mkdir(2) takes no set-group-ID bit from its mode"
    )]
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o2750))
        .expect("set-group-ID");
    let plan = at.path().join("plan.json");
    std::fs::write(&plan, Plan::default().json()).expect("written");
    let socket = directory.join("networks");
    let mut journal = atomos_journal::Recording::default();
    let _bound = networks::bound(&socket, &plan, &mut journal).expect("bound");
    let made = std::fs::metadata(&socket).expect("the socket");
    assert_eq!(made.permissions().mode() & 0o7777, networks::MODE);
    assert_eq!(networks::MODE, 0o660);
    assert_eq!(
        made.gid(),
        std::fs::metadata(&directory).expect("its directory").gid()
    );
    assert_eq!(
        std::fs::metadata(&directory)
            .expect("its directory")
            .permissions()
            .mode()
            & 0o7777,
        0o2750
    );
}

/// Verifies: REQ-VAULT-138, decision 0216. Technique: scenario -- the
/// keyring's own wiring, as its program starts it. Oracle: specification
/// (the Network Manager's unit alone is answered, as the kernel places who
/// asks).
///
/// The socket bound is answered on a thread of its own, judged by the
/// machine's own processes: the test, which runs in no unit of the Network
/// Manager's, is refused; nothing bound, nothing is answered.
#[test]
fn the_keyring_answers_on_its_own_thread_by_the_machine_s_processes() {
    let at = shallow();
    let mut journal = atomos_journal::Recording::default();
    let socket = at.path().join("networks");
    let plan = at.path().join("plan.json");
    std::fs::write(&plan, Plan::default().json()).expect("written");
    let bound = networks::bound(&socket, &plan, &mut journal);
    networks::answering(bound, Holding::Shut(Cause::PassphraseRefused));
    networks::answering(None, Holding::Shut(Cause::PassphraseRefused));
    let keyring = Keyring {
        socket,
        heard: mpsc::channel().1,
        kept: None,
        _at: at,
    };
    let Err((error, _)) = keyring.secret("dsl") else {
        panic!("the test is no process of the Network Manager's");
    };
    assert_eq!(error, Failure::PermissionDenied.word());
}
