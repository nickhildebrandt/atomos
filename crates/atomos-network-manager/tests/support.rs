// SPDX-License-Identifier: Apache-2.0

//! The support snapshot (roadmap M21.23): the whole model as one document,
//! pseudonymised by default under a key drawn for it -- each value that
//! names a person or their machine one pseudonym throughout, two snapshots
//! sharing none, what is the machine's own kept --, the full form on
//! request, bounded with what it leaves out said; and no secret the service
//! holds in it, whatever the secret is.

mod common;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use atomos_json::{Value, json};
use atomos_network_manager::model::{
    Cause, CauseKind, EnforcementObject, Key, Kind, LeaseObject, Model, NeighbourObject, Object,
    ServedLeaseObject,
};
use atomos_network_manager::profile::layer::{Change, Layer};
use atomos_network_manager::profile::{Kind as ProfileKind, Owner, Profile, Wlan};
use atomos_network_manager::server::{Asking, wire};
use atomos_network_manager::supplicant::network::Passphrase;
use atomos_network_manager::support::{
    BOUND, Connection, Document, Form, Pseudonyms, Served, document,
};
use atomos_network_manager::transaction::{Layers, Transactions};
use atomos_network_manager::wifi::security::Proven;
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy;

use common::{CARDS, Fake, WALL, asked, gateway, lineage};

/// The key of `byte`: it and the bytes after it, each its own, so that its
/// digits are no run a document's other text holds by chance (a digest
/// of one byte repeated is).
fn snapshot_key(byte: u8) -> [u8; atomos_secret::KEY] {
    std::array::from_fn(|index| byte.wrapping_add(u8::try_from(index).expect("small")))
}

/// The pseudonyms made under the key of `byte`.
fn pseudonyms(byte: u8) -> Pseudonyms {
    Pseudonyms::under(&atomos_secret::SecretBox::new(Box::new(snapshot_key(byte)))).expect("a key")
}

/// The pseudonym of `value`, a `what`, under the key of `byte`s, made as
/// the snapshot's specification says -- HMAC-SHA-256 of the word, a NUL
/// and the value, its first eight bytes -- by the cryptography crate's MAC
/// itself.
fn expected(byte: u8, what: &str, value: &str) -> String {
    let key = atomos_cryptography::mac::Key::new(&atomos_secret::SecretBox::new(Box::new(
        snapshot_key(byte),
    )))
    .expect("a key");
    let mac: [u8; 32] = key
        .sign(&[what.as_bytes(), &[0], value.as_bytes()].concat())
        .expect("a MAC");
    format!("{what}-{}", atomos_hexadecimal::encode(&mac[..8]))
}

/// The server's part of a test's document.
fn served_part() -> Served {
    Served {
        machine: "gw01".to_owned(),
        plan: Some("ab".repeat(32)),
        connections: vec![Connection {
            who: "atomos-firewall".to_owned(),
            uid: 990,
            subscribed: vec!["enforcement"],
            waiting: false,
        }],
        acknowledged: Some(2),
    }
}

/// A served lease of the lan's.
fn client(address: &str, hardware: &str, hostname: Option<&str>) -> (Key, Object) {
    (
        (Kind::ServedLease, format!("lan/{address}")),
        Object::ServedLease(ServedLeaseObject {
            network: "lan".to_owned(),
            address: address.to_owned(),
            hardware: hardware.to_owned(),
            hostname: hostname.map(str::to_owned),
            expires: WALL + 3600,
        }),
    )
}

/// An element of the quarantine, of `element`, for `cause`.
fn quarantine(element: &str, cause: &str) -> (Key, Object) {
    (
        (Kind::Enforcement, format!("respond.quarantined/{element}")),
        Object::Enforcement(EnforcementObject {
            set: "respond.quarantined".to_owned(),
            element: element.to_owned(),
            expires: Some(WALL + 600),
            cause: cause.to_owned(),
            requester: "atomos-respond".to_owned(),
        }),
    )
}

/// The uplink's lease: the machine's own address.
fn uplink() -> (Key, Object) {
    (
        (Kind::Lease, "uplink".to_owned()),
        Object::Lease(LeaseObject {
            network: "uplink".to_owned(),
            address: "203.0.113.10/24".to_owned(),
            router: Some("203.0.113.1".to_owned()),
            routes: Vec::new(),
        }),
    )
}

/// A neighbour on the uplink, its chassis by its hardware address and its
/// port by its name, saying its name, its descriptions, and the lan's
/// client's address as the one it is managed at.
fn modem() -> (Key, Object) {
    (
        (
            Kind::Neighbour,
            "uplink/macAddress/020000000002/interfaceName/7067".to_owned(),
        ),
        Object::Neighbour(modem_heard()),
    )
}

/// The neighbour of [`modem`].
fn modem_heard() -> NeighbourObject {
    NeighbourObject {
        link: "uplink".to_owned(),
        chassis_subtype: "macAddress".to_owned(),
        chassis_identifier: "020000000002".to_owned(),
        port_subtype: "interfaceName".to_owned(),
        port_identifier: "7067".to_owned(),
        chassis: "02:00:00:00:00:02".to_owned(),
        port: "pg".to_owned(),
        time_to_live: 120,
        port_description: Some("WAN port".to_owned()),
        system_name: Some("modem".to_owned()),
        system_description: Some("Modem 7590".to_owned()),
        capabilities: None,
        management_addresses: vec!["192.168.10.50".to_owned()],
    }
}

/// A model holding `objects`, committed in one transaction a fact made.
fn model_holding(objects: Vec<(Key, Object)>) -> Model {
    let mut model = Model {
        lineage: lineage(1),
        ..Model::default()
    };
    model.commit(
        &objects.into_iter().collect(),
        Cause::from(CauseKind::Fact, "atomos-kea-leases"),
        WALL,
        "taken",
    );
    model
}

/// `document` as JSON text.
fn json_text(document: &Document) -> String {
    atomos_json::to_string(document).expect("JSON")
}

/// Verifies: REQ-OBSERVE-286. Technique: partition. Oracle: specification.
///
/// Pseudonymised, the client of a served lease -- its address, its
/// hardware address, its name --, an element's address and cause and a
/// neighbour's hardware address are their pseudonyms, the keys made of
/// them; the client's address one pseudonym in its lease and in its
/// quarantine; the machine's own lease, the requester and the rest as
/// the model holds them.
#[test]
fn the_pseudonymised_form_names_no_client_and_keeps_the_machine_s_own() {
    let model = model_holding(vec![
        client("192.168.10.50", "02:00:00:00:00:01", Some("printer")),
        quarantine("192.168.10.50/32", "scanned the lan"),
        uplink(),
        modem(),
    ]);
    let made = document(&model, served_part(), Some(&pseudonyms(7)), BOUND).expect("a document");
    let address = expected(7, "address", "192.168.10.50");
    let hardware = expected(7, "hardware", "02:00:00:00:00:01");
    let modem_hardware = expected(7, "hardware", "02:00:00:00:00:02");
    let modem_port = expected(7, "identifier", "pg");
    let generation = model.generation;
    assert_eq!(made.form, Form::Pseudonymised);
    assert_eq!(
        made.objects,
        [
            wire(
                &(Kind::Lease, "uplink".to_owned()),
                generation,
                Some(&uplink().1)
            ),
            wire(
                &(Kind::ServedLease, format!("lan/{address}")),
                generation,
                Some(&Object::ServedLease(ServedLeaseObject {
                    network: "lan".to_owned(),
                    address: address.clone(),
                    hardware,
                    hostname: Some(expected(7, "name", "printer")),
                    expires: WALL + 3600,
                })),
            ),
            wire(
                &(
                    Kind::Enforcement,
                    format!("respond.quarantined/{address}/32")
                ),
                generation,
                Some(&Object::Enforcement(EnforcementObject {
                    set: "respond.quarantined".to_owned(),
                    element: format!("{address}/32"),
                    expires: Some(WALL + 600),
                    cause: expected(7, "cause", "scanned the lan"),
                    requester: "atomos-respond".to_owned(),
                })),
            ),
            wire(
                &(
                    Kind::Neighbour,
                    format!("uplink/macAddress/{modem_hardware}/interfaceName/{modem_port}")
                ),
                generation,
                Some(&Object::Neighbour(NeighbourObject {
                    chassis_identifier: modem_hardware.clone(),
                    chassis: modem_hardware.clone(),
                    port_identifier: modem_port.clone(),
                    port: modem_port.clone(),
                    port_description: Some(expected(7, "description", "WAN port")),
                    system_name: Some(expected(7, "name", "modem")),
                    system_description: Some(expected(7, "description", "Modem 7590")),
                    // The client's address, one pseudonym with its lease's.
                    management_addresses: vec![address.clone()],
                    ..modem_heard()
                })),
            ),
        ]
    );
    // The rest of the document as the model and the server have it.
    assert_eq!(made.machine, "gw01");
    assert_eq!(made.plan, Some("ab".repeat(32)));
    assert_eq!(made.lineage, lineage(1));
    assert_eq!(made.acknowledged, Some(2));
    assert_eq!(made.connections, served_part().connections);
    assert_eq!(made.transactions, Vec::from(model.history.clone()));
    assert!(made.omitted.is_empty());
}

/// Verifies: REQ-OBSERVE-286. Technique: partition. Oracle: specification.
///
/// The full form is the model as it holds it, every object as the
/// interface carries it.
#[test]
fn the_full_form_is_the_model_as_it_holds_it() {
    let model = model_holding(vec![
        client("192.168.10.50", "02:00:00:00:00:01", None),
        quarantine("192.168.10.48/29", "scanned the lan"),
    ]);
    let made = document(&model, served_part(), None, BOUND).expect("a document");
    assert_eq!(made.form, Form::Full);
    let carried: Vec<Value> = model
        .entries
        .iter()
        .map(|(key, entry)| wire(key, entry.generation(), Some(&entry.object)))
        .collect();
    assert_eq!(made.objects, carried);
    let written: Value = atomos_json::from_str(&json_text(&made)).expect("JSON");
    assert_eq!(written["form"], json!("full"));
    assert_eq!(
        written["transactions"][0]["causes"],
        json!([{ "kind": "fact", "from": "atomos-kea-leases" }])
    );
}

/// Verifies: REQ-OBSERVE-286. Technique: boundary. Oracle: specification.
///
/// A document is its bound at most: at a bound it fills exactly every
/// object is in; a byte less leaves the last out, and says of which kind.
#[test]
fn a_document_holds_its_bound_and_says_what_it_left_out() {
    let model = model_holding(
        (0..20_u8)
            .map(|host| {
                client(
                    &Ipv4Addr::new(192, 168, 10, 20 + host).to_string(),
                    "02:00:00:00:00:01",
                    Some("printer"),
                )
            })
            .collect(),
    );
    let whole = document(&model, served_part(), None, BOUND).expect("a document");
    assert!(whole.omitted.is_empty());
    // What the document takes: its text, and room to say what it leaves
    // out, of each kind a number as long as any.
    let room: usize = Kind::ALL
        .iter()
        .map(|kind| format!("\"{}\":{},", kind.word(), usize::MAX).len())
        .sum();
    let fills = json_text(&whole).len() + room;
    let exactly = document(&model, served_part(), None, fills).expect("a document");
    assert_eq!(exactly.objects, whole.objects);
    let short = document(&model, served_part(), None, fills - 1).expect("a document");
    assert_eq!(short.objects, whole.objects[..19]);
    assert_eq!(short.omitted, BTreeMap::from([(Kind::ServedLease, 1)]));
    assert!(json_text(&short).len() < fills);
    // Whatever the bound, a document holding an object is within it, its
    // text measured as written -- each object left out counted.
    for bound in (fills.saturating_sub(8000)..=fills).step_by(37) {
        let made = document(&model, served_part(), None, bound).expect("a document");
        let held = made.objects.len();
        assert!(held == 0 || json_text(&made).len() <= bound, "{bound}");
        assert_eq!(made.omitted.values().sum::<usize>() + held, 20, "{bound}");
    }
    // A bound below what the document is without objects holds none.
    let none = document(&model, served_part(), None, 0).expect("a document");
    assert_eq!(none.objects, Vec::<Value>::new());
    assert_eq!(none.omitted, BTreeMap::from([(Kind::ServedLease, 20)]));
}

/// Verifies: REQ-OBSERVE-286. Technique: partition. Oracle: specification.
///
/// A client that gave no name is pseudonymised without one: its address
/// and hardware address are pseudonyms, and no name is made up for it.
#[test]
fn a_client_without_a_name_is_pseudonymised_without_one() {
    let model = model_holding(vec![client("192.168.10.51", "02:00:00:00:00:03", None)]);
    let made = document(&model, served_part(), Some(&pseudonyms(7)), BOUND).expect("a document");
    let address = expected(7, "address", "192.168.10.51");
    assert_eq!(
        made.objects,
        [wire(
            &(Kind::ServedLease, format!("lan/{address}")),
            model.generation,
            Some(&Object::ServedLease(ServedLeaseObject {
                network: "lan".to_owned(),
                address: address.clone(),
                hardware: expected(7, "hardware", "02:00:00:00:00:03"),
                hostname: None,
                expires: WALL + 3600,
            }))
        )]
    );
}

/// Verifies: REQ-OBSERVE-286. Technique: partition. Oracle: specification.
///
/// The pseudonymised form says its objects in the order of their
/// pseudonymised keys, never in the model's -- which the clients'
/// addresses decide, so that a lease's rank among the lan's would tell its
/// address --; the full form in the model's.
#[test]
fn no_object_s_rank_tells_a_client_s_address() {
    let addresses: Vec<String> = (20..28_u8)
        .map(|host| Ipv4Addr::new(192, 168, 10, host).to_string())
        .collect();
    let model = model_holding(
        addresses
            .iter()
            .map(|address| client(address, "02:00:00:00:00:01", None))
            .collect(),
    );
    let keys = |made: &Document| -> Vec<String> {
        made.objects
            .iter()
            .map(|object| object["key"].as_str().expect("a key").to_owned())
            .collect()
    };
    let made = document(&model, served_part(), Some(&pseudonyms(7)), BOUND).expect("a document");
    let in_the_model_s_order: Vec<String> = addresses
        .iter()
        .map(|address| format!("lan/{}", expected(7, "address", address)))
        .collect();
    let mut sorted = in_the_model_s_order.clone();
    sorted.sort();
    // The test holds only where the two orders differ, as they do here.
    assert_ne!(sorted, in_the_model_s_order);
    assert_eq!(keys(&made), sorted);
    let whole = document(&model, served_part(), None, BOUND).expect("a document");
    let in_order: Vec<String> = addresses
        .iter()
        .map(|address| format!("lan/{address}"))
        .collect();
    assert_eq!(keys(&whole), in_order);
}

/// Verifies: REQ-OBSERVE-286. Technique: partition. Oracle: specification.
///
/// A pseudonym is the word of what it stands for and 16 hexadecimal
/// digits; one value of two kinds is two pseudonyms; drawn keys are two.
#[test]
fn a_pseudonym_names_its_kind_and_is_the_key_s_own() {
    let one = pseudonyms(1);
    let pseudonym = one.of("address", "192.168.10.50").expect("made");
    assert_eq!(pseudonym, expected(1, "address", "192.168.10.50"));
    assert_eq!(pseudonym.len(), "address-".len() + 16);
    assert_ne!(
        one.of("name", "192.168.10.50").expect("made")["name-".len()..],
        pseudonym["address-".len()..]
    );
    let drawn = Pseudonyms::drawn().expect("drawn");
    let again = Pseudonyms::drawn().expect("drawn");
    assert_ne!(
        drawn.of("address", "192.168.10.50").expect("made"),
        again.of("address", "192.168.10.50").expect("made")
    );
    assert_eq!(format!("{drawn:?}"), "Pseudonyms { .. }");
}

/// A client: its last octet, its hardware address's last octet, and the
/// name it gave.
fn clients() -> impl Strategy<Value = Vec<(u8, u8, String)>> {
    proptest::collection::vec((2..250_u8, 1..250_u8, "pc-[a-z0-9]{6,12}"), 1..12)
}

/// Every pseudonym `text` holds, by its words, replaced by its word alone.
fn unnamed(text: &str) -> String {
    let mut out = text.to_owned();
    for word in [
        "address",
        "hardware",
        "name",
        "cause",
        "identifier",
        "description",
    ] {
        let mut kept = String::new();
        let mut rest = out.as_str();
        let marker = format!("{word}-");
        while let Some(at) = rest.find(&marker) {
            let after = &rest[at + marker.len()..];
            let digits = after.bytes().take_while(u8::is_ascii_hexdigit).count();
            kept.push_str(&rest[..at + marker.len()]);
            if digits != 16 {
                kept.push_str(&after[..digits]);
            }
            rest = &after[digits..];
        }
        kept.push_str(rest);
        out = kept;
    }
    out
}

/// The model of `clients`, each quarantined for a cause naming its name,
/// and heard as a neighbour saying all it is.
fn model_of(clients: &[(u8, u8, String)]) -> Model {
    let mut objects = Vec::new();
    for (host, hardware, name) in clients {
        let address = Ipv4Addr::new(192, 168, 10, *host).to_string();
        objects.push(client(
            &address,
            &format!("02:00:00:00:00:{hardware:02x}"),
            Some(name),
        ));
        objects.push(quarantine(
            &format!("{address}/32"),
            &format!("{name} scanned"),
        ));
        objects.push((
            (
                Kind::Neighbour,
                format!("lan/macAddress/0200000000{hardware:02x}/networkAddress/{host}"),
            ),
            Object::Neighbour(NeighbourObject {
                link: "lan".to_owned(),
                chassis_identifier: format!("0200000000{hardware:02x}"),
                chassis: format!("02:00:00:00:00:{hardware:02x}"),
                port_subtype: "networkAddress".to_owned(),
                port_identifier: format!("{host}"),
                port: address.clone(),
                port_description: Some(format!("{name} port")),
                system_name: Some(name.clone()),
                system_description: Some(format!("{name} system")),
                management_addresses: vec![address.clone()],
                ..modem_heard()
            }),
        ));
    }
    model_holding(objects)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-OBSERVE-286. Technique: property. Oracle: invariant.
    ///
    /// For any clients under any key: no client's address, hardware
    /// address or name, no cause and nothing a neighbour said of itself is
    /// in the pseudonymised document's text; a client's address is one
    /// pseudonym in its lease, its quarantine and what it said as a
    /// neighbour; and another key changes the pseudonyms alone -- the
    /// document is the same with each pseudonym's digits taken away.
    #[test]
    fn no_client_is_named_and_the_key_changes_the_pseudonyms_alone(
        clients in clients(),
        (one, two) in (0..=255_u8, 0..=255_u8).prop_filter("two keys", |(one, two)| one != two),
    ) {
        let model = model_of(&clients);
        let first = document(&model, served_part(), Some(&pseudonyms(one)), BOUND).expect("a document");
        let written = json_text(&first);
        for (host, hardware, name) in &clients {
            let address = Ipv4Addr::new(192, 168, 10, *host).to_string();
            prop_assert!(!written.contains(&format!("\"{address}")), "{address}");
            prop_assert!(!written.contains(&format!("00:{hardware:02x}\"")), "{hardware}");
            prop_assert!(!written.contains(&format!("0200000000{hardware:02x}")), "{hardware}");
            prop_assert!(!written.contains(name.as_str()), "{name}");
            let pseudonym = expected(one, "address", &address);
            let (said, element) = (format!("\"{pseudonym}\""), format!("\"{pseudonym}/32\""));
            prop_assert!(written.contains(&said), "{said}");
            prop_assert!(written.contains(&element), "{element}");
        }
        prop_assert!(!written.contains(&atomos_hexadecimal::encode(snapshot_key(one))));
        let second = document(&model, served_part(), Some(&pseudonyms(two)), BOUND).expect("a document");
        prop_assert!(json_text(&second) != written);
        prop_assert_eq!(unnamed(&json_text(&second)), unnamed(&written));
    }
}

/// The gateway's model after a profile for everyone holding the
/// passphrase `passphrase` is kept -- and kept it is, which the test would
/// otherwise prove nothing by.
fn kept_with(passphrase: &str) -> Model {
    // A machine where persons sit: only there are profiles kept.
    let layers = Layers {
        profiles: Layer::new(true, Vec::new()),
        ..Layers::default()
    };
    let mut transactions = Transactions::new(gateway(), false, layers);
    let mut model = Model {
        lineage: lineage(1),
        ..Model::default()
    };
    let mut fake = Fake::with_cards(&CARDS);
    let now = std::time::Instant::now();
    let mut advance = |transactions: &mut Transactions, model: &mut Model, look| {
        transactions
            .advance(&mut fake, model, None, (now, WALL), look)
            .expect("an advance");
    };
    advance(&mut transactions, &mut model, Some(CauseKind::Start));
    let profile = Profile {
        name: "Office".to_owned(),
        owner: Owner::Everyone,
        autoconnect: true,
        kind: ProfileKind::Wlan(Wlan {
            ssid: "6f6666696365".to_owned(),
            hidden: false,
            proven: Proven::Secret,
            frequencies: Vec::new(),
            passphrase: Some(Passphrase::new(passphrase.to_owned())),
        }),
    };
    transactions
        .admit(asked(
            1,
            Asking::Profiles {
                changes: vec![Change::Keep(profile)],
                rollback: None,
            },
        ))
        .expect("admitted");
    advance(&mut transactions, &mut model, None);
    assert!(
        transactions
            .admitted()
            .profiles
            .kept()
            .any(|kept| kept.name == "Office"),
        "the profile is kept"
    );
    model
}

proptest! {
    // Each case runs the gateway's transactions twice, a profile kept
    // through each; the passphrase is the one thing that varies, so a
    // quarter of the tier's default is ample.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-OBSERVE-286. Technique: property. Oracle: invariant
    /// (metamorphic).
    ///
    /// Whatever passphrase a profile the service holds keeps, the snapshot
    /// is the same, in the full form as well: no secret enters it, since
    /// nothing of it reaches the model the snapshot is made of.
    #[test]
    fn a_secret_the_service_holds_never_reaches_the_snapshot(
        one in "[A-Za-z0-9]{12,40}",
        two in "[A-Za-z0-9]{12,40}",
    ) {
        let first = kept_with(&one);
        let second = kept_with(&two);
        let written = json_text(&document(&first, served_part(), None, BOUND).expect("a document"));
        prop_assert_eq!(
            &written,
            &json_text(&document(&second, served_part(), None, BOUND).expect("a document"))
        );
        prop_assert!(!written.contains(&one));
    }
}
