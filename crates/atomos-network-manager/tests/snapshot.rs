// SPDX-License-Identifier: Apache-2.0

//! The model kept across a restart: written as JSON of the model alone and
//! read back whole; every object of the layers a restart takes up held
//! together, or the kept model refused, naming the object; sealed in a
//! memfd against any change; stored in systemd's file-descriptor store
//! under two names in turn, the older removed only after the newer is
//! stored; and taken up at the next start -- of those handed back, the one
//! with the higher generation, from the descriptors systemd handed in by
//! their names.

mod common;

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use atomos_hardware_address::HardwareAddress;
use atomos_journal::notify::inherited;
use atomos_network_manager::intended::{Facts, Lease, LeaseRoute, Served};
use atomos_network_manager::model::{
    Cause, CauseKind, Enforced, Enforcement, EnforcementObject, Entry, Kind, LearntRouteObject,
    LeaseObject, LeaseRouteObject, LinkObject, LinkState, Model, Object, ServedLeaseObject,
    is_lineage, lineage_after, lineage_of,
};
use atomos_network_manager::profile::Owner;
use atomos_network_manager::profile::layer::{Key, Layer, Retained, RetainedJoin};
use atomos_network_manager::snapshot::{
    Error, Kept, LONGEST, NAMES, Store, layers, read, sealed, taken_up,
};
use atomos_network_manager::transaction::Layers;
use atomos_syscall::fs::{SealFlags, fcntl_add_seals, fcntl_get_seals};
use atomos_syscall::net::{RecvFlags, recvmsg};

use common::{lineage, name, prefix};

/// A lease object of `network`.
fn lease_object(network: &str, address: &str, router: Option<&str>) -> Object {
    Object::Lease(LeaseObject {
        network: network.to_owned(),
        address: address.to_owned(),
        router: router.map(str::to_owned),
        routes: Vec::new(),
    })
}

/// The uplink's lease object with the routes it names: by a router, by
/// `gateway`, and on the link itself.
fn routed_object(destination: &str, gateway: &str) -> Object {
    Object::Lease(LeaseObject {
        routes: vec![
            LeaseRouteObject {
                destination: destination.to_owned(),
                gateway: Some(gateway.to_owned()),
            },
            LeaseRouteObject {
                destination: "198.18.0.0/15".to_owned(),
                gateway: None,
            },
        ],
        ..match lease_object("uplink", "203.0.113.10/24", Some("203.0.113.1")) {
            Object::Lease(lease) => lease,
            _ => unreachable!("a lease"),
        }
    })
}

/// A served lease object.
fn served_object(network: &str, address: &str, hardware: &str, hostname: Option<&str>) -> Object {
    Object::ServedLease(ServedLeaseObject {
        network: network.to_owned(),
        address: address.to_owned(),
        hardware: hardware.to_owned(),
        hostname: hostname.map(str::to_owned),
        expires: 1_800_003_600,
    })
}

/// An enforcement object.
fn enforcement_object(set: &str, element: &str) -> Object {
    Object::Enforcement(EnforcementObject {
        set: set.to_owned(),
        element: element.to_owned(),
        expires: None,
        cause: "a scan".to_owned(),
        requester: "atomos-respond".to_owned(),
    })
}

/// A model of `objects`, at `generation`.
fn model(generation: u64, objects: Vec<(Kind, &str, Object)>) -> Model {
    Model {
        generation,
        lineage: lineage(1),
        entries: objects
            .into_iter()
            .map(|(kind, key, object)| {
                (
                    (kind, key.to_owned()),
                    Entry {
                        object,
                        changed: vec![generation],
                    },
                )
            })
            .collect(),
        history: std::collections::VecDeque::new(),
    }
}

/// The uplink's link object, held, with `carrier`.
fn link_object(carrier: Option<bool>) -> Object {
    Object::Link(LinkObject {
        name: "uplink".to_owned(),
        index: Some(4),
        kind: "ethernet".to_owned(),
        managed: true,
        up: true,
        carrier,
        master: None,
        parent: None,
        state: LinkState::Held,
        addresses: vec!["203.0.113.10/24".to_owned()],
        departures: Vec::new(),
    })
}

/// A model of every layer's objects, and a network's, a link's and a
/// learnt route's.
fn whole(generation: u64) -> Model {
    model(
        generation,
        vec![
            (
                Kind::Network,
                "lan",
                Object::Network(atomos_network_manager::model::NetworkObject {
                    name: "lan".to_owned(),
                    link: "lan".to_owned(),
                    addressing: atomos_network_manager::model::NetworkAddressing::Fixed,
                    way_out: false,
                    configured: true,
                    addresses: Vec::new(),
                }),
            ),
            (
                Kind::Lease,
                "uplink",
                routed_object("10.5.0.0/16", "203.0.113.2"),
            ),
            // The uplink, its cable out, which the kernel says again.
            (Kind::Link, "uplink", link_object(Some(false))),
            // A route of the uplink's table, which the kernel says again.
            (
                Kind::LearntRoute,
                "uplink/0.0.0.0/0/100",
                Object::LearntRoute(LearntRouteObject {
                    network: "uplink".to_owned(),
                    table: 1001,
                    destination: "0.0.0.0/0".to_owned(),
                    gateway: Some("203.0.113.1".to_owned()),
                    link: Some("uplink".to_owned()),
                    metric: 100,
                }),
            ),
            // A neighbour of the uplink's, which its engine tells again.
            (
                Kind::Neighbour,
                "uplink/macAddress/02000000000a/interfaceName/73777037",
                Object::Neighbour(atomos_network_manager::model::NeighbourObject {
                    link: "uplink".to_owned(),
                    chassis_subtype: "macAddress".to_owned(),
                    chassis_identifier: "02000000000a".to_owned(),
                    port_subtype: "interfaceName".to_owned(),
                    port_identifier: "73777037".to_owned(),
                    chassis: "02:00:00:00:00:0a".to_owned(),
                    port: "swp7".to_owned(),
                    time_to_live: 120,
                    port_description: None,
                    system_name: Some("switch".to_owned()),
                    system_description: None,
                    capabilities: Some(vec!["bridge".to_owned()]),
                    management_addresses: Vec::new(),
                }),
            ),
            (
                Kind::ServedLease,
                "lan/192.168.10.50",
                served_object("lan", "192.168.10.50", "02:00:00:00:00:01", Some("printer")),
            ),
            (
                Kind::Enforcement,
                "respond.quarantined/192.168.10.66/32",
                enforcement_object("respond.quarantined", "192.168.10.66/32"),
            ),
        ],
    )
}

/// The layers of [`whole`].
fn whole_layers() -> Layers {
    let mut layers = Layers {
        profiles: Layer::default(),
        facts: Facts::default(),
        enforcement: Enforcement::default(),
    };
    layers.facts.leases.insert(
        name("uplink"),
        Lease {
            local: prefix("203.0.113.10/24"),
            router: Some("203.0.113.1".parse().expect("an address")),
            routes: vec![
                LeaseRoute {
                    destination: prefix("10.5.0.0/16"),
                    gateway: Some("203.0.113.2".parse().expect("an address")),
                },
                LeaseRoute {
                    destination: prefix("198.18.0.0/15"),
                    gateway: None,
                },
            ],
        },
    );
    layers.facts.served.insert(
        (name("lan"), Ipv4Addr::new(192, 168, 10, 50)),
        Served {
            hardware: HardwareAddress([2, 0, 0, 0, 0, 1]),
            hostname: Some("printer".to_owned()),
            expires: 1_800_003_600,
        },
    );
    layers.enforcement.elements.insert(
        ("respond.quarantined".to_owned(), prefix("192.168.10.66/32")),
        Enforced {
            expires: None,
            cause: "a scan".to_owned(),
            requester: "atomos-respond".to_owned(),
        },
    );
    layers
}

#[test]
fn a_kept_model_is_the_model_and_the_profiles_alone_and_read_back_whole() {
    let mut kept_model = whole(3);
    kept_model
        .history
        .push_back(atomos_network_manager::model::Transaction {
            generation: 3,
            at: 1_800_000_000,
            cause: Cause::from(CauseKind::Fact, "atomos-kea-leases"),
            outcome: "taken".to_owned(),
        });
    let kept = Kept::of(&kept_model, &Retained::default());
    assert_eq!(kept.model, kept_model);
    // The model and what of the persons' profiles is kept, no version of
    // the program or of the form (Q-535).
    let document: atomos_json::Value = atomos_json::from_slice(&kept.json()).expect("JSON");
    assert_eq!(
        document
            .as_object()
            .map(|members| members.keys().cloned().collect::<Vec<_>>()),
        Some(vec!["model".to_owned(), "profiles".to_owned()])
    );
    let read_back = read(&kept.json()).expect("a kept model");
    assert_eq!(read_back, kept);
    assert_eq!(
        layers(&read_back.model).expect("its layers"),
        whole_layers()
    );
}

#[test]
fn a_kept_model_retaining_a_profile_no_directory_keeps_is_refused() {
    // Partition of what a kept model retains of the persons' profiles: a
    // join of a profile of no name, which no profile's file can hold; the
    // oracle is the reader's specification (`Error::Profiles`).
    let retained = Retained {
        joined: vec![RetainedJoin {
            link: name("enx0"),
            profile: Key {
                owner: Owner::Everyone,
                name: String::new(),
            },
        }],
        ..Retained::default()
    };
    let error = read(&Kept::of(&whole(3), &retained).json()).expect_err("refused");
    assert!(matches!(error, Error::Profiles));
    assert_eq!(
        error.to_string(),
        "what it retains of the persons' profiles names a profile no directory keeps"
    );
}

#[test]
fn what_is_no_kept_model_s_json_is_malformed() {
    for input in [
        &b"not json"[..],
        b"{}",
        br#"{"model":{"generation":0,"entries":[],"history":[]},"more":1}"#,
    ] {
        let error = read(input).expect_err("no kept model");
        assert!(
            matches!(error, Error::Malformed { line: 1, column } if column > 0),
            "{}",
            atomos_error::said(&error)
        );
        // Where it breaks, and nothing of what serde found there: no field
        // it names, no text it quotes.
        let said = error.to_string();
        assert!(
            said.starts_with("it is no JSON of a kept model's form, from line 1, column ")
                && !said.contains("more")
                && !said.contains("version")
                && !said.contains("ident"),
            "{said}"
        );
    }
}

/// What `layers` says of a model holding `object` under `key` of `kind`.
fn refusal(kind: Kind, key: &str, object: Object) -> String {
    let model = model(1, vec![(kind, key, object)]);
    let error = layers(&model).expect_err("refused");
    assert!(matches!(error, Error::Object(_)));
    // read refuses the same model with the same words.
    let kept = Kept::of(&model, &Retained::default());
    assert_eq!(
        read(&kept.json()).expect_err("refused").to_string(),
        error.to_string()
    );
    error.to_string()
}

#[test]
fn an_object_that_does_not_hold_together_is_named() {
    let refused = [
        // A lease: its network no interface's name, its address or router
        // no address, its key not its network.
        (
            Kind::Lease,
            "uplink",
            lease_object("an-interface-name-too-long", "203.0.113.10/24", None),
            "lease uplink",
        ),
        (
            Kind::Lease,
            "uplink",
            lease_object("uplink", "203.0.113.10", None),
            "lease uplink",
        ),
        (
            Kind::Lease,
            "uplink",
            lease_object("uplink", "203.0.113.10/24", Some("router")),
            "lease uplink",
        ),
        (
            Kind::Lease,
            "wan",
            lease_object("uplink", "203.0.113.10/24", None),
            "lease wan",
        ),
        // A served lease: its network, address, hardware or hostname, or
        // its key.
        (
            Kind::ServedLease,
            "lan/192.168.10.50",
            served_object(
                "an-interface-name-too-long",
                "192.168.10.50",
                "02:00:00:00:00:01",
                None,
            ),
            "servedLease lan/192.168.10.50",
        ),
        (
            Kind::ServedLease,
            "lan/192.168.10.50",
            served_object("lan", "2001:db8::50", "02:00:00:00:00:01", None),
            "servedLease lan/192.168.10.50",
        ),
        (
            Kind::ServedLease,
            "lan/192.168.10.50",
            served_object("lan", "192.168.10.50", "02:00:00:00:01", None),
            "servedLease lan/192.168.10.50",
        ),
        (
            Kind::ServedLease,
            "lan/192.168.10.50",
            served_object(
                "lan",
                "192.168.10.50",
                "02:00:00:00:00:01",
                Some("-printer"),
            ),
            "servedLease lan/192.168.10.50",
        ),
        (
            Kind::ServedLease,
            "lan/192.168.10.51",
            served_object("lan", "192.168.10.50", "02:00:00:00:00:01", None),
            "servedLease lan/192.168.10.51",
        ),
        // An element: its addresses, or its key.
        (
            Kind::Enforcement,
            "s/192.0.2.1/32",
            enforcement_object("s", "192.0.2.1"),
            "enforcement s/192.0.2.1/32",
        ),
        (
            Kind::Enforcement,
            "s/192.0.2.1/32",
            enforcement_object("t", "192.0.2.1/32"),
            "enforcement s/192.0.2.1/32",
        ),
        // An object under a key of another kind.
        (
            Kind::Lease,
            "lan/192.168.10.50",
            served_object("lan", "192.168.10.50", "02:00:00:00:00:01", None),
            "lease lan/192.168.10.50",
        ),
        (
            Kind::Network,
            "uplink",
            lease_object("uplink", "203.0.113.10/24", None),
            "network uplink",
        ),
    ];
    for (kind, key, object, named) in refused {
        assert_eq!(
            refusal(kind, key, object),
            format!("its object {named} does not hold together")
        );
    }
}

#[test]
fn a_lease_s_route_or_a_learnt_route_that_does_not_hold_together_is_named() {
    // A route the lease names: its destination no prefix, its router no
    // address; a lease under a learnt route's kind.
    assert_eq!(
        refusal(
            Kind::Lease,
            "uplink",
            routed_object("10.5.0.0", "203.0.113.2")
        ),
        "its object lease uplink does not hold together"
    );
    assert_eq!(
        refusal(
            Kind::Lease,
            "uplink",
            routed_object("10.5.0.0/16", "router")
        ),
        "its object lease uplink does not hold together"
    );
    assert_eq!(
        refusal(
            Kind::LearntRoute,
            "uplink",
            lease_object("uplink", "203.0.113.10/24", None)
        ),
        "its object learntRoute uplink does not hold together"
    );
}

#[test]
fn the_networks_links_learnt_routes_and_neighbours_are_no_layer_a_restart_takes_up() {
    let mut kept = whole(1);
    kept.entries.retain(|(kind, _), _| {
        matches!(
            kind,
            Kind::Network | Kind::Link | Kind::LearntRoute | Kind::Neighbour
        )
    });
    assert_eq!(kept.entries.len(), 4);
    assert_eq!(layers(&kept).expect("layers"), Layers::default());
}

/// Verifies: M21.35. Technique: partition. Oracle: relation.
#[test]
fn a_kept_link_s_carrier_is_read_back_as_it_was_written() {
    // The interface's `carrier: ?bool`: a carrier, none, and none said, each
    // read back as itself.
    for carrier in [Some(true), Some(false), None] {
        let kept = Kept::of(
            &model(1, vec![(Kind::Link, "uplink", link_object(carrier))]),
            &Retained::default(),
        );
        assert_eq!(read(&kept.json()).expect("a kept model"), kept);
    }
}

/// The JSON of a kept model of the uplink with a carrier, its carrier's
/// member replaced by `member`.
fn with_carrier_member(member: &str) -> String {
    let written = String::from_utf8(
        Kept::of(
            &model(1, vec![(Kind::Link, "uplink", link_object(Some(true)))]),
            &Retained::default(),
        )
        .json(),
    )
    .expect("JSON");
    assert!(written.contains(r#""carrier":true,"#), "{written}");
    written.replace(r#""carrier":true,"#, member)
}

/// Verifies: M21.35. Technique: partition. Oracle: specification.
#[test]
fn a_kept_link_without_its_carrier_has_none_and_one_of_another_type_is_refused() {
    // `?bool` may be left out, as Varlink lets a null field be: none said.
    let unsaid = with_carrier_member("");
    let Some(Object::Link(read_back)) = read(unsaid.as_bytes())
        .expect("a kept model")
        .model
        .entries
        .into_values()
        .next()
        .map(|entry| entry.object)
    else {
        panic!("no link in {unsaid}");
    };
    assert_eq!(read_back.carrier, None);
    // A string or a number is no boolean: no kept model's form.
    for wrong in [r#""carrier":"yes","#, r#""carrier":1,"#] {
        let input = with_carrier_member(wrong);
        assert!(
            matches!(read(input.as_bytes()), Err(Error::Malformed { .. })),
            "{input}"
        );
    }
}

/// What `descriptor` holds, read from its start.
fn contents(descriptor: &OwnedFd) -> Vec<u8> {
    let mut file = File::from(descriptor.try_clone().expect("a descriptor"));
    file.seek(SeekFrom::Start(0)).expect("rewound");
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).expect("read");
    bytes
}

#[test]
fn a_sealed_memfd_holds_what_was_written_and_takes_no_change() {
    let memfd = sealed(b"the model").expect("a memfd");
    assert_eq!(
        fcntl_get_seals(&memfd).expect("its seals"),
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL
    );
    assert_eq!(contents(&memfd), b"the model");
    let mut file = File::from(memfd.try_clone().expect("a descriptor"));
    assert!(file.write_all(b"more").is_err(), "sealed against writing");
    assert!(file.set_len(1).is_err(), "sealed against shrinking");
    assert!(
        fcntl_add_seals(&memfd, SealFlags::GROW).is_err(),
        "sealed against further seals"
    );
    assert_eq!(contents(&memfd), b"the model");
}

/// A sealed memfd of `kept`.
fn memfd_of(kept: &Kept) -> OwnedFd {
    sealed(&kept.json()).expect("a memfd")
}

#[test]
fn nothing_kept_is_nothing_taken_up() {
    assert!(taken_up(Vec::new()).expect("nothing").is_none());
    // A descriptor of another name is not the model's.
    let other = memfd_of(&Kept::of(&whole(9), &Retained::default()));
    assert!(
        taken_up(vec![("socket".to_owned(), other)])
            .expect("nothing")
            .is_none()
    );
}

#[test]
fn of_the_two_kept_the_higher_generation_is_taken_up() {
    for (a, b) in [(2, 5), (5, 2)] {
        let inherited = vec![
            (
                NAMES[0].to_owned(),
                memfd_of(&Kept::of(&whole(a), &Retained::default())),
            ),
            (
                NAMES[1].to_owned(),
                memfd_of(&Kept::of(&whole(b), &Retained::default())),
            ),
        ];
        let taken = taken_up(inherited).expect("taken up").expect("a model");
        assert_eq!(taken.model, whole(5));
        assert_eq!(taken.layers, whole_layers());
        assert_eq!(taken.name, NAMES[usize::from(a < b)]);
    }
    // Of two of one generation, the first handed in.
    let mut first = whole(4);
    first.entries.retain(|(kind, _), _| *kind != Kind::Lease);
    let inherited = vec![
        (
            NAMES[1].to_owned(),
            memfd_of(&Kept::of(&first, &Retained::default())),
        ),
        (
            NAMES[0].to_owned(),
            memfd_of(&Kept::of(&whole(4), &Retained::default())),
        ),
    ];
    let taken = taken_up(inherited).expect("taken up").expect("a model");
    assert_eq!((taken.model, taken.name), (first, NAMES[1]));
}

#[test]
fn a_model_refused_beside_one_that_reads_leaves_that_one_taken_up_and_said() {
    // Beside one that does not read, the one that does is taken up.
    let inherited = vec![
        (NAMES[0].to_owned(), sealed(b"{").expect("a memfd")),
        (
            NAMES[1].to_owned(),
            memfd_of(&Kept::of(&whole(3), &Retained::default())),
        ),
    ];
    let taken = taken_up(inherited).expect("taken up").expect("a model");
    assert_eq!(taken.model.generation, 3);
    assert!(taken.beside_refused, "the one refused may have been newer");
    let alone = vec![(
        NAMES[1].to_owned(),
        memfd_of(&Kept::of(&whole(3), &Retained::default())),
    )];
    let taken = taken_up(alone).expect("taken up").expect("a model");
    assert!(!taken.beside_refused);
}

#[test]
fn a_kept_model_that_cannot_be_read_is_refused() {
    let malformed = sealed(b"{").expect("a memfd");
    let error = taken_up(vec![(NAMES[0].to_owned(), malformed)]).expect_err("refused");
    assert!(
        matches!(error, Error::Malformed { .. }),
        "{}",
        atomos_error::said(&error)
    );
    // A pipe cannot be read from its start.
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(b"{}").expect("written");
    let error = taken_up(vec![(NAMES[1].to_owned(), OwnedFd::from(reader))]).expect_err("refused");
    assert!(matches!(error, Error::Unread(_)));
    assert_eq!(error.to_string(), "it could not be read");
    // One longer than is taken up.
    let memfd = atomos_syscall::fs::memfd_create(c"long", atomos_syscall::fs::MemfdFlags::CLOEXEC)
        .expect("a memfd");
    let file = File::from(memfd);
    file.set_len(LONGEST + 1).expect("grown");
    let error = taken_up(vec![(NAMES[0].to_owned(), OwnedFd::from(file))]).expect_err("refused");
    assert!(matches!(error, Error::TooLong));
    assert_eq!(
        error.to_string(),
        "it is longer than the 67108864 bytes taken up"
    );
}

#[test]
fn a_store_systemd_does_not_listen_for_keeps_nothing() {
    assert_eq!(Store::default(), Store::at(None, Some(&[])));
    for socket in [None, Some(String::new())] {
        let mut store = Store::at(socket.clone(), Some(&[]));
        store.store(b"the model").expect("nothing to do");
        assert_eq!(store, Store::at(socket, Some(&[])), "the names do not turn");
    }
}

/// The next datagram on `socket`: its words and the descriptors beside it.
fn heard(socket: &UnixDatagram) -> (String, Vec<OwnedFd>) {
    let mut buffer = [0; 256];
    let received = recvmsg(socket, &mut buffer, RecvFlags::empty()).expect("a datagram");
    assert!(!received.descriptors_cut);
    (
        String::from_utf8(buffer[..received.length].to_vec()).expect("words"),
        received.descriptors,
    )
}

/// What `store` sends `socket` when it keeps each of `models`, in order:
/// the names it stores under, the names it removes, and what it stored.
fn kept_in_turn(store: &mut Store, socket: &UnixDatagram, models: &[&[u8]]) -> Vec<String> {
    let mut said = Vec::new();
    for model in models {
        store.store(model).expect("kept");
        let (stored, descriptors) = heard(socket);
        assert_eq!(descriptors.len(), 1, "{stored}");
        assert_eq!(contents(&descriptors[0]), *model);
        assert_eq!(
            fcntl_get_seals(&descriptors[0]).expect("its seals"),
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL
        );
        let (removed, none) = heard(socket);
        assert!(none.is_empty(), "{removed}");
        said.push(stored);
        said.push(removed);
    }
    said
}

/// The words of keeping under the two names in turn, three times.
const IN_TURN: [&str; 6] = [
    "FDSTORE=1\nFDNAME=model-a",
    "FDSTOREREMOVE=1\nFDNAME=model-b",
    "FDSTORE=1\nFDNAME=model-b",
    "FDSTOREREMOVE=1\nFDNAME=model-a",
    "FDSTORE=1\nFDNAME=model-a",
    "FDSTOREREMOVE=1\nFDNAME=model-b",
];

#[test]
fn a_model_is_stored_under_the_two_names_in_turn_the_older_removed_after() {
    // Shallow (§5d rule 31): the store sends to systemd's socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("notify");
    let socket = UnixDatagram::bind(&path).expect("systemd's socket");
    let mut store = Store::at(Some(path.to_str().expect("a path").to_owned()), Some(&[]));
    assert_eq!(
        kept_in_turn(&mut store, &socket, &[b"one", b"two", b"three"]),
        IN_TURN
    );
}

/// Every datagram waiting on `socket`: its words, and what the memfd beside
/// it holds, where one came.
fn heard_all(socket: &UnixDatagram) -> Vec<(String, Option<Vec<u8>>)> {
    let mut all = Vec::new();
    let mut buffer = [0; 256];
    while let Ok(received) = recvmsg(socket, &mut buffer, RecvFlags::DONTWAIT) {
        let words = String::from_utf8(buffer[..received.length].to_vec()).expect("words");
        all.push((words, received.descriptors.first().map(contents)));
    }
    all
}

/// What systemd's store of `FileDescriptorStoreMax=2` holds, by name, after
/// `heard`, where it held `held`: a descriptor stored past the most is
/// dropped, as systemd drops it, and a removal takes every one of its name.
/// It holds a model after every message.
fn systemd_after(
    mut held: Vec<(String, Vec<u8>)>,
    heard: Vec<(String, Option<Vec<u8>>)>,
) -> Vec<(String, Vec<u8>)> {
    for (words, memfd) in heard {
        let name = words.rsplit_once("FDNAME=").expect("a name").1.to_owned();
        match memfd {
            Some(bytes) if held.len() < 2 => held.push((name, bytes)),
            Some(_) => {}
            None => held.retain(|(kept, _)| *kept != name),
        }
        assert!(!held.is_empty(), "the store held no model after {words}");
    }
    held
}

/// `name` holding `bytes`, as [`systemd_after`] says it.
fn kept_under(name: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    (name.to_owned(), bytes.to_vec())
}

#[test]
fn a_start_handed_both_names_keeps_the_one_taken_up_until_a_newer_is_stored() {
    // Shallow (§5d rule 31): the store sends to systemd's socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("notify");
    let socket = UnixDatagram::bind(&path).expect("systemd's socket");
    let at = Some(path.to_str().expect("a path").to_owned());
    // A stop fell between a store and the removal of the older: systemd
    // handed in both, and the newer of them was taken up.
    let handed = NAMES.map(str::to_owned);
    for (taken, older) in [(NAMES[0], NAMES[1]), (NAMES[1], NAMES[0])] {
        let mut store = Store::at(at.clone(), Some(&handed));
        store.took(taken);
        store.store(b"next").expect("kept");
        let heard = heard_all(&socket);
        let words: Vec<&str> = heard.iter().map(|(words, _)| words.as_str()).collect();
        assert_eq!(
            words,
            [
                format!("FDSTOREREMOVE=1\nFDNAME={older}"),
                format!("FDSTORE=1\nFDNAME={older}"),
                format!("FDSTOREREMOVE=1\nFDNAME={taken}"),
            ]
        );
        let held = vec![kept_under(taken, b"taken up"), kept_under(older, b"older")];
        assert_eq!(systemd_after(held, heard), [kept_under(older, b"next")]);
        // From then on the names take turns, two messages a model.
        store.store(b"after").expect("kept");
        let heard = heard_all(&socket);
        assert_eq!(heard.len(), 2);
        assert_eq!(
            systemd_after(vec![kept_under(older, b"next")], heard),
            [kept_under(taken, b"after")]
        );
    }
    // Both handed in and neither taken up: the first name's emptied first.
    let mut store = Store::at(at.clone(), Some(&handed));
    store.store(b"fresh").expect("kept");
    let held = vec![
        kept_under(NAMES[0], b"refused"),
        kept_under(NAMES[1], b"refused"),
    ];
    assert_eq!(
        systemd_after(held, heard_all(&socket)),
        [kept_under(NAMES[0], b"fresh")]
    );
    // Not known what was handed in: both may be held, the first emptied
    // first.
    let mut store = Store::at(at.clone(), None);
    store.store(b"unknown").expect("kept");
    let held = vec![kept_under(NAMES[0], b"kept"), kept_under(NAMES[1], b"kept")];
    assert_eq!(
        systemd_after(held, heard_all(&socket)),
        [kept_under(NAMES[0], b"unknown")]
    );
    // A name not the model's taken up changes nothing: the one not handed
    // in is the next.
    let mut store = Store::at(at, Some(&[NAMES[0].to_owned()]));
    store.took("socket");
    store.store(b"one").expect("kept");
    assert_eq!(
        systemd_after(vec![kept_under(NAMES[0], b"kept")], heard_all(&socket)),
        [kept_under(NAMES[1], b"one")]
    );
}

#[test]
fn a_lineage_is_drawn_afresh_and_a_kept_model_without_one_is_refused() {
    let drawn = || atomos_network_manager::snapshot::lineage().expect("drawn");
    let (one, two) = (drawn(), drawn());
    assert_ne!(one, two);
    assert!(is_lineage(&one), "{one}");
    for wrong in [
        "",
        "5C0F6A1E2D3B4C5D6E7F8091A2B3C4D5",
        "5c0f6a1e2d3b4c5d6e7f8091a2b3c4d",
        "5c0f6a1e2d3b4c5d6e7f8091a2b3c4dg",
    ] {
        let mut model = whole(3);
        model.lineage = wrong.to_owned();
        let error = read(&Kept::of(&model, &Retained::default()).json()).expect_err("refused");
        assert_eq!(
            error.to_string(),
            format!("its lineage {wrong:?} is no 32 lowercase hexadecimal digits")
        );
    }
    assert_eq!(lineage_of([0xab; 16]), "abababababababababababababababab");
    // Where none can be drawn, the one numbered after: another all the same.
    assert_eq!(lineage_after(&lineage(1)), lineage(2));
    assert_eq!(lineage_after(&"f".repeat(32)), lineage(0));
}

#[test]
fn an_abstract_notification_socket_is_reached_by_its_name() {
    let name = format!("atomos-network-manager-test-{}", std::process::id());
    let socket = UnixDatagram::bind_addr(
        &SocketAddr::from_abstract_name(name.as_bytes()).expect("an address"),
    )
    .expect("systemd's socket");
    let mut store = Store::at(Some(format!("@{name}")), Some(&[]));
    assert_eq!(
        kept_in_turn(&mut store, &socket, &[b"one", b"two", b"three"]),
        IN_TURN
    );
}

#[test]
fn a_notification_socket_that_cannot_be_reached_keeps_nothing() {
    // Shallow (§5d rule 31): the store sends to systemd's socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let absent = directory.path().join("absent");
    let mut store = Store::at(Some(absent.to_str().expect("a path").to_owned()), Some(&[]));
    let error = store.store(b"one").expect_err("nobody listens");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        store,
        Store::at(Some(absent.to_str().expect("a path").to_owned()), Some(&[])),
        "the names do not turn"
    );
    // A path no socket's address holds.
    let long = format!("/{}", "a".repeat(200));
    assert!(Store::at(Some(long), Some(&[])).store(b"one").is_err());
}

/// Set in the child [`a_child_handed_two_kept_models_says_what_it_took_up`] runs as.
const CHILD: &str = "ATOMOS_NETWORK_MANAGER_INHERITED_CHILD";

/// In the child the test below starts, with two kept models at 3 and 4 as
/// systemd hands them: says what it was handed and what it took up.
#[test]
fn a_child_handed_two_kept_models_says_what_it_took_up() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let pid = std::env::var("LISTEN_PID").ok();
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let ours = std::process::id();
    // More than were handed: none taken, and the call may be made again.
    let none = inherited(pid.as_deref(), Some("64"), names.as_deref(), ours).ok();
    println!(
        "too many: {}",
        none.map_or("unknown".to_owned(), |none| none.len().to_string())
    );
    let handed = inherited(
        pid.as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        names.as_deref(),
        ours,
    )
    .expect("taken");
    let words: Vec<String> = handed
        .iter()
        .map(|(name, descriptor)| format!("{name}@{}", descriptor.as_raw_fd()))
        .collect();
    println!("handed: {}", words.join(" "));
    let taken = taken_up(handed).expect("taken up").expect("a model");
    println!("taken up: {}", taken.model.generation);
}

#[test]
fn descriptors_systemd_handed_in_are_taken_by_their_names() {
    let older = memfd_of(&Kept::of(&whole(3), &Retained::default()));
    let newer = memfd_of(&Kept::of(&whole(4), &Retained::default()));
    let parent = std::process::id();
    let at = |descriptor: &OwnedFd| format!("/proc/{parent}/fd/{}", descriptor.as_fd().as_raw_fd());
    // The shell puts them at 3 and 4, not closed at the program's start,
    // as systemd does, and is the process the program then is.
    let output = atomos_testkit::run::command("sh")
        .arg("-c")
        .arg(
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" --exact a_child_handed_two_kept_models_says_what_it_took_up --nocapture \
             --test-threads=1 3<\"$1\" 4<\"$2\"",
        )
        .arg(std::env::current_exe().expect("the test program"))
        .arg(at(&older))
        .arg(at(&newer))
        .env(CHILD, "1")
        .env("LISTEN_FDS", "2")
        .env("LISTEN_FDNAMES", "model-a")
        .output()
        .expect("the child");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The second is named by no name systemd said: not the model's, and
    // the first is taken up.
    assert!(said.contains("too many: unknown\n"), "{said}");
    assert!(said.contains("handed: model-a@3 @4\n"), "{said}");
    assert!(said.contains("taken up: 3\n"), "{said}");
}
