// SPDX-License-Identifier: Apache-2.0

//! The Wi-Fi station driven over a `wpa_supplicant` of the tests' own on a
//! bus of their own (`tests/common/supplicant.rs`), as the API documents
//! it: the interface made with its name and driver alone and given its
//! settings; WPA3-SAE joined with SAE alone and management frames
//! required, WPA2 with a pre-shared key; a wrong passphrase refused twice,
//! said once, and the next one tried; each report said once in atomos's
//! words, naming no network; a passphrase asked for and given; a
//! roam, a roam to an access point not yet seen and a short disconnection
//! that keep the network; access points seen before the driver came; the
//! radio off and on; a card whose link is down given its address without
//! a grace; the supplicant gone and back; the card unplugged; a
//! hidden network asked for by name; a scan refused as running; a
//! stranger's forged signals, broadcast or sent to the client itself, not
//! heard and a malformed one passed over; the name changing hands
//! believed of the bus alone, the next call and its passphrase going to
//! the holder whoever else says otherwise, and to the new holder the bus
//! names, a former holder no more; whatever order a stranger and the
//! holders speak in and the name changes hands in, the holder's signals
//! alone read, in it; and every call the client makes, with each
//! error `wpa_supplicant` and the bus answer.
//!
//! **Who is heard is tested in a set order.** In the client's own tests of
//! whom it heeds, a stranger's message and a holder's are each routed by
//! the bus before the next is sent ([`common::supplicant::routed`]), and
//! the client makes no call meanwhile, so it reads them in the order the
//! test sends them, each through its own check of the sender: a stranger's
//! message it heeded would come before the holder's that the test waits
//! for, never left unread by the bus's choice of which socket it reads
//! first.

mod common;

use std::time::{Duration, Instant};

use atomos_catalogue::Entry as Catalogued;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_journal::Priority;
use atomos_journal::Recording;
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_WIFI, NETWORK_MANAGER_WIFI_JOINED, NETWORK_MANAGER_WIFI_LOST,
    NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED, NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED,
    NETWORK_MANAGER_WIFI_RADIO_OFF, NETWORK_MANAGER_WIFI_ROAMED, NETWORK_MANAGER_WIFI_UNJOINABLE,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_network_manager::supplicant::event::Event;
use atomos_network_manager::supplicant::network::{
    Block, KeyManagement, Passphrase, Protection, dictionary,
};
use atomos_network_manager::supplicant::{
    BSS, Error, INTERFACE, PATH, ROOT, Refusal, SERVICE, Scan, Supplicant,
};
use atomos_network_manager::wifi::address;
use atomos_network_manager::wifi::driver::{self, Driver};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_manager::wifi::station::{Profile, READDRESS_GRACE, Report};
use atomos_secret::Bytes;
use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};

use common::supplicant::{
    Bus, IFACE, Order, PATIENCE, PERMANENT, Point, Simulated, TestCard, byte_values, bytes, path,
    released, routed, wpa_supplicant_s_bus,
};

/// The supplicant's name as its test holders take it on the bus, a
/// standard's (decision 0319).
const HELD: ReverseDomainName = ReverseDomainName::standard(Standard::WpaSupplicant, SERVICE);

/// The machine's secret the tests' addresses are derived from.
const MACHINE: [u8; 32] = [7; 32];

/// A driver for `wlan0` on `bus`, with a card of the tests' own.
fn driver(bus: &Bus) -> Driver {
    driven(Supplicant::new(bus.connect(), PATIENCE).expect("the supplicant"))
}

/// A driver for `wlan0` over `supplicant`, with a card of the tests' own.
fn driven(supplicant: Supplicant) -> Driver {
    driver_over(supplicant, TestCard::new(Some(PERMANENT)), &mut Vec::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A driver for `wlan0` on `bus` over `card`.
fn driver_of(bus: &Bus, card: TestCard) -> Result<Driver, driver::Error> {
    driver_over(
        Supplicant::new(bus.connect(), PATIENCE).expect("the supplicant"),
        card,
        &mut Vec::new(),
    )
}

/// A driver for `wlan0` over `supplicant` and `card`, what it says to the
/// journal on `journal`: the one way the tests make one.
fn driver_over(
    supplicant: Supplicant,
    card: TestCard,
    journal: &mut Vec<u8>,
) -> Result<Driver, driver::Error> {
    Driver::new(
        supplicant,
        "wlan0",
        Box::new(card),
        Bytes::new(Box::new(MACHINE)),
        journal,
    )
}

fn profile(ssid: &str, passphrase: Option<&str>) -> Profile {
    Profile {
        ssid: ssid.as_bytes().to_vec(),
        hidden: false,
        declared: false,
        proven: Proven::Nothing,
        passphrase: passphrase.map(|text| Passphrase::new(text.to_owned())),
        frequencies: Vec::new(),
    }
}

/// The driver stepped until a report `wanted` accepts came, every report
/// on the way kept: those reports, and what the journal was told.
fn until(driver: &mut Driver, wanted: impl Fn(&Report) -> bool) -> (Vec<Report>, Recording) {
    let mut journal = Recording::default();
    let reports = until_in(driver, &mut journal, wanted);
    (reports, journal)
}

/// [`until`], what the journal is told said to `journal`.
fn until_in(
    driver: &mut Driver,
    journal: &mut Recording,
    wanted: impl Fn(&Report) -> bool,
) -> Vec<Report> {
    let started = Instant::now();
    let mut reports = Vec::new();
    while !reports.iter().any(&wanted) {
        assert!(
            started.elapsed() < PATIENCE,
            "no such report came: {reports:?}"
        );
        let stepped = driver
            .step(PATIENCE / 30, journal)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        reports.extend(stepped);
    }
    reports
}

/// The value of `key` in the `a{sv}` `map`.
fn entry(map: &Value, key: &str) -> Option<Value> {
    map.array()?.entry(key)?.variant().cloned()
}

/// Each property the supplicant was asked to set, with its value.
fn settings(supplicant: &Simulated) -> Vec<(String, Value)> {
    supplicant
        .asked_of("Set")
        .into_iter()
        .map(|body| {
            (
                body[1].string().unwrap().to_owned(),
                body[2].variant().unwrap().clone(),
            )
        })
        .collect()
}

fn joined(report: &Report) -> bool {
    matches!(report, Report::Joined { .. })
}

#[test]
fn wpa3_sae_is_joined_by_sae_alone_with_its_frames_protected() {
    let bus = wpa_supplicant_s_bus();
    let air = vec![Point::new(1, "office", &[8], Some("tr0ub4dor & 3"))];
    let supplicant = Simulated::start(&bus, air);
    let mut driver = driver(&bus);
    assert_eq!(driver.interface(), Some(IFACE));
    // The interface made with its name and its driver, nothing else.
    let made = supplicant.asked_of("CreateInterface");
    assert_eq!(made.len(), 1);
    let keys: Vec<&str> = made[0][0]
        .array()
        .unwrap()
        .items()
        .iter()
        .map(|item| match item {
            Value::DictEntry(entry) => entry.0.string().unwrap(),
            _ => panic!("an entry"),
        })
        .collect();
    assert_eq!(keys, ["Ifname", "Driver"]);
    assert_eq!(entry(&made[0][0], "Driver"), Some("nl80211".into()));
    // Its settings.
    assert_eq!(
        settings(&supplicant),
        [
            ("Pmf".to_owned(), "1".into()),
            ("BSSExpireAge".to_owned(), Value::Uint32(250)),
            ("BSSExpireCount".to_owned(), Value::Uint32(2)),
            (
                "MACAddressRandomizationMask".to_owned(),
                Array::dictionary(
                    Type::String,
                    Type::Array(Box::new(Type::Byte)),
                    vec![("scan".into(), bytes(&[0; 6]))],
                )
                .unwrap()
                .into()
            ),
        ]
    );
    // Not `PreassocMacAddr`: 2.10 would set the card's address itself, and
    // put back its first one before it associates.
    assert!(driver.scans_at_random());
    let reports = driver
        .join(
            Some(profile("office", Some("tr0ub4dor & 3"))),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(reports, []);
    let (reports, _) = until(&mut driver, joined);
    let Some(Report::Joined {
        ssid,
        bssid,
        frequency,
        security,
        management,
    }) = reports.into_iter().find(joined)
    else {
        unreachable!("until waited for it");
    };
    assert_eq!(
        (ssid.as_slice(), bssid, frequency),
        (&b"office"[..], [2, 0, 0, 0, 0, 1], 2417)
    );
    assert_eq!(security.word(), "wpa3Personal");
    assert_eq!(management, Some(KeyManagement::Sae));
    // Proved by SAE, for the profile's keeper to keep.
    assert_eq!(driver.profile().expect("a profile").proven, Proven::Sae);
    let block = supplicant
        .asked_of("AddNetwork")
        .pop()
        .expect("a block added");
    assert_eq!(entry(&block[0], "key_mgmt"), Some("SAE".into()));
    assert_eq!(entry(&block[0], "ieee80211w"), Some(Value::Uint32(2)));
    // Its operating channel validated and its beacons protected, wherever
    // the card can (decision 0355).
    assert_eq!(entry(&block[0], "ocv"), Some(Value::Uint32(1)));
    assert_eq!(entry(&block[0], "beacon_prot"), Some(Value::Uint32(1)));
    assert_eq!(
        entry(&block[0], "sae_password"),
        Some("tr0ub4dor & 3".into())
    );
    assert_eq!(entry(&block[0], "psk"), None);
    assert_eq!(byte_values(&entry(&block[0], "ssid").unwrap()), b"office");
    // Selected after every other network was removed.
    let order: Vec<String> = supplicant
        .members()
        .into_iter()
        .filter(|member| {
            ["RemoveAllNetworks", "AddNetwork", "SelectNetwork"].contains(&member.as_str())
        })
        .collect();
    assert_eq!(
        order[order.len() - 3..],
        ["RemoveAllNetworks", "AddNetwork", "SelectNetwork"]
    );
    assert_eq!(driver.networks()[0].ssid, b"office");
}

#[test]
fn wpa2_is_joined_by_its_pre_shared_key() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(2, "home", &[2], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    let (reports, _) = until(&mut driver, joined);
    assert!(reports.iter().any(|report| matches!(report, Report::Joined { security, .. } if security.word() == "wpa2Personal")));
    let block = supplicant.asked_of("AddNetwork").pop().unwrap();
    assert_eq!(entry(&block[0], "key_mgmt"), Some("WPA-PSK".into()));
    assert_eq!(entry(&block[0], "ieee80211w"), Some(Value::Uint32(1)));
    // Where the access point protects its frames, so is its channel and so
    // are its beacons (decision 0355).
    assert_eq!(entry(&block[0], "ocv"), Some(Value::Uint32(1)));
    assert_eq!(entry(&block[0], "beacon_prot"), Some(Value::Uint32(1)));
    assert_eq!(
        entry(&block[0], "pairwise"),
        Some("CCMP GCMP CCMP-256 GCMP-256".into())
    );
}

#[test]
fn a_wrong_passphrase_is_said_once_and_the_next_one_tried() {
    for (akms, word) in [(&[2_u8][..], "a pre-shared key"), (&[8][..], "SAE")] {
        let bus = wpa_supplicant_s_bus();
        let supplicant = Simulated::start(
            &bus,
            vec![Point::new(1, "home", akms, Some("correct horse"))],
        );
        let mut driver = driver(&bus);
        driver
            .join(Some(profile("home", Some("wrong horse!"))), &mut Vec::new())
            .unwrap();
        let (reports, _) = until(&mut driver, |report| {
            matches!(report, Report::PassphraseRefused { .. })
        });
        assert_eq!(
            reports,
            [Report::PassphraseRefused {
                ssid: b"home".to_vec()
            }],
            "{word}"
        );
        // The network left after the refusal: the wrong one is not tried on.
        let calls = supplicant.members();
        let selected = calls.iter().rposition(|member| member == "SelectNetwork");
        let removed = calls
            .iter()
            .rposition(|member| member == "RemoveAllNetworks");
        assert!(removed > selected, "{word}: {calls:?}");
        let (reports, _) = {
            let given = driver
                .given(Passphrase::new("correct horse".to_owned()), &mut Vec::new())
                .unwrap();
            assert_eq!(given, []);
            until(&mut driver, joined)
        };
        assert!(reports.iter().any(joined), "{word}");
    }
}

/// A network no other test names: what a card joins, loses and is refused
/// by in [`every_report`].
const VISITED: &str = "Cafe Lisboa 7f";

/// Whether `text` names [`VISITED`] or an access point of the tests' --
/// `02:00:00:00:00:0<n>` -- in any spelling a text or a field could hold
/// it in: as text, as the Debug of its bytes, as hexadecimal; an access
/// point's address with colons, hyphens or none, or as the Debug of its
/// bytes.
fn names_the_network(text: &str) -> bool {
    let name = VISITED.as_bytes();
    let mut spellings = vec![
        VISITED.to_owned(),
        format!("{name:?}"),
        atomos_hexadecimal::encode(name),
    ];
    for n in 1..=2_u8 {
        let bssid = [2, 0, 0, 0, 0, n];
        spellings.extend([
            atomos_hexadecimal::encode_upper_separated(bssid, ':'),
            atomos_hexadecimal::encode_upper_separated(bssid, '-'),
            atomos_hexadecimal::encode(bssid),
            format!("{bssid:?}"),
        ]);
    }
    let text = text.to_ascii_lowercase();
    spellings
        .iter()
        .any(|spelling| text.contains(&spelling.to_ascii_lowercase()))
}

/// The message a report is said as, and its words: the catalogue's one
/// message for each kind of report, and its text.
fn said_as(report: &Report) -> (Priority, &'static Catalogued, String) {
    match report {
        Report::Joined { .. } => (
            Priority::Info,
            &NETWORK_MANAGER_WIFI_JOINED,
            "the card joined a network, secured as wpa2Wpa3Personal".to_owned(),
        ),
        Report::Roamed { .. } => (
            Priority::Info,
            &NETWORK_MANAGER_WIFI_ROAMED,
            "the card moved to another access point of its network".to_owned(),
        ),
        Report::Lost => (
            Priority::Notice,
            &NETWORK_MANAGER_WIFI_LOST,
            "the card lost its network".to_owned(),
        ),
        Report::Disabled => (
            Priority::Notice,
            &NETWORK_MANAGER_WIFI_RADIO_OFF,
            "the card's radio is off: it joins nothing until it is on".to_owned(),
        ),
        Report::PassphraseNeeded { .. } => (
            Priority::Notice,
            &NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED,
            "the network the card is to join asks for a passphrase, and none is known".to_owned(),
        ),
        Report::PassphraseRefused { .. } => (
            Priority::Warning,
            &NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED,
            "the network the card is to join refused its passphrase twice in a row: a new one \
             is needed"
                .to_owned(),
        ),
        Report::Unjoinable { .. } => (
            Priority::Warning,
            &NETWORK_MANAGER_WIFI_UNJOINABLE,
            "the network the card is to join cannot be joined: it asks for no passphrase, and \
             its profile holds one: it is not the network the profile was made for"
                .to_owned(),
        ),
    }
}

/// Whether `message` is one a report is said as.
fn of_a_report(message: &Catalogued) -> bool {
    [
        &NETWORK_MANAGER_WIFI_JOINED,
        &NETWORK_MANAGER_WIFI_ROAMED,
        &NETWORK_MANAGER_WIFI_LOST,
        &NETWORK_MANAGER_WIFI_RADIO_OFF,
        &NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED,
        &NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED,
        &NETWORK_MANAGER_WIFI_UNJOINABLE,
    ]
    .iter()
    .any(|one| one.id == message.id)
}

/// Every kind of report, made over cards of the tests' own joining
/// [`VISITED`], what is said of them said to `journal`: a passphrase
/// refused, a join, a roam, the network lost with the radio off, a join
/// again; on another card a passphrase needed; on a third its open twin,
/// never joined. The reports, in their order.
fn every_report(journal: &mut Recording) -> Vec<Report> {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![
            Point::new(1, VISITED, &[2, 8], Some("correct horse")),
            Point::new(2, VISITED, &[2, 8], Some("correct horse")),
        ],
    );
    let mut driver = driver(&bus);
    let mut reports = driver
        .join(Some(profile(VISITED, Some("wrong horse!"))), journal)
        .unwrap();
    reports.extend(until_in(&mut driver, journal, |report| {
        matches!(report, Report::PassphraseRefused { .. })
    }));
    reports.extend(
        driver
            .given(Passphrase::new("correct horse".to_owned()), journal)
            .unwrap(),
    );
    reports.extend(until_in(&mut driver, journal, joined));
    supplicant.order(Order::Roam(2));
    reports.extend(until_in(&mut driver, journal, |report| {
        matches!(report, Report::Roamed { .. })
    }));
    supplicant.order(Order::Radio(false));
    reports.extend(until_in(&mut driver, journal, |report| {
        *report == Report::Disabled
    }));
    supplicant.order(Order::Radio(true));
    reports.extend(until_in(&mut driver, journal, joined));
    // On another card, where nothing is known of its passphrase: asked for.
    let asking = wpa_supplicant_s_bus();
    let _asking = Simulated::start(
        &asking,
        vec![Point::new(1, VISITED, &[8], Some("correct horse"))],
    );
    let mut driver = self::driver(&asking);
    reports.extend(driver.join(Some(profile(VISITED, None)), journal).unwrap());
    reports.extend(until_in(&mut driver, journal, |report| {
        matches!(report, Report::PassphraseNeeded { .. })
    }));
    // Its twin, open, where the profile holds a passphrase: never joined.
    let twin = wpa_supplicant_s_bus();
    let _open = Simulated::start(&twin, vec![Point::new(1, VISITED, &[], None)]);
    let mut driver = self::driver(&twin);
    reports.extend(
        driver
            .join(Some(profile(VISITED, Some("correct horse"))), journal)
            .unwrap(),
    );
    reports.extend(until_in(&mut driver, journal, |report| {
        matches!(report, Report::Unjoinable { .. })
    }));
    reports
}

/// Verifies: REQ-OBSERVE-394 (decision 0160: a network a card joined says
/// where the machine, and the person with it, was) and brief leasequiet's
/// item 3 (the failures somebody needs said in atomos's own words, "joined
/// a network", never which). Technique: scenario over every kind of report
/// ([`every_report`]). Oracle: the catalogue, one message a kind of
/// report; and the network's name and its access points' addresses, in
/// every spelling, which each report that carries them holds in its own
/// Debug -- the breaker of the search.
#[test]
fn each_report_is_said_once_in_atomos_s_words_and_names_no_network() {
    let mut journal = Recording::default();
    let reports = every_report(&mut journal);
    // Each entry is held to the service's journal's oracle: a message of
    // the catalogue, no address in its text, and fields of the service's
    // own (e3a6429839a3, coretech-r148's finding 1).
    common::catalogued(&journal);
    // Every kind came.
    for kind in [
        &NETWORK_MANAGER_WIFI_JOINED,
        &NETWORK_MANAGER_WIFI_ROAMED,
        &NETWORK_MANAGER_WIFI_LOST,
        &NETWORK_MANAGER_WIFI_RADIO_OFF,
        &NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED,
        &NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED,
        &NETWORK_MANAGER_WIFI_UNJOINABLE,
    ] {
        assert!(
            reports.iter().any(|report| said_as(report).1.id == kind.id),
            "no report said as {}: {reports:?}",
            kind.id
        );
    }
    // Each report said once, in its order, in its words, about the card
    // alone.
    let said: Vec<(Priority, &str, &str)> = journal
        .entries
        .iter()
        .filter(|entry| entry.message.is_some_and(of_a_report))
        .map(|entry| {
            assert_eq!(
                entry.fields,
                [("ATOMOS_LINK".to_owned(), "wlan0".to_owned())],
                "{entry:?}"
            );
            // The card's name is the one field, personal as every link's
            // is: the plan may name a link by its network's name.
            assert_eq!(entry.personal, ["ATOMOS_LINK".to_owned()], "{entry:?}");
            (
                entry.priority,
                entry.message.map_or("", |message| message.id),
                entry.text.as_str(),
            )
        })
        .collect();
    let wanted: Vec<(Priority, &str, String)> = reports
        .iter()
        .map(|report| {
            let (priority, message, text) = said_as(report);
            (priority, message.id, text)
        })
        .collect();
    assert_eq!(
        said,
        wanted
            .iter()
            .map(|(priority, name, text)| (*priority, *name, text.as_str()))
            .collect::<Vec<_>>()
    );
    // No entry names the network, in its text or in any field; each report
    // that carries it names it in its own Debug.
    for entry in &journal.entries {
        assert!(!names_the_network(&entry.text), "{entry:?}");
        for (name, value) in &entry.fields {
            assert!(!names_the_network(value), "{name}: {entry:?}");
        }
    }
    for report in &reports {
        let carries = !matches!(report, Report::Lost | Report::Disabled);
        assert_eq!(
            names_the_network(&format!("{report:?}")),
            carries,
            "{report:?}"
        );
    }
}

#[test]
fn a_roam_and_a_short_disconnection_keep_the_network() {
    let bus = wpa_supplicant_s_bus();
    let air = vec![
        Point::new(1, "home", &[2, 8], Some("correct horse")),
        Point::new(2, "home", &[2, 8], Some("correct horse")),
    ];
    let supplicant = Simulated::start(&bus, air);
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    supplicant.order(Order::Roam(2));
    let (reports, _) = until(&mut driver, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 2],
            frequency: 2422
        }]
    );
    supplicant.order(Order::Drop);
    supplicant.order(Order::Roam(1));
    let (reports, _) = until(&mut driver, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 1],
            frequency: 2417
        }]
    );
}

#[test]
fn the_radio_off_loses_the_network_and_on_again_joins_it() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let card = supplicant.card(Some(PERMANENT));
    let mut driver = driver_of(&bus, card.clone()).unwrap();
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    let left = supplicant.asked_of("RemoveAllNetworks").len();
    let given = card.given.lock().unwrap().len();
    supplicant.order(Order::Radio(false));
    let (reports, _) = until(&mut driver, |report| *report == Report::Disabled);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    // The block left, so that 2.10 joins nothing by itself under the
    // network's address once the radio is on; no address set while off.
    assert_eq!(supplicant.asked_of("RemoveAllNetworks").len(), left + 1);
    assert_eq!(card.given.lock().unwrap().len(), given);
    supplicant.order(Order::Radio(true));
    until(&mut driver, joined);
    let home = address::of(&MACHINE, PERMANENT, b"home").unwrap();
    assert_eq!(
        supplicant.asked_from("SelectNetwork").last(),
        Some(&Some(home))
    );
}

#[test]
fn each_network_is_joined_under_an_address_of_its_own() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![
            Point::new(1, "home", &[8], Some("correct horse")),
            Point::new(2, "cafe", &[2], Some("espresso!")),
        ],
    );
    let card = supplicant.card(Some(PERMANENT));
    let mut driver = driver_of(&bus, card.clone()).unwrap();
    // A random address of no network's at once.
    let given = card.given.lock().unwrap().clone();
    let [first] = given.as_slice() else {
        panic!("one address given: {given:?}");
    };
    assert!(*first != PERMANENT && first[0] & 0b11 == 0b10, "{first:?}");
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    let (reports, _) = until(&mut driver, joined);
    // The card's link went down and up for each address: no radio switched
    // off, nothing lost.
    assert!(
        !reports.contains(&Report::Disabled) && !reports.contains(&Report::Lost),
        "{reports:?}"
    );
    let home = address::of(&MACHINE, PERMANENT, b"home").unwrap();
    assert_eq!(*card.given.lock().unwrap(), [*first, home]);
    // Joined again, the network left and joined in one: the card has its
    // address already, and nothing between.
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    assert_eq!(*card.given.lock().unwrap(), [*first, home]);
    // Another network, another address; neither the card's own.
    driver
        .join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new())
        .unwrap();
    let (reports, _) = until(&mut driver, joined);
    assert!(!reports.contains(&Report::Disabled), "{reports:?}");
    let cafe = address::of(&MACHINE, PERMANENT, b"cafe").unwrap();
    assert_eq!(*card.given.lock().unwrap(), [*first, home, cafe]);
    assert!(home != cafe && home != PERMANENT && cafe != PERMANENT);
    // Each join asked under its network's address.
    assert_eq!(
        supplicant.asked_from("SelectNetwork"),
        [Some(home), Some(home), Some(cafe)]
    );
}

#[test]
fn a_card_that_cannot_randomise_its_scans_scans_from_a_random_address_alone() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![
            Point::new(2, "cafe", &[2], Some("espresso!")),
            Point::new(3, "airport", &[], None),
        ],
    );
    supplicant.order(Order::Refuse("MACAddressRandomizationMask"));
    let card = supplicant.card(Some(PERMANENT));
    let mut driver = driver_of(&bus, card.clone()).unwrap();
    assert!(!driver.scans_at_random());
    let derived: Vec<[u8; 6]> = [&b"cafe"[..], b"airport", b"library"]
        .iter()
        .map(|ssid| address::of(&MACHINE, PERMANENT, ssid).unwrap())
        .collect();
    // No scan before the card holds a random address, and none from the
    // card's own address or a network's.
    let scanned_from = |supplicant: &Simulated| -> Vec<[u8; 6]> {
        let scans = supplicant.asked_from("Scan");
        assert_ne!(scans, Vec::<Option<[u8; 6]>>::new());
        scans
            .into_iter()
            .map(|address| {
                let address = address.expect("an address");
                assert!(
                    address != PERMANENT && !derived.contains(&address),
                    "a scan from {address:02x?}"
                );
                assert_eq!(address[0] & 0b11, 0b10, "{address:02x?}");
                address
            })
            .collect()
    };
    let library = || Some(profile("library", Some("quiet please")));
    driver.join(library(), &mut Vec::new()).unwrap();
    let before = scanned_from(&supplicant);
    // The cafe joined from its own address, and left for a network out
    // of range: the next scan is from a fresh random address, not the
    // cafe's and not the one before it.
    driver
        .join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new())
        .unwrap();
    until(&mut driver, joined);
    assert_eq!(supplicant.asked_from("SelectNetwork"), [Some(derived[0])]);
    driver.join(library(), &mut Vec::new()).unwrap();
    let after = scanned_from(&supplicant);
    let last = *after.last().expect("a scan");
    assert!(after.len() > before.len() && !before.contains(&last));
    // The cafe joined again and left with nothing joined after: a fresh
    // random address all the same.
    driver
        .join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new())
        .unwrap();
    until(&mut driver, joined);
    driver.join(None, &mut Vec::new()).unwrap();
    let held = card.hardware.lock().unwrap().address.expect("an address");
    assert!(
        held != PERMANENT && !derived.contains(&held) && held != last,
        "{held:02x?}"
    );
}

#[test]
fn a_card_that_refuses_an_address_or_has_no_permanent_one_is_left_unused() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    // Refusing from the start: no driver, said to the journal, and nothing
    // scanned or joined -- the card would have done both under its own
    // address.
    let card = supplicant.card(Some(PERMANENT));
    card.refuse(u32::MAX);
    let mut journal = Vec::new();
    let refused = driver_over(
        Supplicant::new(bus.connect(), PATIENCE).expect("the supplicant"),
        card,
        &mut journal,
    )
    .unwrap_err();
    let said = "the card wlan0 cannot keep its address private, so it is left unused: there \
                is no link named of index 3";
    assert_eq!(atomos_error::said(&refused), said);
    assert_eq!(
        String::from_utf8(journal).unwrap(),
        format!("<3>[network-manager-wifi] {said}\n")
    );
    assert_eq!(supplicant.asked_of("Scan"), Vec::<Vec<Value>>::new());
    // Refused at once where the access point is known, or once a scan
    // finds it.
    let refused_of = |driver: &mut Driver, journal: &mut Vec<u8>| {
        if let Err(error) = driver.join(Some(profile("home", Some("correct horse"))), journal) {
            return error;
        }
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < PATIENCE, "the join was never refused");
            if let Err(error) = driver.step(PATIENCE / 30, journal) {
                break error;
            }
        }
    };
    // An address refused once -- its link gone up or down meanwhile -- is
    // set at the second try.
    let card = supplicant.card(Some(PERMANENT));
    card.refuse(1);
    let driver = driver_of(&bus, card.clone()).unwrap();
    assert_eq!(card.given.lock().unwrap().len(), 1);
    drop(driver);
    // Taking a random address, and refusing the network's: left unused at
    // the join, said, and nothing more done after.
    let card = supplicant.card(Some(PERMANENT));
    let mut driver = driver_of(&bus, card.clone()).unwrap();
    card.refuse(u32::MAX);
    let mut journal = Vec::new();
    let refused = refused_of(&mut driver, &mut journal);
    assert!(
        matches!(&refused, driver::Error::NotPrivate { card, source }
            if card == "wlan0"
                && matches!(source, atomos_network_manager::wifi::card::Error::Absent { .. })),
        "{refused:?}"
    );
    assert!(
        String::from_utf8(journal)
            .unwrap()
            .contains("the card wlan0 cannot keep its address private")
    );
    let unused = "the card wlan0 was left unused, as its address cannot be kept private";
    let mut journal = Vec::new();
    for later in [
        driver.step(Duration::ZERO, &mut journal),
        driver.join(None, &mut journal),
        driver.given(Passphrase::new("correct horse".to_owned()), &mut journal),
    ] {
        let refused = later.unwrap_err();
        assert!(
            matches!(&refused, driver::Error::Unused { .. }),
            "{refused:?}"
        );
        assert_eq!(atomos_error::said(&refused), unused);
    }
    assert_eq!(journal, b"");
    // No permanent address to derive the network's from: it joins
    // nothing, and is not left unused -- its scans go out from a random
    // address all the same.
    let card = supplicant.card(None);
    let mut driver = driver_of(&bus, card.clone()).unwrap();
    let refused = refused_of(&mut driver, &mut Vec::new());
    assert!(
        matches!(&refused, driver::Error::NoPermanentAddress { card } if card == "wlan0"),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the card wlan0 says no permanent address"
    );
    assert!(driver.step(Duration::ZERO, &mut Vec::new()).is_ok());
    assert_eq!(card.given.lock().unwrap().len(), 1);
    assert_eq!(
        supplicant.asked_of("SelectNetwork"),
        Vec::<Vec<Value>>::new()
    );
}

#[test]
fn a_card_whose_link_is_down_takes_its_address_without_a_grace() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let card = supplicant.card(Some(PERMANENT));
    card.hardware.lock().unwrap().up = false;
    let mut driver = driver_of(&bus, card.clone()).unwrap();
    // The random address set and the link left down: no cycle of it for
    // the station to wait out.
    let given = card.given.lock().unwrap().clone();
    let [random] = given.as_slice() else {
        panic!("one address given: {given:?}");
    };
    let hardware = *card.hardware.lock().unwrap();
    assert!(
        !hardware.up && hardware.address == Some(*random),
        "{hardware:?}"
    );
    assert!(
        *random != PERMANENT && random[0] & 0b11 == 0b10,
        "{random:?}"
    );
    // So the radio switched off now is said at once, not taken for the
    // link's cycle until the grace ends.
    supplicant.order(Order::Radio(false));
    let started = Instant::now();
    let (reports, _) = until(&mut driver, |report| *report == Report::Disabled);
    let took = started.elapsed();
    assert_eq!(reports, [Report::Disabled]);
    assert!(took < READDRESS_GRACE / 2, "said after {took:?}");
}

#[test]
fn a_radio_off_before_the_driver_came_is_said_at_once() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    supplicant.order(Order::Radio(false));
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    let mut journal = Vec::new();
    assert_eq!(
        driver.step(PATIENCE / 30, &mut journal).unwrap(),
        [Report::Disabled]
    );
    assert_eq!(
        supplicant.asked_of("SelectNetwork"),
        Vec::<Vec<Value>>::new()
    );
    supplicant.order(Order::Radio(true));
    until(&mut driver, joined);
}

#[test]
fn a_radio_switched_on_while_the_supplicant_was_gone_is_read_on_its_return() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    supplicant.order(Order::Radio(false));
    until(&mut driver, |report| *report == Report::Disabled);
    supplicant.order(Order::Vanish);
    // Switched on unheard: the supplicant holds no name to be heard by.
    supplicant.order(Order::Radio(true));
    supplicant.order(Order::Return);
    let (reports, _) = until(&mut driver, joined);
    assert!(!reports.contains(&Report::Disabled), "{reports:?}");
}

#[test]
fn the_supplicant_gone_and_back_is_attached_and_joined_again() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    supplicant.order(Order::Vanish);
    let (reports, _) = until(&mut driver, |report| *report == Report::Lost);
    assert_eq!(reports, [Report::Lost]);
    assert_eq!(driver.interface(), None);
    supplicant.order(Order::Return);
    until(&mut driver, joined);
    assert_eq!(driver.interface(), Some(IFACE));
    assert_eq!(supplicant.asked_of("CreateInterface").len(), 2);
}

#[test]
fn a_hidden_network_is_asked_for_by_name() {
    let bus = wpa_supplicant_s_bus();
    let mut hidden = Point::new(1, "attic", &[8], Some("correct horse"));
    hidden.hidden = true;
    let supplicant = Simulated::start(&bus, vec![hidden]);
    let mut driver = driver(&bus);
    let mut wanted = profile("attic", Some("correct horse"));
    wanted.hidden = true;
    driver.join(Some(wanted), &mut Vec::new()).unwrap();
    until(&mut driver, joined);
    let scan = supplicant.asked_of("Scan").remove(0);
    let ssids = entry(&scan[0], "SSIDs").expect("the SSIDs asked");
    let asked: Vec<Vec<u8>> = ssids
        .array()
        .unwrap()
        .items()
        .iter()
        .map(byte_values)
        .collect();
    assert_eq!(asked, [b"attic".to_vec()]);
    assert_eq!(entry(&scan[0], "Type"), Some("active".into()));
    let block = supplicant.asked_of("AddNetwork").pop().unwrap();
    assert_eq!(entry(&block[0], "scan_ssid"), Some(Value::Uint32(1)));
}

#[test]
fn a_passphrase_asked_for_is_given_and_joined_with() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    // Nothing to give it to yet.
    let given = driver.given(Passphrase::new("correct horse".to_owned()), &mut Vec::new());
    assert_eq!(given.unwrap(), []);
    driver
        .join(Some(profile("home", None)), &mut Vec::new())
        .unwrap();
    let (reports, _) = until(&mut driver, |report| {
        matches!(report, Report::PassphraseNeeded { .. })
    });
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    assert_eq!(supplicant.asked_of("AddNetwork").len(), 0);
    let given = driver.given(Passphrase::new("correct horse".to_owned()), &mut Vec::new());
    assert_eq!(given.unwrap(), []);
    until(&mut driver, joined);
    let block = supplicant.asked_of("AddNetwork").remove(0);
    assert_eq!(
        entry(&block[0], "sae_password"),
        Some("correct horse".into())
    );
}

#[test]
fn access_points_seen_before_the_driver_came_are_known_to_it() {
    let bus = wpa_supplicant_s_bus();
    let mut hidden = Point::new(2, "attic", &[8], Some("correct horse"));
    hidden.hidden = true;
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse")), hidden],
    );
    // Another client had the supplicant scan before the driver came.
    let mut earlier = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    let interface = earlier.interface("wlan0").unwrap();
    earlier.scan(&interface, &Scan::default()).unwrap();
    let mut driver = driver(&bus);
    let names: Vec<Vec<u8>> = driver
        .networks()
        .into_iter()
        .map(|network| network.ssid)
        .collect();
    assert!(names.contains(&b"home".to_vec()), "{names:?}");
    assert!(!names.contains(&b"attic".to_vec()), "{names:?}");
    // The hidden one is named by the scan that asks for it: a change of a
    // BSS the driver knew.
    let mut wanted = profile("attic", Some("correct horse"));
    wanted.hidden = true;
    driver.join(Some(wanted), &mut Vec::new()).unwrap();
    until(&mut driver, joined);
    let names: Vec<Vec<u8>> = driver
        .networks()
        .into_iter()
        .map(|network| network.ssid)
        .collect();
    assert!(names.contains(&b"attic".to_vec()), "{names:?}");
    assert_eq!(supplicant.asked_of("Scan").len(), 2);
}

#[test]
fn a_roam_to_an_access_point_not_yet_seen_asks_about_it_first() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    supplicant.order(Order::Appear(Box::new(Point::new(
        3,
        "home",
        &[8],
        Some("correct horse"),
    ))));
    supplicant.order(Order::Roam(3));
    let (reports, _) = until(&mut driver, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 3],
            frequency: 2427
        }]
    );
    // One gone before it was asked about: nothing to know of it, and the
    // roam back said.
    supplicant.order(Order::Roam(9));
    supplicant.order(Order::Roam(1));
    let (reports, _) = until(&mut driver, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 1],
            frequency: 2417
        }]
    );
    let asked: Vec<Value> = supplicant
        .asked_of("GetAll")
        .into_iter()
        .map(|body| body[0].clone())
        .collect();
    assert!(asked.contains(&BSS.word().into()), "{asked:?}");
}

#[test]
fn a_card_unplugged_is_an_error_and_nothing_of_it_is_heard_after() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    let mut journal = Vec::new();
    // Another card's interface removed: nothing of this one's.
    let other = Message::signal(PATH, ROOT, "InterfaceRemoved")
        .and_then(|signal| signal.with_body(vec![path(&format!("{PATH}/Interfaces/7"))]))
        .unwrap();
    supplicant.order(Order::Send(Box::new(other)));
    assert_eq!(driver.step(PATIENCE, &mut journal).unwrap(), []);
    assert_eq!(driver.interface(), Some(IFACE));
    // This card unplugged: its interface removed, and none made again.
    supplicant.order(Order::Unplug(true));
    let started = Instant::now();
    let refused = loop {
        assert!(started.elapsed() < PATIENCE, "the unplugging was not heard");
        if let Err(error) = driver.step(PATIENCE / 30, &mut journal) {
            break error;
        }
    };
    // The network it held lost with its interface, and said so.
    assert_eq!(
        String::from_utf8(std::mem::take(&mut journal)).unwrap(),
        "<5>[network-manager-wifi-lost] the card lost its network\n"
    );
    assert!(
        matches!(&refused, driver::Error::Supplicant(Error::Refused { method: "CreateInterface", refusal: Refusal::Other { name, .. } }) if name == "fi.w1.wpa_supplicant1.UnknownError"),
        "{refused:?}"
    );
    assert_eq!(driver.interface(), None);
    // What is said of the interface it held is no longer its.
    let late = Message::signal(IFACE, INTERFACE, "ScanDone")
        .and_then(|signal| signal.with_body(vec![true.into()]))
        .unwrap();
    supplicant.order(Order::Send(Box::new(late)));
    assert_eq!(driver.step(PATIENCE, &mut journal).unwrap(), []);
    assert_eq!(journal, b"");
    // Plugged in again, the card's driver is made anew.
    supplicant.order(Order::Unplug(false));
    let mut driver = self::driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
}

/// Verifies: REQ-WIFI-1. Technique: partition. Oracle: specification.
#[test]
fn a_signal_of_the_supplicant_s_a_stranger_sends_is_no_event_and_changes_nothing() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(&bus, Vec::new());
    let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    let mut stranger = bus.connect();
    let client_s = client.connection().unique_name().to_string();
    // The stranger's, as the supplicant would send it, in each class of
    // whom it goes to and whom it says it is from: everyone (the match
    // rule's to stop), the client by name (which no match rule stops, and
    // the client's own check does), and the client by name saying it is
    // the bus or the holder (a sender the bus writes over).
    let forged = [
        bss_removed(1),
        bss_removed(2).with_destination(&client_s).unwrap(),
        bss_removed(3)
            .with_destination(&client_s)
            .and_then(|signal| signal.with_sender(BUS.word()))
            .unwrap(),
        bss_removed(4)
            .with_destination(&client_s)
            .and_then(|signal| signal.with_sender(&supplicant.name))
            .unwrap(),
    ];
    for message in &forged {
        routed(&mut stranger, message);
    }
    // The holder's, which reaches the client after every one of them.
    supplicant.order(Order::Send(Box::new(bss_removed(9))));
    assert_eq!(heard_until(&mut client, &removed(9)), [removed(9)]);
    assert_eq!(client.owner(), Some(supplicant.name.as_str()));
}

/// Verifies: REQ-WIFI-2. Technique: partition. Oracle: specification.
#[test]
fn whoever_but_the_bus_says_the_name_changed_hands_the_next_call_and_its_passphrase_go_to_the_holder()
 {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let holder = supplicant.name.clone();
    let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    let client_s = client.connection().unique_name().to_string();
    let mut stranger = bus.connect();
    let thief = stranger.unique_name().to_string();
    // The stranger says the name came to it: to the client by name, which
    // no match rule stops, and so saying it is the bus.
    routed(
        &mut stranger,
        &handed(&holder, &thief).with_destination(&client_s).unwrap(),
    );
    routed(
        &mut stranger,
        &handed(&holder, &thief)
            .with_destination(&client_s)
            .and_then(|signal| signal.with_sender(BUS.word()))
            .unwrap(),
    );
    // The holder says it gave the name to the stranger: to everyone --
    // which the client's rule for the supplicant's signals lets through --
    // and to the client by name.
    supplicant.order(Order::Send(Box::new(handed(&holder, &thief))));
    supplicant.order(Order::Send(Box::new(
        handed(&holder, &thief).with_destination(&client_s).unwrap(),
    )));
    supplicant.order(Order::Send(Box::new(bss_removed(9))));
    assert_eq!(heard_until(&mut client, &removed(9)), [removed(9)]);
    assert_eq!(client.owner(), Some(holder.as_str()));
    // The next calls, the passphrase among them, are the holder's: a call
    // to the stranger, which answers nothing, would end in the bus's
    // error.
    let interface = client.interface("wlan0").unwrap();
    let block = Block::new(
        b"home".to_vec(),
        vec![KeyManagement::Sae],
        Protection::Required,
        Some(Passphrase::new("correct horse".to_owned())),
        false,
    )
    .unwrap();
    client.join(&interface, &block).unwrap();
    let added = supplicant.asked_of("AddNetwork");
    assert_eq!(added.len(), 1);
    assert_eq!(
        entry(&added[0][0], "sae_password"),
        Some("correct horse".into())
    );
}

/// Verifies: REQ-WIFI-1, REQ-WIFI-2, REQ-WIFI-3. Technique: state-transition.
/// Oracle: specification.
#[test]
fn when_the_bus_says_the_name_changed_hands_the_new_holder_is_heard_and_called() {
    let bus = wpa_supplicant_s_bus();
    let first = Simulated::start(&bus, Vec::new());
    let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    let client_s = client.connection().unique_name().to_string();
    assert_eq!(client.owner(), Some(first.name.as_str()));
    first.order(Order::Vanish);
    let second = Simulated::start(&bus, Vec::new());
    // The former holder, still on the bus, speaks to the client by name --
    // which no match rule stops -- and the new holder after it.
    first.order(Order::Send(Box::new(
        bss_removed(8).with_destination(&client_s).unwrap(),
    )));
    second.order(Order::Send(Box::new(bss_removed(9))));
    // The bus's word of each change, in its order, then the new holder's
    // signal alone.
    assert_eq!(
        heard_until(&mut client, &removed(9)),
        [
            Event::Owner(None),
            Event::Owner(Some(second.name.clone())),
            removed(9)
        ]
    );
    assert_eq!(client.owner(), Some(second.name.as_str()));
    client.interface("wlan0").unwrap();
    assert_eq!(second.members(), ["GetInterface", "CreateInterface"]);
    assert_eq!(first.members(), Vec::<String>::new());
}

/// Who says what in a test of whom the client heeds.
#[derive(Debug, Clone, Copy)]
enum Said {
    /// The holder's `BSSRemoved` of the access point of this number, to
    /// everyone or to the client by name.
    Holder {
        /// The access point's number.
        n: u8,
        /// Whether it is sent to the client by name.
        by_name: bool,
    },
    /// The same signal of a former holder's, where the name changed hands
    /// before: the one this picks among them.
    Former {
        /// The access point's number.
        n: u8,
        /// Whether it is sent to the client by name.
        by_name: bool,
        /// Which former holder, counted round them.
        which: u8,
    },
    /// A stranger's, the same signal, its sender given as `claimed`.
    Stranger {
        /// The access point's number.
        n: u8,
        /// Whether it is sent to the client by name.
        by_name: bool,
        /// Whom it says it is from.
        claimed: Claimed,
    },
    /// The stranger saying the name came to it.
    StrangerHandsOver {
        /// Whether it is sent to the client by name.
        by_name: bool,
        /// Whom it says it is from.
        claimed: Claimed,
    },
    /// The holder saying it gave the name to the stranger.
    HolderHandsOver {
        /// Whether it is sent to the client by name.
        by_name: bool,
    },
    /// The name changing hands on the bus: the holder gives it up, and a
    /// connection new to the bus takes it.
    Succession,
}

/// Whom a stranger's message says it is from: its sender field, which the
/// bus writes over.
#[derive(Debug, Clone, Copy)]
enum Claimed {
    /// Nobody: no sender field.
    Nobody,
    /// The bus.
    Bus,
    /// The holder of the supplicant's name.
    Holder,
}

/// Anything any of them says, and the name changing hands.
fn anything_said() -> impl Strategy<Value = Said> {
    let claimed = || {
        prop_oneof![
            Just(Claimed::Nobody),
            Just(Claimed::Bus),
            Just(Claimed::Holder)
        ]
    };
    prop_oneof![
        (any::<u8>(), any::<bool>()).prop_map(|(n, by_name)| Said::Holder { n, by_name }),
        (any::<u8>(), any::<bool>(), any::<u8>())
            .prop_map(|(n, by_name, which)| { Said::Former { n, by_name, which } }),
        (any::<u8>(), any::<bool>(), claimed()).prop_map(|(n, by_name, claimed)| {
            Said::Stranger {
                n,
                by_name,
                claimed,
            }
        }),
        (any::<bool>(), claimed())
            .prop_map(|(by_name, claimed)| Said::StrangerHandsOver { by_name, claimed }),
        any::<bool>().prop_map(|by_name| Said::HolderHandsOver { by_name }),
        Just(Said::Succession),
    ]
}

/// `message`, sent to `to` where `by_name`, and saying it is from `from`
/// where that is given.
fn with_headers(message: Message, by_name: bool, to: &str, from: Option<&str>) -> Message {
    let message = if by_name {
        message.with_destination(to).unwrap()
    } else {
        message
    };
    match from {
        Some(sender) => message.with_sender(sender).unwrap(),
        None => message,
    }
}

/// The next call `holder` is sent, within [`PATIENCE`]: what else came
/// before it passed over.
fn next_call(holder: &mut Connection) -> Message {
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < PATIENCE, "no call came to the holder");
        if let Some(message) = holder.receive(PATIENCE / 30).unwrap()
            && message.kind() == Kind::MethodCall
        {
            return message;
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-WIFI-1, REQ-WIFI-2, REQ-WIFI-3. Technique: property,
    /// state-transition. Oracle: specification.
    #[test]
    fn whatever_order_a_stranger_and_the_holders_speak_in_the_holder_s_signals_alone_are_read_in_it(
        sequence in proptest::collection::vec(anything_said(), 0..12)
    ) {
        let bus = wpa_supplicant_s_bus();
        // The holders are the test's own connections: what each sends is
        // all it does, routed before the next is sent. The last is the
        // holder; the others held the name before.
        let mut holders = vec![bus.connect()];
        prop_assert_eq!(holders[0].request_name(HELD, 4, PATIENCE).unwrap(), 1);
        let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
        let client_s = client.connection().unique_name().to_string();
        let mut stranger = bus.connect();
        let thief = stranger.unique_name().to_string();
        let mut wanted = Vec::new();
        for said in sequence {
            let count = holders.len();
            let holder_s = holders[count - 1].unique_name().to_string();
            let claimed = |claimed: Claimed| match claimed {
                Claimed::Nobody => None,
                Claimed::Bus => Some(BUS.word()),
                Claimed::Holder => Some(holder_s.as_str()),
            };
            match said {
                Said::Holder { n, by_name } => {
                    let message = with_headers(bss_removed(n), by_name, &client_s, None);
                    routed(&mut holders[count - 1], &message);
                    wanted.push(removed(n));
                }
                Said::Former { n, by_name, which } => {
                    if count > 1 {
                        let message = with_headers(bss_removed(n), by_name, &client_s, None);
                        routed(&mut holders[usize::from(which) % (count - 1)], &message);
                    }
                }
                Said::Stranger { n, by_name, claimed: from } => routed(
                    &mut stranger,
                    &with_headers(bss_removed(n), by_name, &client_s, claimed(from)),
                ),
                Said::StrangerHandsOver { by_name, claimed: from } => routed(
                    &mut stranger,
                    &with_headers(handed(&holder_s, &thief), by_name, &client_s, claimed(from)),
                ),
                Said::HolderHandsOver { by_name } => routed(
                    &mut holders[count - 1],
                    &with_headers(handed(&holder_s, &thief), by_name, &client_s, None),
                ),
                Said::Succession => {
                    released(&mut holders[count - 1]);
                    let mut next = bus.connect();
                    prop_assert_eq!(next.request_name(HELD, 4, PATIENCE).unwrap(), 1);
                    wanted.push(Event::Owner(None));
                    wanted.push(Event::Owner(Some(next.unique_name().to_string())));
                    holders.push(next);
                }
            }
        }
        // The holder's last word, which reaches the client after all of it.
        let holder = holders.last_mut().unwrap();
        let holder_s = holder.unique_name().to_string();
        let last = Message::signal(IFACE, INTERFACE, "ScanDone")
            .and_then(|signal| signal.with_body(vec![true.into()]))
            .unwrap();
        routed(holder, &last);
        let done = Event::ScanDone { path: IFACE.to_owned(), success: true };
        wanted.push(done.clone());
        prop_assert_eq!(heard_until(&mut client, &done), wanted);
        prop_assert_eq!(client.owner(), Some(holder_s.as_str()));
        // The next call is the holder's to answer.
        let answered = std::thread::scope(|scope| {
            let calling = scope.spawn(|| client.interface("wlan0"));
            let call = next_call(holder);
            let answer = Message::method_return(&call)
                .and_then(|answer| answer.with_body(vec![path(IFACE)]))
                .unwrap();
            holder.send(&answer, PATIENCE).unwrap();
            (call.member().map(ToString::to_string), calling.join().unwrap())
        });
        prop_assert_eq!(answered.0.as_deref(), Some("GetInterface"));
        prop_assert_eq!(answered.1.unwrap(), IFACE);
    }
}

/// The supplicant's `BSSRemoved` of the access point numbered `n`: a
/// signal of its interface's, the same whoever sends it.
fn bss_removed(n: u8) -> Message {
    Message::signal(IFACE, INTERFACE, "BSSRemoved")
        .and_then(|signal| signal.with_body(vec![path(&format!("{IFACE}/BSSs/{n}"))]))
        .unwrap()
}

/// The event [`bss_removed`] is read into.
fn removed(n: u8) -> Event {
    Event::BssRemoved {
        path: IFACE.to_owned(),
        bss: format!("{IFACE}/BSSs/{n}"),
    }
}

/// The bus's word that the supplicant's name went from `from` to `to`, as
/// anyone may write it.
fn handed(from: &str, to: &str) -> Message {
    Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .and_then(|signal| signal.with_body(vec![SERVICE.into(), from.into(), to.into()]))
        .unwrap()
}

/// Every event `client` hands on until `last`, in order, `last` among
/// them.
fn heard_until(client: &mut Supplicant, last: &Event) -> Vec<Event> {
    let started = Instant::now();
    let mut heard = Vec::new();
    while heard.last() != Some(last) {
        assert!(
            started.elapsed() < PATIENCE,
            "{last:?} never came: {heard:?}"
        );
        if let Some(event) = client.receive(PATIENCE / 30).unwrap() {
            heard.push(event.unwrap());
        }
    }
    heard
}

#[test]
fn a_call_on_a_bus_gone_is_the_bus_s_error() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(&bus, Vec::new());
    let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    assert!(client.owner().is_some());
    drop(bus);
    drop(supplicant);
    assert!(matches!(client.interface("wlan0"), Err(Error::Bus(_))));
}

#[test]
fn a_network_the_plan_declares_takes_sae_by_hash_to_element_alone() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "office", &[2, 8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    let mut declared = profile("office", Some("correct horse"));
    declared.declared = true;
    driver.join(Some(declared), &mut Vec::new()).unwrap();
    until(&mut driver, joined);
    let hashing: Vec<Value> = supplicant
        .asked_of("Set")
        .into_iter()
        .filter(|body| body[1] == Value::from("SaePwe"))
        .map(|body| body[2].variant().unwrap().clone())
        .collect();
    assert_eq!(hashing, ["1".into()]);
    let block = supplicant.asked_of("AddNetwork").pop().unwrap();
    assert_eq!(entry(&block[0], "key_mgmt"), Some("SAE".into()));
}

#[test]
fn a_request_for_a_secret_and_an_access_point_gone_are_heard() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![
            Point::new(1, "home", &[8], Some("correct horse")),
            Point::new(2, "cafe", &[], None),
        ],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    supplicant.order(Order::Request);
    let (reports, _) = until(&mut driver, |report| {
        matches!(report, Report::PassphraseNeeded { .. })
    });
    assert_eq!(
        reports,
        [
            Report::Lost,
            Report::PassphraseNeeded {
                ssid: b"home".to_vec()
            }
        ]
    );
    let names = |driver: &Driver| -> Vec<Vec<u8>> {
        driver
            .networks()
            .into_iter()
            .map(|network| network.ssid)
            .collect()
    };
    assert!(names(&driver).contains(&b"cafe".to_vec()));
    supplicant.order(Order::Remove(2));
    let started = Instant::now();
    let mut journal = Vec::new();
    while names(&driver).contains(&b"cafe".to_vec()) {
        assert!(started.elapsed() < PATIENCE, "the removal was not heard");
        driver.step(PATIENCE / 30, &mut journal).unwrap();
    }
}

#[test]
fn a_block_wpa_supplicant_refuses_is_the_driver_s_error() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    supplicant.order(Order::Refuse("AddNetwork"));
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    let started = Instant::now();
    let mut journal = Vec::new();
    let refused = loop {
        assert!(started.elapsed() < PATIENCE, "the block was never refused");
        if let Err(error) = driver.step(PATIENCE / 30, &mut journal) {
            break error;
        }
    };
    assert!(
        matches!(
            &refused,
            driver::Error::Supplicant(Error::Refused {
                method: "AddNetwork",
                refusal: Refusal::InvalidArgs(_)
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn another_card_s_join_is_not_asked_about() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut driver = driver(&bus);
    driver
        .join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        )
        .unwrap();
    until(&mut driver, joined);
    let asked = supplicant.asked_of("GetAll").len();
    let other = format!("{PATH}/Interfaces/1");
    let change = dictionary(vec![
        ("State", "completed".into()),
        ("CurrentBSS", path(&format!("{other}/BSSs/4"))),
    ])
    .unwrap();
    let signal = Message::signal(&other, PROPERTIES, "PropertiesChanged")
        .and_then(|signal| {
            signal.with_body(vec![
                INTERFACE.word().into(),
                change,
                Value::Array(
                    atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, vec![])
                        .unwrap(),
                ),
            ])
        })
        .unwrap();
    supplicant.order(Order::Send(Box::new(signal)));
    let mut journal = Vec::new();
    assert_eq!(driver.step(PATIENCE, &mut journal).unwrap(), []);
    assert_eq!(supplicant.asked_of("GetAll").len(), asked);
    assert_eq!(driver.networks().len(), 1);
}

#[test]
fn a_scan_refused_as_running_is_waited_out() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    supplicant.order(Order::Busy(true));
    let mut driver = driver(&bus);
    let mut wanted = profile("home", Some("correct horse"));
    wanted.frequencies = vec![2417];
    assert_eq!(driver.join(Some(wanted), &mut Vec::new()).unwrap(), []);
    supplicant.order(Order::Busy(false));
    until(&mut driver, joined);
    let scans = supplicant.asked_of("Scan");
    // The first on the frequency last joined on, each a 20 MHz channel.
    let channels = entry(&scans[0][0], "Channels").expect("channels");
    assert_eq!(
        channels.array().unwrap().items(),
        [Value::Struct(vec![Value::Uint32(2417), Value::Uint32(20)])]
    );
}

/// Verifies: REQ-WIFI-1. Technique: partition. Oracle: specification.
#[test]
fn a_stranger_s_forged_signal_is_not_heard_and_a_malformed_one_is_passed_over() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    let client_s = client.connection().unique_name().to_string();
    let mut driver = driven(client);
    driver
        .join(Some(profile("home", Some("wrong horse!"))), &mut Vec::new())
        .unwrap();
    // A stranger says the interface joined: to everyone, and to the
    // driver's connection by name. Which of the client's guards meets each
    // is the driver's timing's -- the bus's match rule, the connection's
    // keep_only_from while a call waits, the client's check of each
    // message's sender -- and this holds them together, end to end; the
    // check of each message alone is held by the client's own tests above.
    let mut stranger = bus.connect();
    let forged = dictionary(vec![
        ("State", "completed".into()),
        ("CurrentBSS", path(&format!("{IFACE}/BSSs/1"))),
    ])
    .unwrap();
    let signal = Message::signal(IFACE, PROPERTIES, "PropertiesChanged")
        .and_then(|signal| {
            signal.with_body(vec![
                INTERFACE.word().into(),
                forged,
                Value::Array(
                    atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, vec![])
                        .unwrap(),
                ),
            ])
        })
        .unwrap();
    routed(&mut stranger, &signal);
    routed(&mut stranger, &signal.with_destination(&client_s).unwrap());
    // The supplicant says something that cannot be read.
    let malformed = Message::signal(IFACE, INTERFACE, "ScanDone")
        .and_then(|signal| signal.with_body(vec!["yes".into()]))
        .unwrap();
    supplicant.order(Order::Send(Box::new(malformed)));
    let (reports, journal) = until(&mut driver, |report| {
        matches!(report, Report::PassphraseRefused { .. })
    });
    assert!(!reports.iter().any(joined), "{reports:?}");
    assert!(
        journal.of(&NETWORK_MANAGER_WIFI).iter().any(|entry| {
            entry.priority == Priority::Warning
                && entry.text
                    == "a signal of wpa_supplicant's was passed over: the signal ScanDone does \
                        not carry what its API says"
        }),
        "{journal:?}"
    );
}

#[test]
fn every_call_of_an_interface_and_each_refusal_is_the_client_s() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    assert!(client.owner().is_some_and(|owner| owner.starts_with(':')));
    let _ = client.connection();
    let interface = client.interface("wlan0").unwrap();
    assert_eq!(interface, IFACE);
    // Found again, not made twice.
    assert_eq!(client.interface("wlan0").unwrap(), IFACE);
    assert_eq!(supplicant.asked_of("CreateInterface").len(), 1);
    // A second card: unknown, and made -- refused, as the simulation holds one.
    let refused = client.interface("wlan1").unwrap_err();
    assert!(matches!(
        refused,
        Error::Refused {
            method: "CreateInterface",
            refusal: Refusal::InterfaceExists
        }
    ));
    assert_eq!(
        atomos_error::said(&refused),
        "wpa_supplicant refused CreateInterface: the interface exists"
    );
    client.configure(&interface).unwrap();
    let properties = client.properties(&interface, INTERFACE).unwrap();
    assert_eq!(entry(&properties, "State"), Some("disconnected".into()));
    let unknown = client
        .properties("/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/9", BSS)
        .unwrap_err();
    assert!(
        matches!(&unknown, Error::Refused { method: "GetAll", refusal: Refusal::Other { name, .. } } if name == "org.freedesktop.DBus.Error.UnknownObject")
    );
}

#[test]
fn every_call_of_a_network_and_the_supplicant_s_absence_are_the_client_s() {
    let bus = wpa_supplicant_s_bus();
    let supplicant = Simulated::start(
        &bus,
        vec![Point::new(1, "home", &[8], Some("correct horse"))],
    );
    let mut client = Supplicant::new(bus.connect(), PATIENCE).unwrap();
    let interface = client.interface("wlan0").unwrap();
    client.scan(&interface, &Scan::default()).unwrap();
    supplicant.order(Order::Busy(true));
    let busy = client
        .scan(
            &interface,
            &Scan {
                ssids: vec![b"x".to_vec()],
                frequencies: vec![2412],
            },
        )
        .unwrap_err();
    assert!(matches!(
        busy,
        Error::Refused {
            refusal: Refusal::ScanRejected,
            ..
        }
    ));
    let block = Block::new(
        b"home".to_vec(),
        vec![KeyManagement::Sae],
        Protection::Required,
        Some(Passphrase::new("correct horse".to_owned())),
        false,
    )
    .unwrap();
    let network = client.join(&interface, &block).unwrap();
    assert_eq!(network, format!("{IFACE}/Networks/0"));
    // SAE's password element as the block asks: either, or by hashing
    // alone.
    let hashing = |supplicant: &Simulated| {
        supplicant
            .asked_of("Set")
            .into_iter()
            .filter(|body| body[1] == Value::from("SaePwe"))
            .map(|body| body[2].variant().unwrap().clone())
            .next_back()
    };
    assert_eq!(hashing(&supplicant), Some("2".into()));
    client
        .join(&interface, &block.clone().by_hash_to_element_alone())
        .unwrap();
    assert_eq!(hashing(&supplicant), Some("1".into()));
    // A block refused: the refusal named.
    supplicant.order(Order::Refuse("AddNetwork"));
    let refused = client.join(&interface, &block).unwrap_err();
    assert!(
        matches!(&refused, Error::Refused { method: "AddNetwork", refusal: Refusal::InvalidArgs(text) } if text == "invalid message format"),
        "{refused:?}"
    );
    client.leave(&interface).unwrap();
    // Gone: every call is refused as the supplicant's absence.
    supplicant.order(Order::Vanish);
    let started = Instant::now();
    while client.owner().is_some() {
        assert!(started.elapsed() < PATIENCE, "the name's change never came");
        let _ = client.receive(PATIENCE / 30).unwrap();
    }
    assert!(matches!(client.interface("wlan0"), Err(Error::Absent)));
    drop(supplicant);
    drop(bus);
    let mut waited = 0;
    let closed = loop {
        match client.receive(PATIENCE / 30) {
            Err(error) => break error,
            Ok(_) => waited += 1,
        }
        assert!(waited < 30, "the bus never closed");
    };
    assert!(matches!(closed, Error::Bus(_)));
}

#[test]
fn each_refusal_is_named_as_wpa_supplicant_names_it() {
    let cases = [
        (
            "fi.w1.wpa_supplicant1.InterfaceUnknown",
            Refusal::InterfaceUnknown,
            "no such interface",
        ),
        (
            "fi.w1.wpa_supplicant1.InterfaceExists",
            Refusal::InterfaceExists,
            "the interface exists",
        ),
        (
            "fi.w1.wpa_supplicant1.InterfaceDisabled",
            Refusal::InterfaceDisabled,
            "the interface is disabled",
        ),
        (
            "fi.w1.wpa_supplicant1.InvalidArgs",
            Refusal::InvalidArgs("why".to_owned()),
            "invalid arguments (why)",
        ),
        (
            "fi.w1.wpa_supplicant1.NotConnected",
            Refusal::NotConnected,
            "not connected",
        ),
        (
            "fi.w1.wpa_supplicant1.NetworkUnknown",
            Refusal::NetworkUnknown,
            "no such network",
        ),
        (
            "fi.w1.wpa_supplicant1.Interface.ScanError",
            Refusal::ScanRejected,
            "the scan was rejected",
        ),
        (
            "org.example.Other",
            Refusal::Other {
                name: "org.example.Other".to_owned(),
                text: "why".to_owned(),
            },
            "org.example.Other (why)",
        ),
    ];
    for (name, refusal, said) in cases {
        assert_eq!(Refusal::of(name, "why"), refusal);
        assert_eq!(refusal.to_string(), said);
    }
}

/// Where the seed `name` of the fuzz target `target` is kept.
fn corpus(target: &str, name: &str) -> String {
    format!(
        "{}/../../fuzz/corpus/{target}/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn the_fuzzers_seeds_are_what_they_stand_for() {
    use std::num::NonZeroU32;

    use atomos_network_manager::supplicant::elements;
    use atomos_network_manager::supplicant::event::{self, Event};
    use atomos_network_manager::wifi::rfkill::{self, Kind};
    use atomos_network_manager::wifi::security::Security;
    use atomos_testkit::golden;

    let mut transition = vec![
        0, 4, b'h', b'o', b'm', b'e', 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
        2, 0,
    ];
    transition.extend([
        0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0x00, 244, 1, 0x20,
    ]);
    golden::held(corpus("read_bss_ies", "wpa3-transition.bin"), &transition);
    let read = elements::read(&transition).unwrap();
    assert_eq!(Security::of(true, &read).word(), "wpa2Wpa3Personal");
    assert!(read.hash_to_element);
    // An element that is unique, repeated: the RSN extension element
    // saying otherwise the second time, and the RSN element itself.
    let mut extension_twice = transition.clone();
    extension_twice.extend([244, 1, 0x00]);
    golden::held(
        corpus("read_bss_ies", "rsn-extension-twice.bin"),
        &extension_twice,
    );
    assert_eq!(
        elements::read(&extension_twice),
        Err(elements::Error::Twice("RSN extension element"))
    );
    let mut rsn_twice = transition.clone();
    rsn_twice.extend_from_slice(&transition[6..32]);
    golden::held(corpus("read_bss_ies", "rsn-twice.bin"), &rsn_twice);
    assert_eq!(
        elements::read(&rsn_twice),
        Err(elements::Error::Twice("RSN element"))
    );
    let owe = [
        0, 4, b'c', b'a', b'f', b'e', 221, 14, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 2, 3, b'o',
        b'w', b'e',
    ];
    golden::held(corpus("read_bss_ies", "owe-transition.bin"), owe);
    assert!(matches!(
        Security::of(false, &elements::read(&owe).unwrap()),
        Security::OweTransition(_)
    ));

    let changed = dictionary(vec![
        ("State", "completed".into()),
        ("CurrentBSS", path(&format!("{IFACE}/BSSs/1"))),
    ])
    .unwrap();
    let invalidated = Value::Array(
        atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, vec![]).unwrap(),
    );
    let signal = Message::signal(IFACE, PROPERTIES, "PropertiesChanged")
        .and_then(|signal| signal.with_body(vec![INTERFACE.word().into(), changed, invalidated]))
        .unwrap()
        .encode(NonZeroU32::MIN)
        .unwrap();
    golden::held(
        corpus("read_supplicant_properties", "interface-changed.bin"),
        &signal,
    );
    assert!(matches!(
        event::read(&Message::read(&signal).unwrap()),
        Ok(Some(Event::Interface { .. }))
    ));
    let seen = dictionary(vec![
        ("BSSID", common::supplicant::bytes(&[2, 0, 0, 0, 0, 1])),
        ("SSID", common::supplicant::bytes(b"home")),
        ("IEs", common::supplicant::bytes(&transition)),
        ("Privacy", true.into()),
        ("Frequency", Value::Uint16(2412)),
        ("Signal", Value::Int16(-40)),
    ])
    .unwrap();
    let added = Message::signal(IFACE, INTERFACE, "BSSAdded")
        .and_then(|signal| signal.with_body(vec![path(&format!("{IFACE}/BSSs/1")), seen]))
        .unwrap()
        .encode(NonZeroU32::MIN)
        .unwrap();
    golden::held(
        corpus("read_supplicant_properties", "bss-added.bin"),
        &added,
    );
    assert!(matches!(
        event::read(&Message::read(&added).unwrap()),
        Ok(Some(Event::BssAdded { .. }))
    ));

    let mut wlan = 3_u32.to_ne_bytes().to_vec();
    wlan.extend([1, 0, 0, 0]);
    golden::held(corpus("read_rfkill_event", "wlan-added.bin"), &wlan);
    assert_eq!(rfkill::read(&wlan).unwrap().kind, Kind::Wlan);
    let mut hard = 3_u32.to_ne_bytes().to_vec();
    hard.extend([1, 2, 0, 1, 1]);
    golden::held(corpus("read_rfkill_event", "hard-blocked.bin"), &hard);
    assert!(rfkill::read(&hard).unwrap().hard);
}
