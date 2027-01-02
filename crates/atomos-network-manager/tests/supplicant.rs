// SPDX-License-Identifier: Apache-2.0

//! The Wi-Fi station driven over a `wpa_supplicant` of the tests' own on a
//! card's two sockets (`tests/common/supplicant.rs`), as hostap 2.12.2's
//! control interface answers: the interface given its settings; WPA3-SAE
//! joined with SAE alone and management frames required, WPA2 with a
//! pre-shared key; a wrong passphrase refused twice, said once, and the
//! next one tried; a passphrase asked for and given; a roam, a roam to an
//! access point not yet seen and a short disconnection that keep the
//! network; access points seen before the driver came; the radio off and
//! on, as the reconciler says the card's link; a card whose link is down
//! given its address without a grace; the supplicant ended, crashed, and
//! flooded until an event is lost and its socket remade, and attached to
//! again on new sockets; a hidden network asked for by name; a scan refused
//! as running; an event that cannot be read passed over, and every
//! sequence of events handed on in order; an answer come late never taken
//! for another's; an access point whose elements pass what an answer holds
//! refused, said once; every request the client makes and each answer it
//! refuses; and the kernel
//! holding whom the client hears: a datagram socket connected to the
//! control socket takes the supplicant's datagrams alone.

mod common;

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::PEER_HARDWARE_ADDRESS;
use atomos_journal::{Priority, Recorded, Recording};
use atomos_network_manager::program::LINK;
use atomos_network_manager::supplicant::answer::{self, Bss, Reply, State, Status};
use atomos_network_manager::supplicant::elements;
use atomos_network_manager::supplicant::event::{self, Event, Held, Requested};
use atomos_network_manager::supplicant::network::{
    self, Block, KeyManagement, Passphrase, Protection,
};
use atomos_network_manager::supplicant::request::{
    self, Capability, Quoted, Request, Scan, Support, Which,
};
use atomos_network_manager::supplicant::{self, BSS_EXPIRY, Error, Supplicant};
use atomos_network_manager::wifi::address;
use atomos_network_manager::wifi::driver::{self, Driver};
use atomos_network_manager::wifi::rfkill::{self, Kind};
use atomos_network_manager::wifi::security::{Proven, Security};
use atomos_network_manager::wifi::station::{MOST_BSSS, Profile, READDRESS_GRACE, Report};
use atomos_secret::Bytes;
use atomos_syscall::net::{
    self, AddressFamily, RecvFlags, SocketAddrAny, SocketAddrUnix, SocketType,
};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::{golden, peers};
use proptest::prelude::{Just, prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy;

use common::supplicant::{
    MOST_ELEMENTS, Order, PATIENCE, PERMANENT, Peer, Point, TestCard, bssid, frequency,
};

/// The machine's secret the tests' addresses are derived from.
const MACHINE: [u8; 32] = [7; 32];

/// The tests' card.
const CARD: &str = "wlan0";

/// The supplicant on new sockets of `peer`'s, attached to.
fn supplicant_of(peer: &Peer) -> Supplicant {
    Supplicant::new(peer.sockets(), PATIENCE).expect("the supplicant attached to")
}

/// A driver for `wlan0` over new sockets of `peer`'s and `card`, what it
/// says to the journal on `journal`: the one way the tests make one.
fn driver_over(
    peer: &Peer,
    card: TestCard,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Driver, driver::Error> {
    Driver::new(
        supplicant_of(peer),
        CARD,
        Box::new(card),
        Bytes::new(Box::new(MACHINE)),
        journal,
    )
}

/// A supplicant with `air` around it, its card, and a driver over both.
fn rig(air: Vec<Point>) -> (Peer, TestCard, Driver) {
    let peer = Peer::start(air);
    let card = peer.card(Some(PERMANENT));
    let driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    (peer, card, driver)
}

/// What a call of the driver's returned, which the test expects to be no
/// error.
fn driven<T>(result: Result<T, driver::Error>) -> T {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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

/// The driver stepped until a report `wanted` accepts came -- each time
/// the card's link went down and up for an address, told it as the
/// reconciler tells it, the last such time too --, every report on the way
/// kept: those reports, and what the journal was told.
fn until(
    driver: &mut Driver,
    card: &TestCard,
    wanted: impl Fn(&Report) -> bool,
) -> (Vec<Report>, String) {
    let mut journal = Vec::new();
    let reports = until_told(driver, card, &mut journal, wanted);
    (reports, String::from_utf8(journal).expect("text"))
}

/// [`until`], what the driver says told `journal`.
fn until_told(
    driver: &mut Driver,
    card: &TestCard,
    journal: &mut dyn atomos_journal::Journal,
    wanted: impl Fn(&Report) -> bool,
) -> Vec<Report> {
    let started = Instant::now();
    let mut reports = Vec::new();
    loop {
        // What is heard as the link's facts are told may set another
        // address: told too.
        let mut cycles = card.cycled();
        while cycles > 0 {
            for _ in 0..cycles {
                reports.extend(driven(driver.linked(false, journal)));
                reports.extend(driven(driver.linked(true, journal)));
            }
            cycles = card.cycled();
        }
        if reports.iter().any(&wanted) {
            return reports;
        }
        assert!(
            started.elapsed() < PATIENCE,
            "no such report came: {reports:?}"
        );
        reports.extend(driven(driver.step(PATIENCE / 30, journal)));
    }
}

/// The driver stepped until it fails: its error.
fn until_refused(driver: &mut Driver, journal: &mut dyn atomos_journal::Journal) -> driver::Error {
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < PATIENCE, "the driver never failed");
        if let Err(error) = driver.step(PATIENCE / 30, journal) {
            return error;
        }
    }
}

fn joined(report: &Report) -> bool {
    matches!(report, Report::Joined { .. })
}

/// The SSIDs of the networks the driver knows in range.
fn names(driver: &Driver) -> Vec<Vec<u8>> {
    driver
        .networks()
        .into_iter()
        .map(|network| network.ssid)
        .collect()
}

/// The requests from the last that removed every network to the last that
/// selected one: the last join, whole.
fn last_join(peer: &Peer) -> Vec<String> {
    let requests = peer.requests();
    let selected = requests
        .iter()
        .rposition(|request| request.starts_with("SELECT_NETWORK"))
        .expect("a network selected");
    let removed = requests[..selected]
        .iter()
        .rposition(|request| request == "REMOVE_NETWORK all")
        .expect("the networks removed first");
    requests[removed..=selected].to_vec()
}

/// Verifies: REQ-NET-883, REQ-NET-884, REQ-NET-885, REQ-NET-192.
/// Technique: scenario. Oracle: specification.
#[test]
fn wpa3_sae_is_joined_by_sae_alone_with_its_frames_protected() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "office", &[8], Some("tr0ub4dor & 3"))]);
    // The events asked for, the settings given -- never a random address
    // before association, which 2.12.2 would set on the card itself and
    // put back its first one before it associates --, any block an
    // earlier driver left left, and what the supplicant holds read.
    assert_eq!(
        peer.requests(),
        [
            "ATTACH".to_owned(),
            "SET pmf 1".to_owned(),
            format!("BSS_EXPIRE_AGE {}", BSS_EXPIRY.0),
            format!("BSS_EXPIRE_COUNT {}", BSS_EXPIRY.1),
            "MAC_RAND_SCAN scan enable=1".to_owned(),
            "REMOVE_NETWORK all".to_owned(),
            "BSS FIRST MASK=97".to_owned(),
        ]
    );
    assert!(driver.scans_at_random());
    let reports = driven(driver.join(
        Some(profile("office", Some("tr0ub4dor & 3"))),
        &mut Vec::new(),
    ));
    assert_eq!(reports, []);
    let (reports, _) = until(&mut driver, &card, joined);
    let Some(Report::Joined {
        ssid,
        bssid: joined_with,
        frequency: on,
        security,
        management,
    }) = reports.into_iter().find(joined)
    else {
        unreachable!("until waited for it");
    };
    assert_eq!(
        (ssid.as_slice(), joined_with, on),
        (&b"office"[..], bssid(1), 2417)
    );
    assert_eq!(security.word(), "wpa3Personal");
    assert_eq!(management, Some(KeyManagement::Sae));
    // Proved by SAE, for the profile's keeper to keep.
    assert_eq!(driver.profile().expect("a profile").proven, Proven::Sae);
    // Every other network removed, SAE's password element either way,
    // the block's fields -- its channel validated and its beacons
    // protected wherever the card can (decision 0355) -- and selected.
    assert_eq!(
        last_join(&peer),
        [
            "REMOVE_NETWORK all",
            "SET sae_pwe 2",
            "ADD_NETWORK",
            "SET_NETWORK 0 ssid 6f6666696365",
            "SET_NETWORK 0 key_mgmt SAE",
            "SET_NETWORK 0 ieee80211w 2",
            "SET_NETWORK 0 ocv 1",
            "SET_NETWORK 0 beacon_prot 1",
            "SET_NETWORK 0 proto RSN",
            "SET_NETWORK 0 pairwise CCMP GCMP CCMP-256 GCMP-256",
            "SET_NETWORK 0 group CCMP GCMP CCMP-256 GCMP-256",
            "SET_NETWORK 0 sae_password \"tr0ub4dor & 3\"",
            "SET_NETWORK 0 bgscan \"simple:30:-65:300\"",
            "SELECT_NETWORK 0",
        ]
    );
    // How it authenticated asked once the join completed.
    assert_eq!(peer.commands().last().map(String::as_str), Some("STATUS"));
    assert_eq!(names(&driver), [b"office".to_vec()]);
}

/// Verifies: REQ-NET-883. Technique: scenario. Oracle: specification.
#[test]
fn wpa2_is_joined_by_its_pre_shared_key() {
    let (peer, card, mut driver) = rig(vec![Point::new(2, "home", &[2], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    let (reports, _) = until(&mut driver, &card, joined);
    assert!(
        reports.iter().any(|report| matches!(report,
            Report::Joined { security, management: Some(KeyManagement::WpaPsk), .. }
                if security.word() == "wpa2Personal")),
        "{reports:?}"
    );
    let block = last_join(&peer);
    for field in [
        "SET_NETWORK 0 key_mgmt WPA-PSK",
        "SET_NETWORK 0 ieee80211w 1",
        // Where the access point protects its frames, so is its channel and
        // so are its beacons (decision 0355).
        "SET_NETWORK 0 ocv 1",
        "SET_NETWORK 0 beacon_prot 1",
        "SET_NETWORK 0 pairwise CCMP GCMP CCMP-256 GCMP-256",
        "SET_NETWORK 0 psk \"correct horse\"",
    ] {
        assert!(block.contains(&field.to_owned()), "{field}: {block:?}");
    }
    assert!(
        !block.iter().any(|request| request.contains("sae_password")),
        "{block:?}"
    );
}

/// Verifies: REQ-NET-893. Technique: state-transition. Oracle:
/// specification.
///
/// Breaker: without the `STATUS` after each of the driver's own steps,
/// the scan's, the leave's and the join's last requests are the step's
/// own.
#[test]
fn the_state_is_asked_after_each_of_the_driver_s_own_steps() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    let last_two = || {
        let requests = peer.requests();
        requests[requests.len() - 2..].to_vec()
    };
    // A scan, as nothing is held yet: its request, then the state.
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    let [made, asked] = <[String; 2]>::try_from(last_two()).unwrap();
    assert!(made.starts_with("SCAN"), "{made}");
    assert_eq!(asked, "STATUS");
    until(&mut driver, &card, joined);
    // A leave: the same.
    driven(driver.join(None, &mut Vec::new()));
    assert_eq!(last_two(), ["REMOVE_NETWORK all", "STATUS"]);
    // A join, of the access point now held: its selection, then the state
    // -- one that cannot be read after the step, said at warning, and the
    // step stands.
    peer.order(Order::Answer {
        asked: "STATUS",
        with: Some(b"nonsense".to_vec()),
    });
    let mut journal = Vec::new();
    driven(driver.join(Some(profile("home", Some("correct horse"))), &mut journal));
    let [made, asked] = <[String; 2]>::try_from(last_two()).unwrap();
    assert!(made.starts_with("SELECT_NETWORK"), "{made}");
    assert_eq!(asked, "STATUS");
    assert!(String::from_utf8(journal).unwrap().contains(
        "<4>[network-manager-wifi] the state of wpa_supplicant after a step could not be \
         read: wpa_supplicant's answer to STATUS cannot be read: the answer is not of its \
         request's form\n"
    ));
    until(&mut driver, &card, joined);
}

/// Verifies: REQ-WIFI-7. Technique: state-transition. Oracle: specification.
#[test]
fn a_wrong_passphrase_is_said_once_and_the_next_one_tried() {
    for (akms, word) in [(&[2_u8][..], "a pre-shared key"), (&[8][..], "SAE")] {
        let (peer, card, mut driver) =
            rig(vec![Point::new(1, "home", akms, Some("correct horse"))]);
        driven(driver.join(Some(profile("home", Some("wrong horse!"))), &mut Vec::new()));
        let (reports, _) = until(&mut driver, &card, |report| {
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
        let commands = peer.commands();
        let selected = commands
            .iter()
            .rposition(|command| command == "SELECT_NETWORK");
        let removed = commands
            .iter()
            .rposition(|command| command == "REMOVE_NETWORK");
        assert!(removed > selected, "{word}: {commands:?}");
        let given =
            driven(driver.given(Passphrase::new("correct horse".to_owned()), &mut Vec::new()));
        assert_eq!(given, [], "{word}");
        let (reports, _) = until(&mut driver, &card, joined);
        assert!(reports.iter().any(joined), "{word}");
    }
}

/// Verifies: REQ-WIFI-7, REQ-NET-213. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_roam_and_a_short_disconnection_keep_the_network() {
    let (peer, card, mut driver) = rig(vec![
        Point::new(1, "home", &[2, 8], Some("correct horse")),
        Point::new(2, "home", &[2, 8], Some("correct horse")),
    ]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    peer.order(Order::Roam(2));
    let (reports, _) = until(&mut driver, &card, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: bssid(2),
            frequency: 2422
        }]
    );
    peer.order(Order::Drop);
    peer.order(Order::Roam(1));
    let (reports, _) = until(&mut driver, &card, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: bssid(1),
            frequency: 2417
        }]
    );
}

/// Verifies: REQ-NET-221, REQ-NET-222. Technique: state-transition.
/// Oracle: specification.
#[test]
fn the_radio_off_loses_the_network_and_on_again_joins_it() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    let left = peer.asked_of("REMOVE_NETWORK").len();
    let given = card.given.lock().unwrap().len();
    // The reconciler says the card's link went down: the radio off, once
    // the grace of the network's address set for the join is past.
    card.switched(false);
    let mut reports = driven(driver.linked(false, &mut Vec::new()));
    reports.extend(until(&mut driver, &card, |report| *report == Report::Disabled).0);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    // The block left, so that the supplicant joins nothing by itself under
    // the network's address once the radio is on; no address set while
    // off.
    assert_eq!(peer.asked_of("REMOVE_NETWORK").len(), left + 1);
    assert_eq!(card.given.lock().unwrap().len(), given);
    card.switched(true);
    driven(driver.linked(true, &mut Vec::new()));
    until(&mut driver, &card, joined);
    let home = address::of(&MACHINE, PERMANENT, b"home").unwrap();
    assert_eq!(peer.asked_from("SELECT_NETWORK").last(), Some(&Some(home)));
}

/// Verifies: REQ-NET-219, REQ-NET-221. Technique: state-transition.
/// Oracle: specification.
#[test]
fn each_network_is_joined_under_an_address_of_its_own() {
    let (peer, card, mut driver) = rig(vec![
        Point::new(1, "home", &[8], Some("correct horse")),
        Point::new(2, "cafe", &[2], Some("espresso!")),
    ]);
    // A random address of no network's at once.
    let given = card.given.lock().unwrap().clone();
    let [first] = given.as_slice() else {
        panic!("one address given: {given:?}");
    };
    assert!(*first != PERMANENT && first[0] & 0b11 == 0b10, "{first:?}");
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    let (reports, _) = until(&mut driver, &card, joined);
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
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    assert_eq!(*card.given.lock().unwrap(), [*first, home]);
    // Another network, another address; neither the card's own.
    driven(driver.join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new()));
    let (reports, _) = until(&mut driver, &card, joined);
    assert!(!reports.contains(&Report::Disabled), "{reports:?}");
    let cafe = address::of(&MACHINE, PERMANENT, b"cafe").unwrap();
    assert_eq!(*card.given.lock().unwrap(), [*first, home, cafe]);
    assert!(home != cafe && home != PERMANENT && cafe != PERMANENT);
    // Each join asked under its network's address.
    assert_eq!(
        peer.asked_from("SELECT_NETWORK"),
        [Some(home), Some(home), Some(cafe)]
    );
}

/// Verifies: REQ-NET-884, REQ-NET-221. Technique: state-transition.
/// Oracle: specification.
#[test]
fn a_card_that_cannot_randomise_its_scans_scans_from_a_random_address_alone() {
    let peer = Peer::start(vec![
        Point::new(2, "cafe", &[2], Some("espresso!")),
        Point::new(3, "airport", &[], None),
    ]);
    peer.order(Order::Answer {
        asked: "MAC_RAND_SCAN",
        with: Some(b"FAIL\n".to_vec()),
    });
    let card = peer.card(Some(PERMANENT));
    let mut driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    assert!(!driver.scans_at_random());
    let derived: Vec<[u8; 6]> = [&b"cafe"[..], b"airport", b"library"]
        .iter()
        .map(|ssid| address::of(&MACHINE, PERMANENT, ssid).unwrap())
        .collect();
    // No scan before the card holds a random address, and none from the
    // card's own address or a network's.
    let scanned_from = |peer: &Peer| -> Vec<[u8; 6]> {
        let scans = peer.asked_from("SCAN");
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
    driven(driver.join(library(), &mut Vec::new()));
    let before = scanned_from(&peer);
    // The cafe joined from its own address, and left for a network out
    // of range: the next scan is from a fresh random address, not the
    // cafe's and not the one before it.
    driven(driver.join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new()));
    until(&mut driver, &card, joined);
    assert_eq!(peer.asked_from("SELECT_NETWORK"), [Some(derived[0])]);
    driven(driver.join(library(), &mut Vec::new()));
    let after = scanned_from(&peer);
    let last = *after.last().expect("a scan");
    assert!(after.len() > before.len() && !before.contains(&last));
    // The cafe joined again and left with nothing joined after: a fresh
    // random address all the same.
    driven(driver.join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new()));
    until(&mut driver, &card, joined);
    driven(driver.join(None, &mut Vec::new()));
    let held = card.hardware.lock().unwrap().address.expect("an address");
    assert!(
        held != PERMANENT && !derived.contains(&held) && held != last,
        "{held:02x?}"
    );
}

/// Verifies: REQ-NET-220, REQ-NET-224. Technique: partition. Oracle:
/// specification.
#[test]
fn a_card_that_refuses_an_address_or_has_no_permanent_one_is_left_unused() {
    let peer = Peer::start(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    // Refusing from the start: no driver, said to the journal, and nothing
    // scanned or joined -- the card would have done both under its own
    // address.
    let card = peer.card(Some(PERMANENT));
    card.refuse(u32::MAX);
    let mut journal = Vec::new();
    let refused = driver_over(&peer, card, &mut journal).unwrap_err();
    let refusal = "the card wlan0 cannot keep its address private, so it is left unused: there \
                   is no link named of index 3";
    assert_eq!(atomos_error::said(&refused), refusal);
    assert_eq!(
        String::from_utf8(journal).unwrap(),
        format!("<3>[network-manager-wifi] {refusal}\n")
    );
    assert_eq!(peer.asked_of("SCAN"), Vec::<String>::new());
    // Refused at once where the access point is known, or once a scan
    // finds it.
    let refused_of = |driver: &mut Driver, journal: &mut Vec<u8>| {
        if let Err(error) = driver.join(Some(profile("home", Some("correct horse"))), journal) {
            return error;
        }
        until_refused(driver, journal)
    };
    // An address refused once -- its link gone up or down meanwhile -- is
    // set at the second try.
    let card = peer.card(Some(PERMANENT));
    card.refuse(1);
    let driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    assert_eq!(card.given.lock().unwrap().len(), 1);
    drop(driver);
    // Taking a random address, and refusing the network's: left unused at
    // the join, said, and nothing more done after.
    let card = peer.card(Some(PERMANENT));
    let mut driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    card.refuse(u32::MAX);
    let mut journal = Vec::new();
    let refused = refused_of(&mut driver, &mut journal);
    assert!(
        matches!(&refused, driver::Error::NotPrivate { card, source }
            if card == CARD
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
        driver.linked(true, &mut journal),
        driver.attach(supplicant_of(&peer), &mut journal),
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
    let card = peer.card(None);
    let mut driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    let refused = refused_of(&mut driver, &mut Vec::new());
    assert!(
        matches!(&refused, driver::Error::NoPermanentAddress { card } if card == CARD),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the card wlan0 says no permanent address"
    );
    assert!(driver.step(Duration::ZERO, &mut Vec::new()).is_ok());
    assert_eq!(card.given.lock().unwrap().len(), 1);
    assert_eq!(peer.asked_of("SELECT_NETWORK"), Vec::<String>::new());
}

/// Verifies: REQ-NET-219, REQ-NET-221. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_radio_off_when_the_driver_comes_is_said_at_once_and_the_card_addressed_once_it_is_on() {
    let peer = Peer::start(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    let card = peer.card(Some(PERMANENT));
    card.switched(false);
    let started = Instant::now();
    let mut driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    // The radio off said by the first step, with no grace to wait out, and
    // no address set while nothing can be sent.
    assert_eq!(
        driven(driver.step(PATIENCE / 30, &mut Vec::new())),
        [Report::Disabled]
    );
    let took = started.elapsed();
    assert!(took < READDRESS_GRACE / 2, "said after {took:?}");
    assert_eq!(*card.given.lock().unwrap(), Vec::<[u8; 6]>::new());
    // Nothing scanned or joined while it is off.
    assert_eq!(
        driven(driver.join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new()
        )),
        []
    );
    assert_eq!(peer.asked_of("SCAN"), Vec::<String>::new());
    // On again: a random address before the first scan, the network's
    // before its join.
    card.switched(true);
    driven(driver.linked(true, &mut Vec::new()));
    until(&mut driver, &card, joined);
    let given = card.given.lock().unwrap().clone();
    let home = address::of(&MACHINE, PERMANENT, b"home").unwrap();
    let [random, network] = given.as_slice() else {
        panic!("two addresses given: {given:?}");
    };
    assert!(random != &PERMANENT && random[0] & 0b11 == 0b10 && *network == home);
    assert!(
        peer.asked_from("SCAN")
            .iter()
            .all(|address| *address == Some(*random))
    );
}

/// Verifies: REQ-NET-219. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_card_whose_link_is_down_is_given_its_address_and_left_down() {
    let (_peer, card, mut driver) = rig(vec![
        Point::new(1, "home", &[8], Some("correct horse")),
        Point::new(2, "cafe", &[2], Some("espresso!")),
    ]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    // The link down, which the reconciler has not yet told: the next
    // network's address written, and the link not brought up for it.
    card.switched(false);
    driven(driver.join(Some(profile("cafe", Some("espresso!"))), &mut Vec::new()));
    let cafe = address::of(&MACHINE, PERMANENT, b"cafe").unwrap();
    let hardware = *card.hardware.lock().unwrap();
    assert!(
        !hardware.up && hardware.address == Some(cafe),
        "{hardware:?}"
    );
    assert_eq!(card.cycled(), 0);
}

/// Verifies: REQ-NET-888. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_radio_switched_on_while_the_supplicant_was_gone_is_read_on_its_return() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    card.switched(false);
    let mut reports = driven(driver.linked(false, &mut Vec::new()));
    reports.extend(until(&mut driver, &card, |report| *report == Report::Disabled).0);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    peer.order(Order::Crash);
    // Switched on while the supplicant was away, and not yet told: read as
    // the driver attaches to the supplicant there again.
    card.switched(true);
    let mut reports = driven(driver.attach(supplicant_of(&peer), &mut Vec::new()));
    reports.extend(until(&mut driver, &card, joined).0);
    assert!(!reports.contains(&Report::Disabled), "{reports:?}");
}

/// Verifies: REQ-NET-888, REQ-WIFI-8. Technique: state-transition. Oracle:
/// specification.
#[test]
fn the_supplicant_ended_is_gone_until_attached_to_again_and_joined() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    assert!(driver.events().is_some() && !driver.gone());
    peer.order(Order::Terminate);
    let (reports, _) = until(&mut driver, &card, |report| *report == Report::Lost);
    assert_eq!(reports, [Report::Lost]);
    assert!(driver.gone() && driver.events().is_none());
    // Nothing more of it, until new sockets are handed.
    let gone = driver.step(PATIENCE / 30, &mut Vec::new()).unwrap_err();
    assert!(
        matches!(&gone, driver::Error::Gone { card } if card == CARD),
        "{gone:?}"
    );
    assert_eq!(
        atomos_error::said(&gone),
        "the supplicant of the card wlan0 is gone"
    );
    // A profile told meanwhile is held, and asks nothing.
    let asked = peer.requests().len();
    assert_eq!(
        driven(driver.join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new()
        )),
        []
    );
    assert_eq!(peer.requests().len(), asked);
    // Sockets whose supplicant is gone before they are attached to: gone
    // again.
    let dead = supplicant_of(&peer);
    peer.order(Order::Crash);
    let refused = driver.attach(dead, &mut Vec::new()).unwrap_err();
    assert!(
        matches!(refused, driver::Error::Supplicant(Error::Gone)),
        "{refused:?}"
    );
    assert!(driver.gone());
    // A supplicant that refuses its settings: its refusal, and it is kept.
    peer.order(Order::Answer {
        asked: "SET pmf",
        with: Some(b"FAIL\n".to_vec()),
    });
    let refused = driver
        .attach(supplicant_of(&peer), &mut Vec::new())
        .unwrap_err();
    assert!(
        matches!(
            refused,
            driver::Error::Supplicant(Error::Refused { command: "SET", .. })
        ),
        "{refused:?}"
    );
    assert!(!driver.gone());
    // The card's supplicant there again: attached to, and the profile
    // joined.
    driven(driver.attach(supplicant_of(&peer), &mut Vec::new()));
    until(&mut driver, &card, joined);
    assert!(!driver.gone());
}

/// Verifies: REQ-NET-888, REQ-WIFI-8. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_supplicant_that_crashed_is_found_gone_at_the_next_request() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    peer.order(Order::Crash);
    // It says nothing: the profile told again leaves the network, whose
    // request its socket refuses.
    let reports = driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    assert_eq!(reports, [Report::Lost]);
    assert!(driver.gone());
    driven(driver.attach(supplicant_of(&peer), &mut Vec::new()));
    until(&mut driver, &card, joined);
}

/// Verifies: REQ-NET-888, REQ-NET-893. Technique: state-transition.
/// Oracle: specification.
#[test]
fn an_event_lost_to_a_full_queue_is_recovered_from_once_the_socket_is_made_anew() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    // A scan's results told, then events until the driver's queue takes
    // no more, and the supplicant's socket remade: it lives on, joined, and
    // hears the driver no more.
    peer.order(Order::Event(b"<3>CTRL-EVENT-SCAN-RESULTS ".to_vec()));
    peer.order(Order::Flood);
    assert_eq!(peer.lost(), 1);
    // The events that came are read first, and the scan's results, whose
    // BSSs are asked for, find the supplicant gone: the network lost.
    let (reports, _) = until(&mut driver, &card, |report| *report == Report::Lost);
    assert_eq!(reports, [Report::Lost]);
    assert!(matches!(
        driver.step(PATIENCE / 30, &mut Vec::new()),
        Err(driver::Error::Gone { .. })
    ));
    // The reconciler makes the card's sockets anew: the block the
    // supplicant still held left, and the profile joined again.
    let asked = peer.requests().len();
    driven(driver.attach(supplicant_of(&peer), &mut Vec::new()));
    assert_eq!(
        peer.requests()[asked..asked + 6],
        [
            "ATTACH",
            "SET pmf 1",
            "BSS_EXPIRE_AGE 250",
            "BSS_EXPIRE_COUNT 2",
            "MAC_RAND_SCAN scan enable=1",
            "REMOVE_NETWORK all",
        ]
    );
    until(&mut driver, &card, joined);
}

/// Verifies: REQ-NET-888. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_supplicant_that_remade_its_socket_unheard_is_found_gone_at_the_driver_s_next_request() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    // Nothing heard, nothing asked: the driver asks nothing on a timer.
    let asked = peer.requests().len();
    for _ in 0..2 {
        assert_eq!(driven(driver.step(PATIENCE / 30, &mut Vec::new())), []);
    }
    assert_eq!(peer.requests().len(), asked);
    // The socket remade without an event: still nothing asked, and the
    // network held as it was.
    peer.order(Order::Remake);
    assert_eq!(driven(driver.step(PATIENCE / 30, &mut Vec::new())), []);
    assert!(!driver.gone());
    // The driver's next request of its own finds it gone: the profile told
    // again leaves the network, whose request the socket refuses.
    let reports = driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    assert_eq!(reports, [Report::Lost]);
    assert!(driver.gone() && driver.events().is_none());
    assert_eq!(peer.requests().len(), asked);
    // Attached to on new sockets: the supplicant that lived on left its
    // block, and the profile is joined again.
    driven(driver.attach(supplicant_of(&peer), &mut Vec::new()));
    until(&mut driver, &card, joined);
}

/// Verifies: REQ-NET-213. Technique: scenario. Oracle: specification.
#[test]
fn a_hidden_network_is_asked_for_by_name() {
    let mut hidden = Point::new(1, "attic", &[8], Some("correct horse"));
    hidden.hidden = true;
    let (peer, card, mut driver) = rig(vec![hidden]);
    let mut wanted = profile("attic", Some("correct horse"));
    wanted.hidden = true;
    driven(driver.join(Some(wanted), &mut Vec::new()));
    until(&mut driver, &card, joined);
    assert_eq!(peer.asked_of("SCAN")[0], "SCAN ssid 6174746963");
    assert!(
        last_join(&peer).contains(&"SET_NETWORK 0 scan_ssid 1".to_owned()),
        "{:?}",
        last_join(&peer)
    );
}

/// Verifies: REQ-WIFI-7. Technique: scenario. Oracle: specification.
#[test]
fn a_passphrase_asked_for_is_given_and_joined_with() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    // Nothing to give it to yet.
    let given = driven(driver.given(Passphrase::new("correct horse".to_owned()), &mut Vec::new()));
    assert_eq!(given, []);
    driven(driver.join(Some(profile("home", None)), &mut Vec::new()));
    let (reports, _) = until(&mut driver, &card, |report| {
        matches!(report, Report::PassphraseNeeded { .. })
    });
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    assert_eq!(peer.asked_of("ADD_NETWORK"), Vec::<String>::new());
    let given = driven(driver.given(Passphrase::new("correct horse".to_owned()), &mut Vec::new()));
    assert_eq!(given, []);
    until(&mut driver, &card, joined);
    assert!(last_join(&peer).contains(&"SET_NETWORK 0 sae_password \"correct horse\"".to_owned()));
}

/// Verifies: REQ-NET-213. Technique: scenario. Oracle: specification.
#[test]
fn access_points_seen_before_the_driver_came_are_known_to_it() {
    let mut hidden = Point::new(2, "attic", &[8], Some("correct horse"));
    hidden.hidden = true;
    let peer = Peer::start(vec![
        Point::new(1, "home", &[8], Some("correct horse")),
        hidden,
    ]);
    // Another client had the supplicant scan before the driver came.
    peer.order(Order::Scanned);
    let card = peer.card(Some(PERMANENT));
    let mut driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    assert_eq!(names(&driver), [b"home".to_vec()]);
    // The hidden one is named by the scan that asks for it: another BSS of
    // the same access point.
    let mut wanted = profile("attic", Some("correct horse"));
    wanted.hidden = true;
    driven(driver.join(Some(wanted), &mut Vec::new()));
    until(&mut driver, &card, joined);
    assert!(names(&driver).contains(&b"attic".to_vec()));
    assert_eq!(peer.asked_of("SCAN").len(), 1);
}

/// Verifies: REQ-NET-213. Technique: scenario. Oracle: specification.
#[test]
fn a_roam_to_an_access_point_not_yet_seen_asks_about_it_first() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    let asked = peer.requests().len();
    peer.order(Order::Appear(Box::new(Point::new(
        3,
        "home",
        &[8],
        Some("correct horse"),
    ))));
    peer.order(Order::Roam(3));
    let (reports, _) = until(&mut driver, &card, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: bssid(3),
            frequency: 2427
        }]
    );
    // Every BSS read before the join's state.
    let later = peer.requests()[asked..].to_vec();
    let read = later
        .iter()
        .position(|request| request == "BSS FIRST MASK=97");
    let status = later.iter().position(|request| request == "STATUS");
    assert!(read.is_some() && read < status, "{later:?}");
    // One gone before it was asked about: nothing to know of it, and the
    // roam back said.
    peer.order(Order::Roam(9));
    peer.order(Order::Roam(1));
    let (reports, _) = until(&mut driver, &card, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: bssid(1),
            frequency: 2417
        }]
    );
}

/// Verifies: REQ-WIFI-7. Technique: scenario. Oracle: specification.
#[test]
fn a_request_for_a_secret_and_an_access_point_gone_are_heard() {
    let (peer, card, mut driver) = rig(vec![
        Point::new(1, "home", &[8], Some("correct horse")),
        Point::new(2, "cafe", &[], None),
    ]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    peer.order(Order::Request);
    let (reports, _) = until(&mut driver, &card, |report| {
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
    assert!(names(&driver).contains(&b"cafe".to_vec()));
    peer.order(Order::Remove(2));
    let started = Instant::now();
    while names(&driver).contains(&b"cafe".to_vec()) {
        assert!(started.elapsed() < PATIENCE, "the removal was not heard");
        driven(driver.step(PATIENCE / 30, &mut Vec::new()));
    }
    // A BSS said added asks nothing: the scan's results that follow it, as
    // 2.12.2 adds a BSS only while it takes them in, are read, and nothing
    // is known of one gone before.
    let known = driver.networks().len();
    let asked = peer.requests().len();
    peer.order(Order::Event(
        b"<3>CTRL-EVENT-BSS-ADDED 77 02:00:00:00:00:4d".to_vec(),
    ));
    peer.order(Order::Event(b"<3>CTRL-EVENT-SCAN-RESULTS ".to_vec()));
    let started = Instant::now();
    while peer.requests().len() == asked {
        assert!(
            started.elapsed() < PATIENCE,
            "the scan's results were never read"
        );
        driven(driver.step(PATIENCE / 30, &mut Vec::new()));
    }
    assert_eq!(peer.requests()[asked], "BSS FIRST MASK=97");
    assert!(
        !peer.requests()[asked..]
            .iter()
            .any(|request| request.contains("ID-77")),
        "{:?}",
        &peer.requests()[asked..]
    );
    assert_eq!(driver.networks().len(), known);
}

/// Verifies: REQ-WIFI-8. Technique: partition. Oracle: specification.
#[test]
fn a_block_wpa_supplicant_refuses_is_the_driver_s_error() {
    let (peer, _card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    peer.order(Order::Answer {
        asked: "ADD_NETWORK",
        with: Some(b"FAIL\n".to_vec()),
    });
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    let refused = until_refused(&mut driver, &mut Vec::new());
    assert!(
        matches!(
            &refused,
            driver::Error::Supplicant(Error::Refused {
                command: "ADD_NETWORK",
                reply: Reply::Failed
            })
        ),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        "wpa_supplicant failed the card: wpa_supplicant refused ADD_NETWORK: FAIL"
    );
}

/// Verifies: REQ-WIFI-8. Technique: state-transition. Oracle: specification.
#[test]
fn a_scan_refused_as_running_is_waited_out() {
    let peer = Peer::start(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    peer.order(Order::Busy(true));
    let card = peer.card(Some(PERMANENT));
    let mut driver = driven(driver_over(&peer, card.clone(), &mut Vec::new()));
    let mut wanted = profile("home", Some("correct horse"));
    wanted.frequencies = vec![2417];
    assert_eq!(driven(driver.join(Some(wanted), &mut Vec::new())), []);
    // The first on the frequency last joined on.
    assert_eq!(peer.asked_of("SCAN"), ["SCAN freq=2417".to_owned()]);
    peer.order(Order::Busy(false));
    until(&mut driver, &card, joined);
    assert!(peer.asked_of("SCAN").len() >= 2);
}

/// Verifies: REQ-NET-889, REQ-WIFI-7. Technique: partition. Oracle:
/// specification.
#[test]
fn an_event_that_cannot_be_read_is_said_and_passed_over() {
    let (peer, card, mut driver) = rig(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    // A line of the supplicant's log, which is no event; a datagram with
    // no level; an event without what it carries.
    for datagram in [
        &b"<3>Trying to associate with 02:00:00:00:00:01 (SSID='home' freq=2417 MHz)"[..],
        b"CTRL-EVENT-SCAN-RESULTS ",
        b"<3>CTRL-EVENT-DISCONNECTED reason=3",
    ] {
        peer.order(Order::Event(datagram.to_vec()));
    }
    // Read before the join is asked, and the join goes on.
    let mut journal = Vec::new();
    driven(driver.join(Some(profile("home", Some("correct horse"))), &mut journal));
    let reports = until_told(&mut driver, &card, &mut journal, joined);
    assert!(reports.iter().any(joined));
    assert_eq!(
        String::from_utf8(journal).unwrap(),
        "<4>[network-manager-wifi] an event of wpa_supplicant's was passed over: an event \
         begins with no <level>\n\
         <4>[network-manager-wifi] an event of wpa_supplicant's was passed over: the event \
         CTRL-EVENT-DISCONNECTED does not carry its bssid\n"
    );
}

/// What the supplicant tells a driver of a card joined to a network of
/// three access points: each told either read -- a scan's results, which
/// the driver reads every BSS for; a roam, whose state it asks and which
/// the station reports -- or not an event, or unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToldEvent {
    /// `CTRL-EVENT-SCAN-RESULTS`: asks `BSS FIRST`.
    Results,
    /// `CTRL-EVENT-CONNECTED` to the access point this many on from the
    /// one joined, of the three: asks `STATUS`, and is reported as a roam.
    Roam(u8),
    /// A line of the supplicant's log, which is no event.
    Log,
    /// A datagram without its level.
    Levelless,
    /// `CTRL-EVENT-DISCONNECTED` without its BSSID.
    Bare,
}

impl ToldEvent {
    /// The order that has the supplicant tell it, the access point joined
    /// being `joined`, which a roam moves on.
    fn order(self, joined: &mut u8) -> Order {
        let datagram: &[u8] = match self {
            Self::Results => b"<3>CTRL-EVENT-SCAN-RESULTS ",
            Self::Roam(on) => {
                *joined = (*joined - 1 + on) % 3 + 1;
                return Order::Roam(*joined);
            }
            Self::Log => b"<3>Trying to associate with 02:00:00:00:00:01",
            Self::Levelless => b"CTRL-EVENT-SCAN-RESULTS ",
            Self::Bare => b"<3>CTRL-EVENT-DISCONNECTED reason=3",
        };
        Order::Event(datagram.to_vec())
    }

    /// What the driver does of it that can be seen: the request it asks,
    /// or what it says of it at warning; nothing for a line that is no
    /// event.
    fn seen(self) -> Option<&'static str> {
        match self {
            Self::Results => Some("BSS FIRST MASK=97"),
            Self::Roam(_) => Some("STATUS"),
            Self::Log => None,
            Self::Levelless => Some(
                "an event of wpa_supplicant's was passed over: an event begins with no <level>",
            ),
            Self::Bare => Some(
                "an event of wpa_supplicant's was passed over: the event CTRL-EVENT-DISCONNECTED \
                 does not carry its bssid",
            ),
        }
    }
}

fn arbitrary_told() -> impl Strategy<Value = ToldEvent> {
    proptest::prop_oneof![
        Just(ToldEvent::Results),
        (1_u8..=2).prop_map(ToldEvent::Roam),
        Just(ToldEvent::Log),
        Just(ToldEvent::Levelless),
        Just(ToldEvent::Bare),
    ]
}

/// The journal of a driver over `peer`: each entry kept with how many
/// requests `peer` had answered when it was said, so that what the driver
/// said and what it asked are seen in one order.
struct Marked<'a> {
    peer: &'a Peer,
    said: Vec<(usize, Recorded)>,
}

impl atomos_journal::Journal for Marked<'_> {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        self.said
            .push((self.peer.requests().len(), Recorded::from(entry)));
    }
}

impl Marked<'_> {
    /// The requests after the first `from` that an event asks first --
    /// `BSS FIRST` and `STATUS` -- and what was said, in the one order they
    /// were made in: requests as asked, entries as their texts, each at
    /// warning.
    fn seen(&self, from: usize) -> Vec<String> {
        let requests = self.peer.requests();
        let mut seen = Vec::new();
        let mut next = from;
        let first = |request: &&String| *request == "BSS FIRST MASK=97" || *request == "STATUS";
        for (mark, entry) in &self.said {
            assert_eq!(entry.priority, Priority::Warning, "{}", entry.text);
            seen.extend(requests[next..*mark].iter().filter(first).cloned());
            next = next.max(*mark);
            seen.push(entry.text.clone());
        }
        seen.extend(requests[next..].iter().filter(first).cloned());
        seen
    }
}

proptest! {
    // Each case starts a supplicant of its own: two dozen sequences of up
    // to twenty-four told reach every pair of kinds in either order.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Verifies: REQ-WIFI-6, REQ-WIFI-7. Technique: property. Oracle:
    /// specification.
    ///
    /// What the station is handed is seen in what it reports: each roam
    /// its own, of the access point roamed to, in order, beside the
    /// request each event asks first and each unreadable one's warning.
    #[test]
    fn every_event_is_handed_on_in_order_and_each_unreadable_one_said(
        told in proptest::collection::vec(arbitrary_told(), 1..24),
    ) {
        let (peer, card, mut driver) = rig(
            (1..=3)
                .map(|n| Point::new(n, "home", &[8], Some("correct horse")))
                .collect(),
        );
        driven(driver.join(
            Some(profile("home", Some("correct horse"))),
            &mut Vec::new(),
        ));
        let (reports, _) = until(&mut driver, &card, joined);
        let Some(Report::Joined { bssid: on, .. }) = reports.into_iter().find(joined) else {
            unreachable!("until waited for it");
        };
        let mut at = (1..=3).find(|n| bssid(*n) == on).expect("one of the three");
        let from = peer.requests().len();
        let mut roams = Vec::new();
        for each in &told {
            peer.order(each.order(&mut at));
            if let ToldEvent::Roam(_) = each {
                roams.push(bssid(at));
            }
        }
        let wanted: Vec<String> = told
            .iter()
            .filter_map(|each| each.seen())
            .map(str::to_owned)
            .collect();
        let mut journal = Marked {
            peer: &peer,
            said: Vec::new(),
        };
        let mut roamed = Vec::new();
        let started = Instant::now();
        loop {
            prop_assert!(started.elapsed() < PATIENCE, "{:?}", journal.seen(from));
            for report in driven(driver.step(PATIENCE / 30, &mut journal)) {
                let Report::Roamed { bssid, .. } = report else {
                    panic!("no roam: {report:?}");
                };
                roamed.push(bssid);
            }
            if journal.seen(from).len() >= wanted.len() && roamed.len() >= roams.len() {
                break;
            }
        }
        prop_assert_eq!(journal.seen(from), wanted);
        prop_assert_eq!(roamed, roams);
    }
}

/// Verifies: REQ-WIFI-7. Technique: fault-injection. Oracle: specification.
#[test]
fn an_event_whose_needs_cannot_be_read_is_said_and_handed_on_all_the_same() {
    let (peer, card, mut driver) = rig(vec![
        Point::new(1, "home", &[8], Some("correct horse")),
        Point::new(2, "home", &[8], Some("correct horse")),
    ]);
    driven(driver.join(
        Some(profile("home", Some("correct horse"))),
        &mut Vec::new(),
    ));
    until(&mut driver, &card, joined);
    // A roam whose state cannot be read: said at warning, and the roam
    // told all the same -- the network kept.
    peer.order(Order::Answer {
        asked: "STATUS",
        with: Some(b"nonsense".to_vec()),
    });
    peer.order(Order::Roam(2));
    let (reports, journal) = until(&mut driver, &card, |report| {
        matches!(report, Report::Roamed { .. })
    });
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: bssid(2),
            frequency: 2422
        }]
    );
    assert_eq!(
        journal,
        "<4>[network-manager-wifi] what an event of wpa_supplicant's needs could not be read: \
         wpa_supplicant's answer to STATUS cannot be read: the answer is not of its request's \
         form\n"
    );
    assert!(!driver.gone());
}

/// Verifies: REQ-NET-892. Technique: boundary. Oracle: specification.
#[test]
fn access_points_refused_as_unreadable_are_said_of_as_many_as_bsss_are_kept() {
    let (peer, _, mut driver) = rig(Vec::new());
    let asked = peer.requests().len();
    let mut journal = Recording::default();
    let started = Instant::now();
    // A scan that finds as many as are kept, then one that finds another
    // in their place: each one's elements asked, the last one's too.
    for (crowd, read) in [(MOST_BSSS, MOST_BSSS), (1, MOST_BSSS + 1)] {
        peer.order(Order::Crowd(u16::try_from(crowd).expect("a crowd's size")));
        while peer.requests()[asked..]
            .iter()
            .filter(|request| request.ends_with(" MASK=400"))
            .count()
            < read
        {
            assert!(started.elapsed() < PATIENCE, "the crowd was never read");
            driven(driver.step(PATIENCE / 30, &mut journal));
        }
    }
    let notices = journal
        .entries
        .iter()
        .filter(|entry| entry.priority == Priority::Notice)
        .count();
    assert_eq!(notices, MOST_BSSS);
}

/// Verifies: REQ-NET-892. Technique: partition. Oracle: specification.
#[test]
fn an_access_point_announcing_more_than_an_answer_holds_is_refused_and_said_once() {
    let mut big = Point::new(5, "big", &[8], Some("correct horse"));
    big.vendor_elements = 8;
    assert!(big.elements(true).len() > MOST_ELEMENTS);
    let (peer, card, mut driver) = rig(vec![
        Point::new(1, "home", &[8], Some("correct horse")),
        big,
    ]);
    let mut journal = Recording::default();
    driven(driver.join(Some(profile("home", Some("correct horse"))), &mut journal));
    until_told(&mut driver, &card, &mut journal, joined);
    // Its elements' answer empty: refused as unreadable, and no network of
    // its name listed.
    assert_eq!(names(&driver), [b"home".to_vec()]);
    // Another access point come, whose BSS is gone between its answers:
    // passed over, and said of nothing.
    peer.order(Order::Appear(Box::new(Point::new(7, "gone", &[], None))));
    peer.order(Order::Answer {
        asked: "BSS ID-2 MASK=400",
        with: Some(Vec::new()),
    });
    peer.order(Order::Answer {
        asked: "BSS ID-2 MASK=97",
        with: Some(Vec::new()),
    });
    // Read again with every BSS after the next scan.
    let reads = peer
        .requests()
        .iter()
        .filter(|request| *request == "BSS FIRST MASK=97")
        .count();
    peer.order(Order::Scanned);
    let started = Instant::now();
    while peer
        .requests()
        .iter()
        .filter(|request| *request == "BSS FIRST MASK=97")
        .count()
        == reads
    {
        assert!(started.elapsed() < PATIENCE, "the scan was never read");
        driven(driver.step(PATIENCE / 30, &mut journal));
    }
    assert!(peer.requests().contains(&"BSS ID-2 MASK=400".to_owned()));
    let notices: Vec<_> = journal
        .entries
        .iter()
        .filter(|entry| entry.priority == Priority::Notice)
        .collect();
    let [notice] = notices.as_slice() else {
        panic!("one notice: {notices:?}");
    };
    assert_eq!(
        notice.text,
        "an access point announces more than wpa_supplicant's answer holds, and is refused as \
         unreadable"
    );
    // Its BSSID in a field of its own, personal, never in the text.
    assert_eq!(
        notice.fields,
        [
            (LINK.word().to_owned(), CARD.to_owned()),
            (
                PEER_HARDWARE_ADDRESS.word().to_owned(),
                "02:00:00:00:00:05".to_owned()
            ),
        ]
    );
    assert_eq!(
        notice.personal,
        [
            LINK.word().to_owned(),
            PEER_HARDWARE_ADDRESS.word().to_owned()
        ]
    );
}

/// A block of the network "home", by SAE with its passphrase.
fn home_block() -> Block {
    Block::new(
        b"home".to_vec(),
        vec![KeyManagement::Sae],
        Protection::Required,
        Some(Passphrase::new("correct horse".to_owned())),
        false,
    )
    .unwrap()
}

/// What `client` heard, in the order it came, until `last`.
fn heard_until(client: &mut Supplicant, last: &Event) -> Vec<Option<Event>> {
    let mut heard = Vec::new();
    let started = Instant::now();
    while heard.last() != Some(&Some(last.clone())) {
        assert!(
            started.elapsed() < PATIENCE,
            "{last:?} never came: {heard:?}"
        );
        if let Some(read) = client.receive(PATIENCE / 30).unwrap() {
            heard.push(read.unwrap());
        }
    }
    heard
}

/// Verifies: REQ-NET-883, REQ-WIFI-6, REQ-WIFI-7. Technique: scenario.
/// Oracle: specification.
#[test]
fn what_the_client_asks_of_the_supplicant_is_answered_and_read() {
    let home = Point::new(1, "home", &[8], Some("correct horse"));
    let peer = Peer::start(vec![home.clone()]);
    let mut client = supplicant_of(&peer);
    assert!(client.configure().unwrap());
    assert_eq!(
        client.status().unwrap(),
        Status {
            state: State::Disconnected,
            bssid: None,
            frequency: None,
            id: None,
            key_management: None,
            hash_to_element: None,
        }
    );
    assert_eq!(client.receive(Duration::ZERO).unwrap(), None);
    client.scan(&Scan::default()).unwrap();
    // What it said after, in the order it said it: a line of its log,
    // which is no event, the BSS it holds first, and the scan's end.
    assert_eq!(
        heard_until(&mut client, &Event::ScanResults),
        [
            None,
            Some(Event::BssAdded {
                id: 0,
                bssid: bssid(1)
            }),
            Some(Event::ScanResults)
        ]
    );
    let record = client.bss(Which::First).unwrap().expect("the BSS");
    assert_eq!(
        record,
        Bss {
            id: 0,
            bssid: bssid(1),
            frequency: frequency(1),
            capabilities: 0x0011,
            signal: -41,
        }
    );
    assert!(record.privacy() && record.infrastructure());
    assert_eq!(client.bss(Which::Next(0)).unwrap(), None);
    assert_eq!(client.bss(Which::Id(9)).unwrap(), None);
    assert_eq!(client.elements(0).unwrap(), Some(home.elements(true)));
    assert_eq!(client.elements(9).unwrap(), None);
    assert_eq!(
        client.capability(Capability::KeyManagement).unwrap(),
        [
            "NONE",
            "IEEE8021X",
            "WPA-EAP",
            "WPA-PSK",
            "SAE",
            "FT-SAE",
            "OWE"
        ]
    );
    assert_eq!(client.capability(Capability::Sae).unwrap(), ["H2E", "PK"]);
    assert!(client.supports(Support::ChannelValidation).unwrap());
    assert!(!client.supports(Support::BeaconProtection).unwrap());
    // Its events' socket is one to wait on.
    peer.order(Order::Event(b"<3>CTRL-EVENT-SCAN-FAILED ret=-16".to_vec()));
    assert!(peers::readable(&client.events(), Timeout::Answer));
    assert_eq!(
        heard_until(&mut client, &Event::ScanFailed),
        [Some(Event::ScanFailed)]
    );
}

/// Verifies: REQ-NET-885. Technique: scenario. Oracle: specification.
#[test]
fn a_join_is_each_block_s_own_and_is_left() {
    let peer = Peer::start(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    let mut client = supplicant_of(&peer);
    client.scan(&Scan::default()).unwrap();
    // SAE's password element as the block asks: either, or by hashing
    // alone.
    assert_eq!(client.join(&home_block()).unwrap(), 0);
    let hashing = |peer: &Peer| peer.asked_of("SET").last().cloned();
    assert_eq!(hashing(&peer).as_deref(), Some("SET sae_pwe 2"));
    client
        .join(&home_block().by_hash_to_element_alone())
        .unwrap();
    assert_eq!(hashing(&peer).as_deref(), Some("SET sae_pwe 1"));
    let status = client.status().unwrap();
    assert_eq!(
        (
            status.state,
            status.bssid,
            status.frequency,
            status.id,
            status.key_management.as_deref(),
            status.hash_to_element
        ),
        (
            State::Completed,
            Some(bssid(1)),
            Some(frequency(1)),
            Some(0),
            Some("SAE"),
            Some(true)
        )
    );
    client.leave().unwrap();
    assert_eq!(
        peer.asked_of("REMOVE_NETWORK").last().map(String::as_str),
        Some("REMOVE_NETWORK all")
    );
    assert_eq!(client.status().unwrap().state, State::Disconnected);
}

/// Verifies: REQ-WIFI-8. Technique: partition. Oracle: specification.
#[test]
fn each_refusal_names_its_request_and_the_reply_it_was_refused_with() {
    let peer = Peer::start(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    let mut client = supplicant_of(&peer);
    peer.order(Order::Busy(true));
    let busy = client
        .scan(&Scan {
            ssids: vec![b"x".to_vec()],
            frequencies: vec![2412, 2437],
        })
        .unwrap_err();
    assert!(matches!(
        busy,
        Error::Refused {
            command: "SCAN",
            reply: Reply::Busy
        }
    ));
    assert_eq!(
        atomos_error::said(&busy),
        "wpa_supplicant refused SCAN: FAIL-BUSY"
    );
    assert_eq!(
        peer.asked_of("SCAN").last().map(String::as_str),
        Some("SCAN ssid 78 freq=2412,2437")
    );
    for (with, reply) in [
        (&b"FAIL\n"[..], Reply::Failed),
        (b"UNKNOWN COMMAND\n", Reply::Unknown),
    ] {
        peer.order(Order::Answer {
            asked: "ADD_NETWORK",
            with: Some(with.to_vec()),
        });
        let refused = client.join(&home_block()).unwrap_err();
        assert!(
            matches!(&refused, Error::Refused { command: "ADD_NETWORK", reply: answered } if *answered == reply),
            "{refused:?}"
        );
    }
    peer.order(Order::Answer {
        asked: "SET sae_pwe",
        with: Some(b"FAIL\n".to_vec()),
    });
    assert!(matches!(
        client.join(&home_block()),
        Err(Error::Refused {
            command: "SET",
            reply: Reply::Failed
        })
    ));
    peer.order(Order::Answer {
        asked: "GET_CAPABILITY",
        with: Some(b"FAIL\n".to_vec()),
    });
    assert!(matches!(
        client.capability(Capability::KeyManagement),
        Err(Error::Refused {
            command: "GET_CAPABILITY",
            reply: Reply::Failed
        })
    ));
    peer.order(Order::Answer {
        asked: "GET_CAPABILITY ocv",
        with: Some(b"FAIL\n".to_vec()),
    });
    assert!(matches!(
        client.supports(Support::ChannelValidation),
        Err(Error::Refused {
            command: "GET_CAPABILITY",
            reply: Reply::Failed
        })
    ));
    peer.order(Order::Answer {
        asked: "SET pmf",
        with: Some(b"FAIL\n".to_vec()),
    });
    assert!(matches!(
        client.configure(),
        Err(Error::Refused {
            command: "SET",
            reply: Reply::Failed
        })
    ));
    // Random scans refused: no error, said as scans not random.
    peer.order(Order::Answer {
        asked: "MAC_RAND_SCAN",
        with: Some(b"UNKNOWN COMMAND\n".to_vec()),
    });
    assert!(!client.configure().unwrap());
    // The events refused from the start.
    peer.order(Order::Answer {
        asked: "ATTACH",
        with: Some(b"FAIL\n".to_vec()),
    });
    assert!(matches!(
        Supplicant::new(peer.sockets(), PATIENCE),
        Err(Error::Refused {
            command: "ATTACH",
            reply: Reply::Failed
        })
    ));
}

/// Verifies: REQ-WIFI-6. Technique: partition. Oracle: specification.
#[test]
fn an_answer_of_another_form_than_its_request_s_is_refused() {
    // Each reply, said as the supplicant says it.
    for (reply, word) in [
        (Reply::Done, "OK"),
        (Reply::Failed, "FAIL"),
        (Reply::Busy, "FAIL-BUSY"),
        (Reply::Unknown, "UNKNOWN COMMAND"),
    ] {
        assert_eq!(reply.to_string(), word);
    }
    let peer = Peer::start(vec![Point::new(1, "home", &[8], Some("correct horse"))]);
    let mut client = supplicant_of(&peer);
    client.scan(&Scan::default()).unwrap();
    for (asked, with, command) in [
        ("STATUS", &b"nonsense"[..], "STATUS"),
        ("ADD_NETWORK", b"first\n", "ADD_NETWORK"),
        ("SET pmf", b"YES\n", "SET"),
        ("BSS FIRST", b"id=x\n", "BSS"),
        ("BSS ID-0 MASK=400", b"ie=zz\n", "BSS"),
        ("GET_CAPABILITY key_mgmt", b"NONE \x01", "GET_CAPABILITY"),
        ("GET_CAPABILITY ocv", b"perhaps\n", "GET_CAPABILITY"),
    ] {
        peer.order(Order::Answer {
            asked,
            with: Some(with.to_vec()),
        });
        let refused = match asked {
            "STATUS" => client.status().map(drop),
            "ADD_NETWORK" => client.join(&home_block()).map(drop),
            "SET pmf" => client.configure().map(drop),
            "BSS FIRST" => client.bss(Which::First).map(drop),
            "BSS ID-0 MASK=400" => client.elements(0).map(drop),
            "GET_CAPABILITY ocv" => client.supports(Support::ChannelValidation).map(drop),
            _ => client.capability(Capability::KeyManagement).map(drop),
        }
        .unwrap_err();
        assert!(
            matches!(&refused, Error::Answer { command: refused_of, .. } if *refused_of == command),
            "{asked}: {refused:?}"
        );
    }
    peer.order(Order::Answer {
        asked: "STATUS",
        with: Some(b"nonsense".to_vec()),
    });
    assert_eq!(
        atomos_error::said(&client.status().unwrap_err()),
        "wpa_supplicant's answer to STATUS cannot be read: the answer is not of its request's \
         form"
    );
}

/// The supplicant's ends of a card's two sockets, held by the test, which
/// plays the supplicant on them: the events' `ATTACH` left unread.
struct Far {
    requests: OwnedFd,
    events: OwnedFd,
}

impl Far {
    /// `answers` sent, in order, before or after they are asked for.
    fn answer(&self, answers: &[&[u8]]) {
        for answer in answers {
            net::send(&self.requests, answer).unwrap();
        }
    }

    /// The requests that came and were not yet read, in order.
    fn asked(&self) -> Vec<String> {
        let mut asked = Vec::new();
        let mut buffer = [0_u8; 4096];
        while let Ok((length, _)) = net::recv(&self.requests, &mut buffer, RecvFlags::DONTWAIT) {
            asked.push(String::from_utf8(buffer[..length].to_vec()).unwrap());
        }
        asked
    }
}

/// A client on a card's two sockets whose far ends the test holds, its
/// events asked for: it takes an answer that came, and waits for none, so
/// that what the test sent, and when, is all that answers it.
fn hasty() -> (Supplicant, Far) {
    let pair = || {
        net::socketpair(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a pair of sockets")
    };
    let (requests, far_requests) = pair();
    let (events, far_events) = pair();
    net::send(&far_events, b"OK\n").unwrap();
    let client = Supplicant::new(supplicant::Sockets { requests, events }, Duration::ZERO).unwrap();
    let far = Far {
        requests: far_requests,
        events: far_events,
    };
    (client, far)
}

/// Verifies: REQ-WIFI-9. Technique: state-transition. Oracle:
/// specification.
#[test]
fn an_answer_not_come_in_time_is_unanswered_and_passed_over_when_it_comes() {
    let (mut client, far) = hasty();
    let unanswered = client.status().unwrap_err();
    assert!(
        matches!(unanswered, Error::Unanswered { command: "STATUS" }),
        "{unanswered:?}"
    );
    assert_eq!(
        atomos_error::said(&unanswered),
        "wpa_supplicant did not answer STATUS in time"
    );
    // Its answer comes once the client has moved on, and the next one's
    // after it: the supplicant caught up with first -- a `PING`, and all
    // before its `PONG` passed over --, the scan's answer is its own.
    // Taking the catching up out turns the status's lines into the scan's
    // answer, refused.
    far.answer(&[b"wpa_state=SCANNING\n", b"PONG\n", b"OK\n"]);
    client.scan(&Scan::default()).unwrap();
    assert_eq!(far.asked(), ["STATUS", "PING", "SCAN"]);
    // Caught up, the next request is asked alone.
    far.answer(&[b"OK\n"]);
    client.scan(&Scan::default()).unwrap();
    assert_eq!(far.asked(), ["SCAN"]);
    // Gone: the next request is refused by its socket.
    drop(far);
    let gone = client.status().unwrap_err();
    assert!(matches!(gone, Error::Gone), "{gone:?}");
    assert_eq!(atomos_error::said(&gone), "wpa_supplicant is gone");
}

/// Verifies: REQ-WIFI-9, REQ-NET-883. Technique: state-transition. Oracle:
/// specification.
///
/// Breaker: without the catching up, the `SET_NETWORK` field's late `FAIL`
/// is taken for the status's answer; without a `PONG` passed over where
/// an answer is waited for, the second `PING`'s `PONG` is.
#[test]
fn an_answer_later_than_two_waits_is_never_taken_for_another_s() {
    let (mut client, far) = hasty();
    // A block's field whose answer does not come in time: every field
    // before it set, as a card without `CONFIG_OCV` refuses `ocv` late.
    far.answer(&[b"OK\n", b"OK\n", b"0\n", b"OK\n", b"OK\n", b"OK\n"]);
    let unanswered = client.join(&home_block()).unwrap_err();
    assert!(
        matches!(
            unanswered,
            Error::Unanswered {
                command: "SET_NETWORK"
            }
        ),
        "{unanswered:?}"
    );
    assert_eq!(
        far.asked().last().map(String::as_str),
        Some("SET_NETWORK 0 ocv 1")
    );
    // Not come by the next request's catching up either: that `PING`
    // unanswered, and no request sent after it.
    let unanswered = client.status().unwrap_err();
    assert!(
        matches!(unanswered, Error::Unanswered { command: "PING" }),
        "{unanswered:?}"
    );
    assert_eq!(
        atomos_error::said(&unanswered),
        "wpa_supplicant did not answer PING in time"
    );
    assert_eq!(far.asked(), ["PING"]);
    // Both come late, in order: the field's refusal and the first `PING`'s
    // `PONG`, and the next request catches up past both before it is
    // asked; the second `PING`'s `PONG` is passed over where the status's
    // answer is read.
    far.answer(&[b"FAIL\n", b"PONG\n", b"PONG\n", b"wpa_state=SCANNING\n"]);
    assert_eq!(client.status().unwrap().state, State::Scanning);
    assert_eq!(far.asked(), ["PING", "STATUS"]);
}

/// Verifies: REQ-WIFI-9. Technique: fault-injection. Oracle:
/// specification.
///
/// The specification is hostap 2.12.2's `ctrl_iface_unix.c`: an answer
/// the client's full queue cannot take is dropped (`sendto` failed).
/// Breaker: waiting for a `PONG` of every `PING` sent, the client waits
/// for ever for those dropped.
#[test]
fn a_supplicant_that_caught_up_with_pongs_dropped_is_caught_up_with() {
    let (mut client, far) = hasty();
    // A supplicant stalled past three requests: the first, and a `PING`
    // before each of the next two, all unanswered.
    for command in ["STATUS", "PING", "PING"] {
        let unanswered = client.status().unwrap_err();
        assert!(
            matches!(unanswered, Error::Unanswered { command: refused } if refused == command),
            "{unanswered:?}"
        );
    }
    assert_eq!(far.asked(), ["STATUS", "PING", "PING"]);
    // It answers them all, but the client's queue takes only the first
    // two: the status's answer and the first `PONG` -- the rest dropped.
    // The next request's `PING` is then answered too, and the status after
    // it: the first `PONG` catches the client up, and each after it is
    // passed over.
    far.answer(&[
        b"wpa_state=SCANNING\n",
        b"PONG\n",
        b"PONG\n",
        b"wpa_state=COMPLETED\n",
    ]);
    assert_eq!(client.status().unwrap().state, State::Completed);
    assert_eq!(far.asked(), ["PING", "STATUS"]);
    // Caught up, the next request is asked alone.
    far.answer(&[b"wpa_state=SCANNING\n"]);
    assert_eq!(client.status().unwrap().state, State::Scanning);
    assert_eq!(far.asked(), ["STATUS"]);
}

/// Verifies: REQ-NET-888, REQ-WIFI-9. Technique: state-transition. Oracle:
/// specification.
///
/// Breaker: holding back the `PING` while one is unanswered, the client
/// sends nothing, and a supplicant gone is unanswered for ever instead.
#[test]
fn a_supplicant_gone_while_the_client_is_late_is_found_gone_at_the_next_request() {
    let (mut client, far) = hasty();
    for command in ["STATUS", "PING"] {
        let unanswered = client.status().unwrap_err();
        assert!(
            matches!(unanswered, Error::Unanswered { command: refused } if refused == command),
            "{unanswered:?}"
        );
    }
    drop(far);
    let gone = client.status().unwrap_err();
    assert!(matches!(gone, Error::Gone), "{gone:?}");
}

/// The next datagram on `socket` within [`Timeout::Answer`], and who sent
/// it.
fn received(socket: &impl std::os::fd::AsFd) -> (Vec<u8>, SocketAddrAny) {
    assert!(peers::readable(socket, Timeout::Answer), "no datagram came");
    let mut buffer = vec![0_u8; 4096];
    let (length, _, from) = net::recvfrom(socket, &mut buffer, RecvFlags::empty()).unwrap();
    buffer.truncate(length);
    (buffer, from.expect("a sender to answer"))
}

/// The card's control socket, as `ctrl_iface_unix.c` makes it, answering
/// what came from `from` with `answer`: connected to it, as only a socket
/// connected to it can answer a socket connected elsewhere.
fn answered_to(control: &impl std::os::fd::AsFd, from: &SocketAddrAny, answer: &[u8]) {
    net::connect(control, from).unwrap();
    net::send(control, answer).unwrap();
}

/// Verifies: REQ-WIFI-4. Technique: partition. Oracle: specification.
///
/// The specification is unix(7)'s, as the kernel's `unix_may_send` holds
/// it.
#[test]
fn the_client_hears_the_supplicant_s_control_socket_alone() {
    let directory = atomos_testkit::shallow::directory("supplicant").expect("a directory");
    let path = directory.path().join(CARD);
    let control = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).unwrap();
    net::bind(&control, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    let sockets = supplicant::connect(&path).unwrap();
    // Each named by the kernel, each its own.
    let requests_name = net::getsockname(&sockets.requests).unwrap();
    let events_name = net::getsockname(&sockets.events).unwrap();
    assert_ne!(requests_name, events_name);
    // The client's loop is its thread's: the supplicant answers from
    // another.
    let answering = |answer: &'static [u8]| {
        let (asked, from) = received(&control);
        answered_to(&control, &from, answer);
        (asked, from)
    };
    let (client, asked) = std::thread::scope(|scope| {
        let supplicant = scope.spawn(|| answering(b"OK\n"));
        let client = Supplicant::new(sockets, PATIENCE);
        (client, supplicant.join().unwrap())
    });
    let mut client = client.unwrap();
    assert_eq!(asked, (b"ATTACH".to_vec(), events_name));
    // A stranger can reach neither socket, however it addresses it: each
    // takes its peer's datagrams alone.
    let stranger = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).unwrap();
    for name in [&requests_name, &events_name] {
        assert_eq!(net::connect(&stranger, name), Err(Errno::PERM));
    }
    // What the supplicant sends is heard, and nothing else.
    net::send(&control, b"<3>CTRL-EVENT-SCAN-RESULTS ").unwrap();
    assert_eq!(
        client.receive(PATIENCE).unwrap(),
        Some(Ok(Some(Event::ScanResults)))
    );
    assert_eq!(client.receive(Duration::ZERO).unwrap(), None);
    // Its requests go to the control socket, and their answers come back.
    net::connect(&control, &requests_name).unwrap();
    let (status, asked) = std::thread::scope(|scope| {
        let supplicant = scope.spawn(|| answering(b"wpa_state=SCANNING\n"));
        let status = client.status();
        (status, supplicant.join().unwrap())
    });
    assert_eq!(asked, (b"STATUS".to_vec(), requests_name));
    assert_eq!(status.unwrap().state, State::Scanning);
    // The control socket gone: the supplicant is.
    drop(control);
    assert!(matches!(client.status(), Err(Error::Gone)));
    assert!(matches!(supplicant::connect(&path), Err(Error::Gone)));
    assert!(matches!(
        supplicant::connect(&directory.path().join("wlan1")),
        Err(Error::Gone)
    ));
    let refused = supplicant::connect(&directory.path().join("x".repeat(200))).unwrap_err();
    assert!(matches!(refused, Error::Socket(_)), "{refused:?}");
    assert_eq!(
        supplicant::control(CARD),
        Path::new("/run/atomos-wpa-supplicant/wlan0/wlan0")
    );
}

/// Verifies: REQ-WIFI-8. Technique: partition. Oracle: specification.
///
/// The specification is unix(7)'s, as the kernel's `unix_dgram_disconnected`
/// holds it.
#[test]
fn a_socket_that_fails_otherwise_is_the_socket_s_error() {
    let (mut client, far) = hasty();
    assert!(matches!(
        client.status(),
        Err(Error::Unanswered { command: "STATUS" })
    ));
    // The far end connected elsewhere with the request unread: the kernel
    // says the client's socket was reset.
    let elsewhere = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).unwrap();
    net::bind(&elsewhere, &SocketAddrUnix::autobind()).unwrap();
    net::connect(&far.requests, &net::getsockname(&elsewhere).unwrap()).unwrap();
    let failed = client.status().unwrap_err();
    assert!(matches!(failed, Error::Socket(_)), "{failed:?}");
    assert_eq!(
        atomos_error::said(&failed).split(": ").next(),
        Some("the control socket failed")
    );
    // So with the events' socket, whose `ATTACH` the far end left unread:
    // the reset is read where the next event is.
    net::connect(&far.events, &net::getsockname(&elsewhere).unwrap()).unwrap();
    let failed = client.receive(Duration::ZERO).unwrap_err();
    assert!(matches!(failed, Error::Socket(_)), "{failed:?}");
}

/// Verifies: REQ-WIFI-8. Technique: boundary. Oracle: specification.
///
/// The specification is unix(7)'s: a datagram sent without waiting to a
/// socket whose queue is full is refused (`EAGAIN`).
#[test]
fn a_request_a_supplicant_that_reads_nothing_has_no_room_for_is_unanswered_at_once() {
    let (mut client, far) = hasty();
    // Far more requests than its queue takes: the first unanswered, and
    // each after it the catching up's `PING`, unanswered or refused for no
    // room -- none waits for room, as a send that waited would hang here.
    let calls = 10_000;
    let started = Instant::now();
    for call in 0..calls {
        let unanswered = client.status().unwrap_err();
        let command = if call == 0 { "STATUS" } else { "PING" };
        assert!(
            matches!(unanswered, Error::Unanswered { command: refused } if refused == command),
            "{call}: {unanswered:?}"
        );
    }
    assert!(started.elapsed() < PATIENCE);
    let held = far.asked();
    assert!((2..calls).contains(&held.len()), "{}", held.len());
    assert_eq!(held[0], "STATUS");
    assert!(held[1..].iter().all(|request| request == "PING"));
    // Read, the queue takes the next `PING` again.
    assert!(matches!(
        client.status(),
        Err(Error::Unanswered { command: "PING" })
    ));
    assert_eq!(far.asked(), ["PING"]);
}

/// Verifies: REQ-WIFI-5. Technique: boundary. Oracle: specification.
///
/// Breaker: taking `char::is_control`'s check out of `Quoted::new`, or the
/// length's out of `Request::text`, turns this red.
#[test]
fn a_request_whose_value_could_end_it_or_that_is_too_long_is_refused_before_it_is_sent() {
    for text in [
        "new\nline",
        "carriage\rreturn",
        "nul\0",
        "delete\u{7f}",
        "next line\u{85}",
    ] {
        assert_eq!(
            Quoted::new(text),
            Err(request::Error::ControlCharacter),
            "{text:?}"
        );
    }
    assert!(Quoted::new("tr0ub4dor & 3 \"quoted\"").is_ok());
    // A block holds none: its passphrase refused as made.
    for (managements, refusal) in [
        (vec![KeyManagement::Sae], network::Error::SaePassword),
        (vec![KeyManagement::WpaPsk], network::Error::Passphrase),
    ] {
        assert_eq!(
            Block::new(
                b"home".to_vec(),
                managements,
                Protection::Optional,
                Some(Passphrase::new(
                    "correct horse\nSELECT_NETWORK 1".to_owned()
                )),
                false,
            ),
            Err(refusal)
        );
    }
    // A request longer than the supplicant reads, refused before it is
    // sent.
    let long = Scan {
        ssids: vec![vec![b'a'; 32]; 200],
        frequencies: Vec::new(),
    };
    assert!(matches!(
        Request::Scan(&long).text(),
        Err(request::Error::TooLong(length)) if length > request::LONGEST_REQUEST
    ));
    let peer = Peer::start(Vec::new());
    let mut client = supplicant_of(&peer);
    let refused = client.scan(&long).unwrap_err();
    assert!(
        matches!(refused, Error::Request(request::Error::TooLong(_))),
        "{refused:?}"
    );
    assert_eq!(peer.asked_of("SCAN"), Vec::<String>::new());
}

/// Where the seed `name` of the fuzz target `target` is kept.
fn corpus(target: &str, name: &str) -> String {
    format!(
        "{}/../../fuzz/corpus/{target}/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// The elements of an access point of "home" in WPA3's transition: RSN
/// with a pre-shared key and SAE, and H2E in its RSN extension element.
fn transition() -> Vec<u8> {
    let mut transition = vec![
        0, 4, b'h', b'o', b'm', b'e', 48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
        2, 0,
    ];
    transition.extend([
        0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0x00, 244, 1, 0x20,
    ]);
    transition
}

/// Verifies: REQ-WIFI-6. Technique: partition. Oracle: reference.
///
/// The reference is IEEE 802.11-2020's elements and the kernel's `rfkill`
/// events.
#[test]
fn the_elements_and_radio_switches_seeds_are_what_they_stand_for() {
    let transition = transition();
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
    let mut wlan = 3_u32.to_ne_bytes().to_vec();
    wlan.extend([1, 0, 0, 0]);
    golden::held(corpus("read_rfkill_event", "wlan-added.bin"), &wlan);
    assert_eq!(rfkill::read(&wlan).unwrap().kind, Kind::Wlan);
    let mut hard = 3_u32.to_ne_bytes().to_vec();
    hard.extend([1, 2, 0, 1, 1]);
    golden::held(corpus("read_rfkill_event", "hard-blocked.bin"), &hard);
    assert!(rfkill::read(&hard).unwrap().hard);
}

/// Verifies: REQ-WIFI-6. Technique: partition. Oracle: reference.
///
/// The reference is hostap 2.12.2's `ctrl_iface.c`, and the answers
/// measurement 0539 caught.
#[test]
fn the_answers_seeds_are_what_they_stand_for() {
    let seed = |name: &str, text: &[u8]| {
        golden::held(corpus("read_supplicant_answer", name), text);
    };
    seed("reply-ok.bin", b"OK\n");
    assert_eq!(answer::read_reply(b"OK\n"), Ok(Reply::Done));
    seed("reply-fail-busy.bin", b"FAIL-BUSY\n");
    assert_eq!(answer::read_reply(b"FAIL-BUSY\n"), Ok(Reply::Busy));
    seed("network.bin", b"0\n");
    assert_eq!(answer::read_network(b"0\n"), Ok(Ok(0)));
    let joined = b"bssid=02:00:00:00:01:00\nfreq=2412\nssid=home\nid=0\nmode=station\n\
                   wifi_generation=4\npairwise_cipher=CCMP\ngroup_cipher=CCMP\nkey_mgmt=SAE\n\
                   pmf=2\nsae_group=19\nsae_h2e=1\nwpa_state=COMPLETED\naddress=02:00:00:00:00:00\n";
    seed("status-joined.bin", joined);
    let status = answer::read_status(joined).unwrap();
    assert_eq!(
        (
            status.state,
            status.key_management.as_deref(),
            status.hash_to_element
        ),
        (State::Completed, Some("SAE"), Some(true))
    );
    let idle = b"wpa_state=DISCONNECTED\naddress=02:00:00:00:00:00\n";
    seed("status-disconnected.bin", idle);
    assert_eq!(
        answer::read_status(idle).unwrap().state,
        State::Disconnected
    );
    let record = b"id=0\nbssid=02:00:00:00:01:00\nfreq=2412\ncapabilities=0x0411\nlevel=-30\n";
    seed("bss-record.bin", record);
    assert_eq!(
        answer::read_bss(record).unwrap().map(|bss| bss.privacy()),
        Some(true)
    );
    let ies = format!("ie={}\n", atomos_hexadecimal::encode(transition()));
    seed("bss-elements.bin", ies.as_bytes());
    assert_eq!(
        answer::read_elements(ies.as_bytes()),
        Ok(Some(transition()))
    );
    let words = b"NONE IEEE8021X WPA-EAP WPA-PSK SAE FT-SAE OWE";
    seed("capability-key-mgmt.bin", words);
    assert_eq!(answer::read_capability(words).unwrap().len(), 7);
    seed("capability-not-supported.bin", b"not supported");
    assert_eq!(answer::read_supported(b"not supported"), Ok(false));
}

/// The access point the events' seeds name.
const AP: [u8; 6] = [2, 0, 0, 0, 1, 0];

/// A seed of the events' fuzz target: its name, its bytes, and what it is
/// read as.
type Seed = (
    &'static str,
    &'static [u8],
    Result<Option<Event>, event::Error>,
);

/// Every event atomos reads as hostap 2.12.2 writes it, a line of its log
/// that is none, and a datagram with no level.
const EVENTS: [Seed; 18] = [
    (
        "connected.bin",
        b"<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:01:00 completed [id=0 id_str=]",
        Ok(Some(Event::Connected { bssid: AP, id: Some(0) })),
    ),
    (
        "connected-to-none.bin",
        b"<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:01:00 completed [id=-1 id_str=]",
        Ok(Some(Event::Connected { bssid: AP, id: None })),
    ),
    (
        "disconnected.bin",
        b"<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=15",
        Ok(Some(Event::Disconnected { bssid: AP, reason: 15, locally_generated: false })),
    ),
    (
        "disconnected-locally.bin",
        b"<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=3 locally_generated=1",
        Ok(Some(Event::Disconnected { bssid: AP, reason: 3, locally_generated: true })),
    ),
    (
        "auth-reject.bin",
        b"<3>CTRL-EVENT-AUTH-REJECT 02:00:00:00:01:00 auth_type=3 auth_transaction=2 status_code=15",
        Ok(Some(Event::AuthenticationRejected { bssid: AP, algorithm: 3, transaction: 2, status: 15 })),
    ),
    (
        "assoc-reject.bin",
        b"<3>CTRL-EVENT-ASSOC-REJECT bssid=02:00:00:00:01:00 status_code=17",
        Ok(Some(Event::AssociationRejected { status: 17 })),
    ),
    (
        "temp-disabled.bin",
        b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"home\" auth_failures=1 duration=10 reason=WRONG_KEY",
        Ok(Some(Event::Held { id: 0, why: Held::WrongKey })),
    ),
    (
        "temp-disabled-forged.bin",
        b"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=1 ssid=\"x reason=WRONG_KEY\" auth_failures=1 duration=20 reason=CONN_FAILED",
        Ok(Some(Event::Held { id: 1, why: Held::ConnectionFailed })),
    ),
    (
        "network-not-found.bin",
        b"<3>CTRL-EVENT-NETWORK-NOT-FOUND ",
        Ok(Some(Event::NetworkNotFound)),
    ),
    ("scan-results.bin", b"<3>CTRL-EVENT-SCAN-RESULTS ", Ok(Some(Event::ScanResults))),
    ("scan-failed.bin", b"<3>CTRL-EVENT-SCAN-FAILED ret=-16", Ok(Some(Event::ScanFailed))),
    (
        "bss-added.bin",
        b"<3>CTRL-EVENT-BSS-ADDED 0 02:00:00:00:01:00",
        Ok(Some(Event::BssAdded { id: 0, bssid: AP })),
    ),
    (
        "bss-removed.bin",
        b"<3>CTRL-EVENT-BSS-REMOVED 0 02:00:00:00:01:00",
        Ok(Some(Event::BssRemoved { id: 0, bssid: AP })),
    ),
    (
        "unprot-beacon.bin",
        b"<3>CTRL-EVENT-UNPROT-BEACON 02:00:00:00:01:00",
        Ok(Some(Event::UnprotectedBeacon { bssid: AP })),
    ),
    ("terminating.bin", b"<3>CTRL-EVENT-TERMINATING ", Ok(Some(Event::Terminating))),
    (
        "log-line.bin",
        b"<3>Trying to associate with 02:00:00:00:01:00 (SSID='home' freq=2412 MHz)",
        Ok(None),
    ),
    ("no-level.bin", b"CTRL-EVENT-SCAN-RESULTS ", Err(event::Error::Level)),
    (
        "network-not-found-newline.bin",
        b"<3>CTRL-EVENT-NETWORK-NOT-FOUND\n",
        Ok(Some(Event::NetworkNotFound)),
    ),
];

/// Verifies: REQ-WIFI-6. Technique: partition. Oracle: reference.
///
/// The reference is hostap 2.12.2's `wpa_ctrl.h` and `events.c`, and the
/// lines measurement 0539 caught.
#[test]
fn the_events_seeds_are_what_they_stand_for() {
    for (name, datagram, read) in EVENTS {
        golden::held(corpus("read_supplicant_event", name), datagram);
        assert_eq!(event::read(datagram), read, "{name}");
    }
    // The events that carry words of their own.
    let words: [(&str, &[u8], Event); 2] = [
        (
            "ocv-failure.bin",
            b"<3>OCV-FAILURE addr=02:00:00:00:01:00 frame=eapol-key-m3 error=primary channel \
              mismatch in received OCI (we use 1 but AP used 6)",
            Event::ChannelValidationFailed {
                bssid: AP,
                frame: "eapol-key-m3".to_owned(),
            },
        ),
        (
            "request.bin",
            b"<3>CTRL-REQ-PSK_PASSPHRASE-0:PSK password needed for SSID home",
            Event::Requested(Requested {
                field: "PSK_PASSPHRASE".to_owned(),
                id: 0,
            }),
        ),
    ];
    for (name, datagram, read) in words {
        golden::held(corpus("read_supplicant_event", name), datagram);
        assert_eq!(event::read(datagram), Ok(Some(read)), "{name}");
    }
}
