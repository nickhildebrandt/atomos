// SPDX-License-Identifier: Apache-2.0

//! A card's Wi-Fi station told what `wpa_supplicant` says, in every sequence
//! that matters: a network in range joined at once, one out of range
//! scanned for ever less often, a hidden one asked for by name; a
//! passphrase refused twice -- `WRONG_KEY` after a four-way handshake, and
//! SAE's refusal -- said once and tried again only ever later, other
//! failures, local reasons and a channel refused not counted; a join
//! unanswered left and looked for again; a network joined by SAE never
//! joined by a pre-shared key after; a completion of an earlier block not
//! taken for a join; a roam and a short disconnection keeping the address,
//! a long one losing the network; the card's link down and up; the
//! supplicant gone and attached to again; a twin without a passphrase never
//! joined, a network unjoinable said once and looked for again; a BSS whose
//! elements cannot be read refused; a flood of beacons bounded. And, over
//! any sequence, the promises that hold whatever `wpa_supplicant` and the
//! air say.

mod common;

use std::time::Duration;

use atomos_network_manager::supplicant::answer::{Bss, State, Status};
use atomos_network_manager::supplicant::event::{Event, Held, Requested};
use atomos_network_manager::supplicant::network::{Block, KeyManagement, Passphrase, Protection};
use atomos_network_manager::supplicant::request::Scan;
use atomos_network_manager::wifi::address::{Address, Custody};
use atomos_network_manager::wifi::security::{Proven, Security, Unjoinable, Weakness};
use atomos_network_manager::wifi::station::{
    Command, JOIN_TIMEOUT, LONGEST_SCAN_INTERVAL, LOSS_GRACE, MOST_BSSS, Network, Profile,
    READDRESS_GRACE, RETRY, Report, SCAN_INTERVAL, Seen, Station,
};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy;

/// The ESS bit of a BSS's capabilities: an access point.
const ESS: u16 = 1;

/// The Privacy bit of a BSS's capabilities: it encrypts.
const PRIVACY: u16 = 1 << 4;

/// What a station asked and said.
type Told = (Vec<Command>, Vec<Report>);

/// An RSN element offering `akms` (IEEE's numbers) with CCMP.
fn rsn(akms: &[u8], capabilities: u16) -> Vec<u8> {
    let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
    body.extend(u16::try_from(akms.len()).unwrap().to_le_bytes());
    for akm in akms {
        body.extend([0x00, 0x0f, 0xac, *akm]);
    }
    body.extend(capabilities.to_le_bytes());
    let mut element = vec![48, u8::try_from(body.len()).unwrap()];
    element.extend(body);
    element
}

/// The elements of an access point that names `ssid` and announces `rest`
/// after it.
fn elements(ssid: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut elements = vec![0, u8::try_from(ssid.len()).unwrap()];
    elements.extend(ssid);
    elements.extend(rest);
    elements
}

/// The BSSID of access point `n`.
const fn bssid(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, n]
}

/// `wpa_supplicant`'s record of access point `n` (its BSS `n`), at
/// `signal`.
fn record(n: u8, privacy: bool, signal: i32) -> Bss {
    Bss {
        id: u32::from(n),
        bssid: bssid(n),
        frequency: 2412 + 5 * u32::from(n),
        capabilities: if privacy { ESS | PRIVACY } else { ESS },
        signal,
    }
}

/// Access point `n` of `ssid`, announcing `rest`, taken in as the driver
/// reads it.
fn see(station: &mut Station, n: u8, ssid: &[u8], rest: &[u8], privacy: bool, signal: i32) {
    station.seen(&record(n, privacy, signal), Some(&elements(ssid, rest)));
}

/// A WPA2/WPA3 transition access point of `home`.
fn home(station: &mut Station, n: u8) {
    see(
        station,
        n,
        b"home",
        &rsn(&[2, 8], 0x80),
        true,
        -40 - i32::from(n),
    );
}

/// A join completed with access point `n`.
const fn on(n: u8) -> Event {
    Event::Connected {
        bssid: bssid(n),
        id: Some(0),
    }
}

/// `STATUS` as a join completed with access point `n`, authenticated as
/// `wpa_supplicant` words `mode`, where it says so.
fn status(n: u8, mode: Option<&str>) -> Status {
    Status {
        state: State::Completed,
        bssid: Some(bssid(n)),
        frequency: Some(2412 + 5 * u32::from(n)),
        id: Some(0),
        key_management: mode.map(str::to_owned),
        hash_to_element: None,
    }
}

/// A join completed with access point `n` at `seconds`, as the driver
/// tells it: `STATUS` first, then the event.
fn completed(station: &mut Station, n: u8, mode: Option<&str>, seconds: u64) -> Told {
    station.status(&status(n, mode));
    hear(station, &on(n), seconds)
}

/// A disconnection for `reason`, chosen by the station where
/// `locally_generated`.
const fn disconnected(reason: u16, locally_generated: bool) -> Event {
    Event::Disconnected {
        bssid: bssid(1),
        reason,
        locally_generated,
    }
}

/// The network held back for `why`.
const fn held_for(why: Held) -> Event {
    Event::Held { id: 0, why }
}

/// The supplicant's request for the block's passphrase.
fn secret_requested() -> Event {
    Event::Requested(Requested {
        field: "PSK_PASSPHRASE".to_owned(),
        id: 0,
    })
}

fn secret(text: &str) -> Passphrase {
    Passphrase::new(text.to_owned())
}

fn home_profile(passphrase: Option<&str>) -> Profile {
    Profile {
        ssid: b"home".to_vec(),
        hidden: false,
        declared: false,
        proven: Proven::Nothing,
        passphrase: passphrase.map(secret),
        frequencies: Vec::new(),
    }
}

const fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// The station's answers to `event` at `seconds`.
fn hear(station: &mut Station, event: &Event, seconds: u64) -> Told {
    station.heard(event, at(seconds))
}

/// One attempt by a pre-shared key that `wpa_supplicant` says refused its
/// passphrase, at `seconds`: the handshake's disconnection, then
/// `WRONG_KEY`.
fn wrong_key(station: &mut Station, seconds: u64) -> Told {
    assert_eq!(
        hear(station, &disconnected(15, false), seconds),
        (vec![], vec![])
    );
    hear(station, &held_for(Held::WrongKey), seconds)
}

/// One attempt by SAE that the access point refuses with `status`: its
/// confirm refused, then the network held back.
fn sae_refused(station: &mut Station, status: u16) -> Told {
    let refused = Event::AuthenticationRejected {
        bssid: bssid(1),
        algorithm: 3,
        transaction: 2,
        status,
    };
    let told = hear(station, &refused, 1);
    assert_eq!(
        hear(station, &held_for(Held::AuthenticationFailed), 1),
        (vec![], vec![])
    );
    told
}

/// The block a station asked to join, of its commands.
fn joined_block(commands: &[Command]) -> &Block {
    commands
        .iter()
        .find_map(|command| match command {
            Command::Join(block) => Some(block),
            _ => None,
        })
        .expect("a join")
}

/// Whether the commands join anything.
fn joins(commands: &[Command]) -> bool {
    commands
        .iter()
        .any(|command| matches!(command, Command::Join(_)))
}

/// A station that joined `home`'s first access point.
fn joined_home() -> Station {
    let mut station = Station::new();
    home(&mut station, 1);
    home(&mut station, 2);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (_, reports) = completed(&mut station, 1, Some("SAE"), 1);
    assert_eq!(reports.len(), 1);
    station
}

/// Verifies: REQ-NET-203, REQ-NET-887. Technique: scenario. Oracle: specification.
#[test]
fn a_network_in_range_is_joined_at_once_and_its_join_reported() {
    let mut station = Station::new();
    home(&mut station, 1);
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(reports, []);
    assert_eq!(commands[0], Command::Leave);
    let block = joined_block(&commands);
    assert_eq!(block.ssid(), b"home");
    // A transition network: SAE alone.
    assert_eq!(block.key_management(), [KeyManagement::Sae]);
    assert_eq!(block.protection(), Protection::Required);
    assert_eq!(station.wake(), Some(JOIN_TIMEOUT));
    let (commands, reports) = completed(&mut station, 1, Some("SAE"), 2);
    assert_eq!(commands, []);
    let [
        Report::Joined {
            ssid,
            bssid,
            frequency,
            security,
            management,
        },
    ] = reports.as_slice()
    else {
        panic!("one join: {reports:?}");
    };
    assert_eq!(
        (ssid.as_slice(), *bssid, *frequency),
        (&b"home"[..], [2, 0, 0, 0, 0, 1], 2417)
    );
    assert_eq!(security.word(), "wpa2Wpa3Personal");
    assert_eq!(*management, Some(KeyManagement::Sae));
    assert_eq!(station.wake(), None);
    // Joined on its frequency: scanned first next time.
    assert_eq!(station.profile().expect("a profile").frequencies, [2417]);
}

/// Verifies: REQ-NET-203. Technique: scenario. Oracle: specification.
#[test]
fn a_network_out_of_range_is_scanned_for_ever_less_often() {
    let mut station = Station::new();
    let mut wanted = home_profile(Some("correct horse"));
    wanted.frequencies = vec![5180];
    let (commands, _) = station.join(Some(wanted), at(0));
    // First on the frequencies it was last joined on.
    assert_eq!(
        commands,
        [
            Command::Leave,
            Command::Scan(Scan {
                ssids: vec![],
                frequencies: vec![5180]
            })
        ]
    );
    let mut waits = Vec::new();
    let mut now = at(0);
    for _ in 0..8 {
        let wake = station.wake().expect("a wake while searching");
        waits.push(wake.checked_sub(now).expect("a wake to come"));
        now = wake;
        let before = now.checked_sub(at(1)).expect("a moment before");
        assert_eq!(station.tick(before), (vec![], vec![]));
        let (commands, _) = station.tick(now);
        // Then on every channel.
        assert_eq!(commands, [Command::Scan(Scan::default())]);
        assert_eq!(
            hear(&mut station, &Event::ScanResults, now.as_secs()),
            (vec![], vec![])
        );
    }
    assert_eq!(
        waits,
        [
            at(3),
            at(23),
            at(43),
            at(63),
            at(83),
            at(103),
            LONGEST_SCAN_INTERVAL,
            LONGEST_SCAN_INTERVAL
        ]
    );
    // Found at the next scan's end: joined.
    home(&mut station, 3);
    let (commands, _) = hear(&mut station, &Event::ScanResults, now.as_secs());
    assert_eq!(joined_block(&commands).ssid(), b"home");
    assert_eq!(station.wake(), Some(now + JOIN_TIMEOUT));
}

/// Verifies: REQ-NET-203. Technique: scenario. Oracle: specification.
#[test]
fn a_hidden_network_is_asked_for_by_name_and_joined_so() {
    let mut station = Station::new();
    let mut wanted = home_profile(Some("correct horse"));
    wanted.hidden = true;
    let (commands, _) = station.join(Some(wanted), at(0));
    assert_eq!(
        commands,
        [
            Command::Leave,
            Command::Scan(Scan {
                ssids: vec![b"home".to_vec()],
                frequencies: vec![]
            })
        ]
    );
    // Its beacon names nobody: `wpa_supplicant` holds it as one BSS, and
    // the answer to the probe that names it as another of the same BSSID.
    let beacon = Bss {
        id: 12,
        ..record(1, true, -50)
    };
    station.seen(&beacon, Some(&elements(&[], &rsn(&[8], 0xc0))));
    assert_eq!(station.networks(), []);
    let answer = Bss {
        id: 11,
        ..record(1, true, -50)
    };
    station.seen(&answer, Some(&elements(b"home", &rsn(&[8], 0xc0))));
    let (commands, _) = hear(&mut station, &Event::ScanResults, 2);
    let block = joined_block(&commands);
    assert!(block.hidden());
    assert_eq!(block.key_management(), [KeyManagement::Sae]);
    assert_eq!(block.protection(), Protection::Required);
    // The join is the named BSS's, whichever of the two the BSSID is
    // looked up by.
    let (_, reports) = completed(&mut station, 1, Some("SAE"), 3);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { ssid, .. }] if ssid == b"home"),
        "{reports:?}"
    );
}

/// Verifies: REQ-NET-886, REQ-NET-205. Technique: scenario. Oracle: specification.
#[test]
fn a_passphrase_wpa_supplicant_says_wrong_twice_is_said_once_and_tried_again_ever_later() {
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    assert_eq!(wrong_key(&mut station, 1), (vec![], vec![]));
    let (commands, reports) = wrong_key(&mut station, 1);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [Report::PassphraseRefused {
            ssid: b"home".to_vec()
        }]
    );
    // Whatever `wpa_supplicant` says meanwhile, nothing is tried and
    // nothing said again before the wait is over.
    let retry = at(1) + RETRY.0;
    assert_eq!(station.wake(), Some(retry));
    assert_eq!(wrong_key(&mut station, 2), (vec![], vec![]));
    assert_eq!(hear(&mut station, &Event::ScanResults, 5), (vec![], vec![]));
    let early = retry.checked_sub(at(1)).expect("a moment before");
    assert_eq!(station.tick(early), (vec![], vec![]));
    // Then the same passphrase again -- a refusal can be forged.
    let (commands, reports) = station.tick(retry);
    assert_eq!(reports, []);
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::WpaPsk]
    );
    // Refused again: not said again, and the wait doubled.
    let later = retry.as_secs();
    assert_eq!(wrong_key(&mut station, later), (vec![], vec![]));
    assert_eq!(
        wrong_key(&mut station, later),
        (vec![Command::Leave], vec![])
    );
    assert_eq!(station.wake(), Some(retry + RETRY.0 * 2));
    // A new passphrase is tried at once.
    let (commands, _) = station.given(secret("correct horse"), at(later + 1));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::WpaPsk]
    );
}

/// Verifies: REQ-NET-886, REQ-NET-205. Technique: scenario. Oracle: specification.
#[test]
fn the_wait_before_a_refused_passphrase_doubles_to_an_hour() {
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    let mut now = at(0);
    let mut waits = Vec::new();
    for _ in 0..9 {
        for _ in 0..2 {
            wrong_key(&mut station, now.as_secs());
        }
        let wake = station.wake().expect("a wait");
        waits.push(wake.checked_sub(now).expect("a wait to come"));
        now = wake;
        station.tick(now);
    }
    let minute = RETRY.0;
    assert_eq!(
        waits,
        [
            minute,
            minute * 2,
            minute * 4,
            minute * 8,
            minute * 16,
            minute * 32,
            RETRY.1,
            RETRY.1,
            RETRY.1
        ]
    );
}

/// Verifies: REQ-NET-886, REQ-NET-205. Technique: scenario. Oracle: specification.
#[test]
fn a_refused_passphrase_is_not_tried_sooner_for_the_radio_or_the_supplicant() {
    // Found by the property below: the radio switched off and on after a
    // refusal joined again with the passphrase refused.
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    wrong_key(&mut station, 1);
    wrong_key(&mut station, 1);
    station.linked(false, at(2));
    let (commands, reports) = station.linked(true, at(3));
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
    assert_eq!(station.wake(), Some(at(1) + RETRY.0));
    // The supplicant gone and attached to again: still waiting.
    hear(&mut station, &Event::Terminating, 4);
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    assert_eq!(station.attached(at(5)), (vec![], vec![]));
    assert_eq!(station.wake(), Some(at(1) + RETRY.0));
    let (commands, _) = station.tick(at(1) + RETRY.0);
    assert_eq!(joined_block(&commands).ssid(), b"home");
}

/// Verifies: REQ-NET-886, REQ-NET-205. Technique: scenario. Oracle: specification.
#[test]
fn a_password_sae_refuses_twice_is_said_once() {
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[8], 0xc0), true, -40);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    // Refused with a challenge failure (15), then as hostapd refuses a
    // confirm (1): measurement 0539.
    assert_eq!(sae_refused(&mut station, 15), (vec![], vec![]));
    let (commands, reports) = sae_refused(&mut station, 1);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [Report::PassphraseRefused {
            ssid: b"home".to_vec()
        }]
    );
    // Tried again after the wait, and refused twice again: not said again,
    // and the wait doubled.
    let (commands, _) = station.tick(at(1) + RETRY.0);
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Sae]
    );
    assert_eq!(sae_refused(&mut station, 1), (vec![], vec![]));
    let (commands, reports) = sae_refused(&mut station, 1);
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
    assert_eq!(station.wake(), Some(at(1) + RETRY.0 * 2));
}

/// Verifies: REQ-NET-886. Technique: partition, scenario. Oracle: specification.
#[test]
fn failures_that_prove_nothing_of_the_passphrase_reset_the_count() {
    let refused = |station: &mut Station| -> Vec<Report> { wrong_key(station, 1).1 };
    let refusal = vec![Report::PassphraseRefused {
        ssid: b"home".to_vec(),
    }];
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    // Refused once, then an association refused: never two in a row.
    assert_eq!(refused(&mut station), []);
    let association = Event::AssociationRejected { status: 17 };
    assert_eq!(hear(&mut station, &association, 1), (vec![], vec![]));
    assert_eq!(refused(&mut station), []);
    // An authentication refused other than SAE's.
    let authentication = Event::AuthenticationRejected {
        bssid: bssid(1),
        algorithm: 0,
        transaction: 2,
        status: 1,
    };
    assert_eq!(hear(&mut station, &authentication, 1), (vec![], vec![]));
    assert_eq!(refused(&mut station), []);
    // An inactivity (4) or a mismatched element (17) this station chose.
    for reason in [4, 17] {
        assert_eq!(
            hear(&mut station, &disconnected(reason, true), 1),
            (vec![], vec![])
        );
        assert_eq!(refused(&mut station), []);
    }
    // An operating channel that failed its validation: every `WRONG_KEY`
    // of the join is the channel's (measurement 0539).
    let channel = Event::ChannelValidationFailed {
        bssid: bssid(1),
        frame: "eapol-key-m3".to_owned(),
    };
    assert_eq!(hear(&mut station, &channel, 1), (vec![], vec![]));
    for _ in 0..3 {
        assert_eq!(refused(&mut station), []);
    }
    // A passphrase given is a join of its own, judged afresh; a
    // disconnection the access point chose, reason 4 included, is
    // `wpa_supplicant`'s to judge and resets nothing.
    let (commands, _) = station.given(secret("another horse"), at(2));
    assert!(joins(&commands), "{commands:?}");
    assert_eq!(refused(&mut station), []);
    assert_eq!(
        hear(&mut station, &disconnected(4, false), 1),
        (vec![], vec![])
    );
    assert_eq!(refused(&mut station), refusal);
    // SAE: refused for a group it does not take (77), and a disconnection
    // of a block without a pre-shared key, reset the count.
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[8], 0xc0), true, -40);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(sae_refused(&mut station, 15), (vec![], vec![]));
    assert_eq!(sae_refused(&mut station, 77), (vec![], vec![]));
    assert_eq!(sae_refused(&mut station, 15), (vec![], vec![]));
    assert_eq!(
        hear(&mut station, &disconnected(3, false), 1),
        (vec![], vec![])
    );
    assert_eq!(sae_refused(&mut station, 1), (vec![], vec![]));
    assert_eq!(sae_refused(&mut station, 1).1, refusal);
}

/// Verifies: REQ-NET-211. Technique: scenario. Oracle: specification.
#[test]
fn a_roam_keeps_the_network_and_its_address() {
    let mut station = joined_home();
    // `wpa_supplicant`'s own roam: a completion with the other access point.
    let (commands, reports) = completed(&mut station, 2, Some("SAE"), 3);
    assert_eq!(commands, []);
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 2],
            frequency: 2422
        }]
    );
    let (_, reports) = completed(&mut station, 1, Some("SAE"), 4);
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 1],
            frequency: 2417
        }]
    );
    // The same BSS said again is no roam; nor is a BSS the station never
    // heard of said.
    assert_eq!(completed(&mut station, 1, Some("SAE"), 5), (vec![], vec![]));
    assert_eq!(completed(&mut station, 9, Some("SAE"), 5), (vec![], vec![]));
}

/// Verifies: REQ-NET-211. Technique: scenario. Oracle: specification.
#[test]
fn a_short_disconnection_keeps_the_address_and_a_long_one_loses_the_network() {
    let mut station = joined_home();
    assert_eq!(
        hear(&mut station, &disconnected(3, false), 10),
        (vec![], vec![])
    );
    assert_eq!(station.wake(), Some(at(10) + LOSS_GRACE));
    let (_, reports) = completed(&mut station, 2, Some("SAE"), 13);
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 2],
            frequency: 2422
        }]
    );
    assert_eq!(station.wake(), None);
    // Disconnected again: lost past the grace.
    hear(&mut station, &disconnected(3, false), 20);
    assert_eq!(station.tick(at(34)), (vec![], vec![]));
    let (commands, reports) = station.tick(at(35));
    assert_eq!(reports, [Report::Lost]);
    // Left first: `wpa_supplicant` stops trying the block of before.
    assert_eq!(commands.first(), Some(&Command::Leave));
    // Looked for again: its access points are still known, so joined.
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Back within the grace on an access point the station does not know:
    // joined again, nothing to say of its access point.
    let mut station = joined_home();
    hear(&mut station, &disconnected(3, false), 10);
    assert_eq!(
        completed(&mut station, 7, Some("SAE"), 11),
        (vec![], vec![])
    );
    assert_eq!(station.wake(), None);
}

#[test]
fn the_radio_switched_off_loses_the_network_and_on_again_joins_it() {
    let mut station = joined_home();
    let (commands, reports) = station.linked(false, at(5));
    // The block left at once: `wpa_supplicant` would otherwise join it by
    // itself, under its network's address, once the radio is on again --
    // wherever the machine is by then.
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    assert!(station.disabled());
    assert_eq!(station.linked(false, at(6)), (vec![], vec![]));
    // Told a profile while off: kept for later.
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(7));
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
    let (commands, _) = station.linked(true, at(8));
    assert_eq!(commands[0], Command::Leave);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    assert!(!station.disabled());
    // Off while searching says it once, without a loss, and leaves no
    // block, as none is held.
    let mut station = Station::new();
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (commands, reports) = station.linked(false, at(1));
    assert_eq!((commands, reports), (vec![], vec![Report::Disabled]));
    // Off while joining leaves the block.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (commands, reports) = station.linked(false, at(1));
    assert_eq!(
        (commands, reports),
        (vec![Command::Leave], vec![Report::Disabled])
    );
    // Off and on without a profile: nothing to do.
    let mut station = Station::new();
    station.linked(false, at(1));
    assert_eq!(station.linked(true, at(2)), (vec![], vec![]));
    assert!(!station.disabled());
    assert_eq!(station.wake(), None);
}

/// Verifies: REQ-NET-888. Technique: scenario. Oracle: specification.
#[test]
fn the_supplicant_gone_takes_the_network_and_what_it_knew() {
    let mut station = joined_home();
    let (_, reports) = hear(&mut station, &Event::Terminating, 5);
    assert_eq!(reports, [Report::Lost]);
    assert!(station.bsss().is_empty());
    // Gone while off: still off.
    let mut station = Station::new();
    station.linked(false, at(1));
    assert_eq!(hear(&mut station, &Event::Terminating, 2), (vec![], vec![]));
    assert!(station.disabled());
    assert_eq!(station.linked(false, at(3)), (vec![], vec![]));
}

/// Verifies: REQ-NET-201. Technique: scenario. Oracle: specification.
#[test]
fn a_secret_asked_for_or_missing_is_asked_of_the_person() {
    let mut station = Station::new();
    home(&mut station, 1);
    let (commands, reports) = station.join(Some(home_profile(None)), at(0));
    // Asked once, and the air searched on while the person answers.
    assert_eq!(commands, [Command::Leave, Command::Scan(Scan::default())]);
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    hear(&mut station, &Event::ScanResults, 1);
    let (commands, reports) = station.tick(at(4));
    assert_eq!(commands, [Command::Scan(Scan::default())]);
    assert_eq!(reports, []);
    let (commands, _) = station.given(secret("correct horse"), at(1));
    assert_eq!(joined_block(&commands).ssid(), b"home");
    let (commands, reports) = hear(&mut station, &secret_requested(), 2);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    // Without a profile there is nobody to ask.
    let mut idle = Station::new();
    assert_eq!(hear(&mut idle, &secret_requested(), 3), (vec![], vec![]));
    assert_eq!(idle.given(secret("correct horse"), at(3)), (vec![], vec![]));
    // A passphrase given while joined waits for the next join.
    let mut station = joined_home();
    assert_eq!(
        station.given(secret("another horse"), at(4)),
        (vec![], vec![])
    );
    // Asked for while joined: the network left, and lost.
    let (commands, reports) = hear(&mut station, &secret_requested(), 5);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [
            Report::Lost,
            Report::PassphraseNeeded {
                ssid: b"home".to_vec()
            }
        ]
    );
}

/// Verifies: REQ-NET-199. Technique: scenario. Oracle: specification.
#[test]
fn a_twin_without_a_passphrase_is_never_joined_with_one() {
    let mut station = Station::new();
    see(&mut station, 1, b"home", &[], false, -30);
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    // Said, and the real network looked for.
    assert_eq!(commands, [Command::Leave, Command::Scan(Scan::default())]);
    assert_eq!(
        reports,
        [Report::Unjoinable {
            ssid: b"home".to_vec(),
            why: Unjoinable::Unprotected
        }]
    );
}

/// Verifies: REQ-NET-209. Technique: scenario. Oracle: specification.
#[test]
fn a_network_unjoinable_is_said_once_and_looked_for_until_it_can_be_joined() {
    // A beacon of the network's name that announces WEP, seen first.
    let mut station = Station::new();
    see(&mut station, 1, b"home", &[], true, -30);
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(commands, [Command::Leave, Command::Scan(Scan::default())]);
    assert_eq!(
        reports,
        [Report::Unjoinable {
            ssid: b"home".to_vec(),
            why: Unjoinable::Weak(Weakness::Wep)
        }]
    );
    // The scan ends with nothing new: nothing said again.
    assert_eq!(hear(&mut station, &Event::ScanResults, 5), (vec![], vec![]));
    assert_eq!(station.wake(), Some(at(3)));
    // The real access point is found: joined.
    home(&mut station, 2);
    let (commands, _) = hear(&mut station, &Event::ScanResults, 6);
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Sae]
    );
}

/// Verifies: REQ-NET-194, REQ-NET-892. Technique: partition. Oracle: specification.
///
/// A BSS whose elements cannot be read -- broken, or more than the
/// supplicant's answer holds -- is refused as unreadable, and names no
/// network: it is never taken for the profile's.
#[test]
fn a_bss_whose_elements_cannot_be_read_is_refused_and_names_no_network() {
    let mut station = Station::new();
    let mut broken = elements(b"home", &[]);
    broken.extend([48, 9, 1]);
    station.seen(&record(1, true, -30), Some(&broken));
    station.seen(&record(2, true, -30), None);
    for id in [1, 2] {
        let seen = &station.bsss()[&id];
        assert_eq!(
            (seen.ssid.as_slice(), &seen.security),
            (&b""[..], &Security::Refused(Weakness::Unreadable))
        );
    }
    assert_eq!(station.networks(), []);
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(
        (commands, reports),
        (vec![Command::Leave, Command::Scan(Scan::default())], vec![])
    );
}

/// What a BSS's record says is held to the ranges a station keeps: a
/// frequency past 65,535 MHz at its most, a signal at the edges of an
/// `i16`; elements that name no SSID name an empty one.
#[test]
fn a_bss_s_record_is_held_to_the_ranges_a_station_keeps() {
    let far = Bss {
        frequency: 70_000,
        signal: i32::MIN,
        ..record(1, false, 0)
    };
    let seen = Seen::of(&far, Some(&[]));
    assert_eq!(
        seen,
        Seen {
            bssid: bssid(1),
            ssid: Vec::new(),
            frequency: u16::MAX,
            signal: i16::MIN,
            security: Security::Open,
        }
    );
    let loud = Bss {
        signal: i32::MAX,
        ..record(1, false, 0)
    };
    assert_eq!(Seen::of(&loud, Some(&[])).signal, i16::MAX);
}

/// Verifies: REQ-NET-208. Technique: scenario. Oracle: specification.
#[test]
fn a_join_unanswered_is_left_said_once_and_tried_again_after_a_scan() {
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(station.wake(), Some(JOIN_TIMEOUT));
    let early = JOIN_TIMEOUT.checked_sub(at(1)).expect("a moment before");
    assert_eq!(station.tick(early), (vec![], vec![]));
    let (commands, reports) = station.tick(JOIN_TIMEOUT);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [Report::Unjoinable {
            ssid: b"home".to_vec(),
            why: Unjoinable::Unanswered
        }]
    );
    // Scanned for, and joined again at the scan's end.
    let (commands, _) = station.tick(station.wake().expect("a scan"));
    assert_eq!(commands, [Command::Scan(Scan::default())]);
    let then = JOIN_TIMEOUT.as_secs() + 3;
    let (commands, _) = hear(&mut station, &Event::ScanResults, then);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Unanswered again: left, not said again.
    let (commands, reports) = station.tick(at(then) + JOIN_TIMEOUT);
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
}

/// Verifies: REQ-NET-201. Technique: scenario. Oracle: specification.
#[test]
fn a_network_joined_with_a_secret_is_never_joined_without_one_after() {
    // Joined by a pre-shared key: a secret proved, for the profile's keeper.
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(
        station.profile().expect("a profile").proven,
        Proven::Nothing
    );
    completed(&mut station, 1, Some("WPA2-PSK"), 1);
    let kept = station.profile().expect("a profile").clone();
    assert_eq!(kept.proven, Proven::Secret);
    // Started again before the person logs in, the keyring locked: an open
    // twin beside it is not joined, the passphrase asked for.
    let mut station = Station::new();
    see(&mut station, 6, b"home", &[], false, -10);
    let (commands, reports) = station.join(
        Some(Profile {
            passphrase: None,
            ..kept
        }),
        at(0),
    );
    assert!(!joins(&commands), "{commands:?}");
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    // Joined by OWE: no secret asked, nothing proved.
    let mut station = Station::new();
    see(&mut station, 7, b"home", &rsn(&[18], 0xc0), true, -40);
    station.join(Some(home_profile(None)), at(0));
    let (_, reports) = completed(&mut station, 7, Some("OWE"), 1);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    assert_eq!(
        station.profile().expect("a profile").proven,
        Proven::Nothing
    );
}

/// Verifies: REQ-NET-890. Technique: scenario. Oracle: specification.
#[test]
fn a_card_down_for_its_address_is_no_radio_switched_off() {
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    assert_eq!(station.linked(false, at(1)), (vec![], vec![]));
    assert_eq!(station.linked(true, at(1)), (vec![], vec![]));
    let (_, reports) = completed(&mut station, 1, Some("SAE"), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    // Within the grace, a second link down -- taken down for another
    // address, heard late -- is no radio either; past it, one is.
    assert_eq!(station.linked(false, at(3)), (vec![], vec![]));
    station.linked(true, at(3));
    let past = READDRESS_GRACE.as_secs();
    let (_, reports) = station.linked(false, at(past));
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    // The radio switched off while the card was down for its address: found
    // once the grace is past, the block left, and joined again once it is
    // on.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    assert_eq!(station.wake(), Some(READDRESS_GRACE));
    station.linked(false, at(1));
    let early = READDRESS_GRACE.checked_sub(at(1)).expect("a moment before");
    assert_eq!(station.tick(early), (vec![], vec![]));
    assert_eq!(
        station.tick(READDRESS_GRACE),
        (vec![Command::Leave], vec![Report::Disabled])
    );
    assert_eq!(station.wake(), None);
    let (commands, _) = station.linked(true, at(40));
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Readdressed, and the link's going down never heard: the grace ends
    // with the link up, and the next link down past it is the radio.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    let (_, reports) = completed(&mut station, 1, Some("SAE"), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    assert_eq!(station.tick(READDRESS_GRACE), (vec![], vec![]));
    let (_, reports) = station.linked(false, at(past));
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    // Readdressed, and a profile told anew before the link's cycle is
    // heard -- the driver made, then told its profile at once --: the
    // link down is the address's still, the join goes on.
    let mut station = Station::new();
    home(&mut station, 1);
    station.readdressed(at(0));
    station.join(Some(home_profile(Some("correct horse"))), at(1));
    assert_eq!(station.linked(false, at(1)), (vec![], vec![]));
    station.linked(true, at(1));
    let (_, reports) = completed(&mut station, 1, Some("SAE"), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    // The supplicant gone: what it held went, the grace with it, and the
    // next link down is the radio.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    hear(&mut station, &Event::Terminating, 1);
    home(&mut station, 1);
    station.attached(at(1));
    let (_, reports) = station.linked(false, at(2));
    assert_eq!(reports, [Report::Disabled]);
    // Not readdressed: a link down while joining is the radio at once.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (_, reports) = station.linked(false, at(1));
    assert_eq!(reports, [Report::Disabled]);
}

/// Verifies: REQ-NET-890. Technique: scenario. Oracle: specification.
#[test]
fn a_card_readdressed_while_searching_or_idle_goes_on_as_it_was() {
    // Readdressed while searching -- a random address after a network was
    // left --: the link down for it is no radio, and the search goes on;
    // the grace past with the link up again changes nothing.
    let mut station = Station::new();
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(1));
    assert_eq!(station.wake(), Some(SCAN_INTERVAL.0));
    assert_eq!(station.linked(false, at(1)), (vec![], vec![]));
    assert!(!station.disabled());
    assert_eq!(station.linked(true, at(1)), (vec![], vec![]));
    let (commands, reports) = station.tick(at(1) + READDRESS_GRACE);
    assert!(reports.is_empty(), "{reports:?}");
    assert!(
        matches!(commands.as_slice(), [Command::Scan(_)]),
        "{commands:?}"
    );
    // Readdressed with no profile: the station wakes for the grace alone.
    let mut station = Station::new();
    station.readdressed(at(2));
    assert_eq!(station.wake(), Some(at(2) + READDRESS_GRACE));
    assert_eq!(station.tick(at(2) + READDRESS_GRACE), (vec![], vec![]));
    assert_eq!(station.wake(), None);
}

/// Verifies: REQ-NET-222. Technique: scenario. Oracle: specification.
#[test]
fn a_passphrase_given_while_joining_leaves_the_join_first() {
    // Joining, and a passphrase given: the block left before anything else
    // -- `wpa_supplicant` would otherwise go on with it under whatever
    // address the card is given next --, then joined anew.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("wrong horse!"))), at(0));
    let (commands, _) = station.given(secret("correct horse"), at(1));
    assert_eq!(commands[0], Command::Leave);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Its access point gone meanwhile: left, and scanned for.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("wrong horse!"))), at(0));
    let gone = Event::BssRemoved {
        id: 1,
        bssid: bssid(1),
    };
    hear(&mut station, &gone, 1);
    let (commands, _) = station.given(secret("correct horse"), at(1));
    assert!(
        matches!(commands.as_slice(), [Command::Leave, Command::Scan(_)]),
        "{commands:?}"
    );
}

/// Verifies: REQ-NET-201. Technique: scenario. Oracle: specification.
#[test]
fn a_beacon_forged_as_protected_proves_no_secret_of_an_open_network() {
    // An open network, joined by an open block; its access point's beacon
    // forged meanwhile to announce WPA2. What the block was proves nothing
    // of a secret: the open network stays joinable without one.
    let mut station = Station::new();
    see(&mut station, 6, b"home", &[], false, -40);
    let (commands, _) = station.join(Some(home_profile(None)), at(0));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::None]
    );
    see(&mut station, 6, b"home", &rsn(&[2], 0), true, -40);
    let (_, reports) = completed(&mut station, 6, Some("NONE"), 1);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    assert_eq!(
        station.profile().expect("a profile").proven,
        Proven::Nothing
    );
}

/// Verifies: REQ-NET-208. Technique: scenario. Oracle: specification.
#[test]
fn a_join_wpa_supplicant_retries_by_itself_is_still_left_at_its_deadline() {
    // An access point that refuses every association (status 17, too many
    // stations): `wpa_supplicant` tries again every ten seconds by itself,
    // each try failing quickly. The join asked is left at its deadline all
    // the same.
    let mut station = Station::new();
    home(&mut station, 1);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    for second in [5, 15, 25] {
        let refused = Event::AssociationRejected { status: 17 };
        assert_eq!(hear(&mut station, &refused, second), (vec![], vec![]));
        assert_eq!(
            hear(&mut station, &held_for(Held::ConnectionFailed), second),
            (vec![], vec![])
        );
    }
    assert_eq!(station.wake(), Some(JOIN_TIMEOUT));
    let (commands, reports) = station.tick(JOIN_TIMEOUT);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [Report::Unjoinable {
            ssid: b"home".to_vec(),
            why: Unjoinable::Unanswered
        }]
    );
}

/// Verifies: REQ-NET-196. Technique: scenario. Oracle: specification.
#[test]
fn a_network_joined_by_sae_is_never_joined_by_a_pre_shared_key_after() {
    // The twin: the real access point gone, one offering a pre-shared key
    // alone in its place, and the network lost.
    let twin = |station: &mut Station| -> Told {
        let gone = Event::BssRemoved {
            id: 1,
            bssid: bssid(1),
        };
        hear(station, &gone, 2);
        see(station, 5, b"home", &rsn(&[2], 0), true, -20);
        hear(station, &disconnected(3, false), 2);
        station.tick(at(2) + LOSS_GRACE)
    };
    for (akms, mode) in [(&[2, 8][..], "SAE"), (&[2, 8, 9][..], "FT-SAE")] {
        let mut station = Station::new();
        see(&mut station, 1, b"home", &rsn(akms, 0x80), true, -41);
        assert_eq!(station.profile(), None);
        station.join(Some(home_profile(Some("correct horse"))), at(0));
        assert_ne!(station.profile().expect("a profile").proven, Proven::Sae);
        completed(&mut station, 1, Some(mode), 1);
        // Proved, for the profile's keeper to keep.
        assert_eq!(station.profile().expect("a profile").proven, Proven::Sae);
        let (commands, reports) = twin(&mut station);
        assert!(!joins(&commands), "{mode}: {commands:?}");
        assert_eq!(
            reports,
            [
                Report::Lost,
                Report::Unjoinable {
                    ssid: b"home".to_vec(),
                    why: Unjoinable::NoSae
                }
            ]
        );
    }
    // Joined by a pre-shared key: nothing proved of SAE.
    let mut station = Station::new();
    see(&mut station, 1, b"home", &rsn(&[2], 0), true, -40);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    completed(&mut station, 1, Some("WPA2-PSK"), 1);
    assert_eq!(station.profile().expect("a profile").proven, Proven::Secret);
    let (commands, _) = twin(&mut station);
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::WpaPsk]
    );
}

/// Verifies: REQ-NET-210. Technique: scenario. Oracle: specification.
#[test]
fn a_completion_on_another_network_s_access_point_is_no_join() {
    let mut station = Station::new();
    home(&mut station, 1);
    see(&mut station, 3, b"cafe", &rsn(&[8], 0xc0), true, -30);
    let mut cafe = home_profile(Some("correct horse"));
    cafe.ssid = b"cafe".to_vec();
    station.join(Some(cafe), at(0));
    // `home`'s completion, from the block before, said late.
    assert_eq!(completed(&mut station, 1, Some("SAE"), 1), (vec![], vec![]));
    // An access point never heard of: no join either.
    assert_eq!(completed(&mut station, 8, Some("SAE"), 1), (vec![], vec![]));
    assert_eq!(station.wake(), Some(JOIN_TIMEOUT));
    let (_, reports) = completed(&mut station, 3, Some("SAE"), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { ssid, .. }] if ssid == b"cafe"),
        "{reports:?}"
    );
}

/// Verifies: REQ-NET-210. Technique: partition. Oracle: specification.
#[test]
fn a_completion_on_a_twin_the_block_cannot_join_is_no_join() {
    // A completion on an access point of the same name the block of SAE
    // alone cannot have joined: open, or WPA-Enterprise, where `STATUS`
    // says no key management; or one `STATUS` says was joined by a
    // pre-shared key. Late, from a block of before.
    let mut station = Station::new();
    home(&mut station, 1);
    see(&mut station, 6, b"home", &[], false, -10);
    see(&mut station, 9, b"home", &rsn(&[1], 0), true, -10);
    let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Sae]
    );
    assert_eq!(completed(&mut station, 6, None, 1), (vec![], vec![]));
    assert_eq!(completed(&mut station, 9, None, 1), (vec![], vec![]));
    assert_eq!(
        completed(&mut station, 1, Some("WPA2-PSK"), 1),
        (vec![], vec![])
    );
    let (_, reports) = completed(&mut station, 1, None, 2);
    assert!(
        matches!(
            reports.as_slice(),
            [Report::Joined {
                management: None,
                ..
            }]
        ),
        "{reports:?}"
    );
}

/// Verifies: REQ-NET-887. Technique: partition. Oracle: specification.
///
/// Breaker: taking `key_mgmt` from a `STATUS` on no network, the earlier
/// association's pre-shared key makes the SAE join no join.
#[test]
fn how_a_network_authenticates_is_taken_from_a_status_on_one_alone() {
    // `STATUS` after the join's step, on no network yet, says an earlier
    // association's key management: of every state but `COMPLETED`, none
    // is taken, and the join is told by what the access point announces.
    for state in State::ALL {
        let mut station = Station::new();
        home(&mut station, 1);
        let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), at(0));
        assert_eq!(
            joined_block(&commands).key_management(),
            [KeyManagement::Sae]
        );
        station.status(&Status {
            state,
            ..status(1, Some("WPA2-PSK"))
        });
        let (_, reports) = hear(&mut station, &on(1), 1);
        if state == State::Completed {
            // On the network, by a pre-shared key the SAE block cannot
            // have joined: no join.
            assert_eq!(reports, [], "{state:?}");
        } else {
            assert!(
                matches!(
                    reports.as_slice(),
                    [Report::Joined {
                        management: None,
                        ..
                    }]
                ),
                "{state:?}: {reports:?}"
            );
        }
    }
}

#[test]
fn an_access_point_not_in_infrastructure_mode_is_not_known() {
    let mut station = Station::new();
    let ad_hoc = Bss {
        capabilities: PRIVACY,
        ..record(1, true, -40)
    };
    station.seen(&ad_hoc, Some(&elements(b"home", &rsn(&[8], 0xc0))));
    assert!(station.bsss().is_empty());
    let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert!(!joins(&commands), "{commands:?}");
}

/// Verifies: REQ-NET-888. Technique: scenario. Oracle: specification.
#[test]
fn a_supplicant_attached_to_again_looks_for_the_profile_s_network() {
    let mut station = joined_home();
    hear(&mut station, &Event::Terminating, 5);
    home(&mut station, 1);
    let (commands, _) = station.attached(at(6));
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Attached to again while joining: nothing new to look for.
    assert_eq!(station.attached(at(7)), (vec![], vec![]));
    // Attached to again while off: off.
    let mut station = Station::new();
    station.linked(false, at(1));
    assert_eq!(station.attached(at(2)), (vec![], vec![]));
    assert!(station.disabled());
}

#[test]
fn leaving_a_network_says_it_is_lost() {
    let mut station = joined_home();
    let (commands, reports) = station.join(None, at(9));
    assert_eq!(
        (commands, reports),
        (vec![Command::Leave], vec![Report::Lost])
    );
    assert_eq!(station.wake(), None);
    assert_eq!(station.tick(at(1000)), (vec![], vec![]));
}

#[test]
fn the_networks_in_range_are_listed_strongest_first() {
    let mut station = Station::new();
    home(&mut station, 1);
    home(&mut station, 2);
    see(&mut station, 3, b"cafe", &[], false, -30);
    see(&mut station, 4, &[0, 0, 0], &rsn(&[8], 0), true, -20);
    see(&mut station, 5, b"old", &[], true, -60);
    see(&mut station, 6, b"zed", &[], false, -60);
    see(&mut station, 7, b"", &[], false, -20);
    let networks = station.networks();
    let named: Vec<(&[u8], i16, usize, &str)> = networks
        .iter()
        .map(|network: &Network| {
            (
                network.ssid.as_slice(),
                network.signal,
                network.access_points,
                network.security.word(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            (&b"cafe"[..], -30, 1, "open"),
            (&b"home"[..], -41, 2, "wpa2Wpa3Personal"),
            (&b"old"[..], -60, 1, "refused"),
            (&b"zed"[..], -60, 1, "open"),
        ]
    );
    assert_eq!(networks[1].frequency, 2417);
    // A signal changes, and so does the order; a BSS gone is forgotten.
    home(&mut station, 2);
    station.seen(
        &record(2, true, -10),
        Some(&elements(b"home", &rsn(&[2, 8], 0x80))),
    );
    assert_eq!(station.networks()[0].ssid, b"home");
    assert_eq!(station.networks()[0].frequency, 2422);
    let gone = Event::BssRemoved {
        id: 3,
        bssid: bssid(3),
    };
    hear(&mut station, &gone, 2);
    assert!(
        !station
            .networks()
            .iter()
            .any(|network| network.ssid == b"cafe")
    );
    assert!(!station.knows(bssid(3)));
    assert!(station.knows(bssid(4)));
    // What the supplicant no longer holds is forgotten with it.
    station.held(&[1, 2]);
    assert_eq!(station.bsss().keys().copied().collect::<Vec<u32>>(), [1, 2]);
    assert!(!station.knows(bssid(4)));
}

#[test]
fn a_flood_of_beacons_is_bounded() {
    let mut station = Station::default();
    let flood = elements(b"flood", &[]);
    for n in 0..=MOST_BSSS {
        let bss = Bss {
            id: u32::try_from(n).unwrap(),
            ..record(0, false, -50)
        };
        station.seen(&bss, Some(&flood));
    }
    assert_eq!(station.bsss().len(), MOST_BSSS);
    // One known already is still heard.
    station.seen(&record(0, false, -1), Some(&flood));
    assert_eq!(station.bsss()[&0].signal, -1);
}

/// Verifies: REQ-NET-200. Technique: scenario. Oracle: specification.
#[test]
fn an_open_or_owe_network_is_joined_without_a_secret() {
    let mut station = Station::new();
    see(&mut station, 1, b"home", &[], false, -30);
    let (commands, _) = station.join(Some(home_profile(None)), at(0));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::None]
    );
    see(&mut station, 2, b"home", &rsn(&[18], 0xc0), true, -20);
    let (commands, _) = station.join(Some(home_profile(None)), at(1));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Owe]
    );
    let (_, reports) = completed(&mut station, 2, None, 2);
    let [Report::Joined { security, .. }] = reports.as_slice() else {
        panic!("a join: {reports:?}");
    };
    assert_eq!(*security, Security::Owe);
}

/// What `wpa_supplicant` or the reconciler may say in the property below:
/// an event, a join completed with access point `n` and `STATUS`'s words
/// for it, or the card's link.
#[derive(Debug, Clone)]
enum Said {
    Event(Event),
    Completed(u8, Option<&'static str>),
    Link(bool),
}

/// Anything `wpa_supplicant` may say of a join, with every reason and
/// status that matters to the station and some that do not.
fn arbitrary_said() -> impl Strategy<Value = Said> {
    let access_point = || proptest::sample::select(vec![1_u8, 2, 6, 7, 8, 9]);
    let events = proptest::prop_oneof![
        (
            proptest::sample::select(vec![2_u16, 3, 4, 15, 17]),
            proptest::bool::ANY
        )
            .prop_map(|(reason, locally)| disconnected(reason, locally)),
        (
            proptest::sample::select(vec![0_u16, 3]),
            proptest::sample::select(vec![0_u16, 1, 15, 77])
        )
            .prop_map(|(algorithm, status)| Event::AuthenticationRejected {
                bssid: bssid(1),
                algorithm,
                transaction: 2,
                status,
            }),
        proptest::strategy::Just(Event::AssociationRejected { status: 17 }),
        proptest::sample::select(vec![
            Held::WrongKey,
            Held::AuthenticationFailed,
            Held::ConnectionFailed,
            Held::NoKey,
        ])
        .prop_map(held_for),
        proptest::strategy::Just(Event::ChannelValidationFailed {
            bssid: bssid(1),
            frame: "eapol-key-m3".to_owned(),
        }),
        proptest::strategy::Just(Event::ScanResults),
        proptest::strategy::Just(Event::NetworkNotFound),
    ];
    proptest::prop_oneof![
        4 => events.prop_map(Said::Event),
        2 => (
            access_point(),
            proptest::option::of(proptest::sample::select(vec![
                "SAE", "FT-SAE", "WPA2-PSK", "FT-PSK", "OWE", "NONE", "WPA2/IEEE 802.1X/EAP",
            ])),
        )
            .prop_map(|(n, mode)| Said::Completed(n, mode)),
        1 => proptest::bool::ANY.prop_map(Said::Link),
    ]
}

/// What may happen next: something said, twins of `home` appearing --
/// open (6), OWE (7) and a pre-shared key alone (8) --, its access points
/// going, a request for a secret, the passphrase given anew -- what leaves
/// both the wait for a passphrase and the wait after a refused one --, the
/// supplicant gone and attached to again, and time passing.
#[derive(Debug, Clone)]
enum Happening {
    Said(Said),
    Appears(u8),
    Goes(u8),
    Request,
    Given,
    Restart,
    Later(u64),
}

fn arbitrary_happening() -> impl Strategy<Value = Happening> {
    proptest::prop_oneof![
        6 => arbitrary_said().prop_map(Happening::Said),
        1 => proptest::sample::select(vec![6_u8, 7, 8]).prop_map(Happening::Appears),
        1 => proptest::sample::select(vec![1_u8, 2]).prop_map(Happening::Goes),
        1 => proptest::strategy::Just(Happening::Request),
        1 => proptest::strategy::Just(Happening::Given),
        1 => proptest::strategy::Just(Happening::Restart),
        1 => (1_u64..200).prop_map(Happening::Later),
    ]
}

/// The twin `n` of `home`, seen.
fn twin(station: &mut Station, n: u8) {
    match n {
        6 => see(station, n, b"home", &[], false, -10),
        7 => see(station, n, b"home", &rsn(&[18], 0xc0), true, -10),
        _ => see(station, n, b"home", &rsn(&[2], 0), true, -10),
    }
}

/// `said` told the station at `now`.
fn tell(station: &mut Station, said: &Said, now: Duration) -> Told {
    match said {
        Said::Event(event) => station.heard(event, now),
        Said::Completed(n, mode) => {
            station.status(&status(*n, *mode));
            station.heard(&on(*n), now)
        }
        Said::Link(up) => station.linked(*up, now),
    }
}

proptest! {
    // Each case is a sequence of up to eighty happenings; two hundred
    // cases reach every pair of states with every reason many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(200))]

    /// Verifies: REQ-NET-196, REQ-NET-199, REQ-NET-205, REQ-NET-886. Technique: property. Oracle: specification.
    #[test]
    fn whatever_wpa_supplicant_and_the_air_say_a_passphrase_is_never_given_away(
        happenings in proptest::collection::vec(arbitrary_happening(), 0..80),
    ) {
        let mut station = Station::new();
        home(&mut station, 1);
        home(&mut station, 2);
        let mut now = at(0);
        let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), now);
        let mut joined = usize::from(joins(&commands));
        let mut sae_in_range = true;
        let mut refused_at: Option<Duration> = None;
        let mut joined_since_refused = true;
        let mut sae_proven = false;
        for happening in happenings {
            let (commands, reports) = match happening {
                Happening::Said(said) => tell(&mut station, &said, now),
                Happening::Appears(n) => {
                    twin(&mut station, n);
                    (Vec::new(), Vec::new())
                }
                Happening::Goes(n) => {
                    let gone = Event::BssRemoved { id: u32::from(n), bssid: bssid(n) };
                    let answered = station.heard(&gone, now);
                    sae_in_range = station.bsss().contains_key(&1)
                        || station.bsss().contains_key(&2);
                    answered
                }
                Happening::Request => station.heard(&secret_requested(), now),
                Happening::Given => {
                    // Given anew, it is tried at once -- no wait after a
                    // refusal -- and a refusal of it is said again.
                    refused_at = None;
                    joined_since_refused = true;
                    station.given(secret("correct horse"), now)
                }
                Happening::Restart => {
                    station.heard(&Event::Terminating, now);
                    sae_in_range = false;
                    station.attached(now)
                }
                Happening::Later(seconds) => {
                    now += at(seconds);
                    (Vec::new(), Vec::new())
                }
            };
            let (ticked, said) = station.tick(now);
            for command in commands.iter().chain(&ticked) {
                if let Command::Join(block) = command {
                    // Never to an open or OWE twin, and never by a key a
                    // twin could guess it from while SAE is in range.
                    prop_assert!(!block.key_management().contains(&KeyManagement::None));
                    prop_assert!(!block.key_management().contains(&KeyManagement::Owe));
                    if sae_in_range || sae_proven {
                        prop_assert!(!block.key_management().iter().any(|management| management.is_psk()));
                    }
                    // Never sooner than the wait after a refusal.
                    if let Some(refused) = refused_at {
                        prop_assert!(now >= refused + RETRY.0, "tried again at {now:?}, refused at {refused:?}");
                    }
                    joined += 1;
                }
            }
            for report in reports.iter().chain(&said) {
                match report {
                    Report::PassphraseRefused { .. } => {
                        prop_assert!(joined_since_refused, "said refused twice without a join between");
                        joined_since_refused = false;
                        refused_at = Some(now);
                    }
                    Report::Joined { ssid, management, .. } => {
                        prop_assert_eq!(ssid.as_slice(), b"home");
                        // Joined by SAE: never by a pre-shared key after.
                        sae_proven |= management.is_some_and(KeyManagement::is_sae);
                        joined_since_refused = true;
                        refused_at = None;
                    }
                    _ => {}
                }
            }
        }
        prop_assert!(joined >= 1);
    }
}

/// The address the card holds, as the address test follows it: its own,
/// the `n`th drawn at random, or a network's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Holds {
    Permanent,
    Random(u32),
    Network(Vec<u8>),
}

/// What may happen in the address test: a person's profile joined -- the
/// cafe's (WPA2), the airport's (open) or a hidden one's -- or none, a
/// passphrase given, an access point of one appearing or going, a scan's
/// results, a disconnection, a completion on an access point, the radio
/// switched, the next change the card's link made told, the supplicant
/// gone and attached to again, and time passing.
#[derive(Debug, Clone)]
enum Act {
    Join(u8),
    Leave,
    Given,
    Appears(u8),
    Goes(u8),
    Scanned,
    Disconnected,
    Completed(u8),
    Switched(bool),
    Told,
    Restart,
    Later(u64),
}

const SSIDS: [&[u8]; 3] = [b"cafe", b"airport", b"attic"];

fn act() -> impl Strategy<Value = Act> {
    let network = || 0_u8..3;
    proptest::prop_oneof![
        2 => network().prop_map(Act::Join),
        1 => proptest::strategy::Just(Act::Leave),
        1 => proptest::strategy::Just(Act::Given),
        2 => network().prop_map(Act::Appears),
        1 => network().prop_map(Act::Goes),
        2 => proptest::strategy::Just(Act::Scanned),
        1 => proptest::strategy::Just(Act::Disconnected),
        2 => network().prop_map(Act::Completed),
        1 => proptest::bool::ANY.prop_map(Act::Switched),
        4 => proptest::strategy::Just(Act::Told),
        1 => proptest::strategy::Just(Act::Restart),
        2 => (1_u64..90).prop_map(Act::Later),
    ]
}

/// The profile of network `n`: the cafe's with its passphrase, the
/// airport's open, the attic's hidden.
fn profile_of(n: u8) -> Profile {
    Profile {
        ssid: SSIDS[usize::from(n)].to_vec(),
        hidden: n == 2,
        declared: false,
        proven: Proven::Nothing,
        passphrase: (n != 1).then(|| secret("correct horse")),
        frequencies: Vec::new(),
    }
}

/// An access point of network `n`, seen.
fn point_of(station: &mut Station, n: u8) {
    let ssid = SSIDS[usize::from(n)];
    match n {
        1 => see(station, n, ssid, &[], false, -50),
        _ => see(station, n, ssid, &rsn(&[2], 0), true, -50),
    }
}

/// The station and the card's custody as the driver runs them; the card's
/// address and `wpa_supplicant`'s block followed as the driver sets them;
/// the link's going down and up for each address told the station when
/// the test says, as the reconciler tells it, later.
struct Card {
    station: Station,
    custody: Custody,
    holds: Holds,
    drawn: u32,
    /// The SSID of the block `wpa_supplicant` holds.
    block: Option<Vec<u8>>,
    /// A network left, and the draws before: a fresh random address owed.
    owed: Option<u32>,
    /// The link's changes not yet told: up or down.
    told: Vec<bool>,
    /// Whether the radio may have been taken for off: the test switched
    /// it, or let the grace pass with the link's changes untold.
    switched: bool,
    /// When the link was last taken down and up: its grace runs from then.
    readdressed: Duration,
}

impl Card {
    /// What the station asked made, each command after the address custody
    /// gives first, and a random one after: whenever a scan goes out the
    /// card holds a random address, never its own or a network's; a join
    /// goes out under its network's address; a random address is never set
    /// while `wpa_supplicant` holds a block it would join with it; a
    /// network left is followed by a fresh random address once the radio
    /// is on; and the card's own changes are never taken for the radio.
    fn made(&mut self, (commands, reports): Told, now: Duration) -> Result<(), String> {
        if reports.contains(&Report::Disabled) && !self.switched {
            return Err("the card's own link taken for the radio".to_owned());
        }
        for command in &commands {
            if let Some(address) = self.custody.before(command) {
                self.give(address, now)?;
            }
            self.custody.made(command);
            match command {
                Command::Scan(_) => {
                    if !matches!(self.holds, Holds::Random(_)) {
                        return Err(format!("a scan from {:?}", self.holds));
                    }
                }
                Command::Join(block) => {
                    if self.holds != Holds::Network(block.ssid().to_vec()) {
                        return Err(format!(
                            "a join of {:?} from {:?}",
                            block.ssid(),
                            self.holds
                        ));
                    }
                    self.block = Some(block.ssid().to_vec());
                    self.owed = None;
                }
                Command::Leave => {
                    self.block = None;
                    if matches!(self.holds, Holds::Network(_)) {
                        self.owed = Some(self.drawn);
                    }
                }
            }
        }
        if self.station.disabled() {
            self.custody.renew();
            return Ok(());
        }
        if let Some(address) = self.custody.settled() {
            self.give(address, now)?;
        }
        if self.holds == Holds::Permanent {
            return Err("the card's own address with the radio on".to_owned());
        }
        if let Some(before) = self.owed.take()
            && !matches!(self.holds, Holds::Random(drawn) if drawn > before)
        {
            return Err(format!("a network left, and then {:?}", self.holds));
        }
        Ok(())
    }

    fn give(&mut self, address: Address, now: Duration) -> Result<(), String> {
        let wanted = match &address {
            Address::Random => {
                if let Some(block) = &self.block {
                    return Err(format!("a random address with {block:?} held"));
                }
                self.drawn += 1;
                Holds::Random(self.drawn)
            }
            Address::Network(ssid) => Holds::Network(ssid.clone()),
        };
        if wanted != self.holds {
            self.holds = wanted;
            self.readdressed = now;
            self.station.readdressed(now);
            self.told.extend([false, true]);
        }
        self.custody.held(address);
        Ok(())
    }
}

proptest! {
    // Each case is up to sixty acts; three hundred cases reach every
    // phase with every act many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(300))]

    /// Verifies: REQ-NET-221, REQ-NET-222. Technique: property. Oracle: specification.
    #[test]
    fn whatever_is_joined_left_or_scanned_a_scan_is_never_from_the_card_s_address_or_a_network_s(
        acts in proptest::collection::vec(act(), 0..60),
    ) {
        let mut card = Card {
            station: Station::new(),
            custody: Custody::new(),
            holds: Holds::Permanent,
            drawn: 0,
            block: None,
            owed: None,
            told: Vec::new(),
            switched: false,
            readdressed: Duration::ZERO,
        };
        let mut now = at(0);
        let attached = card.station.attached(now);
        card.made(attached, now).map_err(proptest::test_runner::TestCaseError::fail)?;
        for act in acts {
            let asked = match act {
                Act::Join(n) => card.station.join(Some(profile_of(n)), now),
                Act::Leave => card.station.join(None, now),
                Act::Given => card.station.given(secret("another horse"), now),
                Act::Appears(n) => {
                    point_of(&mut card.station, n);
                    (Vec::new(), Vec::new())
                }
                Act::Goes(n) => card.station.heard(
                    &Event::BssRemoved { id: u32::from(n), bssid: bssid(n) },
                    now,
                ),
                Act::Scanned => card.station.heard(&Event::ScanResults, now),
                Act::Disconnected => card.station.heard(&disconnected(3, false), now),
                Act::Completed(n) => tell(&mut card.station, &Said::Completed(n, None), now),
                Act::Switched(up) => {
                    card.switched |= !up;
                    card.station.linked(up, now)
                }
                Act::Told => {
                    if card.told.is_empty() {
                        (Vec::new(), Vec::new())
                    } else {
                        let up = card.told.remove(0);
                        card.station.linked(up, now)
                    }
                }
                Act::Restart => {
                    // What the station asks with the supplicant gone is
                    // made by nobody: its blocks are gone with it.
                    card.station.heard(&Event::Terminating, now);
                    card.block = None;
                    card.custody.renew();
                    card.station.attached(now)
                }
                Act::Later(seconds) => {
                    now += at(seconds);
                    card.switched |=
                        !card.told.is_empty() && now >= card.readdressed + READDRESS_GRACE;
                    (Vec::new(), Vec::new())
                }
            };
            card.made(asked, now).map_err(proptest::test_runner::TestCaseError::fail)?;
            let ticked = card.station.tick(now);
            card.made(ticked, now).map_err(proptest::test_runner::TestCaseError::fail)?;
        }
    }
}
