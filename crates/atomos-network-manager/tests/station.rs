// SPDX-License-Identifier: Apache-2.0

//! A card's Wi-Fi station told what `wpa_supplicant` says, in every sequence
//! that matters: a network in range joined at once, one out of range
//! scanned for ever less often, a hidden one asked for by name; a
//! passphrase refused twice -- by the four-way handshake and by SAE --
//! said once and tried again only ever later, other failures and local
//! reasons not counted; a join unanswered left and looked for again; a
//! network joined by SAE never joined by a pre-shared key after; a
//! completion of an earlier block not taken for a join; a roam and a short
//! disconnection keeping the address, a long one losing the network; the
//! radio switched off and on; the supplicant gone and its interface made
//! again; a twin without a passphrase never joined, a network unjoinable
//! said once and looked for again; a flood of beacons bounded. And, over
//! any sequence, the promises that hold whatever `wpa_supplicant` and the
//! air say.

use std::time::Duration;

use atomos_network_manager::supplicant::Scan;
use atomos_network_manager::supplicant::event::Event;
use atomos_network_manager::supplicant::network::{KeyManagement, Passphrase, Protection};
use atomos_network_manager::supplicant::properties::{Bss, Interface, State};
use atomos_network_manager::wifi::address::{Address, Custody};
use atomos_network_manager::wifi::security::{Proven, Security, Unjoinable, Weakness};
use atomos_network_manager::wifi::station::{
    Command, JOIN_TIMEOUT, LONGEST_SCAN_INTERVAL, LOSS_GRACE, MOST_BSSS, Network, Profile,
    READDRESS_GRACE, RETRY, Report, SCAN_INTERVAL, Station,
};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use proptest::strategy::Strategy;

const IFACE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";

fn bss_path(n: u8) -> String {
    format!("{IFACE}/BSSs/{n}")
}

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

/// What a BSS of `ssid` at `frequency` and `signal` announces with
/// `elements`.
fn bss(n: u8, ssid: &[u8], elements: Vec<u8>, privacy: bool, signal: i16) -> Event {
    Event::BssAdded {
        path: IFACE.to_owned(),
        bss: bss_path(n),
        properties: Bss {
            bssid: Some([2, 0, 0, 0, 0, n]),
            ssid: Some(ssid.to_vec()),
            elements: Some(elements),
            privacy: Some(privacy),
            mode: Some("infrastructure".to_owned()),
            frequency: Some(2412 + 5 * u16::from(n)),
            signal: Some(signal),
        },
    }
}

/// A WPA2/WPA3 transition access point of `home`.
fn home(n: u8) -> Event {
    bss(n, b"home", rsn(&[2, 8], 0x80), true, -40 - i16::from(n))
}

fn state(state: State) -> Event {
    Event::Interface {
        path: IFACE.to_owned(),
        change: Interface {
            state: Some(state),
            ..Interface::default()
        },
    }
}

fn changed(change: Interface) -> Event {
    Event::Interface {
        path: IFACE.to_owned(),
        change,
    }
}

fn on(n: u8) -> Event {
    changed(Interface {
        state: Some(State::Completed),
        current_bss: Some(Some(bss_path(n))),
        ..Interface::default()
    })
}

/// Completed on BSS `n`, authenticated as `wpa_supplicant` words `mode`.
fn on_by(n: u8, mode: &str) -> Event {
    changed(Interface {
        state: Some(State::Completed),
        current_bss: Some(Some(bss_path(n))),
        current_auth_mode: Some(mode.to_owned()),
        ..Interface::default()
    })
}

fn scan_done() -> Event {
    Event::ScanDone {
        path: IFACE.to_owned(),
        success: true,
    }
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
fn hear(station: &mut Station, event: &Event, seconds: u64) -> (Vec<Command>, Vec<Report>) {
    station.heard(event, at(seconds))
}

/// One attempt that reaches the four-way handshake and ends with `reason`.
fn handshake_fails(station: &mut Station, reason: i32) -> (Vec<Command>, Vec<Report>) {
    for step in [
        State::Authenticating,
        State::Associating,
        State::Associated,
        State::FourWayHandshake,
    ] {
        assert_eq!(hear(station, &state(step), 1), (vec![], vec![]));
    }
    hear(
        station,
        &changed(Interface {
            state: Some(State::Disconnected),
            disconnect_reason: Some(reason),
            ..Interface::default()
        }),
        1,
    )
}

/// One attempt that SAE refuses with `status`.
fn sae_refused(station: &mut Station, status: i32) -> (Vec<Command>, Vec<Report>) {
    assert_eq!(
        hear(station, &state(State::Authenticating), 1),
        (vec![], vec![])
    );
    assert_eq!(
        hear(
            station,
            &changed(Interface {
                auth_status_code: Some(status),
                ..Interface::default()
            }),
            1
        ),
        (vec![], vec![])
    );
    hear(station, &state(State::Disconnected), 1)
}

/// The block a station asked to join, of its commands.
fn joined_block(commands: &[Command]) -> &atomos_network_manager::supplicant::network::Block {
    commands
        .iter()
        .find_map(|command| match command {
            Command::Join(block) => Some(block),
            _ => None,
        })
        .expect("a join")
}

/// A station that joined `home`'s first access point.
fn joined_home() -> Station {
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    hear(&mut station, &home(2), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    hear(&mut station, &state(State::Authenticating), 1);
    let (_, reports) = hear(&mut station, &on(1), 1);
    assert_eq!(reports.len(), 1);
    station
}

#[test]
fn a_network_in_range_is_joined_at_once_and_its_join_reported() {
    let mut station = Station::new();
    assert_eq!(hear(&mut station, &home(1), 0), (vec![], vec![]));
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(reports, []);
    assert_eq!(commands[0], Command::Leave);
    let block = joined_block(&commands);
    assert_eq!(block.ssid(), b"home");
    // A transition network: SAE alone.
    assert_eq!(block.key_management(), [KeyManagement::Sae]);
    assert_eq!(block.protection(), Protection::Required);
    assert_eq!(station.wake(), Some(JOIN_TIMEOUT));
    for step in [
        State::Authenticating,
        State::Associating,
        State::FourWayHandshake,
        State::GroupHandshake,
    ] {
        assert_eq!(hear(&mut station, &state(step), 1), (vec![], vec![]));
    }
    let (commands, reports) = hear(&mut station, &on_by(1, "SAE"), 2);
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
}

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
            hear(
                &mut station,
                &Event::ScanDone {
                    path: IFACE.to_owned(),
                    success: true
                },
                now.as_secs()
            ),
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
    hear(&mut station, &home(3), now.as_secs());
    let (commands, _) = hear(
        &mut station,
        &Event::ScanDone {
            path: IFACE.to_owned(),
            success: true,
        },
        now.as_secs(),
    );
    assert_eq!(joined_block(&commands).ssid(), b"home");
    assert_eq!(station.wake(), Some(now + JOIN_TIMEOUT));
}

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
    // Its beacon names nobody; the probe's answer names it.
    hear(&mut station, &bss(1, &[], rsn(&[8], 0xc0), true, -50), 1);
    assert_eq!(station.networks(), []);
    hear(
        &mut station,
        &Event::BssChanged {
            bss: bss_path(1),
            change: Bss {
                ssid: Some(b"home".to_vec()),
                ..Bss::default()
            },
        },
        2,
    );
    let (commands, _) = hear(
        &mut station,
        &Event::ScanDone {
            path: IFACE.to_owned(),
            success: true,
        },
        2,
    );
    let block = joined_block(&commands);
    assert!(block.hidden());
    assert_eq!(block.key_management(), [KeyManagement::Sae]);
    assert_eq!(block.protection(), Protection::Required);
}

#[test]
fn a_passphrase_the_handshake_refuses_twice_is_said_once_and_tried_again_ever_later() {
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 0);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    assert_eq!(handshake_fails(&mut station, 15), (vec![], vec![]));
    let (commands, reports) = handshake_fails(&mut station, -15);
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
    assert_eq!(handshake_fails(&mut station, 15), (vec![], vec![]));
    assert_eq!(hear(&mut station, &scan_done(), 5), (vec![], vec![]));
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
    for _ in 0..2 {
        let reason = Interface {
            state: Some(State::Disconnected),
            disconnect_reason: Some(15),
            ..Interface::default()
        };
        for step in [State::Authenticating, State::FourWayHandshake] {
            hear(&mut station, &state(step), later);
        }
        hear(&mut station, &changed(reason), later);
    }
    assert_eq!(station.wake(), Some(retry + RETRY.0 * 2));
    // A new passphrase is tried at once.
    let (commands, _) = station.given(secret("correct horse"), at(later + 1));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::WpaPsk]
    );
}

#[test]
fn the_wait_before_a_refused_passphrase_doubles_to_an_hour() {
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 0);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    let mut now = at(0);
    let mut waits = Vec::new();
    for _ in 0..9 {
        for _ in 0..2 {
            let second = now.as_secs();
            for step in [State::Authenticating, State::FourWayHandshake] {
                station.heard(&state(step), now);
            }
            hear(
                &mut station,
                &changed(Interface {
                    state: Some(State::Disconnected),
                    disconnect_reason: Some(15),
                    ..Interface::default()
                }),
                second,
            );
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

#[test]
fn a_refused_passphrase_is_not_tried_sooner_for_the_radio_or_the_supplicant() {
    // Found by the property below: the radio switched off and on after a
    // refusal joined again with the passphrase refused.
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 0);
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    handshake_fails(&mut station, 15);
    handshake_fails(&mut station, 15);
    hear(&mut station, &state(State::InterfaceDisabled), 2);
    let (commands, reports) = hear(&mut station, &state(State::Disconnected), 3);
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
    assert_eq!(station.wake(), Some(at(1) + RETRY.0));
    // The supplicant gone and its interface made again: still waiting.
    hear(&mut station, &Event::Owner(None), 4);
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 5);
    assert_eq!(station.attached(at(5)), (vec![], vec![]));
    assert_eq!(station.wake(), Some(at(1) + RETRY.0));
    let (commands, _) = station.tick(at(1) + RETRY.0);
    assert_eq!(joined_block(&commands).ssid(), b"home");
}

#[test]
fn a_password_sae_refuses_twice_is_said_once() {
    let mut station = Station::new();
    hear(
        &mut station,
        &bss(1, b"home", rsn(&[8], 0xc0), true, -40),
        0,
    );
    station.join(Some(home_profile(Some("wrong horse"))), at(0));
    assert_eq!(sae_refused(&mut station, 15), (vec![], vec![]));
    // As 2.10 says it: the commit accepted (0), then the confirm refused
    // (1) in one change with the state it ended in.
    hear(&mut station, &state(State::Authenticating), 1);
    let accepted = changed(Interface {
        auth_status_code: Some(0),
        ..Interface::default()
    });
    assert_eq!(hear(&mut station, &accepted, 1), (vec![], vec![]));
    let refused = changed(Interface {
        state: Some(State::Disconnected),
        auth_status_code: Some(1),
        ..Interface::default()
    });
    let (commands, reports) = hear(&mut station, &refused, 1);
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

#[test]
fn failures_that_prove_nothing_of_the_passphrase_reset_the_count() {
    let mut station = Station::new();
    hear(
        &mut station,
        &bss(1, b"home", rsn(&[2, 8], 0x80), true, -40),
        0,
    );
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    // Refused once, then a deauthentication for leaving (3), then refused
    // again: never two in a row.
    assert_eq!(handshake_fails(&mut station, 15), (vec![], vec![]));
    assert_eq!(handshake_fails(&mut station, 3), (vec![], vec![]));
    assert_eq!(handshake_fails(&mut station, 2), (vec![], vec![]));
    // A local inactivity (-4) is no refusal.
    assert_eq!(handshake_fails(&mut station, -4), (vec![], vec![]));
    assert_eq!(handshake_fails(&mut station, 15), (vec![], vec![]));
    // SAE refused for a group it does not take (77), or after association.
    assert_eq!(sae_refused(&mut station, 77), (vec![], vec![]));
    assert_eq!(sae_refused(&mut station, 15), (vec![], vec![]));
    for step in [State::Authenticating, State::Associating] {
        hear(&mut station, &state(step), 1);
    }
    hear(
        &mut station,
        &changed(Interface {
            auth_status_code: Some(15),
            ..Interface::default()
        }),
        1,
    );
    assert_eq!(
        hear(&mut station, &state(State::Disconnected), 1),
        (vec![], vec![])
    );
    // A handshake that ended without a reason told.
    for step in [State::Authenticating, State::FourWayHandshake] {
        hear(&mut station, &state(step), 1);
    }
    assert_eq!(
        hear(&mut station, &state(State::Scanning), 1),
        (vec![], vec![])
    );
    // An attempt that never started counts for nothing: neither a
    // refusal nor a reset of the one before.
    assert_eq!(handshake_fails(&mut station, 15), (vec![], vec![]));
    let unstarted = changed(Interface {
        state: Some(State::Disconnected),
        disconnect_reason: Some(15),
        ..Interface::default()
    });
    assert_eq!(hear(&mut station, &unstarted, 1), (vec![], vec![]));
    assert_eq!(
        hear(&mut station, &state(State::Scanning), 1),
        (vec![], vec![])
    );
    let (_, reports) = handshake_fails(&mut station, 15);
    assert_eq!(
        reports,
        [Report::PassphraseRefused {
            ssid: b"home".to_vec()
        }]
    );
}

#[test]
fn a_roam_keeps_the_network_and_its_address() {
    let mut station = joined_home();
    // `wpa_supplicant`'s own roam, through association and the handshake.
    for step in [State::Associating, State::FourWayHandshake] {
        assert_eq!(hear(&mut station, &state(step), 3), (vec![], vec![]));
    }
    let (commands, reports) = hear(&mut station, &on(2), 3);
    assert_eq!(commands, []);
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 2],
            frequency: 2422
        }]
    );
    // A fast transition says the new BSS while it stays completed.
    let (_, reports) = hear(
        &mut station,
        &changed(Interface {
            current_bss: Some(Some(bss_path(1))),
            ..Interface::default()
        }),
        4,
    );
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 1],
            frequency: 2417
        }]
    );
    // No BSS at all said without a state: nothing yet.
    let none = changed(Interface {
        current_bss: Some(None),
        ..Interface::default()
    });
    assert_eq!(hear(&mut station, &none, 4), (vec![], vec![]));
    // The same BSS said again is no roam; nor is a BSS the station never
    // heard of.
    assert_eq!(hear(&mut station, &on(1), 5), (vec![], vec![]));
    let (_, reports) = hear(&mut station, &on(9), 5);
    assert_eq!(reports, []);
}

#[test]
fn a_short_disconnection_keeps_the_address_and_a_long_one_loses_the_network() {
    let mut station = joined_home();
    assert_eq!(
        hear(&mut station, &state(State::Disconnected), 10),
        (vec![], vec![])
    );
    assert_eq!(station.wake(), Some(at(10) + LOSS_GRACE));
    hear(&mut station, &state(State::Associating), 12);
    let (_, reports) = hear(&mut station, &on(2), 13);
    assert_eq!(
        reports,
        [Report::Roamed {
            bssid: [2, 0, 0, 0, 0, 2],
            frequency: 2422
        }]
    );
    assert_eq!(station.wake(), None);
    // Disconnected and scanning in one change: lost past the grace.
    hear(&mut station, &state(State::Scanning), 20);
    assert_eq!(station.tick(at(34)), (vec![], vec![]));
    let (commands, reports) = station.tick(at(35));
    assert_eq!(reports, [Report::Lost]);
    // Left first: `wpa_supplicant` stops trying the block of before.
    assert_eq!(commands.first(), Some(&Command::Leave));
    // Looked for again: its access points are still known, so joined.
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Back within the grace after a disconnection whose BSS is unknown:
    // joined again, nothing to say of its access point.
    let mut station = joined_home();
    hear(&mut station, &state(State::Disconnected), 10);
    let (_, reports) = hear(&mut station, &on(7), 11);
    assert_eq!(reports, []);
}

#[test]
fn the_radio_switched_off_loses_the_network_and_on_again_joins_it() {
    let mut station = joined_home();
    let (commands, reports) = hear(&mut station, &state(State::InterfaceDisabled), 5);
    // The block left at once: `wpa_supplicant` would otherwise join it by
    // itself, under its network's address, once the radio is on again --
    // wherever the machine is by then.
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    assert!(station.disabled());
    assert_eq!(
        hear(&mut station, &state(State::InterfaceDisabled), 6),
        (vec![], vec![])
    );
    // Told a profile while off: kept for later.
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(7));
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
    let (commands, _) = hear(&mut station, &state(State::Disconnected), 8);
    assert_eq!(commands[0], Command::Leave);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    assert!(!station.disabled());
    // Off while searching says it once, without a loss, and leaves no
    // block, as none is held.
    let mut station = Station::new();
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (commands, reports) = hear(&mut station, &state(State::InterfaceDisabled), 1);
    assert_eq!((commands, reports), (vec![], vec![Report::Disabled]));
    // Off while joining leaves the block.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (commands, reports) = hear(&mut station, &state(State::InterfaceDisabled), 1);
    assert_eq!(
        (commands, reports),
        (vec![Command::Leave], vec![Report::Disabled])
    );
    // Off and on without a profile: nothing to do.
    let mut station = Station::new();
    hear(&mut station, &state(State::InterfaceDisabled), 1);
    assert_eq!(
        hear(&mut station, &state(State::Disconnected), 2),
        (vec![], vec![])
    );
}

#[test]
fn the_supplicant_gone_takes_the_network_and_what_it_knew() {
    let mut station = joined_home();
    let (_, reports) = hear(&mut station, &Event::Owner(None), 5);
    assert_eq!(reports, [Report::Lost]);
    assert!(station.bsss().is_empty());
    let mut station = joined_home();
    let (_, reports) = hear(
        &mut station,
        &Event::InterfaceRemoved {
            path: IFACE.to_owned(),
        },
        5,
    );
    assert_eq!(reports, [Report::Lost]);
    // Gone while off: still off.
    let mut station = Station::new();
    hear(&mut station, &state(State::InterfaceDisabled), 1);
    assert_eq!(hear(&mut station, &Event::Owner(None), 2), (vec![], vec![]));
    let (_, reports) = hear(&mut station, &state(State::InterfaceDisabled), 3);
    assert_eq!(reports, []);
}

#[test]
fn a_secret_asked_for_or_missing_is_asked_of_the_person() {
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    let (commands, reports) = station.join(Some(home_profile(None)), at(0));
    // Asked once, and the air searched on while the person answers.
    assert_eq!(commands, [Command::Leave, Command::Scan(Scan::default())]);
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    hear(&mut station, &scan_done(), 1);
    let (commands, reports) = station.tick(at(4));
    assert_eq!(commands, [Command::Scan(Scan::default())]);
    assert_eq!(reports, []);
    let (commands, _) = station.given(secret("correct horse"), at(1));
    assert_eq!(joined_block(&commands).ssid(), b"home");
    let request = Event::NetworkRequest {
        path: IFACE.to_owned(),
        network: format!("{IFACE}/Networks/0"),
        field: "PSK_PASSPHRASE".to_owned(),
    };
    let (commands, reports) = hear(&mut station, &request, 2);
    assert_eq!(commands, [Command::Leave]);
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    // Without a profile there is nobody to ask.
    let mut idle = Station::new();
    assert_eq!(hear(&mut idle, &request, 3), (vec![], vec![]));
    assert_eq!(idle.given(secret("correct horse"), at(3)), (vec![], vec![]));
    // A passphrase given while joined waits for the next join.
    let mut station = joined_home();
    assert_eq!(
        station.given(secret("another horse"), at(4)),
        (vec![], vec![])
    );
    // Asked for while joined: the network left, and lost.
    let (commands, reports) = hear(&mut station, &request, 5);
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

#[test]
fn a_twin_without_a_passphrase_is_never_joined_with_one() {
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", Vec::new(), false, -30), 0);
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

#[test]
fn a_network_unjoinable_is_said_once_and_looked_for_until_it_can_be_joined() {
    // A forged beacon whose elements cannot be read, seen first.
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", vec![48, 9, 1], true, -30), 0);
    let (commands, reports) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(commands, [Command::Leave, Command::Scan(Scan::default())]);
    assert_eq!(
        reports,
        [Report::Unjoinable {
            ssid: b"home".to_vec(),
            why: Unjoinable::Weak(Weakness::Unreadable)
        }]
    );
    // The scan ends with nothing new: nothing said again.
    assert_eq!(hear(&mut station, &scan_done(), 5), (vec![], vec![]));
    assert_eq!(station.wake(), Some(at(3)));
    // The real access point is found: joined.
    hear(&mut station, &home(2), 6);
    let (commands, _) = hear(&mut station, &scan_done(), 6);
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Sae]
    );
}

#[test]
fn a_join_unanswered_is_left_said_once_and_tried_again_after_a_scan() {
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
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
    let (commands, _) = hear(&mut station, &scan_done(), then);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Unanswered again: left, not said again.
    let (commands, reports) = station.tick(at(then) + JOIN_TIMEOUT);
    assert_eq!((commands, reports), (vec![Command::Leave], vec![]));
}

#[test]
fn a_network_joined_with_a_secret_is_never_joined_without_one_after() {
    // Joined by a pre-shared key: a secret proved, for the profile's keeper.
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(
        station.profile().expect("a profile").proven,
        Proven::Nothing
    );
    hear(&mut station, &on(1), 1);
    let kept = station.profile().expect("a profile").clone();
    assert_eq!(kept.proven, Proven::Secret);
    // Started again before the person logs in, the keyring locked: an open
    // twin beside it is not joined, the passphrase asked for.
    let mut station = Station::new();
    hear(&mut station, &bss(6, b"home", Vec::new(), false, -10), 0);
    let (commands, reports) = station.join(
        Some(Profile {
            passphrase: None,
            ..kept.clone()
        }),
        at(0),
    );
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::Join(_))),
        "{commands:?}"
    );
    assert_eq!(
        reports,
        [Report::PassphraseNeeded {
            ssid: b"home".to_vec()
        }]
    );
    // Joined by OWE: no secret asked, nothing proved.
    let mut station = Station::new();
    hear(
        &mut station,
        &bss(7, b"home", rsn(&[18], 0xc0), true, -40),
        0,
    );
    station.join(Some(home_profile(None)), at(0));
    hear(&mut station, &on_by(7, "OWE"), 1);
    assert_eq!(
        station.profile().expect("a profile").proven,
        Proven::Nothing
    );
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let late = changed(Interface {
        current_auth_mode: Some("WPA2-PSK".to_owned()),
        ..Interface::default()
    });
    hear(&mut station, &on(1), 1);
    hear(&mut station, &late, 1);
    assert_eq!(station.profile().expect("a profile").proven, Proven::Secret);
}

#[test]
fn a_card_disabled_for_its_address_is_no_radio_switched_off() {
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    assert_eq!(
        hear(&mut station, &state(State::InterfaceDisabled), 1),
        (vec![], vec![])
    );
    assert_eq!(
        hear(&mut station, &state(State::Disconnected), 1),
        (vec![], vec![])
    );
    let (_, reports) = hear(&mut station, &on(1), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    // Within the grace, a second disabling -- the link cycled for another
    // address, heard late -- is no radio either; past it, one is.
    let (_, reports) = hear(&mut station, &state(State::InterfaceDisabled), 3);
    assert_eq!(reports, []);
    hear(&mut station, &on(1), 3);
    let past = READDRESS_GRACE.as_secs();
    let (_, reports) = hear(&mut station, &state(State::InterfaceDisabled), past);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    // The radio switched off while the card was down for its address: found
    // once the grace is past, the block left, and joined again once it is
    // on.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    assert_eq!(station.wake(), Some(READDRESS_GRACE));
    hear(&mut station, &state(State::InterfaceDisabled), 1);
    let early = READDRESS_GRACE.checked_sub(at(1)).expect("a moment before");
    assert_eq!(station.tick(early), (vec![], vec![]));
    assert_eq!(
        station.tick(READDRESS_GRACE),
        (vec![Command::Leave], vec![Report::Disabled])
    );
    assert_eq!(station.wake(), None);
    let (commands, _) = hear(&mut station, &state(State::Disconnected), 40);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Readdressed, and 2.10 read the link up again before it read it down
    // (it then passes over the down): no disabling comes, and the next one
    // past the grace is the radio.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    hear(&mut station, &state(State::Associating), 1);
    let (_, reports) = hear(&mut station, &on(1), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    assert_eq!(station.tick(READDRESS_GRACE), (vec![], vec![]));
    let (_, reports) = hear(&mut station, &state(State::InterfaceDisabled), past);
    assert_eq!(reports, [Report::Lost, Report::Disabled]);
    // Readdressed, and a profile told anew before the link's cycle is
    // heard -- the driver made, then told its profile at once --: the
    // disabling is the address's still, the join goes on.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.readdressed(at(0));
    station.join(Some(home_profile(Some("correct horse"))), at(1));
    assert_eq!(
        hear(&mut station, &state(State::InterfaceDisabled), 1),
        (vec![], vec![])
    );
    hear(&mut station, &state(State::Disconnected), 1);
    let (_, reports) = hear(&mut station, &on(1), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    // The supplicant gone: what it held went, the grace with it, and the
    // next disabling is the radio.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(0));
    hear(&mut station, &Event::Owner(None), 1);
    hear(&mut station, &home(1), 1);
    station.attached(at(1));
    let (_, reports) = hear(&mut station, &state(State::InterfaceDisabled), 2);
    assert_eq!(reports, [Report::Disabled]);
    // Not readdressed: a disabling while joining is the radio at once.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    let (_, reports) = hear(&mut station, &state(State::InterfaceDisabled), 1);
    assert_eq!(reports, [Report::Disabled]);
}

#[test]
fn a_card_readdressed_while_searching_or_idle_goes_on_as_it_was() {
    // Readdressed while searching -- a random address after a network was
    // left --: the disabling for it is no radio, and the search goes on;
    // the grace past with the interface enabled again changes nothing.
    let mut station = Station::new();
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    station.readdressed(at(1));
    assert_eq!(station.wake(), Some(SCAN_INTERVAL.0));
    assert_eq!(
        hear(&mut station, &state(State::InterfaceDisabled), 1),
        (vec![], vec![])
    );
    assert!(!station.disabled());
    assert_eq!(
        hear(&mut station, &state(State::Disconnected), 1),
        (vec![], vec![])
    );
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

#[test]
fn a_passphrase_given_while_joining_leaves_the_join_first() {
    // Joining, and a passphrase given: the block left before anything else
    // -- `wpa_supplicant` would otherwise go on with it under whatever
    // address the card is given next --, then joined anew.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("wrong horse!"))), at(0));
    let (commands, _) = station.given(secret("correct horse"), at(1));
    assert_eq!(commands[0], Command::Leave);
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Its access point gone meanwhile: left, and scanned for.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("wrong horse!"))), at(0));
    let gone = Event::BssRemoved {
        path: IFACE.to_owned(),
        bss: bss_path(1),
    };
    hear(&mut station, &gone, 1);
    let (commands, _) = station.given(secret("correct horse"), at(1));
    assert!(
        matches!(commands.as_slice(), [Command::Leave, Command::Scan(_)]),
        "{commands:?}"
    );
}

#[test]
fn a_beacon_forged_as_protected_proves_no_secret_of_an_open_network() {
    // An open network, joined by an open block; its access point's beacon
    // forged meanwhile to announce WPA2. What the block was proves nothing
    // of a secret: the open network stays joinable without one.
    let mut station = Station::new();
    hear(&mut station, &bss(6, b"home", Vec::new(), false, -40), 0);
    let (commands, _) = station.join(Some(home_profile(None)), at(0));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::None]
    );
    hear(&mut station, &bss(6, b"home", rsn(&[2], 0), true, -40), 1);
    let (_, reports) = hear(&mut station, &on_by(6, "NONE"), 1);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { .. }]),
        "{reports:?}"
    );
    assert_eq!(
        station.profile().expect("a profile").proven,
        Proven::Nothing
    );
}

#[test]
fn a_join_wpa_supplicant_retries_by_itself_is_still_left_at_its_deadline() {
    // An access point that refuses every association (status 17, too many
    // stations): `wpa_supplicant` tries again every ten seconds by itself,
    // each try failing quickly. The join asked is left at its deadline all
    // the same.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    for second in [5, 15, 25] {
        hear(&mut station, &state(State::Associating), second);
        let refused = changed(Interface {
            state: Some(State::Disconnected),
            disconnect_reason: Some(17),
            ..Interface::default()
        });
        assert_eq!(hear(&mut station, &refused, second), (vec![], vec![]));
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

#[test]
fn a_network_joined_by_sae_is_never_joined_by_a_pre_shared_key_after() {
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    assert_eq!(station.profile(), None);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_ne!(station.profile().expect("a profile").proven, Proven::Sae);
    hear(&mut station, &on_by(1, "SAE"), 1);
    // Proved, for the profile's keeper to keep.
    assert_eq!(station.profile().expect("a profile").proven, Proven::Sae);
    // The real access point gone; a twin offering a pre-shared key alone.
    hear(
        &mut station,
        &Event::BssRemoved {
            path: IFACE.to_owned(),
            bss: bss_path(1),
        },
        2,
    );
    hear(&mut station, &bss(5, b"home", rsn(&[2], 0), true, -20), 2);
    hear(&mut station, &state(State::Disconnected), 2);
    let (commands, reports) = station.tick(at(2) + LOSS_GRACE);
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::Join(_))),
        "{commands:?}"
    );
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
    // Told so after the completion, in a change of its own: the same.
    let mut station = Station::new();
    hear(
        &mut station,
        &bss(1, b"home", rsn(&[2, 8], 0x80), true, -40),
        0,
    );
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    hear(&mut station, &on(1), 1);
    hear(
        &mut station,
        &changed(Interface {
            current_auth_mode: Some("FT-SAE".to_owned()),
            ..Interface::default()
        }),
        1,
    );
    hear(
        &mut station,
        &Event::BssRemoved {
            path: IFACE.to_owned(),
            bss: bss_path(1),
        },
        2,
    );
    hear(&mut station, &bss(5, b"home", rsn(&[2], 0), true, -20), 2);
    hear(&mut station, &state(State::Disconnected), 2);
    let (commands, _) = station.tick(at(2) + LOSS_GRACE);
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::Join(_))),
        "{commands:?}"
    );
    // Joined by a pre-shared key: nothing proved.
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", rsn(&[2], 0), true, -40), 0);
    station.join(Some(home_profile(Some("correct horse"))), at(0));
    hear(&mut station, &on_by(1, "WPA2-PSK"), 1);
    assert_ne!(station.profile().expect("a profile").proven, Proven::Sae);
    hear(&mut station, &state(State::Disconnected), 2);
    let (commands, _) = station.tick(at(2) + LOSS_GRACE);
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::WpaPsk]
    );
}

#[test]
fn a_completion_on_another_network_s_access_point_is_no_join() {
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    hear(
        &mut station,
        &bss(3, b"cafe", rsn(&[8], 0xc0), true, -30),
        0,
    );
    let mut cafe = home_profile(Some("correct horse"));
    cafe.ssid = b"cafe".to_vec();
    station.join(Some(cafe), at(0));
    // `home`'s completion, from the block before, said late.
    assert_eq!(hear(&mut station, &on(1), 1), (vec![], vec![]));
    // An access point never heard of: no join either.
    assert_eq!(hear(&mut station, &on(8), 1), (vec![], vec![]));
    assert_eq!(station.wake(), Some(JOIN_TIMEOUT));
    let (_, reports) = hear(&mut station, &on(3), 2);
    assert!(
        matches!(reports.as_slice(), [Report::Joined { ssid, .. }] if ssid == b"cafe"),
        "{reports:?}"
    );
}

#[test]
fn a_completion_on_a_twin_the_block_cannot_join_is_no_join() {
    // A completion said without its authentication mode, on an access
    // point of the same name the block of SAE alone cannot have joined:
    // open, or WPA-Enterprise. Late, from a block of before.
    let mut station = Station::new();
    hear(&mut station, &home(1), 0);
    hear(&mut station, &bss(6, b"home", Vec::new(), false, -10), 0);
    hear(&mut station, &bss(9, b"home", rsn(&[1], 0), true, -10), 0);
    let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Sae]
    );
    assert_eq!(hear(&mut station, &on(6), 1), (vec![], vec![]));
    assert_eq!(hear(&mut station, &on(9), 1), (vec![], vec![]));
    let (_, reports) = hear(&mut station, &on(1), 2);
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

#[test]
fn an_access_point_not_in_infrastructure_mode_is_not_known() {
    let mut station = Station::new();
    let Event::BssAdded {
        path,
        bss,
        mut properties,
    } = bss(1, b"home", rsn(&[8], 0xc0), true, -40)
    else {
        panic!("a BSS");
    };
    properties.mode = Some("ad-hoc".to_owned());
    hear(
        &mut station,
        &Event::BssAdded {
            path,
            bss,
            properties,
        },
        0,
    );
    assert!(station.bsss().is_empty());
    let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), at(0));
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::Join(_))),
        "{commands:?}"
    );
}

#[test]
fn an_interface_made_again_looks_for_the_profile_s_network() {
    let mut station = joined_home();
    hear(&mut station, &Event::Owner(None), 5);
    hear(&mut station, &home(1), 6);
    let (commands, _) = station.attached(at(6));
    assert_eq!(joined_block(&commands).ssid(), b"home");
    // Made again while joining: nothing new to look for.
    assert_eq!(station.attached(at(7)), (vec![], vec![]));
    // Made again while off: off.
    let mut station = Station::new();
    hear(&mut station, &state(State::InterfaceDisabled), 1);
    assert_eq!(station.attached(at(2)), (vec![], vec![]));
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
    hear(&mut station, &home(1), 0);
    hear(&mut station, &home(2), 0);
    hear(&mut station, &bss(3, b"cafe", Vec::new(), false, -30), 0);
    hear(
        &mut station,
        &bss(4, &[0, 0, 0], rsn(&[8], 0), true, -20),
        0,
    );
    hear(&mut station, &bss(5, b"old", Vec::new(), true, -60), 0);
    hear(&mut station, &bss(6, b"zed", Vec::new(), false, -60), 0);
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
    hear(
        &mut station,
        &Event::BssChanged {
            bss: bss_path(2),
            change: Bss {
                signal: Some(-10),
                ..Bss::default()
            },
        },
        1,
    );
    assert_eq!(station.networks()[0].ssid, b"home");
    assert_eq!(station.networks()[0].frequency, 2422);
    hear(
        &mut station,
        &Event::BssRemoved {
            path: IFACE.to_owned(),
            bss: bss_path(3),
        },
        2,
    );
    assert!(
        !station
            .networks()
            .iter()
            .any(|network| network.ssid == b"cafe")
    );
    // A change of a BSS never heard of is passed over.
    hear(
        &mut station,
        &Event::BssChanged {
            bss: bss_path(99),
            change: Bss::default(),
        },
        3,
    );
    assert_eq!(station.bsss().len(), 5);
}

#[test]
fn a_flood_of_beacons_is_bounded() {
    let mut station = Station::default();
    for n in 0..=MOST_BSSS {
        let event = Event::BssAdded {
            path: IFACE.to_owned(),
            bss: format!("{IFACE}/BSSs/{n}"),
            properties: Bss {
                ssid: Some(b"flood".to_vec()),
                ..Bss::default()
            },
        };
        hear(&mut station, &event, 0);
    }
    assert_eq!(station.bsss().len(), MOST_BSSS);
    // One known already is still heard.
    let again = Event::BssAdded {
        path: IFACE.to_owned(),
        bss: format!("{IFACE}/BSSs/0"),
        properties: Bss {
            signal: Some(-1),
            ..Bss::default()
        },
    };
    hear(&mut station, &again, 0);
    assert_eq!(station.bsss()[&format!("{IFACE}/BSSs/0")].signal, -1);
}

#[test]
fn an_open_or_owe_network_is_joined_without_a_secret() {
    let mut station = Station::new();
    hear(&mut station, &bss(1, b"home", Vec::new(), false, -30), 0);
    let (commands, _) = station.join(Some(home_profile(None)), at(0));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::None]
    );
    hear(
        &mut station,
        &bss(2, b"home", rsn(&[18], 0xc0), true, -20),
        1,
    );
    let (commands, _) = station.join(Some(home_profile(None)), at(1));
    assert_eq!(
        joined_block(&commands).key_management(),
        [KeyManagement::Owe]
    );
    let (_, reports) = hear(&mut station, &on(2), 2);
    let [Report::Joined { security, .. }] = reports.as_slice() else {
        panic!("a join: {reports:?}");
    };
    assert_eq!(*security, Security::Owe);
}

/// A state change with a reason and a status, as `wpa_supplicant` may say it.
fn arbitrary_change() -> impl Strategy<Value = Event> {
    let states = proptest::sample::select(State::ALL.to_vec());
    (
        proptest::option::of(states),
        proptest::option::of(proptest::sample::select(vec![
            i32::MIN,
            -15,
            -4,
            -3,
            0,
            2,
            3,
            15,
            i32::MAX,
        ])),
        proptest::option::of(proptest::sample::select(vec![i32::MIN, 0, 1, 15, 77])),
        proptest::option::of(proptest::sample::select(vec![1_u8, 2, 6, 7, 8, 9])),
        proptest::option::of(proptest::sample::select(vec![
            "SAE", "FT-SAE", "WPA2-PSK", "FT-PSK", "OWE", "NONE", "WPA-EAP",
        ])),
    )
        .prop_map(|(state, reason, status, bss, mode)| {
            changed(Interface {
                state,
                disconnect_reason: reason,
                auth_status_code: status,
                current_bss: bss.map(|n| Some(bss_path(n))),
                current_auth_mode: mode.map(str::to_owned),
                ..Interface::default()
            })
        })
}

/// What may happen next: a change, twins of `home` appearing -- open (6),
/// OWE (7) and a pre-shared key alone (8) --, its access points going, a
/// request for a secret, the passphrase given anew -- what leaves both the
/// wait for a passphrase and the wait after a refused one --, the
/// supplicant gone and back, and time passing.
#[derive(Debug, Clone)]
enum Happening {
    Change(Event),
    Appears(u8),
    Goes(u8),
    Request,
    Given,
    Restart,
    Later(u64),
}

fn arbitrary_happening() -> impl Strategy<Value = Happening> {
    proptest::prop_oneof![
        6 => arbitrary_change().prop_map(Happening::Change),
        1 => proptest::sample::select(vec![6_u8, 7, 8]).prop_map(Happening::Appears),
        1 => proptest::sample::select(vec![1_u8, 2]).prop_map(Happening::Goes),
        1 => proptest::strategy::Just(Happening::Request),
        1 => proptest::strategy::Just(Happening::Given),
        1 => proptest::strategy::Just(Happening::Restart),
        1 => (1_u64..200).prop_map(Happening::Later),
    ]
}

/// The twin `n` of `home`.
fn twin(n: u8) -> Event {
    match n {
        6 => bss(n, b"home", Vec::new(), false, -10),
        7 => bss(n, b"home", rsn(&[18], 0xc0), true, -10),
        _ => bss(n, b"home", rsn(&[2], 0), true, -10),
    }
}

proptest! {
    // Each case is a sequence of up to eighty happenings; two hundred
    // cases reach every pair of states with every reason many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(200))]

    #[test]
    fn whatever_wpa_supplicant_and_the_air_say_a_passphrase_is_never_given_away(
        happenings in proptest::collection::vec(arbitrary_happening(), 0..80),
    ) {
        let mut station = Station::new();
        hear(&mut station, &home(1), 0);
        hear(&mut station, &home(2), 0);
        let mut now = at(0);
        let (commands, _) = station.join(Some(home_profile(Some("correct horse"))), now);
        let mut joins = usize::from(commands.iter().any(|command| matches!(command, Command::Join(_))));
        let mut sae_in_range = true;
        let mut refused_at: Option<Duration> = None;
        let mut joined_since_refused = true;
        let mut sae_proven = false;
        for happening in happenings {
            let (commands, reports) = match happening {
                Happening::Change(change) => station.heard(&change, now),
                Happening::Appears(n) => station.heard(&twin(n), now),
                Happening::Goes(n) => {
                    let gone = Event::BssRemoved { path: IFACE.to_owned(), bss: bss_path(n) };
                    let answered = station.heard(&gone, now);
                    sae_in_range = station.bsss().contains_key(&bss_path(1))
                        || station.bsss().contains_key(&bss_path(2));
                    answered
                }
                Happening::Request => station.heard(
                    &Event::NetworkRequest {
                        path: IFACE.to_owned(),
                        network: format!("{IFACE}/Networks/0"),
                        field: "PSK_PASSPHRASE".to_owned(),
                    },
                    now,
                ),
                Happening::Given => {
                    // Given anew, it is tried at once -- no wait after a
                    // refusal -- and a refusal of it is said again.
                    refused_at = None;
                    joined_since_refused = true;
                    station.given(secret("correct horse"), now)
                }
                Happening::Restart => {
                    station.heard(&Event::Owner(None), now);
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
                    joins += 1;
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
        prop_assert!(joins >= 1);
    }
}

/// The address the card holds, as the address test follows it: its own,
/// the `n`th drawn at random, or a network's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    Permanent,
    Random(u32),
    Network(Vec<u8>),
}

/// What may happen in the address test: a person's profile joined -- the
/// cafe's (WPA2), the airport's (open) or a hidden one's -- or none, a
/// passphrase given, an access point of one appearing or going, a scan
/// done, `wpa_supplicant`'s state, a completion on an access point, the
/// next change the card's link made heard, the supplicant gone and back,
/// and time passing.
#[derive(Debug, Clone)]
enum Act {
    Join(u8),
    Leave,
    Given,
    Appears(u8),
    Goes(u8),
    Scanned,
    Entered(State),
    Completed(u8),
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
        2 => proptest::sample::select(State::ALL.to_vec()).prop_map(Act::Entered),
        2 => network().prop_map(Act::Completed),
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

/// An access point of network `n`.
fn point_of(n: u8) -> Event {
    let ssid = SSIDS[usize::from(n)];
    match n {
        1 => bss(n, ssid, Vec::new(), false, -50),
        _ => bss(n, ssid, rsn(&[2], 0), true, -50),
    }
}

/// The station and the card's custody as the driver runs them; the card's
/// address and `wpa_supplicant`'s block followed as the driver sets them;
/// the link's going down and up for each address told the station when
/// the test says, as `wpa_supplicant` tells it, later.
struct Card {
    station: Station,
    custody: Custody,
    held: Held,
    drawn: u32,
    /// The SSID of the block `wpa_supplicant` holds.
    block: Option<Vec<u8>>,
    /// A network left, and the draws before: a fresh random address owed.
    owed: Option<u32>,
    /// The link's changes not yet heard.
    told: Vec<Event>,
    /// Whether the radio may have been taken for off: the test switched
    /// it, or let the grace pass with the link's changes unheard.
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
    fn made(
        &mut self,
        (commands, reports): (Vec<Command>, Vec<Report>),
        now: Duration,
    ) -> Result<(), String> {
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
                    if !matches!(self.held, Held::Random(_)) {
                        return Err(format!("a scan from {:?}", self.held));
                    }
                }
                Command::Join(block) => {
                    if self.held != Held::Network(block.ssid().to_vec()) {
                        return Err(format!("a join of {:?} from {:?}", block.ssid(), self.held));
                    }
                    self.block = Some(block.ssid().to_vec());
                    self.owed = None;
                }
                Command::Leave => {
                    self.block = None;
                    if matches!(self.held, Held::Network(_)) {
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
        if self.held == Held::Permanent {
            return Err("the card's own address with the radio on".to_owned());
        }
        if let Some(before) = self.owed.take()
            && !matches!(self.held, Held::Random(drawn) if drawn > before)
        {
            return Err(format!("a network left, and then {:?}", self.held));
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
                Held::Random(self.drawn)
            }
            Address::Network(ssid) => Held::Network(ssid.clone()),
        };
        if wanted != self.held {
            self.held = wanted;
            self.readdressed = now;
            self.station.readdressed(now);
            self.told.push(state(State::InterfaceDisabled));
            self.told.push(state(State::Disconnected));
        }
        self.custody.held(address);
        Ok(())
    }
}

proptest! {
    // Each case is up to sixty acts; three hundred cases reach every
    // phase with every act many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(300))]

    #[test]
    fn whatever_is_joined_left_or_scanned_a_scan_is_never_from_the_card_s_address_or_a_network_s(
        acts in proptest::collection::vec(act(), 0..60),
    ) {
        let mut card = Card {
            station: Station::new(),
            custody: Custody::new(),
            held: Held::Permanent,
            drawn: 0,
            block: None,
            owed: None,
            told: Vec::new(),
            switched: false,
            readdressed: Duration::ZERO,
        };
        let mut now = at(0);
        let attached = card.station.heard(&state(State::Disconnected), now);
        card.made(attached, now).map_err(proptest::test_runner::TestCaseError::fail)?;
        for act in acts {
            let asked = match act {
                Act::Join(n) => card.station.join(Some(profile_of(n)), now),
                Act::Leave => card.station.join(None, now),
                Act::Given => card.station.given(secret("another horse"), now),
                Act::Appears(n) => card.station.heard(&point_of(n), now),
                Act::Goes(n) => card.station.heard(
                    &Event::BssRemoved { path: IFACE.to_owned(), bss: bss_path(n) },
                    now,
                ),
                Act::Scanned => card.station.heard(&scan_done(), now),
                Act::Entered(entered) => {
                    card.switched |= entered == State::InterfaceDisabled;
                    card.station.heard(&state(entered), now)
                }
                Act::Completed(n) => card.station.heard(&on(n), now),
                Act::Told => {
                    if card.told.is_empty() {
                        (Vec::new(), Vec::new())
                    } else {
                        let event = card.told.remove(0);
                        card.station.heard(&event, now)
                    }
                }
                Act::Restart => {
                    // What the station asks with the supplicant gone is
                    // made by nobody: the interface, its blocks and the
                    // link's changes not yet told are gone with it.
                    card.station.heard(&Event::Owner(None), now);
                    card.told.clear();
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
