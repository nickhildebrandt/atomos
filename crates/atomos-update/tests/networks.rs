// SPDX-License-Identifier: Apache-2.0

//! The boot's check of a version's own networks (`atomos-update networks
//! held`), asked of a NetworkManager of the test's own on a system bus of
//! the test's own: a connection that holds NetworkManager's name, answers
//! the calls the check makes as NetworkManager does -- a profile by its
//! uuid, a device by its interface, a device's properties -- and says each
//! device's change of state, and each device made, as NetworkManager's
//! signals. Each verdict the check gives is one test, the journal it says
//! it to read whole; no machine's bus and no NetworkManager anywhere near.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::specified::{
    ACCESS_DENIED, PROPERTIES, UNKNOWN_METHOD, UNKNOWN_OBJECT, UNKNOWN_PROPERTY,
};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::{Bus, Client, Configuration, Scripted, Service, answer, refusal};
use atomos_update::networks::{self, Configuration as Reason};

/// NetworkManager's name, its manager's interface and a device's.
const NETWORK_MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.NetworkManager");
const DEVICE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.Device",
);

/// NetworkManager's refusals of a profile and of a device it has not.
const INVALID_CONNECTION: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.Settings.InvalidConnection",
);
const UNKNOWN_DEVICE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.UnknownDevice",
);

/// The profiles' uuids, as the image's keyfiles have them.
const LAN: &str = "5d0b6a4e-1f3c-5a2b-9c8d-0e1f2a3b4c5d";
const UPLINK: &str = "5d0b6a4e-1f3c-5a2b-9c8d-aabbccddeeff";

/// A device of the test's NetworkManager: its object, its kind, its state
/// and reason as asked, and the changes it says once its state was asked,
/// each a state and its reason.
#[derive(Debug, Clone)]
struct Device {
    path: String,
    kind: u32,
    state: (u32, u32),
    then: Vec<(u32, u32)>,
}

/// What the test's NetworkManager holds: the profiles it loaded, by uuid;
/// its devices, by interface; and the devices it makes as it is asked for
/// one it has not, by interface.
#[derive(Debug, Clone, Default)]
struct Held {
    profiles: Vec<&'static str>,
    devices: BTreeMap<&'static str, Device>,
    made_late: BTreeMap<&'static str, Device>,
}

/// A device at `/org/freedesktop/NetworkManager/Devices/<number>`, wired,
/// in `state` for `reason`, saying `then` after.
fn wired(number: u32, state: (u32, u32), then: &[(u32, u32)]) -> Device {
    Device {
        path: format!("/org/freedesktop/NetworkManager/Devices/{number}"),
        kind: 1,
        state,
        then: then.to_vec(),
    }
}

/// The test's NetworkManager on `bus`, holding `held`.
fn network_manager(bus: &Bus, held: Held) -> Service {
    let held = Arc::new(Mutex::new(held));
    Service::start(bus, &[NETWORK_MANAGER], move |call| {
        let mut held = held.lock().expect("held");
        network_manager_answered(&mut held, call)
    })
}

/// `call` answered as NetworkManager holding `held` answers it, with what
/// it says before the answer.
fn network_manager_answered(held: &mut Held, call: &Message) -> Vec<Message> {
    let member = call.member().map_or_default(ToString::to_string);
    let body = call.body().unwrap_or_default().to_vec();
    let text = |at: usize| {
        body.get(at)
            .and_then(Value::string)
            .unwrap_or_default()
            .to_owned()
    };
    match member.as_str() {
        "GetConnectionByUuid" => {
            if held.profiles.contains(&text(0).as_str()) {
                vec![answer(
                    call,
                    vec![path("/org/freedesktop/NetworkManager/Settings/1")],
                )]
            } else {
                vec![refusal(
                    call,
                    INVALID_CONNECTION,
                    "No connection with the UUID was found.",
                )]
            }
        }
        "GetDeviceByIpIface" => {
            let interface = text(0);
            if let Some(device) = held.devices.get(interface.as_str()) {
                return vec![answer(call, vec![path(&device.path)])];
            }
            // Made as it was asked for: said by its signal, before the
            // refusal.
            let mut out = Vec::new();
            if let Some((name, device)) = held
                .made_late
                .iter()
                .find(|(name, _)| **name == interface)
                .map(|(name, device)| (*name, device.clone()))
            {
                held.made_late.remove(name);
                held.devices.insert(name, device.clone());
                out.push(signal(
                    "/org/freedesktop/NetworkManager",
                    NETWORK_MANAGER,
                    "DeviceAdded",
                    vec![path(&device.path)],
                ));
            }
            out.push(refusal(
                call,
                UNKNOWN_DEVICE,
                "No device found for the requested iface.",
            ));
            out
        }
        "Get" => property(held, call, &text(1)),
        _ => vec![refusal(
            call,
            UNKNOWN_METHOD,
            "not a method the test's NetworkManager has",
        )],
    }
}

/// The device property `name` asked by `call`, answered as NetworkManager
/// holding `held` answers it -- and, where it is a device's state, the
/// changes the device says after it.
fn property(held: &Held, call: &Message, name: &str) -> Vec<Message> {
    let device_path = call.path().map_or_default(ToString::to_string);
    let Some((interface, device)) = held
        .devices
        .iter()
        .find(|(_, device)| device.path == device_path)
        .map(|(interface, device)| (*interface, device.clone()))
    else {
        return vec![refusal(call, UNKNOWN_OBJECT, "no such object")];
    };
    let value = match name {
        "DeviceType" => Value::Uint32(device.kind),
        "Interface" => Value::String(interface.to_owned()),
        "StateReason" => Value::Struct(vec![
            Value::Uint32(device.state.0),
            Value::Uint32(device.state.1),
        ]),
        other => {
            return vec![refusal(call, UNKNOWN_PROPERTY, other)];
        }
    };
    let mut out: Vec<Message> = Vec::new();
    if name == "StateReason" {
        let mut old = device.state.0;
        for (state, reason) in &device.then {
            out.push(signal(
                &device.path,
                DEVICE,
                "StateChanged",
                vec![
                    Value::Uint32(*state),
                    Value::Uint32(old),
                    Value::Uint32(*reason),
                ],
            ));
            old = *state;
        }
    }
    out.insert(0, answer(call, vec![Value::Variant(Box::new(value))]));
    out
}

/// An object path.
fn path(path: &str) -> Value {
    Value::ObjectPath(ObjectPath::read(path).expect("a path"))
}

/// A signal of NetworkManager's.
fn signal(path: &str, interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
    Message::signal(path, interface, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}

/// The bus, of the test's own, named after `topic`: its policy lets the
/// test alone own NetworkManager's name, as an image's lets NetworkManager.
fn bus(topic: &str) -> Bus {
    Bus::configured(
        topic,
        Configuration::system().owning(NETWORK_MANAGER.word()),
    )
}

/// The check run for `words` against a NetworkManager holding `held`,
/// with `patience`: what it exits with, and what it said.
fn checked(topic: &str, words: &str, held: Held, patience: Duration) -> (u8, String) {
    let bus = bus(topic);
    let mut standing = network_manager(&bus, held);
    let mut journal = Vec::new();
    let code = networks::held(words, bus.address(), patience, &mut journal);
    standing.stop();
    (code, String::from_utf8(journal).expect("text"))
}

/// Both networks, as the saved machine's administration and update
/// networks are named.
fn both() -> String {
    format!("lan:{LAN},uplink:{UPLINK}")
}

/// Verifies: REQ-UPDATE-247. Technique: state-transition. Oracle: specification.
#[test]
fn a_network_brought_up_or_coming_up_is_no_fault() {
    // `lan` activated once its state was asked, as its signals say: the
    // check ends there, well within its bound.
    let held = Held {
        profiles: vec![LAN],
        devices: BTreeMap::from([("lan", wired(2, (30, 0), &[(40, 0), (70, 0), (100, 0)]))]),
        ..Held::default()
    };
    let (code, journal) = checked(
        "up",
        &format!("lan:{LAN}"),
        held,
        Timeout::Answer.duration(),
    );
    assert_eq!(code, 0, "{journal}");
    assert!(
        journal.contains(
            "<6>[update-network-up] NetworkManager brought up lan's profile on its \
             card\n"
        ),
        "{journal}"
    );
    // `uplink` waiting for its DHCP answer (`ip-config`, 70) when the
    // bound ends -- at once, judged as it was first asked.
    let held = Held {
        profiles: vec![UPLINK],
        devices: BTreeMap::from([("uplink", wired(3, (70, 0), &[]))]),
        ..Held::default()
    };
    let (code, journal) = checked("coming", &format!("uplink:{UPLINK}"), held, Duration::ZERO);
    assert_eq!(code, 0, "{journal}");
    assert!(
        journal.contains(
            "<6>[update-network-coming-up] NetworkManager is bringing up uplink's profile on its card \
             (state 70)"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-UPDATE-247. Technique: decision-table. Oracle: specification.
#[test]
fn a_device_failed_for_a_reason_of_the_configuration_s_fails_the_check() {
    for reason in Reason::ALL {
        let held = Held {
            profiles: vec![LAN, UPLINK],
            devices: BTreeMap::from([
                ("lan", wired(2, (100, 0), &[])),
                (
                    "uplink",
                    wired(
                        3,
                        (30, 0),
                        &[(40, 0), (120, reason as u32), (30, 0), (40, 0)],
                    ),
                ),
            ]),
            ..Held::default()
        };
        let (code, journal) = checked("misconfigured", &both(), held, Timeout::Answer.duration());
        assert_eq!(code, 1, "{reason:?}: {journal}");
        assert!(
            journal.contains(&format!(
                "<3>[update-network-faulted] NetworkManager failed uplink's profile on its card \
                 for a reason of the configuration's, {} ({})",
                reason.word(),
                reason as u32
            )),
            "{journal}"
        );
        assert!(
            journal.contains(&format!(
                "<3>[update-networks-check-failed] {}\n",
                networks::failing(&["uplink"])
            )),
            "{journal}"
        );
    }
}

/// Verifies: REQ-UPDATE-247. Technique: decision-table. Oracle: specification.
#[test]
fn a_network_without_a_link_or_an_answer_is_no_fault() {
    // `lan`'s cable out (`unavailable`, `carrier`); `uplink` failed for no
    // DHCP answer (`IP_CONFIG_UNAVAILABLE`), which NetworkManager asks
    // again; a WLAN with no access point of it in range. None of them
    // settles, so each is judged as it is when the bound ends -- at once.
    let mut wireless = wired(4, (30, 0), &[]);
    wireless.kind = 2;
    let held = Held {
        profiles: vec![LAN, UPLINK, "c0ffee"],
        devices: BTreeMap::from([
            ("lan", wired(2, (20, 40), &[])),
            ("uplink", wired(3, (120, 5), &[])),
            ("shop", wireless),
        ]),
        ..Held::default()
    };
    let (code, journal) = checked(
        "unlinked",
        &format!("{},shop:c0ffee", both()),
        held,
        Duration::ZERO,
    );
    assert_eq!(code, 0, "{journal}");
    for network in ["lan", "shop"] {
        assert!(
            journal.contains(&format!(
                "<4>[update-network-unreached] {network}'s card has no \
                 link"
            )),
            "{journal}"
        );
    }
    assert!(
        journal.contains(
            "<4>[update-network-unreached] NetworkManager has not brought up uplink for a reason \
             of the network's (5)"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-UPDATE-247. Technique: partition. Oracle: specification.
#[test]
fn a_card_away_is_the_hardware_s_and_said_critically() {
    // `uplink`'s card never there, judged when the bound ends -- at once.
    let held = Held {
        profiles: vec![UPLINK],
        ..Held::default()
    };
    let (code, journal) = checked("absent", &format!("uplink:{UPLINK}"), held, Duration::ZERO);
    assert_eq!(code, 0, "{journal}");
    assert!(
        journal.contains(&format!(
            "<2>[update-network-absent] {}: NetworkManager knows no device uplink within 0 s -- a \
             fault of the machine's hardware",
            networks::absent("uplink")
        )),
        "{journal}"
    );
    // `lan`'s card made late, said by NetworkManager's signal: followed
    // once it is made, and brought up -- no card away.
    let held = Held {
        profiles: vec![LAN],
        made_late: BTreeMap::from([("lan", wired(2, (30, 0), &[(40, 0), (100, 0)]))]),
        ..Held::default()
    };
    let (code, journal) = checked(
        "late",
        &format!("lan:{LAN}"),
        held,
        Timeout::Answer.duration(),
    );
    assert_eq!(code, 0, "{journal}");
    assert!(
        journal.contains("<6>[update-network-up] NetworkManager brought up lan's profile"),
        "{journal}"
    );
}

/// Verifies: REQ-UPDATE-247. Technique: partition. Oracle: specification.
#[test]
fn a_profile_not_loaded_a_card_left_alone_or_never_brought_up_fails_the_check() {
    let held = Held {
        profiles: vec![UPLINK, "c0ffee"],
        devices: BTreeMap::from([
            ("lan", wired(2, (100, 0), &[])),
            ("uplink", wired(3, (30, 0), &[])),
            ("dmz", wired(4, (10, 0), &[])),
        ]),
        ..Held::default()
    };
    let (code, journal) = checked(
        "idle",
        &format!("{},dmz:c0ffee", both()),
        held,
        Duration::ZERO,
    );
    assert_eq!(code, 1, "{journal}");
    for line in [
        "<3>[update-network-faulted] NetworkManager has no profile of lan's loaded: the call was \
         refused as org.freedesktop.NetworkManager.Settings.InvalidConnection",
        "<3>[update-network-faulted] NetworkManager has not brought up uplink's profile on its \
         card, which has its link",
        "<3>[update-network-faulted] NetworkManager leaves dmz's card alone",
    ] {
        assert!(journal.contains(line), "{line}\n{journal}");
    }
    assert!(
        journal.contains(&networks::failing(&["lan", "uplink", "dmz"])),
        "{journal}"
    );
}

/// Verifies: REQ-UPDATE-247. Technique: fault-injection. Oracle: specification.
#[test]
fn a_network_manager_that_is_not_there_fails_the_check_and_words_asked_wrongly_are_refused() {
    let bus = bus("nobody");
    let mut journal = Vec::new();
    assert_eq!(
        networks::held(&both(), bus.address(), Duration::ZERO, &mut journal),
        1
    );
    let journal = String::from_utf8(journal).expect("text");
    assert!(
        journal.contains(
            "<3>[update-network-faulted] NetworkManager has no profile of lan's \
             loaded"
        ),
        "{journal}"
    );
    let mut journal = Vec::new();
    assert_eq!(
        networks::held(
            &both(),
            "unix:path=/dev/null/no-bus",
            Duration::ZERO,
            &mut journal
        ),
        1
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("NetworkManager could not be asked for this version's networks"),
    );
    for words in ["", "lan", "lan:1,lan:2"] {
        assert_eq!(
            networks::held(words, bus.address(), Duration::ZERO, &mut Vec::new()),
            2,
            "{words:?}"
        );
    }
}

/// NetworkManager's unique name on a scripted bus.
const OWNER: &str = ":1.9";

/// The device the scripted tests ask about.
const DEVICE_2: &str = "/org/freedesktop/NetworkManager/Devices/2";

/// A bus whose every message the test writes ([`Scripted`]): the check's
/// two rules and its question for NetworkManager's owner answered as a bus
/// answers them -- [`OWNER`] holds the name -- and then `script`.
fn scripted(script: impl FnOnce(&mut Client) + Send + 'static) -> Scripted {
    Scripted::serve(|client| {
        client.authenticate(true);
        client.welcome();
        for _ in 0..2 {
            let rule = called(client, "AddMatch");
            client.answer(&rule, Vec::new());
        }
        let owner = called(client, "GetNameOwner");
        client.answer(&owner, vec![OWNER.into()]);
        script(client);
    })
}

/// The next message the check sends, a call of `member`.
fn called(client: &mut Client, member: &str) -> Message {
    let call = client.message();
    assert_eq!(call.member().map(AsRef::as_ref), Some(member), "{call:?}");
    call
}

/// `call` answered with `body` by NetworkManager.
fn replied(client: &mut Client, call: &Message, body: Vec<Value>) {
    let reply = Message::method_return(call)
        .and_then(|reply| reply.with_sender(OWNER))
        .and_then(|reply| reply.with_body(body))
        .expect("an answer");
    client.send(&reply);
}

/// `call` refused as `name` by NetworkManager.
fn refused_by_network_manager(client: &mut Client, call: &Message, name: ReverseDomainName) {
    let refusal = Message::error(call, name, "refused by the test")
        .and_then(|refusal| refusal.with_sender(OWNER))
        .expect("a refusal");
    client.send(&refusal);
}

/// NetworkManager's signal `member` of `interface` on `path`, with `body`.
fn signalled(
    client: &mut Client,
    (path, interface, member): (&str, ReverseDomainName, &str),
    body: Vec<Value>,
) {
    let signal = Message::signal(path, interface, member)
        .and_then(|signal| signal.with_sender(OWNER))
        .and_then(|signal| signal.with_body(body))
        .expect("a signal");
    client.send(&signal);
}

/// `lan`'s profile loaded and its card [`DEVICE_2`], wired, in `state`, as
/// the check asks for them.
fn lan_asked(client: &mut Client, state: u32) {
    let profile = called(client, "GetConnectionByUuid");
    replied(
        client,
        &profile,
        vec![path("/org/freedesktop/NetworkManager/Settings/1")],
    );
    let device = called(client, "GetDeviceByIpIface");
    replied(client, &device, vec![path(DEVICE_2)]);
    let kind = called(client, "Get");
    replied(
        client,
        &kind,
        vec![Value::Variant(Box::new(Value::Uint32(1)))],
    );
    let reason = called(client, "Get");
    replied(
        client,
        &reason,
        vec![Value::Variant(Box::new(Value::Struct(vec![
            Value::Uint32(state),
            Value::Uint32(0),
        ])))],
    );
}

/// The check of `lan` run against `bus` with `patience`, its script
/// ended: what it exits with, and what it said.
fn lan_checked(bus: Scripted, patience: Duration) -> (u8, String) {
    let mut journal = Vec::new();
    let code = networks::held(&format!("lan:{LAN}"), bus.address(), patience, &mut journal);
    bus.ended();
    (code, String::from_utf8(journal).expect("text"))
}

/// Verifies: REQ-UPDATE-247. Technique: fault-injection. Oracle: specification.
#[test]
fn a_bus_that_ends_or_refuses_in_the_middle_of_the_check_fails_it_at_the_step_named() {
    // The bus gone as the profile is asked for; NetworkManager refusing to
    // name the card for another reason than that it has none; the bus gone
    // as a new device's interface is asked for. Each fails the check, said
    // with the step it failed at.
    let gone_at_the_profile = scripted(|client| {
        called(client, "GetConnectionByUuid");
    });
    let device_refused = scripted(|client| {
        let profile = called(client, "GetConnectionByUuid");
        replied(
            client,
            &profile,
            vec![path("/org/freedesktop/NetworkManager/Settings/1")],
        );
        let device = called(client, "GetDeviceByIpIface");
        refused_by_network_manager(client, &device, ACCESS_DENIED);
    });
    let gone_at_a_new_device = scripted(|client| {
        lan_asked(client, 30);
        signalled(
            client,
            (
                "/org/freedesktop/NetworkManager",
                NETWORK_MANAGER,
                "DeviceAdded",
            ),
            vec![path("/org/freedesktop/NetworkManager/Devices/9")],
        );
        called(client, "Get");
    });
    for (bus, step) in [
        (gone_at_the_profile, "asking for a network's profile"),
        (device_refused, "asking for a network's device"),
        (gone_at_a_new_device, "asking a new device's interface"),
    ] {
        let (code, journal) = lan_checked(bus, Timeout::Answer.duration());
        assert_eq!(code, 1, "{journal}");
        assert!(
            journal.contains(&format!(
                "<3>[update-networks-unasked] NetworkManager could not be asked for this \
                 version's networks: {step}: "
            )),
            "{step}: {journal}"
        );
    }
}

/// Verifies: REQ-UPDATE-247. Technique: state-transition. Oracle: specification.
#[test]
fn what_the_check_does_not_follow_is_let_go_until_its_network_comes_up() {
    // While `lan`'s card comes up, NetworkManager says what the check
    // follows nothing by: a change of state without its reason, a signal
    // of another kind sent to it, a device made that it names out of
    // shape, one gone again before it is asked about, one of a network
    // that is not checked. Then `lan` activated: the check ends well, and
    // asks nothing more.
    let bus = scripted(|client| {
        lan_asked(client, 30);
        signalled(
            client,
            (DEVICE_2, DEVICE, "StateChanged"),
            vec![Value::Uint32(40)],
        );
        signalled(
            client,
            (DEVICE_2, PROPERTIES, "PropertiesChanged"),
            vec![Value::String(DEVICE.word().to_owned())],
        );
        let added = (
            "/org/freedesktop/NetworkManager",
            NETWORK_MANAGER,
            "DeviceAdded",
        );
        signalled(client, added, vec![Value::String("nine".to_owned())]);
        signalled(
            client,
            added,
            vec![path("/org/freedesktop/NetworkManager/Devices/7")],
        );
        let gone = called(client, "Get");
        refused_by_network_manager(client, &gone, UNKNOWN_OBJECT);
        signalled(
            client,
            added,
            vec![path("/org/freedesktop/NetworkManager/Devices/8")],
        );
        let another = called(client, "Get");
        replied(
            client,
            &another,
            vec![Value::Variant(Box::new(Value::String("wan".to_owned())))],
        );
        signalled(
            client,
            (DEVICE_2, DEVICE, "StateChanged"),
            vec![Value::Uint32(100), Value::Uint32(30), Value::Uint32(0)],
        );
        assert!(client.read_some().is_empty(), "the check asked more");
    });
    let (code, journal) = lan_checked(bus, Timeout::Answer.duration());
    assert_eq!(code, 0, "{journal}");
    assert!(
        journal.contains(
            "<6>[update-network-up] NetworkManager brought up lan's profile on its \
             card\n"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-UPDATE-247. Technique: boundary-value. Oracle: specification.
#[test]
fn a_card_that_has_not_come_up_when_the_bound_ends_is_judged_as_it_is() {
    // `lan` disconnected with its link, so never brought up, and
    // NetworkManager silent after: judged as it was first asked, whether
    // the bound ends before the check waits -- no patience at all -- or
    // while it waits on the bus for a signal that never comes (a bound of
    // the testkit's category, [`Scripted::SILENCE`] the script's silence).
    for patience in [Duration::ZERO, Scripted::SILENCE] {
        let bus = scripted(|client| {
            lan_asked(client, 30);
            assert!(client.read_some().is_empty(), "the check asked more");
        });
        let (code, journal) = lan_checked(bus, patience);
        assert_eq!(code, 1, "{patience:?}: {journal}");
        assert!(
            journal.contains(
                "<3>[update-network-faulted] NetworkManager has not brought up lan's profile on \
                 its card, which has its link"
            ),
            "{patience:?}: {journal}"
        );
    }
}
