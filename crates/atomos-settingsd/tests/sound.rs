// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's sound (roadmap M22.19's sound, M22.12's volume; decision
//! 0241): what a person's change asks of the sound server, as gnome-shell's
//! slider and icon ask it (`js/ui/status/volume.js`); the protocol's session
//! against a server's packets, written by the test's own writer from the
//! protocol's documentation; the object on the session bus; and the daemon
//! at work beside a sound server played on a socket -- reached, followed,
//! written to, gone, hung and refusing.

mod common;

use std::time::{Duration, Instant};

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{INTROSPECTABLE, PEER, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_desktop_testkit::sound as sound_fixture;
use atomos_desktop_testkit::sound::server::{
    self as played, Graph, Jack, NO_ENTITY, Node, cards_values, commands, devices_values, event,
    failed, recordings_values, reply, server_values,
};
use atomos_device_presentation::sound::RAISED;
use atomos_journal::message::settingsd::{
    SETTINGSD_SOUND_CHANGE_REFUSED, SETTINGSD_SOUND_SERVER_REACHED,
    SETTINGSD_SOUND_SERVER_UNREACHED, SETTINGSD_SOUND_SESSION_ENDED,
};
use atomos_namespace::ReverseDomainName;
use atomos_pulseaudio::streams::Stream;
use atomos_pulseaudio::{Defaults, Device, Direction, NORM, Request};
use atomos_settingsd::interface::NAME;
use atomos_settingsd::sound::connection::Connection;
use atomos_settingsd::sound::object::{self, Handled, INTERFACE, PATH};
use atomos_settingsd::sound::session::{Error, Heard, QUEUE, Session};
use atomos_settingsd::sound::{Change, Published, Refusal, Side, Snapshot, requests};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::machine::{Machine, PACE, SOUND, Setup, Sounding};
use common::message::{broken, error_name, handed};
use common::served::served_until_it;
use common::{Journal, awaited};

/// A device of the snapshot: two channels at `percent`, muted or not.
fn device(name: &str, percent: u32, muted: bool) -> Device {
    Device {
        name: name.to_owned(),
        description: format!("{name} described"),
        volumes: vec![NORM * percent / 100; 2],
        positions: vec![
            atomos_pulseaudio::channels::Position::FRONT_LEFT,
            atomos_pulseaudio::channels::Position::FRONT_RIGHT,
        ],
        muted,
        monitor: false,
        card: None,
        ports: Vec::new(),
        port: None,
        form_factor: None,
    }
}

/// A recording.
fn recording() -> Stream {
    Stream {
        index: 0,
        client: 0,
        name: None,
        role: None,
        volumes: vec![NORM],
        muted: false,
        settable: true,
    }
}

/// A laptop's sound as the server says it: speakers at 50 percent, a
/// microphone at 80, the speakers' monitor among the sources.
fn laptop_sound() -> Snapshot {
    let mut monitor = device("speakers.monitor", 100, false);
    monitor.monitor = true;
    Snapshot {
        defaults: Defaults {
            output: Some("speakers".to_owned()),
            input: Some("microphone".to_owned()),
        },
        outputs: vec![device("speakers", 50, false), device("hdmi", 100, false)],
        inputs: vec![device("microphone", 80, false), monitor],
        cards: Vec::new(),
        recordings: Vec::new(),
    }
}

/// `snapshot` with `change` made as the server takes its requests.
fn changed(snapshot: &Snapshot, change: &Change) -> Snapshot {
    let mut after = snapshot.clone();
    for request in requests(snapshot, change).expect("asked") {
        after.apply(&request);
    }
    after
}

#[test]
fn each_direction_publishes_its_default_device_and_the_devices_but_monitors() {
    // Requirement: M22.12, the volume of the default output and input and
    // the devices to choose from. Technique: partition (a default listed,
    // one not listed, none; a monitor among the sources). Oracle: decision
    // 0241's Sound page, upstream offering no monitor as an input.
    let published = Published::of(Some(&laptop_sound()));
    assert_eq!(
        published.output,
        Side {
            volume: Some(50),
            muted: false,
            device: "speakers".to_owned(),
            devices: vec![
                ("speakers".to_owned(), "speakers described".to_owned()),
                ("hdmi".to_owned(), "hdmi described".to_owned()),
            ],
        }
    );
    assert_eq!(
        published.input.devices,
        [("microphone".to_owned(), "microphone described".to_owned())]
    );
    assert_eq!(published.input.volume, Some(80));
    assert!(!published.recording);
    // A default the server does not list, a monitor named the default, or
    // none: no device, no volume.
    let mut unlisted = laptop_sound();
    unlisted.defaults.output = Some("gone".to_owned());
    unlisted.defaults.input = Some("speakers.monitor".to_owned());
    let published = Published::of(Some(&unlisted));
    assert_eq!(published.output.volume, None);
    assert_eq!(published.output.device, "");
    assert_eq!(published.input.volume, None);
    assert_eq!(Published::of(None), Published::default());
    // A device without a channel has no volume to set: none to choose.
    let mut channelless = laptop_sound();
    channelless.outputs[0].volumes.clear();
    let published = Published::of(Some(&channelless));
    assert_eq!(published.output.volume, None);
    assert_eq!(published.output.devices.len(), 1);
}

#[test]
fn a_level_of_nought_mutes_and_any_other_unmutes() {
    // Requirement: M22.12, the slider as gnome-shell's (`_sliderChanged`:
    // a volume under one unit is nought and muted, any other unmutes).
    // Technique: state transition, decision table over the level asked and
    // the device muted or not. Oracle: volume.js.
    let speakers = |snapshot: &Snapshot| snapshot.outputs[0].clone();
    let snapshot = laptop_sound();
    assert_eq!(
        requests(&snapshot, &Change::Volume(Direction::Output, 30)),
        Ok(vec![Request::Volume(
            Direction::Output,
            "speakers".to_owned(),
            vec![NORM * 30 / 100; 2]
        )])
    );
    let silent = changed(&snapshot, &Change::Volume(Direction::Output, 0));
    assert_eq!(speakers(&silent).volumes, [0, 0]);
    assert!(speakers(&silent).muted, "nought mutes");
    let raised = changed(&silent, &Change::Volume(Direction::Output, 40));
    assert_eq!(Published::of(Some(&raised)).output.volume, Some(40));
    assert!(!speakers(&raised).muted, "a level unmutes");
    // The level it has, asked again: nothing to ask.
    assert_eq!(
        requests(&snapshot, &Change::Volume(Direction::Output, 50)),
        Ok(Vec::new())
    );
    // A muted device asked its own level: unmuted alone.
    let mut muted = laptop_sound();
    muted.outputs[0].muted = true;
    assert_eq!(
        requests(&muted, &Change::Volume(Direction::Output, 50)),
        Ok(vec![Request::Mute(
            Direction::Output,
            "speakers".to_owned(),
            false
        )])
    );
}

#[test]
fn the_icon_mutes_and_unmuting_a_silent_device_raises_it_to_a_quarter() {
    // Requirement: M22.12, mute by the icon. Technique: state transition.
    // Oracle: volume.js's `icon-clicked` and `UNMUTE_DEFAULT_VOLUME`.
    let snapshot = laptop_sound();
    let muted = changed(&snapshot, &Change::Muted(Direction::Input, true));
    assert!(muted.inputs[0].muted);
    assert_eq!(muted.inputs[0].volumes, snapshot.inputs[0].volumes, "kept");
    let unmuted = changed(&muted, &Change::Muted(Direction::Input, false));
    assert_eq!(unmuted, snapshot);
    // Silent and muted: unmuted at a quarter.
    let silent = changed(&snapshot, &Change::Volume(Direction::Input, 0));
    let unmuted = changed(&silent, &Change::Muted(Direction::Input, false));
    assert_eq!(Published::of(Some(&unmuted)).input.volume, Some(RAISED));
    assert!(!unmuted.inputs[0].muted);
    // Muted asked of a muted device: nothing.
    assert_eq!(
        requests(&muted, &Change::Muted(Direction::Input, true)),
        Ok(Vec::new())
    );
}

#[test]
fn a_device_is_chosen_only_where_the_server_offers_it() {
    // Requirement: M22.12, the device submenu. Technique: partition (a
    // listed device, a monitor, an unknown name; no default device).
    // Oracle: decision 0241, the server's default chosen, which WirePlumber
    // keeps; no monitor offered as an input.
    let snapshot = laptop_sound();
    let hdmi = changed(
        &snapshot,
        &Change::Device(Direction::Output, "hdmi".to_owned()),
    );
    assert_eq!(Published::of(Some(&hdmi)).output.device, "hdmi");
    assert_eq!(Published::of(Some(&hdmi)).output.volume, Some(100));
    let microphone = changed(
        &snapshot,
        &Change::Device(Direction::Input, "microphone".to_owned()),
    );
    assert_eq!(Published::of(Some(&microphone)).input.device, "microphone");
    assert_eq!(
        requests(
            &snapshot,
            &Change::Device(Direction::Input, "speakers.monitor".to_owned())
        ),
        Err(Refusal::Unknown("speakers.monitor".to_owned()))
    );
    let mut none = laptop_sound();
    none.defaults = Defaults::default();
    assert_eq!(
        requests(&none, &Change::Volume(Direction::Output, 10)),
        Err(Refusal::NoDevice)
    );
    assert_eq!(
        requests(&none, &Change::Muted(Direction::Input, true)),
        Err(Refusal::NoDevice)
    );
    // A request for a device the server does not list changes nothing.
    let mut after = snapshot.clone();
    after.apply(&Request::Mute(Direction::Output, "gone".to_owned(), true));
    after.apply(&Request::Volume(
        Direction::Input,
        "gone".to_owned(),
        vec![0, 0],
    ));
    after.apply(&Request::Server);
    assert_eq!(after, snapshot);
}

#[test]
fn the_entries_are_the_settings_ones_and_choosing_a_port_asks_it() {
    // Requirement: clarity round 3, root D1: one device, one entry, one
    // name in the quick settings and in Settings. Technique: partition (a
    // built-in card's two ports, a headset's one; the entry in use, another
    // port of the default, another device). Oracle: the Settings' entries,
    // `atomos_pulseaudio::choices::choices`, which the Sound page lists by,
    // and upstream's `gvc_mixer_control_change_output`.
    let mut snapshot = laptop_sound();
    let speakers = &mut snapshot.outputs[0];
    speakers.card = Some(0);
    speakers.ports = vec![
        port("analog-output-speaker", "Speakers"),
        port("analog-output-headphones", "Headphones"),
    ];
    speakers.port = Some("analog-output-speaker".to_owned());
    let hdmi = &mut snapshot.outputs[1];
    hdmi.card = Some(1);
    hdmi.ports = vec![port("analog-output", "Analog Output")];
    hdmi.port = Some("analog-output".to_owned());
    snapshot.cards = vec![
        card(0, "Built-in Audio", true),
        card(1, "USB Headset", false),
    ];
    let published = Published::of(Some(&snapshot));
    let settings: Vec<(String, String)> =
        atomos_pulseaudio::choices::choices(&snapshot.outputs, &snapshot.cards)
            .into_iter()
            .map(|entry| (entry.key, entry.label))
            .collect();
    assert_eq!(published.output.devices, settings);
    assert_eq!(
        published.output.devices,
        [
            (
                "speakers\u{1f}analog-output-speaker".to_owned(),
                "Speakers".to_owned()
            ),
            (
                "speakers\u{1f}analog-output-headphones".to_owned(),
                "Headphones".to_owned()
            ),
            (
                "hdmi".to_owned(),
                "Analog Output \u{2013} USB Headset".to_owned()
            ),
        ]
    );
    assert_eq!(
        published.output.device,
        "speakers\u{1f}analog-output-speaker"
    );
    // The headphones: the port alone, shown at once.
    let key = "speakers\u{1f}analog-output-headphones".to_owned();
    assert_eq!(
        requests(&snapshot, &Change::Device(Direction::Output, key.clone())),
        Ok(vec![Request::Port(
            Direction::Output,
            "speakers".to_owned(),
            "analog-output-headphones".to_owned()
        )])
    );
    let after = changed(&snapshot, &Change::Device(Direction::Output, key.clone()));
    assert_eq!(Published::of(Some(&after)).output.device, key);
    // The entry in use: nothing to ask.
    assert_eq!(
        requests(
            &snapshot,
            &Change::Device(
                Direction::Output,
                "speakers\u{1f}analog-output-speaker".to_owned()
            )
        ),
        Ok(Vec::new())
    );
    // A port of a device that is not the default: the port, then the
    // default; and the port replaces another held for the same device.
    let headset = changed(
        &snapshot,
        &Change::Device(Direction::Output, "hdmi".to_owned()),
    );
    assert_eq!(
        requests(&headset, &Change::Device(Direction::Output, key)),
        Ok(vec![
            Request::Port(
                Direction::Output,
                "speakers".to_owned(),
                "analog-output-headphones".to_owned()
            ),
            Request::Default(Direction::Output, "speakers".to_owned()),
        ])
    );
}

/// A port named `name`, described as `description`, available.
fn port(name: &str, description: &str) -> atomos_pulseaudio::Port {
    atomos_pulseaudio::Port {
        name: name.to_owned(),
        description: description.to_owned(),
        available: atomos_pulseaudio::Availability::Yes,
    }
}

/// The card of `index`, described as `description`, built in or not.
fn card(index: u32, description: &str, built_in: bool) -> atomos_pulseaudio::cards::Card {
    atomos_pulseaudio::cards::Card {
        index,
        name: format!("card{index}"),
        description: description.to_owned(),
        form_factor: built_in.then(|| "internal".to_owned()),
        bus_path: None,
        profiles: Vec::new(),
        active: None,
        ports: Vec::new(),
    }
}

#[test]
fn any_recording_shows_the_input() {
    // Requirement: M22.12, the input slider shown while something records.
    // Technique: partition (none, one). Oracle: volume.js's
    // `_maybeShowInput`, without its skipped applications: a recording is
    // never passed over by the name its program gives itself (the
    // breaker, a program naming itself the Settings, is in
    // `tests/sound_server.rs`).
    let mut snapshot = laptop_sound();
    assert!(!snapshot.recording());
    assert!(!Published::of(Some(&snapshot)).recording);
    snapshot.recordings = vec![recording()];
    assert!(snapshot.recording());
    assert!(Published::of(Some(&snapshot)).recording);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_level_written_reads_back_as_itself_and_writing_it_again_asks_nothing(
        left in 0..=NORM * 2,
        right in 0..=NORM * 2,
        muted in any::<bool>(),
        level in 0_u8..=100,
    ) {
        // Requirement: the brief's property -- a slider's position written
        // and read back without drift, 0 and 100 % exact. Technique:
        // property (round trip, idempotence) over any balance and level.
        // Oracle: the scale's definition, percent of PA_VOLUME_NORM -- the
        // scale gnome-shell's slider moves on, whose cube PipeWire applies.
        let mut snapshot = laptop_sound();
        snapshot.outputs[0].volumes = vec![left, right];
        snapshot.outputs[0].muted = muted;
        let after = changed(&snapshot, &Change::Volume(Direction::Output, level));
        let published = Published::of(Some(&after));
        prop_assert_eq!(published.output.volume, Some(level));
        prop_assert_eq!(published.output.muted, level == 0);
        prop_assert_eq!(
            requests(&after, &Change::Volume(Direction::Output, level)),
            Ok(Vec::new())
        );
        if level == 100 {
            prop_assert_eq!(after.outputs[0].volumes.iter().max(), Some(&NORM));
        }
        if level == 0 {
            prop_assert_eq!(after.outputs[0].volumes.clone(), vec![0, 0]);
        }
    }
}

/// A session opened at `now` and given the server's whole reading of
/// `graph` -- its five parts, tagged from `first` --, whole.
fn answered_reading(
    session: &mut Session,
    graph: &mut Graph,
    first: u32,
    now: Instant,
) -> Vec<Heard> {
    let mut bytes = reply(first, &server_values(graph));
    bytes.extend(reply(first + 1, &devices_values(graph, false)));
    bytes.extend(reply(first + 2, &devices_values(graph, true)));
    bytes.extend(reply(first + 3, &cards_values(graph)));
    bytes.extend(reply(first + 4, &recordings_values(graph)));
    session.received(&bytes, now).expect("read")
}

/// A session opened, authenticated, named and subscribed, its first
/// reading of `graph` read.
fn opened(graph: &mut Graph, now: Instant) -> Session {
    let mut session = Session::new(now);
    let mut answers = reply(0, &[b'L', 0, 0, 0, 35]);
    answers.extend(reply(1, &[b'L', 0, 0, 0, 12]));
    answers.extend(reply(2, &[]));
    assert_eq!(session.received(&answers, now), Ok(Vec::new()));
    assert_eq!(answered_reading(&mut session, graph, 3, now), [Heard::Read]);
    session.sent(session.outgoing().len());
    session
}

#[test]
fn a_session_opens_named_and_subscribed_and_publishes_only_a_whole_reading() {
    // Requirement: decision 0241, the protocol at version 35; the state
    // read whole. Technique: state transition; boundary (every packet cut
    // anywhere). Oracle: libpulse's context.c opening, the protocol's
    // native-common.h commands.
    let now = Instant::now();
    let mut session = Session::new(now);
    assert_eq!(
        commands(session.outgoing()),
        [
            (8, 0),
            (9, 1),
            (35, 2),
            (20, 3),
            (22, 4),
            (24, 5),
            (89, 6),
            (32, 7)
        ],
        "authenticate, name, subscribe, then the server, sinks, sources, cards, recordings"
    );
    assert_eq!(session.oldest(), Some(now));
    assert_eq!(session.snapshot(), None);
    // What the server answers, one byte at a time: nothing is published
    // before the reading's last part.
    let mut graph = Graph::laptop();
    let mut bytes = Vec::new();
    for (tag, values) in [(0, vec![b'L', 0, 0, 0, 35]), (1, vec![b'L', 0, 0, 0, 12])] {
        bytes.extend(reply(tag, &values));
    }
    bytes.extend(reply(2, &[]));
    bytes.extend(reply(3, &server_values(&graph)));
    bytes.extend(reply(4, &devices_values(&mut graph, false)));
    bytes.extend(reply(5, &devices_values(&mut graph, true)));
    bytes.extend(reply(6, &cards_values(&graph)));
    bytes.extend(reply(7, &recordings_values(&graph)));
    let mut heard = Vec::new();
    for byte in &bytes {
        assert_eq!(session.snapshot(), None, "published before it was whole");
        heard.extend(session.received(&[*byte], now).expect("read"));
    }
    assert_eq!(heard, [Heard::Read]);
    assert_eq!(session.oldest(), None, "every request answered");
    let published = Published::of(session.snapshot());
    assert_eq!(published.output.volume, Some(50));
    assert_eq!(published.input.volume, Some(80));
    assert_eq!(
        published.output.devices,
        [("speakers".to_owned(), "Speakers".to_owned())]
    );
    // What was sent is taken off as it goes.
    let all = session.outgoing().len();
    session.sent(3);
    assert_eq!(session.outgoing().len(), all - 3);
    session.sent(usize::MAX);
    assert_eq!(session.outgoing(), [0_u8; 0]);
}

#[test]
fn events_ask_one_reading_after_the_one_running() {
    // Requirement: R22.4 (no polling), the state followed by the server's
    // events. Technique: state transition. Oracle: decision 0241, "every
    // event of the server asks the state again, once more after the
    // queries in flight".
    let now = Instant::now();
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    // An event: a reading of five requests.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    assert_eq!(
        commands(session.outgoing()),
        [(20, 8), (22, 9), (24, 10), (89, 11), (32, 12)]
    );
    session.sent(usize::MAX);
    // Three more while it runs: one reading more after it, no more.
    let mut events = event();
    events.extend(event());
    events.extend(event());
    assert_eq!(session.received(&events, now), Ok(Vec::new()));
    assert_eq!(session.outgoing(), [0_u8; 0], "none while one runs");
    graph.outputs[0].volumes = vec![NORM / 4; 2];
    assert_eq!(
        answered_reading(&mut session, &mut graph, 8, now),
        [Heard::Read]
    );
    assert_eq!(
        commands(session.outgoing()),
        [(20, 13), (22, 14), (24, 15), (89, 16), (32, 17)]
    );
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(25));
    session.sent(usize::MAX);
    assert_eq!(
        answered_reading(&mut session, &mut graph, 13, now),
        [Heard::Read]
    );
    assert_eq!(session.outgoing(), [0_u8; 0], "no event since: no reading");
}

#[test]
fn a_change_is_held_over_each_reading_until_one_shows_it() {
    // Requirement: M22.12, the slider not pulled back by a reading that does
    // not show the person's change yet. Technique: state transition.
    // Oracle: the server acknowledges a change before it takes it --
    // PipeWire's sets the node's properties after its answer -- so a
    // reading after the acknowledgement may still say the state before.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    let asked = requests(
        session.snapshot().expect("read"),
        &Change::Volume(Direction::Output, 20),
    )
    .expect("asked");
    session.change(&asked, now).expect("sent");
    assert_eq!(commands(session.outgoing()), [(36, 13)]);
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(20));
    assert_eq!(session.held(), Some(now));
    session.sent(usize::MAX);
    // The reading asked before the change: the change held over it.
    assert_eq!(
        answered_reading(&mut session, &mut graph, 8, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(20));
    // Acknowledged, and a reading after it still from before: held.
    assert_eq!(session.received(&reply(13, &[]), now), Ok(Vec::new()));
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    assert_eq!(
        answered_reading(&mut session, &mut graph, 14, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(20));
    assert_eq!(session.held(), Some(now));
    // The reading that shows it lets it go.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    graph.outputs[0].volumes = vec![NORM / 5; 2];
    assert_eq!(
        answered_reading(&mut session, &mut graph, 19, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(20));
    assert_eq!(session.held(), None);
    // Nothing held, another client's change is shown as it comes.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    graph.outputs[0].volumes = vec![NORM / 2; 2];
    assert_eq!(
        answered_reading(&mut session, &mut graph, 24, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(50));
    // Nothing asked: nothing sent, nothing held.
    session.change(&[], now).expect("nothing");
    assert_eq!(session.outgoing(), [0_u8; 0]);
    assert_eq!(session.held(), None);
}

#[test]
fn a_change_asking_what_the_server_last_said_lets_no_other_change_go() {
    // Requirement: M22.12, the slider moves the volume and unmuting a
    // silent device raises it, shown as asked until the server shows it.
    // Technique: state transition, readings that say the state from before
    // the person's changes -- one asked before them and read after them, as
    // a loaded machine reads it, and one asked after their acknowledgement,
    // as PipeWire's answers before it takes a change. Oracle: the
    // protocol's order (protocol-native.c answers in the order asked): an
    // unmuting of a device the last reading saw unmuted is shown by every
    // reading from before the muting, so it is no word that the server took
    // the level raised with it.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    // While the reading runs: the level to nought, muted; then unmuted,
    // raised to a quarter.
    let silenced = requests(
        session.snapshot().expect("read"),
        &Change::Volume(Direction::Output, 0),
    )
    .expect("asked");
    session.change(&silenced, now).expect("sent");
    let unmuted = requests(
        session.snapshot().expect("read"),
        &Change::Muted(Direction::Output, false),
    )
    .expect("asked");
    session.change(&unmuted, now).expect("sent");
    assert_eq!(
        commands(session.outgoing()),
        [(36, 13), (39, 14), (36, 15), (39, 16)]
    );
    session.sent(usize::MAX);
    let asked = (Some(RAISED), false);
    let shown = |session: &Session| {
        let published = Published::of(session.snapshot());
        (published.output.volume, published.output.muted)
    };
    assert_eq!(shown(&session), asked);
    // The reading asked before them: half way, unmuted, as before them.
    assert_eq!(
        answered_reading(&mut session, &mut graph, 8, now),
        [Heard::Read]
    );
    assert_eq!(shown(&session), asked, "a reading from before the changes");
    // Acknowledged, and a reading asked after them still from before.
    let mut acknowledged = Vec::new();
    for tag in 13..=16 {
        acknowledged.extend(reply(tag, &[]));
    }
    assert_eq!(session.received(&acknowledged, now), Ok(Vec::new()));
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    assert_eq!(
        answered_reading(&mut session, &mut graph, 17, now),
        [Heard::Read]
    );
    assert_eq!(
        shown(&session),
        asked,
        "a reading from before they were taken"
    );
    // The server took them: the level the reading shows lets it go, and
    // what is held after it agrees with the server, its bound changing
    // nothing shown.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    graph.outputs[0].volumes = vec![NORM * u32::from(RAISED) / 100; 2];
    assert_eq!(
        answered_reading(&mut session, &mut graph, 22, now),
        [Heard::Read]
    );
    assert_eq!(shown(&session), asked);
    assert!(!session.settle(now + PACE.answer), "nothing shown changes");
    assert_eq!(session.held(), None);
    assert_eq!(shown(&session), asked);
}

#[test]
fn a_muting_again_after_one_not_yet_taken_lets_no_other_change_go() {
    // Requirement: M22.12, the slider moves the volume and unmuting a
    // silent device raises it, shown as asked until the server shows it.
    // Technique: state transition, three quick changes -- silenced, unmuted,
    // muted again -- and a reading of the server that took only the first.
    // Oracle: the protocol's order (protocol-native.c answers in the order
    // asked): the second muting asks what the first, replaced and not yet
    // taken, asked, so a reading that shows it is no word that the server
    // took the level raised before it.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    for change in [
        Change::Volume(Direction::Output, 0),
        Change::Muted(Direction::Output, false),
        Change::Muted(Direction::Output, true),
    ] {
        let asked = requests(session.snapshot().expect("read"), &change).expect("asked");
        session.change(&asked, now).expect("sent");
    }
    assert_eq!(
        commands(session.outgoing()),
        [(36, 8), (39, 9), (36, 10), (39, 11), (39, 12)]
    );
    session.sent(usize::MAX);
    let mut acknowledged = Vec::new();
    for tag in 8..=12 {
        acknowledged.extend(reply(tag, &[]));
    }
    assert_eq!(session.received(&acknowledged, now), Ok(Vec::new()));
    let asked = (Some(RAISED), true);
    let shown = |session: &Session| {
        let published = Published::of(session.snapshot());
        (published.output.volume, published.output.muted)
    };
    assert_eq!(shown(&session), asked);
    // The server took the first change only: nought, muted.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    graph.outputs[0].volumes = vec![0; 2];
    graph.outputs[0].muted = true;
    assert_eq!(
        answered_reading(&mut session, &mut graph, 13, now),
        [Heard::Read]
    );
    assert_eq!(shown(&session), asked, "a reading of the first change only");
    // The server took them all: the level the reading shows lets it go, and
    // what is held after it agrees with the server, its bound changing
    // nothing shown.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    graph.outputs[0].volumes = vec![NORM * u32::from(RAISED) / 100; 2];
    assert_eq!(
        answered_reading(&mut session, &mut graph, 18, now),
        [Heard::Read]
    );
    assert_eq!(shown(&session), asked);
    assert!(!session.settle(now + PACE.answer), "nothing shown changes");
    assert_eq!(session.held(), None);
    assert_eq!(shown(&session), asked);
}

#[test]
fn a_port_asked_with_its_device_as_the_default_is_held_until_a_reading_shows_the_port() {
    // Requirement: M22.723, the entry chosen in the menu stays ticked while
    // the server takes it. Technique: state transition. Oracle: a port of
    // a device that is not the default changes nothing published by
    // itself, so only its device's active port in a reading shows it.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    graph.outputs[0]
        .ports
        .push(Jack::new("analog-output-headphones", "Headphones"));
    graph
        .outputs
        .push(Node::stereo("headset", "USB Headset", 80, "analog-output"));
    graph.output = Some("headset".to_owned());
    let mut session = opened(&mut graph, now);
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    let key = "speakers\u{1f}analog-output-headphones".to_owned();
    let asked = requests(
        session.snapshot().expect("read"),
        &Change::Device(Direction::Output, key.clone()),
    )
    .expect("asked");
    assert_eq!(asked.len(), 2, "the port, then the default: {asked:?}");
    session.change(&asked, now).expect("sent");
    assert_eq!(Published::of(session.snapshot()).output.device, key);
    session.sent(usize::MAX);
    // The reading asked before the change shows neither: both held.
    assert_eq!(
        answered_reading(&mut session, &mut graph, 8, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.device, key);
    assert_eq!(session.held(), Some(now));
    // A reading that shows the default but still the former port: PipeWire
    // writes its default metadata before the device's route. The port
    // stays held, so the entry asked stays the one shown.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    assert_eq!(
        commands(session.outgoing()),
        [(20, 15), (22, 16), (24, 17), (89, 18), (32, 19)]
    );
    session.sent(usize::MAX);
    graph.output = Some("speakers".to_owned());
    assert_eq!(
        answered_reading(&mut session, &mut graph, 15, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.device, key);
    assert_eq!(session.held(), Some(now));
    // A reading that shows the port too lets it go.
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    assert_eq!(
        commands(session.outgoing()),
        [(20, 20), (22, 21), (24, 22), (89, 23), (32, 24)]
    );
    session.sent(usize::MAX);
    graph.outputs[0].port = Some("analog-output-headphones".to_owned());
    assert_eq!(
        answered_reading(&mut session, &mut graph, 20, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.device, key);
    assert_eq!(session.held(), None);
}

#[test]
fn a_port_asked_again_replaces_the_one_held_and_stays_held_to_its_bound() {
    // Requirement: M22.723, the daemon bounded by what it serves: one
    // port held a device. Technique: state transition (a port, then the
    // other at once, back to the port the server last said). Oracle: the
    // newest request of a kind for one device says what is shown; a change
    // asking what the server last said is no word that it took it.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    graph.outputs[0]
        .ports
        .push(Jack::new("analog-output-headphones", "Headphones"));
    let mut session = opened(&mut graph, now);
    assert_eq!(session.received(&event(), now), Ok(Vec::new()));
    session.sent(usize::MAX);
    let headphones = "speakers\u{1f}analog-output-headphones".to_owned();
    let speaker = "speakers\u{1f}analog-output-speaker".to_owned();
    for key in [&headphones, &speaker] {
        let asked = requests(
            session.snapshot().expect("read"),
            &Change::Device(Direction::Output, key.clone()),
        )
        .expect("asked");
        assert_eq!(asked.len(), 1, "the port alone: {asked:?}");
        session.change(&asked, now).expect("sent");
        assert_eq!(Published::of(session.snapshot()).output.device, *key);
    }
    assert_eq!(commands(session.outgoing()), [(96, 13), (96, 14)]);
    session.sent(usize::MAX);
    // The reading asked before them shows the speaker's port, the one asked
    // last -- which asked what the server last said, so a reading from
    // before it shows it too, and lets it go no more than an unmuting of a
    // device seen unmuted does: held, and shown, until the bound.
    assert_eq!(
        answered_reading(&mut session, &mut graph, 8, now),
        [Heard::Read]
    );
    assert_eq!(Published::of(session.snapshot()).output.device, speaker);
    assert_eq!(session.held(), Some(now));
    assert!(!session.settle(now + PACE.answer), "nothing shown changes");
    assert_eq!(session.held(), None);
    assert_eq!(Published::of(session.snapshot()).output.device, speaker);
}

#[test]
fn a_request_for_a_device_not_listed_changes_nothing_and_an_input_is_made_the_default() {
    // Requirement: M22.723. Technique: partition (a port of a device the
    // server does not list; another input chosen). Oracle: the server
    // takes no request for a device it lacks; choosing a device makes it
    // the default, as `gvc_mixer_control_change_input` does.
    let mut snapshot = laptop_sound();
    snapshot
        .inputs
        .push(device("headset-microphone", 70, false));
    let before = snapshot.clone();
    snapshot.apply(&Request::Port(
        Direction::Output,
        "nowhere".to_owned(),
        "analog-output".to_owned(),
    ));
    assert_eq!(snapshot, before);
    let chosen = changed(
        &snapshot,
        &Change::Device(Direction::Input, "headset-microphone".to_owned()),
    );
    assert_eq!(chosen.defaults.input.as_deref(), Some("headset-microphone"));
    assert_eq!(
        Published::of(Some(&chosen)).input.device,
        "headset-microphone"
    );
}

#[test]
fn a_change_the_server_never_shows_is_let_go_at_its_bound() {
    // Requirement: decision 0217, what is shown is the owner's -- within
    // the bound of an answer. Technique: state transition with boundary
    // values (sent at the bound, and before it). Oracle: the bound the
    // connection judges by.
    let now = Instant::now();
    let later = now + PACE.answer;
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    let mut asked = requests(
        session.snapshot().expect("read"),
        &Change::Volume(Direction::Output, 30),
    )
    .expect("asked");
    asked.extend(
        requests(
            session.snapshot().expect("read"),
            &Change::Muted(Direction::Input, true),
        )
        .expect("asked"),
    );
    session.change(&asked[..1], now).expect("sent");
    session.change(&asked[1..], later).expect("sent");
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(30));
    assert!(Published::of(session.snapshot()).input.muted);
    assert!(!session.settle(now), "none sent before the bound");
    assert_eq!(session.held(), Some(now));
    // The first let go, its device the server's again; the second held.
    assert!(session.settle(later), "the server's word shown");
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(50));
    assert!(Published::of(session.snapshot()).input.muted);
    assert_eq!(session.held(), Some(later));
    assert!(session.settle(later + PACE.answer));
    assert!(!Published::of(session.snapshot()).input.muted);
    assert_eq!(session.held(), None);
    assert!(
        !session.settle(later + PACE.answer * 2),
        "nothing held, nothing changes"
    );
}

#[test]
fn a_slider_dragged_holds_one_change_of_each_kind_and_direction() {
    // Requirement: M22.12, the daemon bounded by what it serves; review
    // finding 1 of the volume's fix round (the changes held grew with every
    // step of a drag the server did not show yet). Technique: state
    // transition under a flood; equivalence classes of a change (the same
    // kind and direction, another kind, another direction). Oracle: the
    // newest change of a kind and direction says what is shown, so one held
    // is all a reading or the bound has to let go.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    let asked = |session: &Session, change: Change| {
        requests(session.snapshot().expect("read"), &change).expect("asked")
    };
    // The input's level and its mute: another direction, another kind.
    let level = asked(&session, Change::Volume(Direction::Input, 40));
    session.change(&level, now).expect("sent");
    let muted = asked(&session, Change::Muted(Direction::Input, true));
    session.change(&muted, now).expect("sent");
    let steps: u32 = 2_000;
    let mut last = now;
    for step in 1..=steps {
        last = now + PACE.answer * step;
        let percent = if step % 2 == 0 { 90 } else { 10 };
        let dragged = asked(&session, Change::Volume(Direction::Output, percent));
        session.change(&dragged, last).expect("sent");
        session.sent(usize::MAX);
    }
    let published = Published::of(session.snapshot());
    assert_eq!(published.output.volume, Some(90), "the newest step shown");
    assert_eq!(published.input.volume, Some(40), "another direction held");
    assert!(published.input.muted, "another kind held");
    assert_eq!(session.held(), Some(now), "the input's, held longest");
    // The input's changes let go at their bound: what is held is the
    // newest step alone, not the first of two thousand.
    assert!(session.settle(now + PACE.answer));
    assert_eq!(session.held(), Some(last), "one step held, the newest");
    let published = Published::of(session.snapshot());
    assert_eq!(published.output.volume, Some(90));
    assert_eq!(published.input.volume, Some(80), "the server's again");
    // A reading that shows the newest step lets nothing go: a step before
    // it asked the same, and the server may have taken that one alone. Its
    // bound lets it go, nothing shown changing.
    assert_eq!(session.received(&event(), last), Ok(Vec::new()));
    session.sent(usize::MAX);
    graph.outputs[0].volumes = vec![NORM * 9 / 10; 2];
    assert_eq!(
        answered_reading(&mut session, &mut graph, 10 + steps, last),
        [Heard::Read]
    );
    assert_eq!(session.held(), Some(last), "an earlier step asked the same");
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(90));
    assert!(!session.settle(last + PACE.answer), "nothing shown changes");
    assert_eq!(session.held(), None);
    assert_eq!(Published::of(session.snapshot()).output.volume, Some(90));
}

#[test]
fn a_refused_change_is_heard_and_the_server_s_state_read_again() {
    // Requirement: decision 0217, what is shown is the owner's. Technique:
    // state transition (refused with and without a reading running).
    // Oracle: the server's error answers its request's tag.
    let now = Instant::now();
    let mut graph = Graph::laptop();
    let mut session = opened(&mut graph, now);
    session
        .change(
            &[Request::Mute(
                Direction::Output,
                "speakers".to_owned(),
                true,
            )],
            now,
        )
        .expect("sent");
    session.sent(usize::MAX);
    assert!(Published::of(session.snapshot()).output.muted);
    assert_eq!(
        session.received(&failed(8, NO_ENTITY), now),
        Ok(vec![Heard::Refused(NO_ENTITY)])
    );
    assert_eq!(
        commands(session.outgoing()),
        [(20, 9), (22, 10), (24, 11), (89, 12), (32, 13)]
    );
    // Refused again while that reading runs: one more after it.
    session
        .change(
            &[Request::Mute(
                Direction::Output,
                "speakers".to_owned(),
                true,
            )],
            now,
        )
        .expect("sent");
    session.sent(usize::MAX);
    assert_eq!(
        session.received(&failed(14, NO_ENTITY), now),
        Ok(vec![Heard::Refused(NO_ENTITY)])
    );
    // Every change let go: the reading running shows the server's word,
    // and one more follows it.
    assert_eq!(
        answered_reading(&mut session, &mut graph, 9, now),
        [Heard::Read]
    );
    assert!(!Published::of(session.snapshot()).output.muted);
    assert_eq!(
        answered_reading(&mut session, &mut graph, 15, now),
        [Heard::Read]
    );
    assert!(
        !Published::of(session.snapshot()).output.muted,
        "the server's word"
    );
}

#[test]
fn what_breaks_the_protocol_or_refuses_the_session_ends_it() {
    // Requirement: decision 0241, a reply to nothing asked breaks the
    // protocol; the server's refusal of the client. Technique: partition of
    // the ways a server fails. Oracle: the protocol's descriptor and tags.
    let now = Instant::now();
    let mut session = Session::new(now);
    assert_eq!(
        session.received(&failed(0, played::ACCESS), now),
        Err(Error::Failed(played::ACCESS))
    );
    let mut session = Session::new(now);
    assert_eq!(
        session.received(&reply(99, &[]), now),
        Err(Error::Unexpected(99))
    );
    // Audio's channel, which no stream was opened for.
    let mut session = Session::new(now);
    let audio: Vec<u8> = [0_u32, 3, 0, 0, 0]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
    assert!(matches!(
        session.received(&audio, now),
        Err(Error::Protocol(_))
    ));
    // A version older than the reader's, and an answer of another form.
    let mut session = Session::new(now);
    assert!(matches!(
        session.received(&reply(0, &[b'L', 0, 0, 0, 30]), now),
        Err(Error::Protocol(_))
    ));
    let mut session = Session::new(now);
    assert!(matches!(
        session.received(&reply(1, b"1"), now),
        Err(Error::Protocol(_))
    ));
    let mut session = Session::new(now);
    assert!(matches!(
        session.received(&reply(2, b"1"), now),
        Err(Error::Protocol(_))
    ));
    let mut session = Session::new(now);
    assert!(matches!(
        session.received(&reply(3, b"1"), now),
        Err(Error::Protocol(_))
    ));
    // A command the client does not take is passed over.
    let mut session = Session::new(now);
    let mut other = vec![b'L', 0, 0, 0, 9, b'L', 0xff, 0xff, 0xff, 0xff];
    let mut packet: Vec<u8> = [
        u32::try_from(other.len()).expect("short"),
        u32::MAX,
        0,
        0,
        0,
    ]
    .iter()
    .flat_map(|word| word.to_be_bytes())
    .collect();
    packet.append(&mut other);
    assert_eq!(session.received(&packet, now), Ok(Vec::new()));
}

#[test]
fn a_server_that_reads_nothing_ends_the_session_past_the_queue() {
    // Requirement: decision 0241's bound on what waits. Technique:
    // boundary. Oracle: QUEUE.
    let now = Instant::now();
    let mut session = Session::new(now);
    let change = [Request::Mute(
        Direction::Output,
        "speakers".to_owned(),
        true,
    )];
    while session.outgoing().len() + 64 <= QUEUE {
        session.change(&change, now).expect("within the queue");
    }
    let mut ended = Ok(());
    for _ in 0..64 {
        ended = ended.and_then(|()| session.change(&change, now));
    }
    assert_eq!(ended, Err(Error::Flooded));
    let later = now + PACE.answer;
    session.sent(usize::MAX);
    session.change(&change, later).expect("read again");
    assert_eq!(session.oldest(), Some(now), "the oldest unanswered");
}

/// The object's answer to `call`.
fn answer(call: &Message, published: &Published) -> Message {
    match object::handled(call, published).expect("handled") {
        Handled::Answer(answer) => answer,
        Handled::Change(change) => panic!("asked {change:?}"),
    }
}

/// A call of the object's `member` of `interface` with `body`, as the
/// daemon receives it.
fn object_call(interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
    handed(sent(interface, member, body))
}

/// A call of the object's `member` of `interface` with `body`, as a client
/// sends it.
fn sent(interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The body of a write of `property` to `value`.
fn setting(property: &str, value: Value) -> Vec<Value> {
    vec![
        INTERFACE.word().into(),
        property.into(),
        Value::Variant(Box::new(value)),
    ]
}

/// A write of `property` to `value`, as the daemon receives it.
fn set(property: &str, value: Value) -> Message {
    object_call(PROPERTIES, "Set", setting(property, value))
}

/// The properties a client writes.
const WRITABLE: [&str; 6] = [
    "OutputVolume",
    "OutputMuted",
    "Output",
    "InputVolume",
    "InputMuted",
    "Input",
];

#[test]
fn the_object_answers_its_properties_and_hands_on_each_write() {
    // Requirement: M22.19, the interface on the session bus (Q-629).
    // Technique: decision table over each method, property and value type.
    // Oracle: the D-Bus Specification's properties interface, the
    // introspection.
    let published = Published::of(Some(&laptop_sound()));
    let introspected = answer(
        &object_call(INTROSPECTABLE, "Introspect", vec![]),
        &published,
    );
    assert_eq!(
        introspected.body().expect("a body"),
        [Value::from(object::INTROSPECTION)]
    );
    // A call whose arguments do not read is refused.
    let unread = answer(
        &broken(&object_call(
            PROPERTIES,
            "Get",
            vec![INTERFACE.word().into(), "OutputVolume".into()],
        )),
        &published,
    );
    assert_eq!(
        error_name(&unread).as_deref(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );
    // Every object answers a peer's ping, as the D-Bus Specification has
    // it, and the machine's identity is not told.
    let pinged = answer(&object_call(PEER, "Ping", vec![]), &published);
    assert_eq!(pinged.kind(), Kind::MethodReturn);
    let nothing: [Value; 0] = [];
    assert_eq!(pinged.body().expect("a body"), nothing);
    let identity = answer(&object_call(PEER, "GetMachineId", vec![]), &published);
    assert_eq!(
        error_name(&identity).as_deref(),
        Some("org.freedesktop.DBus.Error.UnknownMethod")
    );
    let all = answer(
        &object_call(PROPERTIES, "GetAll", vec![INTERFACE.word().into()]),
        &published,
    );
    let all = all.body().expect("a body")[0]
        .array()
        .expect("a dictionary")
        .clone();
    assert_eq!(all.entries().count(), 9);
    for (name, value) in published.properties().expect("made") {
        assert_eq!(
            all.entry(name).and_then(Value::variant),
            Some(&value),
            "{name}"
        );
        // Each also read alone.
        let read = answer(
            &object_call(
                PROPERTIES,
                "Get",
                vec![INTERFACE.word().into(), name.into()],
            ),
            &published,
        );
        assert_eq!(read.body().expect("a body")[0].variant(), Some(&value));
        // Each named in the introspection with its type and its access.
        let access = if WRITABLE.contains(&name) {
            "readwrite"
        } else {
            "read"
        };
        let declared = format!(
            "name=\"{name}\" type=\"{}\" access=\"{access}\"",
            value.type_of()
        );
        assert!(object::INTROSPECTION.contains(&declared), "{declared}");
    }
}

#[test]
fn each_write_is_handed_on_as_its_change_and_a_wrong_one_refused() {
    // Requirement: M22.19, the writable properties. Technique: decision
    // table over each property and value type. Oracle: the introspection's
    // access and types, the D-Bus Specification's errors.
    let published = Published::of(Some(&laptop_sound()));
    // Every write handed on as its change.
    let writes = [
        (
            "OutputVolume",
            Value::Int32(30),
            Change::Volume(Direction::Output, 30),
        ),
        (
            "InputVolume",
            Value::Int32(0),
            Change::Volume(Direction::Input, 0),
        ),
        (
            "OutputMuted",
            true.into(),
            Change::Muted(Direction::Output, true),
        ),
        (
            "InputMuted",
            false.into(),
            Change::Muted(Direction::Input, false),
        ),
        (
            "Output",
            "hdmi".into(),
            Change::Device(Direction::Output, "hdmi".to_owned()),
        ),
        (
            "Input",
            "mic".into(),
            Change::Device(Direction::Input, "mic".to_owned()),
        ),
    ];
    for (property, value, change) in writes {
        match object::handled(&set(property, value), &published).expect("handled") {
            Handled::Change(asked) => assert_eq!(asked, change),
            Handled::Answer(answer) => panic!("{property} answered {answer:?}"),
        }
    }
    // And every wrong one refused by its name.
    let refusals = [
        (set("OutputVolume", Value::Int32(101)), "InvalidArgs"),
        (set("OutputVolume", Value::Int32(-1)), "InvalidArgs"),
        (set("InputVolume", true.into()), "InvalidArgs"),
        (set("OutputMuted", Value::Int32(1)), "InvalidArgs"),
        (set("Input", Value::Int32(1)), "InvalidArgs"),
        (set("Outputs", "x".into()), "PropertyReadOnly"),
        (set("Recording", true.into()), "PropertyReadOnly"),
        (set("Loudness", true.into()), "UnknownProperty"),
        (
            object_call(
                PROPERTIES,
                "Get",
                vec![INTERFACE.word().into(), "Loudness".into()],
            ),
            "UnknownProperty",
        ),
        (
            object_call(
                PROPERTIES,
                "Get",
                vec!["org.example.Other".into(), "Output".into()],
            ),
            "UnknownInterface",
        ),
        (
            object_call(PROPERTIES, "Get", vec![INTERFACE.word().into()]),
            "InvalidArgs",
        ),
        (object_call(INTERFACE, "Louder", vec![]), "UnknownMethod"),
    ];
    for (asked, refused) in refusals {
        let answer = answer(&asked, &published);
        assert_eq!(
            error_name(&answer).as_deref(),
            Some(format!("org.freedesktop.DBus.Error.{refused}").as_str()),
            "{asked:?}"
        );
    }
}

#[test]
fn a_change_s_answer_names_why_it_was_refused() {
    // Requirement: M22.19, a refusal the shell can tell apart. Technique:
    // partition of the refusals. Oracle: the interface's error names.
    let asked = set("OutputVolume", Value::Int32(10));
    assert_eq!(
        object::change_answer(&asked, Ok(())).expect("made").kind(),
        Kind::MethodReturn
    );
    for (refusal, name) in [
        (Refusal::NoServer, "NoSoundServer"),
        (Refusal::NoDevice, "NoDevice"),
        (Refusal::Unknown("x".to_owned()), "UnknownDevice"),
    ] {
        let answer = object::change_answer(&asked, Err(&refusal)).expect("made");
        assert_eq!(
            error_name(&answer).as_deref(),
            Some(format!("de.ts13.atomos.SettingsDaemon.Error.{name}").as_str())
        );
    }
}

#[test]
fn only_what_changed_is_announced() {
    // Requirement: M22.19, every change announced by PropertiesChanged.
    // Technique: partition (nothing, one property). Oracle: the D-Bus
    // Specification's PropertiesChanged.
    let before = Published::of(Some(&laptop_sound()));
    assert!(object::changed(&before, &before).expect("made").is_none());
    let mut now = before.clone();
    now.recording = true;
    let signal = object::changed(&before, &now)
        .expect("made")
        .expect("a change");
    let body = signal.body().expect("a body");
    assert_eq!(body[0], Value::from(INTERFACE.word()));
    let changed = body[1].array().expect("a dictionary");
    assert_eq!(changed.entries().count(), 1);
    assert_eq!(
        changed.entry("Recording").and_then(Value::variant),
        Some(&Value::Boolean(true))
    );
    assert!(object::of_object(&set("Output", "x".into())));
}

/// A machine whose sound server holds `graph`, its daemon serving and the
/// sound read.
fn sounding(graph: Graph) -> Machine {
    let mut machine = Machine::serving(Setup {
        sound: Sounding::Played(graph),
        ..Setup::laptop()
    });
    awaited("the sound read", || {
        volume(&mut machine, "OutputVolume") >= 0
    });
    machine
}

/// The sound's property `name`, as a client reads it.
fn property(machine: &mut Machine, name: &str) -> Value {
    machine
        .client
        .property(
            NAME.word(),
            PATH,
            INTERFACE,
            name,
            Timeout::Answer.duration(),
        )
        .expect("the property")
}

/// The sound's level `name`, -1 for none.
fn volume(machine: &mut Machine, name: &str) -> i32 {
    property(machine, name).int32().expect("an int32")
}

/// `property` written to `value` by the client: the error's name where it
/// was refused.
fn written(machine: &mut Machine, property: &str, value: Value) -> Result<(), String> {
    match machine.client.call(
        &sent(PROPERTIES, "Set", setting(property, value)),
        Timeout::Answer.duration(),
    ) {
        Ok(_) => Ok(()),
        Err(atomos_dbus::connection::Error::Refused { name, .. }) => Err(name),
        Err(error) => panic!("{}", atomos_error::said(&error)),
    }
}

/// The played server.
fn server(machine: &Machine) -> &played::Sound {
    machine.sound.as_ref().expect("a sound server")
}

#[test]
fn the_daemon_publishes_the_server_s_sound_and_follows_its_changes() {
    // Requirement: M22.12, the volume through the PulseAudio server (M22.136,
    // decision 0241); M22.19, every change announced. Technique: state
    // transition over the server's changes. Oracle: the played server's
    // graph.
    let mut machine = sounding(Graph::laptop());
    assert_eq!(volume(&mut machine, "OutputVolume"), 50);
    assert_eq!(volume(&mut machine, "InputVolume"), 80);
    assert_eq!(property(&mut machine, "Output"), Value::from("speakers"));
    assert_eq!(property(&mut machine, "Recording"), Value::Boolean(false));
    // Another client -- the Settings -- changes the speakers; something
    // records.
    server(&machine).change(|graph| {
        graph.outputs[0].volumes = vec![NORM / 10; 2];
        graph
            .recordings
            .push(Some("org.example.Recorder".to_owned()));
    });
    awaited("the server's change", || {
        volume(&mut machine, "OutputVolume") == 10
    });
    assert_eq!(property(&mut machine, "Recording"), Value::Boolean(true));
    // A second output comes.
    server(&machine).change(|graph| {
        graph
            .outputs
            .push(Node::stereo("hdmi", "HDMI", 100, "hdmi-output-0"));
    });
    awaited("the second output", || {
        property(&mut machine, "Outputs")
            .array()
            .is_some_and(|outputs| outputs.items().len() == 2)
    });
}

/// The entries of the list property `name`, each its key and its name.
fn entries(machine: &mut Machine, name: &str) -> Vec<(String, String)> {
    property(machine, name)
        .array()
        .expect("a list")
        .items()
        .iter()
        .map(|entry| {
            let fields = entry.fields().expect("an entry");
            let text = |at: usize| {
                fields
                    .get(at)
                    .and_then(Value::string)
                    .expect("a string")
                    .to_owned()
            };
            (text(0), text(1))
        })
        .collect()
}

#[test]
fn the_daemon_publishes_the_desktop_s_fixture_as_every_reader_shows_it() {
    // Requirement: clarity round 3, root D1; the soundnames review,
    // finding 6: the shell's words come from this daemon, so the daemon is
    // held to what every reader shows. Technique: the desktop's fixture in
    // its three states, served over the protocol and read over the bus.
    // Oracle: `atomos_desktop_testkit::sound::shown`, written out by hand,
    // which the shell's fake daemon and the Settings' Sound page are held
    // to as well.
    for state in sound_fixture::State::ALL {
        let mut machine = sounding(Graph::of(&sound_fixture::laptop_at(state)));
        let shown = sound_fixture::shown(state);
        let owned = |listed: &[(&str, &str)]| -> Vec<(String, String)> {
            listed
                .iter()
                .map(|(key, name)| ((*key).to_owned(), (*name).to_owned()))
                .collect()
        };
        awaited("the fixture read", || {
            entries(&mut machine, "Outputs") == owned(&shown.outputs)
        });
        assert_eq!(entries(&mut machine, "Inputs"), owned(&shown.inputs));
        assert_eq!(property(&mut machine, "Output"), Value::from(shown.output));
        assert_eq!(property(&mut machine, "Input"), Value::from(shown.input));
        assert_eq!(
            volume(&mut machine, "OutputVolume"),
            i32::from(shown.output_volume),
            "{state:?}"
        );
        assert_eq!(
            property(&mut machine, "OutputMuted"),
            Value::Boolean(shown.output_muted),
            "{state:?}"
        );
        assert_eq!(
            volume(&mut machine, "InputVolume"),
            i32::from(shown.input_volume)
        );
    }
}

#[test]
fn a_write_reaches_the_server_and_is_published_before_its_answer() {
    // Requirement: M22.12, the slider moves the volume, mutes at nought and
    // chooses the device. Technique: state transition through the bus.
    // Oracle: the requests the played server took, and the property read
    // right after the write's answer.
    let mut machine = sounding(Graph::laptop());
    assert_eq!(
        written(&mut machine, "OutputVolume", Value::Int32(30)),
        Ok(())
    );
    assert_eq!(
        volume(&mut machine, "OutputVolume"),
        30,
        "published before the answer"
    );
    let thirty = NORM * 30 / 100;
    awaited("the volume taken", || {
        server(&machine).changes() == [format!("volume output speakers [{thirty}, {thirty}]")]
    });
    assert_eq!(
        written(&mut machine, "OutputVolume", Value::Int32(0)),
        Ok(())
    );
    assert_eq!(property(&mut machine, "OutputMuted"), Value::Boolean(true));
    assert_eq!(written(&mut machine, "OutputMuted", false.into()), Ok(()));
    assert_eq!(volume(&mut machine, "OutputVolume"), i32::from(RAISED));
    assert_eq!(written(&mut machine, "InputMuted", true.into()), Ok(()));
    server(&machine).change(|graph| {
        graph
            .outputs
            .push(Node::stereo("hdmi", "HDMI", 100, "hdmi-output-0"));
    });
    awaited("the second output", || {
        property(&mut machine, "Outputs")
            .array()
            .is_some_and(|outputs| outputs.items().len() == 2)
    });
    assert_eq!(written(&mut machine, "Output", "hdmi".into()), Ok(()));
    assert_eq!(property(&mut machine, "Output"), Value::from("hdmi"));
    assert_eq!(
        written(&mut machine, "Input", "speakers.monitor".into()),
        Err("de.ts13.atomos.SettingsDaemon.Error.UnknownDevice".to_owned())
    );
    let quarter = NORM * u32::from(RAISED) / 100;
    awaited("every change taken in order", || {
        server(&machine).changes()
            == [
                format!("volume output speakers [{thirty}, {thirty}]"),
                "volume output speakers [0, 0]".to_owned(),
                "mute output speakers true".to_owned(),
                format!("volume output speakers [{quarter}, {quarter}]"),
                "mute output speakers false".to_owned(),
                "mute input microphone true".to_owned(),
                "default output hdmi".to_owned(),
            ]
    });
}

#[test]
fn a_change_the_server_refuses_is_said_and_its_state_shown_again() {
    // Requirement: decision 0217, what is shown is the owner's word.
    // Technique: state transition. Oracle: the played server's graph.
    let mut graph = Graph::laptop();
    graph.refusing = true;
    let mut machine = sounding(graph);
    assert_eq!(written(&mut machine, "OutputMuted", true.into()), Ok(()));
    machine.journal.awaited(
        &SETTINGSD_SOUND_CHANGE_REFUSED,
        "the sound server refused a change (error 5)",
    );
    awaited("the server's word again", || {
        property(&mut machine, "OutputMuted") == Value::Boolean(false)
    });
}

#[test]
fn without_a_server_nothing_is_known_and_a_change_is_refused_until_it_comes() {
    // Requirement: M22.19, the daemon serves the rest without the sound;
    // the server tried again. Technique: state transition (absent, come).
    // Oracle: the interface's -1 and its NoSoundServer.
    let mut machine = Machine::serving(Setup {
        sound: Sounding::Absent,
        ..Setup::laptop()
    });
    machine
        .journal
        .awaited(&SETTINGSD_SOUND_SERVER_UNREACHED, "the sound server at ");
    assert_eq!(volume(&mut machine, "OutputVolume"), -1);
    assert_eq!(
        property(&mut machine, "Outputs")
            .array()
            .map(|a| a.items().len()),
        Some(0)
    );
    assert_eq!(
        written(&mut machine, "OutputVolume", Value::Int32(10)),
        Err("de.ts13.atomos.SettingsDaemon.Error.NoSoundServer".to_owned())
    );
    let place = machine.directory.path().join(common::machine::SOUND);
    machine.sound = Some(played::Sound::start(&place, Graph::laptop()).expect("the sound server"));
    awaited("the server reached", || {
        volume(&mut machine, "OutputVolume") == 50
    });
    // With no runtime directory named, there is no server to reach.
    let mut unnamed = Machine::serving(Setup::laptop());
    assert_eq!(volume(&mut unnamed, "OutputVolume"), -1);
    assert_eq!(
        written(&mut unnamed, "OutputMuted", true.into()),
        Err("de.ts13.atomos.SettingsDaemon.Error.NoSoundServer".to_owned())
    );
}

#[test]
fn a_server_that_ends_the_session_is_reached_again_at_once() {
    // Requirement: a socket-activated server restarted is spoken to again
    // at once. Technique: state transition. Oracle: the played server's
    // count of clients.
    let mut machine = sounding(Graph::laptop());
    server(&machine).end();
    machine.journal.awaited(&SETTINGSD_SOUND_SESSION_ENDED, "");
    awaited("a second client", || server(&machine).clients() == 2);
    awaited("the sound read again", || {
        volume(&mut machine, "OutputVolume") == 50
    });
}

#[test]
fn a_server_that_ends_every_session_is_reached_again_at_once_once_a_first_wait() {
    // Requirement: R22.5, idle means silent -- a server that ends each
    // session as soon as it has said its state is no loop. Technique: state
    // transition over time. Oracle: the test's pace (a first wait of 50 ms,
    // a longest of 100 ms): the sixth client comes after a first wait and a
    // longest at the least -- at once, after 50 ms, at once, after 100 ms,
    // at once.
    let mut ending = Graph::laptop();
    ending.ending = true;
    let start = Instant::now();
    let machine = Machine::serving(Setup {
        sound: Sounding::Played(ending),
        ..Setup::laptop()
    });
    awaited("six clients", || server(&machine).clients() >= 6);
    let took = start.elapsed();
    assert!(
        took >= PACE.retry_first + PACE.retry_longest,
        "six clients in {took:?}"
    );
}

#[test]
fn a_server_that_never_stops_sending_holds_back_none_of_the_daemon_s_work() {
    // Requirement: decision 0241's bounds; M22.19, the daemon's other
    // functions beside the sound. Technique: error guessing (a hostile
    // server). Oracle: the daemon's own object answering while the server
    // sends.
    let mut flooding = Graph::laptop();
    flooding.flooding = true;
    let mut machine = Machine::serving(Setup {
        sound: Sounding::Played(flooding),
        ..Setup::laptop()
    });
    machine.journal.awaited(
        &SETTINGSD_SOUND_SERVER_REACHED,
        "speaking to the sound server",
    );
    for _ in 0..3 {
        assert!(
            (-1..=100).contains(&volume(&mut machine, "OutputVolume")),
            "answered"
        );
    }
}

#[test]
fn an_answer_that_came_in_time_is_read_before_its_deadline_is_judged() {
    // Requirement: decision 0217's bound, a server's fault alone ending a
    // session. Technique: boundary value (served first past the deadline,
    // the answer waiting in the socket). Oracle: the played server answers
    // each request at once.
    let directory = tempfile::tempdir().expect("a directory");
    let place = directory.path().join(SOUND);
    let played = played::Sound::start(&place, Graph::laptop()).expect("the sound server");
    let mut journal = Journal::default();
    let mut connection = Connection::start(
        &place,
        (PACE.retry_first, PACE.retry_longest),
        PACE.answer,
        Instant::now(),
        &mut journal,
    );
    let log = || format!("{:?}", played.changes());
    served_until_it(
        &mut connection,
        &mut journal,
        "the sound",
        &log,
        |connection| connection.snapshot().is_some(),
    );
    let asked = connection.ask(
        &Change::Volume(Direction::Output, 20),
        Instant::now(),
        &mut journal,
    );
    assert_eq!(asked, Ok(true));
    awaited("the change taken", || !played.changes().is_empty());
    // The daemon served late -- a round that took past the deadline --, the
    // answer waiting for it.
    connection.serve(Instant::now() + PACE.answer * 2, &mut journal);
    assert!(
        connection.snapshot().is_some(),
        "the session kept: {}",
        journal.text()
    );
}

#[test]
fn a_socket_full_closed_or_reset_ends_the_session() {
    // Requirement: decision 0241's bounds -- what waits to be sent within
    // the queue -- and a server gone over what was sent to it. Technique:
    // error guessing over the socket's failures. Oracle: the kernel's
    // sockets: a full one takes no more and is waited on for writing, a
    // write to one its server closed fails (EPIPE), and a read of one closed
    // over bytes it never read is reset (ECONNRESET).
    let directory = tempfile::tempdir().expect("a directory");
    let place = directory.path().join(SOUND);
    let played = played::Sound::start(&place, Graph::laptop()).expect("the sound server");
    let mut journal = Journal::default();
    let mut connection = Connection::start(
        &place,
        (PACE.retry_first, PACE.retry_longest),
        PACE.answer,
        Instant::now(),
        &mut journal,
    );
    let log = || format!("{:?}", played.changes());
    served_until_it(
        &mut connection,
        &mut journal,
        "the sound",
        &log,
        |connection| connection.snapshot().is_some(),
    );
    played.change(|graph| graph.deaf = true);
    // Asked until the socket takes no more: the rest waits to be written.
    let mut level = 20;
    let mut ask = |connection: &mut Connection, journal: &mut Journal| {
        level = 50 - level;
        connection.ask(
            &Change::Volume(Direction::Output, level),
            Instant::now(),
            journal,
        )
    };
    while !waits_to_write(&connection) {
        assert_eq!(ask(&mut connection, &mut journal), Ok(true));
    }
    // Past the queue the session ends, and another opens at once; the
    // change that ended it is refused as having no server, not taken as
    // sent (review finding 4 of the volume's fix round).
    let refused = loop {
        assert!(
            journal.count(
                &SETTINGSD_SOUND_SESSION_ENDED,
                "bytes waited for the sound server"
            ) == 0,
            "a change taken as sent, though sending it ended the session"
        );
        if let Err(refusal) = ask(&mut connection, &mut journal) {
            break refusal;
        }
    };
    assert_eq!(refused, Refusal::NoServer);
    assert!(
        journal.count(
            &SETTINGSD_SOUND_SESSION_ENDED,
            "bytes waited for the sound server"
        ) > 0,
        "{}",
        journal.text()
    );
    awaited("the second client", || played.clients() == 2);
    // Its server gone before it wrote: the write fails.
    played.end();
    awaited("the server gone", || hung_up(&connection));
    connection.serve(Instant::now(), &mut journal);
    assert!(
        journal.count(&SETTINGSD_SOUND_SESSION_ENDED, "Broken pipe") > 0,
        "{}",
        journal.text()
    );
    // The next, written to and gone without reading it: reset.
    served_until_it(
        &mut connection,
        &mut journal,
        "a third session",
        &log,
        |connection| {
            connection
                .watched()
                .is_some_and(|(_, flags)| flags == PollFlags::IN)
        },
    );
    awaited("the third client", || played.clients() == 3);
    played.end();
    awaited("the server gone", || hung_up(&connection));
    connection.serve(Instant::now(), &mut journal);
    assert!(
        journal.count(&SETTINGSD_SOUND_SESSION_ENDED, "Connection reset by peer") > 0,
        "{}",
        journal.text()
    );
}

/// Whether `connection` waits for its socket to take what waits.
fn waits_to_write(connection: &Connection) -> bool {
    connection
        .watched()
        .is_some_and(|(_, flags)| flags.contains(PollFlags::OUT))
}

/// Whether the server hung up `connection`'s socket.
fn hung_up(connection: &Connection) -> bool {
    let Some((descriptor, _)) = connection.watched() else {
        return false;
    };
    let mut waited = [PollFd::new(&descriptor, PollFlags::empty())];
    let zero = atomos_syscall::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut waited, Some(&zero)).expect("the look");
    waited[0].revents().contains(PollFlags::HUP)
}

#[test]
fn a_server_that_hangs_garbles_or_refuses_is_left_and_tried_again() {
    // Requirement: decision 0217's ten seconds (a fifth here), decision
    // 0241's bounds. Technique: partition of the server's failures. Oracle:
    // the journal's words and the played server's count of clients.
    let mut machine = sounding(Graph::laptop());
    server(&machine).change(|graph| graph.silent = true);
    machine.journal.awaited(
        &SETTINGSD_SOUND_SESSION_ENDED,
        "a request was not answered within 0.2 s",
    );
    awaited("nothing known", || {
        volume(&mut machine, "OutputVolume") == -1
    });
    awaited("tried again", || server(&machine).clients() >= 2);
    server(&machine).change(|graph| graph.silent = false);
    awaited("read again", || volume(&mut machine, "OutputVolume") == 50);
    let mut garbled = Graph::laptop();
    garbled.garbling = true;
    let machine = Machine::serving(Setup {
        sound: Sounding::Played(garbled),
        ..Setup::laptop()
    });
    machine.journal.awaited(
        &SETTINGSD_SOUND_SESSION_ENDED,
        "the sound server's packet breaks the protocol",
    );
    let mut denied = Graph::laptop();
    denied.denying = true;
    let machine = Machine::serving(Setup {
        sound: Sounding::Played(denied),
        ..Setup::laptop()
    });
    machine.journal.awaited(
        &SETTINGSD_SOUND_SESSION_ENDED,
        "the sound server answered error 1",
    );
    awaited("tried again", || server(&machine).clients() >= 2);
}

#[test]
fn the_daemon_idle_with_the_sound_followed_wakes_for_its_watchdog_alone() {
    // Requirement: M22.19, "event-driven only, at most 60 wakeups an hour"
    // (R22.5). Technique: counting over a watched interval. Oracle: the
    // watchdog's beats bound the rounds -- with the sound read and nothing
    // changing, every round is a beat.
    let beat = Duration::from_millis(100);
    let machine = Machine::serving(Setup {
        sound: Sounding::Played(Graph::laptop()),
        watchdog: Some(beat * 2),
        ..Setup::laptop()
    });
    machine.journal.awaited(
        &SETTINGSD_SOUND_SERVER_REACHED,
        "speaking to the sound server",
    );
    let told = || machine.told.states().len();
    // Settled: the reading done, a beat past it.
    let first = told();
    machine
        .told
        .awaited_where("a beat", Timeout::Answer.duration(), |states| {
            states.len() > first
        })
        .expect("a beat");
    // Ordering: Relaxed -- a count of the daemon's rounds whose own value is all that is read; it
    // publishes no other data.
    let (rounds, beats) = (
        machine.rounds.load(std::sync::atomic::Ordering::Relaxed),
        told(),
    );
    machine
        .told
        .awaited_where("five beats more", Timeout::Answer.duration(), |states| {
            states.len() >= beats + 5
        })
        .expect("five beats more");
    // Ordering: Relaxed -- a count of the daemon's rounds whose own value is all that is read; it
    // publishes no other data.
    let woke = machine.rounds.load(std::sync::atomic::Ordering::Relaxed) - rounds;
    let beaten = told() - beats;
    assert!(woke <= beaten + 1, "{woke} rounds for {beaten} beats");
}
