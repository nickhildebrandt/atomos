// SPDX-License-Identifier: Apache-2.0

//! The sound model held to what PipeWire's daemon and WirePlumber send for
//! a laptop's card -- its profiles, routes and nodes as ACP makes them
//! (`alsa-acp-device.c`) -- and to what PipeWire's own `PulseAudio` server
//! writes for each change (`pulse-server.c`).

use proptest::prelude::*;

use super::channels::{NORM, Position, from_linear, to_linear};
use super::{
    Ask, CONFIGURED_SINK, CONFIGURED_SOURCE, Change, Direction, Graph, JSON, MOST_VALUES, Port,
    Refusal, Sound, Write, naming, write,
};
use crate::param::{Availability, ParamId, Profile, Props, Route};
use crate::permissions::Permissions;
use crate::pod::{Elements, Object, Property, Text, Value};
use crate::properties::Properties;
use crate::protocol::{
    DeviceInfo, Event, MetadataProperty, NodeInfo, Param, ParamInfo, Refusal as Refused,
};
use crate::registry::Global;

/// The card's global.
const CARD: u32 = 40;
/// The laptop's speakers' sink.
const SPEAKERS: u32 = 41;
/// The laptop's microphone's source.
const MICROPHONE: u32 = 42;
/// A stream a browser plays.
const BROWSER: u32 = 43;
/// The `default` metadata object.
const METADATA: u32 = 44;
/// A sink of no card's: a virtual one.
const VIRTUAL: u32 = 45;

/// `SPA_PARAM_INFO_READWRITE`, its serial clear.
const READWRITE: u32 = 0b110;
/// The serial a changed parameter toggles (`SPA_PARAM_INFO_SERIAL`).
const SERIAL: u32 = 1;

fn text(text: &str) -> Text {
    text.parse().expect("a text of no nought")
}

fn properties(items: &[(&str, &str)]) -> Properties {
    items.iter().fold(Properties::new(), |held, (key, value)| {
        held.with(text(key), text(value))
    })
}

fn global(id: u32, kind: &str, items: &[(&str, &str)]) -> Event {
    Event::Global(Global {
        id,
        permissions: Permissions::ALL,
        kind: text(kind),
        version: 3,
        properties: properties(items),
    })
}

fn node_info(id: u32, items: &[(&str, &str)], props_flags: u32) -> Event {
    Event::NodeInfo(NodeInfo {
        id,
        most_input_ports: 0,
        most_output_ports: 0,
        input_ports: None,
        output_ports: None,
        state: None,
        properties: Some(properties(items)),
        params: Some(vec![ParamInfo {
            id: ParamId::Props.number(),
            flags: props_flags,
        }]),
    })
}

fn device_info(id: u32, flags: u32) -> Event {
    Event::DeviceInfo(DeviceInfo {
        id,
        properties: Some(properties(&[
            ("device.name", "alsa_card.pci-0000_00_1f.3"),
            ("device.form-factor", "internal"),
        ])),
        params: Some(
            [
                ParamId::EnumProfile,
                ParamId::Profile,
                ParamId::EnumRoute,
                ParamId::Route,
            ]
            .iter()
            .map(|id| ParamInfo {
                id: id.number(),
                flags,
            })
            .collect(),
        ),
    })
}

fn property(key: u32, value: Value) -> Property {
    Property {
        key,
        flags: 0,
        value,
    }
}

fn props(volumes: &[f32], map: &[u32], mute: bool) -> Value {
    Props {
        mute: Some(mute),
        channel_volumes: Some(volumes.to_vec()),
        channel_map: Some(map.to_vec()),
        ..Props::default()
    }
    .value()
}

fn profile(index: i32, name: &str, sinks: i32, sources: i32, available: u32) -> Value {
    let class =
        |name: &str, count: i32| Value::Struct(vec![Value::String(text(name)), Value::Int(count)]);
    Value::Object(Object {
        kind: 0x4_0007,
        id: 8,
        properties: vec![
            property(1, Value::Int(index)),
            property(2, Value::String(text(name))),
            property(3, Value::String(text(&format!("{name} described")))),
            property(4, Value::Int(index * 100)),
            property(5, Value::Id(available)),
            property(
                7,
                Value::Struct(vec![
                    Value::Int(2),
                    class("Audio/Sink", sinks),
                    class("Audio/Source", sources),
                ]),
            ),
        ],
    })
}

fn active_profile(index: i32) -> Value {
    Value::Object(Object {
        kind: 0x4_0007,
        id: 9,
        properties: vec![property(1, Value::Int(index))],
    })
}

/// A route of the card: `active` with volumes where it is one the card has
/// on (`SPA_PARAM_Route`), else one it offers (`SPA_PARAM_EnumRoute`).
fn route(
    index: i32,
    output: bool,
    name: &str,
    available: u32,
    profiles: &[i32],
    active: Option<Value>,
) -> Value {
    let mut properties = vec![
        property(1, Value::Int(index)),
        property(2, Value::Id(u32::from(output))),
        property(4, Value::String(text(name))),
        property(5, Value::String(text(&format!("{name} described")))),
        property(7, Value::Id(available)),
        property(9, Value::Array(Elements::Int(profiles.to_vec()))),
        property(11, Value::Array(Elements::Int(vec![i32::from(!output)]))),
    ];
    let id = if let Some(volumes) = active {
        properties.push(property(3, Value::Int(i32::from(!output))));
        properties.push(property(10, volumes));
        13
    } else {
        12
    };
    Value::Object(Object {
        kind: 0x4_0009,
        id,
        properties,
    })
}

/// A graph fed `events` and every enumeration it asks for answered with
/// `answer`'s values, then synced; what it asked, in order.
struct Fed {
    graph: Graph,
    next: i32,
    asked: Vec<Ask>,
}

impl Fed {
    fn new() -> Self {
        let mut graph = Graph::new();
        graph.registered();
        Self {
            graph,
            next: 1,
            asked: Vec::new(),
        }
    }

    /// `event` taken; each enumeration asked posted, its sequence told.
    fn take(&mut self, event: &Event) -> Vec<(i32, u32, u32)> {
        let mut enumerations = Vec::new();
        for ask in self.graph.take(event) {
            self.asked.push(ask);
            if let Ask::Enumerate { object, id } = ask {
                let sequence = self.next;
                self.next += 1;
                self.graph.enumerating(sequence, object, id);
                enumerations.push((sequence, object, id));
            }
        }
        enumerations
    }

    /// The values of each enumeration under way told, then a sync done.
    fn answer(
        &mut self,
        enumerations: &[(i32, u32, u32)],
        values: impl Fn(u32, u32) -> Vec<Value>,
    ) {
        for (sequence, object, id) in enumerations {
            for (index, param) in values(*object, *id).into_iter().enumerate() {
                self.graph.take(&Event::Param(Param {
                    object: *object,
                    sequence: *sequence,
                    id: *id,
                    index: u32::try_from(index).expect("few"),
                    next: 0,
                    param,
                }));
            }
        }
        assert!(self.graph.wants_sync());
        let sync = self.next;
        self.next += 1;
        self.graph.syncing(sync);
        assert!(self.graph.synced(sync));
    }

    fn say_default(&mut self, key: &str, value: Option<&str>) {
        self.graph.take(&Event::MetadataProperty(MetadataProperty {
            object: METADATA,
            subject: 0,
            key: Some(text(key)),
            kind: value.map(|_| text(JSON)),
            value: value.map(text),
        }));
    }
}

/// The card's parameters: a duplex profile and an output profile, the
/// speakers and the headphones on the output side, the microphone.
fn card_values(id: u32, speakers: Value) -> Vec<Value> {
    match id {
        8 => vec![
            profile(0, "off", 0, 0, 2),
            profile(1, "output:analog-stereo+input:analog-stereo", 1, 1, 2),
            profile(2, "output:hdmi-stereo", 1, 0, 1),
        ],
        9 => vec![active_profile(1)],
        12 => vec![
            route(0, true, "analog-output-speaker", 0, &[1], None),
            route(1, true, "analog-output-headphones", 1, &[1], None),
            route(2, false, "analog-input-internal-mic", 2, &[1], None),
            route(3, true, "hdmi-output-0", 1, &[2], None),
        ],
        13 => vec![
            route(0, true, "analog-output-speaker", 0, &[1], Some(speakers)),
            route(
                2,
                false,
                "analog-input-internal-mic",
                2,
                &[1],
                Some(props(&[0.125], &[2], true)),
            ),
        ],
        _ => Vec::new(),
    }
}

/// A laptop as WirePlumber has it at rest, read whole.
fn laptop() -> Fed {
    let mut fed = Fed::new();
    fed.take(&global(
        CARD,
        "PipeWire:Interface:Device",
        &[("media.class", "Audio/Device")],
    ));
    fed.take(&global(
        SPEAKERS,
        "PipeWire:Interface:Node",
        &[("media.class", "Audio/Sink")],
    ));
    fed.take(&global(
        MICROPHONE,
        "PipeWire:Interface:Node",
        &[("media.class", "Audio/Source")],
    ));
    fed.take(&global(
        BROWSER,
        "PipeWire:Interface:Node",
        &[("media.class", "Stream/Output/Audio")],
    ));
    fed.take(&global(
        METADATA,
        "PipeWire:Interface:Metadata",
        &[("metadata.name", "default")],
    ));
    let mut asked = fed.take(&device_info(CARD, READWRITE));
    asked.extend(fed.take(&node_info(
        SPEAKERS,
        &[
            ("node.name", "alsa_output.pci-0000_00_1f.3.analog-stereo"),
            ("node.description", "Built-in Audio Analog Stereo"),
            ("device.id", "40"),
            ("card.profile.device", "0"),
        ],
        READWRITE,
    )));
    asked.extend(fed.take(&node_info(
        MICROPHONE,
        &[
            ("node.name", "alsa_input.pci-0000_00_1f.3.analog-stereo"),
            ("node.nick", "Internal Microphone"),
            ("device.id", "40"),
            ("card.profile.device", "1"),
        ],
        READWRITE,
    )));
    asked.extend(fed.take(&node_info(
        BROWSER,
        &[
            ("application.name", "Browser"),
            ("media.name", "a video"),
            ("client.id", "77"),
            ("media.role", "Movie"),
        ],
        READWRITE,
    )));
    fed.answer(&asked, |object, id| match (object, id) {
        (CARD, id) => card_values(id, props(&[0.125, 1.0], &[3, 4], false)),
        (SPEAKERS | MICROPHONE, _) => vec![props(&[1.0, 1.0], &[3, 4], false)],
        (BROWSER, _) => vec![props(&[0.125, 0.125], &[3, 4], true)],
        _ => Vec::new(),
    });
    fed.say_default(
        "default.audio.sink",
        Some(r#"{"name":"alsa_output.pci-0000_00_1f.3.analog-stereo"}"#),
    );
    fed.say_default(
        "default.audio.source",
        Some(r#"{ "name": "alsa_input.pci-0000_00_1f.3.analog-stereo" }"#),
    );
    fed
}

/// Verifies: REQ-PIPEWIRE-17. Technique: scenario. Oracle: specification
/// (`module-protocol-pulse/collect.c`).
#[test]
fn a_laptop_s_card_nodes_streams_and_defaults_are_read_as_its_sound() {
    let fed = laptop();
    assert!(fed.graph.settled());
    let sound = fed.graph.sound();
    assert_eq!(
        sound.defaults.output.as_deref(),
        Some("alsa_output.pci-0000_00_1f.3.analog-stereo")
    );
    assert_eq!(
        sound.defaults.input.as_deref(),
        Some("alsa_input.pci-0000_00_1f.3.analog-stereo")
    );
    let speakers = sound.chosen(Direction::Output).expect("the default output");
    assert_eq!(speakers.node, SPEAKERS);
    assert_eq!(speakers.description, "Built-in Audio Analog Stereo");
    // The route's volumes, not the node's: the card's are the person's.
    assert_eq!(speakers.volumes, [NORM / 2, NORM]);
    assert_eq!(
        speakers.positions,
        [Position::FRONT_LEFT, Position::FRONT_RIGHT]
    );
    assert!(!speakers.muted);
    assert_eq!(speakers.card, Some(CARD));
    assert_eq!(speakers.route, Some(0));
    assert_eq!(speakers.port.as_deref(), Some("analog-output-speaker"));
    assert_eq!(speakers.form_factor.as_deref(), Some("internal"));
    // The ports of its device and the active profile, the HDMI's not.
    assert_eq!(
        speakers.ports,
        [
            Port {
                index: 0,
                name: "analog-output-speaker".to_owned(),
                description: "analog-output-speaker described".to_owned(),
                available: Availability::Unknown,
            },
            Port {
                index: 1,
                name: "analog-output-headphones".to_owned(),
                description: "analog-output-headphones described".to_owned(),
                available: Availability::No,
            },
        ]
    );
    let microphone = sound.chosen(Direction::Input).expect("the default input");
    assert_eq!(microphone.description, "Internal Microphone");
    assert_eq!(microphone.volumes, [NORM / 2]);
    assert!(microphone.muted);
    assert_eq!(microphone.ports.len(), 1);
    let card = sound.card(speakers).expect("its card");
    assert_eq!(card.name, "alsa_card.pci-0000_00_1f.3");
    assert_eq!(
        card.active.as_deref(),
        Some("output:analog-stereo+input:analog-stereo")
    );
    let duplex = &card.profiles[1];
    assert_eq!(
        (duplex.outputs, duplex.inputs, duplex.priority),
        (1, 1, 100)
    );
    assert!(duplex.available);
    assert!(!card.profiles[2].available);
    assert_eq!(card.ports[3].profiles, ["output:hdmi-stereo"]);
    let browser = sound
        .stream(Direction::Output, BROWSER)
        .expect("the stream");
    assert_eq!(browser.name.as_deref(), Some("Browser"));
    assert_eq!(browser.client, Some(77));
    assert_eq!(browser.role.as_deref(), Some("Movie"));
    assert_eq!(browser.volumes, [NORM / 2, NORM / 2]);
    assert!(browser.muted && browser.settable);
    assert_eq!(sound.recordings.len(), 0);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: state transition. Oracle:
/// specification.
#[test]
fn a_parameter_is_replaced_whole_only_once_its_sync_is_done() {
    let mut fed = laptop();
    let before = fed.graph.sound();
    // The card says its routes changed: the headphones plugged in.
    let asked = fed.take(&device_info(CARD, READWRITE | SERIAL));
    assert_eq!(asked.len(), 4, "every parameter whose serial moved");
    assert!(!fed.graph.settled());
    for (sequence, object, id) in &asked {
        if *id == ParamId::Route.number() {
            fed.graph.take(&Event::Param(Param {
                object: *object,
                sequence: *sequence,
                id: *id,
                index: 0,
                next: 1,
                param: route(
                    1,
                    true,
                    "analog-output-headphones",
                    2,
                    &[1],
                    Some(props(&[1.0, 1.0], &[3, 4], false)),
                ),
            }));
        }
    }
    // Half read: the sound read before still stands.
    assert_eq!(fed.graph.sound(), before);
    // The values of another sequence, or another object's, are no part.
    fed.graph.take(&Event::Param(Param {
        object: SPEAKERS,
        sequence: asked[0].0,
        id: asked[0].2,
        index: 0,
        next: 0,
        param: active_profile(2),
    }));
    fed.graph.take(&Event::Param(Param {
        object: CARD,
        sequence: 999,
        id: 9,
        index: 0,
        next: 0,
        param: active_profile(2),
    }));
    fed.answer(&[], |_, _| Vec::new());
    assert!(fed.graph.settled());
    let after = fed.graph.sound();
    let speakers = after.chosen(Direction::Output).expect("still there");
    assert_eq!(speakers.port.as_deref(), Some("analog-output-headphones"));
    assert_eq!(speakers.volumes, [NORM, NORM]);
    // Every parameter enumerated anew answered nothing else: no profile
    // left, none active.
    assert_eq!(after.cards[0].profiles.len(), 0);
    assert_eq!(after.cards[0].active, None);
    // A sync none of the graph's is no end of anything.
    assert!(!fed.graph.synced(12_345));
}

/// Verifies: REQ-PIPEWIRE-17. Technique: state transition. Oracle:
/// specification.
#[test]
fn an_unchanged_parameter_is_not_asked_again_and_one_no_longer_readable_is_dropped() {
    let mut fed = laptop();
    assert_eq!(fed.take(&device_info(CARD, READWRITE)).len(), 0);
    assert_eq!(
        fed.take(&node_info(
            BROWSER,
            &[("application.name", "Browser")],
            READWRITE
        ))
        .len(),
        0
    );
    // Its volumes no longer readable: what was read is not current.
    assert_eq!(fed.take(&node_info(BROWSER, &[], 0)).len(), 0);
    let stream = fed.graph.sound().playbacks[0].clone();
    assert!(stream.volumes.is_empty() && !stream.settable);
    // Its properties with it: no name said.
    assert_eq!(stream.name, None);
    // An information of none of the graph's objects asks nothing.
    assert_eq!(fed.take(&node_info(999, &[], READWRITE)).len(), 0);
    assert_eq!(fed.take(&device_info(999, READWRITE)).len(), 0);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: state transition. Oracle:
/// specification.
#[test]
fn an_object_gone_is_gone_with_its_proxy_and_its_enumerations() {
    let mut fed = laptop();
    let asked = fed.take(&node_info(
        SPEAKERS,
        &[("node.name", "x")],
        READWRITE | SERIAL,
    ));
    assert_eq!(asked.len(), 1);
    assert_eq!(
        fed.graph.take(&Event::GlobalRemove(SPEAKERS)),
        [Ask::Release(SPEAKERS)]
    );
    // Its enumeration ends at its sync, with nothing to replace.
    assert!(!fed.graph.settled());
    fed.answer(&asked, |_, _| Vec::new());
    assert!(fed.graph.settled());
    let sound = fed.graph.sound();
    assert_eq!(sound.outputs.len(), 0);
    // The default names a sink no longer there: none chosen.
    assert_eq!(sound.chosen(Direction::Output), None);
    assert_eq!(
        fed.graph.take(&Event::GlobalRemove(CARD)),
        [Ask::Release(CARD)]
    );
    let microphone = fed.graph.sound().inputs[0].clone();
    assert_eq!((microphone.card, microphone.route), (None, None));
    assert_eq!(microphone.ports.len(), 0);
    // Its node's own volumes now.
    assert_eq!(microphone.volumes, [NORM, NORM]);
    assert_eq!(
        fed.graph.take(&Event::GlobalRemove(METADATA)),
        [Ask::Release(METADATA)]
    );
    assert_eq!(fed.graph.metadata(), None);
    assert_eq!(fed.graph.sound().defaults.input, None);
    assert_eq!(fed.graph.take(&Event::GlobalRemove(999)).len(), 0);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: partition. Oracle: specification.
#[test]
fn only_audio_nodes_cards_and_the_default_metadata_are_bound() {
    let mut fed = Fed::new();
    for (id, kind, class) in [
        (1, "PipeWire:Interface:Node", "Video/Source"),
        (2, "PipeWire:Interface:Device", "Video/Device"),
        (3, "PipeWire:Interface:Port", "Audio/Sink"),
        (4, "PipeWire:Interface:Unknown", "Audio/Sink"),
        (5, "PipeWire:Interface:Node", "Midi/Bridge"),
    ] {
        assert_eq!(
            fed.graph
                .take(&global(id, kind, &[("media.class", class)]))
                .len(),
            0
        );
    }
    assert_eq!(
        fed.graph
            .take(&global(
                6,
                "PipeWire:Interface:Metadata",
                &[("metadata.name", "settings")]
            ))
            .len(),
        0
    );
    assert_eq!(
        fed.graph
            .take(&global(7, "PipeWire:Interface:Node", &[]))
            .len(),
        0
    );
    for (id, class) in [
        (10, "Audio/Sink"),
        (11, "Audio/Source"),
        (12, "Audio/Source/Virtual"),
        (13, "Audio/Duplex"),
        (14, "Stream/Input/Audio"),
    ] {
        assert_eq!(
            fed.graph.take(&global(
                id,
                "PipeWire:Interface:Node",
                &[("media.class", class)]
            )),
            [Ask::Bind(id)]
        );
    }
    // Not settled while a node bound has not said itself.
    assert!(!fed.graph.settled());
    for id in 10..=14 {
        fed.take(&node_info(id, &[("node.name", &format!("n{id}"))], 0));
    }
    assert!(fed.graph.settled());
    let sound = fed.graph.sound();
    let names = |devices: &[super::Device]| -> Vec<String> {
        devices.iter().map(|device| device.name.clone()).collect()
    };
    assert_eq!(names(&sound.outputs), ["n10", "n13"]);
    assert_eq!(names(&sound.inputs), ["n11", "n12", "n13"]);
    assert_eq!(sound.recordings[0].index, 14);
    // A device of no description is called by its name.
    assert_eq!(sound.outputs[0].description, "n10");
    // A recording names its media where it names no application.
    assert_eq!(sound.recordings[0].name, None);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: partition. Oracle: specification.
#[test]
fn the_defaults_are_the_default_metadata_s_keys_about_the_core() {
    let mut fed = laptop();
    let output = |fed: &Fed| fed.graph.sound().defaults.output;
    // Another subject's key, another object's: not a default.
    fed.graph.take(&Event::MetadataProperty(MetadataProperty {
        object: METADATA,
        subject: 41,
        key: Some(text("default.audio.sink")),
        kind: None,
        value: Some(text(r#"{"name":"other"}"#)),
    }));
    fed.graph.take(&Event::MetadataProperty(MetadataProperty {
        object: 99,
        subject: 0,
        key: Some(text("default.audio.sink")),
        kind: None,
        value: Some(text(r#"{"name":"other"}"#)),
    }));
    assert_eq!(
        output(&fed).as_deref(),
        Some("alsa_output.pci-0000_00_1f.3.analog-stereo")
    );
    for unreadable in ["not json", r#"{"name":""}"#, r#"{"nom":"x"}"#, r#"["x"]"#] {
        fed.say_default("default.audio.sink", Some(unreadable));
        assert_eq!(output(&fed), None, "{unreadable}");
    }
    // A sink the daemon hosts, named in its global alone so far.
    fed.take(&node(VIRTUAL, "Audio/Sink", "elsewhere", None));
    fed.say_default("default.audio.sink", Some(r#"{"name":"elsewhere"}"#));
    assert_eq!(output(&fed).as_deref(), Some("elsewhere"));
    fed.say_default("default.audio.sink", None);
    assert_eq!(output(&fed), None);
    fed.say_default("default.audio.sink", Some(r#"{"name":"elsewhere"}"#));
    // Every key taken away.
    fed.graph.take(&Event::MetadataProperty(MetadataProperty {
        object: METADATA,
        subject: 0,
        key: None,
        kind: None,
        value: None,
    }));
    assert_eq!(output(&fed), None);
    assert_eq!(fed.graph.sound().defaults.input, None);
    // A key that is no UTF-8 is none of the defaults.
    fed.graph.take(&Event::MetadataProperty(MetadataProperty {
        object: METADATA,
        subject: 0,
        key: Some(Text::new(vec![0xff]).expect("no nought")),
        kind: None,
        value: Some(text("x")),
    }));
    assert_eq!(fed.graph.sound().defaults, super::Defaults::default());
    // Not a metadata object of the name "default": none is kept.
    let mut fresh = Fed::new();
    fresh.graph.take(&Event::MetadataProperty(MetadataProperty {
        object: METADATA,
        subject: 0,
        key: Some(text("default.audio.sink")),
        kind: None,
        value: Some(text(r#"{"name":"x"}"#)),
    }));
    assert_eq!(fresh.graph.sound().defaults.output, None);
}

/// Verifies: REQ-PIPEWIRE-18. Technique: partition. Oracle: specification
/// (`module-protocol-pulse/pulse-server.c`).
#[test]
fn a_device_s_volume_and_muting_go_through_its_card_s_active_route_kept() {
    let sound = laptop().graph.sound();
    let name = "alsa_output.pci-0000_00_1f.3.analog-stereo".to_owned();
    let written = write(
        &sound,
        Some(METADATA),
        &Change::Volume(Direction::Output, name.clone(), vec![NORM, NORM / 2]),
    );
    assert_eq!(
        written,
        Ok(vec![Write::Param {
            object: CARD,
            id: 13,
            value: Route::chosen(
                0,
                0,
                &Props {
                    channel_volumes: Some(vec![1.0, 0.125]),
                    ..Props::default()
                },
                true
            ),
        }])
    );
    let muted = write(&sound, None, &Change::Mute(Direction::Output, name, true));
    assert_eq!(
        muted,
        Ok(vec![Write::Param {
            object: CARD,
            id: 13,
            value: Route::chosen(
                0,
                0,
                &Props {
                    mute: Some(true),
                    ..Props::default()
                },
                true
            ),
        }])
    );
}

/// Verifies: REQ-PIPEWIRE-18. Technique: partition. Oracle: specification.
#[test]
fn a_device_of_no_card_and_a_stream_are_set_on_their_nodes() {
    let mut fed = laptop();
    fed.take(&global(
        VIRTUAL,
        "PipeWire:Interface:Node",
        &[("media.class", "Audio/Sink")],
    ));
    let asked = fed.take(&node_info(VIRTUAL, &[("node.name", "virtual")], READWRITE));
    fed.answer(&asked, |_, _| vec![props(&[1.0], &[2], false)]);
    let sound = fed.graph.sound();
    assert_eq!(
        write(
            &sound,
            None,
            &Change::Volume(Direction::Output, "virtual".to_owned(), vec![NORM / 2])
        ),
        Ok(vec![Write::Param {
            object: VIRTUAL,
            id: 2,
            value: Props {
                channel_volumes: Some(vec![0.125]),
                ..Props::default()
            }
            .value(),
        }])
    );
    assert_eq!(
        write(
            &sound,
            None,
            &Change::StreamVolume(Direction::Output, BROWSER, vec![NORM, NORM])
        ),
        Ok(vec![Write::Param {
            object: BROWSER,
            id: 2,
            value: Props {
                channel_volumes: Some(vec![1.0, 1.0]),
                ..Props::default()
            }
            .value(),
        }])
    );
    assert_eq!(
        write(
            &sound,
            None,
            &Change::StreamMute(Direction::Output, BROWSER, false)
        ),
        Ok(vec![Write::Param {
            object: BROWSER,
            id: 2,
            value: Props {
                mute: Some(false),
                ..Props::default()
            }
            .value(),
        }])
    );
    // A recording of that node there is not: refused.
    assert_eq!(
        write(
            &sound,
            None,
            &Change::StreamMute(Direction::Input, BROWSER, false)
        ),
        Err(Refusal::NoStream(BROWSER))
    );
    assert_eq!(
        write(
            &sound,
            None,
            &Change::StreamVolume(Direction::Input, BROWSER, vec![NORM])
        ),
        Err(Refusal::NoStream(BROWSER))
    );
}

/// Verifies: REQ-PIPEWIRE-18. Technique: partition. Oracle: specification.
#[test]
fn a_default_port_and_profile_are_written_as_pipewire_s_pulseaudio_server_writes_them() {
    let sound = laptop().graph.sound();
    let output = "alsa_output.pci-0000_00_1f.3.analog-stereo".to_owned();
    let input = "alsa_input.pci-0000_00_1f.3.analog-stereo".to_owned();
    for (direction, name, key) in [
        (Direction::Output, &output, CONFIGURED_SINK),
        (Direction::Input, &input, CONFIGURED_SOURCE),
    ] {
        assert_eq!(
            write(
                &sound,
                Some(METADATA),
                &Change::Default(direction, name.clone())
            ),
            Ok(vec![Write::Default {
                metadata: METADATA,
                key,
                value: text(&format!(r#"{{"name":"{name}"}}"#)),
            }])
        );
    }
    assert_eq!(
        write(
            &sound,
            None,
            &Change::Default(Direction::Output, output.clone())
        ),
        Err(Refusal::NoDefaults)
    );
    assert_eq!(
        write(
            &sound,
            None,
            &Change::Port(
                Direction::Output,
                output.clone(),
                "analog-output-headphones".to_owned()
            )
        ),
        Ok(vec![Write::Param {
            object: CARD,
            id: 13,
            value: Route::switched(1, 0, true),
        }])
    );
    assert_eq!(
        write(
            &sound,
            None,
            &Change::Port(
                Direction::Output,
                output.clone(),
                "hdmi-output-0".to_owned()
            )
        ),
        Err(Refusal::NoPort("hdmi-output-0".to_owned()))
    );
    assert_eq!(
        write(
            &sound,
            None,
            &Change::Profile(CARD, "output:hdmi-stereo".to_owned())
        ),
        Ok(vec![Write::Param {
            object: CARD,
            id: 9,
            value: Profile::chosen(2, true),
        }])
    );
    assert_eq!(
        write(&sound, None, &Change::Profile(CARD, "pro-audio".to_owned())),
        Err(Refusal::NoProfile(CARD, "pro-audio".to_owned()))
    );
    assert_eq!(
        write(&sound, None, &Change::Profile(7, "off".to_owned())),
        Err(Refusal::NoProfile(7, "off".to_owned()))
    );
    for change in [
        Change::Volume(Direction::Output, "none".to_owned(), vec![NORM]),
        Change::Mute(Direction::Input, output.clone(), true),
        Change::Default(Direction::Input, output.clone()),
        Change::Port(Direction::Output, "none".to_owned(), "x".to_owned()),
    ] {
        assert!(matches!(
            write(&sound, Some(METADATA), &change),
            Err(Refusal::NoDevice(_))
        ));
    }
}

/// Verifies: REQ-PIPEWIRE-18. Technique: partition. Oracle: specification.
#[test]
fn a_port_of_a_device_of_no_card_is_refused_and_a_default_s_name_escaped() {
    let output = "alsa_output.pci-0000_00_1f.3.analog-stereo".to_owned();
    let mut cardless = laptop().graph.sound();
    cardless.outputs[0].card_device = None;
    assert_eq!(
        write(
            &cardless,
            None,
            &Change::Port(
                Direction::Output,
                output,
                "analog-output-headphones".to_owned()
            )
        ),
        Err(Refusal::NoPort("analog-output-headphones".to_owned()))
    );
    assert_eq!(naming("a\"b"), r#"{"name":"a\"b"}"#);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: boundary. Oracle: specification
/// (`collect.c` cuts the volumes to the channel map).
#[test]
fn volumes_past_the_channel_map_are_cut_and_a_map_of_none_keeps_them() {
    let mut fed = Fed::new();
    fed.take(&global(
        1,
        "PipeWire:Interface:Node",
        &[("media.class", "Audio/Sink")],
    ));
    let asked = fed.take(&node_info(1, &[("node.name", "one")], READWRITE));
    fed.answer(&asked, |_, _| vec![props(&[1.0, 0.125, 1.0], &[2], false)]);
    assert_eq!(fed.graph.sound().outputs[0].volumes, [NORM]);
    let asked = fed.take(&node_info(1, &[("node.name", "one")], READWRITE | SERIAL));
    fed.answer(&asked, |_, _| {
        vec![
            Value::Int(3),
            Props {
                channel_volumes: Some(vec![1.0, 0.125]),
                ..Props::default()
            }
            .value(),
        ]
    });
    assert_eq!(fed.graph.sound().outputs[0].volumes, [NORM, NORM / 2]);
    assert_eq!(fed.graph.sound().outputs[0].positions.len(), 0);
}

/// Verifies: REQ-PIPEWIRE-16. Technique: scenario. Oracle: specification.
#[test]
fn a_sync_ends_only_the_enumerations_posted_before_it() {
    let mut fed = laptop();
    let first = fed.take(&node_info(SPEAKERS, &[], READWRITE | SERIAL));
    fed.graph.syncing(100);
    let second = fed.take(&node_info(MICROPHONE, &[], READWRITE | SERIAL));
    fed.graph.syncing(101);
    for (sequence, object, id) in first.iter().chain(&second) {
        fed.graph.take(&Event::Param(Param {
            object: *object,
            sequence: *sequence,
            id: *id,
            index: 0,
            next: 0,
            param: props(&[0.125, 0.125], &[3, 4], true),
        }));
    }
    assert!(fed.graph.synced(100));
    assert!(!fed.graph.settled());
    assert!(fed.graph.synced(101));
    assert!(fed.graph.settled());
    assert!(!fed.graph.wants_sync());
    // An answer of nobody's asking changes nothing.
    fed.graph.take(&Event::Error(Refused {
        id: 0,
        sequence: 1,
        result: -2,
        message: None,
    }));
    assert!(fed.graph.settled());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PIPEWIRE-17. Technique: property. Oracle: round-trip
    /// (a volume set as a change reads back as itself once the daemon
    /// says it).
    #[test]
    fn a_stream_s_volume_written_reads_back_as_itself(
        volumes in proptest::collection::vec(0..=NORM, 1..8),
        muted in any::<bool>(),
    ) {
        let mut fed = laptop();
        let sound = fed.graph.sound();
        let written = write(&sound, None, &Change::StreamVolume(Direction::Output, BROWSER, volumes.clone()))
            .expect("the stream is there");
        let Some(Write::Param { value, .. }) = written.first() else {
            panic!("one parameter: {written:?}");
        };
        let mut said = Props::of(value).expect("volumes");
        said.mute = Some(muted);
        let asked = fed.take(&node_info(BROWSER, &[("application.name", "Browser")], READWRITE | SERIAL));
        fed.answer(&asked, |_, _| vec![said.value()]);
        let stream = fed.graph.sound().playbacks[0].clone();
        prop_assert_eq!(stream.volumes, volumes);
        prop_assert_eq!(stream.muted, muted);
    }

    /// Verifies: REQ-PIPEWIRE-18. Technique: property. Oracle: round-trip.
    #[test]
    fn a_linear_volume_read_is_written_back_as_the_same_factor(linear in atomos_testkit::floats::within(0.0_f32..=1.0)) {
        let level = from_linear(linear);
        let back = to_linear(level);
        // Within three steps of the cubic scale's norm: a factor's float
        // and its cube root round on the way.
        let step = 3.0 / f32::from(u16::MAX);
        prop_assert!((back.cbrt() - linear.cbrt()).abs() <= step, "{} -> {} -> {}", linear, level, back);
    }
}

/// Verifies: REQ-PIPEWIRE-17. Technique: boundary. Oracle: specification
/// (nothing read is said as nothing).
#[test]
fn nothing_read_is_no_sound() {
    let graph = Graph::new();
    assert!(!graph.settled());
    assert_eq!(graph.sound(), Sound::default());
    let empty = Sound::default();
    assert_eq!(empty.devices(Direction::Input), []);
    assert_eq!(empty.stream(Direction::Input, 1), None);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: state transition (an object gone
/// between its enumeration and the sync after it). Oracle: specification.
#[test]
fn an_object_gone_before_its_enumeration_ends_leaves_nothing_behind() {
    let mut fed = laptop();
    let asked = fed.take(&node_info(
        SPEAKERS,
        &[
            ("media.class", "Audio/Sink"),
            ("node.name", "alsa_output.pci-0000_00_1f.3.analog-stereo"),
        ],
        READWRITE | SERIAL,
    ));
    assert_eq!(asked.len(), 1, "its Props read anew");
    fed.graph.take(&Event::GlobalRemove(SPEAKERS));
    assert!(!fed.graph.settled(), "its enumeration ends at its sync");
    fed.answer(&asked, |_, _| vec![props(&[1.0, 1.0], &[3, 4], false)]);
    assert!(fed.graph.settled());
    assert!(
        fed.graph
            .sound()
            .outputs
            .iter()
            .all(|device| device.node != SPEAKERS)
    );
}

/// Verifies: REQ-PIPEWIRE-17. Technique: partition (information without
/// properties, a node told of before its information, no default).
/// Oracle: specification (`pw_node_info`'s change mask).
#[test]
fn what_is_not_said_yet_is_kept_or_left_out() {
    let mut fed = laptop();
    let before = fed.graph.sound();
    // Information that says no properties keeps the ones said before.
    let mut info = node_info(SPEAKERS, &[], READWRITE);
    if let Event::NodeInfo(node) = &mut info {
        node.properties = None;
    }
    assert_eq!(fed.take(&info).len(), 0);
    let card = device_info(CARD, READWRITE);
    let Event::DeviceInfo(mut card) = card else {
        panic!("a device's information");
    };
    card.properties = None;
    assert_eq!(fed.take(&Event::DeviceInfo(card)).len(), 0);
    assert_eq!(fed.graph.sound(), before);
    // A node bound and not yet told of is no device yet.
    fed.take(&global(
        90,
        "PipeWire:Interface:Node",
        &[("media.class", "Audio/Sink")],
    ));
    assert_eq!(fed.graph.sound().outputs.len(), before.outputs.len());
    // No default named: none chosen.
    assert_eq!(Sound::default().chosen(Direction::Output), None);
}

/// Verifies: REQ-PIPEWIRE-17. Technique: partition (a route whose props
/// say a muting and no volumes). Oracle: specification (`collect.c`).
#[test]
fn a_route_that_says_no_volumes_leaves_them_to_the_node() {
    let mut fed = laptop();
    let name = "alsa_output.pci-0000_00_1f.3.analog-stereo";
    let speakers = |fed: &Fed| {
        fed.graph
            .sound()
            .named(Direction::Output, name)
            .cloned()
            .expect("the speakers")
    };
    assert_ne!(speakers(&fed).volumes, [NORM, NORM], "the route's at first");
    let asked = fed.take(&device_info(CARD, READWRITE | SERIAL));
    let muted = Props {
        mute: Some(true),
        ..Props::default()
    }
    .value();
    fed.answer(&asked, |_, id| card_values(id, muted.clone()));
    let after = speakers(&fed);
    assert!(after.muted);
    // The node's own volumes, as it said them.
    assert_eq!(after.volumes, [NORM, NORM]);
    // An active route that says no props at all: its port named, the
    // volumes and the muting the node's.
    let Value::Object(mut bare) = route(0, true, "analog-output-speaker", 0, &[1], None) else {
        panic!("a route");
    };
    bare.id = 13;
    bare.properties.push(property(3, Value::Int(0)));
    let asked = fed.take(&device_info(CARD, READWRITE));
    fed.answer(&asked, |_, id| match id {
        13 => vec![Value::Object(bare.clone())],
        _ => card_values(id, muted.clone()),
    });
    let bare = speakers(&fed);
    assert_eq!(
        (bare.route, bare.port.as_deref(), bare.muted),
        (None, Some("analog-output-speaker"), false)
    );
}

/// Verifies: REQ-PIPEWIRE-17. Technique: boundary (a card's counts past
/// `u32`, an enumeration past its bound). Oracle: specification (review
/// finding 1: a device of any client of the daemon says what it will).
#[test]
fn a_card_s_counts_saturate_and_an_enumeration_keeps_its_bound() {
    let mut fed = laptop();
    let sinks = |count| Value::Struct(vec![Value::String(text("Audio/Sink")), Value::Int(count)]);
    let Value::Object(mut huge) = profile(3, "huge", 0, 0, 2) else {
        panic!("a profile");
    };
    huge.properties.retain(|property| property.key != 7);
    huge.properties.push(property(
        7,
        Value::Struct(vec![
            Value::Int(3),
            sinks(i32::MAX),
            sinks(i32::MAX),
            sinks(i32::MAX),
        ]),
    ));
    let asked = fed.take(&device_info(CARD, READWRITE | SERIAL));
    fed.answer(&asked, |_, id| match id {
        8 => std::iter::once(Value::Object(huge.clone()))
            .chain(std::iter::repeat_n(
                profile(4, "more", 1, 0, 2),
                MOST_VALUES,
            ))
            .collect(),
        _ => card_values(id, props(&[0.125, 1.0], &[3, 4], false)),
    });
    let sound = fed.graph.sound();
    let card = sound
        .cards
        .iter()
        .find(|card| card.index == CARD)
        .expect("the card");
    assert_eq!(card.profiles.len(), MOST_VALUES);
    assert_eq!(card.profiles[0].outputs, u32::MAX);
}

/// A client's global, connected through `socket` as the daemon says it,
/// claiming `claimed` of itself besides.
fn client(id: u32, socket: &str, claimed: &[(&str, &str)]) -> Event {
    client_at(id, u64::from(id), socket, claimed)
}

/// A client's global as [`client`]'s, its serial `serial`: a number given
/// again to a client that came later.
fn client_at(id: u32, serial: u64, socket: &str, claimed: &[(&str, &str)]) -> Event {
    let serial = serial.to_string();
    let mut items = vec![("pipewire.sec.socket", socket), ("object.serial", &serial)];
    items.extend_from_slice(claimed);
    global(id, "PipeWire:Interface:Client", &items)
}

/// The serial of an object of the global `id` a test makes, after every
/// client it tells of first.
fn made_serial(id: u32) -> String {
    (1000 + u64::from(id)).to_string()
}

/// A metadata object named `default` of the global `id`, made by the
/// client `maker` as the daemon says it, or by the daemon itself.
fn named_default(id: u32, maker: Option<&str>) -> Event {
    let serial = made_serial(id);
    let mut items = vec![("metadata.name", "default"), ("object.serial", &serial)];
    items.extend(maker.map(|maker| ("client.id", maker)));
    global(id, "PipeWire:Interface:Metadata", &items)
}

/// The default output `metadata` says, as the graph reads it after.
fn said_by(fed: &mut Fed, metadata: u32, name: &str) -> Option<String> {
    fed.graph.take(&Event::MetadataProperty(MetadataProperty {
        object: metadata,
        subject: 0,
        key: Some(text("default.audio.sink")),
        kind: None,
        value: Some(text(&format!(r#"{{"name":"{name}"}}"#))),
    }));
    fed.graph.sound().defaults.output
}

/// Verifies: REQ-PIPEWIRE-19. Technique: decision-table (who made the
/// object, as the daemon says it: the daemon, the policy's client, another
/// client, an unknown one, a client named in no number). Oracle:
/// specification -- an app given the `metadata` factory on `pipewire-0`
/// makes an object named `default` in vain, whatever it says of itself,
/// and whenever it comes; the control is the policy's own object, read.
#[test]
fn only_the_policy_s_or_the_daemon_s_default_metadata_is_read() {
    let mut fed = Fed::new();
    // The sinks each default below names, the daemon's own, so that what
    // is judged here is the metadata object alone.
    for (id, name) in [(60, "spoofed"), (61, "chosen"), (62, "daemon's")] {
        fed.take(&node(id, "Audio/Sink", name, None));
    }
    // An app on the clients' socket, claiming the manager's socket and
    // unrestricted access in what it says of itself.
    assert_eq!(
        fed.graph.take(&client(
            20,
            "pipewire-0",
            &[
                ("application.name", "WirePlumber"),
                ("pipewire.access", "unrestricted"),
            ],
        )),
        []
    );
    assert_eq!(fed.graph.take(&client(21, super::POLICY_SOCKET, &[])), []);
    // The app's object of the name: never bound, its keys never read.
    assert_eq!(fed.graph.take(&named_default(50, Some("20"))), []);
    assert_eq!(fed.graph.metadata(), None);
    assert_eq!(said_by(&mut fed, 50, "spoofed"), None);
    // One naming a client the daemon told nothing of, or no number.
    assert_eq!(fed.graph.take(&named_default(51, Some("99"))), []);
    assert_eq!(fed.graph.take(&named_default(52, Some("the policy"))), []);
    assert_eq!(fed.graph.metadata(), None);
    // The policy's: bound and read.
    assert_eq!(
        fed.graph.take(&named_default(53, Some("21"))),
        [Ask::Bind(53)]
    );
    assert_eq!(fed.graph.metadata(), Some(53));
    assert_eq!(said_by(&mut fed, 53, "chosen").as_deref(), Some("chosen"));
    // The app's object coming after the policy's changes nothing.
    assert_eq!(fed.graph.take(&named_default(54, Some("20"))), []);
    assert_eq!(said_by(&mut fed, 54, "spoofed").as_deref(), Some("chosen"));
    assert_eq!(fed.graph.metadata(), Some(53));
    // The daemon's own, of its configuration, waits while the policy's is
    // read, and is read once the policy's is gone; the app's never.
    assert_eq!(fed.graph.take(&named_default(55, None)), []);
    assert_eq!(
        fed.graph.take(&Event::GlobalRemove(53)),
        [Ask::Release(53), Ask::Bind(55)]
    );
    assert_eq!(fed.graph.metadata(), Some(55));
    assert_eq!(
        said_by(&mut fed, 55, "daemon's").as_deref(),
        Some("daemon's")
    );
    assert_eq!(fed.graph.take(&Event::GlobalRemove(55)), [Ask::Release(55)]);
    assert_eq!(fed.graph.metadata(), None);
    assert_eq!(fed.graph.sound().defaults.output, None);
    // Once the registry is read whole, an object naming a client the
    // daemon told nothing of is a gone client's -- the daemon tells of a
    // client as it connects, before anything it makes --: never read,
    // whichever client is given that number next.
    assert_eq!(fed.graph.take(&named_default(56, Some("22"))), []);
    assert_eq!(fed.graph.take(&client(22, super::POLICY_SOCKET, &[])), []);
    assert_eq!(fed.graph.metadata(), None);
    // The policy's client's own object: read. Its client gone takes
    // nothing it made away with it: the daemon removes its objects itself.
    assert_eq!(
        fed.graph.take(&named_default(57, Some("22"))),
        [Ask::Bind(57)]
    );
    assert_eq!(fed.graph.take(&Event::GlobalRemove(22)), []);
    assert_eq!(fed.graph.metadata(), Some(57));
    // An object a policy's client left behind, waiting: its maker gone and
    // its number given to the next client of the policy's socket, it is
    // never read -- the number vouches for nothing of the one before.
    assert_eq!(fed.graph.take(&client(23, super::POLICY_SOCKET, &[])), []);
    assert_eq!(fed.graph.take(&named_default(58, Some("23"))), []);
    assert_eq!(fed.graph.take(&Event::GlobalRemove(23)), []);
    assert_eq!(
        fed.graph
            .take(&client_at(23, 3000, super::POLICY_SOCKET, &[])),
        []
    );
    assert_eq!(fed.graph.take(&Event::GlobalRemove(57)), [Ask::Release(57)]);
    assert_eq!(fed.graph.metadata(), None);

    // While the registry is read, a client told after an object it made
    // is judged as it comes; one the registry read whole never told of is
    // gone.
    let mut reading = Graph::new();
    assert_eq!(reading.take(&named_default(60, Some("24"))), []);
    assert_eq!(reading.take(&named_default(61, Some("25"))), []);
    assert_eq!(
        reading.take(&client(24, super::POLICY_SOCKET, &[])),
        [Ask::Bind(60)]
    );
    reading.registered();
    assert_eq!(reading.take(&client(25, super::POLICY_SOCKET, &[])), []);
    assert_eq!(reading.take(&Event::GlobalRemove(60)), [Ask::Release(60)]);
    assert_eq!(reading.metadata(), None);
}

/// A node's global of the class `class`, named `name` in it, made by the
/// client `maker` as the daemon says it, or by the daemon itself.
fn node(id: u32, class: &str, name: &str, maker: Option<&str>) -> Event {
    let serial = made_serial(id);
    let mut items = vec![
        ("media.class", class),
        ("node.name", name),
        ("object.serial", &serial),
    ];
    items.extend(maker.map(|maker| ("client.id", maker)));
    global(id, "PipeWire:Interface:Node", &items)
}

/// The default of `key` said to name `name`: what the graph takes of it,
/// for the output and for the input.
fn defaults_naming(fed: &mut Fed, key: &str, name: &str) -> (Option<String>, Option<String>) {
    fed.say_default(key, Some(&super::naming(name)));
    let defaults = fed.graph.sound().defaults;
    (defaults.output, defaults.input)
}

/// The default output a default naming `name` gives.
fn sink(fed: &mut Fed, name: &str) -> Option<String> {
    defaults_naming(fed, super::DEFAULT_SINK, name).0
}

/// The default input a default naming `name` gives.
fn source(fed: &mut Fed, name: &str) -> Option<String> {
    defaults_naming(fed, super::DEFAULT_SOURCE, name).1
}

/// A graph whose registry is read whole: an app's client (20) and the
/// policy's (21) told, and the policy's `default` metadata bound.
fn policy_s_graph() -> Fed {
    let mut fed = Fed::new();
    fed.take(&client(20, "pipewire-0", &[("application.name", "an app")]));
    fed.take(&client(21, super::POLICY_SOCKET, &[]));
    fed.take(&named_default(METADATA, Some("21")));
    assert_eq!(fed.graph.metadata(), Some(METADATA));
    fed
}

/// A graph reading its registry, not read whole yet: the policy's client
/// (21) told, and its `default` metadata bound.
fn reading_graph() -> Fed {
    let mut fed = Fed {
        graph: Graph::new(),
        next: 1,
        asked: Vec::new(),
    };
    fed.take(&client(21, super::POLICY_SOCKET, &[]));
    fed.take(&named_default(METADATA, Some("21")));
    fed
}

/// Verifies: REQ-PIPEWIRE-20. Technique: decision-table (who made the
/// node a default names, as the daemon said it registered it: the policy's
/// client, the daemon, an app's client, a client the daemon told nothing
/// of, one named in no number; what the node is: a sink, a source, both, a
/// stream). Oracle: specification -- a node an app made is never a
/// default, whatever name it took, nor written as a person's choice of
/// one; the control is the policy's own sink, taken. The breaker of each
/// refusal is the way before, a reader taking whatever name the metadata
/// says: every row named here would be its default.
#[test]
fn a_default_names_only_a_device_the_policy_hosts() {
    let mut fed = policy_s_graph();
    for (id, class, name, maker) in [
        (60, "Audio/Sink", "policy's", Some("21")),
        (61, "Audio/Sink", "daemon's", None),
        (62, "Audio/Sink", "app's", Some("20")),
        (63, "Audio/Sink", "untold", Some("99")),
        (64, "Audio/Sink", "unread", Some("the policy")),
        (65, "Stream/Output/Audio", "a stream", Some("21")),
        (66, "Audio/Source", "a source", Some("21")),
        (67, "Audio/Duplex", "duplex", Some("21")),
    ] {
        fed.take(&node(id, class, name, maker));
    }
    // The control: the policy's sink and the daemon's, each the default.
    assert_eq!(sink(&mut fed, "policy's").as_deref(), Some("policy's"));
    assert_eq!(sink(&mut fed, "daemon's").as_deref(), Some("daemon's"));
    // An app's sink, one of a client never told, one of no number: none.
    for name in ["app's", "untold", "unread"] {
        assert_eq!(sink(&mut fed, name), None, "{name}");
    }
    // A stream is no device; a source no sink, but the input's default;
    // a duplex node both.
    assert_eq!(sink(&mut fed, "a stream"), None);
    assert_eq!(sink(&mut fed, "a source"), None);
    assert_eq!(source(&mut fed, "a source").as_deref(), Some("a source"));
    assert_eq!(sink(&mut fed, "duplex").as_deref(), Some("duplex"));
    assert_eq!(source(&mut fed, "duplex").as_deref(), Some("duplex"));
    // A name nothing bears names none.
    assert_eq!(sink(&mut fed, "nothing"), None);

    // The app's node says, in its own information, that the policy made
    // it: its maker is still the one the daemon said as it registered it.
    fed.take(&node_info(
        62,
        &[("node.name", "app's"), ("client.id", "21")],
        READWRITE,
    ));
    assert_eq!(sink(&mut fed, "app's"), None);
    // A person's choice is written only of a device the policy hosts: the
    // app's sink, listed, is refused.
    fed.take(&node_info(60, &[("node.name", "policy's")], READWRITE));
    let sound = fed.graph.sound();
    let hosted = |name: &str| {
        sound
            .named(Direction::Output, name)
            .map(|device| device.hosted)
    };
    assert_eq!(
        (hosted("policy's"), hosted("app's")),
        (Some(true), Some(false))
    );
    let chosen = |name: &str| {
        write(
            &sound,
            Some(METADATA),
            &Change::Default(Direction::Output, name.to_owned()),
        )
    };
    assert!(chosen("policy's").is_ok());
    assert_eq!(chosen("app's"), Err(Refusal::NotHosted("app's".to_owned())));
}

/// Verifies: REQ-PIPEWIRE-20. Technique: state transition (an app's node
/// renamed after the policy's sink, a second node of a name from the
/// start, each gone again). Oracle: specification -- a name two nodes bear
/// names no default, not the app's, not the policy's; the control is each
/// default taken again once the app's node is gone.
#[test]
fn a_name_two_nodes_bear_names_no_default() {
    let mut fed = policy_s_graph();
    fed.take(&node(60, "Audio/Sink", "policy's", Some("21")));
    fed.take(&node(61, "Audio/Sink", "daemon's", None));
    fed.take(&node(62, "Audio/Sink", "app's", Some("20")));
    assert_eq!(sink(&mut fed, "policy's").as_deref(), Some("policy's"));
    fed.take(&node_info(
        62,
        &[("node.name", "policy's"), ("client.id", "20")],
        READWRITE,
    ));
    assert_eq!(sink(&mut fed, "policy's"), None);
    fed.take(&node(68, "Audio/Sink", "daemon's", Some("20")));
    assert_eq!(sink(&mut fed, "daemon's"), None);
    fed.graph.take(&Event::GlobalRemove(68));
    fed.graph.take(&Event::GlobalRemove(62));
    assert_eq!(sink(&mut fed, "daemon's").as_deref(), Some("daemon's"));
    assert_eq!(sink(&mut fed, "policy's").as_deref(), Some("policy's"));
}

/// Verifies: REQ-PIPEWIRE-20. Technique: state transition (a node's maker
/// told before it, after it while the registry is read, never; gone, and
/// its number given to a later client; serials said or not). Oracle:
/// specification -- only a client of the policy's socket registered before
/// the node vouches for it; the controls are a live client's node and one
/// told late while the registry is read, each taken.
#[test]
fn a_gone_or_later_client_vouches_for_no_default() {
    let mut fed = policy_s_graph();
    // A node naming a client the daemon told nothing of, the registry read
    // whole: a gone client's, never the default, whichever client is given
    // that number next.
    fed.take(&node(69, "Audio/Sink", "orphan", Some("22")));
    assert_eq!(sink(&mut fed, "orphan"), None);
    fed.take(&client(22, super::POLICY_SOCKET, &[]));
    assert_eq!(sink(&mut fed, "orphan"), None);
    // A node a live client of the policy's made: taken; once its client is
    // gone, left behind, not -- nor after the number is given again.
    fed.take(&node(70, "Audio/Sink", "left", Some("22")));
    assert_eq!(sink(&mut fed, "left").as_deref(), Some("left"));
    fed.graph.take(&Event::GlobalRemove(22));
    assert_eq!(sink(&mut fed, "left"), None);
    fed.take(&client_at(22, 3000, super::POLICY_SOCKET, &[]));
    assert_eq!(sink(&mut fed, "left"), None);

    // While the registry is read, a client told after a node it made is
    // judged as it comes; one the registry read whole never told of is
    // gone.
    let mut reading = reading_graph();
    reading.take(&node(71, "Audio/Sink", "early", Some("26")));
    reading.take(&client(26, super::POLICY_SOCKET, &[]));
    reading.take(&node(72, "Audio/Sink", "untold", Some("27")));
    reading.graph.registered();
    assert_eq!(sink(&mut reading, "early").as_deref(), Some("early"));
    assert_eq!(sink(&mut reading, "untold"), None);
    reading.take(&client(27, super::POLICY_SOCKET, &[]));
    assert_eq!(sink(&mut reading, "untold"), None);

    // The registry read anew holds a node a gone client left behind, its
    // number given to a later client of the policy's socket before the
    // read: that client registered after the node, by their serials, and
    // vouches for none of it. A node whose serial is not said, or made by
    // a client whose serial is not said, is vouched for by nothing.
    let mut anew = reading_graph();
    anew.take(&client_at(30, 5000, super::POLICY_SOCKET, &[]));
    anew.take(&node(73, "Audio/Sink", "lingered", Some("30")));
    anew.take(&global(
        74,
        "PipeWire:Interface:Node",
        &[
            ("media.class", "Audio/Sink"),
            ("node.name", "serialless"),
            ("client.id", "21"),
        ],
    ));
    anew.take(&global(
        31,
        "PipeWire:Interface:Client",
        &[("pipewire.sec.socket", super::POLICY_SOCKET)],
    ));
    anew.take(&node(
        75,
        "Audio/Sink",
        "of a serialless client",
        Some("31"),
    ));
    // The control: a node the later client made after it registered.
    anew.take(&node(4500, "Audio/Sink", "fresh", Some("30")));
    anew.graph.registered();
    for name in ["lingered", "serialless", "of a serialless client"] {
        assert_eq!(sink(&mut anew, name), None, "{name}");
    }
    assert_eq!(sink(&mut anew, "fresh").as_deref(), Some("fresh"));
}
