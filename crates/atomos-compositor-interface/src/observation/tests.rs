// SPDX-License-Identifier: Apache-2.0

//! Requirement: the compositor's observation (D-20261227-1526-4, the
//! session road): every event written by the compositor reads back as
//! itself, every length bounded both ways. Technique: example of every
//! event, boundary values of each bound, and a property over any event.
//! Oracle: the interface's description and the writer's own events.

use atomos_json::{Map, Value, json};
use proptest::prelude::{any, prop_oneof, proptest};
use proptest::strategy::{Just, Strategy};

use super::{
    Acknowledgement, Area, DESCRIPTION, Event, Focus, INTERFACE, LIMIT, MONOTONIC, Malformed,
    OBSERVE, Overview, Presentation, SHOWN_MOST, SOCKET, Shown, WORD_MOST, Window, bounded, read,
};

/// The parameters `value`, an object, holds.
fn parameters(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        other => panic!("not an object: {other}"),
    }
}

/// A window shown on one output.
fn calculator() -> Window {
    Window {
        number: 7,
        app: Some("de.ts13.atomos.Calculator".to_owned()),
        unit: Some("app-de.ts13.atomos.Calculator.service".to_owned()),
        shown: vec![Shown {
            output: "Virtual-1".to_owned(),
            area: Area {
                x: -12,
                y: 40,
                width: 360,
                height: 616,
            },
        }],
    }
}

/// Verifies: the interface as its description declares it. Technique:
/// example, every member. Oracle: specification, the description.
#[test]
fn the_description_declares_the_one_method_and_every_type() {
    assert_eq!(INTERFACE, "de.ts13.atomos.Compositor.Observation");
    assert_eq!(OBSERVE, "de.ts13.atomos.Compositor.Observation.Observe");
    assert_eq!(
        SOCKET,
        "/run/atomos-desktop/de.ts13.atomos.Compositor.Observation"
    );
    assert!(DESCRIPTION.contains(&format!("interface {INTERFACE}\n")));
    for member in [
        "type Area (x: int, y: int, width: int, height: int)",
        "type Shown (output: string, area: Area)",
        "type Window (number: int, app: ?string, unit: ?string, shown: []Shown)",
        "type Presentation (number: int, seconds: int, nanoseconds: int, clock: int)",
        "type Acknowledgement (number: int, serial: int, width: int, height: int)",
        "type Focus (window: ?int, part: ?string)",
        "type Overview (open: bool, search_focused: bool)",
        "method Observe() -> (",
    ] {
        assert!(DESCRIPTION.contains(member), "{member}");
    }
    // Every event's field is a field of `Observe`'s reply.
    for event in every_event() {
        assert!(
            DESCRIPTION.contains(&format!("\n  {}: ?", event.word())),
            "{}",
            event.word()
        );
    }
}

/// One event of every kind.
fn every_event() -> Vec<Event> {
    vec![
        Event::Mapped(calculator()),
        Event::Placed(Window {
            app: None,
            unit: None,
            shown: Vec::new(),
            ..calculator()
        }),
        Event::Unmapped(7),
        Event::Presented(Presentation {
            number: 7,
            seconds: 12,
            nanoseconds: 999_999_999,
            clock: MONOTONIC,
        }),
        Event::Acknowledged(Acknowledgement {
            number: 7,
            serial: 41,
            width: 0,
            height: 616,
        }),
        Event::Focus(Focus::Nothing),
        Event::Focus(Focus::Window(7)),
        Event::Focus(Focus::Part("overview".to_owned())),
        Event::Locked(true),
        Event::Overview(Overview {
            open: true,
            search_focused: true,
        }),
        Event::Idle(false),
        Event::Attached("event5".to_owned()),
    ]
}

/// Verifies: every event is written as its one field and read back.
/// Technique: example, every kind. Oracle: the event written.
#[test]
fn every_event_written_reads_back_as_itself() {
    for event in every_event() {
        let written = event.parameters();
        assert_eq!(written.len(), 1, "{event:?}");
        assert!(written.contains_key(event.word()), "{event:?}");
        assert_eq!(read(&written), Ok(event));
    }
    // The wire's form of two, as `varlinkctl` shows them.
    assert_eq!(
        Value::Object(Event::Focus(Focus::Window(3)).parameters()),
        json!({ "focus": { "window": 3, "part": null } })
    );
    assert_eq!(
        Value::Object(Event::Mapped(calculator()).parameters()),
        json!({ "mapped": {
            "number": 7,
            "app": "de.ts13.atomos.Calculator",
            "unit": "app-de.ts13.atomos.Calculator.service",
            "shown": [{ "output": "Virtual-1", "area": { "x": -12, "y": 40, "width": 360, "height": 616 } }],
        } })
    );
}

/// Verifies: a reply with no event, two, or one of no event's name is
/// refused; the other fields of a reply may be given as none. Technique:
/// partition of the reply's shapes. Oracle: specification.
#[test]
fn a_reply_carries_exactly_one_event() {
    assert_eq!(read(&Map::new()), Err(Malformed::Shape));
    assert_eq!(
        read(&parameters(json!({ "locked": null, "idle": null }))),
        Err(Malformed::Shape)
    );
    assert_eq!(
        read(&parameters(json!({ "locked": true, "idle": false }))),
        Err(Malformed::Shape)
    );
    assert_eq!(
        read(&parameters(json!({ "resized": true }))),
        Err(Malformed::Shape)
    );
    assert_eq!(
        read(&parameters(
            json!({ "locked": true, "idle": null, "mapped": null })
        )),
        Ok(Event::Locked(true))
    );
}

/// Verifies: each field of each event is read as its type and range.
/// Technique: boundary values of each number, a wrong type of each kind.
/// Oracle: specification, the description's types.
#[test]
fn a_field_out_of_its_type_or_range_is_refused_by_its_name() {
    for (reply, field) in [
        (json!({ "unmapped": -1 }), "unmapped"),
        (json!({ "unmapped": 4_294_967_296_u64 }), "unmapped"),
        (json!({ "locked": "yes" }), "locked"),
        (json!({ "idle": 1 }), "idle"),
        (json!({ "attached": 5 }), "attached"),
        (json!({ "attached": "event\t5" }), "attached"),
        (json!({ "overview": true }), "overview"),
        (json!({ "overview": { "open": true } }), "search_focused"),
        (json!({ "focus": 3 }), "focus"),
        (
            json!({ "focus": { "window": 3, "part": "panel" } }),
            "focus",
        ),
        (json!({ "focus": { "window": -3 } }), "window"),
        (json!({ "focus": { "part": 3 } }), "part"),
        (json!({ "presented": [] }), "presented"),
        (
            json!({ "presented": { "number": 1, "seconds": -1, "nanoseconds": 0, "clock": 1 } }),
            "seconds",
        ),
        (
            json!({ "presented": { "number": 1, "seconds": 1, "nanoseconds": 1_000_000_000, "clock": 1 } }),
            "nanoseconds",
        ),
        (
            json!({ "presented": { "number": 1, "seconds": 1, "nanoseconds": 0, "clock": 2_147_483_648_i64 } }),
            "clock",
        ),
        (json!({ "acknowledged": null, "mapped": 1 }), "window"),
        (json!({ "acknowledged": 1 }), "acknowledged"),
        (
            json!({ "acknowledged": { "number": 1, "serial": 2, "width": 3 } }),
            "height",
        ),
        (
            json!({ "mapped": { "number": 1, "shown": [] , "app": 3 } }),
            "app",
        ),
        (json!({ "placed": { "number": 1, "shown": {} } }), "shown"),
        (json!({ "mapped": { "number": 1, "shown": [3] } }), "shown"),
        (
            json!({ "mapped": { "number": 1, "shown": [{ "output": "A" }] } }),
            "area",
        ),
        (
            json!({ "mapped": { "number": 1, "shown": [{ "area": {} }] } }),
            "output",
        ),
        (
            json!({ "mapped": { "number": 1, "shown": [{ "output": "A\n", "area": {} }] } }),
            "output",
        ),
        (
            json!({ "mapped": { "number": 1, "shown": [{ "output": "A", "area": { "x": 0, "y": 0, "width": 1 } }] } }),
            "height",
        ),
    ] {
        assert_eq!(
            read(&parameters(reply.clone())),
            Err(Malformed::Field(field)),
            "{reply}"
        );
    }
    assert_eq!(
        Malformed::Field("part").to_string(),
        "the compositor's event has no valid part"
    );
    assert_eq!(
        Malformed::Shape.to_string(),
        "the compositor's reply carries no one event"
    );
}

/// Verifies: every word bounded at [`WORD_MOST`] and free of control
/// characters, every window's places at [`SHOWN_MOST`]: the writer leaves
/// out what is over, the reader refuses it. Technique: boundary values.
/// Oracle: specification, the bounds.
#[test]
fn every_length_is_bounded_where_it_is_written_and_where_it_is_read() {
    let most = "a".repeat(WORD_MOST);
    let over = "a".repeat(WORD_MOST + 1);
    assert!(bounded(&most));
    assert!(!bounded(&over));
    assert!(!bounded("tab\there"));
    let window = Window {
        app: Some(over.clone()),
        unit: Some(most.clone()),
        shown: (0..=SHOWN_MOST)
            .map(|index| Shown {
                output: if index == 0 {
                    over.clone()
                } else {
                    format!("HDMI-A-{index}")
                },
                area: calculator().shown[0].area,
            })
            .collect(),
        ..calculator()
    };
    let written = Event::Mapped(window.clone()).parameters();
    let Ok(Event::Mapped(read_back)) = read(&written) else {
        panic!("not read back: {written:?}");
    };
    // The app's id over its bound is none; the unit at its bound is kept;
    // the output over its bound and the place past the most are left out.
    assert_eq!(read_back.app, None);
    assert_eq!(read_back.unit, Some(most));
    assert_eq!(read_back.shown, window.shown[1..].to_vec());
    assert_eq!(read_back.shown.len(), SHOWN_MOST);
    assert_eq!(
        read(&Event::Focus(Focus::Part(over.clone())).parameters()),
        Ok(Event::Focus(Focus::Nothing))
    );
    // Read, each is refused by its field.
    assert_eq!(
        read(&parameters(
            json!({ "mapped": { "number": 1, "app": over, "shown": [] } })
        )),
        Err(Malformed::Field("app"))
    );
    let places: Vec<Value> = (0..=SHOWN_MOST)
        .map(|_| json!({ "output": "A", "area": { "x": 0, "y": 0, "width": 1, "height": 1 } }))
        .collect();
    assert_eq!(
        read(&parameters(
            json!({ "mapped": { "number": 1, "shown": places } })
        )),
        Err(Malformed::Field("shown"))
    );
    // The longest event there is -- every word at its bound and each byte
    // a quote, which JSON writes as two, every place there may be, every
    // number at its widest -- is a reply within the message's bound, so
    // that no window a client names makes its observer's reply too long.
    let quotes = "\"".repeat(WORD_MOST);
    let widest = Window {
        number: u32::MAX,
        app: Some(quotes.clone()),
        unit: Some(quotes.clone()),
        shown: (0..SHOWN_MOST)
            .map(|_| Shown {
                output: quotes.clone(),
                area: Area {
                    x: i32::MIN,
                    y: i32::MIN,
                    width: i32::MIN,
                    height: i32::MIN,
                },
            })
            .collect(),
    };
    let reply = json!({
        "parameters": Value::Object(Event::Mapped(widest).parameters()),
        "continues": true
    })
    .to_string();
    // Its NUL after it.
    assert!(reply.len() < LIMIT, "{}", reply.len());
}

/// Any event of the interface.
fn any_event() -> impl Strategy<Value = Event> {
    let word = "[a-zA-Z0-9.@_-]{0,24}";
    let area = any::<[i32; 4]>().prop_map(|[x, y, width, height]| Area {
        x,
        y,
        width,
        height,
    });
    let shown = (word, area).prop_map(|(output, area)| Shown { output, area });
    let window = (
        any::<u32>(),
        proptest::option::of(word),
        proptest::option::of(word),
        proptest::collection::vec(shown, 0..=SHOWN_MOST),
    )
        .prop_map(|(number, app, unit, shown)| Window {
            number,
            app,
            unit,
            shown,
        });
    prop_oneof![
        window.clone().prop_map(Event::Mapped),
        window.prop_map(Event::Placed),
        any::<u32>().prop_map(Event::Unmapped),
        (
            any::<u32>(),
            any::<u64>(),
            0..1_000_000_000_u32,
            any::<i32>()
        )
            .prop_map(|(number, seconds, nanoseconds, clock)| Event::Presented(
                Presentation {
                    number,
                    seconds,
                    nanoseconds,
                    clock,
                }
            )),
        (any::<u32>(), any::<u32>(), any::<i32>(), any::<i32>()).prop_map(
            |(number, serial, width, height)| Event::Acknowledged(Acknowledgement {
                number,
                serial,
                width,
                height,
            })
        ),
        Just(Event::Focus(Focus::Nothing)),
        any::<u32>().prop_map(|number| Event::Focus(Focus::Window(number))),
        word.prop_map(|part| Event::Focus(Focus::Part(part))),
        any::<bool>().prop_map(Event::Locked),
        any::<(bool, bool)>().prop_map(|(open, search_focused)| Event::Overview(Overview {
            open,
            search_focused
        })),
        any::<bool>().prop_map(Event::Idle),
        word.prop_map(Event::Attached),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: the observation's wire. Technique: property, any event,
    /// each field drawn on its own, through the JSON text a message
    /// carries. Oracle: invariant, what is written reads back as itself.
    #[test]
    fn any_event_written_reads_back_as_itself(event in any_event()) {
        let text = atomos_json::to_string(&Value::Object(event.parameters())).expect("written");
        let parsed: Map<String, Value> = atomos_json::from_str(&text).expect("parsed");
        assert_eq!(read(&parsed), Ok(event));
    }
}
