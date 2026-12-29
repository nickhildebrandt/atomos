// SPDX-License-Identifier: GPL-3.0-or-later

//! What the settings daemon of the atomos Desktop reads (§7: every parser
//! boundary, decision 0215), the first byte choosing:
//!
//! - `0`: the rest as a backlight's files -- its level, its maximum, its
//!   type and its scale, apart by noughts -- through `backlight::read` and
//!   the types' readers: a type or scale read is written again as read,
//!   and every level a usable backlight gives -- its percent's, a step's,
//!   a dim's -- lies between its floor and its top;
//! - `1`: the rest as the power service's reply, through `Power::of`: a
//!   battery read is at most 100 %, and its warning none on mains;
//! - `2`: the rest as systemd's `Virtualization`, through
//!   `logind::virtual_machine`: virtual for every word but the empty one
//!   and `none`;
//! - `3`: the rest as a message on a bus: through `interface::handled`,
//!   every call answered or handed on and every answer written; through
//!   `logind::heard`, heard as logind's only from the name that holds
//!   logind's name, and as its owner's change only from the bus; through
//!   `logind::told`, read as logind's signal, never a panic; and its first
//!   value through `logind::held`, read as logind's list of inhibitors,
//!   holding nothing back that names neither word; through the sound's
//!   `object::handled`, every call answered or handed on as a change and
//!   every answer written;
//! - `4`: the rest as what the sound server sends: records of PipeWire's
//!   messages and of the session's syncs, through one of
//!   `atomos-pipewire`'s sound graphs as the daemon's session feeds it
//!   (`graphed`); and its words as the volumes of the default output's
//!   channels, at most the scale's top: of both, what the daemon publishes
//!   has a level of 0 to 100, and a change asked of them is either refused
//!   or taken into a state whose level is the one asked (decision 0241,
//!   amended 2026-12-29).
//!
//! The files come from the kernel and its drivers, the reply from the power
//! service, systemd's word from the machine, a message from any process on
//! the person's bus -- or, read as logind's, from whatever the system bus
//! hands the daemon --, and the sound server's messages from the person's
//! own server.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_dbus::message::Message;
use atomos_dbus::specified::BUS;
use atomos_pipewire::message;
use atomos_pipewire::protocol::{Event, Interface};
use atomos_pipewire::sound::channels::{MAX, Position};
use atomos_pipewire::sound::{Ask, Defaults, Device, Direction, Graph, Sound as Snapshot};
use atomos_settingsd::backlight::{self, Backlight, Kind, Scale};
use atomos_settingsd::interface::{self, Handled, Published};
use atomos_settingsd::logind;
use atomos_settingsd::power::{Power, Warning};
use atomos_settingsd::sound::{self, Change, object};
use atomos_settingsd::state::Display;

/// The rest as a backlight's files.
fn files(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let mut parts = text.split('\0');
    let level = parts.next().map(backlight::read);
    let max = parts.next().map(backlight::read);
    let kind = parts.next().map(|text| (text, text.parse::<Kind>()));
    let scale = parts.next().map(|text| (text, text.parse::<Scale>()));
    if let Some((text, Ok(kind))) = kind {
        assert_eq!(
            kind.word(),
            text.trim_end_matches('\n'),
            "a type read that its text does not say"
        );
    }
    if let Some((text, Ok(scale))) = scale {
        assert_eq!(
            scale.word(),
            text.trim_end_matches('\n'),
            "a scale read that its text does not say"
        );
    }
    let (Some(Ok(level)), Some(Ok(max))) = (level, max) else {
        return;
    };
    let kind = match kind {
        Some((_, Ok(kind))) => kind,
        _ => Kind::Raw,
    };
    let scale = match scale {
        Some((_, Ok(scale))) => scale,
        _ => Scale::Unknown,
    };
    let Some(panel) = Backlight::new("panel", kind, max, scale) else {
        return;
    };
    let within = |what: &str, at: u32| {
        assert!(
            panel.floor() <= at && at <= panel.max(),
            "{what} {at} outside {}..={}",
            panel.floor(),
            panel.max()
        );
    };
    let percent = panel.percent(level);
    assert!(percent <= 100, "{percent} %");
    within("the level of its percent", panel.level(percent));
    let up = panel.step_up(level);
    let down = panel.step_down(level);
    within("a step up", up);
    within("a step down", down);
    assert!(down <= up, "a step down above a step up");
    assert!(
        panel.dimmed(level, 30) <= level,
        "a dim brighter than the panel"
    );
}

/// The rest as the power service's reply.
fn power(rest: &[u8]) {
    let Ok(parameters) =
        atomos_json::from_slice::<atomos_json::Map<String, atomos_json::Value>>(rest)
    else {
        return;
    };
    if let Ok(power) = Power::of(&parameters) {
        assert!(
            power.percent.is_none_or(|percent| percent <= 100),
            "{power:?}"
        );
        if power.mains {
            assert_eq!(power.warning(), Warning::None, "a warning on mains");
        }
    }
}

/// The rest as systemd's word.
fn words(rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    assert_eq!(
        logind::virtual_machine(text),
        !text.is_empty() && text != "none",
        "{text:?}"
    );
}

/// The rest as a message on a bus.
fn call(rest: &[u8]) {
    let Ok(call) = Message::read(rest) else {
        return;
    };
    let published = Published {
        brightness: rest.first().map(|byte| byte % 101),
        display: Display::On,
        battery: rest.get(1).map(|byte| byte % 101),
        charging: rest.get(2).is_some_and(|byte| byte % 2 == 0),
        on_battery: rest.get(3).is_some_and(|byte| byte % 2 == 0),
        warning: Warning::Low,
    };
    let handled =
        interface::handled(&call, &published).expect("every call is answered or handed on");
    if let Handled::Answer(answer) = handled {
        answer
            .encode(NonZeroU32::MIN)
            .expect("every answer is written");
    }
    let sound = sound::Published::default();
    if let object::Handled::Answer(answer) =
        object::handled(&call, &sound).expect("every call is answered or handed on")
    {
        answer
            .encode(NonZeroU32::MIN)
            .expect("every answer is written");
    }
    let sender = call.sender().map(ToString::to_string);
    match logind::heard(&call, Some(":1.4")) {
        logind::Heard::Logind => assert_eq!(sender.as_deref(), Some(":1.4"), "heard from another"),
        logind::Heard::Owner(_) => assert_eq!(
            sender.as_deref(),
            Some(BUS.word()),
            "an owner said by a peer"
        ),
        logind::Heard::Other => {}
    }
    let _ = logind::told(&call, "/org/freedesktop/login1/session/c1");
    if let Some(first) = call.body().ok().and_then(<[_]>::first) {
        let (idle, sleep) = logind::held(first, u32::from(rest[0]));
        let text = format!("{first:?}");
        assert!(!idle || text.contains("idle"), "idle held by {text}");
        assert!(!sleep || text.contains("sleep"), "sleep held by {text}");
    }
}

/// The records of `rest` -- each a kind byte, a length of two bytes,
/// little-endian, and that many bytes -- through one sound graph, as the
/// daemon's session feeds it: a kind of 0 modulo 4 a message of the
/// daemon's, taken as each interface's event, each parameter the graph
/// asks for enumerated under the next sequence; 1 the registry's sync
/// done; 2 a sync posted where the graph wants one; 3 the `Done` of the
/// sequence its first four bytes say, or of the last sync posted.
fn graphed(rest: &[u8]) -> Snapshot {
    let mut graph = Graph::new();
    let mut next: i32 = 1;
    let mut synced = None;
    let mut rest = rest;
    while let [kind, low, high, after @ ..] = rest {
        let length = usize::from(u16::from_le_bytes([*low, *high])).min(after.len());
        let (bytes, more) = after.split_at(length);
        rest = more;
        match kind % 4 {
            0 => {
                let Ok(read) = message::read(bytes) else {
                    continue;
                };
                for interface in Interface::ALL {
                    let Ok(event) = Event::of(interface, read.id, &read) else {
                        continue;
                    };
                    for ask in graph.take(&event) {
                        if let Ask::Enumerate { object, id } = ask {
                            graph.enumerating(next, object, id);
                            next = next.wrapping_add(1);
                        }
                    }
                }
            }
            1 => graph.registered(),
            2 => {
                if graph.wants_sync() {
                    graph.syncing(next);
                    synced = Some(next);
                    next = next.wrapping_add(1);
                }
            }
            _ => {
                let sequence = match bytes {
                    [a, b, c, d, ..] => Some(i32::from_le_bytes([*a, *b, *c, *d])),
                    _ => synced,
                };
                if sequence.is_some_and(|sequence| graph.synced(sequence)) {
                    synced = None;
                }
            }
        }
    }
    graph.sound()
}

/// What the daemon publishes of `snapshot` has a level of 0 to 100, and
/// the level `level` asked of its default output is refused or shown.
fn held(snapshot: Snapshot, level: u8) {
    let published = sound::Published::of(Some(&snapshot));
    for side in [&published.output, &published.input] {
        assert!(side.volume.is_none_or(|level| level <= 100), "{side:?}");
    }
    let change = Change::Volume(Direction::Output, level);
    if let Ok(writes) = sound::requests(&snapshot, &change) {
        let mut after = snapshot;
        for write in &writes {
            sound::apply(&mut after, write);
        }
        assert_eq!(
            sound::Published::of(Some(&after)).output.volume,
            Some(level),
            "a level asked is the level shown"
        );
    }
}

/// The rest as what the sound server sends: its records through the
/// graph, and its words as the volumes of a default output's channels.
fn sound(rest: &[u8]) {
    let level = rest.last().map_or(0, |byte| byte % 101);
    held(graphed(rest), level);
    let volumes: Vec<u32> = rest
        .chunks_exact(4)
        .take(8)
        .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]) % (MAX + 1))
        .collect();
    let output = Device {
        node: 40,
        name: "output".to_owned(),
        description: String::new(),
        positions: vec![Position::FRONT_LEFT; volumes.len()],
        volumes,
        muted: rest.first().is_some_and(|byte| byte % 2 == 1),
        card: None,
        card_device: None,
        ports: Vec::new(),
        port: None,
        route: None,
        form_factor: None,
    };
    held(
        Snapshot {
            defaults: Defaults {
                output: Some("output".to_owned()),
                input: None,
            },
            outputs: vec![output],
            ..Snapshot::default()
        },
        level,
    );
}

/// One run: the first byte chooses the reader, the rest is its input.
fn exercise(data: &[u8]) {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 => files(rest),
        1 => power(rest),
        2 => words(rest),
        3 => call(rest),
        _ => sound(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
