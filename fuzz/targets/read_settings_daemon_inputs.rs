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
//! - `4`: the rest as what the sound server sends, through the sound's
//!   `Session::received` in two pieces cut at its first byte's place: it
//!   reads or ends the session, never panics; what it publishes then has a
//!   level of 0 to 100 for each direction, and a change asked of it is
//!   either refused or taken into a state whose level is the one asked
//!   (decision 0241).
//!
//! The files come from the kernel and its drivers, the reply from the power
//! service, systemd's word from the machine, a message from any process on
//! the person's bus -- or, read as logind's, from whatever the system bus
//! hands the daemon --, and the sound server's packets from the person's own
//! server.

use std::num::NonZeroU32;

use atomos_dbus::message::Message;
use atomos_settingsd::backlight::{self, Backlight, Kind, Scale};
use atomos_settingsd::interface::{self, Handled, Published};
use atomos_settingsd::logind;
use atomos_settingsd::power::{Power, Warning};
use atomos_settingsd::sound::session::Session;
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
    let Ok(parameters) = serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(rest)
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
            Some(logind::BUS),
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

/// The rest as what the sound server sends.
fn sound(rest: &[u8]) {
    let now = std::time::Instant::now();
    let mut session = Session::new(now);
    let cut = rest
        .first()
        .map_or(0, |byte| usize::from(*byte))
        .min(rest.len());
    let read = session
        .received(&rest[..cut], now)
        .and_then(|_| session.received(&rest[cut..], now));
    if read.is_err() {
        return;
    }
    let published = sound::Published::of(session.snapshot());
    for side in [&published.output, &published.input] {
        assert!(side.volume.is_none_or(|level| level <= 100), "{side:?}");
    }
    let Some(snapshot) = session.snapshot().cloned() else {
        return;
    };
    let level = rest.last().map_or(0, |byte| byte % 101);
    let change = Change::Volume(atomos_pulseaudio::Direction::Output, level);
    if let Ok(requests) = sound::requests(&snapshot, &change) {
        let mut after = snapshot;
        for request in &requests {
            after.apply(request);
        }
        assert_eq!(
            sound::Published::of(Some(&after)).output.volume,
            Some(level),
            "a level asked is the level shown"
        );
    }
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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_settings_daemon_inputs: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
