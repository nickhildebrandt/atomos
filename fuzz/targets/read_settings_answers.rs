// SPDX-License-Identifier: GPL-3.0-or-later

//! What the atomos Settings read from outside, read by
//! `atomos-system-settings-model` (CONTRIBUTING.md 7: every parser
//! boundary; rules R18.2): the services' answers, the machine's list of
//! keyboard layouts and what a person searches for. The first byte
//! chooses; what is checked, and nothing more:
//!
//! - `0`: the rest as the power service's state, through `power::read`: it
//!   reads or refuses, never panics; a state read is shown as a page whose
//!   groups and rows each have their own key;
//! - `1`: the rest as the Network Manager's answers, one a line, through
//!   `network::read`, each read taken in by one `Networks` in order: the
//!   page shown after each has its own keys;
//! - `2`: the rest as XKB's list of layouts up to its first NUL, and after
//!   it the layouts and variants localed reports, a tab between them,
//!   through `keyboard::read` and `keyboard::view`: the list reads or is
//!   refused, and the page shows one row a layout, no more than were
//!   reported;
//! - `3`: the rest as a search of the panels by their English texts,
//!   through `panel::matches`: never a panic, and the same panels match
//!   the query's words in the reverse order;
//! - `4`: the rest as what a `PulseAudio` server sends, packet after packet,
//!   through `pulse::length` and `pulse::read`, each reply's values read as
//!   the server's defaults and as its sinks and sources (decision 0241):
//!   each reads or is refused, the Sound page shown after each has its own
//!   keys, and every device's volume set to its own level reads as that
//!   level again;
//! - `5`: the rest as a person's picture, through `users::generated`
//!   (decision 0241, amended 2026-12-24): told without a panic, and only a
//!   PNG, by its signature, is ever GNOME's picture of the initials.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_pulseaudio::{self as pulse, Direction, Packet};
use atomos_system_settings_model::keyboard::{self, Registry};
use atomos_system_settings_model::network::{self, Networks};
use atomos_system_settings_model::panel::{self, ALL, Searched};
use atomos_system_settings_model::power;
use atomos_system_settings_model::sound::{self, Devices};
use atomos_system_settings_model::users;
use atomos_system_settings_model::view::View;

/// A page's groups and each group's rows have their own keys.
fn keyed(view: &View) {
    let mut groups = BTreeSet::new();
    for group in &view.groups {
        assert!(groups.insert(group.key), "a group's key is its own");
        let mut rows = BTreeSet::new();
        for row in &group.rows {
            assert!(rows.insert(row.key.as_str()), "a row's key is its own");
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    match choice % 6 {
        0 => {
            if let Ok(state) = power::read(rest) {
                keyed(&power::view(&state));
            }
        }
        1 => {
            let mut networks = Networks::default();
            for line in rest.split(|&byte| byte == b'\n') {
                if let Ok(answer) = network::read(line) {
                    networks.apply(answer);
                    keyed(&networks.view());
                }
            }
        }
        2 => {
            let text = String::from_utf8_lossy(rest);
            let (list, reported) = text.split_once('\0').unwrap_or((&text, ""));
            let (layouts, variants) = reported.split_once('\t').unwrap_or((reported, ""));
            let registry = keyboard::read(list).unwrap_or_else(|_| Registry::default());
            let shown = keyboard::view(layouts, variants, &registry, &str::to_owned);
            keyed(&shown);
            let rows: usize = shown.groups.iter().map(|group| group.rows.len()).sum();
            assert!(
                rows <= layouts.split(',').count(),
                "one row a layout at most"
            );
        }
        4 => {
            let mut devices = Devices::default();
            let mut stream = rest;
            while let Some((descriptor, after)) = stream.split_first_chunk() {
                let Ok(length) = pulse::length(descriptor) else {
                    return;
                };
                let Some((payload, after)) = after.split_at_checked(length) else {
                    return;
                };
                stream = after;
                let Ok(Packet::Reply { values, .. }) = pulse::read(payload) else {
                    continue;
                };
                if let Ok(defaults) = pulse::defaults(&values) {
                    devices.defaults = defaults;
                }
                if let Ok(outputs) = pulse::devices(&values, Direction::Output) {
                    devices.outputs = outputs;
                }
                if let Ok(inputs) = pulse::devices(&values, Direction::Input) {
                    devices.inputs = inputs;
                }
                keyed(&sound::view(&devices));
                for device in devices.outputs.iter().chain(&devices.inputs) {
                    let level = pulse::percent(&device.volumes);
                    if !device.volumes.is_empty() {
                        assert_eq!(
                            pulse::percent(&pulse::scaled(&device.volumes, level)),
                            level,
                            "a volume set to its own level reads as that level"
                        );
                    }
                }
            }
        }
        5 => {
            if users::generated(rest) {
                assert!(
                    rest.starts_with(b"\x89PNG\r\n\x1a\n"),
                    "only a PNG is GNOME's picture"
                );
            }
        }
        _ => {
            let query = String::from_utf8_lossy(rest);
            let reversed: Vec<&str> = query.split_whitespace().rev().collect();
            let reversed = reversed.join(" ");
            for &panel in &ALL {
                let texts = Searched {
                    panel,
                    title: panel.title().identifier.to_owned(),
                    description: panel.description().identifier.to_owned(),
                    keywords: panel.keywords().identifier.to_owned(),
                };
                assert_eq!(
                    panel::matches(&texts, &query),
                    panel::matches(&texts, &reversed),
                    "the order of a query's words does not matter"
                );
            }
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_settings_answers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
