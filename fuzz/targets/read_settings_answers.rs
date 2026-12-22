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
//!   the query's words in the reverse order.

use std::collections::BTreeSet;

use atomos_system_settings_model::keyboard::{self, Registry};
use atomos_system_settings_model::network::{self, Networks};
use atomos_system_settings_model::panel::{self, ALL, Searched};
use atomos_system_settings_model::power;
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
    match choice % 4 {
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
            let shown = keyboard::view(layouts, variants, &registry);
            keyed(&shown);
            let rows: usize = shown.groups.iter().map(|group| group.rows.len()).sum();
            assert!(
                rows <= layouts.split(',').count(),
                "one row a layout at most"
            );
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
