// SPDX-License-Identifier: GPL-3.0-or-later

//! What any app on the session bus sends the dock of the atomos Desktop's
//! shell: `com.canonical.Unity.LauncherEntry.Update`, merged by
//! `atomos-shell-model`'s `launcher::Launchers` (§7: every parser boundary;
//! rules R18.2), and the bus's word that a sender left it. The input is a
//! run of events, each a sender byte (`% SENDERS`: which of the bus names
//! sends it; the last, a name past `SENDER_BYTES`) and a kind byte (`% 3`):
//! that sender leaves the bus; the shell says who the sender is, an
//! identity byte (`% 5`: one of `APPS`, no app, untold); or an update, a
//! length byte and the `app_uri`, a count byte (`% 8`) and as many
//! properties: a key byte (an index into `KEYS`) and a type byte (`% 4`: a
//! double from eight bytes, a boolean from one, an integer from eight,
//! another type).
//!
//! What is checked: nothing panics; an update refused, or one that waits
//! for its sender to be told, changes no entry; one taken names an
//! `application://` URI's `.desktop` identifier, the app's its sender was
//! told as, is its sender's, and every entry keeps its progress within
//! 0..1 and its count within 0..`COUNT`; a sender leaving drops exactly the
//! entries it last updated; the entries never pass `ENTRIES`.

use std::collections::BTreeMap;

use atomos_shell_model::launcher::{
    COUNT, ENTRIES, Heard, Identity, Launchers, SCHEME, SENDER_BYTES, Value,
};

/// The bus names that send: a few unique names, and how many there are.
const SENDERS: u8 = 4;

/// The keys a property's byte chooses from: the API's five and one of
/// another launcher's.
const KEYS: [&str; 6] = [
    "progress",
    "progress-visible",
    "count",
    "count-visible",
    "urgent",
    "quicklist",
];

/// The apps a sender is told as, by an identity byte.
const APPS: [&str; 3] = ["a", "org.gnome.Nautilus", "b"];

/// The run's bytes, read one at a time; nought past the end.
struct Bytes<'a> {
    data: &'a [u8],
}

impl Bytes<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.data.split_first()?;
        self.data = rest;
        Some(*first)
    }

    fn eight(&mut self) -> [u8; 8] {
        let mut eight = [0; 8];
        for byte in &mut eight {
            *byte = self.byte().unwrap_or(0);
        }
        eight
    }

    fn text(&mut self) -> String {
        let length = usize::from(self.byte().unwrap_or(0)).min(self.data.len());
        let (taken, rest) = self.data.split_at(length);
        self.data = rest;
        String::from_utf8_lossy(taken).into_owned()
    }
}

/// The bus name of a sender byte: one past the bound for the last.
fn sender(byte: u8) -> String {
    match byte % SENDERS {
        last if last == SENDERS - 1 => format!(":{}", "1".repeat(SENDER_BYTES)),
        number => format!(":1.{number}"),
    }
}

/// A sender leaves the bus: exactly the entries it last updated go.
fn vanished(launchers: &mut Launchers, sender: &str) {
    let before = launchers.clone();
    let gone = launchers.vanished(sender);
    assert_eq!(launchers.len() + gone.len(), before.len());
    for id in &gone {
        assert_eq!(before.sender(id), Some(sender));
        assert_eq!(launchers.sender(id), None);
    }
}

/// An update taken: of the app `app` the sender was told as, its sender's,
/// within its bounds.
fn taken(launchers: &Launchers, sender: &str, app: Option<&String>, id: &str) {
    assert!(id.ends_with(".desktop"));
    assert_eq!(app.map(|app| format!("{app}.desktop")).as_deref(), Some(id));
    assert_eq!(launchers.sender(id), Some(sender));
    let entry = launchers.entry(id);
    if let Some(progress) = entry.progress() {
        assert!((0.0..=1.0).contains(&progress));
    }
    if let Some(count) = entry.count() {
        assert!((0..=COUNT).contains(&count));
    }
}

/// The identity of an identity byte.
fn identity(byte: u8) -> Identity {
    match usize::from(byte) % (APPS.len() + 2) {
        index if index < APPS.len() => Identity::App(APPS[index].to_owned()),
        index if index == APPS.len() => Identity::NoApp,
        _ => Identity::Untold,
    }
}

fn exercise(data: &[u8]) {
    let mut bytes = Bytes { data };
    let mut launchers = Launchers::new();
    // The app each sender was told as, as far as this run knows.
    let mut apps: BTreeMap<String, String> = BTreeMap::new();
    while !bytes.data.is_empty() {
        let sender = sender(bytes.byte().unwrap_or(0));
        match bytes.byte().unwrap_or(0) % 3 {
            0 => {
                vanished(&mut launchers, &sender);
                apps.remove(&sender);
                continue;
            }
            1 => {
                let told = identity(bytes.byte().unwrap_or(0));
                let merged = launchers.told(&sender, told.clone());
                if let (Identity::App(app), false) = (&told, merged.is_empty()) {
                    apps.insert(sender.clone(), app.clone());
                }
                for id in merged.iter().flatten() {
                    taken(&launchers, &sender, apps.get(&sender), id);
                }
                assert!(launchers.len() <= ENTRIES);
                continue;
            }
            _ => {}
        }
        let uri = bytes.text();
        let count = bytes.byte().unwrap_or(0) % 8;
        let mut properties = Vec::new();
        for _ in 0..count {
            let key = KEYS[usize::from(bytes.byte().unwrap_or(0)) % KEYS.len()];
            let value = match bytes.byte().unwrap_or(0) % 4 {
                0 => Value::Double(f64::from_le_bytes(bytes.eight())),
                1 => Value::Boolean(bytes.byte().unwrap_or(0) % 2 == 1),
                2 => Value::Integer(i64::from_le_bytes(bytes.eight())),
                _ => Value::Other,
            };
            properties.push((key, value));
        }
        let before = launchers.clone();
        match launchers.heard(&sender, &uri, &properties) {
            Heard::Merged(Ok(id)) => {
                assert_eq!(uri.strip_prefix(SCHEME), Some(id.as_str()));
                taken(&launchers, &sender, apps.get(&sender), &id);
            }
            Heard::Merged(Err(_)) => assert_eq!(launchers, before),
            Heard::Ask | Heard::Waiting => {
                assert_eq!(launchers.len(), before.len());
            }
        }
        assert!(launchers.len() <= ENTRIES);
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
        eprintln!("drive_launcher_entries: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
