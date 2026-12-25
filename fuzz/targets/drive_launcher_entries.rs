// SPDX-License-Identifier: GPL-3.0-or-later

//! What any app on the session bus sends the dock of the atomos Desktop's
//! shell: `com.canonical.Unity.LauncherEntry.Update`, merged by
//! `atomos-shell-model`'s `launcher::Launchers` (§7: every parser boundary;
//! rules R18.2), and the bus's word that a sender left it. The input is a
//! run of events, each a sender byte (`% SENDERS`: which of the bus names
//! sends it; the last, a name past `SENDER_BYTES`) and a kind byte: odd,
//! that sender leaves the bus; even, an update, a length byte and the
//! `app_uri`, a count byte (`% 8`) and as many properties: a key byte (an
//! index into `KEYS`) and a type byte (`% 4`: a double from eight bytes, a
//! boolean from one, an integer from eight, another type).
//!
//! What is checked: nothing panics; an update refused changes nothing; one
//! taken names an `application://` URI's `.desktop` identifier, is its
//! sender's, and every entry keeps its progress within 0..1 and its count
//! within 0..`COUNT`; a sender leaving drops exactly the entries it last
//! updated; the entries never pass `ENTRIES`.
//!
//! Checksums: none.

use atomos_shell_model::launcher::{COUNT, ENTRIES, Launchers, SCHEME, SENDER_BYTES, Value};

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

fn exercise(data: &[u8]) {
    let mut bytes = Bytes { data };
    let mut launchers = Launchers::new();
    while !bytes.data.is_empty() {
        let sender = sender(bytes.byte().unwrap_or(0));
        if bytes.byte().unwrap_or(0) % 2 == 1 {
            vanished(&mut launchers, &sender);
            continue;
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
        match launchers.update(&sender, &uri, &properties) {
            Ok(id) => {
                assert_eq!(uri.strip_prefix(SCHEME), Some(id.as_str()));
                assert!(id.ends_with(".desktop"));
                assert_eq!(launchers.sender(&id), Some(sender.as_str()));
                let entry = launchers.entry(&id);
                if let Some(progress) = entry.progress() {
                    assert!((0.0..=1.0).contains(&progress));
                }
                if let Some(count) = entry.count() {
                    assert!((0..=COUNT).contains(&count));
                }
            }
            Err(_) => assert_eq!(launchers, before),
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
