// SPDX-License-Identifier: GPL-3.0-or-later

//! What any provider on the session bus sends the atomos Desktop's shell:
//! a list of live items or date-menu entries (decision 0262), read by
//! `atomos-shell-model`'s `provided::read`, and a search result's
//! description by `provided::Meta::read` (§7: every parser boundary;
//! rules R18.2). The input is a list: a count byte (`% 20`: past the
//! bound of `ITEMS` too), then for each item a count byte (`% 14`) of
//! entries, each a key byte (an index into `KEYS`) and a type byte (`% 5`:
//! a string, an integer from eight bytes, a boolean from one, a list of
//! pairs -- a count byte `% 5` and as many pairs of strings -- or another
//! type); a string is a length byte and that many bytes.
//!
//! What is checked: nothing panics; a list read holds at most `ITEMS`
//! items, each named, no name twice, its colour the one its last `colour`
//! named, every text within its bound, at most
//! `BUTTONS` buttons, each action's detailed name read back the same; a
//! count's time is never negative and its next change within a second;
//! the first item's entries read as a description refuse or keep its
//! texts within their bound.

use atomos_shell_model::provided::{
    self, Action, BUTTONS, ID_BYTES, ITEMS, Item, Meta, NAME_BYTES, TEXT_BYTES, Value,
};

/// The keys an entry's byte chooses from: every key of an item, the
/// description's two of its own, and one of none.
const KEYS: [&str; 16] = [
    "id",
    "title",
    "subtitle",
    "icon",
    "counts-down-to",
    "counts-up-from",
    "stands-at",
    "zone",
    "urgent",
    "action",
    "buttons",
    "name",
    "description",
    "colour",
    "at",
    "another",
];

/// The input's bytes, read one at a time; nought past the end.
struct Bytes<'a> {
    data: &'a [u8],
}

impl Bytes<'_> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.data.split_first() else {
            return 0;
        };
        self.data = rest;
        *first
    }

    fn eight(&mut self) -> [u8; 8] {
        let mut eight = [0; 8];
        for byte in &mut eight {
            *byte = self.byte();
        }
        eight
    }

    fn text(&mut self) -> String {
        let length = usize::from(self.byte()).min(self.data.len());
        let (taken, rest) = self.data.split_at(length);
        self.data = rest;
        String::from_utf8_lossy(taken).into_owned()
    }

    fn value(&mut self) -> Value {
        match self.byte() % 5 {
            0 => Value::Text(self.text()),
            1 => Value::Integer(i64::from_le_bytes(self.eight())),
            2 => Value::Boolean(self.byte() % 2 == 1),
            3 => {
                let count = self.byte() % 5;
                Value::Pairs((0..count).map(|_| (self.text(), self.text())).collect())
            }
            _ => Value::Other,
        }
    }
}

/// One item's entries.
fn entries(bytes: &mut Bytes<'_>) -> Vec<(String, Value)> {
    let count = bytes.byte() % 14;
    (0..count)
        .map(|_| {
            let key = KEYS[usize::from(bytes.byte()) % KEYS.len()].to_owned();
            (key, bytes.value())
        })
        .collect()
}

/// An item read keeps every bound.
fn bounded(item: &Item, now: i64) {
    assert!(!item.id.is_empty() && item.id.len() <= ID_BYTES);
    assert!(item.title.len() <= TEXT_BYTES);
    assert!(
        item.subtitle
            .as_ref()
            .is_none_or(|text| text.len() <= TEXT_BYTES)
    );
    assert!(
        item.icon
            .as_ref()
            .is_none_or(|icon| icon.len() <= NAME_BYTES)
    );
    assert!(item.buttons.len() <= BUTTONS);
    for action in item
        .buttons
        .iter()
        .map(|button| &button.action)
        .chain(item.action.as_ref())
    {
        assert_eq!(Action::read(&action.detailed()).as_ref(), Ok(action));
    }
    if let Some(counted) = item.counted(now) {
        assert!(counted >= 0);
    }
    if let Some(next) = item.next_change(now) {
        assert!((1..=1_000_000_000).contains(&next));
    }
}

fn exercise(data: &[u8]) {
    let mut bytes = Bytes { data };
    let now = i64::from_le_bytes(bytes.eight());
    let count = bytes.byte() % 20;
    let list: Vec<Vec<(String, Value)>> = (0..count).map(|_| entries(&mut bytes)).collect();
    if let Ok(items) = provided::read(&list) {
        assert!(items.len() <= ITEMS);
        let mut names: Vec<&str> = items.iter().map(|item| item.id.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), items.len());
        for (item, entries) in items.iter().zip(&list) {
            bounded(item, now);
            // Its colour is the one its last `colour` named, by its word.
            let said = entries.iter().rev().find_map(|(key, value)| match value {
                Value::Text(word) if key == "colour" => Some(word.as_str()),
                _ => None,
            });
            assert_eq!(item.colour.map(|colour| colour.word()), said);
        }
    }
    if let Some(Ok(meta)) = list.first().map(|first| Meta::read(first)) {
        assert!(!meta.id.is_empty() && meta.id.len() <= TEXT_BYTES);
        assert!(meta.name.len() <= TEXT_BYTES);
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
        eprintln!("read_provided_items: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
