// SPDX-License-Identifier: Apache-2.0

//! The keys across the desktop (the desktop's rulebook, R7.3 and R23.9),
//! and the one check every key table is held to, without a toolkit.
//!
//! A key the catalogue gives an act ([`crate::acts`]) means that act in
//! every app: `Ctrl+O` opens, `Ctrl+L` enters the location, `Shift+Ctrl+A`
//! selects nothing. Two keys stand for two acts each, told apart by the
//! kind of app, which never has both ([`crate::acts`] says why): `Ctrl+F`
//! and `Ctrl+H`. An app that does not do the act a key means may give the
//! key a meaning of its own only where [`EXCEPTIONS`] names the app, the
//! key and why -- a calculator opens no file, so its `Ctrl+O` writes a
//! number in octal; any other meaning is a finding. The keys of the acts a
//! person presses in any window and expects the same of -- New Window,
//! Search and Find, Print, Refresh ([`EVERYWHERE`]) -- are never an
//! exception's.
//!
//! A terminal leaves every key with `Ctrl` to the program running in it,
//! and so takes an act's keys with `Shift` added ([`shifted`]):
//! `Shift+Ctrl+N` opens its window, `Shift+Ctrl+F` finds (R7.1, R23.3).
//!
//! [`violations`] holds one app's whole table to it:
//!
//! - no key the system reserves ([`RESERVED`], and every key held with the
//!   logo key, which is the compositor's);
//! - no key for two actions, or for an action and a key the app's widgets
//!   handle themselves; a key may stand in several rows of widgets' own;
//! - one action in one row, under one name;
//! - a key the catalogue gives an act in a row of that act, or of a
//!   meaning [`EXCEPTIONS`] names;
//! - a row of an act binds every key of the act;
//! - `Escape` leaves or cancels and never destroys (R23.9): a row of it is
//!   named by one of the words that do ([`ESCAPE_WORDS`]) -- it closes,
//!   cancels, leaves, pauses or stops -- or is an exception's.

use atomos_gettext::Message;

use crate::acts::{self, ALL, Act};
use crate::key::Key;

/// The keys the system reserves, which no app takes (the HIG, "Keyboard"),
/// beside every key held with the logo key.
pub const RESERVED: [Key; 3] = [
    Key::named("Tab").alt(),
    Key::named("F4").alt(),
    Key::named("space").alt(),
];

/// The acts whose keys no app gives another meaning, even one that does
/// not do them: a person presses them in any window and expects the same
/// (the coordinator's recommended ruling on R23.9 for `Ctrl+N`; clarity
/// round 4 for `Ctrl+P`, `Ctrl+R` and `Ctrl+F`).
pub const EVERYWHERE: [Act; 5] = [
    acts::NEW_WINDOW,
    acts::SEARCH,
    acts::FIND,
    acts::PRINT,
    acts::REFRESH,
];

/// `Escape`, the key that leaves or cancels.
pub const ESCAPE: Key = Key::named("Escape");

/// The first words a row of [`ESCAPE`] is named by: what leaves or
/// cancels, and what keeps what it ended -- a search closed, a scan
/// stopped, a stopwatch paused -- never what destroys (GNOME's HIG and
/// macOS alike; clarity round 4, item 6).
pub const ESCAPE_WORDS: [&str; 5] = ["Cancel", "Close", "Leave", "Pause", "Stop"];

/// An act's key in a terminal, whose every key with `Ctrl` is the program's
/// running in it (R7.1): with `Shift` added, and
/// `Ctrl` too where it had none (`Shift+Ctrl+F11` for `F11`).
#[must_use]
pub const fn shifted(key: Key) -> Key {
    key.control().shift()
}

/// A meaning of its own an app gives a key the catalogue gives an act the
/// app does not do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exception {
    /// The app's translation domain, which names it (`atomos-calculator`).
    pub program: &'static str,
    /// The key.
    pub key: Key,
    /// Why the app keeps it.
    pub reason: &'static str,
}

/// Every meaning of its own an app gives a key of the catalogue's (R23.9's
/// list).
pub const EXCEPTIONS: [Exception; 13] = [
    except(
        "atomos-archive-manager",
        Key::named("plus").control(),
        "adds files to the archive, upstream's key; the Archive Manager zooms nothing",
    ),
    except(
        "atomos-calculator",
        ESCAPE,
        "clears the expression being typed, a cancel of what is typed; the history keeps every result (R23.9's Escape row)",
    ),
    except(
        "atomos-calculator",
        Key::named("o").control(),
        "writes the degree sign, and in the Programming view shows the number in octal; the Calculator opens no file",
    ),
    except(
        "atomos-calculator",
        Key::named("h").control(),
        "shows the number in hexadecimal in the Programming view; the Calculator has no hidden files and no text to replace",
    ),
    except(
        "atomos-calculator",
        Key::named("0").control(),
        "writes a superscript zero, as Ctrl with every digit writes its superscript; the Calculator zooms nothing",
    ),
    except(
        "atomos-calculator",
        Key::named("minus").control(),
        "writes a superscript minus, the sign of a negative power; the Calculator zooms nothing",
    ),
    except(
        "atomos-calculator",
        Key::named("Left").alt(),
        "shows the equation before in the history; the Calculator has no places to go back through",
    ),
    except(
        "atomos-calculator",
        Key::named("Right").alt(),
        "shows the equation after in the history; the Calculator has no places to go forward through",
    ),
    except(
        "atomos-text-editor",
        Key::named("Up").alt(),
        "moves the current or selected lines up, as in every code editor and as Alt+Down moves them down; the Text Editor has no folder to go up to",
    ),
    except(
        "atomos-system-monitor",
        Key::named("o").control(),
        "lists the files the selected process holds open, upstream's key; the System Monitor opens no file",
    ),
    except(
        "atomos-system-monitor",
        Key::named("s").control(),
        "pauses the selected process, upstream's key; the System Monitor saves nothing",
    ),
    except(
        "atomos-system-monitor",
        Key::named("c").control(),
        "lets the selected process continue, upstream's key; a process is nothing to copy",
    ),
    except(
        "atomos-system-monitor",
        Key::named("t").control(),
        "ends the selected process, upstream's key; the System Monitor has no tabs",
    ),
];

/// The exception of `program` for `key`, for `reason`.
const fn except(program: &'static str, key: Key, reason: &'static str) -> Exception {
    Exception {
        program,
        key,
        reason,
    }
}

/// One row of an app's key table, as the check reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row<'a> {
    /// The detailed action that carries the keys; none for a key a widget
    /// of the app handles itself.
    pub action: Option<&'a str>,
    /// What the shortcuts dialog names it: an act's name where the row is
    /// an act's.
    pub title: Message,
    /// The keys.
    pub keys: &'a [Key],
}

/// The acts the catalogue gives `key`: none, one, or the two of one of the
/// two keys told apart by the kind of app.
pub fn meanings(key: Key) -> impl Iterator<Item = Act> {
    ALL.into_iter().filter(move |act| act.has(key))
}

/// The act named `title`, where it is the catalogue's.
#[must_use]
pub fn act_named(title: Message) -> Option<Act> {
    ALL.into_iter().find(|act| act.name == title)
}

/// What breaks R7.3 and R23.9 in `table`, the whole key table of the app
/// whose translation domain is `program`, a terminal where `terminal` is
/// (whose act's keys are [`shifted`]). One sentence each; empty where
/// nothing does.
#[must_use]
pub fn violations(program: &str, terminal: bool, table: &[Row<'_>]) -> Vec<String> {
    let mut found = Vec::new();
    let mut taken: Vec<(Key, Option<&str>)> = Vec::new();
    let mut named: Vec<(&str, Message)> = Vec::new();
    for row in table {
        let who = row.action.unwrap_or("a key without an action");
        if let Some(action) = row.action {
            match named.iter().find(|(other, _)| *other == action) {
                Some(_) => found.push(format!(
                    "{action} is in two rows; an action has one row and one name"
                )),
                None => named.push((action, row.title)),
            }
        }
        let act = act_named(row.title);
        if let Some(act) = act {
            for key in act.keys {
                let held =
                    row.keys.contains(key) || (terminal && row.keys.contains(&shifted(*key)));
                if !held {
                    found.push(format!(
                        "{who}: {} has {key} across the desktop, which the row leaves out",
                        act.name.identifier
                    ));
                }
            }
        }
        for &key in row.keys {
            let excepted = EXCEPTIONS
                .iter()
                .any(|exception| exception.program == program && exception.key == key);
            if key == ESCAPE
                && !excepted
                && !ESCAPE_WORDS
                    .iter()
                    .any(|word| row.title.identifier.split(' ').next() == Some(*word))
            {
                found.push(format!(
                    "{who}: {ESCAPE} leaves or cancels and never destroys (R23.9), and the row is {:?}",
                    row.title.identifier
                ));
            }
            if key.modifiers().logo || RESERVED.contains(&key) {
                found.push(format!("{who}: {key} is a key the system reserves"));
            }
            match taken.iter().find(|(other, _)| *other == key) {
                Some((_, first)) if *first != row.action => found.push(format!(
                    "{key} is taken by {} and {who}",
                    first.unwrap_or("a key without an action")
                )),
                Some(_) => {}
                None => taken.push((key, row.action)),
            }
            let meant: Vec<Act> = meanings(key).collect();
            let excepted = excepted
                || (terminal
                    && act.is_some_and(|act| act.keys.iter().any(|own| shifted(*own) == key)));
            if !meant.is_empty() && act.is_none_or(|act| !meant.contains(&act)) && !excepted {
                let words: Vec<&str> = meant.iter().map(|act| act.name.identifier).collect();
                found.push(format!(
                    "{who}: {key} is {} across the desktop (R23.9), and the row is {:?}",
                    words.join(" or "),
                    row.title.identifier
                ));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{
        ESCAPE, EVERYWHERE, EXCEPTIONS, RESERVED, Row, act_named, meanings, shifted, violations,
    };
    use crate::acts::{self, ALL};
    use crate::key::Key;

    /// A row of the app's own, named `title`.
    fn own(
        action: Option<&'static str>,
        title: &'static str,
        keys: &'static [Key],
    ) -> Row<'static> {
        Row {
            action,
            title: Message::new(title),
            keys,
        }
    }

    #[test]
    fn a_table_that_keeps_every_rule_has_no_finding() {
        let table = [
            Row {
                action: Some("win.save-as"),
                title: acts::SAVE_AS.name,
                keys: acts::SAVE_AS.keys,
            },
            Row {
                action: None,
                title: acts::COPY.name,
                keys: &[Key::named("c").control(), Key::named("Copy")],
            },
            own(None, "Close Search", const { &[Key::named("Escape")] }),
            own(None, "Leave the Page", const { &[Key::named("Escape")] }),
            own(
                Some("win.wrap"),
                "Wrap Lines",
                const { &[Key::named("w").alt()] },
            ),
        ];
        assert_eq!(
            violations("atomos-test", false, &table),
            Vec::<String>::new()
        );
    }

    #[test]
    fn every_break_of_the_rules_is_said() {
        let table = [
            own(
                Some("win.lines"),
                "Select Line",
                const { &[Key::named("l").control()] },
            ),
            own(
                None,
                "Super",
                const { &[Key::named("e").logo(), Key::named("Tab").alt()] },
            ),
            own(Some("win.first"), "First", const { &[Key::named("F7")] }),
            own(Some("win.second"), "Second", const { &[Key::named("F7")] }),
            own(None, "Third", const { &[Key::named("F7")] }),
            Row {
                action: Some("win.search"),
                title: acts::FIND.name,
                keys: &[Key::named("f").control()],
            },
            own(
                Some("win.search"),
                "Search Again",
                const { &[Key::named("F8")] },
            ),
            Row {
                action: Some("win.refresh"),
                title: acts::REFRESH.name,
                keys: &[Key::named("r").control(), Key::named("s").control()],
            },
        ];
        assert_eq!(
            violations("atomos-test", false, &table),
            [
                "win.lines: <Control>l is Enter Location across the desktop (R23.9), and the row is \"Select Line\"",
                "a key without an action: <Super>e is a key the system reserves",
                "a key without an action: <Alt>Tab is a key the system reserves",
                "F7 is taken by win.first and win.second",
                "F7 is taken by win.first and a key without an action",
                "win.search is in two rows; an action has one row and one name",
                "win.refresh: Refresh has F5 across the desktop, which the row leaves out",
                "win.refresh: <Control>s is Save across the desktop (R23.9), and the row is \"Refresh\"",
            ]
        );
    }

    #[test]
    fn a_key_of_two_acts_is_either() {
        for act in [acts::SEARCH, acts::FIND] {
            let table = [Row {
                action: Some("win.find"),
                title: act.name,
                keys: act.keys,
            }];
            assert_eq!(
                violations("atomos-test", false, &table),
                Vec::<String>::new()
            );
        }
        let table = [own(
            Some("win.factor"),
            "Factorise",
            const { &[Key::named("f").control()] },
        )];
        assert_eq!(
            violations("atomos-test", false, &table),
            [
                "win.factor: <Control>f is Search or Find across the desktop (R23.9), and the row is \"Factorise\""
            ]
        );
    }

    #[test]
    fn only_two_keys_stand_for_two_acts() {
        let mut shared: Vec<String> = ALL
            .iter()
            .flat_map(|act| act.keys)
            .filter(|key| meanings(**key).count() > 1)
            .map(ToString::to_string)
            .collect();
        shared.sort();
        shared.dedup();
        assert_eq!(shared, ["<Control>f", "<Control>h"]);
        assert!(
            ALL.iter()
                .flat_map(|act| act.keys)
                .all(|key| meanings(*key).count() <= 2)
        );
    }

    #[test]
    fn no_act_takes_a_reserved_key_and_every_exception_is_of_a_key_of_an_act() {
        for act in ALL {
            for key in act.keys {
                assert!(!RESERVED.contains(key) && !key.modifiers().logo, "{key}");
            }
        }
        for exception in EXCEPTIONS {
            assert!(
                exception.key == ESCAPE || meanings(exception.key).count() != 0,
                "{}",
                exception.key
            );
            assert_ne!(exception.reason, "");
            assert!(
                EVERYWHERE.iter().all(|act| !act.has(exception.key)),
                "{} is a key of an act every window has",
                exception.key
            );
        }
    }

    #[test]
    fn escape_leaves_or_cancels_and_never_destroys() {
        let table = [
            own(None, "Pause All", const { &[ESCAPE] }),
            own(None, "Stop Scan in Progress", const { &[ESCAPE] }),
            own(None, "Reset Stopwatch", const { &[ESCAPE] }),
            own(None, "Clear Display", const { &[ESCAPE] }),
        ];
        assert_eq!(
            violations("atomos-test", false, &table),
            [
                "a key without an action: Escape leaves or cancels and never destroys (R23.9), and the row is \"Reset Stopwatch\"",
                "a key without an action: Escape leaves or cancels and never destroys (R23.9), and the row is \"Clear Display\"",
            ]
        );
        // The Calculator's Escape clears what is typed, its named exception.
        assert_eq!(
            violations("atomos-calculator", false, &table[3..]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_terminal_takes_an_act_s_keys_with_shift() {
        assert_eq!(
            shifted(Key::named("n").control()),
            Key::named("n").control().shift()
        );
        assert_eq!(
            shifted(Key::named("F11")),
            Key::named("F11").control().shift()
        );
        let table = [
            Row {
                action: Some("win.new-window"),
                title: acts::NEW_WINDOW.name,
                keys: &[Key::named("n").control().shift()],
            },
            Row {
                action: Some("win.new-tab"),
                title: acts::NEW_TAB.name,
                keys: &[Key::named("t").control().shift()],
            },
            Row {
                action: Some("win.fullscreen"),
                title: acts::FULLSCREEN.name,
                keys: &[Key::named("F11").control().shift()],
            },
            Row {
                action: None,
                title: acts::NEXT_TAB.name,
                keys: acts::NEXT_TAB.keys,
            },
        ];
        assert_eq!(
            violations("atomos-test", true, &table),
            Vec::<String>::new()
        );
        assert_eq!(
            violations("atomos-test", false, &table),
            [
                "win.new-window: New Window has <Control>n across the desktop, which the row leaves out",
                "win.new-window: <Shift><Control>n is New Folder across the desktop (R23.9), and the row is \"New Window\"",
                "win.new-tab: New Tab has <Control>t across the desktop, which the row leaves out",
                "win.new-tab: <Shift><Control>t is Reopen Closed Tab across the desktop (R23.9), and the row is \"New Tab\"",
                "win.fullscreen: Fullscreen has F11 across the desktop, which the row leaves out",
            ]
        );
    }

    #[test]
    fn an_act_is_found_by_its_name() {
        assert_eq!(act_named(acts::OPEN.name), Some(acts::OPEN));
        assert_eq!(act_named(Message::new("Open")), None);
    }
}
