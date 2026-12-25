// SPDX-License-Identifier: GPL-3.0-or-later

//! What a component of the atomos Desktop's shell hears from the
//! compositor over `atomos_shell_v1`, held by `atomos-shell-model`'s
//! `desktop::Client` (§7: every state machine; rules R15.1, R18.2). The
//! input is a run of events, each a byte that says which and what it takes:
//!
//! | Byte `% 10` | Event | Takes |
//! | --- | --- | --- |
//! | 0 | `window` | a byte of the number, a length byte and the identifier, a length byte and the title, a byte of the workspace |
//! | 1 | `window_closed` | a byte of the number |
//! | 2 | `focus` | a byte of the number |
//! | 3 | `overview` | a byte of its value |
//! | 4 | `workspaces` | two bytes: count, active |
//! | 5 | `slot` | a byte of the number, four signed bytes |
//! | 6 | `switcher` | a length byte and that many bytes, a byte of the choice |
//! | 7 | `close_dialog` | a byte of the number |
//! | 8, 9 | `done` | |
//!
//! What is checked: nothing panics; a refused event drops its group; nothing
//! is applied before `done`; after each `done` the desktop keeps its
//! bounds, every slot is of a known window, the focus, the choice and the
//! close dialog's window name what is there, and what `done` said changed is what changed.
//!
//! Checksums: none.

use atomos_shell_model::desktop::{APP_ID_BYTES, Area, Client, Event, TITLE_BYTES, WINDOWS};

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

    fn number(&mut self) -> u32 {
        u32::from(self.byte().unwrap_or(0))
    }

    fn signed(&mut self) -> i32 {
        i32::from(i8::from_ne_bytes([self.byte().unwrap_or(0)]))
    }

    fn bytes(&mut self) -> Vec<u8> {
        let length = usize::from(self.byte().unwrap_or(0)).min(self.data.len());
        let (taken, rest) = self.data.split_at(length);
        self.data = rest;
        taken.to_vec()
    }

    fn text(&mut self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }
}

fn exercise(data: &[u8]) {
    let mut bytes = Bytes { data };
    let mut client = Client::new();
    while let Some(kind) = bytes.byte() {
        let event = match kind % 10 {
            0 => Event::Window {
                window: bytes.number(),
                app_id: bytes.text(),
                title: bytes.text(),
                workspace: bytes.number(),
            },
            1 => Event::WindowClosed {
                window: bytes.number(),
            },
            2 => Event::Focus {
                window: bytes.number(),
            },
            3 => Event::Overview {
                shown: bytes.number(),
            },
            4 => Event::Workspaces {
                count: bytes.number(),
                active: bytes.number(),
            },
            5 => Event::Slot {
                window: bytes.number(),
                area: Area {
                    x: bytes.signed(),
                    y: bytes.signed(),
                    width: bytes.signed(),
                    height: bytes.signed(),
                },
            },
            6 => Event::Switcher {
                windows: bytes.bytes(),
                chosen: bytes.number(),
            },
            7 => Event::CloseDialog {
                window: bytes.number(),
            },
            _ => {
                let before = client.desktop().clone();
                let changes = client.done();
                checked(&client);
                assert_eq!(changes.any(), client.desktop() != &before);
                continue;
            }
        };
        let before = client.desktop().clone();
        if client.receive(event).is_err() {
            assert_eq!(client.pending(), 0);
        }
        assert_eq!(client.desktop(), &before);
    }
}

/// The bounds and the references of the desktop applied.
fn checked(client: &Client) {
    let desktop = client.desktop();
    assert!(desktop.windows().len() <= WINDOWS);
    assert!(!desktop.windows().contains_key(&0));
    for window in desktop.windows().values() {
        assert!(window.app_id.len() <= APP_ID_BYTES && window.title.len() <= TITLE_BYTES);
    }
    for (window, area) in desktop.slots() {
        assert!(desktop.windows().contains_key(window) && area.is_some());
    }
    if let Some(focus) = desktop.focus() {
        assert!(desktop.windows().contains_key(&focus));
    }
    if let Some(chosen) = desktop.chosen() {
        assert!(chosen < desktop.switcher().len());
    }
    if let Some((number, window)) = desktop.close_dialog() {
        assert_eq!(desktop.windows().get(&number), Some(window));
    }
    let applications = desktop.applications();
    for (index, application) in applications.iter().enumerate() {
        assert!(!application.is_empty() && !applications[..index].contains(application));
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
        eprintln!("drive_shell_desktop: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
