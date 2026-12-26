// SPDX-License-Identifier: Apache-2.0

//! A message on the USB admission service's relay socket, as
//! `atomos-hotplug` reads it into the call it is (§7: every parser
//! boundary; roadmap M4.176): a Varlink call of
//! `de.ts13.atomos.Hotplug.Presence`, each method's parameters each of
//! its type and within its bound, and the latch told what it says.
//!
//! What reads holds to those bounds: a seat's name and a session's words
//! printable and no longer than their limit, a session's path below
//! logind's sessions with elements a file's name may take, no more things
//! heard than one call tells, each loss at least one signal; written again,
//! it reads back as itself; told to a latch, it decides without failing.

use atomos_hotplug::presence::interface::{
    Called, HEARD, LONGEST, PATH, SESSIONS, WORD, read, sleep,
};
use atomos_hotplug::presence::{Heard, Latch};

/// Whether `path` is a session's path as the interface takes it.
fn a_session_s(path: &str) -> bool {
    path.len() <= PATH
        && path.strip_prefix(SESSIONS).is_some_and(|below| {
            below.split('/').all(|element| {
                !element.is_empty()
                    && element
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
        })
}

/// Whether `word` is a seat's name or a session's word as read.
fn a_word(word: &str) -> bool {
    !word.is_empty() && word.len() <= WORD && word.bytes().all(|byte| byte.is_ascii_graphic())
}

/// One run: read the input as one message.
fn exercise(data: &[u8]) {
    let told = match read(data) {
        Ok(Called::Tell(told)) => told,
        Ok(Called::Sleep) => {
            assert_eq!(read(&sleep().json()).ok(), Some(Called::Sleep));
            let mut latch = Latch::default();
            latch.hear(&Heard::Sleep(true));
            assert!(latch.sleeping());
            return;
        }
        Err(_) => return,
    };
    assert!(a_word(&told.seat));
    if let Some(session) = &told.session {
        assert!(a_session_s(&session.path));
        assert!(a_word(&session.class) && a_word(&session.kind) && a_word(&session.state));
    }
    assert!(told.heard.len() <= HEARD);
    for heard in &told.heard {
        match heard {
            Heard::Lock(path) | Heard::LockedHint(path, _) => assert!(a_session_s(path)),
            Heard::Sleep(_) | Heard::Lost(_) => {}
        }
    }
    let written = told.call().json();
    assert!(written.len() <= LONGEST);
    assert_eq!(read(&written).ok(), Some(Called::Tell(told.clone())));
    let mut latch = Latch::default();
    latch.told(&told.heard, told.sleeping);
    let _ = latch.present(told.session.as_ref());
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
        eprintln!("read_hotplug_presence_call: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
