// SPDX-License-Identifier: GPL-3.0-or-later

//! A reply of the login daemon's as the greeter reads it (roadmap M22.17;
//! §7: every parser boundary): the bytes the daemon writes on the greeter's
//! connection -- the input's first byte names the call the reply answers,
//! the rest is the frame, its NUL taken off -- read as a Varlink reply by
//! `atomos-varlink`, and its parameters by the greeter's model for that
//! call. Any bytes are read or refused, never a panic; a reply read is one
//! the call is answered with, and within every bound the model names: no
//! more people than `MOST_PEOPLE`, each account and name bounded and no
//! account twice, ordered as the same people; no more notes than
//! `MOST_NOTES` and no text longer than `LONGEST_TEXT`; no wait longer
//! than `LONGEST_WAIT`. A reply read for the list is the list a new login
//! screen shows. Varlink's message itself is `read_varlink_message`'s.
//!
//! Checksums: none.

use atomos_greeter_model::conversation::{Conversation, Event, Page};
use atomos_greeter_model::people::{self, MOST_PEOPLE};
use atomos_greeter_model::reply::{
    self, Asked, LONGEST_TEXT, LONGEST_WAIT, MOST_NOTES, Refusal, Reply,
};
use atomos_varlink::message::{self, Message};

/// One run: the call the first byte names, and the reply the rest is.
fn exercise(data: &[u8]) {
    let Some((pick, frame)) = data.split_first() else {
        return;
    };
    let asked = Asked::ALL[usize::from(*pick) % Asked::ALL.len()];
    let Ok(Message::Reply(answer)) = message::read(frame) else {
        return;
    };
    let Ok(read) = reply::read(asked, answer.error.as_deref(), answer.parameters) else {
        return;
    };
    match &read {
        Reply::People(people) => {
            assert_eq!(asked, Asked::ListPeople);
            assert!(people.len() <= MOST_PEOPLE);
            for (index, person) in people.iter().enumerate() {
                assert!(person.bounded());
                assert!(
                    people[..index]
                        .iter()
                        .all(|earlier| earlier.account != person.account)
                );
            }
            let mut ordered: Vec<String> = people::ordered(people.clone())
                .into_iter()
                .map(|person| person.account)
                .collect();
            let mut accounts: Vec<String> =
                people.iter().map(|person| person.account.clone()).collect();
            ordered.sort();
            accounts.sort();
            assert_eq!(ordered, accounts);
        }
        Reply::Step(step) => {
            assert!(matches!(asked, Asked::Begin | Asked::Answer));
            assert!(step.notes.len() <= MOST_NOTES);
            assert!(
                step.notes
                    .iter()
                    .all(|note| note.text.len() <= LONGEST_TEXT)
            );
            assert!(
                step.prompt
                    .as_ref()
                    .is_none_or(|prompt| prompt.text.len() <= LONGEST_TEXT)
            );
        }
        Reply::Done => assert!(matches!(asked, Asked::Cancel | Asked::StartSession)),
        Reply::Refused(Refusal::LockedOut(seconds)) => assert!(*seconds <= LONGEST_WAIT),
        Reply::Refused(_) => {}
    }
    // The list read is the one a new login screen shows: every person of
    // it, once, in the list's order, on the list's page -- or, where it is
    // empty, the prompt that asks for an account's name.
    if let Reply::People(list) = &read {
        let shown = people::ordered(list.clone());
        let now = std::time::Instant::now();
        let mut conversation = Conversation::new();
        conversation.start(now);
        conversation.on(Event::Replied(read), now);
        assert_eq!(conversation.people(), shown.as_slice());
        let screen = conversation.screen(now);
        if shown.is_empty() {
            assert_eq!(screen.page, Page::Prompt);
            assert!(
                screen
                    .entry
                    .is_some_and(|entry| !entry.secret && entry.open)
            );
        } else {
            assert_eq!(screen.page, Page::People);
            assert!(screen.people_open);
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
        eprintln!("read_login_reply: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
