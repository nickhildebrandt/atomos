// SPDX-License-Identifier: Apache-2.0

//! A program that ends in order inside a line's interval says what the line
//! left out as it ends ([`atomos_journal::flush`]), where the count would
//! otherwise wait for an entry that never comes (decision 0256 §3, amended
//! 2026-12-28) -- the compositor's end inside the interval, train U,
//! 2026-12-27; and the line said through a helper the loud one goes through
//! too is heard all the same, its share its own.

use std::sync::mpsc;

use atomos_journal::entry::Deferred;
use atomos_journal::limit::BURST;
use atomos_journal::message::hardware_harness::HARDWARE_CLAIM;
use atomos_journal::{Journal, Priority, Process, Recorded, Sending, flush, say, say_to};

/// The one helper both callers say through, as a program's own `say` is.
#[track_caller]
fn through_the_helper(text: &str) {
    say(Priority::Debug, &HARDWARE_CLAIM, text);
}

/// Technique: state transition of the process's journal -- not yet made, a
/// flush says nothing and makes none; made, a line past its share, its
/// share reached, then the end inside the interval. Oracle: the entries in
/// the order said -- the loud line's share, `share-reached` once, the quiet
/// line through the same helper and through a handed journal and a line
/// said later, and the count as the program ends, `ATOMOS_LEFT_OUT=5`.
#[test]
fn an_ending_inside_the_interval_says_the_count_and_the_quiet_line_was_heard() {
    flush();
    let (sender, receiver) = mpsc::channel::<Recorded>();
    assert!(
        say_to(Sending(sender)),
        "a flush before any entry makes no journal"
    );
    for _ in 0..BURST + 5 {
        through_the_helper("a frame's record");
    }
    let loud = line!() - 2;
    through_the_helper("stopping, as SIGTERM asked");
    let quiet = line!() - 1;
    let journal: &mut dyn Journal = &mut Process;
    journal.say(Priority::Info, &HARDWARE_CLAIM, "the session ends");
    let handed = line!() - 1;
    let later = Deferred::new(Priority::Info, &HARDWARE_CLAIM, "the screen is given back");
    let made = line!() - 1;
    atomos_journal::record(&later.entry());
    flush();
    let said: Vec<Recorded> = receiver.try_iter().collect();
    let shares: usize = BURST.try_into().unwrap_or(usize::MAX);
    assert_eq!(said.len(), shares + 5, "{:?}", &said[shares..]);
    assert!(
        said[..shares]
            .iter()
            .all(|entry| entry.text == "a frame's record" && entry.line == Some(loud))
    );
    let reached = &said[shares];
    assert_eq!(
        reached.message.map(|message| message.name),
        Some("share-reached")
    );
    assert_eq!(reached.line, Some(loud));
    assert_eq!(
        said[shares + 1..shares + 4]
            .iter()
            .map(|entry| (entry.text.as_str(), entry.line))
            .collect::<Vec<_>>(),
        [
            ("stopping, as SIGTERM asked", Some(quiet)),
            ("the session ends", Some(handed)),
            ("the screen is given back", Some(made)),
        ]
    );
    let count = &said[shares + 4];
    assert_eq!(
        count.message.map(|message| message.name),
        Some("entries-left-out")
    );
    assert_eq!(count.priority, Priority::Warning);
    assert_eq!(count.line, Some(loud));
    assert_eq!(
        count.fields,
        [("ATOMOS_LEFT_OUT".to_owned(), "5".to_owned())]
    );
    assert!(
        count.text.starts_with(&format!(
            "5 entries of {}:{loud} were left out in ",
            file!()
        )),
        "{}",
        count.text
    );
    // Said once: a second end has nothing more to say.
    flush();
    assert_eq!(receiver.try_iter().count(), 0);
}
