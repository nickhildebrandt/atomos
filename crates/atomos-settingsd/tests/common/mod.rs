// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon's tests stand up around it: two buses of their own,
//! logind and systemd and a notification server played on them
//! (atomos-testkit's stand-ins), the power
//! service played on a socket, a compositor played over a socket pair, and
//! a backlight laid out as the kernel lists one.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod bus;
pub(crate) mod compositor;
pub(crate) mod logind;
pub(crate) mod machine;
pub(crate) mod power;
pub(crate) mod served;
pub(crate) mod sound;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_journal::Recording;
use atomos_settingsd::idle::Conditions;
use atomos_testkit::timeout::Timeout;

/// The int32 an answer carries.
pub(crate) fn percent(
    answer: Result<atomos_dbus::message::Message, atomos_dbus::connection::Error>,
) -> i32 {
    match answer
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .body()
    {
        Ok([atomos_dbus::value::Value::Int32(percent)]) => *percent,
        other => panic!("an int32, not {other:?}"),
    }
}

/// The name of the error a call was refused with.
pub(crate) fn refused(
    answer: Result<atomos_dbus::message::Message, atomos_dbus::connection::Error>,
) -> String {
    match answer {
        Err(atomos_dbus::connection::Error::Refused { name, .. }) => name,
        Err(error) => panic!("{}", atomos_error::said(&error)),
        Ok(answer) => panic!("refused, not answered {answer:?}"),
    }
}

/// An active, unlocked session on mains, nothing held back.
pub(crate) fn plain() -> Conditions {
    Conditions {
        active: true,
        ..Conditions::default()
    }
}

/// How long a test waits between two looks at what it waits for.
pub(crate) fn pause() {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): a look again after 5 ms at what a test or a stand-in waits for: the daemon's state, an order or a client for a stand-in's loop; the event would be each one's own, the message on the bus, the stand-in's descriptors and channel in one poll(2)"
    )]
    std::thread::sleep(Duration::from_millis(5));
}

/// Waits until `done` holds, within [`Timeout::Answer`]; says `what` where
/// it never does.
pub(crate) fn awaited(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done() {
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        pause();
    }
}

/// A backlight laid out under `root` as the kernel lists one.
pub(crate) fn backlight(root: &Path, name: &str, kind: &str, max: u32, level: u32) -> PathBuf {
    let place = root.join(name);
    std::fs::create_dir_all(&place).expect("its directory");
    for (file, text) in [
        ("type", format!("{kind}\n")),
        ("max_brightness", format!("{max}\n")),
        ("brightness", format!("{level}\n")),
        ("scale", "unknown\n".to_owned()),
    ] {
        std::fs::write(place.join(file), text).expect("its file");
    }
    place.join("brightness")
}

/// What the daemon says, kept for the test to read by the messages of the
/// journal's catalogue its entries are instances of (decision 0256).
#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<Said>);

/// What the daemon said, whether its thread has ended, and a wait told of
/// each entry and of the end.
#[derive(Default)]
struct Said {
    spoken: Mutex<Spoken>,
    entry: Condvar,
}

/// What the daemon said, and whether its thread has ended.
#[derive(Default)]
struct Spoken {
    recording: Recording,
    ended: bool,
}

impl Journal {
    /// Everything said so far.
    pub(crate) fn said(&self) -> Recording {
        self.spoken().recording.clone()
    }

    /// Everything said so far, an entry a line -- its message's name and
    /// its text --, for the words of a test that failed.
    pub(crate) fn text(&self) -> String {
        self.spoken().text()
    }

    /// The entries of `message` said so far whose text holds `data`.
    pub(crate) fn count(&self, message: &atomos_catalogue::Entry, data: &str) -> usize {
        self.spoken().holding(message, data)
    }

    /// Waits until `message` has been said with a text that holds `data`.
    pub(crate) fn awaited(&self, message: &atomos_catalogue::Entry, data: &str) {
        self.heard(message, data, 1);
    }

    /// How the daemon's thread answered a wait for `message` said with a
    /// text that holds `data`, within [`Timeout::Answer`]: told by each
    /// entry and by the end, never looked at again after a while.
    pub(crate) fn said_unless_ended(
        &self,
        message: &atomos_catalogue::Entry,
        data: &str,
    ) -> Outcome {
        let (spoken, _) = self
            .0
            .entry
            .wait_timeout_while(self.spoken(), Timeout::Answer.duration(), |spoken| {
                !spoken.ended && spoken.holding(message, data) == 0
            })
            .unwrap_or_else(PoisonError::into_inner);
        if spoken.holding(message, data) > 0 {
            Outcome::Said
        } else if spoken.ended {
            Outcome::Ended
        } else {
            Outcome::Running
        }
    }

    /// The daemon's thread ended: said to every wait.
    pub(crate) fn end(&self) {
        self.spoken().ended = true;
        self.0.entry.notify_all();
    }

    /// What the journal holds, its lock taken; a test that failed holding
    /// it leaves it as it was, to be read and written on.
    fn spoken(&self) -> MutexGuard<'_, Spoken> {
        self.0.spoken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `message` has been said `times` times with a text that
    /// holds `data`, within [`Timeout::Answer`]: told by each entry, an
    /// event waited for, never a while.
    pub(crate) fn heard(&self, message: &atomos_catalogue::Entry, data: &str, times: usize) {
        let (spoken, _) = self
            .0
            .entry
            .wait_timeout_while(self.spoken(), Timeout::Answer.duration(), |spoken| {
                spoken.holding(message, data) < times
            })
            .unwrap_or_else(PoisonError::into_inner);
        let held = spoken.holding(message, data);
        let text = spoken.text();
        drop(spoken);
        assert!(
            held >= times,
            "waited in vain for {} holding {data:?} said {times} times: {text}",
            message.id
        );
    }
}

/// How a wait for the daemon's message ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The message was said.
    Said,
    /// The daemon's thread ended before it said it.
    Ended,
    /// Neither, within the wait: the daemon runs and has not said it.
    Running,
}

impl Spoken {
    /// How many entries of `message` have a text that holds `data`.
    fn holding(&self, message: &atomos_catalogue::Entry, data: &str) -> usize {
        self.recording
            .of(message)
            .iter()
            .filter(|entry| entry.text.contains(data))
            .count()
    }

    /// Every entry, a line each: its message's name -- `-` for none -- and
    /// its text.
    fn text(&self) -> String {
        let mut text = String::new();
        for entry in &self.recording.entries {
            let name = entry.message.map_or("-", |message| message.id);
            text.push_str(name);
            text.push_str(": ");
            text.push_str(&entry.text);
            text.push('\n');
        }
        text
    }
}

impl atomos_journal::Journal for Journal {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        atomos_journal::Journal::record(&mut self.spoken().recording, entry);
        self.0.entry.notify_all();
    }
}
