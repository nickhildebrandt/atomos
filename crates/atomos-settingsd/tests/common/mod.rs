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

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use atomos_journal::Recording;
use atomos_journal::message::Message;
use atomos_settingsd::idle::Conditions;
use atomos_testkit::timeout::Timeout;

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
        reason = "debt (ci/pauses.tsv): a look again after 5 ms at what a test or a stand-in waits for: the journal's words, the daemon's state, an order or a client for a stand-in's loop; the event would be each one's own, the line said, the message on the bus, the stand-in's descriptors and channel in one poll(2)"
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

/// What the daemon said, and a wait told of each entry.
#[derive(Default)]
struct Said {
    recording: Mutex<Recording>,
    entry: Condvar,
}

impl Journal {
    /// Everything said so far.
    pub(crate) fn said(&self) -> Recording {
        self.0.recording.lock().expect("the journal").clone()
    }

    /// The entries of `message` said so far whose text holds `data`.
    pub(crate) fn count(&self, message: &Message, data: &str) -> usize {
        holding(
            &self.0.recording.lock().expect("the journal"),
            message,
            data,
        )
    }

    /// Waits until `message` has been said with a text that holds `data`.
    pub(crate) fn awaited(&self, message: &Message, data: &str) {
        self.heard(message, data, 1);
    }

    /// Waits until `message` has been said `times` times with a text that
    /// holds `data`, within [`Timeout::Answer`]: told by each entry, an
    /// event waited for, never a while.
    pub(crate) fn heard(&self, message: &Message, data: &str, times: usize) {
        let (recording, _) = self
            .0
            .entry
            .wait_timeout_while(
                self.0.recording.lock().expect("the journal"),
                Timeout::Answer.duration(),
                |recording| holding(recording, message, data) < times,
            )
            .expect("the journal");
        assert!(
            holding(&recording, message, data) >= times,
            "waited in vain for {} holding {data:?} said {times} times: {:?}",
            message.name,
            recording.entries
        );
    }
}

/// How many entries of `message` in `recording` have a text that holds
/// `data`.
fn holding(recording: &Recording, message: &Message, data: &str) -> usize {
    recording
        .of(message)
        .iter()
        .filter(|entry| entry.text.contains(data))
        .count()
}

impl atomos_journal::Journal for Journal {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        let mut recording = self.0.recording.lock().expect("the journal");
        atomos_journal::Journal::record(&mut *recording, entry);
        self.0.entry.notify_all();
    }
}
