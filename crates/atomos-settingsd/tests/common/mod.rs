// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon's tests stand up around it: two buses of their own,
//! logind and systemd and a notification server played on them, the power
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
pub(crate) mod peer;
pub(crate) mod power;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Instant;

use atomos_settingsd::idle::Conditions;
use atomos_testkit::timeout::Timeout;

/// An active, unlocked session on mains, nothing held back.
pub(crate) fn plain() -> Conditions {
    Conditions {
        active: true,
        ..Conditions::default()
    }
}

/// How many times something a test may wait for changed, and the word of
/// each change: the daemon went once round its loop, the journal was
/// written, a played service kept a call, the played compositor dispatched
/// what it was asked and sent what it says, the played power service took
/// a subscriber or sent what the test handed it, or either ended a
/// connection. One for the test binary: another test's change costs a
/// look more, never a word missed.
static CHANGES: Changes = Changes {
    count: Mutex::new(0),
    changed: Condvar::new(),
};

/// The count of changes, and the word of each.
struct Changes {
    count: Mutex<u64>,
    changed: Condvar,
}

/// Says that something a test may wait for changed: counted, and every
/// waiter woken to look again.
pub(crate) fn changed() {
    let mut count = CHANGES.count.lock().unwrap_or_else(PoisonError::into_inner);
    *count = count.wrapping_add(1);
    CHANGES.changed.notify_all();
}

/// Waits until `done` holds, within [`Timeout::Answer`]; says `what` where
/// it never does. Looked at once, and again at each change said
/// ([`changed`]) since the look before -- the count read before each look,
/// so that a change while it looks is not missed.
pub(crate) fn awaited(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let seen = *CHANGES.count.lock().unwrap_or_else(PoisonError::into_inner);
        if done() {
            return;
        }
        // Changes that keep coming -- another test's -- end the wait at its
        // bound all the same.
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        let (count, _) = CHANGES
            .changed
            .wait_timeout_while(
                CHANGES.count.lock().unwrap_or_else(PoisonError::into_inner),
                deadline.saturating_duration_since(Instant::now()),
                |count| *count == seen,
            )
            .unwrap_or_else(PoisonError::into_inner);
        assert!(*count != seen, "waited in vain for {what}");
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

/// What the daemon says, kept for the test to read.
#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<Said>);

/// What the daemon said, and a wait told of each write.
#[derive(Default)]
struct Said {
    text: Mutex<Vec<u8>>,
    written: Condvar,
}

impl Journal {
    /// Everything said so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.text.lock().expect("the journal")).into_owned()
    }

    /// Waits until `words` have been said, within [`Timeout::Answer`].
    pub(crate) fn awaited(&self, words: &str) {
        self.heard(words, 1);
    }

    /// Waits until `words` have been said `times` times, within
    /// [`Timeout::Answer`]: told by each write, an event waited for, never
    /// a while.
    pub(crate) fn heard(&self, words: &str, times: usize) {
        let said = |text: &Vec<u8>| String::from_utf8_lossy(text).matches(words).count() >= times;
        let (text, _) = self
            .0
            .written
            .wait_timeout_while(
                self.0.text.lock().expect("the journal"),
                Timeout::Answer.duration(),
                |text| !said(text),
            )
            .expect("the journal");
        assert!(
            said(&text),
            "waited in vain for {words:?} said {times} times: {}",
            String::from_utf8_lossy(&text)
        );
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .text
            .lock()
            .expect("the journal")
            .extend_from_slice(bytes);
        self.0.written.notify_all();
        changed();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
