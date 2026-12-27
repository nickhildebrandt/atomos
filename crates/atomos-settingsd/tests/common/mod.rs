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
pub(crate) mod message;
pub(crate) mod power;
pub(crate) mod served;
pub(crate) mod sound;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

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

/// What the daemon says, kept for the test to read.
#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<Said>);

/// What the daemon said, whether its thread has ended, and a wait told of
/// each write and of the end.
#[derive(Default)]
struct Said {
    text: Mutex<Spoken>,
    written: Condvar,
}

/// What the daemon said, and whether its thread has ended.
#[derive(Default)]
struct Spoken {
    text: Vec<u8>,
    ended: bool,
}

impl Journal {
    /// Everything said so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.spoken().text).into_owned()
    }

    /// Waits until `words` have been said.
    pub(crate) fn awaited(&self, words: &str) {
        self.heard(words, 1);
    }

    /// How the daemon's thread answered a wait for `words`, within
    /// [`Timeout::Answer`]: told by each write and by the end, never looked
    /// at again after a while.
    pub(crate) fn said_unless_ended(&self, words: &str) -> Outcome {
        let (spoken, _) = self
            .0
            .written
            .wait_timeout_while(self.spoken(), Timeout::Answer.duration(), |spoken| {
                !spoken.ended && !spoken.said(words, 1)
            })
            .unwrap_or_else(PoisonError::into_inner);
        if spoken.said(words, 1) {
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
        self.0.written.notify_all();
    }

    /// What the journal holds, its lock taken; a test that failed holding
    /// it leaves it as it was, to be read and written on.
    fn spoken(&self) -> MutexGuard<'_, Spoken> {
        self.0.text.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `words` have been said `times` times, within
    /// [`Timeout::Answer`]: told by each write, an event waited for, never
    /// a while.
    pub(crate) fn heard(&self, words: &str, times: usize) {
<<<<<<< 0f483eae02
        let said = |text: &Vec<u8>| String::from_utf8_lossy(text).matches(words).count() >= times;
        let (text, _) = atomos_testkit::waited::notified(
            &self.0.written,
            self.0.text.lock().expect("the journal"),
            Timeout::Answer,
            |text| !said(text),
        )
        .expect("the journal");
||||||| 9cf6fc58702b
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
=======
        let (spoken, _) = self
            .0
            .written
            .wait_timeout_while(self.spoken(), Timeout::Answer.duration(), |spoken| {
                !spoken.said(words, times)
            })
            .unwrap_or_else(PoisonError::into_inner);
        let said = spoken.said(words, times);
        let text = String::from_utf8_lossy(&spoken.text).into_owned();
        drop(spoken);
>>>>>>> caa90019f4
        assert!(
            said,
            "waited in vain for {words:?} said {times} times: {text}"
        );
    }
}

/// How a wait for the daemon's words ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The words were said.
    Said,
    /// The daemon's thread ended before it said them.
    Ended,
    /// Neither, within the wait: the daemon runs and has not said them.
    Running,
}

impl Spoken {
    /// Whether `words` have been said `times` times.
    fn said(&self, words: &str, times: usize) -> bool {
        String::from_utf8_lossy(&self.text).matches(words).count() >= times
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.spoken().text.extend_from_slice(bytes);
        self.0.written.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
