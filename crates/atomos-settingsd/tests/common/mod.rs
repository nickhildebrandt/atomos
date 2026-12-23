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
use std::sync::{Arc, Mutex};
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

/// What the daemon says, kept for the test to read.
#[derive(Clone, Default)]
pub(crate) struct Journal(pub(crate) Arc<Mutex<Vec<u8>>>);

impl Journal {
    /// Everything said so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("the journal")).into_owned()
    }

    /// Waits until `words` have been said.
    pub(crate) fn awaited(&self, words: &str) {
        awaited(words, || self.text().contains(words));
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
