// SPDX-License-Identifier: Apache-2.0

//! Whether a person is at the machine (decision 0310, the study's B5.1):
//! present only while a person's local graphical session is the seat's
//! active one, unlocked, and the machine is not going to sleep. A machine
//! with no local session -- a server, a router -- is never present.
//!
//! **Who hears logind** (roadmap M4.176). The relay, a process of an
//! account of its own without capability, hears logind on the system bus
//! ([`logind`]) and tells the service, root with no capability and no
//! system bus, on a socket of the service's ([`interface`]): the seat's
//! state in full and what logind said since, in order. The latch is the
//! service's.
//!
//! **The latch** (B5.2). A lock asked for takes the compositor a moment to
//! show, so the service does not wait for the hint: logind's `Lock` signal
//! of a session makes it absent at once, and only its hint locked and then
//! unlocked again -- the lock screen shown, then taken away -- clears it;
//! a hint locked already when `Lock` came counts as shown. Going to sleep
//! latches every session the service has seen the same way (the owner's
//! rule, item 4: sleep is locked; atomos locks before it sleeps, M22.11).
//! **What logind said may be unknown** -- a signal lost to a full
//! connection: it may have been a lock, so every session seen is latched,
//! and so is the next one seen, and the journal says so. A session that
//! begins after a latch -- a login -- is not latched by it. The latch is
//! kept in the service's runtime directory ([`Latch::keep`]), so a restart
//! of the service, of the relay or of the relay's connection to logind
//! changes nothing (the coordinator, 2026-12-23: decision 0310's question
//! 3, (a)). logind's `Unlock` signal is ignored.
//!
//! What the latch does not hold off: any process of the person's may set
//! the hint itself (`SetLockedHint`), locked and then unlocked, and so
//! clear it. Only a hint that the compositor alone may set closes that
//! (M22.163); until then the latch makes a lock count at once, and no more.

pub mod interface;
pub mod logind;

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::Path;

/// Where, in the latch's directory, each session's hint is kept.
const HINTS: &str = "hints";

/// Where, in the latch's directory, each session's latch is kept.
const LATCHED: &str = "latched";

/// The file, in the latch's directory, that says the machine is going to
/// sleep.
const SLEEPING: &str = "sleeping";

/// The file, in the latch's directory, that says the next session seen is
/// latched.
const UNKNOWN: &str = "unknown";

/// The facts of the seat's active session, read from logind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    /// Its object path.
    pub path: String,
    /// Its class: `user` for a person's.
    pub class: String,
    /// Its type: `wayland` for a person's on atomos.
    pub kind: String,
    /// Whether it is a remote one.
    pub remote: bool,
    /// Its state: `active` while it is on the seat.
    pub state: String,
    /// Its `LockedHint`.
    pub locked: bool,
}

impl Session {
    /// Whether it is a person's local graphical session, active and showing
    /// no lock.
    #[must_use]
    pub fn unlocked(&self) -> bool {
        self.class == "user"
            && self.kind == "wayland"
            && !self.remote
            && self.state == "active"
            && !self.locked
    }
}

/// What logind said, as the latch hears it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// `Lock` of the session at this path.
    Lock(String),
    /// The `LockedHint` of the session at this path, as it changed.
    LockedHint(String, bool),
    /// `PrepareForSleep`: the machine goes to sleep, or woke.
    Sleep(bool),
    /// What logind said may have been lost: this many of its signals came
    /// beyond what the connection keeps.
    Lost(NonZeroU64),
}

/// The latch and the sleep, kept between what logind says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Latch {
    /// Each session's hint, as last heard: every session the service has
    /// seen.
    hints: BTreeMap<String, bool>,
    /// Each session latched, and whether its hint has said locked since.
    latched: BTreeMap<String, bool>,
    /// Whether the next session seen is latched: what logind said may have
    /// been lost before it was seen.
    unknown: bool,
    /// Whether the machine is going to sleep.
    sleeping: bool,
}

impl Latch {
    /// What `heard` changes.
    pub fn hear(&mut self, heard: &Heard) {
        match heard {
            Heard::Lock(path) => {
                let shown = self.hints.get(path) == Some(&true);
                self.latched.insert(path.clone(), shown);
            }
            Heard::LockedHint(path, locked) => self.hint(path, *locked),
            Heard::Sleep(sleeping) => {
                self.sleeping = *sleeping;
                if *sleeping {
                    self.latch_everyone_seen();
                }
            }
            Heard::Lost(_) => {
                self.latch_everyone_seen();
                self.unknown = true;
            }
        }
    }

    /// What the relay told: `heard`, in the order logind said it, then the
    /// machine's sleep as it is now, `sleeping` -- heard as a sleep or a
    /// wake where the latch holds the other, as after a relay that started
    /// again while the machine went to sleep.
    pub fn told(&mut self, heard: &[Heard], sleeping: bool) {
        for each in heard {
            self.hear(each);
        }
        if self.sleeping != sleeping {
            self.hear(&Heard::Sleep(sleeping));
        }
    }

    /// The hint of the session at `path`, heard as `locked`.
    fn hint(&mut self, path: &str, locked: bool) {
        self.hints.insert(path.to_owned(), locked);
        if locked {
            if let Some(shown) = self.latched.get_mut(path) {
                *shown = true;
            }
        } else if self.latched.get(path) == Some(&true) {
            self.latched.remove(path);
        }
    }

    /// Every session seen latched, each whose hint says locked shown.
    fn latch_everyone_seen(&mut self) {
        for (path, locked) in &self.hints {
            let shown = self.latched.get(path).copied().unwrap_or(false) || *locked;
            self.latched.insert(path.clone(), shown);
        }
    }

    /// Whether a person is present, the seat's active session being
    /// `session` (`None` where it has none); its hint, read with it, is
    /// heard first.
    pub fn present(&mut self, session: Option<&Session>) -> bool {
        let Some(session) = session else {
            return false;
        };
        if std::mem::take(&mut self.unknown) && !self.hints.contains_key(&session.path) {
            self.latched.insert(session.path.clone(), session.locked);
        }
        self.hint(&session.path, session.locked);
        !self.sleeping && !self.latched.contains_key(&session.path) && session.unlocked()
    }

    /// Whether the machine is going to sleep, as logind last said.
    #[must_use]
    pub fn sleeping(&self) -> bool {
        self.sleeping
    }

    /// The latch kept in `directory`, as [`Latch::keep`] left it; nothing
    /// latched where it kept nothing. What logind said before the service
    /// started again is as it was, so a restart changes nothing for a
    /// person at an unlocked desk, and a lock it heard still holds.
    ///
    /// # Errors
    ///
    /// Where what is kept cannot be read: what it held is unknown.
    pub fn kept(directory: &Path) -> Result<Self, std::io::Error> {
        let read = |kind: &str| -> Result<BTreeMap<String, bool>, std::io::Error> {
            let entries = match std::fs::read_dir(directory.join(kind)) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(BTreeMap::new());
                }
                Err(error) => return Err(error),
            };
            let mut kept = BTreeMap::new();
            for entry in entries {
                let entry = entry?;
                let path = entry.file_name().to_string_lossy().replace('-', "/");
                kept.insert(path, std::fs::read(entry.path())? == b"1");
            }
            Ok(kept)
        };
        Ok(Self {
            hints: read(HINTS)?,
            latched: read(LATCHED)?,
            unknown: directory.join(UNKNOWN).try_exists()?,
            sleeping: directory.join(SLEEPING).try_exists()?,
        })
    }

    /// The latch kept in `directory`: each session's hint and latch a file
    /// named by its path, `/` written `-`, which no object path holds;
    /// whether the machine is going to sleep; and whether the next session
    /// seen is latched.
    ///
    /// # Errors
    ///
    /// Where the directory cannot be written.
    pub fn keep(&self, directory: &Path) -> Result<(), std::io::Error> {
        for (kind, entries) in [(HINTS, &self.hints), (LATCHED, &self.latched)] {
            let place = directory.join(kind);
            std::fs::create_dir_all(&place)?;
            for entry in std::fs::read_dir(&place)? {
                let entry = entry?;
                let path = entry.file_name().to_string_lossy().replace('-', "/");
                if !entries.contains_key(&path) {
                    std::fs::remove_file(entry.path())?;
                }
            }
            for (path, value) in entries {
                std::fs::write(
                    place.join(path.replace('/', "-")),
                    if *value { "1" } else { "0" },
                )?;
            }
        }
        for (name, set) in [(SLEEPING, self.sleeping), (UNKNOWN, self.unknown)] {
            let place = directory.join(name);
            if set {
                std::fs::write(place, "")?;
            } else if place.exists() {
                std::fs::remove_file(place)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use proptest::prelude::*;

    use super::{Heard, Latch, Session};

    const SESSION: &str = "/org/freedesktop/login1/session/c1";
    const OTHER: &str = "/org/freedesktop/login1/session/c2";

    fn session(path: &str, locked: bool) -> Session {
        Session {
            path: path.to_owned(),
            class: "user".to_owned(),
            kind: "wayland".to_owned(),
            remote: false,
            state: "active".to_owned(),
            locked,
        }
    }

    /// Verifies: REQ-PERIPHERAL-16. Technique: partition. Oracle: specification.
    /// The seat's session -- none, a greeter's, a remote one, one not
    /// active, a terminal's, a locked one; the study's B5.1, every condition
    /// needed.
    #[test]
    fn only_a_person_s_local_active_unlocked_session_is_presence() {
        assert!(!Latch::default().present(None));
        assert!(Latch::default().present(Some(&session(SESSION, false))));
        assert!(!Latch::default().present(Some(&session(SESSION, true))));
        let changed = |change: fn(&mut Session)| {
            let mut session = session(SESSION, false);
            change(&mut session);
            Latch::default().present(Some(&session))
        };
        assert!(!changed(|session| session.class = "greeter".to_owned()));
        assert!(!changed(|session| session.kind = "tty".to_owned()));
        assert!(!changed(|session| session.remote = true));
        assert!(!changed(|session| session.state = "online".to_owned()));
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: state-transition. Oracle: specification.
    /// `Lock`, the hint locked, unlocked; `Unlock` never heard; the hint
    /// unlocked before it was ever locked; another session's; the study's
    /// B5.2.
    #[test]
    fn a_lock_latches_until_the_hint_was_locked_and_then_unlocked() {
        let mut latch = Latch::default();
        let unlocked = session(SESSION, false);
        latch.hear(&Heard::Lock(SESSION.to_owned()));
        assert!(!latch.present(Some(&unlocked)), "latched at the signal");
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), false));
        assert!(
            !latch.present(Some(&unlocked)),
            "an unlock never shown locked"
        );
        latch.hear(&Heard::LockedHint(OTHER.to_owned(), true));
        latch.hear(&Heard::LockedHint(OTHER.to_owned(), false));
        assert!(!latch.present(Some(&unlocked)), "another session's hint");
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), true));
        assert!(!latch.present(Some(&session(SESSION, true))));
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), false));
        assert!(
            latch.present(Some(&unlocked)),
            "shown locked, then unlocked"
        );
        // Another session on the seat is not this one's latch, and a lock
        // of every session latches each.
        latch.hear(&Heard::Lock(SESSION.to_owned()));
        latch.hear(&Heard::Lock(OTHER.to_owned()));
        assert!(!latch.present(Some(&session(OTHER, false))));
        assert!(!latch.present(Some(&unlocked)));
        latch.hear(&Heard::LockedHint(OTHER.to_owned(), true));
        latch.hear(&Heard::LockedHint(OTHER.to_owned(), false));
        assert!(latch.present(Some(&session(OTHER, false))));
        assert!(!latch.present(Some(&unlocked)));
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: state-transition. Oracle: specification.
    /// A `Lock` that comes while the session shows its lock already -- the
    /// idle lock, then a lock before sleep: the hint never says locked again,
    /// so the one it says counts, whether heard as a signal or read.
    #[test]
    fn a_lock_while_the_lock_is_shown_already_clears_with_the_next_unlock() {
        let mut latch = Latch::default();
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), true));
        latch.hear(&Heard::Lock(SESSION.to_owned()));
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), false));
        assert!(latch.present(Some(&session(SESSION, false))), "heard");
        let mut latch = Latch::default();
        assert!(!latch.present(Some(&session(SESSION, true))));
        latch.hear(&Heard::Lock(SESSION.to_owned()));
        assert!(!latch.present(Some(&session(SESSION, true))));
        assert!(latch.present(Some(&session(SESSION, false))), "read");
    }

    /// Verifies: REQ-PERIPHERAL-17. Technique: state-transition. Oracle: specification.
    /// Sleep and a signal lost; the owner's rule, item 4: sleep counts as
    /// locked -- also once the machine woke, until the lock it went to sleep
    /// with is taken away; going to sleep is the latch's until it woke.
    #[test]
    fn a_machine_that_slept_is_absent_until_its_lock_is_taken_away() {
        for latched in [Heard::Sleep(true), Heard::Lost(NonZeroU64::MIN)] {
            let mut latch = Latch::default();
            let unlocked = session(SESSION, false);
            assert!(latch.present(Some(&unlocked)));
            latch.hear(&latched);
            assert_eq!(
                latch.sleeping(),
                latched == Heard::Sleep(true),
                "{latched:?}"
            );
            assert!(!latch.present(Some(&unlocked)), "{latched:?}");
            latch.hear(&Heard::Sleep(false));
            assert!(!latch.sleeping(), "woke");
            assert!(!latch.present(Some(&unlocked)), "woke, not unlocked");
            assert!(!latch.present(Some(&session(SESSION, true))));
            assert!(latch.present(Some(&unlocked)), "unlocked");
            assert!(
                latch.present(Some(&session(OTHER, false))),
                "a session that began after the latch, a login"
            );
        }
        // A session locked before the sleep counts as shown.
        let mut latch = Latch::default();
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), true));
        latch.hear(&Heard::Sleep(true));
        latch.hear(&Heard::Sleep(false));
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), false));
        assert!(latch.present(Some(&session(SESSION, false))));
    }

    /// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-17. Technique: state-transition. Oracle: specification.
    /// A signal of logind's lost before any session was seen: the next
    /// session seen is latched, shown locked or not, and later ones are not.
    #[test]
    fn after_a_loss_the_next_session_seen_is_latched() {
        let mut latch = Latch::default();
        latch.hear(&Heard::Lost(NonZeroU64::MIN));
        assert!(
            !latch.present(Some(&session(SESSION, false))),
            "unlocked, unknown"
        );
        assert!(!latch.present(Some(&session(SESSION, true))));
        assert!(
            latch.present(Some(&session(SESSION, false))),
            "shown, taken away"
        );
        assert!(latch.present(Some(&session(OTHER, false))), "a later login");
        let mut latch = Latch::default();
        latch.hear(&Heard::Lost(NonZeroU64::MIN));
        assert!(!latch.present(Some(&session(SESSION, true))), "seen locked");
        assert!(latch.present(Some(&session(SESSION, false))));
    }

    /// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-17. Technique: state-transition. Oracle: specification.
    /// The latch kept and read again -- the service started again: every
    /// session's hint and latch, the sleep and a loss as they were, and what
    /// is no longer so no longer kept; nothing kept is nothing latched (the
    /// coordinator, 2026-12-23: decision 0310's question 3, (a)).
    #[test]
    fn the_latch_kept_is_the_latch_read_again() {
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(
            Latch::kept(directory.path()).expect("read"),
            Latch::default()
        );
        let mut latch = Latch::default();
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), false));
        latch.hear(&Heard::LockedHint(OTHER.to_owned(), true));
        latch.hear(&Heard::Lock(SESSION.to_owned()));
        latch.hear(&Heard::Sleep(true));
        latch.hear(&Heard::Lost(NonZeroU64::MIN));
        latch.keep(directory.path()).expect("kept");
        assert_eq!(Latch::kept(directory.path()).expect("read"), latch);
        let mut again = Latch::kept(directory.path()).expect("read");
        assert!(
            !again.present(Some(&session(SESSION, false))),
            "still latched"
        );
        latch.hear(&Heard::Sleep(false));
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), true));
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), false));
        latch.hear(&Heard::LockedHint(OTHER.to_owned(), false));
        assert!(latch.present(Some(&session(SESSION, false))));
        latch.keep(directory.path()).expect("kept");
        assert_eq!(
            Latch::kept(directory.path()).expect("read"),
            latch,
            "nothing stale"
        );
        assert!(
            Latch::kept(directory.path())
                .expect("read")
                .present(Some(&session(SESSION, false)))
        );
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: fault-injection. Oracle: specification.
    /// A directory that cannot be written, and one that cannot be read, are
    /// errors to say: what the latch held is unknown.
    #[test]
    fn a_latch_that_cannot_be_kept_is_an_error() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        std::fs::write(&file, "").expect("a file");
        let mut latch = Latch::default();
        latch.hear(&Heard::Lock(SESSION.to_owned()));
        assert!(latch.keep(&file).is_err());
        assert!(Latch::kept(&file).is_err(), "a file where it is kept");
        for kind in [super::HINTS, super::LATCHED] {
            let place = directory.path().join("in").join(kind);
            std::fs::create_dir_all(&place).expect("a directory");
            std::fs::create_dir(place.join("-org-freedesktop-login1-session-c9"))
                .expect("a directory where a file is written");
        }
        latch.hear(&Heard::LockedHint(SESSION.to_owned(), true));
        assert!(latch.keep(&directory.path().join("in")).is_err());
        let written = directory.path().join("written").join(super::HINTS);
        std::fs::create_dir_all(written.join(SESSION.replace('/', "-")))
            .expect("a directory where the session's hint is written");
        assert!(latch.keep(&directory.path().join("written")).is_err());
        assert!(
            Latch::kept(&directory.path().join("in")).is_err(),
            "a session's place unreadable"
        );
        let hints = directory.path().join("hints only");
        std::fs::create_dir_all(&hints).expect("a directory");
        std::fs::write(hints.join(super::HINTS), "").expect("a file where hints are");
        assert!(Latch::kept(&hints).is_err(), "its hints unreadable");
    }

    fn heard() -> impl Strategy<Value = Heard> {
        let path = proptest::sample::select(vec![SESSION, OTHER]).prop_map(str::to_owned);
        prop_oneof![
            path.clone().prop_map(Heard::Lock),
            (path, any::<bool>()).prop_map(|(path, locked)| Heard::LockedHint(path, locked)),
            any::<bool>().prop_map(Heard::Sleep),
            (1..=u64::MAX)
                .prop_map(|count| Heard::Lost(NonZeroU64::new(count).unwrap_or(NonZeroU64::MIN))),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-17. Technique: property. Oracle: invariant.
        /// Over every order of signals: after the last that latches the
        /// session -- its `Lock`, or a sleep or a loss once it was seen --
        /// presence needs its hint locked, then or later, and then unlocked,
        /// and never sleep; a loss before it was ever seen latches it when it
        /// is.
        #[test]
        fn presence_after_a_latch_needs_the_hint_shown_and_taken_away(
            heard in proptest::collection::vec(heard(), 0..24),
        ) {
            let mut latch = Latch::default();
            for each in &heard {
                latch.hear(each);
            }
            let present = latch.present(Some(&session(SESSION, false)));
            let hint = |each: &Heard| match each {
                Heard::LockedHint(path, locked) if path == SESSION => Some(*locked),
                _ => None,
            };
            let seen_before = |at: usize| heard[..at].iter().any(|each| hint(each).is_some());
            let latches = |at: usize| match &heard[at] {
                Heard::Lock(path) => path == SESSION,
                Heard::Sleep(true) | Heard::Lost(_) => seen_before(at),
                Heard::Sleep(false) | Heard::LockedHint(..) => false,
            };
            let sleeping = heard.iter().rev().find_map(|each| match each {
                Heard::Sleep(sleeping) => Some(*sleeping),
                _ => None,
            }) == Some(true);
            let cleared = (0..heard.len()).rev().find(|at| latches(*at)).is_none_or(|at| {
                let mut shown = heard[..at].iter().rev().find_map(hint) == Some(true);
                let mut released = false;
                for locked in heard[at + 1..].iter().filter_map(hint) {
                    if locked {
                        shown = true;
                    } else if shown {
                        released = true;
                    }
                }
                // The session read unlocked at the end is a hint heard too.
                released || shown
            });
            let unknown = heard.iter().any(|each| matches!(each, Heard::Lost(_))) && !seen_before(heard.len());
            prop_assert_eq!(present, cleared && !sleeping && !unknown);
        }
    }
}
