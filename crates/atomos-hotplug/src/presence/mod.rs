// SPDX-License-Identifier: Apache-2.0

//! Whether a person is at the machine (decision 0310, the study's B5.1):
//! present only while a person's local graphical session is the seat's
//! active one, unlocked, and the machine is not going to sleep. A machine
//! with no local session -- a server, a router -- is never present.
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
//! of the service or a connection to logind made again changes nothing
//! (the coordinator, 2026-12-23: decision 0310's question 3, (a)). logind's `Unlock`
//! signal is ignored.
//!
//! What the latch does not hold off: any process of the person's may set
//! the hint itself (`SetLockedHint`), locked and then unlocked, and so
//! clear it. Only a hint that the compositor alone may set closes that
//! (M22.163); until then the latch makes a lock count at once, and no more.

pub mod logind;

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_dbus::names::ObjectPath;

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

/// One session's entry of the latch kept ([`Latch::keep`]): a file in
/// `hints` or `latched` named by the session's object path, each `/`
/// written `-` -- a character no object path holds --, holding `1` or `0`:
/// its hint locked or not, or its latch's lock shown or not. The service
/// alone writes it, in its runtime directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The session's object path.
    pub path: String,
    /// Its hint locked, or its latch's lock shown.
    pub value: bool,
}

/// Why a file of the latch kept is no session's entry, or a session's
/// entry cannot be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unkept {
    /// Its name is no object path written as an entry names one.
    #[error("{name:?} names no session's object path")]
    Name {
        /// The name, its bytes that are no UTF-8 replaced.
        name: String,
    },
    /// It holds neither `1` nor `0`.
    #[error("a session's entry holds neither 1 nor 0")]
    Value,
    /// The session's path is no object path, which no entry names.
    #[error("{path:?} is no object path, and no session's entry names it")]
    Path {
        /// The path.
        path: String,
    },
}

impl Entry {
    /// The entry of the file named `name` that holds `content`: its name an
    /// object path with each `/` written `-`, and its content exactly `1` or
    /// `0`, so that what reads is written again as the very name and bytes
    /// ([`Entry::written`]). An entry cut short -- written in part when the
    /// service ended -- is empty, and refused.
    ///
    /// # Errors
    ///
    /// [`Unkept::Name`] for a name that is no object path so written, and
    /// [`Unkept::Value`] for a content other than `1` and `0`.
    pub fn read(name: &[u8], content: &[u8]) -> Result<Self, Unkept> {
        let path = std::str::from_utf8(name)
            .ok()
            .filter(|name| !name.contains('/'))
            .map(|name| name.replace('-', "/"))
            .filter(|path| ObjectPath::read(path).is_ok())
            .ok_or_else(|| Unkept::Name {
                name: String::from_utf8_lossy(name).into_owned(),
            })?;
        let value = match content {
            b"1" => true,
            b"0" => false,
            _ => return Err(Unkept::Value),
        };
        Ok(Self { path, value })
    }

    /// Its file's name and what the file holds.
    ///
    /// # Errors
    ///
    /// [`Unkept::Path`] where its path is no object path: no name written
    /// of it reads back as it.
    pub fn written(&self) -> Result<(String, &'static [u8]), Unkept> {
        if ObjectPath::read(&self.path).is_err() {
            return Err(Unkept::Path {
                path: self.path.clone(),
            });
        }
        let content: &'static [u8] = if self.value { b"1" } else { b"0" };
        Ok((self.path.replace('/', "-"), content))
    }
}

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
    /// What logind said may have been lost: more came than the connection
    /// keeps.
    Lost,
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
            Heard::Lost => {
                self.latch_everyone_seen();
                self.unknown = true;
            }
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

    /// `count` signals of logind's lost to a full connection: where any
    /// was, what logind said is unknown ([`Heard::Lost`]).
    pub fn lost(&mut self, count: u64) {
        if count > 0 {
            self.hear(&Heard::Lost);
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
    /// Where what is kept cannot be read, or a file of it is no session's
    /// entry ([`Entry::read`]): what it held is unknown.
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
                let content = std::fs::read(entry.path())?;
                let Entry { path, value } = Entry::read(entry.file_name().as_bytes(), &content)
                    .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
                kept.insert(path, value);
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

    /// The latch kept in `directory`: each session's hint and latch its
    /// [`Entry`], and every other file of theirs removed; whether the
    /// machine is going to sleep; and whether the next session seen is
    /// latched.
    ///
    /// # Errors
    ///
    /// Where the directory cannot be written, or a session's path is no
    /// object path ([`Entry::written`]).
    pub fn keep(&self, directory: &Path) -> Result<(), std::io::Error> {
        for (kind, entries) in [(HINTS, &self.hints), (LATCHED, &self.latched)] {
            let written = entries
                .iter()
                .map(|(path, value)| {
                    Entry {
                        path: path.clone(),
                        value: *value,
                    }
                    .written()
                })
                .collect::<Result<BTreeMap<String, &[u8]>, Unkept>>()
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
            let place = directory.join(kind);
            std::fs::create_dir_all(&place)?;
            for entry in std::fs::read_dir(&place)? {
                let entry = entry?;
                let name = entry.file_name();
                if !name.to_str().is_some_and(|name| written.contains_key(name)) {
                    std::fs::remove_file(entry.path())?;
                }
            }
            for (name, content) in written {
                std::fs::write(place.join(name), content)?;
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
    use std::path::Path;

    use atomos_testkit::golden;
    use proptest::prelude::*;

    use super::{Entry, Heard, Latch, Session, Unkept};

    const SESSION: &str = "/org/freedesktop/login1/session/c1";
    const OTHER: &str = "/org/freedesktop/login1/session/c2";

    /// A session logind names by its number, escaped as an object path
    /// escapes a leading digit.
    const NUMBERED: &str = "/org/freedesktop/login1/session/_32";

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
    /// with is taken away.
    #[test]
    fn a_machine_that_slept_is_absent_until_its_lock_is_taken_away() {
        for latched in [Heard::Sleep(true), Heard::Lost] {
            let mut latch = Latch::default();
            let unlocked = session(SESSION, false);
            assert!(latch.present(Some(&unlocked)));
            latch.hear(&latched);
            assert!(!latch.present(Some(&unlocked)), "{latched:?}");
            latch.hear(&Heard::Sleep(false));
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
        latch.hear(&Heard::Lost);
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
        latch.hear(&Heard::Lost);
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
        latch.hear(&Heard::Lost);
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

    /// Verifies: REQ-PERIPHERAL-5. Technique: partition. Oracle: specification.
    /// A session's entry read from its file's name and content as the latch
    /// writes them -- a session's path, the root, either value -- and each
    /// refused: a content other than `1` or `0`, an empty one among them, a
    /// name that is no object path written as an entry names one, and a
    /// path no entry can name.
    #[test]
    fn a_session_s_entry_reads_as_written_and_each_other_file_is_refused() {
        let entry = Entry {
            path: SESSION.to_owned(),
            value: true,
        };
        let (name, content) = entry.written().expect("an object path");
        assert_eq!(
            (name.as_str(), content),
            ("-org-freedesktop-login1-session-c1", &b"1"[..])
        );
        assert_eq!(Entry::read(name.as_bytes(), content), Ok(entry));
        assert_eq!(
            Entry::read(b"-", b"0"),
            Ok(Entry {
                path: "/".to_owned(),
                value: false
            })
        );
        let contents: [&[u8]; 6] = [b"", b"2", b"1\n", b"10", b" 0", b"true"];
        for content in contents {
            assert_eq!(
                Entry::read(name.as_bytes(), content),
                Err(Unkept::Value),
                "{content:?}"
            );
        }
        let names: [&[u8]; 7] = [
            b"",
            b"org-freedesktop",
            b"-org--x",
            b"-org-",
            b"-org/x",
            b"-org-x.y",
            b"-\xff",
        ];
        for name in names {
            assert!(
                matches!(Entry::read(name, b"1"), Err(Unkept::Name { .. })),
                "{name:?}"
            );
        }
        for path in ["", "org", "/org/", "/org//x", "/org-x", "/a.b"] {
            let entry = Entry {
                path: path.to_owned(),
                value: true,
            };
            assert_eq!(
                entry.written(),
                Err(Unkept::Path {
                    path: path.to_owned()
                }),
                "{path}"
            );
        }
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: fault-injection. Oracle: specification.
    /// A file of the latch kept that is no session's entry -- a value other
    /// than `1` or `0`, one cut short, a name no object path is written as
    /// -- makes the latch kept unreadable, which the program takes as a
    /// lock; and a latch that holds a path no entry can name is not kept.
    #[test]
    fn a_kept_file_that_is_no_session_s_entry_makes_the_latch_unreadable() {
        let session = "-org-freedesktop-login1-session-c1";
        for (kind, name, content) in [
            (super::HINTS, session, &b"2"[..]),
            (super::LATCHED, session, &b""[..]),
            (super::HINTS, "org", &b"1"[..]),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let place = directory.path().join(kind);
            std::fs::create_dir_all(&place).expect("a directory");
            std::fs::write(place.join(name), content).expect("a file");
            assert!(
                Latch::kept(directory.path()).is_err(),
                "{kind}/{name}: {content:?}"
            );
        }
        let mut latch = Latch::default();
        latch.hear(&Heard::Lock("no object path".to_owned()));
        let directory = tempfile::tempdir().expect("a directory");
        assert!(latch.keep(directory.path()).is_err());
    }

    /// Entries framed as the fuzz target `read_presence_latch` reads its
    /// input: each file's name, a NUL and its content, a NUL between two.
    fn framed_entries(entries: &[(String, &[u8])]) -> Vec<u8> {
        let mut framed = Vec::new();
        for (at, (name, content)) in entries.iter().enumerate() {
            if at > 0 {
                framed.push(0);
            }
            framed.extend_from_slice(name.as_bytes());
            framed.push(0);
            framed.extend_from_slice(content);
        }
        framed
    }

    /// Verifies: REQ-PERIPHERAL-5. Technique: golden file. Oracle: the latch's own writer.
    /// The seeds of the fuzz target `read_presence_latch`
    /// (`fuzz/corpus/read_presence_latch`), each sessions' entries as
    /// [`Latch::keep`] writes them, by [`Entry::written`], framed as the
    /// target reads its input, and held byte for byte to what is written
    /// now -- `ATOMOS_BLESS=1 cargo test -p atomos-hotplug --lib presence`
    /// writes them again: a session's hint locked; two sessions' entries,
    /// one of a session logind names by its number; the root's; and a
    /// session's entry cut short, its content empty, which is refused.
    #[test]
    fn the_fuzz_target_s_seeds_are_written_by_the_latch_s_writer() {
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_presence_latch");
        let written = |path: &str, value: bool| {
            Entry {
                path: path.to_owned(),
                value,
            }
            .written()
            .expect("an object path")
        };
        let session = written(SESSION, true);
        let numbered = written(NUMBERED, false);
        let cut = (session.0.clone(), &session.1[..0]);
        for (file, entries) in [
            ("hint-locked", vec![session.clone()]),
            ("sessions", vec![session.clone(), numbered.clone()]),
            ("root", vec![written("/", false)]),
            ("cut", vec![cut.clone()]),
        ] {
            golden::held(corpus.join(file), framed_entries(&entries));
        }
        assert_eq!(
            Entry::read(numbered.0.as_bytes(), numbered.1),
            Ok(Entry {
                path: NUMBERED.to_owned(),
                value: false
            })
        );
        assert_eq!(Entry::read(cut.0.as_bytes(), cut.1), Err(Unkept::Value));
    }

    /// Any object path of a session's.
    fn object_path() -> impl Strategy<Value = String> {
        "(/[A-Za-z0-9_]{1,6}){0,4}".prop_map(|path| {
            if path.is_empty() {
                "/".to_owned()
            } else {
                path
            }
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-5. Technique: property. Oracle: invariant.
        /// Any session's entry reads back from its file's name and content
        /// as itself.
        #[test]
        fn any_session_s_entry_reads_back_as_itself(path in object_path(), value in any::<bool>()) {
            let entry = Entry { path, value };
            let (name, content) = entry.written().expect("an object path");
            prop_assert_eq!(Entry::read(name.as_bytes(), content), Ok(entry));
        }

        /// Verifies: REQ-PERIPHERAL-5. Technique: property, boundary. Oracle: invariant.
        /// A session's entry cut short -- its content empty -- is refused,
        /// and its name cut at every length short of whole is refused or
        /// names a session whose own entry is that name and that content:
        /// never a value it did not hold.
        #[test]
        fn a_session_s_entry_cut_short_is_refused_or_reads_as_what_writes_it(
            path in object_path(),
            value in any::<bool>(),
        ) {
            let (name, content) = Entry { path, value }.written().expect("an object path");
            prop_assert_eq!(Entry::read(name.as_bytes(), &content[..0]), Err(Unkept::Value));
            for length in 0..name.len() {
                let cut = &name.as_bytes()[..length];
                if let Ok(read) = Entry::read(cut, content) {
                    let (again, held) = read.written().expect("an object path");
                    prop_assert_eq!(again.as_bytes(), cut);
                    prop_assert_eq!(held, content);
                    prop_assert_eq!(read.value, value);
                }
            }
        }
    }

    fn heard() -> impl Strategy<Value = Heard> {
        let path = proptest::sample::select(vec![SESSION, OTHER]).prop_map(str::to_owned);
        prop_oneof![
            path.clone().prop_map(Heard::Lock),
            (path, any::<bool>()).prop_map(|(path, locked)| Heard::LockedHint(path, locked)),
            any::<bool>().prop_map(Heard::Sleep),
            Just(Heard::Lost),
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
                Heard::Sleep(true) | Heard::Lost => seen_before(at),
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
            let unknown = heard.contains(&Heard::Lost) && !seen_before(heard.len());
            prop_assert_eq!(present, cleared && !sleeping && !unknown);
        }
    }
}
