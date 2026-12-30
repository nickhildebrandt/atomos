// SPDX-License-Identifier: Apache-2.0

//! The steerer's mark of what it granted this boot (decision 0207, amended
//! 2026-12-29), kept in a file of its own runtime directory
//! ([`crate::steering::GRANTED`]): systemd makes that directory the steerer's
//! account's alone (`RuntimeDirectoryMode=0700`), keeps it over the
//! steerer's restarts (`RuntimeDirectoryPreserve=yes`), and the boot takes
//! it with `/run`.
//!
//! A mark is written whole or not at all: to a file beside it, synced, then
//! named over it (`atomos_syscall_process::replacement::replace`), so that
//! a steerer that dies while it writes leaves the mark it found. It is
//! written before the grant it records takes effect
//! ([`crate::steering::Mark`]), so that a crash between the two leaves the
//! grant counted, never made twice.
//!
//! The first start of the boot finds none, and writes one -- nothing
//! granted -- before it takes a request, so that every later start of the
//! boot finds one. A mark that cannot be read whole is taken as every
//! grant made ([`Granted::ALL`]): a crash is no way to a second grant.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_journal::message::Message;
use atomos_journal::message::time::{
    STEERER_GRANTS_KEPT, STEERER_MARK_UNREAD, STEERER_MARK_UNWRITTEN, STEERER_STARTED_AGAIN,
};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::steering::{Granted, Mark};

/// The mark's mode: the steerer's account's alone, as its directory is.
const MODE: u32 = 0o600;

/// The mark in its file.
#[derive(Debug)]
pub struct Kept {
    /// Where it is kept.
    path: PathBuf,
    /// What it holds, as last kept or read.
    granted: Granted,
}

/// What a start of the steerer found of the mark.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// None: the boot's first start, whose mark -- nothing granted -- was
    /// written.
    First,
    /// None, and the first mark could not be written, saying why: nothing
    /// is granted until a mark can be.
    Unwritten(String),
    /// One, read whole: the boot's steerer started again, holding what was
    /// granted before it.
    Again(Granted),
    /// One that is no mark whole -- torn, or another's writing: taken as
    /// every grant made.
    Torn,
    /// One that could not be read, saying why: taken as every grant made.
    Unread(String),
}

impl Kept {
    /// The mark at `path` as a start of the steerer finds it, and what it
    /// found ([`Found`]).
    #[must_use]
    pub fn opened(path: &Path) -> (Self, Found) {
        let (granted, found) = match std::fs::read_to_string(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut first = Self {
                    path: path.to_owned(),
                    granted: Granted::default(),
                };
                let found = match first.keep(Granted::default()) {
                    Ok(()) => Found::First,
                    Err(error) => Found::Unwritten(atomos_error::said(&error)),
                };
                return (first, found);
            }
            Err(error) => (Granted::ALL, Found::Unread(atomos_error::said(&error))),
            Ok(text) => match Granted::read(&text) {
                Some(granted) => (granted, Found::Again(granted)),
                None => (Granted::ALL, Found::Torn),
            },
        };
        (
            Self {
                path: path.to_owned(),
                granted,
            },
            found,
        )
    }
}

impl Mark for Kept {
    fn granted(&self) -> Granted {
        self.granted
    }

    fn keep(&mut self, granted: Granted) -> Result<(), std::io::Error> {
        let text = granted.written();
        replace(
            &self.path,
            Attributes::mode(MODE),
            Existing::Replaced,
            |mut file| file.write_all(text.as_bytes()),
        )?;
        self.granted = granted;
        Ok(())
    }
}

/// What the journal says of what a start found: the catalogue's message,
/// the mark's place, and what it means for what the steerer grants.
#[must_use]
pub fn said(
    found: &Found,
    path: &Path,
) -> (atomos_journal::Priority, &'static Message, String) {
    use atomos_journal::Priority;
    let path = path.display();
    match found {
        Found::First => (
            Priority::Info,
            &STEERER_GRANTS_KEPT,
            format!("nothing granted this boot yet; what is granted is kept in {path}"),
        ),
        Found::Unwritten(why) => (
            Priority::Error,
            &STEERER_MARK_UNWRITTEN,
            format!(
                "{path} could not be written ({why}): no step, raise or synchronised clock is \
                 granted until it can be"
            ),
        ),
        Found::Again(granted) => (
            Priority::Notice,
            &STEERER_STARTED_AGAIN,
            format!(
                "started again this boot: what {path} says was granted stays granted -- the \
                 clock {}, {}",
                if granted.set { "set" } else { "not set" },
                granted.raised.map_or_else(
                    || "not raised".to_owned(),
                    |by| format!("raised by {by} ns")
                )
            ),
        ),
        Found::Torn => (
            Priority::Warning,
            &STEERER_MARK_UNREAD,
            format!(
                "{path} is no mark whole: every grant of the boot is taken as made, as a crash \
                 must be no way to a second one"
            ),
        ),
        Found::Unread(why) => (
            Priority::Warning,
            &STEERER_MARK_UNREAD,
            format!(
                "{path} could not be read ({why}): every grant of the boot is taken as made, as \
                 a crash must be no way to a second one"
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{Found, Kept, said};
    use crate::steering::{Granted, Mark};

    /// Verifies: REQ-TIME-32. Technique: state-transition -- the boot's
    /// first start, a grant kept, and a start again. Oracle: specification
    /// (decision 0207, amended 2026-12-29).
    #[test]
    fn the_first_start_writes_a_mark_of_nothing_and_a_start_again_reads_what_was_kept() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("granted");
        let (mut first, found) = Kept::opened(&path);
        assert_eq!(found, Found::First);
        assert_eq!(first.granted(), Granted::default());
        assert_eq!(
            std::fs::read_to_string(&path).expect("written"),
            "set no\nraised none\n"
        );
        let stepped = Granted {
            set: true,
            raised: Some(3_600),
        };
        first.keep(stepped).expect("kept");
        // Nothing left beside it, and the steerer's alone.
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("listed").count(),
            1
        );
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&path).expect("there").permissions()
            ) & 0o777,
            0o600
        );
        let (again, found) = Kept::opened(&path);
        assert_eq!(found, Found::Again(stepped));
        assert_eq!(again.granted(), stepped);
        let (priority, message, text) = said(&found, &path);
        assert_eq!(
            (priority, message.name),
            (atomos_journal::Priority::Notice, "steerer-started-again")
        );
        assert!(text.contains("the clock set, raised by 3600 ns"), "{text}");
    }

    /// Verifies: REQ-TIME-32. Technique: fault-injection -- a torn mark, one
    /// that cannot be read, and a first one that cannot be written. Oracle:
    /// specification: every grant taken as made, and said.
    #[test]
    fn a_mark_that_cannot_be_read_whole_is_taken_as_every_grant_made() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("granted");
        std::fs::write(&path, "set no\nrais").expect("a torn mark");
        let (torn, found) = Kept::opened(&path);
        assert_eq!((torn.granted(), &found), (Granted::ALL, &Found::Torn));
        let (priority, message, _) = said(&found, &path);
        assert_eq!(
            (priority, message.name),
            (atomos_journal::Priority::Warning, "steerer-mark-unread")
        );
        // A directory in its place: no file to read.
        let unreadable = directory.path().join("unreadable");
        std::fs::create_dir(&unreadable).expect("a directory");
        let (unread, found) = Kept::opened(&unreadable);
        assert_eq!(unread.granted(), Granted::ALL);
        assert!(matches!(&found, Found::Unread(_)), "{found:?}");
        let (priority, message, text) = said(&found, &unreadable);
        assert_eq!(
            (priority, message.name),
            (atomos_journal::Priority::Warning, "steerer-mark-unread")
        );
        assert!(text.contains("could not be read"), "{text}");
        // No directory to write the first mark in.
        let nowhere = directory.path().join("gone").join("granted");
        let (mut unwritten, found) = Kept::opened(&nowhere);
        assert!(matches!(&found, Found::Unwritten(_)), "{found:?}");
        let (priority, message, _) = said(&found, &nowhere);
        assert_eq!(
            (priority, message.name),
            (atomos_journal::Priority::Error, "steerer-mark-unwritten")
        );
        assert!(unwritten.keep(Granted::ALL).is_err());
        assert_eq!(unwritten.granted(), Granted::default());
        let (priority, message, _) = said(&Found::First, &path);
        assert_eq!(
            (priority, message.name),
            (atomos_journal::Priority::Info, "steerer-grants-kept")
        );
    }
}
