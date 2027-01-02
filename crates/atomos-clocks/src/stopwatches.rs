// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatches a person keeps across a restart, read and written
//! (decision 0138, section 4): the file `$XDG_STATE_HOME/atomos-clocks/
//! stopwatches` ([`files::STOPWATCHES`]), a CBOR array of records in
//! RFC 8949's deterministic form -- a record a stopwatch, the engine's
//! ([`record::stopwatch_record`]) -- whose form, admission, place and boot
//! identity the Clocks share with their alarm service ([`files`]).
//!
//! The stopwatches are state, not settings: they change while they run and
//! a person never sets them, so they are kept beside the program's other
//! state rather than in its settings (the XDG Base Directory
//! specification's `XDG_STATE_HOME`, "data that should persist between
//! restarts"). A file is untrusted input (rules R18.2): one outside the
//! files' one admission or not of its shape, or holding more than
//! [`LIMIT`] stopwatches, is refused whole, and each record the engine refuses is left out, said to the
//! journal.

use atomos_clocks_interface::files;
use atomos_clocks_model::record;
use atomos_clocks_model::stopwatch::{LIMIT, Named};

/// The file the stopwatches are kept in, under the person's state
/// directory.
#[must_use]
pub fn file() -> gio::File {
    gio::File::for_path(files::path(&glib::user_state_dir(), files::STOPWATCHES))
}

/// Why a file of stopwatches is refused whole.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// It is no array of records within the files' admission.
    #[error("the file is not the stopwatches' list")]
    Unread(#[from] files::Refused),
    /// It holds more stopwatches than a person keeps.
    #[error("the file holds {count} stopwatches, more than {LIMIT}")]
    TooMany {
        /// How many it holds.
        count: usize,
    },
}

/// The stopwatches of a file's `bytes`, each read or refused by the engine,
/// in the file's order.
///
/// # Errors
///
/// [`Refused`] where the file is not an array of records within the files'
/// admission, or holds more than [`LIMIT`] stopwatches.
pub fn read(bytes: &[u8]) -> Result<Vec<Result<Named, record::Error>>, Refused> {
    let kept = files::stopwatches(bytes)?;
    let count = kept.len();
    if count > LIMIT {
        return Err(Refused::TooMany { count });
    }
    Ok(kept.iter().map(|kept| record::stopwatch(kept)).collect())
}

/// The bytes of a file of `stopwatches`, in CBOR's deterministic form.
#[must_use]
pub fn written(stopwatches: &[Named]) -> Vec<u8> {
    let kept: Vec<record::Record> = stopwatches.iter().map(record::stopwatch_record).collect();
    files::stopwatches_written(&kept)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_interface::files;
    use atomos_clocks_model::Timestamp;
    use atomos_clocks_model::moment::Moment;
    use atomos_clocks_model::record;
    use atomos_clocks_model::stopwatch::{Kept, LIMIT, Named, State};
    use gio::prelude::*;

    use super::{Refused, file, read, written};

    /// A boot's identity.
    const BOOT: &str = "0d7f3c6e-55aa-4f0e-9b1c-2a3b4c5d6e7f";

    /// A running stopwatch with a lap, named.
    fn running() -> Named {
        Named {
            id: "0123456789abcdef0123456789abcdef".to_owned(),
            name: "Run".to_owned(),
            colour: None,
            kept: Kept {
                state: State::Running,
                counted: Duration::new(1, 500_000_000),
                started: Some(Moment {
                    boot: BOOT.to_owned(),
                    since_boot: Duration::new(60, 0),
                    wall: Timestamp::UNIX_EPOCH,
                }),
                laps: vec![Duration::new(0, 700_000_000)],
            },
        }
    }

    /// The stopwatches of a file's bytes, those the engine refuses as none.
    fn read_all(bytes: &[u8]) -> Result<Vec<Option<Named>>, Refused> {
        read(bytes).map(|all| all.into_iter().map(Result::ok).collect())
    }

    #[test]
    fn stopwatches_written_read_back_equal() {
        assert_eq!(
            read_all(&written(&[running(), running()])),
            Ok(vec![Some(running()), Some(running())])
        );
        assert_eq!(read_all(&written(&[])), Ok(Vec::new()));
    }

    #[test]
    fn a_file_not_in_the_normal_form_is_refused_whole() {
        assert!(matches!(read(b"\x01\x02\x03"), Err(Refused::Unread(_))));
        assert_eq!(
            read(&[0xa0]).err(),
            Some(Refused::Unread(files::Refused::Shape))
        );
    }

    #[test]
    fn a_record_the_engine_refuses_is_left_out_alone() {
        let mut broken = record::stopwatch_record(&running());
        broken.retain(|(key, _)| key != "started");
        let bytes = files::stopwatches_written(&[broken, record::stopwatch_record(&running())]);
        let read = read(&bytes).unwrap_or_default();
        assert!(read[0].is_err());
        assert_eq!(read[1].as_ref().ok(), Some(&running()));
    }

    #[test]
    fn more_stopwatches_than_a_person_keeps_are_refused() {
        let kept = vec![running(); LIMIT + 1];
        assert_eq!(
            read(&written(&kept)).err(),
            Some(Refused::TooMany { count: LIMIT + 1 })
        );
    }

    #[test]
    fn the_file_is_under_the_state_directory() {
        assert!(
            file()
                .path()
                .is_some_and(|path| path.ends_with("atomos-clocks/stopwatches"))
        );
    }
}
