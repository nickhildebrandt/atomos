// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the file is
// read into memory, not mapped (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/history/file.rs`; the file read whole rather than
//! mapped into memory, its items documented and its tests added.
//!
//! The history file loaded: its bytes, read whole under the lock
//! `crate::fs` takes, the offsets of its items, and an item written in its
//! format. A module of its own because it is the file as a whole, apart
//! from the format of one item (`yaml_backend.rs`).

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt as _;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_aosh_widestring::wcs2bytes;

use super::item::HistoryItem;
use super::yaml_backend::{
    FIRST_ADDED_TIMESTAMP_KEY, LAST_ADDED_TIMESTAMP_KEY, decode_item_fish_2_0,
    escape_yaml_fish_2_0, offset_of_next_item_fish_2_0,
};
use crate::flog::flog;
use crate::wutil::FileId;

/// The bytes of a history file, read whole, before its items are decoded.
pub(super) struct RawHistoryFile {
    /// The file's bytes.
    contents: Vec<u8>,
}

impl std::fmt::Debug for RawHistoryFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawHistoryFile")
            .field("length", &self.contents.len())
            .finish()
    }
}

impl RawHistoryFile {
    /// Reads the history file `history_file`, as long as `file_id` says it
    /// is, from its start. An empty file, and a file in fish 1.x's format
    /// (its first byte `#`), are refused.
    ///
    /// fish mapped the file into memory where its file system is local;
    /// it is read instead, fish's own way for a remote file system: the
    /// file is held as many bytes as it is long, and no `unsafe` is needed
    /// to read it.
    pub(super) fn create(history_file: &File, file_id: &FileId) -> Result<Self, std::io::Error> {
        let length = usize::try_from(file_id.size).map_err(std::io::Error::other)?;
        if length == 0 {
            return Err(std::io::Error::other("the history file is empty"));
        }
        let mut contents = vec![0; length];
        history_file.read_exact_at(&mut contents, 0)?;
        if contents.first() == Some(&b'#') {
            let why = "unsupported history file format 1.x";
            flog!(error, why);
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, why));
        }
        Ok(Self { contents })
    }

    /// The item at `offset`, or none where none begins there.
    pub(super) fn decode_item(&self, offset: usize) -> Option<HistoryItem> {
        decode_item_fish_2_0(self.contents.get(offset..)?)
    }

    /// The offsets of the file's items; with `cutoff`, those first added
    /// after it are left out.
    pub(super) fn offsets(&self, cutoff: Option<SystemTime>) -> impl Iterator<Item = usize> + '_ {
        let mut cursor = 0;
        std::iter::from_fn(move || {
            offset_of_next_item_fish_2_0(&self.contents, &mut cursor, cutoff)
        })
    }

    /// The file with the offsets of its items; with `cutoff`, those first
    /// added after it are left out.
    pub(super) fn decode(self, cutoff: Option<SystemTime>) -> HistoryFile {
        let offsets = self.offsets(cutoff).collect();
        HistoryFile {
            contents: Some(self),
            offsets,
        }
    }
}

/// A history file and the offsets of its items.
#[derive(Debug)]
pub(super) struct HistoryFile {
    /// The file's bytes, or none where there was no file.
    contents: Option<RawHistoryFile>,
    /// The offsets of its items; empty where there was no file.
    offsets: Vec<usize>,
}

impl HistoryFile {
    /// The history file where there is none.
    pub(super) fn create_empty() -> Self {
        Self {
            contents: None,
            offsets: Vec::new(),
        }
    }

    /// Whether the file holds no item.
    pub(super) fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// The offsets of the file's items, oldest first.
    pub(super) fn offsets(&self) -> &[usize] {
        &self.offsets
    }

    /// The item at `offset`, or none.
    pub(super) fn decode_item(&self, offset: usize) -> Option<HistoryItem> {
        self.contents.as_ref()?.decode_item(offset)
    }
}

impl HistoryItem {
    /// Writes this item to `writer` in the file's format: its command, when
    /// it was last added, when first where that was earlier, and its paths.
    /// An item not kept on disk writes nothing.
    ///
    /// # Errors
    ///
    /// The writer's error, where it fails.
    pub(super) fn write_to(&self, writer: &mut impl Write) -> Result<(), std::io::Error> {
        if !self.should_write_to_disk() {
            return Ok(());
        }
        let mut command = wcs2bytes(self.str());
        escape_yaml_fish_2_0(&mut command);
        writer.write_all(b"- cmd: ")?;
        writer.write_all(&command)?;
        writer.write_all(b"\n")?;
        let last_added = self.last_added_timestamp();
        let first_added = self.first_added_timestamp();
        writeln!(
            writer,
            "  {LAST_ADDED_TIMESTAMP_KEY}: {}",
            time_to_seconds(last_added)
        )?;
        if first_added != last_added {
            writeln!(
                writer,
                "  {FIRST_ADDED_TIMESTAMP_KEY}: {}",
                time_to_seconds(first_added)
            )?;
        }
        let paths = self.get_required_paths();
        if !paths.is_empty() {
            writeln!(writer, "  paths:")?;
            for path in paths {
                let mut path = wcs2bytes(path);
                escape_yaml_fish_2_0(&mut path);
                writer.write_all(b"    - ")?;
                writer.write_all(&path)?;
                writer.write_all(b"\n")?;
            }
        }
        Ok(())
    }
}

/// `moment` in whole seconds since the epoch, negative before it; a moment
/// beyond what 64 bits hold is held at their bound.
pub(super) fn time_to_seconds(moment: SystemTime) -> i64 {
    match moment.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        Err(error) => {
            i64::try_from(error.duration().as_secs()).map_or(i64::MIN, |seconds| -seconds)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::RawHistoryFile;
    use crate::history::item::{HistoryItem, PersistenceMode, Timestamps};
    use crate::prelude::*;
    use crate::wutil::file_id_for_file;

    /// A file of `contents` in a directory of its own, read as the
    /// history reads it.
    fn loaded(contents: &[u8]) -> Result<RawHistoryFile, std::io::Error> {
        let directory = atomos_aosh_tempfile::new_dir().unwrap();
        let path = directory.path().join("aosh_history");
        std::fs::write(&path, contents).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let file_id = file_id_for_file(&file).unwrap();
        RawHistoryFile::create(&file, &file_id)
    }

    /// Almost a second, in milliseconds: a moment written in whole seconds
    /// drops it.
    const MILLISECONDS_SHORT_OF_A_SECOND: u16 = 999;

    /// `seconds` as a span of time.
    fn span(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// An item of `text` added last at `last` and first at `first`.
    fn item(text: &str, last: u64, first: u64, mode: PersistenceMode) -> HistoryItem {
        HistoryItem::new(
            WString::from(text),
            Timestamps {
                last_added: UNIX_EPOCH + Duration::from_secs(last),
                first_added: UNIX_EPOCH + Duration::from_secs(first),
            },
            mode,
        )
    }

    mod reading {
        use std::time::UNIX_EPOCH;

        use super::super::HistoryFile;
        use super::{loaded, span};

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (each item begins `- cmd:`) and an invariant: the
        /// file's debug text shows its length, never its commands.
        #[test]
        fn a_file_is_read_with_the_offsets_of_its_items() {
            let file = loaded(b"- cmd: one\n  when: 5\n- cmd: two\n  when: 9\n")
                .unwrap()
                .decode(None);
            assert!(!file.is_empty());
            assert_eq!(file.offsets(), [0, 21]);
            assert_eq!(file.decode_item(21).unwrap().str(), "two");
            assert!(file.decode_item(5).is_none());
            assert!(file.decode_item(500).is_none());
            // Its log shows the file's length, not its commands.
            assert_eq!(
                format!("{:?}", loaded(b"- cmd: secret\n").unwrap()),
                "RawHistoryFile { length: 14 }"
            );
        }

        /// Verifies: REQ-SHELL-303. Technique: boundary. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`merge`: another session's later items are read only after
        /// it).
        #[test]
        fn a_cutoff_leaves_out_items_added_after_it() {
            let file = loaded(b"- cmd: one\n  when: 5\n- cmd: two\n  when: 9\n").unwrap();
            let before = file.decode(Some(UNIX_EPOCH + span(8)));
            assert_eq!(before.offsets(), [0]);
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: fish's
        /// `tests/history_sample_fish_1_x` (fish 1.x's file begins with `#`) and an invariant: an
        /// empty file holds no item.
        #[test]
        fn an_empty_file_and_one_of_fish_1_x_are_refused() {
            assert!(loaded(b"").is_err());
            let sample = std::fs::read(
                crate::env::config_paths::workspace_root()
                    .join("tests/fixtures/history/history_sample_fish_1_x"),
            )
            .unwrap();
            let error = loaded(&sample).err().unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: an invariant: an empty history
        /// has no offsets and no item.
        #[test]
        fn no_file_holds_no_item() {
            let file = HistoryFile::create_empty();
            assert!(file.is_empty());
            assert_eq!(
                format!("{file:?}"),
                "HistoryFile { contents: None, offsets: [] }"
            );
            assert_eq!(file.offsets(), [0_usize; 0]);
            assert!(file.decode_item(0).is_none());
        }
    }

    mod writing {
        use std::io::Write as _;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        use super::super::time_to_seconds;
        use super::{MILLISECONDS_SHORT_OF_A_SECOND, item, span};
        use crate::history::item::PersistenceMode;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-301. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows.
        #[test]
        fn an_item_is_written_in_fish_2_0_s_format() {
            let mut written = Vec::new();
            let mut first = item("echo a\\b\nc", 20, 10, PersistenceMode::Disk);
            first.set_required_paths(vec![WString::from("x\\y"), WString::from("z")]);
            first.write_to(&mut written).unwrap();
            item("ls", 30, 30, PersistenceMode::Disk)
                .write_to(&mut written)
                .unwrap();
            assert_eq!(
                String::from_utf8(written).unwrap(),
                "- cmd: echo a\\\\b\\nc\n  when: 20\n  added_when: 10\n  paths:\n    - x\\\\y\n    - z\n- cmd: ls\n  when: 30\n"
            );
        }

        /// Verifies: REQ-SHELL-309. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/fish_should_add_to_history.rst` and an invariant: an item not kept on disk
        /// never reaches the file.
        #[test]
        fn an_item_not_kept_on_disk_writes_nothing() {
            let mut written = Vec::new();
            item("secret", 1, 1, PersistenceMode::Memory)
                .write_to(&mut written)
                .unwrap();
            item(" spaced", 1, 1, PersistenceMode::Ephemeral)
                .write_to(&mut written)
                .unwrap();
            assert_eq!(written, b"");
        }

        /// Verifies: REQ-SHELL-301. Technique: fault-injection. Oracle: an invariant: a write that
        /// fails at any byte reports the failure.
        #[test]
        fn a_writer_failing_at_any_byte_fails_the_write() {
            /// A writer that takes `room` bytes, then refuses.
            struct Filling {
                room: usize,
            }
            impl std::io::Write for Filling {
                fn write(&mut self, bytes: &[u8]) -> Result<usize, std::io::Error> {
                    if self.room == 0 {
                        return Err(std::io::Error::other("no room"));
                    }
                    let taken = bytes.len().min(self.room);
                    self.room -= taken;
                    Ok(taken)
                }
                fn flush(&mut self) -> Result<(), std::io::Error> {
                    Ok(())
                }
            }
            let mut full = item("cp a b", 20, 10, PersistenceMode::Disk);
            full.set_required_paths(vec![WString::from("a"), WString::from("b")]);
            let mut whole = Vec::new();
            full.write_to(&mut whole).unwrap();
            for room in 0..whole.len() {
                let mut writer = Filling { room };
                assert!(full.write_to(&mut writer).is_err(), "room {room}");
                assert!(writer.flush().is_ok());
            }
            assert!(full.write_to(&mut Filling { room: whole.len() }).is_ok());
        }

        /// Verifies: REQ-SHELL-301. Technique: boundary. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (`when:` in whole seconds since the epoch).
        #[test]
        fn a_moment_is_written_in_whole_seconds_on_both_sides_of_the_epoch() {
            assert_eq!(time_to_seconds(UNIX_EPOCH), 0);
            assert_eq!(
                time_to_seconds(
                    UNIX_EPOCH
                        + span(1)
                        + Duration::from_millis(u64::from(MILLISECONDS_SHORT_OF_A_SECOND))
                ),
                1
            );
            assert_eq!(time_to_seconds(UNIX_EPOCH - span(3)), -3);
            // The earliest moment the system's clock holds is 2^63 seconds
            // before the epoch, one more than a negative i64 says.
            let earliest = UNIX_EPOCH.checked_sub(span(1 << 63)).unwrap();
            assert_eq!(time_to_seconds(earliest), i64::MIN);
            assert!(time_to_seconds(SystemTime::now()) > 1_700_000_000);
        }
    }
}
