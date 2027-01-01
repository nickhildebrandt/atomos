// SPDX-License-Identifier: Apache-2.0

//! How far the journal is shipped: for each file journald wrote, by the
//! identity it gave the file (`file_id`), how many of its entries the
//! receiver acknowledged. Kept in a file of its own for each receiver --
//! the journal's, and the security receiver's beside it
//! ([`crate::selection::Selection::cursor`]) -- its content replaced whole
//! once the receiver said yes, so that a cut at any instant leaves the last
//! cursor or the one before -- an entry is shipped again at worst, never
//! left out.
//!
//! ```text
//! 3f0c...e1 1834
//! 91aa...07 12
//! ```
//!
//! A file journald put away keeps its identity under its new name, so the
//! cursor follows it; a file journald removed takes its line with it.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::Write as _;

use atomos_syscall_process::kept::Directory;
use atomos_syscall_process::replacement::{Attributes, Existing};

use super::file::FileId;

atomos_error::error! {
    /// Why a cursor's file is not one.
    #[error("line {line} of the cursor: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// Its number, from one.
        pub line: usize,
        /// What is wrong with it.
        pub why: &'static str,
    }
}

/// How many entries of each file are shipped, by the file's identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cursor {
    /// Entries shipped, by file.
    shipped: BTreeMap<FileId, u64>,
}

impl Cursor {
    /// The cursor a file holds, as [`Cursor::written`] wrote it.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first line that is not an identity of 32
    /// lower-case hexadecimal digits and a count, or that names a file
    /// twice.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut shipped = BTreeMap::new();
        // Lines end at a line feed alone, as `written` ends them: `lines`
        // would take a carriage return before it for part of the end, and
        // read a cursor no shipper wrote.
        for (number, line) in text.split_terminator('\n').enumerate() {
            let malformed = |why| Malformed {
                line: number + 1,
                why,
            };
            let (id, count) = line
                .split_once(' ')
                .ok_or_else(|| malformed("not an identity and a count"))?;
            let id =
                identity(id).ok_or_else(|| malformed("not 32 lower-case hexadecimal digits"))?;
            // Digits alone, as `written` writes them: `parse` takes a `+`
            // before them too.
            let count = count
                .parse::<u64>()
                .ok()
                .filter(|_| !count.starts_with('+'))
                .ok_or_else(|| malformed("a count that is no number"))?;
            if shipped.insert(id, count).is_some() {
                return Err(malformed("a file named twice"));
            }
        }
        Ok(Self { shipped })
    }

    /// The cursor as its file holds it: a line for each file, in the order
    /// of their identities.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for (id, count) in &self.shipped {
            let _ = writeln!(text, "{} {count}", atomos_hexadecimal::encode(id.0));
        }
        text
    }

    /// How many entries of the file `id` are shipped.
    #[must_use]
    pub fn shipped(&self, id: &FileId) -> u64 {
        self.shipped.get(id).copied().unwrap_or(0)
    }

    /// `count` entries of the file `id` shipped.
    pub fn set(&mut self, id: FileId, count: u64) {
        self.shipped.insert(id, count);
    }

    /// The files it names.
    pub fn ids(&self) -> impl Iterator<Item = &FileId> {
        self.shipped.keys()
    }

    /// Whether it names the file `id`.
    #[must_use]
    pub fn names(&self, id: &FileId) -> bool {
        self.shipped.contains_key(id)
    }

    /// The file `id` -- one journald removed -- forgotten.
    pub fn forget(&mut self, id: &FileId) {
        self.shipped.remove(id);
    }

    /// The cursor kept as `name` in the kept place `directory`, its content
    /// replaced whole by the place's one write, staged under `prefix`
    /// ([`atomos_syscall_process::kept::Directory::replace`]), so that the
    /// cursor is the new one or the old one whatever instant power is cut.
    ///
    /// # Errors
    ///
    /// Where it cannot be written, synced or put in place.
    pub fn keep(
        &self,
        directory: &Directory,
        name: &OsStr,
        prefix: &str,
    ) -> Result<(), std::io::Error> {
        directory.replace(
            name,
            (Attributes::mode(0o644), Existing::Replaced),
            prefix,
            |content| content.write_all(self.written().as_bytes()),
        )
    }
}

/// The identity 32 lower-case hexadecimal digits say.
fn identity(text: &str) -> Option<FileId> {
    atomos_hexadecimal::decode(text).ok().map(FileId)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_syscall_process::kept::Directory;
    use proptest::prelude::{any, proptest};

    use super::{Cursor, FileId, Malformed};

    /// A file's identity, each of its bytes `byte`.
    fn id(byte: u8) -> FileId {
        FileId([byte; 16])
    }

    #[test]
    fn a_cursor_is_written_a_line_a_file_in_the_order_of_their_identities() {
        let mut cursor = Cursor::default();
        assert_eq!(cursor.written(), "");
        assert_eq!(
            cursor.shipped(&id(1)),
            0,
            "nothing shipped of a file it does not name"
        );
        cursor.set(id(0xb2), 12);
        cursor.set(id(1), 1834);
        cursor.set(id(1), 1835);
        assert_eq!(
            cursor.written(),
            "01010101010101010101010101010101 1835\n\
             b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2 12\n"
        );
        assert_eq!(cursor.shipped(&id(1)), 1835);
        assert_eq!(Cursor::read(&cursor.written()), Ok(cursor));
        // A file has one name: lower-case digits, as the cursor writes it.
        assert_eq!(
            Cursor::read("B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2 12"),
            Err(Malformed {
                line: 1,
                why: "not 32 lower-case hexadecimal digits"
            })
        );
    }

    #[test]
    fn every_line_that_is_no_identity_and_count_is_refused_where_it_is() {
        let good = "01010101010101010101010101010101 3";
        for (text, line, why) in [
            ("nothing", 1, "not an identity and a count"),
            (" 3", 1, "not 32 lower-case hexadecimal digits"),
            ("0101 3", 1, "not 32 lower-case hexadecimal digits"),
            (
                "zz010101010101010101010101010101 3",
                1,
                "not 32 lower-case hexadecimal digits",
            ),
            (
                "0101010101010101010101010101010101 3",
                1,
                "not 32 lower-case hexadecimal digits",
            ),
            (
                "01010101010101010101010101010101 x",
                1,
                "a count that is no number",
            ),
            (
                "01010101010101010101010101010101 -3",
                1,
                "a count that is no number",
            ),
            (
                "01010101010101010101010101010101 +3",
                1,
                "a count that is no number",
            ),
            (
                "01010101010101010101010101010101 3 4",
                1,
                "a count that is no number",
            ),
            (
                "01010101010101010101010101010101 3 ",
                1,
                "a count that is no number",
            ),
            (
                "01010101010101010101010101010101 18446744073709551616",
                1,
                "a count that is no number",
            ),
            (&format!("{good}\n\n"), 2, "not an identity and a count"),
            (&format!("{good}\r\n"), 1, "a count that is no number"),
            (
                &format!("02020202020202020202020202020202 1\n{good}\r"),
                2,
                "a count that is no number",
            ),
            (&format!("{good}\n{good}"), 2, "a file named twice"),
            (
                &format!(
                    "{good}\n02020202020202020202020202020202 1\n{}",
                    good.to_uppercase()
                ),
                3,
                "a file named twice",
            ),
        ] {
            let refused = Cursor::read(text).expect_err(text);
            assert_eq!(refused, Malformed { line, why }, "{text:?}");
            assert_eq!(
                atomos_error::said(&refused),
                format!("line {line} of the cursor: {why}")
            );
        }
        // Not a line at all is no file shipped.
        assert_eq!(Cursor::read(""), Ok(Cursor::default()));
    }

    #[test]
    fn the_files_journald_removed_are_forgotten_and_the_others_kept() {
        let mut cursor = Cursor::default();
        for byte in 1..=4 {
            cursor.set(id(byte), u64::from(byte) * 10);
        }
        for byte in [1, 3] {
            cursor.forget(&id(byte));
        }
        let mut kept = Cursor::default();
        kept.set(id(2), 20);
        kept.set(id(4), 40);
        assert_eq!(cursor, kept);
        assert!(cursor.names(&id(2)) && !cursor.names(&id(1)));
        // A file it does not name forgotten changes nothing.
        cursor.forget(&id(1));
        assert_eq!(cursor, kept);
        for byte in [2, 4] {
            cursor.forget(&id(byte));
        }
        assert_eq!(cursor, Cursor::default());
    }

    /// The place `directory`, as a unit hands it.
    fn handed(directory: &std::path::Path) -> Directory {
        Directory::state(Some(directory.as_os_str())).expect("handed")
    }

    #[test]
    fn a_cursor_kept_replaces_the_one_before_whole_and_leaves_nothing_beside() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("cursor");
        let kept = handed(directory.path());
        let mut cursor = Cursor::default();
        cursor.set(id(7), 3);
        cursor
            .keep(&kept, OsStr::new("cursor"), ".cursor-")
            .expect("kept");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            cursor.written()
        );
        cursor.set(id(8), 1);
        cursor
            .keep(&kept, OsStr::new("cursor"), ".cursor-")
            .expect("kept again");
        let read = Cursor::read(&std::fs::read_to_string(&path).expect("read")).expect("a cursor");
        assert_eq!(read, cursor);
        let names: Vec<String> = std::fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["cursor"], "nothing written beside it is left");
    }

    #[test]
    fn a_cursor_that_cannot_be_kept_says_so_and_leaves_the_one_before() {
        let directory = tempfile::tempdir().expect("a directory");
        let kept = handed(directory.path());
        // A directory in its place, which no file is renamed over.
        let occupied = directory.path().join("cursor");
        std::fs::create_dir(&occupied).expect("a directory");
        std::fs::write(occupied.join("inside"), b"").expect("written");
        Cursor::default()
            .keep(&kept, OsStr::new("cursor"), ".cursor-")
            .expect_err("not kept over a directory");
        assert!(
            occupied.join("inside").exists(),
            "the directory is as it was"
        );
        // A place taken away under the program: nothing to write in.
        let gone = directory.path().join("gone");
        std::fs::create_dir(&gone).expect("a directory");
        let held = handed(&gone);
        std::fs::remove_dir(&gone).expect("taken away");
        let error = Cursor::default()
            .keep(&held, OsStr::new("cursor"), ".cursor-")
            .expect_err("not kept");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "{}",
            atomos_error::said(&error)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_cursor_written_reads_back_as_itself(
            shipped in proptest::collection::btree_map(any::<[u8; 16]>(), any::<u64>(), 0..32),
        ) {
            let mut cursor = Cursor::default();
            for (file, count) in &shipped {
                cursor.set(FileId(*file), *count);
            }
            let written = cursor.written();
            proptest::prop_assert_eq!(written.lines().count(), shipped.len());
            proptest::prop_assert_eq!(Cursor::read(&written), Ok(cursor));
        }

        #[test]
        fn any_text_is_read_as_a_cursor_or_refused_never_a_panic(text in any::<String>()) {
            if let Ok(cursor) = Cursor::read(&text) {
                proptest::prop_assert_eq!(Cursor::read(&cursor.written()), Ok(cursor));
            }
        }
    }
}
