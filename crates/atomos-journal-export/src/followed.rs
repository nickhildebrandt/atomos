// SPDX-License-Identifier: Apache-2.0

//! A journal followed as `journalctl --follow --output=export` writes it:
//! each entry read as soon as the empty line that ends it has come, never
//! waiting for the next. The stream is parted into entries by the format's
//! own framing -- a line `NAME=value`; a name alone on a line, the value's
//! length in eight bytes, little-endian, the value and a line's end; an
//! empty line after the entry -- so that a binary value that holds an
//! empty line ends no entry, and each part is read by the one reader of the
//! format ([`entries`](crate::entries)), as the same bytes are read whole.
//!
//! A followed journal is cut only at its end, where its writer stopped:
//! the bytes that came are read there as an export cut there is, the cut
//! entry's whole fields kept. A binary value its line's end does not
//! follow, or a read that fails, ends the stream as well: what came of
//! the entry until then is read so, and nothing after it -- journalctl
//! writes no such value, so that what follows is not its export.

use std::collections::VecDeque;
use std::io::{BufRead, Read};

use crate::Exported;

/// The entries of a followed journal, each handed out as it comes
/// ([`entries`]).
#[derive(Debug)]
pub struct Entries<R> {
    /// The journal, as it is written.
    export: R,
    /// The entries read of the last part, not yet handed out.
    read: VecDeque<Exported>,
    /// Whether the journal ended: it is read no further.
    ended: bool,
}

/// The entries of `export`, a journal in journalctl's form of the export
/// format as it is written, each handed out once the empty line that ends
/// it has come.
///
/// ```
/// let export = &b"__CURSOR=s=1\n__REALTIME_TIMESTAMP=7\nMESSAGE=ready\n\n"[..];
/// let mut followed = atomos_journal_export::followed::entries(export);
/// let entry = followed.next().expect("the entry, once its empty line came");
/// assert_eq!(entry.text("MESSAGE"), Some("ready"));
/// assert!(followed.next().is_none());
/// ```
#[must_use]
pub fn entries<R: BufRead>(export: R) -> Entries<R> {
    Entries {
        export,
        read: VecDeque::new(),
        ended: false,
    }
}

impl<R: BufRead> Entries<R> {
    /// The next entry's bytes, up to and with the empty line that ends it;
    /// where the journal ends first, the bytes that came up to its end;
    /// none once it has ended.
    fn part(&mut self) -> Option<Vec<u8>> {
        if self.ended {
            return None;
        }
        let mut part = Vec::new();
        loop {
            let line = part.len();
            let whole = self
                .export
                .read_until(b'\n', &mut part)
                .is_ok_and(|read| read > 0)
                && part.last() == Some(&b'\n');
            if !whole {
                break;
            }
            let name = &part[line..part.len() - 1];
            if name.is_empty() {
                return Some(part);
            }
            if !name.contains(&b'=') && !self.binary_value(&mut part) {
                break;
            }
        }
        self.ended = true;
        (!part.is_empty()).then_some(part)
    }

    /// A binary field's length, its value and its line's end, read onto
    /// `part`: whether all of them came, the value followed by its line's
    /// end.
    fn binary_value(&mut self, part: &mut Vec<u8>) -> bool {
        let start = part.len();
        let read = (&mut self.export).take(8).read_to_end(part);
        let Some(length) = read
            .ok()
            .and_then(|_| <[u8; 8]>::try_from(&part[start..]).ok())
        else {
            return false;
        };
        let wanted = u64::from_le_bytes(length).saturating_add(1);
        (&mut self.export)
            .take(wanted)
            .read_to_end(part)
            .is_ok_and(|read| u64::try_from(read) == Ok(wanted))
            && part.last() == Some(&b'\n')
    }
}

impl<R: BufRead> Iterator for Entries<R> {
    type Item = Exported;

    fn next(&mut self) -> Option<Exported> {
        loop {
            if let Some(entry) = self.read.pop_front() {
                return Some(entry);
            }
            let part = self.part()?;
            self.read.extend(crate::entries(&part));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Read};

    use proptest::prelude::*;

    use super::entries;
    use crate::Exported;
    use crate::tests::{exported, some_entries, whole_fields_of};

    /// A journal written in parts, each read whole by one read, as a writer
    /// writes it: what is still unread says how far it was read. Past the
    /// last part, its writer has ended it.
    struct Written {
        /// The parts not read yet, the next first.
        parts: Vec<Vec<u8>>,
    }

    impl Read for Written {
        fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
            if self.parts.is_empty() {
                return Ok(0);
            }
            let part = self.parts.remove(0);
            assert!(part.len() <= buffer.len(), "a part the buffer holds");
            buffer[..part.len()].copy_from_slice(&part);
            Ok(part.len())
        }
    }

    /// `export` followed, its bytes coming one at a time.
    fn followed_of(export: &[u8]) -> Vec<Exported> {
        entries(BufReader::with_capacity(1, export)).collect()
    }

    #[test]
    fn an_entry_is_handed_out_as_soon_as_its_empty_line_has_come() {
        // Technique: equivalence classes of what follows an entry's last
        // byte (nothing written yet, the next entry) and of a value (text,
        // binary holding an empty line). Oracle: journalctl(1)'s
        // `--follow`, which writes each entry as journald takes it, and the
        // export format's framing -- the entry ends at its empty line, the
        // binary value's empty line ends nothing.
        let first =
            b"__CURSOR=s=1\n__REALTIME_TIMESTAMP=1\nMESSAGE\n\x03\0\0\0\0\0\0\0a\n\n\n\n".to_vec();
        let second = b"__CURSOR=s=2\n__REALTIME_TIMESTAMP=2\nMESSAGE=on\n\n".to_vec();
        let mut followed = entries(BufReader::new(Written {
            parts: vec![first, second],
        }));
        let read = followed.next().expect("the first entry");
        assert_eq!(read.value("MESSAGE"), Some(&b"a\n\n"[..]));
        assert_eq!(
            followed.export.get_ref().parts.len(),
            1,
            "the second part was not read for the first entry"
        );
        let after = followed.next().expect("the second entry");
        assert_eq!(after.text("MESSAGE"), Some("on"));
        assert!(followed.next().is_none(), "the journal's end ends it");
    }

    #[test]
    fn a_journal_its_writer_framed_wrongly_ends_where_it_did() {
        // Technique: equivalence classes of a fault in a binary field (its
        // value not followed by a line's end, its length cut by the end)
        // and of what comes after it (an entry whole). Oracle: the entries
        // before the fault, the faulty entry's whole fields, and nothing
        // after it: journalctl writes no such value.
        let mut export = b"__CURSOR=s=1\nMESSAGE=one\n\n__CURSOR=s=2\nRAW\n".to_vec();
        export.extend_from_slice(&1_u64.to_le_bytes());
        export.extend_from_slice(b"ab\n\n__CURSOR=s=3\n__REALTIME_TIMESTAMP=3\nMESSAGE=after\n\n");
        let read = followed_of(&export);
        assert_eq!(read.len(), 2, "{read:?}");
        assert_eq!(read[0].text("MESSAGE"), Some("one"));
        assert_eq!(read[1].text("__CURSOR"), Some("s=2"));
        assert_eq!(read[1].fields.len(), 1);
        let cut = followed_of(b"__CURSOR=s=1\nMESSAGE=one\n\n__CURSOR=s=2\nRAW\n\x01\0");
        assert_eq!(cut.len(), 2, "{cut:?}");
        assert_eq!(cut[1].text("__CURSOR"), Some("s=2"));
        assert_eq!(followed_of(b""), Vec::<Exported>::new());
        assert_eq!(followed_of(b"\n\n"), Vec::<Exported>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: a journal followed is read as the same bytes are read
        /// whole, written whole or cut at its end anywhere. Technique:
        /// property, every cut of an export, its bytes coming one at a
        /// time. Oracle: the reader of the whole export ([`crate::entries`]).
        #[test]
        fn a_journal_followed_is_read_as_its_bytes_are_read_whole(
            said in some_entries(),
            at in any::<proptest::sample::Index>(),
        ) {
            let export = exported(&said);
            prop_assert_eq!(&followed_of(&export), &said);
            let cut = &export[..at.index(export.len() + 1)];
            prop_assert_eq!(followed_of(cut), crate::entries(cut));
        }

        /// Verifies: whatever comes, every entry handed out holds only whole
        /// fields of it, in its order. Technique: property over any bytes.
        /// Oracle: the export format's own framing.
        #[test]
        fn any_bytes_followed_are_read_as_whole_fields_of_them(
            input in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            prop_assert!(whole_fields_of(&input, &followed_of(&input)));
        }
    }
}
