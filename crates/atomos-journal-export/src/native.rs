// SPDX-License-Identifier: Apache-2.0

//! A datagram of journald's native protocol read back: the one entry it
//! holds. The native protocol frames a datagram's fields as the Journal
//! Export Format frames an entry's -- `NAME=value` and a line's end, or the
//! name alone on a line, the value's length in eight bytes, little-endian,
//! the value and a line's end -- without the empty line after the entry and
//! without the address journald gives it, so that a datagram is read by the
//! one reader of that format ([`entries`](crate::entries)).
//!
//! What is read is held to what atomos's own writer frames (atomos-journal's
//! `Entry::native`, whose tests read its datagrams back here): one entry,
//! every byte of the datagram a whole field's. Whether journald itself
//! takes more of a datagram than that is journald's, and nothing here reads
//! it so.

use crate::{Exported, Field};

atomos_error::error! {
    /// Why a datagram is not one entry's whole fields.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// It holds no byte.
        #[error("the datagram holds no byte")]
        Empty,
        /// An empty line, or a field journalctl would begin an entry with
        /// after another's, parts it into several entries.
        #[error("the datagram holds {entries} entries, not one")]
        Several {
            /// How many.
            entries: usize,
        },
        /// Not every byte of it is a whole field's: a field cut short, or a
        /// binary value its line's end does not follow -- the datagram's
        /// first field among them, which leaves no field whole.
        #[error("only {framed} of the datagram's {length} bytes are whole fields")]
        Unframed {
            /// The bytes its whole fields frame.
            framed: usize,
            /// The datagram's bytes.
            length: usize,
        },
    }
}

/// The entry `datagram`, said to journald by its native protocol, holds:
/// its fields, each framed as the export format frames one.
///
/// # Errors
///
/// Where its bytes are not one entry's whole fields and nothing else
/// ([`Error`]).
pub fn read(datagram: &[u8]) -> Result<Exported, Error> {
    let mut entries = crate::entries(datagram);
    if entries.len() > 1 {
        return Err(Error::Several {
            entries: entries.len(),
        });
    }
    let Some(entry) = entries.pop() else {
        return Err(if datagram.is_empty() {
            Error::Empty
        } else {
            Error::Unframed {
                framed: 0,
                length: datagram.len(),
            }
        });
    };
    let framed = entry.fields.iter().map(Field::framed_length).sum();
    if framed == datagram.len() {
        Ok(entry)
    } else {
        Err(Error::Unframed {
            framed,
            length: datagram.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, read};

    /// A datagram as atomos-journal's `Entry::native` frames one: its
    /// program's name, its priority, and a message over two lines, binary.
    fn datagram() -> Vec<u8> {
        let message = b"two lines\nof one entry";
        let mut datagram = b"SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=4\nMESSAGE\n".to_vec();
        datagram.extend_from_slice(&u64::try_from(message.len()).expect("short").to_le_bytes());
        datagram.extend_from_slice(message);
        datagram.push(b'\n');
        datagram
    }

    #[test]
    fn a_native_datagram_is_read_as_its_one_entry_and_nothing_else_is() {
        // Technique: equivalence classes of a datagram (one entry's whole
        // fields; no byte, an empty line after it, two entries, a binary
        // value cut short, a first and only value its line's end does not
        // follow, an empty line alone). Oracle: journald's native protocol,
        // framed as the export format frames an entry's fields, and why
        // each other is not one entry, as `Error` says each.
        let datagram = datagram();
        let read_back = read(&datagram).expect("one entry, whole");
        assert_eq!(read_back.text("SYSLOG_IDENTIFIER"), Some("atomos-test"));
        assert_eq!(read_back.text("PRIORITY"), Some("4"));
        assert_eq!(read_back.text("MESSAGE"), Some("two lines\nof one entry"));
        assert!(
            read_back
                .fields
                .iter()
                .any(|field| field.name == b"MESSAGE" && field.binary)
        );
        let mut ended = datagram.clone();
        ended.push(b'\n');
        let mut cut = datagram.clone();
        cut.pop();
        let message = b"MESSAGE\n".len() + 8 + b"two lines\nof one entry\n".len();
        for (not_one, why) in [
            (&b""[..], Error::Empty),
            (
                &ended[..],
                Error::Unframed {
                    framed: datagram.len(),
                    length: datagram.len() + 1,
                },
            ),
            (b"A=1\n\nB=2\n", Error::Several { entries: 2 }),
            (
                &cut,
                Error::Unframed {
                    framed: datagram.len() - message,
                    length: cut.len(),
                },
            ),
            (
                b"MESSAGE\n\x01\0\0\0\0\0\0\0ab\n",
                Error::Unframed {
                    framed: 0,
                    length: 19,
                },
            ),
            (
                b"\n",
                Error::Unframed {
                    framed: 0,
                    length: 1,
                },
            ),
        ] {
            assert_eq!(read(not_one), Err(why), "{}", not_one.escape_ascii());
        }
        for (error, said) in [
            (
                Error::Unframed {
                    framed: 3,
                    length: 4,
                },
                "only 3 of the datagram's 4 bytes are whole fields",
            ),
            (Error::Empty, "the datagram holds no byte"),
            (
                Error::Several { entries: 2 },
                "the datagram holds 2 entries, not one",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }
}
