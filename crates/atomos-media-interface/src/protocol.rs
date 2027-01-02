// SPDX-License-Identifier: Apache-2.0

//! What the media service asks its mounter, and what the mounter answers:
//! one record each way on the mounter's socket ([`crate::MOUNTER`], a
//! `SOCK_SEQPACKET` socket systemd listens on and hands the mounter).
//!
//! The mounter is the one process of the media service's two that holds
//! a capability: it runs as root in the machine's mount namespace so that
//! its mounts are the machine's, and opens no socket of its own (decision
//! 0327, point 1). So a request says as little as can be, and the mounter
//! reads everything else itself: which volume a device is, its file
//! system, its options and its drive's switches, from sysfs, udev's record
//! and the owner's list ([`crate::FILE_SYSTEMS`]) -- never from the
//! request.
//!
//! - [`Request::Mount`]: the volume of the kernel's name `device` mounted
//!   for the person of `uid`, `gid` and `person` -- where the mounter
//!   finds it still the very medium the service judged, its device's
//!   `major:minor` and its file system's UUID as the service found them,
//!   and refuses it otherwise --, read-only where
//!   `read_only` -- and then no journal replayed
//!   ([`crate::FileSystem::read_only`]);
//! - [`Request::Unmount`]: the mount at `place` taken down, detached where
//!   its volume is `gone`;
//! - [`Request::PowerOff`]: the drive of the whole disk `disk` let go.
//!
//! **The record:** a kind byte (1, 2, 3), then each field in turn -- a
//! number as four bytes, least significant first; a flag as one byte, 0
//! or 1; a text as its length in two bytes, least significant first, and
//! its bytes, UTF-8 and no NUL. A text is at most [`LONGEST`] bytes, a
//! name of one part of a path (`NAME_MAX`), but a place, which is at most
//! [`LONGEST_PLACE`]. Nothing follows the last field. **The answer:** a
//! kind byte -- 0 done, 1 mounted, 2 refused -- then for the last two a
//! text: where it was mounted, or why it was refused.

/// The longest name of one part of a path: Linux's `NAME_MAX`.
pub const LONGEST: usize = 255;

/// The longest place: [`crate::PLACE`], a person's name and a directory's,
/// each with its `/`.
pub const LONGEST_PLACE: usize = crate::PLACE.len() + 2 * (LONGEST + 1);

/// A request of the media service's to its mounter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The volume of the kernel's name `device` mounted for a person.
    Mount {
        /// The volume's name in `/dev` and sysfs: `sdb1`.
        device: String,
        /// Its device's number, `major:minor`, as the service found it
        /// when it judged the volume: a medium put in its place since,
        /// which the kernel may name the same, is another number or
        /// another UUID, and refused (the mediamounts review, finding 3).
        number: (u32, u32),
        /// Its file system's UUID as the service found it (`ID_FS_UUID`),
        /// empty where it has none.
        uuid: String,
        /// The person's account's number.
        uid: u32,
        /// Its primary group's number.
        gid: u32,
        /// Its name, the directory below [`crate::PLACE`].
        person: String,
        /// Whether it is mounted read-only, its journal or log not
        /// replayed: what the person asked, or a file system the owner's
        /// list mounts so alone.
        read_only: bool,
    },
    /// The mount at `place` taken down.
    Unmount {
        /// Where it is mounted.
        place: String,
        /// Whether its volume is gone: then it is detached at once.
        gone: bool,
    },
    /// The drive whose whole disk is `disk` let go.
    PowerOff {
        /// The disk's name: `sdb`.
        disk: String,
    },
}

/// The mounter's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Done.
    Done,
    /// Mounted, here.
    Mounted(String),
    /// Refused, for this reason.
    Refused(String),
}

/// Why a record was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is empty.
    #[error("the record is empty")]
    Empty,
    /// Its kind byte is no kind's.
    #[error("the record's kind {0} is none")]
    Kind(u8),
    /// It ends inside a field.
    #[error("the record ends inside a field")]
    Short,
    /// Bytes follow its last field.
    #[error("bytes follow the record's last field")]
    Long,
    /// A flag is neither 0 nor 1.
    #[error("a flag is {0}, neither 0 nor 1")]
    Flag(u8),
    /// A text is longer than its bound.
    #[error("a text of {0} bytes is longer than its bound")]
    TooLong(usize),
    /// A text is not UTF-8, or holds a NUL.
    #[error("a text is not UTF-8 without a NUL")]
    Text,
}

/// What reads a record's fields in turn.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], Error> {
        if self.0.len() < count {
            return Err(Error::Short);
        }
        let (taken, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(taken)
    }

    fn number(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn flag(&mut self) -> Result<bool, Error> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(Error::Flag(other)),
        }
    }

    fn text(&mut self, longest: usize) -> Result<String, Error> {
        let length = self.take(2)?;
        let length = usize::from(u16::from_le_bytes([length[0], length[1]]));
        if length > longest {
            return Err(Error::TooLong(length));
        }
        let bytes = self.take(length)?;
        if bytes.contains(&0) {
            return Err(Error::Text);
        }
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| Error::Text)
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Long)
        }
    }
}

/// `text` written as a record's text: its length, cut to `longest`
/// bytes at a character's boundary, and its bytes.
fn write_text(record: &mut Vec<u8>, text: &str, longest: usize) {
    let mut end = text.len().min(longest);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text.as_bytes()[..end];
    // At most `LONGEST_PLACE` bytes, which two bytes hold.
    let length = u16::try_from(text.len()).unwrap_or(u16::MAX);
    record.extend_from_slice(&length.to_le_bytes());
    record.extend_from_slice(text);
}

impl Request {
    /// The record that asks it. A text longer than its bound is cut to it,
    /// which the mounter then finds no such name for.
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        let mut record = Vec::new();
        match self {
            Self::Mount {
                device,
                number,
                uuid,
                uid,
                gid,
                person,
                read_only,
            } => {
                record.push(1);
                write_text(&mut record, device, LONGEST);
                record.extend_from_slice(&number.0.to_le_bytes());
                record.extend_from_slice(&number.1.to_le_bytes());
                write_text(&mut record, uuid, LONGEST);
                record.extend_from_slice(&uid.to_le_bytes());
                record.extend_from_slice(&gid.to_le_bytes());
                write_text(&mut record, person, LONGEST);
                record.push(u8::from(*read_only));
            }
            Self::Unmount { place, gone } => {
                record.push(2);
                write_text(&mut record, place, LONGEST_PLACE);
                record.push(u8::from(*gone));
            }
            Self::PowerOff { disk } => {
                record.push(3);
                write_text(&mut record, disk, LONGEST);
            }
        }
        record
    }

    /// The request `record` asks.
    ///
    /// # Errors
    ///
    /// [`Error`] for a record the service never writes.
    pub fn read(record: &[u8]) -> Result<Self, Error> {
        let (&kind, rest) = record.split_first().ok_or(Error::Empty)?;
        let mut fields = Fields(rest);
        let request = match kind {
            1 => Self::Mount {
                device: fields.text(LONGEST)?,
                number: (fields.number()?, fields.number()?),
                uuid: fields.text(LONGEST)?,
                uid: fields.number()?,
                gid: fields.number()?,
                person: fields.text(LONGEST)?,
                read_only: fields.flag()?,
            },
            2 => Self::Unmount {
                place: fields.text(LONGEST_PLACE)?,
                gone: fields.flag()?,
            },
            3 => Self::PowerOff {
                disk: fields.text(LONGEST)?,
            },
            other => return Err(Error::Kind(other)),
        };
        fields.end()?;
        Ok(request)
    }
}

impl Answer {
    /// The record that answers it; a text longer than [`LONGEST_PLACE`]
    /// is cut to it.
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        let mut record = Vec::new();
        match self {
            Self::Done => record.push(0),
            Self::Mounted(place) => {
                record.push(1);
                write_text(&mut record, place, LONGEST_PLACE);
            }
            Self::Refused(why) => {
                record.push(2);
                write_text(&mut record, why, LONGEST_PLACE);
            }
        }
        record
    }

    /// The answer `record` gives.
    ///
    /// # Errors
    ///
    /// [`Error`] for a record the mounter never writes.
    pub fn read(record: &[u8]) -> Result<Self, Error> {
        let (&kind, rest) = record.split_first().ok_or(Error::Empty)?;
        let mut fields = Fields(rest);
        let answer = match kind {
            0 => Self::Done,
            1 => Self::Mounted(fields.text(LONGEST_PLACE)?),
            2 => Self::Refused(fields.text(LONGEST_PLACE)?),
            other => return Err(Error::Kind(other)),
        };
        fields.end()?;
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Answer, Error, LONGEST, LONGEST_PLACE, Request};

    /// Verifies: REQ-PERIPHERAL-138. Technique: partition. Oracle: specification.
    /// Each kind of request and answer written and read back; the record's
    /// form as this module's documentation gives it, byte by byte for one.
    #[test]
    fn every_request_and_answer_is_read_back_as_written() {
        let mount = Request::Mount {
            device: "sdb1".to_owned(),
            number: (8, 17),
            uuid: "1A2B-3C4D".to_owned(),
            uid: 1000,
            gid: 1001,
            person: "anna".to_owned(),
            read_only: true,
        };
        assert_eq!(
            mount.encoded(),
            [
                &[1, 4, 0][..],
                b"sdb1",
                &[8, 0, 0, 0, 17, 0, 0, 0, 9, 0],
                b"1A2B-3C4D",
                &[0xe8, 3, 0, 0, 0xe9, 3, 0, 0, 4, 0],
                b"anna",
                &[1],
            ]
            .concat()
        );
        for request in [
            mount,
            Request::Mount {
                device: "sdc1".to_owned(),
                number: (8, 33),
                uuid: String::new(),
                uid: 1000,
                gid: 1000,
                person: "anna".to_owned(),
                read_only: false,
            },
            Request::Unmount {
                place: "/run/media/anna/FOTOS".to_owned(),
                gone: true,
            },
            Request::Unmount {
                place: String::new(),
                gone: false,
            },
            Request::PowerOff {
                disk: "sdb".to_owned(),
            },
        ] {
            assert_eq!(Request::read(&request.encoded()), Ok(request));
        }
        for answer in [
            Answer::Done,
            Answer::Mounted("/run/media/anna/FOTOS".to_owned()),
            Answer::Refused("no".to_owned()),
        ] {
            assert_eq!(Answer::read(&answer.encoded()), Ok(answer));
        }
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// Every record the service and the mounter never write is refused: an
    /// empty one, an unknown kind, one cut short, one with bytes after its
    /// end, a flag of 2, a text past its bound, not UTF-8, or with a NUL.
    #[test]
    fn a_record_neither_side_writes_is_refused() {
        assert_eq!(Request::read(&[]), Err(Error::Empty));
        assert_eq!(Answer::read(&[]), Err(Error::Empty));
        assert_eq!(Request::read(&[9]), Err(Error::Kind(9)));
        assert_eq!(Answer::read(&[9]), Err(Error::Kind(9)));
        assert_eq!(Request::read(&[3, 4, 0, b's']), Err(Error::Short));
        assert_eq!(Request::read(&[3, 1]), Err(Error::Short));
        assert_eq!(Request::read(&[3, 0, 0, 0]), Err(Error::Long));
        assert_eq!(Answer::read(&[0, 0]), Err(Error::Long));
        assert_eq!(Request::read(&[2, 0, 0, 2]), Err(Error::Flag(2)));
        let long = u16::try_from(LONGEST + 1).expect("small");
        let mut record = vec![3];
        record.extend_from_slice(&long.to_le_bytes());
        record.resize(record.len() + LONGEST + 1, b'a');
        assert_eq!(Request::read(&record), Err(Error::TooLong(LONGEST + 1)));
        assert_eq!(Request::read(&[3, 1, 0, 0xff]), Err(Error::Text));
        assert_eq!(Request::read(&[3, 1, 0, 0]), Err(Error::Text));
        assert_eq!(
            Error::TooLong(256).to_string(),
            "a text of 256 bytes is longer than its bound"
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: boundary. Oracle: specification.
    /// A text past its bound is cut to it as it is written, at a
    /// character's boundary: a place of `LONGEST_PLACE` bytes passes whole,
    /// one longer is cut, and a name of 255 bytes ending inside a
    /// character loses that character.
    #[test]
    fn a_text_past_its_bound_is_cut_at_a_character() {
        let place = "p".repeat(LONGEST_PLACE);
        let whole = Request::Unmount {
            place: place.clone(),
            gone: false,
        };
        assert_eq!(Request::read(&whole.encoded()), Ok(whole));
        let longer = Request::Unmount {
            place: format!("{place}q"),
            gone: false,
        };
        assert_eq!(
            Request::read(&longer.encoded()),
            Ok(Request::Unmount { place, gone: false })
        );
        let name = format!("{}\u{e9}", "a".repeat(LONGEST - 1));
        assert_eq!(
            Request::read(&Request::PowerOff { disk: name }.encoded()),
            Ok(Request::PowerOff {
                disk: "a".repeat(LONGEST - 1)
            })
        );
    }

    fn text(longest: usize) -> impl Strategy<Value = String> {
        // Up to as many characters as the bound has bytes, cut back to the
        // bound: texts of every length up to it, its edge among them.
        proptest::collection::vec(
            any::<char>().prop_filter("no NUL", |c| *c != '\0'),
            0..=longest,
        )
        .prop_map(String::from_iter)
        .prop_map(move |mut text| {
            while text.len() > longest {
                text.pop();
            }
            text
        })
    }

    fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            (
                text(LONGEST),
                (any::<u32>(), any::<u32>()),
                text(LONGEST),
                any::<u32>(),
                any::<u32>(),
                text(LONGEST),
                any::<bool>()
            )
                .prop_map(|(device, number, uuid, uid, gid, person, read_only)| {
                    Request::Mount {
                        device,
                        number,
                        uuid,
                        uid,
                        gid,
                        person,
                        read_only,
                    }
                }),
            (text(LONGEST_PLACE), any::<bool>())
                .prop_map(|(place, gone)| Request::Unmount { place, gone }),
            text(LONGEST).prop_map(|disk| Request::PowerOff { disk }),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-138. Technique: property. Oracle: invariant.
        /// Every request within its bounds is read back as written (§7:
        /// every parser boundary); the afl target is
        /// `fuzz/targets/read_media_request.rs`.
        #[test]
        fn every_request_within_its_bounds_reads_back(request in request()) {
            prop_assert_eq!(Request::read(&request.encoded()), Ok(request));
        }

        /// Verifies: REQ-PERIPHERAL-138. Technique: property. Oracle: invariant.
        /// Any bytes read as a request are refused or read as one that is
        /// written back as those bytes.
        #[test]
        fn any_bytes_read_as_a_request_write_back_as_themselves(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            if let Ok(request) = Request::read(&bytes) {
                prop_assert_eq!(request.encoded(), bytes);
            }
        }
    }
}
