// SPDX-License-Identifier: Apache-2.0

//! One copy of a record, as it lies in its region (REQ-BOOT-248): a head --
//! the format's magic, the ESP's partition GUID, the generation, the
//! anchor's count and the body's length -- the body of entries, the
//! checksum and the tag.
//!
//! | Bytes | Field |
//! | --- | --- |
//! | 0..16 | [`MAGIC`] |
//! | 16..32 | the ESP's unique partition GUID, as its GPT entry holds it |
//! | 32..40 | the generation |
//! | 40 | 1 where the copy is anchored, 0 where not |
//! | 41..49 | the anchor's count, 0 where not anchored |
//! | 49..53 | the body's length, `n` |
//! | 53..53+n | the body: the entries ([`crate::record::Record`]) |
//! | then 32 | the checksum: SHA-256 of every byte before it |
//! | then 32 | the tag: HMAC-SHA-256 of the same bytes under the record's key |
//!
//! Numbers are little-endian, as FAT's. The checksum and the tag cover the
//! same bytes, the head among them: the checksum holds against an accident
//! before the vault opens -- PID 1 hashes by the kernel and holds no key --,
//! the tag against a forgery after it, under a key only the vault derives.
//! Neither is computed here, so that this crate links no cryptography:
//! a reader hashes [`Parsed::message`] and hands the digest to
//! [`Parsed::checked`]; a writer hashes and tags [`Message::bytes`] and
//! hands both to [`Message::sealed`].

use crate::entry::SHA256;
use crate::record::{Record, Unrecorded};
use crate::region::MOST;

/// The format's magic: what names a copy of a machine record, and nothing
/// more (no format number, D-20261223-0809).
pub const MAGIC: [u8; 16] = *b"atomos record\n\0\0";

/// The head's length: the bytes before the body.
pub const HEAD: usize = 53;

/// The length of the tag: HMAC-SHA-256's.
pub const TAG: usize = 32;

/// A copy's head, as written and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// The unique partition GUID of the ESP the copy lies on, as its GPT
    /// entry holds it: a copy found on another is none of this one's.
    pub partition: [u8; 16],
    /// Its generation: one above the newest the writer trusted.
    pub generation: u64,
    /// The count its write asked of the record's counter in the TPM, as
    /// `atomos_ledger::anchor::kept` gave it; none where nothing was
    /// anchored.
    pub anchored: Option<u64>,
}

atomos_error::error! {
    /// Why a region holds no copy, or none of this ESP's.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// No copy was ever written there, or it was wiped: no magic.
        #[error("it holds no machine record")]
        Absent,
        /// The region is shorter than a copy's head.
        #[error("its {length} bytes are shorter than a copy's head")]
        Short {
            /// The region's length.
            length: usize,
        },
        /// The copy is another ESP's.
        #[error(
            "it is the copy of another ESP, {}",
            atomos_hexadecimal::encode(partition)
        )]
        Elsewhere {
            /// The partition GUID it names.
            partition: [u8; 16],
        },
        /// The anchor's flag is neither of its two, or a count stands beside
        /// "not anchored".
        #[error("its anchor is flagged {flag} with the count {count}")]
        Anchor {
            /// The flag.
            flag: u8,
            /// The count beside it.
            count: u64,
        },
        /// The body's length runs past the region or past a copy's bound.
        #[error(
            "its body of {length} bytes runs past its region or the {} bytes a copy holds at most",
            MOST
        )]
        Long {
            /// The body's length, as the head says it.
            length: u32,
        },
        /// The checksum does not hold: an accident, or a forgery.
        #[error("its checksum does not hold")]
        Checksum,
        /// Its body is no record.
        #[error("its body is no record")]
        Entries(#[source] Unrecorded),
    }
}

/// A copy whose head was read and held to its region, before its checksum
/// is: what a reader hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// Its head.
    header: Header,
    /// Its head and body: what the checksum and the tag cover.
    message: &'a [u8],
    /// The checksum it holds.
    checksum: [u8; SHA256],
    /// The tag it holds.
    tag: [u8; TAG],
}

impl<'a> Parsed<'a> {
    /// The copy `region` holds, which lies on the ESP `partition`.
    ///
    /// # Errors
    ///
    /// [`Unread`]: no copy, a copy of another ESP, a head out of its form,
    /// or a body past the region.
    pub fn read(region: &'a [u8], partition: [u8; 16]) -> Result<Self, Unread> {
        let head = region.get(..HEAD).ok_or(Unread::Short {
            length: region.len(),
        })?;
        let field = |range: std::ops::Range<usize>| &head[range];
        if field(0..16) != MAGIC {
            return Err(Unread::Absent);
        }
        let mut named = [0; 16];
        named.copy_from_slice(field(16..32));
        if named != partition {
            return Err(Unread::Elsewhere { partition: named });
        }
        let number = |range| {
            let mut bytes = [0; 8];
            bytes.copy_from_slice(field(range));
            u64::from_le_bytes(bytes)
        };
        let generation = number(32..40);
        let count = number(41..49);
        let anchored = match (head[40], count) {
            (0, 0) => None,
            (1, count) => Some(count),
            (flag, count) => return Err(Unread::Anchor { flag, count }),
        };
        let length = u32::from_le_bytes([head[49], head[50], head[51], head[52]]);
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| HEAD.checked_add(length))
            .filter(|end| end + SHA256 + TAG <= region.len())
            .filter(|end| u64::try_from(end + SHA256 + TAG).is_ok_and(|total| total <= MOST))
            .ok_or(Unread::Long { length })?;
        let mut checksum = [0; SHA256];
        checksum.copy_from_slice(&region[end..end + SHA256]);
        let mut tag = [0; TAG];
        tag.copy_from_slice(&region[end + SHA256..end + SHA256 + TAG]);
        Ok(Self {
            header: Header {
                partition,
                generation,
                anchored,
            },
            message: &region[..end],
            checksum,
            tag,
        })
    }

    /// Its head.
    #[must_use]
    pub fn header(&self) -> Header {
        self.header
    }

    /// The bytes its checksum covers, which the reader hashes.
    #[must_use]
    pub fn message(&self) -> &'a [u8] {
        self.message
    }

    /// The copy, where `sha256` -- the SHA-256 of [`Self::message`] --
    /// is its checksum and its body a record.
    ///
    /// # Errors
    ///
    /// [`Unread::Checksum`], where the checksum does not hold;
    /// [`Unread::Entries`], where the body is no record.
    pub fn checked(self, sha256: [u8; SHA256]) -> Result<Checked, Unread> {
        if sha256 != self.checksum {
            return Err(Unread::Checksum);
        }
        let record = Record::read(&self.message[HEAD..]).map_err(Unread::Entries)?;
        Ok(Checked {
            header: self.header,
            record,
            message: self.message.to_vec(),
            tag: self.tag,
        })
    }
}

/// A copy whose checksum holds: what a reader before the vault may use, and
/// a reader after it holds to its tag and its anchor ([`crate::chosen`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Its head.
    header: Header,
    /// Its entries.
    record: Record,
    /// Its head and body, which its tag covers.
    message: Vec<u8>,
    /// Its tag.
    tag: [u8; TAG],
}

impl Checked {
    /// Its head.
    #[must_use]
    pub fn header(&self) -> Header {
        self.header
    }

    /// Its entries.
    #[must_use]
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// The bytes its tag covers.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Its tag, which the holder of the record's key verifies over
    /// [`Self::message`].
    #[must_use]
    pub fn tag(&self) -> &[u8; TAG] {
        &self.tag
    }
}

atomos_error::error! {
    /// A record and its head too long for a copy's room.
    #[error("a copy of {length} bytes is longer than the {most} a region holds")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Long {
        /// The copy's length.
        pub length: usize,
        /// The most a copy holds.
        pub most: u64,
    }
}

/// A copy's head and body as a writer has them, before it hashes and tags
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The head and body.
    bytes: Vec<u8>,
}

impl Message {
    /// The head `header` and the body of `record`.
    ///
    /// # Errors
    ///
    /// [`Long`], where the copy -- head, body, checksum and tag -- is longer
    /// than a region holds.
    pub fn of(header: &Header, record: &Record) -> Result<Self, Long> {
        let body = record.body();
        let length = HEAD + body.len() + SHA256 + TAG;
        let fits = u64::try_from(length).is_ok_and(|length| length <= MOST);
        let Some(said) = u32::try_from(body.len()).ok().filter(|_| fits) else {
            return Err(Long { length, most: MOST });
        };
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&header.partition);
        bytes.extend_from_slice(&header.generation.to_le_bytes());
        bytes.push(u8::from(header.anchored.is_some()));
        bytes.extend_from_slice(&header.anchored.unwrap_or(0).to_le_bytes());
        bytes.extend_from_slice(&said.to_le_bytes());
        bytes.extend_from_slice(&body);
        Ok(Self { bytes })
    }

    /// The bytes the checksum and the tag cover.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The copy as it is written into its region: the message, `sha256` --
    /// its SHA-256 -- and `tag` -- its HMAC-SHA-256 under the record's key.
    #[must_use]
    pub fn sealed(self, sha256: [u8; SHA256], tag: [u8; TAG]) -> Vec<u8> {
        let mut bytes = self.bytes;
        bytes.extend_from_slice(&sha256);
        bytes.extend_from_slice(&tag);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::{HEAD, Header, Long, MAGIC, Message, Parsed, TAG, Unread};
    use crate::entry::{Entry, File};
    use crate::record::Record;
    use crate::region::MOST;

    /// SHA-256, from the one cryptography library: the oracle a test hashes
    /// by, independent of this crate's code.
    fn sha256(message: &[u8]) -> [u8; 32] {
        atomos_cryptography::digest::content(message)
    }

    /// A partition's GUID.
    const ESP: [u8; 16] = [0xA5; 16];

    /// A record of a machine's ID.
    fn record() -> Record {
        let mut record = Record::new();
        record
            .put(Entry::File(
                File::MachineId,
                b"0123456789abcdef0123456789abcdef\n".to_vec(),
            ))
            .expect("put");
        record
    }

    /// The copy of `record` under `header`, in a region of copy A's room.
    fn region(header: &Header, record: &Record) -> Vec<u8> {
        let message = Message::of(header, record).expect("fits");
        let digest = sha256(message.bytes());
        let mut region = message.sealed(digest, [0x7A; TAG]);
        region.resize(usize::try_from(MOST).expect("a region"), 0);
        region
    }

    /// Verifies: REQ-BOOT-248. Technique: partition. Oracle: specification
    /// (the module's table) and FIPS 180-4's SHA-256 (the cryptography
    /// library).
    #[test]
    fn a_copy_reads_back_as_its_head_its_record_and_its_tag() {
        for anchored in [None, Some(0), Some(41)] {
            let header = Header {
                partition: ESP,
                generation: 7,
                anchored,
            };
            let region = region(&header, &record());
            let parsed = Parsed::read(&region, ESP).expect("parsed");
            assert_eq!(parsed.header(), header);
            let checked = parsed.checked(sha256(parsed.message())).expect("checked");
            assert_eq!(checked.header(), header);
            assert_eq!(checked.record(), &record());
            assert_eq!(checked.tag(), &[0x7A; TAG]);
            assert_eq!(checked.message(), parsed.message());
            // The table's fields, at their places.
            assert_eq!(region[..16], MAGIC);
            assert_eq!(region[16..32], ESP);
            assert_eq!(region[32..40], 7_u64.to_le_bytes());
            assert_eq!(region[40], u8::from(anchored.is_some()));
            assert_eq!(region[41..49], anchored.unwrap_or(0).to_le_bytes());
            let body = u32::from_le_bytes([region[49], region[50], region[51], region[52]]);
            let end = HEAD + usize::try_from(body).expect("a length");
            assert_eq!(region[end..end + 32], sha256(&region[..end]));
        }
    }

    /// Verifies: REQ-BOOT-248, REQ-BOOT-247. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn a_region_wiped_short_or_of_another_esp_holds_no_copy_of_this_one() {
        assert_eq!(Parsed::read(&vec![0; 4096], ESP), Err(Unread::Absent));
        assert_eq!(Parsed::read(&MAGIC, ESP), Err(Unread::Short { length: 16 }));
        let header = Header {
            partition: [0x11; 16],
            generation: 1,
            anchored: None,
        };
        let region = region(&header, &record());
        let elsewhere = Parsed::read(&region, ESP).expect_err("elsewhere");
        assert_eq!(
            elsewhere,
            Unread::Elsewhere {
                partition: [0x11; 16]
            }
        );
        assert_eq!(
            elsewhere.to_string(),
            "it is the copy of another ESP, 11111111111111111111111111111111"
        );
        assert_eq!(Unread::Absent.to_string(), "it holds no machine record");
        // A GUID named by its bytes in their order on the disk, each its two
        // digits: the EFI System Partition's type, C12A7328-F81F-11D2-BA4B-
        // 00A0C93EC93B, as GPT lays it (UEFI 2.10 §5.3.3).
        assert_eq!(
            Unread::Elsewhere {
                partition: [
                    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9,
                    0x3e, 0xc9, 0x3b,
                ],
            }
            .to_string(),
            "it is the copy of another ESP, 28732ac11ff8d211ba4b00a0c93ec93b"
        );
    }

    /// Verifies: REQ-BOOT-248. Technique: partition. Oracle: specification.
    #[test]
    fn a_head_out_of_its_form_or_a_body_past_its_region_is_no_copy() {
        let header = Header {
            partition: ESP,
            generation: 1,
            anchored: None,
        };
        let whole = region(&header, &record());
        // An anchor flagged 2, or a count beside "not anchored".
        let mut flagged = whole.clone();
        flagged[40] = 2;
        assert_eq!(
            Parsed::read(&flagged, ESP),
            Err(Unread::Anchor { flag: 2, count: 0 })
        );
        let mut counted = whole.clone();
        counted[41] = 3;
        assert_eq!(
            Parsed::read(&counted, ESP),
            Err(Unread::Anchor { flag: 0, count: 3 })
        );
        // A body that runs past the region, and one past a copy's bound in
        // a region longer than one.
        let body = u32::from_le_bytes([whole[49], whole[50], whole[51], whole[52]]);
        let end = HEAD + usize::try_from(body).expect("a length") + 64;
        assert!(Parsed::read(&whole[..end], ESP).is_ok());
        assert_eq!(
            Parsed::read(&whole[..end - 1], ESP),
            Err(Unread::Long { length: body })
        );
        let mut long = whole.clone();
        let past = u32::try_from(MOST).expect("small") - 53 - 64 + 1;
        long[49..53].copy_from_slice(&past.to_le_bytes());
        long.resize(8 << 20, 0);
        assert_eq!(Parsed::read(&long, ESP), Err(Unread::Long { length: past }));
        let mut most = long;
        most[49..53].copy_from_slice(&(past - 1).to_le_bytes());
        assert!(Parsed::read(&most, ESP).is_ok());
    }

    /// Verifies: REQ-BOOT-248. Technique: partition (every byte of the
    /// message flipped). Oracle: FIPS 180-4's SHA-256.
    #[test]
    fn a_copy_whose_checksum_does_not_hold_is_none() {
        let header = Header {
            partition: ESP,
            generation: 3,
            anchored: Some(2),
        };
        let whole = region(&header, &record());
        let parsed = Parsed::read(&whole, ESP).expect("parsed");
        let length = parsed.message().len();
        for at in 53..length + 32 {
            let mut flipped = whole.clone();
            flipped[at] ^= 0x01;
            let parsed = Parsed::read(&flipped, ESP).expect("the head is whole");
            assert_eq!(
                parsed.checked(sha256(parsed.message())),
                Err(Unread::Checksum),
                "byte {at}"
            );
        }
        // A body whose checksum holds and which is no record.
        let mut message = whole[..53].to_vec();
        message[49..53].copy_from_slice(&3_u32.to_le_bytes());
        message.extend_from_slice(&[1, 0, 9]);
        let digest = sha256(&message);
        let mut bad = message;
        bad.extend_from_slice(&digest);
        bad.extend_from_slice(&[0; 32]);
        let parsed = Parsed::read(&bad, ESP).expect("parsed");
        let refused = parsed.checked(digest).expect_err("no record");
        assert!(matches!(refused, Unread::Entries(_)));
        assert_eq!(refused.to_string(), "its body is no record");
    }

    /// Verifies: REQ-BOOT-253. Technique: boundary. Oracle: specification.
    #[test]
    fn a_record_longer_than_a_region_is_not_written() {
        let header = Header {
            partition: ESP,
            generation: 1,
            anchored: None,
        };
        let mut record = Record::new();
        for file in File::ALL {
            record
                .put(Entry::File(file, vec![0; file.most()]))
                .expect("put");
        }
        // Eleven files at their bounds hold 1.6 MiB: one copy.
        assert!(Message::of(&header, &record).is_ok());
        // Entries of a kind not known pass a write unchanged (REQ-BOOT-252),
        // and count to the copy's length too.
        let mut entries = record.entries().to_vec();
        entries.extend((0x8000..0x8040_u16).map(|kind| {
            Entry::Unknown(crate::entry::Unknown {
                kind,
                bytes: vec![0; 40 << 10],
            })
        }));
        let unknown = Record::of(entries).expect("a record");
        let refused = Message::of(&header, &unknown).expect_err("long");
        assert_eq!(refused.most, MOST);
        assert!(refused.length > usize::try_from(MOST).expect("small"));
        assert_eq!(
            Long { length: 5, most: 4 }.to_string(),
            "a copy of 5 bytes is longer than the 4 a region holds"
        );
    }

    /// Verifies: REQ-BOOT-248. Technique: partition (every refusal).
    /// Oracle: specification (each says why the region holds no copy).
    #[test]
    fn every_refusal_of_a_region_says_why_it_holds_no_copy() {
        for (refused, said) in [
            (
                Unread::Short { length: 9 },
                "its 9 bytes are shorter than a copy's head",
            ),
            (
                Unread::Anchor { flag: 2, count: 5 },
                "its anchor is flagged 2 with the count 5",
            ),
            (
                Unread::Long { length: 77 },
                "its body of 77 bytes runs past its region or the 3932160 bytes a copy holds \
                 at most",
            ),
            (Unread::Checksum, "its checksum does not hold"),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }
}
