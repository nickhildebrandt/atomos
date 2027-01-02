// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What the reader of requests asks the key's holder and what the holder
//! answers, as records, where the two are processes apart
//! (`atomos-s3-keys` carries them on a `SOCK_SEQPACKET` socket): a request
//! and its answer, each a record of its own, its first byte the seam's
//! version. The crate does no input or output; it writes and reads the
//! records alone.
//!
//! **Typed operations only**, in atomos-signer's form (its `protocol`
//! module): a request names one of the two operations the seam has and
//! carries the fields that operation takes -- a [`Claim`]'s parts --, and
//! the holder builds the string to sign itself ([`super::string_to_sign`]).
//! No request asks for a key, a derivation or a signature of bytes, and no
//! answer carries one: the holder answers a [`Verdict`], or refuses.
//!
//! **One table of operations** ([`Operation`]): each operation's byte and
//! its word are written once, in `Operation::row`, and never given to
//! another operation -- not even after the one they named is gone, so
//! that an old reader's request is never read as a new operation's. A gone
//! row moves to [`RETIRED_OPERATIONS`], which the table is held clear of.
//! It is the seam's own table: the holder of S3's keys is no signer of
//! atomos-signer's purposes.
//!
//! | Byte | Operation | What is claimed over |
//! |---|---|---|
//! | 1 | `request` | a request's own string to sign |
//! | 2 | `chain-step` | a link of an `aws-chunked` body's chain: a chunk, or its trailer |
//!
//! The layout, every variable field a two-byte big-endian length and its
//! bytes:
//!
//! | Record | Fields |
//! |---|---|
//! | request | version (1), operation (1), the credential (as `SigV4` writes it, `<access key>/<YYYYMMDD>/<region>/<service>/aws4_request`), the time (16: `YYYYMMDDTHHMMSSZ`), the operation's fields, the signature claimed (32) |
//! | `request` | the canonical request's SHA-256 (32) |
//! | `chain-step` | the link (1: 0 a chunk, 1 the trailer), the signature before it (32), the chunk's or the trailer's SHA-256 (32) |
//! | answer | version (1), the verdict (1: 0 holds, 1 differs, 2 no such access key, 3 refused), and for a refusal why (UTF-8) |

use super::credential::{LONGEST_ACCESS_KEY, LONGEST_NAME, TERMINATOR};
use super::{AmzDate, Claim, Credential, DIGEST, SIGNATURE, Signature, Signed, Verdict};

/// The seam's version, the first byte of every record.
pub const VERSION: u8 = 1;

/// The longest record either side reads: the longest request -- a
/// `chain-step` whose credential is the longest one [`Credential::read`]
/// takes, an access key of 128 bytes and a region and a service of 32
/// each -- is 333 bytes, and an answer's reason is bounded to fit.
pub const LONGEST: usize = 512;

/// The longest reason a refusal carries: the rest of an answer's record.
const LONGEST_REASON: usize = LONGEST - 4;

/// The longest credential a request carries: an access key of 128 bytes,
/// a day of 8, a region and a service of 32 each, `aws4_request`, and the
/// four slashes between them -- 216 bytes.
const LONGEST_CREDENTIAL: usize = LONGEST_ACCESS_KEY + 8 + 2 * LONGEST_NAME + TERMINATOR.len() + 4;

/// The longest request: its version, its operation, its credential and
/// the credential's length, its time, the longest operation's fields and
/// the signature claimed.
const LONGEST_REQUEST: usize =
    2 + 2 + LONGEST_CREDENTIAL + TIME + 1 + SIGNATURE + DIGEST + SIGNATURE;

/// The length of a request's time, `YYYYMMDDTHHMMSSZ`.
const TIME: usize = 16;

/// Every request the seam carries fits the longest record.
const _: () = assert!(LONGEST_REQUEST <= LONGEST);

/// An operation of the seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// A request's own signature judged.
    Request,
    /// A link of an `aws-chunked` body's chain judged: a chunk's
    /// signature, or its trailer's.
    ChainStep,
}

impl Operation {
    /// Every operation, in the order of their bytes.
    pub const ALL: [Self; 2] = [Self::Request, Self::ChainStep];

    /// Its row of the one table: its byte on the socket and its word. A
    /// byte or a word written here is never given to another operation,
    /// also after this one is gone.
    const fn row(self) -> (u8, &'static str) {
        match self {
            Self::Request => (1, "request"),
            Self::ChainStep => (2, "chain-step"),
        }
    }

    /// Its byte on the socket.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self.row().0
    }

    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.row().1
    }

    /// The operation a claim over `over` is asked by.
    #[must_use]
    pub const fn of(over: &Signed) -> Self {
        match over {
            Signed::Request { .. } => Self::Request,
            Signed::Chunk { .. } | Signed::Trailer { .. } => Self::ChainStep,
        }
    }
}

/// The rows of the operations that are gone, each its byte and its word:
/// never given to an operation again. None is gone yet.
pub const RETIRED_OPERATIONS: &[(u8, &str)] = &[];

/// A link's byte in a `chain-step` request: a chunk's.
const CHUNK: u8 = 0;

/// A link's byte in a `chain-step` request: the trailer's.
const TRAILER: u8 = 1;

/// An answer's byte for the verdict [`Verdict::Holds`].
const HOLDS: u8 = 0;
/// The verdict [`Verdict::Differs`].
const DIFFERS: u8 = 1;
/// The verdict [`Verdict::UnknownAccessKey`].
const UNKNOWN: u8 = 2;
/// A refusal.
const REFUSED: u8 = 3;

/// What the holder answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Its verdict.
    Judged(Verdict),
    /// It refused, and why: a request that is no record of the seam, or
    /// one it could give no verdict on.
    Refused(String),
}

impl Claim {
    /// The record it is asked in: total, as every part of a claim is one
    /// the record carries (a credential [`Credential::read`] took is at
    /// most [`LONGEST`]'s share).
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        let credential = self.credential.to_string();
        let mut record = Vec::with_capacity(LONGEST_REQUEST);
        record.extend_from_slice(&[VERSION, Operation::of(&self.over).byte()]);
        // A credential is at most LONGEST_CREDENTIAL bytes: its length is
        // a u16's.
        record.extend_from_slice(
            &u16::try_from(credential.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        record.extend_from_slice(credential.as_bytes());
        record.extend_from_slice(self.date.to_string().as_bytes());
        match &self.over {
            Signed::Request { canonical } => record.extend_from_slice(canonical),
            Signed::Chunk { previous, chunk } => {
                record.push(CHUNK);
                record.extend_from_slice(previous.bytes());
                record.extend_from_slice(chunk);
            }
            Signed::Trailer { previous, trailer } => {
                record.push(TRAILER);
                record.extend_from_slice(previous.bytes());
                record.extend_from_slice(trailer);
            }
        }
        record.extend_from_slice(self.signature.bytes());
        record
    }

    /// The claim `record` asks, and nothing else.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming what is wrong.
    pub fn read(record: &[u8]) -> Result<Self, Unread> {
        let mut at = Reader::new(record)?;
        let byte = at.byte()?;
        let operation = Operation::ALL
            .into_iter()
            .find(|operation| operation.byte() == byte)
            .ok_or(Unread::Operation(byte))?;
        let credential = at.field(LONGEST_CREDENTIAL)?;
        let credential = std::str::from_utf8(credential)
            .ok()
            .and_then(|text| Credential::read(text).ok())
            .ok_or(Unread::Credential)?;
        let date = AmzDate::read(at.take(TIME)?).map_err(|_| Unread::Date)?;
        let over = match operation {
            Operation::Request => Signed::Request {
                canonical: at.array()?,
            },
            Operation::ChainStep => {
                let link = at.byte()?;
                let previous = Signature::of_bytes(at.array()?);
                let digest = at.array()?;
                match link {
                    CHUNK => Signed::Chunk {
                        previous,
                        chunk: digest,
                    },
                    TRAILER => Signed::Trailer {
                        previous,
                        trailer: digest,
                    },
                    other => return Err(Unread::Link(other)),
                }
            }
        };
        let signature = Signature::of_bytes(at.array()?);
        at.end()?;
        Ok(Self {
            credential,
            date,
            over,
            signature,
        })
    }
}

impl Answer {
    /// The record it is sent as: total, a reason longer than its field
    /// shortened at a character's boundary, never lost whole.
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        match self {
            Self::Judged(Verdict::Holds) => vec![VERSION, HOLDS],
            Self::Judged(Verdict::Differs) => vec![VERSION, DIFFERS],
            Self::Judged(Verdict::UnknownAccessKey) => vec![VERSION, UNKNOWN],
            Self::Refused(why) => {
                let said = &why.as_bytes()[..why.floor_char_boundary(LONGEST_REASON)];
                let mut record = vec![VERSION, REFUSED];
                // At most LONGEST_REASON bytes: its length is a u16's.
                record.extend_from_slice(&u16::try_from(said.len()).unwrap_or(0).to_be_bytes());
                record.extend_from_slice(said);
                record
            }
        }
    }

    /// The answer `record` holds, and nothing else.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming what is wrong.
    pub fn read(record: &[u8]) -> Result<Self, Unread> {
        let mut at = Reader::new(record)?;
        let answer = match at.byte()? {
            HOLDS => Self::Judged(Verdict::Holds),
            DIFFERS => Self::Judged(Verdict::Differs),
            UNKNOWN => Self::Judged(Verdict::UnknownAccessKey),
            REFUSED => Self::Refused(
                String::from_utf8(at.field(LONGEST_REASON)?.to_vec())
                    .map_err(|_| Unread::Reason)?,
            ),
            other => return Err(Unread::Verdict(other)),
        };
        at.end()?;
        Ok(answer)
    }
}

/// Why a record is not one of the seam's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// It is longer than any record.
    #[error("a record of {0} bytes, more than the {LONGEST} any is")]
    Long(usize),
    /// Its version is another.
    #[error("a record of the seam's version {0}, not {VERSION}")]
    Version(u8),
    /// It ends before its fields do.
    #[error("a record that ends before its fields do")]
    Short,
    /// Bytes follow its last field.
    #[error("{0} bytes after a record's last field")]
    Trailing(usize),
    /// It names no operation of the seam's: `request` (1) and
    /// `chain-step` (2) are its two.
    #[error("no operation of the seam is named by {0}; its two are request (1) and chain-step (2)")]
    Operation(u8),
    /// A field is longer than it may be.
    #[error("a field of {length} bytes, more than the {largest} it may be")]
    Field {
        /// Its length.
        length: usize,
        /// The most it may be.
        largest: usize,
    },
    /// Its credential is none `SigV4` writes.
    #[error("a credential that is none SigV4 writes")]
    Credential,
    /// Its time is none `SigV4` writes.
    #[error("a time that is none SigV4 writes")]
    Date,
    /// A link that is neither a chunk nor the trailer.
    #[error("a link marked {0}, neither a chunk (0) nor the trailer (1)")]
    Link(u8),
    /// An answer of no verdict and no refusal.
    #[error("an answer marked {0}, no verdict (0 to 2) and no refusal (3)")]
    Verdict(u8),
    /// A refusal whose reason is not UTF-8.
    #[error("a refusal whose reason is not UTF-8")]
    Reason,
}

/// A record read from the front, each field where the one before ended.
struct Reader<'r> {
    /// The record.
    bytes: &'r [u8],
    /// Where the next field begins.
    at: usize,
}

impl<'r> Reader<'r> {
    /// `record`, its size and version held to the seam's.
    fn new(record: &'r [u8]) -> Result<Self, Unread> {
        if record.len() > LONGEST {
            return Err(Unread::Long(record.len()));
        }
        let mut reader = Self {
            bytes: record,
            at: 0,
        };
        match reader.byte()? {
            VERSION => Ok(reader),
            other => Err(Unread::Version(other)),
        }
    }

    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'r [u8], Unread> {
        let end = self.at.checked_add(length).ok_or(Unread::Short)?;
        let taken = self.bytes.get(self.at..end).ok_or(Unread::Short)?;
        self.at = end;
        Ok(taken)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Unread> {
        Ok(self.array::<1>()?[0])
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Unread> {
        let mut array = [0_u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// The next variable field, at most `largest` long.
    fn field(&mut self, largest: usize) -> Result<&'r [u8], Unread> {
        let length = usize::from(u16::from_be_bytes(self.array()?));
        if length > largest {
            return Err(Unread::Field { length, largest });
        }
        self.take(length)
    }

    /// The record's end, where nothing follows the last field.
    fn end(&self) -> Result<(), Unread> {
        match self.bytes.len() - self.at {
            0 => Ok(()),
            trailing => Err(Unread::Trailing(trailing)),
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{Answer, LONGEST, Operation, RETIRED_OPERATIONS, Unread};
    use crate::signature::{AmzDate, Claim, Credential, Signature, Signed, Verdict};

    /// A claim of a credential of no account, at AWS's examples' time,
    /// over `over`.
    fn claim(over: Signed) -> Claim {
        Claim {
            credential: Credential::read("AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request")
                .expect("a credential"),
            date: AmzDate::read(b"20130524T000000Z").expect("a date"),
            over,
            signature: Signature::of_bytes([9; 32]),
        }
    }

    #[test]
    fn each_operation_has_its_byte_and_word_once_and_no_gone_one_s() {
        // Oracle: specification (the seam's table; REQ-TPM-30's rule of
        // atomos-signer's table, held here alike).
        let table: Vec<(u8, &str)> = Operation::ALL
            .iter()
            .map(|operation| (operation.byte(), operation.word()))
            .collect();
        assert_eq!(table, [(1, "request"), (2, "chain-step")]);
        for operation in Operation::ALL {
            assert!(
                !RETIRED_OPERATIONS
                    .iter()
                    .any(|&(byte, word)| byte == operation.byte() || word == operation.word()),
                "{} has a gone operation's byte or word",
                operation.word()
            );
        }
        assert_eq!(
            Operation::of(&Signed::Request { canonical: [0; 32] }),
            Operation::Request
        );
    }

    #[test]
    fn a_claim_is_written_as_the_layout_says() {
        // Oracle: specification (the layout's table): a request's record
        // and a chunk's, byte for byte.
        let request = claim(Signed::Request { canonical: [3; 32] }).encoded();
        let credential = b"AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request";
        let mut expected = vec![1, 1, 0, u8::try_from(credential.len()).expect("short")];
        expected.extend_from_slice(credential);
        expected.extend_from_slice(b"20130524T000000Z");
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(&[9; 32]);
        assert_eq!(request, expected);
        let chunk = claim(Signed::Chunk {
            previous: Signature::of_bytes([4; 32]),
            chunk: [5; 32],
        })
        .encoded();
        assert_eq!(chunk[1], 2);
        let fields = &chunk[4 + credential.len() + 16..];
        assert_eq!(fields[0], 0);
        assert_eq!(&fields[1..33], &[4; 32]);
        assert_eq!(&fields[33..65], &[5; 32]);
        assert_eq!(&fields[65..], &[9; 32]);
        let trailer = claim(Signed::Trailer {
            previous: Signature::of_bytes([4; 32]),
            trailer: [5; 32],
        })
        .encoded();
        assert_eq!(trailer[4 + credential.len() + 16], 1);
        assert_eq!(Answer::Judged(Verdict::Holds).encoded(), [1, 0]);
        assert_eq!(Answer::Judged(Verdict::Differs).encoded(), [1, 1]);
        assert_eq!(Answer::Judged(Verdict::UnknownAccessKey).encoded(), [1, 2]);
        assert_eq!(
            Answer::Refused("no".to_owned()).encoded(),
            [1, 3, 0, 2, b'n', b'o']
        );
    }

    #[test]
    fn a_request_of_no_operation_of_the_seam_is_refused_by_name() {
        // Partition: each byte no operation has, below, between and above
        // the table's -- among them a key's derivation or a signature asked
        // for, which no operation is.
        let mut record = claim(Signed::Request { canonical: [0; 32] }).encoded();
        for byte in [0, 3, 4, 0x7f, 0xff] {
            record[1] = byte;
            assert_eq!(Claim::read(&record), Err(Unread::Operation(byte)));
        }
        assert_eq!(
            Unread::Operation(3).to_string(),
            "no operation of the seam is named by 3; its two are request (1) and chain-step (2)"
        );
    }

    #[test]
    fn a_record_that_is_no_record_of_the_seam_is_refused_naming_why() {
        // Partition: each field's refusal. Oracle: specification.
        let whole = claim(Signed::Chunk {
            previous: Signature::of_bytes([4; 32]),
            chunk: [5; 32],
        })
        .encoded();
        let credential = 4 + usize::from(whole[3]);
        let mut cases: Vec<(Vec<u8>, Unread)> = vec![
            (Vec::new(), Unread::Short),
            (vec![2, 1], Unread::Version(2)),
            (vec![0; LONGEST + 1], Unread::Long(LONGEST + 1)),
            (whole[..whole.len() - 1].to_vec(), Unread::Short),
            ([whole.as_slice(), &[0]].concat(), Unread::Trailing(1)),
        ];
        let mut long = whole.clone();
        long[2..4].copy_from_slice(&1000_u16.to_be_bytes());
        cases.push((
            long,
            Unread::Field {
                length: 1000,
                largest: 216,
            },
        ));
        let mut slashed = whole.clone();
        slashed[5] = b'/';
        cases.push((slashed, Unread::Credential));
        let mut not_text = whole.clone();
        not_text[5] = 0xff;
        cases.push((not_text, Unread::Credential));
        let mut date = whole.clone();
        date[credential] = b'x';
        cases.push((date, Unread::Date));
        let mut link = whole.clone();
        link[credential + 16] = 2;
        cases.push((link, Unread::Link(2)));
        for (record, refusal) in cases {
            assert_eq!(Claim::read(&record), Err(refusal), "{record:?}");
        }
        for (record, refusal) in [
            (vec![1, 4][..].to_vec(), Unread::Verdict(4)),
            (vec![1, 3, 0, 1, 0xff], Unread::Reason),
            (vec![1, 0, 0], Unread::Trailing(1)),
            (vec![1], Unread::Short),
        ] {
            assert_eq!(Answer::read(&record), Err(refusal), "{record:?}");
        }
        for (refusal, said) in [
            (
                Unread::Long(513),
                "a record of 513 bytes, more than the 512 any is",
            ),
            (
                Unread::Version(2),
                "a record of the seam's version 2, not 1",
            ),
            (Unread::Short, "a record that ends before its fields do"),
            (Unread::Trailing(1), "1 bytes after a record's last field"),
            (
                Unread::Field {
                    length: 9,
                    largest: 8,
                },
                "a field of 9 bytes, more than the 8 it may be",
            ),
            (Unread::Credential, "a credential that is none SigV4 writes"),
            (Unread::Date, "a time that is none SigV4 writes"),
            (
                Unread::Link(2),
                "a link marked 2, neither a chunk (0) nor the trailer (1)",
            ),
            (
                Unread::Verdict(4),
                "an answer marked 4, no verdict (0 to 2) and no refusal (3)",
            ),
            (Unread::Reason, "a refusal whose reason is not UTF-8"),
        ] {
            assert_eq!(refusal.to_string(), said);
        }
    }

    #[test]
    fn the_longest_claim_fits_a_record_and_a_long_reason_is_cut_at_a_character() {
        // Boundary: the longest credential a claim can hold, and a reason
        // of two-byte characters longer than its field.
        let longest = Credential::read(&format!(
            "{}/20130524/{}/{}/aws4_request",
            "A".repeat(128),
            "r".repeat(32),
            "s".repeat(32)
        ))
        .expect("the longest credential");
        let record = Claim {
            credential: longest,
            ..claim(Signed::Chunk {
                previous: Signature::of_bytes([1; 32]),
                chunk: [2; 32],
            })
        }
        .encoded();
        assert_eq!(record.len(), 333);
        assert!(record.len() <= LONGEST);
        assert!(Claim::read(&record).is_ok());
        let why = "\u{e4}".repeat(LONGEST);
        let record = Answer::Refused(why.clone()).encoded();
        assert!(record.len() <= LONGEST);
        let Ok(Answer::Refused(kept)) = Answer::read(&record) else {
            panic!("a refusal");
        };
        assert!(why.starts_with(&kept));
        assert_eq!(kept.len(), (LONGEST - 4) / 2 * 2);
    }

    /// Any claim: a credential of any access key, region and service the
    /// grammar takes, any time of this century, and any digests and
    /// signatures.
    fn any_claim() -> impl Strategy<Value = Claim> {
        let over = prop_oneof![
            any::<[u8; 32]>().prop_map(|canonical| Signed::Request { canonical }),
            (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(|(previous, chunk)| Signed::Chunk {
                previous: Signature::of_bytes(previous),
                chunk,
            }),
            (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(|(previous, trailer)| {
                Signed::Trailer {
                    previous: Signature::of_bytes(previous),
                    trailer,
                }
            }),
        ];
        (
            "[A-Za-z0-9_-]{1,128}",
            "[a-z0-9-]{1,32}",
            "[a-z0-9-]{1,32}",
            946_684_800_i64..4_102_444_800,
            over,
            any::<[u8; 32]>(),
        )
            .prop_map(|(access_key, region, service, second, over, signature)| {
                let date = AmzDate::of(Timestamp::from_second(second).expect("an instant"));
                Claim {
                    credential: Credential::read(&format!(
                        "{access_key}/{}/{region}/{service}/aws4_request",
                        date.day()
                    ))
                    .expect("a credential"),
                    date,
                    over,
                    signature: Signature::of_bytes(signature),
                }
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property. Oracle: relation. Every claim reads back
        /// as itself, and every answer.
        #[test]
        fn every_claim_and_answer_reads_back_as_itself(
            claim in any_claim(),
            verdict in 0_u8..3,
            why in "\\PC{0,80}",
        ) {
            prop_assert_eq!(Claim::read(&claim.encoded()), Ok(claim));
            let verdict = [Verdict::Holds, Verdict::Differs, Verdict::UnknownAccessKey]
                [usize::from(verdict)];
            for answer in [Answer::Judged(verdict), Answer::Refused(why.clone())] {
                prop_assert_eq!(Answer::read(&answer.encoded()), Ok(answer));
            }
        }

        /// Technique: property. Oracle: invariant. Any bytes are a claim
        /// that writes them again, or refused; so are an answer's.
        #[test]
        fn any_bytes_are_a_record_that_writes_them_again_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..400),
        ) {
            if let Ok(claim) = Claim::read(&bytes) {
                prop_assert_eq!(claim.encoded(), bytes.clone());
            }
            if let Ok(answer) = Answer::read(&bytes) {
                prop_assert_eq!(answer.encoded(), bytes);
            }
        }
    }
}
