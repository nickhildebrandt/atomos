// SPDX-License-Identifier: Apache-2.0

//! What is asked of the signer and what it answers, on its socket: one
//! request and one answer per connection, each a record of its own, its
//! first byte the protocol's version.
//!
//! **Typed operations only.** A request names a key's purpose and one of
//! the operations that purpose has, with the fields the operation takes;
//! never bytes to be signed. What the TPM signs the signer builds itself
//! ([`crate::message`]).
//!
//! The layout, every integer big-endian, every variable field a two-byte
//! length and its bytes:
//!
//! | Record | Fields |
//! |---|---|
//! | request | version (1), purpose (1), operation (1), the operation's fields |
//! | `journal-anchor.create` | none |
//! | `journal-anchor.check` | the kept key |
//! | `journal-anchor.sign-boot-start` | the kept key, the boot's ID (16), the anchor count (8), the epoch key's public half |
//! | answer | version (1), whether done (1: 0 done, 1 refused), then the operation's or the refusal's fields |
//! | created | the kept key, the curve (1: 0 P-256, 1 P-384), the public key (DER), its TPM name |
//! | checked | the curve, the public key (DER), its TPM name |
//! | signed | the signature (DER) |
//! | refused | why, UTF-8 |

/// The protocol's version, the first byte of every record.
pub const VERSION: u8 = 1;

/// The largest record either side reads: a kept key of two halves of at
/// most two kibibytes each and the fields around it.
pub const LARGEST: usize = 8 << 10;

/// The largest variable field: a kept key, a key's public half, a
/// signature, a reason.
const LARGEST_FIELD: usize = 4200;

/// The largest public half of the journal's epoch key the signer signs for:
/// a composite ML-DSA-87 and ECDSA P-384 key in DER is under three
/// kibibytes.
pub const LARGEST_EPOCH_KEY: usize = 3 << 10;

/// What a key in the TPM is for. Each purpose has its own key and its own
/// operations, and a caller is admitted to an operation of a purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    /// The journal's anchor key (roadmap M4.123): signs the start of a boot
    /// in decision 0065's moment alone.
    JournalAnchor,
}

impl Purpose {
    /// Every purpose.
    pub const ALL: [Self; 1] = [Self::JournalAnchor];

    /// Its name, as an admission names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::JournalAnchor => "journal-anchor",
        }
    }

    /// Its byte on the socket.
    fn byte(self) -> u8 {
        match self {
            Self::JournalAnchor => 1,
        }
    }
}

/// An operation, of its purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// The journal's anchor key made, under the moment.
    CreateJournalAnchor,
    /// A kept anchor key held to what the TPM made.
    CheckJournalAnchor,
    /// The start of a boot signed by the anchor key.
    SignBootStart,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 3] = [
        Self::CreateJournalAnchor,
        Self::CheckJournalAnchor,
        Self::SignBootStart,
    ];

    /// The purpose it is of.
    #[must_use]
    pub fn purpose(self) -> Purpose {
        match self {
            Self::CreateJournalAnchor | Self::CheckJournalAnchor | Self::SignBootStart => {
                Purpose::JournalAnchor
            }
        }
    }

    /// Its name within its purpose.
    fn own_word(self) -> &'static str {
        match self {
            Self::CreateJournalAnchor => "create",
            Self::CheckJournalAnchor => "check",
            Self::SignBootStart => "sign-boot-start",
        }
    }

    /// Its byte on the socket, within its purpose.
    fn byte(self) -> u8 {
        match self {
            Self::CreateJournalAnchor => 1,
            Self::CheckJournalAnchor => 2,
            Self::SignBootStart => 3,
        }
    }

    /// The operation named `word`, as [`Operation`]'s display writes it.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.to_string() == word)
    }
}

impl std::fmt::Display for Operation {
    /// `<purpose>.<operation>`: `journal-anchor.sign-boot-start`.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}.{}", self.purpose().word(), self.own_word())
    }
}

/// The start of a boot, as the anchor key signs it (requirement R1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootStart {
    /// The boot's ID, as the kernel names it
    /// (`/proc/sys/kernel/random/boot_id`, systemd's `%b`).
    pub boot: [u8; 16],
    /// The anchor count of this boot.
    pub count: u64,
    /// The public half of the journal's key for this boot's epoch, DER.
    pub epoch_key: Vec<u8>,
}

/// A request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Make the journal's anchor key.
    CreateJournalAnchor,
    /// Hold a kept anchor key to what the TPM made.
    CheckJournalAnchor {
        /// The kept key.
        kept: Vec<u8>,
    },
    /// Sign the start of a boot by the kept anchor key.
    SignBootStart {
        /// The kept key.
        kept: Vec<u8>,
        /// What is signed.
        start: BootStart,
    },
}

impl Request {
    /// The operation it asks for.
    #[must_use]
    pub fn operation(&self) -> Operation {
        match self {
            Self::CreateJournalAnchor => Operation::CreateJournalAnchor,
            Self::CheckJournalAnchor { .. } => Operation::CheckJournalAnchor,
            Self::SignBootStart { .. } => Operation::SignBootStart,
        }
    }

    /// The record it is sent as.
    ///
    /// # Errors
    ///
    /// [`Unread::Long`] where a field is longer than the protocol carries.
    pub fn encoded(&self) -> Result<Vec<u8>, Unread> {
        let operation = self.operation();
        let mut record = vec![VERSION, operation.purpose().byte(), operation.byte()];
        match self {
            Self::CreateJournalAnchor => {}
            Self::CheckJournalAnchor { kept } => field(&mut record, kept, LARGEST_FIELD)?,
            Self::SignBootStart { kept, start } => {
                field(&mut record, kept, LARGEST_FIELD)?;
                record.extend_from_slice(&start.boot);
                record.extend_from_slice(&start.count.to_be_bytes());
                field(&mut record, &start.epoch_key, LARGEST_EPOCH_KEY)?;
            }
        }
        bounded(record)
    }

    /// The request `record` holds, and nothing else.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming what is wrong.
    pub fn read(record: &[u8]) -> Result<Self, Unread> {
        let mut at = Reader::new(record)?;
        let purpose = at.byte()?;
        let operation = at.byte()?;
        let operation = Operation::ALL
            .into_iter()
            .find(|named| named.purpose().byte() == purpose && named.byte() == operation)
            .ok_or(Unread::Operation { purpose, operation })?;
        let request = match operation {
            Operation::CreateJournalAnchor => Self::CreateJournalAnchor,
            Operation::CheckJournalAnchor => Self::CheckJournalAnchor {
                kept: at.field(LARGEST_FIELD)?.to_vec(),
            },
            Operation::SignBootStart => Self::SignBootStart {
                kept: at.field(LARGEST_FIELD)?.to_vec(),
                start: BootStart {
                    boot: at.array()?,
                    count: u64::from_be_bytes(at.array()?),
                    epoch_key: at.field(LARGEST_EPOCH_KEY)?.to_vec(),
                },
            },
        };
        at.end()?;
        Ok(request)
    }
}

/// An anchor key's public half, as the signer answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPublic {
    /// Its curve: P-384 where the TPM offers it.
    pub curve: Curve,
    /// The key, a `SubjectPublicKeyInfo` in DER.
    pub spki: Vec<u8>,
    /// Its TPM name.
    pub name: Vec<u8>,
}

/// The curve of a key in the TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The anchor key made: kept as `kept`, the caller's to keep.
    Created {
        /// The kept key.
        kept: Vec<u8>,
        /// Its public half.
        public: KeyPublic,
    },
    /// The kept key is the anchor key the TPM made.
    Checked(KeyPublic),
    /// The signature, DER.
    Signed(Vec<u8>),
    /// Refused, and why.
    Refused(String),
}

impl Answer {
    /// The record it is sent as. A reason longer than a field holds is
    /// shortened at a character's boundary, never lost.
    ///
    /// # Errors
    ///
    /// [`Unread::Long`] where a field is longer than the protocol carries.
    pub fn encoded(&self) -> Result<Vec<u8>, Unread> {
        let mut record = vec![VERSION];
        match self {
            Self::Created { kept, public } => {
                record.push(0);
                field(&mut record, kept, LARGEST_FIELD)?;
                public_of(&mut record, public)?;
            }
            Self::Checked(public) => {
                record.push(0);
                public_of(&mut record, public)?;
            }
            Self::Signed(signature) => {
                record.push(0);
                field(&mut record, signature, LARGEST_FIELD)?;
            }
            Self::Refused(why) => {
                record.push(1);
                let end = why.floor_char_boundary(LARGEST_FIELD);
                field(&mut record, &why.as_bytes()[..end], LARGEST_FIELD)?;
            }
        }
        bounded(record)
    }

    /// The answer `record` holds to a request for `operation`.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming what is wrong.
    pub fn read(record: &[u8], operation: Operation) -> Result<Self, Unread> {
        let mut at = Reader::new(record)?;
        let answer = match at.byte()? {
            0 => match operation {
                Operation::CreateJournalAnchor => Self::Created {
                    kept: at.field(LARGEST_FIELD)?.to_vec(),
                    public: at.public()?,
                },
                Operation::CheckJournalAnchor => Self::Checked(at.public()?),
                Operation::SignBootStart => Self::Signed(at.field(LARGEST_FIELD)?.to_vec()),
            },
            1 => Self::Refused(
                String::from_utf8(at.field(LARGEST_FIELD)?.to_vec()).map_err(|_| Unread::Reason)?,
            ),
            other => return Err(Unread::Done(other)),
        };
        at.end()?;
        Ok(answer)
    }
}

/// `record`, where it is no longer than [`LARGEST`].
fn bounded(record: Vec<u8>) -> Result<Vec<u8>, Unread> {
    if record.len() > LARGEST {
        return Err(Unread::Large(record.len()));
    }
    Ok(record)
}

/// `public` written after `record`: the curve, the key, the name.
fn public_of(record: &mut Vec<u8>, public: &KeyPublic) -> Result<(), Unread> {
    record.push(match public.curve {
        Curve::P256 => 0,
        Curve::P384 => 1,
    });
    field(record, &public.spki, LARGEST_FIELD)?;
    field(record, &public.name, LARGEST_FIELD)
}

/// `bytes` written after `record`, its length first, where it is at most
/// `largest` long.
fn field(record: &mut Vec<u8>, bytes: &[u8], largest: usize) -> Result<(), Unread> {
    let length = u16::try_from(bytes.len())
        .ok()
        .filter(|_| bytes.len() <= largest)
        .ok_or(Unread::Long {
            length: bytes.len(),
            largest,
        })?;
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(bytes);
    Ok(())
}

/// Why a record is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// It is longer than any record.
    #[error("a record of {0} bytes, more than the {LARGEST} any is")]
    Large(usize),
    /// Its version is another.
    #[error("a record of the protocol's version {0}, not {VERSION}")]
    Version(u8),
    /// It ends before its fields do.
    #[error("a record that ends before its fields do")]
    Short,
    /// Bytes follow its last field.
    #[error("{0} bytes after a record's last field")]
    Trailing(usize),
    /// It names no operation.
    #[error("no operation is named by the purpose {purpose} and the operation {operation}")]
    Operation {
        /// The purpose's byte.
        purpose: u8,
        /// The operation's byte.
        operation: u8,
    },
    /// A field is longer than it may be.
    #[error("a field of {length} bytes, more than the {largest} it may be")]
    Long {
        /// Its length.
        length: usize,
        /// The most it may be.
        largest: usize,
    },
    /// An answer is neither done nor refused.
    #[error("an answer marked {0}, neither done (0) nor refused (1)")]
    Done(u8),
    /// A curve is none of the two.
    #[error("a curve marked {0}, neither P-256 (0) nor P-384 (1)")]
    Curve(u8),
    /// A refusal's reason is not UTF-8.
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
    /// `record`, its size and version held to the protocol's.
    fn new(record: &'r [u8]) -> Result<Self, Unread> {
        if record.len() > LARGEST {
            return Err(Unread::Large(record.len()));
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
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// The next variable field, at most `largest` long.
    fn field(&mut self, largest: usize) -> Result<&'r [u8], Unread> {
        let length = usize::from(u16::from_be_bytes(self.array()?));
        if length > largest {
            return Err(Unread::Long { length, largest });
        }
        self.take(length)
    }

    /// A key's public half.
    fn public(&mut self) -> Result<KeyPublic, Unread> {
        let curve = match self.byte()? {
            0 => Curve::P256,
            1 => Curve::P384,
            other => return Err(Unread::Curve(other)),
        };
        Ok(KeyPublic {
            curve,
            spki: self.field(LARGEST_FIELD)?.to_vec(),
            name: self.field(LARGEST_FIELD)?.to_vec(),
        })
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
    use proptest::prelude::*;

    use super::{
        Answer, BootStart, Curve, KeyPublic, LARGEST, LARGEST_EPOCH_KEY, Operation, Purpose,
        Request, Unread,
    };

    /// Verifies: REQ-TPM-7. Technique: exhaustive. Oracle: specification.
    #[test]
    fn an_operation_is_named_by_its_purpose_and_its_own_word() {
        let named: Vec<String> = Operation::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            named,
            [
                "journal-anchor.create",
                "journal-anchor.check",
                "journal-anchor.sign-boot-start"
            ]
        );
        for operation in Operation::ALL {
            assert_eq!(Operation::named(&operation.to_string()), Some(operation));
            assert!(Purpose::ALL.contains(&operation.purpose()));
        }
        assert_eq!(Operation::named("journal-anchor.sign"), None);
    }

    /// Any request.
    fn request() -> impl Strategy<Value = Request> {
        let key = proptest::collection::vec(any::<u8>(), 0..64);
        prop_oneof![
            Just(Request::CreateJournalAnchor),
            key.clone()
                .prop_map(|kept| Request::CheckJournalAnchor { kept }),
            (
                key,
                any::<[u8; 16]>(),
                any::<u64>(),
                proptest::collection::vec(any::<u8>(), 0..64)
            )
                .prop_map(|(kept, boot, count, epoch_key)| Request::SignBootStart {
                    kept,
                    start: BootStart {
                        boot,
                        count,
                        epoch_key
                    }
                }),
        ]
    }

    /// Any answer.
    fn answer() -> impl Strategy<Value = Answer> {
        let bytes = proptest::collection::vec(any::<u8>(), 0..64);
        let public =
            (any::<bool>(), bytes.clone(), bytes.clone()).prop_map(|(big, spki, name)| KeyPublic {
                curve: if big { Curve::P384 } else { Curve::P256 },
                spki,
                name,
            });
        prop_oneof![
            (bytes.clone(), public.clone())
                .prop_map(|(kept, public)| Answer::Created { kept, public }),
            public.prop_map(Answer::Checked),
            bytes.prop_map(Answer::Signed),
            ".{0,40}".prop_map(Answer::Refused),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-7. Technique: property. Oracle: relation.
        /// Every request reads back as itself, and as nothing else.
        #[test]
        fn a_request_reads_back_as_itself(request in request()) {
            let record = request.encoded().expect("encoded");
            prop_assert_eq!(Request::read(&record), Ok(request));
        }

        /// Verifies: REQ-TPM-7. Technique: property. Oracle: relation.
        /// Every answer reads back as itself for its operation.
        #[test]
        fn an_answer_reads_back_as_itself(answer in answer()) {
            let operation = match &answer {
                Answer::Created { .. } => Operation::CreateJournalAnchor,
                Answer::Checked(_) => Operation::CheckJournalAnchor,
                Answer::Signed(_) | Answer::Refused(_) => Operation::SignBootStart,
            };
            let record = answer.encoded().expect("encoded");
            prop_assert_eq!(Answer::read(&record, operation), Ok(answer));
        }

        /// Verifies: REQ-TPM-7. Technique: property, boundary. Oracle: invariant.
        /// A reason about as long as its field, ending in any characters,
        /// is carried as the longest beginning of it that is whole
        /// characters within the field.
        #[test]
        fn a_reason_keeps_the_longest_whole_characters_its_field_holds(
            short in 0usize..8,
            tail in "\\PC{0,8}",
        ) {
            let why = format!("{}{tail}", "w".repeat(super::LARGEST_FIELD - short));
            let record = Answer::Refused(why.clone()).encoded().expect("encoded");
            let Ok(Answer::Refused(kept)) = Answer::read(&record, Operation::SignBootStart) else {
                panic!("a refusal");
            };
            prop_assert!(why.starts_with(&kept));
            prop_assert!(kept.len() <= super::LARGEST_FIELD);
            let next = why[kept.len()..].chars().next();
            prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > super::LARGEST_FIELD));
        }

        /// Verifies: REQ-TPM-7. Technique: property. Oracle: invariant.
        /// Any bytes are a request that writes them again, or refused.
        #[test]
        fn any_bytes_are_a_request_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
            if let Ok(request) = Request::read(&bytes) {
                prop_assert_eq!(request.encoded().expect("encoded"), bytes);
            }
        }
    }

    /// Verifies: REQ-TPM-7. Technique: syntax. Oracle: specification.
    #[test]
    fn a_record_that_is_not_one_is_refused_naming_why() {
        assert_eq!(Request::read(&[]), Err(Unread::Short));
        assert_eq!(Request::read(&[2, 1, 1]), Err(Unread::Version(2)));
        assert_eq!(
            Request::read(&[1, 1, 9]),
            Err(Unread::Operation {
                purpose: 1,
                operation: 9
            })
        );
        assert_eq!(Request::read(&[1, 1, 1, 0]), Err(Unread::Trailing(1)));
        assert_eq!(Request::read(&[1, 1, 2, 0]), Err(Unread::Short));
        assert_eq!(
            Request::read(&vec![1; LARGEST + 1]),
            Err(Unread::Large(LARGEST + 1))
        );
        let long = Request::SignBootStart {
            kept: Vec::new(),
            start: BootStart {
                boot: [0; 16],
                count: 0,
                epoch_key: vec![0; LARGEST_EPOCH_KEY + 1],
            },
        };
        assert_eq!(
            long.encoded(),
            Err(Unread::Long {
                length: LARGEST_EPOCH_KEY + 1,
                largest: LARGEST_EPOCH_KEY
            })
        );
        let mut forged = vec![1, 1, 3, 0, 0];
        forged.extend_from_slice(&[0; 24]);
        forged.extend_from_slice(
            &u16::try_from(LARGEST_EPOCH_KEY + 1)
                .expect("short")
                .to_be_bytes(),
        );
        assert!(matches!(Request::read(&forged), Err(Unread::Long { .. })));
        assert_eq!(
            Answer::read(&[1, 2], Operation::SignBootStart),
            Err(Unread::Done(2))
        );
        assert_eq!(
            Answer::read(&[1, 0, 2, 0, 0, 0, 0], Operation::CheckJournalAnchor),
            Err(Unread::Curve(2))
        );
        assert_eq!(
            Answer::read(&[1, 1, 0, 1, 0xff], Operation::SignBootStart),
            Err(Unread::Reason)
        );
    }

    /// Verifies: REQ-TPM-7. Technique: partition. Oracle: relation.
    #[test]
    fn each_request_and_answer_reads_back_as_written() {
        let start = BootStart {
            boot: [9; 16],
            count: 3,
            epoch_key: vec![5; 4],
        };
        for request in [
            Request::CreateJournalAnchor,
            Request::CheckJournalAnchor { kept: vec![1, 2] },
            Request::SignBootStart {
                kept: vec![3],
                start,
            },
        ] {
            let record = request.encoded().expect("encoded");
            assert_eq!(Request::read(&record), Ok(request));
        }
        for curve in [Curve::P256, Curve::P384] {
            let public = KeyPublic {
                curve,
                spki: vec![1; 3],
                name: vec![2; 2],
            };
            for (answer, operation) in [
                (
                    Answer::Created {
                        kept: vec![4],
                        public: public.clone(),
                    },
                    Operation::CreateJournalAnchor,
                ),
                (
                    Answer::Checked(public.clone()),
                    Operation::CheckJournalAnchor,
                ),
                (Answer::Signed(vec![6; 8]), Operation::SignBootStart),
                (Answer::Refused("no".to_owned()), Operation::SignBootStart),
            ] {
                let record = answer.encoded().expect("encoded");
                assert_eq!(Answer::read(&record, operation), Ok(answer));
            }
        }
    }

    /// Verifies: REQ-TPM-7. Technique: boundary. Oracle: specification.
    #[test]
    fn an_answer_larger_than_a_record_is_refused_as_such() {
        let large = vec![7; super::LARGEST_FIELD];
        let answer = Answer::Created {
            kept: large.clone(),
            public: KeyPublic {
                curve: Curve::P384,
                spki: large.clone(),
                name: large,
            },
        };
        assert!(matches!(answer.encoded(), Err(Unread::Large(length)) if length > LARGEST));
    }

    /// Verifies: REQ-TPM-7. Technique: boundary. Oracle: specification.
    #[test]
    fn a_long_reason_is_shortened_at_a_character_s_boundary() {
        // One byte, then two-byte characters: the field's end falls inside
        // one.
        let why = format!("a{}", "\u{e4}".repeat(super::LARGEST_FIELD));
        let record = Answer::Refused(why.clone()).encoded().expect("encoded");
        // The longest of its beginnings that fits, whole characters only.
        let read = format!("a{}", "\u{e4}".repeat((super::LARGEST_FIELD - 1) / 2));
        assert!(read.len() <= super::LARGEST_FIELD);
        assert!(read.len() > super::LARGEST_FIELD - 2);
        assert!(matches!(
            Answer::read(&record, Operation::SignBootStart),
            Ok(Answer::Refused(said)) if said == read
        ));
    }
}
