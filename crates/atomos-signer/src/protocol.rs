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
//! **One table of purposes** ([`Purpose`]): each purpose's byte on the
//! socket and its word in an admission are written once, in
//! `Purpose::row`, and never given to another purpose -- not even after
//! the purpose they named is gone, so that an old caller's request is never
//! read as a new purpose's. The same holds for an operation's byte and word
//! within its purpose (`Operation::row`). A gone row moves to
//! [`RETIRED_PURPOSES`] or [`RETIRED_OPERATIONS`], which the table is held
//! clear of.
//!
//! | Byte | Purpose | Its key |
//! |---|---|---|
//! | 1 | `journal-anchor` | the journal's anchor key, signing in decision 0065's moment alone |
//! | 2 | `brake-checkpoint` | the velocity brake log's checkpoint key, signing the log's checkpoints alone |
//! | 3 | `attestation` | the attestation key, quoting the TPM's PCRs |
//! | 7 | `tls-server` | a TLS server's key, signing its TLS 1.3 `CertificateVerify` alone |
//! | 8 | `tls-client` | a TLS client's key, signing its TLS 1.3 `CertificateVerify` alone |
//! | 9 | `eap-tls-client` | an EAP-TLS client's key, signing TLS 1.2's client `CertificateVerify` alone, under a declared exception of its server |
//!
//! The three TLS purposes are the one forwarding key object's
//! (`atomos_cryptography::tls::forwarding`): every holder of a TLS key --
//! this signer, the edge's key process -- reads them, and builds what its
//! key signs itself ([`crate::tls`]).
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
//! | `brake-checkpoint.create` | none |
//! | `brake-checkpoint.sign-checkpoint` | the kept key, the tree's size (8), its root (32), which extensions follow (1: bit 0 `anchored`, bit 1 `pruned`), each one's count (8) |
//! | `attestation.create` | none |
//! | `attestation.quote` | the kept key, the PCRs of the SHA-256 bank (3: PCR `n` bit `n % 8` of byte `n / 8`), the qualifying data |
//! | `tls-server.sign-certificate-verify`, `tls-client.sign-certificate-verify` | the key, as its holder keeps it, the transcript hash's algorithm (1: 0 SHA-256, 1 SHA-384), the transcript hash |
//! | `eap-tls-client.sign-certificate-verify-1-2` | the key, the server the exception names (a host name), the signature's digest (1: 0 SHA-256, 1 SHA-384), the handshake messages |
//! | answer | version (1), whether done (1: 0 done, 1 refused), then the operation's or the refusal's fields |
//! | created | the kept key, the curve (1: 0 P-256, 1 P-384), the public key (DER), its TPM name |
//! | attesting | the kept key, its public area (`TPM2B_PUBLIC`) |
//! | checked | the curve, the public key (DER), its TPM name |
//! | signed | the signature (DER) |
//! | quoted | the attestation (`TPM2B_ATTEST`), its signature (`TPMT_SIGNATURE`) |
//! | refused | why, UTF-8 |

use atomos_cryptography::tls::forwarding::{Role, SignatureDigest, TranscriptHash};

/// The protocol's version, the first byte of every record.
pub const VERSION: u8 = 1;

/// The largest record either side reads: TLS 1.2's handshake messages and
/// the fields around them, the largest record either side writes; a kept
/// key of two halves of at most two kibibytes each, and the fields around
/// it, is less. No record written is larger, by the bounds of its fields.
pub const LARGEST: usize = 40 << 10;

/// The largest handshake messages TLS 1.2's client `CertificateVerify` is
/// asked over: two hellos and two certificate chains of a few certificates
/// each, with room.
pub const LARGEST_MESSAGES: usize = 32 << 10;

/// The longest host name an exception names (RFC 1035 section 2.3.4).
const LARGEST_SERVER: usize = 253;

/// The largest variable field: a kept key, a key's public half, a
/// signature, a reason.
const LARGEST_FIELD: usize = 4200;

/// The largest public half of the journal's epoch key the signer signs for:
/// a composite ML-DSA-87 and ECDSA P-384 key in DER is under three
/// kibibytes.
pub const LARGEST_EPOCH_KEY: usize = 3 << 10;

/// The largest qualifying data the protocol carries for a quote: a
/// verifier's nonce, 32 bytes. A TPM takes a `TPM2B_DATA` of at most
/// `sizeof(TPMT_HA)` of its largest digest (TPM 2.0 Part 2, §10.4.3) -- 34
/// bytes on a TPM of SHA-256 alone, the smallest atomos runs on (its P-256
/// keys) --, so the reader refuses longer data by name before any TPM is
/// asked, whatever TPM the machine has.
pub const LARGEST_QUALIFYING: usize = 32;

/// What a key in the TPM is for. Each purpose has its own key and its own
/// operations, and a caller is admitted to an operation of a purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    /// The journal's anchor key (roadmap M4.123): signs the start of a boot
    /// in decision 0065's moment alone.
    JournalAnchor,
    /// The velocity brake log's checkpoint key (decision 0097): signs the
    /// brake log's checkpoints alone, each a note the signer writes itself.
    /// Asked by no program yet: the log's move onto it, and this purpose's
    /// new name, are 01-brakestateless's (item 4).
    BrakeCheckpoint,
    /// The attestation key (roadmap M18.4): quotes the TPM's PCRs over the
    /// qualifying data a verifier gave.
    Attestation,
    /// A TLS server's key: signs its TLS 1.3 `CertificateVerify` alone.
    TlsServer,
    /// A TLS client's key: signs its TLS 1.3 `CertificateVerify` alone.
    TlsClient,
    /// An EAP-TLS client's key (47-dot1x's own): signs TLS 1.2's client
    /// `CertificateVerify` alone, under a declared exception of its server
    /// (Q-412), and never a TLS 1.3 input.
    EapTlsClient,
}

impl Purpose {
    /// Every purpose, in the order of their bytes.
    pub const ALL: [Self; 6] = [
        Self::JournalAnchor,
        Self::BrakeCheckpoint,
        Self::Attestation,
        Self::TlsServer,
        Self::TlsClient,
        Self::EapTlsClient,
    ];

    /// Its row of the one table: its byte on the socket and its word, as an
    /// admission names it. A byte or a word written here is never given to
    /// another purpose, also after this one is gone.
    const fn row(self) -> (u8, &'static str) {
        match self {
            Self::JournalAnchor => (1, "journal-anchor"),
            Self::BrakeCheckpoint => (2, "brake-checkpoint"),
            Self::Attestation => (3, "attestation"),
            Self::TlsServer => (7, "tls-server"),
            Self::TlsClient => (8, "tls-client"),
            Self::EapTlsClient => (9, "eap-tls-client"),
        }
    }

    /// Its name, as an admission names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.row().1
    }

    /// Its byte on the socket.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self.row().0
    }
}

/// The rows of the purposes that are gone, each its byte and its word:
/// never given to a purpose again (REQ-TPM-30). None is gone yet.
pub const RETIRED_PURPOSES: &[(u8, &str)] = &[];

/// The rows of the operations that are gone, each its purpose's byte, its
/// own byte and its own word: never given to an operation of that purpose
/// again. None is gone yet.
pub const RETIRED_OPERATIONS: &[(u8, u8, &str)] = &[];

/// An operation, of its purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// The journal's anchor key made, under the moment: for Setup's
    /// installation unit alone ([`crate::admission::INSTALLATION`]).
    CreateJournalAnchor,
    /// A kept anchor key held to what the TPM made.
    CheckJournalAnchor,
    /// The start of a boot signed by the anchor key.
    SignBootStart,
    /// The brake log's checkpoint key made: for Setup's installation unit
    /// alone ([`crate::admission::INSTALLATION`]).
    CreateBrakeCheckpoint,
    /// A checkpoint of the brake log signed by its key.
    SignCheckpoint,
    /// The attestation key made: for Setup's installation unit alone
    /// ([`crate::admission::INSTALLATION`]).
    CreateAttestation,
    /// PCRs quoted by the attestation key.
    Quote,
    /// A TLS 1.3 server's `CertificateVerify` signed by its key.
    SignServerCertificateVerify,
    /// A TLS 1.3 client's `CertificateVerify` signed by its key.
    SignClientCertificateVerify,
    /// TLS 1.2's client `CertificateVerify` signed by an EAP-TLS client's key.
    SignEapTlsCertificateVerify12,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 10] = [
        Self::CreateJournalAnchor,
        Self::CheckJournalAnchor,
        Self::SignBootStart,
        Self::CreateBrakeCheckpoint,
        Self::SignCheckpoint,
        Self::CreateAttestation,
        Self::Quote,
        Self::SignServerCertificateVerify,
        Self::SignClientCertificateVerify,
        Self::SignEapTlsCertificateVerify12,
    ];

    /// Its row of the one table: its purpose, its byte on the socket within
    /// that purpose, and its name within it. A byte or a name written here
    /// is never given to another operation of the purpose, also after this
    /// one is gone.
    const fn row(self) -> (Purpose, u8, &'static str) {
        match self {
            Self::CreateJournalAnchor => (Purpose::JournalAnchor, 1, "create"),
            Self::CheckJournalAnchor => (Purpose::JournalAnchor, 2, "check"),
            Self::SignBootStart => (Purpose::JournalAnchor, 3, "sign-boot-start"),
            Self::CreateBrakeCheckpoint => (Purpose::BrakeCheckpoint, 1, "create"),
            Self::SignCheckpoint => (Purpose::BrakeCheckpoint, 2, "sign-checkpoint"),
            Self::CreateAttestation => (Purpose::Attestation, 1, "create"),
            Self::Quote => (Purpose::Attestation, 2, "quote"),
            Self::SignServerCertificateVerify => (Purpose::TlsServer, 1, "sign-certificate-verify"),
            Self::SignClientCertificateVerify => (Purpose::TlsClient, 1, "sign-certificate-verify"),
            Self::SignEapTlsCertificateVerify12 => {
                (Purpose::EapTlsClient, 1, "sign-certificate-verify-1-2")
            }
        }
    }

    /// Whether it makes a key: what Setup's installation unit alone is
    /// admitted to ([`crate::admission::INSTALLATION`]).
    #[must_use]
    pub const fn creates(self) -> bool {
        matches!(
            self,
            Self::CreateJournalAnchor | Self::CreateBrakeCheckpoint | Self::CreateAttestation
        )
    }

    /// The purpose it is of.
    #[must_use]
    pub const fn purpose(self) -> Purpose {
        self.row().0
    }

    /// Its name within its purpose.
    const fn own_word(self) -> &'static str {
        self.row().2
    }

    /// Its byte on the socket, within its purpose.
    const fn byte(self) -> u8 {
        self.row().1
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

/// A checkpoint of the velocity brake's log, as its key signs it: the
/// fields of C2SP's tlog-checkpoint and the two extension lines atomos
/// writes (`atomos_ledger::checkpoint`), less the origin, which is the
/// brake log's and the signer's to write (`atomos_tpm::checkpoint::ORIGIN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointHead {
    /// How many leaves the log's tree has.
    pub size: u64,
    /// The tree's root.
    pub root: [u8; 32],
    /// The count the log's anchor in the TPM is asked to reach, where the
    /// log is anchored.
    pub anchored: Option<u64>,
    /// The index below which the writer pruned the log's entries, where it
    /// pruned any.
    pub pruned: Option<u64>,
}

impl CheckpointHead {
    /// The checkpoint, where it is one a reader of the log takes: pruned
    /// at most at its size (`atomos_ledger::checkpoint::read`).
    ///
    /// # Errors
    ///
    /// [`Unread::Pruned`] where it was pruned above its size.
    pub fn checked(self) -> Result<Self, Unread> {
        match self.pruned {
            Some(pruned) if pruned > self.size => Err(Unread::Pruned {
                pruned,
                size: self.size,
            }),
            _ => Ok(self),
        }
    }
}

/// A hash's byte: SHA-256.
const SHA_256: u8 = 0;

/// A hash's byte: SHA-384.
const SHA_384: u8 = 1;

/// The longest transcript hash the reader takes, so that one of a wrong
/// length is refused by its length, by name: SHA-512's.
const LARGEST_TRANSCRIPT: usize = 64;

/// Which extension lines a checkpoint carries, as one byte: bit 0
/// `anchored`, bit 1 `pruned`, every other bit clear.
const ANCHORED: u8 = 1;

/// The `pruned` extension's bit.
const PRUNED: u8 = 2;

/// PCRs of the SHA-256 bank a quote selects: at least one, none beyond 23
/// (a PC Client TPM's 24, TPM 2.0 Part 2 §10.6.2's bitmap of three bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pcrs {
    /// PCR `n` is bit `n`.
    bits: u32,
}

impl Pcrs {
    /// The highest PCR a selection names.
    pub const HIGHEST: u8 = 23;

    /// The selection of `pcrs`, each once.
    ///
    /// # Errors
    ///
    /// [`Unread::Pcrs`] where none is named or one beyond [`Self::HIGHEST`].
    pub fn of(pcrs: &[u8]) -> Result<Self, Unread> {
        let mut bits = 0u32;
        for &pcr in pcrs {
            if pcr > Self::HIGHEST {
                return Err(Unread::Pcrs);
            }
            bits |= 1 << pcr;
        }
        Self::from_bits(bits)
    }

    /// The selection whose bit `n` names PCR `n`, every bit above
    /// [`Self::HIGHEST`] clear where it is called -- by [`Self::of`], and by
    /// the reader of three bytes.
    fn from_bits(bits: u32) -> Result<Self, Unread> {
        if bits == 0 {
            return Err(Unread::Pcrs);
        }
        Ok(Self { bits })
    }

    /// The PCRs, lowest first.
    #[must_use]
    pub fn numbers(self) -> Vec<u8> {
        (0..=Self::HIGHEST)
            .filter(|pcr| self.bits & (1 << pcr) != 0)
            .collect()
    }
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
    /// Make the brake log's checkpoint key.
    CreateBrakeCheckpoint,
    /// Sign a checkpoint of the brake log by its kept key.
    SignCheckpoint {
        /// The kept key.
        kept: Vec<u8>,
        /// What is signed.
        checkpoint: CheckpointHead,
    },
    /// Make the attestation key.
    CreateAttestation,
    /// Quote PCRs by the kept attestation key.
    Quote {
        /// The kept key.
        kept: Vec<u8>,
        /// The PCRs quoted.
        pcrs: Pcrs,
        /// What the verifier binds the quote to: at most
        /// [`LARGEST_QUALIFYING`] bytes.
        qualifying: Vec<u8>,
    },
    /// Sign a TLS 1.3 `CertificateVerify` of `role` over `transcript` by the
    /// key of that role's purpose: the holder builds what is signed (RFC
    /// 8446 section 4.4.3).
    SignCertificateVerify {
        /// Whose: the purpose `tls-server` or `tls-client`.
        role: Role,
        /// The key, as its holder keeps it: a TPM's kept key, or the name
        /// the holder knows it by; no secret.
        kept: Vec<u8>,
        /// The transcript hash, of its suite's hash's length.
        transcript: TranscriptHash,
    },
    /// Sign TLS 1.2's client `CertificateVerify` (RFC 5246 section 7.4.8) by
    /// an EAP-TLS client's key, toward `server`.
    SignCertificateVerify12 {
        /// The key, as its holder keeps it: a TPM's kept key, or the name
        /// the holder knows it by; no secret.
        kept: Vec<u8>,
        /// The authentication server the declared exception names.
        server: String,
        /// The digest of the signature scheme.
        digest: SignatureDigest,
        /// The handshake messages, at most [`LARGEST_MESSAGES`] bytes.
        messages: Vec<u8>,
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
            Self::CreateBrakeCheckpoint => Operation::CreateBrakeCheckpoint,
            Self::SignCheckpoint { .. } => Operation::SignCheckpoint,
            Self::CreateAttestation => Operation::CreateAttestation,
            Self::Quote { .. } => Operation::Quote,
            Self::SignCertificateVerify {
                role: Role::Server, ..
            } => Operation::SignServerCertificateVerify,
            Self::SignCertificateVerify {
                role: Role::Client, ..
            } => Operation::SignClientCertificateVerify,
            Self::SignCertificateVerify12 { .. } => Operation::SignEapTlsCertificateVerify12,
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
            Self::CreateJournalAnchor | Self::CreateBrakeCheckpoint | Self::CreateAttestation => {}
            Self::CheckJournalAnchor { kept } => field(&mut record, kept, LARGEST_FIELD)?,
            Self::SignBootStart { kept, start } => {
                field(&mut record, kept, LARGEST_FIELD)?;
                record.extend_from_slice(&start.boot);
                record.extend_from_slice(&start.count.to_be_bytes());
                field(&mut record, &start.epoch_key, LARGEST_EPOCH_KEY)?;
            }
            Self::SignCheckpoint { kept, checkpoint } => {
                let checkpoint = checkpoint.checked()?;
                field(&mut record, kept, LARGEST_FIELD)?;
                record.extend_from_slice(&checkpoint.size.to_be_bytes());
                record.extend_from_slice(&checkpoint.root);
                let extensions = [(ANCHORED, checkpoint.anchored), (PRUNED, checkpoint.pruned)];
                record.push(
                    extensions
                        .iter()
                        .filter(|(_, count)| count.is_some())
                        .fold(0, |bits, (bit, _)| bits | bit),
                );
                for count in extensions.iter().filter_map(|(_, count)| *count) {
                    record.extend_from_slice(&count.to_be_bytes());
                }
            }
            Self::Quote {
                kept,
                pcrs,
                qualifying,
            } => {
                field(&mut record, kept, LARGEST_FIELD)?;
                let [low, middle, high, _] = pcrs.bits.to_le_bytes();
                record.extend_from_slice(&[low, middle, high]);
                field(&mut record, qualifying, LARGEST_QUALIFYING)?;
            }
            Self::SignCertificateVerify {
                kept, transcript, ..
            } => {
                field(&mut record, kept, LARGEST_FIELD)?;
                record.push(match transcript {
                    TranscriptHash::Sha256(_) => SHA_256,
                    TranscriptHash::Sha384(_) => SHA_384,
                });
                field(&mut record, transcript.bytes(), LARGEST_TRANSCRIPT)?;
            }
            Self::SignCertificateVerify12 {
                kept,
                server,
                digest,
                messages,
            } => {
                field(&mut record, kept, LARGEST_FIELD)?;
                field(&mut record, server.as_bytes(), LARGEST_SERVER)?;
                record.push(match digest {
                    SignatureDigest::Sha256 => SHA_256,
                    SignatureDigest::Sha384 => SHA_384,
                });
                field(&mut record, messages, LARGEST_MESSAGES)?;
            }
        }
        Ok(record)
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
            Operation::CreateBrakeCheckpoint => Self::CreateBrakeCheckpoint,
            Operation::SignCheckpoint => Self::SignCheckpoint {
                kept: at.field(LARGEST_FIELD)?.to_vec(),
                checkpoint: at.checkpoint()?,
            },
            Operation::CreateAttestation => Self::CreateAttestation,
            Operation::Quote => Self::Quote {
                kept: at.field(LARGEST_FIELD)?.to_vec(),
                pcrs: at.pcrs()?,
                qualifying: at.field(LARGEST_QUALIFYING)?.to_vec(),
            },
            Operation::SignServerCertificateVerify | Operation::SignClientCertificateVerify => {
                Self::SignCertificateVerify {
                    role: if operation == Operation::SignServerCertificateVerify {
                        Role::Server
                    } else {
                        Role::Client
                    },
                    kept: at.field(LARGEST_FIELD)?.to_vec(),
                    transcript: at.transcript()?,
                }
            }
            Operation::SignEapTlsCertificateVerify12 => Self::SignCertificateVerify12 {
                kept: at.field(LARGEST_FIELD)?.to_vec(),
                server: at.server()?,
                digest: at.digest()?,
                messages: at.field(LARGEST_MESSAGES)?.to_vec(),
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
    /// The anchor key or the brake log's checkpoint key made: kept as
    /// `kept`, the caller's to keep.
    Created {
        /// The kept key.
        kept: Vec<u8>,
        /// Its public half.
        public: KeyPublic,
    },
    /// The attestation key made: kept as `kept`, the caller's to keep, and
    /// its public area, which a verifier reads the key's Name and its
    /// signatures' scheme from (`atomos_attestation::public`).
    Attesting {
        /// The kept key.
        kept: Vec<u8>,
        /// Its `TPM2B_PUBLIC`.
        area: Vec<u8>,
    },
    /// The kept key is the anchor key the TPM made.
    Checked(KeyPublic),
    /// The signature, DER.
    Signed(Vec<u8>),
    /// The TPM's quote, as it marshalled it.
    Quoted {
        /// The `TPM2B_ATTEST`.
        attested: Vec<u8>,
        /// The `TPMT_SIGNATURE` over the `TPMS_ATTEST` it holds.
        signature: Vec<u8>,
    },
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
            Self::Attesting { kept, area } => {
                record.push(0);
                field(&mut record, kept, LARGEST_FIELD)?;
                field(&mut record, area, LARGEST_FIELD)?;
            }
            Self::Checked(public) => {
                record.push(0);
                public_of(&mut record, public)?;
            }
            Self::Signed(signature) => {
                record.push(0);
                field(&mut record, signature, LARGEST_FIELD)?;
            }
            Self::Quoted {
                attested,
                signature,
            } => {
                record.push(0);
                field(&mut record, attested, LARGEST_FIELD)?;
                field(&mut record, signature, LARGEST_FIELD)?;
            }
            Self::Refused(why) => {
                record.push(1);
                let end = why.floor_char_boundary(LARGEST_FIELD);
                field(&mut record, &why.as_bytes()[..end], LARGEST_FIELD)?;
            }
        }
        Ok(record)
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
                Operation::CreateJournalAnchor | Operation::CreateBrakeCheckpoint => {
                    Self::Created {
                        kept: at.field(LARGEST_FIELD)?.to_vec(),
                        public: at.public()?,
                    }
                }
                Operation::CreateAttestation => Self::Attesting {
                    kept: at.field(LARGEST_FIELD)?.to_vec(),
                    area: at.field(LARGEST_FIELD)?.to_vec(),
                },
                Operation::CheckJournalAnchor => Self::Checked(at.public()?),
                Operation::SignBootStart
                | Operation::SignCheckpoint
                | Operation::SignServerCertificateVerify
                | Operation::SignClientCertificateVerify
                | Operation::SignEapTlsCertificateVerify12 => {
                    Self::Signed(at.field(LARGEST_FIELD)?.to_vec())
                }
                Operation::Quote => Self::Quoted {
                    attested: at.field(LARGEST_FIELD)?.to_vec(),
                    signature: at.field(LARGEST_FIELD)?.to_vec(),
                },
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

atomos_error::error! {
    /// Why a record is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A checkpoint names extension lines atomos does not write.
        #[error(
            "a checkpoint whose extensions are marked {0:#04x}, where bit 0 marks `anchored`, bit 1 \
             `pruned`, and no other is set"
        )]
        Extensions(u8),
        /// A checkpoint pruned above its size, which no reader of the log takes.
        #[error("a checkpoint pruned below index {pruned}, above its size {size}")]
        Pruned {
            /// The pruned minimum.
            pruned: u64,
            /// The tree's size.
            size: u64,
        },
        /// A transcript hash's algorithm is none of the two.
        #[error("a hash marked {0}, neither SHA-256 (0) nor SHA-384 (1)")]
        Hash(u8),
        /// A transcript hash's length is not its algorithm's: no suite's hash.
        #[error(
            "a transcript hash of {length} bytes under {algorithm}, whose hash is {expected}: the \
             suite's hash, RFC 8446 section 4.4.1"
        )]
        Transcript {
            /// Its algorithm's name.
            algorithm: &'static str,
            /// Its length.
            length: usize,
            /// The algorithm's.
            expected: usize,
        },
        /// The server an exception names is no host name.
        #[error("a server that is no host name an exception can name")]
        Server,
        /// A quote's selection names no PCR, or one beyond the highest.
        #[error(
            "a selection of PCRs that names none, or one beyond PCR {}",
            Pcrs::HIGHEST
        )]
        Pcrs,
    }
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

    /// A checkpoint of the brake log: its size, its root, and the
    /// extensions its byte marks, in their order.
    fn checkpoint(&mut self) -> Result<CheckpointHead, Unread> {
        let size = u64::from_be_bytes(self.array()?);
        let root = self.array()?;
        let marked = self.byte()?;
        if marked & !(ANCHORED | PRUNED) != 0 {
            return Err(Unread::Extensions(marked));
        }
        let mut count = |bit: u8| -> Result<Option<u64>, Unread> {
            (marked & bit != 0)
                .then(|| self.array().map(u64::from_be_bytes))
                .transpose()
        };
        let anchored = count(ANCHORED)?;
        let pruned = count(PRUNED)?;
        CheckpointHead {
            size,
            root,
            anchored,
            pruned,
        }
        .checked()
    }

    /// A transcript hash: its algorithm's byte, then the hash, of that
    /// algorithm's length.
    fn transcript(&mut self) -> Result<TranscriptHash, Unread> {
        let (algorithm, expected) = match self.byte()? {
            SHA_256 => ("SHA-256", 32),
            SHA_384 => ("SHA-384", 48),
            other => return Err(Unread::Hash(other)),
        };
        let hash = self.field(LARGEST_TRANSCRIPT)?;
        TranscriptHash::of(hash)
            .filter(|read| read.bytes().len() == expected)
            .ok_or(Unread::Transcript {
                algorithm,
                length: hash.len(),
                expected,
            })
    }

    /// A digest's byte.
    fn digest(&mut self) -> Result<SignatureDigest, Unread> {
        match self.byte()? {
            SHA_256 => Ok(SignatureDigest::Sha256),
            SHA_384 => Ok(SignatureDigest::Sha384),
            other => Err(Unread::Hash(other)),
        }
    }

    /// The host name an exception names: lower case, as
    /// `atomos_cryptography::tls::Exceptions` names a server.
    fn server(&mut self) -> Result<String, Unread> {
        let name = std::str::from_utf8(self.field(LARGEST_SERVER)?).map_err(|_| Unread::Server)?;
        let named = !name.is_empty()
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte)
            });
        if !named {
            return Err(Unread::Server);
        }
        Ok(name.to_owned())
    }

    /// A selection of PCRs, three bytes of bits.
    fn pcrs(&mut self) -> Result<Pcrs, Unread> {
        let [low, middle, high] = self.array()?;
        Pcrs::from_bits(u32::from_le_bytes([low, middle, high, 0]))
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
        Answer, BootStart, CheckpointHead, Curve, KeyPublic, LARGEST, LARGEST_EPOCH_KEY,
        LARGEST_MESSAGES, LARGEST_QUALIFYING, Operation, Pcrs, Purpose, RETIRED_OPERATIONS,
        RETIRED_PURPOSES, Request, Role, SignatureDigest, TranscriptHash, Unread,
    };

    /// Verifies: REQ-TPM-7, REQ-TPM-30. Technique: exhaustive. Oracle:
    /// specification (the protocol's table of purposes and operations).
    #[test]
    fn an_operation_is_named_by_its_purpose_and_its_own_word() {
        let named: Vec<String> = Operation::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            named,
            [
                "journal-anchor.create",
                "journal-anchor.check",
                "journal-anchor.sign-boot-start",
                "brake-checkpoint.create",
                "brake-checkpoint.sign-checkpoint",
                "attestation.create",
                "attestation.quote",
                "tls-server.sign-certificate-verify",
                "tls-client.sign-certificate-verify",
                "eap-tls-client.sign-certificate-verify-1-2",
            ]
        );
        for operation in Operation::ALL {
            assert_eq!(Operation::named(&operation.to_string()), Some(operation));
            assert!(Purpose::ALL.contains(&operation.purpose()));
        }
        assert_eq!(Operation::named("journal-anchor.sign"), None);
    }

    /// Verifies: REQ-TPM-30. Technique: exhaustive. Oracle: specification
    /// (the coordinator's P4 of 2026-12-29: each purpose's byte and word
    /// once). The table as written: its bytes and words, each once, and
    /// each operation's byte once within its purpose.
    #[test]
    fn each_purpose_has_its_byte_and_word_once_and_each_operation_its_byte_within_it() {
        let table: Vec<(u8, &str)> = Purpose::ALL
            .iter()
            .map(|purpose| (purpose.byte(), purpose.word()))
            .collect();
        assert_eq!(
            table,
            [
                (1, "journal-anchor"),
                (2, "brake-checkpoint"),
                (3, "attestation"),
                (7, "tls-server"),
                (8, "tls-client"),
                (9, "eap-tls-client"),
            ]
        );
        let operations: Vec<(u8, u8)> = Operation::ALL
            .iter()
            .map(|operation| (operation.purpose().byte(), operation.byte()))
            .collect();
        assert_eq!(
            operations,
            [
                (1, 1),
                (1, 2),
                (1, 3),
                (2, 1),
                (2, 2),
                (3, 1),
                (3, 2),
                (7, 1),
                (8, 1),
                (9, 1)
            ]
        );
    }

    /// Verifies: REQ-TPM-30. Technique: exhaustive. Oracle: specification
    /// (the coordinator's P4 of 2026-12-29: "a byte or word is never
    /// reused"). No purpose or operation of the table has a byte or a word
    /// a gone one had, and no gone row is written twice.
    #[test]
    fn no_byte_or_word_of_a_gone_purpose_or_operation_is_given_again() {
        for purpose in Purpose::ALL {
            assert!(
                !RETIRED_PURPOSES
                    .iter()
                    .any(|&(byte, word)| byte == purpose.byte() || word == purpose.word()),
                "{} has a gone purpose's byte or word",
                purpose.word()
            );
        }
        for operation in Operation::ALL {
            let of = operation.purpose().byte();
            assert!(
                !RETIRED_OPERATIONS.iter().any(|&(purpose, byte, word)| {
                    purpose == of && (byte == operation.byte() || word == operation.own_word())
                }),
                "{operation} has a gone operation's byte or word"
            );
        }
        let mut purposes: Vec<u8> = RETIRED_PURPOSES.iter().map(|&(byte, _)| byte).collect();
        purposes.sort_unstable();
        purposes.dedup();
        assert_eq!(purposes.len(), RETIRED_PURPOSES.len());
        let mut operations: Vec<(u8, u8)> = RETIRED_OPERATIONS
            .iter()
            .map(|&(purpose, byte, _)| (purpose, byte))
            .collect();
        operations.sort_unstable();
        operations.dedup();
        assert_eq!(operations.len(), RETIRED_OPERATIONS.len());
    }

    /// Any checkpoint a reader of the log takes.
    fn checkpoint() -> impl Strategy<Value = CheckpointHead> {
        (
            any::<u64>(),
            any::<[u8; 32]>(),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(size, root, anchored, pruned)| CheckpointHead {
                size,
                root,
                anchored,
                pruned: pruned.map(|pruned| pruned.min(size)),
            })
    }

    /// Any request.
    fn request() -> impl Strategy<Value = Request> {
        let key = proptest::collection::vec(any::<u8>(), 0..64);
        prop_oneof![
            Just(Request::CreateJournalAnchor),
            key.clone()
                .prop_map(|kept| Request::CheckJournalAnchor { kept }),
            (
                key.clone(),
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
            Just(Request::CreateBrakeCheckpoint),
            (key.clone(), checkpoint())
                .prop_map(|(kept, checkpoint)| Request::SignCheckpoint { kept, checkpoint }),
            Just(Request::CreateAttestation),
            (
                key,
                proptest::collection::vec(0..=Pcrs::HIGHEST, 1..8),
                proptest::collection::vec(any::<u8>(), 0..=LARGEST_QUALIFYING)
            )
                .prop_map(|(kept, pcrs, qualifying)| Request::Quote {
                    kept,
                    pcrs: Pcrs::of(&pcrs).expect("a selection"),
                    qualifying
                }),
            (
                any::<bool>(),
                proptest::collection::vec(any::<u8>(), 0..64),
                proptest::collection::vec(any::<u8>(), 48)
            )
                .prop_map(|(server, kept, hash)| Request::SignCertificateVerify {
                    role: if server { Role::Server } else { Role::Client },
                    kept,
                    transcript: TranscriptHash::of(&hash[..if hash[0] % 2 == 0 { 32 } else { 48 }])
                        .expect("a hash"),
                }),
            (
                proptest::collection::vec(any::<u8>(), 0..64),
                "[a-z0-9][a-z0-9.-]{0,40}",
                any::<bool>(),
                proptest::collection::vec(any::<u8>(), 0..256)
            )
                .prop_map(|(kept, server, long, messages)| {
                    Request::SignCertificateVerify12 {
                        kept,
                        server,
                        digest: if long {
                            SignatureDigest::Sha384
                        } else {
                            SignatureDigest::Sha256
                        },
                        messages,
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
            (bytes.clone(), bytes.clone())
                .prop_map(|(kept, area)| Answer::Attesting { kept, area }),
            public.prop_map(Answer::Checked),
            bytes.clone().prop_map(Answer::Signed),
            (bytes.clone(), bytes).prop_map(|(attested, signature)| Answer::Quoted {
                attested,
                signature
            }),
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
                Answer::Attesting { .. } => Operation::CreateAttestation,
                Answer::Checked(_) => Operation::CheckJournalAnchor,
                Answer::Signed(_) | Answer::Refused(_) => Operation::SignBootStart,
                Answer::Quoted { .. } => Operation::Quote,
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

    /// Verifies: REQ-TPM-31, REQ-TPM-32. Technique: syntax, boundary.
    /// Oracle: specification (the protocol's layout; TPM 2.0 Part 2
    /// §10.4.3, §10.6.2; `atomos_ledger::checkpoint::read`).
    #[test]
    fn a_checkpoint_or_a_quote_that_is_not_one_is_refused_naming_why() {
        // A checkpoint: size, root, its extensions' byte, their counts.
        let mut signed = vec![1, 2, 2, 0, 0];
        signed.extend_from_slice(&4u64.to_be_bytes());
        signed.extend_from_slice(&[0; 32]);
        let marked = |mut record: Vec<u8>, marked: u8, counts: &[u64]| {
            record.push(marked);
            for count in counts {
                record.extend_from_slice(&count.to_be_bytes());
            }
            Request::read(&record)
        };
        assert!(marked(signed.clone(), 0, &[]).is_ok());
        assert!(marked(signed.clone(), 3, &[9, 4]).is_ok());
        assert_eq!(marked(signed.clone(), 4, &[]), Err(Unread::Extensions(4)));
        assert_eq!(marked(signed.clone(), 2, &[]), Err(Unread::Short));
        assert_eq!(
            marked(signed.clone(), 2, &[5]),
            Err(Unread::Pruned { pruned: 5, size: 4 })
        );
        let pruned = Request::SignCheckpoint {
            kept: Vec::new(),
            checkpoint: CheckpointHead {
                size: 4,
                root: [0; 32],
                anchored: None,
                pruned: Some(5),
            },
        };
        assert_eq!(pruned.encoded(), Err(Unread::Pruned { pruned: 5, size: 4 }));
        // A quote: three bytes of PCRs, then the qualifying data.
        let quote = |pcrs: [u8; 3], qualifying: usize| {
            let mut record = vec![1, 3, 2, 0, 0];
            record.extend_from_slice(&pcrs);
            record.extend_from_slice(&u16::try_from(qualifying).expect("short").to_be_bytes());
            record.extend(std::iter::repeat_n(0, qualifying));
            Request::read(&record)
        };
        assert_eq!(
            quote([0x80, 0x08, 0x00], LARGEST_QUALIFYING),
            Ok(Request::Quote {
                kept: Vec::new(),
                pcrs: Pcrs::of(&[7, 11]).expect("a selection"),
                qualifying: vec![0; LARGEST_QUALIFYING],
            })
        );
        assert_eq!(quote([0, 0, 0], 0), Err(Unread::Pcrs));
        assert!(matches!(
            quote([0x80, 0, 0], LARGEST_QUALIFYING + 1),
            Err(Unread::Long { .. })
        ));
        // A verifier's nonce is 32 bytes; 40, which a SHA-256-only TPM
        // would refuse as its own error, is refused here by name.
        assert_eq!(LARGEST_QUALIFYING, 32);
        assert_eq!(
            quote([0x80, 0, 0], 40),
            Err(Unread::Long {
                length: 40,
                largest: 32
            })
        );
        assert_eq!(Pcrs::of(&[]), Err(Unread::Pcrs));
        assert_eq!(Pcrs::of(&[24]), Err(Unread::Pcrs));
        assert_eq!(
            Pcrs::of(&[23, 0, 23]).expect("a selection").numbers(),
            [0, 23]
        );
        // Each answer of the two purposes reads back for its operation.
        for (answer, operation) in [
            (
                Answer::Created {
                    kept: vec![1],
                    public: KeyPublic {
                        curve: Curve::P384,
                        spki: vec![2],
                        name: vec![3],
                    },
                },
                Operation::CreateBrakeCheckpoint,
            ),
            (Answer::Signed(vec![4]), Operation::SignCheckpoint),
            (
                Answer::Attesting {
                    kept: vec![5],
                    area: vec![6],
                },
                Operation::CreateAttestation,
            ),
            (
                Answer::Quoted {
                    attested: vec![7],
                    signature: vec![8],
                },
                Operation::Quote,
            ),
        ] {
            let record = answer.encoded().expect("encoded");
            assert_eq!(Answer::read(&record, operation), Ok(answer));
        }
    }

    /// Verifies: REQ-TPM-7, REQ-TPM-36. Technique: boundary. Oracle:
    /// specification. The largest request and the largest answer the
    /// fields allow are records the reader takes, by construction: no
    /// record written is larger than [`LARGEST`].
    #[test]
    fn the_largest_request_and_answer_fit_a_record() {
        let largest = super::LARGEST_FIELD;
        let request = Request::SignCertificateVerify12 {
            kept: vec![7; largest],
            server: "a".repeat(super::LARGEST_SERVER),
            digest: SignatureDigest::Sha384,
            messages: vec![1; LARGEST_MESSAGES],
        };
        let record = request.encoded().expect("encoded");
        assert!(record.len() <= LARGEST, "{}", record.len());
        assert_eq!(Request::read(&record), Ok(request));
        let answer = Answer::Created {
            kept: vec![7; largest],
            public: KeyPublic {
                curve: Curve::P384,
                spki: vec![7; largest],
                name: vec![7; largest],
            },
        };
        let record = answer.encoded().expect("encoded");
        assert!(record.len() <= LARGEST, "{}", record.len());
        let long = Request::SignCertificateVerify12 {
            kept: Vec::new(),
            server: "a".to_owned(),
            digest: SignatureDigest::Sha256,
            messages: vec![1; LARGEST_MESSAGES + 1],
        };
        assert_eq!(
            long.encoded(),
            Err(Unread::Long {
                length: LARGEST_MESSAGES + 1,
                largest: LARGEST_MESSAGES
            })
        );
    }

    /// Verifies: REQ-TPM-30. Technique: partition. Oracle: specification
    /// (the coordinator's ruling of 2026-12-31: the bytes 4 to 6 are the
    /// engine's signing keys', the TLS purposes 7 to 9). A request of the
    /// byte 4, 5 or 6 is of no purpose this table has: refused, naming the
    /// purpose and the operation, never read as a TLS key's.
    #[test]
    fn the_bytes_4_to_6_are_no_tls_purpose_s_and_are_refused() {
        for purpose in 4..=6 {
            assert_eq!(
                Request::read(&[1, purpose, 1]),
                Err(Unread::Operation {
                    purpose,
                    operation: 1
                })
            );
        }
    }

    /// Verifies: REQ-TPM-35, REQ-TPM-36. Technique: syntax, boundary.
    /// Oracle: specification (RFC 8446 section 4.4.1: the transcript hash
    /// is the suite's hash). A transcript hash of another length than its
    /// algorithm's, an algorithm or a digest of neither byte, and a server
    /// that is no host name are refused by name as the request is read.
    #[test]
    fn a_tls_request_that_is_not_one_is_refused_naming_why() {
        let certificate_verify = |purpose: u8, algorithm: u8, length: usize| {
            let mut record = vec![1, purpose, 1, 0, 1, 9, algorithm];
            record.extend_from_slice(&u16::try_from(length).expect("short").to_be_bytes());
            record.extend(std::iter::repeat_n(5, length));
            Request::read(&record)
        };
        assert_eq!(
            certificate_verify(7, 0, 32),
            Ok(Request::SignCertificateVerify {
                role: Role::Server,
                kept: vec![9],
                transcript: TranscriptHash::Sha256([5; 32])
            })
        );
        assert_eq!(
            certificate_verify(8, 1, 48),
            Ok(Request::SignCertificateVerify {
                role: Role::Client,
                kept: vec![9],
                transcript: TranscriptHash::Sha384([5; 48])
            })
        );
        for (algorithm, length, name, expected) in [
            (0, 48, "SHA-256", 32),
            (1, 32, "SHA-384", 48),
            (1, 40, "SHA-384", 48),
        ] {
            let refused = certificate_verify(7, algorithm, length).expect_err("refused");
            assert_eq!(
                refused,
                Unread::Transcript {
                    algorithm: name,
                    length,
                    expected
                }
            );
            assert!(refused.to_string().contains("RFC 8446 section 4.4.1"));
        }
        assert_eq!(certificate_verify(7, 2, 32), Err(Unread::Hash(2)));
        assert!(matches!(
            certificate_verify(7, 0, 65),
            Err(Unread::Long {
                length: 65,
                largest: 64
            })
        ));
        let twelve = |server: &[u8], digest: u8| {
            let mut record = vec![1, 9, 1, 0, 0];
            record.extend_from_slice(&u16::try_from(server.len()).expect("short").to_be_bytes());
            record.extend_from_slice(server);
            record.extend_from_slice(&[digest, 0, 0]);
            Request::read(&record)
        };
        assert_eq!(
            twelve(b"radius.example", 1),
            Ok(Request::SignCertificateVerify12 {
                kept: Vec::new(),
                server: "radius.example".to_owned(),
                digest: SignatureDigest::Sha384,
                messages: Vec::new()
            })
        );
        for server in [&b""[..], b"Radius.example", b"radius example", b"\xff"] {
            assert_eq!(twelve(server, 0), Err(Unread::Server), "{server:?}");
        }
        assert_eq!(twelve(b"radius.example", 3), Err(Unread::Hash(3)));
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
