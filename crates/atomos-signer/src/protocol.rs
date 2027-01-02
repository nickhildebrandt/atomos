// SPDX-License-Identifier: Apache-2.0

//! What is asked of the signer and what it answers, on its socket: a
//! request and its answer, each a record of its own, its first byte the
//! protocol's version -- one of each per connection to the device signer
//! ([`crate::client`]), one after another on a build's session with the
//! signer beside it ([`crate::session`]).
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
//! | 1 | `journal-anchor` | the journal's anchor key, made again from its template at each use and signing in decision 0065's moment alone |
//! | 2 | `brake-checkpoint` | the velocity brake log's checkpoint key, signing the log's checkpoints alone |
//! | 3 | `attestation` | the attestation key, quoting the TPM's PCRs |
//! | 4 | `secure-boot-db` | a project's Secure Boot db key, signing a UKI's Authenticode |
//! | 5 | `kernel-module` | the key a kernel's modules are signed with |
//! | 6 | `pcr-policy` | a machine's first PCR policy key, signing what PCR 11 is to hold as the stub leaves it |
//! | 7 | `tls-server` | a TLS server's key, signing its TLS 1.3 `CertificateVerify` alone |
//! | 8 | `tls-client` | a TLS client's key, signing its TLS 1.3 `CertificateVerify` alone |
//! | 9 | `eap-tls-client` | an EAP-TLS client's key, signing TLS 1.2's client `CertificateVerify` alone, under a declared exception of its server |
//! | 10 | `machine-key` | none of its own: makes a machine's `keys: [generate]` pairs and keeps their private halves for the operator |
//! | 11 | `pcr-policy-ready` | a machine's `ready` phase's PCR policy key, signing what PCR 11 is to hold once `sysinit` and `ready` are measured |
//!
//! Purposes 1 to 3 are the device signer's, its keys in the TPM
//! (`atomos-device-signer`); 4 to 6, 10 and 11 are those of the signer that
//! answers a build -- beside it on an administrator's computer,
//! `atomos-signer` on the Management Plane, the owner's command on the
//! release machine -- which holds the keys a build never holds (decision
//! 0056 as amended 2026-12-30; roadmap M15.155). 7 to 9 are the TLS
//! purposes (the coordinator's ruling on coretech-r121 B-3); 11 is the
//! second PCR policy key's, 12 on 01-keyprocess's (the coordinator's ruling
//! of 2026-12-31 16:2x). Each signer refuses the purposes whose keys it does
//! not hold.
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
//! | `journal-anchor.check` | the anchor key's name |
//! | `journal-anchor.sign-boot-start` | the anchor key's name, the boot's ID (16), the anchor count (8), the epoch key's public half |
//! | `brake-checkpoint.create` | none |
//! | `brake-checkpoint.sign-checkpoint` | the kept key, the tree's size (8), its root (32), which extensions follow (1: bit 0 `anchored`, bit 1 `pruned`), each one's count (8) |
//! | `attestation.create` | none |
//! | `attestation.quote` | the kept key, the PCRs of the SHA-256 bank (3: PCR `n` bit `n % 8` of byte `n / 8`), the qualifying data |
//! | `secure-boot-db.certificate`, `kernel-module.certificate`, `pcr-policy.public`, `pcr-policy-ready.public` | none |
//! | `secure-boot-db.sign-authenticode` | the image's length (8); the UKI itself beside the record, a sealed file in memory handed as a descriptor (`SCM_RIGHTS`) |
//! | `kernel-module.sign-module` | the module's length (8); the module itself beside the record, a sealed file in memory handed as a descriptor |
//! | `pcr-policy.sign-policy` | the image's length (8), how many banks follow (1), each its algorithm (2: TPM 2.0's `TPM_ALG_ID`); the UKI itself beside the record, a sealed file in memory handed as a descriptor |
//! | `pcr-policy-ready.sign-policy` | as `pcr-policy.sign-policy`, then whether the machine's barrier measures `atomos-pools` before `sysinit` (1: 0 no, 1 yes) |
//! | `machine-key.pair-ssh` | the pair's name (UTF-8, at most [`LARGEST_KEY_NAME`]), the public half's comment (UTF-8, at most [`LARGEST_COMMENT`]) |
//! | `tls-server.sign-certificate-verify`, `tls-client.sign-certificate-verify` | the key, as its holder keeps it, the transcript hash's algorithm (1: 0 SHA-256, 1 SHA-384), the transcript hash |
//! | `eap-tls-client.sign-certificate-verify-1-2` | the key, the server the exception names (a host name), the signature's digest (1: 0 SHA-256, 1 SHA-384), the handshake messages |
//! | answer | version (1), whether done (1: 0 done, 1 refused), then the operation's or the refusal's fields |
//! | anchor | the curve (1: 0 P-256, 1 P-384), the public key (DER), its TPM name, its public area (`TPM2B_PUBLIC`) |
//! | created | the kept key, the curve, the public key (DER), its TPM name |
//! | attesting | the kept key, its public area (`TPM2B_PUBLIC`) |
//! | signed | the signature (DER) |
//! | quoted | the attestation (`TPM2B_ATTEST`), its signature (`TPMT_SIGNATURE`) |
//! | certificate | the certificate (DER) |
//! | public | the key's public half (`SubjectPublicKeyInfo`, PEM: as a UKI's `.pcrpkey` carries it) |
//! | signatures | how many follow (1), each a signature, in the order of the banks asked |
//! | paired | the public half, as `authorized_keys` takes it (UTF-8), whether the signer made it now (1: 0 kept, 1 made) |
//! | refused | why, UTF-8 |
//!
//! **What the signer of a build signs: nothing it did not hash itself.**
//! No request carries a digest, a value to be signed or bytes to be
//! signed (the coordinator's ruling 1 on the enginesigning review); what is
//! signed is handed whole beside the request, in a file in memory sealed
//! against any change, and the signer reads it, holds it to what it is to
//! be, and hashes it:
//!
//! - **a UKI's Authenticode**: the signer holds the image to a PE image
//!   carrying no signature yet, works out its Authenticode digest
//!   (`atomos_image::authenticode`), builds the signed attributes that name
//!   it -- the `SpcIndirectDataContent`, and the attributes that name that
//!   -- and signs their SHA-256 (`atomos_image::signed_data`);
//! - **a kernel module**: its signature carries no signed attributes -- the
//!   kernel refuses one that does -- so the signer holds the module to an
//!   unsigned ELF relocatable object of the machine's and signs its
//!   SHA-256, which it works out itself;
//! - **a PCR policy**: the signer holds the UKI to one whose `.pcrpkey` is
//!   its own key's public half, measures what PCR 11 will hold as systemd's
//!   stub measures it (`atomos_image::pcr::measured`), works out TPM2's
//!   `PolicyPCR` digest of that (`atomos_image::pcr::policy`) and signs it,
//!   once for each bank asked;
//! - **the `ready` phase's PCR policy**: the same, the UKI held to one whose
//!   initramfs ends with the archive of the signer's own `ready` key
//!   (`atomos_image::pcr::laid`), and the policy worked out once the phase's
//!   words are measured after the stub's value (`atomos_image::pcr::after`):
//!   `sysinit` and `ready`, headed by `atomos-pools` where the request says
//!   the machine's barrier measures it -- one of two fixed paths, never a
//!   word or a value a caller names;
//! - **a certificate or a public half**: nothing is signed;
//! - **a machine's key pair**: the signer is handed a name and a comment,
//!   makes the pair itself or reads the one it kept, keeps the private half
//!   for the operator and answers the public half alone.
//!
//! The build never receives a key.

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

/// The largest TPM name the protocol carries: a name algorithm's identifier
/// (2) and its digest, at most SHA-512's 64 bytes -- a `TPM2B_NAME` of an
/// object (TPM 2.0 Part 2, §10.5.3).
pub const LARGEST_NAME: usize = 2 + 64;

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

/// The largest kernel module the signer is handed: OpenZFS's largest,
/// `zfs.ko`, is a few mebibytes stripped and under a hundred with its
/// debugging sections; a quarter of a gibibyte bounds what the signer reads
/// into its memory.
pub const LARGEST_MODULE: u64 = 256 << 20;

/// The largest UKI the signer is handed: a kernel and an initrd of an
/// image are tens of mebibytes, a hundred or two with every firmware
/// file; a gibibyte bounds what the signer reads into its memory, well
/// below the four a PE image's 32-bit offsets can say.
pub const LARGEST_IMAGE: u64 = 1 << 30;

/// The longest name of a machine's key pair: `ssh-` and an account's name,
/// which is at most 32 characters (useradd(8)).
pub const LARGEST_KEY_NAME: usize = 64;

/// The longest comment of a pair's public half: the account and the
/// machine, `nick@gw`.
pub const LARGEST_COMMENT: usize = 255;

/// What a key in the TPM is for. Each purpose has its own key and its own
/// operations, and a caller is admitted to an operation of a purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    /// The journal's anchor key (roadmap M4.123): signs the start of a boot
    /// in decision 0065's moment alone. The TPM makes it again from its
    /// template at each use, so a caller keeps nothing of it but its public
    /// half and the name it holds it to.
    JournalAnchor,
    /// The velocity brake log's checkpoint key (decision 0097): signs the
    /// brake log's checkpoints alone, each a note the signer writes itself.
    /// Asked by no program yet: the log's move onto it, and this purpose's
    /// new name, are 01-brakestateless's (item 4).
    BrakeCheckpoint,
    /// The attestation key (roadmap M18.4): quotes the TPM's PCRs over the
    /// qualifying data a verifier gave.
    Attestation,
    /// A project's Secure Boot db key (Q-405, decision 0037): signs the
    /// Authenticode of a UKI the project's build made.
    SecureBootDb,
    /// The key a kernel's modules are signed with ([decision 0054]): the
    /// project's db key on an administrator's computer, the release's own
    /// module key on the release machine.
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    KernelModule,
    /// A machine's PCR policy key (decision 0065): signs what PCR 11 is to
    /// hold for the machine's images.
    PcrPolicy,
    /// A TLS server's key: signs its TLS 1.3 `CertificateVerify` alone.
    TlsServer,
    /// A TLS client's key: signs its TLS 1.3 `CertificateVerify` alone.
    TlsClient,
    /// An EAP-TLS client's key (47-dot1x's own): signs TLS 1.2's client
    /// `CertificateVerify` alone, under a declared exception of its server
    /// (Q-412), and never a TLS 1.3 input.
    EapTlsClient,
    /// A machine's key pairs its configuration has a build make
    /// (`keys: [generate]`): an account's SSH key, made by the signer, its
    /// private half kept by the signer for the operator, its public half
    /// answered.
    MachineKey,
    /// A machine's `ready` phase's PCR policy key (decision 0065 as
    /// amended): signs what PCR 11 is to hold once the system runs, which a
    /// person's data is sealed to -- a key of its own, never the first.
    PcrPolicyReady,
}

impl Purpose {
    /// Every purpose, in the order of their bytes.
    pub const ALL: [Self; 11] = [
        Self::JournalAnchor,
        Self::BrakeCheckpoint,
        Self::Attestation,
        Self::SecureBootDb,
        Self::KernelModule,
        Self::PcrPolicy,
        Self::TlsServer,
        Self::TlsClient,
        Self::EapTlsClient,
        Self::MachineKey,
        Self::PcrPolicyReady,
    ];

    /// Its row of the one table: its byte on the socket and its word, as an
    /// admission names it. A byte or a word written here is never given to
    /// another purpose, also after this one is gone.
    const fn row(self) -> (u8, &'static str) {
        match self {
            Self::JournalAnchor => (1, "journal-anchor"),
            Self::BrakeCheckpoint => (2, "brake-checkpoint"),
            Self::Attestation => (3, "attestation"),
            Self::SecureBootDb => (4, "secure-boot-db"),
            Self::KernelModule => (5, "kernel-module"),
            Self::PcrPolicy => (6, "pcr-policy"),
            Self::TlsServer => (7, "tls-server"),
            Self::TlsClient => (8, "tls-client"),
            Self::EapTlsClient => (9, "eap-tls-client"),
            Self::MachineKey => (10, "machine-key"),
            Self::PcrPolicyReady => (11, "pcr-policy-ready"),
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
    /// The anchor key of this moment made again and held to the name its
    /// caller holds.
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
    /// The db key's certificate.
    DbCertificate,
    /// A UKI's Authenticode signed by the db key.
    SignAuthenticode,
    /// The module key's certificate.
    ModuleCertificate,
    /// A kernel module signed by the module key.
    SignModule,
    /// The PCR policy key's public half.
    PolicyPublic,
    /// What PCR 11 is to hold, signed by the PCR policy key in each bank
    /// asked.
    SignPolicy,
    /// A TLS 1.3 server's `CertificateVerify` signed by its key.
    SignServerCertificateVerify,
    /// A TLS 1.3 client's `CertificateVerify` signed by its key.
    SignClientCertificateVerify,
    /// TLS 1.2's client `CertificateVerify` signed by an EAP-TLS client's key.
    SignEapTlsCertificateVerify12,
    /// An account's SSH key pair, made or kept by the signer: its public
    /// half answered.
    PairSsh,
    /// The `ready` phase's PCR policy key's public half.
    ReadyPolicyPublic,
    /// What PCR 11 is to hold in the `ready` phase, signed by its key in
    /// each bank asked.
    SignReadyPolicy,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 19] = [
        Self::CreateJournalAnchor,
        Self::CheckJournalAnchor,
        Self::SignBootStart,
        Self::CreateBrakeCheckpoint,
        Self::SignCheckpoint,
        Self::CreateAttestation,
        Self::Quote,
        Self::DbCertificate,
        Self::SignAuthenticode,
        Self::ModuleCertificate,
        Self::SignModule,
        Self::PolicyPublic,
        Self::SignPolicy,
        Self::SignServerCertificateVerify,
        Self::SignClientCertificateVerify,
        Self::SignEapTlsCertificateVerify12,
        Self::PairSsh,
        Self::ReadyPolicyPublic,
        Self::SignReadyPolicy,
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
            Self::DbCertificate => (Purpose::SecureBootDb, 1, "certificate"),
            Self::SignAuthenticode => (Purpose::SecureBootDb, 2, "sign-authenticode"),
            Self::ModuleCertificate => (Purpose::KernelModule, 1, "certificate"),
            Self::SignModule => (Purpose::KernelModule, 2, "sign-module"),
            Self::PolicyPublic => (Purpose::PcrPolicy, 1, "public"),
            Self::SignPolicy => (Purpose::PcrPolicy, 2, "sign-policy"),
            Self::SignServerCertificateVerify => (Purpose::TlsServer, 1, "sign-certificate-verify"),
            Self::SignClientCertificateVerify => (Purpose::TlsClient, 1, "sign-certificate-verify"),
            Self::SignEapTlsCertificateVerify12 => {
                (Purpose::EapTlsClient, 1, "sign-certificate-verify-1-2")
            }
            Self::PairSsh => (Purpose::MachineKey, 1, "pair-ssh"),
            Self::ReadyPolicyPublic => (Purpose::PcrPolicyReady, 1, "public"),
            Self::SignReadyPolicy => (Purpose::PcrPolicyReady, 2, "sign-policy"),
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

/// How large a PCR policy key is, in bits: the one RSA size every TPM
/// loads.
pub const KEY_BITS: u32 = 2048;

/// A PCR policy key's public exponent, `2^16 + 1`: the one every TPM loads,
/// which TPM2 also writes as nought.
pub const EXPONENT: u32 = 65_537;

atomos_error::error! {
    /// Why a PCR policy key is not one every TPM loads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unloadable {
        /// A key of another kind than RSA.
        #[error("it is not an RSA key; a TPM loads RSA-{KEY_BITS}")]
        NotRsa,
        /// An RSA key of another size.
        #[error("it is RSA-{bits}; a TPM loads RSA-{KEY_BITS}")]
        Size {
            /// Its size, in bits.
            bits: u32,
        },
        /// An RSA key of another exponent.
        #[error(
            "its exponent is {}; every TPM loads the exponent {EXPONENT}, and not every TPM another",
            exponent_said(exponent)
        )]
        Exponent {
            /// Its exponent, big-endian.
            exponent: Vec<u8>,
        },
    }
}

/// `exponent`, big-endian, as a number where it fits 64 bits, else by its
/// length.
fn exponent_said(exponent: &[u8]) -> String {
    if exponent.len() > 8 {
        return format!("of {} bytes", exponent.len());
    }
    exponent
        .iter()
        .fold(0_u64, |number, &byte| (number << 8) | u64::from(byte))
        .to_string()
}

/// Whether `key`, a PCR policy key's public half, is one every TPM loads:
/// RSA-[`KEY_BITS`] with the exponent [`EXPONENT`] -- the one rule the
/// signer that holds the key and the build that lays its public half both
/// hold it to.
///
/// Its modulus and exponent, big-endian, where it is: what the key is named
/// by.
///
/// # Errors
///
/// [`Unloadable`] for a key of another kind, size or exponent.
pub fn loadable_by_every_tpm(
    key: &atomos_cryptography::key::PublicKey,
) -> Result<(Vec<u8>, Vec<u8>), Unloadable> {
    let (modulus, exponent) = key.rsa_components().ok_or(Unloadable::NotRsa)?;
    let bits = key.bits();
    if bits != KEY_BITS {
        return Err(Unloadable::Size { bits });
    }
    if exponent != EXPONENT.to_be_bytes()[1..] {
        return Err(Unloadable::Exponent { exponent });
    }
    Ok((modulus, exponent))
}

/// A bank of PCRs, by the hash it extends with: what a PCR policy is signed
/// for, one signature each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bank {
    /// SHA-256's, `TPM_ALG_SHA256`.
    Sha256,
    /// SHA-384's, `TPM_ALG_SHA384`.
    Sha384,
}

impl Bank {
    /// Every bank, in the order of their algorithms.
    pub const ALL: [Self; 2] = [Self::Sha256, Self::Sha384];

    /// Its `TPM_ALG_ID` (TPM 2.0 Part 2, 6.3): its two bytes on the socket.
    #[must_use]
    pub const fn algorithm(self) -> u16 {
        match self {
            Self::Sha256 => 0x000B,
            Self::Sha384 => 0x000C,
        }
    }
}

/// The banks a PCR policy is signed for, one signature each: one bank at
/// least, each once, in the order of their algorithms -- so that one
/// request is one record whatever order a caller named them in. What PCR 11
/// is to hold in each the signer measures itself, of the image handed
/// beside the request: no value is carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banks {
    banks: Vec<Bank>,
}

impl Banks {
    /// `banks`, in the order of their algorithms.
    ///
    /// # Errors
    ///
    /// [`Unread::Banks`] where no bank is named or one twice.
    pub fn of(mut banks: Vec<Bank>) -> Result<Self, Unread> {
        banks.sort_unstable();
        let twice = banks
            .windows(2)
            .any(|pair| matches!(pair, [first, second] if first == second));
        if banks.is_empty() || twice {
            return Err(Unread::Banks);
        }
        Ok(Self { banks })
    }

    /// The SHA-256 bank alone: what every image's `.pcrsig` is signed for
    /// today.
    #[must_use]
    pub fn sha256() -> Self {
        Self {
            banks: vec![Bank::Sha256],
        }
    }

    /// The banks, in the order of their algorithms.
    #[must_use]
    pub fn banks(&self) -> &[Bank] {
        &self.banks
    }
}

/// A request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Make the journal's anchor key.
    CreateJournalAnchor,
    /// Hold the anchor key this moment makes to `name`.
    CheckJournalAnchor {
        /// The anchor key's TPM name, as its making answered it: at most
        /// [`LARGEST_NAME`] bytes.
        name: Vec<u8>,
    },
    /// Sign the start of a boot by the anchor key, where the one this moment
    /// makes is named `name`.
    SignBootStart {
        /// The anchor key's TPM name, as its making answered it: at most
        /// [`LARGEST_NAME`] bytes.
        name: Vec<u8>,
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
    /// The db key's certificate.
    DbCertificate,
    /// Sign a UKI's Authenticode by the db key: the image itself, whole
    /// and unsigned, handed beside the request as a sealed file in memory,
    /// whose Authenticode digest the signer works out itself.
    SignAuthenticode {
        /// How long the image is, in bytes: at most [`LARGEST_IMAGE`].
        length: u64,
    },
    /// The module key's certificate.
    ModuleCertificate,
    /// Sign a kernel module by the module key: the module itself, before
    /// it is compressed, handed beside the request as a sealed file in
    /// memory, which the signer checks and hashes itself.
    SignModule {
        /// How long the module is, in bytes: at most [`LARGEST_MODULE`].
        length: u64,
    },
    /// The PCR policy key's public half.
    PolicyPublic,
    /// Sign the policy of what PCR 11 will hold by the PCR policy key: the
    /// UKI itself, whole, handed beside the request as a sealed file in
    /// memory, which the signer measures itself.
    SignPolicy {
        /// How long the image is, in bytes: at most [`LARGEST_IMAGE`].
        length: u64,
        /// The banks a signature is asked for, one each.
        banks: Banks,
    },
    /// The `ready` phase's PCR policy key's public half.
    ReadyPolicyPublic,
    /// Sign the policy of what PCR 11 will hold in the `ready` phase by its
    /// key: the UKI itself, whole, handed beside the request as a sealed
    /// file in memory, which the signer measures itself, and after it the
    /// phase's words -- `sysinit` and `ready`, headed by `atomos-pools`
    /// where `pools` says the machine's barrier measures it.
    SignReadyPolicy {
        /// How long the image is, in bytes: at most [`LARGEST_IMAGE`].
        length: u64,
        /// The banks a signature is asked for, one each.
        banks: Banks,
        /// Whether the machine's barrier measures `atomos-pools` into PCR
        /// 11 before `sysinit`: one that keeps its device vault on a pool.
        pools: bool,
    },
    /// An account's SSH key pair: the one kept as `name`, or one made and
    /// kept as it.
    PairSsh {
        /// What the pair is kept as: `ssh-<account>`, at most
        /// [`LARGEST_KEY_NAME`] bytes.
        name: String,
        /// What its public half says of whose it is: at most
        /// [`LARGEST_COMMENT`] bytes.
        comment: String,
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
            Self::DbCertificate => Operation::DbCertificate,
            Self::SignAuthenticode { .. } => Operation::SignAuthenticode,
            Self::ModuleCertificate => Operation::ModuleCertificate,
            Self::SignModule { .. } => Operation::SignModule,
            Self::PolicyPublic => Operation::PolicyPublic,
            Self::SignPolicy { .. } => Operation::SignPolicy,
            Self::SignCertificateVerify {
                role: Role::Server, ..
            } => Operation::SignServerCertificateVerify,
            Self::SignCertificateVerify {
                role: Role::Client, ..
            } => Operation::SignClientCertificateVerify,
            Self::SignCertificateVerify12 { .. } => Operation::SignEapTlsCertificateVerify12,
            Self::PairSsh { .. } => Operation::PairSsh,
            Self::ReadyPolicyPublic => Operation::ReadyPolicyPublic,
            Self::SignReadyPolicy { .. } => Operation::SignReadyPolicy,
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
            Self::CreateJournalAnchor
            | Self::CreateBrakeCheckpoint
            | Self::CreateAttestation
            | Self::DbCertificate
            | Self::ModuleCertificate
            | Self::PolicyPublic
            | Self::ReadyPolicyPublic => {}
            Self::SignAuthenticode { length } => {
                if *length > LARGEST_IMAGE {
                    return Err(Unread::Image(*length));
                }
                record.extend_from_slice(&length.to_be_bytes());
            }
            Self::SignModule { length } => {
                if *length > LARGEST_MODULE {
                    return Err(Unread::Module(*length));
                }
                record.extend_from_slice(&length.to_be_bytes());
            }
            Self::PairSsh { name, comment } => {
                field(&mut record, name.as_bytes(), LARGEST_KEY_NAME)?;
                field(&mut record, comment.as_bytes(), LARGEST_COMMENT)?;
            }
            Self::SignPolicy { length, banks } => policy_of(&mut record, *length, banks)?,
            Self::SignReadyPolicy {
                length,
                banks,
                pools,
            } => {
                policy_of(&mut record, *length, banks)?;
                record.push(u8::from(*pools));
            }
            Self::CheckJournalAnchor { name } => field(&mut record, name, LARGEST_NAME)?,
            Self::SignBootStart { name, start } => {
                field(&mut record, name, LARGEST_NAME)?;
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
                name: at.field(LARGEST_NAME)?.to_vec(),
            },
            Operation::SignBootStart => Self::SignBootStart {
                name: at.field(LARGEST_NAME)?.to_vec(),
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
            Operation::DbCertificate => Self::DbCertificate,
            Operation::SignAuthenticode => Self::SignAuthenticode {
                length: at.image()?,
            },
            Operation::ModuleCertificate => Self::ModuleCertificate,
            Operation::SignModule => {
                let length = u64::from_be_bytes(at.array()?);
                if length > LARGEST_MODULE {
                    return Err(Unread::Module(length));
                }
                Self::SignModule { length }
            }
            Operation::PolicyPublic => Self::PolicyPublic,
            Operation::SignPolicy => Self::SignPolicy {
                length: at.image()?,
                banks: at.banks()?,
            },
            Operation::ReadyPolicyPublic => Self::ReadyPolicyPublic,
            Operation::SignReadyPolicy => Self::SignReadyPolicy {
                length: at.image()?,
                banks: at.banks()?,
                pools: match at.byte()? {
                    0 => false,
                    1 => true,
                    other => return Err(Unread::Pools(other)),
                },
            },
            Operation::PairSsh => Self::PairSsh {
                name: at.text(LARGEST_KEY_NAME)?,
                comment: at.text(LARGEST_COMMENT)?,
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

/// The fields a request to sign a PCR policy starts with: the length of
/// the UKI handed beside it, at most [`LARGEST_IMAGE`], and the banks, each
/// its algorithm after their count.
///
/// # Errors
///
/// [`Unread::Image`] for a longer image.
fn policy_of(record: &mut Vec<u8>, length: u64, banks: &Banks) -> Result<(), Unread> {
    if length > LARGEST_IMAGE {
        return Err(Unread::Image(length));
    }
    record.extend_from_slice(&length.to_be_bytes());
    // Each bank once, two banks: the count is a byte.
    record.push(u8::try_from(banks.banks.len()).unwrap_or(u8::MAX));
    for bank in &banks.banks {
        record.extend_from_slice(&bank.algorithm().to_be_bytes());
    }
    Ok(())
}

/// A key's public half, as the signer answers it.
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
    /// The journal's anchor key of this moment, made from its template:
    /// its public half, and its public area, whose digest its name is and
    /// which a verifier reads its attributes and its policy from.
    Anchor {
        /// Its public half.
        public: KeyPublic,
        /// Its `TPM2B_PUBLIC`.
        area: Vec<u8>,
    },
    /// The brake log's checkpoint key made: kept as `kept`, the caller's to
    /// keep.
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
    /// The signature, DER.
    Signed(Vec<u8>),
    /// The TPM's quote, as it marshalled it.
    Quoted {
        /// The `TPM2B_ATTEST`.
        attested: Vec<u8>,
        /// The `TPMT_SIGNATURE` over the `TPMS_ATTEST` it holds.
        signature: Vec<u8>,
    },
    /// A key's certificate, DER.
    Certificate(Vec<u8>),
    /// A key's public half, a `SubjectPublicKeyInfo` in PEM.
    Public(Vec<u8>),
    /// One signature for each bank asked, in their order.
    Signatures(Vec<Vec<u8>>),
    /// A machine's key pair, of which the signer answers the public half
    /// alone.
    Paired {
        /// The public half, as `authorized_keys` takes it.
        public: String,
        /// Whether the signer made the pair now, rather than read the one
        /// it kept: what the operator is told.
        made: bool,
    },
    /// Refused, and why.
    Refused(String),
}

impl Answer {
    /// The certificate it carries, where it is a certificate.
    #[must_use]
    pub fn certificate(self) -> Option<Vec<u8>> {
        if let Self::Certificate(der) = self {
            Some(der)
        } else {
            None
        }
    }

    /// The public half it carries, where it is one.
    #[must_use]
    pub fn public(self) -> Option<Vec<u8>> {
        if let Self::Public(pem) = self {
            Some(pem)
        } else {
            None
        }
    }

    /// The signature it carries, where it is one.
    #[must_use]
    pub fn signed(self) -> Option<Vec<u8>> {
        if let Self::Signed(signature) = self {
            Some(signature)
        } else {
            None
        }
    }

    /// The public half of a pair, and whether it was made now, where it is
    /// a pair's.
    #[must_use]
    pub fn paired(self) -> Option<(String, bool)> {
        if let Self::Paired { public, made } = self {
            Some((public, made))
        } else {
            None
        }
    }

    /// The signatures, one a bank, it carries, where it is a policy's.
    #[must_use]
    pub fn signatures(self) -> Option<Vec<Vec<u8>>> {
        if let Self::Signatures(signatures) = self {
            Some(signatures)
        } else {
            None
        }
    }

    /// The record it is sent as. A reason longer than a field holds is
    /// shortened at a character's boundary, never lost.
    ///
    /// # Errors
    ///
    /// [`Unread::Long`] where a field is longer than the protocol carries.
    pub fn encoded(&self) -> Result<Vec<u8>, Unread> {
        let mut record = vec![VERSION];
        match self {
            Self::Anchor { public, area } => {
                record.push(0);
                public_of(&mut record, public)?;
                field(&mut record, area, LARGEST_FIELD)?;
            }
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
            Self::Certificate(bytes) | Self::Public(bytes) => {
                record.push(0);
                field(&mut record, bytes, LARGEST_FIELD)?;
            }
            Self::Signatures(signatures) => {
                record.push(0);
                // One a bank, and two banks at most.
                let count = u8::try_from(signatures.len())
                    .ok()
                    .filter(|count| (1..=2).contains(count))
                    .ok_or(Unread::Banks)?;
                record.push(count);
                for signature in signatures {
                    field(&mut record, signature, LARGEST_FIELD)?;
                }
            }
            Self::Paired { public, made } => {
                record.push(0);
                field(&mut record, public.as_bytes(), LARGEST_FIELD)?;
                record.push(u8::from(*made));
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
                Operation::CreateJournalAnchor | Operation::CheckJournalAnchor => Self::Anchor {
                    public: at.public()?,
                    area: at.field(LARGEST_FIELD)?.to_vec(),
                },
                Operation::CreateBrakeCheckpoint => Self::Created {
                    kept: at.field(LARGEST_FIELD)?.to_vec(),
                    public: at.public()?,
                },
                Operation::CreateAttestation => Self::Attesting {
                    kept: at.field(LARGEST_FIELD)?.to_vec(),
                    area: at.field(LARGEST_FIELD)?.to_vec(),
                },
                Operation::SignBootStart
                | Operation::SignCheckpoint
                | Operation::SignAuthenticode
                | Operation::SignModule
                | Operation::SignServerCertificateVerify
                | Operation::SignClientCertificateVerify
                | Operation::SignEapTlsCertificateVerify12 => {
                    Self::Signed(at.field(LARGEST_FIELD)?.to_vec())
                }
                Operation::Quote => Self::Quoted {
                    attested: at.field(LARGEST_FIELD)?.to_vec(),
                    signature: at.field(LARGEST_FIELD)?.to_vec(),
                },
                Operation::DbCertificate | Operation::ModuleCertificate => {
                    Self::Certificate(at.field(LARGEST_FIELD)?.to_vec())
                }
                Operation::PolicyPublic | Operation::ReadyPolicyPublic => {
                    Self::Public(at.field(LARGEST_FIELD)?.to_vec())
                }
                Operation::PairSsh => Self::Paired {
                    public: at.text(LARGEST_FIELD)?,
                    made: match at.byte()? {
                        0 => false,
                        1 => true,
                        other => return Err(Unread::Made(other)),
                    },
                },
                Operation::SignPolicy | Operation::SignReadyPolicy => {
                    let count = at.byte()?;
                    if !(1..=2).contains(&count) {
                        return Err(Unread::Banks);
                    }
                    Self::Signatures(
                        (0..count)
                            .map(|_| at.field(LARGEST_FIELD).map(<[u8]>::to_vec))
                            .collect::<Result<_, _>>()?,
                    )
                }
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
        /// More than one descriptor beside a request, which hands at most
        /// one: a kernel module's or a UKI's.
        #[error(
            "{0} descriptors beside a request, which carries at most one: a kernel module's or a UKI's"
        )]
        Handed(usize),
        /// A kernel module longer than any the signer reads.
        #[error("a kernel module of {0} bytes, more than the {LARGEST_MODULE} any is")]
        Module(u64),
        /// A UKI longer than any the signer reads.
        #[error("a UKI of {0} bytes, more than the {LARGEST_IMAGE} any is")]
        Image(u64),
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
        /// A name, a comment or a public half that is not UTF-8.
        #[error("a field of text that is not UTF-8")]
        Text,
        /// A pair marked neither kept nor made.
        #[error("a pair marked {0}, neither kept (0) nor made (1)")]
        Made(u8),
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
        /// A PCR policy names no bank, one twice, or more signatures than banks
        /// are, or none.
        #[error(
            "a PCR policy that names no bank or one twice, or an answer of no signature or more than \
             one a bank"
        )]
        Banks,
        /// A `ready` phase's policy whose pools mark is neither no nor yes.
        #[error(
            "a `ready` phase's PCR policy marked {0} for the pools' word, neither without it (0) nor \
             with it (1)"
        )]
        Pools(u8),
        /// A PCR policy names a bank atomos knows not.
        #[error("a PCR bank of the algorithm {0:#06x}, neither SHA-256 (0x000b) nor SHA-384 (0x000c)")]
        Bank(u16),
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

    /// The next variable field, at most `largest` long, as text.
    fn text(&mut self, largest: usize) -> Result<String, Unread> {
        String::from_utf8(self.field(largest)?.to_vec()).map_err(|_| Unread::Text)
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

    /// The length of a UKI handed beside the request: eight bytes, at most
    /// [`LARGEST_IMAGE`].
    fn image(&mut self) -> Result<u64, Unread> {
        let length = u64::from_be_bytes(self.array()?);
        if length > LARGEST_IMAGE {
            return Err(Unread::Image(length));
        }
        Ok(length)
    }

    /// The banks a policy is signed for: how many, then each its
    /// algorithm.
    fn banks(&mut self) -> Result<Banks, Unread> {
        let count = self.byte()?;
        let mut named = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let algorithm = u16::from_be_bytes(self.array()?);
            let bank = Bank::ALL
                .into_iter()
                .find(|bank| bank.algorithm() == algorithm)
                .ok_or(Unread::Bank(algorithm))?;
            named.push(bank);
        }
        let banks = Banks::of(named.clone())?;
        // One record is one request: the banks in their order, as
        // `encoded` writes them.
        if banks.banks != named {
            return Err(Unread::Banks);
        }
        Ok(banks)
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
        Answer, Bank, Banks, BootStart, CheckpointHead, Curve, KeyPublic, LARGEST,
        LARGEST_EPOCH_KEY, LARGEST_MESSAGES, LARGEST_NAME, LARGEST_QUALIFYING, Operation, Pcrs,
        Purpose, RETIRED_OPERATIONS, RETIRED_PURPOSES, Request, Role, SignatureDigest,
        TranscriptHash, Unread,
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
                "secure-boot-db.certificate",
                "secure-boot-db.sign-authenticode",
                "kernel-module.certificate",
                "kernel-module.sign-module",
                "pcr-policy.public",
                "pcr-policy.sign-policy",
                "tls-server.sign-certificate-verify",
                "tls-client.sign-certificate-verify",
                "eap-tls-client.sign-certificate-verify-1-2",
                "machine-key.pair-ssh",
                "pcr-policy-ready.public",
                "pcr-policy-ready.sign-policy",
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
                (4, "secure-boot-db"),
                (5, "kernel-module"),
                (6, "pcr-policy"),
                (7, "tls-server"),
                (8, "tls-client"),
                (9, "eap-tls-client"),
                (10, "machine-key"),
                (11, "pcr-policy-ready"),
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
                (4, 1),
                (4, 2),
                (5, 1),
                (5, 2),
                (6, 1),
                (6, 2),
                (7, 1),
                (8, 1),
                (9, 1),
                (10, 1),
                (11, 1),
                (11, 2)
            ]
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: partition, boundary. Oracle:
    /// specification (the protocol's table of records; the coordinator's
    /// ruling of 2026-12-31 16:2x: the second PCR policy key is purpose 11).
    /// The `ready` phase's request is the first key's -- the image's length
    /// and the banks -- and one byte for the pools' word, 0 or 1 and nothing
    /// else: no value, no word of the path, no digest.
    #[test]
    fn a_ready_phase_s_request_carries_the_first_key_s_fields_and_the_pools_mark_alone() {
        let asked = |pools: bool| Request::SignReadyPolicy {
            length: 7,
            banks: Banks::sha256(),
            pools,
        };
        for (pools, mark) in [(false, 0), (true, 1)] {
            let record = asked(pools).encoded().expect("encoded");
            assert_eq!(record, [1, 11, 2, 0, 0, 0, 0, 0, 0, 0, 7, 1, 0, 0x0B, mark]);
            assert_eq!(Request::read(&record), Ok(asked(pools)));
        }
        let mut marked = asked(true).encoded().expect("encoded");
        *marked.last_mut().expect("its mark") = 2;
        assert_eq!(Request::read(&marked), Err(Unread::Pools(2)));
        assert_eq!(
            Unread::Pools(2).to_string(),
            "a `ready` phase's PCR policy marked 2 for the pools' word, neither without it (0) \
             nor with it (1)"
        );
        let short = &asked(true).encoded().expect("encoded")[..14];
        assert_eq!(Request::read(short), Err(Unread::Short));
        assert_eq!(Request::read(&[1, 11, 1]), Ok(Request::ReadyPolicyPublic));
        assert_eq!(
            Answer::read(&[1, 0, 1, 0, 1, 9], Operation::SignReadyPolicy),
            Ok(Answer::Signatures(vec![vec![9]]))
        );
        assert_eq!(
            Answer::read(&[1, 0, 0, 1, 7], Operation::ReadyPolicyPublic),
            Ok(Answer::Public(vec![7]))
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
        let name = proptest::collection::vec(any::<u8>(), 0..=LARGEST_NAME);
        prop_oneof![
            Just(Request::CreateJournalAnchor),
            name.clone()
                .prop_map(|name| Request::CheckJournalAnchor { name }),
            (
                name,
                any::<[u8; 16]>(),
                any::<u64>(),
                proptest::collection::vec(any::<u8>(), 0..64)
            )
                .prop_map(|(name, boot, count, epoch_key)| Request::SignBootStart {
                    name,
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
            Just(Request::DbCertificate),
            (0..=super::LARGEST_IMAGE).prop_map(|length| Request::SignAuthenticode { length }),
            Just(Request::ModuleCertificate),
            (0..=super::LARGEST_MODULE).prop_map(|length| Request::SignModule { length }),
            Just(Request::PolicyPublic),
            (0..=super::LARGEST_IMAGE, banks())
                .prop_map(|(length, banks)| Request::SignPolicy { length, banks }),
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
            ("[a-z0-9-]{1,60}", "\\PC{0,60}")
                .prop_map(|(name, comment)| Request::PairSsh { name, comment }),
            Just(Request::ReadyPolicyPublic),
            (0..=super::LARGEST_IMAGE, banks(), any::<bool>()).prop_map(
                |(length, banks, pools)| Request::SignReadyPolicy {
                    length,
                    banks,
                    pools
                }
            ),
        ]
    }

    /// Any banks a policy is signed for: one or both, named in any order.
    fn banks() -> impl Strategy<Value = Banks> {
        prop_oneof![
            Just(vec![Bank::Sha256]),
            Just(vec![Bank::Sha384]),
            Just(vec![Bank::Sha256, Bank::Sha384]),
            Just(vec![Bank::Sha384, Bank::Sha256]),
        ]
        .prop_map(|named| Banks::of(named).expect("banks"))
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
            (public.clone(), bytes.clone())
                .prop_map(|(public, area)| Answer::Anchor { public, area }),
            (bytes.clone(), public).prop_map(|(kept, public)| Answer::Created { kept, public }),
            (bytes.clone(), bytes.clone())
                .prop_map(|(kept, area)| Answer::Attesting { kept, area }),
            bytes.clone().prop_map(Answer::Signed),
            (bytes.clone(), bytes.clone()).prop_map(|(attested, signature)| Answer::Quoted {
                attested,
                signature
            }),
            bytes.clone().prop_map(Answer::Certificate),
            bytes.clone().prop_map(Answer::Public),
            proptest::collection::vec(bytes, 1..=2).prop_map(Answer::Signatures),
            ("\\PC{0,80}", any::<bool>())
                .prop_map(|(public, made)| Answer::Paired { public, made }),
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
                Answer::Anchor { .. } => Operation::CreateJournalAnchor,
                Answer::Created { .. } => Operation::CreateBrakeCheckpoint,
                Answer::Attesting { .. } => Operation::CreateAttestation,
                Answer::Signed(_) | Answer::Refused(_) => Operation::SignBootStart,
                Answer::Quoted { .. } => Operation::Quote,
                Answer::Certificate(_) => Operation::DbCertificate,
                Answer::Public(_) => Operation::PolicyPublic,
                Answer::Signatures(_) => Operation::SignPolicy,
                Answer::Paired { .. } => Operation::PairSsh,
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
            name: Vec::new(),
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
            Answer::read(&[1, 0, 2, 0, 0, 0, 0, 0, 0], Operation::CheckJournalAnchor),
            Err(Unread::Curve(2))
        );
        // A name longer than any TPM name, asked or read: refused by name.
        let named = Request::CheckJournalAnchor {
            name: vec![0; LARGEST_NAME + 1],
        };
        let long = Unread::Long {
            length: LARGEST_NAME + 1,
            largest: LARGEST_NAME,
        };
        assert_eq!(named.encoded(), Err(long.clone()));
        let mut forged = vec![1, 1, 2];
        forged.extend_from_slice(
            &u16::try_from(LARGEST_NAME + 1)
                .expect("short")
                .to_be_bytes(),
        );
        forged.extend_from_slice(&[0; LARGEST_NAME + 1]);
        assert_eq!(Request::read(&forged), Err(long));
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
            Request::CheckJournalAnchor { name: vec![1, 2] },
            Request::SignBootStart {
                name: vec![3; LARGEST_NAME],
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
            let anchor = Answer::Anchor {
                public: public.clone(),
                area: vec![4; 5],
            };
            for (answer, operation) in [
                (anchor.clone(), Operation::CreateJournalAnchor),
                (anchor, Operation::CheckJournalAnchor),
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
        let public = KeyPublic {
            curve: Curve::P384,
            spki: vec![7; largest],
            name: vec![7; largest],
        };
        for answer in [
            Answer::Created {
                kept: vec![7; largest],
                public: public.clone(),
            },
            Answer::Anchor {
                public,
                area: vec![7; largest],
            },
        ] {
            let record = answer.encoded().expect("encoded");
            assert!(record.len() <= LARGEST, "{}", record.len());
        }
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
    /// byte 4, 5 or 6 is read as the engine's key of that byte, never as a
    /// TLS key's.
    #[test]
    fn the_bytes_4_to_6_are_the_engine_s_keys_and_never_a_tls_purpose() {
        let tls = [
            Purpose::TlsServer,
            Purpose::TlsClient,
            Purpose::EapTlsClient,
        ];
        for purpose in 4..=6 {
            let read = Request::read(&[1, purpose, 1]).expect("the engine's key");
            assert_eq!(read.operation().purpose().byte(), purpose);
            assert!(!tls.contains(&read.operation().purpose()), "{read:?}");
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

    /// The record of a policy asked for `banks`, each its algorithm, of an
    /// image 9 bytes long.
    fn policy_record(banks: &[u16]) -> Vec<u8> {
        let mut record = vec![1, 6, 2];
        record.extend_from_slice(&9u64.to_be_bytes());
        record.push(u8::try_from(banks.len()).expect("a few"));
        for algorithm in banks {
            record.extend_from_slice(&algorithm.to_be_bytes());
        }
        record
    }

    /// Verifies: REQ-BUILD-785. Technique: syntax, boundary. Oracle:
    /// specification (the protocol's layout; TPM 2.0 Part 2, 6.3's
    /// `TPM_ALG_ID`). A PCR policy names each bank it is signed for once,
    /// in the order of their algorithms, and no value: what PCR 11 is to
    /// hold the signer measures of the image handed beside the request.
    /// Anything else is refused by name.
    #[test]
    fn a_pcr_policy_names_each_bank_once_and_no_value() {
        let both = Request::read(&policy_record(&[0x000B, 0x000C]));
        assert_eq!(
            both,
            Ok(Request::SignPolicy {
                length: 9,
                banks: Banks::of(vec![Bank::Sha384, Bank::Sha256]).expect("banks"),
            })
        );
        // The banks in their order: SHA-256 first, whatever order they
        // were named in.
        assert!(matches!(
            &both,
            Ok(Request::SignPolicy { banks, .. }) if banks.banks() == Bank::ALL
        ));
        for (banks, refused) in [
            (&[][..], Unread::Banks),
            (&[0x000B, 0x000B][..], Unread::Banks),
            // In the other order: one record is one request.
            (&[0x000C, 0x000B][..], Unread::Banks),
            (&[0x0004][..], Unread::Bank(0x0004)),
        ] {
            assert_eq!(Request::read(&policy_record(banks)), Err(refused));
        }
        // What was a value of 32 bytes after the bank is no part of a
        // request.
        let mut valued = policy_record(&[0x000B]);
        valued.extend_from_slice(&[0, 32]);
        valued.extend_from_slice(&[7; 32]);
        assert_eq!(Request::read(&valued), Err(Unread::Trailing(34)));
        assert_eq!(Banks::of(Vec::new()), Err(Unread::Banks));
        assert_eq!(
            Banks::of(vec![Bank::Sha256, Bank::Sha256]),
            Err(Unread::Banks)
        );
        assert_eq!(
            Banks::sha256(),
            Banks::of(vec![Bank::Sha256]).expect("banks")
        );
        // One signature a bank: none, or three, is no answer; two are read
        // in their order.
        for count in [0, 3] {
            assert_eq!(
                Answer::read(&[1, 0, count], Operation::SignPolicy),
                Err(Unread::Banks)
            );
        }
        assert_eq!(
            Answer::read(&[1, 0, 2, 0, 1, 7, 0, 2, 8, 9], Operation::SignPolicy),
            Ok(Answer::Signatures(vec![vec![7], vec![8, 9]]))
        );
        // The second cut short: no answer.
        assert!(Answer::read(&[1, 0, 2, 0, 1, 7, 0, 2, 8], Operation::SignPolicy).is_err());
        assert_eq!(Answer::Signatures(Vec::new()).encoded(), Err(Unread::Banks));
        assert_eq!(
            Answer::Signatures(vec![vec![1]; 3]).encoded(),
            Err(Unread::Banks)
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: partition. Oracle: specification.
    /// What an answer carries is taken only as the kind it is: a
    /// certificate, a public half, a signature, a policy's signatures --
    /// and nothing from an answer of another kind.
    #[test]
    fn an_answer_is_taken_only_as_the_kind_it_is() {
        let refused = || Answer::Refused("no".to_owned());
        assert_eq!(Answer::Certificate(vec![1]).certificate(), Some(vec![1]));
        assert_eq!(refused().certificate(), None);
        assert_eq!(Answer::Public(vec![2]).public(), Some(vec![2]));
        assert_eq!(refused().public(), None);
        assert_eq!(Answer::Signed(vec![3]).signed(), Some(vec![3]));
        assert_eq!(refused().signed(), None);
        assert_eq!(
            Answer::Signatures(vec![vec![4]]).signatures(),
            Some(vec![vec![4]])
        );
        assert_eq!(refused().signatures(), None);
        assert_eq!(
            Answer::Paired {
                public: "ssh-ed25519 AAAA".to_owned(),
                made: true
            }
            .paired(),
            Some(("ssh-ed25519 AAAA".to_owned(), true))
        );
        assert_eq!(refused().paired(), None);
    }

    /// Verifies: REQ-SIGN-80. Technique: partition. Oracle: specification
    /// (decision 0065: RSA-2048 with the exponent 65537, the one RSA key the
    /// PC Client TPM profile has every TPM load). A PCR policy key's public
    /// half is one every TPM loads only as RSA-2048 with the exponent
    /// 65537, answered as its modulus and exponent; a key of another kind,
    /// size or exponent is refused saying which, an exponent said as a
    /// number where it fits 64 bits and by its length where not.
    #[test]
    fn a_key_every_tpm_loads_is_rsa_2048_with_the_exponent_65537() {
        use atomos_cryptography::key::PublicKey;

        use super::{Unloadable, exponent_said, loadable_by_every_tpm};
        let every = &super::EXPONENT.to_be_bytes()[1..];
        // An odd modulus of `bytes` bytes whose top bit is set: a key of
        // `bytes * 8` bits.
        let rsa = |bytes: usize, exponent: &[u8]| {
            PublicKey::rsa(&vec![0xc3; bytes], exponent).expect("an RSA public half")
        };
        let (modulus, exponent) = loadable_by_every_tpm(&rsa(256, every)).expect("loaded");
        assert_eq!((modulus.len(), exponent.as_slice()), (256, every));
        assert_eq!(
            loadable_by_every_tpm(&rsa(384, every)),
            Err(Unloadable::Size { bits: 3072 })
        );
        let three = loadable_by_every_tpm(&rsa(256, &[3])).expect_err("refused");
        assert_eq!(three, Unloadable::Exponent { exponent: vec![3] });
        assert!(three.to_string().starts_with("its exponent is 3;"));
        let ed25519 = PublicKey::ed25519(&[1; 32]).expect("an Ed25519 public half");
        assert_eq!(loadable_by_every_tpm(&ed25519), Err(Unloadable::NotRsa));
        assert_eq!(exponent_said(every), "65537");
        assert_eq!(exponent_said(&[1; 9]), "of 9 bytes");
    }

    /// Verifies: REQ-BUILD-785. Technique: syntax, boundary. Oracle:
    /// specification (the protocol's layout; the coordinator's ruling 1 on
    /// the enginesigning review). A request to sign carries no digest: a
    /// module's, a UKI's Authenticode and a PCR policy's each carry the
    /// length of what is handed beside them, 8 bytes and at most the
    /// largest of its kind, and nothing follows it -- what was a digest of
    /// 32 bytes after the operation is no request.
    #[test]
    fn a_request_to_sign_carries_a_length_and_no_digest() {
        let lengthed = |purpose: u8, length: u64| {
            let mut record = vec![1, purpose, 2];
            record.extend_from_slice(&length.to_be_bytes());
            record
        };
        let policy = |length: u64| Request::SignPolicy {
            length,
            banks: Banks::sha256(),
        };
        let policy_of = |length: u64| {
            let mut record = lengthed(6, length);
            record.extend_from_slice(&[1, 0, 0x0B]);
            record
        };
        for (record, request, largest, larger) in [
            (
                lengthed(5, super::LARGEST_MODULE),
                Request::SignModule {
                    length: super::LARGEST_MODULE,
                },
                super::LARGEST_MODULE,
                Unread::Module(super::LARGEST_MODULE + 1),
            ),
            (
                lengthed(4, super::LARGEST_IMAGE),
                Request::SignAuthenticode {
                    length: super::LARGEST_IMAGE,
                },
                super::LARGEST_IMAGE,
                Unread::Image(super::LARGEST_IMAGE + 1),
            ),
            (
                policy_of(super::LARGEST_IMAGE),
                policy(super::LARGEST_IMAGE),
                super::LARGEST_IMAGE,
                Unread::Image(super::LARGEST_IMAGE + 1),
            ),
        ] {
            assert_eq!(Request::read(&record), Ok(request.clone()));
            let mut trailing = record.clone();
            trailing.push(0);
            assert_eq!(Request::read(&trailing), Err(Unread::Trailing(1)));
            let purpose = request.operation().purpose().byte();
            let longer = match &request {
                Request::SignPolicy { .. } => policy_of(largest + 1),
                _ => lengthed(purpose, largest + 1),
            };
            assert_eq!(Request::read(&longer), Err(larger.clone()));
            let asked_longer = match request {
                Request::SignModule { .. } => Request::SignModule {
                    length: largest + 1,
                },
                Request::SignAuthenticode { .. } => Request::SignAuthenticode {
                    length: largest + 1,
                },
                _ => policy(largest + 1),
            };
            assert_eq!(asked_longer.encoded(), Err(larger));
        }
        // A digest where the length belongs: 32 bytes are 24 too many.
        for purpose in [4, 5] {
            let mut digest = vec![1, purpose, 2];
            digest.extend_from_slice(&[0; 32]);
            assert_eq!(Request::read(&digest), Err(Unread::Trailing(24)));
        }
        assert_eq!(Request::read(&[1, 4, 2, 0]), Err(Unread::Short));
    }

    /// Verifies: REQ-TPM-7. Technique: boundary, partition. Oracle:
    /// specification (the protocol's table: a pair's name and comment are
    /// UTF-8 within their bounds; a pair's answer is marked kept or made).
    #[test]
    fn a_pair_is_asked_by_a_bounded_name_and_comment_and_answered_kept_or_made() {
        let asked = |name: &[u8], comment: &[u8]| {
            let mut record = vec![1, 10, 1];
            record.extend_from_slice(&u16::try_from(name.len()).expect("short").to_be_bytes());
            record.extend_from_slice(name);
            record.extend_from_slice(&u16::try_from(comment.len()).expect("short").to_be_bytes());
            record.extend_from_slice(comment);
            Request::read(&record)
        };
        let longest = "n".repeat(super::LARGEST_KEY_NAME);
        assert_eq!(
            asked(longest.as_bytes(), b"nick@gw"),
            Ok(Request::PairSsh {
                name: longest.clone(),
                comment: "nick@gw".to_owned()
            })
        );
        assert_eq!(
            asked(format!("{longest}n").as_bytes(), b""),
            Err(Unread::Long {
                length: super::LARGEST_KEY_NAME + 1,
                largest: super::LARGEST_KEY_NAME
            })
        );
        assert_eq!(
            asked(
                b"ssh-nick",
                "c".repeat(super::LARGEST_COMMENT + 1).as_bytes()
            ),
            Err(Unread::Long {
                length: super::LARGEST_COMMENT + 1,
                largest: super::LARGEST_COMMENT
            })
        );
        assert_eq!(asked(b"ssh-\xff", b""), Err(Unread::Text));
        assert_eq!(asked(b"ssh-nick", b"\xfe"), Err(Unread::Text));
        let line = "ssh-ed25519 AAAA nick@gw";
        let mut answered = vec![1, 0];
        answered.extend_from_slice(&u16::try_from(line.len()).expect("short").to_be_bytes());
        answered.extend_from_slice(line.as_bytes());
        for (mark, made) in [(0, false), (1, true)] {
            let mut record = answered.clone();
            record.push(mark);
            assert_eq!(
                Answer::read(&record, Operation::PairSsh),
                Ok(Answer::Paired {
                    public: line.to_owned(),
                    made
                })
            );
        }
        answered.push(2);
        assert_eq!(
            Answer::read(&answered, Operation::PairSsh),
            Err(Unread::Made(2))
        );
    }
}
