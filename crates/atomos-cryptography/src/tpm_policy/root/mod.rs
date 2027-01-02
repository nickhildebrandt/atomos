// SPDX-License-Identifier: Apache-2.0

//! The seal's root (decision 0065 as amended 2027-01-01; decision 0379 as
//! amended the same day): who authorises a machine's seal, which image
//! signers it admits, and how both are taken back without a new seal --
//! the design sealrootdesign §3, as the attack line's review changed it
//! (sealrootattack §4, SRA-1, SRA-3, SRA-4, SRA-7, SRA-8) and the
//! coordinator ruled it (2026-12-29 21:10, 22:24 and 23:04).
//!
//! **The layers.** The root ([`NvIndex::Root`]) holds a policy that names
//! the machine's authorising key A(m): `PolicyAuthorize(A(m),
//! "atomos-authority")` ([`authorised_by`]). A policy that passes
//! `PolicyAuthorizeNV` over the root is therefore one A(m) approved, and
//! whoever writes the root replaces A(m) -- one write, nothing sealed
//! again. The root is written by the project's top key's TPM form W
//! alone, by compare-and-swap ([`Machine::root_replaced`]), and once, at
//! Setup, by the bundle's one-time key `S_r` ([`Machine::first_root`]). A(m)
//! admits each image signer K by a delegation bound to the signer epoch
//! ([`NvIndex::SignerEpoch`]; [`Delegation`]), and takes one back by
//! raising the epoch ([`EpochRaise`]): every delegation at the old epoch
//! then opens nothing, an image the removed signer laid on the disk
//! itself included. The state ([`NvIndex::State`]) holds the root, then
//! PCR 7 at the approved Secure Boot state ([`Machine::secure_boot`]),
//! and is written by A(m) through the root, and once, in Setup, by Setup's
//! own one-time key `S_s`. The gate ([`NvIndex::Gate`]) ends every first
//! write of the root and of the minimum once Setup has counted it past the
//! machine's base.
//!
//! **A state of the machine never permits a write.** Every index here is
//! written under its policy alone, and every branch of every policy begins
//! with a signature: W's, A(m)'s, `S_r`'s or `S_s`'s ([`Branch`]). Nothing a
//! booted system holds, root included, satisfies one; a term that names the
//! machine's state -- the PCR that 00-sealrootwrite adds to every write
//! approval -- only narrows when a signed write can happen. The minimum
//! is written so once 00-floorwriter defines it as the seal does; until
//! then its own authorization value counts it.
//!
//! **Every approval names its index, and what it writes.** An approval
//! ([`Approval`]) is the policy a key signs: it ends in `PolicyCpHash` of
//! the one command it authorises, which names the index's Name, so that it
//! acts on no other index; a first write names the index's Name unwritten,
//! which the write itself changes; a rewrite compares what the index holds
//! first, in terms of at most 32 bytes each ([`super::LARGEST_OPERAND`]).
//! What it writes is made inside the types, of a key or a PCR 7 value
//! ([`Held`]): the root's policy naming an authorising key, or the state's
//! over the root, and no other -- and never a content the index held
//! before ([`Error::Recurring`]).
//!
//! **A one-time branch holds for the first write alone** ([`FirstWrite`]):
//! it is built over `PolicyNvWritten(NO)` and cannot be built without it,
//! and the root's and the minimum's over the gate too; the state's not, as
//! its key is made in Setup, after the bundle is signed (SRA-4; the
//! coordinator, 23:04 point 1).
//!
//! **What is proven here, and what is not.** Every digest is worked out by
//! the one reckoner and held to TPM 2.0 Part 3 by known answers worked out
//! apart -- each policy, each Name and each approval of [`Machine`] -- and
//! by properties. The attack line's plays (sealrootattack, `gate2` with
//! `PolicyNvWritten(NO)`; `~/tcc/offload-logs/sealrootattack-runall.log`)
//! are made again through atomos's own binding against swtpm, every digest
//! from here, each refusal at the play's command and response code
//! (`atomos-tpm`'s `tests/seal.rs`): Setup's first writes and T04, T05 and
//! T05d; the booted system's own write of each index refused; T03, T02a,
//! T02b and T07's form; the PCR 7 form of 05-dbxappend's ruling (b); T06a
//! to T06d for a removal and a departure; T08a to T08d, the former
//! authority's raise refused, and T09; G01 to G07; G09, O01's form. T01,
//! whose image policy carries the floor term, is 00-floorseal's; X01 to
//! X18 and the toctou plays are 00-sealrootwrite's. Two forms differ from
//! the plays': the approval of the root's first write carries no gate term,
//! the branch does; and the minimum is the seal's (`MINIMUM`), which
//! 00-floorwriter defines -- so the plays on it, T07's own, T10, T11 and
//! the heal's H01 to H09, are 00-floorwriter's and 00-floorseal's, and the
//! closing variant's C01 to C06 are gate2's G. [`NvIndex::SEAL`] stays
//! outside [`NvIndex::ALL`], which Setup defines, until 06-setupseals
//! defines them in its order; nothing of the product seals or writes under
//! these policies before that.
//!
//! ```
//! use atomos_cryptography::tpm_policy::root::{Epoch, EpochRaise, Removal};
//!
//! // A raise takes the epoch the machine holds one further, and no other
//! // way; a person's departure raises it as a signer's removal does.
//! let held = Epoch::held(4);
//! let raise = EpochRaise::of(held, Removal::Departure).expect("below the last");
//! assert_eq!(raise.to().value(), 5);
//! assert_eq!(raise.removal(), Removal::Departure);
//! ```

use std::collections::BTreeMap;

use super::nv::{NvIndex, attribute};
use super::{
    NV_INCREMENT, NV_WRITE, Operand, Operation, Pcr, SHA256, SIGN, UNSEAL, approval, authorise,
    authorise_nv, command_code, cp_hash, nv, nv_increment_hash, nv_write_hash, nv_written, or, pcr,
};
use crate::digest::{Standard, standard};
use crate::public_key::{Curve, ecc_point};

/// The `policyRef` A(m) approves under: a delegation of an image signer, a
/// rewrite of an index through the root, a first write of the epoch.
pub const AUTHORITY: &[u8] = b"atomos-authority";

/// The `policyRef` the project's top key's TPM form approves under: the
/// root's compare-and-swap.
pub const WRITER: &[u8] = b"atomos-root";

/// The `policyRef` a one-time key approves a first write under.
pub const FIRST: &[u8] = b"atomos-first";

/// The `policyRef` the bundle's one-time key counts the gate under.
pub const GATE: &[u8] = b"atomos-gate";

/// The `policyRef` an image signer approves its image's policy under
/// (00-floorseal's term).
pub const FLOOR: &[u8] = b"atomos-floor";

/// `TPM_ALG_ECC` (TPM 2.0 Part 2, §6.3).
const ECC: u16 = 0x0023;

/// `TPM_ALG_NULL`.
const NULL: u16 = 0x0010;

/// `TPM_ECC_NIST_P256`.
const NIST_P256: u16 = 0x0003;

/// The attributes a checking key is loaded with (TPM 2.0 Part 2, §8.3):
/// `decrypt`, `sign` and `userWithAuth` -- the form `atomos_tpm`'s RSA
/// PCR-policy key is loaded in, as systemd loads a PCR public key, so that
/// every key a policy names is loaded one way.
const CHECKING: u32 = (1 << 17) | (1 << 18) | (1 << 6);

/// How many bytes a checking key's public area is
/// ([`CheckingKey::public_area`]): its eight fields of two or four bytes,
/// 18, and the point's two coordinates, each a `TPM2B` of 32 bytes, 68.
const AREA: u16 = 86;

/// The attributes the seal defines the minimum with (sealrootdesign §3.2;
/// 00-floorwriter's table): a counter counted under its policy alone and
/// read by its own empty authorization value, as the gate is. Until
/// 00-floorwriter defines it so, [`NvIndex::attributes`] gives the minimum
/// as `atomos_tpm::nv::provision` defines it today, counted by its own
/// authorization value -- which no policy of this module's names.
const MINIMUM: u32 =
    attribute::POLICYWRITE | attribute::COUNTER | attribute::AUTHREAD | attribute::NO_DA;

/// What is refused before anything is reckoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A key the TPM is to check a signature by is no point of NIST P-256.
    #[error(
        "the key is no NIST P-256 public key: the TPM checks an approval of the seal's root by \
         ECDSA on P-256 alone"
    )]
    Key,
    /// What the root or the state holds is not a policy and a generation.
    #[error(
        "{length} bytes, where the seal's root and state hold {} -- a SHA-256 policy and its \
         generation",
        super::nv::POLICY_HELD
    )]
    Held {
        /// How many bytes were read.
        length: usize,
    },
    /// What the root or the state holds is a policy of another hash.
    #[error(
        "a policy of the hash {algorithm:#06x}, where the seal's root and state hold SHA-256's"
    )]
    Algorithm {
        /// The `TPM_ALG_ID` read.
        algorithm: u16,
    },
    /// The root's or the state's generation is at its last value, past
    /// which no write is counted one generation further (SRA-8). A
    /// replacing rewrite of a state there is refused as
    /// [`Error::Recurring`], since no generation lies above the one held.
    #[error(
        "the generation is at its last value: no write is counted past it, so that no content \
         recurs"
    )]
    Generation,
    /// The signer epoch is at its last value: no raise follows it; only a
    /// root replacement's first write sets it again.
    #[error("the signer epoch is at its last value: no raise follows it")]
    Epoch,
    /// A new authority's first rewrite of the state chooses a generation
    /// at or below the one held: a content the state held before could
    /// come back, and with it a former authority's approval of leaving it.
    #[error(
        "the state's generation chosen, {chosen}, is not above the one held, {present}: a content \
         at or below it could recur, and a former authority's approval replay"
    )]
    Recurring {
        /// The generation the state holds.
        present: u64,
        /// The generation chosen.
        chosen: u64,
    },
    /// A new authority's first write of the signer epoch chooses a value
    /// at or below the one held: were the root written back to a former
    /// authority, its delegations at that value would open again.
    #[error(
        "the signer epoch chosen, {chosen}, is not above the one held, {present}: a value at or \
         below it would reopen a former authority's delegations"
    )]
    Lowered {
        /// The epoch the machine holds.
        present: u64,
        /// The epoch chosen.
        chosen: u64,
    },
    /// The machine's base is at its last value, so the gate cannot close
    /// past it.
    #[error("a base at its last value, past which the gate of Setup's first writes cannot close")]
    Base,
}

/// An ECDSA key of NIST P-256 that a TPM checks an approval by
/// (`TPM2_VerifySignature`, then `TPM2_PolicyAuthorize`): the project's
/// top key's TPM form W, a machine's authorising key A(m), an image signer
/// K, or a one-time key `S_r` or `S_s`. Its public half alone: which key
/// signs is what the TPM is to decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckingKey {
    /// Its point's x, big-endian, 32 bytes.
    x: Vec<u8>,
    /// Its point's y, big-endian, 32 bytes.
    y: Vec<u8>,
}

impl CheckingKey {
    /// The key whose public half is `public`, a `SubjectPublicKeyInfo` in
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] where `public` is no point of NIST P-256.
    pub fn read(public: &[u8]) -> Result<Self, Error> {
        // A point of P-256 read, each coordinate as long as the curve's.
        let (x, y) = ecc_point(Curve::P256, public).map_err(|_| Error::Key)?;
        Ok(Self { x, y })
    }

    /// Its public area as the TPM loads it to check a signature
    /// (`TPMT_PUBLIC`, TPM 2.0 Part 2, §12.2.4, each field in the order
    /// listed there): ECC, named in SHA-256, `decrypt`, `sign` and
    /// `userWithAuth`, no policy; no symmetric algorithm, no scheme -- so
    /// that the signature's own, ECDSA over SHA-256, is checked --, NIST
    /// P-256, no key derivation; the point, each coordinate a `TPM2B` of
    /// the curve's 32 bytes, a leading nought kept. `TPM2_LoadExternal` is
    /// handed these bytes as they stand: a form that drops a leading
    /// nought, as some tools write a point, is another public area and
    /// names another key. The plays on a TPM hold the Name this form
    /// makes to the one `TPM2_LoadExternal` gives ([`Self::name`]).
    #[must_use]
    pub fn public_area(&self) -> Vec<u8> {
        let mut public = Vec::with_capacity(usize::from(AREA));
        public.extend_from_slice(&ECC.to_be_bytes());
        public.extend_from_slice(&SHA256.to_be_bytes());
        public.extend_from_slice(&CHECKING.to_be_bytes());
        public.extend_from_slice(&0u16.to_be_bytes());
        public.extend_from_slice(&NULL.to_be_bytes());
        public.extend_from_slice(&NULL.to_be_bytes());
        public.extend_from_slice(&NIST_P256.to_be_bytes());
        public.extend_from_slice(&NULL.to_be_bytes());
        for coordinate in [&self.x, &self.y] {
            public.extend_from_slice(&32u16.to_be_bytes());
            public.extend_from_slice(coordinate);
        }
        public
    }

    /// [`Self::public_area`] as `TPM2_LoadExternal` takes it, a
    /// `TPM2B_PUBLIC`: its length, 86 bytes, then the area.
    #[must_use]
    pub fn loaded(&self) -> Vec<u8> {
        let mut loaded = AREA.to_be_bytes().to_vec();
        loaded.extend_from_slice(&self.public_area());
        loaded
    }

    /// The Name the TPM gives it loaded so (TPM 2.0 Part 1, §16): SHA-256's
    /// identifier, then the SHA-256 of [`Self::public_area`] -- what a
    /// `PolicyAuthorize` by it names.
    #[must_use]
    pub fn name(&self) -> [u8; 34] {
        let mut name = [0u8; 34];
        name[..2].copy_from_slice(&SHA256.to_be_bytes());
        name[2..].copy_from_slice(&standard(Standard::TpmName, &self.public_area()));
        name
    }
}

/// The policy the root holds to name `authority` as the machine's
/// authorising key: `PolicyAuthorize` by it under [`AUTHORITY`] -- what
/// every delegation and every rewrite through the root is approved under.
#[must_use]
pub fn authorised_by(authority: &CheckingKey) -> [u8; 32] {
    authorise(&authority.name(), AUTHORITY)
}

/// What the root or the state holds: a policy, as a `TPMT_HA` of SHA-256,
/// and a generation after it, which `TPM2_PolicyAuthorizeNV` passes over
/// (TPM 2.0 Part 3, §23.22, NOTE 6) and which keeps any content from
/// recurring -- so that a compare-and-swap once spent never holds again, a
/// Secure Boot state that comes back included (sealrootdesign §3.2).
///
/// A content to be written holds one of the seal's two policies and no
/// other: the root's, naming an authorising key ([`Self::naming`]), and the
/// state's, PCR 7 at a Secure Boot state through the root
/// ([`Machine::state_at`]). Each is made at a generation chosen for a first
/// write, or one generation further by the approvals themselves
/// ([`Machine::root_replaced`], [`Rewrite::Following`]); a state rewritten
/// after a replacement only above the generation it holds
/// ([`Rewrite::Replaced`]), so that no content recurs (SRA-8). Any other
/// bytes are only read ([`Self::read`]): what a chip holds, never what an
/// approval names.
///
/// ```compile_fail,E0624
/// // A content of any policy: refused by the compiler.
/// let _ = atomos_cryptography::tpm_policy::root::Held::chosen([0; 32], 0);
/// ```
///
/// ```compile_fail,E0624
/// // Any policy one generation further: refused too.
/// use atomos_cryptography::tpm_policy::root::Held;
///
/// let held = Held::read(&[0; 42]);
/// let _ = held.map(|held| held.following([0; 32]));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// The policy.
    policy: [u8; 32],
    /// Its generation.
    generation: u64,
}

impl Held {
    /// The root's content naming `authority` -- [`authorised_by`] it -- at
    /// `generation`: Setup's first write of the root.
    #[must_use]
    pub fn naming(authority: &CheckingKey, generation: u64) -> Self {
        Self::chosen(authorised_by(authority), generation)
    }

    /// `policy` at `generation`: the seal's policies alone reach it.
    fn chosen(policy: [u8; 32], generation: u64) -> Self {
        Self { policy, generation }
    }

    /// `policy` one generation after this content: every write's but a
    /// first.
    ///
    /// # Errors
    ///
    /// [`Error::Generation`] where this content's generation is the last.
    fn following(&self, policy: [u8; 32]) -> Result<Self, Error> {
        Ok(Self {
            policy,
            generation: self.generation.checked_add(1).ok_or(Error::Generation)?,
        })
    }

    /// What an index of [`super::nv::POLICY_HELD`] bytes holds, as the TPM
    /// answers `TPM2_NV_Read` of it.
    ///
    /// # Errors
    ///
    /// [`Error::Held`] for another length; [`Error::Algorithm`] for a
    /// `TPMT_HA` of another hash than SHA-256.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let held: &[u8; 42] = bytes.try_into().map_err(|_| Error::Held {
            length: bytes.len(),
        })?;
        let algorithm = u16::from_be_bytes([held[0], held[1]]);
        if algorithm != SHA256 {
            return Err(Error::Algorithm { algorithm });
        }
        let mut policy = [0u8; 32];
        policy.copy_from_slice(&held[2..34]);
        let mut generation = [0u8; 8];
        generation.copy_from_slice(&held[34..]);
        Ok(Self {
            policy,
            generation: u64::from_be_bytes(generation),
        })
    }

    /// Its bytes as the index holds them: SHA-256's identifier, the
    /// policy, the generation, most significant first.
    #[must_use]
    pub fn bytes(&self) -> [u8; 42] {
        let mut bytes = [0u8; 42];
        bytes[..2].copy_from_slice(&SHA256.to_be_bytes());
        bytes[2..34].copy_from_slice(&self.policy);
        bytes[34..].copy_from_slice(&self.generation.to_be_bytes());
        bytes
    }

    /// The policy.
    #[must_use]
    pub fn policy(&self) -> [u8; 32] {
        self.policy
    }

    /// Its generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The comparison of the index named `index` with this content, after
    /// `before`: two `PolicyNV` terms of equality -- its first 32 bytes at
    /// offset 0, its last 10 at offset 32 -- each within what every chip
    /// takes as an operand (SRA-7), the whole content compared, never its
    /// generation alone.
    fn compared(&self, before: &[u8; 32], index: &[u8; 34]) -> [u8; 32] {
        let bytes = self.bytes();
        let (head, tail) = bytes.split_at(32);
        let first = nv(before, index, &Operand(head.to_vec()), 0, Operation::Equal);
        nv(&first, index, &Operand(tail.to_vec()), 32, Operation::Equal)
    }
}

/// The Name of `index` as the seal defines it under `policy`, written
/// where `written` says: the minimum with [`MINIMUM`]'s attributes, every
/// other index as [`NvIndex::name`] gives it.
fn sealed(index: NvIndex, policy: &[u8; 32], written: bool) -> [u8; 34] {
    let mut public = index.public(policy, written);
    if index == NvIndex::Minimum {
        public.attributes = MINIMUM | (public.attributes & attribute::WRITTEN);
    }
    public.name()
}

/// The signer epoch as a machine holds it: the value its index reads, or
/// its record names -- or the one a raise sets ([`EpochRaise::to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(u64);

impl Epoch {
    /// The epoch the machine holds: `value`, as its index reads it or its
    /// record names it.
    #[must_use]
    pub fn held(value: u64) -> Self {
        Self(value)
    }

    /// Its value.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }

    /// Its bytes as the index holds them, most significant first.
    fn bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    /// [`Self::bytes`], as a `PolicyNV` operand.
    fn operand(self) -> Operand {
        Operand::count(self.0)
    }
}

/// What A(m)'s rewrite of the state writes: PCR 7 at a Secure Boot state,
/// through the root ([`Machine::secure_boot`]), in two kinds and no third
/// (SRA-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewrite {
    /// Within one authority: PCR 7 at this value, one generation after the
    /// content the state holds.
    Following([u8; 32]),
    /// The state's first rewrite after the root is replaced: PCR 7 at
    /// `secure_boot`, at a generation the new authority chooses above the
    /// one the state holds -- so that no content the state held comes
    /// back, and no former authority's approval of leaving it replays
    /// should W write the root back to that authority (T09).
    Replaced {
        /// PCR 7's value.
        secure_boot: [u8; 32],
        /// The generation chosen.
        generation: u64,
    },
}

/// Why an epoch is raised: the two removals decision 0379 logs that take a
/// signer back (decision 0379 as amended 2027-01-01; realuse-r13-1 (2)).
/// Each raises alike; which is recorded beside the raise, never signed
/// into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// The register logged a signer's removal: an image signer's leaf, a
    /// plane instance.
    Signer,
    /// The register logged the removal of a person who could read a
    /// signer's key -- an administrator holding `full` -- and so every
    /// such signer's, for every machine whose key she could read.
    Departure,
}

/// The raise of the signer epoch from the one a machine holds to the next,
/// and no other: a raise is exactly e to e+1 (sealrootdesign §3.2), one
/// kind whatever removal it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochRaise {
    /// The epoch it raises from.
    from: Epoch,
    /// The removal it answers.
    removal: Removal,
}

impl EpochRaise {
    /// The raise from `from`, answering `removal`.
    ///
    /// # Errors
    ///
    /// [`Error::Epoch`] where `from` is the last epoch.
    pub fn of(from: Epoch, removal: Removal) -> Result<Self, Error> {
        if from.0 == u64::MAX {
            return Err(Error::Epoch);
        }
        Ok(Self { from, removal })
    }

    /// The epoch it raises from.
    #[must_use]
    pub fn from(&self) -> Epoch {
        self.from
    }

    /// The epoch it sets: one past [`Self::from`].
    #[must_use]
    pub fn to(&self) -> Epoch {
        Epoch(self.from.0 + 1)
    }

    /// The removal it answers, recorded beside it.
    #[must_use]
    pub fn removal(&self) -> Removal {
        self.removal
    }
}

/// A's delegation of the image signer K at an epoch: what admits K's
/// approvals of an image to open and to sign on the machine, at that epoch
/// and no other (sealrootdesign §3.5). Made at the epoch the machine holds,
/// or the one the raise it travels with sets ([`Epoch`]'s two makers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// K's Name.
    signer: [u8; 34],
    /// The epoch.
    epoch: Epoch,
}

impl Delegation {
    /// The delegation of `signer` at `epoch`.
    #[must_use]
    pub fn at(signer: &CheckingKey, epoch: Epoch) -> Self {
        Self {
            signer: signer.name(),
            epoch,
        }
    }

    /// The epoch it is at.
    #[must_use]
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
}

/// One use an image signer is admitted to: a sealed object opened, or a
/// digest signed by a key of the TPM's -- never a write (sealrootdesign
/// §3.3, step 5: the use pin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// `TPM2_Unseal`.
    Unseal,
    /// `TPM2_Sign`.
    Sign,
}

impl Use {
    /// Both, in the order of the delegation's `PolicyOR`.
    pub const ALL: [Self; 2] = [Self::Unseal, Self::Sign];

    /// Its command's code.
    #[must_use]
    pub const fn command(self) -> u32 {
        match self {
            Self::Unseal => UNSEAL,
            Self::Sign => SIGN,
        }
    }
}

/// A policy a key signs, and the reference it signs it under: what the TPM
/// takes by `TPM2_PolicyAuthorize` once `TPM2_VerifySignature` has checked
/// the key's signature of [`Self::signed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    /// The approved policy.
    approved: [u8; 32],
    /// The `policyRef` it is approved under.
    reference: &'static [u8],
}

impl Approval {
    /// The approved policy.
    #[must_use]
    pub fn approved(&self) -> [u8; 32] {
        self.approved
    }

    /// The reference it is approved under.
    #[must_use]
    pub fn reference(&self) -> &'static [u8] {
        self.reference
    }

    /// What the key signs: the approval's `aHash` (TPM 2.0 Part 3, §23.16;
    /// [`super::approval`]).
    #[must_use]
    pub fn signed(&self) -> [u8; 32] {
        approval(&self.approved, self.reference)
    }
}

/// A one-time key's first write of an index: `PolicyAuthorize` by the key
/// under [`FIRST`], then -- for the root and the minimum -- the gate still
/// below the machine's base plus one (`PolicyNV(G, <, b+1)`), then
/// `PolicyNvWritten(NO)`, then the command (sealrootattack, SRA-1 and
/// SRA-4). `PolicyNvWritten(NO)` is part of every such branch by
/// construction: without it a leaked one-time key would write the written
/// index again, after every root replacement too (T05, T05d); and the gate
/// is part of the root's and the minimum's, so that a first write replayed
/// on an index taken away and defined again on a TPM whose owner stays open
/// is refused once Setup has ended (G02, G03, G05, G07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstWrite {
    /// The one-time key's Name.
    approver: [u8; 34],
    /// The gate's Name, written, and the count it must stay below; none
    /// for the state's.
    gate: Option<([u8; 34], u64)>,
    /// The command.
    command: u32,
}

impl FirstWrite {
    /// Whether the gate is one of its terms.
    #[must_use]
    pub fn gated(&self) -> bool {
        self.gate.is_some()
    }

    /// The command it authorises.
    #[must_use]
    pub fn command(&self) -> u32 {
        self.command
    }

    /// Its digest, the branch's.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let approved = authorise(&self.approver, FIRST);
        let gated = match &self.gate {
            Some((gate, bound)) => nv(
                &approved,
                gate,
                &Operand::count(*bound),
                0,
                Operation::Below,
            ),
            None => approved,
        };
        command_code(&nv_written(&gated, false), self.command)
    }
}

/// One branch of an index's write policy: each begins with a signature,
/// so that no state of the machine satisfies one (the attack-ownerauth
/// ruling, acts-r6 (a)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Branch {
    /// The project's top key's TPM form, W, of the Name held:
    /// `PolicyAuthorize(W, "atomos-root")`, `PolicyCommandCode(NV_Write)`.
    Writer([u8; 34]),
    /// The machine's authorising key through the root, of the Name held:
    /// `PolicyAuthorizeNV(Root)`, then the command.
    Authority {
        /// The root's Name, written.
        root: [u8; 34],
        /// The command.
        command: u32,
    },
    /// A one-time key's first write.
    First(FirstWrite),
    /// The bundle's one-time key's counts of the gate, of the Name held:
    /// `PolicyAuthorize(S_r, "atomos-gate")`,
    /// `PolicyCommandCode(NV_Increment)`. It names no other index, so no
    /// Name is in another's and back; a leaked `S_r` only counts the gate
    /// further, which only closes it.
    Gate([u8; 34]),
}

impl Branch {
    /// Its digest.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Writer(writer) => command_code(&authorise(writer, WRITER), NV_WRITE),
            Self::Authority { root, command } => command_code(&authorise_nv(root), *command),
            Self::First(first) => first.digest(),
            Self::Gate(first) => command_code(&authorise(first, GATE), NV_INCREMENT),
        }
    }
}

/// Who writes an index, as the seal's root rules it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Writers {
    /// These branches, in the order of the index's `PolicyOR`, or the one.
    Branches(Vec<Branch>),
    /// The writers 00-floorwriter's table gives it: until that block
    /// lands, those of [`NvIndex::attributes`] and its user.
    Table,
}

/// The constants a machine's seal indices are named by, fixed when its
/// bundle is made (05-sealrootbundle): the project's top key's TPM form
/// W, the bundle's one-time key `S_r`, and the machine's base b, a constant
/// of its signed statement (SRA-3; 00-floorwriter). They are in the
/// indices' Names, so every approval names this machine's indices and no
/// other's; Setup's own one-time key `S_s`, made in Setup, names the state
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// W's Name.
    writer: [u8; 34],
    /// `S_r`'s Name.
    first: [u8; 34],
    /// The count the gate must stay below while first writes hold: b + 1.
    bound: u64,
}

impl Machine {
    /// The machine whose root W writes, whose bundle's one-time key is
    /// `first`, and whose base is `base`.
    ///
    /// # Errors
    ///
    /// [`Error::Base`] where `base` is the last count, past which the gate
    /// cannot close.
    pub fn new(writer: &CheckingKey, first: &CheckingKey, base: u64) -> Result<Self, Error> {
        Ok(Self {
            writer: writer.name(),
            first: first.name(),
            bound: base.checked_add(1).ok_or(Error::Base)?,
        })
    }

    /// The branches of `index`'s write policy, in their order, with
    /// `setup`, Setup's one-time key `S_s`, for the state's
    /// (sealrootdesign §3.2 as sealrootattack §4 changed it).
    ///
    /// - The root: W's compare-and-swap, and `S_r`'s first write, gated.
    /// - The signer epoch: the authority alone; its first write is A(m)'s,
    ///   through the root, and names the gate itself
    ///   ([`Self::first_epoch`]).
    /// - The state: the authority, and `S_s`'s first write, not gated.
    /// - The gate: `S_r`'s counts.
    /// - The minimum: the authority's count, and `S_r`'s first count, gated
    ///   -- the policy 00-floorwriter defines it with, a counter counted
    ///   under its policy alone as the gate is (its table), and its Name
    ///   here that one's; counting it on to the base goes through the
    ///   authority, by A(m)'s approval in the bundle. Until 00-floorwriter
    ///   lands, its own authorization value counts the minimum, and no
    ///   approval here names the minimum as a chip holds it.
    /// - Every other index: 00-floorwriter's table ([`Writers::Table`]).
    #[must_use]
    pub fn writers(&self, index: NvIndex, setup: &CheckingKey) -> Writers {
        match index {
            NvIndex::Root => Writers::Branches(vec![
                Branch::Writer(self.writer),
                Branch::First(self.gated(NV_WRITE)),
            ]),
            NvIndex::SignerEpoch => Writers::Branches(vec![self.authority(NV_WRITE)]),
            NvIndex::State => Writers::Branches(vec![
                self.authority(NV_WRITE),
                Branch::First(FirstWrite {
                    approver: setup.name(),
                    gate: None,
                    command: NV_WRITE,
                }),
            ]),
            NvIndex::Gate => Writers::Branches(vec![Branch::Gate(self.first)]),
            NvIndex::Minimum => Writers::Branches(vec![
                self.authority(NV_INCREMENT),
                Branch::First(self.gated(NV_INCREMENT)),
            ]),
            NvIndex::Proven
            | NvIndex::LedgerAnchor
            | NvIndex::AnchorBegun
            | NvIndex::Vouched
            | NvIndex::RecordAnchor
            | NvIndex::RecordBegun
            | NvIndex::MemberAnchor
            | NvIndex::MemberBegun => Writers::Table,
        }
    }

    /// The digest of `index`'s write policy, with `setup` for the state's:
    /// its one branch's, or the `PolicyOR` of its branches; none for an
    /// index of 00-floorwriter's table.
    #[must_use]
    pub fn policy(&self, index: NvIndex, setup: &CheckingKey) -> Option<[u8; 32]> {
        match self.writers(index, setup) {
            Writers::Branches(branches) => Some(match branches.as_slice() {
                [one] => one.digest(),
                more => or(&more.iter().map(Branch::digest).collect::<Vec<_>>()),
            }),
            Writers::Table => None,
        }
    }

    /// The Name of the seal's `index`, defined under [`Self::policy`] and
    /// written where `written` says; none for an index of 00-floorwriter's
    /// table.
    #[must_use]
    pub fn name(&self, index: NvIndex, setup: &CheckingKey, written: bool) -> Option<[u8; 34]> {
        self.policy(index, setup)
            .map(|policy| sealed(index, &policy, written))
    }

    /// The root's Name, written.
    fn root(&self) -> [u8; 34] {
        let branches = [
            Branch::Writer(self.writer).digest(),
            self.gated(NV_WRITE).digest(),
        ];
        NvIndex::Root.name(&or(&branches), true)
    }

    /// The root's Name, unwritten: what its first write names.
    fn root_unwritten(&self) -> [u8; 34] {
        let branches = [
            Branch::Writer(self.writer).digest(),
            self.gated(NV_WRITE).digest(),
        ];
        NvIndex::Root.name(&or(&branches), false)
    }

    /// The gate's Name, written where `written` says.
    fn gate(&self, written: bool) -> [u8; 34] {
        NvIndex::Gate.name(&Branch::Gate(self.first).digest(), written)
    }

    /// The signer epoch's Name, written where `written` says.
    fn epoch(&self, written: bool) -> [u8; 34] {
        NvIndex::SignerEpoch.name(&self.authority(NV_WRITE).digest(), written)
    }

    /// The minimum's Name, unwritten, under the policy [`Self::writers`]
    /// gives it.
    fn minimum_unwritten(&self) -> [u8; 34] {
        let branches = [
            self.authority(NV_INCREMENT).digest(),
            self.gated(NV_INCREMENT).digest(),
        ];
        sealed(NvIndex::Minimum, &or(&branches), false)
    }

    /// The state's Name with `setup`'s first branch, written where
    /// `written` says.
    fn state(&self, setup: &CheckingKey, written: bool) -> [u8; 34] {
        let branches = [
            self.authority(NV_WRITE).digest(),
            FirstWrite {
                approver: setup.name(),
                gate: None,
                command: NV_WRITE,
            }
            .digest(),
        ];
        NvIndex::State.name(&or(&branches), written)
    }

    /// The authority's branch for `command`.
    fn authority(&self, command: u32) -> Branch {
        Branch::Authority {
            root: self.root(),
            command,
        }
    }

    /// `S_r`'s first write by `command`, gated.
    fn gated(&self, command: u32) -> FirstWrite {
        FirstWrite {
            approver: self.first,
            gate: Some((self.gate(true), self.bound)),
            command,
        }
    }

    /// The policy the state holds for PCR 7 at `secure_boot`: the root --
    /// `PolicyAuthorizeNV` over it, whatever came before -- then
    /// `PolicyPCR` over PCR 7 at that value (sealrootdesign §3.2), so that
    /// what opens through the state passes the root first.
    #[must_use]
    pub fn secure_boot(&self, secure_boot: [u8; 32]) -> [u8; 32] {
        pcr(
            &authorise_nv(&self.root()),
            &BTreeMap::from([(Pcr::SECURE_BOOT, secure_boot)]),
        )
    }

    /// The state's content for PCR 7 at `secure_boot` -- [`Self::secure_boot`]
    /// -- at `generation`: Setup's first write of the state.
    #[must_use]
    pub fn state_at(&self, secure_boot: [u8; 32], generation: u64) -> Held {
        Held::chosen(self.secure_boot(secure_boot), generation)
    }

    /// `S_r`'s approval of the gate's first count: `PolicyCpHash` of
    /// `TPM2_NV_Increment` on the gate unwritten -- `PolicyNV` reads no
    /// unwritten index, so a first count has an approval of its own
    /// (sealrootdesign §3.4 step 1).
    #[must_use]
    pub fn first_gate_count(&self) -> Approval {
        Approval {
            approved: cp_hash(&[0; 32], &nv_increment_hash(&self.gate(false))),
            reference: GATE,
        }
    }

    /// `S_r`'s approval that closes the gate: the signer epoch written at
    /// `epoch`, Setup's first, the gate still below the base plus one, and
    /// `PolicyCpHash` of one count of the gate -- used again for each count
    /// up to the base plus one, and never before the epoch stands, so that
    /// nobody closes the gate before Setup's first writes (G09, O01).
    #[must_use]
    pub fn gate_closed(&self, epoch: Epoch) -> Approval {
        let written = nv(
            &[0; 32],
            &self.epoch(true),
            &epoch.operand(),
            0,
            Operation::Equal,
        );
        let open = nv(
            &written,
            &self.gate(true),
            &Operand::count(self.bound),
            0,
            Operation::Below,
        );
        Approval {
            approved: cp_hash(&open, &nv_increment_hash(&self.gate(true))),
            reference: GATE,
        }
    }

    /// `S_r`'s approval of the root's first write, naming `authority` at
    /// `generation` ([`Held::naming`]): `PolicyCpHash` of writing it into
    /// the root unwritten -- spent by the write itself, which changes the
    /// Name.
    #[must_use]
    pub fn first_root(&self, authority: &CheckingKey, generation: u64) -> Approval {
        let content = Held::naming(authority, generation);
        Approval {
            approved: cp_hash(
                &[0; 32],
                &nv_write_hash(&self.root_unwritten(), &content.bytes(), 0),
            ),
            reference: FIRST,
        }
    }

    /// `S_r`'s approval of the minimum's first count, on its unwritten Name.
    #[must_use]
    pub fn first_minimum_count(&self) -> Approval {
        Approval {
            approved: cp_hash(&[0; 32], &nv_increment_hash(&self.minimum_unwritten())),
            reference: FIRST,
        }
    }

    /// A(m)'s approval of the signer epoch's first write, `epoch`: the gate
    /// still below the base plus one -- the authority's branch has no gate
    /// term of its own -- and `PolicyCpHash` of writing it into the index
    /// unwritten.
    #[must_use]
    pub fn first_epoch(&self, epoch: Epoch) -> Approval {
        let open = nv(
            &[0; 32],
            &self.gate(true),
            &Operand::count(self.bound),
            0,
            Operation::Below,
        );
        Approval {
            approved: cp_hash(&open, &nv_write_hash(&self.epoch(false), &epoch.bytes(), 0)),
            reference: AUTHORITY,
        }
    }

    /// `S_s`'s approval of the state's first write, PCR 7 at `secure_boot`
    /// at `generation` ([`Self::state_at`]), with `setup` its key:
    /// `PolicyCpHash` of writing it into the state unwritten.
    #[must_use]
    pub fn first_state(
        &self,
        setup: &CheckingKey,
        secure_boot: [u8; 32],
        generation: u64,
    ) -> Approval {
        let content = self.state_at(secure_boot, generation);
        Approval {
            approved: cp_hash(
                &[0; 32],
                &nv_write_hash(&self.state(setup, false), &content.bytes(), 0),
            ),
            reference: FIRST,
        }
    }

    /// W's compare-and-swap of the root from `present` to the content
    /// naming `authority` ([`Held::naming`]), one generation further: the
    /// root holds `present`, whole, and the one write of the next content
    /// into it -- spent once written, and never made over another content
    /// (sealrootdesign §3.5). W is the root's one writer, so every write of
    /// it but the first is one generation further, and no content it held
    /// comes back (SRA-8).
    ///
    /// ```compile_fail,E0308
    /// // A policy in place of the key: refused by the compiler.
    /// use atomos_cryptography::tpm_policy::root::{Held, Machine};
    ///
    /// fn replaced(machine: &Machine, present: &Held) {
    ///     let _ = machine.root_replaced(present, [0; 32]);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Generation`] where `present` is at the last generation.
    pub fn root_replaced(
        &self,
        present: &Held,
        authority: &CheckingKey,
    ) -> Result<Approval, Error> {
        let root = self.root();
        let new = present.following(authorised_by(authority))?;
        Ok(Approval {
            approved: cp_hash(
                &present.compared(&[0; 32], &root),
                &nv_write_hash(&root, &new.bytes(), 0),
            ),
            reference: WRITER,
        })
    }

    /// A(m)'s compare-and-swap of the state from `present` to what
    /// `rewrite` says, with `setup` its first branch's key: a changed
    /// Secure Boot state, or the rewrite a root replacement takes
    /// (sealrootdesign §3.5).
    ///
    /// # Errors
    ///
    /// [`Error::Generation`] where a [`Rewrite::Following`] finds
    /// `present` at the last generation; [`Error::Recurring`] where a
    /// [`Rewrite::Replaced`] chooses a generation at or below `present`'s.
    pub fn state_rewritten(
        &self,
        setup: &CheckingKey,
        present: &Held,
        rewrite: Rewrite,
    ) -> Result<Approval, Error> {
        let state = self.state(setup, true);
        let new = match rewrite {
            Rewrite::Following(secure_boot) => present.following(self.secure_boot(secure_boot))?,
            Rewrite::Replaced {
                secure_boot,
                generation,
            } => {
                if generation <= present.generation {
                    return Err(Error::Recurring {
                        present: present.generation,
                        chosen: generation,
                    });
                }
                self.state_at(secure_boot, generation)
            }
        };
        Ok(Approval {
            approved: cp_hash(
                &present.compared(&[0; 32], &state),
                &nv_write_hash(&state, &new.bytes(), 0),
            ),
            reference: AUTHORITY,
        })
    }

    /// A(m)'s approval of `raise`: the signer epoch holds its
    /// [`EpochRaise::from`], and the one write of its [`EpochRaise::to`].
    /// The same approval whichever removal it answers.
    #[must_use]
    pub fn raised(&self, raise: &EpochRaise) -> Approval {
        self.epoch_written(raise.from(), raise.to())
    }

    /// The new authority's first write of the signer epoch after the root
    /// is replaced, at the value it chooses (sealrootdesign §3.5 step 4;
    /// SRA-8): the epoch holds `present`, and the one write of `chosen`,
    /// above it. The former authority's delegations hold no longer while
    /// the root names another; but W may write the root back to it (T09),
    /// and every delegation it signed at an epoch the chip holds again
    /// would then open -- so the epoch only goes up, and the new authority
    /// chooses how far. Within one authority it moves by [`Self::raised`]
    /// alone.
    ///
    /// # Errors
    ///
    /// [`Error::Lowered`] for `chosen` at or below `present`.
    pub fn epoch_rewritten(&self, present: Epoch, chosen: Epoch) -> Result<Approval, Error> {
        if chosen <= present {
            return Err(Error::Lowered {
                present: present.value(),
                chosen: chosen.value(),
            });
        }
        Ok(self.epoch_written(present, chosen))
    }

    /// A(m)'s compare-and-swap of the signer epoch from `present` to
    /// `new`.
    fn epoch_written(&self, present: Epoch, new: Epoch) -> Approval {
        let epoch = self.epoch(true);
        let held = nv(&[0; 32], &epoch, &present.operand(), 0, Operation::Equal);
        Approval {
            approved: cp_hash(&held, &nv_write_hash(&epoch, &new.bytes(), 0)),
            reference: AUTHORITY,
        }
    }

    /// The policy a delegation binds before its use: K's approval taken
    /// under [`FLOOR`] -- `PolicyAuthorize` by K, whatever came before --
    /// then the signer epoch at the delegation's.
    fn delegated(&self, delegation: &Delegation) -> [u8; 32] {
        nv(
            &authorise(&delegation.signer, FLOOR),
            &self.epoch(true),
            &delegation.epoch.operand(),
            0,
            Operation::Equal,
        )
    }

    /// The branches of `delegation`'s `PolicyOR`, one per [`Use`], in
    /// [`Use::ALL`]'s order: a session that opens or signs is walked
    /// through the one of its command.
    #[must_use]
    pub fn uses(&self, delegation: &Delegation) -> [[u8; 32]; 2] {
        let delegated = self.delegated(delegation);
        Use::ALL.map(|pinned| command_code(&delegated, pinned.command()))
    }

    /// A(m)'s approval of `delegation` (sealrootdesign §3.5): the
    /// `PolicyOR` of its [`Self::uses`], under [`AUTHORITY`] -- which a
    /// session takes through the root, so that it holds only while the
    /// root names the A(m) that signed it, and only while the signer epoch
    /// holds the delegation's.
    #[must_use]
    pub fn delegated_by(&self, delegation: &Delegation) -> Approval {
        Approval {
            approved: or(&self.uses(delegation)),
            reference: AUTHORITY,
        }
    }
}

/// What a machine's record names of its seal (06-setupseals records it,
/// 47-planesigner1 and the command line keep it current): Setup's one-time
/// key's public half, which names the state, the root's content `D_cur`,
/// the signer epoch `e_cur`, the state's content, and the counts the
/// minimum and the gate were last read at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// `S_s`'s public half: its private half is wiped at Setup's end, and
    /// the state's policy, so its Name, names it ([`Machine::name`]).
    pub setup: CheckingKey,
    /// The root's content.
    pub root: Held,
    /// The signer epoch.
    pub epoch: Epoch,
    /// The state's content.
    pub state: Held,
    /// The minimum's count.
    pub minimum: u64,
    /// The gate's count.
    pub gate: u64,
}

/// What a chip holds at the seal's indices and the minimum, each read by
/// its own empty authorization; none where an index is not there or was
/// never written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The root's content.
    pub root: Option<Held>,
    /// The signer epoch.
    pub epoch: Option<Epoch>,
    /// The state's content.
    pub state: Option<Held>,
    /// The minimum's count.
    pub minimum: Option<u64>,
    /// The gate's count.
    pub gate: Option<u64>,
}

/// The indices whose reading differs from the machine's record: an
/// adoption refused, naming each (SRA-6 (b)).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", differing(.indices))]
pub struct Differing {
    /// Each index that differs, in the order [`Record::adopts`] reads them.
    pub indices: Vec<NvIndex>,
}

/// [`Differing`] said: each index, then what is refused.
fn differing(indices: &[NvIndex]) -> String {
    let named: Vec<String> = indices.iter().map(ToString::to_string).collect();
    format!(
        "{}: not as the machine's record names {}, so the chip's seal is not adopted",
        named.join("; "),
        if indices.len() == 1 { "it" } else { "them" }
    )
}

impl Record {
    /// Whether Setup again may adopt the chip's indices intact without a
    /// new one-time key (sealrootattack SRA-6 (b); 07-setupagain): the
    /// root, the signer epoch and the state each hold what the record
    /// names, and the minimum and the gate at least the record's counts --
    /// a counter only goes up.
    ///
    /// # Errors
    ///
    /// [`Differing`], naming every index whose reading differs, an index
    /// not there or never written among them.
    pub fn adopts(&self, reading: &Reading) -> Result<(), Differing> {
        let at_least = |count: Option<u64>, recorded| count.is_some_and(|count| count >= recorded);
        let indices: Vec<NvIndex> = [
            (NvIndex::Minimum, at_least(reading.minimum, self.minimum)),
            (NvIndex::State, reading.state == Some(self.state)),
            (NvIndex::Root, reading.root == Some(self.root)),
            (NvIndex::SignerEpoch, reading.epoch == Some(self.epoch)),
            (NvIndex::Gate, at_least(reading.gate, self.gate)),
        ]
        .into_iter()
        .filter_map(|(index, held)| (!held).then_some(index))
        .collect();
        if indices.is_empty() {
            Ok(())
        } else {
            Err(Differing { indices })
        }
    }
}

#[cfg(test)]
mod tests;
