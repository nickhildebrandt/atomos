// SPDX-License-Identifier: Apache-2.0

//! atomos's NV indices in a machine's TPM 2.0, as data: decision 0094's
//! table of them as one type ([`NvIndex`]), each index's handle, the
//! attributes it is defined with, its size, and the Name the TPM gives it
//! (TPM 2.0 Part 1, §16; Part 2, §13.6) -- what every program that defines,
//! reads, writes or claims an index holds it to before it acts, the TPM's
//! binding (`crate::tpm`) among them.
//!
//! One definition of each index, which the compiler holds unique: a handle
//! given twice is refused as a duplicate discriminant (E0081), the
//! collision of two indices at one handle that a constant per crate hid
//! once (archreview-r8 R8-1).
//!
//! **The owner's range.** Every handle is in the owner's range of NV
//! indices, `0x01800000` to `0x01BFFFFF` in the TCG's registry of handles,
//! which no specification hands out; atomos's are `0x01A7xxxx`.
//!
//! ```
//! use atomos_cryptography::tpm_policy::nv::NvIndex;
//!
//! // The minimum version's counter, at its handle; the Name the TPM gives
//! // it once counted: `TPM_ALG_SHA256`, then the digest of its public area.
//! let minimum = NvIndex::Minimum;
//! assert_eq!(minimum.handle(), 0x01A7_0001);
//! assert_eq!(minimum.name(&[], true)[..2], [0x00, 0x0B]);
//! ```

use super::SHA256;
use crate::digest::{Standard, standard};

/// The bits of `TPMA_NV` (TPM 2.0 Part 2, §13.4) atomos's indices are
/// defined with, or read for, by their names there.
pub mod attribute {
    /// `TPMA_NV_PPWRITE`: written by the platform's authorization.
    pub const PPWRITE: u32 = 1 << 0;
    /// `TPMA_NV_OWNERWRITE`: written by the owner's authorization.
    pub const OWNERWRITE: u32 = 1 << 1;
    /// `TPMA_NV_AUTHWRITE`: written by the index's own authorization value.
    pub const AUTHWRITE: u32 = 1 << 2;
    /// `TPMA_NV_POLICYWRITE`: written by a policy session alone.
    pub const POLICYWRITE: u32 = 1 << 3;
    /// `TPM_NT_COUNTER` in the type field, bits 4 to 7: a counter, which
    /// `TPM2_NV_Increment` alone writes.
    pub const COUNTER: u32 = 1 << 4;
    /// The type field's bits: `TPM_NT_ORDINARY` where all are nought.
    pub const TYPE: u32 = 0xF << 4;
    /// `TPMA_NV_GLOBALLOCK`: write-locked by `TPM2_NV_GlobalWriteLock`.
    pub const GLOBALLOCK: u32 = 1 << 15;
    /// `TPMA_NV_PPREAD`: read by the platform's authorization.
    pub const PPREAD: u32 = 1 << 16;
    /// `TPMA_NV_OWNERREAD`: read by the owner's authorization.
    pub const OWNERREAD: u32 = 1 << 17;
    /// `TPMA_NV_AUTHREAD`: read by the index's own authorization value.
    pub const AUTHREAD: u32 = 1 << 18;
    /// `TPMA_NV_NO_DA`: a wrong authorization counts no failure towards the
    /// TPM's dictionary-attack lockout.
    pub const NO_DA: u32 = 1 << 25;
    /// `TPMA_NV_ORDERLY`: its data kept in RAM, written to NV only at an
    /// orderly shutdown.
    pub const ORDERLY: u32 = 1 << 26;
    /// `TPMA_NV_CLEAR_STCLEAR`: its `TPMA_NV_WRITTEN` cleared at every TPM
    /// Reset or Restart.
    pub const CLEAR_STCLEAR: u32 = 1 << 27;
    /// `TPMA_NV_WRITTEN`: set by the TPM once the index was first written.
    pub const WRITTEN: u32 = 1 << 29;
    /// `TPMA_NV_PLATFORMCREATE`: defined by the platform's authorization,
    /// which alone takes it away.
    pub const PLATFORMCREATE: u32 = 1 << 30;
    /// `TPMA_NV_READ_STCLEAR`: read-locked by `TPM2_NV_ReadLock` until the
    /// next TPM Reset or Restart.
    pub const READ_STCLEAR: u32 = 1 << 31;
}

/// The size of an index that holds a count: eight bytes, most significant
/// first -- a counter's, and a count's where an ordinary index records
/// one, the signer epoch among them.
pub const SIZE: u16 = 8;

/// The size of an index that holds a policy ([`NvIndex::Root`],
/// [`NvIndex::State`]): a `TPMT_HA` of SHA-256, 34 bytes, which
/// `TPM2_PolicyAuthorizeNV` compares with the session's digest, then a
/// generation of eight bytes, which it passes over (TPM 2.0 Part 3, §23.22,
/// NOTE 6), so that no content recurs (`super::root::Held`).
pub const POLICY_HELD: u16 = 42;

/// The first handle of the owner's range of NV indices.
const OWNER_FIRST: u32 = 0x0180_0000;

/// The last handle of the owner's range of NV indices.
const OWNER_LAST: u32 = 0x01BF_FFFF;

/// Whether `handle` is in the owner's range of NV indices, where atomos's
/// own indices stand: `0x01800000` to `0x01BFFFFF`.
#[must_use]
pub fn owners(handle: u32) -> bool {
    (OWNER_FIRST..=OWNER_LAST).contains(&handle)
}

/// An NV index of atomos's: decision 0094's table of them, one variant a
/// handle. Each is defined once, by atomos Setup as it installs the
/// machine, and never at run time: a machine whose index is missing says
/// so and defines nothing (D-20261223-0423-2).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NvIndex {
    /// The minimum version (decision 0078): a counter of the days since
    /// 2026-01-01, raised to the day of each version marked good and
    /// lowered by nothing.
    Minimum = 0x01A7_0001,
    /// The last version proven and marked good (decision 0094): the count
    /// of its day, written under a policy alone.
    Proven = 0x01A7_0002,
    /// The velocity brake's ledger anchor (decision 0097): how far the
    /// ledger on the ESP has come, a counter.
    LedgerAnchor = 0x01A7_0003,
    /// The count the ledger anchor was begun at (decision 0097, amended
    /// 2026-12-22), recorded beside it.
    AnchorBegun = 0x01A7_0004,
    /// The seal's state (decision 0065 as amended 2027-01-01; the block
    /// sealermoment's handle, coretech-r61 P3): the policy the vault's
    /// seal is authorised by -- the root ([`Self::Root`]), then PCR 7 at
    /// the approved Secure Boot state -- as a `TPMT_HA` and a generation
    /// ([`POLICY_HELD`] bytes), written by the root's authority, and once,
    /// at Setup, by Setup's one-time key (`super::root`).
    State = 0x01A7_0006,
    /// The seal's root (decision 0065 as amended 2027-01-01): the policy
    /// that names the machine's authorising key, as a `TPMT_HA` and a
    /// generation ([`POLICY_HELD`] bytes), written by the project's top
    /// key's TPM form, and once, at Setup, by the bundle's one-time key
    /// (`super::root`).
    Root = 0x01A7_0007,
    /// The signer epoch (decision 0379 as amended 2027-01-01): the epoch
    /// every image signer's delegation names, eight bytes, raised by the
    /// machine's authorising key at each removal of a signer, or of a
    /// person who could read a signer's key (`super::root`).
    SignerEpoch = 0x01A7_0008,
    /// The latest time the machine vouches for (decision 0207, amended
    /// 2026-12-29): the time, in seconds since 1970, its clock read once it
    /// was set and the quorum of its servers held -- the floor no step of
    /// an unset clock lands below. Past the first four [`Reserved`]
    /// handles.
    Vouched = 0x01A7_0009,
    /// The machine record's anchor (decision 0304 §3): how far the record
    /// on the ESPs has come, a counter -- the second instance of the one
    /// anchor protocol, `atomos_ledger::anchor`.
    RecordAnchor = 0x01A7_000A,
    /// The count the record's anchor was begun at, recorded beside it.
    RecordBegun = 0x01A7_000B,
    /// The gate of Setup's first writes (sealrootattack, SRA-4; the
    /// coordinator's reservation of 2026-12-29 23:04): a counter Setup
    /// counts past the machine's base once its first writes stand, after
    /// which no one-time key's first write holds (`super::root`).
    Gate = 0x01A7_000C,
    /// The sites' agreement member's anchor (decision 0081, amended
    /// 2026-12-31; D-20261229-2152-7): how often the member's etcd state was
    /// kept past a start, a counter -- a member whose state is behind it
    /// lost what it voted on and never starts.
    MemberAnchor = 0x01A7_000E,
    /// The count the member's anchor was begun at, recorded beside it.
    MemberBegun = 0x01A7_000F,
}

/// A handle of atomos's that no [`NvIndex`] takes: one a TPM laid before
/// may still hold, or one another block claims before it lands -- named
/// here, with whose it is, so that a second claim of it reds the test of
/// [`NvIndex::ALL`] rather than meets the first in a machine's TPM. A
/// block that lands its index moves the handle from here into
/// [`NvIndex`], and a second claim of one there is refused as a duplicate
/// discriminant (E0081).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reserved {
    /// The vault's former mark that it was sealed in full, no index of
    /// atomos's since decision 0094's amendment of 2026-12-23, which a TPM
    /// laid under the staged seal may still hold.
    FormerVaultMark = 0x01A7_0005,
    /// The block tpmservicecore's mark of an installation
    /// (D-20261230-0516-8).
    ServiceInstalled = 0x01A7_000D,
}

impl Reserved {
    /// Every reserved handle, in their order.
    pub const ALL: [Self; 2] = [Self::FormerVaultMark, Self::ServiceInstalled];

    /// Its handle.
    #[must_use]
    pub const fn handle(self) -> u32 {
        self as u32
    }

    /// Whose it is: the block that claims it, or what held it before.
    #[must_use]
    pub const fn whose(self) -> &'static str {
        match self {
            Self::FormerVaultMark => "the vault's former mark (decision 0094, amended 2026-12-23)",
            Self::ServiceInstalled => "the block tpmservicecore (D-20261230-0516-8)",
        }
    }
}

impl NvIndex {
    /// Every index atomos Setup defines on every machine today
    /// (`atomos_tpm::nv::provision`), in the order of their handles: not
    /// the [`Self::SEAL`]'s, nor the [`Self::SEAT`]'s.
    pub const ALL: [Self; 7] = [
        Self::Minimum,
        Self::Proven,
        Self::LedgerAnchor,
        Self::AnchorBegun,
        Self::Vouched,
        Self::RecordAnchor,
        Self::RecordBegun,
    ];

    /// The sites' agreement member's two, in the order of their handles:
    /// defined on a machine that holds a seat of the group alone, never on
    /// every machine (simpler-r55 E1) -- a laptop's TPM keeps no index of a
    /// group it is no member of.
    pub const SEAT: [Self; 2] = [Self::MemberAnchor, Self::MemberBegun];

    /// The seal's four (decision 0065 as amended 2027-01-01), in the order
    /// of their handles: the state, the root, the signer epoch and the
    /// gate of Setup's first writes. Their write policies name keys of the
    /// machine's own -- the project's top key's TPM form, the bundle's and
    /// Setup's one-time keys -- and its base (`super::root::Machine`), so
    /// they are defined in Setup's order of the seal's first writes
    /// (06-setupseals, 05-sealrootbundle), which moves them into
    /// [`Self::ALL`]; until then no machine holds them and nothing seals
    /// under them.
    pub const SEAL: [Self; 4] = [Self::State, Self::Root, Self::SignerEpoch, Self::Gate];

    /// Its handle.
    #[must_use]
    pub const fn handle(self) -> u32 {
        self as u32
    }

    /// The index at `handle`; none where atomos defines none there.
    #[must_use]
    pub fn at(handle: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain(Self::SEAL)
            .chain(Self::SEAT)
            .find(|index| index.handle() == handle)
    }

    /// What it is, as a sentence names it.
    #[must_use]
    pub const fn what(self) -> &'static str {
        match self {
            Self::Minimum => "the minimum version's counter",
            Self::Proven => "the record of the last version proven",
            Self::LedgerAnchor => "the velocity brake's ledger anchor",
            Self::AnchorBegun => "the record of the count the ledger anchor was begun at",
            Self::State => "the seal's state",
            Self::Root => "the seal's root",
            Self::SignerEpoch => "the signer epoch",
            Self::Gate => "the gate of Setup's first writes",
            Self::Vouched => "the record of the latest time the machine vouches for",
            Self::RecordAnchor => "the machine record's anchor",
            Self::RecordBegun => "the record of the count the machine record's anchor was begun at",
            Self::MemberAnchor => "the sites' agreement member's anchor",
            Self::MemberBegun => {
                "the record of the count the sites' agreement member's anchor was begun at"
            }
        }
    }

    /// Its attributes as it is defined, `TPMA_NV_WRITTEN` aside.
    ///
    /// - A counter -- the minimum, the ledger anchor, the record's and the
    ///   member's anchors -- counted and read by its own empty authorization value, so that no
    ///   hierarchy's is needed to raise it and nothing lowers it; no
    ///   dictionary-attack lockout. Not `TPMA_NV_ORDERLY`, whose count a TPM
    ///   keeps in RAM and, after a shutdown it was not told of, moves on by
    ///   as many as it might have lost.
    /// - The record of the last version proven: written by its policy alone
    ///   and read by its own empty authorization value.
    /// - The record of the count the anchor was begun at, and the record
    ///   of the latest time the machine vouches for: written and read by
    ///   their own empty authorization value.
    /// - The seal's state, root and signer epoch: ordinary, written by
    ///   their policy alone and read by their own empty authorization
    ///   value; the gate a counter of the same, counted by its policy alone.
    ///   None is written by the owner or by its own authorization value, so
    ///   that a state of the machine never permits a write: a signature does
    ///   (sealrootdesign §3.2).
    #[must_use]
    pub const fn attributes(self) -> u32 {
        use attribute::{AUTHREAD, AUTHWRITE, COUNTER, NO_DA, POLICYWRITE};
        match self {
            Self::Minimum | Self::LedgerAnchor | Self::RecordAnchor | Self::MemberAnchor => {
                AUTHWRITE | COUNTER | AUTHREAD | NO_DA
            }
            Self::Proven | Self::State | Self::Root | Self::SignerEpoch => {
                POLICYWRITE | AUTHREAD | NO_DA
            }
            Self::Gate => POLICYWRITE | COUNTER | AUTHREAD | NO_DA,
            Self::AnchorBegun | Self::Vouched | Self::RecordBegun | Self::MemberBegun => {
                AUTHWRITE | AUTHREAD | NO_DA
            }
        }
    }

    /// Its size in bytes: [`POLICY_HELD`] for the seal's state and root,
    /// which hold a policy, and [`SIZE`] for every other, which holds a
    /// count.
    #[must_use]
    pub const fn size(self) -> u16 {
        match self {
            Self::State | Self::Root => POLICY_HELD,
            Self::Minimum
            | Self::Proven
            | Self::LedgerAnchor
            | Self::AnchorBegun
            | Self::SignerEpoch
            | Self::Vouched
            | Self::RecordAnchor
            | Self::RecordBegun
            | Self::Gate
            | Self::MemberAnchor
            | Self::MemberBegun => SIZE,
        }
    }

    /// Whether it is a counter (`TPM_NT_COUNTER`), which
    /// `TPM2_NV_Increment` alone writes.
    #[must_use]
    pub const fn counter(self) -> bool {
        self.attributes() & attribute::TYPE == attribute::COUNTER
    }

    /// Whether it is written under a policy alone, whose digest is part of
    /// its Name: the record of the last version proven, and the seal's
    /// four ([`Self::SEAL`]).
    #[must_use]
    pub const fn policed(self) -> bool {
        self.attributes() & attribute::POLICYWRITE != 0
    }

    /// The public area the TPM keeps of it, defined with `policy` -- the
    /// digest of its write policy, empty for one written by its own
    /// authorization value -- and written where `written` says.
    #[must_use]
    pub fn public(self, policy: &[u8], written: bool) -> NvPublic {
        NvPublic {
            handle: self.handle(),
            name_algorithm: SHA256,
            attributes: if written {
                self.attributes() | attribute::WRITTEN
            } else {
                self.attributes()
            },
            policy: policy.to_vec(),
            size: self.size(),
        }
    }

    /// The Name the TPM gives it, defined with `policy` and written where
    /// `written` says: [`NvPublic::name`] of [`Self::public`].
    #[must_use]
    pub fn name(self, policy: &[u8], written: bool) -> [u8; 34] {
        self.public(policy, written).name()
    }
}

/// A counter of atomos's (`TPM_NT_COUNTER`) counted by its own
/// authorization value: the indices that `TPM2_NV_Increment` alone writes,
/// so that nothing can be asked to write one otherwise. The gate of
/// Setup's first writes ([`NvIndex::Gate`]) is none: it is counted under its
/// policy alone (`super::root`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// [`NvIndex::Minimum`].
    Minimum,
    /// [`NvIndex::LedgerAnchor`].
    LedgerAnchor,
    /// [`NvIndex::RecordAnchor`].
    RecordAnchor,
    /// [`NvIndex::MemberAnchor`].
    MemberAnchor,
}

impl Counter {
    /// The index it is.
    #[must_use]
    pub const fn index(self) -> NvIndex {
        match self {
            Self::Minimum => NvIndex::Minimum,
            Self::LedgerAnchor => NvIndex::LedgerAnchor,
            Self::RecordAnchor => NvIndex::RecordAnchor,
            Self::MemberAnchor => NvIndex::MemberAnchor,
        }
    }
}

/// An ordinary index of atomos's that records a count (`TPM_NT_ORDINARY`),
/// written whole, so that nothing can be asked to count one. The signer
/// epoch ([`NvIndex::SignerEpoch`]) is none: it is written under the
/// seal's root alone (`super::root`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// [`NvIndex::Proven`].
    Proven,
    /// [`NvIndex::AnchorBegun`].
    AnchorBegun,
    /// [`NvIndex::Vouched`].
    Vouched,
    /// [`NvIndex::RecordBegun`].
    RecordBegun,
    /// [`NvIndex::MemberBegun`].
    MemberBegun,
}

impl Record {
    /// The index it is.
    #[must_use]
    pub const fn index(self) -> NvIndex {
        match self {
            Self::Proven => NvIndex::Proven,
            Self::AnchorBegun => NvIndex::AnchorBegun,
            Self::Vouched => NvIndex::Vouched,
            Self::RecordBegun => NvIndex::RecordBegun,
            Self::MemberBegun => NvIndex::MemberBegun,
        }
    }
}

impl std::fmt::Display for NvIndex {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}, {:#010x}", self.what(), self.handle())
    }
}

/// An NV index's public area as TPM 2.0 lays it out (`TPMS_NV_PUBLIC`,
/// Part 2, §13.6): what the TPM answers `TPM2_NV_ReadPublic` with, and
/// what a definition hands it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvPublic {
    /// Its handle.
    pub handle: u32,
    /// Its name algorithm, by the TCG's identifier.
    pub name_algorithm: u16,
    /// Its `TPMA_NV`.
    pub attributes: u32,
    /// The digest of the policy that authorises it, empty for none.
    pub policy: Vec<u8>,
    /// Its size in bytes.
    pub size: u16,
}

impl NvPublic {
    /// Its bytes as TPM 2.0 marshals them: the handle, the name algorithm,
    /// the attributes, the policy as a `TPM2B` -- its size, then its bytes
    /// -- and the size, each big-endian.
    #[must_use]
    pub fn marshalled(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 + self.policy.len());
        out.extend_from_slice(&self.handle.to_be_bytes());
        out.extend_from_slice(&self.name_algorithm.to_be_bytes());
        out.extend_from_slice(&self.attributes.to_be_bytes());
        // A digest is at most 64 bytes; a longer policy is no policy the TPM
        // takes, and its length is said as the most a TPM2B holds.
        out.extend_from_slice(
            &u16::try_from(self.policy.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.policy);
        out.extend_from_slice(&self.size.to_be_bytes());
        out
    }

    /// Its Name, as the TPM works it out (Part 1, §16): the name algorithm,
    /// then the SHA-256 of [`Self::marshalled`] -- every index of atomos's
    /// is named by SHA-256, whatever this public area says.
    #[must_use]
    pub fn name(&self) -> [u8; 34] {
        let mut out = [0u8; 34];
        out[..2].copy_from_slice(&SHA256.to_be_bytes());
        out[2..].copy_from_slice(&standard(Standard::TpmName, &self.marshalled()));
        out
    }

    /// Whether its handle is in the owner's range of NV indices.
    #[must_use]
    pub fn owners(&self) -> bool {
        owners(self.handle)
    }
}

#[cfg(test)]
mod tests {
    use super::super::SHA256;
    use super::{Counter, NvIndex, NvPublic, POLICY_HELD, Record, Reserved, SIZE, attribute};

    /// Verifies: REQ-TPM-21. Technique: partition. Oracle: specification.
    #[test]
    fn every_index_is_at_its_own_handle_in_the_owner_s_range_and_found_there() {
        let every = || {
            NvIndex::ALL
                .into_iter()
                .chain(NvIndex::SEAL)
                .chain(NvIndex::SEAT)
        };
        for index in every() {
            assert!(index.public(&[], false).owners(), "{index}");
            assert_eq!(NvIndex::at(index.handle()), Some(index));
            assert_eq!(index.handle() & 0xFFFF_0000, 0x01A7_0000, "{index}");
        }
        // Each group in the order of its handles, and no index in two.
        for group in [&NvIndex::ALL[..], &NvIndex::SEAL, &NvIndex::SEAT] {
            assert!(group.is_sorted(), "{group:?}");
        }
        let mut handles: Vec<u32> = every().map(NvIndex::handle).collect();
        handles.sort_unstable();
        handles.dedup();
        assert_eq!(
            handles.len(),
            NvIndex::ALL.len() + NvIndex::SEAL.len() + NvIndex::SEAT.len(),
            "ALL, SEAL and SEAT hold each index once"
        );
        // A handle atomos does not define is none of its indices.
        assert_eq!(NvIndex::at(0x01A7_0000), None);
        assert_eq!(NvIndex::at(0x0180_0101), None);
    }

    /// Verifies: REQ-TPM-21. Technique: partition -- every reserved handle
    /// against every index. Oracle: specification: no index takes a handle
    /// another block claims or a TPM laid before may hold, each reserved
    /// handle lies in atomos's part of the owner's range, once, and says
    /// whose it is.
    #[test]
    fn no_index_takes_a_handle_reserved_for_another() {
        for reserved in Reserved::ALL {
            assert_eq!(
                NvIndex::at(reserved.handle()),
                None,
                "{reserved:?}, {}",
                reserved.whose()
            );
            assert_eq!(reserved.handle() & 0xFFFF_0000, 0x01A7_0000, "{reserved:?}");
            assert!(!reserved.whose().is_empty(), "{reserved:?}");
        }
        let mut handles: Vec<u32> = Reserved::ALL
            .iter()
            .map(|reserved| reserved.handle())
            .collect();
        handles.dedup();
        assert_eq!(
            handles.len(),
            Reserved::ALL.len(),
            "ALL holds each once, in order"
        );
        assert!(handles.is_sorted());
    }

    /// Verifies: REQ-TPM-21. Technique: partition. Oracle: specification.
    #[test]
    fn the_counters_and_the_records_are_defined_as_decision_0094_says() {
        // The counters: authwrite|nt=counter|authread|no_da, as tpm2-tools
        // printed the minimum's (`0x2040014` without written).
        for counter in [
            NvIndex::Minimum,
            NvIndex::LedgerAnchor,
            NvIndex::RecordAnchor,
            NvIndex::MemberAnchor,
        ] {
            assert_eq!(counter.attributes(), 0x0204_0014, "{counter}");
            assert!(counter.counter() && !counter.policed(), "{counter}");
        }
        // The proven record: policywrite|authread|no_da, ordinary.
        assert_eq!(NvIndex::Proven.attributes(), 0x0204_0008);
        assert!(!NvIndex::Proven.counter() && NvIndex::Proven.policed());
        // Each anchor's begin and the time vouched for:
        // authwrite|authread|no_da, ordinary.
        for record in [
            NvIndex::AnchorBegun,
            NvIndex::Vouched,
            NvIndex::RecordBegun,
            NvIndex::MemberBegun,
        ] {
            assert_eq!(record.attributes(), 0x0204_0004, "{record}");
            assert!(!record.counter() && !record.policed(), "{record}");
        }
        // The typed kinds are exactly the counters and the ordinary ones.
        for counter in [
            Counter::Minimum,
            Counter::LedgerAnchor,
            Counter::RecordAnchor,
            Counter::MemberAnchor,
        ] {
            assert!(counter.index().counter(), "{counter:?}");
        }
        for record in [
            Record::Proven,
            Record::AnchorBegun,
            Record::Vouched,
            Record::RecordBegun,
            Record::MemberBegun,
        ] {
            assert!(!record.index().counter(), "{record:?}");
        }
        assert_eq!(
            NvIndex::ALL
                .iter()
                .chain(&NvIndex::SEAT)
                .filter(|index| index.counter())
                .count(),
            4,
            "every counter is a Counter"
        );
        // The seal's: policywrite|authread|no_da, the gate a counter of
        // them -- none written by the owner or by its own authorization
        // value, the plays' attributes (sealrootattack, play.py's
        // ORD_ATTRS and CTR_ATTRS), held to swtpm's Names there.
        for index in [NvIndex::State, NvIndex::Root, NvIndex::SignerEpoch] {
            assert_eq!(index.attributes(), 0x0204_0008, "{index}");
            assert!(!index.counter() && index.policed(), "{index}");
        }
        assert_eq!(NvIndex::Gate.attributes(), 0x0204_0018);
        assert!(NvIndex::Gate.counter() && NvIndex::Gate.policed());
        for index in NvIndex::SEAL {
            assert_eq!(
                index.attributes() & (attribute::OWNERWRITE | attribute::AUTHWRITE),
                0,
                "{index}"
            );
        }
        // None is orderly (bit 26), deleted by policy (bit 10), made by the
        // platform (bit 30) or cleared at a start (bits 27, 31).
        for index in NvIndex::ALL
            .into_iter()
            .chain(NvIndex::SEAL)
            .chain(NvIndex::SEAT)
        {
            assert_eq!(
                index.attributes() & ((1 << 26) | (1 << 10) | (1 << 30) | (1 << 27) | (1 << 31)),
                0,
                "{index}"
            );
        }
    }

    /// Verifies: REQ-TPM-21. Technique: partition. Oracle: specification
    /// (sealrootdesign §3.2: the state and the root a `TPMT_HA` and a
    /// generation, 42 bytes; TPM 2.0 Part 3, §23.22, NOTE 6).
    #[test]
    fn the_state_and_the_root_hold_a_policy_and_every_other_index_a_count() {
        for index in NvIndex::ALL
            .into_iter()
            .chain(NvIndex::SEAL)
            .chain(NvIndex::SEAT)
        {
            let size = if matches!(index, NvIndex::State | NvIndex::Root) {
                POLICY_HELD
            } else {
                SIZE
            };
            assert_eq!(index.size(), size, "{index}");
            assert_eq!(index.public(&[], false).size, size, "{index}");
        }
        assert_eq!(POLICY_HELD, 2 + 32 + 8);
    }

    /// Verifies: REQ-TPM-21. Technique: differential. Oracle: reference.
    #[test]
    fn the_name_is_the_tpm_s_for_a_counter_of_the_minimum_s_attributes() {
        // swtpm 0.7 named a counter of these attributes, counted, at
        // 0x01800101 `000bf485...9a88` (tpm2_nvreadpublic 5.7).
        let public = NvPublic {
            handle: 0x0180_0101,
            name_algorithm: SHA256,
            attributes: 0x2204_0014,
            policy: Vec::new(),
            size: SIZE,
        };
        assert_eq!(
            atomos_hexadecimal::encode(public.name()),
            "000bf485b556b50018e4212c5af58d99f80643e7cd46ecb55cb138bd9ffbd53e9a88"
        );
        // And the minimum's own is the same layout at its handle.
        let ours = NvIndex::Minimum.public(&[], true);
        assert_eq!(ours.attributes, 0x2204_0014);
        assert_eq!(ours.marshalled()[..4], 0x01A7_0001u32.to_be_bytes());
        assert_eq!(ours.marshalled()[4..], public.marshalled()[4..]);
        assert_eq!(NvIndex::Minimum.name(&[], true), ours.name());
    }

    /// Verifies: REQ-TPM-21. Technique: partition. Oracle: specification.
    #[test]
    fn written_and_policy_change_the_name_and_nothing_else_does() {
        let policy = [0x5a; 32];
        let index = NvIndex::Proven;
        let unwritten = index.public(&policy, false);
        let written = index.public(&policy, true);
        assert_eq!(
            written.attributes,
            unwritten.attributes | attribute::WRITTEN
        );
        assert_ne!(written.name(), unwritten.name());
        assert_ne!(index.name(&policy, true), index.name(&[0xa5; 32], true));
        assert_eq!(index.name(&policy, true), written.name());
        // The policy is laid out as a TPM2B: its size, then its bytes.
        let bytes = written.marshalled();
        assert_eq!(bytes.len(), 14 + 32);
        assert_eq!(bytes[10..12], [0, 32]);
        assert_eq!(bytes[12..44], policy);
        assert_eq!(bytes[44..], SIZE.to_be_bytes());
    }

    /// Verifies: REQ-TPM-21. Technique: partition. Oracle: specification.
    #[test]
    fn an_index_is_said_by_what_it_is_and_its_handle() {
        assert_eq!(
            NvIndex::Minimum.to_string(),
            "the minimum version's counter, 0x01a70001"
        );
        for index in NvIndex::ALL
            .into_iter()
            .chain(NvIndex::SEAL)
            .chain(NvIndex::SEAT)
        {
            assert!(
                index
                    .to_string()
                    .ends_with(&format!("{:#010x}", index.handle()))
            );
            assert_ne!(index.what(), "");
        }
    }

    /// Verifies: REQ-TPM-21. Technique: partition. Oracle: specification.
    #[test]
    fn the_type_is_the_table_the_state_model_writes_down() {
        // Decision 0094's table of the indices names each by its handle and
        // its variant: every row an index of the type, every index a row.
        let record = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/decisions/0094-one-state-model.md"
        ))
        .expect("the state model is read");
        let rows: Vec<(u32, String)> = record
            .lines()
            .filter_map(|line| line.strip_prefix("| `0x"))
            .map(|row| {
                let mut cells = row.split(" | ");
                let handle = cells.next().and_then(|cell| cell.strip_suffix('`'));
                let variant = cells.next().and_then(|cell| {
                    cell.strip_prefix("`NvIndex::")
                        .and_then(|name| name.strip_suffix('`'))
                });
                (
                    u32::from_str_radix(handle.expect("a handle"), 16).expect("hexadecimal"),
                    variant.expect("a variant").to_owned(),
                )
            })
            .collect();
        // The table in the order of the handles, every group's among them.
        let mut typed: Vec<(u32, String)> = NvIndex::ALL
            .iter()
            .chain(&NvIndex::SEAL)
            .chain(&NvIndex::SEAT)
            .map(|index| (index.handle(), format!("{index:?}")))
            .collect();
        typed.sort_unstable();
        assert_eq!(rows, typed);
    }

    /// Verifies: REQ-TPM-21. Technique: boundary. Oracle: specification.
    #[test]
    fn the_owner_s_range_is_held_at_both_of_its_ends() {
        let at = |handle| NvPublic {
            handle,
            name_algorithm: SHA256,
            attributes: 0,
            policy: Vec::new(),
            size: SIZE,
        };
        assert!(!at(0x017F_FFFF).owners());
        assert!(at(0x0180_0000).owners());
        assert!(at(0x01BF_FFFF).owners());
        assert!(!at(0x01C0_0000).owners());
    }
}
