// SPDX-License-Identifier: Apache-2.0

//! The last version marked good, as the TPM keeps it beside the minimum
//! version (decision 0078, [decision 0094]): what a version is held to at
//! every start, and in the minimum's place while the minimum is ahead of
//! the clock and so not enforced.
//!
//! **An ordinary NV index**, `atomos_tpm_model::NvIndex::Proven`, beside
//! the counter: the day of that version, counted as the counter counts one
//! ([`super::count`]), in eight bytes, most significant first. Not a second
//! counter: a counter defined starts above every count any counter of the
//! TPM ever had, so a TPM whose counters ran ahead -- the case the record
//! exists for -- would start this one ahead too.
//!
//! **Written under a policy alone** (`TPMA_NV_POLICYWRITE`, no
//! `TPMA_NV_AUTHWRITE`): `TPM2_PolicyPCR` over PCR 7 -- which the
//! firmware extends, before any system it starts runs, with the Secure
//! Boot state and the authority in `db` that verified each image it
//! started (`atomos_tpm::nv::proven_policy`). So a system the firmware
//! starts under another authority, or with Secure Boot off, cannot write
//! it. Defined by atomos Setup, and first written with the installed
//! version's day where PCR 7 already holds the machine's own (the test's
//! stand-in for Setup); then by the raise alone, with the day of each
//! version marked good. Setup's own branch beside it, `PolicySecret` by the
//! owner hierarchy, waits for the owner authorization Setup escrows
//! (roadmap M4.64): with the owner's authorization empty, any system would
//! satisfy it.
//!
//! **Read at a start** by `atomos-update floor check`, held to its Name --
//! the handle, the attributes and the policy of the PCR 7 this start
//! measured -- and left in [`super::DIRECTORY`] for the units that reach no
//! TPM: its value ([`VALUE`]), or the mark of why it holds none a version
//! may be held to ([`ABSENT`], [`UNWRITTEN`], [`UNBOUND`]), or why it was
//! not read ([`FAILED`]).
//!
//! [decision 0094]: ../../../../docs/decisions/0094-one-state-model.md

/// The record's value under [`super::DIRECTORY`]: eight bytes, most
/// significant first.
pub const VALUE: &str = "proven";

/// The mark under [`super::DIRECTORY`] that the TPM holds no index at the
/// record's handle: the TPM cleared, or the index taken away.
pub const ABSENT: &str = "proven-absent";

/// The mark under [`super::DIRECTORY`] that the record is defined and was
/// never written.
pub const UNWRITTEN: &str = "proven-unwritten";

/// The mark under [`super::DIRECTORY`] that an index of the record's shape
/// is there under another write policy: atomos's, defined under another
/// Secure Boot state, or another's -- which nothing tells apart.
pub const UNBOUND: &str = "proven-unbound";

/// The file under [`super::DIRECTORY`] that says, in a line, why the record
/// was not read.
pub const FAILED: &str = "proven-failed";

/// The record, as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The count of the day of the last version marked good, as the
    /// counter counts one; nought for none, which no version is of.
    pub count: u64,
}

impl Record {
    /// The day number -- days since 1970-01-01 -- of the last version
    /// marked good; none for a record of nought, which is no record
    /// (decision 0094).
    #[must_use]
    pub fn day(self) -> Option<i64> {
        (self.count > 0).then(|| super::day(self.count))
    }
}

#[cfg(test)]
mod tests {
    use super::Record;

    /// Verifies: REQ-UPDATE-85. Technique: partition. Oracle: reference (the Names swtpm 0.7 gave
    /// the record).
    #[test]
    fn a_record_of_nought_is_of_no_day_and_any_other_of_its_count_s_day() {
        assert_eq!(Record { count: 0 }.day(), None);
        assert_eq!(Record { count: 1 }.day(), Some(super::super::EPOCH_DAY));
        assert_eq!(
            Record { count: 348 }.day(),
            Some(super::super::EPOCH_DAY + 347)
        );
    }
}
