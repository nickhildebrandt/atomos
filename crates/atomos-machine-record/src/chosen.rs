// SPDX-License-Identifier: Apache-2.0

//! Which copy counts, by who reads (decision 0304 §3).
//!
//! **Before the vault opens** no tag can be checked, so no copy is trusted
//! blindly as the newest: the reader hands on every distinct set of the
//! vault's files among the copies whose checksum holds, newest first
//! ([`vaults`], REQ-BOOT-249), and the unit that opens the vault tries them
//! until the TPM unseals one -- the TPM is the authority, and a forged newer
//! copy keeps nothing shut. Distinct sets are a trace of tampering. What
//! only one value can be taken of -- a selection projected at the start --
//! is taken from the newest copy whose checksum holds ([`newest`]).
//!
//! **After it opens** only a copy whose tag verifies under the record's key
//! and whose anchor the anchor protocol does not read as behind the
//! record's counter counts, the newest of them ([`trusted`], REQ-BOOT-250).
//! The protocol is `atomos_ledger::anchor`'s, handed in as its verdict, so
//! that the record holds no arithmetic of the counter's of its own.
//!
//! **A write** gives its copies the generation one above every tagged copy
//! ([`generation`]) and goes, on each ESP, to the copy that does not count,
//! else to the older ([`written`], REQ-BOOT-251), so that a write cut off
//! leaves the newer copy whole on every ESP.

use crate::copy::Checked;
use crate::record::Vault;
use crate::region::Region;

/// Every distinct set of the vault's files among `copies`, newest first --
/// by generation, and in `copies`' order within one -- each once.
#[must_use]
pub fn vaults(copies: &[Checked]) -> Vec<Vault> {
    let mut ordered: Vec<&Checked> = copies.iter().collect();
    ordered.sort_by_key(|copy| std::cmp::Reverse(copy.header().generation));
    let mut sets: Vec<Vault> = Vec::new();
    for vault in ordered.into_iter().filter_map(|copy| copy.record().vault()) {
        if !sets.contains(&vault) {
            sets.push(vault);
        }
    }
    sets
}

/// The newest of `copies` by generation, the first of them where several
/// are; none of none.
#[must_use]
pub fn newest(copies: &[Checked]) -> Option<&Checked> {
    copies
        .iter()
        .rev()
        .max_by_key(|copy| copy.header().generation)
}

/// The newest of `copies` whose tag `holds` and that is not `behind` the
/// record's counter, as `atomos_ledger::anchor::behind` reads its anchor
/// against the counter's reading; none where none is.
pub fn trusted(
    copies: &[Checked],
    holds: impl Fn(&Checked) -> bool,
    behind: impl Fn(Option<u64>) -> bool,
) -> Option<&Checked> {
    copies
        .iter()
        .rev()
        .filter(|copy| holds(copy) && !behind(copy.header().anchored))
        .max_by_key(|copy| copy.header().generation)
}

/// Where a write goes on one ESP, the generations of its copies that count
/// -- copy A's and copy B's, none where a copy does not count: to a copy
/// that does not count, A before B; else to the older, A where both are
/// one generation.
#[must_use]
pub fn written(reserved: Option<u64>, tail: Option<u64>) -> Region {
    match (reserved, tail) {
        (Some(_), None) => Region::Tail,
        (Some(reserved), Some(tail)) if tail < reserved => Region::Tail,
        _ => Region::Reserved,
    }
}

/// The generation a write gives its copies: one above the highest of
/// `copies` -- every ESP's -- whose tag `holds`, whether it counts or is
/// behind, so that a record begun anew over copies left from before (a TPM
/// cleared, a machine installed again under the same key) still writes the
/// newest; the first where none holds; none past the last a copy holds.
pub fn generation(copies: &[Checked], holds: impl Fn(&Checked) -> bool) -> Option<u64> {
    copies
        .iter()
        .filter(|copy| holds(copy))
        .map(|copy| copy.header().generation)
        .max()
        .map_or(Some(1), |highest| highest.checked_add(1))
}

#[cfg(test)]
mod tests {
    use super::{generation, newest, trusted, vaults, written};
    use crate::copy::{Checked, Header, Message, Parsed};
    use crate::entry::{Entry, File};
    use crate::record::{Record, Vault};
    use crate::region::Region;

    /// The ESP's GUID.
    const ESP: [u8; 16] = [3; 16];

    /// A checked copy of `generation`, anchored at `anchored`, whose
    /// seal is `seal`, its tag `tag`.
    fn copy(generation: u64, anchored: Option<u64>, seal: Option<u8>, tag: u8) -> Checked {
        let mut record = Record::new();
        if let Some(seal) = seal {
            record
                .put(Entry::File(File::VaultSeal, vec![seal]))
                .expect("put");
            record
                .put(Entry::File(File::VaultMaster, vec![seal, seal]))
                .expect("put");
        }
        let header = Header {
            partition: ESP,
            generation,
            anchored,
        };
        let message = Message::of(&header, &record).expect("fits");
        let digest = atomos_cryptography::digest::content(message.bytes());
        let region = message.sealed(digest, [tag; 32]);
        let parsed = Parsed::read(&region, ESP).expect("parsed");
        parsed.checked(digest).expect("checked")
    }

    /// The vault's set of the seal `seal`.
    fn vault(seal: u8) -> Vault {
        Vault {
            seal: vec![seal],
            master: Some(vec![seal, seal]),
            escrow: None,
            unlock: None,
        }
    }

    /// Verifies: REQ-BOOT-249. Technique: partition. Oracle: specification
    /// (decision 0304 §3: every distinct set, newest first).
    #[test]
    fn every_distinct_vault_set_is_handed_on_newest_first_and_once() {
        let copies = [
            copy(4, None, Some(1), 0),
            copy(9, None, Some(2), 0),
            copy(5, None, None, 0),
            copy(7, None, Some(1), 0),
            copy(9, None, Some(3), 0),
        ];
        assert_eq!(vaults(&copies), [vault(2), vault(3), vault(1)]);
        assert_eq!(vaults(&[]), []);
    }

    /// Verifies: REQ-BOOT-249. Technique: partition. Oracle: specification.
    #[test]
    fn the_newest_copy_is_the_first_of_the_highest_generation() {
        let copies = [
            copy(4, None, Some(1), 0),
            copy(6, None, Some(2), 0),
            copy(6, None, Some(3), 0),
        ];
        assert_eq!(newest(&copies), Some(&copies[1]));
        assert_eq!(newest(&[]), None);
    }

    /// Verifies: REQ-BOOT-250. Technique: partition. Oracle: specification
    /// (a copy counts where its tag holds and its anchor is not behind).
    #[test]
    fn after_the_vault_only_a_tagged_copy_not_behind_its_counter_counts() {
        let copies = [
            copy(3, Some(2), Some(1), 1),
            copy(5, Some(4), Some(2), 0),
            copy(4, Some(1), Some(3), 1),
            copy(2, Some(2), Some(4), 1),
        ];
        let holds = |copy: &Checked| copy.tag()[0] == 1;
        // Generation 5's tag fails; generation 4 is behind; of the rest,
        // generation 3 is the newest.
        let behind = |anchored: Option<u64>| anchored != Some(2);
        assert_eq!(trusted(&copies, holds, behind), Some(&copies[0]));
        // The first of one generation, where two count.
        let twins = [copy(3, Some(2), Some(1), 1), copy(3, Some(2), Some(9), 1)];
        assert_eq!(trusted(&twins, holds, |_| false), Some(&twins[0]));
        assert_eq!(trusted(&copies, |_| false, |_| false), None);
        assert_eq!(trusted(&copies, holds, |_| true), None);
    }

    /// Verifies: REQ-BOOT-251. Technique: decision table. Oracle:
    /// specification (the copy that does not count, else the older).
    #[test]
    fn a_write_goes_to_the_copy_that_does_not_count_else_to_the_older() {
        assert_eq!(written(None, None), Region::Reserved);
        assert_eq!(written(None, Some(5)), Region::Reserved);
        assert_eq!(written(Some(5), None), Region::Tail);
        assert_eq!(written(Some(5), Some(4)), Region::Tail);
        assert_eq!(written(Some(4), Some(5)), Region::Reserved);
        assert_eq!(written(Some(5), Some(5)), Region::Reserved);
    }

    /// Verifies: REQ-BOOT-251. Technique: boundary. Oracle: specification
    /// (one above every tagged copy, behind or not).
    #[test]
    fn a_write_s_generation_is_one_above_every_tagged_copy() {
        let holds = |copy: &Checked| copy.tag()[0] == 1;
        assert_eq!(generation(&[], holds), Some(1));
        let copies = [
            copy(6, Some(1), None, 1),
            copy(9, None, None, 0),
            copy(4, None, None, 1),
        ];
        assert_eq!(generation(&copies, holds), Some(7));
        assert_eq!(generation(&copies[1..2], holds), Some(1));
        assert_eq!(generation(&[copy(u64::MAX, None, None, 1)], holds), None);
    }
}
