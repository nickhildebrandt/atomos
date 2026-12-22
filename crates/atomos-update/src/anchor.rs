// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's ledger anchor in the TPM (decision 0097): the
//! protocol between the ledger on the ESP, which only the writer writes,
//! and its counter in the TPM ([`atomos_image::floor::LEDGER_ANCHOR`]),
//! which only the brake's clock unit counts -- each step a pure function
//! here, so that the writer, the unit's program and the model check of
//! every interleaving (`tests/anchor.rs`) decide by one.
//!
//! **Write-ahead.** The ledger records the count it asks for before the
//! TPM takes it: a pass that adds to the ledger appends `anchored` one
//! count above the counter's count ([`recorded`]), keeps the ledger --
//! synced -- and only the unit's next run raises the counter to it
//! ([`asked`]). A raise cut off, or its answer lost, is read and tried
//! again; a pass cut off before its keep left the ledger as it was. So,
//! past the begin, the counter is never ahead of the ledger's last anchor
//! and never more than one count behind it ([`behind`]), whatever is cut
//! off where.
//!
//! **The begin is the one step whose count nobody knows before.** A
//! counter defined and counted for the first time starts above every count
//! the TPM ever had: the ledger cannot record that count before the TPM
//! gives it. The ledger asks for the begin (`anchored 0`, [`BEGUN`]); the
//! unit resets the record beside the counter, begins the counter and writes
//! the count it read into the record ([`atomos_image::floor::first`]); and
//! the next pass that keeps the ledger anchors it one count above. Until
//! then the counter reads as begun ([`Anchor::Begun`]) whatever restarted
//! in between: the record is in the TPM, and an unwritten one under a
//! counted counter holds the first count, as no raise comes before it is
//! written. A ledger anchored at the begin under a counter that counted on
//! is behind it: a copy put back from before the begin (the security
//! review, finding 3).

/// The anchor a ledger asks for where its counter in the TPM was never
/// begun: the unit begins it -- defines it and counts it once, the TPM
/// setting it above every count it ever had -- and the next pass that keeps
/// the ledger anchors one count above it.
pub const BEGUN: u64 = 0;

/// The velocity brake's ledger anchor in the TPM, as its unit read it
/// ([`crate::machine::Machine::anchor`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Anchor {
    /// The counter, counted to this.
    Counted(u64),
    /// The counter, begun -- defined where need be and counted for the first
    /// time, the TPM setting it above every count it ever had -- and still at
    /// the count it was begun at, this, as the record beside it says
    /// ([`atomos_image::floor::first`]).
    Begun(u64),
    /// None the TPM holds counted: never begun, or taken away.
    Undefined,
}

/// The record of the count the counter was begun at, as the unit read it
/// ([`atomos_image::floor::first`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum First {
    /// None at its handle: never begun with one, or taken away.
    Absent,
    /// Defined, not yet written: a begin whose count it does not hold yet.
    Unwritten,
    /// Written with this count.
    Holds(u64),
}

/// The counter at `count`, as the record beside it, `first`, says it was
/// begun. Begun where it holds `count`, or nothing yet: no raise comes
/// before it is written, so an unwritten record under a counted counter
/// holds the count it was begun at. Counted otherwise -- a record of an
/// earlier count, or none, which a begin always makes.
#[must_use]
pub fn counter(count: u64, first: First) -> Anchor {
    match first {
        First::Unwritten => Anchor::Begun(count),
        First::Holds(first) if first == count => Anchor::Begun(count),
        First::Holds(_) | First::Absent => Anchor::Counted(count),
    }
}

/// What the brake's clock unit does to the counter before a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// Nothing.
    Nothing,
    /// Define it and count it once.
    Begin,
    /// Raise it to this count.
    Raise(u64),
}

impl std::fmt::Display for Asked {
    /// As the unit reads it from `atomos-update brake anchor`: `none`,
    /// `begin`, or the count.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nothing => f.write_str("none"),
            Self::Begin => f.write_str("begin"),
            Self::Raise(count) => write!(f, "{count}"),
        }
    }
}

/// What the unit does to the counter, `anchor` as it read it -- none where
/// the TPM did not answer -- for a ledger whose last anchor is `anchored`:
/// begin it where the ledger asks for the begin and the TPM holds none;
/// raise it to the ledger's last anchor where that is the one count above
/// the counter's, which the pass before asked for; nothing otherwise -- a
/// ledger never anchored, a begin not yet anchored, a counter that did not
/// read, or an anchor further off, which begins an epoch at the next pass
/// rather than counting the TPM on.
#[must_use]
pub fn asked(anchored: Option<u64>, anchor: Option<Anchor>) -> Asked {
    match (anchored, anchor) {
        (Some(BEGUN), Some(Anchor::Undefined)) => Asked::Begin,
        (Some(anchored), Some(Anchor::Counted(count) | Anchor::Begun(count)))
            if count.checked_add(1) == Some(anchored) =>
        {
            Asked::Raise(anchored)
        }
        _ => Asked::Nothing,
    }
}

/// The anchor a pass that added to the ledger records with what it added,
/// `anchor` as the unit read the counter before it: one count above the
/// counter's -- what the unit raises it to before the next pass -- or
/// [`BEGUN`] where the TPM holds none, which the unit then begins; none
/// where the TPM did not answer, and the ledger keeps its last anchor.
#[must_use]
pub fn recorded(anchor: Option<Anchor>) -> Option<u64> {
    match anchor? {
        Anchor::Counted(count) | Anchor::Begun(count) => count.checked_add(1),
        Anchor::Undefined => Some(BEGUN),
    }
}

/// Whether a ledger whose last anchor is `anchored` is behind its counter
/// in the TPM, `anchor`. Not behind: anchored at [`BEGUN`] or never, with no
/// counter -- a ledger and a TPM that never met; anchored at [`BEGUN`] with
/// the counter still at the count it was begun at, the begin not yet
/// anchored; anchored further, at the count or the one above it, which the
/// unit had not yet counted up to. Anything else lost entries, or the TPM
/// its counter: a counter with no anchor -- the ledger taken away or
/// emptied; an anchor with no counter -- the TPM cleared; a ledger anchored
/// at the begin under a counter that counted on -- a copy put back from
/// before the begin (the security review, finding 3); or a last anchor
/// neither the count nor the one above it -- the ledger cut or put back.
#[must_use]
pub fn behind(anchored: Option<u64>, anchor: Anchor) -> bool {
    match (anchored, anchor) {
        (None | Some(BEGUN), Anchor::Undefined) | (Some(BEGUN), Anchor::Begun(_)) => false,
        (None, Anchor::Counted(_) | Anchor::Begun(_))
        | (Some(BEGUN), Anchor::Counted(_))
        | (Some(_), Anchor::Undefined) => true,
        (Some(anchored), Anchor::Counted(count) | Anchor::Begun(count)) => {
            count != anchored && count.checked_add(1) != Some(anchored)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Anchor::{Begun, Counted, Undefined};
    use super::{Asked, BEGUN, First, asked, behind, counter, recorded};

    #[test]
    fn a_counter_is_begun_while_its_record_holds_its_count_or_nothing_yet() {
        assert_eq!(counter(40, First::Holds(40)), Begun(40));
        assert_eq!(counter(40, First::Unwritten), Begun(40));
        // Raised past the begin; no record at all.
        assert_eq!(counter(41, First::Holds(40)), Counted(41));
        assert_eq!(counter(40, First::Absent), Counted(40));
    }

    #[test]
    fn the_unit_begins_once_and_raises_one_count_at_a_time_and_never_further() {
        // One count above the counter's: what the pass before asked for,
        // begun or counted.
        assert_eq!(asked(Some(6), Some(Counted(5))), Asked::Raise(6));
        assert_eq!(asked(Some(6), Some(Begun(5))), Asked::Raise(6));
        // Reached, further off, or never anchored: nothing counted.
        assert_eq!(asked(Some(5), Some(Counted(5))), Asked::Nothing);
        assert_eq!(asked(Some(9), Some(Counted(5))), Asked::Nothing);
        assert_eq!(asked(None, Some(Counted(5))), Asked::Nothing);
        assert_eq!(asked(None, Some(Undefined)), Asked::Nothing);
        // Begun where the ledger asks and the TPM holds none -- and not
        // where it holds one, begun or not, or did not answer.
        assert_eq!(asked(Some(BEGUN), Some(Undefined)), Asked::Begin);
        assert_eq!(asked(Some(BEGUN), Some(Counted(5))), Asked::Nothing);
        assert_eq!(asked(Some(BEGUN), Some(Begun(5))), Asked::Nothing);
        assert_eq!(asked(Some(BEGUN), None), Asked::Nothing);
        assert_eq!(asked(Some(6), None), Asked::Nothing);
        // A counter at the most a TPM counts: nothing above it.
        assert_eq!(asked(Some(BEGUN), Some(Counted(u64::MAX))), Asked::Nothing);
        // As the unit reads them.
        assert_eq!(
            [Asked::Nothing, Asked::Begin, Asked::Raise(6)].map(|asked| asked.to_string()),
            ["none", "begin", "6"]
        );
    }

    #[test]
    fn a_pass_records_one_count_above_the_counter_or_the_begin_or_nothing_unread() {
        assert_eq!(recorded(Some(Counted(4))), Some(5));
        assert_eq!(recorded(Some(Begun(4))), Some(5));
        assert_eq!(recorded(Some(Undefined)), Some(BEGUN));
        assert_eq!(recorded(None), None);
        assert_eq!(recorded(Some(Counted(u64::MAX))), None);
    }

    #[test]
    fn a_ledger_is_behind_where_it_lost_entries_or_the_tpm_its_counter() {
        // Never met; asked for the begin, and begun.
        assert!(!behind(None, Undefined));
        assert!(!behind(Some(BEGUN), Undefined));
        assert!(!behind(Some(BEGUN), Begun(40)));
        // Taken away or emptied; put back from before the begin; the TPM
        // cleared.
        assert!(behind(None, Counted(40)));
        assert!(behind(None, Begun(40)));
        assert!(behind(Some(BEGUN), Counted(40)));
        assert!(behind(Some(41), Undefined));
        // The count, or one below the ledger's: not yet raised, or raised.
        for anchor in [Counted(40), Begun(40)] {
            assert!(!behind(Some(41), anchor));
            assert!(!behind(Some(40), anchor));
            // Cut, put back, or a counter past what was asked.
            assert!(behind(Some(39), anchor));
            assert!(behind(Some(42), anchor));
        }
        assert!(behind(Some(1), Counted(u64::MAX)));
    }
}
