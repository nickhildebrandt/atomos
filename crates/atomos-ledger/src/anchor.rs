// SPDX-License-Identifier: Apache-2.0

//! A log's anchor in the TPM: the protocol between a log, which only its
//! writer keeps, and a monotonic counter in the TPM, which only the holder
//! of the TPM counts -- each step a pure function here, so that the writer,
//! whoever counts the TPM and the model check of every interleaving
//! (`tests/anchor.rs`) decide by one. The velocity brake's ledger is its
//! first instance (decision 0097, amended 2026-12-22), its counter the NV
//! index `0x01A70003` and the record of its begin `0x01A70004` beside it,
//! which atomos Setup defines and the brake's clock unit reads, begins and
//! raises through `atomos-tpm` (`atomos-update brake anchor`), and the
//! updater's pass reads as the unit left it ([`Anchor`]). A log of this crate records the count it asks for in
//! its checkpoint (`anchored`, [`crate::checkpoint`]).
//!
//! **What it binds.** The count of the passes that added to the log, not
//! the log's content: a writer of the log's files who keeps the count can
//! rewrite what the count covers. Binding the head's hash beside the count,
//! in an index written only under a policy of the signed image's
//! measurements, is roadmap M4.78; it is a second reading of the same
//! [`Anchor`], not a second protocol.
//!
//! **Write-ahead.** The log records the count it asks for before the
//! TPM takes it: a pass that adds to the log records `anchored` one
//! count above the counter's count ([`recorded`]), keeps the log --
//! synced -- and only the counter's holder raises the counter to it
//! ([`asked`]). A pass appends over a log behind its counter only where it
//! begins the log anew, the cause its entry ([`kept`]). A raise cut off, or its answer lost, is read and tried
//! again; a pass cut off before its keep left the log as it was. So,
//! past the begin, the counter is never ahead of the log's last anchor
//! and never more than one count behind it ([`behind`]), whatever is cut
//! off where.
//!
//! **The begin is the one step whose count nobody knows before.** A
//! counter defined and counted for the first time starts above every count
//! the TPM ever had: the log cannot record that count before the TPM
//! gives it. The log asks for the begin (`anchored 0`, [`BEGUN`]); the
//! holder begins the counter -- defined, never counted, by atomos Setup --
//! and writes the count it read into the record beside it, over whatever
//! that held; and the next pass that keeps
//! the log anchors it one count above. Until then the counter reads as
//! begun ([`Reading::Begun`]) whatever restarted in between: the record is
//! in the TPM, and an unwritten one under a counted counter holds the first
//! count, as no raise comes before it is written. A log anchored at the
//! begin under a counter that counted on is behind it: a copy put back from
//! before the begin (the security review of decision 0097, finding 3).

/// A log's counter in the TPM, read by whoever may read it: the reading
/// [`asked`], [`recorded`] and [`behind`] decide by. What the protocol asks
/// ([`Asked`]) is carried out by the TPM's holder: for the brake, its clock
/// unit before each pass, as the updater reaches no TPM; for a program of
/// atomos-tpm's (roadmap M18.4), itself.
pub trait Anchor {
    /// Why the counter could not be read.
    type Error;

    /// The counter as the TPM holds it now.
    ///
    /// # Errors
    ///
    /// The reader's, where the TPM did not answer or what it read is not
    /// the counter atomos defines: nothing is known of it.
    fn held(&self) -> Result<Reading, Self::Error>;
}

/// The anchor a log asks for where its counter in the TPM was never
/// begun: the holder begins it -- counts it once, the TPM setting it above
/// every count it ever had -- and the next pass that keeps
/// the log anchors one count above it.
pub const BEGUN: u64 = 0;

/// A log's counter in the TPM, as it was read ([`Anchor::held`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reading {
    /// The counter, counted to this.
    Counted(u64),
    /// The counter, begun -- counted for the first time, the TPM setting it
    /// above every count it ever had -- and still at
    /// the count it was begun at, this, as the record beside it says.
    Begun(u64),
    /// None the TPM holds counted: defined by atomos Setup and never begun.
    /// (One taken away is no reading: its holder says it missing.)
    Undefined,
}

/// The record of the count the counter was begun at, as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
pub fn counter(count: u64, first: First) -> Reading {
    match first {
        First::Unwritten => Reading::Begun(count),
        First::Holds(first) if first == count => Reading::Begun(count),
        First::Holds(_) | First::Absent => Reading::Counted(count),
    }
}

/// What the counter's holder does to it before a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Asked {
    /// Nothing.
    Nothing,
    /// Count it once, and write the count into the record beside it.
    Begin,
    /// Raise it to this count.
    Raise(u64),
}

impl std::fmt::Display for Asked {
    /// As `atomos-update brake anchor` says what it did: `none`, `begin`,
    /// or the count.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nothing => f.write_str("none"),
            Self::Begin => f.write_str("begin"),
            Self::Raise(count) => write!(f, "{count}"),
        }
    }
}

/// What the holder does to the counter, `anchor` as it was read -- none where
/// the TPM did not answer -- for a log whose last anchor is `anchored`:
/// begin it where the log asks for the begin and the TPM holds none;
/// raise it to the log's last anchor where that is the one count above
/// the counter's, which the pass before asked for; nothing otherwise -- a
/// log never anchored, a begin not yet anchored, a counter that did not
/// read, or an anchor further off, which begins an epoch at the next pass
/// rather than counting the TPM on.
#[must_use]
pub fn asked(anchored: Option<u64>, anchor: Option<Reading>) -> Asked {
    match (anchored, anchor) {
        (Some(BEGUN), Some(Reading::Undefined)) => Asked::Begin,
        (Some(anchored), Some(Reading::Counted(count) | Reading::Begun(count)))
            if count.checked_add(1) == Some(anchored) =>
        {
            Asked::Raise(anchored)
        }
        _ => Asked::Nothing,
    }
}

/// The anchor a pass that added to the log records with what it added,
/// `anchor` the counter as it was read before it: one count above the
/// counter's -- what the holder raises it to before the next pass -- or
/// [`BEGUN`] where the TPM holds none, which the holder then begins; none
/// where the TPM did not answer, and the log keeps its last anchor.
#[must_use]
pub fn recorded(anchor: Option<Reading>) -> Option<u64> {
    match anchor? {
        Reading::Counted(count) | Reading::Begun(count) => count.checked_add(1),
        Reading::Undefined => Some(BEGUN),
    }
}

/// A log behind its anchor's counter, which an append does not anchor
/// over: [`kept`]'s refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the log is behind its anchor's counter -- put back, cut, or the TPM cleared -- and is \
     anchored again only by a pass that begins it anew"
)]
pub struct Behind;

/// What a pass that adds to a log whose last anchor is `anchored` records,
/// the counter read before it as `anchor` -- none where the TPM did not
/// answer: [`recorded`]'s count, or the last anchor kept. A log
/// [`behind`] its counter is refused, unless the pass begins it `anew` --
/// its cause appended with it, as the velocity brake's epoch is -- so that
/// no append anchors over a log put back unseen.
///
/// # Errors
///
/// [`Behind`], where the log is behind and the pass does not begin it anew.
pub fn kept(
    anchored: Option<u64>,
    anchor: Option<Reading>,
    anew: bool,
) -> Result<Option<u64>, Behind> {
    if !anew && anchor.is_some_and(|anchor| behind(anchored, anchor)) {
        return Err(Behind);
    }
    Ok(recorded(anchor).or(anchored))
}

/// Whether a log whose last anchor is `anchored` is behind its counter
/// in the TPM, `anchor`. Not behind: anchored at [`BEGUN`] or never, with no
/// counter -- a log and a TPM that never met; anchored at [`BEGUN`] with
/// the counter still at the count it was begun at, the begin not yet
/// anchored; anchored further, at the count or the one above it, which the
/// holder had not yet counted up to. Anything else lost entries, or the TPM
/// its counter: a counter with no anchor -- the log taken away or
/// emptied; an anchor with no counter -- the TPM cleared; a log anchored
/// at the begin under a counter that counted on -- a copy put back from
/// before the begin (the security review, finding 3); or a last anchor
/// neither the count nor the one above it -- the log cut or put back.
#[must_use]
pub fn behind(anchored: Option<u64>, anchor: Reading) -> bool {
    match (anchored, anchor) {
        (None | Some(BEGUN), Reading::Undefined) | (Some(BEGUN), Reading::Begun(_)) => false,
        (None, Reading::Counted(_) | Reading::Begun(_))
        | (Some(BEGUN), Reading::Counted(_))
        | (Some(_), Reading::Undefined) => true,
        (Some(anchored), Reading::Counted(count) | Reading::Begun(count)) => {
            count != anchored && count.checked_add(1) != Some(anchored)
        }
    }
}

/// Whether a store anchored at `anchored` is refused by its one writer
/// under its counter `anchor`. A store's anchor is begun before its first
/// copy is written (`atomos_tpm::anchor::next`), so that every copy carries
/// a count of the counter's own -- one above the begin's at the least -- and
/// never [`BEGUN`]: the record of the begin is written by its own empty
/// authorization, and a copy anchored at the begin would be taken under
/// whatever count that record was made to hold (the review of 2026-12-31,
/// finding 1). So a store is refused where it is [`behind`] its counter;
/// where it carries [`BEGUN`]; under a counter begun and never raised,
/// wherever it carries anything but the one count above the begin -- a
/// copy carrying the begin's own count was written before the begin, the
/// TPM cleared and its counter begun again beside it; and, where it carries
/// nothing -- none made yet --, where the counter counted past its begin: a
/// store taken away after its first raise. None made under a counter begun
/// and never raised is a making cut after its begin, which makes it
/// (REQ-VAULT-363; the coordinator's answer (d) to 03-ledgergeneration: a
/// counter laid again beside a store that was anchored -- read as never
/// begun -- is never begun over).
#[must_use]
pub fn refused(anchored: Option<u64>, anchor: Reading) -> bool {
    match (anchored, anchor) {
        (None, _) => matches!(anchor, Reading::Counted(_)),
        (Some(BEGUN), _) => true,
        (Some(anchored), Reading::Begun(begun)) => begun.checked_add(1) != Some(anchored),
        (Some(_), Reading::Counted(_) | Reading::Undefined) => behind(anchored, anchor),
    }
}

#[cfg(test)]
mod tests {
    use super::Reading::{Begun, Counted, Undefined};
    use super::{Asked, BEGUN, Behind, First, asked, behind, counter, kept, recorded, refused};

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
    fn a_pass_anchors_over_a_log_behind_its_counter_only_where_it_begins_it_anew() {
        assert_eq!(kept(Some(8), Some(Counted(7)), false), Ok(Some(8)));
        assert_eq!(kept(Some(8), None, false), Ok(Some(8)));
        assert_eq!(kept(None, Some(Undefined), false), Ok(Some(BEGUN)));
        // A copy anchored 4 put back under a counter at 7.
        assert_eq!(kept(Some(4), Some(Counted(7)), false), Err(Behind));
        assert_eq!(kept(Some(4), Some(Counted(7)), true), Ok(Some(8)));
        assert_eq!(kept(None, Some(Counted(7)), false), Err(Behind));
        assert_eq!(
            Behind.to_string(),
            "the log is behind its anchor's counter -- put back, cut, or the TPM cleared -- and \
             is anchored again only by a pass that begins it anew"
        );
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

    /// Verifies: REQ-VAULT-363. Technique: decision table -- every class
    /// of anchor against every class of counter. Oracle: specification: a
    /// store is refused where a log is behind, wherever it carries the
    /// begin, and, carrying nothing, under a counter counted past its begin.
    #[test]
    fn a_store_is_refused_where_a_log_is_behind_and_wherever_it_carries_the_begin() {
        // Taken, by the table; every other pair of the grid refused.
        let taken = [
            (None, Undefined),
            (None, Begun(40)),
            (None, Begun(41)),
            (Some(41), Begun(40)),
            (Some(41), Counted(41)),
            (Some(42), Begun(41)),
            (Some(42), Counted(41)),
            (Some(42), Counted(42)),
            (Some(43), Counted(42)),
        ];
        for anchored in [None, Some(BEGUN), Some(40), Some(41), Some(42), Some(43)] {
            for anchor in [Undefined, Begun(40), Begun(41), Counted(41), Counted(42)] {
                assert_eq!(
                    refused(anchored, anchor),
                    !taken.contains(&(anchored, anchor)),
                    "{anchored:?} under {anchor:?}"
                );
            }
        }
        assert!(!behind(Some(BEGUN), Undefined), "a log asks for its begin");
        assert!(
            !behind(Some(BEGUN), Begun(41)),
            "a log anchored at its begin"
        );
        assert!(
            refused(Some(BEGUN), Begun(41)),
            "whatever the begin's record was made to hold"
        );
        assert!(!refused(None, Undefined), "a store not yet made");
        assert!(!refused(None, Begun(41)), "a making cut after its begin");
        assert!(refused(None, Counted(42)), "a store taken away");
        assert!(!refused(Some(42), Counted(41)), "a raise cut off");
        assert!(
            refused(Some(41), Begun(41)),
            "a copy from before the begin, a log's anchor all the same"
        );
        assert!(!behind(Some(41), Begun(41)));
    }
}
