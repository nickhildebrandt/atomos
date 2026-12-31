// SPDX-License-Identifier: Apache-2.0

//! A write of the record, step by step (REQ-BOOT-251): the one order its
//! writer takes and the model check of every cut of every write
//! (`tests/record.rs`) drives, so that both decide by one, as
//! `atomos_ledger::anchor` does for the counter.
//!
//! 1. **The fill** ([`Step::Fill`]), where the record of the counter's
//!    begin is found unwritten under a counted counter: a begin cut off
//!    before its record was written. The count read is written into it, as
//!    the brake's holder does, before anything else, so that the counter's
//!    first count is known before a raise.
//! 2. **The copies** ([`Step::Copy`]), one on every ESP, each where
//!    [`crate::chosen::written`] says and read back, before the counter
//!    moves: a copy is never anchored above a count the TPM took without
//!    it.
//! 3. **The counter**, as the anchor protocol asks after the copies
//!    (`atomos_ledger::anchor::asked`): begun -- counted for the first time
//!    ([`Step::Begin`]), then the count it reads recorded
//!    ([`Step::Recorded`]) -- or raised to the count asked
//!    ([`Step::Raise`]); nothing else. The holder raises only over a
//!    written record of the begin and only to the count above the
//!    counter's.
//!
//! Its inputs are the protocol's verdicts, handed in: this crate links no
//! TPM and no protocol of its own (the module [`crate::chosen`] says why).

/// What the anchor protocol asks of the record's counter once the copies
/// are written, as `atomos_ledger::anchor::asked` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Asked {
    /// Nothing: the counter is where the copies are anchored.
    Nothing,
    /// The begin: the counter counted for the first time.
    Begin,
    /// A raise to this count.
    Raise(u64),
}

/// One step of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// The record of the counter's begin, found unwritten under a counted
    /// counter, written with the count read.
    Fill,
    /// The copy written on the ESP at this place of the boot set, and read
    /// back.
    Copy {
        /// The ESP's place among the boot set's.
        esp: usize,
    },
    /// The counter counted for the first time.
    Begin,
    /// The count the begun counter reads written into the record of its
    /// begin.
    Recorded,
    /// The counter raised to this count.
    Raise(u64),
}

/// The steps of a write onto `esps` ESPs, in their order: the fill where
/// `unfilled` -- the record of the counter's begin read unwritten under a
/// counted counter --, a copy on each ESP, and what the protocol `asked`.
#[must_use]
pub fn steps(esps: usize, unfilled: bool, asked: Asked) -> Vec<Step> {
    let fill = unfilled.then_some(Step::Fill);
    let copies = (0..esps).map(|esp| Step::Copy { esp });
    let counter = match asked {
        Asked::Nothing => &[][..],
        Asked::Begin => &[Step::Begin, Step::Recorded][..],
        Asked::Raise(count) => &[Step::Raise(count)][..],
    };
    fill.into_iter()
        .chain(copies)
        .chain(counter.iter().copied())
        .collect()
}

/// Whether the holder raises the counter at `count` to `asked`, the record
/// of its begin `recorded`: only over a written record -- else the first
/// count is not known, and a raise would leave a copy from before the
/// begin counting -- and only to the count above it.
#[must_use]
pub fn raised(recorded: bool, count: u64, asked: u64) -> bool {
    recorded && count.checked_add(1) == Some(asked)
}

#[cfg(test)]
mod tests {
    use super::{Asked, Step, raised, steps};

    /// Verifies: REQ-BOOT-251. Technique: partition (each answer of the
    /// protocol, with and without the fill; no ESP and three). Oracle:
    /// specification (the module's order: the fill, the copies, the
    /// counter).
    #[test]
    fn a_write_fills_then_writes_every_copy_then_moves_the_counter() {
        assert_eq!(
            steps(1, false, Asked::Begin),
            [Step::Copy { esp: 0 }, Step::Begin, Step::Recorded]
        );
        assert_eq!(
            steps(2, true, Asked::Raise(7)),
            [
                Step::Fill,
                Step::Copy { esp: 0 },
                Step::Copy { esp: 1 },
                Step::Raise(7)
            ]
        );
        assert_eq!(
            steps(3, false, Asked::Nothing),
            [
                Step::Copy { esp: 0 },
                Step::Copy { esp: 1 },
                Step::Copy { esp: 2 }
            ]
        );
        assert_eq!(steps(0, true, Asked::Nothing), [Step::Fill]);
    }

    /// Verifies: REQ-BOOT-251. Technique: boundary (the count above, at,
    /// two above; the last count). Oracle: specification (a raise only
    /// over a written record, to the count above).
    #[test]
    fn the_counter_is_raised_only_over_its_record_and_by_one() {
        assert!(raised(true, 5, 6));
        assert!(!raised(false, 5, 6));
        assert!(!raised(true, 5, 5));
        assert!(!raised(true, 5, 7));
        assert!(!raised(true, u64::MAX, 0));
    }
}
