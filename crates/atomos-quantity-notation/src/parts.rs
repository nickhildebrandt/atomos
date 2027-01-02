// SPDX-License-Identifier: Apache-2.0

//! A whole written with its parts, so that the parts on the screen add up
//! to the whole on the screen: memory in use, cache and free beside the
//! memory a machine has; the room of a pool by its data sets.
//!
//! Each part is written in the whole's unit and to the whole's precision,
//! and rounded by the largest remainder (Hare's method): every part is
//! rounded down, and the quanta the whole still has are given, one each,
//! to the parts with the largest remainders, the earlier part first where
//! two are equal. A part split in parts of its own ([`Parts::split`]) keeps
//! its whole's unit and precision, and its parts add up to it as written:
//! in use in programs and the system beside cache and free.

use atomos_gettext::Message;

use crate::figure::{self, Figure, Rounding};
use crate::{Notation, symbols};

/// A whole and its parts, written together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Parts {
    /// The parts, in bytes; the whole is their sum.
    amounts: Vec<u64>,
    /// The step between two units: 1024 for memory, 1000 for what is
    /// stored.
    factor: u64,
    /// The units' symbols.
    units: &'static [Message; 7],
    /// The whole as written where it is a part of a whole before it: its
    /// figure, unit and precision kept, not written anew from the sum.
    kept: Option<Kept>,
}

/// A part's figure and unit, kept for the parts it is split in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Kept {
    /// The unit's step, counted from the first unit.
    step: usize,
    /// The part's figure, in its whole's precision.
    figure: Figure,
}

/// A whole and its parts as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Written {
    /// The whole, as the kind writes it alone.
    pub whole: String,
    /// Each part, in the order given, in the whole's unit.
    pub parts: Vec<String>,
}

impl Parts {
    /// Parts of memory, in binary units.
    #[must_use]
    pub fn memory(amounts: &[u64]) -> Self {
        Self {
            amounts: amounts.to_vec(),
            factor: 1024,
            units: &symbols::MEMORY,
            kept: None,
        }
    }

    /// Parts of what is stored, in decimal units.
    #[must_use]
    pub fn stored(amounts: &[u64]) -> Self {
        Self {
            amounts: amounts.to_vec(),
            factor: 1000,
            units: &symbols::STORED,
            kept: None,
        }
    }

    /// The whole and every part.
    #[must_use]
    pub fn written(&self, notation: &Notation<'_>) -> Written {
        let figures = self.figures();
        let symbol = &self.units[figures.step];
        Written {
            whole: notation.with_unit(&figures.whole, symbol),
            parts: figures
                .parts
                .iter()
                .map(|part| notation.with_unit(part, symbol))
                .collect(),
        }
    }

    /// Whether each part, in the order given, is written as nought: a part
    /// too small for the whole's precision, which a line may leave out and
    /// still add up.
    #[must_use]
    pub fn noughts(&self) -> Vec<bool> {
        self.figures()
            .parts
            .iter()
            .map(|part| part.units == 0)
            .collect()
    }

    /// The part `index` split in `amounts`, which sum to it: a whole that
    /// is written as the part is, in its unit and to its precision, and
    /// whose parts add up to it as written. A part past the last is split
    /// as nought.
    #[must_use]
    pub fn split(&self, index: usize, amounts: &[u64]) -> Self {
        let figures = self.figures();
        let figure = figures.parts.get(index).copied().unwrap_or(Figure {
            negative: false,
            units: 0,
            decimals: figures.decimals,
        });
        Self {
            amounts: amounts.to_vec(),
            factor: self.factor,
            units: self.units,
            kept: Some(Kept {
                step: figures.step,
                figure,
            }),
        }
    }

    /// The whole's step and figure, and every part's figure in its unit.
    fn figures(&self) -> Figures {
        let (step, whole, decimals) = if let Some(kept) = self.kept {
            (kept.step, kept.figure, kept.figure.decimals)
        } else {
            let total: u128 = self.amounts.iter().copied().map(u128::from).sum();
            let (step, whole) =
                figure::scaled(total, self.factor, self.units.len(), Rounding::Nearest);
            (step, whole, u8::from(step > 0 && whole.whole_part() < 100))
        };
        let unit = (0..step).fold(1_u128, |unit, _| unit * u128::from(self.factor));
        let scale = 10_u128.pow(u32::from(decimals));
        let target = whole.units * scale / 10_u128.pow(u32::from(whole.decimals));
        let mut quanta: Vec<(u128, u128)> = self
            .amounts
            .iter()
            .map(|amount| {
                let scaled = u128::from(*amount) * scale;
                (scaled / unit, scaled % unit)
            })
            .collect();
        let floors: u128 = quanta.iter().map(|(floor, _)| floor).sum();
        let mut order: Vec<usize> = (0..quanta.len()).collect();
        order.sort_by(|left, right| quanta[*right].1.cmp(&quanta[*left].1).then(left.cmp(right)));
        let extra = usize::try_from(target.saturating_sub(floors)).unwrap_or(usize::MAX);
        for index in order.into_iter().take(extra) {
            quanta[index].0 += 1;
        }
        Figures {
            step,
            whole,
            decimals,
            parts: quanta
                .into_iter()
                .map(|(units, _)| Figure {
                    negative: false,
                    units,
                    decimals,
                })
                .collect(),
        }
    }
}

/// The figures of a whole and its parts.
struct Figures {
    /// The unit's step, counted from the first unit.
    step: usize,
    /// The whole's figure.
    whole: Figure,
    /// The digits after the radix each part is written with.
    decimals: u8,
    /// Each part's figure.
    parts: Vec<Figure>,
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Parts, Written};
    use crate::{Memory, Notation, Stored};

    const ENGLISH: Notation<'static> = Notation::ENGLISH;

    #[test]
    fn the_parts_add_up_to_the_whole_as_shown() {
        // Three thirds of 10 GB: 3.3 + 3.3 + 3.4.
        let third = 3_333_333_333;
        assert_eq!(
            Parts::stored(&[third, third, third + 1]).written(&ENGLISH),
            Written {
                whole: "10\u{a0}GB".to_owned(),
                parts: vec![
                    "3.3\u{a0}GB".to_owned(),
                    "3.3\u{a0}GB".to_owned(),
                    "3.4\u{a0}GB".to_owned()
                ],
            }
        );
        // A 32 GiB machine: in use, cache, free.
        let written =
            Parts::memory(&[6_871_947_674, 2_147_483_648, 25_340_307_046]).written(&ENGLISH);
        assert_eq!(written.whole, Memory(34_359_738_368).written(&ENGLISH));
        assert_eq!(
            written.parts,
            ["6.4\u{a0}GiB", "2.0\u{a0}GiB", "23.6\u{a0}GiB"]
        );
    }

    #[test]
    fn parts_of_a_whole_from_a_hundred_on_are_whole_and_of_bytes_are_bytes() {
        let written = Parts::stored(&[150_400_000_000, 349_600_000_000]).written(&ENGLISH);
        assert_eq!(written.whole, "500\u{a0}GB");
        assert_eq!(written.parts, ["150\u{a0}GB", "350\u{a0}GB"]);
        let bytes = Parts::stored(&[300, 200]).written(&ENGLISH);
        assert_eq!(bytes.whole, "500\u{a0}B");
        assert_eq!(bytes.parts, ["300\u{a0}B", "200\u{a0}B"]);
        let none = Parts::memory(&[]).written(&ENGLISH);
        assert_eq!(none.whole, "0\u{a0}B");
        assert_eq!(none.parts, Vec::<String>::new());
    }

    /// Verifies: M22.828. Technique: scenario (the laptop's in use, cache
    /// and free), boundary (a part below a unit; a part past the last).
    /// Oracle: the parts rounded by hand, largest remainder, in GiB to a
    /// tenth.
    #[test]
    fn a_part_split_in_parts_is_written_as_it_was_and_they_add_up_to_it() {
        let gib = |tenths: u64| tenths * (1 << 30) / 10;
        // In use 1.84 GiB, cache 0.43 GiB, free 28.73 GiB: in use is given
        // the whole's spare tenth, 1.9 GiB, and its two halves of 0.92 GiB
        // add up to that, not to the 1.8 GiB in use alone would be.
        let whole = Parts::memory(&[gib(184) / 10, gib(43) / 10, gib(2873) / 10]);
        let written = whole.written(&ENGLISH);
        assert_eq!(written.parts[0], "1.9\u{a0}GiB");
        let halves = whole
            .split(0, &[gib(92) / 10, gib(92) / 10])
            .written(&ENGLISH);
        assert_eq!(halves.whole, "1.9\u{a0}GiB");
        assert_eq!(halves.parts, ["1.0\u{a0}GiB", "0.9\u{a0}GiB"]);
        // A part below a unit keeps its whole's unit: 0.6 GiB is split in
        // tenths of a GiB, not in MiB.
        let small = Parts::memory(&[gib(6), gib(304)]).split(0, &[gib(4), gib(2)]);
        assert_eq!(
            small.written(&ENGLISH).parts,
            ["0.4\u{a0}GiB", "0.2\u{a0}GiB"]
        );
        // A part past the last is nought.
        let past = Parts::memory(&[gib(10)]).split(3, &[]).written(&ENGLISH);
        assert_eq!(past.whole, "0.0\u{a0}GiB");
    }

    /// Verifies: M22.828. Technique: boundary (a part below half a tenth
    /// beside a larger remainder, one given the whole's spare tenth, none at
    /// all, no parts). Oracle: the parts rounded by hand, largest remainder.
    #[test]
    fn a_part_written_as_nought_is_told() {
        let hundredths = |hundredths: u64| hundredths * (1 << 30) / 100;
        // 1.0 GiB of 0.96, 0.04 and 0: the spare tenth goes to the largest
        // remainder, 0.96's, so 0.04 is written 0.0 as nought is.
        let whole = Parts::memory(&[hundredths(100), hundredths(3000)]);
        let split = whole.split(0, &[hundredths(96), hundredths(4), 0]);
        assert_eq!(
            split.written(&ENGLISH).parts,
            ["1.0\u{a0}GiB", "0.0\u{a0}GiB", "0.0\u{a0}GiB"]
        );
        assert_eq!(split.noughts(), [false, true, true]);
        // 0.06 beside 0.94: the spare tenth is 0.06's, the larger
        // remainder, so the smaller part is not nought.
        let given = whole.split(0, &[hundredths(94), hundredths(6)]);
        assert_eq!(
            given.written(&ENGLISH).parts,
            ["0.9\u{a0}GiB", "0.1\u{a0}GiB"]
        );
        assert_eq!(given.noughts(), [false, false]);
        assert_eq!(Parts::memory(&[]).noughts(), Vec::<bool>::new());
    }

    /// The figure of a written amount, in tenths, read back.
    fn tenths(written: &str) -> u128 {
        let number = written.split('\u{a0}').next().unwrap_or_default();
        match number.split_once('.') {
            Some((whole, tenth)) => {
                whole.parse::<u128>().unwrap_or(0) * 10 + tenth.parse::<u128>().unwrap_or(0)
            }
            None => number.parse::<u128>().unwrap_or(0) * 10,
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever the parts, the parts as written sum to the whole as
        /// written, in the whole's unit; and a part split in two is written
        /// as it was, its two halves summing to it in the same unit.
        #[test]
        fn parts_always_sum_as_shown(
            amounts in prop::collection::vec(0_u64..=u64::MAX / 8, 1..6),
            binary in any::<bool>(),
        ) {
            let parts = if binary { Parts::memory(&amounts) } else { Parts::stored(&amounts) };
            let written = parts.written(&ENGLISH);
            let unit = |text: &str| text.rsplit('\u{a0}').next().unwrap_or_default().to_owned();
            let sum: u128 = written.parts.iter().map(|part| tenths(part)).sum();
            prop_assert_eq!(sum, tenths(&written.whole), "{:?}", written);
            for part in &written.parts {
                prop_assert_eq!(unit(part), unit(&written.whole));
            }
            // A part is told nought exactly where it is written as nought.
            let noughts: Vec<bool> = written.parts.iter().map(|part| tenths(part) == 0).collect();
            prop_assert_eq!(parts.noughts(), noughts);
            let total: u128 = amounts.iter().copied().map(u128::from).sum();
            for (index, amount) in amounts.iter().enumerate() {
                let half = amount / 2;
                let split = parts.split(index, &[half, amount - half]).written(&ENGLISH);
                prop_assert_eq!(&split.whole, &written.parts[index]);
                let sum: u128 = split.parts.iter().map(|part| tenths(part)).sum();
                prop_assert_eq!(sum, tenths(&split.whole), "{:?}", split);
                for part in &split.parts {
                    prop_assert_eq!(unit(part), unit(&written.whole));
                }
            }
            if let Ok(total) = u64::try_from(total) {
                let alone = if binary { Memory(total).written(&ENGLISH) } else { Stored(total).written(&ENGLISH) };
                prop_assert_eq!(&written.whole, &alone);
            }
        }
    }
}
