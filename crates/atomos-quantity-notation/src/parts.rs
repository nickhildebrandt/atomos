// SPDX-License-Identifier: Apache-2.0

//! A whole written with its parts, so that the parts on the screen add up
//! to the whole on the screen: memory in use, cache and free beside the
//! memory a machine has; the room of a pool by its data sets.
//!
//! Each part is written in the whole's unit and to the whole's precision,
//! and rounded by the largest remainder (Hare's method): every part is
//! rounded down, and the quanta the whole still has are given, one each,
//! to the parts with the largest remainders, the earlier part first where
//! two are equal.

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
        }
    }

    /// Parts of what is stored, in decimal units.
    #[must_use]
    pub fn stored(amounts: &[u64]) -> Self {
        Self {
            amounts: amounts.to_vec(),
            factor: 1000,
            units: &symbols::STORED,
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

    /// The whole's step and figure, and every part's figure in its unit.
    fn figures(&self) -> Figures {
        let total: u128 = self.amounts.iter().copied().map(u128::from).sum();
        let (step, whole) = figure::scaled(total, self.factor, self.units.len(), Rounding::Nearest);
        let unit = (0..step).fold(1_u128, |unit, _| unit * u128::from(self.factor));
        let decimals = u8::from(step > 0 && whole.whole_part() < 100);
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
        /// written, in the whole's unit.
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
            let total: u128 = amounts.iter().copied().map(u128::from).sum();
            if let Ok(total) = u64::try_from(total) {
                let alone = if binary { Memory(total).written(&ENGLISH) } else { Stored(total).written(&ENGLISH) };
                prop_assert_eq!(&written.whole, &alone);
            }
        }
    }
}
