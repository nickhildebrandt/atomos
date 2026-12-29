// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/equation-parser.vala`; ported to Rust, computed at the
//! evaluation's precision, no static.
//!
//! The constants an expression may name: lib/equation-parser.vala's
//! `CONSTANTS` and `CONSTANT_CATEGORIES`.
//!
//! The mathematical constants are computed at the precision of the
//! evaluation; the physical ones are the CODATA 2022 values upstream
//! writes, exact as written. A constant's symbol is matched exactly, case
//! included; `pi`, `tau` and `i` are names beside the symbols. Assigning to
//! a constant's name stores nothing, as upstream's parser has it.

use atomos_gettext::Message;
use atomos_multiprecision::{Integer, Rational};

use crate::number::Number;

/// How a constant's value is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Definition {
    /// Euler's number.
    Euler,
    /// \u{3c0}.
    Pi,
    /// \u{3c4}.
    Tau,
    /// The golden ratio, `(1 + \u{221a}5) / 2`.
    GoldenRatio,
    /// The imaginary unit.
    ImaginaryUnit,
    /// A decimal, exact: a significand times ten to an exponent, written
    /// as upstream writes it -- with a radix point where the exponent is
    /// negative.
    Decimal(i64, i8),
}

/// One constant: its name for a person, its symbol and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Constant {
    /// What the variables popover calls it.
    pub name: Message,
    /// What an expression writes.
    pub symbol: &'static str,
    /// Its value.
    pub definition: Definition,
}

/// The constants of one field, under the field's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Category {
    /// The field's name.
    pub name: Message,
    /// Its constants, in upstream's order.
    pub constants: &'static [Constant],
}

/// A constant of a name, symbol and definition.
const fn constant(name: &'static str, symbol: &'static str, definition: Definition) -> Constant {
    Constant {
        name: Message::new(name),
        symbol,
        definition,
    }
}

/// The constants by field, in upstream's order.
pub const CATEGORIES: &[Category] = &[
    Category {
        name: Message::new("Mathematics"),
        constants: &[
            constant("Euler\u{2019}s Number", "e", Definition::Euler),
            constant("Pi", "\u{3c0}", Definition::Pi),
            constant("Tau", "\u{3c4}", Definition::Tau),
            constant("Golden Ratio", "\u{3c6}", Definition::GoldenRatio),
        ],
    },
    Category {
        name: Message::new("Electromagnetism"),
        constants: &[
            constant(
                "Light Speed",
                "c\u{2080}",
                Definition::Decimal(299_792_458, 0),
            ),
            constant(
                "Elementary Charge",
                "\u{435}",
                Definition::Decimal(1_602_176_634, -28),
            ),
            constant(
                "Impedance of Vacuum",
                "Z\u{2080}",
                Definition::Decimal(376_730_313_412, -9),
            ),
            constant(
                "Permeability of Vacuum",
                "\u{3bc}\u{2080}",
                Definition::Decimal(125_663_706_127, -17),
            ),
            constant(
                "Permittivity of Vacuum",
                "\u{3b5}\u{2080}",
                Definition::Decimal(88_541_878_188, -22),
            ),
        ],
    },
    Category {
        name: Message::new("Atomic & Nuclear"),
        constants: &[
            constant(
                "Planck\u{2019}s Constant",
                "h",
                Definition::Decimal(662_607_015, -42),
            ),
            constant(
                "Fine-Structure Constant",
                "\u{3b1}",
                Definition::Decimal(72_973_525_643, -13),
            ),
            constant(
                "Electron Mass",
                "m\u{2091}",
                Definition::Decimal(91_093_837_139, -41),
            ),
            constant(
                "Proton Mass",
                "m\u{209a}",
                Definition::Decimal(167_262_192_595, -38),
            ),
        ],
    },
    Category {
        name: Message::new("Thermodynamics"),
        constants: &[
            constant(
                "Boltzmann Constant",
                "k",
                Definition::Decimal(1_380_649, -29),
            ),
            constant(
                "Atomic Mass Unit",
                "m\u{1d64}",
                Definition::Decimal(166_053_906_892, -38),
            ),
            constant(
                "Molar Gas Constant",
                "R",
                Definition::Decimal(831_446_261_815_324, -14),
            ),
            constant(
                "Stefan-Boltzmann Constant",
                "\u{3c3}",
                Definition::Decimal(5_670_374_419, -17),
            ),
            constant(
                "Avogadro\u{2019}s Number",
                "N\u{1d00}",
                Definition::Decimal(602_214_076, 15),
            ),
        ],
    },
    Category {
        name: Message::new("Gravitation"),
        constants: &[
            constant(
                "Gravitational Constant",
                "G",
                Definition::Decimal(66_743, -15),
            ),
            constant("Earth Acceleration", "g", Definition::Decimal(980_665, -5)),
        ],
    },
];

/// The names beside the symbols: `pi`, `tau` and `i`.
const NAMES: [(&str, Definition); 3] = [
    ("pi", Definition::Pi),
    ("tau", Definition::Tau),
    ("i", Definition::ImaginaryUnit),
];

/// The definition of a constant's name or symbol.
#[must_use]
pub fn definition(name: &str) -> Option<Definition> {
    NAMES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, definition)| *definition)
        .or_else(|| {
            CATEGORIES
                .iter()
                .flat_map(|category| category.constants)
                .find(|constant| constant.symbol == name)
                .map(|constant| constant.definition)
        })
}

/// Whether a name is a constant's.
#[must_use]
pub fn is_constant(name: &str) -> bool {
    definition(name).is_some()
}

impl Definition {
    /// The value at a precision.
    #[must_use]
    pub(crate) fn value(self, precision: u32) -> Number {
        match self {
            Self::Euler => Number::euler(precision),
            Self::Pi => Number::pi(precision),
            Self::Tau => Number::tau(precision),
            Self::ImaginaryUnit => Number::imaginary_unit(precision),
            Self::GoldenRatio => {
                let five = Number::integer(precision, 5);
                let root = Number::of_real(five.real().square_root(five.precision()));
                Number::integer(precision, 1).add(&root).quotient_integer(2)
            }
            Self::Decimal(significand, exponent) => {
                Number::of_rational(precision, decimal(significand, exponent))
                    .with_force_float(exponent < 0)
            }
        }
    }
}

/// `significand * 10^exponent`, exact: the value of a decimal constant,
/// whose exponent of a byte keeps the power of ten within a few hundred
/// bits, so that it is the product of its factors of ten, made without a
/// bound to check.
#[must_use]
pub(crate) fn decimal(significand: i64, exponent: i8) -> Rational {
    let scale =
        (0..exponent.unsigned_abs()).fold(Integer::from(1), |power, _| power * Integer::from(10));
    if exponent < 0 {
        Rational::fraction(significand, scale)
    } else {
        Rational::from(Integer::from(significand) * scale)
    }
}

/// The value of a constant's name or symbol at a precision.
#[must_use]
pub fn value(name: &str, precision: u32) -> Option<Number> {
    definition(name).map(|definition| definition.value(precision))
}

/// Every message of the constants: the fields' and the constants' names.
#[must_use]
pub fn messages() -> Vec<Message> {
    CATEGORIES
        .iter()
        .flat_map(|category| {
            std::iter::once(category.name)
                .chain(category.constants.iter().map(|constant| constant.name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{CATEGORIES, Definition, constant};

    #[test]
    fn the_table_helper_builds_what_the_table_holds() {
        assert_eq!(
            constant("Pi", "\u{3c0}", Definition::Pi),
            CATEGORIES[0].constants[1]
        );
    }
}
