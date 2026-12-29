// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/unit.vala`; ported to Rust, without the currencies, each
//! conversion an exact affine map.
//!
//! The units and their conversions: a port of lib/unit.vala, GNOME
//! Calculator's `UnitManager`, `UnitCategory` and `Unit`, without the
//! currencies.
//!
//! Upstream kept each conversion as two expressions in `x`, parsed and
//! evaluated by a nested equation on every conversion, and several factors
//! as rounded decimals. Here each unit is an exact affine map onto its
//! category's base unit, `base = (value + offset) * factor`, the factor a
//! rational times pi to the power -1, 0 or 1 ([`Conversion`]); a conversion
//! of an exact value between units without pi, or with pi on both sides, is
//! exact (`1 inch in cm` is `127/50`, `100 gradians in degrees` is 90).
//!
//! A symbol is looked up as upstream looks it up. Within a category, a
//! symbol written exactly as one unit's names that unit, and one written so
//! by several units names none; a symbol written exactly by no unit names
//! the one unit it matches regardless of case, if it is one. Across the
//! categories ([`Units::unit_by_symbol`], which the lexer asks through
//! [`Units::is_defined`]), a symbol names a unit only where exactly one
//! category resolves it: `pt` is a point in `length` and a pint in `volume`,
//! and so names no unit there. A conversion ([`Units::convert`]) takes the
//! first category, in the table's order, that resolves both symbols, which
//! makes `1 pt in mL` a conversion of pints.
//!
//! The symbol lists are translatable (`msgctxt` [`SYMBOLS_CONTEXT`]).
//! Upstream accepted only the translation's list, so a translation that
//! left out a symbol broke the conversions written with it (the porting
//! specification, 13 #23); here the English symbols are always accepted,
//! and a translation's are aliases beside them ([`Units::with_translations`]).

mod table;
pub mod value;

use std::borrow::Cow;
use std::sync::LazyLock;

use atomos_gettext::Message;
use atomos_multiprecision::Rational;

use crate::number::Number;

/// The `msgctxt` of every unit's symbol list.
pub const SYMBOLS_CONTEXT: &str = "unit-symbols";

/// The table, built at its first use.
static CATEGORIES: LazyLock<Vec<Category>> = LazyLock::new(table::categories);

/// A conversion that cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No category defines a unit of this symbol.
    #[error("no unit is written {symbol}")]
    UnknownUnit {
        /// The symbol as written.
        symbol: String,
    },
    /// Both units are defined, but in no category together.
    #[error("the units are of different categories")]
    Incompatible,
}

/// A category of units: what the converter offers to choose from, and the
/// scope a symbol is looked up in.
#[derive(Debug, Clone)]
pub struct Category {
    /// The identifier GSettings' `unit-category` persists (`length`).
    pub identifier: &'static str,
    /// The name a person reads (`Length`).
    pub name: Message,
    /// The units, in upstream's order; the first of them the converter's
    /// default.
    pub units: Vec<Unit>,
}

impl Category {
    /// The unit of this identifier.
    #[must_use]
    pub fn unit(&self, identifier: &str) -> Option<&Unit> {
        self.units.iter().find(|unit| unit.identifier == identifier)
    }

    /// `value` in the unit of the identifier `from`, converted to the unit
    /// of the identifier `to`, as the converter asks; `None` where either
    /// identifier names no unit of the category.
    #[must_use]
    pub fn convert(&self, value: &Number, from: &str, to: &str) -> Option<Number> {
        Some(self.unit(from)?.convert(value, self.unit(to)?))
    }
}

/// A unit of a category.
#[derive(Debug, Clone)]
pub struct Unit {
    /// The identifier a worksheet's `sources` and `targets` keep
    /// (`rack-unit`).
    pub identifier: &'static str,
    /// The name a person reads (`Rack Units`).
    pub name: Message,
    /// The English symbols, comma-separated, as the catalogue knows them;
    /// `None` for a unit written by none (`dms` and the number bases).
    pub symbols: Option<Message>,
    /// How a value of the unit becomes one of the category's base unit.
    pub conversion: Conversion,
}

impl Unit {
    /// The English symbols, in upstream's order.
    pub fn english_symbols(&self) -> impl Iterator<Item = &'static str> {
        self.symbols
            .map_or("", |symbols| symbols.identifier)
            .split(',')
            .filter(|symbol| !symbol.is_empty())
    }

    /// `value` in this unit, converted to the unit `target` of the same
    /// category: `(value + offset) * factor / target's factor - target's
    /// offset`. The rationals are combined first and pi cancels where both
    /// units have it, so an exact value stays exact unless pi remains.
    /// Like the arithmetic of [`Number`] it does not check the result's
    /// exponent range; [`Number::checked`] does.
    #[must_use]
    pub fn convert(&self, value: &Number, target: &Unit) -> Number {
        let precision = value.precision();
        let shifted = value.add(&Number::of_rational(
            precision,
            self.conversion.offset.clone(),
        ));
        let scale = &self.conversion.factor / &target.conversion.factor;
        let mut scaled = shifted.multiply(&Number::of_rational(precision, scale));
        let exponent = self.conversion.pi.value() - target.conversion.pi.value();
        if exponent != 0 {
            let pi = Number::pi(precision);
            let pi_factor = if exponent > 0 {
                pi
            } else {
                pi.real_reciprocal()
            };
            for _ in 0..exponent.unsigned_abs() {
                scaled = scaled.multiply(&pi_factor);
            }
        }
        scaled.subtract(&Number::of_rational(
            precision,
            target.conversion.offset.clone(),
        ))
    }
}

/// How a value of a unit becomes one of its category's base unit:
/// `base = (value + offset) * factor * pi^exponent`, the offset and the
/// factor exact rationals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    offset: Rational,
    factor: Rational,
    pi: PiExponent,
}

/// The power of pi in a unit's factor: pi/180 for a degree, 648000/pi
/// astronomical units for a parsec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PiExponent {
    /// Divided by pi.
    MinusOne,
    /// No pi.
    Zero,
    /// Multiplied by pi.
    One,
}

impl PiExponent {
    /// The exponent as an integer.
    const fn value(self) -> i32 {
        match self {
            Self::MinusOne => -1,
            Self::Zero => 0,
            Self::One => 1,
        }
    }
}

/// Every category, in upstream's order.
#[must_use]
pub fn categories() -> &'static [Category] {
    &CATEGORIES
}

/// The category of this identifier.
#[must_use]
pub fn category(identifier: &str) -> Option<&'static Category> {
    categories()
        .iter()
        .find(|category| category.identifier == identifier)
}

/// The unit of the identifier `unit` in the category of the identifier
/// `category`.
#[must_use]
pub fn unit(category: &str, unit: &str) -> Option<&'static Unit> {
    self::category(category)?.unit(unit)
}

/// The unit table, with the symbols every unit is written by: the English
/// ones and a translation's aliases.
#[derive(Debug, Clone)]
pub struct Units {
    /// Per category, per unit, in the table's order: the symbols.
    spellings: Vec<Vec<Vec<Spelling>>>,
}

/// A symbol a unit is written by, and its lower case for the second pass.
#[derive(Debug, Clone)]
struct Spelling {
    /// As written.
    written: Cow<'static, str>,
    /// In lower case (upstream's `string.down`).
    folded: String,
}

impl Spelling {
    /// The spelling of a symbol.
    fn of(written: Cow<'static, str>) -> Self {
        let folded = written.to_lowercase();
        Self { written, folded }
    }
}

/// How many units a pass over a category matched.
enum Matched {
    /// None.
    Nothing,
    /// One, at this position.
    One(usize),
    /// More than one.
    Several,
}

impl Matched {
    /// What a pass found, of whether each unit in turn matched.
    fn of(matches: impl Iterator<Item = bool>) -> Self {
        let mut found = Self::Nothing;
        for (position, matched) in matches.enumerate() {
            if matched {
                found = match found {
                    Self::Nothing => Self::One(position),
                    Self::One(_) | Self::Several => return Self::Several,
                };
            }
        }
        found
    }
}

impl Default for Units {
    /// The English symbols alone.
    fn default() -> Self {
        Self::english()
    }
}

impl Units {
    /// The table with the English symbols alone.
    #[must_use]
    pub fn english() -> Self {
        Self::with_translations(|symbols| symbols.identifier.to_owned())
    }

    /// The table with the English symbols and, beside them, a
    /// translation's: `translate` is handed each unit's symbol list and
    /// answers its translation, a comma-separated list too (what the
    /// program's catalogue answers for the message, the English list where
    /// it has none). A translated symbol the unit has already is not added
    /// twice, and an empty one is none.
    #[must_use]
    pub fn with_translations(translate: impl Fn(&Message) -> String) -> Self {
        let spellings = categories()
            .iter()
            .map(|category| {
                category
                    .units
                    .iter()
                    .map(|unit| {
                        let mut spellings: Vec<Spelling> = unit
                            .english_symbols()
                            .map(|symbol| Spelling::of(Cow::Borrowed(symbol)))
                            .collect();
                        if let Some(symbols) = &unit.symbols {
                            for symbol in translate(symbols).split(',') {
                                if !symbol.is_empty()
                                    && !spellings.iter().any(|known| known.written == symbol)
                                {
                                    spellings.push(Spelling::of(Cow::Owned(symbol.to_owned())));
                                }
                            }
                        }
                        spellings
                    })
                    .collect()
            })
            .collect();
        Self { spellings }
    }

    /// Every symbol `unit` is written by: the English ones, then the
    /// translation's; none for a unit not of the table.
    #[must_use]
    pub fn symbols(&self, unit: &Unit) -> Vec<&str> {
        categories()
            .iter()
            .zip(&self.spellings)
            .flat_map(|(category, units)| category.units.iter().zip(units))
            .find(|(known, _)| known.identifier == unit.identifier)
            .map_or_else(Vec::new, |(_, spellings)| {
                spellings
                    .iter()
                    .map(|spelling| spelling.written.as_ref())
                    .collect()
            })
    }

    /// The unit a symbol names across the categories (upstream's
    /// `get_unit_by_symbol` and `get_defined_unit`): the unit where exactly
    /// one category resolves the symbol, none where several or none do.
    ///
    /// Upstream's second pass, without regard to case, repeats the first:
    /// the category's lookup it calls makes both passes itself and ignores
    /// the flag it is handed. It is left out.
    #[must_use]
    pub fn unit_by_symbol(&self, symbol: &str) -> Option<&'static Unit> {
        let mut resolved = self.resolved(symbol);
        let first = resolved.next()?;
        resolved.next().is_none().then_some(first)
    }

    /// Whether a symbol names exactly one unit across the categories, as
    /// the lexer asks.
    #[must_use]
    pub fn is_defined(&self, symbol: &str) -> bool {
        self.unit_by_symbol(symbol).is_some()
    }

    /// `value` in the unit `from`, converted to the unit `to`, in the first
    /// category that resolves both symbols (upstream's
    /// `convert_by_symbol`).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUnit`] of `from` where no category resolves it, else
    /// of `to` where none resolves that; [`Error::Incompatible`] where each
    /// is resolved, but by no category both. The symbol at fault is the one
    /// named, which upstream's report did not tell apart.
    pub fn convert(&self, value: &Number, from: &str, to: &str) -> Result<Number, Error> {
        let from_folded = from.to_lowercase();
        let to_folded = to.to_lowercase();
        let mut from_known = false;
        let mut to_known = false;
        for (category, units) in categories().iter().zip(&self.spellings) {
            let source = resolve(category, units, from, &from_folded);
            let target = resolve(category, units, to, &to_folded);
            if let (Some(source), Some(target)) = (source, target) {
                return Ok(source.convert(value, target));
            }
            from_known |= source.is_some();
            to_known |= target.is_some();
        }
        if !from_known {
            return Err(Error::UnknownUnit {
                symbol: from.to_owned(),
            });
        }
        if !to_known {
            return Err(Error::UnknownUnit {
                symbol: to.to_owned(),
            });
        }
        Err(Error::Incompatible)
    }

    /// The unit each category resolves a symbol to, of those that do.
    fn resolved<'a>(&'a self, symbol: &'a str) -> impl Iterator<Item = &'static Unit> + 'a {
        let folded = symbol.to_lowercase();
        categories()
            .iter()
            .zip(&self.spellings)
            .filter_map(move |(category, units)| resolve(category, units, symbol, &folded))
    }
}

/// The unit of `category` a symbol names (upstream's
/// `UnitCategory.get_unit_by_symbol`): the one unit written exactly so;
/// where none is, the one unit written so regardless of case. `units` are
/// the category's spellings, `folded` the symbol in lower case.
fn resolve<'a>(
    category: &'a Category,
    units: &[Vec<Spelling>],
    symbol: &str,
    folded: &str,
) -> Option<&'a Unit> {
    let exact = Matched::of(
        units
            .iter()
            .map(|spellings| spellings.iter().any(|spelling| spelling.written == symbol)),
    );
    let position = match exact {
        Matched::One(position) => position,
        Matched::Several => return None,
        Matched::Nothing => {
            match Matched::of(
                units
                    .iter()
                    .map(|spellings| spellings.iter().any(|spelling| spelling.folded == folded)),
            ) {
                Matched::One(position) => position,
                Matched::Nothing | Matched::Several => return None,
            }
        }
    };
    category.units.get(position)
}

/// Every message of the units: each category's name, then each of its
/// units' names and symbol lists, in the table's order.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all = Vec::new();
    for category in categories() {
        all.push(category.name);
        for unit in &category.units {
            all.push(unit.name);
            all.extend(unit.symbols);
        }
    }
    all
}
