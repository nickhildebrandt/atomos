// SPDX-License-Identifier: Apache-2.0

//! C-CALENDAR-1 (CONTRIBUTING §4, "One calendar, jiff's"): a civil date is
//! worked out by jiff alone.
//!
//! jiff is atomos's one calendar (decision 0107, as amended 2026-12-25):
//! every civil date, every count of days between dates or since 1970, and
//! every moment turned into its date and its time of day and back is
//! jiff's -- `civil::Date`, `civil::DateTime`, `Timestamp` and
//! `tz::Offset::UTC` -- and no crate of atomos writes calendar arithmetic
//! of its own. That is the construction; this rule holds the code to it by
//! the marks a civil calendar written by hand leaves:
//!
//! - [`ERAS`], in every Rust file of the crates, the fuzz crate and its
//!   targets, their tests too: an integer literal of a count of days only
//!   a calendar's own arithmetic needs -- 146,097 and 146,096, the days of
//!   400 years and one fewer, 36,524, a century's, and 719,468 and
//!   719,162, the days from 0000-03-01 and from 0001-01-01 to 1970-01-01:
//!   the constants of Howard Hinnant's `days_from_civil` and
//!   `civil_from_days` and their kin, written in code or in a macro's
//!   tokens. A test's oracle counts its days one at a time instead, which
//!   decision 0107 allows: no copy of an algorithm.
//! - in a crate's product code -- the crate's own `src/` and its build
//!   script, outside a test's item -- three more:
//!   - the remainder or the Euclidean quotient of a number by a day
//!     ([`DAYS`]: 86,400 seconds, or as many thousand milliseconds, million
//!     microseconds or billion nanoseconds): `%`, `%=`, `rem_euclid`,
//!     `div_euclid` and their checked and wrapping forms ([`EUCLIDEAN`]),
//!     as a method or by its path, the day written as a literal, a product
//!     of literals (`24 * 60 * 60`), either cast, or a constant of the same
//!     file so written. Of a moment that is its time of day and its day:
//!     jiff's `Offset::UTC.to_datetime(moment)` says both. A duration's
//!     days and hours are its own -- `SignedDuration::as_hours`.
//!   - the Gregorian rule of leap years: a year's remainder by 400, or
//!     whether 400 divides it (`is_multiple_of`), in a function that tests
//!     by 4 and by 100 too -- jiff's `Date::in_leap_year` and `Date::new`;
//!   - a table of the months' days: twelve elements, the long months 31
//!     and the short ones 30, or the days before each month, `0, 31, 59`
//!     or `0, 31, 60` first, as an array or a macro's list; or an arm that
//!     gives April, June, September and November their 30 -- jiff's
//!     `Date::days_in_month`;
//!   - a moment summed of a date and a time of day: a sum, judged whole,
//!     of a count multiplied by a day and one multiplied by an hour of the
//!     same unit (`days * 86_400 + hour * 3600 + ...`) -- jiff's
//!     `civil::DateTime` of both and its `duration_since` 1970-01-01T00:00.
//!
//!   A test's oracle may count all four apart from jiff (decision 0107).
//!
//! Why a scan and no construction (CONTRIBUTING §7a rules 17 and 19.4):
//! jiff is the construction, and nothing makes a crate use it -- a
//! calendar written by hand is plain integer arithmetic, a literal and an
//! operator on `i64`, which no type of atomos's stands in the way of and
//! clippy's `disallowed-methods` and `disallowed-types` cannot refuse (an
//! operator is no method, a literal argument no type). What is left to
//! read is the marks such arithmetic cannot do without, each spelling
//! above.
//!
//! One place is declared ([`DECLARED`]): `atomos-engine`'s `moment`, which
//! writes a moment past 9999 with a fifth digit of its year by whole
//! 400-year periods, since a `SystemTime` holds such a moment, jiff's
//! calendar ends with 9999, and clamping would write another moment
//! (decision 0107's note of 2026-12-28). There the literals of [`ERAS`]
//! pass, its tests' too, and every other mark is found as anywhere. The
//! declaration is held both ways, where the tree holds the engine
//! ([`ENGINE`]): the place must be a file of the tree, whose product code
//! writes such a literal, or its declaration goes. The rule's own file,
//! whose list names the constants it finds, and the crates' data -- their
//! fixtures and golden files -- are passed.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said, which review holds: a day divided by `/` -- whole days, of a
//! duration as of a moment, which shadow(5)'s day count is -- or multiplied
//! alone, a count of days made a moment or a duration; an hour written as
//! two factors (`hour * 60 * 60`); a sum inside another sum's closure; a
//! day named by a constant written through another constant, in another
//! file or of another type (`Clock::DAY`), by a name a `use` brings in or
//! two constants of the file share, or made by a call
//! (`Duration::from_hours(24).as_secs()`); a mark inside a macro whose
//! tokens are no list of expressions, but a literal of [`ERAS`]; and a type
//! of its own that counts time apart from jiff's `Timestamp` without a
//! date.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::secrets::is_tests;
use crate::syntax::{self, is_rust, is_test_impl_item, is_test_trait_item, within_crate};
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §4.
const ID: &str = "C-CALENDAR-1";

/// The crates, the fuzz crate and its targets: every Rust file that may
/// count a day.
const PLACES: &[&str] = &["crates/", "fuzz/src/", "fuzz/targets/"];

/// The places within a crate that hold data, not code it compiles (§5d
/// rule 32).
const DATA: &[&str] = &["tests/fixtures/", "tests/golden/"];

/// The one place that writes a calendar of its own: the engine's moments
/// past 9999 (decision 0107's note of 2026-12-28).
const DECLARED: &str = "crates/atomos-engine/src/moment.rs";

/// The engine's manifest: where the tree holds the engine, it holds the
/// declared place.
const ENGINE: &str = "crates/atomos-engine/Cargo.toml";

/// The rule's own source, whose list names the constants it finds.
const ITSELF: &str = "crates/atomos-conformance/src/calendar.rs";

/// The counts of days a civil calendar written by hand needs, each with
/// what it is.
const ERAS: &[(u128, &str)] = &[
    (146_097, "the days of 400 years"),
    (146_096, "the days of 400 years but one"),
    (36_524, "the days of a century"),
    (719_468, "the days from 0000-03-01 to 1970-01-01"),
    (719_162, "the days from 0001-01-01 to 1970-01-01"),
];

/// A day, in each unit a moment is counted in.
const DAYS: &[(f64, &str)] = &[
    (86_400.0, "seconds"),
    (86_400_000.0, "milliseconds"),
    (86_400_000_000.0, "microseconds"),
    (86_400_000_000_000.0, "nanoseconds"),
];

/// The methods, and functions by their path, whose remainder or quotient of
/// a number by a day is its time of day or its day.
const EUCLIDEAN: &[&str] = &[
    "rem_euclid",
    "div_euclid",
    "checked_rem",
    "checked_rem_euclid",
    "checked_div_euclid",
    "wrapping_rem",
    "wrapping_rem_euclid",
    "wrapping_div_euclid",
];

/// What a file holds in its text where it can write a mark: no file
/// without one of them is read.
const WRITTEN: &[&[u8]] = &[
    b"146", b"719", b"36_524", b"36524", b"86_400", b"86400", b"60 * 60", b"* 24", b"24 *",
    b"1_440", b"1440", b"400", b"31",
];

/// The methods whose remainder by 400, or whose test of it, is the rule of
/// leap years.
const DIVIDES: &[&str] = &[
    "rem_euclid",
    "checked_rem",
    "checked_rem_euclid",
    "wrapping_rem",
    "wrapping_rem_euclid",
    "is_multiple_of",
];

/// The days of each month of a common year, January first.
const MONTHS: [f64; 12] = [
    31.0, 28.0, 31.0, 30.0, 31.0, 30.0, 31.0, 31.0, 30.0, 31.0, 30.0, 31.0,
];

/// The months of 30 days, by their numbers.
const SHORT: [f64; 4] = [4.0, 6.0, 9.0, 11.0];

/// What a finding of a leap year's rule or a month table says of the way.
const MONTHS_WAY: &str = "whether a date is one, and the days of a month and a year, are \
                          jiff's, the one calendar (decision 0107): civil::Date::new, \
                          Date::in_leap_year, Date::days_in_month";

/// What a finding of a count of days says of the way.
const WAY: &str = "a date, the days between dates or since 1970, and a moment's date and time \
                   of day are jiff's, the one calendar (decision 0107): civil::Date, \
                   civil::DateTime, Offset::UTC.to_datetime";

/// The value `expr` writes in literals alone -- a literal, a product of
/// them, in parentheses or cast -- or the value of a constant of the file
/// so written, by its name.
fn value(expr: &syn::Expr, constants: &BTreeMap<String, f64>) -> Option<f64> {
    match expr {
        syn::Expr::Lit(literal) => literal_value(&literal.lit),
        syn::Expr::Paren(inner) => value(&inner.expr, constants),
        syn::Expr::Cast(cast) => value(&cast.expr, constants),
        syn::Expr::Binary(binary) if matches!(binary.op, syn::BinOp::Mul(_)) => {
            Some(value(&binary.left, constants)? * value(&binary.right, constants)?)
        }
        syn::Expr::Path(path) if path.qself.is_none() => {
            // A constant by its name, or an associated one by `Self::`.
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            match segments.as_slice() {
                [name] => constants.get(name).copied(),
                [owner, name] if owner == "Self" => constants.get(name).copied(),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The number `literal` writes, an integer's or a float's, read from its
/// digits as a float: a day in any unit is a whole number below 2^53,
/// which a float holds exactly, and a count past them is rounded to none
/// of [`DAYS`].
fn literal_value(literal: &syn::Lit) -> Option<f64> {
    match literal {
        syn::Lit::Int(integer) => integer.base10_digits().parse().ok(),
        syn::Lit::Float(float) => float.base10_parse().ok(),
        _ => None,
    }
}

/// Whether `written` is the whole number `wanted`: every number the rule
/// compares is one, which a float holds exactly.
fn is(written: Option<f64>, wanted: f64) -> bool {
    written.is_some_and(|number| (number - wanted).abs() < f64::EPSILON)
}

/// The unit of a day `expr` is, where it is one.
fn day(expr: &syn::Expr, constants: &BTreeMap<String, f64>) -> Option<&'static str> {
    let written = value(expr, constants);
    DAYS.iter()
        .find(|(length, _)| is(written, *length))
        .map(|(_, unit)| *unit)
}

/// The terms of the sum `expr`, through its parentheses, each into
/// `into`.
fn terms<'e>(expr: &'e syn::Expr, into: &mut Vec<&'e syn::Expr>) {
    match expr {
        syn::Expr::Binary(sum) if matches!(sum.op, syn::BinOp::Add(_)) => {
            terms(&sum.left, into);
            terms(&sum.right, into);
        }
        syn::Expr::Paren(inner) => terms(&inner.expr, into),
        _ => into.push(expr),
    }
}

/// The unit of a day or an hour the product `term` multiplies by, and
/// whether it is a day's: `days * 86_400` a day of seconds,
/// `hours * 3_600_000` an hour of milliseconds.
fn scaled(term: &syn::Expr, constants: &BTreeMap<String, f64>) -> Option<(&'static str, bool)> {
    let syn::Expr::Binary(product) = term else {
        return None;
    };
    if !matches!(product.op, syn::BinOp::Mul(_)) {
        return None;
    }
    [&*product.left, &*product.right]
        .into_iter()
        .find_map(|side| {
            let written = value(side, constants);
            DAYS.iter().find_map(|(length, unit)| {
                if is(written, *length) {
                    Some((*unit, true))
                } else if is(written, length / 24.0) {
                    Some((*unit, false))
                } else {
                    None
                }
            })
        })
}

/// Whether `elements` are a table of the months' days: twelve, each month
/// but February its days; or the days before each month, from 0, 31, and
/// 59 or 60.
fn month_table<'e>(
    elements: impl IntoIterator<Item = &'e syn::Expr>,
    constants: &BTreeMap<String, f64>,
) -> bool {
    let written: Vec<Option<f64>> = elements
        .into_iter()
        .map(|element| value(element, constants))
        .collect();
    let lengths = written.len() == MONTHS.len()
        && (0..MONTHS.len()).all(|month| month == 1 || is(written[month], MONTHS[month]));
    let before = matches!(written.as_slice(), [first, second, third, ..]
        if is(*first, 0.0) && is(*second, 31.0) && (is(*third, 59.0) || is(*third, 60.0)));
    lengths || before
}

/// Whether `arm` gives the months of 30 days theirs: `4 | 6 | 9 | 11 =>
/// 30`, in any order.
fn short_months(arm: &syn::Arm, constants: &BTreeMap<String, f64>) -> bool {
    let syn::Pat::Or(alternatives) = &arm.pat else {
        return false;
    };
    let mut months: Vec<Option<f64>> = alternatives
        .cases
        .iter()
        .map(|case| match case {
            syn::Pat::Lit(literal) => literal_value(&literal.lit),
            _ => None,
        })
        .collect();
    months.sort_by(|one, other| one.partial_cmp(other).unwrap_or(std::cmp::Ordering::Equal));
    months.len() == SHORT.len()
        && months
            .iter()
            .zip(SHORT)
            .all(|(month, short)| is(*month, short))
        && is(value(&arm.body, constants), 30.0)
}

/// What a count of days written by hand is, where `literal` writes one.
fn era(literal: &syn::LitInt) -> Option<&'static str> {
    let written = literal.base10_parse::<u128>().ok()?;
    ERAS.iter()
        .find(|(days, _)| *days == written)
        .map(|(_, what)| *what)
}

/// The constants of a file's product code written in literals alone, by
/// their names: a name two constants share with other values, one whose
/// value is no such writing, or one a `use` of the product brings in, is
/// none of them -- which of them a path names is the compiler's to say. A
/// test's `use super::DAY` names the product's own.
struct Constants {
    /// Each one's value.
    values: BTreeMap<String, f64>,
    /// The names no value is known by.
    unknown: BTreeSet<String>,
    /// How many items a test's attribute marks the reading is inside.
    tested: usize,
}

impl Constants {
    /// The constant `name`, written `expr`, outside a test's item.
    fn constant(&mut self, name: &syn::Ident, expr: &syn::Expr) {
        if self.tested > 0 {
            return;
        }
        let name = name.to_string();
        match value(expr, &BTreeMap::new()) {
            Some(written) => {
                if let Some(earlier) = self.values.insert(name.clone(), written)
                    && !is(Some(earlier), written)
                {
                    self.unknown.insert(name);
                }
            }
            None => {
                self.unknown.insert(name);
            }
        }
    }

    /// The constants the file's product code names by a value.
    fn known(mut self) -> BTreeMap<String, f64> {
        self.values.retain(|name, _| !self.unknown.contains(name));
        self.values
    }
}

impl<'ast> Visit<'ast> for Constants {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let test = is_tests(item);
        self.tested += usize::from(test);
        visit::visit_item(self, item);
        self.tested -= usize::from(test);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let test = is_test_impl_item(item);
        self.tested += usize::from(test);
        visit::visit_impl_item(self, item);
        self.tested -= usize::from(test);
    }

    fn visit_item_const(&mut self, constant: &'ast syn::ItemConst) {
        self.constant(&constant.ident, &constant.expr);
        visit::visit_item_const(self, constant);
    }

    fn visit_impl_item_const(&mut self, constant: &'ast syn::ImplItemConst) {
        self.constant(&constant.ident, &constant.expr);
        visit::visit_impl_item_const(self, constant);
    }

    fn visit_use_name(&mut self, name: &'ast syn::UseName) {
        if self.tested == 0 {
            self.unknown.insert(name.ident.to_string());
        }
    }

    fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
        if self.tested == 0 {
            self.unknown.insert(rename.rename.to_string());
        }
    }
}

/// A place a file writes a calendar of its own.
struct Mark {
    /// Its line.
    line: usize,
    /// Its column.
    column: usize,
    /// What it says.
    message: String,
    /// Whether it is a literal of [`ERAS`] in the file's product code:
    /// what the declared place writes its calendar by.
    era_in_product: bool,
    /// Whether it is a literal of [`ERAS`], which the declared place may
    /// write anywhere.
    era: bool,
}

/// What one function, or a file outside its functions, tests a year by.
#[derive(Default)]
struct Years {
    /// Whether it takes a year's remainder by 4, and by 100.
    by: [bool; 2],
    /// Where its product code takes one by 400.
    by_400: Vec<Span>,
}

/// The reading of one file: where it writes a calendar of its own.
struct Reader<'c> {
    /// The file's constants written in literals alone.
    constants: &'c BTreeMap<String, f64>,
    /// Whether the file is a crate's product code.
    product: bool,
    /// How many items a test's attribute marks the reading is inside.
    tested: usize,
    /// What the function the reading is in, or the file outside its
    /// functions, tests a year by.
    years: Years,
    /// Whether the reading is inside a sum already judged whole.
    summing: bool,
    /// Each place found.
    found: Vec<Mark>,
}

impl Reader<'_> {
    /// Whether a remainder by a day here is the product's.
    fn in_product(&self) -> bool {
        self.product && self.tested == 0
    }

    /// The place found at `span`, which says `message`.
    fn mark(&mut self, span: Span, message: String, era: bool) {
        let (line, column) = syntax::place(span);
        let era_in_product = era && self.in_product();
        self.found.push(Mark {
            line,
            column,
            message,
            era_in_product,
            era,
        });
    }

    /// A count of days `literal` writes, found at it.
    fn era_at(&mut self, literal: &syn::LitInt) {
        if let Some(what) = era(literal) {
            self.mark(
                literal.span(),
                format!(
                    "writes {literal}, {what}: a constant of a civil calendar written by hand; \
                     {WAY}"
                ),
                true,
            );
        }
    }

    /// A remainder or quotient by a day `divisor`, found at `span`.
    fn divided(&mut self, divisor: &syn::Expr, span: Span) {
        if !self.in_product() {
            return;
        }
        if let Some(unit) = day(divisor, self.constants) {
            self.mark(
                span,
                format!(
                    "takes the remainder or the quotient of a day of {unit} by hand -- of a \
                     moment, its time of day or its day: Offset::UTC.to_datetime(moment) says \
                     both, by jiff's calendar, the one calendar (decision 0107); of a duration, \
                     its days and hours are SignedDuration's (as_hours)"
                ),
                false,
            );
        }
    }

    /// The sum `sum`, judged whole: a moment made of a count of days and
    /// one of hours, each multiplied by its length in one unit, in the
    /// product's code.
    fn summed(&mut self, sum: &syn::ExprBinary) {
        if !self.in_product() {
            return;
        }
        let mut parts = Vec::new();
        terms(&sum.left, &mut parts);
        terms(&sum.right, &mut parts);
        let scales: Vec<(&str, bool)> = parts
            .iter()
            .filter_map(|term| scaled(term, self.constants))
            .collect();
        if let Some((unit, _)) = scales
            .iter()
            .find(|(unit, day)| *day && scales.contains(&(unit, false)))
        {
            self.mark(
                sum.op.span(),
                format!(
                    "adds days and hours of {unit} by hand -- a moment of a date and a time of \
                     day: civil::DateTime of both, its duration_since 1970-01-01T00:00, is \
                     jiff's, the one calendar (decision 0107)"
                ),
                false,
            );
        }
    }

    /// A mark of the calendar's months found at `span`, in the product's
    /// code: a table of the months' days.
    fn months_at(&mut self, span: Span, what: &str) {
        if self.in_product() {
            self.mark(span, format!("{what} by hand; {MONTHS_WAY}"), false);
        }
    }

    /// A year's remainder by `divisor`, or its test, at `span`: the rule
    /// of leap years where its function takes it by 4, 100 and 400.
    fn divides(&mut self, divisor: &syn::Expr, span: Span) {
        let written = value(divisor, self.constants);
        if is(written, 4.0) {
            self.years.by[0] = true;
        } else if is(written, 100.0) {
            self.years.by[1] = true;
        } else if is(written, 400.0) && self.in_product() {
            self.years.by_400.push(span);
        }
    }

    /// A function's tests of a year, `years`, ended: each by 400 found
    /// where it tested by 4 and by 100 too.
    fn leap_years(&mut self, years: Years) {
        if years.by == [true, true] {
            for span in years.by_400 {
                self.mark(
                    span,
                    format!(
                        "tests a year by 4, 100 and 400, the Gregorian calendar's rule of leap \
                         years, by hand; {MONTHS_WAY}"
                    ),
                    false,
                );
            }
        }
    }

    /// `function` read, its tests of a year its own.
    fn function(&mut self, function: impl FnOnce(&mut Self)) {
        let outer = std::mem::take(&mut self.years);
        function(self);
        let years = std::mem::replace(&mut self.years, outer);
        self.leap_years(years);
    }

    /// The literals of a macro's tokens that are no expressions.
    fn tokens(&mut self, tokens: TokenStream) {
        for token in tokens {
            match token {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Literal(literal) => {
                    if let syn::Lit::Int(integer) = syn::Lit::new(literal) {
                        self.era_at(&integer);
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let test = is_tests(item);
        self.tested += usize::from(test);
        visit::visit_item(self, item);
        self.tested -= usize::from(test);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let test = is_test_impl_item(item);
        self.tested += usize::from(test);
        visit::visit_impl_item(self, item);
        self.tested -= usize::from(test);
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        let test = is_test_trait_item(item);
        self.tested += usize::from(test);
        visit::visit_trait_item(self, item);
        self.tested -= usize::from(test);
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.function(|reader| visit::visit_item_fn(reader, function));
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.function(|reader| visit::visit_impl_item_fn(reader, function));
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        self.function(|reader| visit::visit_trait_item_fn(reader, function));
    }

    fn visit_lit_int(&mut self, literal: &'ast syn::LitInt) {
        self.era_at(literal);
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if matches!(binary.op, syn::BinOp::Rem(_) | syn::BinOp::RemAssign(_)) {
            self.divided(&binary.right, binary.op.span());
            self.divides(&binary.right, binary.op.span());
        }
        let sum = matches!(binary.op, syn::BinOp::Add(_)) && !self.summing;
        if sum {
            self.summed(binary);
            self.summing = true;
        }
        visit::visit_expr_binary(self, binary);
        if sum {
            self.summing = false;
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if let [divisor] = call.args.iter().collect::<Vec<_>>().as_slice() {
            if EUCLIDEAN.iter().any(|name| call.method == name) {
                self.divided(divisor, call.method.span());
            }
            if DIVIDES.iter().any(|name| call.method == name) {
                self.divides(divisor, call.method.span());
            }
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func
            && let Some(last) = function.path.segments.last()
            && let [_, divisor] = call.args.iter().collect::<Vec<_>>().as_slice()
        {
            if EUCLIDEAN.iter().any(|name| last.ident == name) {
                self.divided(divisor, last.ident.span());
            }
            if DIVIDES.iter().any(|name| last.ident == name) {
                self.divides(divisor, last.ident.span());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_array(&mut self, array: &'ast syn::ExprArray) {
        if month_table(&array.elems, self.constants) {
            self.months_at(array.span(), "writes a table of the months' days");
        }
        visit::visit_expr_array(self, array);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if short_months(arm, self.constants) {
            self.months_at(arm.pat.span(), "gives the months of 30 days theirs");
        }
        visit::visit_arm(self, arm);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        // A macro's tokens are code as the compiler expands them: read as a
        // list of expressions where they are one -- `format!`'s arguments,
        // `vec!`'s elements -- else their literals alone.
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        match parser.parse2(mac.tokens.clone()) {
            Ok(expressions) => {
                if month_table(&expressions, self.constants) {
                    self.months_at(mac.span(), "writes a table of the months' days");
                }
                expressions
                    .iter()
                    .for_each(|expression| self.visit_expr(expression));
            }
            Err(_) => self.tokens(mac.tokens.clone()),
        }
        visit::visit_macro(self, mac);
    }
}

/// Each place `file` writes a calendar of its own, its product's code
/// `product`, in the order of the file.
fn written(file: &syn::File, product: bool) -> Vec<Mark> {
    let mut constants = Constants {
        values: BTreeMap::new(),
        unknown: BTreeSet::new(),
        tested: 0,
    };
    constants.visit_file(file);
    let constants = constants.known();
    let mut reader = Reader {
        constants: &constants,
        product,
        tested: 0,
        years: Years::default(),
        summing: false,
        found: Vec::new(),
    };
    reader.function(|reader| reader.visit_file(file));
    let mut found = reader.found;
    found.sort_by_key(|mark| (mark.line, mark.column));
    found
}

/// Every place of the tree that writes a calendar of its own, but the
/// declared one's literals of [`ERAS`]; and, where the tree holds the
/// engine, the declared place where it is no file of the tree or its
/// product writes none.
fn check(tree: &Tree) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let mut findings = Vec::new();
    // Whether the declared place writes a calendar: none where the tree
    // holds no such file.
    let mut declared_writes = None;
    for (path, bytes) in tree.under(PLACES) {
        let within = within_crate(path);
        if !is_rust(path) || path == ITSELF || DATA.iter().any(|data| within.starts_with(data)) {
            continue;
        }
        if path == DECLARED {
            declared_writes = Some(false);
        }
        if !WRITTEN.iter().any(|word| syntax::holds(bytes, word)) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                // Said once, as what it is: unread, never as writing none.
                if path == DECLARED {
                    declared_writes = Some(true);
                }
                findings.push(unread);
                continue;
            }
        };
        let mut found = written(&file, code.is_product(path));
        if path == DECLARED {
            declared_writes = Some(found.iter().any(|mark| mark.era_in_product));
            found.retain(|mark| !mark.era);
        }
        findings.extend(found.into_iter().map(|mark| Finding {
            path: path.to_owned(),
            line: mark.line,
            column: mark.column,
            rule: ID,
            message: mark.message,
        }));
    }
    let absent = match declared_writes {
        Some(true) => None,
        Some(false) => Some("and writes none"),
        None => tree.holds(ENGINE).then_some("and is no file of the tree"),
    };
    if let Some(absent) = absent {
        findings.push(Finding {
            path: DECLARED.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: format!(
                "is the one place declared to write a calendar of its own, {absent}: take the \
                 declaration out of the rule"
            ),
        });
    }
    findings
}

/// The declared place as it writes its calendar: its 400-year period.
const PERIOD: &str = "const PERIOD: u64 = 146_097 * 86_400;\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a civil date, a count of days and a moment's date and time of day are jiff's: no \
            constant of a calendar's eras anywhere, and in a product's code no remainder or \
            Euclidean quotient by a day, no rule of leap years, no table of the months' days and \
            no moment summed of its days and hours, but in the one declared place",
    verifies: &[],
    // A construction (decision 0279): jiff's calendar is the one way, and
    // no code bypasses it.
    class: Class::Construction,
    set: Set::Lint,
    // Whether a file is test code rests on the module that declares it, and
    // the declaration on the declared file: the tree's reach.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "Hinnant's days of 400 years in a product's function",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub fn era(days: i64) -> i64 {\n    days.div_euclid(146_097)\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "writes 146_097, the days of 400 years: a constant of a civil calendar written by hand; a date, the days between dates or since 1970, and a moment's date and",
            }]),
        },
        Breaker {
            name: "the days to 1970 in a test module's assertion and a proptest! body",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn epoch() {\n        \
                     assert_eq!(super::shift(0), 719468);\n    }\n    proptest! {\n        \
                     #[test]\n        fn any(x in 0..9_u8) { let _ = (x, 36_524 =>); }\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 5,
                    says: "writes 719468, the days from 0000-03-01 to 1970-01-01: a constant of a civil calendar written by hand; a date, the days between dates or since 1970, and a",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 9,
                    says: "writes 36_524, the days of a century: a constant of a civil calendar written by hand; a date, the days between dates or since 1970, and a moment's date and",
                },
            ]),
        },
        Breaker {
            name: "a moment's time of day by a remainder, and the days to 1970 in a fuzz target",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/clock.rs",
                    "pub fn clock(seconds: u64) -> u64 {\n    seconds % 86_400\n}\n",
                ),
                (
                    "fuzz/targets/check_alpha.rs",
                    "fn days(z: i64) -> i64 { z - 719_162 }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/clock.rs",
                    line: 2,
                    says: "takes the remainder or the quotient of a day of seconds by hand -- of a moment, its time of day or its day: Offset::UTC.to_datetime(moment) says both, by",
                },
                Expected {
                    path: "fuzz/targets/check_alpha.rs",
                    line: 1,
                    says: "writes 719_162, the days from 0001-01-01 to 1970-01-01: a constant of a civil calendar written by hand; a date, the days between dates or since 1970, and a",
                },
            ]),
        },
        Breaker {
            name: "a day as a product of literals, cast, by a method and by its path",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/build.rs",
                    "fn clock(seconds: i64) -> (i64, i64) {\n    \
                     (seconds.rem_euclid((24 * 60 * 60) as i64), i64::div_euclid(seconds, 86400))\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/build.rs",
                    line: 2,
                    says: "takes the remainder or the quotient of a day of seconds by hand -- of a moment, its time of day or its day: Offset::UTC.to_datetime(moment) says both, by",
                },
                Expected {
                    path: "crates/atomos-alpha/build.rs",
                    line: 2,
                    says: "takes the remainder or the quotient of a day of seconds by hand -- of a moment, its time of day or its day: Offset::UTC.to_datetime(moment) says both, by",
                },
            ]),
        },
        Breaker {
            name: "a day of a constant of the file, in milliseconds and as a float, and a %=, \
                   which a test's use of it leaves the product's",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "const DAY: i64 = 86_400_000;\nstruct Sun;\nimpl Sun {\n    \
                     const SECONDS: f64 = 86_400.0;\n    \
                     fn minutes(at: f64) -> f64 { at.rem_euclid(Self::SECONDS) / 60.0 }\n}\n\
                     pub fn day(mut at: i64) -> i64 {\n    at %= DAY;\n    \
                     format!(\"{}\", at.checked_div_euclid(DAY).is_some()).len() as i64\n}\n\
                     #[cfg(test)]\nmod tests {\n    use super::DAY;\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 5,
                    says: "takes the remainder or the quotient of a day of seconds by hand -- of a moment, its time of day or its day: Offset::UTC.to_datetime(moment) says both, by",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 8,
                    says: "takes the remainder or the quotient of a day of milliseconds by hand -- of a moment, its time of day or its day: Offset::UTC.to_datetime(moment) says both, by",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 9,
                    says: "takes the remainder or the quotient of a day of milliseconds by hand -- of a moment, its time of day or its day: Offset::UTC.to_datetime(moment) says both, by",
                },
            ]),
        },
        Breaker {
            name: "the declared place, writing no calendar",
            files: &[(DECLARED, "pub fn moment() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/moment.rs",
                line: 0,
                says: "is the one place declared to write a calendar of its own, and writes none: take the declaration out of the rule",
            }]),
        },
        Breaker {
            name: "the engine without the declared place",
            files: &[
                (ENGINE, "[package]\nname = \"atomos-engine\"\n"),
                ("crates/atomos-alpha/src/lib.rs", "pub fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/moment.rs",
                line: 0,
                says: "is the one place declared to write a calendar of its own, and is no file of the tree: take the declaration out of the rule",
            }]),
        },
        Breaker {
            name: "the rule of leap years by a remainder and a month table as an array",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/day.rs",
                    "pub fn start(year: u64, month: usize) -> u64 {\n    \
                     let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);\n    \
                     let lengths = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, \
                     30, 31];\n    lengths.iter().take(month).sum()\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/day.rs",
                    line: 2,
                    says: "tests a year by 4, 100 and 400, the Gregorian calendar's rule of leap years, by hand; whether a date is one, and the days of a month and a year, are jiff's,",
                },
                Expected {
                    path: "crates/atomos-alpha/src/day.rs",
                    line: 3,
                    says: "writes a table of the months' days by hand; whether a date is one, and the days of a month and a year, are jiff's, the one calendar (decision 0107):",
                },
            ]),
        },
        Breaker {
            name: "the rule of leap years by is_multiple_of, the short months' arm, the days \
                   before each month and a month table in vec!",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/time.rs",
                    "fn days_in(year: u16, month: u8) -> u8 {\n    match month {\n        \
                     2 if year.is_multiple_of(4) && !year.is_multiple_of(100) || \
                     u16::is_multiple_of(year, 400) => 29,\n        2 => 28,\n        \
                     11 | 4 | 9 | 6 => 30,\n        _ => 31,\n    }\n}\n\
                     const BEFORE: [u16; 3] = [0, 31, 59];\n\
                     pub fn table() -> Vec<u8> {\n    \
                     vec![31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/time.rs",
                    line: 3,
                    says: "tests a year by 4, 100 and 400, the Gregorian calendar's rule of leap years, by hand; whether a date is one, and the days of a month and a year, are jiff's,",
                },
                Expected {
                    path: "crates/atomos-alpha/src/time.rs",
                    line: 5,
                    says: "gives the months of 30 days theirs by hand; whether a date is one, and the days of a month and a year, are jiff's, the one calendar (decision 0107):",
                },
                Expected {
                    path: "crates/atomos-alpha/src/time.rs",
                    line: 9,
                    says: "writes a table of the months' days by hand; whether a date is one, and the days of a month and a year, are jiff's, the one calendar (decision 0107):",
                },
                Expected {
                    path: "crates/atomos-alpha/src/time.rs",
                    line: 11,
                    says: "writes a table of the months' days by hand; whether a date is one, and the days of a month and a year, are jiff's, the one calendar (decision 0107):",
                },
            ]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[
                (DECLARED, PERIOD),
                ("crates/atomos-alpha/src/lib.rs", "fn f( { 86_400 }"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 5: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
        Breaker {
            name: "a moment summed of its days and hours by hand, in seconds and milliseconds",
            files: &[
                (DECLARED, PERIOD),
                (
                    "crates/atomos-alpha/src/date.rs",
                    "pub fn moment(days: u64, hour: u64, minute: u64) -> u64 {\n    \
                     days * 86_400 + hour * 3600 + minute * 60\n}\n\
                     pub fn millis(days: i64, hours: i64) -> i64 { (hours * 3_600_000) + DAY * days }\n\
                     const DAY: i64 = 86_400_000;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/date.rs",
                    line: 2,
                    says: "adds days and hours of seconds by hand -- a moment of a date and a time of day: civil::DateTime of both, its duration_since 1970-01-01T00:00, is jiff's, the",
                },
                Expected {
                    path: "crates/atomos-alpha/src/date.rs",
                    line: 4,
                    says: "adds days and hours of milliseconds by hand -- a moment of a date and a time of day: civil::DateTime of both, its duration_since 1970-01-01T00:00, is jiff's,",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "durations, a test's counting oracle, data and the declared place",
        files: &[
            (DECLARED, PERIOD),
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! 146,097 days are 400 years.\n\
                 const WEEK: u64 = 7 * 86_400;\nconst MINUTES: u16 = 24 * 60;\n\
                 pub fn days(age: u64) -> u64 { age / 86_400 }\n\
                 pub fn hours(age: i64) -> i64 { age % 24 + age.rem_euclid(3_600) }\n\
                 pub fn wrapped(minute: u16) -> u16 { minute % MINUTES }\n\
                 #[cfg(test)]\nmod tests {\n    fn clock(seconds: u64) -> u64 { seconds % 86_400 }\n}\n\
                 struct Clock;\nimpl Clock {\n    #[cfg(test)]\n    \
                 fn of(seconds: i64) -> i64 { seconds.rem_euclid(86_400) }\n}\n\
                 const ORDER: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];\n\
                 pub fn hours(month: u8) -> u8 { match month { 1 | 2 => 30, 4 | 6 | 9 => 30, _ => 31 } }\n\
                 pub fn status(code: u16) -> bool { code % 4000 == 0 }\n",
            ),
            (
                "crates/atomos-alpha/tests/clock.rs",
                "fn clock(seconds: u64) -> u64 { seconds % 86_400 }\n\
                 fn leap(year: i64) -> bool { year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) }\n\
                 fn days(month: u8) -> u8 { match month { 4 | 6 | 9 | 11 => 30, _ => 31 } }\n",
            ),
            (
                "fuzz/targets/check_alpha.rs",
                "fn clock(seconds: u64) -> u64 { seconds % 86_400 }\n",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/rust/broken.rs",
                "fn days(z: i64) -> i64 { z / 146_097 }",
            ),
            ("crates/atomos-alpha/src/plain.rs", "fn f( {"),
            (
                "crates/atomos-alpha/src/ring.rs",
                "use crate::units::DAY;\n\
                 pub fn ring(slot: u32) -> bool { slot % 400 == 0 || slot.is_multiple_of(4) }\n\
                 pub fn left(at: u64) -> u64 { at % DAY }\n\
                 mod other {\n    const DAY: u64 = 86_400;\n}\n\
                 const SPAN: u64 = 7;\nmod again {\n    const SPAN: u64 = 86_400;\n}\n\
                 pub fn spans(at: u64) -> u64 { at % SPAN }\n\
                 #[cfg(test)]\nmod tests {\n    const WEEK: u64 = 86_400;\n}\n\
                 pub fn weeks(at: u64) -> u64 { at % WEEK }\n\
                 pub trait Clock {\n    #[cfg(test)]\n    \
                 fn of(seconds: u64) -> u64 { seconds % 86_400 }\n}\n",
            ),
            (
                "crates/atomos-alpha/src/sums.rs",
                "pub fn later(at: u64) -> u64 { at * 86_400 + (at - 1) }\n\
                 pub fn clock(hours: u64, minutes: u64) -> u64 { hours * 3600 + minutes * 60 + 7 }\n\
                 #[cfg(test)]\nmod tests {\n    \
                 fn at(days: u64, hours: u64) -> u64 { days * 86_400 + hours * 3600 }\n}\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{DECLARED, ENGINE, PERIOD, RULE};
    use crate::Tree;

    /// The places a case's findings are at: each finding's path, line and
    /// column.
    fn places(case: usize) -> Vec<(String, usize, usize)> {
        (RULE.check)(&RULE.breakers.all()[case].tree())
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column))
            .collect()
    }

    /// Verifies: REQ-CI-6209. Technique: partition. Oracle: specification.
    /// A count of days a calendar's arithmetic needs is said where it is
    /// written, with what it is and the way.
    #[test]
    fn a_count_of_days_is_said_at_its_literal_with_the_way() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/src/lib.rs:2:21: writes 146_097, the days of 400 years: a \
                 constant of a civil calendar written by hand; a date, the days between dates \
                 or since 1970, and a moment's date and time of day are jiff's, the one \
                 calendar (decision 0107): civil::Date, civil::DateTime, Offset::UTC.to_datetime \
                 (C-CALENDAR-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-6209. Technique: partition. Oracle: specification.
    /// Each mark of a breaker is found at its place: a literal inside a
    /// macro's expressions and its tokens, a remainder at its operator, a
    /// Euclidean quotient at its method or its path.
    #[test]
    fn each_mark_of_a_breaker_is_found_at_its_place() {
        let alpha = |path: &str, line: usize, column: usize| (path.to_owned(), line, column);
        assert_eq!(
            places(1),
            [
                alpha("crates/atomos-alpha/src/lib.rs", 5, 37),
                alpha("crates/atomos-alpha/src/lib.rs", 9, 44),
            ]
        );
        assert_eq!(
            places(2),
            [
                alpha("crates/atomos-alpha/src/clock.rs", 2, 13),
                alpha("fuzz/targets/check_alpha.rs", 1, 30),
            ]
        );
        assert_eq!(
            places(3),
            [
                alpha("crates/atomos-alpha/build.rs", 2, 14),
                alpha("crates/atomos-alpha/build.rs", 2, 54),
            ]
        );
        assert_eq!(
            places(4),
            [
                alpha("crates/atomos-alpha/src/lib.rs", 5, 37),
                alpha("crates/atomos-alpha/src/lib.rs", 8, 8),
                alpha("crates/atomos-alpha/src/lib.rs", 9, 22),
            ]
        );
        assert_eq!(
            places(7),
            [
                alpha("crates/atomos-alpha/src/day.rs", 2, 58),
                alpha("crates/atomos-alpha/src/day.rs", 3, 19),
            ]
        );
        assert_eq!(
            places(8),
            [
                alpha("crates/atomos-alpha/src/time.rs", 3, 74),
                alpha("crates/atomos-alpha/src/time.rs", 5, 9),
                alpha("crates/atomos-alpha/src/time.rs", 9, 26),
                alpha("crates/atomos-alpha/src/time.rs", 11, 5),
            ]
        );
    }

    /// Verifies: REQ-CI-6209, M3.376. Technique: partition. Oracle:
    /// specification. A moment summed by hand of its days and hours is
    /// found once, at the sum's last `+`, in the unit it is written in --
    /// the HTTP agent's reader of a date before it moved onto jiff.
    #[test]
    fn a_moment_summed_of_days_and_hours_is_found_once_in_its_unit() {
        let found: Vec<(usize, usize, String)> = (RULE.check)(&RULE.breakers.all()[10].tree())
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect();
        let places: Vec<(usize, usize)> = found
            .iter()
            .map(|(line, column, _)| (*line, *column))
            .collect();
        assert_eq!(places, [(2, 33), (4, 67)]);
        assert!(
            found[0]
                .2
                .starts_with("adds days and hours of seconds by hand"),
            "{found:?}"
        );
        assert!(
            found[1]
                .2
                .starts_with("adds days and hours of milliseconds by hand"),
            "{found:?}"
        );
        assert!(
            found[0].2.contains("duration_since 1970-01-01T00:00"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-6209. Technique: partition. Oracle: specification.
    /// The months' marks are said with what they are and jiff's way.
    #[test]
    fn a_month_s_mark_is_said_with_what_it_is() {
        let said: Vec<String> = (RULE.check)(&RULE.breakers.all()[8].tree())
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        assert!(
            said[0].starts_with("tests a year by 4, 100 and 400"),
            "{said:?}"
        );
        assert!(
            said[1].starts_with("gives the months of 30 days theirs"),
            "{said:?}"
        );
        assert!(
            said[2].starts_with("writes a table of the months' days"),
            "{said:?}"
        );
        assert!(
            said.iter().all(|one| one.ends_with("Date::days_in_month")),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-6209. Technique: partition. Oracle: specification.
    /// The unit a day is said in is the one it is written in.
    #[test]
    fn a_day_is_said_in_its_unit() {
        let said: Vec<String> = (RULE.check)(&RULE.breakers.all()[4].tree())
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        assert!(said[0].contains("a day of seconds"), "{said:?}");
        assert!(said[1].contains("a day of milliseconds"), "{said:?}");
        assert!(said[2].contains("a day of milliseconds"), "{said:?}");
    }

    /// Verifies: REQ-CI-6209. Technique: metamorphic. Oracle: invariant.
    /// The declared place is held both ways: a calendar there passes, and
    /// the same beside it is found; the place without one, or gone, is
    /// said at the place.
    #[test]
    fn the_declared_place_is_held_both_ways() {
        let beside = "crates/atomos-engine/src/stamp.rs";
        let mut tree = Tree::new();
        tree.insert(DECLARED, PERIOD);
        tree.insert(beside, PERIOD);
        let found: Vec<(String, usize)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line))
            .collect();
        assert_eq!(found, [(beside.to_owned(), 1)]);
        for (case, said) in [(5, "and writes none"), (6, "and is no file of the tree")] {
            let found = (RULE.check)(&RULE.breakers.all()[case].tree());
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!((found[0].path.as_str(), found[0].line), (DECLARED, 0));
            assert!(found[0].message.contains(said), "{found:?}");
        }
    }

    /// Verifies: REQ-CI-6209. Technique: partition. Oracle: specification.
    /// The declared place writes its calendar by its product's literals of
    /// a period: its tests' alone are none, and any other mark there is
    /// found as anywhere; a tree without the engine declares nothing.
    #[test]
    fn the_declared_place_is_judged_by_its_product() {
        let mut tree = Tree::new();
        tree.insert(
            DECLARED,
            "#[cfg(test)]\nmod tests {\n    const PERIOD: u64 = 146_097;\n}\n",
        );
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.contains("and writes none"), "{found:?}");
        let mut tree = Tree::new();
        tree.insert(
            DECLARED,
            format!("{PERIOD}pub fn clock(at: u64) -> u64 {{\n    at % 86_400\n}}\n"),
        );
        let found: Vec<(String, usize, usize)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column))
            .collect();
        assert_eq!(found, [(DECLARED.to_owned(), 3, 8)]);
        let mut tree = Tree::new();
        tree.insert("crates/atomos-alpha/src/lib.rs", "pub fn f() {}\n");
        let said = |tree: &Tree| -> Vec<String> {
            (RULE.check)(tree).iter().map(ToString::to_string).collect()
        };
        assert_eq!(said(&tree), Vec::<String>::new());
        tree.insert(ENGINE, "[package]\n");
        assert_eq!(said(&tree).len(), 1);
    }

    /// Verifies: REQ-CI-6209. Technique: fault-injection. Oracle:
    /// specification. A file the rule cannot read is said, never passed --
    /// the declared place too, once, as unread.
    #[test]
    fn a_file_it_cannot_read_is_said() {
        let found = (RULE.check)(&RULE.breakers.all()[9].tree());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "crates/atomos-alpha/src/lib.rs");
        let mut tree = Tree::new();
        tree.insert(DECLARED, "fn period( { 146_097 }");
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, DECLARED);
        assert!(
            found[0].message.starts_with("is no Rust the rule can read"),
            "{found:?}"
        );
    }
}
