// SPDX-License-Identifier: GPL-3.0-or-later

//! A workspace written as text: the worksheet, the Calculator's own
//! readable format (the owner's decision Q6 of 2026-12-20), and the file of
//! the windows the program keeps between runs, whose tabs are worksheets.
//!
//! Every line is an entry: a keyword, then its fields, separated by tabs; a
//! tab, line feed, carriage return or backslash inside a field is written
//! `\t`, `\n`, `\r` or `\\`, so that no field ends a line or a field. A
//! worksheet's entries, each at most once but the repeated ones, in any
//! order:
//!
//! | Entry | Fields |
//! |---|---|
//! | `view` | the view's word ([`View::word`]) |
//! | `keypad` | `shown` or `hidden` |
//! | `angle` | `radians`, `degrees` or `gradians` |
//! | `base` | 2, 8, 10 or 16 |
//! | `word-size` | 8, 16, 32 or 64 |
//! | `category` | the converter's category, by its identifier |
//! | `sources`, `targets` | the units the converter last converted from, and to, one of each category it was used in |
//! | `variable` (repeated) | the name, then `exact`, the precision in bits and the fraction `p/q`; or `float`, the precision and the real and imaginary parts in hexadecimal, as MPFR writes them to be read back exactly |
//! | `function` (repeated) | the name, the base, the parameters joined by `;`, the expression and the description |
//! | `calculation` (repeated) | the equation; its answer as shown; the form the answer is shown in ([`Form::word`]: `decimal`, `recurring-decimal`, `improper-fraction`, `mixed-number` or `continued-fraction`); `approximate` where the answer is marked "\u{2248}", its text not its value, else `exact`; and the exact value as the fraction `p/q` where the answer offers its fractions -- an exact rational that is no integer, within the display's digits -- else an empty field -- oldest first. A fraction's and a recurring decimal's form is never `approximate` and always has its value |
//!
//! An entry left out takes its default ([`Worksheet::default`]). The file
//! of kept windows starts with the line [`WINDOWS_HEADER`]; a `window`
//! entry -- the position of its selected tab -- begins each window, and a
//! `sheet` entry each of its tabs, whose worksheet entries follow. A
//! window's size and whether it was maximised are not kept here: the
//! compositor keeps every window's (decision 0361).
//!
//! The format carries no version (CONTRIBUTING §13a): before 1.0 it may
//! change, and a file of an older form is refused at its first line that
//! does not read. A file is read only where it is a regular file of at most
//! [`LARGEST_FILE`] bytes -- a pipe or a device in its place would block the
//! reader -- and written whole, readable by its owner alone and durable
//! before it takes the name ([`atomos_syscall_process::replacement::replace`]); a directory
//! missing is made for its owner alone, and one that exists is left as it
//! is.
//!
//! Upstream wrote a variable as `name=value` in nine-digit scientific
//! notation, which lost complex values, every digit past the fiftieth and
//! the exact fraction, and a function as `name(a;b)=expression@description`,
//! which an `=` or `@` in the description broke (the porting specification,
//! 13 #25); this format loses neither.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use atomos_multiprecision::{Complex, Float, Rational};
use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use super::scope::MOST_FUNCTIONS;
use super::view::View;
use super::{BASES, WORD_SIZES};
use crate::form::{Form, Shown};
use crate::functions::user::{Definition, is_name_valid};
use crate::history::Calculation;
use crate::number::{AngleUnit, EXACT_BITS, MAXIMUM_PRECISION, MINIMUM_PRECISION, Number};
use crate::variables::Variables;

/// The first line of the file of kept windows.
pub const WINDOWS_HEADER: &str = "atomos-calculator windows";

/// The largest file read or written, in bytes: 64 mebibytes. A variable
/// at the highest precision, 65,536 bits, is written in some 33 kilobytes,
/// so that the file holds about two thousand of them, or 256 tabs each
/// with a full history of long calculations; where the windows are larger
/// still, the oldest calculations are not written ([`write_windows`]).
pub const LARGEST_FILE: u64 = 64 << 20;

/// The most tabs a file of kept windows holds, in all its windows: each a
/// widget tree the program builds as it starts.
pub const MOST_TABS: usize = 256;

atomos_error::error! {
    /// A file of kept windows that could not be read or written. No text
    /// names the file by its path, which is below the person's home, nor
    /// writes a line of it, which may be a calculation the person typed: the
    /// journal holds neither (CONTRIBUTING §12d, REQ-SEC-250).
    #[derive(Debug)]
    pub enum Error {
        /// The file or its directory could not be read or written.
        #[error("the worksheets' file")]
        File {
            /// The file, kept for the program, never in the text.
            path: PathBuf,
            /// What went wrong.
            #[source]
            source: io::Error,
        },
        /// The file is a directory, a pipe or a device, which is not read.
        #[error("the worksheets' file is not a regular file")]
        Irregular,
        /// The file is larger than one is read.
        #[error("the worksheets' file is larger than {LARGEST_FILE} bytes")]
        TooLarge,
        /// The file is of another kind: its first line, said by its length
        /// alone.
        #[error("the first line, of {length} bytes, is not {WINDOWS_HEADER:?}")]
        Header {
            /// The first line's length, in bytes.
            length: usize,
        },
        /// A line is not an entry of the format, or not one where it stands.
        #[error("line {line} is no entry of the format here")]
        Entry {
            /// The line's number, from one.
            line: usize,
        },
        /// The windows to write hold more tabs than a file keeps.
        #[error("the windows hold {count} tabs, more than the {MOST_TABS} a file keeps")]
        TooManyTabs {
            /// How many tabs they hold together.
            count: usize,
        },
        /// A window to write is none a file keeps: no tab, or none at the
        /// position it says was selected.
        #[error("window {position} has no tab, or none selected")]
        Window {
            /// Its position among the windows, from zero.
            position: usize,
        },
    }
}

/// The converter's state: the category shown, and the unit last chosen on
/// each side in each category, by the units' identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    /// The category's identifier.
    pub category: String,
    /// The units converted from, one of each category chosen so far.
    pub sources: Vec<String>,
    /// The units converted to, one of each category chosen so far.
    pub targets: Vec<String>,
}

impl Default for Conversion {
    /// Angles, from degrees to radians, as upstream's settings start.
    fn default() -> Self {
        Self {
            category: "angle".to_owned(),
            sources: vec!["degree".to_owned()],
            targets: vec!["radian".to_owned()],
        }
    }
}

/// A workspace as data: what a worksheet says.
#[derive(Debug, Clone)]
pub struct Worksheet {
    /// The view shown.
    pub view: View,
    /// Whether the keys are shown below the display; hidden, the keyboard
    /// alone types.
    pub keypad: bool,
    /// The angle unit of trigonometry, the Scientific view's.
    pub angle: AngleUnit,
    /// The base the Programming view reads and writes numbers in.
    pub base: u32,
    /// The word size of the Programming view's bitwise operations, in bits.
    pub word_size: u32,
    /// The converter's state.
    pub conversion: Conversion,
    /// The variables.
    pub variables: Variables,
    /// The definitions of the functions, parsed or waiting.
    pub definitions: Vec<Definition>,
    /// The calculations, oldest first.
    pub calculations: Vec<Calculation>,
}

impl Default for Worksheet {
    /// An empty workspace in the Basic view with its keys, in degrees,
    /// decimal and 64-bit words: upstream's first start.
    fn default() -> Self {
        Self {
            view: View::default(),
            keypad: true,
            angle: AngleUnit::Degrees,
            base: 10,
            word_size: 64,
            conversion: Conversion::default(),
            variables: Variables::new(),
            definitions: Vec::new(),
            calculations: Vec::new(),
        }
    }
}

/// A window the program keeps between runs: its tabs.
#[derive(Debug, Clone)]
pub struct KeptWindow {
    /// The position of the tab that was selected.
    pub selected: usize,
    /// Its tabs' worksheets, in order; never none.
    pub sheets: Vec<Worksheet>,
}

/// The windows a running program knows its file of kept windows to hold.
/// A file not read yet is never written over: what it holds is not known,
/// and windows written in its place -- none, where the program was asked
/// to quit before any window opened -- would lose the windows it kept.
#[derive(Debug, Clone, Default)]
pub enum Known {
    /// The file is not read yet; nothing is written over it.
    #[default]
    Unread,
    /// The newest windows taken in this run: the file's as it was read --
    /// none where it could not be -- or ones written since.
    Taken(Vec<KeptWindow>),
}

impl Known {
    /// The windows known, where the file was read.
    #[must_use]
    pub fn windows(&self) -> Option<&[KeptWindow]> {
        match self {
            Self::Unread => None,
            Self::Taken(windows) => Some(windows),
        }
    }

    /// Takes `windows` as the newest to write, and answers them: none,
    /// and nothing taken, where the file is not read yet.
    pub fn take(&mut self, windows: Vec<KeptWindow>) -> Option<Vec<KeptWindow>> {
        match self {
            Self::Unread => None,
            Self::Taken(known) => {
                known.clone_from(&windows);
                Some(windows)
            }
        }
    }
}

impl Worksheet {
    /// The worksheet's entries, each line ended.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        let keypad = if self.keypad { "shown" } else { "hidden" };
        for (keyword, field) in [
            ("view", self.view.word()),
            ("keypad", keypad),
            ("angle", self.angle.word()),
        ] {
            line(&mut text, keyword, &[field]);
        }
        line(&mut text, "base", &[&self.base.to_string()]);
        line(&mut text, "word-size", &[&self.word_size.to_string()]);
        line(&mut text, "category", &[&self.conversion.category]);
        for (keyword, units) in [
            ("sources", &self.conversion.sources),
            ("targets", &self.conversion.targets),
        ] {
            let units: Vec<&str> = units.iter().map(String::as_str).collect();
            line(&mut text, keyword, &units);
        }
        for (name, value) in self.variables.iter() {
            let precision = value.precision().to_string();
            match value.exact() {
                Some(exact) => line(
                    &mut text,
                    "variable",
                    &[name, "exact", &precision, &exact.to_string()],
                ),
                None => line(
                    &mut text,
                    "variable",
                    &[
                        name,
                        "float",
                        &precision,
                        &value.real().to_hexadecimal(),
                        &value.imaginary().to_hexadecimal(),
                    ],
                ),
            }
        }
        for definition in &self.definitions {
            line(
                &mut text,
                "function",
                &[
                    &definition.name,
                    &definition.base.to_string(),
                    &definition.parameters.join(";"),
                    &definition.expression,
                    &definition.description,
                ],
            );
        }
        for calculation in &self.calculations {
            calculation_line(&mut text, calculation);
        }
        text
    }

    /// Takes one entry of a worksheet, at line `line`: its keyword, and
    /// the fields after it.
    fn take(
        &mut self,
        seen: &mut Vec<String>,
        line: usize,
        keyword: &str,
        rest: &[String],
    ) -> Result<(), Error> {
        let refused = Error::Entry { line };
        let single = !matches!(keyword, "variable" | "function" | "calculation");
        if single {
            if seen.iter().any(|taken| taken == keyword) {
                return Err(refused);
            }
            seen.push(keyword.to_owned());
        }
        match (keyword, rest) {
            ("view", [word]) => self.view = View::of_word(word).ok_or(refused)?,
            ("keypad", [shown]) => {
                self.keypad = match shown.as_str() {
                    "shown" => true,
                    "hidden" => false,
                    _ => return Err(refused),
                };
            }
            ("angle", [word]) => self.angle = angle_of(word).ok_or(refused)?,
            ("base", [base]) => self.base = one_of(base, &BASES).ok_or(refused)?,
            ("word-size", [size]) => self.word_size = one_of(size, &WORD_SIZES).ok_or(refused)?,
            ("category", [category]) => self.conversion.category.clone_from(category),
            ("sources", units) => self.conversion.sources = units.to_vec(),
            ("targets", units) => self.conversion.targets = units.to_vec(),
            ("variable", [name, value @ ..]) if is_variable_name(name) => {
                self.variables.set(name, number_of(value).ok_or(refused)?);
            }
            ("function", [name, base, parameters, expression, description])
                if is_function_name(name) && self.definitions.len() < MOST_FUNCTIONS =>
            {
                let parameters: Vec<String> = if parameters.is_empty() {
                    Vec::new()
                } else {
                    parameters.split(';').map(str::to_owned).collect()
                };
                if !parameters
                    .iter()
                    .all(|parameter| is_function_name(parameter))
                {
                    return Err(refused);
                }
                self.definitions.push(Definition {
                    name: name.clone(),
                    parameters,
                    expression: expression.clone(),
                    description: description.clone(),
                    base: base
                        .parse()
                        .ok()
                        .filter(|base| (2..=16).contains(base))
                        .ok_or(refused)?,
                });
            }
            ("calculation", [equation, answer, form, marker, value]) => {
                self.calculations
                    .push(calculation_of(equation, answer, form, marker, value).ok_or(refused)?);
            }
            _ => return Err(refused),
        }
        Ok(())
    }
}

/// The text of the file of kept windows, at most `largest` bytes long:
/// whole where it fits, else with the oldest calculations of every tab
/// left out -- each tab keeping its newest, as many as fit, the same number
/// in every tab that has as many -- and none where even without them the
/// text is longer.
fn windows_text_within(windows: &[KeptWindow], largest: usize) -> Option<String> {
    let whole = windows_text(windows);
    if whole.len() <= largest {
        return Some(whole);
    }
    // Each tab's calculations' lines, by their lengths, newest first.
    let lengths: Vec<Vec<usize>> = windows
        .iter()
        .flat_map(|window| &window.sheets)
        .map(|sheet| {
            sheet
                .calculations
                .iter()
                .rev()
                .map(|calculation| {
                    let mut text = String::new();
                    calculation_line(&mut text, calculation);
                    text.len()
                })
                .collect()
        })
        .collect();
    let bare = whole.len() - lengths.iter().flatten().sum::<usize>();
    let length = |kept: usize| {
        bare + lengths
            .iter()
            .map(|tab| tab.iter().take(kept).sum::<usize>())
            .sum::<usize>()
    };
    let most = lengths.iter().map(Vec::len).max().unwrap_or_default();
    let kept = (0..most).rev().find(|&kept| length(kept) <= largest)?;
    let shed: Vec<KeptWindow> = windows
        .iter()
        .map(|window| KeptWindow {
            sheets: window
                .sheets
                .iter()
                .map(|sheet| Worksheet {
                    calculations: sheet.calculations
                        [sheet.calculations.len().saturating_sub(kept)..]
                        .to_vec(),
                    ..sheet.clone()
                })
                .collect(),
            ..window.clone()
        })
        .collect();
    Some(windows_text(&shed))
}

/// Appends a calculation's entry.
fn calculation_line(text: &mut String, calculation: &Calculation) {
    let marker = if calculation.approximate {
        "approximate"
    } else {
        "exact"
    };
    let value = calculation
        .value
        .as_ref()
        .map_or_else(String::new, ToString::to_string);
    line(
        text,
        "calculation",
        &[
            &calculation.equation,
            &calculation.answer,
            calculation.form.word(),
            marker,
            &value,
        ],
    );
}

/// A calculation from its entry's fields: its form one a result is shown
/// in, its marker `exact` or `approximate`, its value a fraction or empty;
/// a fraction's and a recurring decimal's form exact and with its value,
/// as only such is written.
fn calculation_of(
    equation: &str,
    answer: &str,
    form: &str,
    marker: &str,
    value: &str,
) -> Option<Calculation> {
    let form = Form::of_word(form)?;
    let approximate = match marker {
        "exact" => false,
        "approximate" => true,
        _ => return None,
    };
    let value = if value.is_empty() {
        None
    } else {
        Some(Rational::read(value).ok()?)
    };
    if form.is_exact() && (approximate || value.is_none()) {
        return None;
    }
    Some(Calculation::new(
        equation,
        Shown {
            text: answer.to_owned(),
            form,
            approximate,
        },
        value,
    ))
}

/// The text of the file of kept windows.
#[must_use]
pub fn windows_text(windows: &[KeptWindow]) -> String {
    let mut text = format!("{WINDOWS_HEADER}\n");
    for window in windows {
        line(&mut text, "window", &[&window.selected.to_string()]);
        for sheet in &window.sheets {
            line(&mut text, "sheet", &[]);
            text.push_str(&sheet.text());
        }
    }
    text
}

/// Reads the text of a file of kept windows.
///
/// # Errors
///
/// The text is not of the format: its first line is another, or a line is
/// no entry where it stands -- a worksheet's entry before any `sheet`, a
/// `sheet` before any `window` or past [`MOST_TABS`], a window without a
/// sheet or whose selected tab it does not have, a value out of its range,
/// a name no variable or function may have, an entry said twice, a
/// function past [`MOST_FUNCTIONS`] in a sheet.
pub fn read_windows_text(text: &str) -> Result<Vec<KeptWindow>, Error> {
    // Lines end at a line feed alone, as the writer ends them: `lines`
    // would take a carriage return before it for part of the end.
    let mut lines = text.split_terminator('\n');
    let first = lines.next().unwrap_or_default();
    if first != WINDOWS_HEADER {
        return Err(Error::Header {
            length: first.len(),
        });
    }
    let mut windows: Vec<KeptWindow> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut opened = 1;
    let mut tabs = 0;
    for (index, written) in lines.enumerate() {
        let line = index + 2;
        let refused = Error::Entry { line };
        let fields: Vec<String> = written
            .split('\t')
            .map(unescaped)
            .collect::<Option<_>>()
            .ok_or(Error::Entry { line })?;
        match fields.first().map(String::as_str) {
            Some("window") => {
                complete(windows.last(), opened)?;
                windows.push(window_of(&fields[1..]).ok_or(refused)?);
                opened = line;
            }
            Some("sheet") if fields.len() == 1 => {
                tabs += 1;
                windows
                    .last_mut()
                    .filter(|_| tabs <= MOST_TABS)
                    .ok_or(refused)?
                    .sheets
                    .push(Worksheet::default());
                seen.clear();
            }
            _ => {
                let sheet = windows
                    .last_mut()
                    .and_then(|window| window.sheets.last_mut())
                    .ok_or(refused)?;
                // A line holds one field at least, as `split` makes one of
                // none.
                let (keyword, rest) = fields.split_first().ok_or(Error::Entry { line })?;
                sheet.take(&mut seen, line, keyword, rest)?;
            }
        }
    }
    complete(windows.last(), opened)?;
    Ok(windows)
}

/// Checks that a window read, which began at line `line`, has a tab, and
/// the one it says was selected.
fn complete(window: Option<&KeptWindow>, line: usize) -> Result<(), Error> {
    match window {
        Some(window) if window.selected >= window.sheets.len() => Err(Error::Entry { line }),
        _ => Ok(()),
    }
}

/// A `window` entry's fields: its selected tab; its tabs to come.
fn window_of(fields: &[String]) -> Option<KeptWindow> {
    let [selected] = fields else {
        return None;
    };
    Some(KeptWindow {
        selected: selected.parse().ok()?,
        sheets: Vec::new(),
    })
}

/// Writes the windows to a file, replacing it: where their text is larger
/// than [`LARGEST_FILE`], without the oldest calculations of each tab, as
/// many as it takes.
///
/// # Errors
///
/// The windows are none [`read_windows`] reads back -- more than
/// [`MOST_TABS`] tabs, or a window without a tab or without the one
/// selected -- or are
/// larger than [`LARGEST_FILE`] even without their calculations, the
/// directory could not be made, or the file not written; the file is left
/// as it was.
pub fn write_windows(path: &Path, windows: &[KeptWindow]) -> Result<(), Error> {
    check_windows(windows)?;
    let largest = usize::try_from(LARGEST_FILE).unwrap_or(usize::MAX);
    let text = windows_text_within(windows, largest).ok_or(Error::TooLarge)?;
    let failed = |source: io::Error| Error::File {
        path: path.to_owned(),
        source,
    };
    let directory = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(failed)?;
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(failed)
}

/// Holds windows to what a file of kept windows can say, so that no write
/// leaves a file the next start sets aside whole.
fn check_windows(windows: &[KeptWindow]) -> Result<(), Error> {
    let count = windows.iter().map(|window| window.sheets.len()).sum();
    if count > MOST_TABS {
        return Err(Error::TooManyTabs { count });
    }
    match windows
        .iter()
        .position(|window| window.selected >= window.sheets.len())
    {
        Some(position) => Err(Error::Window { position }),
        None => Ok(()),
    }
}

/// Reads the windows of a file; a file that does not exist keeps none.
///
/// # Errors
///
/// The file could not be read, or is not of the format.
pub fn read_windows(path: &Path) -> Result<Vec<KeptWindow>, Error> {
    match read_text(path)? {
        Some(text) => read_windows_text(&text),
        None => Ok(Vec::new()),
    }
}

/// Appends one entry, its fields escaped, its line ended.
fn line(text: &mut String, keyword: &str, fields: &[&str]) {
    text.push_str(keyword);
    for field in fields {
        text.push('\t');
        text.push_str(&escaped(field));
    }
    text.push('\n');
}

/// Whether a name may be a variable's: written, with no space and no
/// control character in it.
fn is_variable_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|letter| letter.is_whitespace() || letter.is_control())
}

/// Whether a name may be a function's or a parameter's: letters alone.
fn is_function_name(name: &str) -> bool {
    !name.is_empty() && is_name_valid(name)
}

/// The angle unit a word names.
fn angle_of(word: &str) -> Option<AngleUnit> {
    [AngleUnit::Radians, AngleUnit::Degrees, AngleUnit::Gradians]
        .into_iter()
        .find(|unit| unit.word() == word)
}

/// A number written in decimal that is one of `allowed`.
fn one_of(written: &str, allowed: &[u32]) -> Option<u32> {
    written
        .parse()
        .ok()
        .filter(|number| allowed.contains(number))
}

/// The longest text of an exact fraction the writer writes: one of at
/// most [`EXACT_BITS`] bits, numerator and denominator together, has at
/// most `EXACT_BITS * log10(2)` digits and one more for each part, a sign
/// and a slash -- 1,262,617 characters.
fn longest_exact_text() -> usize {
    usize::try_from(u64::from(EXACT_BITS) * 30_103 / 100_000 + 4).unwrap_or(usize::MAX)
}

/// An exact fraction's text as the writer writes it: no longer than
/// [`longest_exact_text`], which is checked before GMP reads a digit, and
/// of at most [`EXACT_BITS`] bits; a longer one is no line the writer
/// wrote, and is refused.
fn exact_of(text: &str) -> Option<Rational> {
    if text.len() > longest_exact_text() {
        return None;
    }
    let fraction = Rational::read(text).ok()?;
    let bits = fraction
        .numerator()
        .significant_bits()
        .saturating_add(fraction.denominator().significant_bits());
    (bits <= u64::from(EXACT_BITS)).then_some(fraction)
}

/// A variable's value from its fields after the name.
fn number_of(fields: &[String]) -> Option<Number> {
    match fields {
        [kind, precision, fraction] if kind == "exact" => Some(Number::of_rational(
            precision_of(precision)?,
            exact_of(fraction)?,
        )),
        [kind, precision, real, imaginary] if kind == "float" => {
            let precision = precision_of(precision)?;
            let real = Float::read(real, precision).ok()?;
            let imaginary = Float::read(imaginary, precision).ok()?;
            (real.is_finite() && imaginary.is_finite()).then(|| {
                Number::of_complex(Complex::with_rounded_parts(precision, &real, &imaginary))
            })
        }
        _ => None,
    }
}

/// A precision in bits, within the bounds a number is made at.
fn precision_of(written: &str) -> Option<u32> {
    written
        .parse()
        .ok()
        .filter(|precision| (MINIMUM_PRECISION..=MAXIMUM_PRECISION).contains(precision))
}

/// A field with its tabs, line feeds, carriage returns and backslashes
/// escaped: none of them is written as it is, so that no field ends a line
/// or a field, or reads back otherwise.
fn escaped(field: &str) -> String {
    let mut text = String::with_capacity(field.len());
    for character in field.chars() {
        match character {
            '\\' => text.push_str("\\\\"),
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            _ => text.push(character),
        }
    }
    text
}

/// A field as written before it was escaped, if it is escaped rightly.
fn unescaped(field: &str) -> Option<String> {
    let mut text = String::with_capacity(field.len());
    let mut characters = field.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            text.push(character);
            continue;
        }
        match characters.next()? {
            '\\' => text.push('\\'),
            't' => text.push('\t'),
            'n' => text.push('\n'),
            'r' => text.push('\r'),
            _ => return None,
        }
    }
    Some(text)
}

/// A file's text, or nothing where it does not exist: a regular file of at
/// most [`LARGEST_FILE`] bytes, the bound checked again as it is read
/// through the one bounded read (`atomos_syscall_process::bounded`).
fn read_text(path: &Path) -> Result<Option<String>, Error> {
    let failed = |source: io::Error| Error::File {
        path: path.to_owned(),
        source,
    };
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(failed(source)),
    };
    if !metadata.is_file() {
        return Err(Error::Irregular);
    }
    let text = bounded::read_file_text(path, LARGEST_FILE).map_err(|error| match error {
        bounded::Unreadable::Read(bounded::Error::Longer { .. }) => Error::TooLarge,
        error => failed(error.into()),
    })?;
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::{KeptWindow, Worksheet, windows_text, windows_text_within};
    use crate::form::Shown;
    use crate::history::Calculation;

    /// A window of tabs with these many calculations each, numbered from
    /// the oldest.
    fn window_of(calculations: &[usize]) -> KeptWindow {
        KeptWindow {
            selected: 0,
            sheets: calculations
                .iter()
                .map(|&count| Worksheet {
                    calculations: (0..count)
                        .map(|number| {
                            Calculation::new(
                                format!("{number}"),
                                Shown {
                                    text: "x".repeat(85),
                                    ..Shown::default()
                                },
                                None,
                            )
                        })
                        .collect(),
                    ..Worksheet::default()
                })
                .collect(),
        }
    }

    /// The equations of each tab's calculations a text holds.
    fn equations_in(text: &str) -> Vec<Vec<String>> {
        super::read_windows_text(text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .iter()
            .flat_map(|window| &window.sheets)
            .map(|sheet| {
                sheet
                    .calculations
                    .iter()
                    .map(|calculation| calculation.equation.clone())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn windows_that_fit_are_written_whole() {
        let windows = [window_of(&[3, 1])];
        let whole = windows_text(&windows);
        assert_eq!(
            windows_text_within(&windows, whole.len()).as_deref(),
            Some(whole.as_str())
        );
    }

    #[test]
    fn the_oldest_calculations_of_every_tab_are_left_out_until_the_text_fits() {
        let windows = [window_of(&[5, 2, 0])];
        let whole = windows_text(&windows);
        // Each calculation's line is 115 bytes: 300 fewer leave room for
        // four of the seven, the newest two of each tab, and not for five.
        let text = windows_text_within(&windows, whole.len() - 300)
            .unwrap_or_else(|| panic!("the windows fit without calculations"));
        assert!(text.len() <= whole.len() - 300);
        assert_eq!(
            equations_in(&text),
            [
                vec!["3".to_owned(), "4".to_owned()],
                vec!["0".to_owned(), "1".to_owned()],
                vec![]
            ]
        );
        let bare = windows_text(&[window_of(&[0, 0, 0])]);
        let none = windows_text_within(&windows, bare.len())
            .unwrap_or_else(|| panic!("the windows fit without calculations"));
        assert_eq!(equations_in(&none), [Vec::<String>::new(), vec![], vec![]]);
        assert_eq!(windows_text_within(&windows, bare.len() - 1), None);
    }
}
