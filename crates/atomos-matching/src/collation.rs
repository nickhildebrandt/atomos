// SPDX-License-Identifier: Apache-2.0

//! The one order of names (decision 0205, amended 2026-12-25 and
//! 2026-12-28): the order every list of the desktop that orders names puts
//! them in -- Files' views, the Image Viewer's pictures of a folder, the
//! dock, the System Monitor's columns, the greeter's people and the rest
//! decision 0205 names -- so that `file2` comes before `file10` and
//! `\u{E9}` stands beside `e` in each. A list of files adds one rule of
//! GNOME Files' own: a name that begins with `.` or `#` comes after every
//! other ([`compare_file_names`]), so that the Image Viewer walks a folder
//! in the order Files shows it. A name has one key, made once where a
//! list compares it often: [`collation_key`], or [`file_collation_key`]
//! in a list of files, a text whose order as bytes is the order of the
//! names.
//!
//! The order is the one GLib's documentation gives for its filename
//! collation (`g_utf8_collate_key_for_filename`), which Files' views have:
//! a run of digits is a number, compared by its value, and a full stop
//! comes before every other character, so that `event.c` and `event.h`
//! stand together before `eventgenerator.c`. This crate is Apache-2.0 and
//! the desktop's ports GPL (decision 0103), so the order is this crate's
//! own work, built on its folding: GLib's order and GNOME Files' names
//! sorted last are written anew from how they are described and how they
//! behave, and no code of GLib, of GNOME Files or of Files' former port
//! was taken.
//!
//! The written name, in canonical order (NFD), is folded character by
//! character ([`folded`](crate::folded)), and each character the folding
//! makes is a *unit* of the name: a full stop, a digit, or a letter --
//! any other character. The stacking marks the folding removes stay with
//! the unit they follow -- those before any unit apart, ahead of all, and
//! those of a number's leading zeros with its first digit after them --,
//! and a character the folding drops -- a soft hyphen -- is no unit at
//! all. So a full-width `\u{FF11}` is a digit, and `\u{2026}` three full
//! stops. Two names are then weighed at four levels, a later
//! level only where every earlier one found them alike (the levels of the
//! Unicode Collation Algorithm, UTS #10 §1.1):
//!
//! 1. **Letters**: the name as a sequence of parts -- a full stop, a
//!    number, a text -- compared part by part. A name that has ended comes
//!    first, then a full stop, then a number, then a text; numbers by
//!    their value, texts by their folded letters in the order of their
//!    code points.
//! 2. **Accents**: unit by unit, the marks on each, in canonical order; a
//!    unit without marks first.
//! 3. **Case**: unit by unit, whether the written character that made it
//!    is upper case -- a title-case or caseless one is not --, the lower
//!    case first.
//! 4. **Leading zeros**: number by number, fewer first (`file1` before
//!    `file01`).
//!
//! Where all four agree, the bytes decide ([`compare_names`]), so that the
//! order is total. Two names that fold alike are alike at the first
//! level: only names alike there too -- the same letters and numbers,
//! their leading zeros aside -- can sort between them, never one of other
//! letters.
//!
//! What GLib does otherwise: it compares the text between the numbers by
//! the C library's collation of the person's language, and all of one
//! text's levels before the next part, so that an accent in `\u{E9}.a`
//! outweighs the letters after it; here the letters come first across the
//! whole name, and their order is the same in every language.

use std::cmp::Ordering;

use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::canonical_combining_class;

use crate::folding::{folded_character, marked_character};

/// How two names stand in the one order of names: as their collation keys
/// compare as bytes ([`collation_key`]). Equal only for equal names. The
/// first level is compared as the two names are folded, without a key,
/// which decides most comparisons a list makes; the keys are made only
/// where it does not.
#[must_use]
pub fn compare_names(one: &str, other: &str) -> Ordering {
    match compare_letters(one, other) {
        Ordering::Equal => collation_key(one).cmp(&collation_key(other)),
        decided => decided,
    }
}

/// How two file names stand in a list of files: a name that begins with
/// `.` or `#` -- a hidden file, an editor's file of unsaved work -- after
/// every other, as GNOME Files sorts them; then as [`compare_names`] has
/// it. Files' views and the Image Viewer's pictures of a folder are in
/// this order; a sort that compares a name often makes its key once
/// ([`file_collation_key`]) and compares the keys as bytes.
#[must_use]
pub fn compare_file_names(one: &str, other: &str) -> Ordering {
    sorted_last(one)
        .cmp(&sorted_last(other))
        .then_with(|| compare_names(one, other))
}

/// Whether a list of files puts `name` after every name that is not.
fn sorted_last(name: &str) -> bool {
    name.starts_with(['.', '#'])
}

/// A text whose order as bytes is the one order of names: two names'
/// keys compare, byte by byte, as [`compare_names`] compares the names --
/// a collation key, as GLib's `g_utf8_collate_key_for_filename` gives one
/// for its order. Made once for each item, it lets a sorter that compares
/// texts by their bytes -- `gtk::StringSorter` without a collation --
/// keep the one order while comparing no more than bytes, and it is the
/// one key of a name the crate makes.
///
/// The key writes the four levels one after another and then the name,
/// each ended by a character below every one a level holds: the parts,
/// each a tag and its letters or its value's length and digits; the marks
/// of each unit; the case of each; the leading zeros of each number. A
/// character of the name or of its folding below those that end the
/// levels is written escaped, so that the key holds no NUL and orders
/// them as their code points.
#[must_use]
pub fn collation_key(name: &str) -> String {
    key(None, name)
}

/// The collation key of a name in a list of files: one character that
/// puts a name beginning with `.` or `#` after every other, then the
/// name's [`collation_key`]. Two keys compare as bytes as
/// [`compare_file_names`] compares the names, so that a sort of files
/// holds this key alone for each name, made once.
#[must_use]
pub fn file_collation_key(name: &str) -> String {
    key(Some(if sorted_last(name) { LAST } else { SHOWN }), name)
}

/// The key of `name`, after `first` where there is one.
fn key(first: Option<char>, name: &str) -> String {
    let mut reader = Reader::new(first, name.len());
    // In canonical order first, so that marks a character's folding makes
    // a unit of -- the iota subscript, a nukta -- stand where they stand in
    // every name canonically equivalent to it.
    for written in Written::of(name) {
        let upper = written.is_uppercase();
        marked_character(written, &mut |made, stacking| {
            if stacking {
                reader.mark(made);
            } else {
                reader.unit(made, upper);
            }
        });
    }
    reader.key(name)
}

/// What ends a level of a collation key: below everything a level holds.
const END: char = '\u{1}';
/// What ends a unit's marks in a collation key, above [`END`].
const UNIT_END: char = '\u{2}';
/// A full stop's tag, a number's and a text's in a collation key, in the
/// order of the kinds of part, above [`END`].
const STOP: char = '\u{2}';
/// See [`STOP`].
const NUMBER: char = '\u{3}';
/// See [`STOP`].
const TEXT: char = '\u{4}';
/// What comes before an escaped character in a collation key: above the
/// tags, below every character written as it is.
const ESCAPE: char = '\u{5}';
/// What a character below U+0006 is written as after [`ESCAPE`], in the
/// order of the characters: none of them is a NUL.
const ESCAPED: [char; 6] = ['\u{10}', '\u{11}', '\u{12}', '\u{13}', '\u{14}', '\u{15}'];
/// What a file collation key starts with for a name a list of files shows
/// among the rest.
const SHOWN: char = '\u{1}';
/// What a file collation key starts with for a name that begins with `.`
/// or `#`, which a list of files shows after the rest: above [`SHOWN`].
const LAST: char = '\u{2}';

/// A name's key while it is read: the first level written as its parts
/// come, and the second and third as each unit is read whole -- the
/// marks that follow a unit belong to it until the next unit comes.
struct Reader {
    /// The key so far: what comes before it, then the parts read.
    written: String,
    /// Whether the last part written is a text, which a letter goes on.
    in_text: bool,
    /// Whether a unit is open -- the last one read that is no digit, or
    /// before the first unit the place of the marks before any -- whose
    /// marks may still come.
    open: bool,
    /// The open unit's case; none for the place before the first unit.
    open_upper: Option<bool>,
    /// The open unit's marks.
    open_marks: Vec<char>,
    /// The second level of the units read whole: each one's marks, ended.
    marks: String,
    /// The third level of the units read whole.
    upper: String,
    /// The fourth level so far: each number's count of leading zeros.
    zeros: String,
    /// The digits of the number being read: each digit, its case and the
    /// marks after it.
    digits: Vec<(char, bool, Vec<char>)>,
}

impl Reader {
    /// A reader of a name of `length` bytes, its key after `first` where
    /// there is one.
    fn new(first: Option<char>, length: usize) -> Self {
        let mut written = String::with_capacity(length + 16);
        written.extend(first);
        Self {
            written,
            in_text: false,
            open: true,
            open_upper: None,
            open_marks: Vec::new(),
            marks: String::with_capacity(length + 1),
            upper: String::with_capacity(length),
            zeros: String::new(),
            digits: Vec::new(),
        }
    }

    /// Takes the unit `made` of a character written upper case or not.
    fn unit(&mut self, made: char, upper: bool) {
        if made.is_ascii_digit() {
            // The unit before is whole: the marks after this digit are its.
            self.close();
            self.digits.push((made, upper, Vec::new()));
            return;
        }
        // A number before ends here.
        self.number();
        self.close();
        if made == '.' {
            self.written.push(STOP);
            self.in_text = false;
        } else {
            if !self.in_text {
                self.written.push(TEXT);
                self.in_text = true;
            }
            push_escaped(&mut self.written, made);
        }
        self.open = true;
        self.open_upper = Some(upper);
    }

    /// Takes a stacking mark: the last unit's, or one before any.
    fn mark(&mut self, mark: char) {
        match self.digits.last_mut() {
            Some((_, _, marks)) => marks.push(mark),
            None => self.open_marks.push(mark),
        }
    }

    /// Writes the open unit, if one is, to the second and third levels.
    fn close(&mut self) {
        if std::mem::take(&mut self.open) {
            let upper = self.open_upper.take();
            write_unit(
                &mut self.marks,
                &mut self.upper,
                &mut self.open_marks,
                upper,
            );
            self.open_marks.clear();
        }
    }

    /// Ends the number being read, if one is: its value written as a
    /// part -- its count of digits, then its digits --, its leading zeros
    /// counted and their units' marks given to its first digit that stays.
    fn number(&mut self) {
        if self.digits.is_empty() {
            return;
        }
        let zeros = self
            .digits
            .iter()
            .take(self.digits.len() - 1)
            .take_while(|(digit, _, _)| *digit == '0')
            .count();
        self.written.push(NUMBER);
        push_count(&mut self.written, self.digits.len() - zeros);
        let mut held: Vec<char> = Vec::new();
        for (index, (digit, upper, marks)) in self.digits.iter_mut().enumerate() {
            if index < zeros {
                held.append(marks);
                continue;
            }
            if index == zeros {
                held.append(marks);
                std::mem::swap(&mut held, marks);
            }
            self.written.push(*digit);
            write_unit(&mut self.marks, &mut self.upper, marks, Some(*upper));
        }
        self.digits.clear();
        push_count(&mut self.zeros, zeros);
        self.in_text = false;
    }

    /// The key read of `name`: the parts, then each unit's marks, its case,
    /// the numbers' leading zeros and the name, each level ended -- the
    /// key no longer than it is.
    fn key(mut self, name: &str) -> String {
        self.number();
        self.close();
        let escaped = name
            .chars()
            .filter(|&character| needs_escape(character))
            .count();
        let mut written = self.written;
        written.reserve_exact(
            self.marks.len() + self.upper.len() + self.zeros.len() + name.len() + escaped + 4,
        );
        written.push(END);
        written.push_str(&self.marks);
        written.push(END);
        written.push_str(&self.upper);
        written.push(END);
        written.push_str(&self.zeros);
        written.push(END);
        for character in name.chars() {
            push_escaped(&mut written, character);
        }
        written
    }
}

/// Writes a unit read whole to the second and third levels: its `marks`,
/// in canonical order, then the end of a unit's marks; and its case, where
/// it has one -- the place before the first unit has none.
fn write_unit(
    marks_level: &mut String,
    upper_level: &mut String,
    marks: &mut [char],
    upper: Option<bool>,
) {
    // Marks of other classes, written in either order, are one sequence
    // (canonical ordering, The Unicode Standard 3.11): a stable sort by
    // class.
    marks.sort_by_key(|&mark| canonical_combining_class(mark));
    for &mark in marks.iter() {
        push_escaped(marks_level, mark);
    }
    marks_level.push(UNIT_END);
    if let Some(upper) = upper {
        upper_level.push(if upper { '1' } else { '0' });
    }
}

/// Whether `character` is written escaped in a collation key.
fn needs_escape(character: char) -> bool {
    u32::from(character) < 6
}

/// Writes `character` to a collation key: escaped where it is below
/// U+0006, which the key's structure takes, as it is otherwise.
fn push_escaped(written: &mut String, character: char) {
    match usize::try_from(u32::from(character))
        .ok()
        .and_then(|code| ESCAPED.get(code))
    {
        Some(&escaped) => {
            written.push(ESCAPE);
            written.push(escaped);
        }
        None => written.push(character),
    }
}

/// Writes `count` to a collation key so that a greater count is greater
/// as bytes: its number of decimal digits as one character, then the
/// digits.
fn push_count(written: &mut String, count: usize) {
    let digits = count.to_string();
    let length = u8::try_from(digits.len()).unwrap_or(u8::MAX);
    written.push(char::from(b'@'.saturating_add(length)));
    written.push_str(&digits);
}

/// The most characters the folding makes of one character: U+FDFA, the
/// Arabic ligature of a blessing, decomposes into 18.
const LONGEST_FOLDING: usize = 18;

/// The units of a name's first level as it is folded: each character the
/// folding keeps, one written character at a time, without allocating.
struct Units<'a> {
    /// The written characters not yet folded, in canonical order.
    written: Written<'a>,
    /// The folding of the last character folded.
    made: [char; LONGEST_FOLDING],
    /// How many characters `made` holds.
    length: usize,
    /// The next of them.
    next: usize,
}

impl<'a> Units<'a> {
    /// The units of `name`.
    fn of(name: &'a str) -> Self {
        Self {
            written: Written::of(name),
            made: ['\0'; LONGEST_FOLDING],
            length: 0,
            next: 0,
        }
    }

    /// The next unit, left to be taken.
    fn peek(&mut self) -> Option<char> {
        while self.next == self.length {
            let written = self.written.next()?;
            self.length = 0;
            self.next = 0;
            folded_character(written, &mut |made| {
                hold(&mut self.made, &mut self.length, made);
            });
        }
        self.made.get(self.next).copied()
    }

    /// Takes the unit [`Self::peek`] gave.
    fn take(&mut self) {
        self.next += 1;
    }

    /// Takes the zeros a number starts with: whether it took any.
    fn skip_zeros(&mut self) -> bool {
        let mut taken = false;
        while self.peek() == Some('0') {
            self.take();
            taken = true;
        }
        taken
    }
}

/// Holds `unit` in `made` after the `length` characters it holds, where
/// there is room -- there always is, no character's folding being longer
/// than [`LONGEST_FOLDING`], and a unit past it is dropped rather than
/// written out of bounds.
fn hold(made: &mut [char], length: &mut usize, unit: char) {
    if let Some(slot) = made.get_mut(*length) {
        *slot = unit;
        *length += 1;
    }
}

/// The digits of a number's value, taken from its units: those after its
/// leading zeros, or a zero where it was zeros alone.
struct Digits<'u, 'a> {
    /// The name's units, at the number's first digit after its zeros.
    units: &'u mut Units<'a>,
    /// Whether the number was zeros alone, its one digit not yet given.
    zero: bool,
}

impl<'u, 'a> Digits<'u, 'a> {
    /// The digits of the value of the number `units` are at.
    fn of(units: &'u mut Units<'a>) -> Self {
        let zero = units.skip_zeros() && !units.peek().is_some_and(|unit| unit.is_ascii_digit());
        Self { units, zero }
    }
}

impl Iterator for Digits<'_, '_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        if std::mem::take(&mut self.zero) {
            return Some('0');
        }
        let digit = self.units.peek().filter(char::is_ascii_digit)?;
        self.units.take();
        Some(digit)
    }
}

/// A name's characters in canonical order (NFD), as a key reads them: a
/// name of ASCII alone is in it as written.
enum Written<'a> {
    /// A name of ASCII alone.
    Ascii(std::str::Chars<'a>),
    /// Any other name, decomposed as it is read.
    Decomposed(unicode_normalization::Decompositions<std::str::Chars<'a>>),
}

impl<'a> Written<'a> {
    /// The characters of `name`.
    fn of(name: &'a str) -> Self {
        if name.is_ascii() {
            Self::Ascii(name.chars())
        } else {
            Self::Decomposed(name.nfd())
        }
    }
}

impl Iterator for Written<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        match self {
            Self::Ascii(characters) => characters.next(),
            Self::Decomposed(characters) => characters.next(),
        }
    }
}

/// What a unit is at the first level, in the order of the kinds of part
/// it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    /// A full stop.
    Stop,
    /// A digit.
    Digit,
    /// A letter: any other character.
    Letter,
}

impl Kind {
    /// The kind of `unit`.
    const fn of(unit: char) -> Self {
        match unit {
            '.' => Self::Stop,
            '0'..='9' => Self::Digit,
            _ => Self::Letter,
        }
    }
}

/// How the first levels of two names stand -- their parts, as their
/// collation keys order them -- read as the names are folded.
fn compare_letters(one: &str, other: &str) -> Ordering {
    let (mut one, mut other) = (Units::of(one), Units::of(other));
    loop {
        let (Some(first), Some(second)) = (one.peek(), other.peek()) else {
            return one.peek().is_some().cmp(&other.peek().is_some());
        };
        let (first_kind, second_kind) = (Kind::of(first), Kind::of(second));
        // Kinds that differ decide: where both were in one text, the one
        // whose text has ended comes first, as a letter is the last kind.
        let decided = if first_kind != second_kind {
            first_kind.cmp(&second_kind)
        } else if first_kind == Kind::Digit {
            compare_numbers(&mut one, &mut other)
        } else {
            one.take();
            other.take();
            first.cmp(&second)
        };
        if decided != Ordering::Equal {
            return decided;
        }
    }
}

/// How the numbers that start both `one` and `other` stand by their
/// values, each taken whole: the one of more digits, past its leading
/// zeros, is the greater; of as many, the first digit that differs.
fn compare_numbers(one: &mut Units<'_>, other: &mut Units<'_>) -> Ordering {
    let (mut one, mut other) = (Digits::of(one), Digits::of(other));
    let mut first_difference = Ordering::Equal;
    loop {
        match (one.next(), other.next()) {
            (Some(first), Some(second)) => {
                first_difference = first_difference.then(first.cmp(&second));
            }
            (first, second) => {
                return first
                    .is_some()
                    .cmp(&second.is_some())
                    .then(first_difference);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::prelude::{prop_assert_eq, proptest};
    use proptest::sample::select;

    use super::{
        END, LONGEST_FOLDING, NUMBER, STOP, TEXT, UNIT_END, collation_key, compare_letters, hold,
        push_count,
    };
    use crate::folded;

    /// The five fields of `name`'s collation key: its parts, its marks,
    /// its case, its leading zeros and the name.
    fn levels(name: &str) -> Vec<String> {
        collation_key(name).split(END).map(str::to_owned).collect()
    }

    /// The marks of each unit, the marks before the first unit first.
    fn marks(name: &str) -> Vec<String> {
        levels(name)[1]
            .split_terminator(UNIT_END)
            .map(str::to_owned)
            .collect()
    }

    /// A text part of `letters`, as the first level writes it.
    fn text(letters: &str) -> String {
        format!("{TEXT}{letters}")
    }

    /// A number part of the value `digits`, as the first level writes it.
    fn number(digits: &str) -> String {
        let mut written = NUMBER.to_string();
        push_count(&mut written, digits.len());
        written.push_str(digits);
        written
    }

    /// Each count of `zeros`, as the fourth level writes them.
    fn zeros(zeros: &[usize]) -> String {
        let mut written = String::new();
        for &count in zeros {
            push_count(&mut written, count);
        }
        written
    }

    /// Verifies: R23.4. Technique: partition. Oracle: specification (a
    /// unit is a character the folding makes -- a full stop, a digit, a
    /// letter --, a mark stays with the unit before it, a dropped
    /// character is none).
    #[test]
    fn a_name_is_read_by_the_characters_its_folding_makes() {
        let name = "Ab12.\u{FF13}\u{301}x\u{AD}\u{2026}\u{BD}";
        let stop = STOP.to_string();
        let levels = levels(name);
        assert_eq!(levels.len(), 5);
        assert_eq!(
            levels[0],
            [
                text("ab"),
                number("12"),
                stop.clone(),
                number("3"),
                text("x"),
                stop.clone(),
                stop.clone(),
                stop,
                number("1"),
                text("\u{2044}"),
                number("2"),
            ]
            .concat()
        );
        assert_eq!(levels[2], "1000000000000");
        assert_eq!(levels[3], zeros(&[0, 0, 0, 0]));
        assert_eq!(levels[4], name);
        let marks = marks(name);
        assert_eq!(marks.len(), 14);
        for (at, marks) in marks.iter().enumerate() {
            let expected = if at == 6 { "\u{301}" } else { "" };
            assert_eq!(marks, expected, "{at}");
        }
    }

    /// Verifies: R23.4. Technique: boundary. Oracle: specification (a
    /// number's leading zeros are its fourth level and their marks its
    /// first digit's; zero alone is one digit).
    #[test]
    fn a_number_keeps_its_value_and_its_zeros_apart() {
        let name = "a0\u{301}07b0";
        assert_eq!(
            levels(name)[0],
            [text("a"), number("7"), text("b"), number("0")].concat()
        );
        assert_eq!(levels(name)[3], zeros(&[2, 0]));
        assert_eq!(marks(name), ["", "", "\u{301}", "", ""]);
        assert_eq!(levels("000")[3], zeros(&[2]));
        assert_eq!(levels("000")[0], number("0"));
        // A value of any length: its count of digits first.
        let long = format!("x{}", "9".repeat(123));
        assert_eq!(
            levels(&long)[0],
            [text("x"), number(&"9".repeat(123))].concat()
        );
        assert!(levels(&long)[0] < levels(&format!("x1{}", "0".repeat(123)))[0]);
    }

    /// Verifies: R23.4. Technique: partition. Oracle: specification
    /// (marks before any unit are the second level's first entry; marks
    /// of two classes in either order are one sequence).
    #[test]
    fn marks_before_any_unit_and_in_either_order_are_read_alike() {
        assert_eq!(levels("\u{301}7")[0], number("7"));
        assert_eq!(marks("\u{301}7"), ["\u{301}", ""]);
        assert_eq!(levels("")[0], "");
        assert_eq!(
            levels("e\u{316}\u{300}x")[..4],
            levels("e\u{300}\u{316}x")[..4]
        );
    }

    /// Verifies: R23.4. Technique: boundary. Oracle: specification (the
    /// first level read as the names are folded: a number of zeros alone
    /// is a zero, a text that ends first comes first, then a full stop, a
    /// number, a text).
    #[test]
    fn the_first_level_is_compared_as_the_names_are_folded() {
        for (one, other, expected) in [
            ("00a", "0a", Ordering::Equal),
            ("a00", "a0", Ordering::Equal),
            ("a0", "a1", Ordering::Less),
            ("a10", "a9", Ordering::Greater),
            ("a010", "a9", Ordering::Greater),
            ("a", "a.", Ordering::Less),
            ("a.", "a1", Ordering::Less),
            ("a1", "ab", Ordering::Less),
            ("ab.", "abc", Ordering::Less),
            ("abc", "ab1", Ordering::Greater),
            ("\u{C9}T\u{C9}", "ete", Ordering::Equal),
            ("\u{AD}x", "x", Ordering::Equal),
            ("\u{FF11}\u{FF10}", "9", Ordering::Greater),
            ("", "", Ordering::Equal),
        ] {
            assert_eq!(compare_letters(one, other), expected, "{one:?} {other:?}");
            assert_eq!(
                compare_letters(other, one),
                expected.reverse(),
                "{other:?} {one:?}"
            );
        }
    }

    /// Verifies: R23.4. Technique: boundary. Oracle: specification (the
    /// Unicode Character Database: U+FDFA's compatibility decomposition is
    /// the longest folding of one character).
    #[test]
    fn every_character_s_folding_fits_the_units_buffer() {
        let longest = (0..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .map(|character| folded(&character.to_string()).chars().count())
            .max();
        assert_eq!(longest, Some(LONGEST_FOLDING));
        assert_eq!(folded("\u{FDFA}").chars().count(), LONGEST_FOLDING);
    }

    /// Verifies: R23.4. Technique: boundary, the buffer's last slot and
    /// one past it. Oracle: specification (a unit is held while there is
    /// room, and one past it is dropped).
    #[test]
    fn the_units_buffer_holds_units_while_there_is_room() {
        let mut made = ['a'; LONGEST_FOLDING];
        let mut length = LONGEST_FOLDING - 1;
        hold(&mut made, &mut length, 'z');
        assert_eq!((made.last().copied(), length), (Some('z'), LONGEST_FOLDING));
        hold(&mut made, &mut length, 'y');
        assert_eq!(length, LONGEST_FOLDING);
        assert!(!made.contains(&'y'));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R23.4. Technique: property. Oracle: invariant (the
        /// first level read as the names are folded orders as the keys'
        /// first level does).
        #[test]
        fn the_first_level_read_as_folded_is_the_keys(
            one in proptest::collection::vec(select(UNITS), 0..10),
            other in proptest::collection::vec(select(UNITS), 0..10),
        ) {
            let (one, other) = (one.concat(), other.concat());
            prop_assert_eq!(
                compare_letters(&one, &other),
                levels(&one)[0].cmp(&levels(&other)[0])
            );
        }
    }

    /// The pieces of the names the property is drawn from: letters, digits
    /// and full stops written every way the folding reads them.
    const UNITS: &[&str] = &[
        "a", "A", "b", "0", "1", "9", "00", ".", " ", "\u{E9}", "e\u{301}", "\u{301}", "\u{FB01}",
        "\u{DF}", "\u{AD}", "\u{FF10}", "\u{FF11}", "\u{2026}", "\u{BD}", "\u{2469}", "\u{2488}",
        "\u{FF0E}", "\u{FDFA}", "\u{93F}", "\u{345}", "\u{93C}", "\u{951}", "\u{3B1}",
    ];
}
