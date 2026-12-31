// SPDX-License-Identifier: Apache-2.0

//! A message with what fills it: the desktop's one translatable text
//! ([`Text`]), made by [`tr!`](crate::tr) from a message declared with
//! the names of its values ([`Typed`]), and filled in the reader's language
//! by a domain ([`crate::translation::Domain`]) or in English by its
//! `Display`.
//!
//! A message keeps GNOME's text and its `printf` placeholders (`%s`, `%d`,
//! `%1$s`), so that every translation upstream's catalogues hold applies
//! (rulebook R9.2): a placeholder of another syntax would be a new message
//! in every catalogue. The names are the Rust side's alone: a declaration
//! says which name fills the English message's first placeholder, which
//! its second, and `tr!` takes the values by name, so that a value
//! missing, one the declaration does not name, one given twice, or one of
//! the wrong type is a compile error -- not a placeholder left as written
//! in a language nobody of the team reads:
//!
//! ```
//! use atomos_gettext::text::Typed;
//! use atomos_gettext::{Message, tr};
//!
//! const DELETED: Typed<2> = Typed::laid_out(
//!     Message::counted("Deleted %s and %d other file", "Deleted %s and %d other files"),
//!     ["file", "count"],
//! );
//! let text = tr!(DELETED, file = "notes.txt", count = 3_u64);
//! assert_eq!(text.count, Some(3));
//! ```
//!
//! A value the declaration names, missing:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::text::Typed;
//! use atomos_gettext::{Message, tr};
//!
//! const OPENED: Typed<1> = Typed::laid_out(Message::new("Opened %s"), ["file"]);
//! let text = tr!(OPENED);
//! ```
//!
//! A value it does not name:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::text::Typed;
//! use atomos_gettext::{Message, tr};
//!
//! const OPENED: Typed<1> = Typed::laid_out(Message::new("Opened %s"), ["file"]);
//! let text = tr!(OPENED, file = "a", folder = "b");
//! ```
//!
//! A plural message without its count:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::text::Typed;
//! use atomos_gettext::{Message, tr};
//!
//! const FILES: Typed<0> = Typed::laid_out(Message::counted("A file", "Files"), []);
//! let text = tr!(FILES);
//! ```
//!
//! A count that is no number:
//!
//! ```compile_fail,E0277
//! use atomos_gettext::text::Typed;
//! use atomos_gettext::{Message, tr};
//!
//! const FILES: Typed<1> =
//!     Typed::laid_out(Message::counted("%d file", "%d files"), ["count"]);
//! let text = tr!(FILES, count = "three");
//! ```
//!
//! A declaration that names fewer values than its message has placeholders
//! -- a placeholder the program would never fill:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::Message;
//! use atomos_gettext::text::Typed;
//!
//! const MOVED: Typed<1> = Typed::laid_out(Message::new("Moved %s to %s"), ["file"]);
//! let message = MOVED.message;
//! ```
//!
//! A count given to a placeholder of text -- the declaration's names in
//! another order than the message's placeholders:
//!
//! ```compile_fail,E0080
//! use atomos_gettext::Message;
//! use atomos_gettext::text::Typed;
//!
//! const IN: Typed<2> = Typed::laid_out(
//!     Message::counted("%d file in %s", "%d files in %s"),
//!     ["folder", "count"],
//! );
//! let message = IN.message;
//! ```
//!
//! The count is the value named `count`, a `u64`: it chooses a plural
//! message's form, by the catalogue's rule, and fills the placeholder the
//! declaration gives its name to with its decimal digits, as `printf`'s
//! `%d` writes it. Every other value is text, written in the reader's
//! numbers and words already, or a text of its own, translated first.
//!
//! **Where the text goes ([`Medium`])** is the declaration's: a text the
//! user interface library lays out has each value set between Unicode's
//! first strong isolate and its pop (U+2068, U+2069), where UAX 9 resolves
//! them, so that a Latin file name keeps its order inside Arabic text; a
//! text for the journal or a terminal is filled without them, since
//! atomos-terminal-text escapes them as the bidirectional controls they
//! are -- decided where the message is declared, never by a filter on what
//! was filled.

use std::fmt;

use crate::Message;

/// Where a text is shown, which decides whether its values are isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Medium {
    /// Laid out by the user interface library, which resolves Unicode's
    /// bidirectional isolates (UAX 9): each value is set between FSI and
    /// PDI.
    LaidOut,
    /// Written to the journal or a terminal, which shows an isolate as the
    /// control it is: values are filled as they are.
    Plain,
}

/// A message declared with the names of its values: the `k`th name fills
/// the English message's `k`th placeholder (`%s`, or `%k$s`), and
/// [`tr!`](crate::tr) takes the values by these names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Typed<const N: usize> {
    /// The message.
    pub message: Message,
    /// The names of its values, in the order of its English placeholders.
    pub names: [&'static str; N],
    /// Where it is shown.
    pub medium: Medium,
}

impl<const N: usize> Typed<N> {
    /// `message`, laid out by the user interface library, its values named
    /// `names`.
    #[must_use]
    ///
    /// # Panics
    ///
    /// In a constant, at compile time, where the message's English forms
    /// have another number of placeholders than `names` ([`placeholders`]),
    /// where the value named [`COUNT`] fills a placeholder of no whole
    /// number (`%s`, `%.1f`), or where the message has no plural and a
    /// value is named [`COUNT`] all the same.
    pub const fn laid_out(message: Message, names: [&'static str; N]) -> Self {
        checked(message, &names);
        Self {
            message,
            names,
            medium: Medium::LaidOut,
        }
    }

    /// `message`, written to the journal or a terminal, its values named
    /// `names`.
    #[must_use]
    ///
    /// # Panics
    ///
    /// As [`Typed::laid_out`].
    pub const fn plain(message: Message, names: [&'static str; N]) -> Self {
        checked(message, &names);
        Self {
            message,
            names,
            medium: Medium::Plain,
        }
    }

    /// The text of the message with `given`, each value by its name: the
    /// count, where one is named [`COUNT`], and the values in the order of
    /// the declaration's names. [`tr!`](crate::tr) holds `given` to the
    /// names before it calls this.
    #[must_use]
    pub fn text(&self, given: &[(&str, Given)]) -> Text {
        let count = given.iter().find_map(|(_, given)| match given {
            Given::Count(count) => Some(*count),
            Given::Value(_) => None,
        });
        let arguments = self
            .names
            .iter()
            .filter_map(|name| {
                given
                    .iter()
                    .find(|(given, _)| given == name)
                    .map(|(_, given)| match given {
                        Given::Count(count) => Value::Written(count.to_string()),
                        Given::Value(value) => value.clone(),
                    })
            })
            .collect();
        Text {
            message: self.message,
            count,
            arguments,
            medium: self.medium,
        }
    }
}

/// The name of the value that is a plural message's count.
pub const COUNT: &str = "count";

/// A value given to [`tr!`](crate::tr), by its name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Given {
    /// The count, [`COUNT`]'s.
    Count(u64),
    /// Any other value.
    Value(Value),
}

/// A value that fills a placeholder.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    /// Text written already: a name, or a number in the reader's numbers.
    Written(String),
    /// A text of its own, translated before it fills the placeholder.
    Text(Text),
}

/// What may be given as a value: a `u64` as the count (`COUNTED` true),
/// text or a [`Text`] as any other.
pub trait Argument<const COUNTED: bool> {
    /// The value given.
    fn given(self) -> Given;
}

impl Argument<true> for u64 {
    fn given(self) -> Given {
        Given::Count(self)
    }
}

impl Argument<false> for &str {
    fn given(self) -> Given {
        Given::Value(Value::Written(self.to_owned()))
    }
}

impl Argument<false> for String {
    fn given(self) -> Given {
        Given::Value(Value::Written(self))
    }
}

impl Argument<false> for &String {
    fn given(self) -> Given {
        Given::Value(Value::Written(self.clone()))
    }
}

impl Argument<false> for Text {
    fn given(self) -> Given {
        Given::Value(Value::Text(self))
    }
}

/// `value` given under a name that is the count's where `COUNTED`: what
/// [`tr!`](crate::tr) calls, so that the type of each value is held to its
/// name's by the compiler.
#[must_use]
pub fn argument<const COUNTED: bool, A: Argument<COUNTED>>(value: A) -> Given {
    value.given()
}

/// How many values `message`'s English forms take: the most either form's
/// placeholders take ([`placeholders`]) -- a singular form may leave out
/// the count its plural says.
const fn declared(message: Message) -> usize {
    let singular = placeholders(message.identifier);
    match message.plural {
        Some(plural) if placeholders(plural) > singular => placeholders(plural),
        _ => singular,
    }
}

/// How many values `text`'s `printf` placeholders take, read as
/// [`crate::filled`] reads them: the most of the placeholders counted in
/// order and the highest position `N$` named. `%%` is none, and so is a
/// placeholder the filler leaves as written -- a position or width it
/// cannot read, a width without the `0` flag, a conversion other than `s`,
/// `d`, `i`, `u` or `f`.
#[must_use]
pub const fn placeholders(text: &str) -> usize {
    let bytes = text.as_bytes();
    let (mut at, mut counted, mut highest) = (0, 0, 0);
    while at < bytes.len() {
        if bytes[at] != b'%' {
            at += 1;
            continue;
        }
        at += 1;
        if at < bytes.len() && bytes[at] == b'%' {
            at += 1;
            continue;
        }
        if let Some((position, end)) = placeholder(bytes, at) {
            match position {
                Some(position) if position > highest => highest = position,
                Some(_) => {}
                None => counted += 1,
            }
            at = end;
        }
    }
    if highest > counted { highest } else { counted }
}

/// The placeholder after the `%` before `start`, as the filler reads it:
/// the position it names, if it names one, and where it ends; none where
/// the filler leaves it as written.
const fn placeholder(bytes: &[u8], start: usize) -> Option<(Option<usize>, usize)> {
    let (digits, named) = number(bytes, start);
    let mut at = start;
    let mut position = None;
    if digits > 0
        && start + digits < bytes.len()
        && bytes[start + digits] == b'$'
        && let Some(named) = named
    {
        // Position 0 names no value; the filler leaves it as written.
        if named == 0 {
            return None;
        }
        position = Some(named);
        at = start + digits + 1;
    }
    let (mut flagged, mut zeros) = (false, false);
    while at < bytes.len() && matches!(bytes[at], b'\'' | b'I' | b'0') {
        flagged = true;
        zeros |= bytes[at] == b'0';
        at += 1;
    }
    let (width_digits, width) = number(bytes, at);
    if width_digits > 0 {
        match width {
            Some(width) if zeros && width <= crate::filling::WIDEST => {}
            _ => return None,
        }
    }
    at += width_digits;
    let mut precision = 0;
    if at < bytes.len() && bytes[at] == b'.' {
        precision = 1 + number(bytes, at + 1).0;
    }
    at += precision;
    if at >= bytes.len() {
        return None;
    }
    let read = match bytes[at] {
        b'd' | b'i' | b'u' => precision == 0,
        b's' => precision == 0 && !flagged,
        b'f' => precision > 0 && !flagged && width_digits == 0,
        _ => false,
    };
    if read { Some((position, at + 1)) } else { None }
}

/// How many ASCII digits `bytes` holds from `start`, and the number they
/// write where it is one of the platform's.
const fn number(bytes: &[u8], start: usize) -> (usize, Option<usize>) {
    let (mut digits, mut number) = (0, Some(0_usize));
    while start + digits < bytes.len() && bytes[start + digits].is_ascii_digit() {
        let digit = (bytes[start + digits] - b'0') as usize;
        number = match number {
            Some(number) => match number.checked_mul(10) {
                Some(tens) => tens.checked_add(digit),
                None => None,
            },
            None => None,
        };
        digits += 1;
    }
    (digits, number)
}

/// Holds a declaration to its message, in a constant: a name for each
/// value its English forms take ([`declared`]), and the count, where one is
/// named, only in a plural message, and given to a placeholder of a whole
/// number in both its forms -- so that no declaration compiles whose every
/// `tr!` would not.
const fn checked(message: Message, names: &[&str]) {
    assert!(
        declared(message) == names.len(),
        "a message's declaration names a value for each of its placeholders"
    );
    let mut index = 0;
    while index < names.len() {
        if same(names[index], COUNT) {
            let Some(plural) = message.plural else {
                panic!(
                    "a value named count is a plural message's count: this message has no plural"
                );
            };
            assert!(
                numbered(message.identifier, index + 1) && numbered(plural, index + 1),
                "a message's count fills a placeholder of a whole number: %d, %i or %u"
            );
        }
        index += 1;
    }
}

/// Whether every placeholder of `text` that takes the `value`th value (from
/// one) converts a whole number (`d`, `i`, `u`) -- true where none takes
/// it, as a singular form may leave out its count.
const fn numbered(text: &str, value: usize) -> bool {
    let bytes = text.as_bytes();
    let (mut at, mut counted) = (0, 0);
    while at < bytes.len() {
        if bytes[at] != b'%' {
            at += 1;
            continue;
        }
        at += 1;
        if at < bytes.len() && bytes[at] == b'%' {
            at += 1;
            continue;
        }
        if let Some((position, end)) = placeholder(bytes, at) {
            if position.is_none() {
                counted += 1;
            }
            let taken = if let Some(position) = position {
                position
            } else {
                counted
            };
            if taken == value && !matches!(bytes[end - 1], b'd' | b'i' | b'u') {
                return false;
            }
            at = end;
        }
    }
    true
}

/// Whether `left` and `right` are the same name, in a constant.
const fn same(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut at = 0;
    while at < left.len() {
        if left[at] != right[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether `name` is the count's, [`COUNT`].
#[must_use]
pub const fn counts(name: &str) -> bool {
    same(name, COUNT)
}

/// Whether `names` holds `name`.
const fn holds(names: &[&str], name: &str) -> bool {
    let mut at = 0;
    while at < names.len() {
        if same(names[at], name) {
            return true;
        }
        at += 1;
    }
    false
}

/// That the names `given` to [`tr!`](crate::tr) are the declaration's:
/// each of `declared` given, nothing else but the count, none twice, and
/// the count given exactly where the message is `plural`. Evaluated in a
/// constant, where a breach stops the build.
///
/// # Panics
///
/// In the constant, at compile time, naming the breach.
pub const fn held(declared: &[&str], plural: bool, given: &[&str]) {
    let mut at = 0;
    while at < declared.len() {
        assert!(
            holds(given, declared[at]),
            "a value the message's declaration names is not given"
        );
        at += 1;
    }
    let mut at = 0;
    let mut counted = false;
    while at < given.len() {
        let name = given[at];
        assert!(!holds(given.split_at(at).0, name), "a value is given twice");
        if counts(name) {
            counted = true;
        } else {
            assert!(
                holds(declared, name),
                "a value is given that the message's declaration does not name"
            );
        }
        at += 1;
    }
    assert!(
        counted == plural,
        "a plural message is given its count, and no other message is"
    );
}

/// A message to show, with what fills it: the desktop's one translatable
/// text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The count that chooses a plural message's form (`ngettext`'s `n`).
    pub count: Option<u64>,
    /// The values of its placeholders, in the order of its English ones.
    pub arguments: Vec<Value>,
    /// Where it is shown.
    pub medium: Medium,
}

impl Text {
    /// `message`, laid out, with nothing to fill.
    #[must_use]
    pub const fn of(message: Message) -> Self {
        Self {
            message,
            count: None,
            arguments: Vec::new(),
            medium: Medium::LaidOut,
        }
    }

    /// The text filled: its message as `lookup` gives it for its count,
    /// each value that is a text filled the same way first, and the values
    /// isolated where it is laid out. Where the text goes is the outermost
    /// text's to say: a text written to a terminal holds no isolate, not in
    /// a text it was given either (norms-r14 point 4).
    #[must_use]
    pub fn filled(&self, lookup: &dyn Fn(&Message, Option<u64>) -> String) -> String {
        self.filled_as(lookup, self.medium)
    }

    /// [`Text::filled`], every value, nested ones too, filled for `medium`.
    fn filled_as(
        &self,
        lookup: &dyn Fn(&Message, Option<u64>) -> String,
        medium: Medium,
    ) -> String {
        let template = lookup(&self.message, self.count);
        let values: Vec<String> = self
            .arguments
            .iter()
            .map(|value| match value {
                Value::Written(written) => written.clone(),
                Value::Text(text) => text.filled_as(lookup, medium),
            })
            .collect();
        crate::filling::fill(&template, &values, medium == Medium::LaidOut)
    }
}

impl fmt::Display for Text {
    /// The English original filled, as a translation is: what a test, or a
    /// person without a catalogue, reads.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .write_str(&self.filled(&|message: &Message, count| message.english(count).to_owned()))
    }
}

/// The [`Text`] of a message declared as a [`Typed`], with its values by
/// name: `tr!(DELETED, file = name, count = n)`. Each name the declaration
/// gives is given once, with the count, a `u64` named `count`, exactly
/// where the message is a plural one; a value is text, a `String` or a
/// [`Text`] of its own. Anything else does not compile.
#[macro_export]
macro_rules! tr {
    ($declared:path $(, $name:ident = $value:expr)* $(,)?) => {{
        const _: () = $crate::text::held(
            &$declared.names,
            $declared.message.plural.is_some(),
            &[$(stringify!($name)),*],
        );
        $declared.text(&[$((
            stringify!($name),
            $crate::text::argument::<{ $crate::text::counts(stringify!($name)) }, _>($value),
        )),*])
    }};
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Given, Medium, Text, Typed, Value, held, same};
    use crate::Message;

    const FOLDER: Typed<0> = Typed::laid_out(Message::new("Folder"), []);

    const IN: Typed<1> = Typed::plain(Message::new("In %s"), ["place"]);

    const PLACE: Typed<1> = Typed::laid_out(Message::new("folder %s"), ["name"]);

    const LOGGED: Typed<1> = Typed::plain(Message::new("Moved to %s"), ["place"]);

    const NAMED: Typed<1> = Typed::plain(Message::new("folder %s"), ["name"]);

    const SHOWN: Typed<1> = Typed::laid_out(Message::new("Moved to %s"), ["place"]);

    const DELETED: Typed<2> = Typed::laid_out(
        Message::counted(
            "Deleted %s and %d other file",
            "Deleted %s and %d other files",
        ),
        ["file", "count"],
    );

    /// Verifies: R9.2. Technique: equivalence partitioning -- values given
    /// in the declaration's order and in another, a count that fills its
    /// placeholder, a nested text. Oracle: the declaration's order.
    #[test]
    fn values_given_by_name_fill_the_placeholders_their_names_are_declared_for() {
        let text = crate::tr!(DELETED, count = 3_u64, file = "notes.txt");
        assert_eq!(
            text,
            Text {
                message: DELETED.message,
                count: Some(3),
                arguments: vec![
                    Value::Written("notes.txt".to_owned()),
                    Value::Written("3".to_owned())
                ],
                medium: Medium::LaidOut,
            }
        );
        assert_eq!(
            text.to_string(),
            "Deleted \u{2068}notes.txt\u{2069} and \u{2068}3\u{2069} other files"
        );
        let nested = crate::tr!(IN, place = crate::tr!(FOLDER));
        assert_eq!(nested.to_string(), "In Folder");
        let owned = String::from("a");
        assert_eq!(crate::tr!(IN, place = &owned).to_string(), "In a");
        assert_eq!(crate::tr!(IN, place = owned).to_string(), "In a");
    }

    /// Verifies: R9.2. Technique: decision table -- each breach `tr!`'s
    /// constant refuses, called here at run time. Oracle: the rules of
    /// `held`.
    #[test]
    fn the_names_given_are_held_to_the_declaration() {
        held(&["file"], false, &["file"]);
        held(&["file", "count"], true, &["count", "file"]);
        held(&[], true, &["count"]);
        let refused =
            |declared: &'static [&'static str], plural, given: &'static [&'static str]| {
                std::panic::catch_unwind(|| held(declared, plural, given)).is_err()
            };
        assert!(refused(&["file"], false, &[]));
        assert!(refused(&["file"], false, &["file", "folder"]));
        assert!(refused(&["file"], false, &["file", "file"]));
        assert!(refused(&[], true, &[]));
        assert!(refused(&[], false, &["count"]));
        assert!(same("count", "count"));
        assert!(!same("count", "counts"));
        assert!(!same("cut", "cot"));
    }

    /// Verifies: R9.2. Technique: equivalence partitioning -- each form of
    /// placeholder `filled` reads and the ones it leaves as written. Oracle:
    /// the filler's grammar.
    #[test]
    fn a_message_s_placeholders_are_counted_as_the_filler_reads_them() {
        let rows: [(&str, usize); 15] = [
            ("Open", 0),
            ("100%%", 0),
            ("%s and %d", 2),
            ("%2$s before %1$s", 2),
            ("%1$s, again %1$s", 1),
            ("%u:%02u.%02u", 3),
            ("%'d files, %Id", 2),
            ("Feels like %.0f", 1),
            ("%3$s", 3),
            ("a lone %", 0),
            // A width without the `0` flag is printf's, which the filler
            // leaves as written; `%x` is no conversion of a message's.
            ("%2u and %x", 0),
            // A position past the platform's numbers, and position 0, name
            // no value; the filler leaves both as written.
            ("%123456789012345678901$s", 0),
            ("%1234567890123456789012345$s", 0),
            ("%0$s", 0),
            ("%40u, %032u, %033u", 1),
        ];
        for (text, count) in rows {
            assert_eq!(super::placeholders(text), count, "{text}");
        }
        assert_eq!(super::declared(Message::counted("A file", "%d files")), 1);
        assert_eq!(super::declared(Message::counted("%d file", "files")), 1);
        let refused = std::panic::catch_unwind(|| Typed::plain(Message::new("%s"), []));
        assert!(refused.is_err());
    }

    /// Verifies: R9.2. Technique: decision table -- the count on each
    /// conversion, by order and by position, in either form, and a
    /// singular that leaves it out. Oracle: `printf`'s conversions of a
    /// whole number.
    #[test]
    fn a_count_fills_a_placeholder_of_a_whole_number_alone() {
        let rows: [(&str, usize, bool); 11] = [
            ("%d file in %s", 1, true),
            ("%d file in %s", 2, false),
            ("%s: %u", 2, true),
            ("%2$i of %1$s", 2, true),
            ("%2$s of %1$d", 2, false),
            ("Feels like %.0f", 1, false),
            ("A file", 1, true),
            ("%'d and %Id", 2, true),
            ("%1$s, %1$d", 1, false),
            // `%%` and a `%` the filler leaves as written take no value.
            ("100%% and %d", 1, true),
            ("a lone % and %s", 1, false),
        ];
        for (text, value, wanted) in rows {
            assert_eq!(super::numbered(text, value), wanted, "{text} {value}");
        }
        // A singular that leaves out its count names the folder's place.
        let taken = Typed::plain(
            Message::counted("A file in %2$s", "%d files in %s"),
            ["count", "folder"],
        );
        assert_eq!(taken.names, ["count", "folder"]);
        let refused = |message: Message, names: [&'static str; 2]| {
            std::panic::catch_unwind(|| Typed::laid_out(message, names)).is_err()
        };
        assert!(refused(
            Message::counted("%d file in %s", "%d files in %s"),
            ["folder", "count"]
        ));
        assert!(refused(
            Message::counted("%d file in %s", "%s files in %s"),
            ["count", "folder"]
        ));
        assert!(refused(Message::new("%s in %s"), ["count", "folder"]));
        // A message without a plural takes no count: `tr!` of it would
        // refuse every count given, and the declaration is refused first.
        assert!(refused(Message::new("%d items in %s"), ["count", "folder"]));
        let one = std::panic::catch_unwind(|| Typed::plain(Message::new("%d items"), ["count"]));
        assert!(one.is_err());
        assert!(refused(
            Message::counted("A file in %s", "%d files in %s"),
            ["count", "folder"]
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R9.2. Technique: property -- any text of placeholders'
        /// pieces. Oracle: the filler itself: the values counted are the
        /// ones it takes, so one more is never taken and one fewer leaves a
        /// placeholder as written.
        #[test]
        fn the_values_counted_are_the_ones_the_filler_takes(
            text in "[%$0-9'I.sdiufx a]{0,24}",
        ) {
            let count = super::placeholders(&text);
            prop_assume!(count <= 64);
            let values: Vec<String> = (0..=count).map(|index| format!("\u{1}{index}\u{1}")).collect();
            let all = crate::filled(&text, &values[..count]);
            prop_assert_eq!(&crate::filled(&text, &values), &all);
            if count > 0 {
                prop_assert_ne!(&crate::filled(&text, &values[..count - 1]), &all);
            }
        }
    }

    /// Verifies: R9.2. Technique: partition -- each medium. Oracle: UAX 9's
    /// isolates, for text laid out alone.
    #[test]
    fn a_text_for_a_terminal_is_filled_without_isolates() {
        const PLAIN: Typed<1> = Typed::plain(Message::new("Opened %s"), ["file"]);
        const LAID: Typed<1> = Typed::laid_out(Message::new("Opened %s"), ["file"]);
        assert_eq!(crate::tr!(PLAIN, file = "a").to_string(), "Opened a");
        assert_eq!(
            crate::tr!(LAID, file = "a").to_string(),
            "Opened \u{2068}a\u{2069}"
        );
        assert_eq!(Text::of(Message::new("Open")).to_string(), "Open");
        // A text laid out, given to a text for the journal: the outer one's
        // medium decides, so the journal's line holds no isolate; and a
        // text for the journal given to one laid out is isolated with it.
        assert_eq!(
            crate::tr!(LOGGED, place = crate::tr!(PLACE, name = "x")).to_string(),
            "Moved to folder x"
        );
        assert_eq!(
            crate::tr!(SHOWN, place = crate::tr!(NAMED, name = "x")).to_string(),
            "Moved to \u{2068}folder \u{2068}x\u{2069}\u{2069}"
        );
        assert_eq!(
            DELETED
                .text(&[("count", Given::Count(1)), ("file", Given::Count(2))])
                .arguments,
            [
                Value::Written("2".to_owned()),
                Value::Written("1".to_owned())
            ]
        );
    }
}
