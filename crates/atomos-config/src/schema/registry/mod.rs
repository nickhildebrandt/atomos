// SPDX-License-Identifier: Apache-2.0

//! The schema registry: every field a person writes, as the reader's own
//! types describe it ([decision 0320](../../../../../docs/decisions/0320-the-schema-registry-described-beside-the-reader-s-types.md)).
//!
//! Each block the reader reads is a struct serde reads, and beside it
//! stands its description in plain Rust: `impl` [`Described`], a const
//! [`Block`] of its fields -- each one's key, kind of the rulebook's, what
//! its absence means or why it has to be written, its help and, for a
//! choice, the function that says what atomos recommends. The one const
//! that builds the table destructures the type with no `..`, and each
//! field's binding is what [`Field::of`] takes: a field without a
//! description is a pattern that misses it or a binding left unused, and
//! does not compile; a field's shape is its type's own ([`Shaped`]), so
//! that what a field holds is said once, by its type. An optional type
//! described as refused, and a removed key described as anything but
//! removed, stop the build where the const is evaluated.
//!
//! [`registry`] walks the descriptions from the files' roots: every path in
//! the schema's order, with its key, kind, help, absence, whether it is
//! required and what it holds. A field's help is its one text (decision
//! 0320 as amended on 2027-01-01). From that one walk come
//! `docs/schema/fields.md` ([`Registry::field_table`]), the JSON Schema an
//! editor completes and documents the files by ([`Registry::json_schema`]),
//! the paths a value can be set at ([`Registry::settable`]), the removed
//! keys and words and where each is refused ([`Registry::removals`],
//! [`Registry::removed_words`]), the glossary's sense of a word one field
//! writes, the comments `atomos validate` proposes and `atomos init` writes
//! ([`Field::comment`], [`Field::said`]) and the reference configuration's
//! comments ([`Field::explained`]).

mod json;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;
use std::sync::OnceLock;

use json::Json;

/// The files a person writes, each read from its root block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum File {
    /// An image file, `<name>.atomos.yaml`, read as
    /// [`crate::project::ImageFile`].
    Image,
    /// The project file, `atomos.project.yaml`, read as
    /// [`crate::project::Project`].
    Project,
}

impl File {
    /// Both files, in the order the field table shows them.
    pub const ALL: [Self; 2] = [Self::Image, Self::Project];

    /// The block it is read as.
    #[must_use]
    pub fn root(self) -> &'static Block {
        match self {
            Self::Image => crate::project::ImageFile::BLOCK,
            Self::Project => crate::project::Project::BLOCK,
        }
    }

    /// The word it is named by: its JSON Schema is
    /// `docs/schema/<word>.schema.json`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Project => "project",
        }
    }

    /// The heading of its section in the field table.
    fn heading(self) -> &'static str {
        match self {
            Self::Image => "An image file",
            Self::Project => "The project file",
        }
    }

    /// What its JSON Schema's title says.
    fn title(self) -> &'static str {
        match self {
            Self::Image => "atomos: an image file",
            Self::Project => "atomos: the project file",
        }
    }
}

/// The kinds of field of the rulebook (docs/schema/rules.md, "The kinds";
/// decision 0100 as amended on 2026-12-20): the class a value belongs to,
/// what a block holds, and what no person writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The name an entry is known and referred to by: always required.
    Identity,
    /// What atomos cannot know: the world, the operator's accounts and
    /// wiring.
    Fact,
    /// What two competent operators who know the same facts would rightly
    /// write differently: written exactly where it applies (D7).
    Choice,
    /// The best answer whatever the purpose: written only to depart from
    /// it (D6).
    Standard,
    /// What follows from other fields: derived, and said (D8).
    Consequence,
    /// Who reaches what: absent, nothing is reached.
    Opening,
    /// A limit on what its own entry opens: absent, no limit (D3).
    Narrowing,
    /// The tool's own behaviour, which shapes no machine: absent, atomos's
    /// own limit.
    Tool,
    /// A block of entries of one noun: absent, none.
    List,
    /// A block that turns something on: absent, off.
    Feature,
    /// A block for what every machine has, written or not: absent, the
    /// standard and what follows from the files.
    Part,
    /// What atomos's own commands write and sign: never written by hand.
    Record,
    /// A key the language once had, whose function left it: refused
    /// wherever it is written.
    Removed,
}

impl Kind {
    /// The word the rulebook and a field's comment write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Fact => "fact",
            Self::Choice => "choice",
            Self::Standard => "standard",
            Self::Consequence => "consequence",
            Self::Opening => "opening",
            Self::Narrowing => "narrowing",
            Self::Tool => "tool",
            Self::List => "list",
            Self::Feature => "feature",
            Self::Part => "part",
            Self::Record => "record",
            Self::Removed => "removed",
        }
    }

    /// Whether its class explains `absence` (docs/schema/rules.md, the
    /// classes' table and "The kinds"): an identity is written; a fact is
    /// written, none, derived or assumed conservatively; a choice written
    /// or refused where it applies; a standard, the standard; a
    /// consequence, derived; an opening, a narrowing, a list and a feature,
    /// nothing; a removed key, its removal's; a part, the standard, nothing
    /// or its choices where they apply; the tool's own, its limit; a
    /// record, what atomos's own commands make of its absence. An opening
    /// and a standard are refused where each is its block's one field, and
    /// a list where what holds it is nothing without an entry. A value
    /// filled in is explained by no kind but a record's.
    #[must_use]
    pub const fn explains(self, absence: Absence) -> bool {
        match self {
            Self::Identity => matches!(absence, Absence::Refused(_)),
            Self::Fact => matches!(
                absence,
                Absence::Refused(_)
                    | Absence::Nothing(_)
                    | Absence::Derived(_)
                    | Absence::Assumed(_)
            ),
            Self::Choice => matches!(absence, Absence::Refused(_) | Absence::Unwritten(_)),
            Self::Standard => matches!(absence, Absence::Refused(_) | Absence::Standard(_)),
            Self::Consequence => matches!(absence, Absence::Derived(_)),
            Self::Opening | Self::List => {
                matches!(absence, Absence::Refused(_) | Absence::Nothing(_))
            }
            Self::Narrowing | Self::Feature => matches!(absence, Absence::Nothing(_)),
            Self::Removed => matches!(absence, Absence::Removed),
            Self::Part => matches!(
                absence,
                Absence::Standard(_) | Absence::Nothing(_) | Absence::Unwritten(_)
            ),
            Self::Tool => matches!(absence, Absence::Limit(_)),
            Self::Record => matches!(
                absence,
                Absence::Refused(_) | Absence::Nothing(_) | Absence::Filled(_)
            ),
        }
    }

    /// Whether it is a kind of block, a field that holds others (D1).
    #[must_use]
    pub fn holds_others(self) -> bool {
        matches!(self, Self::List | Self::Feature | Self::Part)
    }
}

/// The values of the rulebook (docs/schema/rules.md, "Values"): each read
/// by one type with one reader, wherever it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// `true` or `false`.
    Boolean,
    /// A whole number, from nought to the most its type holds.
    Count(u64),
    /// A size: a whole number and a binary unit, `512MiB`.
    Size,
    /// A duration: a whole number and one unit, `30s`.
    Duration,
    /// A duration, or `unlimited` where a limit may be lifted.
    Limit,
    /// A distance: a whole number and `m` or `km`.
    Distance,
    /// Decimal degrees of WGS 84, north and east positive.
    Degrees,
    /// A share of a whole: from 1 to 100 and `%`.
    Share,
    /// A rate of packets, requests or acts: `100/s`.
    Rate,
    /// A program to run: its absolute path, then each argument.
    Program,
    /// What a service speaks: an application protocol of the catalogue,
    /// `https`, a port after it where it is moved, `postgresql/15432`, or a
    /// transport and port, `tcp/7777`.
    Protocol,
    /// A key chord: two or more of `Ctrl`, `Alt`, `Shift` and `Super`, in
    /// that order, and a function key, joined by `+`: `Ctrl+Alt+F12`.
    Chord,
    /// A weekly time: `always`, or windows joined by `, `, each days and a
    /// span, `monday-friday 07:00-19:00`.
    WeeklyTime,
    /// When a session is renewed: `never`, or a span of the day, two times
    /// of day joined by `-`, `03:00-05:00`.
    Renewal,
    /// A secret: a reference, `vault:<entry>`.
    Secret,
    /// Whatever YAML can hold: a variable's value.
    Datum,
    /// A URL, read as written by atomos-uri's one reader of URI
    /// references and shown in a refusal without its user, password,
    /// query and fragment ([`super::address::Url`]).
    Url,
    /// Text: a name, an address, a path, a key -- what the field's own
    /// check reads further.
    Text,
    /// One of a closed set of words.
    Word(&'static [Word]),
}

impl Value {
    /// The word the field table and the JSON Schema's `x-atomos-value`
    /// name it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Boolean => "boolean",
            Self::Count(_) => "count",
            Self::Size => "size",
            Self::Duration => "duration",
            Self::Limit => "limit",
            Self::Distance => "distance",
            Self::Degrees => "degrees",
            Self::Share => "share",
            Self::Rate => "rate",
            Self::Program => "program",
            Self::Protocol => "protocol",
            Self::Chord => "chord",
            Self::WeeklyTime => "weekly time",
            Self::Renewal => "renewal",
            Self::Secret => "secret",
            Self::Datum => "datum",
            Self::Url => "url",
            Self::Text => "text",
            Self::Word(_) => "word",
        }
    }

    /// The JSON Schema of a value of it, `x-atomos-value` among it.
    fn json(self) -> Vec<(String, Json)> {
        let mut schema = match self {
            Self::Boolean => vec![("type".to_owned(), Json::text("boolean"))],
            Self::Count(maximum) => vec![
                ("type".to_owned(), Json::text("integer")),
                ("minimum".to_owned(), Json::Number(0)),
                ("maximum".to_owned(), Json::Number(maximum)),
            ],
            Self::Degrees => vec![("type".to_owned(), Json::text("number"))],
            Self::Program => vec![
                ("type".to_owned(), Json::text("array")),
                (
                    "items".to_owned(),
                    Json::Object(vec![("type".to_owned(), Json::text("string"))]),
                ),
            ],
            Self::Datum => Vec::new(),
            Self::Word(words) => vec![
                ("type".to_owned(), Json::text("string")),
                (
                    "enum".to_owned(),
                    Json::Array(words.iter().map(|word| Json::text(word.word)).collect()),
                ),
                (
                    "x-atomos-words".to_owned(),
                    Json::Object(
                        words
                            .iter()
                            .map(|word| (word.word.to_owned(), Json::text(word.help)))
                            .collect(),
                    ),
                ),
            ],
            Self::Size
            | Self::Duration
            | Self::Limit
            | Self::Distance
            | Self::Share
            | Self::Rate
            | Self::Protocol
            | Self::Chord
            | Self::WeeklyTime
            | Self::Renewal
            | Self::Secret
            | Self::Url
            | Self::Text => vec![("type".to_owned(), Json::text("string"))],
        };
        schema.push(("x-atomos-value".to_owned(), Json::text(self.word())));
        schema
    }
}

/// One word of a closed set: how a file writes it, and what it means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word {
    /// The word, as the reader reads it.
    pub word: &'static str,
    /// What it means.
    pub help: &'static str,
}

/// What a field holds.
#[derive(Debug, Clone, Copy)]
pub enum Shape {
    /// One value of the rulebook's.
    Value(Value),
    /// A block of fixed keys.
    Block(&'static Block),
    /// A list of entries of one shape.
    List(&'static Shape),
    /// No value at all: a key the language once had, refused wherever it
    /// is written.
    Refused,
}

/// A block: a mapping of fixed keys.
#[derive(Debug, Clone, Copy)]
pub struct Block {
    /// The type that reads it, as its source names it.
    pub name: &'static str,
    /// What it is.
    pub help: &'static str,
    /// Whether a key it does not take is refused at its line (serde's
    /// `deny_unknown_fields`, rules.md E1).
    pub closed: bool,
    /// Its fields, in the order the type declares them.
    pub fields: &'static [Field],
}

/// One key of a block.
#[derive(Debug, Clone, Copy)]
pub struct Field {
    /// The key as a file writes it: serde's name for it.
    pub key: &'static str,
    /// What it is: the field's one text, which every other text of it --
    /// the glossary's sense of a word only it writes, the comment `atomos
    /// init` writes above it, the reference's comment -- is generated from
    /// or names only what it adds to. `{}` in it stands for
    /// [`Field::stated`]'s value.
    pub help: &'static str,
    /// Its kind of the rulebook's.
    pub kind: Kind,
    /// What its absence means, or why it has to be written. `{}` in its
    /// text stands for [`Field::stated`]'s value.
    pub absence: Absence,
    /// What it holds: its type's shape.
    pub shape: Shape,
    /// What atomos recommends writing, for a choice it recommends one for
    /// (decision 0100: a choice is written, and atomos says which answer
    /// it would give): the value as a file writes it.
    pub recommend: Option<fn() -> String>,
    /// What a text it holds is, itself or as a list's entries, in a
    /// person's words: `an XKB layout name`, `network names` -- what the
    /// field table and the JSON Schema say in place of `text`.
    pub names: Option<&'static str>,
    /// The comment after the line `atomos validate` proposes for it and
    /// `atomos init` writes, where one is written: a few words beside its
    /// value, the help saying the rest.
    pub comment: Option<&'static str>,
    /// The value the code holds that its help or absence states, as a file
    /// writes it -- a standard's limit, computed where it is kept -- so
    /// that no text types it: `{}` in either text stands for it.
    pub stated: Option<fn() -> String>,
    /// Why a removed key left the language, and the keys a block that
    /// refuses it takes beside it: its removal's, for a key of
    /// [`Kind::Removed`] alone ([`Field::removed`]).
    pub removal: Option<Refusal>,
    /// The words the field's values once had and have no more, each
    /// refused at its line with why ([`Field::removing`]).
    pub removed_words: &'static [RemovedWord],
}

/// The help of every removed key: what it is, its reason in its absence.
pub const REMOVED_HELP: &str =
    "A key the language no longer has: refused wherever it is written, saying why.";

/// A removed key's refusal, as its removal type says it
/// ([`super::removed::Removal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The key, as a file writes it.
    pub key: &'static str,
    /// The refusal said at the key: `<key> is no key any more`, then after
    /// `: ` what to write instead or what to wait for.
    pub why: &'static str,
    /// Keys every block that refuses it takes beside it.
    pub beside: &'static [&'static str],
}

impl Refusal {
    /// The removal `R`'s.
    #[must_use]
    pub const fn of<R: super::removed::Removal>() -> Self {
        Self {
            key: R::KEY,
            why: R::WHY,
            beside: R::BESIDE,
        }
    }

    /// What follows the refusal's first `: `: what to write instead or
    /// what to wait for; the refusal whole where it has none.
    #[must_use]
    pub fn mend(&self) -> &'static str {
        self.why.split_once(": ").map_or(self.why, |(_, mend)| mend)
    }
}

/// A word a field's values once had and have no more: refused at its line,
/// whichever of the field's paths writes it, with why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedWord {
    /// The word, as a file wrote it.
    pub word: &'static str,
    /// The refusal said at the word: `<word> is no <noun> any more`, then
    /// after `: ` why and what to write instead.
    pub why: &'static str,
}

impl Field {
    /// The description of a field of type `T`, bound from its block's
    /// destructured type (`_field`, never there: its type is what counts),
    /// written under `key`.
    ///
    /// # Panics
    ///
    /// Where `T` may be left out -- an `Option`, a removed key -- and
    /// `absence` says it has to be written, where `kind` is
    /// [`Kind::Removed`] (a removed key is described by [`Field::removed`])
    /// or `T` is a removed key's, where `T` is a derived key's
    /// ([`super::derived::Derived`]) and `kind` no [`Kind::Consequence`], or
    /// the other way round for a consequence of a refused shape, and where
    /// `absence` says nothing of what leaving the key out means
    /// ([`Absence::says_nothing`]): in the const that describes the block,
    /// which then does not build.
    #[must_use]
    pub const fn of<T: Shaped>(
        _field: Option<&T>,
        key: &'static str,
        kind: Kind,
        absence: Absence,
        help: &'static str,
    ) -> Self {
        assert!(
            !(T::OPTIONAL && matches!(absence, Absence::Refused(_))),
            "a field its type lets a file leave out is described as one it has to write"
        );
        assert!(
            matches!(T::SHAPE, Shape::Refused)
                == (matches!(kind, Kind::Removed)
                    || (matches!(kind, Kind::Consequence) && T::DERIVED)),
            "a refused shape is a removed key's, or a derived consequence's, and each of them \
             is read by a type of that shape"
        );
        assert!(
            !T::DERIVED || matches!(kind, Kind::Consequence),
            "a derived key is described as a consequence"
        );
        assert!(
            !absence.says_nothing(),
            "a field's absence says what leaving the key out means, never a bare none"
        );
        assert!(
            !matches!(kind, Kind::Removed),
            "a removed key is described by its removal, `Field::removed`"
        );
        Self {
            key,
            help,
            kind,
            absence,
            shape: T::SHAPE,
            recommend: None,
            names: None,
            comment: None,
            stated: None,
            removal: None,
            removed_words: &[],
        }
    }

    /// The description of a removed key, bound from its block's
    /// destructured type: its key and its reason its removal `R`'s, said
    /// once there ([`super::removed::Removal`]); its help the one every
    /// removed key has, its reason what its absence says after its refusal
    /// ([`Field::absent`]).
    #[must_use]
    pub const fn removed<R: super::removed::Removal>(
        _field: Option<&super::removed::Removed<R>>,
    ) -> Self {
        Self {
            key: R::KEY,
            help: REMOVED_HELP,
            kind: Kind::Removed,
            absence: Absence::Removed,
            shape: Shape::Refused,
            recommend: None,
            names: None,
            comment: None,
            stated: None,
            removal: Some(Refusal::of::<R>()),
            removed_words: &[],
        }
    }

    /// The field, with what atomos recommends writing in it.
    #[must_use]
    pub const fn recommending(self, recommend: fn() -> String) -> Self {
        Self {
            recommend: Some(recommend),
            ..self
        }
    }

    /// The field, with what the text it holds is, in a person's words.
    ///
    /// # Panics
    ///
    /// Where the field holds no text, itself or as a list's entries: in
    /// the const that describes the block, which then does not build.
    #[must_use]
    pub const fn naming(self, names: &'static str) -> Self {
        assert!(
            holds_text(&self.shape),
            "a field that holds no text is named by its value"
        );
        Self {
            names: Some(names),
            ..self
        }
    }

    /// The field, with the comment after its proposed line.
    #[must_use]
    pub const fn commented(self, comment: &'static str) -> Self {
        Self {
            comment: Some(comment),
            ..self
        }
    }

    /// The field, with the value the code holds that its texts state.
    #[must_use]
    pub const fn stating(self, stated: fn() -> String) -> Self {
        Self {
            stated: Some(stated),
            ..self
        }
    }

    /// The field, with the words its values had and have no more.
    #[must_use]
    pub const fn removing(self, removed_words: &'static [RemovedWord]) -> Self {
        Self {
            removed_words,
            ..self
        }
    }

    /// Its help, as a person reads it: the stated value in its place.
    #[must_use]
    pub fn said(&self) -> String {
        self.rendered(self.help)
    }

    /// What its absence means, as the field table's `Absent` column and
    /// the JSON Schema's `x-atomos-absent` say it: the stated value in its
    /// place, `Refused:` and why before a refusal, a removed key's reason
    /// after its refusal.
    #[must_use]
    pub fn absent(&self) -> String {
        match (self.absence, self.removal) {
            (Absence::Removed, Some(removal)) => {
                format!("none: refused wherever it is written: {}", removal.mend())
            }
            (absence, _) => self.rendered(&absence.to_string()),
        }
    }

    /// What a comment above it in a file says -- the reference's, one
    /// every field has: its help, then what its absence means, or why it
    /// has to be written, and what atomos recommends where it recommends
    /// something.
    #[must_use]
    pub fn explained(&self) -> String {
        let help = self.said();
        let mut said = help.trim_end_matches('.').to_owned();
        said.push('.');
        let absent = if let Absence::Refused(why) = self.absence {
            let why = self.rendered(why);
            let _ = write!(said, " Required: {}.", why.trim_end_matches('.'));
            why
        } else {
            let absent = self.absent();
            let _ = write!(said, " Absent: {}.", absent.trim_end_matches('.'));
            absent
        };
        // An absence that names what is recommended has said it once.
        if let Some(recommend) = self.recommend
            && !absent.contains("recommended")
        {
            let _ = write!(said, " Recommended: {}.", recommend());
        }
        said
    }

    /// `text` with [`Field::stated`]'s value where it says `{}`.
    fn rendered(&self, text: &str) -> String {
        match self.stated {
            Some(stated) => text.replace("{}", &stated()),
            None => text.to_owned(),
        }
    }

    /// Whether a file has to write it.
    #[must_use]
    pub const fn required(&self) -> bool {
        matches!(self.absence, Absence::Refused(_))
    }
}

/// What a field's absence means, by the rulebook's classes
/// (docs/schema/rules.md, "Defaults and absence"); each with its text, as
/// the field table says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absence {
    /// A file has to write it: serde has no default for it. Why.
    Refused(&'static str),
    /// A choice, refused where it applies and not written (D7,
    /// `choice-not-written`): where that is.
    Unwritten(&'static str),
    /// Nothing happens: a feature off, a list of no entries, an opening
    /// not made, a narrowing not applied, a fact of none (D1).
    Nothing(&'static str),
    /// The standard holds, said once on its module's page (D6).
    Standard(&'static str),
    /// It follows from what the files say, and is said where it is taken
    /// (D8).
    Derived(&'static str),
    /// A fact of the world assumed conservatively (D5).
    Assumed(&'static str),
    /// The tool's own limit, which shapes no machine.
    Limit(&'static str),
    /// A value filled in where nothing is written: a default, which the
    /// rulebook has none of (D1), and which no kind explains.
    Filled(&'static str),
    /// A removed key's: nothing, and written, refused wherever it is, with
    /// its removal's reason ([`Field::removed`]).
    Removed,
}

impl Absence {
    /// Its text, without the `Refused:` the field table puts before a
    /// refusal's.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Refused(text)
            | Self::Unwritten(text)
            | Self::Nothing(text)
            | Self::Standard(text)
            | Self::Derived(text)
            | Self::Assumed(text)
            | Self::Limit(text)
            | Self::Filled(text) => text,
            Self::Removed => "none: refused wherever it is written",
        }
    }

    /// Whether it says nothing of what leaving the key out means: no text,
    /// or a bare `none`, which the field table's `Absent` column would say
    /// beside a key and leave a reader to guess -- what [`Field::of`]
    /// refuses.
    #[must_use]
    pub const fn says_nothing(self) -> bool {
        matches!(self.text().as_bytes(), b"" | b"none")
    }
}

impl fmt::Display for Absence {
    /// As the field table's `Absent` column and the JSON Schema's
    /// `x-atomos-absent` say it: what absence means, or `Refused:` and why
    /// a file has to write it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => write!(formatter, "Refused: {why}"),
            Self::Unwritten(text)
            | Self::Nothing(text)
            | Self::Standard(text)
            | Self::Derived(text)
            | Self::Assumed(text)
            | Self::Limit(text)
            | Self::Filled(text) => formatter.write_str(text),
            Self::Removed => formatter.write_str(self.text()),
        }
    }
}

/// A type a field can hold, and what it is to the schema.
pub trait Shaped {
    /// What a field of it holds.
    const SHAPE: Shape;
    /// Whether a file may leave a field of it out whatever serde's
    /// attributes say: an `Option`, a removed key.
    const OPTIONAL: bool = false;
    /// Whether it is a key that follows from others, never written
    /// ([`super::derived::Derived`]).
    const DERIVED: bool = false;
}

/// A block's type, described: the type a file's block is read into.
///
/// Its description names every field, and a field it does not name does
/// not compile. Described whole, a type builds:
///
/// ```
/// #![deny(unused_variables)]
/// use atomos_config::schema::registry::{Absence, Block, Described, Field, Kind};
///
/// pub struct Pool {
///     pub name: String,
///     pub disks: Option<u8>,
/// }
///
/// impl Described for Pool {
///     const BLOCK: &'static Block = {
///         let (name, disks) = match None::<&Self> {
///             Some(Self { name, disks }) => (Some(name), Some(disks)),
///             None => (None, None),
///         };
///         &Block {
///             name: "Pool",
///             help: "A pool.",
///             closed: true,
///             fields: &[
///                 Field::of(name, "name", Kind::Identity, Absence::Refused("its name"), "Its name."),
///                 Field::of(disks, "disks", Kind::Fact, Absence::Nothing("none: no disk"), "Its disks."),
///             ],
///         }
///     };
/// }
///
/// const _: &Block = Pool::BLOCK;
/// ```
///
/// A field the pattern leaves out does not compile (`disks`, missing):
///
/// ```compile_fail,E0027
/// use atomos_config::schema::registry::{Absence, Block, Described, Field, Kind};
///
/// pub struct Pool {
///     pub name: String,
///     pub disks: Option<u8>,
/// }
///
/// impl Described for Pool {
///     const BLOCK: &'static Block = {
///         let (name,) = match None::<&Self> {
///             Some(Self { name }) => (Some(name),),
///             None => (None,),
///         };
///         &Block {
///             name: "Pool",
///             help: "A pool.",
///             closed: true,
///             fields: &[
///                 Field::of(name, "name", Kind::Identity, Absence::Refused("its name"), "Its name."),
///             ],
///         }
///     };
/// }
///
/// const _: &Block = Pool::BLOCK;
/// ```
///
/// Nor does one bound and not described, under the build's denied
/// warnings:
///
/// ```compile_fail
/// #![deny(unused_variables)]
/// use atomos_config::schema::registry::{Absence, Block, Described, Field, Kind};
///
/// pub struct Pool {
///     pub name: String,
///     pub disks: Option<u8>,
/// }
///
/// impl Described for Pool {
///     const BLOCK: &'static Block = {
///         let (name, disks) = match None::<&Self> {
///             Some(Self { name, disks }) => (Some(name), Some(disks)),
///             None => (None, None),
///         };
///         &Block {
///             name: "Pool",
///             help: "A pool.",
///             closed: true,
///             fields: &[
///                 Field::of(name, "name", Kind::Identity, Absence::Refused("its name"), "Its name."),
///             ],
///         }
///     };
/// }
///
/// const _: &Block = Pool::BLOCK;
/// ```
///
/// Nor one a file may leave out described as one it has to write, where
/// the const is evaluated (E0080):
///
/// ```compile_fail,E0080
/// use atomos_config::schema::registry::{Absence, Block, Described, Field, Kind};
///
/// pub struct Pool {
///     pub name: String,
///     pub disks: Option<u8>,
/// }
///
/// impl Described for Pool {
///     const BLOCK: &'static Block = {
///         let (name, disks) = match None::<&Self> {
///             Some(Self { name, disks }) => (Some(name), Some(disks)),
///             None => (None, None),
///         };
///         &Block {
///             name: "Pool",
///             help: "A pool.",
///             closed: true,
///             fields: &[
///                 Field::of(name, "name", Kind::Identity, Absence::Refused("its name"), "Its name."),
///                 Field::of(disks, "disks", Kind::Fact, Absence::Refused("its disks"), "Its disks."),
///             ],
///         }
///     };
/// }
///
/// const _: &Block = Pool::BLOCK;
/// ```
///
/// What compiles all the same -- a pattern with `..` or none, a field serde
/// reads bound to `_` or to another pattern than its name, or bound and
/// given to no [`Field::of`], a struct shaped as one value -- the
/// conformance rule C-SCHEMA-1 refuses.
pub trait Described {
    /// The block: built by one const that destructures the type with no
    /// `..`, so that a field the description does not name does not
    /// compile.
    const BLOCK: &'static Block;
}

impl<T: Described> Shaped for T {
    const SHAPE: Shape = Shape::Block(T::BLOCK);
}

impl<T: Shaped> Shaped for Option<T> {
    const SHAPE: Shape = T::SHAPE;
    const OPTIONAL: bool = true;
    const DERIVED: bool = T::DERIVED;
}

impl<T: Shaped> Shaped for atomos_yaml::Spanned<T> {
    const SHAPE: Shape = T::SHAPE;
    const OPTIONAL: bool = T::OPTIONAL;
    const DERIVED: bool = T::DERIVED;
}

impl<T: Shaped> Shaped for Vec<T> {
    const SHAPE: Shape = Shape::List(&T::SHAPE);
}

impl<T: Shaped> Shaped for BTreeSet<T> {
    const SHAPE: Shape = Shape::List(&T::SHAPE);
}

impl<R> Shaped for super::removed::Removed<R> {
    const SHAPE: Shape = Shape::Refused;
    const OPTIONAL: bool = true;
}

impl Shaped for bool {
    const SHAPE: Shape = Shape::Value(Value::Boolean);
}

impl Shaped for String {
    const SHAPE: Shape = Shape::Value(Value::Text);
}

/// A URL, read as written.
impl Shaped for super::address::Url {
    const SHAPE: Shape = Shape::Value(Value::Url);
}

/// A key that follows from others: refused wherever a file writes it,
/// as a removed key is, and described as a consequence.
impl<D> Shaped for super::derived::Derived<D> {
    const SHAPE: Shape = Shape::Refused;
    const OPTIONAL: bool = true;
    const DERIVED: bool = true;
}

/// A machine's name is text the project chooses.
impl Shaped for crate::name::MachineName {
    const SHAPE: Shape = Shape::Value(Value::Text);
}

impl Shaped for u8 {
    const SHAPE: Shape = Shape::Value(Value::Count(u8::MAX as u64));
}

impl Shaped for u16 {
    const SHAPE: Shape = Shape::Value(Value::Count(u16::MAX as u64));
}

impl Shaped for u32 {
    const SHAPE: Shape = Shape::Value(Value::Count(u32::MAX as u64));
}

impl Shaped for u64 {
    const SHAPE: Shape = Shape::Value(Value::Count(u64::MAX));
}

impl Shaped for usize {
    const SHAPE: Shape = Shape::Value(Value::Count(usize::MAX as u64));
}

/// The one decimal the rulebook reads: a place's degrees.
impl Shaped for f64 {
    const SHAPE: Shape = Shape::Value(Value::Degrees);
}

/// One path of a file: a field, where the file writes it.
#[derive(Debug, Clone)]
pub struct Path {
    /// The file.
    pub file: File,
    /// The keys from the file's top to the field, joined by dots; a list's
    /// entries share their list's path (`pools.datasets.path`).
    pub path: String,
    /// The field.
    pub field: &'static Field,
    /// Whether a list holds it on the way from the top: a value
    /// there is an entry's, not the file's one.
    pub in_entries: bool,
}

/// The schema of the files a person writes.
#[derive(Debug, Clone, Copy)]
pub struct Registry {
    blocks: &'static [&'static Block],
}

/// The schema registry of this atomos: every block the files' roots reach,
/// and the variables block, which either file's reader reads alone before
/// the rest can be rendered.
#[must_use]
pub fn registry() -> Registry {
    static BLOCKS: OnceLock<Vec<&'static Block>> = OnceLock::new();
    Registry {
        blocks: BLOCKS.get_or_init(|| {
            let mut reached = BTreeMap::new();
            let mut waiting: Vec<&'static Block> = File::ALL.map(File::root).to_vec();
            waiting.push(super::variables::READ_ALONE);
            while let Some(block) = waiting.pop() {
                if reached.insert(block.name, block).is_none() {
                    waiting.extend(block.fields.iter().filter_map(|field| held(field.shape).0));
                }
            }
            reached.into_values().collect()
        }),
    }
}

impl Registry {
    /// Every block the reader reads, by its type's name, in the order of
    /// their names.
    #[must_use]
    pub fn blocks(self) -> &'static [&'static Block] {
        self.blocks
    }

    /// The block its type `name` reads.
    #[must_use]
    pub fn block(self, name: &str) -> Option<&'static Block> {
        self.blocks
            .binary_search_by(|block| block.name.cmp(name))
            .ok()
            .and_then(|index| self.blocks.get(index).copied())
    }

    /// Every path of `file`, in the schema's order: each field, then what
    /// it holds, depth first.
    #[must_use]
    pub fn paths(self, file: File) -> Vec<Path> {
        #[cfg(test)]
        tests::WALKS.with(|walks| walks.set(walks.get() + 1));
        let mut paths = Vec::new();
        let mut chain = vec![file.root().name];
        walk(file, file.root(), "", false, &mut chain, &mut paths);
        paths
    }

    /// The paths of `file` a value can be set at by its path alone: every
    /// value of the file's own, outside any list's entries, but a
    /// record, a removed key and a consequence, which a person never writes
    /// -- what `atomos completions` offers `--set` (M3.61).
    #[must_use]
    pub fn settable(self, file: File) -> Vec<String> {
        self.paths(file)
            .into_iter()
            .filter(|path| {
                !path.in_entries
                    && matches!(path.field.shape, Shape::Value(_))
                    && !matches!(
                        path.field.kind,
                        Kind::Record | Kind::Removed | Kind::Consequence
                    )
            })
            .map(|path| path.path)
            .collect()
    }

    /// The field at `path` of `file`, as [`Registry::paths`] writes it:
    /// looked up in each file's paths, walked once and kept, so that a
    /// reader that asks for many fields -- `validate` a choice's comment for
    /// each machine -- never walks the files again.
    #[must_use]
    pub fn field(self, file: File, path: &str) -> Option<&'static Field> {
        static FIELDS: OnceLock<BTreeMap<File, BTreeMap<String, &'static Field>>> = OnceLock::new();
        FIELDS
            .get_or_init(|| {
                File::ALL
                    .into_iter()
                    .map(|file| {
                        let mut fields = BTreeMap::new();
                        for found in self.paths(file) {
                            fields.entry(found.path).or_insert(found.field);
                        }
                        (file, fields)
                    })
                    .collect()
            })
            .get(&file)
            .and_then(|fields| fields.get(path))
            .copied()
    }

    /// Every removed key's refusal, once each, in the order of the blocks'
    /// names: the one list of removals, each said where its key is
    /// described ([`Field::removed`]).
    #[must_use]
    pub fn removals(self) -> &'static [Refusal] {
        static REMOVALS: OnceLock<Vec<Refusal>> = OnceLock::new();
        REMOVALS.get_or_init(|| {
            let mut removals: Vec<Refusal> = Vec::new();
            for removal in self
                .blocks
                .iter()
                .flat_map(|block| block.fields)
                .filter_map(|field| field.removal)
            {
                if !removals.contains(&removal) {
                    removals.push(removal);
                }
            }
            removals
        })
    }

    /// Every word a field's values once had, with each path of the files
    /// that refuses it: the removed words of [`Field::removing`], each
    /// once with its paths.
    #[must_use]
    pub fn removed_words(self) -> Vec<(RemovedWord, Vec<(File, String)>)> {
        let written: Vec<(RemovedWord, File, String)> = File::ALL
            .into_iter()
            .flat_map(|file| {
                self.paths(file).into_iter().flat_map(move |path| {
                    path.field
                        .removed_words
                        .iter()
                        .map(move |word| (*word, file, path.path.clone()))
                })
            })
            .collect();
        // Each word once, where it is first written, with every path that
        // writes it.
        written
            .iter()
            .enumerate()
            .filter(|(at, (word, _, _))| {
                written
                    .iter()
                    .take(*at)
                    .all(|(before, _, _)| before != word)
            })
            .map(|(_, (word, _, _))| {
                let paths = written
                    .iter()
                    .filter(|(other, _, _)| other == word)
                    .map(|(_, file, path)| (*file, path.clone()))
                    .collect();
                (*word, paths)
            })
            .collect()
    }

    /// The field table of `docs/schema/fields.md`: a section for each file,
    /// a row for each of its paths in the schema's order, with its kind and
    /// what its absence means.
    #[must_use]
    pub fn field_table(self) -> String {
        let mut table = String::new();
        for (index, file) in File::ALL.into_iter().enumerate() {
            if index > 0 {
                table.push('\n');
            }
            let _ = write!(
                table,
                "## {}\n\n| Field | Kind | Value | Absent |\n| --- | --- | --- | --- |\n",
                file.heading()
            );
            for path in self.paths(file) {
                let _ = writeln!(
                    table,
                    "| `{}` | {} | {} | {} |",
                    path.path,
                    path.field.kind.word(),
                    column_of(path.field.shape, path.field.names),
                    path.field.absent().replace('|', "\\|")
                );
                for word in path.field.removed_words {
                    let mend = word.why.split_once(": ").map_or(word.why, |(_, mend)| mend);
                    let _ = writeln!(
                        table,
                        "| `{}: {}` | removed | none | none: refused wherever it is written: {} |",
                        path.path,
                        word.word,
                        mend.replace('|', "\\|")
                    );
                }
            }
        }
        table
    }

    /// The JSON Schema of `file` (draft-07, as yaml-language-server reads
    /// it): every block a definition, every field its help as its
    /// `description`, its kind, absence and value as `x-atomos-*`
    /// keywords, a closed block's other keys refused, a required field
    /// required.
    #[must_use]
    pub fn json_schema(self, file: File) -> String {
        let mut definitions = Vec::new();
        defined(file.root(), &mut definitions);
        definitions.sort_by(|one, other| one.0.cmp(&other.0));
        let mut top = vec![
            (
                "$schema".to_owned(),
                Json::text("http://json-schema.org/draft-07/schema#"),
            ),
            ("title".to_owned(), Json::text(file.title())),
        ];
        top.extend(reference(file.root().name));
        top.push(("definitions".to_owned(), Json::Object(definitions)));
        Json::Object(top).written()
    }
}

/// The width a comment a file writes is filled to, its `#` and indentation
/// counted.
pub const COMMENT_WIDTH: usize = 80;

/// `text` as the comment lines a file writes above a key indented by
/// `indent` columns: `# ` before each, its words filled to
/// [`COMMENT_WIDTH`], a word longer than a line on a line of its own.
#[must_use]
pub fn comment_lines(text: &str, indent: usize) -> String {
    let lead = format!("{}#", " ".repeat(indent));
    let mut lines = String::new();
    let mut line = lead.clone();
    for word in text.split_whitespace() {
        if line.len() > lead.len() && line.len() + 1 + word.len() > COMMENT_WIDTH {
            lines.push_str(&line);
            lines.push('\n');
            line.clone_from(&lead);
        }
        line.push(' ');
        line.push_str(word);
    }
    lines.push_str(&line);
    lines.push('\n');
    lines
}

/// Every path of `block`, read in `file` below `prefix`, added to `paths`
/// in the schema's order; a block already on `chain` is not entered again.
fn walk(
    file: File,
    block: &'static Block,
    prefix: &str,
    in_entries: bool,
    chain: &mut Vec<&'static str>,
    paths: &mut Vec<Path>,
) {
    for field in block.fields {
        let path = format!("{prefix}{}", field.key);
        paths.push(Path {
            file,
            path: path.clone(),
            field,
            in_entries,
        });
        let (inner, entries) = held(field.shape);
        if let Some(inner) = inner
            && !chain.contains(&inner.name)
        {
            chain.push(inner.name);
            walk(
                file,
                inner,
                &format!("{path}."),
                in_entries || entries,
                chain,
                paths,
            );
            chain.pop();
        }
    }
}

/// The definition of `block`, and of every block it holds, added to
/// `definitions` once each.
fn defined(block: &'static Block, definitions: &mut Vec<(String, Json)>) {
    let mut properties = Vec::new();
    let mut required = Vec::new();
    for field in block.fields {
        let mut property = vec![("description".to_owned(), Json::Text(field.said()))];
        property.extend(shaped(field.shape));
        if let Some(names) = field.names {
            property.push(("x-atomos-names".to_owned(), Json::text(names)));
        }
        property.push(("x-atomos-kind".to_owned(), Json::text(field.kind.word())));
        property.push(("x-atomos-absent".to_owned(), Json::Text(field.absent())));
        if let Some(recommend) = field.recommend {
            property.push(("x-atomos-recommended".to_owned(), Json::Text(recommend())));
        }
        properties.push((field.key.to_owned(), Json::Object(property)));
        if field.required() {
            required.push(Json::text(field.key));
        }
    }
    let mut definition = vec![
        ("type".to_owned(), Json::text("object")),
        ("description".to_owned(), Json::text(block.help)),
        ("properties".to_owned(), Json::Object(properties)),
    ];
    if !required.is_empty() {
        definition.push(("required".to_owned(), Json::Array(required)));
    }
    if block.closed {
        definition.push(("additionalProperties".to_owned(), Json::Boolean(false)));
    }
    definitions.push((block.name.to_owned(), Json::Object(definition)));
    for field in block.fields {
        if let (Some(inner), _) = held(field.shape)
            && !definitions.iter().any(|(defined, _)| defined == inner.name)
        {
            defined(inner, definitions);
        }
    }
}

/// The block a shape holds, through its lists, and whether a list is on
/// the way.
fn held(shape: Shape) -> (Option<&'static Block>, bool) {
    match shape {
        Shape::Block(block) => (Some(block), false),
        Shape::List(inner) => (held(*inner).0, true),
        Shape::Value(_) | Shape::Refused => (None, false),
    }
}

/// Whether a field of `shape` holds text, itself or as a list's entries:
/// what [`Field::names`] says in a person's words.
const fn holds_text(shape: &Shape) -> bool {
    match shape {
        Shape::Value(Value::Text) => true,
        Shape::List(inner) => holds_text(inner),
        Shape::Value(_) | Shape::Block(_) | Shape::Refused => false,
    }
}

/// A shape as the field table's column says it, a text by what `names`
/// says it is.
fn column_of(shape: Shape, names: Option<&str>) -> String {
    match shape {
        Shape::Value(Value::Word(words)) => words
            .iter()
            .map(|word| format!("`{}`", word.word))
            .collect::<Vec<_>>()
            .join(", "),
        Shape::Value(Value::Text) => names.unwrap_or(Value::Text.word()).to_owned(),
        Shape::Value(value) => value.word().to_owned(),
        Shape::Block(_) => "block".to_owned(),
        Shape::List(inner) => format!("list of {}", column_of(*inner, names)),
        Shape::Refused => "none".to_owned(),
    }
}

/// The JSON Schema of a shape.
fn shaped(shape: Shape) -> Vec<(String, Json)> {
    match shape {
        Shape::Value(value) => value.json(),
        Shape::Block(block) => reference(block.name),
        Shape::List(inner) => vec![
            ("type".to_owned(), Json::text("array")),
            ("items".to_owned(), Json::Object(shaped(*inner))),
        ],
        Shape::Refused => vec![("not".to_owned(), Json::Object(Vec::new()))],
    }
}

/// A reference to block `name`'s definition: in an `allOf`, since a
/// `$ref`'s siblings are passed over in draft-07, and a field's own
/// description stands beside it.
fn reference(name: &str) -> Vec<(String, Json)> {
    vec![(
        "allOf".to_owned(),
        Json::Array(vec![Json::Object(vec![(
            "$ref".to_owned(),
            Json::Text(format!("#/definitions/{name}")),
        )])]),
    )]
}

#[cfg(test)]
mod tests {
    use super::{
        Absence, Block, Field, File, Json, Kind, REMOVED_HELP, Refusal, RemovedWord, Shape, Value,
        defined, registry, walk,
    };

    std::thread_local! {
        /// How many times this thread walked a file's paths
        /// ([`super::Registry::paths`]).
        pub(super) static WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Verifies: S-DOC-1. Technique: exhaustive. Oracle: specification.
    ///
    /// A field looked up by its path is the field the walk of its file
    /// writes first at that path, for every path of both files, and none
    /// is found at a path no file has.
    #[test]
    fn a_field_looked_up_by_its_path_is_the_walk_s() {
        for file in File::ALL {
            let paths = registry().paths(file);
            for path in &paths {
                let first = paths
                    .iter()
                    .find(|other| other.path == path.path)
                    .map(|other| other.field);
                assert!(
                    registry()
                        .field(file, &path.path)
                        .zip(first)
                        .is_some_and(|(found, first)| std::ptr::eq(found, first)),
                    "{}",
                    path.path
                );
            }
        }
        assert!(registry().field(File::Image, "no.such.path").is_none());
    }

    /// Verifies: S-DOC-1. Technique: example. Oracle: specification.
    ///
    /// Fields asked for again and again -- `validate` asks a comment for
    /// each choice of each machine -- walk each file once at most: the
    /// paths are kept after the first walk.
    #[test]
    fn fields_asked_a_hundred_times_walk_each_file_once_at_most() {
        let before = WALKS.with(std::cell::Cell::get);
        for _ in 0..100 {
            assert!(registry().field(File::Image, "packages").is_some());
            assert!(registry().field(File::Project, "sites.timezone").is_some());
        }
        let walked = WALKS.with(std::cell::Cell::get) - before;
        assert!(walked <= File::ALL.len(), "{walked} walks");
    }

    /// Verifies: S-DOC-1. Technique: partition. Oracle: specification.
    ///
    /// An absence with no text, or a bare `none`, says nothing of what
    /// leaving the key out means, whatever its class; one that says it, even
    /// beginning with `none`, does -- and a refusal's text is read without
    /// the `Refused:` the table puts before it.
    #[test]
    fn a_bare_none_says_nothing_of_what_leaving_a_key_out_means() {
        for silent in [
            Absence::Nothing("none"),
            Absence::Standard(""),
            Absence::Refused("none"),
        ] {
            assert!(silent.says_nothing(), "{silent:?}");
        }
        for said in [
            Absence::Nothing("none: no bucket"),
            Absence::Nothing("nothing"),
            Absence::Assumed("none stated: nothing is judged against it"),
        ] {
            assert!(!said.says_nothing(), "{said:?}");
        }
        assert_eq!(Absence::Refused("its name").text(), "its name");
    }

    /// A block that holds itself, and takes keys it does not name: what no
    /// block of the reader is, and what the walk and the schema have to
    /// meet all the same.
    static NESTED: Block = Block {
        name: "Nested",
        help: "A block that holds itself.",
        closed: false,
        fields: &[
            Field {
                key: "name",
                help: "Its name.",
                kind: Kind::Identity,
                absence: Absence::Refused("nothing names it otherwise"),
                shape: Shape::Value(Value::Text),
                recommend: None,
                names: None,
                comment: None,
                stated: None,
                removal: None,
                removed_words: &[],
            },
            Field {
                key: "inner",
                help: "The block it holds.",
                kind: Kind::Part,
                absence: Absence::Nothing("none: nothing"),
                shape: Shape::Block(&NESTED),
                recommend: None,
                names: None,
                comment: None,
                stated: None,
                removal: None,
                removed_words: &[],
            },
        ],
    };

    /// Verifies: S-CLASS-11, S-DOC-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_block_that_holds_itself_is_walked_once_and_defined_once() {
        let mut paths = Vec::new();
        walk(
            File::Image,
            &NESTED,
            "",
            false,
            &mut vec![NESTED.name],
            &mut paths,
        );
        let walked: Vec<&str> = paths.iter().map(|path| path.path.as_str()).collect();
        assert_eq!(walked, ["name", "inner"]);
        let mut definitions = Vec::new();
        defined(&NESTED, &mut definitions);
        assert_eq!(definitions.len(), 1);
    }

    /// Verifies: S-DOC-1. Technique: partition. Oracle: specification.
    #[test]
    fn an_open_block_s_definition_takes_other_keys_and_a_required_field_is_required() {
        let mut definitions = Vec::new();
        defined(&NESTED, &mut definitions);
        assert!(matches!(
            &definitions[0].1,
            Json::Object(members)
                if members.iter().map(|(key, _)| key.as_str())
                    .eq(["type", "description", "properties", "required"])
                    && members[3].1 == Json::Array(vec![Json::text("name")])
        ));
    }

    /// What a test recommends: eleven.
    fn eleven() -> String {
        "eleven".to_owned()
    }

    /// Verifies: S-CLASS-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_field_described_at_run_time_takes_its_type_s_shape_and_its_recommendation() {
        let field = Field::of(
            None::<&Option<u16>>,
            "port",
            Kind::Choice,
            Absence::Standard("the standard port"),
            "The port.",
        )
        .recommending(eleven);
        assert!(matches!(field.shape, Shape::Value(Value::Count(65_535))));
        assert!(!field.required());
        assert_eq!(
            field.recommend.map(|recommend| recommend()).as_deref(),
            Some("eleven")
        );
        assert_eq!(field.absence.to_string(), "the standard port");
        assert_eq!(
            Absence::Refused("it names the entry").to_string(),
            "Refused: it names the entry"
        );
    }

    /// Verifies: S-CLASS-9. Technique: partition. Oracle: specification.
    #[test]
    fn an_optional_field_described_as_refused_and_a_removed_kind_on_a_value_are_no_fields() {
        let refused = std::panic::catch_unwind(|| {
            Field::of(
                None::<&Option<String>>,
                "name",
                Kind::Identity,
                Absence::Refused("it names it"),
                "Its name.",
            )
        });
        assert!(refused.is_err());
        let removed = std::panic::catch_unwind(|| {
            Field::of(
                None::<&String>,
                "gone",
                Kind::Removed,
                Absence::Nothing("refused wherever it is written"),
                "A key that went.",
            )
        });
        assert!(removed.is_err());
    }

    /// A key a test takes away.
    struct Gone;

    impl crate::schema::removed::Removal for Gone {
        const KEY: &'static str = "gone";
        const WHY: &'static str = "gone is no key any more: write `here`";
    }

    /// What a test once wrote.
    const OLD: RemovedWord = RemovedWord {
        word: "old",
        why: "old is no layout any more: write `new`",
    };

    /// Verifies: S-DOC-1. Technique: partition. Oracle: specification.
    ///
    /// Each part a field's description is built of, built at run time, is
    /// what its builder is given: a removed key's key, help and refusal its
    /// removal's; what its text names, a list's text too, and never a field
    /// that holds no text; its comment, its stated value, its removed
    /// words; and a recommendation its absence does not say is said after
    /// it.
    #[test]
    fn a_field_s_parts_built_at_run_time_are_what_each_builder_is_given() {
        let removed = Field::removed::<Gone>(None);
        assert_eq!(
            (removed.key, removed.kind, removed.help),
            ("gone", Kind::Removed, REMOVED_HELP)
        );
        assert_eq!(removed.removal, Some(Refusal::of::<Gone>()));
        let field = Field::of(
            None::<&Option<String>>,
            "layout",
            Kind::Choice,
            Absence::Standard("the console's own"),
            "The layout, {} of them.",
        )
        .naming("an XKB layout name")
        .commented("the console's layout")
        .stating(eleven)
        .removing(&[OLD])
        .recommending(eleven);
        assert_eq!(
            (field.names, field.comment, field.removed_words),
            (
                Some("an XKB layout name"),
                Some("the console's layout"),
                [OLD].as_slice()
            )
        );
        assert_eq!(field.said(), "The layout, eleven of them.");
        let list = Field::of(
            None::<&Option<Vec<String>>>,
            "layouts",
            Kind::List,
            Absence::Nothing("none: the console's own layout alone"),
            "The layouts.",
        )
        .naming("XKB layout names");
        assert_eq!(list.names, Some("XKB layout names"));
        let count = Field::of(
            None::<&Option<u16>>,
            "port",
            Kind::Choice,
            Absence::Standard("the standard port"),
            "The port.",
        );
        assert!(std::panic::catch_unwind(|| count.naming("a port")).is_err());
        assert_eq!(
            field.explained(),
            "The layout, eleven of them. Absent: the console's own. Recommended: eleven."
        );
    }
}
