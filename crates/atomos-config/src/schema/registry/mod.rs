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
//! required and what it holds. From that one walk come
//! `docs/schema/fields.md` ([`Registry::field_table`]), the JSON Schema an
//! editor completes and documents the files by ([`Registry::json_schema`])
//! and the paths a value can be set at ([`Registry::settable`]); the
//! language's checks, `module show` and the assistant read the same walk.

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
    /// consequence, derived; an opening, a narrowing, a list, a feature
    /// and a removed key, nothing; a part, the standard, nothing or its
    /// choices where they apply; the tool's own, its limit; a record, what
    /// atomos's own commands make of its absence. An opening and a standard
    /// are refused where each is its block's one field, and a list where
    /// what holds it is nothing without an entry. A value filled in is
    /// explained by no kind but a record's.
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
            Self::Narrowing | Self::Feature | Self::Removed => {
                matches!(absence, Absence::Nothing(_))
            }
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
    /// Its fields, in their reading order: the order a file in its
    /// canonical form writes them (decision 0282's C1, S-FORM-1), and the
    /// field table and the JSON Schema show them -- one place a key. By
    /// three rules, in this precedence (the coordinator's ruling of
    /// 2026-12-27): what names the thing first -- its identity, then what
    /// it is, a kind, a target, a site; a thing before what refers to it;
    /// otherwise the order the reference explains the keys in
    /// (`docs/schema/reference/`), and where it has none, what every reader
    /// needs before the rare setting.
    pub fields: &'static [Field],
}

/// One key of a block.
#[derive(Debug, Clone, Copy)]
pub struct Field {
    /// The key as a file writes it: serde's name for it.
    pub key: &'static str,
    /// What it is.
    pub help: &'static str,
    /// Its kind of the rulebook's.
    pub kind: Kind,
    /// What its absence means, or why it has to be written.
    pub absence: Absence,
    /// What it holds: its type's shape.
    pub shape: Shape,
    /// What atomos recommends writing, for a choice it recommends one for
    /// (decision 0100: a choice is written, and atomos says which answer
    /// it would give): the value as a file writes it.
    pub recommend: Option<fn() -> String>,
}

impl Field {
    /// The description of a field of type `T`, bound from its block's
    /// destructured type (`_field`, never there: its type is what counts),
    /// written under `key`.
    ///
    /// # Panics
    ///
    /// Where `T` may be left out -- an `Option`, a removed key -- and
    /// `absence` says it has to be written, and where `kind` is
    /// [`Kind::Removed`] and `T` is no removed key's or the other way round,
    /// and where `T` is a derived key's ([`super::derived::Derived`]) and
    /// `kind` no [`Kind::Consequence`], or the other way round for a
    /// consequence of a refused shape, and where `absence` says nothing of
    /// what leaving the key out means ([`Absence::says_nothing`]): in the
    /// const that describes the block, which then does not build.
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
        Self {
            key,
            help,
            kind,
            absence,
            shape: T::SHAPE,
            recommend: None,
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
        let mut paths = Vec::new();
        let mut chain = vec![file.root().name];
        walk(file, file.root(), "", false, &mut chain, &mut paths);
        paths
    }

    /// The keys of the block at `path` of `file`, in the schema's order --
    /// the order its type declares its fields in, the order of the
    /// canonical form (decision 0282, S-FORM-1) -- each list's entries
    /// stepped through by their position; none where the path reaches no
    /// block: a value, a variable's value of any shape, or a key the schema
    /// does not have.
    #[must_use]
    pub fn keys(self, file: File, path: &[atomos_yaml_edit::Segment]) -> Vec<String> {
        let mut shape = Shape::Block(file.root());
        for segment in path {
            shape = match (shape, segment) {
                (Shape::Block(block), atomos_yaml_edit::Segment::Key(key)) => {
                    match block.fields.iter().find(|field| field.key == key) {
                        Some(field) => field.shape,
                        None => return Vec::new(),
                    }
                }
                (
                    Shape::List(inner),
                    atomos_yaml_edit::Segment::Index(_) | atomos_yaml_edit::Segment::Item { .. },
                ) => *inner,
                _ => return Vec::new(),
            };
        }
        match shape {
            Shape::Block(block) => block
                .fields
                .iter()
                .map(|field| field.key.to_owned())
                .collect(),
            Shape::Value(_) | Shape::List(_) | Shape::Refused => Vec::new(),
        }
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
                    column_of(path.field.shape),
                    path.field.absence.to_string().replace('|', "\\|")
                );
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
        let mut property = vec![("description".to_owned(), Json::text(field.help))];
        property.extend(shaped(field.shape));
        property.push(("x-atomos-kind".to_owned(), Json::text(field.kind.word())));
        property.push((
            "x-atomos-absent".to_owned(),
            Json::Text(field.absence.to_string()),
        ));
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

/// A shape as the field table's column says it.
fn column_of(shape: Shape) -> String {
    match shape {
        Shape::Value(Value::Word(words)) => words
            .iter()
            .map(|word| format!("`{}`", word.word))
            .collect::<Vec<_>>()
            .join(", "),
        Shape::Value(value) => value.word().to_owned(),
        Shape::Block(_) => "block".to_owned(),
        Shape::List(inner) => format!("list of {}", column_of(*inner)),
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
    use super::{Absence, Block, Field, File, Json, Kind, Shape, Value, defined, walk};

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
            },
            Field {
                key: "inner",
                help: "The block it holds.",
                kind: Kind::Part,
                absence: Absence::Nothing("none: nothing"),
                shape: Shape::Block(&NESTED),
                recommend: None,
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

    /// The keys of a block, in the order the schema names them.
    fn keys_of(block: &Block) -> Vec<String> {
        block
            .fields
            .iter()
            .map(|field| field.key.to_owned())
            .collect()
    }

    /// Verifies: S-FORM-1. Technique: partition -- a path to a block, to
    /// an item of a list of blocks by position and by name, to a value, to
    /// a list, through a value, and a key the schema does not have. Oracle:
    /// specification.
    #[test]
    fn the_keys_of_a_path_are_its_block_s_in_order_and_none_elsewhere() {
        use atomos_yaml_edit::Segment::{Index, Item, Key};
        let schema = super::registry();
        let root = File::Image.root();
        assert_eq!(schema.keys(File::Image, &[]), keys_of(root));
        let (list, block) = root
            .fields
            .iter()
            .find_map(|field| match field.shape {
                Shape::List(Shape::Block(block)) => Some((field.key, *block)),
                _ => None,
            })
            .expect("a list of blocks");
        let item = Item {
            field: "name".to_owned(),
            value: "x".to_owned(),
        };
        for at in [Index(0), item] {
            assert_eq!(
                schema.keys(File::Image, &[Key(list.to_owned()), at]),
                keys_of(block)
            );
        }
        let value = root
            .fields
            .iter()
            .find(|field| matches!(field.shape, Shape::Value(_)))
            .expect("a value")
            .key;
        for path in [
            vec![Key("no-such-key".to_owned())],
            vec![Key(list.to_owned())],
            vec![Key(value.to_owned())],
            vec![Key(value.to_owned()), Key("inner".to_owned())],
            vec![Index(0)],
        ] {
            assert_eq!(
                schema.keys(File::Image, &path),
                Vec::<String>::new(),
                "{path:?}"
            );
        }
    }

    /// Every block the files' roots reach, each once.
    fn every_block() -> Vec<&'static Block> {
        fn reached(shape: Shape, found: &mut Vec<&'static Block>) {
            match shape {
                Shape::Block(block) => {
                    if !found.iter().any(|known| std::ptr::eq(*known, block)) {
                        found.push(block);
                        for field in block.fields {
                            reached(field.shape, found);
                        }
                    }
                }
                Shape::List(inner) => reached(*inner, found),
                Shape::Value(_) | Shape::Refused => {}
            }
        }
        let mut found = Vec::new();
        for file in File::ALL {
            reached(Shape::Block(file.root()), &mut found);
        }
        found
    }

    /// The references between two keys of one block the language checks,
    /// as (the block, the key referred to, the key whose entries refer to
    /// it): a machine's site and the networks its file attaches to, the
    /// networks an allowance names, what a workload uses, where a test runs,
    /// the users and bonds a machine's blocks name.
    const REFERENCES: &[(&str, &str, &str)] = &[
        ("Project", "sites", "machines"),
        ("Project", "networks", "machines"),
        ("Project", "networks", "allowances"),
        ("Project", "machines", "links"),
        ("Project", "machines", "database_clusters"),
        ("Project", "machines", "key_value_stores"),
        ("Project", "machines", "volumes"),
        ("Project", "machines", "tests"),
        ("Project", "machines", "acknowledge"),
        ("Project", "machines", "host_keys"),
        ("Project", "machines", "administrators"),
        ("Project", "sites", "administrators"),
        ("Project", "database_clusters", "workloads"),
        ("Project", "key_value_stores", "workloads"),
        ("Project", "buckets", "workloads"),
        ("Project", "volumes", "workloads"),
        ("Entry", "site", "room"),
        ("Test", "on", "port"),
        ("Test", "on", "by"),
        ("ImageFile", "users", "files"),
        ("ImageFile", "users", "ssh"),
        ("ImageFile", "users", "kiosk"),
        ("ImageFile", "users", "desktop"),
        ("ImageFile", "bonds", "networks"),
        ("ImageFile", "networks", "dns"),
        ("ImageFile", "networks", "firewall"),
        ("ImageFile", "networks", "ssh"),
        ("ImageFile", "networks", "services"),
        ("ImageFile", "networks", "updates"),
    ];

    /// Verifies: S-FORM-1. Technique: exhaustive over every block the
    /// files reach. Oracle: specification (the reading order, one place a
    /// key; what names a block first).
    #[test]
    fn every_key_has_one_place_in_its_block_s_reading_order_and_its_name_the_first() {
        let blocks = every_block();
        assert!(blocks.len() > 60, "{}", blocks.len());
        for block in blocks {
            let keys: Vec<&str> = block.fields.iter().map(|field| field.key).collect();
            let mut once = keys.clone();
            once.sort_unstable();
            once.dedup();
            assert_eq!(once.len(), keys.len(), "{}: {keys:?}", block.name);
            if let Some(at) = block
                .fields
                .iter()
                .position(|field| field.kind == Kind::Identity)
            {
                assert_eq!(at, 0, "{}: {keys:?}", block.name);
            }
        }
    }

    /// Verifies: S-FORM-1. Technique: exhaustive over the references the
    /// language checks between a block's keys. Oracle: specification (a
    /// thing before what refers to it).
    #[test]
    fn a_thing_comes_before_what_refers_to_it() {
        let blocks = every_block();
        for (name, referred, referring) in REFERENCES {
            let block = blocks
                .iter()
                .find(|block| block.name == *name)
                .unwrap_or_else(|| panic!("no block {name}"));
            let at = |key: &str| {
                block
                    .fields
                    .iter()
                    .position(|field| field.key == key)
                    .unwrap_or_else(|| panic!("{name} has no {key}"))
            };
            assert!(
                at(referred) < at(referring),
                "{name}: {referred} after {referring}"
            );
        }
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
}
