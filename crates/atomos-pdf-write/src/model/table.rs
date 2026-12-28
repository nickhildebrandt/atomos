// SPDX-License-Identifier: Apache-2.0

//! The Arlington PDF Model as the crate compiles it in: a [`Type`] for each
//! of the model's files, a [`Row`] for each of their rows, written as Rust
//! by `tests/model.rs` from the pinned files in `data/arlington/tsv/` into
//! `data/arlington.rs`, which this module includes.
//!
//! What the checker reads of a row is digested from the model's grammar
//! once, when the table is written, so that nothing of the grammar is read
//! while a save is checked: each type of a value its version window, its
//! direct or indirect form, its possible values where they are a plain
//! list, and the types it links to; a row's requirement as an
//! [`Expression`] whose forms the generator could not read are
//! [`Expression::Unknown`] (the generated file lists them).

use atomos_pdf_syntax::document::Version;

/// An object type of the model: one of its files.
#[derive(Debug)]
pub(super) struct Type {
    /// The file's name without `.tsv`, as the model's links name it.
    pub(super) name: &'static str,
    /// Its rows, in the file's order.
    pub(super) rows: &'static [Row],
}

/// A row of a type: one key of a dictionary, or one element of an array.
#[derive(Debug)]
pub(super) struct Row {
    /// The key or the element.
    pub(super) key: Key,
    /// The types its value may be, each with what goes with it.
    pub(super) kinds: &'static [Kind],
    /// The earliest version of PDF that has it: an extension's
    /// introduction counted, since a file may use any extension.
    pub(super) since: Version,
    /// The version it is deprecated in, where it is.
    pub(super) deprecated: Option<Version>,
    /// When it is required.
    pub(super) required: Expression,
    /// Whether a page inherits it from its ancestors in the page tree.
    pub(super) inheritable: bool,
    /// Its default value, where the model gives a plain one for a row of
    /// one type.
    pub(super) default: Option<Value>,
}

impl Row {
    /// What a row is unless the generated table says otherwise.
    pub(super) const BASE: Self = Self {
        key: Key::Any,
        kinds: &[],
        since: Version::Pdf10,
        deprecated: None,
        required: Expression::False,
        inheritable: false,
        default: None,
    };
}

/// What a row is of: a key, an element, or any of either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Key {
    /// The dictionary key of this name.
    Name(&'static str),
    /// The array element at this index.
    Index(usize),
    /// The element at this index of a repeating group, the group being
    /// every row of this kind.
    Repeat(usize),
    /// Any key, or any element, no other row names (the model's `*`).
    Any,
}

/// One of the types a row's value may be.
#[derive(Debug)]
pub(super) struct Kind {
    /// The model's type.
    pub(super) basic: Basic,
    /// The versions of PDF the value may be of this type in.
    pub(super) window: Window,
    /// Whether the value is to be direct or indirect.
    pub(super) indirection: Indirection,
    /// The values it may have, where the model lists them plainly; none
    /// where it does not restrict them, or restricts them by a predicate.
    pub(super) values: Option<&'static [Possible]>,
    /// The types a dictionary, a stream, an array or a tree's values of
    /// this kind are, by the names of their files.
    pub(super) links: &'static [&'static str],
}

impl Kind {
    /// What a kind is unless the generated table says otherwise.
    pub(super) const BASE: Self = Self {
        basic: Basic::Null,
        window: Window::ALWAYS,
        indirection: Indirection::Either,
        values: None,
        links: &[],
    };
}

/// The model's predefined types (its grammar's column "Type").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Basic {
    /// `array`.
    Array,
    /// `bitmask`: an integer of flags.
    Bitmask,
    /// `boolean`.
    Boolean,
    /// `date`: a string of section 7.9.4's form.
    Date,
    /// `dictionary`.
    Dictionary,
    /// `integer`.
    Integer,
    /// `matrix`: an array of six numbers.
    Matrix,
    /// `name`.
    Name,
    /// `name-tree`: the root of a name tree (section 7.9.6).
    NameTree,
    /// `null`.
    Null,
    /// `number`: an integer or a real.
    Number,
    /// `number-tree`: the root of a number tree (section 7.9.7).
    NumberTree,
    /// `rectangle`: an array of four numbers.
    Rectangle,
    /// `stream`.
    Stream,
    /// `string`.
    String,
    /// `string-ascii`: a string of ASCII bytes.
    StringAscii,
    /// `string-byte`.
    StringByte,
    /// `string-text`: a text string (section 7.9.2.2).
    StringText,
}

/// The versions of PDF something of the model is in: from one, and
/// before another where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Window {
    /// The first version.
    pub(super) from: Version,
    /// The first version it is not in, where there is one.
    pub(super) before: Option<Version>,
}

impl Window {
    /// Every version.
    pub(super) const ALWAYS: Self = Self {
        from: Version::Pdf10,
        before: None,
    };

    /// Whether `version` is in it.
    pub(super) fn holds(self, version: Version) -> bool {
        self.from <= version && self.before.is_none_or(|before| version < before)
    }
}

/// Whether a value is to be direct or indirect (the column
/// `IndirectReference`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Indirection {
    /// Either.
    Either,
    /// An indirect reference.
    Indirect,
    /// A direct object.
    Direct,
    /// An indirect reference where the expression holds.
    IndirectWhere(&'static Expression),
    /// A direct object where the expression holds.
    DirectWhere(&'static Expression),
}

/// One of a kind's possible values, and the versions it is possible in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Possible {
    /// The value.
    pub(super) value: Value,
    /// The versions.
    pub(super) window: Window,
}

/// A value as the model writes one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Value {
    /// A name, without its slash.
    Name(&'static str),
    /// A string, without its quotes.
    String(&'static str),
    /// An integer.
    Integer(i64),
    /// A real.
    Real(f64),
    /// `true` or `false`.
    Boolean(bool),
    /// The wildcard `*`: any value besides those listed.
    Any,
}

/// A condition of the model's predicates (`fn:IsRequired`'s,
/// `fn:MustBeDirect`'s, `fn:MustBeIndirect`'s), as far as it can be read
/// exactly; its value is true, false or unknown.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Expression {
    /// True.
    True,
    /// False.
    False,
    /// A form the generator does not read: unknown.
    Unknown,
    /// `fn:IsPresent(Key)`: the key is present in the object.
    Present(&'static str),
    /// `fn:Not(...)`.
    Not(&'static Expression),
    /// `... && ...`.
    All(&'static [Expression]),
    /// `... || ...`.
    Any(&'static [Expression]),
    /// `@Key==value` and the other comparisons of a key's value.
    Compare(&'static str, Comparison, Value),
    /// `fn:Contains(@Key,value)`: the value is the key's, or an element
    /// of the key's array.
    Contains(&'static str, Value),
    /// `fn:SinceVersion(version,...)`: the expression, from that version.
    Since(Version, &'static Expression),
    /// `fn:BeforeVersion(version,...)`: the expression, before it.
    Before(Version, &'static Expression),
    /// `fn:IsPDFVersion(version,...)`: the expression, in it alone.
    Only(Version, &'static Expression),
}

/// The comparisons of the model's grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Comparison {
    /// `==`.
    Equal,
    /// `!=`.
    Unequal,
    /// `<=`.
    LessOrEqual,
    /// `>=`.
    GreaterOrEqual,
}

// `TYPES`: every type of the model, sorted by name.
include!("../../data/arlington.rs");

/// The type the model's file `name` defines.
pub(super) fn find(name: &str) -> Option<&'static Type> {
    TYPES
        .binary_search_by(|each| each.name.cmp(name))
        .ok()
        .and_then(|index| TYPES.get(index))
}

impl Type {
    /// The row of the dictionary key `key`: its own, else the wildcard's.
    pub(super) fn key(&self, key: &[u8]) -> Option<&'static Row> {
        self.rows
            .iter()
            .find(|row| matches!(row.key, Key::Name(name) if name.as_bytes() == key))
            .or_else(|| self.wildcard())
    }

    /// The row of the array element at `index`: its own, else its row in
    /// the repeating group, else the wildcard's.
    pub(super) fn element(&self, index: usize) -> Option<&'static Row> {
        let own = self.rows.iter().find(|row| row.key == Key::Index(index));
        own.or_else(|| {
            let group = self.group();
            let (first, length) = (group.first()?.0, group.len());
            let at = index.checked_sub(first)? % length + first;
            group
                .iter()
                .find(|(each, _)| *each == at)
                .map(|(_, row)| *row)
        })
        .or_else(|| self.wildcard())
    }

    /// The rows of the repeating group, each with its index, in order.
    pub(super) fn group(&self) -> Vec<(usize, &'static Row)> {
        self.rows
            .iter()
            .filter_map(|row| match row.key {
                Key::Repeat(index) => Some((index, row)),
                _ => None,
            })
            .collect()
    }

    /// The wildcard's row.
    fn wildcard(&self) -> Option<&'static Row> {
        self.rows.iter().find(|row| row.key == Key::Any)
    }
}
