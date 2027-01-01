// SPDX-License-Identifier: Apache-2.0

//! The words a policy is made of, each checked once where it is made: a
//! name as CIL declares one, a set of names, a grant's reason, and the three
//! strings CIL writes quoted (a file context's pattern, a `genfscon` path, a
//! type transition's object name).
//!
//! What a value of these types holds is printable as CIL writes it and read
//! back as itself, so no later step checks a spelling again.

use std::collections::BTreeSet;
use std::fmt;

/// The longest name, in bytes: libsepol refuses a name of 2048 bytes or
/// more (`CIL_MAX_NAME_LENGTH`, `cil_internal.h`, 3.12.2).
pub const LONGEST_NAME: usize = 2047;

/// The words CIL reserves in the places a name may stand (libsepol 3.12.2,
/// `__cil_is_reserved_name`), and `unordered`, which an order statement
/// reads as a word of its own and `class` refuses (`cil_build_ast.c`):
/// refused as a name of any kind, the stricter side of a rule that refuses
/// each only for some kinds.
pub const RESERVED: [&str; 12] = [
    "all",
    "and",
    "eq",
    "neq",
    "not",
    "notself",
    "or",
    "other",
    "range",
    "self",
    "unordered",
    "xor",
];

/// The most permissions a class or a common holds: the bits of one access
/// vector (`CIL_PERMS_PER_CLASS`, `cil_internal.h`, 3.12.2).
pub const MOST_PERMISSIONS: usize = 32;

/// What a reason for the base begins with, in its comment line.
const BASE: &str = "the base: ";

atomos_error::error! {
    /// Why a value could not be made.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Invalid {
        /// A name is empty.
        #[error("a name is empty: give it at least one letter")]
        EmptyName,
        /// A name begins with something other than an ASCII letter.
        #[error("the name `{0}` does not begin with a letter, as CIL's names must")]
        NameStart(String),
        /// A name holds a character CIL does not allow in one.
        #[error("the name `{name}` holds `{character}`: a name is ASCII letters, digits, `_` and `-`")]
        NameCharacter {
            /// The name, as given.
            name: String,
            /// The first character refused.
            character: char,
        },
        /// A name is longer than [`LONGEST_NAME`].
        #[error("a name of {0} bytes is longer than CIL's {LONGEST_NAME}")]
        NameLength(usize),
        /// A name is one of CIL's reserved words.
        #[error("`{0}` is a word CIL reserves, and names nothing: choose another name")]
        ReservedName(String),
        /// A set of names holds none.
        #[error("a set of names holds none: name at least one")]
        EmptySet,
        /// A list that is to name each member once names one twice.
        #[error("`{0}` is named twice in one list: name it once")]
        Repeated(String),
        /// A quoted string is empty.
        #[error("{0} is empty")]
        EmptyText(&'static str),
        /// A quoted string or a reason holds a character it may not.
        #[error(
            "{what} holds the character {character:?}: it may hold printable ASCII \
             but a double quote"
        )]
        TextCharacter {
            /// What the text is, as a person names it.
            what: &'static str,
            /// The first character refused.
            character: char,
        },
        /// A file system's name that is no kernel file system type's.
        #[error(
            "the file system `{0}` is no file system type's name: ASCII letters, digits, `.`, \
             `_` and `-`, a letter or a digit first"
        )]
        FileSystemName(String),
        /// A class or a common with more permissions than an access vector
        /// has bits.
        #[error(
            "{0} permissions are more than the {MOST_PERMISSIONS} bits of an access vector: \
             split the class"
        )]
        Permissions(usize),
        /// A file context's pattern holding a blank, which `file_contexts(5)`
        /// reads as the end of the pattern.
        #[error("the pattern `{0}` holds a blank, which ends a pattern in file_contexts(5)")]
        PatternBlank(String),
        /// A comment line that is no reason of either form.
        #[error(
            "`{0}` is no reason: say `the base: ` and the item, or a program's name, `: ` \
             and the field of its description"
        )]
        ReasonForm(String),
        /// A `genfscon` path that does not begin with `/`.
        #[error("the path `{0}` does not begin with `/`, as a path in a file system does")]
        Relative(String),
        /// A type transition's object name that holds a `/` or is the `*` CIL
        /// reads as no name at all.
        #[error("the object name `{0}` is a path or `*`: name one file in its directory, without `/`")]
        ObjectName(String),
        /// A phrase with blanks around it, which its comment line would not
        /// keep apart from the line's own.
        #[error("the phrase `{0}` begins or ends with a blank: say it without")]
        PhraseBlank(String),
        /// A range of ports whose first is above its last.
        #[error("the ports {first} to {last} run backwards: give the lower first")]
        Backwards {
            /// The first port, as given.
            first: u16,
            /// The last port, as given.
            last: u16,
        },
        /// An expression nested deeper than [`crate::MOST_NESTING`].
        #[error(
            "a constraint nested {0} deep is deeper than the {most} a policy holds", .0, most = crate::MOST_NESTING
        )]
        Nesting(usize),
    }
}

/// A name as CIL declares one: an ASCII letter, then letters, digits, `_`
/// and `-` (libsepol's `cil_verify_name` without qualified names), never a
/// reserved word ([`RESERVED`]). A policy atomos writes has no namespaces,
/// so a name has no `.`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// `text` as a name.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when `text` is no name CIL declares.
    pub fn new(text: &str) -> Result<Self, Invalid> {
        let mut characters = text.chars();
        let Some(first) = characters.next() else {
            return Err(Invalid::EmptyName);
        };
        if !first.is_ascii_alphabetic() {
            return Err(Invalid::NameStart(text.to_owned()));
        }
        if let Some(character) = characters
            .find(|&character| !(character.is_ascii_alphanumeric() || "_-".contains(character)))
        {
            return Err(Invalid::NameCharacter {
                name: text.to_owned(),
                character,
            });
        }
        if text.len() > LONGEST_NAME {
            return Err(Invalid::NameLength(text.len()));
        }
        if RESERVED.contains(&text) {
            return Err(Invalid::ReservedName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The name's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One or more names, each once, in their sorted order: the members of an
/// attribute, the permissions of a rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameSet(BTreeSet<Name>);

impl NameSet {
    /// The set of `names`; a name given twice is held once.
    ///
    /// # Errors
    ///
    /// [`Invalid::EmptySet`] when `names` holds none.
    pub fn new(names: impl IntoIterator<Item = Name>) -> Result<Self, Invalid> {
        let names: BTreeSet<Name> = names.into_iter().collect();
        if names.is_empty() {
            return Err(Invalid::EmptySet);
        }
        Ok(Self(names))
    }

    /// The names, in their order.
    pub fn iter(&self) -> impl Iterator<Item = &Name> {
        self.0.iter()
    }

    /// Whether it holds `name`.
    #[must_use]
    pub fn contains(&self, name: &Name) -> bool {
        self.0.contains(name)
    }
}

/// One or more names, each once, in the order given: the members of an
/// order statement, and of [`Permissions`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameList(Vec<Name>);

impl NameList {
    /// The list of `names`, in their order.
    ///
    /// # Errors
    ///
    /// [`Invalid::EmptySet`] when `names` holds none, [`Invalid::Repeated`]
    /// for the first name given twice.
    pub fn new(names: impl IntoIterator<Item = Name>) -> Result<Self, Invalid> {
        let names: Vec<Name> = names.into_iter().collect();
        if names.is_empty() {
            return Err(Invalid::EmptySet);
        }
        let mut seen = BTreeSet::new();
        for name in &names {
            if !seen.insert(name) {
                return Err(Invalid::Repeated(name.text().to_owned()));
            }
        }
        Ok(Self(names))
    }

    /// The names, in their order.
    #[must_use]
    pub fn names(&self) -> &[Name] {
        &self.0
    }
}

/// `text` checked as printable ASCII without a double quote, CIL's quoted
/// string (`"[^"\n\0]*"`, `cil_lexer.l`) kept to what a person can read.
fn printable(text: &str, what: &'static str) -> Result<(), Invalid> {
    if text.is_empty() {
        return Err(Invalid::EmptyText(what));
    }
    match text
        .chars()
        .find(|&character| !(' '..='~').contains(&character) || character == '"')
    {
        Some(character) => Err(Invalid::TextCharacter { what, character }),
        None => Ok(()),
    }
}

/// The permissions of a class or a common, in the order that gives each
/// its bit: a [`NameList`] of at most [`MOST_PERMISSIONS`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permissions(NameList);

impl Permissions {
    /// `names` as permissions.
    ///
    /// # Errors
    ///
    /// [`Invalid::Permissions`] for more than [`MOST_PERMISSIONS`].
    pub fn new(names: NameList) -> Result<Self, Invalid> {
        let count = names.names().len();
        if count > MOST_PERMISSIONS {
            return Err(Invalid::Permissions(count));
        }
        Ok(Self(names))
    }

    /// The permissions, in their order.
    #[must_use]
    pub fn names(&self) -> &[Name] {
        self.0.names()
    }
}

/// A part of one line a person reads: printable ASCII without a double
/// quote, no blank at either end.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Phrase(String);

impl Phrase {
    /// `text` as a phrase.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when `text` is empty, holds a character that is not
    /// printable ASCII or is a double quote, or begins or ends with a
    /// blank.
    pub fn new(text: &str) -> Result<Self, Invalid> {
        printable(text, "a phrase")?;
        if text.trim() != text {
            return Err(Invalid::PhraseBlank(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The phrase's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// Why statements are in the policy (decision 0411, rule 3): an item of the
/// base every image holds, or the field of one program's description that
/// asks for them. Printed as the comment line above the statements it
/// gives -- `the base: ` and the item, or the program, `: ` and the field --
/// and read back from there. The base's come first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// An item of the base policy.
    Base(Phrase),
    /// A field of a program's description.
    Program {
        /// The program, by its name.
        program: Name,
        /// The field, as its description names it.
        field: Phrase,
    },
}

impl Reason {
    /// The reason `text` says, as its comment line holds it.
    ///
    /// # Errors
    ///
    /// [`Invalid::ReasonForm`] when `text` is of neither form, or the
    /// [`Invalid`] of its program's name or its phrase.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if let Some(item) = text.strip_prefix(BASE) {
            return Ok(Self::Base(Phrase::new(item)?));
        }
        let Some((program, field)) = text.split_once(": ") else {
            return Err(Invalid::ReasonForm(text.to_owned()));
        };
        Ok(Self::Program {
            program: Name::new(program)?,
            field: Phrase::new(field)?,
        })
    }

    /// The reason's text, as its comment line holds it.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Base(item) => format!("{BASE}{}", item.text()),
            Self::Program { program, field } => format!("{program}: {}", field.text()),
        }
    }
}

/// The name of a kind of file system, as the kernel registers it and
/// `fsuse` and `genfscon` name it: ASCII letters, digits, `.`, `_` and `-`,
/// a letter or a digit first (`9p`, `fuse.portal`), at most
/// [`LONGEST_NAME`] bytes. CIL takes any text without a control character
/// there (`cil_verify_ocon_name`); the kernel's names are of this form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileSystemName(String);

impl FileSystemName {
    /// `text` as a file system's name.
    ///
    /// # Errors
    ///
    /// [`Invalid::FileSystemName`] when `text` is of another form.
    pub fn new(text: &str) -> Result<Self, Invalid> {
        let starts = text
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric());
        let holds = text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character));
        if !starts || !holds || text.len() > LONGEST_NAME {
            return Err(Invalid::FileSystemName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The name's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FileSystemName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A file context's pattern: a regular expression over a path, as
/// `file_contexts(5)` reads one, written in CIL's double quotes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilePattern(String);

impl FilePattern {
    /// `text` as a pattern.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when `text` is empty, does not begin with `/`, or holds
    /// a blank or a character that is not printable ASCII or is a double
    /// quote.
    pub fn new(text: &str) -> Result<Self, Invalid> {
        printable(text, "a file context's pattern")?;
        if !text.starts_with('/') {
            return Err(Invalid::Relative(text.to_owned()));
        }
        if text.contains(' ') {
            return Err(Invalid::PatternBlank(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The pattern's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// A path inside a file system that labels its files by `genfscon`: `/`
/// for the whole, or a deeper one for `proc` and its like.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileSystemPath(String);

impl FileSystemPath {
    /// `text` as a path.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when `text` is empty, does not begin with `/`, or holds
    /// a character that is not printable ASCII or is a double quote.
    pub fn new(text: &str) -> Result<Self, Invalid> {
        printable(text, "a file system's path")?;
        if !text.starts_with('/') {
            return Err(Invalid::Relative(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The path's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// The name of one file a type transition names: matched against the last
/// part of a new file's path, so it holds no `/`; never `*`, which CIL reads
/// as no name at all.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectName(String);

impl ObjectName {
    /// `text` as an object name.
    ///
    /// # Errors
    ///
    /// [`Invalid`] when `text` is empty, holds a character that is not
    /// printable ASCII, a double quote or a `/`, or is `*`.
    pub fn new(text: &str) -> Result<Self, Invalid> {
        printable(text, "an object name")?;
        if text.contains('/') || text == "*" {
            return Err(Invalid::ObjectName(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The name's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::decision_table::{Condition, Pair, judge};

    use super::{
        FilePattern, FileSystemName, FileSystemPath, Invalid, LONGEST_NAME, MOST_PERMISSIONS, Name,
        NameList, NameSet, ObjectName, Permissions, Phrase, Reason, printable,
    };

    /// A condition's deciding pair of rules, as the judge names it.
    fn pair(condition: &str, one: &str, other: &str) -> Pair {
        Pair {
            condition: condition.to_owned(),
            one: one.to_owned(),
            other: other.to_owned(),
        }
    }

    /// A text of `length` bytes: `first`, then `then`, then `x` to the
    /// length.
    fn padded(first: char, then: char, length: usize) -> String {
        let mut text = format!("{first}{then}");
        while text.len() < length {
            text.push('x');
        }
        text
    }

    /// The three lengths around [`LONGEST_NAME`], a table's levels.
    const LENGTHS: [usize; 3] = [LONGEST_NAME - 1, LONGEST_NAME, LONGEST_NAME + 1];

    fn name(text: &str) -> Name {
        Name::new(text).expect("a name")
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (libsepol 3.12.2 `cil_verify_name`).
    #[test]
    fn a_name_is_a_letter_then_letters_digits_underscores_and_hyphens() {
        assert_eq!(name("unbound_t").text(), "unbound_t");
        assert_eq!(name("a-1_B").to_string(), "a-1_B");
        assert_eq!(Name::new(""), Err(Invalid::EmptyName));
        assert_eq!(Name::new("1a"), Err(Invalid::NameStart("1a".to_owned())));
        assert_eq!(Name::new("_a"), Err(Invalid::NameStart("_a".to_owned())));
        assert_eq!(
            Name::new("a.b"),
            Err(Invalid::NameCharacter {
                name: "a.b".to_owned(),
                character: '.'
            })
        );
        assert_eq!(
            Name::new("a\u{e9}").expect_err("not ASCII").to_string(),
            "the name `a\u{e9}` holds `\u{e9}`: a name is ASCII letters, digits, `_` and `-`"
        );
    }

    /// Verifies: M4.311. Technique: boundary. Oracle: specification
    /// (`CIL_MAX_NAME_LENGTH`).
    #[test]
    fn a_name_is_at_most_two_thousand_and_forty_seven_bytes() {
        let shorter = "a".repeat(LONGEST_NAME - 1);
        assert_eq!(name(&shorter).text().len(), LONGEST_NAME - 1);
        let longest = "a".repeat(LONGEST_NAME);
        assert_eq!(name(&longest).text().len(), LONGEST_NAME);
        let longer = "a".repeat(LONGEST_NAME + 1);
        assert_eq!(
            Name::new(&longer),
            Err(Invalid::NameLength(LONGEST_NAME + 1))
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (`__cil_is_reserved_name`).
    #[test]
    fn a_reserved_word_is_no_name() {
        for word in [
            "all",
            "self",
            "notself",
            "other",
            "range",
            "and",
            "or",
            "not",
            "xor",
            "eq",
            "neq",
            "unordered",
        ] {
            assert_eq!(Name::new(word), Err(Invalid::ReservedName(word.to_owned())));
        }
        assert_eq!(
            Name::new("self").expect_err("reserved").to_string(),
            "`self` is a word CIL reserves, and names nothing: choose another name"
        );
        assert_eq!(name("selfish").text(), "selfish");
    }

    /// Verifies: M4.311. Technique: partition. Oracle: relation.
    #[test]
    fn a_set_of_names_is_sorted_held_once_and_never_empty() {
        let set = NameSet::new([name("write"), name("read"), name("write")]).expect("a set");
        assert_eq!(
            set.iter().map(Name::text).collect::<Vec<_>>(),
            ["read", "write"]
        );
        assert!(set.contains(&name("read")));
        assert!(!set.contains(&name("open")));
        assert_eq!(NameSet::new([]), Err(Invalid::EmptySet));
    }

    /// Verifies: M4.311. Technique: partition. Oracle: relation.
    #[test]
    fn a_list_names_at_least_one_member_each_once_in_its_order() {
        assert_eq!(
            NameList::new([name("b"), name("a")])
                .expect("once each")
                .names(),
            [name("b"), name("a")]
        );
        assert_eq!(
            NameList::new([name("a"), name("b"), name("a")]),
            Err(Invalid::Repeated("a".to_owned()))
        );
        assert_eq!(NameList::new([]), Err(Invalid::EmptySet));
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (`cil_lexer.l`'s quoted string, kept to printable ASCII).
    #[test]
    fn a_phrase_is_printable_without_blanks_around_it() {
        assert_eq!(
            Phrase::new("places.state").expect("a phrase").text(),
            "places.state"
        );
        assert_eq!(Phrase::new(""), Err(Invalid::EmptyText("a phrase")));
        assert_eq!(
            Phrase::new("a\nb"),
            Err(Invalid::TextCharacter {
                what: "a phrase",
                character: '\n'
            })
        );
        assert_eq!(
            Phrase::new(" a"),
            Err(Invalid::PhraseBlank(" a".to_owned()))
        );
        assert_eq!(
            Phrase::new("say \"x\"").expect_err("a quote").to_string(),
            "a phrase holds the character '\"': it may hold printable ASCII but a double quote"
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (decision 0411, rule 3).
    #[test]
    fn a_reason_is_the_base_or_a_field_of_a_programs_description() {
        let base = Reason::read("the base: MLS").expect("the base's");
        assert_eq!(base, Reason::Base(Phrase::new("MLS").expect("a phrase")));
        assert_eq!(base.text(), "the base: MLS");
        let program = Reason::read("unbound: places.state: a").expect("a program's");
        assert_eq!(
            program,
            Reason::Program {
                program: name("unbound"),
                field: Phrase::new("places.state: a").expect("a phrase"),
            }
        );
        assert_eq!(program.text(), "unbound: places.state: a");
        assert!(base < program);
        assert_eq!(
            Reason::read("why").expect_err("no form").to_string(),
            "`why` is no reason: say `the base: ` and the item, or a program's name, `: ` and \
             the field of its description"
        );
        assert_eq!(
            Reason::read("1a: b"),
            Err(Invalid::NameStart("1a".to_owned()))
        );
        assert_eq!(
            Reason::read("the base:  a"),
            Err(Invalid::PhraseBlank(" a".to_owned()))
        );
        assert_eq!(
            Reason::read("unbound:  a"),
            Err(Invalid::PhraseBlank(" a".to_owned()))
        );
    }

    /// Verifies: M4.311. Technique: boundary. Oracle: specification
    /// (`CIL_PERMS_PER_CLASS`, libsepol 3.12.2).
    #[test]
    fn a_class_holds_at_most_the_bits_of_an_access_vector() {
        let names = |count: usize| {
            NameList::new((0..count).map(|number| name(&format!("p{number}")))).expect("a list")
        };
        assert_eq!(
            Permissions::new(names(MOST_PERMISSIONS - 1))
                .expect("thirty-one")
                .names()
                .len(),
            MOST_PERMISSIONS - 1
        );
        assert_eq!(
            Permissions::new(names(MOST_PERMISSIONS))
                .expect("thirty-two")
                .names()
                .len(),
            MOST_PERMISSIONS
        );
        assert_eq!(
            Permissions::new(names(MOST_PERMISSIONS + 1))
                .expect_err("thirty-three")
                .to_string(),
            "33 permissions are more than the 32 bits of an access vector: split the class"
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification (the
    /// kernel's file system type names; `cil_verify_ocon_name`).
    #[test]
    fn a_file_system_is_named_as_the_kernel_names_its_type() {
        for text in ["9p", "fuse.portal", "proc", "cgroup2", "rpc_pipefs", "x-y"] {
            assert_eq!(
                FileSystemName::new(text)
                    .expect("a file system")
                    .to_string(),
                text
            );
        }
        for text in ["", ".a", "a b", "a/b", "a\"b"] {
            assert_eq!(
                FileSystemName::new(text),
                Err(Invalid::FileSystemName(text.to_owned()))
            );
        }
        assert_eq!(
            FileSystemName::new(&"a".repeat(LONGEST_NAME + 1)),
            Err(Invalid::FileSystemName("a".repeat(LONGEST_NAME + 1)))
        );
        assert_eq!(
            FileSystemName::new(&"a".repeat(LONGEST_NAME))
                .expect("the longest")
                .text()
                .len(),
            LONGEST_NAME
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (`file_contexts(5)`, genfscon).
    #[test]
    fn a_pattern_and_a_file_system_path_begin_with_a_slash() {
        assert_eq!(
            FilePattern::new("/var/lib/unbound(/.*)?")
                .expect("a pattern")
                .text(),
            "/var/lib/unbound(/.*)?"
        );
        assert_eq!(
            FilePattern::new("var"),
            Err(Invalid::Relative("var".to_owned()))
        );
        assert_eq!(
            FilePattern::new(""),
            Err(Invalid::EmptyText("a file context's pattern"))
        );
        assert_eq!(
            FilePattern::new("/a b").expect_err("a blank").to_string(),
            "the pattern `/a b` holds a blank, which ends a pattern in file_contexts(5)"
        );
        assert_eq!(FileSystemPath::new("/").expect("the root").text(), "/");
        assert_eq!(
            FileSystemPath::new("net")
                .expect_err("relative")
                .to_string(),
            "the path `net` does not begin with `/`, as a path in a file system does"
        );
        assert_eq!(
            FileSystemPath::new(""),
            Err(Invalid::EmptyText("a file system's path"))
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (the CIL reference on typetransition's object name).
    #[test]
    fn an_object_name_is_one_file_and_never_the_star() {
        assert_eq!(
            ObjectName::new("__kmsg__").expect("a name").text(),
            "__kmsg__"
        );
        assert_eq!(
            ObjectName::new("*"),
            Err(Invalid::ObjectName("*".to_owned()))
        );
        assert_eq!(
            ObjectName::new("a/b"),
            Err(Invalid::ObjectName("a/b".to_owned()))
        );
    }

    /// Verifies: M4.311. Technique: decision-table, boundary. Oracle:
    /// specification (`cil_verify_name`, `CIL_MAX_NAME_LENGTH`, libsepol
    /// 3.12.2). Each of the three conditions decides by the pair named; a
    /// reserved word, the fourth, is judged word by word by
    /// `a_reserved_word_is_no_name`.
    #[test]
    fn a_name_is_decided_by_its_first_character_the_rest_and_its_length() {
        let conditions = [
            Condition {
                name: "first",
                levels: &["letter", "digit", "underscore"],
            },
            Condition {
                name: "rest",
                levels: &["allowed", "dot"],
            },
            Condition {
                name: "length",
                levels: &["below", "at", "over"],
            },
        ];
        let text = |rule: &[usize]| {
            padded(
                ['a', '9', '_'][rule[0]],
                ['-', '.'][rule[1]],
                LENGTHS[rule[2]],
            )
        };
        let judged = judge(
            &conditions,
            |rule| Name::new(&text(rule)).map(|_| ()),
            |rule| {
                let text = text(rule);
                match rule {
                    [1 | 2, _, _] => Err(Invalid::NameStart(text)),
                    [0, 1, _] => Err(Invalid::NameCharacter {
                        name: text,
                        character: '.',
                    }),
                    [0, 0, 2] => Err(Invalid::NameLength(LONGEST_NAME + 1)),
                    _ => Ok(()),
                }
            },
        )
        .expect("the specification's verdict");
        assert_eq!(judged.rules(), 18);
        let first = "first=letter, rest=allowed, length=below";
        assert_eq!(
            judged.pairs(),
            Ok(vec![
                pair("first", first, "first=digit, rest=allowed, length=below"),
                pair("rest", first, "first=letter, rest=dot, length=below"),
                pair("length", first, "first=letter, rest=allowed, length=over"),
            ])
        );
    }

    /// Verifies: M4.311. Technique: decision-table, boundary. Oracle:
    /// specification (the kernel's file system type names; at most
    /// [`LONGEST_NAME`] bytes).
    #[test]
    fn a_file_system_name_is_decided_by_its_first_character_the_rest_and_its_length() {
        let conditions = [
            Condition {
                name: "first",
                levels: &["letter", "digit", "dot"],
            },
            Condition {
                name: "rest",
                levels: &["allowed", "slash"],
            },
            Condition {
                name: "length",
                levels: &["below", "at", "over"],
            },
        ];
        let judged = judge(
            &conditions,
            |rule| {
                let text = padded(
                    ['a', '9', '.'][rule[0]],
                    ['-', '/'][rule[1]],
                    LENGTHS[rule[2]],
                );
                FileSystemName::new(&text).is_ok()
            },
            |rule| rule[0] != 2 && rule[1] == 0 && rule[2] != 2,
        )
        .expect("the specification's verdict");
        assert_eq!(judged.rules(), 18);
        let first = "first=letter, rest=allowed, length=below";
        assert_eq!(
            judged.pairs(),
            Ok(vec![
                pair("first", first, "first=dot, rest=allowed, length=below"),
                pair("rest", first, "first=letter, rest=slash, length=below"),
                pair("length", first, "first=letter, rest=allowed, length=over"),
            ])
        );
    }

    /// Verifies: M4.311. Technique: decision-table. Oracle: specification
    /// (CIL's quoted string, `cil_lexer.l`, kept to printable ASCII).
    #[test]
    fn a_quoted_text_is_decided_by_its_emptiness_what_lies_outside_and_its_quotes() {
        let conditions = [
            Condition {
                name: "letters",
                levels: &["none", "some"],
            },
            Condition {
                name: "outside",
                levels: &["none", "tab", "e-acute"],
            },
            Condition {
                name: "quote",
                levels: &["none", "quote"],
            },
        ];
        let refused = |character| {
            Err(Invalid::TextCharacter {
                what: "a text",
                character,
            })
        };
        let judged = judge(
            &conditions,
            |rule| {
                let text = format!(
                    "{}{}{}",
                    ["", "a"][rule[0]],
                    ["", "\t", "\u{e9}"][rule[1]],
                    ["", "\""][rule[2]]
                );
                printable(&text, "a text")
            },
            |rule| match rule {
                [0, 0, 0] => Err(Invalid::EmptyText("a text")),
                [_, 1, _] => refused('\t'),
                [_, 2, _] => refused('\u{e9}'),
                [_, 0, 1] => refused('"'),
                _ => Ok(()),
            },
        )
        .expect("the specification's verdict");
        assert_eq!(judged.rules(), 12);
        let empty = "letters=none, outside=none, quote=none";
        assert_eq!(
            judged.pairs(),
            Ok(vec![
                pair("letters", empty, "letters=some, outside=none, quote=none"),
                pair("outside", empty, "letters=none, outside=tab, quote=none"),
                pair("quote", empty, "letters=none, outside=none, quote=quote"),
            ])
        );
    }

    /// Verifies: M4.311. Technique: decision-table. Oracle: specification
    /// (the CIL reference on typetransition's object name: one file's
    /// name, `*` none at all; a quoted string kept to printable ASCII).
    /// The two operands of the second decision, a `/` and the star, are
    /// disjoint: each decides by its pair against a plain name.
    #[test]
    fn an_object_name_is_decided_by_what_it_holds_and_its_shape() {
        let conditions = [
            Condition {
                name: "shape",
                levels: &["plain", "slash", "star"],
            },
            Condition {
                name: "outside",
                levels: &["none", "tab"],
            },
        ];
        let text =
            |rule: &[usize]| format!("{}{}", ["key", "a/b", "*"][rule[0]], ["", "\t"][rule[1]]);
        let judged = judge(
            &conditions,
            |rule| ObjectName::new(&text(rule)).map(|_| ()),
            |rule| match rule {
                [_, 1] => Err(Invalid::TextCharacter {
                    what: "an object name",
                    character: '\t',
                }),
                [0, 0] => Ok(()),
                _ => Err(Invalid::ObjectName(text(rule))),
            },
        )
        .expect("the specification's verdict");
        assert_eq!(judged.rules(), 6);
        let plain = "shape=plain, outside=none";
        assert_eq!(
            judged.pairs(),
            Ok(vec![
                pair("shape", plain, "shape=slash, outside=none"),
                pair("outside", plain, "shape=plain, outside=tab"),
            ])
        );
        assert_eq!(
            ObjectName::new("*"),
            Err(Invalid::ObjectName("*".to_owned())),
            "the star decides against a plain name"
        );
    }
}
