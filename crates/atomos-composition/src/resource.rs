// SPDX-License-Identifier: Apache-2.0

//! The parameters of each kind of resource (decision 0275 points 1 and 2):
//! the typed value a module declares -- a file, a unit, an account -- in the
//! words its administrator knows, never a command that makes it. Each is a
//! record of validated types, so that what its realiser writes cannot be
//! made to say more than was declared; [`crate::Resource`] is the closed set
//! of them, and derives each one's footprint.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_objects::{
    Aggregate, DirectiveName, DropInTarget, HttpsUrl, Invalid, Line, ModuleName, Name, NormalPath,
    Object, ParameterName, Port, ProjectPath, SectionName, SysctlKey, TreePath, UnitName, Variable,
    Word,
};
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::ser::{SerializeTuple as _, Serializer};
use serde::{Deserialize, Serialize};

use crate::footprint::{Grants, Read};

/// A file's or a directory's permission bits: at most `07777`, written as
/// four octal digits (`0644`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Mode(u16);

impl Mode {
    /// `0644`: its owner reads and writes it, everybody else reads it --
    /// a file of the system's configuration.
    pub const READ_BY_ALL: Self = Self(0o644);

    /// `0777`: a symbolic link's, which Linux gives every link and never
    /// reads (symlink(7)).
    pub const LINK: Self = Self(0o777);

    /// The bits `mode` holds.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a mode beyond `07777`.
    pub fn new(mode: u16) -> Result<Self, Invalid> {
        if mode > 0o7777 {
            return Err(Invalid {
                what: "mode",
                why: "it has a bit beyond 07777",
            });
        }
        Ok(Self(mode))
    }

    /// The permission bits of a file's whole mode as the kernel keeps it,
    /// `st_mode`: its type's bits dropped.
    #[must_use]
    pub fn permissions(mode: u32) -> Self {
        // At most 07777 once masked, which 16 bits hold.
        Self(u16::try_from(mode & 0o7777).unwrap_or_default())
    }

    /// The bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// The mode `text` spells: four octal digits.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for any other text.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if text.len() != 4 || !text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return Err(Invalid {
                what: "mode",
                why: "it is not four octal digits",
            });
        }
        Ok(Self(
            text.bytes()
                .fold(0, |mode, digit| mode * 8 + u16::from(digit - b'0')),
        ))
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:04o}", self.0)
    }
}

/// Who owns an entry: an account and a group, by name; `root`'s identifiers
/// are 0 by definition, any other's the accounts' owner's to give, so
/// naming one is a read of it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "owner")]
pub struct Owner {
    /// The account.
    pub user: Name,
    /// The group.
    pub group: Name,
}

/// A piece of a value: text, or an identifier the accounts' owner gives,
/// named rather than copied -- so that naming it reads that account or
/// group alone (`account:<name>`), never the whole of passwd, by
/// construction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Piece {
    /// Text.
    Text(Line),
    /// The user identifier of an account.
    Uid(Name),
    /// The group identifier of a group.
    Gid(Name),
}

/// A value of one line, made of pieces: a directive's value, a line of a
/// file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Value(pub Vec<Piece>);

impl Value {
    /// A value of text alone.
    #[must_use]
    pub fn text(line: Line) -> Self {
        Self(vec![Piece::Text(line)])
    }
}

/// A typed structured value, in one encoding and with an order: a map's
/// keys sorted by construction, no floating-point number (which has no one
/// text), every text a [`Line`], lists and maps nested at most
/// [`Structured::NESTING`] deep -- checked as it is made ([`Structured::new`]),
/// so that every value made has a canonical text its reader takes back.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "Form")]
pub struct Structured {
    form: Form,
    nesting: usize,
}

/// What a structured value is, its parts structured values themselves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Form {
    /// Text.
    Text(Line),
    /// An integer.
    Integer(i64),
    /// A truth value.
    Boolean(bool),
    /// A list.
    List(Vec<Structured>),
    /// A map, by its keys.
    Map(BTreeMap<Line, Structured>),
}

impl Structured {
    /// How deep lists and maps nest at most: a text, an integer and a truth
    /// value are at 0, a list or a map of them at 1. Deeper than any
    /// configuration atomos writes, and shallow enough that the value's
    /// term, at the deepest place a declaration holds one, stays within its
    /// reader's bound.
    pub const NESTING: usize = 20;

    /// The value `form` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a list or a map that nests deeper than
    /// [`Structured::NESTING`].
    pub fn new(form: Form) -> Result<Self, Invalid> {
        let nesting = match &form {
            Form::Text(_) | Form::Integer(_) | Form::Boolean(_) => 0,
            Form::List(items) => 1 + items.iter().map(|item| item.nesting).max().unwrap_or(0),
            Form::Map(entries) => {
                1 + entries
                    .values()
                    .map(|value| value.nesting)
                    .max()
                    .unwrap_or(0)
            }
        };
        if nesting > Self::NESTING {
            return Err(Invalid {
                what: "structured value",
                why: "its lists and maps nest deeper than 20",
            });
        }
        Ok(Self { form, nesting })
    }

    /// What it is.
    #[must_use]
    pub const fn form(&self) -> &Form {
        &self.form
    }
}

/// The format a structured value is written in, each by its one writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// JSON.
    Json,
    /// `key=value` lines, sorted by key, as os-release(5) writes them.
    KeyValue,
}

/// What a file holds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Content {
    /// Text, line by line, each line ended by a line feed.
    Lines(Vec<Value>),
    /// A typed value, written by its format's writer.
    Structured {
        /// The format.
        format: Format,
        /// The value.
        value: Structured,
    },
    /// A template, line by line, and the values it is rendered with
    /// (atomos-template).
    Template {
        /// The template's lines.
        source: Vec<Line>,
        /// The values.
        values: Structured,
    },
    /// A file of the project, copied byte for byte.
    Project(ProjectPath),
    /// A download's bytes, by its name, as the lock pins them.
    Download(Name),
    /// The bytes a program action laid, by their SHA-256: what lifting
    /// reads back of an action's layer (decision 0326 point 14, roadmap
    /// M15.95), carried by an [`crate::Observed`] resource, which is never
    /// realised again -- no realiser has bytes for it.
    Laid([u8; 32]),
}

/// A file, whole.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "file")]
pub struct File {
    /// Where.
    pub path: NormalPath,
    /// What it holds.
    pub content: Content,
    /// Its mode.
    pub mode: Mode,
    /// Its owner.
    pub owner: Owner,
    /// Whether it takes the place of a file a package ships: the package
    /// stays its owner, the resource is its writer (decision 0275 point 5
    /// (b)).
    pub replaces: bool,
}

/// A directory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "directory")]
pub struct Directory {
    /// Where.
    pub path: NormalPath,
    /// Its mode.
    pub mode: Mode,
    /// Its owner.
    pub owner: Owner,
    /// Whether it holds nothing but what is declared within it: then it
    /// claims everything below its path (containment).
    pub exclusive: bool,
}

/// A symbolic link.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "link")]
pub struct Link {
    /// Where.
    pub path: NormalPath,
    /// What it points at, as written into the link.
    pub target: TreePath,
    /// Whether it takes the place of an entry a package ships.
    pub replaces: bool,
}

/// A section's directives, in the order systemd reads them.
pub type Directives = Vec<(DirectiveName, Value)>;

/// A unit file's or a drop-in's sections, by name.
pub type Sections = BTreeMap<SectionName, Directives>;

/// A unit's definition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "unit")]
pub struct Unit {
    /// Its name.
    pub name: UnitName,
    /// Its sections.
    pub sections: Sections,
}

/// A drop-in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "drop-in")]
pub struct DropIn {
    /// What it changes.
    pub target: DropInTarget,
    /// Its name, without `.conf`.
    pub name: Name,
    /// Its sections.
    pub sections: Sections,
}

/// How a unit is started.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Start {
    /// Wanted by another unit.
    WantedBy(UnitName),
    /// Required by another unit.
    RequiredBy(UnitName),
    /// Known by another name too.
    Alias(UnitName),
    /// Never started: a link to `/dev/null`.
    Masked,
}

/// A unit's enablement: the link that says how it is started.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "enablement")]
pub struct Enablement {
    /// The unit.
    pub unit: UnitName,
    /// How.
    pub start: Start,
}

/// An identifier: given by the accounts' owner, or fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Identifier {
    /// The accounts' owner gives it.
    Allocated,
    /// Fixed.
    Fixed(u32),
}

/// What an account is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// A service's: the system's range, no login.
    System,
    /// A person's.
    Person,
}

/// An account, contributed to the accounts' owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "account")]
pub struct Account {
    /// Its name.
    pub name: Name,
    /// What it is for.
    pub class: Class,
    /// Its user identifier.
    pub uid: Identifier,
    /// The groups it is a member of beyond its own.
    pub groups: BTreeSet<Name>,
    /// Its shell.
    pub shell: NormalPath,
    /// Its home, its own.
    pub home: Option<NormalPath>,
}

/// A group, contributed to the accounts' owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "group")]
pub struct Group {
    /// Its name.
    pub name: Name,
    /// Its group identifier.
    pub gid: Identifier,
}

/// A kernel parameter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "sysctl")]
pub struct Sysctl {
    /// The key.
    pub key: SysctlKey,
    /// Its value.
    pub value: Line,
}

/// What is decided of a kernel module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Setting {
    /// Loaded at boot.
    Load,
    /// Given options whenever it is loaded.
    Options(Line),
    /// Never loaded.
    Block,
}

/// A kernel module's setting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "kmod")]
pub struct KernelModule {
    /// The module.
    pub name: ModuleName,
    /// What is decided of it.
    pub setting: Setting,
}

/// A parameter of the kernel's command line, contributed to the command
/// line's owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "cmdline")]
pub struct Cmdline {
    /// The parameter.
    pub parameter: ParameterName,
    /// Its value; none for a flag.
    pub value: Option<Word>,
}

/// A directory systemd-tmpfiles makes at boot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "tmpfiles")]
pub struct Tmpfiles {
    /// The path.
    pub path: NormalPath,
    /// Its mode.
    pub mode: Mode,
    /// Its owner.
    pub owner: Owner,
}

/// A firewall's opening of a port to zones, contributed to the ruleset's
/// owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "opening")]
pub struct Opening {
    /// The unit that listens.
    pub unit: UnitName,
    /// The port.
    pub port: Port,
    /// The zones it is opened to, each one the configuration declares.
    pub zones: BTreeSet<Name>,
}

/// A credential the keyring hands a unit, contributed to its table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "credential")]
pub struct Credential {
    /// The unit.
    pub unit: UnitName,
    /// The credential's name.
    pub name: Name,
    /// The vault's entry it is made from.
    pub entry: Name,
}

/// A unit whose failure fails the boot's assessment, contributed to it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "boot-critical")]
pub struct BootCritical {
    /// The unit.
    pub unit: UnitName,
}

/// An aggregate's owner: where it is written and the owner's own
/// parameters, to which its composer adds every contribution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "owns")]
pub struct Owns {
    /// The aggregate.
    pub aggregate: Aggregate,
    /// The files it is written to.
    pub paths: BTreeSet<NormalPath>,
    /// The owner's own parameters.
    pub parameters: Structured,
}

/// A structured edit of one key of a file the tree already holds
/// (decision 0275 point 2, F5 (a)).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "edit")]
pub struct Edit {
    /// The file.
    pub path: NormalPath,
    /// Its format, whose editor sets the key.
    pub format: Format,
    /// The key.
    pub key: Name,
    /// Its value.
    pub value: Line,
}

/// A download through the one cache, by its name: its bytes are held to
/// the digest the lock pins for that name (the pluginboundary study's
/// finding, report §7), and the lock's digest to the one a person or a
/// block reviewed, where one did (decision 0275 as amended 2026-12-28).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "download")]
pub struct Download {
    /// Its name, by which the lock pins it.
    pub name: Name,
    /// Where it is fetched from.
    pub url: HttpsUrl,
    /// Whether these exact bytes were reviewed, and as which SHA-256.
    pub reviewed: Reviewed,
}

/// Whether a download's exact bytes were reviewed (decision 0275 as
/// amended 2026-12-28): the module says what was reviewed, the lock what
/// the image is built from, and the build refuses a lock whose digest is
/// not the reviewed one -- before anything is fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Reviewed {
    /// Reviewed as the bytes of this SHA-256: the lock's pin must name it.
    #[serde(rename = "reviewed")]
    Sha256(#[serde(with = "crate::term::digest")] [u8; 32]),
    /// No one reviewed it: the lock's pin is taken as it is.
    #[serde(rename = "unreviewed")]
    Unreviewed,
}

/// The opaque command (decision 0275 point 8): a program and its argument
/// list, never a shell, run at build time alone, in the image's build
/// sandbox, with the rights its grants give it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "command")]
pub struct Command {
    /// The program, by its path in the image.
    pub program: NormalPath,
    /// Its arguments, each one argument.
    pub arguments: Vec<Line>,
    /// The variables it is given besides the sandbox's own.
    pub environment: BTreeMap<Variable, Line>,
    /// What its standard input reads, line by line; nothing for none.
    pub input: Vec<Line>,
    /// What it generates, each claimed exclusively: decision 0275 point
    /// 2's "that step's declared output".
    pub outputs: BTreeSet<Output>,
    /// Its rights beyond its place's and its outputs.
    pub grants: Grants,
    /// What it says it reads, which orders it after what writes those.
    pub reads: BTreeSet<Read>,
}

/// What a command generates: a path, or everything at and below one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Output {
    /// A file, a link or a directory alone.
    Path(NormalPath),
    /// Everything at and below a directory.
    Subtree(NormalPath),
}

impl Output {
    /// The object a command claims for it.
    #[must_use]
    pub fn object(&self) -> Object {
        match self {
            Self::Path(path) => Object::Path(path.clone()),
            Self::Subtree(path) => Object::Subtree(path.clone()),
        }
    }
}

impl From<Mode> for String {
    fn from(mode: Mode) -> Self {
        mode.to_string()
    }
}

impl TryFrom<String> for Mode {
    type Error = Invalid;

    fn try_from(text: String) -> Result<Self, Invalid> {
        Self::read(&text)
    }
}

/// A piece's term: a text is its atom, bare beside the lists of the
/// identifiers -- `(uid kea)`, `(gid adm)` --, so that a line of text is
/// written as it reads. serde's derive cannot write it: it writes a variant
/// without its word only as its type's last and reads it back only through
/// a buffer of its own, which keeps a list's items and loses that its head
/// is a word; so a piece's term is written here, in serde's data model,
/// and read by the visitor below.
impl Serialize for Piece {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (word, name) = match self {
            Self::Text(line) => return line.serialize(serializer),
            Self::Uid(name) => ("uid", name),
            Self::Gid(name) => ("gid", name),
        };
        let mut list = serializer.serialize_tuple(2)?;
        list.serialize_element(word)?;
        list.serialize_element(name)?;
        list.end()
    }
}

impl<'de> Deserialize<'de> for Piece {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PieceVisitor)
    }
}

/// The visitor of a piece: a text, or the list of `uid` or `gid` and a
/// name.
struct PieceVisitor;

impl<'de> Visitor<'de> for PieceVisitor {
    type Value = Piece;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a line of text, or the list of uid or gid and a name")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Piece, E> {
        Line::read(text).map(Piece::Text).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Piece, A::Error> {
        let identifier = match items.next_element::<String>()?.as_deref() {
            Some("uid") => Piece::Uid,
            Some("gid") => Piece::Gid,
            Some(other) => return Err(de::Error::unknown_variant(other, &["uid", "gid"])),
            None => return Err(de::Error::invalid_length(0, &self)),
        };
        items
            .next_element()?
            .map(identifier)
            .ok_or_else(|| de::Error::invalid_length(1, &self))
    }
}

/// A structured value's term is its form's: how deep it nests is worked
/// out again as it is read.
impl Serialize for Structured {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.form.serialize(serializer)
    }
}

impl TryFrom<Form> for Structured {
    type Error = Invalid;

    fn try_from(form: Form) -> Result<Self, Invalid> {
        Self::new(form)
    }
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;

    use super::{
        Class, Content, Format, Identifier, Mode, Output, Piece, Setting, Start, Structured,
    };
    use crate::footprint::Read;
    use crate::term;

    /// Verifies: REQ-RESOURCE-2. Technique: boundary value analysis (07777,
    /// 010000) and syntax (four octal digits). Oracle: specification.
    #[test]
    fn a_mode_is_four_octal_digits_up_to_07777() {
        // Boundary and partition. Oracle: chmod(2)'s permission bits.
        assert_eq!(Mode::new(0o7777).map(Mode::bits), Ok(0o7777));
        // A kernel's whole mode, its type's bits dropped (inode(7)): a
        // regular file's, a directory's with its sticky bit.
        assert_eq!(Mode::permissions(0o100_644).bits(), 0o644);
        assert_eq!(Mode::permissions(0o041_777).bits(), 0o1777);
        assert_eq!(
            Mode::new(0o10000).map_err(|error| error.why),
            Err("it has a bit beyond 07777")
        );
        for (text, bits) in [("0644", 0o644), ("0000", 0), ("7777", 0o7777)] {
            let mode =
                Mode::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((mode.bits(), mode.to_string()), (bits, text.to_owned()));
            assert_eq!(term::text(&mode), text);
            assert_eq!(term::read::<Mode>(text), Ok(mode));
        }
        for text in ["644", "00644", "0648", "064a", ""] {
            assert_eq!(
                Mode::read(text).map_err(|error| error.why),
                Err("it is not four octal digits"),
                "{text}"
            );
        }
    }

    /// The value a term's reader reads from `text`, or its refusal as it
    /// says it: the place, the path and why.
    fn refusal<T: DeserializeOwned>(text: &str) -> Result<T, String> {
        term::read(text).map_err(|error| atomos_error::said(&error))
    }

    /// A reader's refusal of a text, the value read dropped.
    type Refusal = fn(&str) -> Result<(), String>;

    /// `text` read as a `T`, or why it is refused.
    fn of<T: DeserializeOwned>(text: &str) -> Result<(), String> {
        refusal::<T>(text).map(drop)
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax, each variant's word
    /// mutated once. Oracle: specification: the type's words, named.
    #[test]
    fn a_term_that_names_no_variant_is_refused_naming_the_words() {
        let reads = "path, listing, absence, object, project, contributions, pin, tree, \
                     closure, source-date";
        let cases: [(&str, Refusal, &str); 11] = [
            (
                "(pid a)",
                of::<Piece>,
                "line 1, column 1: a word that is none of the words uid, gid",
            ),
            (
                "(float 1)",
                of::<Structured>,
                "line 1, column 1: a word that is none of the words text, integer, boolean, list, \
                 map",
            ),
            (
                "(list (float 1))",
                of::<Structured>,
                "line 1, column 7, at list[0]: a word that is none of the words text, integer, \
                 boolean, list, map",
            ),
            (
                "(map (a (float 1)))",
                of::<Structured>,
                "line 1, column 9, at map[0].value: a word that is none of the words text, \
                 integer, boolean, list, map",
            ),
            (
                "yaml",
                of::<Format>,
                "line 1, column 1: a word that is none of the words json, key-value",
            ),
            (
                "(blob a)",
                of::<Content>,
                "line 1, column 1: a word that is none of the words lines, structured, template, \
                 project, download",
            ),
            (
                "(started-by a)",
                of::<Start>,
                "line 1, column 1: a word that is none of the words wanted-by, required-by, \
                 alias, masked",
            ),
            (
                "auto",
                of::<Identifier>,
                "line 1, column 1: a word that is none of the words allocated, fixed",
            ),
            (
                "unload",
                of::<Setting>,
                "line 1, column 1: a word that is none of the words load, options, block",
            ),
            (
                "(file /x)",
                of::<Output>,
                "line 1, column 1: a word that is none of the words path, subtree",
            ),
            (
                "/x",
                of::<Output>,
                "line 1, column 1: a word that is none of the words path, subtree",
            ),
        ];
        for (text, refusal, why) in cases {
            assert_eq!(refusal(text), Err(why.to_owned()), "{text}");
        }
        assert_eq!(
            of::<Read>("(file /x)"),
            Err(format!(
                "line 1, column 1: a word that is none of the words {reads}"
            ))
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax, each variant's fields
    /// mutated once; boundary value analysis over the nesting. Oracle:
    /// specification, the part refused named.
    #[test]
    fn a_term_whose_fields_spell_no_parameter_is_refused_naming_the_part() {
        let piece = "a line of text, or the list of uid or gid and a name";
        let cases: [(&str, Refusal, String); 11] = [
            (
                "(gid a b)",
                of::<Piece>,
                "line 1, column 8: too many fields: 3, where 2 written".to_owned(),
            ),
            (
                "(gid)",
                of::<Piece>,
                format!("line 1, column 1: its length is 1, not that of {piece}"),
            ),
            (
                "()",
                of::<Piece>,
                format!("line 1, column 1: its length is 0, not that of {piece}"),
            ),
            (
                "(text a b)",
                of::<Structured>,
                "line 1, column 9, at text: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(project a b)",
                of::<Content>,
                "line 1, column 12, at project: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(alias a b)",
                of::<Start>,
                "line 1, column 10, at alias: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(fixed 1 2)",
                of::<Identifier>,
                "line 1, column 10, at fixed: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(options a b)",
                of::<Setting>,
                "line 1, column 12, at options: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(subtree /x /y)",
                of::<Output>,
                "line 1, column 13, at subtree: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(pin a b)",
                of::<Read>,
                "line 1, column 8, at pin: too many fields: 2, where 1 written".to_owned(),
            ),
            (
                "(link /a x no)",
                of::<crate::Resource>,
                "line 1, column 10, at link.target: the text is no absolute path in its one \
                 spelling: it does not start with /"
                    .to_owned(),
            ),
        ];
        for (text, refusal, why) in cases {
            assert_eq!(refusal(text), Err(why), "{text}");
        }
        assert_eq!(
            of::<Structured>(&format!(
                "{}(boolean yes){}",
                "(list ".repeat(Structured::NESTING + 1),
                ")".repeat(Structured::NESTING + 1)
            )),
            Err(
                "line 1, column 1: the value is no structured value: its lists and maps nest \
                 deeper than 20"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition, every variant.
    /// Oracle: specification.
    #[test]
    fn every_fieldless_variant_has_its_word() {
        // Partition: every variant written as its word and read from it.
        // Oracle: the type's grammar.
        fn word<T: serde::Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
            value: T,
            text: &str,
        ) {
            assert_eq!(term::text(&value), text);
            assert_eq!(refusal::<T>(text), Ok(value), "{text}");
        }
        word(Read::Tree, "tree");
        word(Read::SourceDate, "source-date");
        word(Setting::Load, "load");
        word(Setting::Block, "block");
        word(Start::Masked, "masked");
        word(Identifier::Allocated, "allocated");
        word(Format::Json, "json");
        word(Format::KeyValue, "key-value");
        word(Class::System, "system");
        word(Class::Person, "person");
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition -- a piece of each
    /// kind. Oracle: the grammar: a text is its atom, an identifier the
    /// list of its word and its name.
    #[test]
    fn a_piece_is_its_text_or_the_list_of_its_identifier() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Held {
            Piece(Piece),
        }
        let line = |text: &str| {
            atomos_objects::Line::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let name = |text: &str| {
            atomos_objects::Name::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        for (piece, text) in [
            (Piece::Text(line("uid")), "uid"),
            (Piece::Text(line("a b")), "\"a b\""),
            (Piece::Uid(name("kea")), "(uid kea)"),
            (Piece::Gid(name("adm")), "(gid adm)"),
        ] {
            assert_eq!(term::text(&piece), text);
            assert_eq!(refusal::<Piece>(text), Ok(piece));
        }
        // A piece as a variant's one field: an identifier's list follows
        // the variant's word, a text is the one field.
        for (held, text) in [
            (Held::Piece(Piece::Uid(name("kea"))), "(piece uid kea)"),
            (Held::Piece(Piece::Text(line("a"))), "(piece a)"),
        ] {
            assert_eq!(term::text(&held), text);
            assert_eq!(refusal::<Held>(text), Ok(held));
        }
        assert_eq!(
            refusal::<Piece>("\"a\\\\\""),
            Err(
                "line 1, column 1: the value is no line: it ends in a backslash, which joins it \
                 to the next line"
                    .to_owned()
            )
        );
    }
}
