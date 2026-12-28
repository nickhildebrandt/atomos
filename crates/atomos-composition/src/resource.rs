// SPDX-License-Identifier: Apache-2.0

//! The parameters of each kind of resource (decision 0275 points 1 and 2):
//! the typed value a module declares -- a file, a unit, an account -- in the
//! words its administrator knows, never a command that makes it. Each is a
//! record of validated types, so that what its realiser writes cannot be
//! made to say more than was declared; [`crate::Resource`] is the closed set
//! of them, and derives each one's footprint.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::footprint::{Grants, Read};
use crate::name::{
    DirectiveName, HttpsUrl, Invalid, Line, ModuleName, Name, ParameterName, ProjectPath,
    SectionName, SysctlKey, UnitName, Variable, Word,
};
use crate::object::{Aggregate, DropInTarget, Object};
use crate::path::{NormalPath, TreePath};
use crate::record_term::termed_record;
use crate::socket::Port;
use crate::term::{Fields, Term, Termed, atom, refused};

/// A file's or a directory's permission bits: at most `07777`, written as
/// four octal digits (`0644`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mode(u16);

impl Mode {
    /// The bits `mode` holds.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a mode beyond `07777`.
    pub fn new(mode: u16) -> Result<Self, Invalid> {
        if mode > 0o7777 {
            return Err(Invalid {
                text: format!("{mode:o}"),
                what: "mode",
                why: "it has a bit beyond 07777",
            });
        }
        Ok(Self(mode))
    }

    /// The bits.
    #[must_use]
    pub fn bits(self) -> u16 {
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
                text: text.to_owned(),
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Structured {
    form: Form,
    nesting: usize,
}

/// What a structured value is, its parts structured values themselves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
                text: format!("{nesting} levels"),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// JSON.
    Json,
    /// `key=value` lines, sorted by key, as os-release(5) writes them.
    KeyValue,
}

impl Format {
    /// Every format, once.
    pub const EVERY: [Self; 2] = [Self::Json, Self::KeyValue];

    /// The word a text writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::KeyValue => "key-value",
        }
    }
}

/// What a file holds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
}

/// A file, whole.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Unit {
    /// Its name.
    pub name: UnitName,
    /// Its sections.
    pub sections: Sections,
}

/// A drop-in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DropIn {
    /// What it changes.
    pub target: DropInTarget,
    /// Its name, without `.conf`.
    pub name: Name,
    /// Its sections.
    pub sections: Sections,
}

/// How a unit is started.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Enablement {
    /// The unit.
    pub unit: UnitName,
    /// How.
    pub start: Start,
}

/// An identifier: given by the accounts' owner, or fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Identifier {
    /// The accounts' owner gives it.
    Allocated,
    /// Fixed.
    Fixed(u32),
}

/// What an account is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A service's: the system's range, no login.
    System,
    /// A person's.
    Person,
}

/// An account, contributed to the accounts' owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Group {
    /// Its name.
    pub name: Name,
    /// Its group identifier.
    pub gid: Identifier,
}

/// A kernel parameter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sysctl {
    /// The key.
    pub key: SysctlKey,
    /// Its value.
    pub value: Line,
}

/// What is decided of a kernel module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Setting {
    /// Loaded at boot.
    Load,
    /// Given options whenever it is loaded.
    Options(Line),
    /// Never loaded.
    Block,
}

/// A kernel module's setting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelModule {
    /// The module.
    pub name: ModuleName,
    /// What is decided of it.
    pub setting: Setting,
}

/// A parameter of the kernel's command line, contributed to the command
/// line's owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cmdline {
    /// The parameter.
    pub parameter: ParameterName,
    /// Its value; none for a flag.
    pub value: Option<Word>,
}

/// A directory systemd-tmpfiles makes at boot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Opening {
    /// The unit that listens.
    pub unit: UnitName,
    /// The port.
    pub port: Port,
    /// The zones it is opened to, each one the configuration declares.
    pub zones: BTreeSet<Name>,
}

/// A credential the keyring hands a unit, contributed to its table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Credential {
    /// The unit.
    pub unit: UnitName,
    /// The credential's name.
    pub name: Name,
    /// The vault's entry it is made from.
    pub entry: Name,
}

/// A unit whose failure fails the boot's assessment, contributed to it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootCritical {
    /// The unit.
    pub unit: UnitName,
}

/// An aggregate's owner: where it is written and the owner's own
/// parameters, to which its composer adds every contribution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reviewed {
    /// Reviewed as the bytes of this SHA-256: the lock's pin must name it.
    Sha256([u8; 32]),
    /// No one reviewed it: the lock's pin is taken as it is.
    Unreviewed,
}

/// The opaque command (decision 0275 point 8): a program and its argument
/// list, never a shell, run at build time alone, in the image's build
/// sandbox, with the rights its grants give it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

/// A refusal of a term that is none of a type's variants.
fn no_variant(term: &Term, what: &'static str) -> Invalid {
    refused(term, what, "it is none of the type's variants")
}

impl Termed for Mode {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Self::read(atom(term, "mode")?)
    }
}

impl Termed for Piece {
    fn term(&self) -> Term {
        match self {
            Self::Text(line) => line.term(),
            Self::Uid(name) => Term::list("uid", vec![name.term()]),
            Self::Gid(name) => Term::list("gid", vec![name.term()]),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        match term.head() {
            None => Ok(Self::Text(Line::from_term(term)?)),
            Some("uid") => {
                let mut fields = Fields::of(term, "uid", "piece")?;
                let name = fields.next()?;
                fields.end()?;
                Ok(Self::Uid(name))
            }
            Some("gid") => {
                let mut fields = Fields::of(term, "gid", "piece")?;
                let name = fields.next()?;
                fields.end()?;
                Ok(Self::Gid(name))
            }
            Some(_) => Err(no_variant(term, "piece")),
        }
    }
}

impl Termed for Value {
    fn term(&self) -> Term {
        self.0.term()
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Vec::from_term(term).map(Self)
    }
}

impl Termed for Structured {
    fn term(&self) -> Term {
        match &self.form {
            Form::Text(line) => Term::list("text", vec![line.term()]),
            Form::Integer(integer) => Term::list("integer", vec![integer.term()]),
            Form::Boolean(boolean) => Term::list("boolean", vec![boolean.term()]),
            Form::List(items) => Term::list("list", items.iter().map(Termed::term).collect()),
            Form::Map(entries) => Term::list(
                "map",
                entries
                    .iter()
                    .map(|(key, value)| Term::List(vec![key.term(), value.term()]))
                    .collect(),
            ),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let what = "structured value";
        let one = |head| -> Result<&Term, Invalid> {
            let mut fields = Fields::of(term, head, what)?;
            let value = fields.term()?;
            fields.end()?;
            Ok(value)
        };
        let rest = |head| -> Result<Vec<&Term>, Invalid> {
            let mut fields = Fields::of(term, head, what)?;
            let mut items = Vec::new();
            while let Ok(item) = fields.term() {
                items.push(item);
            }
            Ok(items)
        };
        Self::new(match term.head() {
            Some("text") => Form::Text(Line::from_term(one("text")?)?),
            Some("integer") => Form::Integer(i64::from_term(one("integer")?)?),
            Some("boolean") => Form::Boolean(bool::from_term(one("boolean")?)?),
            Some("list") => Form::List(
                rest("list")?
                    .into_iter()
                    .map(Self::from_term)
                    .collect::<Result<_, _>>()?,
            ),
            Some("map") => Form::Map(
                rest("map")?
                    .into_iter()
                    .map(<(Line, Self)>::from_term)
                    .collect::<Result<_, _>>()?,
            ),
            _ => return Err(no_variant(term, what)),
        })
    }
}

/// A type whose term is the word of one of its fieldless variants.
macro_rules! termed_word {
    ($type:ty, $what:literal) => {
        impl Termed for $type {
            fn term(&self) -> Term {
                Term::atom(&self.word())
            }

            fn from_term(term: &Term) -> Result<Self, Invalid> {
                let word = atom(term, $what)?;
                <$type>::EVERY
                    .into_iter()
                    .find(|candidate| candidate.word() == word)
                    .ok_or_else(|| no_variant(term, $what))
            }
        }
    };
}

termed_word!(Format, "format");

impl Class {
    /// Every class, once.
    pub const EVERY: [Self; 2] = [Self::System, Self::Person];

    /// The word a text writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Person => "person",
        }
    }
}

termed_word!(Class, "class");

impl Termed for Content {
    fn term(&self) -> Term {
        match self {
            Self::Lines(lines) => Term::list("lines", lines.iter().map(Termed::term).collect()),
            Self::Structured { format, value } => {
                Term::list("structured", vec![format.term(), value.term()])
            }
            Self::Template { source, values } => {
                Term::list("template", vec![source.term(), values.term()])
            }
            Self::Project(path) => Term::list("project", vec![path.term()]),
            Self::Download(name) => Term::list("download", vec![name.term()]),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let what = "content";
        let head = term.head().unwrap_or_default();
        let mut fields = Fields::of(term, head, what)?;
        let content = match head {
            "lines" => {
                let mut lines = Vec::new();
                while let Ok(line) = fields.term() {
                    lines.push(Value::from_term(line)?);
                }
                Self::Lines(lines)
            }
            "structured" => Self::Structured {
                format: fields.next()?,
                value: fields.next()?,
            },
            "template" => Self::Template {
                source: fields.next()?,
                values: fields.next()?,
            },
            "project" => Self::Project(fields.next()?),
            "download" => Self::Download(fields.next()?),
            _ => return Err(no_variant(term, what)),
        };
        fields.end()?;
        Ok(content)
    }
}

impl Termed for Start {
    fn term(&self) -> Term {
        match self {
            Self::WantedBy(unit) => Term::list("wanted-by", vec![unit.term()]),
            Self::RequiredBy(unit) => Term::list("required-by", vec![unit.term()]),
            Self::Alias(unit) => Term::list("alias", vec![unit.term()]),
            Self::Masked => Term::atom(&"masked"),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let what = "start";
        if matches!(term, Term::Atom(word) if word == "masked") {
            return Ok(Self::Masked);
        }
        let head = term.head().unwrap_or_default();
        let mut fields = Fields::of(term, head, what)?;
        let start = match head {
            "wanted-by" => Self::WantedBy(fields.next()?),
            "required-by" => Self::RequiredBy(fields.next()?),
            "alias" => Self::Alias(fields.next()?),
            _ => return Err(no_variant(term, what)),
        };
        fields.end()?;
        Ok(start)
    }
}

impl Termed for Output {
    fn term(&self) -> Term {
        match self {
            Self::Path(path) => Term::list("path", vec![path.term()]),
            Self::Subtree(path) => Term::list("subtree", vec![path.term()]),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let (head, variant): (&str, fn(NormalPath) -> Self) = match term.head() {
            Some("path") => ("path", Self::Path),
            Some("subtree") => ("subtree", Self::Subtree),
            _ => return Err(no_variant(term, "output")),
        };
        let mut fields = Fields::of(term, head, "output")?;
        let path = fields.next()?;
        fields.end()?;
        Ok(variant(path))
    }
}

impl Termed for Reviewed {
    fn term(&self) -> Term {
        match self {
            Self::Sha256(digest) => Term::list("reviewed", vec![digest.term()]),
            Self::Unreviewed => Term::atom(&"unreviewed"),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        if matches!(term, Term::Atom(word) if word == "unreviewed") {
            return Ok(Self::Unreviewed);
        }
        let mut fields = Fields::of(term, "reviewed", "review")?;
        let digest = fields.next()?;
        fields.end()?;
        Ok(Self::Sha256(digest))
    }
}

impl Termed for Identifier {
    fn term(&self) -> Term {
        match self {
            Self::Allocated => Term::atom(&"allocated"),
            Self::Fixed(identifier) => Term::list("fixed", vec![identifier.term()]),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        if matches!(term, Term::Atom(word) if word == "allocated") {
            return Ok(Self::Allocated);
        }
        let mut fields = Fields::of(term, "fixed", "identifier")?;
        let identifier = fields.next()?;
        fields.end()?;
        Ok(Self::Fixed(identifier))
    }
}

impl Termed for Setting {
    fn term(&self) -> Term {
        match self {
            Self::Load => Term::atom(&"load"),
            Self::Options(options) => Term::list("options", vec![options.term()]),
            Self::Block => Term::atom(&"block"),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        match term {
            Term::Atom(word) if word == "load" => Ok(Self::Load),
            Term::Atom(word) if word == "block" => Ok(Self::Block),
            _ => {
                let mut fields = Fields::of(term, "options", "setting")?;
                let options = fields.next()?;
                fields.end()?;
                Ok(Self::Options(options))
            }
        }
    }
}

termed_record!(Owner, "owner", "owner", user, group);
termed_record!(File, "file", "file", path, content, mode, owner, replaces);
termed_record!(
    Directory,
    "directory",
    "directory",
    path,
    mode,
    owner,
    exclusive
);
termed_record!(Link, "link", "link", path, target, replaces);
termed_record!(Unit, "unit", "unit", name, sections);
termed_record!(DropIn, "drop-in", "drop-in", target, name, sections);
termed_record!(Enablement, "enablement", "enablement", unit, start);
termed_record!(
    Account, "account", "account", name, class, uid, groups, shell, home
);
termed_record!(Group, "group", "group", name, gid);
termed_record!(Sysctl, "sysctl", "sysctl", key, value);
termed_record!(KernelModule, "kmod", "kernel module", name, setting);
termed_record!(
    Cmdline,
    "cmdline",
    "parameter of the command line",
    parameter,
    value
);
termed_record!(Tmpfiles, "tmpfiles", "tmpfiles entry", path, mode, owner);
termed_record!(Opening, "opening", "opening", unit, port, zones);
termed_record!(Credential, "credential", "credential", unit, name, entry);
termed_record!(BootCritical, "boot-critical", "boot-critical unit", unit);
termed_record!(
    Owns,
    "owns",
    "aggregate's owner",
    aggregate,
    paths,
    parameters
);
termed_record!(Edit, "edit", "edit", path, format, key, value);
termed_record!(Download, "download", "download", name, url, reviewed);
termed_record!(
    Command,
    "command",
    "command",
    program,
    arguments,
    environment,
    input,
    outputs,
    grants,
    reads
);
termed_record!(
    Grants,
    "grants",
    "grants",
    secrets,
    project,
    writes_tree,
    time,
    memory
);

impl Termed for Read {
    fn term(&self) -> Term {
        match self {
            Self::Path(path) => Term::list("path", vec![path.term()]),
            Self::Listing(path) => Term::list("listing", vec![path.term()]),
            Self::Absence(path) => Term::list("absence", vec![path.term()]),
            Self::Object(object) => Term::list("object", vec![object.term()]),
            Self::Project(path) => Term::list("project", vec![path.term()]),
            Self::Contributions(aggregate) => Term::list("contributions", vec![aggregate.term()]),
            Self::Pin(name) => Term::list("pin", vec![name.term()]),
            Self::Tree => Term::atom(&"tree"),
            Self::Closure(package) => Term::list("closure", vec![package.term()]),
            Self::SourceDate => Term::atom(&"source-date"),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let what = "read";
        match term {
            Term::Atom(word) if word == "tree" => return Ok(Self::Tree),
            Term::Atom(word) if word == "source-date" => return Ok(Self::SourceDate),
            _ => {}
        }
        let head = term.head().unwrap_or_default();
        let mut fields = Fields::of(term, head, what)?;
        let read = match head {
            "path" => Self::Path(fields.next()?),
            "listing" => Self::Listing(fields.next()?),
            "absence" => Self::Absence(fields.next()?),
            "object" => Self::Object(fields.next()?),
            "project" => Self::Project(fields.next()?),
            "contributions" => Self::Contributions(fields.next()?),
            "pin" => Self::Pin(fields.next()?),
            "closure" => Self::Closure(fields.next()?),
            _ => return Err(no_variant(term, what)),
        };
        fields.end()?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::{Content, Format, Identifier, Mode, Output, Piece, Setting, Start, Structured};
    use crate::footprint::Read;
    use crate::name::Invalid;
    use crate::term::{Term, Termed};

    /// Verifies: REQ-RESOURCE-2. Technique: boundary value analysis (07777,
    /// 010000) and syntax (four octal digits). Oracle: specification.
    #[test]
    fn a_mode_is_four_octal_digits_up_to_07777() {
        // Boundary and partition. Oracle: chmod(2)'s permission bits.
        assert_eq!(Mode::new(0o7777).map(Mode::bits), Ok(0o7777));
        assert_eq!(
            Mode::new(0o10000).map_err(|error| (error.text, error.why)),
            Err(("10000".to_owned(), "it has a bit beyond 07777"))
        );
        for (text, bits) in [("0644", 0o644), ("0000", 0), ("7777", 0o7777)] {
            let mode =
                Mode::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((mode.bits(), mode.to_string()), (bits, text.to_owned()));
        }
        for text in ["644", "00644", "0648", "064a", ""] {
            assert_eq!(
                Mode::read(text).map_err(|error| error.why),
                Err("it is not four octal digits"),
                "{text}"
            );
        }
    }

    /// The refusal a term's reader gives `text`.
    fn refusal<T: Termed>(text: &str) -> Result<T, &'static str> {
        Term::read(text)
            .and_then(|term| T::from_term(&term))
            .map_err(|error: Invalid| error.why)
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax, each production mutated
    /// once. Oracle: specification.
    #[test]
    fn a_term_that_spells_no_parameter_is_refused_saying_why() {
        // Syntax: each variant's spelling mutated. Oracle: the grammar of
        // each type's term.
        let none = "it is none of the type's variants";
        assert_eq!(refusal::<Piece>("(pid a)"), Err(none));
        assert_eq!(refusal::<Piece>("(gid a b)"), Err("it has too many fields"));
        assert_eq!(refusal::<Structured>("(float 1)"), Err(none));
        assert_eq!(refusal::<Structured>("(list (float 1))"), Err(none));
        assert_eq!(refusal::<Structured>("(map (a (float 1)))"), Err(none));
        assert_eq!(
            refusal::<Structured>("(text a b)"),
            Err("it has too many fields")
        );
        assert_eq!(refusal::<Format>("yaml"), Err(none));
        assert_eq!(refusal::<Content>("(blob a)"), Err(none));
        assert_eq!(
            refusal::<Content>("(project a b)"),
            Err("it has too many fields")
        );
        assert_eq!(refusal::<Start>("(started-by a)"), Err(none));
        assert_eq!(
            refusal::<Start>("(alias a b)"),
            Err("it has too many fields")
        );
        assert_eq!(
            refusal::<Identifier>("(fixed 1 2)"),
            Err("it has too many fields")
        );
        assert_eq!(
            refusal::<Identifier>("auto"),
            Err("it is not a list headed by its kind's word")
        );
        assert_eq!(
            refusal::<Setting>("unload"),
            Err("it is not a list headed by its kind's word")
        );
        assert_eq!(
            refusal::<Setting>("(options a b)"),
            Err("it has too many fields")
        );
        assert_eq!(refusal::<Output>("(file /x)"), Err(none));
        assert_eq!(refusal::<Output>("/x"), Err(none));
        assert_eq!(
            refusal::<Output>("(subtree /x /y)"),
            Err("it has too many fields")
        );
        assert_eq!(
            refusal::<Structured>(&format!(
                "{}(boolean yes){}",
                "(list ".repeat(Structured::NESTING + 1),
                ")".repeat(Structured::NESTING + 1)
            )),
            Err("its lists and maps nest deeper than 20")
        );
        assert_eq!(refusal::<Read>("(file /x)"), Err(none));
        assert_eq!(refusal::<Read>("(pin a b)"), Err("it has too many fields"));
        assert_eq!(
            refusal::<crate::Resource>("(link /a x no)"),
            Err("it does not start with /")
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition, every variant. Oracle:
    /// specification.
    #[test]
    fn every_fieldless_variant_has_its_word() {
        // Partition: every variant read from its word. Oracle: the
        // type's grammar.
        for (text, read) in [("tree", Read::Tree), ("source-date", Read::SourceDate)] {
            assert_eq!(refusal::<Read>(text), Ok(read.clone()));
            assert_eq!(read.term().text(), text);
        }
        for (text, setting) in [("load", Setting::Load), ("block", Setting::Block)] {
            assert_eq!(refusal::<Setting>(text), Ok(setting));
        }
        assert_eq!(refusal::<Start>("masked"), Ok(Start::Masked));
        assert_eq!(
            refusal::<Identifier>("allocated"),
            Ok(Identifier::Allocated)
        );
        for format in Format::EVERY {
            assert_eq!(refusal::<Format>(format.word()), Ok(format));
        }
    }
}
