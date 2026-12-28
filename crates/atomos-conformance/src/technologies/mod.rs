// SPDX-License-Identifier: Apache-2.0

//! C-TECHNOLOGIES-1 and C-FORMATS-2 (CONTRIBUTING §4): one owner per core
//! technology, and every format read fuzzed through its owner.
//!
//! The owner's rule -- what atomos has once is used everywhere, never coded
//! twice, imported twice or taken in as a dependency where atomos has it
//! (§1, §5d rule 28, D-20261226-2153) -- is held where Cargo decides it: the
//! technology table, `ci/technologies.tsv`, names each core technology a
//! decision gives one owner -- a data format, a protocol, an engine or a
//! library -- the crate of the workspace that owns it, or a module of that
//! crate, and the foreign crates it is built on, its libraries. Each library
//! is refused by cargo-deny to every crate but its owner, and each foreign
//! package that implements the technology beside the owner, a row's
//! `replaced:`, to every crate of the workspace -- the `wrappers` of its
//! entry in `deny.toml`'s `[bans] deny`, which the owner table's generator
//! writes from this table beside its own rows (`owners::fixed`, §7a rule
//! 17), the reason naming the technology and its one crate -- so that a
//! second crate that took either would not build, whatever it named and
//! however it imported it: Bazel's `visibility`, as Cargo has it. Three
//! kinds of crate are let in beside the owner, each named and each held:
//!
//! - a foreign crate of the lock that builds on a library or a replaced
//!   package (`foreign:`), as the dependency's own concern, for as long as
//!   the lock says it does;
//! - a crate of the workspace whose tests alone take the package as a
//!   reference implementation independent of the owner (`tests:`), §4's
//!   differential tests, for as long as it depends on it as a
//!   dev-dependency and in no other table -- or the fuzz project, ours
//!   though no member, where a fuzz target of the row's own uses the
//!   package to write its inputs by, and nowhere else;
//! - a crate of the workspace that still depends on the package beside its
//!   owner, a debt of `ci/technology-dependents.tsv`, with its last day and
//!   the roadmap row that moves it onto the owner (C-LISTS-1; the owner's
//!   grant of the present doubles, D-20261226-2249).
//!
//! What a call implements a technology with -- a function, a type or a
//! macro of the standard library or a dependency -- is the technology's
//! primitive (`primitives:`), a row of the owner table that Clippy refuses
//! everywhere but where that row grants it (§7a rule 17): the two tables
//! name each other, the owner table's row by `(ci/technologies.tsv:
//! <technology>)` in its reason.
//!
//! Every row says how a second implementation is caught: by its libraries
//! or its replaced packages (the graph), by its primitives (the owner
//! table), by the cryptography fence (C-CRYPTO-1, which its reason cites),
//! or by review alone (`review:`), where a copy written by hand meets none
//! of them -- a base64, a CRC, a calendar, an escape: decision 0279 §2 makes
//! a scan for one the rejected kind, so the row says it.
//!
//! - C-TECHNOLOGIES-1 (class C, construction) holds the table to the tree:
//!   each owner a crate of the workspace, its module where it names one,
//!   whose built code depends on each of its libraries and on none of its
//!   replaced packages; each library a package of the lock and no crate of
//!   the workspace, named by one row alone -- one may read it and another
//!   write it -- and by no row of the owner table; each replaced package no
//!   crate of the workspace, named by one row alone and by no row of the
//!   owner table; every crate of the workspace that depends on a library or
//!   a replaced package one the row lets in; each foreign crate a package of
//!   the lock that depends on a package of its row; each crate of `tests:` a
//!   crate of the workspace that depends on a package of its row as a
//!   dev-dependency alone, or the fuzz project where a fuzz target of the
//!   row uses one; each library the fuzz project depends on named by a row
//!   whose `tests:` names it; each debt about a package of the table, owed
//!   by a crate of the workspace beside its owner that still depends on it;
//!   each layer a layer of the register of technology choices
//!   (`docs/planning/performance.md`, read by its one reader, which this
//!   rule never edits); each primitive a row of the owner table that grants
//!   a file of the owner's crate beside its other grants, or no file but
//!   ledgers and the place of test code, whose reason names the technology
//!   back,
//!   and each row of the owner table that names a technology one of that
//!   technology's primitives; and each row saying how a second
//!   implementation is caught.
//! - C-FORMATS-2 (class T, test registry) holds every format or protocol
//!   read to the fuzz targets that read it: at least one, each a `[[bin]]`
//!   of `fuzz/Cargo.toml` at `targets/<name>.rs` whose source names the
//!   owner's crate.
//!
//! The lists are read as every list of `ci/` is (`crate::lists`): a row out
//! of its list's form is C-LISTS-1's finding and no row here.
//!
//! Verifies: STD-UNI-02, STD-SEC-40.

mod cases;
pub(crate) mod versions;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::cargo_lock::Graph;
use crate::flat::{Stream, Token};
use crate::lists::finding as at;
use crate::manifests;
use crate::owners::{self, Row, is_crate};
use crate::{Class, Finding, Reach, Reads, Rule, Set, Tree, syntax, technology_register};

/// The id of the rule over the owners.
const OWNERSHIP: &str = "C-TECHNOLOGIES-1";

/// The id of the rule over the fuzz targets.
const FUZZING: &str = "C-FORMATS-2";

/// The technology table, from the repository's root.
pub const TABLE: &str = "ci/technologies.tsv";

/// The debts: crates of the workspace that still depend on a technology's
/// library or replaced package beside its owner.
pub const DEPENDENTS: &str = "ci/technology-dependents.tsv";

/// The columns the table declares, as its header writes them.
const COLUMNS: [&str; 16] = [
    "technology",
    "owner",
    "access",
    "libraries",
    "fuzz",
    "[kind:]",
    "[layer:]",
    "[replaced:]",
    "[foreign:]",
    "[users:]",
    "[tests:]",
    "[primitives:]",
    "[review:]",
    "[standard:]",
    "[versions:]",
    "why",
];

/// The columns the debts declare, as their header writes them.
const DEPENDENT_COLUMNS: [&str; 3] = ["package", "dependent", "why"];

/// The key of the column that says what a technology is, where it is no
/// data format.
const KIND: &str = "kind";

/// The key of the column that names the layer of the register of
/// technology choices a technology realises.
const LAYER: &str = "layer";

/// The key of the column that names the foreign packages implementing a
/// technology beside its owner.
const REPLACED: &str = "replaced";

/// The key of the column that names the foreign crates building on a
/// technology's packages.
const FOREIGN: &str = "foreign";

/// The key of the column that names the crates of the workspace whose
/// built code takes a technology's library as its interface, beside the
/// owner that implements it.
const USERS: &str = "users";

/// The key of the column that names the crates of the workspace whose tests
/// take a technology's package as a reference implementation.
const TESTS: &str = "tests";

/// The key of the column that names a technology's primitives, rows of the
/// owner table.
const PRIMITIVES: &str = "primitives";

/// The key of the column that says what review alone catches of a
/// technology, and who carries it.
const REVIEW: &str = "review";

/// The keyed column of a format that is not ours: the standard that
/// defines it and its version (C-FORMATS-3, [`versions`]).
const STANDARD: &str = "standard";

/// The keyed column of the constants and members of atomos's code that
/// carry the version a format that is not ours keeps (C-FORMATS-3).
const VERSIONS: &str = "versions";

/// What a column says for none.
const NONE: &str = "-";

/// The rules a row's reason may cite as the fence that holds its
/// technology: the cryptography audit, which keeps every cryptographic
/// package to atomos-cryptography (§4, decisions 0074 and 0261).
const FENCES: [&str; 1] = ["C-CRYPTO-1"];

/// How an owner table's row names the technology it is a primitive of, in
/// its reason: this, the technology's name, and `)`.
const NAMED_BACK: &str = "(ci/technologies.tsv: ";

/// The workspace's lock, whose packages a library is one of.
const LOCK: &str = "Cargo.lock";

/// The fuzz project's manifest, whose `[[bin]]`s are its targets.
const FUZZ_MANIFEST: &str = "fuzz/Cargo.toml";

/// Where the fuzz targets' sources are.
const FUZZ_TARGETS: &str = "fuzz/targets/";

/// The tables of a manifest whose dependencies its built code links.
const BUILT_WITH: [&str; 2] = ["dependencies", "build-dependencies"];

/// The table of a manifest whose dependencies its tests alone link.
const TESTED_WITH: [&str; 1] = ["dev-dependencies"];

/// The places C-TECHNOLOGIES-1 reads.
const OWNERSHIP_PLACES: &[&str] = &[
    TABLE,
    DEPENDENTS,
    owners::TABLE,
    technology_register::REGISTER,
    manifests::ROOT,
    LOCK,
    "crates/",
    FUZZ_MANIFEST,
    FUZZ_TARGETS,
];

/// The places C-FORMATS-2 reads.
const FUZZING_PLACES: &[&str] = &[TABLE, FUZZ_MANIFEST, FUZZ_TARGETS];

/// What a technology is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A data format: a row without `kind:`.
    Format,
    /// A protocol: messages exchanged.
    Protocol,
    /// An engine: a running part other programs are built on.
    Engine,
    /// A library: code other crates call.
    Library,
}

impl Kind {
    /// The kinds a row writes in `kind:`; a format is a row without it.
    const WRITTEN: [Self; 3] = [Self::Protocol, Self::Engine, Self::Library];

    /// The kind `kind:` names.
    fn read(word: &str) -> Option<Self> {
        Self::WRITTEN.into_iter().find(|kind| kind.word() == word)
    }

    /// The kind's word.
    fn word(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Protocol => "protocol",
            Self::Engine => "engine",
            Self::Library => "library",
        }
    }

    /// Whether the owner reads or writes the technology as input or
    /// output: a format or a protocol, whose row says its access and fuzz
    /// targets.
    fn is_read_or_written(self) -> bool {
        matches!(self, Self::Format | Self::Protocol)
    }
}

/// What the owner does with a format or a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// It reads the format and writes none.
    Reads,
    /// It writes the format and reads none.
    Writes,
    /// It reads and writes the format.
    ReadsAndWrites,
}

impl Access {
    /// Every access, in the order the table's words are offered.
    const ALL: [Self; 3] = [Self::Reads, Self::Writes, Self::ReadsAndWrites];

    /// The access the table's column names.
    fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|access| access.word() == word)
    }

    /// The access's words in the table's column.
    fn word(self) -> &'static str {
        match self {
            Self::Reads => "reads",
            Self::Writes => "writes",
            Self::ReadsAndWrites => "reads and writes",
        }
    }

    /// Whether the owner reads the format: input it is given, which a fuzz
    /// target reads too.
    fn reads(self) -> bool {
        matches!(self, Self::Reads | Self::ReadsAndWrites)
    }

    /// Whether the owner writes the format.
    fn writes(self) -> bool {
        matches!(self, Self::Writes | Self::ReadsAndWrites)
    }

    /// How a refusal says what the owner does.
    fn participle(self) -> &'static str {
        match self {
            Self::Reads => "read",
            Self::Writes => "written",
            Self::ReadsAndWrites => "read and written",
        }
    }
}

/// Whether two rows of these accesses would both take one library for the
/// same work: a library is read through one owner and written through one
/// (the coordinator's decision of 2026-12-24 on the review's finding 1), and
/// a technology without an access -- an engine, a library -- takes it whole.
fn meets(one: Option<Access>, other: Option<Access>) -> bool {
    match (one, other) {
        (Some(one), Some(other)) => {
            (one.reads() && other.reads()) || (one.writes() && other.writes())
        }
        _ => true,
    }
}

/// A row's owner: a crate of the workspace, or a module of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    /// The crate, which the graph sees.
    pub(crate) package: String,
    /// The module's path inside it, where the row names one.
    pub(crate) module: Vec<String>,
}

impl Owner {
    /// The owner `written` names, `crate` or `crate::module::...`; `None`
    /// where it is neither.
    fn read(written: &str) -> Option<Self> {
        let mut parts = written.split("::");
        let package = parts.next().filter(|package| is_crate(package))?;
        let module: Vec<String> = parts.map(str::to_owned).collect();
        module
            .iter()
            .all(|segment| is_target(segment))
            .then(|| Self {
                package: package.to_owned(),
                module,
            })
    }

    /// The owner as the table writes it.
    fn written(&self) -> String {
        std::iter::once(self.package.as_str())
            .chain(self.module.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("::")
    }
}

/// A primitive a row names: a row of the owner table, by its kind and item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Primitive {
    /// What the owner table's row refuses.
    pub(crate) kind: owners::Kind,
    /// The path Clippy resolves.
    pub(crate) item: String,
}

impl Primitive {
    /// The primitive `written` names, `<kind> <path>` with a kind Clippy
    /// refuses; `None` where it is none.
    fn read(written: &str) -> Option<Self> {
        let (word, item) = written.split_once(' ')?;
        let kind = owners::Kind::read(word).filter(|kind| kind.lint().is_some())?;
        owners::is_path(item).then(|| Self {
            kind,
            item: item.to_owned(),
        })
    }

    /// The primitive as the table writes it.
    fn written(&self) -> String {
        format!("{} {}", self.kind.word(), self.item)
    }
}

/// A row of the technology table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Technology {
    /// Its line in the table, from one.
    line: usize,
    /// The technology's name.
    name: String,
    /// The crate, or the module of one, that owns it; none where the one
    /// crate is being built, which its reason names.
    owner: Option<Owner>,
    /// What it is.
    kind: Kind,
    /// What the owner does with it, where it is a format or a protocol.
    access: Option<Access>,
    /// The foreign crates the owner implements it with.
    libraries: Vec<String>,
    /// The fuzz targets that read it through its owner.
    fuzz: Vec<String>,
    /// The layer of the register of technology choices it realises.
    layer: Option<String>,
    /// The foreign packages that implement it beside its owner.
    replaced: Vec<String>,
    /// The foreign crates that build on its libraries or replaced packages.
    foreign: Vec<String>,
    /// The crates of the workspace whose built code takes one of its
    /// libraries as the technology's interface.
    users: Vec<String>,
    /// The crates of the workspace whose tests take one of its packages as
    /// a reference implementation.
    tests: Vec<String>,
    /// Its primitives, rows of the owner table.
    primitives: Vec<Primitive>,
    /// What review alone catches of it, and who carries that.
    review: Option<String>,
    /// The standard that defines it and its version, where it is not ours.
    standard: Option<String>,
    /// The constants and members of atomos's code that carry that version,
    /// each `<path> <item>`, as written.
    versions: Vec<String>,
    /// Why the owner is its one owner: the decision.
    why: String,
}

impl Technology {
    /// Its libraries and its replaced packages: every package of the lock
    /// the row refuses.
    fn packages(&self) -> impl Iterator<Item = &String> {
        self.libraries.iter().chain(&self.replaced)
    }

    /// Whether the reason cites a fence that holds the technology.
    fn fenced(&self) -> bool {
        FENCES.iter().any(|fence| {
            self.why
                .split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
                .any(|word| word == *fence)
        })
    }

    /// The owner as the table writes it.
    fn owner_written(&self) -> String {
        self.owner
            .as_ref()
            .map_or_else(|| NONE.to_owned(), Owner::written)
    }

    /// Whether `member` is the owner's crate.
    fn owned_by(&self, member: &str) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|owner| owner.package == member)
    }

    /// How a refusal names the one owner and what it does with a library.
    fn owned_as(&self) -> String {
        let done = self.access.map_or("linked", Access::participle);
        format!(
            "{}: {done} by its one owner, {} ({})",
            self.name,
            self.owner_written(),
            self.why
        )
    }

    /// How a refusal names the one owner of a replaced package.
    fn replaced_by(&self) -> String {
        match &self.owner {
            Some(owner) => format!(
                "{}: replaced by its one owner, {} ({})",
                self.name,
                owner.written(),
                self.why
            ),
            None => format!(
                "{}: replaced by atomos's own, being built ({})",
                self.name, self.why
            ),
        }
    }
}

/// A debt: a crate of the workspace that still depends on a technology's
/// package beside its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Debt {
    /// Its line in the list, from one.
    line: usize,
    /// The package.
    package: String,
    /// The crate that depends on it.
    dependent: String,
}

/// What a crate of the workspace depends on, by its packages' names, and
/// where it is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Depends {
    /// Its directory, from the repository's root.
    directory: String,
    /// What its built code links: its dependencies and build-dependencies.
    built: BTreeSet<String>,
    /// What its tests alone link: its dev-dependencies.
    tested: BTreeSet<String>,
}

impl Depends {
    /// Whether it depends on `package` in any table.
    fn on(&self, package: &str) -> bool {
        self.built.contains(package) || self.tested.contains(package)
    }
}

/// The fuzz project as C-TECHNOLOGIES-1 reads it: ours though no member of
/// the workspace (§4), the one crate beside the workspace's that `tests:`
/// may name, where a fuzz target of the row's own uses the package.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Project {
    /// Its package's name.
    name: String,
    /// What its manifest depends on, in any table.
    depends: BTreeSet<String>,
    /// Its targets, by name with the path its manifest gives each.
    targets: BTreeMap<String, String>,
}

/// Whether `name` is a fuzz target's name, or a module's: a Rust identifier
/// in lower case, as the fuzz project names its targets.
fn is_target(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && name.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
}

/// The names a column lists, comma-separated, or none where it says `-`.
fn names(column: &str) -> Vec<String> {
    if column == NONE {
        Vec::new()
    } else {
        column.split(',').map(str::to_owned).collect()
    }
}

/// The names a row's keyed column `key` lists, where the row has it.
fn keyed(columns: &[String], key: &str) -> Vec<String> {
    columns
        .iter()
        .filter_map(|column| column.split_once(':'))
        .filter(|(written, _)| *written == key)
        .flat_map(|(_, value)| names(value.trim()))
        .collect()
}

/// The text of a row's keyed column `key`, whole, where the row has it.
fn keyed_text(columns: &[String], key: &str) -> Option<String> {
    columns
        .iter()
        .filter_map(|column| column.split_once(':'))
        .find(|(written, _)| *written == key)
        .map(|(_, value)| value.trim().to_owned())
}

/// The finding that the list at `path` does not declare `columns`, where
/// its header declares others: what the rules read would be another
/// column. A header that is no declaration is C-LISTS-1's to say.
fn undeclared(rule: &'static str, path: &str, text: &str, columns: &[&str]) -> Option<Finding> {
    match atomos_tsv::list::declaration(text, columns) {
        Err(atomos_tsv::Undeclared::Other {
            at: place,
            declared,
            read,
        }) => Some(at(
            rule,
            path,
            usize::try_from(place.line()).unwrap_or_default(),
            format!(
                "declares `{declared}`, and the rules over the technologies read `{read}`: \
                 declare those columns"
            ),
        )),
        Ok(_) | Err(atomos_tsv::Undeclared::Malformed(_)) => None,
    }
}

/// The kind, the access and the fuzz targets of a row, read by what its
/// kind asks: a format or a protocol says its access in its three words and
/// its targets, an engine or a library `-` in both; or what is wrong.
fn kind_access_fuzz(
    line: usize,
    written_kind: Option<&str>,
    access: &str,
    fuzz: &str,
) -> Result<(Kind, Option<Access>, Vec<String>), Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, line, message);
    let kind = match written_kind {
        None => Kind::Format,
        Some(word) => Kind::read(word).ok_or_else(|| {
            refused(format!(
                "says kind: {word}: a row is a format without `kind:`, else {}",
                Kind::WRITTEN.map(Kind::word).join(", or ")
            ))
        })?,
    };
    let fuzz = names(fuzz);
    if let Some(named) = fuzz.iter().find(|named| !is_target(named)) {
        return Err(refused(format!(
            "names \"{named}\" where a fuzz target's name stands: list the targets \
             comma-separated, or `-` for none"
        )));
    }
    if kind.is_read_or_written() {
        let access = Access::read(access).ok_or_else(|| {
            refused(format!(
                "says the owner {access} the {}: it {}",
                kind.word(),
                Access::ALL.map(Access::word).join(", or ")
            ))
        })?;
        return Ok((kind, Some(access), fuzz));
    }
    if access != NONE || !fuzz.is_empty() {
        return Err(refused(format!(
            "says an access or fuzz targets, and is kind: {}: an engine or a library is no \
             input read or output written, and says `-` in both",
            kind.word()
        )));
    }
    Ok((kind, None, fuzz))
}

/// The rows of the technology table `text` in form, and a finding of
/// C-TECHNOLOGIES-1 at each that names what it cannot: a kind none of the
/// four, an access or fuzz targets its kind does not have, an owner that is
/// no crate's or module's name, a library, replaced package, foreign crate
/// or crate of `tests:` that is no crate's name, a fuzz target that is no
/// target's name, a primitive that is no row of the owner table's form, a
/// library a second row takes for the same work -- one row may read it and
/// another write it --, a replaced package a second row names or a row takes
/// as a library, a row that says no way a second implementation is caught,
/// a line that holds a control character but the tab; or one finding, and
/// no rows, where the table declares other columns.
pub(crate) fn read(text: &str) -> (Vec<Technology>, Vec<Finding>) {
    if let Some(finding) = undeclared(OWNERSHIP, TABLE, text, &COLUMNS) {
        return (Vec::new(), vec![finding]);
    }
    let mut technologies = Vec::new();
    let mut findings = Vec::new();
    // A line the TOML of deny.toml could not hold as written is refused
    // as the owner table refuses one, and its row read as none.
    let mut controlled = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        if owners::holds_control(line) {
            controlled.insert(index + 1);
            findings.push(at(OWNERSHIP, TABLE, index + 1, owners::CONTROL.to_owned()));
        }
    }
    let mut libraries: BTreeMap<String, Vec<(usize, Option<Access>)>> = BTreeMap::new();
    let mut replaced_at: BTreeMap<String, usize> = BTreeMap::new();
    for listed in crate::lists::listed(text) {
        if controlled.contains(&listed.line) {
            continue;
        }
        match technology(&listed, &mut libraries, &mut replaced_at) {
            Ok(technology) => technologies.push(technology),
            Err(finding) => findings.push(finding),
        }
    }
    (technologies, findings)
}

/// The row `listed` read, its libraries and replaced packages held against
/// those of the rows before it (`libraries`, `replaced_at`, which it adds
/// to); or what is wrong with it.
fn technology(
    listed: &crate::lists::Listed,
    libraries: &mut BTreeMap<String, Vec<(usize, Option<Access>)>>,
    replaced_at: &mut BTreeMap<String, usize>,
) -> Result<Technology, Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, listed.line, message);
    // The declaration is COLUMNS', so a row in form has all five; one it
    // lacked would read as empty, which no check below lets pass.
    let mut columns = listed.named.iter().cloned();
    let mut column = || columns.next().unwrap_or_default();
    let (name, owner, access, written_libraries, fuzz) =
        (column(), column(), column(), column(), column());
    let (kind, access, fuzz) = kind_access_fuzz(
        listed.line,
        keyed_text(&listed.keyed, KIND).as_deref(),
        &access,
        &fuzz,
    )?;
    let owner = if owner == NONE {
        None
    } else {
        Some(Owner::read(&owner).ok_or_else(|| {
            refused(format!(
                "names the owner \"{owner}\", which is no crate's name nor a module of one, \
                 `crate::module`, nor `-`"
            ))
        })?)
    };
    let row_libraries = names(&written_libraries);
    let replaced = keyed(&listed.keyed, REPLACED);
    let foreign = keyed(&listed.keyed, FOREIGN);
    let users = keyed(&listed.keyed, USERS);
    let tests = keyed(&listed.keyed, TESTS);
    if let Some(named) = row_libraries
        .iter()
        .chain(&replaced)
        .chain(&foreign)
        .chain(&users)
        .chain(&tests)
        .find(|named| !is_crate(named))
    {
        return Err(refused(format!(
            "names \"{named}\" where a crate's name stands: list crates comma-separated, or `-` \
             for none"
        )));
    }
    let written_primitives = keyed(&listed.keyed, PRIMITIVES);
    let mut primitives = Vec::new();
    for written in &written_primitives {
        primitives.push(Primitive::read(written).ok_or_else(|| {
            refused(format!(
                "names the primitive \"{written}\", which is no row of {}'s form: `<method, \
                 type or macro> <path>`",
                owners::TABLE
            ))
        })?);
    }
    let review = keyed_text(&listed.keyed, REVIEW);
    let technology = Technology {
        line: listed.line,
        name,
        owner,
        kind,
        access,
        libraries: row_libraries,
        fuzz,
        layer: keyed_text(&listed.keyed, LAYER),
        replaced,
        foreign,
        users,
        tests,
        primitives,
        review,
        standard: keyed_text(&listed.keyed, STANDARD),
        versions: keyed(&listed.keyed, VERSIONS),
        why: listed.why.clone(),
    };
    shaped(&technology)?;
    claimed(&technology, libraries, replaced_at)?;
    Ok(technology)
}

/// Whether `technology`'s columns fit one another: an owner `-` with
/// replaced packages alone, users on a library's row with a library, and
/// at least one way a second implementation is caught.
fn shaped(technology: &Technology) -> Result<(), Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, technology.line, message);
    if technology.owner.is_none()
        && (technology.access.is_some()
            || !technology.libraries.is_empty()
            || !technology.users.is_empty()
            || !technology.primitives.is_empty())
    {
        return Err(refused(
            "names no owner, `-`, and an access, a library, users or primitives: a technology \
             whose one crate is being built is an engine or a library with replaced packages \
             alone"
                .to_owned(),
        ));
    }
    if !technology.users.is_empty() && technology.kind != Kind::Library {
        return Err(refused(format!(
            "names users and is kind: {}: a library's row alone names users, each a crate \
             the coordinator let take the library as its interface",
            technology.kind.word()
        )));
    }
    if !technology.users.is_empty() && technology.libraries.is_empty() {
        return Err(refused(
            "names users and no library: a crate of `users:` takes a library of the row as its \
             interface"
                .to_owned(),
        ));
    }
    if technology.libraries.is_empty()
        && technology.replaced.is_empty()
        && technology.primitives.is_empty()
        && technology.review.is_none()
        && !technology.fenced()
    {
        return Err(refused(format!(
            "says no way a second {} is caught: name its libraries, its replaced packages or \
             its primitives, cite its fence ({}) in its reason, or say `review:` and who \
             carries it",
            technology.kind.word(),
            FENCES.join(", ")
        )));
    }
    Ok(())
}

/// Whether `technology`'s libraries and replaced packages are claimed by
/// no row before it (`libraries`, `replaced_at`), which it is added to.
fn claimed(
    technology: &Technology,
    libraries: &mut BTreeMap<String, Vec<(usize, Option<Access>)>>,
    replaced_at: &mut BTreeMap<String, usize>,
) -> Result<(), Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, technology.line, message);
    let access = technology.access;
    for package in &technology.replaced {
        if let Some(first) = replaced_at.get(package) {
            return Err(refused(format!(
                "names the replaced package {package}, which line {first} names too: a package \
                 is refused by one row"
            )));
        }
        if let Some((first, _)) = libraries.get(package).and_then(|rows| rows.first()) {
            return Err(refused(format!(
                "names the replaced package {package}, which line {first} names a library: a \
                 package is a technology's library or replaced by its owner, never both"
            )));
        }
    }
    for library in &technology.libraries {
        if let Some(first) = replaced_at.get(library) {
            return Err(refused(format!(
                "names the library {library}, which line {first} names a replaced package: a \
                 package is a technology's library or replaced by its owner, never both"
            )));
        }
        let rows = libraries.entry(library.clone()).or_default();
        if let Some((first, other)) = rows.iter().find(|(_, other)| meets(*other, access)) {
            let verb = match (access, other) {
                (Some(access), Some(other)) if access.reads() && other.reads() => "read",
                (Some(_), Some(_)) => "write",
                _ => "take",
            };
            return Err(refused(format!(
                "names the library {library}, which line {first} names to {verb} too: a library \
                 is read through one technology's owner and written through one, each a row of \
                 its own"
            )));
        }
    }
    for library in &technology.libraries {
        libraries
            .entry(library.clone())
            .or_default()
            .push((technology.line, access));
    }
    for package in &technology.replaced {
        replaced_at.insert(package.clone(), technology.line);
    }
    Ok(())
}

/// The debts of the list `text` in form, each about a package and a crate
/// named as crates are, and a finding where a row names another thing or
/// the list declares other columns.
pub(crate) fn dependents(text: &str) -> (Vec<Debt>, Vec<Finding>) {
    if let Some(finding) = undeclared(OWNERSHIP, DEPENDENTS, text, &DEPENDENT_COLUMNS) {
        return (Vec::new(), vec![finding]);
    }
    let mut findings = Vec::new();
    let mut debts = Vec::new();
    for listed in crate::lists::listed(text) {
        // The declaration is DEPENDENT_COLUMNS', so a row in form has both;
        // one it lacked would read as empty, which is no crate's name.
        let mut columns = listed.named.into_iter();
        let (package, dependent) = (
            columns.next().unwrap_or_default(),
            columns.next().unwrap_or_default(),
        );
        if let Some(named) = [&package, &dependent]
            .into_iter()
            .find(|named| !is_crate(named))
        {
            findings.push(at(
                OWNERSHIP,
                DEPENDENTS,
                listed.line,
                format!("names \"{named}\" where a crate's name stands"),
            ));
            continue;
        }
        debts.push(Debt {
            line: listed.line,
            package,
            dependent,
        });
    }
    (debts, findings)
}

/// A refusal being gathered: the package, the line of the first row that
/// names it, the crates let in, and the reasons of every row that does.
type Gathered<'a> = (&'a String, usize, Vec<String>, Vec<String>);

/// The refusal of `package` among `refused`, made at `line` where it is the
/// first row's to name.
fn gathered<'a, 'r>(
    refused: &'r mut Vec<Gathered<'a>>,
    package: &'a String,
    line: usize,
) -> &'r mut Gathered<'a> {
    let index = refused
        .iter()
        .position(|(named, ..)| *named == package)
        .unwrap_or_else(|| {
            refused.push((package, line, Vec::new(), Vec::new()));
            refused.len() - 1
        });
    &mut refused[index]
}

/// The refusals the technology table `table` adds to the owner table's, in
/// the order of its rows and their packages: each library refused to every
/// crate but its owners -- the one that reads it and the one that writes it,
/// where two rows name it --, each replaced package to every crate of the
/// workspace, both let in to the foreign crates of their row that build on
/// them directly as the lock `lock_text` says -- cargo-deny's `wrappers` are
/// a package's direct dependents, so a foreign crate wraps no package of
/// its row it does not depend on --, the crates whose tests take them as a
/// reference and the crates whose debt `dependents_text` lists, the reason
/// naming the technology and its one crate; and every finding of either
/// list's rows, and of a lock that does not read. Without a lock every
/// foreign crate of a row is let in to each of its packages. A caller that
/// writes the refusals writes nothing while there is a finding: a row out of
/// its form would drop its packages' refusals, and a lock that does not read
/// would widen every foreign crate's.
#[must_use]
pub fn refusals(
    table: &str,
    dependents_text: &str,
    lock_text: Option<&str>,
) -> (Vec<Row>, Vec<Finding>) {
    let (technologies, mut findings) = read(table);
    let locked = match lock_text.map(dependencies_of) {
        None => None,
        Some(Ok(locked)) => Some(locked),
        Some(Err(unread)) => {
            findings.push(unread);
            None
        }
    };
    // Whether the foreign crate `foreign` builds on `package` directly.
    let builds_on = |foreign: &String, package: &String| {
        locked.as_ref().is_none_or(|locked| {
            locked
                .get(foreign)
                .is_some_and(|depended| depended.contains(package))
        })
    };
    let (debts, unread) = dependents(dependents_text);
    findings.extend(unread);
    // Each package once, at the first row that names it, with the crates
    // and the reasons of every row that does.
    let mut refused: Vec<Gathered<'_>> = Vec::new();
    for technology in &technologies {
        let let_in = |package: &String| -> Vec<String> {
            technology
                .foreign
                .iter()
                .filter(|foreign| builds_on(foreign, package))
                .chain(&technology.tests)
                .cloned()
                .collect()
        };
        for library in &technology.libraries {
            let (_, _, wrappers, reasons) = gathered(&mut refused, library, technology.line);
            // A library of the technology that builds on another of its
            // libraries wraps that one, never itself.
            for wrapper in technology
                .owner
                .iter()
                .map(|owner| &owner.package)
                .chain(&technology.users)
                .chain(&let_in(library))
            {
                if wrapper != library && !wrappers.contains(wrapper) {
                    wrappers.push(wrapper.clone());
                }
            }
            reasons.push(reason(technology, technology.owned_as()));
        }
        for package in &technology.replaced {
            let (_, _, wrappers, reasons) = gathered(&mut refused, package, technology.line);
            for wrapper in &let_in(package) {
                if wrapper != package && !wrappers.contains(wrapper) {
                    wrappers.push(wrapper.clone());
                }
            }
            reasons.push(reason(technology, technology.replaced_by()));
        }
    }
    let mut rows = Vec::new();
    for (package, line, mut wrappers, reasons) in refused {
        let owed: Vec<String> = debts
            .iter()
            .filter(|debt| debt.package == *package)
            .map(|debt| debt.dependent.clone())
            .collect();
        for wrapper in &owed {
            if !wrappers.contains(wrapper) {
                wrappers.push(wrapper.clone());
            }
        }
        let mut reason = reasons.join("; ");
        if !owed.is_empty() {
            let _ = write!(
                reason,
                "; owed by {} until each debt is paid ({DEPENDENTS})",
                owed.join(", ")
            );
        }
        let _ = write!(reason, " ({OWNERSHIP})");
        let comments = if rows.is_empty() {
            vec![
                "# One owner per core technology (CONTRIBUTING.md \u{a7}4, C-TECHNOLOGIES-1):"
                    .to_owned(),
                format!("# each library and each replaced package of {TABLE} is"),
                "# refused to every crate but its technology's owner, the crates the".to_owned(),
                format!("# row names and the debts of {DEPENDENTS}."),
            ]
        } else {
            Vec::new()
        };
        rows.push(Row {
            line,
            kind: owners::Kind::Crate,
            item: package.clone(),
            owners: wrappers,
            everywhere: false,
            product: Vec::new(),
            reason,
            comments,
            debt: None,
        });
    }
    (rows, findings)
}

/// `said`, a refusal's words for `technology`, with the crates whose tests
/// take the package as their reference.
fn reason(technology: &Technology, mut said: String) -> String {
    if !technology.tests.is_empty() {
        let _ = write!(
            said,
            "; the reference the tests of {} write or judge their inputs by",
            technology.tests.join(", ")
        );
    }
    said
}

/// The refusals the technology table of `tree` adds to the owner table's
/// ([`refusals`]): none where the tree holds no table. Its findings are
/// C-TECHNOLOGIES-1's to say.
pub(crate) fn refusals_of(tree: &Tree) -> Vec<Row> {
    let text = |path: &str| {
        tree.file(path)
            .map_or_default(|bytes| String::from_utf8_lossy(bytes).into_owned())
    };
    let lock = tree
        .file(LOCK)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    refusals(&text(TABLE), &text(DEPENDENTS), lock.as_deref()).0
}

/// The packages `Cargo.lock` of `tree` holds, each by name with the names
/// of the packages it depends on directly, as the workspace's one reader of
/// a lock resolves them ([`Graph`]); or the finding where the lock is not
/// there or does not read.
fn locked(tree: &Tree) -> Result<BTreeMap<String, BTreeSet<String>>, Finding> {
    match Graph::of(tree, LOCK) {
        None => Err(at(
            OWNERSHIP,
            LOCK,
            0,
            "is not there, and a technology's packages are the lock's".to_owned(),
        )),
        Some(Err((line, said))) => Err(at(OWNERSHIP, LOCK, line, said)),
        Some(Ok(graph)) => Ok(graph.direct()),
    }
}

/// The packages the lock `text` holds, each by name with the names of the
/// packages it depends on directly ([`Graph`]); or the finding where it
/// does not read.
fn dependencies_of(text: &str) -> Result<BTreeMap<String, BTreeSet<String>>, Finding> {
    Graph::read(text)
        .map(|graph| graph.direct())
        .map_err(|refused| {
            at(
                OWNERSHIP,
                LOCK,
                refused.line(),
                format!(
                    "{LOCK} is no lock Cargo writes: {}",
                    atomos_error::said(&refused)
                ),
            )
        })
}

/// The workspace's members, each by its name with where it is and what its
/// manifest depends on; what cannot be read of the root pushed to
/// `findings`.
fn members(tree: &Tree, findings: &mut Vec<Finding>) -> BTreeMap<String, Depends> {
    let root = match manifests::toml_of(tree, manifests::ROOT, OWNERSHIP) {
        Ok(root) => root,
        Err(unread) => {
            findings.push(unread);
            return BTreeMap::new();
        }
    };
    let inherited = root
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table);
    // A member the root names and the tree does not hold is the crate
    // table's rule's to say, not this one's.
    manifests::members(tree, &root, &mut Vec::new())
        .into_iter()
        .map(|(name, member)| {
            (
                name,
                Depends {
                    built: manifests::packages(&member.manifest, inherited, &BUILT_WITH),
                    tested: manifests::packages(&member.manifest, inherited, &TESTED_WITH),
                    directory: member.directory,
                },
            )
        })
        .collect()
}

/// Every place in `tree` that breaks C-TECHNOLOGIES-1.
fn owned(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(TABLE) else {
        return vec![at(
            OWNERSHIP,
            TABLE,
            0,
            "is not there, and every core technology's one owner is read from it".to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(bytes);
    if let Some(finding) = undeclared(OWNERSHIP, TABLE, &text, &COLUMNS) {
        // No row reads, and no debt can be judged against none.
        return vec![finding];
    }
    let (technologies, mut findings) = read(&text);
    let (debts, unread) = tree
        .file(DEPENDENTS)
        .map_or_default(|bytes| dependents(&String::from_utf8_lossy(bytes)));
    findings.extend(unread);
    let owner_table = tree
        .file(owners::TABLE)
        .map_or_default(|bytes| owners::read(&String::from_utf8_lossy(bytes)).0);
    findings.extend(named_back(&technologies, &owner_table));
    if technologies.is_empty() && debts.is_empty() {
        // Nothing to hold to the manifests and the lock.
        return findings;
    }
    let members = members(tree, &mut findings);
    let locked = match locked(tree) {
        Ok(locked) => locked,
        Err(unread) => {
            findings.push(unread);
            return findings;
        }
    };
    let layers = layers(tree, &technologies, &mut findings);
    let project = project(tree);
    let inventory = Inventory {
        members: &members,
        locked: &locked,
        owner_table: &owner_table,
        debts: &debts,
        layers: &layers,
        project: project.as_ref(),
        tree,
    };
    let mut owners_of: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for technology in &technologies {
        for library in &technology.libraries {
            owners_of
                .entry(library)
                .or_default()
                .extend(technology.owner.iter().map(|owner| owner.package.as_str()));
        }
        for package in &technology.replaced {
            owners_of.entry(package).or_default();
        }
        findings.extend(held(technology, &inventory));
    }
    if let Some(project) = &project {
        findings.extend(unnamed(&technologies, project));
    }
    findings.extend(linked_beside(&technologies, &debts, &members));
    findings.extend(owed(&debts, &owners_of, &members));
    findings
}

/// The layers the register of technology choices of `tree` names; a
/// finding pushed to `findings` where a row names a layer and the register
/// is not there.
fn layers(
    tree: &Tree,
    technologies: &[Technology],
    findings: &mut Vec<Finding>,
) -> BTreeSet<String> {
    let Some(bytes) = tree.file(technology_register::REGISTER) else {
        if technologies
            .iter()
            .any(|technology| technology.layer.is_some())
        {
            findings.push(at(
                OWNERSHIP,
                technology_register::REGISTER,
                0,
                "is not there, and a technology's layer is one of its register".to_owned(),
            ));
        }
        return BTreeSet::new();
    };
    let text = String::from_utf8_lossy(bytes);
    technology_register::register(&text)
        .rows
        .iter()
        .map(|row| row.key().0.to_owned())
        .collect()
}

/// What C-TECHNOLOGIES-1 holds a row of the table to: the workspace's
/// members, each with what it depends on; the lock's packages, each with
/// what it depends on; the owner table; the register's layers; the fuzz
/// project, where its manifest reads; and the tree its targets' sources and
/// the owners' modules are read from.
struct Inventory<'a> {
    /// The workspace's members, by name with what each depends on.
    members: &'a BTreeMap<String, Depends>,
    /// The lock's packages, by name with what each depends on.
    locked: &'a BTreeMap<String, BTreeSet<String>>,
    /// The owner table's rows.
    owner_table: &'a owners::Table,
    /// The debts.
    debts: &'a [Debt],
    /// The layers of the register of technology choices.
    layers: &'a BTreeSet<String>,
    /// The fuzz project, where its manifest reads.
    project: Option<&'a Project>,
    /// The tree.
    tree: &'a Tree,
}

/// The fuzz project of `tree`; `None` where its manifest is not there,
/// does not read or names no package.
fn project(tree: &Tree) -> Option<Project> {
    let manifest = manifests::toml_of(tree, FUZZ_MANIFEST, OWNERSHIP).ok()?;
    let name = manifest.get("package")?.get("name")?.as_str()?.to_owned();
    let depends = manifests::packages(
        &manifest,
        None,
        &[BUILT_WITH[0], BUILT_WITH[1], TESTED_WITH[0]],
    );
    Some(Project {
        name,
        depends,
        targets: bins(&manifest),
    })
}

/// Whether the fuzz target `target` of `project` uses `package`: its
/// source, at the path the manifest gives it, names the package's crate.
/// A source that is not there or does not lex uses none; C-FORMATS-2 says
/// why.
fn uses(tree: &Tree, project: &Project, target: &str, package: &str) -> bool {
    let Some(source) = project.targets.get(target) else {
        return false;
    };
    let path = format!("fuzz/{source}");
    tree.file(&path)
        .and_then(|bytes| syntax::lexed(&path, bytes, OWNERSHIP).ok())
        .is_some_and(|(_, tokens)| names_identifier(tokens.stream(), &package.replace('-', "_")))
}

/// Every library of `technologies` the fuzz project `project` depends on
/// and no row naming it names the project in `tests:`, said once, at the
/// first row that names it: the fuzz project takes a library only where its
/// row lets it, for that row's own targets.
fn unnamed(technologies: &[Technology], project: &Project) -> Vec<Finding> {
    let let_in: BTreeSet<&str> = technologies
        .iter()
        .filter(|technology| technology.tests.contains(&project.name))
        .flat_map(|technology| technology.packages().map(String::as_str))
        .collect();
    let mut said = BTreeSet::new();
    let mut findings = Vec::new();
    for technology in technologies {
        for package in technology.packages() {
            if project.depends.contains(package)
                && !let_in.contains(package.as_str())
                && said.insert(package)
            {
                findings.push(at(
                    OWNERSHIP,
                    TABLE,
                    technology.line,
                    format!(
                        "names the package {package}, on which the fuzz project {} depends, and \
                         no row of it names {} in `tests:`: the fuzz project takes a package \
                         only where its row names the project, for that row's own targets",
                        project.name, project.name
                    ),
                ));
            }
        }
    }
    findings
}

/// What of the row `technology` the tree (`inventory`) does not hold: its
/// owner a crate of the workspace, holding the module the row names, whose
/// built code depends on each library -- the code that implements the
/// technology, not its tests -- and on no replaced package; each package a
/// package of the lock -- a replaced one may be in none -- refused by no row
/// of the owner table; each foreign crate a package of the lock that
/// depends on a package of the row; each crate of `tests:` one of the
/// workspace that depends on a package of the row as a dev-dependency
/// alone, or the fuzz project where it depends on one that a fuzz target of
/// the row uses; none of the packages and foreign crates one of the
/// workspace; its layer one of the register's; and its primitives rows of
/// the owner table that grant its crate.
fn held(technology: &Technology, inventory: &Inventory<'_>) -> Vec<Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, technology.line, message);
    let mut findings = Vec::new();
    findings.extend(owner_held(technology, inventory));
    let refused_by_owners: BTreeSet<&str> = inventory
        .owner_table
        .rows
        .iter()
        .filter(|row| row.kind == owners::Kind::Crate)
        .map(|row| row.item.as_str())
        .collect();
    for package in technology
        .packages()
        .filter(|package| refused_by_owners.contains(package.as_str()))
    {
        findings.push(refused(format!(
            "names {package}, which {} refuses too: a crate's refusal is one row, here, where it \
             is a technology's",
            owners::TABLE
        )));
    }
    for named in technology.packages().chain(&technology.foreign) {
        let replaced = technology.replaced.contains(named);
        if inventory.members.contains_key(named) {
            findings.push(refused(format!(
                "names {named}, a crate of the workspace, where a foreign crate stands: a crate \
                 of the workspace that takes a package is the owner, of `tests:` or a debt of \
                 {DEPENDENTS}"
            )));
        } else if !replaced && !inventory.locked.contains_key(named) {
            findings.push(refused(format!(
                "names {named}, which is no package of {LOCK}: name the crate as the lock does"
            )));
        }
    }
    for foreign in &technology.foreign {
        let builds_on = inventory.locked.get(foreign).is_some_and(|depended| {
            technology
                .packages()
                .any(|package| depended.contains(package))
        });
        if inventory.locked.contains_key(foreign) && !builds_on {
            findings.push(refused(format!(
                "names the foreign crate {foreign}, which the lock says depends on no package of \
                 the row: take it off `foreign:`"
            )));
        }
    }
    if let Some(layer) = technology
        .layer
        .as_ref()
        .filter(|layer| !inventory.layers.contains(*layer))
    {
        findings.push(refused(format!(
            "names the layer \"{layer}\", which is no layer of {}'s register of technology \
             choices: name one of its layers as the register writes it",
            technology_register::REGISTER
        )));
    }
    findings.extend(primitives_held(technology, inventory));
    findings.extend(tests_held(technology, inventory));
    findings
}

/// What of the owner of the row `technology` the tree (`inventory`) does
/// not hold: a crate of the workspace, holding the module the row names,
/// whose built code depends on each library and on no replaced package.
fn owner_held(technology: &Technology, inventory: &Inventory<'_>) -> Vec<Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, technology.line, message);
    let Some(owner) = &technology.owner else {
        // A crate being built: the row has replaced packages alone.
        return Vec::new();
    };
    let Some(depends) = inventory.members.get(&owner.package) else {
        return vec![refused(format!(
            "names the owner {}, which is no crate of the workspace: a technology's owner is the \
             crate that implements it",
            owner.package
        ))];
    };
    let mut findings = Vec::new();
    if !owner.module.is_empty() {
        let path = format!("{}/src/{}", depends.directory, owner.module.join("/"));
        let (file, directory) = (format!("{path}.rs"), format!("{path}/mod.rs"));
        if inventory.tree.file(&file).is_none() && inventory.tree.file(&directory).is_none() {
            findings.push(refused(format!(
                "names the owner {}, a module {} does not hold, at {file} or {directory}",
                owner.written(),
                owner.package
            )));
        }
    }
    for library in technology
        .libraries
        .iter()
        .filter(|library| !depends.built.contains(*library))
    {
        findings.push(refused(format!(
            "names the library {library}, on which its owner {}'s built code does not depend: \
             name the library the owner implements the {} with",
            owner.package,
            technology.kind.word()
        )));
    }
    for package in technology.replaced.iter().filter(|package| {
        depends.built.contains(*package)
            && !inventory
                .debts
                .iter()
                .any(|debt| debt.package == **package && debt.dependent == owner.package)
    }) {
        findings.push(refused(format!(
            "names the replaced package {package}, on which its owner {}'s built code depends: a \
             package the owner replaces it links not, or owes, and one it links is its library",
            owner.package
        )));
    }
    for user in &technology.users {
        let takes = inventory.members.get(user).is_some_and(|depends| {
            technology
                .libraries
                .iter()
                .any(|library| depends.built.contains(library))
        });
        if *user == owner.package || !takes {
            findings.push(refused(format!(
                "names {user} in `users:`, which is the owner or no crate of the workspace whose \
                 built code depends on a library of the row: take it off"
            )));
        }
    }
    findings
}

/// What of the primitives of the row `technology` the owner table does not
/// hold: each a row of it that grants a file of the owner's crate or none,
/// whose reason names the technology back.
fn primitives_held(technology: &Technology, inventory: &Inventory<'_>) -> Vec<Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, technology.line, message);
    let directory = technology
        .owner
        .as_ref()
        .and_then(|owner| inventory.members.get(&owner.package))
        .map(|depends| format!("{}/", depends.directory));
    let mut findings = Vec::new();
    for primitive in &technology.primitives {
        let Some(row) = inventory
            .owner_table
            .rows
            .iter()
            .find(|row| row.kind == primitive.kind && row.item == primitive.item)
        else {
            findings.push(refused(format!(
                "names the primitive {}, which is no row of {}: its refusal is a row there, \
                 granting the owner's files",
                primitive.written(),
                owners::TABLE
            )));
            continue;
        };
        let files: Vec<&String> = row
            .owners
            .iter()
            .filter(|owner| owners::ledger(owner).is_none() && *owner != owners::TEST_CODE)
            .collect();
        let grants_owner = directory
            .as_ref()
            .is_some_and(|directory| files.iter().any(|file| file.starts_with(directory)));
        if !files.is_empty() && !grants_owner {
            findings.push(refused(format!(
                "names the primitive {}, whose row of {} grants files and none of {}: a \
                 technology's primitive is its owner's, or refused to every place",
                primitive.written(),
                owners::TABLE,
                technology.owner_written()
            )));
        }
        if !row.reason.contains(&back(&technology.name)) {
            findings.push(refused(format!(
                "names the primitive {}, whose row of {} does not name the technology back: end \
                 its reason with {}",
                primitive.written(),
                owners::TABLE,
                back(&technology.name)
            )));
        }
    }
    findings
}

/// How an owner table's row names the technology `name` in its reason.
fn back(name: &str) -> String {
    format!("{NAMED_BACK}{name})")
}

/// Every row of `owner_table` whose reason names a technology back that is
/// no row of `technologies`, or one that does not name the row among its
/// primitives: the two tables agree both ways.
fn named_back(technologies: &[Technology], owner_table: &owners::Table) -> Vec<Finding> {
    let mut findings = Vec::new();
    for row in &owner_table.rows {
        let primitive = Primitive {
            kind: row.kind,
            item: row.item.clone(),
        };
        // Each technology the reason names back: a primitive two
        // technologies share names both.
        for after in row.reason.split(NAMED_BACK).skip(1) {
            let name = after.split(')').next().unwrap_or_default();
            let message = match technologies
                .iter()
                .find(|technology| technology.name == name)
            {
                None => format!(
                    "names the technology \"{name}\" back, which is no row of {TABLE}: name the \
                     technology as its row does"
                ),
                Some(technology) if !technology.primitives.contains(&primitive) => format!(
                    "names the technology \"{name}\" back, whose row of {TABLE} does not name \
                     {} among its primitives: add it there",
                    primitive.written()
                ),
                Some(_) => continue,
            };
            findings.push(at(OWNERSHIP, owners::TABLE, row.line, message));
        }
    }
    findings
}

/// What of the row `technology`'s `tests:` the tree (`inventory`) does not
/// hold: each crate one of the workspace that depends on a package of the
/// row as a dev-dependency alone, or the fuzz project where it depends on a
/// package of the row that a fuzz target of the row uses.
fn tests_held(technology: &Technology, inventory: &Inventory<'_>) -> Vec<Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, technology.line, message);
    let mut findings = Vec::new();
    for tested in &technology.tests {
        if let Some(project) = inventory.project.filter(|project| project.name == *tested) {
            let used = technology
                .packages()
                .filter(|package| project.depends.contains(*package))
                .any(|package| {
                    technology
                        .fuzz
                        .iter()
                        .any(|target| uses(inventory.tree, project, target, package))
                });
            if !used {
                findings.push(refused(format!(
                    "names the fuzz project {tested} in `tests:`, and no fuzz target of the row \
                     uses a package of the row the project depends on: the fuzz project takes \
                     a package only for its row's own targets, take it off"
                )));
            }
            continue;
        }
        let Some(depends) = inventory.members.get(tested) else {
            findings.push(refused(format!(
                "names {tested} in `tests:`, which is no crate of the workspace"
            )));
            continue;
        };
        if technology
            .packages()
            .any(|package| depends.built.contains(package))
        {
            findings.push(refused(format!(
                "names {tested} in `tests:`, whose built code depends on a package of the row: \
                 a reference for tests is a dev-dependency alone, and a crate that links it is \
                 a debt of {DEPENDENTS}"
            )));
        } else if !technology
            .packages()
            .any(|package| depends.tested.contains(package))
        {
            findings.push(refused(format!(
                "names {tested} in `tests:`, whose tests depend on no package of the row: take \
                 it off"
            )));
        }
    }
    findings
}

/// Every crate of the workspace (`members`) that depends on a package of
/// `technologies` and is let in by no row that names it -- neither its
/// owner, where it is a library, nor a crate of its `tests:` -- nor by a
/// debt of `debts`: the second linker cargo-deny refuses over the resolved
/// graph, said here with the technology's one crate.
fn linked_beside(
    technologies: &[Technology],
    debts: &[Debt],
    members: &BTreeMap<String, Depends>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // One finding a package and crate, at the first row that names it.
    let mut said = BTreeSet::new();
    for technology in technologies {
        for package in technology.packages() {
            for (member, depends) in members {
                let let_in = technologies.iter().any(|other| {
                    (other.libraries.contains(package)
                        && (other.owned_by(member) || other.users.contains(member)))
                        || (other.packages().any(|named| named == package)
                            && other.tests.contains(member))
                }) || debts
                    .iter()
                    .any(|debt| debt.package == *package && debt.dependent == *member);
                if depends.on(package) && !let_in && said.insert((package, member)) {
                    findings.push(at(
                        OWNERSHIP,
                        TABLE,
                        technology.line,
                        match &technology.owner {
                            Some(owner) => format!(
                                "names {package}, on which {member} depends: {} is {}'s alone, \
                                 so {member} takes it from {} -- or owes it, a row of \
                                 {DEPENDENTS}",
                                technology.name,
                                owner.written(),
                                owner.package,
                            ),
                            None => format!(
                                "names {package}, on which {member} depends: {} is atomos's own, \
                                 being built, so {member} owes it, a row of {DEPENDENTS}",
                                technology.name,
                            ),
                        },
                    ));
                }
            }
        }
    }
    findings
}

/// Every debt of `debts` that is none: of a package no technology names
/// (`owners_of`, each package's owners), written twice, of an owner, of no
/// crate of the workspace (`members`, each with what it depends on), or of
/// a crate that depends on the package no longer.
fn owed(
    debts: &[Debt],
    owners_of: &BTreeMap<&str, BTreeSet<&str>>,
    members: &BTreeMap<String, Depends>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for debt in debts {
        let refused = |message: String| at(OWNERSHIP, DEPENDENTS, debt.line, message);
        let Some(owners) = owners_of.get(debt.package.as_str()) else {
            findings.push(refused(format!(
                "names the package {}, which is no technology's of {TABLE}",
                debt.package
            )));
            continue;
        };
        if !seen.insert((&debt.package, &debt.dependent)) {
            findings.push(refused(format!(
                "names {} and {} a second time: one row a debt",
                debt.package, debt.dependent
            )));
            continue;
        }
        if owners.contains(debt.dependent.as_str()) {
            findings.push(refused(format!(
                "names {}, an owner of {}, which owes nothing",
                debt.dependent, debt.package
            )));
            continue;
        }
        match members.get(&debt.dependent) {
            None => findings.push(refused(format!(
                "names {}, which is no crate of the workspace",
                debt.dependent
            ))),
            Some(depends) if !depends.on(&debt.package) => {
                findings.push(refused(format!(
                    "names {}, which depends on {} no longer: the debt is paid, take the row off",
                    debt.dependent, debt.package
                )));
            }
            Some(_) => {}
        }
    }
    findings
}

/// The fuzz project's targets, by name with the path its manifest gives
/// each; `None` where the manifest is not there or does not read.
fn targets(tree: &Tree) -> Option<BTreeMap<String, String>> {
    let text = std::str::from_utf8(tree.file(FUZZ_MANIFEST)?).ok()?;
    let manifest = text.parse::<toml::Table>().ok()?;
    Some(bins(&manifest))
}

/// The targets of the fuzz project's manifest `manifest`, by name with the
/// path it gives each.
fn bins(manifest: &toml::Table) -> BTreeMap<String, String> {
    manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|bin| {
            Some((
                bin.get("name")?.as_str()?.to_owned(),
                bin.get("path")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// Whether `tokens`, of a file read flat, hold the identifier `name`, at
/// any depth.
fn names_identifier(tokens: Stream<'_>, name: &str) -> bool {
    tokens.into_iter().any(|token| match token {
        Token::Ident(identifier) => identifier == name,
        Token::Group(group) => names_identifier(group.stream(), name),
        Token::Punct(_) | Token::Literal(_) => false,
    })
}

/// Every place in `tree` that breaks C-FORMATS-2.
fn fuzzed(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(TABLE) else {
        return vec![at(
            FUZZING,
            TABLE,
            0,
            "is not there, and every format read names the fuzz targets that read it".to_owned(),
        )];
    };
    let (technologies, _) = read(&String::from_utf8_lossy(bytes));
    if technologies.is_empty() {
        return Vec::new();
    }
    let Some(targets) = targets(tree) else {
        return vec![at(
            FUZZING,
            FUZZ_MANIFEST,
            0,
            "is not there or does not read, and a format's fuzz targets are its [[bin]]s"
                .to_owned(),
        )];
    };
    let mut findings = Vec::new();
    for technology in &technologies {
        let refused = |message: String| at(FUZZING, TABLE, technology.line, message);
        if let Some(access) = technology
            .access
            .filter(|access| access.reads() && technology.fuzz.is_empty())
        {
            findings.push(refused(format!(
                "says {} {} {}, and names no fuzz target that reads it: every parser of input \
                 is fuzzed (\u{a7}7)",
                technology.owner_written(),
                access.word(),
                technology.name
            )));
        }
        let crate_identifier = technology
            .owner
            .as_ref()
            .map_or_else(String::new, |owner| owner.package.replace('-', "_"));
        for target in &technology.fuzz {
            let source = format!("targets/{target}.rs");
            if targets.get(target) != Some(&source) {
                findings.push(refused(format!(
                    "names the fuzz target {target}, which {FUZZ_MANIFEST} has no [[bin]] of at \
                     {source}"
                )));
                continue;
            }
            let path = format!("fuzz/{source}");
            let Some(bytes) = tree.file(&path) else {
                findings.push(refused(format!(
                    "names the fuzz target {target}, whose source {path} is not there"
                )));
                continue;
            };
            match syntax::lexed(&path, bytes, FUZZING) {
                Err(unlexed) => findings.push(unlexed),
                Ok((_, tokens)) => {
                    if !names_identifier(tokens.stream(), &crate_identifier) {
                        findings.push(refused(format!(
                            "names the fuzz target {target}, whose source {path} names no \
                             {crate_identifier}: a format's target reads it through its owner"
                        )));
                    }
                }
            }
        }
    }
    findings
}

/// C-TECHNOLOGIES-1: the table's owners, packages and primitives held to
/// the tree.
pub(crate) const OWNERS: Rule = Rule {
    id: OWNERSHIP,
    paragraph: "\u{a7}4",
    holds: "every core technology of ci/technologies.tsv has one owner, a crate of the \
            workspace -- or a module it holds -- whose built code depends on its libraries and \
            on none of its replaced packages; each library is a package of the lock, read by \
            one row and written by one; each replaced package is named by one row; neither is \
            refused by a row of ci/owners.tsv; every crate of the workspace that depends on one \
            is let in -- the owner of a library, a crate whose tests alone take it as a \
            reference, a debt of ci/technology-dependents.tsv -- and each foreign crate let in \
            builds on one; the fuzz project depends on no package whose row does not name it; \
            each layer is one of the register of technology choices; each primitive is a row of \
            ci/owners.tsv granting the owner or no place and naming the technology back, as \
            every row naming one back is its primitive; and every row says how a second \
            implementation is caught",
    // A construction (decision 0279 §2): cargo-deny refuses each library to
    // every crate but its owner, and each replaced package to every crate of
    // the workspace, over the resolved graph, from the entries this table
    // generates, and Clippy each primitive by its resolved path, from the
    // owner table's (§7a rule 17); this holds the table to the tree.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: OWNERSHIP_PLACES,
    reads: Reads::Tokens,
    check: owned,
    breakers: cases::OWNERS_BREAKERS,
    passers: cases::OWNERS_PASSERS,
};

/// C-FORMATS-2: every format or protocol read fuzzed through its owner.
pub(crate) const FUZZ: Rule = Rule {
    id: FUZZING,
    paragraph: "\u{a7}4",
    holds: "every format or protocol of ci/technologies.tsv its owner reads names a fuzz \
            target, and each it names is a [[bin]] of fuzz/Cargo.toml at targets/<name>.rs that \
            names the owner's crate",
    // A property over the inventory of the tests (decision 0279 §2): every
    // reader of a format has a fuzz target.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: FUZZING_PLACES,
    reads: Reads::Tokens,
    check: fuzzed,
    breakers: cases::FUZZ_BREAKERS,
    passers: cases::FUZZ_PASSERS,
};
#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{
        Access, DEPENDENTS, Depends, FUZZ, Kind, LOCK, OWNERSHIP, Owner, Primitive, TABLE, fuzzed,
        linked_beside, locked, named_back, owners, project, read, refusals, refusals_of, uses,
    };
    use crate::Tree;

    /// The table's header, as the repository's writes it.
    const HEAD: &str = "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t[standard:]\t[versions:]\twhy\n";

    /// The debts' header, as the repository's writes it.
    const DEBTS: &str = "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n";

    /// Verifies: REQ-CI-625. Technique: partition (each of the three words
    /// of the column, and one outside them). Oracle: specification (the
    /// table's column offers three words). Each word reads as its access,
    /// the owner reads exactly where the word says so, and a fourth word
    /// reads as none.
    #[test]
    fn each_access_reads_from_its_word_and_says_whether_the_owner_reads() {
        for access in Access::ALL {
            assert_eq!(Access::read(access.word()), Some(access));
            assert_eq!(access.reads(), access.word().starts_with("reads"));
        }
        assert_eq!(Access::read("parses"), None);
    }

    /// Verifies: REQ-CI-625. Technique: partition, a row of each fault
    /// beside a row in form. Oracle: specification (one library one
    /// format's; each column of its kind). A library named by a second row,
    /// an access none of the three and a fuzz target that is no identifier
    /// are each found at their row, and the rows in form are read.
    #[test]
    fn a_library_twice_an_unknown_access_and_a_misnamed_target_are_found_at_their_rows() {
        let table = format!(
            "{HEAD}PNG\tatomos-alpha\treads\tpng\tdecode_png\tthe decision\n\
             APNG\tatomos-beta\treads\tpng\tdecode_apng\tanother\n\
             JPEG\tatomos-alpha\tparses\tzune-jpeg\tdecode_jpeg\tthe decision\n\
             WebP\tatomos-alpha\treads\timage-webp\tDecode-WebP\tthe decision\n"
        );
        let (formats, findings) = read(&table);
        assert_eq!(
            formats.iter().map(|format| format.line).collect::<Vec<_>>(),
            [3]
        );
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line, finding.rule))
                .collect::<Vec<_>>(),
            [
                (TABLE, 4, OWNERSHIP),
                (TABLE, 5, OWNERSHIP),
                (TABLE, 6, OWNERSHIP)
            ]
        );
        // The refusals are written by no caller while a row is out of form:
        // what the table could not read comes with them.
        assert_eq!(refusals(&table, DEBTS, None).1, findings);
    }

    /// Verifies: REQ-CI-625. Technique: decision table over two rows'
    /// accesses to one library: reads beside writes, reads beside reads,
    /// writes beside reads and writes. Oracle: specification (the
    /// coordinator's decision of 2026-12-24: one row may read a library and
    /// one write it, each with its owner, the wrappers both). The first
    /// pair is one refusal whose wrappers are both owners and whose reason
    /// says both rows; each other pair is found at its second row, saying
    /// whether both read or both write.
    #[test]
    fn a_library_one_format_reads_and_another_writes_is_one_refusal_with_both_owners() {
        let table = format!(
            "{HEAD}PNG's pixels\tatomos-alpha\treads\tpng\tdecode_png\tforeign: apng\tthe helper\n\
             PNG written\tatomos-beta\twrites\tpng\t-\tthe one writer\n"
        );
        let (rows, findings) = refusals(&table, DEBTS, None);
        assert_eq!(findings, []);
        assert_eq!(
            rows.iter()
                .map(|row| (row.line, row.item.as_str(), row.owners.clone()))
                .collect::<Vec<_>>(),
            [(
                3,
                "png",
                vec![
                    "atomos-alpha".to_owned(),
                    "apng".to_owned(),
                    "atomos-beta".to_owned()
                ]
            )]
        );
        assert_eq!(
            rows[0].reason,
            "PNG's pixels: read by its one owner, atomos-alpha (the helper); PNG written: \
             written by its one owner, atomos-beta (the one writer) (C-TECHNOLOGIES-1)"
        );
        let second = |first: &str, then: &str| -> Vec<(usize, String)> {
            read(&format!(
                "{HEAD}PNG\tatomos-alpha\t{first}\tpng\t-\tone\nAPNG\tatomos-beta\t{then}\tpng\t-\t\
                 two\n"
            ))
            .1
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect()
        };
        let both = |verb: &str| {
            vec![(
                4,
                format!(
                    "names the library png, which line 3 names to {verb} too: a library is read \
                     through one technology's owner and written through one, each a row of its own"
                ),
            )]
        };
        assert_eq!(second("reads", "reads"), both("read"));
        assert_eq!(second("reads and writes", "reads"), both("read"));
        assert_eq!(second("writes", "reads and writes"), both("write"));
        assert_eq!(second("writes", "writes"), both("write"));
        assert_eq!(second("writes", "reads"), []);
    }

    /// Verifies: REQ-CI-625. Technique: boundary value: a debt of a crate
    /// that is a wrapper already, beside a debt of one that is not. Oracle:
    /// specification (cargo-deny's `wrappers`, each crate once). The crate
    /// is written once, where it stands first, and the reason names both
    /// debts.
    #[test]
    fn a_debt_of_a_crate_already_a_wrapper_writes_it_once() {
        let table = format!("{HEAD}PNG\tatomos-alpha\treads\tpng\tdecode_png\tthe helper\n");
        let debts = format!(
            "{DEBTS}png\tatomos-alpha\tuntil: 2027-01-31\trow: M0.317\tits own\n\
             png\tatomos-gamma\tuntil: 2027-01-31\trow: M0.317\tits pages\n"
        );
        let (rows, findings) = refusals(&table, &debts, None);
        assert_eq!(findings, []);
        assert_eq!(
            rows.iter()
                .map(|row| (row.owners.clone(), row.reason.as_str()))
                .collect::<Vec<_>>(),
            [(
                vec!["atomos-alpha".to_owned(), "atomos-gamma".to_owned()],
                "PNG: read by its one owner, atomos-alpha (the helper); owed by atomos-alpha, \
                 atomos-gamma until each debt is paid (ci/technology-dependents.tsv) (C-TECHNOLOGIES-1)"
            )]
        );
    }

    /// Verifies: REQ-CI-625. Technique: error guessing: an escape pasted
    /// from a terminal into a row's reason. Oracle: specification (TOML's
    /// basic string holds no control character but the tab; the owner
    /// table's one guard). The line is found as the owner table finds one,
    /// its row is read as none, and so no refusal is written from it.
    #[test]
    fn a_row_holding_a_control_character_is_refused_and_adds_no_refusal() {
        let table = format!("{HEAD}PNG\tatomos-alpha\treads\tpng\tdecode_png\tthe helper\x1b[0m\n");
        let (rows, findings) = refusals(&table, DEBTS, None);
        assert_eq!(rows, []);
        assert_eq!(
            findings
                .iter()
                .map(|finding| (
                    finding.path.as_str(),
                    finding.line,
                    finding.rule,
                    finding.message.as_str()
                ))
                .collect::<Vec<_>>(),
            [(TABLE, 3, OWNERSHIP, owners::CONTROL)]
        );
    }

    /// Verifies: REQ-CI-625. Technique: error guessing: a table whose
    /// declaration names other columns. Oracle: specification (a column
    /// read is the column declared). No row is read, one finding says the
    /// declaration, and the refusals come with it and with no row of their
    /// own, so the fix writes nothing.
    #[test]
    fn a_table_of_other_columns_is_read_as_no_row_and_one_finding() {
        let table =
            "# kind: data\n# columns:\tformat\towner\twhy\nPNG\tatomos-alpha\tthe decision\n";
        let (formats, findings) = read(table);
        assert_eq!(formats, []);
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line, finding.rule))
                .collect::<Vec<_>>(),
            [(TABLE, 2, OWNERSHIP)]
        );
        assert!(
            findings[0].message.contains("declare those columns"),
            "{}",
            findings[0].message
        );
        assert_eq!(refusals(table, DEBTS, None), (Vec::new(), findings));
    }

    /// Verifies: REQ-CI-625. Technique: equivalence partitioning of the
    /// lock: not there, a package without its name, and one whose
    /// dependency is written with its version beside one of two versions.
    /// Oracle: specification (Cargo's lock format: a dependency is `name`,
    /// `name version` or `name version (source)`; the workspace's one lock
    /// reader resolves it). A lock not there and a package without its name
    /// are findings of the lock; a dependency resolves to its package's
    /// name.
    #[test]
    fn the_lock_is_read_by_the_one_reader_and_a_dependency_is_its_package_s_name() {
        let mut tree = Tree::new();
        let missing = locked(&tree).expect_err("no lock");
        assert_eq!(
            (missing.path.as_str(), missing.line),
            (LOCK, 0),
            "{missing:?}"
        );
        tree.insert(
            LOCK,
            "version = 4\n\n[[package]]\nversion = \"0.1.0\"\ndependencies = [\n \"png\",\n]\n",
        );
        let nameless = locked(&tree).expect_err("a nameless package");
        assert!(
            nameless.message.contains("is no lock Cargo writes"),
            "{nameless:?}"
        );
        tree.insert(
            LOCK,
            "version = 4\n\n[[package]]\nname = \"png\"\nversion = \"0.18.0\"\n\
             dependencies = [\n \"fdeflate 0.3.7\",\n]\n\n[[package]]\nname = \"fdeflate\"\n\
             version = \"0.3.7\"\n\n[[package]]\nname = \"fdeflate\"\nversion = \"0.2.0\"\n",
        );
        assert_eq!(
            locked(&tree),
            Ok([
                ("fdeflate".to_owned(), BTreeSet::new()),
                ("png".to_owned(), ["fdeflate".to_owned()].into()),
            ]
            .into_iter()
            .collect())
        );
    }

    /// Verifies: REQ-CI-625. Technique: fault injection -- a target the
    /// fuzz project's manifest does not name, and one it names whose source
    /// is not there, then the source written. Oracle: specification (the
    /// fuzz project stands in `tests:` only where a target of the row uses
    /// the library: its source names the library's crate). Neither target
    /// uses the library until its source names it.
    #[test]
    fn a_fuzz_target_without_its_source_uses_no_library() {
        let mut tree = Tree::new();
        tree.insert(
            "fuzz/Cargo.toml",
            "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\npng = \"0.18.0\"\n\n[[bin]]\n\
             name = \"decode_png\"\npath = \"targets/decode_png.rs\"\n",
        );
        let fuzz = project(&tree).expect("the fuzz project reads");
        assert!(!uses(&tree, &fuzz, "read_png", "png"));
        assert!(!uses(&tree, &fuzz, "decode_png", "png"));
        tree.insert(
            "fuzz/targets/decode_png.rs",
            "fn main() {\n    let _ = png::Decoder::new(&[][..]);\n}\n",
        );
        assert!(uses(&tree, &fuzz, "decode_png", "png"));
    }

    /// Verifies: REQ-CI-626. Technique: partition, by fault injection: a
    /// tree of a format read and its target, then the target taken out of
    /// the manifest, made to read through another crate, and the format
    /// left without a target. Oracle: specification (a format read is
    /// fuzzed by a target of the fuzz project that names its owner's
    /// crate). Each fault is said at the format's row with its cause, and
    /// a format the owner only writes needs no target.
    #[test]
    fn a_format_read_is_held_to_targets_of_the_fuzz_project_that_name_its_owner() {
        let manifest = "[package]\nname = \"atomos-fuzz\"\n\n[[bin]]\nname = \"read_it\"\npath = \"targets/read_it.rs\"\n";
        let tree = |table: &str, manifest: &str, source: &str| {
            let mut tree = Tree::new();
            tree.insert(TABLE, format!("{HEAD}{table}"));
            tree.insert("fuzz/Cargo.toml", manifest);
            tree.insert("fuzz/targets/read_it.rs", source);
            tree
        };
        let said = |tree: &Tree| -> Vec<(usize, String)> {
            (FUZZ.check)(tree)
                .into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect()
        };
        let row = "PNG\tatomos-png\treads\t-\tread_it\treview: a reader by hand\tthe decision\n";
        let through_owner = "fn main() {\n    let _ = atomos_png::read(&[]);\n}\n";
        assert_eq!(said(&tree(row, manifest, through_owner)), []);
        assert_eq!(
            said(&tree(
                row,
                "[package]\nname = \"atomos-fuzz\"\n",
                through_owner
            )),
            [(
                3,
                "names the fuzz target read_it, which fuzz/Cargo.toml has no [[bin]] of at \
                 targets/read_it.rs"
                    .to_owned()
            )]
        );
        assert_eq!(
            said(&tree(
                row,
                manifest,
                "fn main() {\n    let _ = png::Decoder::new(&[][..]);\n}\n"
            )),
            [(
                3,
                "names the fuzz target read_it, whose source fuzz/targets/read_it.rs names no \
                 atomos_png: a format's target reads it through its owner"
                    .to_owned()
            )]
        );
        assert_eq!(
            said(&tree(
                "PNG\tatomos-png\treads\t-\t-\treview: a reader by hand\tthe decision\n",
                manifest,
                through_owner
            )),
            [(
                3,
                "says atomos-png reads PNG, and names no fuzz target that reads it: every parser \
                 of input is fuzzed (\u{a7}7)"
                    .to_owned()
            )]
        );
        assert_eq!(
            said(&tree(
                "WebP\tatomos-site\twrites\timage-webp\t-\tthe decision\n",
                manifest,
                through_owner
            )),
            []
        );
    }

    /// Verifies: REQ-CI-625. Technique: partition of the kind (none, each of
    /// the three words, `format` written, a fifth word) against the access
    /// and fuzz columns a kind has. Oracle: specification (§4: a format or
    /// a protocol says its access and targets, an engine or a library `-`
    /// in both). Each row in form reads as its kind, and each other is
    /// found at its line with its cause.
    #[test]
    fn a_row_reads_as_its_kind_and_says_the_access_and_targets_its_kind_has() {
        let table = format!(
            "{HEAD}JSON\tatomos-json\treads and writes\t-\tread_json\treview: by hand\tone\n\
             D-Bus\tatomos-dbus\treads\t-\tread_dbus\tkind: protocol\treview: by hand\ttwo\n\
             loop\tatomos-loop\t-\t-\t-\tkind: engine\treplaced: mio\tthree\n\
             say\tatomos-journal\t-\t-\t-\tkind: library\treview: by hand\tfour\n\
             written\tatomos-json\treads\t-\tread_json\tkind: format\treview: by hand\tfive\n\
             signals\tatomos-loop\t-\t-\t-\tkind: daemon\treview: by hand\tsix\n\
             timers\tatomos-loop\treads\t-\t-\tkind: engine\treview: by hand\tseven\n\
             clocks\tatomos-loop\t-\t-\tread_clock\tkind: library\treview: by hand\teight\n\
             frames\tatomos-loop\tsees\t-\t-\tkind: protocol\treview: by hand\tnine\n\
             names\tatomos-loop\t-\t-\tRead-Names\tkind: library\treview: by hand\tten\n"
        );
        let (technologies, findings) = read(&table);
        assert_eq!(
            technologies
                .iter()
                .map(|technology| (technology.line, technology.kind, technology.access))
                .collect::<Vec<_>>(),
            [
                (3, Kind::Format, Some(Access::ReadsAndWrites)),
                (4, Kind::Protocol, Some(Access::Reads)),
                (5, Kind::Engine, None),
                (6, Kind::Library, None),
            ]
        );
        let said: Vec<(usize, &str)> = findings
            .iter()
            .map(|finding| (finding.line, finding.message.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    7,
                    "says kind: format: a row is a format without `kind:`, else protocol, or \
                     engine, or library"
                ),
                (
                    8,
                    "says kind: daemon: a row is a format without `kind:`, else protocol, or \
                     engine, or library"
                ),
                (
                    9,
                    "says an access or fuzz targets, and is kind: engine: an engine or a library \
                     is no input read or output written, and says `-` in both"
                ),
                (
                    10,
                    "says an access or fuzz targets, and is kind: library: an engine or a \
                     library is no input read or output written, and says `-` in both"
                ),
                (
                    11,
                    "says the owner sees the protocol: it reads, or writes, or reads and writes"
                ),
                (
                    12,
                    "names \"Read-Names\" where a fuzz target's name stands: list the targets \
                     comma-separated, or `-` for none"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-625. Technique: partition of the owner's column and
    /// of a primitive's: a crate, a crate's module, and the forms beside
    /// them. Oracle: specification (an owner is `crate` or `crate::module`,
    /// a primitive `<method, type or macro> <path>`, ci/owners.tsv's form).
    /// Each form reads as what it names, written back as it was, and each
    /// other reads as none.
    #[test]
    fn an_owner_is_a_crate_or_its_module_and_a_primitive_a_clippy_row_s_kind_and_path() {
        let module = Owner::read("atomos-cryptography::base64").expect("a module");
        assert_eq!(
            (module.package.as_str(), module.module.clone()),
            ("atomos-cryptography", vec!["base64".to_owned()])
        );
        assert_eq!(module.written(), "atomos-cryptography::base64");
        assert_eq!(
            Owner::read("atomos-journal").map(|owner| owner.module),
            Some(Vec::new())
        );
        for refused in [
            "Atomos",
            "atomos-journal::",
            "atomos-journal::Notify",
            "::notify",
        ] {
            assert_eq!(Owner::read(refused), None, "{refused}");
        }
        let primitive = Primitive::read("macro std::eprintln").expect("a primitive");
        assert_eq!(
            (primitive.kind, primitive.item.as_str()),
            (owners::Kind::Macro, "std::eprintln")
        );
        assert_eq!(primitive.written(), "macro std::eprintln");
        for refused in [
            "crate tokio",
            "method eprintln",
            "std::eprintln",
            "function a::b",
        ] {
            assert_eq!(Primitive::read(refused), None, "{refused}");
        }
        let table = format!(
            "{HEAD}say\tatomos-journal\t-\t-\t-\tkind: library\tprimitives: macro std::eprintln,\
             crate tokio\tone\n\
             spoken\tAtomos\t-\t-\t-\tkind: library\treview: by hand\ttwo\n"
        );
        assert_eq!(
            read(&table)
                .1
                .into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect::<Vec<_>>(),
            [
                (
                    3,
                    "names the primitive \"crate tokio\", which is no row of ci/owners.tsv's \
                     form: `<method, type or macro> <path>`"
                        .to_owned()
                ),
                (
                    4,
                    "names the owner \"Atomos\", which is no crate's name nor a module of one, \
                     `crate::module`, nor `-`"
                        .to_owned()
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-625. Technique: partition of the ways a row says a
    /// second implementation is caught: none, a library, a replaced
    /// package, a primitive, the fence its reason cites, review; and the
    /// fence's name inside another word. Oracle: specification (§4: every
    /// row says how). Each way reads, and the row that says none, or cites
    /// the fence only inside another word, is found.
    #[test]
    fn a_row_says_how_a_second_implementation_is_caught() {
        let table = format!(
            "{HEAD}one\tatomos-a\t-\t-\t-\tkind: library\tnothing\n\
             two\tatomos-a\t-\tmio\t-\tkind: library\tits library\n\
             three\tatomos-a\t-\t-\t-\tkind: library\treplaced: polling\tits graph\n\
             four\tatomos-a\t-\t-\t-\tkind: library\tprimitives: method a::b\tits calls\n\
             five\tatomos-a\t-\t-\t-\tkind: library\tdecision 0074, C-CRYPTO-1's fence\n\
             six\tatomos-a\t-\t-\t-\tkind: library\treview: by hand, 05-carrier\thand\n\
             seven\tatomos-a\t-\t-\t-\tkind: library\tnot XC-CRYPTO-1 nor C-CRYPTO-10\n"
        );
        let (technologies, findings) = read(&table);
        assert_eq!(
            technologies
                .iter()
                .map(|technology| technology.line)
                .collect::<Vec<_>>(),
            [4, 5, 6, 7, 8]
        );
        let message = "says no way a second library is caught: name its libraries, its replaced \
                       packages or its primitives, cite its fence (C-CRYPTO-1) in its reason, \
                       or say `review:` and who carries it";
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.line, finding.message.as_str()))
                .collect::<Vec<_>>(),
            [(3, message), (9, message)]
        );
    }

    /// Verifies: REQ-CI-625. Technique: decision table over a package named
    /// as a replaced package and as a library by two rows, in either order,
    /// and twice as replaced. Oracle: specification (one ban a package: a
    /// technology's library or replaced by its owner, never both). Each
    /// second naming is found at its row.
    #[test]
    fn a_replaced_package_is_named_by_one_row_and_never_a_library_too() {
        let said = |rows: &str| -> Vec<(usize, String)> {
            read(&format!("{HEAD}{rows}"))
                .1
                .into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect()
        };
        assert_eq!(
            said(
                "a\tatomos-a\t-\t-\t-\tkind: engine\treplaced: mio\tone\n\
                 b\tatomos-b\t-\t-\t-\tkind: engine\treplaced: mio\ttwo\n"
            ),
            [(
                4,
                "names the replaced package mio, which line 3 names too: a package is refused by \
                 one row"
                    .to_owned()
            )]
        );
        let both = |library_line: usize, line: usize, first: &str| {
            vec![(
                line,
                format!(
                    "names the {first}, which line {library_line} names a {}: a package is a \
                     technology's library or replaced by its owner, never both",
                    if first.starts_with("library") {
                        "replaced package"
                    } else {
                        "library"
                    }
                ),
            )]
        };
        assert_eq!(
            said(
                "a\tatomos-a\t-\tmio\t-\tkind: engine\tone\n\
                 b\tatomos-b\t-\t-\t-\tkind: engine\treplaced: mio\ttwo\n"
            ),
            both(3, 4, "replaced package mio")
        );
        assert_eq!(
            said(
                "b\tatomos-b\t-\t-\t-\tkind: engine\treplaced: mio\ttwo\n\
                 a\tatomos-a\t-\tmio\t-\tkind: engine\tone\n"
            ),
            both(3, 4, "library mio")
        );
        assert_eq!(
            said(
                "a\tatomos-a\t-\tmio\t-\tkind: engine\tone\n\
                 b\tatomos-b\treads\tmio\tread_it\tkind: protocol\ttwo\n"
            ),
            [(
                4,
                "names the library mio, which line 3 names to take too: a library is read \
                 through one technology's owner and written through one, each a row of its own"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-CI-625. Technique: example of a crate linking a
    /// package of a technology whose one crate is being built (owner `-`).
    /// Oracle: specification (§4: a crate that links a replaced package
    /// owes it). The finding names the technology as atomos's own, being
    /// built, and the debt the crate owes.
    #[test]
    fn a_crate_linking_a_package_of_a_technology_being_built_owes_it() {
        let (technologies, findings) = read(&format!(
            "{HEAD}the toolkit\t-\t-\t-\t-\tkind: library\treplaced: gtk4\tthe plan\n"
        ));
        assert_eq!(findings, []);
        let members = BTreeMap::from([(
            "atomos-files".to_owned(),
            Depends {
                directory: "crates/atomos-files".to_owned(),
                built: BTreeSet::from(["gtk4".to_owned()]),
                tested: BTreeSet::new(),
            },
        )]);
        let said: Vec<String> = linked_beside(&technologies, &[], &members)
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        assert_eq!(
            said,
            [format!(
                "names gtk4, on which atomos-files depends: the toolkit is atomos's own, being \
                 built, so atomos-files owes it, a row of {DEPENDENTS}"
            )]
        );
    }

    /// Verifies: REQ-CI-626. Technique: boundary -- a table of no rows.
    /// Oracle: specification (C-FORMATS-2 holds the formats a table names:
    /// none names none).
    #[test]
    fn a_table_of_no_rows_asks_no_fuzz_target() {
        let mut tree = Tree::new();
        tree.insert(TABLE, HEAD.as_bytes());
        assert_eq!(fuzzed(&tree), []);
    }

    /// Verifies: REQ-CI-625. Technique: partition over the columns that
    /// name crates. Oracle: specification (each names crates as Cargo
    /// writes them). A name that is none, in any of them, refuses the row.
    #[test]
    fn a_column_of_crates_naming_no_crate_refuses_the_row() {
        for column in ["replaced: Mio", "foreign: a b", "users: x.y", "tests: X"] {
            let (rows, findings) = read(&format!(
                "{HEAD}the loop\tatomos-loop\t-\tmio\t-\tkind: engine\t{column}\tone loop\n"
            ));
            assert_eq!(rows, [], "{column}");
            assert_eq!(findings.len(), 1, "{column}");
            assert!(
                findings[0].message.contains("where a crate's name stands"),
                "{column}: {findings:?}"
            );
        }
    }

    /// Verifies: REQ-CI-625. Technique: decision table over a foreign
    /// crate and the lock -- it depends on the package directly, on another
    /// package of its row alone, the lock is not there, or it does not read.
    /// Oracle: specification (§4: cargo-deny's wrappers are a package's
    /// direct dependents, so a foreign crate wraps only the packages of its
    /// row it builds on, as the lock says; a lock that does not read is a
    /// finding, never a wider refusal).
    #[test]
    fn a_foreign_crate_wraps_only_the_packages_of_its_row_it_builds_on() {
        let table = format!(
            "{HEAD}the event loop\tatomos-loop\t-\t-\t-\tkind: engine\t\
             replaced: mio,tokio\tforeign: calloop\tone loop\n"
        );
        let lock = "version = 4\n\n[[package]]\nname = \"calloop\"\nversion = \"0.14.0\"\n\
                    dependencies = [\n \"mio 1.0.0\",\n]\n\n[[package]]\nname = \"mio\"\n\
                    version = \"1.0.0\"\n";
        let wrapped = |lock: Option<&str>| {
            let (rows, findings) = refusals(&table, DEBTS, lock);
            assert_eq!(findings, [], "{lock:?}");
            rows.into_iter()
                .map(|row| (row.item, row.owners))
                .collect::<Vec<_>>()
        };
        let calloop = vec!["calloop".to_owned()];
        assert_eq!(
            wrapped(Some(lock)),
            [
                ("mio".to_owned(), calloop.clone()),
                ("tokio".to_owned(), Vec::new())
            ]
        );
        assert_eq!(
            wrapped(None),
            [
                ("mio".to_owned(), calloop.clone()),
                ("tokio".to_owned(), calloop.clone())
            ]
        );
        let (_, findings) = refusals(&table, DEBTS, Some("[[package]\n"));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].path, LOCK);
        assert!(
            findings[0]
                .message
                .starts_with("Cargo.lock is no lock Cargo writes: "),
            "{findings:?}"
        );
        // A crate both a foreign crate and a crate of `tests:` is let in
        // once.
        let twice = table.replace("\tone loop", "\ttests: calloop\tone loop");
        assert_eq!(refusals(&twice, DEBTS, Some(lock)).0[0].owners, calloop);
    }

    /// Verifies: REQ-CI-625. Technique: example of a tree that holds its
    /// table and its lock. Oracle: specification (the refusals generated
    /// for a tree are its table's, each foreign crate let in as the tree's
    /// own lock says it builds on a package). The foreign crate wraps the
    /// one package of its row its lock entry depends on.
    #[test]
    fn a_tree_s_refusals_follow_the_tree_s_own_lock() {
        let mut tree = Tree::new();
        tree.insert(
            TABLE,
            format!(
                "{HEAD}the event loop\tatomos-loop\t-\t-\t-\tkind: engine\t\
                 replaced: mio,tokio\tforeign: calloop\tone loop\n"
            ),
        );
        tree.insert(
            LOCK,
            "version = 4\n\n[[package]]\nname = \"calloop\"\nversion = \"0.14.0\"\n\
             dependencies = [\n \"mio 1.0.0\",\n]\n\n[[package]]\nname = \"mio\"\n\
             version = \"1.0.0\"\n",
        );
        let wrapped: Vec<(String, Vec<String>)> = refusals_of(&tree)
            .into_iter()
            .map(|row| (row.item, row.owners))
            .collect();
        assert_eq!(
            wrapped,
            [
                ("mio".to_owned(), vec!["calloop".to_owned()]),
                ("tokio".to_owned(), Vec::new()),
            ]
        );
    }

    /// Verifies: REQ-CI-625. Technique: example of a replaced package beside
    /// a library of one row, each let in to a foreign crate, the tests'
    /// crate and a debt. Oracle: specification (§4: a replaced package is
    /// refused to every crate of the workspace, its owner among them; the
    /// reason names the technology and its one crate). The library's
    /// wrappers begin with the owner, the replaced package's do not name
    /// it, and each reason says the technology's one owner.
    #[test]
    fn a_replaced_package_is_refused_to_its_owner_too_and_names_the_one_crate() {
        let table = format!(
            "{HEAD}CBOR\tatomos-cbor\treads and writes\tminicbor-io\tread_cbor\t\
             replaced: ciborium\tforeign: picky\ttests: atomos-cbor\tdecision 0322\n"
        );
        let debts = format!(
            "{DEBTS}ciborium\tatomos-files\tuntil: 2027-01-31\trow: M0.317\tits own reader\n"
        );
        let (rows, findings) = refusals(&table, &debts, None);
        assert_eq!(findings, []);
        assert_eq!(
            rows.iter()
                .map(|row| (row.item.as_str(), row.owners.clone(), row.reason.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    "minicbor-io",
                    vec!["atomos-cbor".to_owned(), "picky".to_owned()],
                    "CBOR: read and written by its one owner, atomos-cbor (decision 0322); the \
                     reference the tests of atomos-cbor write or judge their inputs by \
                     (C-TECHNOLOGIES-1)"
                ),
                (
                    "ciborium",
                    vec![
                        "picky".to_owned(),
                        "atomos-cbor".to_owned(),
                        "atomos-files".to_owned()
                    ],
                    "CBOR: replaced by its one owner, atomos-cbor (decision 0322); the reference \
                     the tests of atomos-cbor write or judge their inputs by; owed by \
                     atomos-files until each debt is paid (ci/technology-dependents.tsv) \
                     (C-TECHNOLOGIES-1)"
                ),
            ]
        );
        let engine = format!(
            "{HEAD}event loop\tatomos-event-loop::signals\t-\tlibc\t-\tkind: engine\tdecision 0149\n"
        );
        assert_eq!(
            refusals(&engine, DEBTS, None).0[0].reason,
            "event loop: linked by its one owner, atomos-event-loop::signals (decision 0149) \
             (C-TECHNOLOGIES-1)"
        );
    }

    /// Verifies: REQ-CI-625. Technique: partition of a row whose one crate
    /// is being built (owner `-`): with replaced packages alone, and with a
    /// library or an access beside them. Oracle: specification (§4: until
    /// its crate is on the base the row names the plan, and every crate that
    /// links a package it replaces owes it). The first is refused with
    /// atomos's own named as being built; the others are found.
    #[test]
    fn a_technology_whose_crate_is_being_built_replaces_packages_alone() {
        let table = format!(
            "{HEAD}the toolkit\t-\t-\t-\t-\tkind: library\treplaced: glib\tthe plan\n\
             the media\t-\t-\tgstreamer\t-\tkind: library\tthe plan\n\
             the pictures\t-\treads\t-\t-\treplaced: gdk-pixbuf\tthe plan\n"
        );
        let (rows, findings) = refusals(&table, DEBTS, None);
        assert_eq!(
            rows.iter()
                .map(|row| (row.item.as_str(), row.owners.len(), row.reason.as_str()))
                .collect::<Vec<_>>(),
            [(
                "glib",
                0,
                "the toolkit: replaced by atomos's own, being built (the plan) (C-TECHNOLOGIES-1)"
            )]
        );
        let message = "names no owner, `-`, and an access, a library, users or primitives: a \
                       technology whose one crate is being built is an engine or a library with \
                       replaced packages alone";
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.line, finding.message.as_str()))
                .collect::<Vec<_>>(),
            [(4, message), (5, message)]
        );
    }

    /// Verifies: REQ-CI-625. Technique: example of a library its owner
    /// implements and other crates take as its interface, beside a row
    /// that names users and no library and an engine's row that names
    /// users. Oracle: specification (§4: a library is refused to every
    /// crate but its owner and the crates the row lets in -- its users
    /// among them --, and a library's row alone names users). The library's
    /// wrappers are its owner, then its users, then its foreign crates; the
    /// row without a library and the engine's row are found.
    #[test]
    fn a_library_s_users_are_let_in_beside_its_owner() {
        let table = format!(
            "{HEAD}the build side's events\tatomos-output\t-\ttracing\t-\tkind: library\t\
             foreign: mdbook-core\tusers: atomos-engine,atomos-oci\tdecision 0256\n\
             findings\tatomos-output\t-\t-\t-\tkind: library\tusers: atomos-engine\t\
             review: by hand\tdecision 0042\n\
             the event loop\tatomos-loop\t-\tcalloop\t-\tkind: engine\t\
             users: atomos-engine\tdecision 0149\n"
        );
        let (rows, findings) = refusals(&table, DEBTS, None);
        assert_eq!(
            rows.iter()
                .map(|row| (row.item.as_str(), row.owners.clone()))
                .collect::<Vec<_>>(),
            [(
                "tracing",
                [
                    "atomos-output",
                    "atomos-engine",
                    "atomos-oci",
                    "mdbook-core"
                ]
                .map(str::to_owned)
                .to_vec()
            )]
        );
        assert_eq!(
            findings
                .into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect::<Vec<_>>(),
            [
                (
                    4,
                    "names users and no library: a crate of `users:` takes a library of the row \
                     as its interface"
                        .to_owned()
                ),
                (
                    5,
                    "names users and is kind: engine: a library's row alone names users, each a \
                     crate the coordinator let take the library as its interface"
                        .to_owned()
                )
            ]
        );
    }

    /// Verifies: REQ-CI-625. Technique: decision table over the owner
    /// table's rows naming a technology back -- of no row, of a row that
    /// names it among its primitives, of a row that does not, two named by
    /// one row, each held -- and rows naming none. Oracle: specification
    /// (the two tables name each other).
    /// A row naming back no technology, or one that does not name it, is
    /// found at the owner table's line; the agreeing row and the rows that
    /// name none are not.
    #[test]
    fn a_row_of_the_owner_table_names_back_a_technology_that_names_it() {
        let (technologies, findings) = read(&format!(
            "{HEAD}journal logging\tatomos-journal\t-\t-\t-\tkind: library\t\
             primitives: method std::io::stderr\tdecision 0256\n"
        ));
        assert_eq!(findings, []);
        let (owner_table, unread) = owners::read(
            "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\
             method\tstd::io::stderr\tcrates/atomos-journal/src/system.rs\teverywhere\tone say \
             (ci/technologies.tsv: journal logging) (ci/technologies.tsv: the say)\n\
             method\tstd::io::stdout\t-\teverywhere\tone say (ci/technologies.tsv: journal \
             logging)\n\
             macro\tlog::warn\t-\twhere-depended\tthe catalogue (ci/technologies.tsv: findings)\n\
             macro\ttracing::warn\t-\teverywhere\tthe catalogue\n",
        );
        assert_eq!(unread, []);
        assert_eq!(
            named_back(&technologies, &owner_table)
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.message))
                .collect::<Vec<_>>(),
            [
                (
                    owners::TABLE.to_owned(),
                    3,
                    "names the technology \"the say\" back, which is no row of \
                     ci/technologies.tsv: name the technology as its row does"
                        .to_owned()
                ),
                (
                    owners::TABLE.to_owned(),
                    4,
                    "names the technology \"journal logging\" back, whose row of \
                     ci/technologies.tsv does not name method std::io::stdout among its \
                     primitives: add it there"
                        .to_owned()
                ),
                (
                    owners::TABLE.to_owned(),
                    5,
                    "names the technology \"findings\" back, which is no row of \
                     ci/technologies.tsv: name the technology as its row does"
                        .to_owned()
                ),
            ]
        );
    }

    /// A crate's name for the properties: one to eight letters after a
    /// prefix, so that names drawn apart are told apart.
    fn crate_name(prefix: &'static str) -> impl Strategy<Value = String> {
        "[a-z]{1,8}".prop_map(move |tail| format!("{prefix}-{tail}"))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-625. Technique: property, over generated tables
        /// and debts. Oracle: specification (§4: a library is refused to
        /// every crate but its owner, the foreign crates that build on it,
        /// the crates whose tests take it as a reference and its debts'
        /// crates). Every library of every row is one refusal of a crate,
        /// in the table's order, whose wrappers are exactly its owner, then
        /// its foreign crates, its tests' crates and the crates the debts
        /// name for it, each once; a debt of a library the table does not
        /// name adds nothing.
        #[test]
        fn each_library_is_refused_to_all_but_its_owner_and_the_crates_its_row_and_debts_name(
            rows in prop::collection::btree_map(
                crate_name("lib"),
                (
                    crate_name("atomos"),
                    prop::collection::btree_set(crate_name("foreign"), 0..3),
                    prop::collection::btree_set(crate_name("tested"), 0..3),
                    prop::collection::btree_set(crate_name("owing"), 0..3),
                ),
                1..6,
            ),
            stray in crate_name("stray"),
        ) {
            let mut table = HEAD.to_owned();
            let mut debts = DEBTS.to_owned();
            let listed = |key: &str, names: &std::collections::BTreeSet<String>| {
                if names.is_empty() {
                    String::new()
                } else {
                    format!(
                        "\t{key}: {}",
                        names.iter().cloned().collect::<Vec<_>>().join(",")
                    )
                }
            };
            for (library, (owner, foreign, tested, owing)) in &rows {
                let _ = writeln!(
                    table,
                    "a format\t{owner}\treads\t{library}\tread_it{}{}\tthe decision",
                    listed("foreign", foreign),
                    listed("tests", tested)
                );
                for dependent in owing {
                    let _ = writeln!(
                        debts,
                        "{library}\t{dependent}\tuntil: 2027-01-31\trow: M0.317\tmoved later"
                    );
                }
            }
            let _ = writeln!(
                debts,
                "{stray}\tatomos-stray\tuntil: 2027-01-31\trow: M0.317\tnothing it refuses"
            );
            let (refused, findings) = refusals(&table, &debts, None);
            prop_assert_eq!(findings, []);
            prop_assert_eq!(refused.len(), rows.len());
            for (row, (library, (owner, foreign, tested, owing))) in refused.iter().zip(&rows) {
                prop_assert_eq!(row.kind, owners::Kind::Crate);
                prop_assert_eq!(&row.item, library);
                let wanted: Vec<String> = std::iter::once(owner.clone())
                    .chain(foreign.iter().cloned())
                    .chain(tested.iter().cloned())
                    .chain(owing.iter().cloned())
                    .collect();
                prop_assert_eq!(&row.owners, &wanted);
                prop_assert!(row.reason.ends_with("(C-TECHNOLOGIES-1)"), "{}", row.reason);
                prop_assert_eq!(row.reason.contains(DEPENDENTS), !owing.is_empty());
            }
        }

        /// Verifies: REQ-CI-625. Technique: property, over generated tables
        /// of engines and debts. Oracle: specification (§4: a package a
        /// technology's owner replaces is refused to every crate of the
        /// workspace, its owner among them, but the foreign crates that
        /// build on it, the crates whose tests take it as a reference and
        /// its debts' crates). Every replaced package of every row is one
        /// refusal, in the table's order, whose wrappers are exactly its
        /// foreign crates, its tests' crates and its debts' crates, each
        /// once and never its owner, and whose reason names the owner.
        #[test]
        fn each_replaced_package_is_refused_to_all_but_the_crates_its_row_and_debts_name(
            rows in prop::collection::btree_map(
                crate_name("replaced"),
                (
                    crate_name("atomos"),
                    prop::collection::btree_set(crate_name("foreign"), 0..3),
                    prop::collection::btree_set(crate_name("tested"), 0..3),
                    prop::collection::btree_set(crate_name("owing"), 0..3),
                ),
                1..6,
            ),
        ) {
            let mut table = HEAD.to_owned();
            let mut debts = DEBTS.to_owned();
            let listed = |key: &str, names: &std::collections::BTreeSet<String>| {
                if names.is_empty() {
                    String::new()
                } else {
                    format!(
                        "\t{key}: {}",
                        names.iter().cloned().collect::<Vec<_>>().join(",")
                    )
                }
            };
            for (package, (owner, foreign, tested, owing)) in &rows {
                let _ = writeln!(
                    table,
                    "an engine\t{owner}\t-\t-\t-\tkind: engine\treplaced: {package}{}{}\tours",
                    listed("foreign", foreign),
                    listed("tests", tested)
                );
                for dependent in owing {
                    let _ = writeln!(
                        debts,
                        "{package}\t{dependent}\tuntil: 2027-01-31\trow: M0.317\tmoved later"
                    );
                }
            }
            let (refused, findings) = refusals(&table, &debts, None);
            prop_assert_eq!(findings, []);
            prop_assert_eq!(refused.len(), rows.len());
            for (row, (package, (owner, foreign, tested, owing))) in refused.iter().zip(&rows) {
                prop_assert_eq!(&row.item, package);
                let wanted: Vec<String> = foreign
                    .iter()
                    .chain(tested)
                    .chain(owing)
                    .cloned()
                    .collect();
                prop_assert_eq!(&row.owners, &wanted);
                prop_assert!(!row.owners.contains(owner));
                let named = format!("replaced by its one owner, {owner} (ours)");
                prop_assert!(row.reason.contains(&named), "{}", row.reason);
            }
        }

        /// Verifies: REQ-CI-625. Technique: property. Oracle: invariant (a
        /// format the owner reads or writes with no foreign library is
        /// refused nowhere). Rows that name no library add no refusal,
        /// whatever else the table holds.
        #[test]
        fn a_format_of_atomos_s_own_code_adds_no_refusal(
            owners in prop::collection::vec(crate_name("atomos"), 1..6),
        ) {
            let mut table = HEAD.to_owned();
            for owner in &owners {
                let _ = writeln!(
                    table,
                    "its own\t{owner}\treads and writes\t-\tread_it\treview: by hand\tours"
                );
            }
            prop_assert_eq!(refusals(&table, DEBTS, None).0, []);
        }
    }
}
