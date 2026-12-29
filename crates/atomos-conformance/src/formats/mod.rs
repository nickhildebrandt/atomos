// SPDX-License-Identifier: Apache-2.0

//! C-FORMATS-1 and C-FORMATS-2 (CONTRIBUTING §4): one owner per data
//! format, and every format read fuzzed through its owner.
//!
//! The owner's rule -- one implementation of a function, no second reader
//! of a format (§1, §5d rule 28) -- is held where Cargo decides it: the
//! format table, `ci/formats.tsv`, names each data format a decision gives
//! one owner, the crate of the workspace that owns it, and the foreign
//! crates, its libraries, it reads or writes the format with. Every library
//! is refused by cargo-deny to every crate but its owner -- the `wrappers`
//! of its entry in `deny.toml`'s `[bans] deny`, which the owner table's
//! generator writes from this table beside its own rows (`owners::fixed`,
//! §7a rule 17) -- so that a second crate that took the library would not
//! build, whatever it named and however it imported it: Bazel's
//! `visibility`, as Cargo has it. Three kinds of crate are let in beside
//! the owner, each named and each held:
//!
//! - a foreign crate of the lock that builds on a library (`foreign:`), as
//!   the dependency's own concern, for as long as the lock says it does;
//! - a crate of the workspace whose tests alone take the library as a
//!   reference implementation independent of the owner (`tests:`), §4's
//!   differential tests, for as long as it depends on it as a
//!   dev-dependency and in no other table -- or the fuzz project, ours
//!   though no member, where a fuzz target of the row's own uses the
//!   library to write its inputs by, and nowhere else;
//! - a crate of the workspace that still depends on a library beside its
//!   owner, a debt of `ci/format-dependents.tsv`, with its last day and the
//!   roadmap row that moves it onto the owner (C-LISTS-1).
//!
//! A format atomos implements itself names no library: its owner is
//! recorded, and the second reader nothing can refuse -- a copy written by
//! hand -- is review's (decision 0279 §2: a scan for one would be the
//! rejected kind). What the table can say positively it does: every
//! format read names the fuzz targets that read it, and each is a target
//! of the fuzz project that reaches the owner (C-FORMATS-2).
//!
//! - C-FORMATS-1 (class C, construction) holds the table to the tree: each
//!   owner a crate of the workspace that depends on each of its libraries;
//!   each library a package of the lock and no crate of the workspace,
//!   named by one format alone and by no row of the owner table; each
//!   foreign crate a package of the lock that depends on a library of its
//!   row; each crate of `tests:` a crate of the workspace that depends on a
//!   library of its row as a dev-dependency alone, or the fuzz project
//!   where it depends on a library of the row that a fuzz target of the
//!   row names; each library the fuzz project depends on named by a row
//!   whose `tests:` names it; and each debt about a
//!   library of the table, owed by a crate of the workspace beside its
//!   owner that still depends on it -- a debt paid is a row to take off.
//! - C-FORMATS-2 (class T, test registry) holds every format read to the
//!   fuzz targets that read it: at least one, each a `[[bin]]` of
//!   `fuzz/Cargo.toml` at `targets/<name>.rs` whose source names the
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

use crate::flat::{Stream, Token};
use crate::lists::finding as at;
use crate::manifests;
use crate::owners::{self, Kind, Row, is_crate};
use crate::{Class, Finding, Reach, Reads, Rule, Set, Tree, syntax};

/// The id of the rule over the owners.
const OWNERSHIP: &str = "C-FORMATS-1";

/// The id of the rule over the fuzz targets.
const FUZZING: &str = "C-FORMATS-2";

/// The format table, from the repository's root.
pub const TABLE: &str = "ci/formats.tsv";

/// The debts: crates of the workspace that still depend on a format's
/// library beside its owner.
pub const DEPENDENTS: &str = "ci/format-dependents.tsv";

/// The columns the table declares, as its header writes them.
const COLUMNS: [&str; 14] = [
    "format",
    "owner",
    "access",
    "libraries",
    "fuzz",
    "[foreign:]",
    "[tests:]",
    "[standard:]",
    "[versions:]",
    "[spellings:]",
    "[beside:]",
    "[through:]",
    "[unreached:]",
    "why",
];

/// The columns the debts declare, as their header writes them.
const DEPENDENT_COLUMNS: [&str; 3] = ["library", "dependent", "why"];

/// The key of the column that names the foreign crates building on a
/// format's libraries.
const FOREIGN: &str = "foreign";

/// The key of the column that names the crates of the workspace whose tests
/// take a format's library as a reference implementation.
const TESTS: &str = "tests";

/// The keyed column of a format that is not ours: the standard that
/// defines it and its version (C-FORMATS-3, [`versions`]).
const STANDARD: &str = "standard";

/// The keyed column of the constants and members of atomos's code that
/// carry the version a format that is not ours keeps (C-FORMATS-3).
const VERSIONS: &str = "versions";

/// The keyed column of the format's spellings its owner alone writes,
/// each `<kind> <text>` (C-SPELLINGS-1, [`crate::spellings`]).
pub(crate) const SPELLINGS: &str = "spellings";

/// The keyed column of the files beside the owner that write the format's
/// spellings too, each named (C-SPELLINGS-1).
pub(crate) const BESIDE: &str = "beside";

/// The keyed column of the owner's item every other place spells the
/// format through: a function or a constant, by its path (C-SPELLINGS-1).
pub(crate) const THROUGH: &str = "through";

/// The keyed column of why no construction reaches the format's spellings
/// -- the data no type reaches -- which the rule that reads them names
/// (decision 0412 point 10, C-SPELLINGS-1).
pub(crate) const UNREACHED: &str = "unreached";

/// What a column says for none.
const NONE: &str = "-";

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

/// The places C-FORMATS-1 reads.
const OWNERSHIP_PLACES: &[&str] = &[
    TABLE,
    DEPENDENTS,
    owners::TABLE,
    manifests::ROOT,
    LOCK,
    "crates/",
    FUZZ_MANIFEST,
    FUZZ_TARGETS,
];

/// The places C-FORMATS-2 reads.
const FUZZING_PLACES: &[&str] = &[TABLE, FUZZ_MANIFEST, FUZZ_TARGETS];

/// What the owner does with a format.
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

    /// Whether two rows of these accesses would both read or both write
    /// one library: a library is read through one owner and written
    /// through one (the coordinator's decision of 2026-12-24 on the
    /// review's finding 1).
    fn meets(self, other: Self) -> bool {
        (self.reads() && other.reads()) || (self.writes() && other.writes())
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

/// A row of the format table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Format {
    /// Its line in the table, from one.
    line: usize,
    /// The format's name.
    name: String,
    /// The crate of the workspace that owns it.
    owner: String,
    /// What the owner does with it.
    access: Access,
    /// The foreign crates the owner reads or writes it with.
    libraries: Vec<String>,
    /// The fuzz targets that read it through its owner.
    fuzz: Vec<String>,
    /// The foreign crates that build on its libraries.
    foreign: Vec<String>,
    /// The crates of the workspace whose tests take its libraries as a
    /// reference implementation.
    tests: Vec<String>,
    /// The standard that defines it and its version, where it is not ours.
    standard: Option<String>,
    /// The constants and members of atomos's code that carry that version,
    /// each `<path> <item>`, as written.
    versions: Vec<String>,
    /// The spellings its owner alone writes, each `<kind> <text>`, as
    /// written (C-SPELLINGS-1).
    pub(crate) spellings: Vec<String>,
    /// The files beside the owner that write those spellings too.
    pub(crate) beside: Vec<String>,
    /// The owner's item every other place spells them through, by its path.
    pub(crate) through: Option<String>,
    /// Why no construction reaches those spellings.
    pub(crate) unreached: Option<String>,
    /// Why the owner is its one owner: the decision.
    why: String,
}

impl Format {
    /// Its line in the table, from one.
    pub(crate) fn line(&self) -> usize {
        self.line
    }

    /// The format's name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The crate of the workspace that owns it.
    pub(crate) fn owner(&self) -> &str {
        &self.owner
    }
}

/// A debt: a crate of the workspace that still depends on a format's
/// library beside its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Debt {
    /// Its line in the list, from one.
    line: usize,
    /// The library.
    library: String,
    /// The crate that depends on it.
    dependent: String,
}

/// What a crate of the workspace depends on, by its packages' names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Depends {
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

/// The fuzz project as C-FORMATS-1 reads it: ours though no member of the
/// workspace (§4), the one crate beside the workspace's that `tests:`
/// may name, where a fuzz target of the row's own uses the library.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Project {
    /// Its package's name.
    name: String,
    /// What its manifest depends on, in any table.
    depends: BTreeSet<String>,
    /// Its targets, by name with the path its manifest gives each.
    targets: BTreeMap<String, String>,
}

/// Whether `name` is a fuzz target's name: a Rust identifier in lower case,
/// as the fuzz project names its targets.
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
pub(crate) fn keyed(columns: &[String], key: &str) -> Vec<String> {
    columns
        .iter()
        .filter_map(|column| column.split_once(':'))
        .filter(|(written, _)| *written == key)
        .flat_map(|(_, value)| names(value.trim()))
        .collect()
}

/// The text of a row's keyed column `key`, whole, where the row has it.
pub(crate) fn keyed_text(columns: &[String], key: &str) -> Option<String> {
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
        Err(atomos_tsv::Undeclared::Other { declared, read }) => Some(at(
            rule,
            path,
            0,
            format!(
                "declares `{declared}`, and the rules over the formats read `{read}`: declare \
                 those columns"
            ),
        )),
        Ok(_) | Err(atomos_tsv::Undeclared::Malformed(_)) => None,
    }
}

/// The rows of the format table `text` in form, and a finding of
/// C-FORMATS-1 at each that names what it cannot: an access none of the
/// three, an owner, library, foreign crate or crate of `tests:` that is no
/// crate's name, a fuzz target that is no target's name, a library a second
/// row reads or writes too -- one row may read it and another write it --,
/// a line that holds a control character but the tab; or one finding, and
/// no rows, where the table declares other columns.
pub(crate) fn read(text: &str) -> (Vec<Format>, Vec<Finding>) {
    if let Some(finding) = undeclared(OWNERSHIP, TABLE, text, &COLUMNS) {
        return (Vec::new(), vec![finding]);
    }
    let mut formats = Vec::new();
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
    let mut libraries: BTreeMap<String, Vec<(usize, Access)>> = BTreeMap::new();
    for listed in crate::lists::listed(text) {
        if controlled.contains(&listed.line) {
            continue;
        }
        // The declaration is COLUMNS', so a row in form has all five; one
        // it lacked would read as empty, which no check below lets pass.
        let mut columns = listed.named.into_iter();
        let mut column = || columns.next().unwrap_or_default();
        let (name, owner, access, written_libraries, fuzz) =
            (column(), column(), column(), column(), column());
        let refused = |message: String| at(OWNERSHIP, TABLE, listed.line, message);
        let Some(access) = Access::read(&access) else {
            findings.push(refused(format!(
                "says the owner {access} the format: it {}",
                Access::ALL.map(Access::word).join(", or ")
            )));
            continue;
        };
        let foreign = keyed(&listed.keyed, FOREIGN);
        let tests = keyed(&listed.keyed, TESTS);
        let standard = keyed_text(&listed.keyed, STANDARD);
        let versions = keyed(&listed.keyed, VERSIONS);
        let spellings = keyed(&listed.keyed, SPELLINGS);
        let beside = keyed(&listed.keyed, BESIDE);
        let through = keyed_text(&listed.keyed, THROUGH);
        let unreached = keyed_text(&listed.keyed, UNREACHED);
        let row_libraries = names(&written_libraries);
        if let Some(named) = std::iter::once(&owner)
            .chain(&row_libraries)
            .chain(&foreign)
            .chain(&tests)
            .find(|named| !is_crate(named))
        {
            findings.push(refused(format!(
                "names \"{named}\" where a crate's name stands: list crates comma-separated, or \
                 `-` for none"
            )));
            continue;
        }
        let fuzz = names(&fuzz);
        if let Some(named) = fuzz.iter().find(|named| !is_target(named)) {
            findings.push(refused(format!(
                "names \"{named}\" where a fuzz target's name stands: list the targets \
                 comma-separated, or `-` for none"
            )));
            continue;
        }
        for library in &row_libraries {
            let rows = libraries.entry(library.clone()).or_default();
            if let Some((first, _)) = rows.iter().find(|(_, other)| other.meets(access)) {
                findings.push(refused(format!(
                    "names the library {library}, which line {first} names to {} too: a library \
                     is read through one format's owner and written through one, each a row of \
                     its own",
                    if access.reads() && rows.iter().any(|(_, other)| other.reads()) {
                        "read"
                    } else {
                        "write"
                    }
                )));
            } else {
                rows.push((listed.line, access));
            }
        }
        formats.push(Format {
            line: listed.line,
            name,
            owner,
            access,
            libraries: row_libraries,
            fuzz,
            foreign,
            tests,
            standard,
            versions,
            spellings,
            beside,
            through,
            unreached,
            why: listed.why,
        });
    }
    (formats, findings)
}

/// The debts of the list `text` in form, each about a library and a crate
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
        let (library, dependent) = (
            columns.next().unwrap_or_default(),
            columns.next().unwrap_or_default(),
        );
        if let Some(named) = [&library, &dependent]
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
            library,
            dependent,
        });
    }
    (debts, findings)
}

/// The refusals the format table `table` adds to the owner table's, in the
/// order of its rows and libraries: each library refused to every crate
/// but its owners -- the one that reads it and the one that writes it,
/// where two rows name it --, the foreign crates that build on it, the
/// crates whose tests take it as a reference and the crates whose debt
/// `dependents_text` lists; and every finding of either list's rows. A
/// caller that writes the refusals writes nothing while there is a finding:
/// a row out of its form would drop its library's refusal.
#[must_use]
pub fn refusals(table: &str, dependents_text: &str) -> (Vec<Row>, Vec<Finding>) {
    let (formats, mut findings) = read(table);
    let (debts, unread) = dependents(dependents_text);
    findings.extend(unread);
    // Each library once, at the first row that names it, with the crates
    // and the reasons of every row that does.
    let mut refused: Vec<(&String, usize, Vec<String>, Vec<String>)> = Vec::new();
    for format in &formats {
        for library in &format.libraries {
            let index = refused
                .iter()
                .position(|(named, ..)| *named == library)
                .unwrap_or_else(|| {
                    refused.push((library, format.line, Vec::new(), Vec::new()));
                    refused.len() - 1
                });
            let (_, _, wrappers, reasons) = &mut refused[index];
            // A library of the format that builds on another of its
            // libraries wraps that one, never itself.
            for wrapper in std::iter::once(&format.owner)
                .chain(&format.foreign)
                .chain(&format.tests)
            {
                if wrapper != library && !wrappers.contains(wrapper) {
                    wrappers.push(wrapper.clone());
                }
            }
            let mut reason = format!(
                "{}: {} by its one owner, {} ({})",
                format.name,
                format.access.participle(),
                format.owner,
                format.why
            );
            if !format.tests.is_empty() {
                let _ = write!(
                    reason,
                    "; the reference the tests of {} write or judge their inputs by",
                    format.tests.join(", ")
                );
            }
            reasons.push(reason);
        }
    }
    let mut rows = Vec::new();
    for (library, line, mut wrappers, reasons) in refused {
        let owed: Vec<String> = debts
            .iter()
            .filter(|debt| debt.library == *library)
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
                "# One owner per data format (CONTRIBUTING.md \u{a7}4, C-FORMATS-1):".to_owned(),
                format!("# each library of {TABLE} is refused to every crate but"),
                "# its format's owner, the crates the row names and the debts of".to_owned(),
                format!("# {DEPENDENTS}."),
            ]
        } else {
            Vec::new()
        };
        rows.push(Row {
            line,
            kind: Kind::Crate,
            item: library.clone(),
            owners: wrappers,
            everywhere: false,
            reason,
            comments,
            debt: None,
        });
    }
    (rows, findings)
}

/// The refusals the format table of `tree` adds to the owner table's
/// ([`refusals`]): none where the tree holds no table. Its findings are
/// C-FORMATS-1's to say.
pub(crate) fn refusals_of(tree: &Tree) -> Vec<Row> {
    let text = |path: &str| {
        tree.file(path)
            .map_or_default(|bytes| String::from_utf8_lossy(bytes).into_owned())
    };
    refusals(&text(TABLE), &text(DEPENDENTS)).0
}

/// The packages `Cargo.lock` holds, each by name with the names of the
/// packages it depends on; `None` where the lock is not there or does not
/// read.
fn locked(tree: &Tree) -> Option<BTreeMap<String, BTreeSet<String>>> {
    let text = std::str::from_utf8(tree.file(LOCK)?).ok()?;
    let lock = text.parse::<toml::Table>().ok()?;
    let mut packages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in lock.get("package")?.as_array()? {
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        // A dependency is written `name`, `name version` or `name version
        // (source)`: its first word is its name.
        let depended = package
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .filter_map(|written| written.split_whitespace().next())
            .map(str::to_owned);
        packages
            .entry(name.to_owned())
            .or_default()
            .extend(depended);
    }
    Some(packages)
}

/// The workspace's members, each by its name with what its manifest depends
/// on; what cannot be read of the root pushed to `findings`.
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
        .filter_map(|(name, member)| {
            let manifest =
                manifests::toml_of(tree, &format!("{}/Cargo.toml", member.directory), OWNERSHIP)
                    .ok()?;
            Some((
                name,
                Depends {
                    built: manifests::packages(&manifest, inherited, &BUILT_WITH),
                    tested: manifests::packages(&manifest, inherited, &TESTED_WITH),
                },
            ))
        })
        .collect()
}

/// Every place in `tree` that breaks C-FORMATS-1.
fn owned(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(TABLE) else {
        return vec![at(
            OWNERSHIP,
            TABLE,
            0,
            "is not there, and every data format's one owner is read from it".to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(bytes);
    if let Some(finding) = undeclared(OWNERSHIP, TABLE, &text, &COLUMNS) {
        // No row reads, and no debt can be judged against none.
        return vec![finding];
    }
    let (formats, mut findings) = read(&text);
    let (debts, unread) = tree
        .file(DEPENDENTS)
        .map_or_default(|bytes| dependents(&String::from_utf8_lossy(bytes)));
    findings.extend(unread);
    if formats.is_empty() && debts.is_empty() {
        // Nothing to hold to the manifests and the lock.
        return findings;
    }
    let members = members(tree, &mut findings);
    let Some(locked) = locked(tree) else {
        findings.push(at(
            OWNERSHIP,
            LOCK,
            0,
            "is not there or does not read, and a format's libraries are its packages".to_owned(),
        ));
        return findings;
    };
    let refused_by_owners: BTreeSet<String> = tree
        .file(owners::TABLE)
        .map_or_default(|bytes| owners::read(&String::from_utf8_lossy(bytes)).0)
        .rows
        .into_iter()
        .filter(|row| row.kind == Kind::Crate)
        .map(|row| row.item)
        .collect();
    let project = project(tree);
    let mut owners_of: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for format in &formats {
        for library in &format.libraries {
            owners_of.entry(library).or_default().insert(&format.owner);
        }
        let inventory = Inventory {
            members: &members,
            locked: &locked,
            refused_by_owners: &refused_by_owners,
            project: project.as_ref(),
            tree,
        };
        findings.extend(held(format, &inventory));
    }
    if let Some(project) = &project {
        findings.extend(unnamed(&formats, project));
    }
    findings.extend(owed(&debts, &owners_of, &members));
    findings.extend(fenced(&formats, &debts, &members));
    findings
}

/// Every crate of the workspace, of `members`, that depends on a library
/// of `formats` and is let in by nothing: none of its owners, no crate a
/// row of the library names in `tests:` -- whose tables the row's own
/// reading holds -- and owing no debt of `debts`. Said once a crate and
/// library, at the first row that names the library: the fence cargo-deny
/// builds from the table, held here to the manifests as the tree is read,
/// so that a crate that takes a format's library is found where the
/// table stands.
fn fenced(formats: &[Format], debts: &[Debt], members: &BTreeMap<String, Depends>) -> Vec<Finding> {
    let mut first: BTreeMap<&str, (usize, BTreeSet<&str>)> = BTreeMap::new();
    for format in formats {
        for library in &format.libraries {
            let (_, let_in) = first
                .entry(library.as_str())
                .or_insert_with(|| (format.line, BTreeSet::new()));
            let_in.insert(format.owner.as_str());
            let_in.extend(format.tests.iter().map(String::as_str));
        }
    }
    let mut findings = Vec::new();
    for (library, (line, let_in)) in &first {
        for (member, depends) in members {
            let owing = debts
                .iter()
                .any(|debt| debt.library == *library && debt.dependent == *member);
            if depends.on(library) && !let_in.contains(member.as_str()) && !owing {
                findings.push(at(
                    OWNERSHIP,
                    TABLE,
                    *line,
                    format!(
                        "names the library {library}, on which {member} depends, which is none \
                         of its owners, no crate of its rows' `tests:` and owes no debt of \
                         {DEPENDENTS}: {member} reads or writes the format through its owner, \
                         as cargo-deny refuses the library to every other crate"
                    ),
                ));
            }
        }
    }
    findings
}

/// What C-FORMATS-1 holds a row of the table to: the workspace's members,
/// each with what it depends on; the lock's packages, each with what it
/// depends on; the crates the owner table refuses; the fuzz project, where
/// its manifest reads; and the tree its targets' sources are read from.
struct Inventory<'a> {
    /// The workspace's members, by name with what each depends on.
    members: &'a BTreeMap<String, Depends>,
    /// The lock's packages, by name with what each depends on.
    locked: &'a BTreeMap<String, BTreeSet<String>>,
    /// The crates a row of the owner table refuses.
    refused_by_owners: &'a BTreeSet<String>,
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

/// Whether the fuzz target `target` of `project` uses `library`: its
/// source, at the path the manifest gives it, names the library's crate.
/// A source that is not there or does not lex uses none; C-FORMATS-2 says
/// why.
fn uses(tree: &Tree, project: &Project, target: &str, library: &str) -> bool {
    let Some(source) = project.targets.get(target) else {
        return false;
    };
    let path = format!("fuzz/{source}");
    tree.file(&path)
        .and_then(|bytes| syntax::lexed(&path, bytes, OWNERSHIP).ok())
        .is_some_and(|(_, tokens)| names_identifier(tokens.stream(), &library.replace('-', "_")))
}

/// Every library of `formats` the fuzz project `project` depends on and no
/// row naming it names the project in `tests:`, said once, at the first
/// row that names it: the fuzz project takes a library only where its row
/// lets it, for that row's own targets.
fn unnamed(formats: &[Format], project: &Project) -> Vec<Finding> {
    let let_in: BTreeSet<&str> = formats
        .iter()
        .filter(|format| format.tests.contains(&project.name))
        .flat_map(|format| format.libraries.iter().map(String::as_str))
        .collect();
    let mut said = BTreeSet::new();
    let mut findings = Vec::new();
    for format in formats {
        for library in &format.libraries {
            if project.depends.contains(library)
                && !let_in.contains(library.as_str())
                && said.insert(library)
            {
                findings.push(at(
                    OWNERSHIP,
                    TABLE,
                    format.line,
                    format!(
                        "names the library {library}, on which the fuzz project {} depends, and \
                         no row of it names {} in `tests:`: the fuzz project takes a library \
                         only where its row names the project, for that row's own targets",
                        project.name, project.name
                    ),
                ));
            }
        }
    }
    findings
}

/// What of the row `format` the tree (`inventory`) does not hold: its owner a
/// crate of the workspace whose built code depends on each library -- the
/// code that reads or writes the format, not its tests; each library a
/// package of the lock refused by no row of the owner table; each foreign
/// crate a package of the lock that depends on a library of the row; each
/// crate of `tests:` one of the workspace that depends on a library of the
/// row as a dev-dependency alone, or the fuzz project where it depends on
/// a library of the row that a fuzz target of the row uses; and none of
/// the libraries and foreign crates one of the workspace.
fn held(format: &Format, inventory: &Inventory<'_>) -> Vec<Finding> {
    let Inventory {
        members,
        locked,
        refused_by_owners,
        ..
    } = *inventory;
    let refused = |message: String| at(OWNERSHIP, TABLE, format.line, message);
    let mut findings = Vec::new();
    match members.get(&format.owner) {
        None => findings.push(refused(format!(
            "names the owner {}, which is no crate of the workspace: a format's owner is the \
             crate that reads or writes it",
            format.owner
        ))),
        Some(depends) => {
            for library in format
                .libraries
                .iter()
                .filter(|library| !depends.built.contains(*library))
            {
                findings.push(refused(format!(
                    "names the library {library}, on which its owner {}'s built code does not \
                     depend: name the library the owner {} the format with",
                    format.owner,
                    format.access.word()
                )));
            }
        }
    }
    for library in format
        .libraries
        .iter()
        .filter(|library| refused_by_owners.contains(*library))
    {
        findings.push(refused(format!(
            "names the library {library}, which {} refuses too: a crate's refusal is one row, \
             here, where it is a format's library",
            owners::TABLE
        )));
    }
    for named in format.libraries.iter().chain(&format.foreign) {
        if members.contains_key(named) {
            findings.push(refused(format!(
                "names {named}, a crate of the workspace, where a foreign crate stands: a crate \
                 of the workspace that takes a library is the owner, of `tests:` or a debt of \
                 {DEPENDENTS}"
            )));
        } else if !locked.contains_key(named) {
            findings.push(refused(format!(
                "names {named}, which is no package of {LOCK}: name the crate as the lock does"
            )));
        }
    }
    for foreign in &format.foreign {
        let builds_on = locked.get(foreign).is_some_and(|depended| {
            format
                .libraries
                .iter()
                .any(|library| depended.contains(library))
        });
        if locked.contains_key(foreign) && !builds_on {
            findings.push(refused(format!(
                "names the foreign crate {foreign}, which the lock says depends on no library of \
                 the row: take it off `foreign:`"
            )));
        }
    }
    findings.extend(tests_held(format, inventory));
    findings
}

/// What of the row `format`'s `tests:` the tree (`inventory`) does not
/// hold: each crate one of the workspace that depends on a library of the
/// row as a dev-dependency alone, or the fuzz project where it depends on
/// a library of the row that a fuzz target of the row uses.
fn tests_held(format: &Format, inventory: &Inventory<'_>) -> Vec<Finding> {
    let refused = |message: String| at(OWNERSHIP, TABLE, format.line, message);
    let mut findings = Vec::new();
    for tested in &format.tests {
        if let Some(project) = inventory.project.filter(|project| project.name == *tested) {
            let used = format
                .libraries
                .iter()
                .filter(|library| project.depends.contains(*library))
                .any(|library| {
                    format
                        .fuzz
                        .iter()
                        .any(|target| uses(inventory.tree, project, target, library))
                });
            if !used {
                findings.push(refused(format!(
                    "names the fuzz project {tested} in `tests:`, and no fuzz target of the row \
                     uses a library of the row the project depends on: the fuzz project takes \
                     a library only for its row's own targets, take it off"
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
        if format
            .libraries
            .iter()
            .any(|library| depends.built.contains(library))
        {
            findings.push(refused(format!(
                "names {tested} in `tests:`, whose built code depends on a library of the row: \
                 a reference for tests is a dev-dependency alone, and a crate that links it is \
                 a debt of {DEPENDENTS}"
            )));
        } else if !format
            .libraries
            .iter()
            .any(|library| depends.tested.contains(library))
        {
            findings.push(refused(format!(
                "names {tested} in `tests:`, whose tests depend on no library of the row: take \
                 it off"
            )));
        }
    }
    findings
}

/// Every debt of `debts` that is none: of a library no format names
/// (`owners_of`, each library's owners), written twice, of an owner, of no
/// crate of the workspace (`members`, each with what it depends on), or of
/// a crate that depends on the library no longer.
fn owed(
    debts: &[Debt],
    owners_of: &BTreeMap<&str, BTreeSet<&str>>,
    members: &BTreeMap<String, Depends>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for debt in debts {
        let refused = |message: String| at(OWNERSHIP, DEPENDENTS, debt.line, message);
        let Some(owners) = owners_of.get(debt.library.as_str()) else {
            findings.push(refused(format!(
                "names the library {}, which is no format's of {TABLE}",
                debt.library
            )));
            continue;
        };
        if !seen.insert((&debt.library, &debt.dependent)) {
            findings.push(refused(format!(
                "names {} and {} a second time: one row a debt",
                debt.library, debt.dependent
            )));
            continue;
        }
        if owners.contains(debt.dependent.as_str()) {
            findings.push(refused(format!(
                "names {}, an owner of {}, which owes nothing",
                debt.dependent, debt.library
            )));
            continue;
        }
        match members.get(&debt.dependent) {
            None => findings.push(refused(format!(
                "names {}, which is no crate of the workspace",
                debt.dependent
            ))),
            Some(depends) if !depends.on(&debt.library) => {
                findings.push(refused(format!(
                    "names {}, which depends on {} no longer: the debt is paid, take the row off",
                    debt.dependent, debt.library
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
    let (formats, _) = read(&String::from_utf8_lossy(bytes));
    if formats.is_empty() {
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
    for format in &formats {
        let refused = |message: String| at(FUZZING, TABLE, format.line, message);
        if format.access.reads() && format.fuzz.is_empty() {
            findings.push(refused(format!(
                "says {} {} {}, and names no fuzz target that reads it: every parser of input \
                 is fuzzed (\u{a7}7)",
                format.owner,
                format.access.word(),
                format.name
            )));
        }
        let crate_identifier = format.owner.replace('-', "_");
        for target in &format.fuzz {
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

/// C-FORMATS-1: the table's owners and libraries held to the tree.
pub(crate) const OWNERS: Rule = Rule {
    id: OWNERSHIP,
    paragraph: "\u{a7}4",
    holds: "every data format of ci/formats.tsv has one owner, a crate of the workspace whose \
            built code depends on its libraries; each library is a package of the lock, read \
            by one row and written by one, refused by no row of ci/owners.tsv; each crate let \
            in beside the owners -- a foreign \
            crate that builds on a library, a crate whose tests alone take it as a reference, \
            the fuzz project where a target of the row uses it, a debt of \
            ci/format-dependents.tsv -- depends on it as the row says, no other crate of the \
            workspace depends on it, and the fuzz project depends on no library whose row \
            does not name it",
    // A construction (decision 0279 §2): cargo-deny refuses each library to
    // every crate but its owner over the resolved graph, from the entries
    // this table generates (§7a rule 17); this holds the table to the tree.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: OWNERSHIP_PLACES,
    reads: Reads::Tokens,
    check: owned,
    breakers: cases::OWNERS_BREAKERS,
    passers: cases::OWNERS_PASSERS,
};

/// C-FORMATS-2: every format read fuzzed through its owner.
pub(crate) const FUZZ: Rule = Rule {
    id: FUZZING,
    paragraph: "\u{a7}4",
    holds: "every format of ci/formats.tsv its owner reads names a fuzz target, and each it \
            names is a [[bin]] of fuzz/Cargo.toml at targets/<name>.rs that names the owner's \
            crate",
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
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{
        Access, DEPENDENTS, FUZZ, Kind, LOCK, OWNERSHIP, TABLE, locked, owners, project, read,
        refusals, uses,
    };
    use crate::Tree;

    /// The table's header, as the repository's writes it.
    const HEAD: &str = "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\t[standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n";

    /// The debts' header, as the repository's writes it.
    const DEBTS: &str = "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n";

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
            [3, 4]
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
        assert_eq!(refusals(&table, DEBTS).1, findings);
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
        let (rows, findings) = refusals(&table, DEBTS);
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
             written by its one owner, atomos-beta (the one writer) (C-FORMATS-1)"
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
                     through one format's owner and written through one, each a row of its own"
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
        let (rows, findings) = refusals(&table, &debts);
        assert_eq!(findings, []);
        assert_eq!(
            rows.iter()
                .map(|row| (row.owners.clone(), row.reason.as_str()))
                .collect::<Vec<_>>(),
            [(
                vec!["atomos-alpha".to_owned(), "atomos-gamma".to_owned()],
                "PNG: read by its one owner, atomos-alpha (the helper); owed by atomos-alpha, \
                 atomos-gamma until each debt is paid (ci/format-dependents.tsv) (C-FORMATS-1)"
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
        let (rows, findings) = refusals(&table, DEBTS);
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
            [(TABLE, 0, OWNERSHIP)]
        );
        assert!(
            findings[0].message.contains("declare those columns"),
            "{}",
            findings[0].message
        );
        assert_eq!(refusals(table, DEBTS), (Vec::new(), findings));
    }

    /// Verifies: REQ-CI-625. Technique: equivalence partitioning of the
    /// lock's packages: one without a name, one whose dependency is written
    /// with its version. Oracle: specification (Cargo's lock format: a
    /// dependency is `name`, `name version` or `name version (source)`).
    /// The nameless package is no package, and a dependency is its first
    /// word.
    #[test]
    fn a_lock_package_without_a_name_is_none_and_a_dependency_is_its_first_word() {
        let mut tree = Tree::new();
        tree.insert(
            LOCK,
            "version = 4\n\n[[package]]\nversion = \"0.1.0\"\ndependencies = [\n \"png\",\n]\n\n\
             [[package]]\nname = \"png\"\nversion = \"0.18.0\"\ndependencies = [\n \"fdeflate 0.3.7\",\n]\n",
        );
        assert_eq!(
            locked(&tree),
            Some(
                [("png".to_owned(), ["fdeflate".to_owned()].into())]
                    .into_iter()
                    .collect()
            )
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
        let row = "PNG\tatomos-png\treads\t-\tread_it\tthe decision\n";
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
                "PNG\tatomos-png\treads\t-\t-\tthe decision\n",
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
            let (refused, findings) = refusals(&table, &debts);
            prop_assert_eq!(findings, []);
            prop_assert_eq!(refused.len(), rows.len());
            for (row, (library, (owner, foreign, tested, owing))) in refused.iter().zip(&rows) {
                prop_assert_eq!(row.kind, Kind::Crate);
                prop_assert_eq!(&row.item, library);
                let wanted: Vec<String> = std::iter::once(owner.clone())
                    .chain(foreign.iter().cloned())
                    .chain(tested.iter().cloned())
                    .chain(owing.iter().cloned())
                    .collect();
                prop_assert_eq!(&row.owners, &wanted);
                prop_assert!(row.reason.ends_with("(C-FORMATS-1)"), "{}", row.reason);
                prop_assert_eq!(row.reason.contains(DEPENDENTS), !owing.is_empty());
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
                let _ = writeln!(table, "its own\t{owner}\treads and writes\t-\tread_it\tours");
            }
            prop_assert_eq!(refusals(&table, DEBTS).0, []);
        }
    }
}
