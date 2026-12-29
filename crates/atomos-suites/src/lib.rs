// SPDX-License-Identifier: Apache-2.0

//! The public test collections atomos is held to (decision 0442; the
//! owner, D-20261229-1109): every official or commonly recognised
//! collection of cases or vectors for something atomos parses, speaks,
//! signs, compresses or draws, each a row of one table, `data/suites.tsv`.
//!
//! A row pins the collection at one version: the archive that version is
//! fetched from, held to its SHA-256 and size, so that every gate judges
//! against the same bytes, offline, from the store the stage lays before
//! its tests (`atomos-corpora`). Beside the pin it says how the
//! collection's newest version is found ([`Newest`]): the upstream watch
//! reads it daily, fetches a newer version, runs the row's tests against
//! it and proposes the new pin with their verdict -- so that the current
//! version is always what is tested, and every verdict can be repeated.
//!
//! The table's columns, a tab between each:
//!
//! - `suite`: the collection's name, lower-case words joined by `-`;
//! - `publisher`: who publishes it;
//! - `terms`: the terms it comes under, as its publisher states them;
//! - `redistributed`: `yes` where its terms let its files be committed to
//!   atomos's repository, `no` where they do not say so -- such a
//!   collection is fetched where a gate reads it and never committed;
//! - `version`: the version pinned: a release, a tag or a commit;
//! - `origin`: the URL its archive is fetched from, `{version}` standing
//!   once for the version;
//! - `sha256` and `size`: the pinned archive's digest, in 64 lower-case
//!   hexadecimal digits, and its bytes;
//! - `newest`: how its newest version is found ([`Newest`]);
//! - `tests`: the test targets of ours it judges, `<crate>/<target>`,
//!   comma-separated;
//! - `about`: what it is.
//!
//! ```
//! use atomos_suites::{Newest, Suites};
//!
//! let suites = Suites::pinned()?;
//! let xml = suites.named("w3c-xml").expect("the W3C's XML suite is a row");
//! assert_eq!(
//!     xml.origin(),
//!     "https://www.w3.org/XML/Test/xmlts20130923.tar.gz"
//! );
//! assert!(matches!(xml.newest, Newest::Listed { .. }));
//! # Ok::<(), atomos_suites::Error>(())
//! ```

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use atomos_tsv::{Form, Misfit, Undeclared};
use atomos_uri::Reference;

/// The table as the crate carries it.
pub const TABLE: &str = include_str!("../data/suites.tsv");

/// The table's columns, declared once.
pub const FORM: Form<11> = Form::new([
    "suite",
    "publisher",
    "terms",
    "redistributed",
    "version",
    "origin",
    "sha256",
    "size",
    "newest",
    "tests",
    "about",
]);

/// Where a row's version, its archive's SHA-256 and its size stand in
/// [`FORM`], counting from naught: the columns a newer version pins anew.
const PINNED_AT: [usize; 3] = [4, 6, 7];

/// Why a table could not be pinned anew at a newer version.
#[derive(Debug, thiserror::Error)]
pub enum Repin {
    /// The table names no row of that collection.
    #[error("the table has no row of the collection {0}")]
    Unnamed(String),
    /// A value is no column of the form: empty, or holding a tab or a
    /// line's end.
    #[error("the row of {name} cannot be written at the values found")]
    Unwritable {
        /// The collection.
        name: String,
        /// Why.
        #[source]
        why: atomos_tsv::Unwritable,
    },
    /// The table so pinned does not read: a value out of its column's
    /// form -- a version that is no release's, a digest that is none.
    #[error("the table pinned anew does not read")]
    Unread(#[source] Error),
}

/// What the name of a test that holds the counts of a collection's pinned
/// version holds -- how many cases end each way: a newer version's trial
/// skips such a test (`--skip`), so that its verdict is whether every case
/// meets its own, never whether the counts are still the old version's.
pub const PINNED_COUNTS: &str = "pinned_counts";

/// The variable that names the store the corpora were laid in to the
/// tests that read them: the place `cargo xtask corpora lay` says, which
/// the stage that lays them hands each test (atomos-corpora's `laid`).
pub const VARIABLE: &str = "ATOMOS_CORPORA";

/// What stands for the version in a row's origin.
pub const VERSION: &str = "{version}";

/// A collection, as its row pins it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suite {
    /// Its name.
    pub name: String,
    /// Who publishes it.
    pub publisher: String,
    /// The terms it comes under.
    pub terms: String,
    /// Whether its terms let its files be committed.
    pub redistributed: bool,
    /// The version pinned.
    pub version: String,
    /// The URL its archive is fetched from, [`VERSION`] standing once for
    /// the version.
    pub origin: String,
    /// The pinned archive's SHA-256.
    pub sha256: [u8; 32],
    /// The pinned archive's bytes.
    pub size: u64,
    /// How its newest version is found.
    pub newest: Newest,
    /// The test targets of ours it judges.
    pub tests: Vec<Test>,
    /// What it is.
    pub about: String,
}

/// How a collection's newest version is found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Newest {
    /// The page at `page` links every release, each an archive whose name
    /// is the origin's last segment with its version in it: the newest is
    /// the highest version so linked (`listed <page>`).
    Listed {
        /// The page.
        page: String,
    },
    /// The Git repository at `repository` tags each release: the newest is
    /// the highest tag that is `prefix` and a release's number
    /// (`tags <repository> [<prefix>]`).
    Tags {
        /// The repository.
        repository: String,
        /// What every release's tag begins with, before its number: empty
        /// where the tag is the number alone, a `v` before it allowed.
        prefix: String,
    },
    /// The Git repository at `repository` releases nothing but its
    /// default branch: the newest version is that branch's last commit
    /// (`commits <repository>`).
    Commits {
        /// The repository.
        repository: String,
    },
}

/// A test target a collection judges.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Test {
    /// The crate.
    pub krate: String,
    /// Its test target.
    pub target: String,
}

impl std::fmt::Display for Test {
    /// As a row writes it: `<crate>/<target>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.krate, self.target)
    }
}

/// Why a table cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Its header does not declare the table's columns.
    #[error("the table's header does not declare its columns")]
    Undeclared(#[source] Undeclared),
    /// A line is no row of it.
    #[error("line {line} is no row of the table")]
    Row {
        /// The line, counting from one.
        line: usize,
        /// Why.
        #[source]
        why: Why,
    },
}

/// Why a line is no row of the table, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// It is no row of the form.
    #[error("the line {0}")]
    Form(Misfit),
    /// Its name is not lower-case words joined by `-`.
    #[error("`{0}` is no suite's name: lower-case letters and digits, words joined by `-`")]
    Name(String),
    /// A second row of a name.
    #[error("`{0}` is a row already")]
    Twice(String),
    /// `redistributed` is neither `yes` nor `no`.
    #[error("redistributed is `{0}`, where it is `yes` or `no`")]
    Redistributed(String),
    /// Its version holds what no version does.
    #[error(
        "`{0}` is no version: letters, digits, `.`, `-`, `_` and `+`, a letter or a digit first"
    )]
    Version(String),
    /// Its origin is no HTTPS or HTTP URL holding `{version}` once.
    #[error(
        "`{0}` is no origin: an https:// or http:// URL holding {VERSION} once, with a host and no user information"
    )]
    Origin(String),
    /// Its SHA-256 is not 64 lower-case hexadecimal digits.
    #[error("`{0}` is no SHA-256: 64 lower-case hexadecimal digits")]
    Digest(String),
    /// Its size is no number of bytes above nought.
    #[error("`{0}` is no size: a number of bytes above nought")]
    Size(String),
    /// Its way to the newest version is none of [`Newest`]'s.
    #[error(
        "`{0}` says no way to the newest version: `listed <page>`, `tags <repository> [<prefix>]` or `commits <repository>`, each URL https://"
    )]
    Newest(String),
    /// A test is not `<crate>/<target>` of a crate of the workspace.
    #[error("`{0}` is no test: `atomos-<crate>/<target>`, the target's name in `[a-z0-9_]`")]
    Test(String),
}

/// The table's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suites {
    rows: Vec<Suite>,
}

impl Suites {
    /// The table the crate carries.
    ///
    /// # Errors
    ///
    /// [`Error`]: the table is out of its form, which the crate's tests
    /// refuse before it is carried.
    pub fn pinned() -> Result<Self, Error> {
        Self::read(TABLE)
    }

    /// The table `text`.
    ///
    /// # Errors
    ///
    /// [`Error::Undeclared`] where its header does not declare the
    /// columns, [`Error::Row`] at the first line that is no row of it.
    pub fn read(text: &str) -> Result<Self, Error> {
        FORM.declared(text).map_err(Error::Undeclared)?;
        let mut rows = Vec::new();
        let mut names = BTreeSet::new();
        for row in FORM.rows(text) {
            let row = row.map_err(|refused| Error::Row {
                line: refused.line,
                why: Why::Form(refused.misfit),
            })?;
            let suite = suite(row.values).map_err(|why| Error::Row {
                line: row.line,
                why,
            })?;
            if !names.insert(suite.name.clone()) {
                return Err(Error::Row {
                    line: row.line,
                    why: Why::Twice(suite.name),
                });
            }
            rows.push(suite);
        }
        Ok(Self { rows })
    }

    /// The table `table` with the row of the collection `name` pinned at
    /// `version`, of `sha256` and `size`, every other line as it was: the
    /// row read and written by [`FORM`], so that a value that is no column
    /// -- empty, or holding a tab or a line's end -- is refused, and the
    /// table so written read again, so that one out of its column's form
    /// is.
    ///
    /// # Errors
    ///
    /// [`Repin`]: no row of that name, a value that is no column, a table
    /// that does not read.
    pub fn repinned(
        table: &str,
        name: &str,
        (version, sha256, size): (&str, &str, u64),
    ) -> Result<String, Repin> {
        let size = size.to_string();
        let mut written = String::with_capacity(table.len());
        let mut found = false;
        for line in table.split_inclusive('\n') {
            let bare = line.trim_end_matches('\n');
            match FORM.row(bare) {
                Ok(mut values) if values[0] == name => {
                    for (at, value) in PINNED_AT.into_iter().zip([version, sha256, &size]) {
                        values[at] = value;
                    }
                    let row = FORM.write(values).map_err(|why| Repin::Unwritable {
                        name: name.to_owned(),
                        why,
                    })?;
                    written.push_str(&row);
                    written.push('\n');
                    found = true;
                }
                _ => written.push_str(line),
            }
        }
        if !found {
            return Err(Repin::Unnamed(name.to_owned()));
        }
        Self::read(&written).map_err(Repin::Unread)?;
        Ok(written)
    }

    /// Every row, in the table's order.
    #[must_use]
    pub fn all(&self) -> &[Suite] {
        &self.rows
    }

    /// The row named `name`.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<&Suite> {
        self.rows.iter().find(|suite| suite.name == name)
    }

    /// The crates whose tests read the collections: each crate a row's
    /// tests are in, once, in order -- the crates the stage hands the laid
    /// store to.
    #[must_use]
    pub fn readers(&self) -> BTreeSet<&str> {
        self.rows
            .iter()
            .flat_map(|suite| &suite.tests)
            .map(|test| test.krate.as_str())
            .collect()
    }

    /// The rows that judge `test`.
    pub fn judging<'s>(&'s self, test: &'s Test) -> impl Iterator<Item = &'s Suite> + 's {
        self.rows
            .iter()
            .filter(move |suite| suite.tests.contains(test))
    }
}

impl Suite {
    /// The URL the pinned version's archive is fetched from.
    #[must_use]
    pub fn origin(&self) -> String {
        self.origin_of(&self.version)
    }

    /// The URL `version`'s archive would be fetched from.
    #[must_use]
    pub fn origin_of(&self, version: &str) -> String {
        self.origin.replacen(VERSION, version, 1)
    }

    /// Whether its archives come over plain HTTP, where no one vouches for
    /// the bytes: its origin's scheme `http`, as the one reader of RFC 3986
    /// reads it.
    #[must_use]
    pub fn plain(&self) -> bool {
        Reference::read(&self.origin()).is_ok_and(|origin| origin.scheme() == Some("http"))
    }

    /// The pinned archive's SHA-256 in 64 lower-case hexadecimal digits,
    /// as the row writes it.
    #[must_use]
    pub fn digest(&self) -> String {
        hex::encode(self.sha256)
    }

    /// The versions the page `page`, of a collection [`Newest::Listed`],
    /// links: each a release's number where the origin's last segment has
    /// its version, in the order of [`order`], each once.
    #[must_use]
    pub fn listed(&self, page: &str) -> Vec<String> {
        let segment = self.origin.rsplit('/').next().unwrap_or_default();
        let Some((before, after)) = segment
            .split_once(VERSION)
            .filter(|(before, after)| !before.is_empty() && !after.is_empty())
        else {
            return Vec::new();
        };
        let mut found: Vec<String> = Vec::new();
        let mut rest = page;
        while let Some(at) = rest.find(before) {
            let from = &rest[at + before.len()..];
            let length = from
                .find(|character: char| !version_character(character))
                .unwrap_or(from.len());
            let candidate = &from[..length];
            let stem = candidate.strip_suffix(after).unwrap_or(candidate);
            if from[stem.len()..].starts_with(after) && release(stem) {
                found.push(stem.to_owned());
            }
            rest = &rest[at + before.len()..];
        }
        found.sort_by(|first, second| order(first, second));
        // One version a number: `020130923` names the release `20130923`
        // does, and the first the page lists stands for both.
        found.dedup_by(|later, earlier| order(earlier, later) == Ordering::Equal);
        found
    }

    /// The releases of `tags`, of a collection [`Newest::Tags`] with
    /// `prefix`: each a tag that is `prefix`, an optional `v` and a
    /// release's number, in the order of [`order`] by that number.
    #[must_use]
    pub fn releases<'t>(prefix: &str, tags: &[&'t str]) -> Vec<&'t str> {
        let number = |tag: &'t str| {
            tag.strip_prefix(prefix)
                .map(|rest| rest.strip_prefix('v').unwrap_or(rest))
        };
        let mut found: Vec<&'t str> = tags
            .iter()
            .copied()
            .filter(|tag| number(tag).is_some_and(release))
            .collect();
        found.sort_by(|first, second| {
            order(
                number(first).unwrap_or(first),
                number(second).unwrap_or(second),
            )
        });
        found
    }
}

/// Whether `version` is a release's number: a digit first, then digits
/// and the separators `.`, `-` and `_` -- no candidate's or preview's
/// letters.
#[must_use]
pub fn release(version: &str) -> bool {
    version.starts_with(|character: char| character.is_ascii_digit())
        && version
            .chars()
            .all(|character| character.is_ascii_digit() || matches!(character, '.' | '-' | '_'))
}

/// The order of two releases' numbers: by each run of digits as a number,
/// in turn, the longer list higher where one begins the other; a run of
/// other characters by its text.
#[must_use]
pub fn order(first: &str, second: &str) -> Ordering {
    let mut firsts = runs(first);
    let mut seconds = runs(second);
    loop {
        match (firsts.next(), seconds.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(one), Some(other)) => {
                let ordered = match (numeric(one), numeric(other)) {
                    (Some(one), Some(other)) => {
                        one.len().cmp(&other.len()).then_with(|| one.cmp(other))
                    }
                    (Some(_), None) => Ordering::Greater,
                    (None, Some(_)) => Ordering::Less,
                    (None, None) => one.cmp(other),
                };
                if ordered != Ordering::Equal {
                    return ordered;
                }
            }
        }
    }
}

/// `text` cut into its runs of digits and of other characters.
fn runs(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let first = rest.chars().next()?;
        let digits = first.is_ascii_digit();
        let length = rest
            .find(|character: char| character.is_ascii_digit() != digits)
            .unwrap_or(rest.len());
        let (run, after) = rest.split_at(length);
        rest = after;
        Some(run)
    })
}

/// A run of digits without its leading noughts, or `None` for a run of
/// other characters.
fn numeric(run: &str) -> Option<&str> {
    run.starts_with(|character: char| character.is_ascii_digit())
        .then(|| run.trim_start_matches('0'))
}

/// Whether `character` may be in a version.
fn version_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | '+')
}

/// The SHA-256 `written` spells in 64 lower-case hexadecimal digits.
fn digest(written: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    let lower = written
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    (lower && hex::decode_to_slice(written, &mut digest).is_ok()).then_some(digest)
}

/// Whether `name` is lower-case letters and digits, words joined by `-`.
fn named(name: &str) -> bool {
    name.split('-').all(|word| {
        !word.is_empty()
            && word
                .chars()
                .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
    })
}

/// Whether `url` is an HTTPS URL with a host and no user information, or
/// an HTTP one where `plain` lets it be: read as a URI reference by the
/// one reader of RFC 3986 (decision 0405 point 7), its scheme and
/// authority judged on what it reads.
fn url(url: &str, plain: bool) -> bool {
    let Ok(reference) = Reference::read(url) else {
        return false;
    };
    let scheme = reference.scheme();
    (scheme == Some("https") || (plain && scheme == Some("http")))
        && reference
            .authority()
            .is_some_and(|authority| !authority.host().is_empty() && authority.userinfo().is_none())
}

/// The suite a row's `values` pin.
fn suite(values: [&str; 11]) -> Result<Suite, Why> {
    let [
        name,
        publisher,
        terms,
        redistributed,
        version,
        origin,
        sha256,
        size,
        newest,
        tests,
        about,
    ] = values;
    if !named(name) {
        return Err(Why::Name(name.to_owned()));
    }
    let redistributed = match redistributed {
        "yes" => true,
        "no" => false,
        other => return Err(Why::Redistributed(other.to_owned())),
    };
    if !version.starts_with(|character: char| character.is_ascii_alphanumeric())
        || !version.chars().all(version_character)
    {
        return Err(Why::Version(version.to_owned()));
    }
    if origin.matches(VERSION).count() != 1 || !url(&origin.replacen(VERSION, version, 1), true) {
        return Err(Why::Origin(origin.to_owned()));
    }
    let sha256 = digest(sha256).ok_or_else(|| Why::Digest(sha256.to_owned()))?;
    let newest = way(newest)
        .filter(|way| !matches!(way, Newest::Listed { .. }) || listable(origin))
        .ok_or_else(|| Why::Newest(newest.to_owned()))?;
    let size = size
        .parse::<u64>()
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| Why::Size(size.to_owned()))?;
    Ok(Suite {
        name: name.to_owned(),
        publisher: publisher.to_owned(),
        terms: terms.to_owned(),
        redistributed,
        version: version.to_owned(),
        origin: origin.to_owned(),
        sha256,
        size,
        newest,
        tests: tests
            .split(',')
            .map(|written| test(written).ok_or_else(|| Why::Test(written.to_owned())))
            .collect::<Result<_, _>>()?,
        about: about.to_owned(),
    })
}

/// Whether a page can link `origin`'s releases by name: its last segment
/// holds the version with a text before it and after it.
fn listable(origin: &str) -> bool {
    origin
        .rsplit('/')
        .next()
        .and_then(|segment| segment.split_once(VERSION))
        .is_some_and(|(before, after)| !before.is_empty() && !after.is_empty())
}

/// The way to the newest version `written` says.
fn way(written: &str) -> Option<Newest> {
    let words: Vec<&str> = written.split(' ').collect();
    let way = match words.as_slice() {
        ["listed", page] => Newest::Listed {
            page: (*page).to_owned(),
        },
        ["tags", repository] => Newest::Tags {
            repository: (*repository).to_owned(),
            prefix: String::new(),
        },
        ["tags", repository, prefix] if prefix.chars().all(version_character) => Newest::Tags {
            repository: (*repository).to_owned(),
            prefix: (*prefix).to_owned(),
        },
        ["commits", repository] => Newest::Commits {
            repository: (*repository).to_owned(),
        },
        _ => return None,
    };
    let address = match &way {
        Newest::Listed { page } => page,
        Newest::Tags { repository, .. } | Newest::Commits { repository, .. } => repository,
    };
    url(address, false).then_some(way)
}

/// The test `written` names: `atomos-<crate>/<target>`.
fn test(written: &str) -> Option<Test> {
    let (krate, target) = written.split_once('/')?;
    let crated = krate.strip_prefix("atomos-").is_some_and(named);
    let targeted = !target.is_empty()
        && target.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        });
    (crated && targeted).then(|| Test {
        krate: krate.to_owned(),
        target: target.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::collections::BTreeSet;

    use atomos_tsv::Misfit;
    use proptest::prelude::*;

    use super::{Error, FORM, Newest, PINNED_AT, Repin, Suite, Suites, Test, Why, order, release};

    /// Verifies: REQ-CI-6181. Technique: partition, fault-injection.
    /// Oracle: the form -- the row named pinned anew at its version, digest
    /// and size, every other line byte for byte; a collection not in the
    /// table, a value holding a tab, and a version that is no release's,
    /// each refused.
    #[test]
    fn a_row_is_pinned_anew_through_the_form_and_a_value_out_of_it_refused() {
        assert_eq!(
            PINNED_AT.map(|at| FORM.names()[at]),
            ["version", "sha256", "size"]
        );
        let table = table(&row(&[]));
        let digest = "c".repeat(64);
        let written = Suites::repinned(&table, "one", ("1.3", &digest, 99)).expect("pinned");
        let suites = Suites::read(&written).expect("reads");
        let one = suites.named("one").expect("the row");
        assert_eq!((one.version.as_str(), one.size), ("1.3", 99));
        assert_eq!(one.digest(), digest);
        assert_eq!(
            written.lines().take(2).collect::<Vec<_>>(),
            table.lines().take(2).collect::<Vec<_>>()
        );
        let free = Suites::read(&self::table(&row(&[(3, "yes")]))).expect("reads");
        assert!(free.all()[0].redistributed);
        assert!(matches!(
            Suites::repinned(&table, "two", ("1.3", &digest, 99)),
            Err(Repin::Unnamed(name)) if name == "two"
        ));
        assert!(matches!(
            Suites::repinned(&table, "one", ("1.3\tx", &digest, 99)),
            Err(Repin::Unwritable { name, .. }) if name == "one"
        ));
        assert!(matches!(
            Suites::repinned(&table, "one", ("no release", &digest, 99)),
            Err(Repin::Unread(Error::Row { line: 3, .. }))
        ));
    }

    /// A table of `rows` under the table's own header.
    fn table(rows: &str) -> String {
        format!(
            "# kind: data\n# columns:\t{}\n{rows}",
            FORM.names().join("\t")
        )
    }

    /// A row of `name` whose columns are `columns` where given, a valid
    /// row's where not.
    fn row(changed: &[(usize, &str)]) -> String {
        let mut columns = [
            "one",
            "a publisher",
            "free",
            "no",
            "1.2",
            "https://example.org/one-{version}.tar.gz",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "12",
            "listed https://example.org/",
            "atomos-xml/w3c",
            "a collection",
        ];
        for (at, value) in changed {
            columns[*at] = value;
        }
        columns.join("\t") + "\n"
    }

    /// The reason a table of the row `changed` is refused for.
    fn refused(changed: &[(usize, &str)]) -> Why {
        match Suites::read(&table(&row(changed))) {
            Err(Error::Row { line: 3, why }) => why,
            other => panic!("refused at its row: {other:?}"),
        }
    }

    /// Verifies: REQ-CI-6180. Technique: equivalence partitioning. Oracle:
    /// the table's form as the crate's documentation states it.
    #[test]
    fn a_valid_row_is_read_into_its_suite() {
        let suites = Suites::read(&table(&row(&[]))).expect("read");
        let suite = suites.named("one").expect("its row");
        assert_eq!(suite.origin(), "https://example.org/one-1.2.tar.gz");
        assert_eq!(suite.origin_of("2.0"), "https://example.org/one-2.0.tar.gz");
        assert_eq!(
            suite.digest(),
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        );
        assert_eq!(suite.size, 12);
        assert!(!suite.redistributed);
        assert_eq!(
            suite.tests,
            [Test {
                krate: "atomos-xml".to_owned(),
                target: "w3c".to_owned()
            }]
        );
        assert_eq!(suite.tests[0].to_string(), "atomos-xml/w3c");
        let test = suite.tests[0].clone();
        assert_eq!(suites.judging(&test).count(), 1);
        assert_eq!(suites.all().len(), 1);
        assert_eq!(suites.named("two"), None);
    }

    /// Verifies: REQ-CI-6180. Technique: error guessing, a column each.
    /// Oracle: the form -- each column wrong is refused at its line, by
    /// what is wrong in it.
    #[test]
    fn each_column_out_of_its_form_is_refused_by_what_is_wrong() {
        assert_eq!(refused(&[(0, "One")]), Why::Name("One".to_owned()));
        assert_eq!(
            refused(&[(0, "one--two")]),
            Why::Name("one--two".to_owned())
        );
        assert_eq!(
            refused(&[(3, "maybe")]),
            Why::Redistributed("maybe".to_owned())
        );
        assert_eq!(refused(&[(4, "-1")]), Why::Version("-1".to_owned()));
        assert_eq!(refused(&[(4, "1 2")]), Why::Version("1 2".to_owned()));
        for origin in [
            "https://example.org/one.tar.gz",
            "https://example.org/{version}/{version}.tar.gz",
            "ftp://example.org/{version}",
            "https:///{version}",
            // Read as RFC 3986 reads a reference: no credentials in a
            // row, no port that is no number, no `%` that encodes nothing.
            "https://user@example.org/{version}",
            "https://example.org:x/{version}",
            "https://example.org/%zz{version}",
            "https://example.org/a b{version}",
        ] {
            assert_eq!(refused(&[(5, origin)]), Why::Origin(origin.to_owned()));
        }
        assert_eq!(refused(&[(6, "AB")]), Why::Digest("AB".to_owned()));
        assert_eq!(
            refused(&[(6, "G".repeat(64).as_str())]),
            Why::Digest("G".repeat(64))
        );
        assert_eq!(refused(&[(7, "0")]), Why::Size("0".to_owned()));
        assert_eq!(refused(&[(7, "many")]), Why::Size("many".to_owned()));
        for newest in [
            "listed http://example.org/",
            "tags",
            "tags https://example.org/x a b",
            "commits https://example.org/x main",
            "pages https://example.org/",
            "tags https://example.org/x pre*",
        ] {
            assert_eq!(refused(&[(8, newest)]), Why::Newest(newest.to_owned()));
        }
        for test in ["atomos-xml", "xml/w3c", "atomos-xml/W3C", "atomos-xml/"] {
            assert_eq!(refused(&[(9, test)]), Why::Test(test.to_owned()));
        }
        assert!(matches!(
            Suites::read(&table("one\ttwo\n")),
            Err(Error::Row {
                line: 3,
                why: Why::Form(Misfit::Missing(_))
            })
        ));
        assert!(matches!(Suites::read("one\n"), Err(Error::Undeclared(_))));
    }

    /// Verifies: REQ-CI-6180. Technique: equivalence partitioning. Oracle:
    /// the form -- each way to the newest version read into its kind, an
    /// HTTP origin taken where the publisher offers no other.
    #[test]
    fn every_way_to_the_newest_version_is_read_and_a_name_twice_refused() {
        let read = |newest: &str| {
            Suites::read(&table(&row(&[(8, newest)])))
                .expect("read")
                .all()[0]
                .newest
                .clone()
        };
        assert_eq!(
            read("tags https://example.org/x"),
            Newest::Tags {
                repository: "https://example.org/x".to_owned(),
                prefix: String::new()
            }
        );
        assert_eq!(
            read("tags https://example.org/x data-"),
            Newest::Tags {
                repository: "https://example.org/x".to_owned(),
                prefix: "data-".to_owned()
            }
        );
        assert_eq!(
            read("commits https://example.org/x"),
            Newest::Commits {
                repository: "https://example.org/x".to_owned(),
            }
        );
        let plain = Suites::read(&table(&row(&[(5, "http://example.org/one-{version}.zip")])))
            .expect("an HTTP origin");
        assert_eq!(plain.all()[0].origin(), "http://example.org/one-1.2.zip");
        assert!(plain.all()[0].plain());
        let vouched = Suites::read(&table(&row(&[]))).expect("an HTTPS origin");
        assert!(!vouched.all()[0].plain());
        let twice = table(&(row(&[]) + &row(&[])));
        assert_eq!(
            Suites::read(&twice),
            Err(Error::Row {
                line: 4,
                why: Why::Twice("one".to_owned())
            })
        );
    }

    /// Verifies: REQ-CI-6180. Technique: partition. Oracle: the readers'
    /// definition -- every crate a row's tests are in, once, in order; none
    /// where the table pins nothing.
    #[test]
    fn the_readers_are_the_crates_the_rows_judge_each_once() {
        let suites = Suites::read(&table(&row(&[(
            9,
            "atomos-xml/a,atomos-json/b,atomos-xml/c",
        )])))
        .expect("read");
        assert_eq!(
            suites.readers().into_iter().collect::<Vec<_>>(),
            ["atomos-json", "atomos-xml"]
        );
        let empty = Suites::read(&table("")).expect("an empty table");
        assert_eq!(empty.readers(), BTreeSet::new());
    }

    /// Verifies: REQ-CI-6181. Technique: equivalence partitioning. Oracle:
    /// the listing's definition -- every release the page links by the
    /// origin's last segment, once each, in order, a number written twice
    /// once; a candidate, a name cut short and another file not.
    #[test]
    fn a_page_s_listed_releases_are_found_in_their_order() {
        let suites = Suites::read(&table(&row(&[]))).expect("read");
        let suite = &suites.all()[0];
        let page = r#"<a href="one-1.10.tar.gz">one-1.10.tar.gz</a>
            <a href="one-1.9.tar.gz">x</a> <a href="one-2.0rc1.tar.gz">
            one-1.9.tar.gz one-3.0.zip one-.tar.gz one-4.0 one-01.9.tar.gz"#;
        assert_eq!(suite.listed(page), ["1.9", "1.10"]);
        let bare = Suites::read(&table(&row(&[
            (5, "https://example.org/{version}"),
            (8, "tags https://example.org/x"),
        ])))
        .expect("read");
        assert_eq!(bare.all()[0].listed("1.0 2.0"), Vec::<String>::new());
        assert_eq!(
            refused(&[(5, "https://example.org/{version}.tar.gz")]),
            Why::Newest("listed https://example.org/".to_owned())
        );
    }

    /// Verifies: REQ-CI-6181. Technique: equivalence partitioning. Oracle:
    /// the tags' definition -- a release's tag is the prefix, an optional
    /// `v` and a number; others are passed over.
    #[test]
    fn the_releases_among_tags_are_those_of_the_prefix_in_their_order() {
        let tags = [
            "data-2022-01-17",
            "data-2020-02-11",
            "v1.0",
            "data-preview",
            "data-v2023-01-01",
        ];
        assert_eq!(
            Suite::releases("data-", &tags),
            ["data-2020-02-11", "data-2022-01-17", "data-v2023-01-01"]
        );
        assert_eq!(Suite::releases("", &tags), ["v1.0"]);
    }

    /// Verifies: REQ-CI-6181. Technique: boundary value analysis. Oracle:
    /// the order's definition, case by case.
    #[test]
    fn versions_are_ordered_by_their_numbers() {
        assert_eq!(order("1.10", "1.9"), Ordering::Greater);
        assert_eq!(order("1.0", "1.0.1"), Ordering::Less);
        assert_eq!(order("1.0.1", "1.0"), Ordering::Greater);
        assert_eq!(order("01.2", "1.2"), Ordering::Equal);
        assert_eq!(order("20130923", "20080827"), Ordering::Greater);
        assert_eq!(order("1a", "1b"), Ordering::Less);
        assert_eq!(order("a", "1"), Ordering::Less);
        assert_eq!(order("1", "a"), Ordering::Greater);
        assert!(release("2013-09-23"));
        assert!(!release("v1"));
        assert!(!release("1.0rc1"));
        assert!(!release(""));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6181. Technique: property-based testing.
        /// Oracle: the order of the numbers themselves -- two releases'
        /// numbers, written with dots, any noughts before each, order as
        /// their lists of numbers do, and the order is reversed by
        /// swapping them.
        #[test]
        fn releases_order_as_their_numbers_do(
            first in proptest::collection::vec((0_u64..100_000, 0_usize..3), 1..5),
            second in proptest::collection::vec((0_u64..100_000, 0_usize..3), 1..5),
        ) {
            let written = |numbers: &[(u64, usize)]| {
                numbers
                    .iter()
                    .map(|(number, noughts)| format!("{}{number}", "0".repeat(*noughts)))
                    .collect::<Vec<_>>()
                    .join(".")
            };
            let numbers = |numbers: &[(u64, usize)]| {
                numbers.iter().map(|(number, _)| *number).collect::<Vec<_>>()
            };
            let (one, other) = (written(&first), written(&second));
            prop_assert!(release(&one));
            prop_assert_eq!(order(&one, &other), numbers(&first).cmp(&numbers(&second)));
            prop_assert_eq!(order(&other, &one), order(&one, &other).reverse());
        }
    }
}
