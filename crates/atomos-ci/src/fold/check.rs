// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask validate fold --onto <STACK> <COMMIT>`: the index, the stack
//! with a block's commit picked onto it, checked before it goes on --
//! after every pick, whether Git stopped on a conflict or not.
//!
//! Four trees are involved: the block's base (the commit's parent), theirs
//! (the commit), ours (the stack before the pick) and the result (the
//! index). What is checked:
//!
//! - **No deletion is lost.** Git applies a pick hunk by hunk, by the lines
//!   around each, and a line the commit deletes that the stack moved -- a
//!   dependency a rename re-sorted -- is a hunk Git places nowhere, silently
//!   (2026-12-21: a deleted `atomos-wake` dependency survived so). Each line
//!   the commit deletes is counted across the whole tree, a line by its
//!   text without the space around it: a merge that applied both sides
//!   holds it `ours + theirs - base` times. Where both sides deleted it from
//!   one file, Git deletes it once, so such a deletion is counted once --
//!   unless the stack added it to another file between the neighbours it
//!   had there, which is the stack moving it, not deleting it. The result
//!   holding a deleted line more often than that is a deletion lost. A
//!   Cargo lock is left to Cargo, which writes it and which `--locked`
//!   holds.
//! - **No line both sides added stands twice.** A line of some substance
//!   the base's file did not hold, that each side added to it once, and
//!   that the result holds twice: a row both blocks added, or a function of
//!   a script both wrote, each at a place of its own. Rust is left to the
//!   compiler, which refuses an item defined twice; a statement written
//!   twice in two functions is no fault.
//! - **No row the block added is lost.** A row of a file `.gitattributes`
//!   merges row by row (`merge=atomos-rows`) whose key neither the base nor
//!   the stack held, that the result does not hold: what a person's `git
//!   add` keeps of a path Git left in conflict without its markers -- ours's
//!   text, where the merge driver could not run (decision 0252, amended
//!   2026-12-28; the coordinator's ruling of that day: a silent loss of
//!   rows is the one thing that may not happen).
//! - **No cell says what no side said** ([`super::authored`]): in a file
//!   `.gitattributes` merges row by row, each sentence -- or item of a list
//!   -- of a cell the result holds otherwise than every side stands whole
//!   in the base, ours or theirs (roadmap M3.355): a fold rebuilt thirteen
//!   rows word by word, every key right, and every other check passed it.
//! - **No translation is lost** ([`super::translations`]): every message
//!   ours or theirs translated that the result's template holds is
//!   translated in the result, catalogue by catalogue (roadmap M3.342).
//! - **The repository's rules** over the index, conflict markers among
//!   them (`atomos-conformance`): each finding the stack before the pick
//!   did not have. A rule the stack already broke is the stack's, which
//!   its own gate judges, and a rule that finds a file it reads missing
//!   says so of a tree that never held it as well as of one a pick took it
//!   out of -- only the second is the pick's.
//! - **The toolchain's pin** (`rust-toolchain.toml`, where the index holds
//!   one) is no lower than the stack's and current against the toolchain
//!   snapshot this machine keeps: the landing's judgement of the
//!   toolchain's currency ([`crate::toolchain::landed`]; the coordinator's
//!   ruling of 2026-12-24 11:50, decision 3).
//! - **The landing brings no debt past its day**: no row of a list of
//!   `ci/` past its last day that the stack does not hold, and -- where the
//!   stack holds some -- at least one of them ended, so that a block that
//!   mends a part of them lands; the quarantine's rows count as every
//!   list's until its verdict narrows what they hold (decision 0424
//!   point 5) -- the landing's judgement of the calendar, which a block's
//!   stages never make ([`crate::expiry::landed`]; decision 0412 point 6).
//! - **Both locks are current**: the fuzz targets' resolved with
//!   `--locked`, the workspace's by the compile.
//! - **The whole workspace compiles** (`cargo check --workspace
//!   --all-targets --all-features --locked`): a fold that crosses an API
//!   change compiles the crates it touched and breaks one it did not
//!   (2026-12-21, twice).
//!
//! The compile reads the work tree, so the check refuses a work tree that
//! is not the index: a path in conflict, a change not staged, a file not
//! tracked.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use atomos_conformance::Tree;
use atomos_output::{Outcome, Output};

use super::Error;
use crate::process::Program;
use crate::{expiry, repository, snapshot, toolchain};

/// How long cargo may take to resolve the fuzz targets' lock.
const RESOLVING: Duration = Duration::from_secs(600);

/// How long the whole workspace may take to compile.
const COMPILING: Duration = Duration::from_secs(3600);

/// The most characters a line both sides added may have and stand twice
/// by right: a brace, `Ok(())`, `#[test]` and `msgstr[0] \"\"` do.
const SUBSTANCE: usize = 12;

/// The four trees of a pick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revisions {
    /// The commit's parent.
    pub base: String,
    /// The stack before the pick.
    pub ours: String,
    /// The block's commit.
    pub theirs: String,
}

/// Each version of a file in the four trees: the base, ours, theirs and
/// the result, `None` where the tree has no such text file.
pub type Versions = [Option<String>; 4];

/// The places of the four versions.
pub(super) const BASE: usize = 0;
/// Ours's place.
pub(super) const OURS: usize = 1;
/// Theirs's place.
pub(super) const THEIRS: usize = 2;
/// The result's place.
pub(super) const RESULT: usize = 3;

/// The lines of `text` that count, in order, each by its text without
/// the space around it and with its number: a line with no letter or
/// digit is left out.
fn significant(text: Option<&str>) -> Vec<(usize, &str)> {
    text.unwrap_or_default()
        .lines()
        .enumerate()
        .map(|(number, line)| (number + 1, line.trim()))
        .filter(|(_, line)| line.chars().any(char::is_alphanumeric))
        .collect()
}

/// The lines of `text` that count, each with where it stands.
fn counted(text: Option<&str>) -> BTreeMap<&str, Vec<usize>> {
    let mut counted: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (number, line) in significant(text) {
        counted.entry(line).or_default().push(number);
    }
    counted
}

/// The line that counts before and the one after each place `line` stands
/// at among `lines`.
fn neighbours<'a>(
    lines: &[(usize, &'a str)],
    line: &str,
) -> Vec<(Option<&'a str>, Option<&'a str>)> {
    (0..lines.len())
        .filter(|at| lines[*at].1 == line)
        .map(|at| {
            let before = at.checked_sub(1).map(|before| lines[before].1);
            let after = lines.get(at + 1).map(|after| after.1);
            (before, after)
        })
        .collect()
}

/// The lines theirs deleted: each a file of `files` -- every file the four
/// trees do not hold alike -- holds fewer times in theirs than in the
/// base. A line theirs moved to another file is one of them: whether the
/// pick kept it is [`kept`]'s count across the whole tree.
#[must_use]
pub fn deleted(files: &BTreeMap<String, Versions>) -> BTreeSet<String> {
    let mut deleted = BTreeSet::new();
    for versions in files.values() {
        let theirs = counted(versions[THEIRS].as_deref());
        for (line, places) in counted(versions[BASE].as_deref()) {
            if places.len() > theirs.get(line).map_or(0, Vec::len) {
                deleted.insert(line.to_owned());
            }
        }
    }
    deleted
}

/// A count as the arithmetic of the counts takes it.
fn signed(count: usize) -> isize {
    isize::try_from(count).unwrap_or(isize::MAX)
}

/// A deleted line the result still holds more often than a merge of both
/// sides would: the line, and where the result holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The line, without the space around it.
    pub line: String,
    /// How often a merge of both sides holds it.
    pub expected: usize,
    /// How often the result holds it.
    pub held: usize,
    /// Where the result holds it, in the files the trees do not hold
    /// alike: each a path and a line's number.
    pub places: Vec<(String, usize)>,
}

impl fmt::Display for Kept {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let places = if self.places.is_empty() {
            "in files the pick did not touch".to_owned()
        } else {
            let places: Vec<String> = self
                .places
                .iter()
                .take(5)
                .map(|(path, number)| format!("{path}:{number}"))
                .collect();
            places.join(", ")
        };
        write!(
            formatter,
            "\"{}\": a merge of both sides holds it {} time(s), the result {}: {places}",
            self.line, self.expected, self.held
        )
    }
}

/// Every line of `deleted` the result holds more often than `ours +
/// theirs - base` across the whole tree -- `elsewhere` how often each
/// stands in the files all four hold alike -- where a deletion both sides
/// made in one file counts once, but for each place ours added the line to
/// between the neighbours it had where both deleted it: moved there.
#[must_use]
pub fn kept(
    files: &BTreeMap<String, Versions>,
    deleted: &BTreeSet<String>,
    elsewhere: &BTreeMap<String, usize>,
) -> Vec<Kept> {
    /// The neighbours of a line: the lines that count before and after it.
    type Neighbours<'a> = (Option<&'a str>, Option<&'a str>);
    #[derive(Default)]
    struct Count<'a> {
        totals: [isize; 4],
        both: isize,
        left: Vec<Neighbours<'a>>,
        arrived: Vec<Neighbours<'a>>,
        places: Vec<(String, usize)>,
    }
    let mut counts: BTreeMap<&str, Count<'_>> = BTreeMap::new();
    for (path, versions) in files {
        let lines: Vec<Vec<(usize, &str)>> = versions
            .iter()
            .map(|text| significant(text.as_deref()))
            .collect();
        let counted: Vec<BTreeMap<&str, Vec<usize>>> = lines
            .iter()
            .map(|lines| {
                let mut counted: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
                for (number, line) in lines {
                    counted.entry(*line).or_default().push(*number);
                }
                counted
            })
            .collect();
        for line in deleted {
            let in_file: Vec<isize> = counted
                .iter()
                .map(|lines| signed(lines.get(line.as_str()).map_or(0, Vec::len)))
                .collect();
            if in_file.iter().all(|count| *count == 0) {
                continue;
            }
            let count = counts.entry(line).or_default();
            for (total, in_file) in count.totals.iter_mut().zip(&in_file) {
                *total += in_file;
            }
            let both = (in_file[BASE] - in_file[OURS])
                .max(0)
                .min((in_file[BASE] - in_file[THEIRS]).max(0));
            if both > 0 {
                count.both += both;
                count.left.extend(neighbours(&lines[BASE], line));
            }
            if in_file[OURS] > in_file[BASE] {
                count.arrived.extend(neighbours(&lines[OURS], line));
            }
            if let Some(numbers) = counted[RESULT].get(line.as_str()) {
                count
                    .places
                    .extend(numbers.iter().map(|number| (path.clone(), *number)));
            }
        }
    }
    let mut kept = Vec::new();
    for (line, mut count) in counts {
        // Each place ours added the line to between neighbours it had where
        // both deleted it is the line moved, and no deletion of ours.
        let mut moved = 0;
        for arrived in &count.arrived {
            if let Some(at) = count.left.iter().position(|left| left == arrived) {
                count.left.swap_remove(at);
                moved += 1;
            }
        }
        let credit = (count.both - moved).max(0);
        let shared = signed(elsewhere.get(line).copied().unwrap_or_default());
        let [base, ours, theirs, result] = count.totals.map(|total| total + shared);
        let expected = (ours + theirs - base + credit).max(0);
        if result > expected {
            kept.push(Kept {
                line: line.to_owned(),
                expected: usize::try_from(expected).unwrap_or_default(),
                held: usize::try_from(result).unwrap_or_default(),
                places: count.places,
            });
        }
    }
    kept
}

/// A line each side added once to a file whose base did not hold it, that
/// the result's file holds twice or more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doubled {
    /// The file.
    pub path: String,
    /// The line, without the space around it.
    pub line: String,
    /// Where the result holds it.
    pub numbers: Vec<usize>,
}

impl fmt::Display for Doubled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let numbers: Vec<String> = self.numbers.iter().map(ToString::to_string).collect();
        write!(
            formatter,
            "{}: lines {}: \"{}\", added once by each side",
            self.path,
            numbers.join(", "),
            self.line
        )
    }
}

/// Every line of more than `SUBSTANCE` characters that each side added
/// once to a file of `files` -- Rust's but -- whose base did not hold it,
/// and that the result holds twice or more there.
#[must_use]
pub fn doubled(files: &BTreeMap<String, Versions>) -> Vec<Doubled> {
    let mut doubled = Vec::new();
    for (path, versions) in files {
        if Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let counted: Vec<BTreeMap<&str, Vec<usize>>> = versions
            .iter()
            .map(|text| counted(text.as_deref()))
            .collect();
        let mut found: Vec<Doubled> = counted[RESULT]
            .iter()
            .filter(|(line, numbers)| {
                let count = |at: usize| counted[at].get(*line).map_or(0, Vec::len);
                line.len() > SUBSTANCE
                    && numbers.len() >= 2
                    && count(BASE) == 0
                    && count(OURS) == 1
                    && count(THEIRS) == 1
            })
            .map(|(line, numbers)| Doubled {
                path: path.clone(),
                line: (*line).to_owned(),
                numbers: numbers.clone(),
            })
            .collect();
        found.sort_by_key(|doubled| doubled.numbers.first().copied());
        doubled.extend(found);
    }
    doubled
}

/// A row the block added -- its key held by neither the base nor the
/// stack -- that the result does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lost {
    /// The file.
    pub path: String,
    /// The row, as the block wrote it.
    pub row: String,
}

impl fmt::Display for Lost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: \"{}\", a row the block added, is not in the result",
            self.path, self.row
        )
    }
}

/// Every row theirs added to a file of `files` that `rows` names -- a
/// file merged row by row -- whose key neither the base nor ours held, and
/// that the result holds no row of that key for.
#[must_use]
pub fn lost(files: &BTreeMap<String, Versions>, rows: &BTreeSet<String>) -> Vec<Lost> {
    let mut lost = Vec::new();
    for (path, versions) in files.iter().filter(|(path, _)| rows.contains(*path)) {
        let kind = super::rows::Kind::of(path);
        let keys = |at: usize| -> BTreeSet<String> {
            versions[at]
                .as_deref()
                .unwrap_or_default()
                .lines()
                .filter_map(|line| kind.key(line))
                .collect()
        };
        let [base, ours, result] = [keys(BASE), keys(OURS), keys(RESULT)];
        lost.extend(
            versions[THEIRS]
                .as_deref()
                .unwrap_or_default()
                .lines()
                .filter(|line| {
                    kind.key(line).is_some_and(|key| {
                        !base.contains(&key) && !ours.contains(&key) && !result.contains(&key)
                    })
                })
                .map(|row| Lost {
                    path: path.clone(),
                    row: row.trim().to_owned(),
                }),
        );
    }
    lost
}

/// The commit `revision` names, by its full name.
///
/// # Errors
///
/// A name that is no commit.
pub fn commit(root: &Path, revision: &str) -> Result<String, Error> {
    let said = repository::asked(
        root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{revision}^{{commit}}"),
        ],
        None,
    )?;
    Ok(String::from_utf8_lossy(&said).trim().to_owned())
}

/// The commits of a pick, as Git names them: `commit`'s one parent, `onto`
/// and `commit`.
///
/// # Errors
///
/// A name that is no commit, or a commit with no parent or more than one.
pub fn revisions(root: &Path, onto: &str, commit: &str) -> Result<Revisions, Error> {
    let theirs = self::commit(root, commit)?;
    Ok(Revisions {
        base: parent(root, &theirs)?,
        ours: self::commit(root, onto)?,
        theirs,
    })
}

/// The one parent of `commit`, by its full name: a pick's base.
///
/// # Errors
///
/// Git could not be asked, or the commit has no parent or more than one.
pub(super) fn parent(root: &Path, commit: &str) -> Result<String, Error> {
    let parents = repository::asked(root, &["rev-list", "--parents", "-n", "1", commit], None)?;
    let parents: Vec<String> = String::from_utf8_lossy(&parents)
        .split_whitespace()
        .skip(1)
        .map(str::to_owned)
        .collect();
    match parents.as_slice() {
        [base] => Ok(base.clone()),
        _ => Err(Error::Unpicked {
            commit: commit.to_owned(),
            parents: parents.len(),
        }),
    }
}

/// What keeps the work tree from being the index: each path in conflict,
/// changed and not staged, or not tracked, as `git status` says it.
///
/// # Errors
///
/// Git could not be asked.
pub fn unsettled(root: &Path) -> Result<Vec<String>, Error> {
    let said = repository::asked(
        root,
        // A rename is two paths, each its own entry, as Git counts them.
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
        None,
    )?;
    let mut unsettled = Vec::new();
    for entry in said
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let entry = String::from_utf8_lossy(entry);
        let (state, path) = entry.split_at(entry.len().min(3));
        let (staged, written) = (
            state.chars().next().unwrap_or(' '),
            state.chars().nth(1).unwrap_or(' '),
        );
        if written != ' ' || staged == 'U' {
            unsettled.push(format!("{state}{path}"));
        }
    }
    Ok(unsettled)
}

/// What a pick did, as the four trees of its [`Revisions`] hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    /// The text files the four trees do not hold alike, each with its
    /// versions.
    pub files: BTreeMap<String, Versions>,
    /// Every line theirs deleted, as [`deleted`] finds them.
    pub deleted: BTreeSet<String>,
    /// How often each line of `deleted` stands in the files all four hold
    /// alike.
    pub elsewhere: BTreeMap<String, usize>,
    /// The catalogues the four trees do not hold alike, each with its
    /// objects: read whole, whatever their bytes, by
    /// [`super::translations::picked`].
    pub catalogues: BTreeMap<String, [Option<String>; 4]>,
    /// The index's templates and its registry of generated files, each its
    /// object and its path: what [`super::translations::picked`] judges a
    /// catalogue against, so that the index is listed once.
    pub sources: Vec<(String, String)>,
}

/// What the pick of `revisions` did.
///
/// # Errors
///
/// Git could not be asked, or answered out of its form.
pub fn read(root: &Path, revisions: &Revisions) -> Result<Picked, Error> {
    let objects = listed(
        root,
        [
            Some(&revisions.base),
            Some(&revisions.ours),
            Some(&revisions.theirs),
            None,
        ],
        &mut Listings::default(),
    )?;
    let sources = objects
        .iter()
        .filter(|(path, _)| super::translations::is_source(path))
        .filter_map(|(path, versions)| Some((versions[RESULT].clone()?, path.clone())))
        .collect();
    let (touched, alike): (Vec<_>, Vec<_>) = objects
        .into_iter()
        .partition(|(_, versions)| differs(versions));
    let catalogues = touched
        .iter()
        .filter(|(path, _)| super::translations::is_catalogue(path))
        .cloned()
        .collect();
    let read = touched
        .iter()
        .flat_map(|(_, versions)| versions.iter().flatten());
    let texts = texts(root, read)?;
    let files: BTreeMap<String, Versions> = touched
        .into_iter()
        .map(|(path, versions)| {
            let versions =
                versions.map(|object| object.and_then(|object| texts.get(&object).cloned()));
            (path, versions)
        })
        .collect();
    let deleted = deleted(&files);
    let mut elsewhere: BTreeMap<String, usize> = BTreeMap::new();
    if !deleted.is_empty() {
        let alike: Vec<String> = alike
            .into_iter()
            .filter_map(|(_, versions)| versions[RESULT].clone())
            .collect();
        for text in texts_of(root, &alike)?.into_iter().flatten() {
            for (line, places) in counted(Some(&text)) {
                if deleted.contains(line) {
                    *elsewhere.entry(line.to_owned()).or_default() += places.len();
                }
            }
        }
    }
    Ok(Picked {
        files,
        deleted,
        elsewhere,
        catalogues,
        sources,
    })
}

/// A tree's files, each its object and path, as [`repository::files`]
/// reads them, shared by each tree it is asked as.
type Listing = Rc<Vec<(String, String)>>;

/// The listings of the revisions last asked for, each its files' objects
/// and paths as [`repository::files`] reads them: a revision asked again
/// is not listed again. The index, which changes, is never kept.
#[derive(Debug, Default)]
pub(super) struct Listings {
    /// Each listing kept, by the revision it was asked by.
    kept: BTreeMap<String, Listing>,
    /// How many trees were listed from Git.
    pub(super) read: usize,
}

impl Listings {
    /// Each of `trees` listed, a revision kept from before not again, and
    /// every other kept one let go: a line of commits asks the result of
    /// one as ours of the next, and a twin's parent as the twin before.
    ///
    /// # Errors
    ///
    /// Git could not be asked, or answered out of its form.
    fn of(&mut self, root: &Path, trees: [Option<&str>; 4]) -> Result<[Listing; 4], Error> {
        let mut kept: BTreeMap<String, Listing> = BTreeMap::new();
        let mut listings: [Listing; 4] = Default::default();
        for (at, tree) in trees.into_iter().enumerate() {
            let known = tree.and_then(|tree| kept.get(tree).or_else(|| self.kept.get(tree)));
            let listing = if let Some(listing) = known {
                Rc::clone(listing)
            } else {
                self.read += 1;
                Rc::new(repository::files(root, tree)?)
            };
            if let Some(tree) = tree {
                kept.insert(tree.to_owned(), Rc::clone(&listing));
            }
            listings[at] = listing;
        }
        self.kept = kept;
        Ok(listings)
    }
}

/// The objects of every file of four trees -- the base's, ours's, theirs's
/// and the result's, each a revision or the index where it names none -- by
/// path, `None` where a tree has no such file; a Cargo lock left out, which
/// is Cargo's to write and `--locked` holds. A tree `listings` holds from
/// the trees asked before is not listed again.
///
/// # Errors
///
/// Git could not be asked, or answered out of its form.
pub(super) fn listed(
    root: &Path,
    trees: [Option<&str>; 4],
    listings: &mut Listings,
) -> Result<BTreeMap<String, [Option<String>; 4]>, Error> {
    let mut objects: BTreeMap<String, [Option<String>; 4]> = BTreeMap::new();
    for (at, listing) in listings.of(root, trees)?.into_iter().enumerate() {
        for (object, path) in listing.iter().filter(|(_, path)| !is_lock(path)) {
            objects.entry(path.clone()).or_default()[at] = Some(object.clone());
        }
    }
    Ok(objects)
}

/// Whether the four trees do not hold a file alike: one of `objects`, the
/// base's, ours's or theirs's, is not the result's.
fn differs(objects: &[Option<String>; 4]) -> bool {
    objects.iter().any(|object| *object != objects[RESULT])
}

/// Whether `path` is a Cargo lock.
fn is_lock(path: &str) -> bool {
    path == "Cargo.lock" || path.ends_with("/Cargo.lock")
}

/// The text of each of `objects`, by object; one that is no text -- a
/// NUL in it, or not UTF-8 -- is left out.
pub(super) fn texts<'a>(
    root: &Path,
    objects: impl Iterator<Item = &'a String>,
) -> Result<BTreeMap<String, String>, Error> {
    let asked: Vec<String> = objects
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let read = texts_of(root, &asked)?;
    Ok(asked
        .into_iter()
        .zip(read)
        .filter_map(|(object, text)| text.map(|text| (object, text)))
        .collect())
}

/// The text of each of `objects`, in order; `None` for one that is no text.
fn texts_of(root: &Path, objects: &[String]) -> Result<Vec<Option<String>>, Error> {
    Ok(repository::objects(root, objects)?
        .into_iter()
        .map(|bytes| {
            (!bytes.contains(&0))
                .then(|| String::from_utf8(bytes).ok())
                .flatten()
        })
        .collect())
}

/// The check, said on `output`: how many of its parts failed.
///
/// # Errors
///
/// The work tree is not the index, or the trees could not be read.
pub fn check(root: &Path, onto: &str, commit: &str, output: &Output) -> Result<usize, Error> {
    let unsettled = unsettled(root)?;
    if !unsettled.is_empty() {
        return Err(Error::Unsettled {
            paths: unsettled.join(", "),
        });
    }
    let revisions = revisions(root, onto, commit)?;
    output.note(&format!(
        "{} picked onto {}, its base {}; the result is the index",
        short(&revisions.theirs),
        short(&revisions.ours),
        short(&revisions.base)
    ));
    let mut failed = 0;
    let mut said = |what: &str, found: Vec<String>| {
        failed += usize::from(!reported(output, what, found));
    };
    let picked = read(root, &revisions)?;
    said(
        &format!(
            "no line {} deleted is kept ({} deleted, across {} file(s) the trees differ in)",
            short(&revisions.theirs),
            picked.deleted.len(),
            picked.files.len()
        ),
        kept(&picked.files, &picked.deleted, &picked.elsewhere)
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    said(
        "no line both sides added stands twice",
        doubled(&picked.files)
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    let tables = tables(root, None, picked.files.keys())?;
    said(
        &format!("no row {} added is lost", short(&revisions.theirs)),
        lost(&picked.files, &tables)
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    said(
        "every sentence or item of a cell no side holds as it is stands whole in the base, ours \
         or theirs",
        super::authored::picked(&picked.files, &tables)
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    let (catalogues, untranslated) =
        super::translations::picked(root, &picked.catalogues, &picked.sources)?;
    said(
        &format!(
            "every message ours or {} translated is translated in the result, where its template \
             holds it ({catalogues} catalogue(s) judged)",
            short(&revisions.theirs)
        ),
        untranslated.iter().map(ToString::to_string).collect(),
    );
    said(
        "the repository's rules hold over the index where the stack held them",
        broken(root, &revisions.ours)?,
    );
    if root.join("fuzz/Cargo.toml").is_file() {
        said(
            "the fuzz targets' lock is current",
            unlocked(root, Path::new("fuzz/Cargo.toml")),
        );
    }
    for (what, found) in calendar(root, &revisions)? {
        said(&what, found);
    }
    said(
        "the whole workspace compiles, its lock current",
        ran(
            &Program::cargo()
                .args(["check", "--workspace", "--all-targets", "--all-features"])
                .args(["--message-format", "short"])
                .current_dir(root),
            COMPILING,
        ),
    );
    Ok(failed)
}

/// Each finding of the repository's rules over the index of the repository
/// at `root` that they did not find over `stack`.
///
/// # Errors
///
/// A tree could not be read.
fn broken(root: &Path, stack: &str) -> Result<Vec<String>, Error> {
    let rules = atomos_conformance::RULES;
    let places = atomos_conformance::places(rules);
    let found = |tree: &Tree| {
        atomos_conformance::check(rules, tree, atomos_conformance::Scope::Whole)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    let held: BTreeSet<String> = found(&repository::committed(root, stack, &places)?)
        .into_iter()
        .collect();
    Ok(found(&repository::index(root, &places)?)
        .into_iter()
        .filter(|finding| !held.contains(finding))
        .collect())
}

/// `validate fold --base <base> <pin> [--laid-from <commit>=<twin>]...`, said on
/// `output`: how many of its parts failed -- the translations the base
/// holds kept at the pin ([`super::translations::pinned`]), and the cells
/// of each commit `twins` names as its twin's pick
/// ([`super::authored::pinned`]), each commit of the pin no twin is named for
/// said as not judged.
///
/// # Errors
///
/// A name that is no commit, a twin that pairs nothing, or the trees could
/// not be read.
pub fn check_pin(
    root: &Path,
    base: &str,
    pin: &str,
    twins: &[atomos_task_grammar::fold::Twin],
    output: &Output,
) -> Result<usize, Error> {
    let [base, pin] = [commit(root, base)?, commit(root, pin)?];
    output.note(&format!(
        "the pin {} against its base {}: its translations, and each commit a twin is named for \
         as that twin's pick",
        short(&pin),
        short(&base)
    ));
    let (catalogues, found) = super::translations::pinned(root, &base, &pin)?;
    let translated = reported(
        output,
        &format!(
            "every message the base translated is translated at the pin, where its template \
             holds it ({catalogues} catalogue(s) judged)"
        ),
        found.iter().map(ToString::to_string).collect(),
    );
    let pinned = super::authored::pinned(root, &base, &pin, twins)?;
    if !pinned.unjudged.is_empty() {
        output.note(&format!(
            "{} commit(s) of the pin not judged, no twin named for them:",
            pinned.unjudged.len()
        ));
        for commit in &pinned.unjudged {
            output.relayed(format!("        {}", short(commit)));
        }
    }
    let what = format!(
        "every sentence or item of a cell no side holds as it is stands whole in the base, ours \
         or theirs, at each commit judged as its twin's pick ({} commit(s) judged)",
        pinned.judged
    );
    // Nothing judged is no pass: it is said as a gap.
    let written = if pinned.judged == 0 {
        output.outcome(
            Outcome::NotAsked,
            &what,
            "no commit of the pin has a twin named: --laid-from <commit>=<twin> asks it",
        );
        true
    } else {
        reported(
            output,
            &what,
            pinned.found.iter().map(ToString::to_string).collect(),
        )
    };
    Ok(usize::from(!translated) + usize::from(!written))
}

/// The first twelve characters of `object`'s name, as the check says a
/// commit.
pub(super) fn short(object: &str) -> String {
    object.chars().take(12).collect()
}

/// One part of a check said on `output`: held where nothing is `found`,
/// and otherwise failed with each finding under it. Whether it held.
pub(super) fn reported(output: &Output, what: &str, found: Vec<String>) -> bool {
    if found.is_empty() {
        output.outcome(Outcome::Held, what, "");
        return true;
    }
    output.outcome(
        Outcome::Failed,
        what,
        &format!("{} finding(s)", found.len()),
    );
    for finding in found {
        output.relayed(format!("        {finding}"));
    }
    false
}

/// Each of `paths` that `.gitattributes` of the repository at `root` --
/// the work tree's, or the commit `source`'s where one is named -- merges
/// row by row (`merge=atomos-rows`).
///
/// # Errors
///
/// Git could not be asked.
pub(super) fn tables<'p>(
    root: &Path,
    source: Option<&str>,
    paths: impl IntoIterator<Item = &'p String>,
) -> Result<BTreeSet<String>, Error> {
    let paths: Vec<String> = paths.into_iter().cloned().collect();
    Ok(paths
        .iter()
        .zip(super::driver::attributed(root, source, &paths)?)
        .filter(|(_, named)| named.as_deref() == Some(super::Merge::Rows.driver()))
        .map(|(path, _)| path.clone())
        .collect())
}

/// The landing's judgements of the calendar, which a block's stages never
/// make (decision 0412 point 6): the toolchain's pin against `stack`'s and
/// the machine's toolchain snapshot, where the index holds one, and the
/// lists' debts against the day, the index's against the stack's, but for
/// a pick that undoes a landed commit exactly -- each what it holds, and
/// what of it does not hold.
///
/// # Errors
///
/// The stack, the index or the pick's change could not be read.
fn calendar(root: &Path, revisions: &Revisions) -> Result<Vec<(String, Vec<String>)>, Error> {
    let mut parts = Vec::new();
    if let Some(found) = toolchain_held(root, &revisions.ours)? {
        parts.push((
            "the toolchain's pin is no lower than the stack's, and current (roadmap M24.9)"
                .to_owned(),
            found,
        ));
    }
    let landing = expiry::landed(
        root,
        &revisions.ours,
        expiry::Pick {
            base: &revisions.base,
            theirs: &revisions.theirs,
        },
        crate::clock::today(),
    )?;
    let what = "the landing brings no debt of the lists of ci/ past its day, and ends one \
                where the stack holds some (decision 0412 point 6; the coordinator's ruling of \
                2026-12-29 10:50)";
    let what = match &landing.undoes {
        None => what.to_owned(),
        Some(commit) => format!(
            "{what}, or undoes a landed commit exactly: the pick undoes {}",
            commit.chars().take(12).collect::<String>()
        ),
    };
    parts.push((what, landing.refused));
    Ok(parts)
}

/// The landing's check of the toolchain's pin against `stack`'s and the
/// machine's toolchain snapshot ([`toolchain::landed`]): what does not
/// hold, or None where the index holds no pin to check.
///
/// # Errors
///
/// The index could not be read.
fn toolchain_held(root: &Path, stack: &str) -> Result<Option<Vec<String>>, Error> {
    if repository::index(root, &[toolchain::PIN])?
        .file(toolchain::PIN)
        .is_none()
    {
        return Ok(None);
    }
    let snapshot = snapshot::check(
        snapshot::Kind::Toolchain,
        snapshot::Places::from_environment()
            .of(snapshot::Kind::Toolchain)
            .as_deref(),
        jiff::Timestamp::now(),
    );
    Ok(Some(toolchain::landed(
        root,
        stack,
        &snapshot,
        toolchain::today(),
    )))
}

/// What Cargo says refusing the lock of the workspace of `manifest`, a
/// path from `root`, as it stands: nothing where `cargo metadata --locked`
/// takes it.
pub(super) fn unlocked(root: &Path, manifest: &Path) -> Vec<String> {
    ran(
        &Program::cargo()
            .args(["metadata", "--format-version", "1"])
            .arg("--manifest-path")
            .arg(manifest)
            .current_dir(root),
        RESOLVING,
    )
}

/// `program` run to its end within `within`: nothing where it succeeded,
/// and otherwise what it said of its errors -- each line that begins with
/// `error`, or its last lines where none does.
fn ran(program: &Program, within: Duration) -> Vec<String> {
    match program.output(within) {
        Ok(said) if said.exit.success() => Vec::new(),
        Ok(said) => {
            let errors = String::from_utf8_lossy(&said.errors);
            let mut lines: Vec<String> = errors
                .lines()
                .filter(|line| line.contains("error"))
                .map(str::to_owned)
                .collect();
            if lines.is_empty() {
                lines = errors.lines().rev().take(10).map(str::to_owned).collect();
                lines.reverse();
            }
            lines.insert(
                0,
                format!(
                    "{} ended with status {}",
                    program.said(),
                    said.exit.status()
                ),
            );
            lines
        }
        Err(error) => vec![atomos_error::said(&error)],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Doubled, Kept, Lost, Versions, deleted, doubled, kept, lost};

    /// Files of four versions each, as written.
    fn files(of: &[(&str, [Option<&str>; 4])]) -> BTreeMap<String, Versions> {
        of.iter()
            .map(|(path, versions)| {
                (
                    (*path).to_owned(),
                    versions.map(|text| text.map(str::to_owned)),
                )
            })
            .collect()
    }

    fn lines(lines: &[&str]) -> BTreeSet<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    const WAKE: &str = "atomos-wake = { workspace = true }";

    #[test]
    fn a_deletion_git_placed_nowhere_is_found_where_the_result_keeps_it() {
        // The block deleted the dependency; the stack re-sorted the list,
        // and the pick kept it.
        let manifest = files(&[(
            "crates/a/Cargo.toml",
            [
                Some("[dependencies]\natomos-wake = { workspace = true }\nzeta = 1\n"),
                Some("[dependencies]\nalpha = 1\natomos-wake = { workspace = true }\nzeta = 1\n"),
                Some("[dependencies]\nzeta = 1\n"),
                Some("[dependencies]\nalpha = 1\natomos-wake = { workspace = true }\nzeta = 1\n"),
            ],
        )]);
        let deleted = deleted(&manifest);
        assert_eq!(deleted, lines(&[WAKE]));
        assert_eq!(
            kept(&manifest, &deleted, &BTreeMap::new()),
            [Kept {
                line: WAKE.to_owned(),
                expected: 0,
                held: 1,
                places: vec![("crates/a/Cargo.toml".to_owned(), 3)],
            }]
        );
        let said = |places: Vec<(String, usize)>| {
            Kept {
                line: WAKE.to_owned(),
                expected: 0,
                held: places.len().max(1),
                places,
            }
            .to_string()
        };
        assert_eq!(
            said(Vec::new()),
            format!(
                "\"{WAKE}\": a merge of both sides holds it 0 time(s), the result 1: in files the pick did not touch"
            )
        );
        let six = (1..=6)
            .map(|number| ("a.toml".to_owned(), number))
            .collect();
        assert!(
            said(six).ends_with("the result 6: a.toml:1, a.toml:2, a.toml:3, a.toml:4, a.toml:5"),
            "five places at most"
        );
        // Applied, it is not.
        let mut applied = manifest.clone();
        for versions in applied.values_mut() {
            versions[3] = Some("[dependencies]\nalpha = 1\nzeta = 1\n".to_owned());
        }
        assert_eq!(kept(&applied, &deleted, &BTreeMap::new()), []);
    }

    #[test]
    fn a_deletion_both_sides_made_counts_once() {
        let both = files(&[
            (
                "a.rs",
                [
                    Some("use x;\nfn a() {}\n"),
                    Some("fn a() {}\n"),
                    Some("fn a() {}\n"),
                    Some("fn a() {}\n"),
                ],
            ),
            (
                "b.rs",
                [Some("use x;\n"), Some("use x;\n"), Some(""), Some("")],
            ),
        ]);
        let deleted = deleted(&both);
        assert_eq!(deleted, lines(&["use x;"]));
        // Three files hold it alike in all four trees.
        let elsewhere = BTreeMap::from([("use x;".to_owned(), 3)]);
        assert_eq!(kept(&both, &deleted, &elsewhere), []);
        // Theirs's deletion in b.rs lost: found, though a.rs's was both
        // sides'.
        let mut lost = both.clone();
        lost.get_mut("b.rs").expect("there")[3] = Some("use x;\n".to_owned());
        let found = kept(&lost, &deleted, &elsewhere);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].expected, found[0].held), (3, 4));
        assert_eq!(found[0].places, [("b.rs".to_owned(), 1)]);
    }

    #[test]
    fn a_line_the_block_moved_to_another_file_is_found_where_the_pick_kept_it_too() {
        // The block moved the dependency from x to y; the stack re-sorted
        // x's list, and the pick kept it there as well as adding it in y.
        let moved = files(&[
            (
                "crates/x/Cargo.toml",
                [
                    Some("[dependencies]\natomos-wake = { workspace = true }\nzeta = 1\n"),
                    Some(
                        "[dependencies]\nalpha = 1\natomos-wake = { workspace = true }\nzeta = 1\n",
                    ),
                    Some("[dependencies]\nzeta = 1\n"),
                    Some(
                        "[dependencies]\nalpha = 1\natomos-wake = { workspace = true }\nzeta = 1\n",
                    ),
                ],
            ),
            (
                "crates/y/Cargo.toml",
                [
                    Some("[dependencies]\nbeta = 1\n"),
                    Some("[dependencies]\nbeta = 1\n"),
                    Some("[dependencies]\natomos-wake = { workspace = true }\nbeta = 1\n"),
                    Some("[dependencies]\natomos-wake = { workspace = true }\nbeta = 1\n"),
                ],
            ),
        ]);
        // Across the whole tree the block's side holds the line as often as
        // the base; x lost it, so it is one theirs deleted.
        let deleted = deleted(&moved);
        assert_eq!(deleted, lines(&[WAKE]));
        assert_eq!(
            kept(&moved, &deleted, &BTreeMap::new()),
            [Kept {
                line: WAKE.to_owned(),
                expected: 1,
                held: 2,
                places: vec![
                    ("crates/x/Cargo.toml".to_owned(), 3),
                    ("crates/y/Cargo.toml".to_owned(), 2)
                ],
            }]
        );
        // Applied as the block meant it, the move is no deletion lost.
        let mut applied = moved.clone();
        applied.get_mut("crates/x/Cargo.toml").expect("x")[3] =
            Some("[dependencies]\nalpha = 1\nzeta = 1\n".to_owned());
        assert_eq!(kept(&applied, &deleted, &BTreeMap::new()), []);
    }

    #[test]
    fn a_line_the_stack_moved_to_another_file_and_the_block_deleted_is_kept_if_it_survives() {
        let moved = files(&[
            ("old.rs", [Some("fn helper() {}\n"), None, Some(""), None]),
            (
                "new.rs",
                [
                    None,
                    Some("fn helper() {}\n"),
                    None,
                    Some("fn helper() {}\n"),
                ],
            ),
        ]);
        let gone = deleted(&moved);
        let found = kept(&moved, &gone, &BTreeMap::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].places, [("new.rs".to_owned(), 1)]);
        // The stack adding a line of the same text elsewhere, by itself,
        // is its own.
        let added = files(&[
            (
                "a.rs",
                [Some("use x;\n"), Some("use x;\n"), Some(""), Some("")],
            ),
            ("n.rs", [None, Some("use x;\n"), None, Some("use x;\n")]),
        ]);
        let gone = deleted(&added);
        assert_eq!(kept(&added, &gone, &BTreeMap::new()), []);
    }

    #[test]
    fn a_line_without_a_letter_or_digit_counts_for_nothing() {
        let braces = files(&[(
            "a.rs",
            [Some("}\n}\n"), Some("}\n}\n"), Some("}\n"), Some("}\n}\n")],
        )]);
        assert!(deleted(&braces).is_empty());
    }

    #[test]
    fn a_line_both_deleted_in_one_file_and_ours_wrote_anew_elsewhere_counts_once() {
        // Both deleted the call from a.rs; ours wrote two of its own in
        // b.rs, between other lines than it had: no move.
        let call = "atomos_testkit::executable::write(";
        let both = files(&[
            (
                "a.rs",
                [
                    Some("fn old() {\n    atomos_testkit::executable::write(\n}\n"),
                    Some(""),
                    Some(""),
                    Some(""),
                ],
            ),
            (
                "b.rs",
                [
                    Some("fn b() {}\n"),
                    Some(
                        "fn b() {\n    atomos_testkit::executable::write(\n    one,\n    atomos_testkit::executable::write(\n    two,\n}\n",
                    ),
                    Some("fn b() {}\n"),
                    Some(
                        "fn b() {\n    atomos_testkit::executable::write(\n    one,\n    atomos_testkit::executable::write(\n    two,\n}\n",
                    ),
                ],
            ),
        ]);
        let gone = deleted(&both);
        assert!(gone.contains(call));
        assert_eq!(kept(&both, &gone, &BTreeMap::new()), []);
    }

    #[test]
    fn a_line_each_side_added_once_and_the_result_holds_twice_is_doubled() {
        let helper = "check_shared_helper() {";
        let twice = files(&[(
            "ci/checks.sh",
            [
                Some("check_a() { :; }\n"),
                Some("check_shared_helper() {\n}\ncheck_a() { :; }\n"),
                Some("check_a() { :; }\ncheck_shared_helper() {\n}\n"),
                Some("check_shared_helper() {\n}\ncheck_a() { :; }\ncheck_shared_helper() {\n}\n"),
            ],
        )]);
        assert_eq!(
            doubled(&twice),
            [Doubled {
                path: "ci/checks.sh".to_owned(),
                line: helper.to_owned(),
                numbers: vec![1, 4],
            }]
        );
        // Rust is the compiler's.
        let rust: BTreeMap<String, Versions> = twice
            .into_values()
            .map(|versions| ("src/lib.rs".to_owned(), versions))
            .collect();
        assert_eq!(doubled(&rust), []);
        // Short lines stand in many places by right; a line the base held
        // already is no addition.
        let short = files(&[(
            "a.po",
            [
                Some(""),
                Some("msgstr[0] \"\"\n"),
                Some("msgstr[0] \"\"\n"),
                Some("msgstr[0] \"\"\nmsgstr[0] \"\"\n"),
            ],
        )]);
        assert_eq!(doubled(&short), []);
        let held = files(&[(
            "a.md",
            [
                Some("| a row of the base |\n"),
                Some("| a row of the base |\n| a row of the base |\n"),
                Some("| a row of the base |\n| a row of the base |\n"),
                Some("| a row of the base |\n| a row of the base |\n| a row of the base |\n"),
            ],
        )]);
        assert_eq!(doubled(&held), []);
    }

    /// Verifies: a row the block added that the result lost is found, in a
    /// file merged row by row alone, and a row whose key the stack held --
    /// both sides altered it -- is the merge's to settle, no loss.
    /// Technique: equivalence partitions. Oracle: specification (the
    /// coordinator's ruling of 2026-12-28).
    #[test]
    fn a_row_the_block_added_and_the_result_lost_is_found() {
        let table = |rows: &[&str]| -> String {
            rows.iter()
                .map(|row| ["| ", row, " |\n"].concat())
                .collect()
        };
        let [base, ours, theirs] =
            [&["1 | a"][..], &["1 | a", "2 | b"], &["1 | a", "3 | c"]].map(table);
        let dropped = files(&[(
            "docs/table.md",
            [Some(&base), Some(&ours), Some(&theirs), Some(&ours)],
        )]);
        let rows = BTreeSet::from(["docs/table.md".to_owned()]);
        assert_eq!(
            lost(&dropped, &rows),
            [Lost {
                path: "docs/table.md".to_owned(),
                row: "| 3 | c |".to_owned(),
            }]
        );
        assert_eq!(
            lost(&dropped, &rows)[0].to_string(),
            "docs/table.md: \"| 3 | c |\", a row the block added, is not in the result"
        );
        // A file merged otherwise is no table of rows.
        assert_eq!(lost(&dropped, &BTreeSet::new()), []);
        // Kept, or a key the stack held as well: nothing lost.
        let [ours, theirs, result] = [
            &["1 | ours"][..],
            &["1 | theirs", "3 | c"],
            &["1 | ours", "3 | c"],
        ]
        .map(table);
        let kept = files(&[(
            "docs/table.md",
            [Some(&base), Some(&ours), Some(&theirs), Some(&result)],
        )]);
        assert_eq!(lost(&kept, &rows), []);
        // A file theirs deleted adds no row.
        let deleted = files(&[("docs/table.md", [Some(&base), Some(&base), None, None])]);
        assert_eq!(lost(&deleted, &rows), []);
    }

    #[test]
    fn a_lock_is_cargo_s() {
        assert!(super::is_lock("Cargo.lock") && super::is_lock("fuzz/Cargo.lock"));
        assert!(!super::is_lock("docs/Cargo.lock.md") && !super::is_lock("NotCargo.lock"));
    }
}
