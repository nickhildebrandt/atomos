// SPDX-License-Identifier: Apache-2.0

//! The commit stage (CONTRIBUTING §9 and §2, the desktop's rulebook R9.5):
//! every commit message of the scope in Conventional Commits' form, with no
//! invisible formatting character, no trailer outside §9's vocabulary and
//! no mention of AI authorship; every language a commit takes out of an
//! app's `po/LINGUAS` named in its `Languages-Dropped` trailers; and every
//! change of `rust-toolchain.toml` a commit of its own, which says why
//! where it raises the release.
//!
//! What a commit must be is `atomos-conformance`'s, pure functions of its
//! message, of the trailers Git reads from it, of the lists of languages
//! and of the paths it changes ([`atomos_conformance::commits`]); this
//! module reads them with Git. The scope:
//!
//! - **a message's file**, as the commit-msg hook hands it: the message
//!   judged, and the change staged judged against `HEAD` -- or against
//!   `HEAD`'s parent, which an amended commit will have and which the hook
//!   cannot tell apart, so that a change exact against either passes;
//! - **a range**, named: each of its commits, against its parent;
//! - **the block**, by default: its commits since its base
//!   ([`crate::repository::base`]), each against its parent -- never a
//!   commit develop already has, which was judged when it landed; a block
//!   with no commit yet and a change in the tree has its staged change
//!   judged against `HEAD` without a message, so that a staged drop of
//!   languages is a finding naming the trailer its commit is to carry, a
//!   staged change of the pin with a rider one naming the rider, and a
//!   `LINGUAS` changed and not staged is a finding of its own: the index
//!   is what is judged, and what will be committed.
//!
//! A change Git cannot read fails: the stage never passes what it did not
//! see.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use atomos_conformance::commits::{self as rules, Changed, ListChange, PinChange, Pinned, Verdict};
use atomos_conformance::domains::InCrate;

use crate::repository::{self, Error};
use crate::run::Outcome;

/// The locks a change of the pin may write anew, and whose packages it
/// leaves as they are: the workspace's and the fuzz targets'.
const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// What the stage said: a line each, and how many of them are findings.
#[derive(Debug, Default)]
struct Said {
    lines: Vec<String>,
    findings: usize,
}

impl Said {
    /// A finding, what was found where the rule says, and what to do
    /// about it.
    fn fail(&mut self, finding: &str, found: Option<&str>, action: &str) {
        self.lines.push(format!("  FAIL  {finding}"));
        if let Some(found) = found {
            self.note(found);
        }
        self.lines.push(format!("        \u{2192} {action}"));
        self.findings += 1;
    }

    /// A note.
    fn note(&mut self, note: &str) {
        self.lines.push(format!("        {note}"));
    }

    /// The verdicts on what `label` names.
    fn verdicts(&mut self, label: &str, verdicts: &[Verdict]) {
        for verdict in verdicts {
            self.fail(
                &format!("{label}: {}", verdict.finding),
                verdict.note.as_deref(),
                &verdict.action,
            );
        }
    }
}

/// What the commit stage is handed, by the flag that names it (CLI-024):
/// a message's file (`--message`), a range of commits (`--commits`), or
/// nothing, for the block. Never told apart by what the word names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Messages {
    /// The block's commits, and its staged change.
    #[default]
    Block,
    /// The message in this file, as the commit-msg hook hands it.
    File(std::path::PathBuf),
    /// Each commit of this range.
    Range(String),
}

impl Messages {
    /// The flag a message's file is handed by.
    pub const FILE: &'static str = "--message";
    /// The flag a range is handed by.
    pub const RANGE: &'static str = "--commits";

    /// The words a job of the stage is handed: the flag and its value.
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        match self {
            Self::Block => Vec::new(),
            Self::File(file) => vec![Self::FILE.to_owned(), file.display().to_string()],
            Self::Range(range) => vec![Self::RANGE.to_owned(), range.clone()],
        }
    }

    /// What `words` hand the stage, read as [`Messages::words`] writes
    /// them; none where they are no such words.
    #[must_use]
    pub fn of_words(words: &[String]) -> Option<Self> {
        match words {
            [] => Some(Self::Block),
            [flag, file] if flag == Self::FILE => Some(Self::File(file.into())),
            [flag, range] if flag == Self::RANGE => Some(Self::Range(range.clone())),
            _ => None,
        }
    }
}

impl std::fmt::Display for Messages {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block => formatter.write_str("the block's commit messages"),
            Self::File(file) => write!(formatter, "the commit message in {}", file.display()),
            Self::Range(range) => write!(formatter, "the commit messages of {range}"),
        }
    }
}

/// The commit stage over the repository at `root`, handed `arguments` --
/// [`Messages::words`]: a message's file, a range, or nothing for the
/// block -- what it found
/// written to `log`, and how the job came out; `named` the base the run was
/// given ([`repository::BASE`]), none for the repository's own.
#[must_use]
pub fn run(root: &Path, log: File, arguments: &[String], named: Option<&str>) -> Outcome {
    let said = judged(root, arguments, named);
    crate::run::written(log, &said.lines);
    if said.findings == 0 {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the commit messages",
            said.findings
        ))
    }
}

/// What the stage says of `arguments`, [`Messages::words`], `named` the
/// base `ATOMOS_AFFECTED_BASE` names: a message's file read as it is
/// named, or under `root`, and a finding where it is neither; a range,
/// which Git refuses where it names none; the block.
fn judged(root: &Path, arguments: &[String], named: Option<&str>) -> Said {
    let mut said = Said::default();
    let Some(messages) = Messages::of_words(arguments) else {
        said.fail(
            &format!(
                "the commit stage was handed {}, neither {} <FILE> nor {} <RANGE>",
                arguments.join(" "),
                Messages::FILE,
                Messages::RANGE
            ),
            None,
            "name the message's file with --message or the range with --commits (CLI-024)",
        );
        return said;
    };
    match messages {
        Messages::File(file) => {
            let read = std::fs::read(&file)
                .map(|bytes| (file.clone(), bytes))
                .or_else(|_| {
                    std::fs::read(root.join(&file)).map(|bytes| (root.join(&file), bytes))
                });
            let (path, bytes) = match read {
                Ok(read) => read,
                Err(error) => {
                    said.fail(
                        &format!(
                            "the message's file {} could not be read: {}",
                            file.display(),
                            atomos_error::said(&error)
                        ),
                        None,
                        "name a file that holds the message, as the commit-msg hook hands it",
                    );
                    return said;
                }
            };
            // A file that was read has a name: the path is said by it.
            let label = path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy();
            let message = trimmed(&String::from_utf8_lossy(&bytes));
            // The message the hook hands over: its change is the index's
            // from HEAD, or from HEAD's parent where it amends HEAD.
            message_judged(
                root,
                &mut said,
                &label,
                &message,
                None,
                ("HEAD", Some("HEAD^")),
            );
        }
        Messages::Range(range) => {
            if let Some(judged) = commits_of(root, &mut said, &range) {
                said.note(&format!("{judged} commit(s) of {range} judged"));
            }
        }
        Messages::Block => block(root, &mut said, named),
    }
    said
}

/// What Git says when asked `arguments` in `root`, or, where it could not
/// say, a finding that `what` could not be read.
fn told(root: &Path, said: &mut Said, arguments: &[&str], what: &str) -> Option<Vec<u8>> {
    match repository::asked(root, arguments, None) {
        Ok(told) => Some(told),
        Err(error) => {
            said.fail(
                &format!(
                    "{what} could not be read: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&error)
                ),
                None,
                "make the repository readable (git status says why) and run the stage again",
            );
            None
        }
    }
}

/// The block's commits since its base, or its staged change.
fn block(root: &Path, said: &mut Said, named: Option<&str>) {
    if revision(root, said, "HEAD").is_none() {
        // No commit, or one Git could not look for, which is a finding.
        if said.findings == 0 {
            said.note("no commits yet");
        }
        return;
    }
    let base = match repository::base(root, named) {
        Ok(base) => base,
        Err(error) => {
            said.fail(
                &format!(
                    "the block's base could not be found: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&error)
                ),
                None,
                "make the repository readable (git status says why) and run the stage again",
            );
            return;
        }
    };
    let short = short(root, &base);
    // The root commit, where there is no last but one.
    let range = if base == "HEAD~1" && revision(root, said, "HEAD~1").is_none() {
        "HEAD".to_owned()
    } else {
        format!("{base}..HEAD")
    };
    let Some(judged) = commits_of(root, said, &range) else {
        return;
    };
    if judged > 0 {
        said.note(&format!(
            "{judged} commit(s) of the block, since {}, judged",
            short.as_deref().unwrap_or("the root")
        ));
        return;
    }
    let Some(status) = told(
        root,
        said,
        &["status", "--porcelain", "-z", "--no-renames"],
        "the tree's changes",
    ) else {
        return;
    };
    if status.is_empty() {
        said.note(&format!(
            "no commit of the block since {}, and no change",
            short.as_deref().unwrap_or(&base)
        ));
        return;
    }
    // A list of languages changed in the tree and not in the index: its
    // entry's second column says the tree's change.
    for entry in repository::names(&status) {
        let (codes, path) = entry.split_at_checked(3).unwrap_or((&entry, ""));
        if matches!(codes.as_bytes().get(1), Some(b'M' | b'D' | b'T')) && is_list(path) {
            said.fail(
                &format!(
                    "{path}: a change to it is not staged, and the stage judges the staged change, \
                     which is what will be committed (the desktop's rulebook, R9.5; \u{a7}9)"
                ),
                None,
                &format!("stage it: git add {path}"),
            );
        }
    }
    let head = revision(root, said, "HEAD");
    change(
        root,
        said,
        "the staged change",
        (None, ""),
        head.as_deref(),
        None,
        None,
    );
    said.note(
        "no commit of the block yet: its staged change judged against HEAD, without a message",
    );
}

/// Every commit of `range` judged by its message, the languages it drops
/// and its change of the pin: how many, or none where Git could not list
/// them, which is a finding -- never a range without commits.
fn commits_of(root: &Path, said: &mut Said, range: &str) -> Option<usize> {
    // Each commit and its message, in one answer: its hash, a line end,
    // its message, a NUL.
    let listed = match repository::asked(root, &["log", "-z", "--format=%H%n%B", range], None) {
        Ok(listed) => listed,
        Err(error) => {
            said.fail(
                &format!(
                    "the commits of {range} could not be listed: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&error)
                ),
                None,
                "name a range that exists; for the tiers, a base that exists in \
                 ATOMOS_AFFECTED_BASE",
            );
            return None;
        }
    };
    let commits = repository::names(&listed);
    for entry in &commits {
        let (commit, message) = entry.split_once('\n').unwrap_or((entry, ""));
        let label = &commit[..commit.len().min(8)];
        let message = trimmed(message);
        message_judged(
            root,
            said,
            label,
            &message,
            Some(commit),
            (&format!("{commit}^"), None),
        );
    }
    Some(commits.len())
}

/// `message`, said as `label`, judged by its form and its trailers, and
/// with them the change it carries: from the revision `parents.0` names to
/// `after` (none: the index), passing where it is exact against the one
/// `parents.1` names, the parent an amend replaces. The revisions are looked
/// for only once the trailers are read: a message Git cannot read says
/// that alone.
fn message_judged(
    root: &Path,
    said: &mut Said,
    label: &str,
    message: &str,
    after: Option<&str>,
    parents: (&str, Option<&str>),
) {
    if let Some(trailers) = trailers_of(root, said, label, message) {
        said.verdicts(label, &rules::judged(message, &trailers));
        let before = revision(root, said, parents.0);
        let amended = parents.1.and_then(|amended| revision(root, said, amended));
        change(
            root,
            said,
            label,
            (Some(message), &trailers),
            before.as_deref(),
            after,
            amended.as_deref(),
        );
    }
}

/// The trailers Git reads from `message`'s closing block (`git
/// interpret-trailers --parse --no-divider`: a commit's message has no
/// patch below a `---`, as `git log`'s `%(trailers)` reads it), a `Key:
/// value` a line; where Git could not read them, a finding, never a message
/// without trailers.
fn trailers_of(root: &Path, said: &mut Said, label: &str, message: &str) -> Option<String> {
    match repository::asked(
        root,
        &["interpret-trailers", "--parse", "--no-divider"],
        Some(message.as_bytes().to_vec()),
    ) {
        Ok(trailers) => Some(String::from_utf8_lossy(&trailers).into_owned()),
        Err(error) => {
            said.fail(
                &format!(
                    "{label}: its trailers could not be read: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&error)
                ),
                None,
                "make the repository readable (git status says why) and run the stage again",
            );
            None
        }
    }
}

/// A change judged: the languages it drops against what its message's
/// `trailers` name, and its change of the pinned release against its
/// `message` -- none for a change staged without one; `before` against
/// `after`, a commit, or the index where it is none; passed where it is
/// exact against `amended` too. Nothing where there is no `before`: a root
/// commit changes nothing.
fn change(
    root: &Path,
    said: &mut Said,
    label: &str,
    (message, trailers): (Option<&str>, &str),
    before: Option<&str>,
    after: Option<&str>,
    amended: Option<&str>,
) {
    let Some(before) = before else { return };
    let verdicts = match verdicts_of(root, (message, trailers), before, after) {
        Ok(verdicts) => verdicts,
        Err(error) => {
            unjudged(said, label, &error);
            return;
        }
    };
    if verdicts.is_empty() {
        return;
    }
    if let Some(amended) = amended
        && verdicts_of(root, (message, trailers), amended, after)
            .is_ok_and(|verdicts| verdicts.is_empty())
    {
        return;
    }
    said.verdicts(label, &verdicts);
}

/// Every verdict on the change `before` against `after`, a commit, or the
/// index where it is none ([`change`]).
///
/// # Errors
///
/// Git could not compare them, or read a list or a pin.
fn verdicts_of(
    root: &Path,
    (message, trailers): (Option<&str>, &str),
    before: &str,
    after: Option<&str>,
) -> Result<Vec<Verdict>, Error> {
    let changed = changed(root, before, after)?;
    let mut verdicts = rules::dropped(&changes(root, &changed, before, after)?, trailers);
    // The pins, the manifests and the locks are read only where the
    // change names the pin's file.
    if changed.iter().any(|path| path.path == rules::PIN) {
        let (from, to) = (pinned(root, Some(before))?, pinned(root, after)?);
        let manifests = manifests(root, &changed, before, after)?;
        let repinned = repinned(root, &changed, before, after)?;
        let change = PinChange {
            from: &from,
            to: &to,
            changed: &changed,
            manifests: &manifests,
            repinned: &repinned,
        };
        verdicts.extend(rules::raised(&change, message));
    }
    Ok(verdicts)
}

/// The keys whose values `after`, a commit, or the index where it is
/// none, holds otherwise than `before` ([`rules::changed_keys`]), of each
/// manifest of [`rules::MANIFEST_FORCED`] that `changed` names: the
/// manifest's path, and the key.
///
/// # Errors
///
/// Git could not read one.
fn manifests(
    root: &Path,
    changed: &[Changed],
    before: &str,
    after: Option<&str>,
) -> Result<Vec<(String, String)>, Error> {
    let text = |commit: Option<&str>, manifest: &str| -> Result<String, Error> {
        if !tracked(root, commit, manifest)? {
            return Ok(String::new());
        }
        let object = format!("{}:{manifest}", commit.unwrap_or_default());
        let text = repository::asked(root, &["cat-file", "blob", &object], None)?;
        Ok(String::from_utf8_lossy(&text).into_owned())
    };
    let mut keys = Vec::new();
    for (manifest, _) in rules::MANIFEST_FORCED
        .iter()
        .filter(|(manifest, _)| changed.iter().any(|path| path.path == *manifest))
    {
        let (was, is) = (text(Some(before), manifest)?, text(after, manifest)?);
        keys.extend(
            rules::changed_keys(&was, &is)
                .into_iter()
                .map(|key| ((*manifest).to_owned(), key)),
        );
    }
    Ok(keys)
}

/// Each package the locks among `changed` pin otherwise at `after`, a
/// commit, or in the index where it is none, than at `before`, as
/// [`rules::raised`] takes them: by its name and version, `-` one no longer
/// pinned, `+` one pinned anew -- by its name, version, source and
/// checksum, as `atomos-cargo` reads a lock --, or why a lock could not be
/// read.
///
/// # Errors
///
/// Git could not read a lock.
fn repinned(
    root: &Path,
    changed: &[Changed],
    before: &str,
    after: Option<&str>,
) -> Result<Vec<String>, Error> {
    let mut repinned = Vec::new();
    for lock in LOCKS
        .iter()
        .filter(|lock| changed.iter().any(|path| path.path == **lock))
    {
        match (pins(root, Some(before), lock)?, pins(root, after, lock)?) {
            (Ok(was), Ok(is)) => {
                repinned.extend(
                    was.iter()
                        .filter(|(pinned, _)| !is.contains_key(*pinned))
                        .map(|(_, named)| format!("{lock}: -{named}")),
                );
                repinned.extend(
                    is.iter()
                        .filter(|(pinned, _)| !was.contains_key(*pinned))
                        .map(|(_, named)| format!("{lock}: +{named}")),
                );
            }
            (Err(why), _) | (_, Err(why)) => {
                repinned.push(format!("{lock}: unread, {}", atomos_error::said(&why)));
            }
        }
    }
    Ok(repinned)
}

/// The packages the lock at `path` pins at `commit`, or in the index where
/// there is none, each by its whole pin -- name, version, source and
/// checksum -- to its name and version; none where the lock is not there,
/// and the line its reader refuses where it does.
///
/// # Errors
///
/// Git could not read it.
fn pins(
    root: &Path,
    commit: Option<&str>,
    path: &str,
) -> Result<Result<BTreeMap<String, String>, atomos_cargo::Error>, Error> {
    if !tracked(root, commit, path)? {
        return Ok(Ok(BTreeMap::new()));
    }
    let object = format!("{}:{path}", commit.unwrap_or_default());
    let text = repository::asked(root, &["cat-file", "blob", &object], None)?;
    Ok(
        atomos_cargo::lock::read(&String::from_utf8_lossy(&text)).map(|lock| {
            lock.packages
                .iter()
                .map(|package| {
                    (
                        package.pinned(),
                        format!("{} {}", package.name, package.version),
                    )
                })
                .collect()
        }),
    )
}

/// A change Git could not read: a finding, never a change without paths.
fn unjudged(said: &mut Said, label: &str, error: &Error) {
    said.fail(
        &format!(
            "{label}: its change could not be judged: {} (the desktop's rulebook, R9.5; \u{a7}2, \
             \u{a7}9, \u{a7}10)",
            atomos_error::said(error)
        ),
        None,
        "make the commits and the index readable (git fsck says what is missing) and run the \
         stage again",
    );
}

/// Every path `before` and `after`, a commit, or the index where it is
/// none, differ in, as Git names them, a rename an addition and a removal.
///
/// # Errors
///
/// Git could not compare them.
fn changed(root: &Path, before: &str, after: Option<&str>) -> Result<Vec<Changed>, Error> {
    let mut arguments = vec!["diff", "--no-renames", "--name-status", "-z"];
    match after {
        Some(after) => arguments.extend([before, after]),
        None => arguments.extend(["--cached", before]),
    }
    // Each path after its status, both ended by a NUL.
    let named = repository::names(&repository::asked(root, &arguments, None)?);
    Ok(named
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[status, path]| Changed {
            in_place: status == "M",
            path: path.clone(),
        })
        .collect())
}

/// Each app's list of languages among `changed`, `before` against
/// `after`, a commit, or the index where it is none.
///
/// # Errors
///
/// Git could not read a list, or say whether an app's crate remains.
fn changes(
    root: &Path,
    changed: &[Changed],
    before: &str,
    after: Option<&str>,
) -> Result<Vec<ListChange>, Error> {
    let mut lists = Vec::new();
    for (path, krate) in changed
        .iter()
        .filter_map(|path| Some((&path.path, list_of(&path.path)?)))
    {
        let app = krate.folder.to_owned();
        let app_remains = tracked(root, after, &format!("{}/Cargo.toml", krate.directory))?;
        lists.push(ListChange {
            before: listed(root, Some(before), path)?,
            after: listed(root, after, path)?,
            path: path.clone(),
            app,
            app_remains,
        });
    }
    Ok(lists)
}

/// What the pin names at `commit`, or in the index where there is none, as
/// its one reader reads it (`atomos-toolchain-file`).
///
/// # Errors
///
/// Git could not read it.
fn pinned(root: &Path, commit: Option<&str>) -> Result<Pinned, Error> {
    if !tracked(root, commit, rules::PIN)? {
        return Ok(Pinned::Absent);
    }
    let object = format!("{}:{}", commit.unwrap_or_default(), rules::PIN);
    let text = repository::asked(root, &["cat-file", "blob", &object], None)?;
    Ok(atomos_toolchain_file::read(&String::from_utf8_lossy(&text))
        .map_or(Pinned::Refused, Pinned::Release))
}

/// Whether `path` is tracked at `commit`, or in the index where there is
/// none.
///
/// # Errors
///
/// Git could not say.
fn tracked(root: &Path, commit: Option<&str>, path: &str) -> Result<bool, Error> {
    let said = match commit {
        Some(commit) => {
            repository::asked(root, &["ls-tree", "--name-only", commit, "--", path], None)?
        }
        None => repository::asked(
            root,
            &["--literal-pathspecs", "ls-files", "--cached", "--", path],
            None,
        )?,
    };
    Ok(!said.is_empty())
}

/// The languages the list at `path` names at `commit`, or in the index
/// where there is none; none where it is not there.
///
/// # Errors
///
/// Git could not say.
fn listed(root: &Path, commit: Option<&str>, path: &str) -> Result<Vec<String>, Error> {
    if !tracked(root, commit, path)? {
        return Ok(Vec::new());
    }
    let object = format!("{}:{path}", commit.unwrap_or_default());
    let text = repository::asked(root, &["cat-file", "blob", &object], None)?;
    Ok(rules::languages(&String::from_utf8_lossy(&text)))
}

/// The commit `name` names, where it names one; where Git could not look,
/// a finding: `--quiet` makes Git say nothing where the name names no
/// commit, and why where it could not read the repository.
fn revision(root: &Path, said: &mut Said, name: &str) -> Option<String> {
    let commit = format!("{name}^{{commit}}");
    match repository::asked(root, &["rev-parse", "-q", "--verify", &commit], None) {
        Ok(found) => Some(String::from_utf8_lossy(&found).trim().to_owned()),
        Err(repository::Error::Refused { said: why, .. }) if why.is_empty() => None,
        Err(error) => {
            said.fail(
                &format!(
                    "{name} could not be looked for: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&error)
                ),
                None,
                "make the repository readable (git status says why) and run the stage again",
            );
            None
        }
    }
}

/// The app whose list of languages `path` is, where it is one: its crate,
/// whose `po/LINGUAS` it is -- `crates/<app>/po/LINGUAS`, or
/// `crates/<place>/<app>/po/LINGUAS` after the move
/// ([`atomos_conformance::domains::in_crate`]).
fn list_of(path: &str) -> Option<InCrate<'_>> {
    atomos_conformance::domains::in_crate(path).filter(|krate| krate.within == "po/LINGUAS")
}

/// Whether `path` is an app's list of languages ([`list_of`]).
fn is_list(path: &str) -> bool {
    list_of(path).is_some()
}

/// The commit `name` names, short, where it names one.
fn short(root: &Path, name: &str) -> Option<String> {
    repository::asked(root, &["rev-parse", "--short", name], None)
        .ok()
        .map(|said| String::from_utf8_lossy(&said).trim().to_owned())
        .filter(|said| !said.is_empty())
}

/// A message as the shell's `$(...)` read it: its trailing line ends
/// gone.
fn trimmed(message: &str) -> String {
    message.trim_end_matches('\n').to_owned()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Messages, Said, change, judged, run, trailers_of};
    use crate::run::Outcome;

    /// The trailer that names the languages a commit drops.
    const TRAILER: &str = "Languages-Dropped";

    /// Verifies: M3.221, CLI-024 -- what the commit stage is handed is
    /// named by its flag, never told apart by what the word names.
    /// Technique: partition -- a message's file that is missing, a range
    /// that is also a file's name, words of neither form; round trip of
    /// the words. Oracle: specification (docs/cli/standard.md CLI-024).
    #[test]
    fn a_message_s_file_and_a_range_are_named_by_their_flag_alone() {
        let directory = repository();
        let root = directory.path();
        // A missing message's file is said as one, not listed as commits.
        let said = judged(root, &Messages::File("missing.txt".into()).words(), None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with("  FAIL  the message's file missing.txt could not be read: "),
            "{}",
            text(&said)
        );
        // A range is a range, though a file of its name lies in the root.
        std::fs::write(root.join("main"), "fix: not a message\n\nWhy.\n").expect("written");
        let said = judged(root, &Messages::Range("main".to_owned()).words(), None);
        assert!(
            said.lines.iter().any(|line| line.contains("main"))
                && !text(&said).contains("fix: not a message"),
            "{}",
            text(&said)
        );
        assert!(!text(&said).contains("main: "), "{}", text(&said));
        // Words of neither form are a finding, never a guess.
        let said = judged(root, &["main".to_owned()], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].contains("neither --message <FILE> nor --commits <RANGE>"),
            "{}",
            text(&said)
        );
        // The words round-trip.
        for messages in [
            Messages::Block,
            Messages::File("a b/MESSAGE".into()),
            Messages::Range("HEAD~2..HEAD".to_owned()),
        ] {
            assert_eq!(
                Messages::of_words(&messages.words()),
                Some(messages.clone())
            );
        }
        assert_eq!(Messages::of_words(&["--message".to_owned()]), None);
        assert_eq!(
            Messages::of_words(&["--range".to_owned(), "a".to_owned()]),
            None
        );
        assert_eq!(
            Messages::Range("a..b".to_owned()).to_string(),
            "the commit messages of a..b"
        );
        assert_eq!(
            Messages::File("M".into()).to_string(),
            "the commit message in M"
        );
        assert_eq!(Messages::Block.to_string(), "the block's commit messages");
    }

    /// Git asked in `root`, by a person of the test's own; what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=breaker",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "git {arguments:?}: {}",
            String::from_utf8_lossy(&said.stderr)
        );
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// A repository of the test's own, on develop.
    fn repository() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        git(directory.path(), &["init", "-q"]);
        git(
            directory.path(),
            &["symbolic-ref", "HEAD", "refs/heads/develop"],
        );
        directory
    }

    /// The app atomos-alpha shipping `languages`, staged (the legacy's
    /// `lay_languages`).
    fn lay(root: &Path, languages: &[&str]) {
        let po = root.join("crates/atomos-alpha/po");
        std::fs::create_dir_all(&po).expect("made");
        std::fs::write(root.join("crates/atomos-alpha/Cargo.toml"), "").expect("written");
        let mut list = "# SPDX-License-Identifier: GPL-3.0-or-later\n".to_owned();
        for language in languages {
            list.push_str(language);
            list.push('\n');
        }
        std::fs::write(po.join("LINGUAS"), list).expect("written");
        git(root, &["add", "-A"]);
    }

    /// A commit of what is staged, with `message`.
    fn commit(root: &Path, message: &str) {
        git(root, &["commit", "-q", "--no-verify", "-m", message]);
    }

    /// The last commit's message.
    fn message(root: &Path) -> String {
        git(root, &["log", "-1", "--format=%B"])
    }

    /// What [`change`] says of the last commit against its parent, its
    /// trailers as Git reads them.
    fn last(root: &Path) -> Said {
        let mut said = Said::default();
        let message = message(root);
        let trailers = trailers_of(root, &mut said, "breaker", &message).expect("read");
        change(
            root,
            &mut said,
            "breaker",
            (Some(&message), &trailers),
            Some("HEAD~1"),
            Some("HEAD"),
            None,
        );
        said
    }

    /// The file at `path` under `root` holding `text`, staged.
    fn laid(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        git(root, &["add", "-A"]);
    }

    /// The pin of `release`, as the workspace writes it.
    fn pin(release: &str) -> String {
        format!("[toolchain]\nchannel = \"{release}\"\nprofile = \"minimal\"\n")
    }

    /// Every line `said` holds, one string.
    fn text(said: &Said) -> String {
        said.lines.join("\n")
    }

    /// Verifies: REQ-CI-23. Technique: state-transition. Oracle: specification.
    /// R9.5: a drop the body names in prose alone is a finding, after a drop
    /// its trailer names, which passes -- the case the legacy's
    /// `breaker_languages_unnamed` planted.
    #[test]
    fn a_drop_its_trailer_names_passes_and_one_named_in_prose_alone_fails() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de", "fr", "it"]);
        commit(root, "feat: three languages");
        lay(root, &["de", "fr"]);
        commit(
            root,
            &format!("fix: it out\n\nIts catalogue is incomplete.\n\n{TRAILER}: atomos-alpha it\n"),
        );
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        lay(root, &["de"]);
        commit(root, "fix: fr out\n\nThe fr catalogue is incomplete.\n");
        let said = last(root);
        assert_eq!(said.findings, 1);
        assert!(
            said.lines[0].starts_with(
                "  FAIL  breaker: drops fr from crates/atomos-alpha/po/LINGUAS, and its message"
            ),
            "{}",
            text(&said)
        );
        assert_eq!(said.lines[1], "        named:    nothing");
    }

    /// Verifies: REQ-CI-23. Technique: state-transition. Oracle: specification.
    /// R9.5 for the commit-msg hook: a message judged against HEAD, or against
    /// HEAD's parent for an amended commit, passes; a staged drop it does not
    /// name fails (the legacy's `breaker_languages_staged`).
    #[test]
    fn a_message_s_file_is_judged_against_head_or_the_amended_parent() {
        let directory = repository();
        let root = directory.path();
        let named = format!("fix: it out\n\n{TRAILER}: atomos-alpha it\n");
        std::fs::write(root.join("MESSAGE"), &named).expect("written");
        let arguments = Messages::File("MESSAGE".into()).words();
        // No commit yet: the message alone is judged.
        assert_eq!(judged(root, &arguments, None).findings, 0);
        lay(root, &["de", "fr", "it"]);
        commit(root, "feat: three languages");
        lay(root, &["de", "fr"]);
        commit(root, &named);
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        lay(root, &["de"]);
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(said.lines[0].starts_with("  FAIL  MESSAGE: drops fr from "));
        // A message out of form, by an absolute path: its file's name.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let file = elsewhere.path().join("COMMIT_EDITMSG");
        std::fs::write(&file, "Added a thing\n").expect("written");
        let said = judged(root, &Messages::File(file.clone()).words(), None);
        assert!(
            text(&said).contains(
                "  FAIL  COMMIT_EDITMSG: subject is not a Conventional Commit (\u{a7}9)\n        \
                 found:    Added a thing\n        \u{2192} "
            ),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: partition. Oracle: specification.
    /// R9.5: a list removed while its app stays drops its languages; an app
    /// removed whole, and a test's fixture list, drop nothing (the legacy's
    /// `breaker_languages_list_removed`).
    #[test]
    fn a_list_removed_from_an_app_that_stays_drops_its_languages() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de", "fr", "it"]);
        for (path, text) in [
            ("crates/atomos-beta/Cargo.toml", ""),
            ("crates/atomos-beta/po/LINGUAS", "de\nnl\n"),
            ("crates/atomos-alpha/tests/fixture/po/LINGUAS", "eo\n"),
        ] {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
        git(root, &["add", "-A"]);
        commit(root, "feat: two apps");
        git(
            root,
            &[
                "rm",
                "-q",
                "-r",
                "crates/atomos-beta",
                "crates/atomos-alpha/tests",
            ],
        );
        commit(root, "refactor: no beta, and no fixture");
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        git(root, &["rm", "-q", "crates/atomos-alpha/po/LINGUAS"]);
        commit(root, "fix: no list");
        let said = last(root);
        assert!(
            said.lines[0].starts_with("  FAIL  breaker: drops de fr it from "),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23, roadmap M3.82. Technique: partition (an app's
    /// list under its place, a test's fixture list beneath the app).
    /// Oracle: specification.
    /// R9.5 after the move: an app's list under its place is judged as a
    /// flat one is -- a drop its trailer names by the app's folder passes,
    /// one named nowhere is a finding at the list's path -- and a fixture's
    /// list beneath it is no app's.
    #[test]
    fn an_app_s_list_under_its_place_is_judged_as_a_flat_one_is() {
        let directory = repository();
        let root = directory.path();
        let app = "crates/desktop/apps/alpha/atomos-alpha";
        let write = |path: &str, text: &str| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        };
        write(&format!("{app}/Cargo.toml"), "");
        write(&format!("{app}/po/LINGUAS"), "de\nfr\n");
        write(&format!("{app}/tests/fixture/po/LINGUAS"), "eo\n");
        git(root, &["add", "-A"]);
        commit(root, "feat: an app under its place");
        write(&format!("{app}/po/LINGUAS"), "de\n");
        write(&format!("{app}/tests/fixture/po/LINGUAS"), "");
        git(root, &["add", "-A"]);
        commit(
            root,
            &format!("fix: fr out\n\nIts catalogue is incomplete.\n\n{TRAILER}: atomos-alpha fr\n"),
        );
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        write(&format!("{app}/po/LINGUAS"), "");
        git(root, &["add", "-A"]);
        commit(root, "fix: de out\n\nThe de catalogue is incomplete.\n");
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(&format!(
                "  FAIL  breaker: drops de from {app}/po/LINGUAS, and its message"
            )),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: partition. Oracle: specification.
    /// R9.5: a trailer names its own app's drop -- under another app's name, or
    /// under none, the drop is a finding and so is the trailer; a trailer
    /// naming what is not dropped is one too (the legacy's breakers `other_app`,
    /// `trailer_without_app` and `named_not_dropped`).
    #[test]
    fn a_trailer_names_its_own_app_s_drop_and_nothing_else() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de", "fr"]);
        commit(root, "feat: two languages");
        lay(root, &["de"]);
        commit(
            root,
            &format!("fix: fr out\n\nIts catalogue is incomplete.\n\n{TRAILER}: atomos-beta fr\n"),
        );
        let said = text(&last(root));
        assert!(
            said.contains("drops fr from crates/atomos-alpha/po/LINGUAS"),
            "{said}"
        );
        assert!(
            said.contains("names languages atomos-beta does not drop: "),
            "{said}"
        );
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        commit(
            root,
            &format!("fix: fr out\n\nIts catalogue is incomplete.\n\n{TRAILER}:\n"),
        );
        let said = text(&last(root));
        assert!(said.contains("drops fr from"), "{said}");
        lay(root, &["de", "fr"]);
        commit(
            root,
            &format!("feat: fr in\n\n{TRAILER}: atomos-alpha fr\n"),
        );
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(text(&said).contains("names languages atomos-alpha does not drop: "));
    }

    /// Verifies: REQ-CI-23. Technique: fault-injection. Oracle: specification.
    /// A drop whose former list Git cannot read, its object gone as from a
    /// damaged clone, is a finding, never a list without languages (D8; the
    /// legacy's `breaker_languages_unreadable`).
    #[test]
    fn a_list_git_cannot_read_is_a_finding() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de", "fr", "it"]);
        commit(root, "feat: three languages");
        lay(root, &["de"]);
        commit(root, "fix: two out");
        let object = git(
            root,
            &["rev-parse", "HEAD~1:crates/atomos-alpha/po/LINGUAS"],
        );
        std::fs::remove_file(root.join(format!(".git/objects/{}/{}", &object[..2], &object[2..])))
            .expect("removed");
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(said.lines[0].starts_with("  FAIL  breaker: its change could not be judged: "));
    }

    /// Verifies: REQ-CI-23. Technique: state-transition. Oracle: specification.
    /// §9: the block's commits since it left develop are judged, never
    /// develop's own, and a later wrong one is found (the legacy's
    /// `breaker_block_commits_range`).
    #[test]
    fn the_block_s_commits_since_develop_are_judged_and_develop_s_are_not() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de"]);
        commit(root, "feat: one language\nwithout a blank line\n");
        git(root, &["checkout", "-q", "-b", "block"]);
        lay(root, &["de", "fr"]);
        commit(root, "feat: fr in");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert!(
            text(&said).contains("1 commit(s) of the block, since "),
            "{}",
            text(&said)
        );
        lay(root, &["de", "fr", "it"]);
        commit(root, "Added it");
        lay(root, &["de", "fr", "it", "nl"]);
        commit(root, "feat: nl in");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(said.lines[0].ends_with(": subject is not a Conventional Commit (\u{a7}9)"));
        // A range named: each of its commits.
        let said = judged(
            root,
            &Messages::Range("HEAD~1..HEAD".to_owned()).words(),
            None,
        );
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert_eq!(said.lines, ["        1 commit(s) of HEAD~1..HEAD judged"]);
        let said = judged(
            root,
            &Messages::Range("nowhere..HEAD".to_owned()).words(),
            None,
        );
        assert!(
            said.lines[0].starts_with("  FAIL  the commits of nowhere..HEAD could not be listed")
        );
    }

    /// Verifies: REQ-CI-23. Technique: partition. Oracle: specification.
    /// R9.5: a block not yet committed has its staged change judged against
    /// HEAD, the finding naming the trailer, and a list changed and not staged
    /// is a finding of its own (the legacy's breakers `block_commits_staged` and
    /// `block_commits_unstaged`).
    #[test]
    fn a_block_without_commits_has_its_staged_change_judged() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de", "fr"]);
        commit(root, "feat: two languages");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert!(text(&said).contains("1 commit(s) of the block, since the root, judged"));
        lay(root, &["de"]);
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(said.lines[0].starts_with("  FAIL  the staged change: drops fr from "));
        assert!(text(&said).contains(&format!("\"{TRAILER}: atomos-alpha fr\"")));
        git(root, &["reset", "-q", "--hard"]);
        std::fs::write(root.join("crates/atomos-alpha/po/LINGUAS"), "de\n").expect("written");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[1],
            "        \u{2192} stage it: git add crates/atomos-alpha/po/LINGUAS"
        );
        // Nothing changed since a base named HEAD: nothing to judge.
        git(root, &["reset", "-q", "--hard"]);
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.lines.len(), 1);
        assert!(
            said.lines[0].ends_with(", and no change"),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: fault-injection. Oracle: specification.
    /// The stage never passes what it did not see (D8): an index Git cannot
    /// read fails it, and a repository with no commit is said.
    #[test]
    fn what_git_cannot_read_fails_the_stage() {
        let directory = repository();
        let root = directory.path();
        let log = root.join("log");
        assert_eq!(
            run(root, std::fs::File::create(&log).expect("made"), &[], None),
            Outcome::Passed
        );
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "        no commits yet\n"
        );
        lay(root, &["de"]);
        commit(root, "feat: one language");
        std::fs::write(root.join(".git/index"), "no index").expect("written");
        let said = judged(root, &[], None);
        assert!(
            said.lines[0].starts_with("  FAIL  the block's base could not be found: "),
            "{}",
            text(&said)
        );
        let said = judged(root, &[], Some("HEAD"));
        assert!(
            said.lines[0].starts_with("  FAIL  the tree's changes could not be read: "),
            "{}",
            text(&said)
        );
        let outcome = run(root, std::fs::File::create(&log).expect("made"), &[], None);
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the commit messages".to_owned())
        );
        // A base that names no commit: its range cannot be listed.
        let said = judged(root, &[], Some("nowhere"));
        assert!(
            said.lines[0].starts_with("  FAIL  the commits of nowhere..HEAD could not be listed"),
            "{}",
            text(&said)
        );
        // A repository Git cannot read is no repository without commits:
        // its configuration broken, which Git refuses rather than look for
        // another repository above it.
        std::fs::write(root.join(".git/config"), "[core\n").expect("written");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with("  FAIL  HEAD could not be looked for: "),
            "{}",
            text(&said)
        );
        // Nor are a message's trailers, which Git reads there too: a
        // finding, never a message without trailers.
        std::fs::write(root.join("MESSAGE"), "fix: x\n\nWhy.\n").expect("written");
        let said = judged(root, &Messages::File("MESSAGE".into()).words(), None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with("  FAIL  MESSAGE: its trailers could not be read: "),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: state-transition -- a pin kept, a
    /// pin raised with what the release forces, one raised with a rider,
    /// and one raised and staged. Oracle: specification (§2: a raise is
    /// its own commit, with its own justification), as Git names the
    /// paths and the pin's one reader reads the releases.
    #[test]
    fn a_raise_of_the_pin_with_what_it_forces_passes_and_one_with_a_rider_fails() {
        let directory = repository();
        let root = directory.path();
        laid(root, "rust-toolchain.toml", &pin("1.100.1"));
        laid(root, "crates/atomos-alpha/src/lib.rs", "//! A.\n");
        laid(root, "docs/a.md", "# A\n");
        commit(
            root,
            "build: pin Rust 1.100.1\n\nThe current stable release.",
        );
        laid(root, "rust-toolchain.toml", &pin("1.101.0"));
        laid(root, "Cargo.lock", "version = 4\n");
        laid(
            root,
            "crates/atomos-alpha/src/lib.rs",
            "//! A, its lint mended.\n",
        );
        commit(
            root,
            "build: raise the toolchain to Rust 1.101.0\n\nCurrent stable since today.",
        );
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        laid(root, "rust-toolchain.toml", &pin("1.101.1"));
        laid(root, "docs/a.md", "# A, and a rider\n");
        laid(root, "crates/atomos-alpha/src/new.rs", "//! New.\n");
        commit(root, "feat: a raise and a rider");
        let said = last(root);
        assert_eq!(said.findings, 2, "{}", text(&said));
        assert_eq!(
            said.lines[..2],
            [
                "  FAIL  breaker: changes the pinned release from 1.101.0 to 1.101.1, and 2 \
                 path(s) or key(s) a release does not force (\u{a7}2)",
                "        riders:   crates/atomos-alpha/src/new.rs docs/a.md",
            ]
        );
        assert!(
            said.lines[3].starts_with(
                "  FAIL  breaker: changes the pinned release from 1.101.0 to 1.101.1, and its \
                 message does not say so with its reason: its type is \"feat\", not build; its \
                 subject does not name 1.101.1; it has no body (\u{a7}2)"
            ),
            "{}",
            text(&said)
        );
        // A raise staged with a rider, no commit of the block yet: the rider
        // is said against HEAD, the message to come not yet.
        git(root, &["reset", "-q", "--hard", "HEAD~1"]);
        laid(root, "rust-toolchain.toml", &pin("1.102.0"));
        laid(root, "docs/a.md", "# A, staged\n");
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  the staged change: changes the pinned release from 1.101.0 to 1.102.0"
            ),
            "{}",
            text(&said)
        );
        // A pin its reader refuses is a change of the pin all the same: its
        // riders are said, and alone it passes here, the deps stage saying
        // why the tree it gates is refused.
        laid(
            root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"stable\"\n",
        );
        let said = judged(root, &[], Some("HEAD"));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  the staged change: changes the pinned release from 1.101.0 to a pin its \
                 reader refuses"
            ),
            "{}",
            text(&said)
        );
        git(root, &["reset", "-q", "docs/a.md"]);
        git(root, &["checkout", "-q", "--", "docs/a.md"]);
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 0, "{}", text(&said));
    }

    /// Verifies: REQ-CI-23. Technique: state-transition -- the pin's file
    /// changed with its release kept, and removed, each with a rider and
    /// alone. Oracle: specification (§2, the coordinator's decision
    /// 2026-12-24: every change of the pin's file is held to the riders
    /// rule; its message only where the release moves).
    #[test]
    fn every_change_of_the_pin_s_file_stands_alone_its_release_kept_or_removed() {
        let directory = repository();
        let root = directory.path();
        laid(root, "rust-toolchain.toml", &pin("1.101.0"));
        laid(root, "docs/a.md", "# A\n");
        commit(
            root,
            "build: pin Rust 1.101.0\n\nThe current stable release.",
        );
        // Every change of the pin's file stands alone: one that keeps its
        // release and adds a component, and one that removes the pin, each
        // with a rider, fail; alone, they pass, a message that names no
        // release among them.
        let component = format!("{}components = [\"clippy\"]\n", pin("1.101.0"));
        laid(root, "rust-toolchain.toml", &component);
        laid(root, "docs/a.md", "# A, beside a component\n");
        commit(root, "feat: the toolchain brings clippy");
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[..2],
            [
                "  FAIL  breaker: changes rust-toolchain.toml and keeps its release, 1.101.0, and \
                 1 path(s) or key(s) a release does not force (\u{a7}2)",
                "        riders:   docs/a.md",
            ]
        );
        git(root, &["reset", "-q", "--hard", "HEAD~1"]);
        laid(root, "rust-toolchain.toml", &component);
        commit(root, "feat: the toolchain brings clippy");
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        git(root, &["rm", "-q", "rust-toolchain.toml"]);
        laid(root, "docs/a.md", "# A, without a pin\n");
        commit(root, "build: no pin");
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  breaker: changes the pinned release from 1.101.0 to none, and 1 path(s)"
            ),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: partition -- the workspace's
    /// manifest added with its rust-version and its lints' levels, and with
    /// another key; the fuzz targets' manifest with its lints, and with
    /// another key. Oracle: specification (§2: of each manifest a raise
    /// changes what `MANIFEST_FORCED` names alone), as Git reads both sides.
    #[test]
    fn a_raise_changes_of_the_manifest_its_rust_version_and_lints_alone() {
        let manifest = |release: &str, more: &str| {
            format!(
                "[workspace.package]\nrust-version = \"{release}\"\n\n\
                 [workspace.lints.clippy]\nall = \"deny\"\n{more}"
            )
        };
        let fuzz = |more: &str| {
            format!(
                "[package]\nname = \"atomos-fuzz\"\n\n\
                 [lints.rust]\nunexpected_cfgs = \"warn\"\n{more}"
            )
        };
        let directory = repository();
        let root = directory.path();
        // The parent has no manifest of the workspace: the one the raise
        // adds holds its keys alone.
        laid(root, "rust-toolchain.toml", &pin("1.100.1"));
        laid(root, "fuzz/Cargo.toml", &fuzz(""));
        commit(
            root,
            "build: pin Rust 1.100.1\n\nThe current stable release.",
        );
        let raise = "build: raise the toolchain to Rust 1.101.0\n\nCurrent stable.";
        laid(root, "rust-toolchain.toml", &pin("1.101.0"));
        laid(
            root,
            "Cargo.toml",
            &manifest("1.101.0", "new_lint = \"allow\"\n"),
        );
        commit(root, raise);
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        laid(
            root,
            "Cargo.toml",
            &manifest("1.101.0", "\n[profile.release]\nlto = false\n"),
        );
        commit(root, raise);
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[1],
            "        riders:   Cargo.toml:profile.release.lto"
        );
        // The fuzz targets' manifest, a workspace of its own: the lint a
        // release brings is allowed there, beside the pin, and nothing else.
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        laid(
            root,
            "Cargo.toml",
            &manifest("1.101.0", "new_lint = \"allow\"\n"),
        );
        laid(root, "fuzz/Cargo.toml", &fuzz("new_lint = \"allow\"\n"));
        commit(root, raise);
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        laid(
            root,
            "fuzz/Cargo.toml",
            &fuzz("\n[dependencies]\nlibfuzzer-sys = \"0.4\"\n"),
        );
        commit(root, raise);
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[1],
            "        riders:   fuzz/Cargo.toml:dependencies.libfuzzer-sys"
        );
    }

    /// Verifies: REQ-CI-23. Technique: partition -- a lock written anew
    /// with its packages as they were, and one with a package moved.
    /// Oracle: specification (§2, §4) as `atomos-cargo` reads a lock: a
    /// raise moves no package, as the raise to 1.100.1 moved three.
    #[test]
    fn a_raise_that_moves_a_package_of_its_lock_fails() {
        let lock = |version: &str| {
            format!(
                "# A comment Cargo writes.\nversion = 4\n\n[[package]]\nname = \"atomos-alpha\"\n\
                 version = \"{version}\"\n"
            )
        };
        let directory = repository();
        let root = directory.path();
        laid(root, "rust-toolchain.toml", &pin("1.100.1"));
        laid(root, "Cargo.lock", &lock("0.1.0"));
        commit(
            root,
            "build: pin Rust 1.100.1\n\nThe current stable release.",
        );
        let raise = "build: raise the toolchain to Rust 1.101.0\n\nCurrent stable.";
        laid(root, "rust-toolchain.toml", &pin("1.101.0"));
        laid(
            root,
            "Cargo.lock",
            &lock("0.1.0").replace("# A comment Cargo writes.\n", ""),
        );
        commit(root, raise);
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        laid(root, "Cargo.lock", &lock("0.2.0"));
        commit(root, raise);
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[1],
            "        repinned: Cargo.lock: -atomos-alpha 0.1.0; Cargo.lock: +atomos-alpha 0.2.0"
        );
        // A lock its reader refuses is said so, never a lock of no package.
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        laid(root, "Cargo.lock", "[[patch]]\n");
        commit(root, raise);
        let said = last(root);
        assert!(
            said.lines[1].starts_with("        repinned: Cargo.lock: unread, line 1"),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: state-transition. Oracle:
    /// specification. §2 for the commit-msg hook: a raise's message judged
    /// against HEAD, or against HEAD's parent for an amended raise, passes;
    /// a rider staged beside it fails against both.
    #[test]
    fn a_raise_s_message_file_is_judged_against_head_or_the_amended_parent() {
        let directory = repository();
        let root = directory.path();
        laid(root, "rust-toolchain.toml", &pin("1.100.1"));
        laid(root, "docs/a.md", "# A\n");
        commit(
            root,
            "build: pin Rust 1.100.1\n\nThe current stable release.",
        );
        let raise = "build: raise the toolchain to Rust 1.101.0\n\nCurrent stable.\n";
        std::fs::write(root.join(".git/MESSAGE"), raise).expect("written");
        let arguments = Messages::File(".git/MESSAGE".into()).words();
        laid(root, "rust-toolchain.toml", &pin("1.101.0"));
        assert_eq!(judged(root, &arguments, None).findings, 0);
        commit(root, raise);
        // Amended: HEAD pins the release already, its parent not.
        laid(root, "Cargo.lock", "version = 4\n");
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        laid(root, "docs/a.md", "# A, a rider\n");
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        std::fs::write(root.join(".git/MESSAGE"), "docs: a rider\n\nWhy.\n").expect("written");
        assert_eq!(judged(root, &arguments, None).findings, 0);
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        std::fs::write(root.join(".git/MESSAGE"), raise).expect("written");
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[1],
            "        riders:   docs/a.md",
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: partition. Oracle: specification
    /// (§9) as Git reads a message: a credit in the closing block is a
    /// trailer outside the vocabulary, one above it naming a model a
    /// mention of AI authorship, a person's above it prose, and a `---` line is no end of a commit's message, below which a
    /// trailer would go unread.
    #[test]
    fn the_trailers_are_git_s_reading_of_the_closing_block() {
        let directory = repository();
        let root = directory.path();
        lay(root, &["de", "fr"]);
        commit(root, "feat: two languages");
        let empty = |message: &str| {
            git(
                root,
                &[
                    "commit",
                    "-q",
                    "--no-verify",
                    "--allow-empty",
                    "-m",
                    message,
                ],
            );
        };
        let range = Messages::Range("HEAD~1..HEAD".to_owned()).words();
        empty("fix: a credit\n\nWhy.\n\nCo-Authored-By: Claude <noreply@example.org>");
        let said = text(&judged(root, &range, None));
        assert!(
            said.contains(
                ": carries a trailer the vocabulary does not hold: Co-Authored-By (\u{a7}9)"
            ),
            "{said}"
        );
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        empty("fix: a credit\n\nWhy.\nCo-Authored-By: Claude <noreply@example.org>\nMore.");
        let said = text(&judged(root, &range, None));
        assert!(
            said.contains(": mentions AI authorship (\u{a7}9, without exception)"),
            "{said}"
        );
        assert!(!said.contains("vocabulary"), "{said}");
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        empty("fix: a quoted patch\n\nAs sent:\nReported-by: Kai\nMore.");
        let said = judged(root, &range, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        lay(root, &["de"]);
        commit(
            root,
            &format!(
                "fix: fr out\n\nIts catalogue is incomplete.\n---\n\n{TRAILER}: atomos-alpha fr"
            ),
        );
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
    }
}
