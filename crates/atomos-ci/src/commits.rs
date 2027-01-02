// SPDX-License-Identifier: Apache-2.0

//! The commit stage (CONTRIBUTING §9 and §2, §7a rule 14, the desktop's
//! rulebook R9.5): every commit message of the scope in Conventional
//! Commits' form, with no invisible formatting character, no trailer outside
//! §9's vocabulary and no mention of AI authorship; every fix naming its
//! fault in the words of `docs/escapes.md`, and an escaped one the entry of
//! the ledger its own change adds, classified alike; every language a
//! commit takes out of an app's `po/LINGUAS` named in its
//! `Languages-Dropped` trailers; the roadmap's ledger of the shares done
//! changed only as a commit's `Roadmap-Done` trailers state it, and never
//! by a block, whose own commits and staged change, on a branch that
//! parts from `develop`, state no share and change no ledger; and every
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
//!   ([`crate::base`]), each against its parent -- never a
//!   commit develop already has, which was judged when it landed; a block
//!   with no commit yet has its staged change, where it has one, judged
//!   against `HEAD` without a message, so that a staged drop of languages
//!   is a finding naming the trailer its commit is to carry, a staged
//!   change of the pin with a rider one naming the rider, and a `LINGUAS`
//!   changed and not staged is a finding of its own: the index is what is
//!   judged, and what will be committed. Of the working tree
//!   it reads only the lists' state, never every file's -- but where no
//!   base is named and the block stands on `develop` itself, whose base
//!   the whole tree's state decides ([`crate::base`]); a gate
//!   names its base.
//!
//! Its work is the commits it judged, which its time is judged for
//! ([`crate::model::Stage::counted`]): a message's file is one, a staged
//! change none.
//!
//! A change Git cannot read fails, and so does a block without a base:
//! the stage never passes what it did not see.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use atomos_conformance::Day;
use atomos_conformance::commits::{
    self as rules, Changed, LedgerChange, ListChange, PinChange, Pinned, Verdict,
};
use atomos_conformance::domains::InCrate;
use atomos_conformance::escapes::LEDGER;
use atomos_conformance::fault_trailers;

use crate::base;
use crate::repository::{self, Error};
use crate::run::Outcome;

/// The apps' language lists, as a pathspec, wherever their crate lies
/// under `crates/`; [`is_list`] says which of the paths it matches are one.
const LISTS: &str = ":(glob)crates/**/po/LINGUAS";

/// The locks a change of the pin may write anew, and whose packages it
/// leaves as they are: the workspace's and the fuzz targets'.
const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// What the stage said: a line each, how many of them are findings, and
/// how many commits it judged -- its work, which its time is judged for
/// ([`crate::model::Stage::counted`]): a message's file is one, a staged
/// change without one none.
#[derive(Debug, Default)]
struct Said {
    lines: Vec<String>,
    findings: usize,
    judged: u64,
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

/// Whose commits a judgement reads: a block's own, since its base, with
/// its staged change, HEAD on a branch that parts from develop -- a
/// lane's work, which states no share done -- or any other: a range
/// named, the message the commit-msg hook hands over, or the commits
/// since the base where HEAD is a commit of develop, as the pipeline's
/// share commit is, which stage 3 judges ([`base::Base::parts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The block's commits since its base, or its staged change, HEAD
    /// parting from develop.
    Block,
    /// A range named, a message's file, or develop's commits since the
    /// base.
    Named,
}

/// The commit stage over the repository at `root`, handed `arguments` --
/// [`Messages::words`]: a message's file, a range, or nothing for the
/// block -- what it found written to `log`, and how the job came out and
/// how many commits it judged; `named` the base the run was
/// given ([`base::VARIABLE`]), none for the repository's own.
#[must_use]
pub fn run(root: &Path, log: File, arguments: &[String], named: Option<&str>) -> (Outcome, u64) {
    let said = judged(root, arguments, named);
    crate::run::written(log, &said.lines);
    let outcome = if said.findings == 0 {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the commit messages",
            said.findings
        ))
    };
    (outcome, said.judged)
}

/// What the stage says of `arguments`, [`Messages::words`], `named` the
/// base `ATOMOS_AFFECTED_BASE` names: a message's file read as it is
/// named, or under `root`, and a finding where it is neither; a range,
/// which Git refuses where it names none; the block.
fn judged(root: &Path, arguments: &[String], named: Option<&str>) -> Said {
    judged_on(root, arguments, named, crate::verdict::today())
}

/// [`judged`] on `today`, the day a message the hook is handed is written.
fn judged_on(root: &Path, arguments: &[String], named: Option<&str>, today: Day) -> Said {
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
            said.judged = 1;
            // The message the hook hands over: its change is the index's
            // from HEAD, or from HEAD's parent where it amends HEAD.
            message_judged(
                root,
                &mut said,
                (&label, Scope::Named),
                &message,
                None,
                ("HEAD", Some("HEAD^")),
                Some(today),
            );
        }
        Messages::Range(range) => {
            if let Some(judged) = commits_of(root, &mut said, &range, Scope::Named) {
                said.note(&format!("{judged} commit(s) of {range} judged"));
            }
        }
        Messages::Block => block(root, &mut said, named),
    }
    said
}

/// What `asked` read of Git, or, where Git could not say, a finding that
/// `what` could not be read.
fn read<T>(said: &mut Said, what: &str, asked: Result<T, Error>) -> Option<T> {
    match asked {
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

/// The block's commits since its base, or its staged change: judged as a
/// block's own where HEAD parts from develop, and as develop's where it
/// is a commit of develop ([`Scope`]); neither where that cannot be said,
/// which fails.
fn block(root: &Path, said: &mut Said, named: Option<&str>) {
    let base = match base::resolved(root, named) {
        Ok(base) => base,
        Err(baseless) => {
            // Without develop, a base named cannot say whose commits they
            // are either ([`base::Baseless::Unscoped`]): for this stage the
            // one remedy is develop fetched, never a base named.
            let remedy = if matches!(baseless, base::Baseless::Undeveloped) {
                base::Baseless::Unscoped.remedy()
            } else {
                baseless.remedy()
            };
            said.fail(
                &format!(
                    "the block has no base to compare with: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&baseless)
                ),
                None,
                &remedy,
            );
            return;
        }
    };
    let scope = match base.parts(root) {
        Ok(true) => Scope::Block,
        Ok(false) => Scope::Named,
        Err(unscoped) => {
            said.fail(
                &format!(
                    "whether the block's commits are its own or develop's cannot be said: {} \
                     (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&unscoped)
                ),
                None,
                &unscoped.remedy(),
            );
            return;
        }
    };
    let Some(range) = base.commits() else {
        said.note("no commits yet");
        return;
    };
    let since = base.commit().unwrap_or("the root").to_owned();
    let Some(judged) = commits_of(root, said, &range, scope) else {
        return;
    };
    if judged > 0 {
        said.note(&format!(
            "{judged} commit(s) of the block, since {since}, judged"
        ));
        return;
    }
    let Some((lists, staged)) = read(said, "the tree's changes", uncommitted(root)) else {
        return;
    };
    // A list of languages changed in the tree and not in the index: its
    // entry's second column says the tree's change.
    for entry in repository::names(&lists) {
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
    if staged.is_empty() {
        said.note(&format!(
            "no commit of the block since {since}, and nothing staged"
        ));
        return;
    }
    let head = revision(root, said, "HEAD");
    change(
        root,
        said,
        ("the staged change", scope),
        (None, ""),
        head.as_deref(),
        None,
        None,
    );
    said.note(
        "no commit of the block yet: its staged change judged against HEAD, without a message",
    );
}

/// What a block with no commit yet changed: the state of the lists of
/// languages in the tree, as `git status` says it of them -- a file not
/// tracked is none of a list's changes -- and the names of the files the
/// index holds otherwise than `HEAD`. Of the tree, only the lists are read,
/// and the index against `HEAD` reads no file: the whole tree's status
/// reads every file's state, 1.9 s of the processor on a tree a build VM
/// was just given (measured 2026-12-26, roadmap M0.440), for no finding of
/// the stage's.
///
/// # Errors
///
/// Git could not say either.
fn uncommitted(root: &Path) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let lists = repository::asked(
        root,
        &[
            "status",
            "--porcelain",
            "-z",
            "--no-renames",
            "--untracked-files=no",
            "--",
            LISTS,
        ],
        None,
    )?;
    let staged = repository::asked(
        root,
        &["diff", "--cached", "--name-only", "-z", "HEAD", "--"],
        None,
    )?;
    Ok((lists, staged))
}

/// Every commit of `range` judged by its message, the languages it drops
/// and its change of the pin, each as a commit of `scope`: how many, or
/// none where Git could not list them, which is a finding -- never a range
/// without commits.
fn commits_of(root: &Path, said: &mut Said, range: &str, scope: Scope) -> Option<usize> {
    // Each commit and its message, in one answer: its hash, its author's
    // day, a line end, its message, a NUL.
    let listed = match repository::asked(root, &["log", "-z", "--format=%H %as%n%B", range], None) {
        Ok(listed) => listed,
        Err(error) => {
            said.fail(
                &format!(
                    "the commits of {range} could not be listed: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&error)
                ),
                None,
                "name a range that exists; for the block's, mend what Git says (git status \
                 says more)",
            );
            return None;
        }
    };
    let commits = repository::names(&listed);
    said.judged = u64::try_from(commits.len()).unwrap_or(u64::MAX);
    for entry in &commits {
        let (head, message) = entry.split_once('\n').unwrap_or((entry, ""));
        let (commit, written) = head.split_once(' ').unwrap_or((head, ""));
        let label = &commit[..commit.len().min(8)];
        let message = trimmed(message);
        message_judged(
            root,
            said,
            (label, scope),
            &message,
            Some(commit),
            (&format!("{commit}^"), None),
            Day::written(written),
        );
    }
    Some(commits.len())
}

/// `message`, said as `label`, judged by its form and its trailers, and
/// with them the change it carries: from the revision `parents.0` names to
/// `after` (none: the index), passing where it is exact against the one
/// `parents.1` names, the parent an amend replaces. The revisions are looked
/// for only once the trailers are read: a message Git cannot read says
/// that alone. Its fault's trailers are asked where the rule binds a commit
/// first written on `written`, its author's day, or today for the hook's
/// message; none where it is not known (`fault_trailers::binds`). A
/// commit of `scope`.
fn message_judged(
    root: &Path,
    said: &mut Said,
    (label, scope): (&str, Scope),
    message: &str,
    after: Option<&str>,
    parents: (&str, Option<&str>),
    written: Option<Day>,
) {
    if let Some(trailers) = trailers_of(root, said, label, message) {
        said.verdicts(label, &rules::judged(message, &trailers));
        if fault_trailers::binds(written) {
            said.verdicts(label, &fault_trailers::faulted(message, &trailers));
        }
        let before = revision(root, said, parents.0);
        let amended = parents.1.and_then(|amended| revision(root, said, amended));
        change(
            root,
            said,
            (label, scope),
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

/// A change judged: the languages it drops and the roadmap's ledger it
/// writes against what its message's `trailers` name and state, and its
/// change of the pinned release against its
/// `message` -- none for a change staged without one; `before` against
/// `after`, a commit, or the index where it is none; passed where it is
/// exact against `amended` too, the change of a commit of `scope`. Nothing
/// where there is no `before`: a root commit changes nothing.
fn change(
    root: &Path,
    said: &mut Said,
    (label, scope): (&str, Scope),
    (message, trailers): (Option<&str>, &str),
    before: Option<&str>,
    after: Option<&str>,
    amended: Option<&str>,
) {
    let Some(before) = before else { return };
    let verdicts = match verdicts_of(root, (message, trailers), scope, before, after) {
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
        && verdicts_of(root, (message, trailers), scope, amended, after)
            .is_ok_and(|verdicts| verdicts.is_empty())
    {
        return;
    }
    said.verdicts(label, &verdicts);
}

/// Every verdict on the change `before` against `after`, a commit, or the
/// index where it is none ([`change`]): the languages it drops, the
/// roadmap's ledger of the shares done against the shares its message
/// states, the entry of the escape ledger its message's `Escape` names, and
/// its change of the pinned release. A block's own commit, or its staged
/// change ([`Scope::Block`]), states no share and writes no ledger
/// ([`rules::in_block`]); any other commit -- develop's, the pipeline's
/// share commit among them -- writes the ledger as its statements say
/// ([`rules::landed`]).
///
/// # Errors
///
/// Git could not compare them, or read a list, the ledger or a pin.
fn verdicts_of(
    root: &Path,
    (message, trailers): (Option<&str>, &str),
    scope: Scope,
    before: &str,
    after: Option<&str>,
) -> Result<Vec<Verdict>, Error> {
    let changed = changed(root, before, after)?;
    let mut verdicts = rules::dropped(&changes(root, &changed, before, after)?, trailers);
    // The roadmap's ledger is read only where the change names it or the
    // message states shares: a share done is the landing's statement.
    let ledger = rules::ROADMAP_LEDGER;
    if changed.iter().any(|path| path.path == ledger) || rules::states_shares(trailers) {
        let side = |commit: Option<&str>| -> Result<Option<String>, Error> {
            Ok(if tracked(root, commit, ledger)? {
                Some(text_at(root, commit, ledger)?)
            } else {
                None
            })
        };
        let change = LedgerChange {
            before: side(Some(before))?,
            after: side(after)?,
        };
        verdicts.extend(match scope {
            Scope::Block => rules::in_block(&change, trailers),
            Scope::Named => rules::landed(&change, message.map(|_| trailers)),
        });
    }
    // The ledger is read only for a message whose trailers name an escape,
    // on both sides of the change: its entry is the change's own.
    if message.is_some() && fault_trailers::names_escape(trailers) {
        verdicts.extend(fault_trailers::escaped(
            trailers,
            &text_at(root, Some(before), LEDGER)?,
            &text_at(root, after, LEDGER)?,
        ));
    }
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
    let mut keys = Vec::new();
    for (manifest, _) in rules::MANIFEST_FORCED
        .iter()
        .filter(|(manifest, _)| changed.iter().any(|path| path.path == *manifest))
    {
        let (was, is) = (
            text_at(root, Some(before), manifest)?,
            text_at(root, after, manifest)?,
        );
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
/// checksum, as `atomos-cargo-workspace` reads a lock --, or why a lock could not be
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
) -> Result<Result<BTreeMap<String, String>, atomos_cargo::lock::Malformed>, Error> {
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
/// `after`, a commit, or the index where it is none: Git asked a fixed
/// few times whatever the number of lists -- which crates remain, and
/// each side's lists, read in one batch -- since a change that touches
/// every app's list (a generated mark renamed) would otherwise start Git
/// five times a list, more than the commit stage's whole time.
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
    let lists: Vec<(&String, InCrate<'_>)> = changed
        .iter()
        .filter_map(|path| Some((&path.path, list_of(&path.path)?)))
        .collect();
    if lists.is_empty() {
        return Ok(Vec::new());
    }
    let manifests: Vec<String> = lists
        .iter()
        .map(|(_, krate)| format!("{}/Cargo.toml", krate.directory))
        .collect();
    let paths: Vec<&str> = lists.iter().map(|(path, _)| path.as_str()).collect();
    let remaining = tracked_of(
        root,
        after,
        &manifests.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let mut was = listed_of(root, Some(before), &paths)?;
    let mut is = listed_of(root, after, &paths)?;
    Ok(lists
        .into_iter()
        .zip(manifests)
        .map(|((path, krate), manifest)| ListChange {
            before: was.remove(path).unwrap_or_default(),
            after: is.remove(path).unwrap_or_default(),
            path: path.clone(),
            app: krate.folder.to_owned(),
            app_remains: remaining.contains(&manifest),
        })
        .collect())
}

/// Which of `paths` are tracked at `commit`, or in the index where there
/// is none, asked of Git once.
///
/// # Errors
///
/// Git could not say.
fn tracked_of(
    root: &Path,
    commit: Option<&str>,
    paths: &[&str],
) -> Result<std::collections::BTreeSet<String>, Error> {
    let asking: Vec<&str> = match commit {
        Some(commit) => vec![
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            "--name-only",
            commit,
            "--",
        ],
        None => vec!["--literal-pathspecs", "ls-files", "-z", "--cached", "--"],
    };
    let said = repository::asked(root, &[asking.as_slice(), paths].concat(), None)?;
    Ok(repository::names(&said).into_iter().collect())
}

/// The languages each of the lists at `paths` names at `commit`, or in
/// the index where there is none, by its path; a list that is not there
/// names none and is left out. Git is asked twice: which are there, then
/// every one of them in one batch (none where none is there).
///
/// # Errors
///
/// Git could not say.
fn listed_of(
    root: &Path,
    commit: Option<&str>,
    paths: &[&str],
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let there: Vec<String> = tracked_of(root, commit, paths)?.into_iter().collect();
    let objects: Vec<u8> = there
        .iter()
        .flat_map(|path| [commit.unwrap_or_default(), ":", path, "\n"])
        .flat_map(str::bytes)
        .collect();
    let said = repository::asked(root, &["cat-file", "--batch"], Some(objects))?;
    Ok(there
        .into_iter()
        .zip(blobs(&said)?)
        .map(|(path, text)| (path, rules::languages(&text)))
        .collect())
}

/// The texts of what `git cat-file --batch` answered, in its order: each a
/// line `<object> blob <size>`, then that many bytes and a line end.
///
/// # Errors
///
/// A line that names no blob -- `<name> missing`, an object gone as from a
/// damaged clone -- is Git's refusal of that object.
fn blobs(answer: &[u8]) -> Result<Vec<String>, Error> {
    let mut texts = Vec::new();
    let mut rest = answer;
    while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
        let (header, after) = rest.split_at(end);
        let header = String::from_utf8_lossy(header);
        let mut words = header.split(' ').skip(1);
        let (Some("blob"), Some(Ok(size))) = (words.next(), words.next().map(str::parse::<usize>))
        else {
            return Err(Error::Refused {
                asked: "git cat-file --batch".to_owned(),
                said: header.into_owned(),
            });
        };
        let body = after.get(1..=size).unwrap_or_default();
        texts.push(String::from_utf8_lossy(body).into_owned());
        rest = after.get(size + 2..).unwrap_or_default();
    }
    Ok(texts)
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

/// The text of the file at `path` at `commit`, or in the index where there
/// is none; empty where it is not there.
///
/// # Errors
///
/// Git could not read it.
fn text_at(root: &Path, commit: Option<&str>, path: &str) -> Result<String, Error> {
    if !tracked(root, commit, path)? {
        return Ok(String::new());
    }
    let object = format!("{}:{path}", commit.unwrap_or_default());
    let text = repository::asked(root, &["cat-file", "blob", &object], None)?;
    Ok(String::from_utf8_lossy(&text).into_owned())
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

/// A message as the shell's `$(...)` read it: its trailing line ends
/// gone.
fn trimmed(message: &str) -> String {
    message.trim_end_matches('\n').to_owned()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Day, Messages, Said, Scope, change, judged, judged_on, run, trailers_of};
    use crate::run::Outcome;

    /// The trailer that names the languages a commit drops.
    const TRAILER: &str = "Languages-Dropped";

    /// The trailers of a fault a fix carries, found where it should be.
    const FAULT: &str = "Fault-type: build, incorrect\nTrigger: normal-mode\n\
                         Impact: maintainability\nFault-class: integration\nFound-by: review\n\
                         Should-find: review";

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
        atomos_testkit::repository::made(directory.path(), &[]);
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
        written(root, message, WRITTEN);
    }

    /// The day the tests' commits are first written: one the rule of a
    /// fix's trailers binds (`fault_trailers::SINCE`).
    const WRITTEN: &str = "2027-01-04T12:00:00+00:00";

    /// The index committed with `message`, first written at `date`.
    fn written(root: &Path, message: &str, date: &str) {
        git(
            root,
            &["commit", "-q", "--no-verify", "--date", date, "-m", message],
        );
    }

    /// The last commit's message.
    fn message(root: &Path) -> String {
        git(root, &["log", "-1", "--format=%B"])
    }

    /// What [`change`] says of the last commit against its parent, its
    /// trailers as Git reads them, a commit of a range named.
    fn last(root: &Path) -> Said {
        last_of(root, Scope::Named)
    }

    /// What [`change`] says of the last commit against its parent, its
    /// trailers as Git reads them, as a commit of `scope`.
    fn last_of(root: &Path, scope: Scope) -> Said {
        let mut said = Said::default();
        let message = message(root);
        let trailers = trailers_of(root, &mut said, "breaker", &message).expect("read");
        change(
            root,
            &mut said,
            ("breaker", scope),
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

    /// The roadmap's ledger of the shares done holding `text`, staged.
    fn roadmap_ledger(root: &Path, text: &str) {
        let path = root.join(atomos_conformance::commits::ROADMAP_LEDGER);
        std::fs::create_dir_all(path.parent().expect("the ledger's directory")).expect("made");
        std::fs::write(path, text).expect("written");
        git(root, &["add", "-A"]);
    }

    /// Verifies: REQ-CI-6096. Technique: state-transition. Oracle:
    /// specification (\u{a7}9, the roadmap's ledger) -- a share done is the
    /// landing's statement.
    ///
    /// The ledger brought in stating nothing passes; a landing that states
    /// its row and writes the ledger so passes; one that writes a share it
    /// does not state fails; a staged change of the ledger on develop,
    /// judged against HEAD without a message, states nothing and fails.
    #[test]
    fn the_ledger_changes_only_by_a_landing_s_statements() {
        let directory = repository();
        let root = directory.path();
        // A history before the ledger, which the ledger's commit is judged
        // against.
        std::fs::write(root.join("README.md"), "# A\n").expect("written");
        git(root, &["add", "-A"]);
        commit(root, "docs: a start");
        roadmap_ledger(root, "# Shares.\nM1.2\t40\n");
        commit(
            root,
            "docs: the roadmap's ledger of the shares done\n\nWhy.\n",
        );
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        roadmap_ledger(root, "# Shares.\nM1.2\t90\n");
        commit(
            root,
            "feat: the rest of M1.2\n\nWhy.\n\nRoadmap-Done: M1.2 90\n",
        );
        assert_eq!(last(root).findings, 0, "{}", text(&last(root)));
        roadmap_ledger(root, "# Shares.\nM1.2\t100\n");
        commit(root, "feat: M1.2 proven\n\nWhy.\n");
        let said = last(root);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  breaker: writes docs/planning/roadmap/done.tsv otherwise than its \
                 Roadmap-Done trailers state"
            ),
            "{}",
            text(&said)
        );
        roadmap_ledger(root, "# Shares.\nM1.2\t95\n");
        let said = judged(root, &[], Some("HEAD"));
        assert!(
            said.lines.iter().any(|line| line.starts_with(
                "  FAIL  the staged change: changes docs/planning/roadmap/done.tsv, the ledger \
                 of the shares done, unstated"
            )),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-6096. Technique: state-transition. Oracle:
    /// specification (\u{a7}9, the roadmap's ledger; roadmapsplit-review
    /// finding 1, its recommended option (a)) -- a block's own commits
    /// state no share and write no ledger; the pipeline's share commit on
    /// develop does.
    ///
    /// develop with the ledger; a block that commits a share it states and
    /// writes exactly so: judged as the block's, with no base named or the
    /// base a gate names, the trailer and the ledger's change fail; the
    /// same commit judged as a range named passes; a block's commit that
    /// keeps the ledger passes, and its staged change of the ledger, the
    /// base named HEAD, fails as a block's; develop gone, a base named
    /// fails, whose commits they are unknown.
    #[test]
    fn a_block_s_own_commit_that_sets_a_share_fails_and_the_landing_s_passes() {
        let directory = repository();
        let root = directory.path();
        roadmap_ledger(root, "# Shares.\nM1.2\t40\n");
        commit(root, "docs: the ledger\n\nWhy.\n");
        git(root, &["checkout", "-q", "-b", "block"]);
        roadmap_ledger(root, "# Shares.\nM1.2\t100\n");
        commit(
            root,
            "feat: the rest of M1.2\n\nWhy.\n\nRoadmap-Done: M1.2 100\n",
        );
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 2, "{}", text(&said));
        assert!(
            text(&said).contains(
                ": states a share done in a block's own commit, \"Roadmap-Done: M1.2 100\""
            ),
            "{}",
            text(&said)
        );
        assert!(
            text(&said).contains(
                ": changes docs/planning/roadmap/done.tsv, the ledger of the shares done, in a \
                 block's own commit"
            ),
            "{}",
            text(&said)
        );
        let said = judged(root, &[], Some("develop"));
        assert_eq!(said.findings, 2, "{}", text(&said));
        let said = judged(
            root,
            &[Messages::RANGE.to_owned(), "HEAD~1..HEAD".to_owned()],
            None,
        );
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert_eq!(last_of(root, Scope::Block).findings, 2);
        git(root, &["reset", "-q", "--hard", "HEAD~1"]);
        std::fs::write(root.join("README.md"), "# A\n").expect("written");
        git(root, &["add", "-A"]);
        commit(root, "docs: a page\n\nWhy.\n");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        roadmap_ledger(root, "# Shares.\nM1.2\t100\n");
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines.iter().any(|line| line.starts_with(
                "  FAIL  the staged change: changes docs/planning/roadmap/done.tsv, the ledger \
                 of the shares done, in a block's own commit"
            )),
            "{}",
            text(&said)
        );
        // develop gone: a base named cannot say whose commits they are,
        // and the stage fails rather than judge them as develop's
        // (roadmapsplit-interdiff2 finding 1, its recommended option (a)).
        git(root, &["reset", "-q", "--hard"]);
        git(root, &["branch", "-q", "-D", "develop"]);
        let said = judged(root, &[], Some("HEAD~1"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  whether the block's commits are its own or develop's cannot be said: \
                 ATOMOS_AFFECTED_BASE names the base, and the repository has no branch develop"
            ),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-6096, REQ-CI-654. Technique: state-transition.
    /// Oracle: specification (\u{a7}9, the roadmap's ledger;
    /// roadmapsplit-interdiff1 finding 1, its recommended option (a)) --
    /// the pipeline's share commit on develop, judged with no arguments as
    /// the release tier judges it, is develop's commit and writes the
    /// ledger as it states.
    ///
    /// develop with the ledger, then the share commit on develop itself:
    /// no base named (HEAD's parent) and the base stage 3 names (the last
    /// release, the commit before) pass; the same commit stating no share
    /// fails as a ledger its trailers do not state, never as a block's.
    #[test]
    fn the_pipeline_s_share_commit_on_develop_passes_with_no_arguments() {
        let directory = repository();
        let root = directory.path();
        roadmap_ledger(root, "# Shares.\nM1.2\t40\n");
        commit(root, "docs: the ledger\n\nWhy.\n");
        let released = git(root, &["rev-parse", "HEAD"]);
        roadmap_ledger(root, "# Shares.\nM1.2\t60\n");
        commit(
            root,
            "docs: M1.2 is 60 per cent done\n\nWhy.\n\nRoadmap-Done: M1.2 60\n",
        );
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        let said = judged(root, &[], Some(&released));
        assert_eq!(said.findings, 0, "{}", text(&said));
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        commit(root, "docs: M1.2\n\nWhy.\n");
        let said = judged(root, &[], Some(&released));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            text(&said).contains(
                ": writes docs/planning/roadmap/done.tsv otherwise than its Roadmap-Done \
                 trailers state"
            ),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-23. Technique: state-transition. Oracle: specification.
    /// R9.5 for the commit-msg hook: a message judged against HEAD, or against
    /// HEAD's parent for an amended commit, passes; a staged drop it does not
    /// name fails (the legacy's `breaker_languages_staged`).
    #[test]
    fn a_message_s_file_is_judged_against_head_or_the_amended_parent() {
        let directory = repository();
        let root = directory.path();
        let named = format!("fix: it out\n\n{TRAILER}: atomos-alpha it\n{FAULT}\n");
        std::fs::write(root.join("MESSAGE"), &named).expect("written");
        let arguments = Messages::File("MESSAGE".into()).words();
        // No commit yet: the message alone is judged, one commit's work.
        let alone = judged(root, &arguments, None);
        assert_eq!((alone.findings, alone.judged), (0, 1));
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
        assert_eq!(said.judged, 1);
        lay(root, &["de", "fr", "it"]);
        commit(root, "Added it");
        lay(root, &["de", "fr", "it", "nl"]);
        commit(root, "feat: nl in");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(said.lines[0].ends_with(": subject is not a Conventional Commit (\u{a7}9)"));
        // Its work, which its time is judged for: each commit it judged.
        assert_eq!(said.judged, 3);
        // A range named: each of its commits.
        let said = judged(
            root,
            &Messages::Range("HEAD~1..HEAD".to_owned()).words(),
            None,
        );
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert_eq!(said.lines, ["        1 commit(s) of HEAD~1..HEAD judged"]);
        assert_eq!(said.judged, 1);
        let said = judged(
            root,
            &Messages::Range("nowhere..HEAD".to_owned()).words(),
            None,
        );
        assert!(
            said.lines[0].starts_with("  FAIL  the commits of nowhere..HEAD could not be listed")
        );
        // No develop and no base named: no base, never the last commit
        // alone, which is right; and the one remedy that mends it here,
        // develop fetched -- a base named would not say whose commits they
        // are (roadmapsplit-interdiff3 finding 1).
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[0],
            "  FAIL  the block has no base to compare with: ATOMOS_AFFECTED_BASE is not set, and \
             the repository has no branch develop to part from (\u{a7}9, \u{a7}10)"
        );
        assert_eq!(
            said.lines[1],
            "        \u{2192} make develop a branch of the repository: git fetch <remote> \
             develop:develop"
        );
        // The base given, and still no develop: whether the commits are the
        // block's own or develop's cannot be said, and the stage fails
        // rather than judge them as either (roadmapsplit-interdiff2 finding
        // 1, its recommended option (a)).
        let said = judged(root, &[], Some("elsewhere"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  whether the block's commits are its own or develop's cannot be said"
            ),
            "{}",
            text(&said)
        );
        assert!(said.lines[1].contains("git fetch <remote> develop:develop"));
        // The base given, develop back: the block's three commits, the
        // wrong one found.
        git(root, &["branch", "-q", "-m", "elsewhere", "develop"]);
        let said = judged(root, &[], Some("develop"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            text(&said).contains("3 commit(s) of the block, since "),
            "{}",
            text(&said)
        );
        // A develop that shares no history with HEAD: no base, and there a
        // base named mends it -- develop says the block's commits are its
        // own -- so the remedy names the variable.
        git(root, &["branch", "-q", "-m", "develop", "before"]);
        git(root, &["checkout", "-q", "--orphan", "develop"]);
        commit(root, "docs: elsewhere\n\nWhy.\n");
        git(root, &["checkout", "-q", "block"]);
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  the block has no base to compare with: ATOMOS_AFFECTED_BASE is not set, \
                 and HEAD shares no history with develop"
            ),
            "{}",
            text(&said)
        );
        assert!(
            said.lines[1].contains("name in ATOMOS_AFFECTED_BASE the commit the change begins at"),
            "{}",
            text(&said)
        );
        let said = judged(root, &[], Some("before"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            text(&said).contains("3 commit(s) of the block, since "),
            "{}",
            text(&said)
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
            said.lines[0].ends_with(", and nothing staged"),
            "{}",
            text(&said)
        );
        assert_eq!(said.judged, 0);
        // Of the tree only the lists are read: a file of another changed and
        // one not tracked, nothing staged, is nothing to judge; staged, it
        // is the staged change, judged.
        std::fs::write(root.join("crates/atomos-alpha/Cargo.toml"), "[package]\n")
            .expect("written");
        std::fs::write(root.join("README"), "new\n").expect("written");
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert!(
            said.lines[0].ends_with(", and nothing staged"),
            "{}",
            text(&said)
        );
        git(root, &["add", "crates/atomos-alpha/Cargo.toml"]);
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert_eq!(
            said.lines,
            [
                "        no commit of the block yet: its staged change judged against HEAD, \
                 without a message"
            ]
        );
        assert_eq!(said.judged, 0);
        // A list changed and not staged beside a staged change elsewhere:
        // found all the same.
        std::fs::write(root.join("crates/atomos-alpha/po/LINGUAS"), "de\n").expect("written");
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  crates/atomos-alpha/po/LINGUAS: a change to it is not staged"
            ),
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
            (Outcome::Passed, 0)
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
            said.lines[0].starts_with(
                "  FAIL  the block has no base to compare with: Git could not say where the \
                 change begins: "
            ),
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
            (
                Outcome::Failed("1 finding(s) of the commit messages".to_owned()),
                0
            )
        );
        // A base that names no commit: no base.
        let said = judged(root, &[], Some("nowhere"));
        assert_eq!(
            said.lines[0],
            "  FAIL  the block has no base to compare with: ATOMOS_AFFECTED_BASE names nowhere, \
             which is no commit of the repository (\u{a7}9, \u{a7}10)",
            "{}",
            text(&said)
        );
        // A history Git cannot list once the base is found: a replacement
        // of HEAD that names nothing, which the base, read as its commits
        // are written, passes by.
        let head = git(root, &["rev-parse", "HEAD"]);
        let replaced = root.join(format!(".git/refs/replace/{head}"));
        std::fs::create_dir_all(root.join(".git/refs/replace")).expect("made");
        std::fs::write(&replaced, "1111111111111111111111111111111111111111\n").expect("written");
        let said = judged(root, &[], Some("HEAD"));
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(&format!(
                "  FAIL  the commits of {head}..HEAD could not be listed: "
            )),
            "{}",
            text(&said)
        );
        std::fs::remove_file(&replaced).expect("removed");
        // A message's file whose HEAD cannot be looked for: its commit's
        // object corrupt, which Git says rather than name no commit.
        let message = root.join("message");
        std::fs::write(&message, "feat: a message\n").expect("written");
        let object = root.join(format!(".git/objects/{}/{}", &head[..2], &head[2..]));
        let kept = std::fs::read(&object).expect("read");
        std::fs::remove_file(&object).expect("removed");
        std::fs::write(&object, "not an object").expect("written");
        let said = judged(root, &Messages::File(message.clone()).words(), None);
        assert!(
            said.lines
                .iter()
                .any(|line| line.starts_with("  FAIL  HEAD could not be looked for: ")),
            "{}",
            text(&said)
        );
        std::fs::remove_file(&object).expect("removed");
        std::fs::write(&object, kept).expect("written");
        // A repository Git cannot read is no repository without commits:
        // its configuration broken, which Git refuses rather than look for
        // another repository above it.
        std::fs::write(root.join(".git/config"), "[core\n").expect("written");
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].starts_with(
                "  FAIL  the block has no base to compare with: Git could not say where the \
                 change begins: "
            ),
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
    /// Oracle: specification (§2, §4) as `atomos-cargo-workspace` reads a lock: a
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
        empty("docs: a credit\n\nWhy.\n\nCo-Authored-By: Claude <noreply@example.org>");
        let said = text(&judged(root, &range, None));
        assert!(
            said.contains(
                ": carries a trailer the vocabulary does not hold: Co-Authored-By (\u{a7}9)"
            ),
            "{said}"
        );
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        empty("docs: a credit\n\nWhy.\nCo-Authored-By: Claude <noreply@example.org>\nMore.");
        let said = text(&judged(root, &range, None));
        assert!(
            said.contains(": mentions AI authorship (\u{a7}9, without exception)"),
            "{said}"
        );
        assert!(!said.contains("vocabulary"), "{said}");
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        empty("docs: a quoted patch\n\nAs sent:\nReported-by: Kai\nMore.");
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

    /// The escape ledger's entries' table of `rows`, each an entry's cells
    /// after its id: one found by chance after the landing that a unit test
    /// should have found.
    fn ledger(ids: &[&str]) -> String {
        let mut text = format!(
            "## The entries\n\n| {} |\n|{}\n",
            atomos_conformance::escapes::ENTRIES.join(" | "),
            " --- |".repeat(atomos_conformance::escapes::ENTRIES.len())
        );
        text.extend(ids.iter().map(|id| {
            format!(
                "| {id} | a | b | c | timing, incorrect | workload | reliability | race | \
                 chance-red | unit | major: REQ-CI-1 | seen in 0123456789ab; mended by M0.1 | \
                 flaky | d | added: flakes by M0.1; red: `t` on 0123456789ab |\n"
            )
        }));
        text
    }

    /// Verifies: REQ-CI-6123. Technique: boundary -- a fix without its
    /// trailers first written the day before the rule's first, then on its
    /// first, each moved onto the tip as a train lays it, its author's day
    /// kept. Oracle: specification (a rule binds what is written after it).
    #[test]
    fn a_fix_written_before_the_rule_is_judged_by_the_rules_it_was_written_under() {
        let directory = repository();
        let root = directory.path();
        laid(root, "README", "a\n");
        commit(root, "docs: the base");
        let range = Messages::Range("HEAD~1..HEAD".to_owned()).words();
        laid(root, "a.rs", "fn a() {}\n");
        written(root, "fix: a\n\nWhy.\n", "2026-12-31T23:00:00+00:00");
        let before = judged(root, &range, None);
        assert_eq!(before.findings, 0, "{}", text(&before));
        laid(root, "b.rs", "fn b() {}\n");
        written(root, "fix: b\n\nWhy.\n", "2027-01-01T00:00:00+00:00");
        let after = judged(root, &range, None);
        assert_eq!(after.findings, 1, "{}", text(&after));
        assert!(
            text(&after).contains("these are missing: Fault-type"),
            "{}",
            text(&after)
        );
    }

    /// Verifies: REQ-CI-6123. Technique: boundary -- the hook handed a fix
    /// without its trailers the day before the rule's first, then on its
    /// first. Oracle: specification (a rule binds what is written after it;
    /// the hook's message is written today).
    #[test]
    fn the_hook_asks_a_fix_for_its_trailers_from_the_rule_s_first_day() {
        let directory = repository();
        let root = directory.path();
        std::fs::write(root.join("MESSAGE"), "fix: a\n\nWhy.\n").expect("written");
        let arguments = Messages::File("MESSAGE".into()).words();
        let day = |text| Day::written(text).expect("a day");
        let before = judged_on(root, &arguments, None, day("2026-12-31"));
        assert_eq!(before.findings, 0, "{}", text(&before));
        let after = judged_on(root, &arguments, None, day("2027-01-01"));
        assert_eq!(after.findings, 1, "{}", text(&after));
        assert!(
            text(&after).contains("these are missing: Fault-type"),
            "{}",
            text(&after)
        );
    }

    /// The trailers of a fault found by chance after the landing that a
    /// unit test should have found.
    const ESCAPED: &str = "Fault-type: timing, incorrect\nTrigger: workload\nImpact: reliability\n\
                           Fault-class: race\nFound-by: chance-red\nShould-find: unit";

    /// Verifies: REQ-CI-6123, REQ-CI-6124. Technique: state-transition --
    /// a fix found where it should be; one that escaped, its entry added in
    /// its own commit; one whose entry an earlier commit added; one whose
    /// entry is missing; a fix without its trailers. Oracle: specification
    /// (§7a rule 14), as Git reads each commit's change.
    #[test]
    fn an_escaped_fix_adds_its_entry_to_the_ledger_in_its_own_commit() {
        let directory = repository();
        let root = directory.path();
        laid(root, "docs/escapes.md", &ledger(&["ESC-1"]));
        commit(root, "docs: the ledger");
        let range = Messages::Range("HEAD~1..HEAD".to_owned()).words();
        // Found where it should be: no entry, no Escape.
        laid(root, "a.rs", "fn a() {}\n");
        commit(root, &format!("fix: a\n\nWhy.\n\n{FAULT}\n"));
        assert_eq!(
            judged(root, &range, None).findings,
            0,
            "{}",
            text(&judged(root, &range, None))
        );
        // Escaped: its entry added beside the mend.
        laid(root, "a.rs", "fn a() -> u8 { 1 }\n");
        laid(root, "docs/escapes.md", &ledger(&["ESC-1", "ESC-2"]));
        commit(
            root,
            &format!("fix: b\n\nWhy.\n\n{ESCAPED}\nEscape: ESC-2\n"),
        );
        let said = judged(root, &range, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        // Its entry the ledger held before: refused.
        laid(root, "a.rs", "fn a() -> u8 { 2 }\n");
        commit(
            root,
            &format!("fix: c\n\nWhy.\n\n{ESCAPED}\nEscape: ESC-2\n"),
        );
        let said = judged(root, &range, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].ends_with(
                ": names Escape: ESC-2, an entry docs/escapes.md held before it: an escape's \
                 entry is added by the fix that mends it (\u{a7}7a rule 14)"
            ),
            "{}",
            text(&said)
        );
        // Its entry nowhere: refused; and so is a fix that escaped and names
        // no Escape, and one without its trailers.
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        commit(
            root,
            &format!("fix: c\n\nWhy.\n\n{ESCAPED}\nEscape: ESC-3\n"),
        );
        let said = judged(root, &range, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].ends_with(
                ": names Escape: ESC-3, which docs/escapes.md does not hold after it (\u{a7}7a rule \
                 14)"
            ),
            "{}",
            text(&said)
        );
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        commit(root, &format!("fix: c\n\nWhy.\n\n{ESCAPED}\n"));
        let said = judged(root, &range, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].contains("the fault escaped, and the fix names no Escape"),
            "{}",
            text(&said)
        );
        git(root, &["reset", "-q", "--soft", "HEAD~1"]);
        commit(root, "fix: c\n\nWhy.\n");
        let said = judged(root, &range, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0]
                .contains(": a fix names its fault in its trailers, and these are missing"),
            "{}",
            text(&said)
        );
    }

    /// Verifies: REQ-CI-6124. Technique: state-transition -- the message
    /// the hook hands over with the entry staged, and with it not staged.
    /// Oracle: specification (§7a rule 14): the index is what is judged.
    #[test]
    fn a_message_s_file_names_the_entry_staged_beside_it() {
        let directory = repository();
        let root = directory.path();
        laid(root, "docs/escapes.md", &ledger(&["ESC-1"]));
        commit(root, "docs: the ledger");
        std::fs::write(
            root.join(".git/MESSAGE"),
            format!("fix: b\n\nWhy.\n\n{ESCAPED}\nEscape: ESC-2\n"),
        )
        .expect("written");
        let arguments = Messages::File(".git/MESSAGE".into()).words();
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].contains("names Escape: ESC-2, which docs/escapes.md does not hold"),
            "{}",
            text(&said)
        );
        laid(root, "docs/escapes.md", &ledger(&["ESC-1", "ESC-2"]));
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        // Committed, the same message judged again, as the hook judges an
        // amend: HEAD holds the entry already, its parent did not.
        commit(
            root,
            &format!("fix: b\n\nWhy.\n\n{ESCAPED}\nEscape: ESC-2\n"),
        );
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        // The hook cannot tell an amend from a new commit, so a new fix
        // naming the entry its parent added passes it there; the stage,
        // which judges each commit against its own parent, refuses it.
        laid(root, "a.rs", "fn a() {}\n");
        let said = judged(root, &arguments, None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        commit(
            root,
            &format!("fix: c\n\nWhy.\n\n{ESCAPED}\nEscape: ESC-2\n"),
        );
        let said = judged(root, &Messages::Range("HEAD~1..HEAD".into()).words(), None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert!(
            said.lines[0].contains("an entry docs/escapes.md held before it"),
            "{}",
            text(&said)
        );
    }
}
