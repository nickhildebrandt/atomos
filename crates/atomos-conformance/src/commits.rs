// SPDX-License-Identifier: Apache-2.0

//! §9, §2 and the desktop's rulebook, R9.5: what the `commit` stage says of
//! a commit -- of its message, of the languages its change takes out of an
//! app's `po/LINGUAS` against those its `Languages-Dropped` trailers name,
//! and of a change of the release `rust-toolchain.toml` pins.
//!
//! A message is a Conventional Commit: its subject `<type>(<scope>)!:
//! <subject>`, its type one of `feat`, `fix`, `docs`, `style`, `refactor`,
//! `perf`, `test`, `build`, `ci`, `chore` and `revert`, no longer than 72
//! characters, and the line after it blank, or git joins the two into one
//! subject. It carries no invisible formatting character (Unicode's
//! General Category Cf -- a zero-width space, a direction mark), whose line
//! git shows as something other than it stores.
//!
//! **Its trailers are a closed vocabulary** (§9; class P): every trailer of
//! its closing block, as git reads the block (`git interpret-trailers
//! --parse --no-divider`, which the driver asks), is one of [`TRAILERS`],
//! spelled as there -- so a trailer that credits anyone, a model's or a
//! person's, fails because the list holds none, whatever it names: a
//! commit's author is git's author field. What no list can hold stays a
//! search: a mention of AI authorship anywhere in the message -- "made with"
//! a model, "AI-generated", the robot's face, and a line of a credit's form
//! (`Co-Authored-By:`, `Signed-off-by:`) naming a model or its company, the
//! port's expression over trailers -- fails, without exception (§9). A
//! credit of a person in the prose, a `Reported-by:` quoted from a patch,
//! is prose.
//!
//! **A fix names its fault** (§9; §7a rule 14; class P): its trailers
//! are [`crate::fault_trailers`]' to judge, and their keys are among [`TRAILERS`].
//!
//! **A change of the pinned release is a commit of its own** (§2; class
//! P): a commit whose `rust-toolchain.toml` pins another release than its
//! parent's changes beside it only what a release forces ([`FORCED`], and
//! a Rust source changed in place: a lint the release brings, fixed where
//! it fires), its type is `build`, its subject names the release, and its
//! body says why ([`raised`]).
//!
//! **A row's share done is the landing's** (§9; the roadmap's ledger,
//! [`atomos_roadmap::done`]; class P): the ledger of the shares done,
//! `docs/planning/roadmap/done.tsv`, changes only in a commit that states
//! the shares it lands, one `Roadmap-Done` trailer per row --
//! `Roadmap-Done: M22.5 60` -- and then exactly as those statements write
//! it ([`landed`]); a block's staged change of it, which no message states,
//! is refused, the commit that brings the ledger into the tree alone stating
//! nothing. So a lane never sets a share: it says in its report how far its
//! row came, and the commit that lands the block states it.
//!
//! A change that takes languages out of an app's list names exactly those
//! in its message's closing trailer block, one trailer per app (R9.5):
//!
//! ```text
//! Languages-Dropped: atomos-calculator ab af am
//! ```
//!
//! An app removed whole, its crate with its list, drops nothing.
//!
//! Everything here is pure: the CI's driver asks git for the commits, their
//! messages, the lists before and after, whether an app's crate remains,
//! the paths a change names, the release each side pins, as
//! `atomos-toolchain-file` reads it, and the trailers `git
//! interpret-trailers --parse --no-divider` reads, and prefixes each
//! verdict with its commit's label -- a short hash, or the message file's
//! name; a byte of a message that is no UTF-8 the driver reads as U+FFFD,
//! which a subject's form refuses as any other sign. The texts of the
//! subject's, the invisible characters', the mention's and the languages'
//! verdicts are those of the shell's `commit` stage, word for word.
//!
//! It reads a message as the shell's stage read it in a UTF-8 locale
//! (`C.UTF-8`), measured so over every character Unicode 16 has: the
//! expressions are those of its GNU `grep -E`, and Cf is PCRE2's `\p{Cf}`
//! (`grep -P`) -- PCRE2 10.46 and this crate's `regex` both read Unicode
//! 16.0, and agree on all 170 characters of the category. A subject's
//! length is counted in characters, as bash counts it there. The mention
//! reads the message as `grep -i` does: a word's edge,
//! `\b`, where the C library's letters and digits end, and case as the C
//! library pairs it. Where the shell depended on the locale
//! it ran in -- `[a-z]` took `\u{e9}` in `de_DE.UTF-8`, and under `C` a
//! subject's length was its bytes and `\b` stood beside every byte that is
//! no ASCII -- this reads as `C.UTF-8` does, whatever the locale.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::fault_trailers;

/// The types a Conventional Commit's subject begins with.
const TYPES: &[&str] = &[
    "feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert",
];

/// The most characters a subject has.
const SUBJECT_MOST: usize = 72;

/// The trailer by which a commit names the languages it takes out of an
/// app's list: the app's crate, then its languages, as `LINGUAS` writes
/// them.
const LANGUAGES_DROPPED: &str = "Languages-Dropped";

/// The trailer by which a commit states a roadmap row's share done: the
/// row's id and its share in per cent ([`atomos_roadmap::done::TRAILER`]).
const ROADMAP_DONE: &str = atomos_roadmap::done::TRAILER;

/// The roadmap's ledger of the shares done, which a commit writes only
/// as its `Roadmap-Done` trailers state ([`atomos_roadmap::DONE`]).
pub const ROADMAP_LEDGER: &str = atomos_roadmap::DONE;

/// The trailers a message's closing block may hold, each spelled as here
/// (§9): those a rule of the repository reads, and no other. None of them
/// credits anyone: a commit's author is git's author field.
pub const TRAILERS: [&str; 9] = [
    LANGUAGES_DROPPED,
    ROADMAP_DONE,
    fault_trailers::FAULT_TYPE,
    fault_trailers::TRIGGER,
    fault_trailers::IMPACT,
    fault_trailers::FAULT_CLASS,
    fault_trailers::FOUND_BY,
    fault_trailers::SHOULD_FIND,
    fault_trailers::ESCAPE,
];

/// The pin of the workspace's release of Rust (§2), named as its one reader
/// names it.
pub const PIN: &str = atomos_toolchain_file::PIN;

/// What a change of the pin may change beside it, each path with what a
/// release forces in it (§2); beside these, a Rust source changed in
/// place, where a lint the release brings fires or a line it counts anew
/// is tested. Any other path is a rider.
pub const FORCED: [(&str, &str); 9] = [
    (
        "Cargo.toml",
        "its keys of MANIFEST_FORCED alone: the pin as Cargo reads it, and the lints a release \
         brings",
    ),
    (
        "fuzz/Cargo.toml",
        "its keys of MANIFEST_FORCED alone: the fuzz targets' own lints, a workspace of their \
         own that the root's lints do not reach",
    ),
    ("Cargo.lock", "the lock, as the release's Cargo writes it"),
    (
        "fuzz/Cargo.lock",
        "the fuzz targets' lock, as the release's Cargo writes it (\u{a7}4)",
    ),
    (
        "crates/atomos-epoch/data/resolved-features.tsv",
        "the features resolved from the manifests, which the manifest's change moves",
    ),
    (
        "clippy.toml",
        "the configuration of a lint the release brings",
    ),
    (
        "ci/coverage-gaps.tsv",
        "the lines the release's code generation counts anew, lowered",
    ),
    (
        "ci/coverage-regions.tsv",
        "the regions of critical code the release's code generation counts anew, lowered",
    ),
    (
        "ci/pins.tsv",
        "the tree's pins, whose toolchain row is the pin's, written again from it (C-PINS-1)",
    ),
];

/// The keys of each manifest a change of the pin may change, each with
/// what it holds beneath it (§2): of the workspace's, its `rust-version`,
/// the pin as Cargo reads it, and the levels of the lints; of the fuzz
/// targets', a workspace of its own, its lints' levels -- where a release
/// brings a lint. Any other key is a rider.
pub const MANIFEST_FORCED: [(&str, &[&str]); 2] = [
    (
        "Cargo.toml",
        &["workspace.package.rust-version", "workspace.lints"],
    ),
    ("fuzz/Cargo.toml", &["lints"]),
];

/// The type of a commit that changes the pinned release: it changes the
/// build.
const RAISE_TYPE: &str = "build";

/// An expression, built once, or why it could not be.
type Pattern = LazyLock<Result<Regex, regex::Error>>;

/// A subject that is a Conventional Commit: a type, a scope of lower-case
/// letters, digits, `.`, `_` and `-` in parentheses or none, a `!` or none,
/// `: `, and a text that begins with no space.
static CONVENTIONAL: Pattern = LazyLock::new(|| {
    Regex::new(&format!(
        r"\A(?:{})(?:\([a-z0-9._-]+\))?!?: [^ ].*\z",
        TYPES.join("|")
    ))
});

/// An invisible formatting character: Unicode's General Category Cf.
static INVISIBLE: Pattern = LazyLock::new(|| Regex::new(r"\p{Cf}"));

/// A mention of AI authorship, within a line, in a message as grep reads
/// it ([`as_grep_reads`]): made with or by a model or its company,
/// "AI-generated" and its kin, the robot's face (U+1F916), and a line of a
/// credit's form -- `Co-Authored-By:`, `Assisted-by:`, `Signed-off-by:`:
/// a key of a lower-case letter, then letters and `-`, ending in `-by`, at
/// the line's start -- naming a model, an assistant or the company behind
/// one, the port's expression over trailers, in the block or above it.
static AI_MENTION: Pattern = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)\b(?:generated|written|authored|assisted|created|made) (?:with|by|using) [^.\n]*",
        r"\b(?:claude|chatgpt|gpt-?[0-9.]*|copilot|gemini|openai|anthropic|an? (?:ai|llm|language model))\b",
        r"|\bai[- ](?:generated|assisted|written|authored)\b",
        r"|\x{1F916}",
        r"|^[a-z][a-z-]*-by:.*\b(?:claude|gpt|chatgpt|copilot|assistant|anthropic|openai|gemini|llm|ai)\b",
    ))
});

/// What Unicode counts in a word and the C library does not: a mark not
/// itself alphabetic, connector punctuation but `_`, a joiner. GNU grep's
/// `\b` sees a word's edge beside one, as the C library's letters, digits
/// and `_` draw words.
static OUTSIDE_WORDS: Pattern = LazyLock::new(|| Regex::new(r"[\w&&[^\p{Alphabetic}\p{Nd}_]]"));

/// What the stage says of a commit that breaks a rule: the finding, the
/// line below it that shows what was found, where it shows one, and what to
/// do. The driver says the finding after the commit's label and `: `.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// What is wrong, with the paragraph it breaks.
    pub finding: String,
    /// What was found, as the line below the finding says it.
    pub note: Option<String>,
    /// What to do about it.
    pub action: String,
}

impl Verdict {
    /// A verdict of `finding`, with `note` below it where there is one, and
    /// `action`.
    pub(crate) fn new(
        finding: impl Into<String>,
        note: Option<String>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            finding: finding.into(),
            note,
            action: action.into(),
        }
    }
}

/// Every verdict on `message`, in the order the stage says them: the line
/// after the subject not blank, the subject no Conventional Commit, an
/// invisible formatting character, the subject too long, a trailer the
/// vocabulary does not hold, a mention of AI authorship. `message` is as git gives it; the line ends
/// after its last line are no part of it. `trailers` is what `git
/// interpret-trailers --parse --no-divider` reads from it, a `Key: value`
/// a line.
///
/// Holds: §9, a commit message's conventions and no attribution
/// (STD-PROC-07); class P for the subject's form and the trailers'
/// vocabulary, which states what a closing block holds; the mention of AI
/// authorship, a credit's line naming a model among it, is a search over
/// the prose, which no list of what a body may say can hold.
#[must_use]
pub fn judged(message: &str, trailers: &str) -> Vec<Verdict> {
    let message = message.trim_end_matches('\n');
    let mut lines = message.split('\n');
    let subject = lines.next().unwrap_or_default();
    let second = lines.next().unwrap_or_default();
    let mut verdicts = Vec::new();
    if second.contains(|character| character != ' ') {
        verdicts.push(Verdict::new(
            "the line after the subject is not blank (\u{a7}9)",
            Some(format!("found:    {second}")),
            "git joins the two into one subject; leave a blank line after it",
        ));
    }
    if let Some(pattern) = built(&mut verdicts, &CONVENTIONAL, "its subject's form")
        && !pattern.is_match(subject)
    {
        verdicts.push(Verdict::new(
            "subject is not a Conventional Commit (\u{a7}9)",
            Some(format!("found:    {subject}")),
            format!(
                "write it as <type>(<scope>): <subject>, type one of: {}",
                TYPES.join(", ")
            ),
        ));
    }
    if let Some(pattern) = built(&mut verdicts, &INVISIBLE, "its invisible characters")
        && pattern.is_match(message)
    {
        verdicts.push(Verdict::new(
            "carries an invisible formatting character (a zero-width space, a direction mark)",
            None,
            "retype the line; what git shows is not what it stores",
        ));
    }
    let length = subject.chars().count();
    if length > SUBJECT_MOST {
        verdicts.push(Verdict::new(
            format!("subject is {length} characters, the limit is {SUBJECT_MOST} (\u{a7}9)"),
            None,
            "shorten the subject; the detail belongs in the body, which says why",
        ));
    }
    let keys = keys(trailers);
    let foreign: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|key| !TRAILERS.contains(key))
        .collect();
    if !foreign.is_empty() {
        verdicts.push(Verdict::new(
            format!(
                "carries a trailer the vocabulary does not hold: {} (\u{a7}9)",
                foreign.join(", ")
            ),
            Some(format!("allowed:  {}", TRAILERS.join(", "))),
            "say it in the body, or name a trailer of the vocabulary; a commit credits nobody: \
             its author is git's",
        ));
    }
    let read = built(&mut verdicts, &OUTSIDE_WORDS, "its words")
        .map(|outside| as_grep_reads(outside, message));
    if let Some(read) = &read
        && let Some(pattern) = built(&mut verdicts, &AI_MENTION, "its mentions of authorship")
        && pattern.is_match(read)
    {
        verdicts.push(Verdict::new(
            "mentions AI authorship (\u{a7}9, without exception)",
            None,
            "remove the reference and amend the commit",
        ));
    }
    verdicts
}

/// `pattern`, built; none where it could not be, which is a verdict of its
/// own, said in `verdicts` with `what` was to be looked for: a check that
/// cannot look never passes.
fn built<'a>(
    verdicts: &mut Vec<Verdict>,
    pattern: &'a Result<Regex, regex::Error>,
    what: &str,
) -> Option<&'a Regex> {
    if pattern.is_err() {
        verdicts.push(Verdict::new(
            format!("{what} could not be looked for: its expression is refused (\u{a7}10)"),
            None,
            "the expression is the stage's own: mend it in atomos-conformance's commits module",
        ));
    }
    pattern.as_ref().ok()
}

/// The keys of `trailers`, as `git interpret-trailers --parse` writes them
/// -- `Key: value` a line --, in their order, once each.
fn keys(trailers: &str) -> Vec<&str> {
    let mut keys = Vec::new();
    for key in trailers
        .split('\n')
        .filter_map(|line| line.split_once(':').map(|(key, _)| key))
    {
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// A path a change names, as `git diff --name-status` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// The path from the repository's root.
    pub path: String,
    /// Whether the change keeps the file and changes its content alone --
    /// git's `M` -- rather than adding, removing or retyping it.
    pub in_place: bool,
}

/// Whether `subject` names `release` as a whole word: no letter, digit or
/// dot before it, and no letter or digit, nor a dot before a digit, after
/// it -- `1.101.0` in "to Rust 1.101.0." but not in "1.101.01".
fn names_release(subject: &str, release: &str) -> bool {
    !release.is_empty()
        && subject.match_indices(release).any(|(at, _)| {
            let before = subject[..at].chars().next_back();
            let mut after = subject[at + release.len()..].chars();
            let next = after.next();
            !before.is_some_and(|character| character.is_alphanumeric() || character == '.')
                && !next.is_some_and(|character| {
                    character.is_alphanumeric()
                        || (character == '.'
                            && after.next().is_some_and(|then| then.is_ascii_digit()))
                })
        })
}

/// What one side of a change pins, as `atomos-toolchain-file` reads the
/// pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pinned {
    /// No pin: the file is not there.
    Absent,
    /// The release the pin names.
    Release(String),
    /// A pin its reader refuses, which the `deps` stage says why of the
    /// tree it gates; a commit that leads to it is judged as a change of
    /// the pin all the same.
    Refused,
}

impl std::fmt::Display for Pinned {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => formatter.write_str("none"),
            Self::Release(release) => formatter.write_str(release),
            Self::Refused => formatter.write_str("a pin its reader refuses"),
        }
    }
}

/// A change as [`raised`] judges it, as the driver reads it from Git.
#[derive(Debug, Clone, Copy)]
pub struct PinChange<'a> {
    /// What the parent pins.
    pub from: &'a Pinned,
    /// What the change pins.
    pub to: &'a Pinned,
    /// Every path the change names.
    pub changed: &'a [Changed],
    /// The keys whose values it changes of each manifest of
    /// [`MANIFEST_FORCED`] it names: the manifest's path, and the key as
    /// [`changed_keys`] says it.
    pub manifests: &'a [(String, String)],
    /// Each package the locks pin otherwise after it than before --
    /// `Cargo.lock: -name version` for one no longer pinned, `+name
    /// version` for one pinned anew, as `atomos-cargo-workspace` reads a lock -- or
    /// the lock's path and why it could not be read.
    pub repinned: &'a [String],
}

/// The keys whose values `after`, a manifest, holds otherwise than
/// `before`, dotted from its root, in the order of their names: a table's
/// keys each -- a table added or removed too --, any other value whole; or
/// the side its TOML reader refuses, and why.
#[must_use]
pub fn changed_keys(before: &str, after: &str) -> Vec<String> {
    match (before.parse::<toml::Table>(), after.parse::<toml::Table>()) {
        (Ok(before), Ok(after)) => {
            let mut keys = Vec::new();
            differing(&before, &after, "", &mut keys);
            keys
        }
        (Err(why), _) => vec![format!("(the manifest before, unread: {})", why.message())],
        (_, Err(why)) => vec![format!("(the manifest after, unread: {})", why.message())],
    }
}

/// Each key beneath `above` whose value `after` holds otherwise than
/// `before`, into `keys`: of a table on one side alone, each of its keys.
fn differing(before: &toml::Table, after: &toml::Table, above: &str, keys: &mut Vec<String>) {
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for name in names {
        let key = if above.is_empty() {
            name.clone()
        } else {
            format!("{above}.{name}")
        };
        let none = toml::Table::new();
        match (before.get(name), after.get(name)) {
            (Some(toml::Value::Table(was)), Some(toml::Value::Table(is))) => {
                differing(was, is, &key, keys);
            }
            (Some(toml::Value::Table(was)), None) => differing(was, &none, &key, keys),
            (None, Some(toml::Value::Table(is))) => differing(&none, is, &key, keys),
            (was, is) if was != is => keys.push(key),
            _ => {}
        }
    }
}

/// Every verdict on a change of the pin (§2): `change` as the driver reads
/// it, and `message` its message, none for a change staged and not yet
/// committed. None where the change leaves the pin's file as it was.
///
/// Holds: §2, a change of the toolchain is its own commit, and a raise
/// with its own justification (STD-PROC-09); class P. Every change of the
/// pin's file -- its release, its components, its targets, the file added
/// or removed -- changes beside it only what a release forces --
/// [`FORCED`]'s files, of each manifest [`MANIFEST_FORCED`]'s keys alone,
/// and a Rust source in place, where a lint the release brings fires,
/// which no reading of a tree tells from a change of behaviour: review's
/// to judge --, and moves no package a lock pins: a release's Cargo may
/// write a lock anew, and never moves a package of it by itself, so that
/// it is reverted alone. Where it pins another release, its type is
/// `build`, its subject names the release, and its body, past the lines a
/// commit's comments are, says why.
#[must_use]
pub fn raised(change: &PinChange<'_>, message: Option<&str>) -> Vec<Verdict> {
    let (from, to) = (change.from, change.to);
    if !change.changed.iter().any(|changed| changed.path == PIN) {
        return Vec::new();
    }
    let what = if from == to {
        format!("changes {PIN} and keeps its release, {to}")
    } else {
        format!("changes the pinned release from {from} to {to}")
    };
    let mut verdicts = Vec::new();
    let mut riders: Vec<String> = change
        .changed
        .iter()
        .filter(|changed| {
            changed.path != PIN
                && !FORCED.iter().any(|(path, _)| *path == changed.path)
                && !(changed.in_place
                    && std::path::Path::new(&changed.path)
                        .extension()
                        .is_some_and(|extension| extension == "rs"))
        })
        .map(|changed| changed.path.clone())
        .collect();
    riders.extend(
        change
            .manifests
            .iter()
            .filter(|(manifest, key)| !manifest_forced(manifest, key))
            .map(|(manifest, key)| format!("{manifest}:{key}")),
    );
    if !riders.is_empty() {
        verdicts.push(Verdict::new(
            format!(
                "{what}, and {} path(s) or key(s) a release does not force (\u{a7}2)",
                riders.len()
            ),
            Some(format!("riders:   {}", riders.join(" "))),
            format!(
                "a change of the pin is its own commit, to be reverted alone: commit the rest \
                 before or after it; beside the pin it changes only a Rust source in place, {}, \
                 and of {} alone",
                FORCED.map(|(path, _)| path).join(", "),
                MANIFEST_FORCED
                    .map(|(manifest, keys)| format!("{manifest} {}", keys.join(" and ")))
                    .join(", of ")
            ),
        ));
    }
    if !change.repinned.is_empty() {
        verdicts.push(Verdict::new(
            format!(
                "{what}, and {} package(s) its locks pin (\u{a7}2, \u{a7}4)",
                change.repinned.len()
            ),
            Some(format!("repinned: {}", change.repinned.join("; "))),
            "a change of the pin moves no package of a lock: update the dependencies in a \
             commit of their own, before or after it, which says why (\u{a7}4)",
        ));
    }
    if let Some(message) = message
        && from != to
        && *to != Pinned::Absent
    {
        let missing = unjustified(message, to);
        if !missing.is_empty() {
            verdicts.push(Verdict::new(
                format!(
                    "changes the pinned release from {from} to {to}, and its message does not say \
                     so with its reason: {} (\u{a7}2)",
                    missing.join("; ")
                ),
                None,
                format!(
                    "write it as \"{RAISE_TYPE}: raise the toolchain to Rust {to}\", its body \
                     saying why: the release's fixes, and what it forces"
                ),
            ));
        }
    }
    verdicts
}

/// Whether `key` of `manifest` is one a change of the pin may change: a
/// key of [`MANIFEST_FORCED`]'s for that manifest, or one beneath it.
fn manifest_forced(manifest: &str, key: &str) -> bool {
    MANIFEST_FORCED
        .iter()
        .filter(|(path, _)| *path == manifest)
        .flat_map(|(_, keys)| keys.iter())
        .any(|forced| {
            key.strip_prefix(forced)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
}

/// What `message`, of a change to `to`, lacks of a raise's own
/// justification: its type `build`, its subject naming the release where
/// the pin names one, a body past the lines that begin with `#` -- the
/// comments git's commit-msg hook is handed and the commit leaves out.
fn unjustified(message: &str, to: &Pinned) -> Vec<String> {
    let mut lines = message.trim_end_matches('\n').split('\n');
    let subject = lines.next().unwrap_or_default();
    let kind = subject.split(['(', '!', ':']).next().unwrap_or_default();
    let mut missing = Vec::new();
    if kind != RAISE_TYPE {
        missing.push(format!("its type is {kind:?}, not {RAISE_TYPE}"));
    }
    if let Pinned::Release(release) = to
        && !names_release(subject, release)
    {
        missing.push(format!("its subject does not name {release}"));
    }
    if !lines.any(|line| {
        !line.starts_with('#') && line.contains(|character: char| !character.is_whitespace())
    }) {
        missing.push("it has no body".to_owned());
    }
    missing
}

/// `message` as GNU `grep -i` reads it in a UTF-8 locale, for expressions
/// written in lower case: a letter is its lower case where the C library's
/// pairs a lower-case ASCII letter with it -- `A` to `Z`, and the dotless
/// i (U+0131) and the long s (U+017F), whose upper cases are `I` and `S`
/// (the Kelvin sign, U+212A, is no `k` there, nor the dotted capital I,
/// U+0130, an `i`) -- and what Unicode counts in a word and the C library
/// does not ([`OUTSIDE_WORDS`]) is U+FFFD, which is in none.
fn as_grep_reads(outside: &Regex, message: &str) -> String {
    outside
        .replace_all(message, "\u{fffd}")
        .chars()
        .map(|character| match character {
            '\u{131}' => 'i',
            '\u{17f}' => 's',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

/// The languages a `po/LINGUAS` names, in the order of their bytes, once
/// each, as the one reader of the list reads them
/// ([`atomos_gettext::languages::listed`]).
#[must_use]
pub fn languages(linguas: &str) -> Vec<String> {
    let named: BTreeSet<&str> = atomos_gettext::languages::listed(linguas)
        .into_iter()
        .collect();
    named.into_iter().map(str::to_owned).collect()
}

/// A change to an app's `po/LINGUAS`, as the driver read it from git.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListChange {
    /// The list's path from the repository's root: `crates/<app>/po/LINGUAS`,
    /// or `crates/<place>/<app>/po/LINGUAS` after the move.
    pub path: String,
    /// The app: the folder of the crate the list is in
    /// ([`crate::domains::in_crate`]).
    pub app: String,
    /// Whether the app's crate, its directory's `Cargo.toml`, remains after
    /// the change: where it does not, the app is removed whole, and drops
    /// nothing.
    pub app_remains: bool,
    /// The languages the list named before the change ([`languages`]); none
    /// where there was no list.
    pub before: Vec<String>,
    /// The languages it names after the change; none where it is gone.
    pub after: Vec<String>,
}

/// Where what a change drops from the apps' lists and what its message's
/// `Languages-Dropped` trailers name disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Disagreement {
    /// The change drops languages from an app's list, and its trailers do
    /// not name exactly those.
    Drops {
        /// The list's path.
        path: String,
        /// The languages it drops, in the order of their bytes.
        dropped: Vec<String>,
        /// The app.
        app: String,
        /// The languages the app's trailers name, in the order of their
        /// bytes, once each.
        named: Vec<String>,
    },
    /// The trailers name languages of a crate whose list the change drops
    /// none of.
    Names {
        /// The crate.
        app: String,
        /// The languages, as its trailers write them, one trailer's after
        /// the other's.
        languages: String,
    },
    /// A trailer names no crate.
    Unnamed {
        /// The trailer's value.
        value: String,
    },
}

impl Disagreement {
    /// The verdict the stage says of it.
    fn verdict(&self) -> Verdict {
        match self {
            Self::Drops {
                path,
                dropped,
                app,
                named,
            } => {
                let dropped = dropped.join(" ");
                let named = if named.is_empty() {
                    "nothing".to_owned()
                } else {
                    named.join(" ")
                };
                Verdict::new(
                    format!(
                        "drops {dropped} from {path}, and its message does not name exactly \
                         those (the desktop's rulebook, R9.5; \u{a7}9)"
                    ),
                    Some(format!("named:    {named}")),
                    format!(
                        "bless the translations again, which writes LINGUAS from the desktop's \
                         list (atomos_gettext::languages); or, where the owner took a language \
                         out of that list, write the trailer \"{LANGUAGES_DROPPED}: {app} \
                         {dropped}\" and say why in the body"
                    ),
                )
            }
            Self::Names { app, languages } => Verdict::new(
                format!(
                    "names languages {app} does not drop: {languages} (the desktop's rulebook, \
                     R9.5; \u{a7}9)"
                ),
                None,
                format!(
                    "a {LANGUAGES_DROPPED} trailer names what the change takes out of LINGUAS, \
                     nothing else"
                ),
            ),
            Self::Unnamed { value } => Verdict::new(
                format!(
                    "a {LANGUAGES_DROPPED} trailer names no app's crate: \"{value}\" (the \
                     desktop's rulebook, R9.5; \u{a7}9)"
                ),
                None,
                format!(
                    "write it as \"{LANGUAGES_DROPPED}: <the app's crate> <languages>\", one \
                     trailer per app"
                ),
            ),
        }
    }
}

/// Whether `word` is a crate's name, as a trailer may give one: a
/// lower-case ASCII letter or a digit, then those, `_` and `-`.
fn is_crate(word: &str) -> bool {
    let mut bytes = word.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

/// Every verdict on the languages `changes` drop against those `trailers`
/// name, in the order the stage says them: each trailer that names no
/// crate, in the trailers' order; each list whose drop its app's trailers
/// do not name exactly, in the order of `changes`; each crate named that
/// drops nothing, in the order of the crates' names. `trailers` is what
/// `git interpret-trailers --parse` reads from the message, a `Key: value`
/// a line. None where they agree.
#[must_use]
pub fn dropped(changes: &[ListChange], trailers: &str) -> Vec<Verdict> {
    disagreements(changes, trailers)
        .iter()
        .map(Disagreement::verdict)
        .collect()
}

/// Where the languages `changes` drop and those `trailers` name disagree,
/// in [`dropped`]'s order.
fn disagreements(changes: &[ListChange], trailers: &str) -> Vec<Disagreement> {
    let mut said = Vec::new();
    // Each crate's languages, as its trailers write them, each trailer's
    // after a space.
    let mut named: BTreeMap<&str, String> = BTreeMap::new();
    for line in trailers.split('\n') {
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        if !key.eq_ignore_ascii_case(LANGUAGES_DROPPED) {
            continue;
        }
        let words = value.trim_matches([' ', '\t']);
        let (crate_name, languages) = words.split_once([' ', '\t']).unwrap_or((words, ""));
        if !is_crate(crate_name) {
            said.push(Disagreement::Unnamed {
                value: value.strip_prefix(' ').unwrap_or(value).to_owned(),
            });
            continue;
        }
        let given = named.entry(crate_name).or_default();
        given.push(' ');
        given.push_str(languages.trim_start_matches([' ', '\t']));
    }
    let mut dropping = BTreeSet::new();
    for change in changes.iter().filter(|change| change.app_remains) {
        let after: BTreeSet<&String> = change.after.iter().collect();
        let dropped: BTreeSet<&String> = change
            .before
            .iter()
            .filter(|language| !after.contains(language))
            .collect();
        if dropped.is_empty() {
            continue;
        }
        dropping.insert(change.app.as_str());
        let given: BTreeSet<&str> = named.get(change.app.as_str()).map_or_default(|languages| {
            languages
                .split(' ')
                .filter(|word| !word.is_empty())
                .collect()
        });
        if !given
            .iter()
            .copied()
            .eq(dropped.iter().map(|language| language.as_str()))
        {
            said.push(Disagreement::Drops {
                path: change.path.clone(),
                dropped: dropped.into_iter().cloned().collect(),
                app: change.app.clone(),
                named: given.into_iter().map(str::to_owned).collect(),
            });
        }
    }
    for (app, languages) in named {
        if !dropping.contains(app) {
            said.push(Disagreement::Names {
                app: app.to_owned(),
                languages: languages.strip_prefix(' ').unwrap_or(&languages).to_owned(),
            });
        }
    }
    said
}

/// The roadmap's ledger of the shares done on both sides of a change, as
/// the driver read it from git: none where it is not there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LedgerChange {
    /// The ledger before the change.
    pub before: Option<String>,
    /// The ledger after it.
    pub after: Option<String>,
}

/// Whether the closing block `trailers` states a row's share done.
#[must_use]
pub fn states_shares(trailers: &str) -> bool {
    trailer_values(trailers, ROADMAP_DONE).next().is_some()
}

/// The values of every trailer `key` of `trailers`, in their order, each
/// without the white space around it.
fn trailer_values<'t>(trailers: &'t str, key: &'t str) -> impl Iterator<Item = &'t str> {
    trailers.split('\n').filter_map(move |line| {
        let (found, value) = line.split_once(':')?;
        found
            .eq_ignore_ascii_case(key)
            .then(|| value.trim_matches([' ', '\t']))
    })
}

/// Every verdict on the change `change` of the roadmap's ledger against the
/// shares the commit's closing block `trailers` states -- none for a change
/// staged without a message: each statement that is no row and share, in
/// their order; then a ledger changed by a block, a ledger removed, a
/// commit that brings the ledger in and states shares besides, a statement
/// with no ledger, or a ledger written otherwise than the statements write
/// it ([`atomos_roadmap::done::landed`]). None where they agree.
#[must_use]
pub fn landed(change: &LedgerChange, trailers: Option<&str>) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    let mut statements = Vec::new();
    for value in trailers
        .map(|trailers| trailer_values(trailers, ROADMAP_DONE))
        .into_iter()
        .flatten()
    {
        match atomos_roadmap::done::statement(value) {
            Some(statement) => statements.push(statement),
            None => verdicts.push(Verdict::new(
                format!(
                    "a {ROADMAP_DONE} trailer states no row's share: \"{value}\" (\u{a7}9, the \
                     roadmap's ledger)"
                ),
                None,
                format!(
                    "write it as \"{ROADMAP_DONE}: <row> <share>\", the row's id and a whole \
                     per cent from 0 to 100, one trailer per row"
                ),
            )),
        }
    }
    let ledger = ROADMAP_LEDGER;
    let wrong = match (trailers, &change.before, &change.after) {
        (None, Some(before), after) if after.as_ref() != Some(before) => Some(Verdict::new(
            format!("changes {ledger}, the ledger of the shares done, unstated (\u{a7}9)"),
            None,
            format!(
                "leave the ledger as it is: the commit that lands the work states its rows' \
                 shares (\"{ROADMAP_DONE}: <row> <share>\") and writes the ledger from them -- \
                 say in your report how far your row came"
            ),
        )),
        (Some(_), Some(_), None) => Some(Verdict::new(
            format!("removes {ledger}, the ledger of the shares done (\u{a7}9)"),
            None,
            "keep the ledger: every row's share done is read from it",
        )),
        (Some(_), None, Some(_)) if !statements.is_empty() => Some(Verdict::new(
            format!("brings {ledger} into the tree and states shares besides (\u{a7}9)"),
            None,
            "bring the ledger in as it stands, stating nothing; a later commit states what it \
             lands",
        )),
        (Some(_), None, None) if !statements.is_empty() => Some(Verdict::new(
            format!("states shares done, and the tree has no {ledger} (\u{a7}9)"),
            None,
            "state shares where the tree has the roadmap's ledger",
        )),
        (Some(_), Some(before), Some(after)) => {
            let written = atomos_roadmap::done::landed(before, &statements);
            (written != *after).then(|| {
                let named: Vec<String> = statements
                    .iter()
                    .map(|statement| format!("{} {}", statement.row, statement.share))
                    .collect();
                Verdict::new(
                    format!(
                        "writes {ledger} otherwise than its {ROADMAP_DONE} trailers state \
                         (\u{a7}9, the roadmap's ledger)"
                    ),
                    Some(format!(
                        "stated:   {}",
                        if named.is_empty() {
                            "nothing".to_owned()
                        } else {
                            named.join(", ")
                        }
                    )),
                    "write the ledger as the statements make it: each row stated at its share, \
                     nought taking its line out, the lines in the order of the rows' numbers",
                )
            })
        }
        _ => None,
    };
    verdicts.extend(wrong);
    verdicts
}

/// Every verdict on a block's own commit -- one since the block left
/// develop -- for the roadmap's ledger `change` and the closing block
/// `trailers`: a block states no share and writes no ledger, as a row's
/// share is written on develop, by the pipeline's commit of its own after
/// the block's stage 2 (roadmapsplit-review finding 1, its recommended
/// option (a)): a `Roadmap-Done` trailer, and a ledger changed or
/// removed. The ledger brought into a tree that has none states nothing,
/// and passes. None where the commit keeps both.
#[must_use]
pub fn in_block(change: &LedgerChange, trailers: &str) -> Vec<Verdict> {
    let ledger = ROADMAP_LEDGER;
    let mut verdicts: Vec<Verdict> = trailer_values(trailers, ROADMAP_DONE)
        .map(|value| {
            Verdict::new(
                format!(
                    "states a share done in a block's own commit, \"{ROADMAP_DONE}: {value}\" \
                     (\u{a7}9, the roadmap's ledger)"
                ),
                None,
                "take the trailer out and say in your report how far the row came: the \
                 pipeline writes the share on develop after the block's stage 2",
            )
        })
        .collect();
    if let Some(before) = &change.before
        && change.after.as_ref() != Some(before)
    {
        verdicts.push(Verdict::new(
            format!(
                "changes {ledger}, the ledger of the shares done, in a block's own commit \
                 (\u{a7}9)"
            ),
            None,
            "leave the ledger as develop has it: the pipeline writes a row's share there \
             after the block's stage 2 -- say in your report how far your row came",
        ));
    }
    verdicts
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use regex::Regex;

    use super::{
        LANGUAGES_DROPPED, LedgerChange, ListChange, OUTSIDE_WORDS, SUBJECT_MOST, TRAILERS, TYPES,
        as_grep_reads, built, disagreements, dropped, in_block, judged, landed, languages,
        states_shares,
    };

    // The findings and actions of the shell's stage, word for word
    // (ci/legacy.sh, check_one_commit_message and check_dropped_languages):
    // the oracle every test below holds the port to.
    const NOT_BLANK: &str = "the line after the subject is not blank (\u{a7}9)";
    const NOT_CONVENTIONAL: &str = "subject is not a Conventional Commit (\u{a7}9)";
    const INVISIBLE: &str =
        "carries an invisible formatting character (a zero-width space, a direction mark)";
    const AI_MENTION: &str = "mentions AI authorship (\u{a7}9, without exception)";
    const ALLOWED: &str = "allowed:  Languages-Dropped, Roadmap-Done, Fault-type, Trigger, Impact, \
                           Fault-class, Found-by, Should-find, Escape";

    /// The findings `landed` gives the ledger `before` and `after` (none:
    /// not there) and the closing block `trailers` (none: a change staged
    /// without a message).
    fn ledger_said(
        before: Option<&str>,
        after: Option<&str>,
        trailers: Option<&str>,
    ) -> Vec<String> {
        let change = LedgerChange {
            before: before.map(str::to_owned),
            after: after.map(str::to_owned),
        };
        landed(&change, trailers)
            .into_iter()
            .map(|verdict| verdict.finding)
            .collect()
    }

    /// Verifies: REQ-CI-6096. Technique: partition, scenario. Oracle:
    /// specification (§9, the roadmap's ledger) -- the ledger changes only
    /// as a landing's statements write it; fixture landed records.
    ///
    /// A landing that states two rows and writes the ledger so, one that
    /// takes a row out by nought, one that states a share it does not
    /// write, one that writes a share it does not state; a block's staged
    /// change of the ledger, which no message states, and one that leaves
    /// it as it is; the ledger brought in stating nothing, and stating; the
    /// ledger removed; a statement with no ledger; a statement that is no
    /// row and share.
    #[test]
    fn the_ledger_changes_only_as_a_landing_s_statements_write_it() {
        let before = "# Shares.\nM1.2\t40\n";
        let stated = "Roadmap-Done: M1.2 90\nRoadmap-Done: M1.10 5\n";
        assert!(states_shares(stated) && !states_shares("Escape: x\n"));
        assert_eq!(
            ledger_said(
                Some(before),
                Some("# Shares.\nM1.2\t90\nM1.10\t5\n"),
                Some(stated)
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            ledger_said(
                Some(before),
                Some("# Shares.\n"),
                Some("Roadmap-Done: M1.2 0\n")
            ),
            Vec::<String>::new()
        );
        let otherwise = "writes docs/planning/roadmap/done.tsv otherwise than its Roadmap-Done \
                         trailers state (\u{a7}9, the roadmap's ledger)";
        assert_eq!(
            ledger_said(Some(before), Some(before), Some(stated)),
            [otherwise]
        );
        assert_eq!(
            ledger_said(Some(before), Some("# Shares.\nM1.2\t90\n"), Some("")),
            [otherwise]
        );
        assert_eq!(
            ledger_said(Some(before), Some("# Shares.\nM1.2\t90\n"), None),
            [
                "changes docs/planning/roadmap/done.tsv, the ledger of the shares done, unstated \
              (\u{a7}9)"
            ]
        );
        assert_eq!(
            ledger_said(Some(before), Some(before), None),
            Vec::<String>::new()
        );
        assert_eq!(ledger_said(None, Some(before), None), Vec::<String>::new());
        assert_eq!(
            ledger_said(None, Some(before), Some("")),
            Vec::<String>::new()
        );
        assert_eq!(
            ledger_said(None, Some(before), Some(stated)),
            [
                "brings docs/planning/roadmap/done.tsv into the tree and states shares besides \
              (\u{a7}9)"
            ]
        );
        assert_eq!(
            ledger_said(Some(before), None, Some("")),
            ["removes docs/planning/roadmap/done.tsv, the ledger of the shares done (\u{a7}9)"]
        );
        assert_eq!(
            ledger_said(Some(before), None, None),
            [
                "changes docs/planning/roadmap/done.tsv, the ledger of the shares done, unstated \
              (\u{a7}9)"
            ]
        );
        assert_eq!(
            ledger_said(None, None, Some(stated)),
            ["states shares done, and the tree has no docs/planning/roadmap/done.tsv (\u{a7}9)"]
        );
        assert_eq!(ledger_said(None, None, Some("")), Vec::<String>::new());
        assert_eq!(
            ledger_said(
                Some(before),
                Some(before),
                Some("Roadmap-Done: M1.2 ninety\n")
            ),
            [
                "a Roadmap-Done trailer states no row's share: \"M1.2 ninety\" (\u{a7}9, the \
              roadmap's ledger)"
            ]
        );
    }

    /// Verifies: REQ-CI-6096. Technique: partition. Oracle: specification
    /// (\u{a7}9, the roadmap's ledger; roadmapsplit-review finding 1, its
    /// recommended option (a)) -- a block states no share and writes no
    /// ledger in its own commits; the pipeline writes the share on develop.
    ///
    /// A block's commit that keeps the ledger and states nothing; one that
    /// states a share and writes the ledger exactly so, which a landing
    /// would pass, and fails twice here; one that changes the ledger
    /// unstated; one that removes it; and the ledger brought in stating
    /// nothing, which passes.
    #[test]
    fn a_block_s_own_commits_state_no_share_and_write_no_ledger() {
        let said = |before: Option<&str>, after: Option<&str>, trailers: &str| -> Vec<String> {
            let change = LedgerChange {
                before: before.map(str::to_owned),
                after: after.map(str::to_owned),
            };
            in_block(&change, trailers)
                .into_iter()
                .map(|verdict| verdict.finding)
                .collect()
        };
        let before = "# Shares.\nM1.2\t40\n";
        let after = "# Shares.\nM1.2\t90\n";
        let changed = "changes docs/planning/roadmap/done.tsv, the ledger of the shares done, in \
                       a block's own commit (\u{a7}9)";
        assert_eq!(said(Some(before), Some(before), ""), Vec::<String>::new());
        assert_eq!(
            said(Some(before), Some(after), "Roadmap-Done: M1.2 90\n"),
            [
                "states a share done in a block's own commit, \"Roadmap-Done: M1.2 90\" \
                 (\u{a7}9, the roadmap's ledger)",
                changed
            ]
        );
        let landing = LedgerChange {
            before: Some(before.to_owned()),
            after: Some(after.to_owned()),
        };
        assert_eq!(
            landed(&landing, Some("Roadmap-Done: M1.2 90\n")),
            Vec::<super::Verdict>::new(),
            "the same change, the pipeline's share commit, passes"
        );
        assert_eq!(said(Some(before), Some(after), ""), [changed]);
        assert_eq!(said(Some(before), None, ""), [changed]);
        assert_eq!(said(None, Some(before), ""), Vec::<String>::new());
        assert_eq!(said(None, None, ""), Vec::<String>::new());
    }

    /// The findings `judged` gives `message`, whose closing block git reads
    /// as `trailers`.
    fn findings_with(message: &str, trailers: &str) -> Vec<String> {
        judged(message, trailers)
            .into_iter()
            .map(|verdict| verdict.finding)
            .collect()
    }

    /// The findings `judged` gives `message`, in which git reads no
    /// trailer.
    fn findings(message: &str) -> Vec<String> {
        findings_with(message, "")
    }

    /// Whether `judged` finds `finding` in `message`, in which git reads no
    /// trailer.
    fn finds(message: &str, finding: &str) -> bool {
        finds_with(message, "", finding)
    }

    /// Whether `judged` finds `finding` in `message`, whose closing block
    /// git reads as `trailers`.
    fn finds_with(message: &str, trailers: &str, finding: &str) -> bool {
        findings_with(message, trailers)
            .iter()
            .any(|found| found == finding)
    }

    /// A change of `app`'s list from `before` to `after`.
    fn change(app: &str, app_remains: bool, before: &[&str], after: &[&str]) -> ListChange {
        let owned = |languages: &[&str]| {
            languages
                .iter()
                .map(|language| (*language).to_owned())
                .collect()
        };
        ListChange {
            path: format!("crates/{app}/po/LINGUAS"),
            app: app.to_owned(),
            app_remains,
            before: owned(before),
            after: owned(after),
        }
    }

    mod messages {
        use super::super::{SUBJECT_MOST, TRAILERS, TYPES, Verdict, judged};
        use super::{
            AI_MENTION, ALLOWED, INVISIBLE, NOT_BLANK, NOT_CONVENTIONAL, findings, findings_with,
            finds,
        };

        #[test]
        fn the_legacy_breaker_of_an_unseen_character_is_found_and_nothing_else() {
            // breaker_message_unseen: a zero-width space in the body.
            assert_eq!(
                judged("fix: a subject\n\nzero\u{200b}width\n", ""),
                [Verdict {
                    finding: INVISIBLE.to_owned(),
                    note: None,
                    action: "retype the line; what git shows is not what it stores".to_owned(),
                }]
            );
        }

        #[test]
        fn the_legacy_block_breakers_messages_are_found_as_the_legacy_found_them() {
            // breaker_block_commits_range: a subject run over into its second
            // line, and one that is no Conventional Commit; the others pass.
            assert_eq!(
                judged("feat: one language\nwithout a blank line\n", ""),
                [Verdict {
                    finding: NOT_BLANK.to_owned(),
                    note: Some("found:    without a blank line".to_owned()),
                    action: "git joins the two into one subject; leave a blank line after it"
                        .to_owned(),
                }]
            );
            assert_eq!(
                judged("Added it", ""),
                [Verdict {
                    finding: NOT_CONVENTIONAL.to_owned(),
                    note: Some("found:    Added it".to_owned()),
                    action:
                        "write it as <type>(<scope>): <subject>, type one of: feat, fix, docs, \
                         style, refactor, perf, test, build, ci, chore, revert"
                            .to_owned(),
                }]
            );
            assert_eq!(judged("feat: fr in", ""), []);
            assert_eq!(judged("feat: nl in\n", ""), []);
        }

        #[test]
        fn every_verdict_comes_in_the_legacy_s_order_with_its_action() {
            // Combinatorial: all six kinds at once, in the order the stage
            // says them; the closing block as git reads it. A person's
            // credit in the prose is prose.
            let subject = format!("Fixed\u{200b} {}", "x".repeat(80));
            let message = format!(
                "{subject}\nsecond\n\nMade with Claude.\nReviewed-by: someone\n\n\
                 Gated: stage 1\nCo-authored-by: Claude <noreply@example.org>"
            );
            let verdicts = judged(
                &message,
                "Gated: stage 1\nCo-authored-by: Claude <noreply@example.org>\n",
            );
            let said: Vec<(&str, Option<&str>, Option<&str>)> = verdicts
                .iter()
                .map(|verdict| {
                    (
                        verdict.finding.as_str(),
                        verdict.note.as_deref(),
                        Some(verdict.action.as_str()),
                    )
                })
                .collect();
            let found_subject = format!("found:    {subject}");
            assert_eq!(
                said,
                [
                    (
                        NOT_BLANK,
                        Some("found:    second"),
                        Some("git joins the two into one subject; leave a blank line after it")
                    ),
                    (
                        NOT_CONVENTIONAL,
                        Some(found_subject.as_str()),
                        Some(
                            "write it as <type>(<scope>): <subject>, type one of: feat, fix, \
                             docs, style, refactor, perf, test, build, ci, chore, revert"
                        )
                    ),
                    (
                        INVISIBLE,
                        None,
                        Some("retype the line; what git shows is not what it stores")
                    ),
                    (
                        "subject is 87 characters, the limit is 72 (\u{a7}9)",
                        None,
                        Some("shorten the subject; the detail belongs in the body, which says why")
                    ),
                    (
                        "carries a trailer the vocabulary does not hold: Gated, Co-authored-by \
                         (\u{a7}9)",
                        Some(ALLOWED),
                        Some(
                            "say it in the body, or name a trailer of the vocabulary; a commit \
                             credits nobody: its author is git's"
                        )
                    ),
                    (
                        AI_MENTION,
                        None,
                        Some("remove the reference and amend the commit")
                    ),
                ]
            );
        }

        #[test]
        fn every_type_scope_and_bang_the_form_allows_is_a_conventional_subject() {
            // Partition: each type, each form of scope, with and without `!`
            // (the legacy's COMMIT_TYPES the oracle of the list).
            assert_eq!(
                TYPES.join("|"),
                "feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert"
            );
            for kind in TYPES {
                for scope in ["", "(ci)", "(a.b_c-d)", "(9)", "(-)", "(.)"] {
                    for bang in ["", "!"] {
                        let subject = format!("{kind}{scope}{bang}: x");
                        assert_eq!(findings(&subject), Vec::<String>::new(), "{subject}");
                    }
                }
            }
            // The text after `: ` begins with anything but a space, and runs
            // to the line's end: a carriage return, a no-break space and a
            // letter that is no ASCII are text.
            for subject in ["fix: x\r", "fix: \u{a0}x", "fix: \u{e9}", "fix: x  y"] {
                assert!(!finds(subject, NOT_CONVENTIONAL), "{subject:?}");
            }
        }

        #[test]
        fn a_subject_out_of_the_form_is_no_conventional_commit() {
            // Partition: the type, the scope, the bang, the colon and the
            // text each wrong in turn. `(\u{e9})` passed in de_DE.UTF-8,
            // whose [a-z] took it, and is refused in C.UTF-8 and here.
            for subject in [
                "",
                "Fix: x",
                "feature: x",
                "fixes: x",
                " fix: x",
                "fix : x",
                "fix:x",
                "fix:  x",
                "fix: ",
                "fix:",
                "fix:\tx",
                "fix(): x",
                "fix(A): x",
                "fix(a b): x",
                "fix(\u{e9}): x",
                "fix(a)(b): x",
                "fix((a)): x",
                "fix(a: x",
                "fix!(a): x",
                "fix!!: x",
                "fix !: x",
                "fix::x",
            ] {
                let verdicts = judged(subject, "");
                let verdict = verdicts
                    .iter()
                    .find(|verdict| verdict.finding == NOT_CONVENTIONAL);
                assert_eq!(
                    verdict.and_then(|verdict| verdict.note.clone()),
                    Some(format!("found:    {subject}")),
                    "{subject:?}"
                );
            }
        }

        #[test]
        fn a_subject_of_seventy_two_characters_passes_and_of_seventy_three_is_found() {
            // Boundary, in characters as bash counts them in a UTF-8 locale:
            // ASCII, two-byte, four-byte and combining characters alike.
            assert_eq!(SUBJECT_MOST, 72);
            for filler in ["x", "\u{e4}", "\u{1f600}", "\u{301}"] {
                let at_most = format!("fix: {}", filler.repeat(67));
                assert_eq!(findings(&at_most), Vec::<String>::new(), "{filler:?}");
                let over = format!("fix: {}", filler.repeat(68));
                assert!(
                    finds(&over, "subject is 73 characters, the limit is 72 (\u{a7}9)"),
                    "{filler:?}"
                );
            }
        }

        #[test]
        fn the_second_line_is_blank_where_it_holds_spaces_alone() {
            // Partition: no second line, an empty one, spaces only -- blank;
            // a tab, a carriage return (a CRLF message), a no-break space,
            // text -- not.
            for message in ["fix: x", "fix: x\n", "fix: x\n\nbody", "fix: x\n   \nbody"] {
                assert!(!finds(message, NOT_BLANK), "{message:?}");
            }
            for second in ["\t", "\r", "\u{a0}", " x", "x"] {
                let verdicts = judged(&format!("fix: x\n{second}\nbody"), "");
                assert_eq!(verdicts[0].finding, NOT_BLANK);
                assert_eq!(verdicts[0].note, Some(format!("found:    {second}")));
            }
        }

        #[test]
        fn line_ends_after_the_last_line_are_no_part_of_the_message() {
            // As the shell's command substitution reads it.
            assert_eq!(judged("fix: x\n\n\n", ""), judged("fix: x", ""));
            assert_eq!(judged("\n\n", ""), judged("", ""));
            assert_eq!(
                judged("", ""),
                [Verdict {
                    finding: NOT_CONVENTIONAL.to_owned(),
                    note: Some("found:    ".to_owned()),
                    action: judged("x", "")[0].action.clone(),
                }]
            );
            // A line end before the subject is no line end after the last.
            assert_eq!(findings("\nfix: x"), [NOT_BLANK, NOT_CONVENTIONAL]);
        }

        /// The finding of trailers the vocabulary does not hold, `keys`.
        fn foreign(keys: &str) -> String {
            format!("carries a trailer the vocabulary does not hold: {keys} (\u{a7}9)")
        }

        /// Verifies: REQ-CI-23. Technique: partition -- the keys of each
        /// form, the names of models and of persons in three cases, and
        /// where git reads the line: in its closing block or outside it.
        /// Oracle: specification (§9) -- in the block, every credit is
        /// outside the vocabulary; anywhere, a credit naming a model is a
        /// mention of AI authorship; a person's credit in the prose is
        /// prose.
        #[test]
        fn every_credit_in_the_block_is_found_and_one_naming_a_model_anywhere() {
            for (name, model) in [
                ("claude", true),
                ("gpt", true),
                ("anthropic", true),
                ("ai", true),
                ("Someone", false),
                ("Kai", false),
            ] {
                for written in [name.to_owned(), name.to_uppercase(), capitalised(name)] {
                    for key in [
                        "Co-Authored-By",
                        "co-authored-by",
                        "Assisted-by",
                        "Signed-off-by",
                        "x-by",
                    ] {
                        let line = format!("{key}: {written} <a@b>");
                        let message = format!("fix: x\n\nWhy.\n\n{line}");
                        let mention = model.then(|| AI_MENTION.to_owned());
                        let expected: Vec<String> = std::iter::once(foreign(key))
                            .chain(mention.clone())
                            .collect();
                        assert_eq!(
                            findings_with(&message, &format!("{line}\n")),
                            expected,
                            "{message:?}"
                        );
                        let inside = format!("fix: x\n\nWhy.\n{line}\nMore prose.");
                        let expected: Vec<String> = mention.into_iter().collect();
                        assert_eq!(findings(&inside), expected, "{inside:?}");
                    }
                }
            }
            // Near misses of the form, which name no model by it: a key of
            // no letter first, none before `-by`, a space before the line,
            // no colon, an underscore, another ending.
            for line in [
                "by: claude",
                "1-by: claude",
                " Co-authored-by: claude",
                "Co-authored-by claude",
                "Co_authored-by: claude",
                "Co-authored-to: claude",
            ] {
                let message = format!("fix: x\n\nWhy.\n\n{line}");
                assert_eq!(findings(&message), Vec::<String>::new(), "{line:?}");
            }
            // A body quoting a patch's credits of persons passes; the line
            // git reads in the block is the vocabulary's alone.
            assert_eq!(
                findings_with(
                    "fix: x\n\nThe kernel's patch, as sent:\nReported-by: Kai\nTested-by: Ann\n\n\
                     Reviewed-by: Ann",
                    "Reviewed-by: Ann\n"
                ),
                [foreign("Reviewed-by")]
            );
        }

        /// Verifies: REQ-CI-23. Technique: partition. Oracle:
        /// specification (§9) -- the vocabulary is closed and its one
        /// spelling is its own: the trailer R9.5 reads passes, another
        /// case of it, or any other key, is found, each once, in git's
        /// order.
        #[test]
        fn the_closing_block_holds_the_vocabulary_s_trailers_alone() {
            assert_eq!(
                TRAILERS,
                [
                    "Languages-Dropped",
                    "Roadmap-Done",
                    "Fault-type",
                    "Trigger",
                    "Impact",
                    "Fault-class",
                    "Found-by",
                    "Should-find",
                    "Escape"
                ]
            );
            let message = "fix: x\n\nWhy.\n\nLanguages-Dropped: atomos-alpha de";
            assert_eq!(
                findings_with(message, "Languages-Dropped: atomos-alpha de\n"),
                Vec::<String>::new()
            );
            for (trailers, keys) in [
                ("languages-dropped: atomos-alpha de\n", "languages-dropped"),
                ("Refs: M0.2\nGated: stage 1\nRefs: M0.3\n", "Refs, Gated"),
                ("Languages-Dropped: a de\nVerifies: REQ-CI-23\n", "Verifies"),
            ] {
                let verdicts = judged(message, trailers);
                assert_eq!(verdicts.len(), 1, "{trailers:?}");
                assert_eq!(verdicts[0].finding, foreign(keys));
                assert_eq!(verdicts[0].note.as_deref(), Some(ALLOWED));
            }
            // A line of git's answer with no colon names no key.
            assert_eq!(
                findings_with(message, "no colon here\n"),
                Vec::<String>::new()
            );
        }

        /// Verifies: REQ-CI-23. Technique: partition over the places the
        /// sweep over every character found Unicode's reading and GNU
        /// grep's in C.UTF-8 apart. Oracle: specification -- a credit's key
        /// is read as `grep -i` reads it: the dotless i is an i, the long s
        /// an s, the Kelvin sign no k nor a letter of [a-z], the dotted
        /// capital I no i.
        #[test]
        fn a_credit_s_key_is_read_as_grep_reads_its_case() {
            for (key, found) in [
                ("\u{131}-by", Some("i-by")),
                ("\u{17f}-by", Some("s-by")),
                ("A\u{17f}\u{17f}isted-by", Some("assisted-by")),
                ("\u{212a}-by", None),
                ("\u{130}-by", None),
                ("\u{e9}-by", None),
            ] {
                let message = format!("fix: x\n\n{key}: claude");
                let expected: Vec<String> =
                    found.map(|_| AI_MENTION.to_owned()).into_iter().collect();
                assert_eq!(findings(&message), expected, "{key:?}");
            }
        }

        /// `word` with its first letter in upper case.
        fn capitalised(word: &str) -> String {
            let mut letters = word.chars();
            letters
                .next()
                .map_or_default(|first| first.to_uppercase().chain(letters).collect())
        }

        #[test]
        fn a_mention_of_ai_authorship_is_found_and_its_near_misses_pass() {
            // Partition: each verb, preposition and name of the expression,
            // the article forms, the hyphenated forms and the robot's face.
            for mention in [
                "Generated with Claude",
                "written by ChatGPT",
                "authored using gpt-4.1",
                "assisted with Copilot",
                "created by Gemini",
                "made using OpenAI",
                "made by Anthropic",
                "made with an AI",
                "made with a LLM",
                "Made with a language model",
                "made with the help of claude, today",
                "made with gpt.",
                "AI-generated",
                "ai assisted",
                "AI-written",
                "ai-authored",
                "a \u{1f916} here",
                // The dotless i is an i to grep -i.
                "made w\u{131}th claude",
            ] {
                let message = format!("fix: x\n\n{mention}");
                assert!(finds(&message, AI_MENTION), "{mention:?}");
            }
            for near in [
                "generated with care",
                "made with x. claude",
                "made with\nclaude",
                "made via claude",
                "built with claude",
                "made with gpt4o",
                "ai_generated",
                "mai-generated",
                "aigenerated",
                "ai-generatedly",
                "a \u{1f600} here",
            ] {
                let message = format!("fix: x\n\n{near}");
                assert!(!finds(&message, AI_MENTION), "{near:?}");
            }
        }
    }

    #[test]
    fn a_pattern_that_cannot_be_built_is_a_verdict_and_never_a_pass() {
        // An expression the crate refuses, made at run time.
        let open = "(".to_owned();
        let refused = Regex::new(&open);
        let mut verdicts = Vec::new();
        assert!(built(&mut verdicts, &refused, "its words").is_none());
        assert_eq!(verdicts.len(), 1);
        let verdict = &verdicts[0];
        assert!(
            verdict
                .finding
                .starts_with("its words could not be looked for: its expression is refused")
                && verdict.finding.ends_with(" (\u{a7}10)"),
            "{}",
            verdict.finding
        );
        assert_eq!(
            verdict.action,
            "the expression is the stage's own: mend it in atomos-conformance's commits module"
        );
        let mut none = Vec::new();
        assert!(built(&mut none, &OUTSIDE_WORDS, "its words").is_some());
        assert_eq!(none, []);
    }

    #[test]
    fn a_message_is_read_with_grep_s_case_and_words() {
        let outside = OUTSIDE_WORDS.as_ref().expect("built");
        assert_eq!(
            as_grep_reads(
                outside,
                "AbZ\u{131}\u{17f}\u{212a}\u{130}e\u{301}_\u{203f}\u{200d}\u{e9}"
            ),
            "abzis\u{212a}\u{130}e\u{fffd}_\u{fffd}\u{fffd}\u{e9}"
        );
    }

    #[test]
    fn the_languages_of_a_list_are_its_words_without_comments_in_byte_order() {
        // The legacy's reading: each line up to a `#`, split on the blanks
        // of [:space:], sorted under LC_ALL=C, once each.
        let list = "# SPDX-License-Identifier: GPL-3.0-or-later\nde fr\n\tit # Italian\nZ\r\nab\u{b}es\u{c}nl\n\n  de  \n#pt\n\u{e9}\n";
        assert_eq!(
            languages(list),
            ["Z", "ab", "de", "es", "fr", "it", "nl", "\u{e9}"]
        );
        assert_eq!(languages(""), Vec::<String>::new());
        assert_eq!(languages("# de fr\n"), Vec::<String>::new());
        // A no-break space is no blank to [:space:] in tr.
        assert_eq!(languages("de\u{a0}fr"), ["de\u{a0}fr"]);
    }

    mod trailers {
        use super::super::{
            Disagreement, LANGUAGES_DROPPED, Verdict, disagreements, dropped, is_crate,
        };
        use super::change;

        /// The finding the stage says of a drop.
        fn drops(dropped: &str, app: &str) -> String {
            format!(
                "drops {dropped} from crates/{app}/po/LINGUAS, and its message does not name \
                 exactly those (the desktop's rulebook, R9.5; \u{a7}9)"
            )
        }

        /// The finding the stage says of languages named and not dropped.
        fn names(app: &str, languages: &str) -> String {
            format!(
                "names languages {app} does not drop: {languages} (the desktop's rulebook, R9.5; \u{a7}9)"
            )
        }

        #[test]
        fn the_legacy_breaker_of_a_drop_named_in_prose_alone_is_found_after_one_named_passes() {
            // breaker_languages_unnamed.
            let named = dropped(
                &[change(
                    "atomos-alpha",
                    true,
                    &["de", "fr", "it"],
                    &["de", "fr"],
                )],
                "Languages-Dropped: atomos-alpha it\n",
            );
            assert_eq!(named, []);
            let verdicts = dropped(&[change("atomos-alpha", true, &["de", "fr"], &["de"])], "");
            assert_eq!(
                verdicts,
                [Verdict {
                    finding: drops("fr", "atomos-alpha"),
                    note: Some("named:    nothing".to_owned()),
                    action:
                        "bless the translations again, which writes LINGUAS from the desktop's \
                         list (atomos_gettext::languages); or, where the owner took a language \
                         out of that list, write the trailer \"Languages-Dropped: atomos-alpha \
                         fr\" and say why in the body"
                            .to_owned(),
                }]
            );
        }

        #[test]
        fn the_legacy_breaker_of_a_staged_drop_is_found_against_head_and_its_parent() {
            // breaker_languages_staged, as the driver asks: against HEAD,
            // and against HEAD's parent for an amended commit. The message
            // exact against the parent passes; the drop staged after it is
            // found against both, and said as against HEAD.
            let trailers = "Languages-Dropped: atomos-alpha it\n";
            assert_eq!(
                dropped(&[], trailers),
                [Verdict {
                    finding: names("atomos-alpha", "it"),
                    note: None,
                    action: "a Languages-Dropped trailer names what the change takes out of \
                         LINGUAS, nothing else"
                        .to_owned(),
                }]
            );
            assert_eq!(
                dropped(
                    &[change(
                        "atomos-alpha",
                        true,
                        &["de", "fr", "it"],
                        &["de", "fr"]
                    )],
                    trailers
                ),
                []
            );
            let against_head = dropped(
                &[change("atomos-alpha", true, &["de", "fr"], &["de"])],
                trailers,
            );
            assert_eq!(against_head[0].finding, drops("fr", "atomos-alpha"));
            assert_eq!(against_head[0].note.as_deref(), Some("named:    it"));
            let against_parent = dropped(
                &[change("atomos-alpha", true, &["de", "fr", "it"], &["de"])],
                trailers,
            );
            assert_eq!(against_parent[0].finding, drops("fr it", "atomos-alpha"));
        }

        #[test]
        fn a_list_removed_while_its_app_stays_drops_all_and_an_app_removed_whole_none() {
            // breaker_languages_list_removed (the test's fixture list is no
            // app's: the driver's pathspec leaves it out).
            assert_eq!(
                dropped(&[change("atomos-beta", false, &["de", "nl"], &[])], ""),
                []
            );
            let verdicts = dropped(
                &[change("atomos-alpha", true, &["de", "fr", "it"], &[])],
                "",
            );
            assert_eq!(verdicts[0].finding, drops("de fr it", "atomos-alpha"));
            // A trailer naming an app removed whole names what it does not
            // drop.
            assert_eq!(
                dropped(
                    &[change("atomos-beta", false, &["de", "nl"], &[])],
                    "Languages-Dropped: atomos-beta de nl"
                )[0]
                .finding,
                names("atomos-beta", "de nl")
            );
            // A list new, or growing, drops nothing.
            assert_eq!(
                dropped(&[change("atomos-alpha", true, &[], &["de"])], ""),
                []
            );
        }

        #[test]
        fn the_legacy_breaker_of_a_drop_named_under_another_app_is_found_twice() {
            // breaker_languages_other_app.
            let verdicts = dropped(
                &[change("atomos-alpha", true, &["de", "fr"], &["de"])],
                "Languages-Dropped: atomos-beta fr\n",
            );
            let said: Vec<&str> = verdicts
                .iter()
                .map(|verdict| verdict.finding.as_str())
                .collect();
            assert_eq!(
                said,
                [drops("fr", "atomos-alpha"), names("atomos-beta", "fr")]
            );
        }

        #[test]
        fn the_legacy_breaker_of_a_trailer_naming_no_crate_is_found_beside_the_drop() {
            // breaker_languages_trailer_without_app: git's reading of an
            // empty trailer is the key, `: ` and nothing.
            let verdicts = dropped(
                &[change("atomos-alpha", true, &["de", "fr"], &["de"])],
                "Languages-Dropped: \n",
            );
            assert_eq!(
                verdicts[0],
                Verdict {
                    finding: "a Languages-Dropped trailer names no app's crate: \"\" (the \
                              desktop's rulebook, R9.5; \u{a7}9)"
                        .to_owned(),
                    note: None,
                    action:
                        "write it as \"Languages-Dropped: <the app's crate> <languages>\", one \
                         trailer per app"
                            .to_owned(),
                }
            );
            assert_eq!(verdicts[1].finding, drops("fr", "atomos-alpha"));
            assert_eq!(verdicts.len(), 2);
        }

        #[test]
        fn the_legacy_breaker_of_a_language_named_and_not_dropped_is_found() {
            // breaker_languages_named_not_dropped.
            let verdicts = dropped(
                &[change("atomos-alpha", true, &["de"], &["de", "fr"])],
                "Languages-Dropped: atomos-alpha fr\n",
            );
            let said: Vec<&str> = verdicts
                .iter()
                .map(|verdict| verdict.finding.as_str())
                .collect();
            assert_eq!(said, [names("atomos-alpha", "fr")]);
        }

        #[test]
        fn disagreements_come_unnamed_first_then_drops_in_order_then_names_by_crate() {
            // The legacy's order; its names came in the order of a bash
            // associative array, which is none, and come by the crate's name
            // here.
            let said = disagreements(
                &[
                    change("atomos-gamma", true, &["de", "fr"], &["de"]),
                    change("atomos-beta", true, &["it"], &[]),
                ],
                "Languages-Dropped: zeta x\nLanguages-Dropped: Zeta de\nSigned-off-by: someone\n\
                 Languages-Dropped: alpha de\nLanguages-Dropped: -x\n",
            );
            assert_eq!(
                said,
                [
                    Disagreement::Unnamed {
                        value: "Zeta de".to_owned()
                    },
                    Disagreement::Unnamed {
                        value: "-x".to_owned()
                    },
                    Disagreement::Drops {
                        path: "crates/atomos-gamma/po/LINGUAS".to_owned(),
                        dropped: vec!["fr".to_owned()],
                        app: "atomos-gamma".to_owned(),
                        named: vec![],
                    },
                    Disagreement::Drops {
                        path: "crates/atomos-beta/po/LINGUAS".to_owned(),
                        dropped: vec!["it".to_owned()],
                        app: "atomos-beta".to_owned(),
                        named: vec![],
                    },
                    Disagreement::Names {
                        app: "alpha".to_owned(),
                        languages: "de".to_owned()
                    },
                    Disagreement::Names {
                        app: "zeta".to_owned(),
                        languages: "x".to_owned()
                    },
                ]
            );
        }

        #[test]
        fn the_trailers_are_read_as_the_legacy_read_them() {
            let alpha = [change("atomos-alpha", true, &["de", "fr", "it"], &["it"])];
            // Partition of the keys: any case of the trailer's, no other.
            assert_eq!(LANGUAGES_DROPPED, "Languages-Dropped");
            for key in [
                "Languages-Dropped",
                "languages-dropped",
                "LANGUAGES-DROPPED",
            ] {
                assert_eq!(
                    dropped(&alpha, &format!("{key}: atomos-alpha de fr")),
                    [],
                    "{key}"
                );
            }
            for key in ["Languages-Drop", "Languages-Dropped-By", "Signed-off-by"] {
                assert_eq!(
                    dropped(&alpha, &format!("{key}: atomos-alpha de fr")).len(),
                    1,
                    "{key}"
                );
            }
            // A crate's trailers together, in any order, each language
            // once, a tab or spaces between the crate and its languages.
            for trailers in [
                "Languages-Dropped: atomos-alpha fr\nLanguages-Dropped: atomos-alpha de",
                "Languages-Dropped: atomos-alpha\tfr  de fr",
                "Languages-Dropped: atomos-alpha \t fr de",
            ] {
                assert_eq!(dropped(&alpha, trailers), [], "{trailers:?}");
            }
            // The named languages as the trailers wrote them, one trailer's
            // after the other's; a trailer of a crate alone names nothing.
            let said = disagreements(
                &[],
                "Languages-Dropped: atomos-beta de  fr\nLanguages-Dropped: atomos-beta\n\
                 Languages-Dropped: atomos-beta it\nno colon here",
            );
            assert_eq!(
                said,
                [Disagreement::Names {
                    app: "atomos-beta".to_owned(),
                    languages: "de  fr  it".to_owned()
                }]
            );
            assert_eq!(
                dropped(&[], "Languages-Dropped: atomos-beta")[0].finding,
                "names languages atomos-beta does not drop:  (the desktop's rulebook, R9.5; \u{a7}9)"
            );
            // A crate named and its drop named in part: what it named.
            let verdicts = dropped(&alpha, "Languages-Dropped: atomos-alpha fr nl");
            assert_eq!(verdicts[0].note.as_deref(), Some("named:    fr nl"));
        }

        #[test]
        fn a_trailer_naming_no_crate_is_said_with_its_whole_value() {
            // A departure: the legacy's languages_unnamed said the whole
            // value, and check_dropped_languages, reading that back split on
            // tabs, said it up to its first tab.
            assert_eq!(
                disagreements(&[], "Languages-Dropped: Atomos\tde fr"),
                [Disagreement::Unnamed {
                    value: "Atomos\tde fr".to_owned()
                }]
            );
        }

        #[test]
        fn a_crate_s_name_is_cargo_s_as_a_trailer_gives_it() {
            // Partition of ^[a-z0-9][a-z0-9_-]*$.
            for name in ["a", "0", "atomos-alpha", "a_b", "a-", "9z"] {
                assert!(is_crate(name), "{name:?}");
            }
            for name in ["", "-a", "_a", "A", "atomos-Alpha", "a.b", "\u{e9}", "a/b"] {
                assert!(!is_crate(name), "{name:?}");
            }
        }
    }

    mod raises {
        use super::super::{
            Changed, FORCED, MANIFEST_FORCED, PIN, PinChange, Pinned, Verdict, changed_keys,
            names_release, raised,
        };

        /// A change of `paths`, each in place where `in_place`.
        pub(super) fn changed(paths: &[(&str, bool)]) -> Vec<Changed> {
            paths
                .iter()
                .map(|(path, in_place)| Changed {
                    path: (*path).to_owned(),
                    in_place: *in_place,
                })
                .collect()
        }

        /// The release `release`, pinned.
        pub(super) fn release(release: &str) -> Pinned {
            Pinned::Release(release.to_owned())
        }

        /// A message that says a raise to `to` with its reason.
        pub(super) fn justified(to: &str) -> String {
            format!("build: raise the toolchain to Rust {to}\n\nIt is current stable since today.")
        }

        /// What `raised` gives a change from `from` to `to` of `paths`,
        /// the manifests' `keys` and the locks' `repinned`.
        pub(super) fn judged(
            (from, to): (&Pinned, &Pinned),
            paths: &[(&str, bool)],
            (keys, repinned): (&[(String, String)], &[String]),
            message: Option<&str>,
        ) -> Vec<Verdict> {
            let changed = changed(paths);
            let change = PinChange {
                from,
                to,
                changed: &changed,
                manifests: keys,
                repinned,
            };
            raised(&change, message)
        }

        /// The findings `raised` gives a change of `paths` alone.
        fn found(
            from: &Pinned,
            to: &Pinned,
            paths: &[(&str, bool)],
            message: Option<&str>,
        ) -> Vec<String> {
            judged((from, to), paths, (&[], &[]), message)
                .into_iter()
                .map(|verdict| verdict.finding)
                .collect()
        }

        /// Verifies: REQ-CI-23. Technique: state transition -- the pin
        /// before and after: kept, absent, a release, refused; its file
        /// changed or not. Oracle: specification (§2) -- every change of
        /// the pin's file is judged by what rides along, one whose release
        /// stays and one that removes the pin too; its message is judged
        /// where the release moves alone.
        #[test]
        fn every_change_of_the_pin_s_file_is_judged_and_a_change_without_it_is_not() {
            let riders = [(PIN, true), ("docs/a.md", true)];
            let fix = Some("fix: x");
            let (old, new) = (release("1.100.1"), release("1.101.0"));
            assert_eq!(
                found(&old, &old, &[("docs/a.md", true)], fix),
                Vec::<String>::new()
            );
            assert_eq!(found(&old, &old, &[(PIN, true)], fix), Vec::<String>::new());
            let ridden = |what: &str| {
                format!("{what}, and 1 path(s) or key(s) a release does not force (\u{a7}2)")
            };
            let kept = |release: &str| {
                ridden(&format!(
                    "changes rust-toolchain.toml and keeps its release, {release}"
                ))
            };
            let moved = |from: &str, to: &str| {
                ridden(&format!("changes the pinned release from {from} to {to}"))
            };
            assert_eq!(found(&old, &old, &riders, fix), [kept("1.100.1")]);
            assert_eq!(
                found(&Pinned::Refused, &Pinned::Refused, &riders, fix),
                [kept("a pin its reader refuses")]
            );
            assert_eq!(
                found(&old, &Pinned::Absent, &riders, fix),
                [moved("1.100.1", "none")]
            );
            assert_eq!(
                found(&Pinned::Absent, &new, &riders, None),
                [moved("none", "1.101.0")]
            );
            assert_eq!(
                found(&old, &Pinned::Refused, &riders, None),
                [moved("1.100.1", "a pin its reader refuses")]
            );
            // A change to a refused pin names no release, and is a raise in
            // its type and its body all the same.
            assert_eq!(
                found(
                    &old,
                    &Pinned::Refused,
                    &[(PIN, true)],
                    Some("build: x\n\nWhy.")
                ),
                Vec::<String>::new()
            );
            assert_eq!(
                found(&Pinned::Refused, &new, &[(PIN, true)], Some("fix: x")).len(),
                1
            );
        }

        /// Verifies: REQ-CI-23. Technique: partition of a raise's paths and
        /// keys -- the pin, each path of FORCED, a Rust source in place, each
        /// key of `MANIFEST_FORCED` and one beneath it, and the riders: a
        /// source added, a document, a member's manifest, a list not forced,
        /// another key of the manifest. Oracle: specification (§2's own
        /// commit, the closed lists).
        #[test]
        fn a_raise_changes_the_pin_and_what_the_release_forces_alone() {
            let mut forced: Vec<(&str, bool)> =
                FORCED.iter().map(|(path, _)| (*path, true)).collect();
            forced.extend([
                (PIN, true),
                ("crates/atomos-a/src/lib.rs", true),
                ("fuzz/targets/x.rs", true),
                ("Cargo.lock", false),
            ]);
            let pair = |manifest: &str, key: &str| (manifest.to_owned(), key.to_owned());
            let keys: Vec<(String, String)> = MANIFEST_FORCED
                .iter()
                .flat_map(|(manifest, keys)| keys.iter().map(|key| pair(manifest, key)))
                .chain([
                    pair("Cargo.toml", "workspace.lints.clippy.new_lint"),
                    pair("fuzz/Cargo.toml", "lints.rust.new_lint"),
                ])
                .collect();
            let message = justified("1.101.0");
            let (old, new) = (release("1.100.1"), release("1.101.0"));
            assert_eq!(
                judged((&old, &new), &forced, (&keys, &[]), Some(&message)),
                []
            );
            let mut ridden = forced.clone();
            ridden.extend([
                ("crates/atomos-a/src/new.rs", false),
                ("docs/a.md", true),
                ("crates/atomos-a/Cargo.toml", true),
                ("ci/pauses.tsv", true),
            ]);
            let mut more = keys.clone();
            more.extend([
                pair("Cargo.toml", "profile.release.lto"),
                pair("Cargo.toml", "workspace.lintsx"),
                pair("Cargo.toml", "lints.rust.x"),
                pair("fuzz/Cargo.toml", "workspace.lints"),
                pair("fuzz/Cargo.toml", "package.edition"),
            ]);
            assert_eq!(
                judged((&old, &new), &ridden, (&more, &[]), Some(&message)),
                [Verdict {
                    finding: "changes the pinned release from 1.100.1 to 1.101.0, and 9 path(s) \
                              or key(s) a release does not force (\u{a7}2)"
                        .to_owned(),
                    note: Some(
                        "riders:   crates/atomos-a/src/new.rs docs/a.md crates/atomos-a/Cargo.toml \
                         ci/pauses.tsv Cargo.toml:profile.release.lto Cargo.toml:workspace.lintsx \
                         Cargo.toml:lints.rust.x fuzz/Cargo.toml:workspace.lints \
                         fuzz/Cargo.toml:package.edition"
                            .to_owned()
                    ),
                    action: "a change of the pin is its own commit, to be reverted alone: commit \
                             the rest before or after it; beside the pin it changes only a Rust \
                             source in place, Cargo.toml, fuzz/Cargo.toml, Cargo.lock, \
                             fuzz/Cargo.lock, crates/atomos-epoch/data/resolved-features.tsv, \
                             clippy.toml, ci/coverage-gaps.tsv, ci/coverage-regions.tsv, \
                             ci/pins.tsv, and of \
                             Cargo.toml workspace.package.rust-version and workspace.lints, of \
                             fuzz/Cargo.toml lints alone"
                        .to_owned(),
                }]
            );
        }

        /// Verifies: REQ-CI-23. Technique: partition -- a key added,
        /// removed, changed, one in a nested table, a table added and one
        /// removed, a table that becomes a value, an array changed whole,
        /// and each side its reader refuses. Oracle: specification -- the
        /// keys whose values differ, dotted, by name.
        #[test]
        fn the_keys_a_manifest_changes_are_each_value_that_differs() {
            let before = "[workspace.package]\nrust-version = \"1.100.1\"\nedition = \"2024\"\n\
                          [profile.release]\nlto = true\n[a]\nlist = [1, 2]\ngone = 1\n\
                          [old]\nx = 1\n[c]\nd = { e = 1 }\n";
            let after = "[workspace.package]\nrust-version = \"1.101.0\"\nedition = \"2024\"\n\
                         [profile.release]\nlto = false\n[a]\nlist = [1, 3]\nnew = { b = 1 }\n\
                         [c]\nd = 2\n";
            assert_eq!(
                changed_keys(before, after),
                [
                    "a.gone",
                    "a.list",
                    "a.new.b",
                    "c.d",
                    "old.x",
                    "profile.release.lto",
                    "workspace.package.rust-version"
                ]
            );
            assert_eq!(changed_keys(before, before), Vec::<String>::new());
            assert!(changed_keys("[", after)[0].starts_with("(the manifest before, unread: "));
            assert!(changed_keys(before, "a = ")[0].starts_with("(the manifest after, unread: "));
        }

        /// Verifies: REQ-CI-23. Technique: partition -- locks written anew
        /// with the same packages, and a package moved in each. Oracle:
        /// specification (§2: a raise can be reverted alone; §4: a
        /// dependency's change is a commit that says why) -- the case of
        /// the raise to 1.100.1, which moved three packages for advisories.
        #[test]
        fn a_raise_moves_no_package_its_locks_pin() {
            let paths = [(PIN, true), ("Cargo.lock", true), ("fuzz/Cargo.lock", true)];
            let message = justified("1.101.0");
            let (old, new) = (release("1.100.1"), release("1.101.0"));
            assert_eq!(judged((&old, &new), &paths, (&[], &[]), Some(&message)), []);
            let repinned = [
                "Cargo.lock: -libz-sys 1.1.31".to_owned(),
                "Cargo.lock: +libz-sys 1.1.33".to_owned(),
                "fuzz/Cargo.lock: -rustix 1.1.5".to_owned(),
            ];
            assert_eq!(
                judged((&old, &new), &paths, (&[], &repinned), Some(&message)),
                [Verdict {
                    finding: "changes the pinned release from 1.100.1 to 1.101.0, and 3 \
                              package(s) its locks pin (\u{a7}2, \u{a7}4)"
                        .to_owned(),
                    note: Some(
                        "repinned: Cargo.lock: -libz-sys 1.1.31; Cargo.lock: +libz-sys 1.1.33; \
                         fuzz/Cargo.lock: -rustix 1.1.5"
                            .to_owned()
                    ),
                    action: "a change of the pin moves no package of a lock: update the \
                             dependencies in a commit of their own, before or after it, which \
                             says why (\u{a7}4)"
                        .to_owned(),
                }]
            );
            // A change of the pin's file that keeps its release moves none
            // either; without the pin's file, the locks are a dependency's
            // own commit, not judged here.
            assert_eq!(
                judged((&new, &new), &paths, (&[], &repinned), None)[0].finding,
                "changes rust-toolchain.toml and keeps its release, 1.101.0, and 3 package(s) its \
                 locks pin (\u{a7}2, \u{a7}4)"
            );
            assert_eq!(
                judged((&new, &new), &paths[1..], (&[], &repinned), None),
                []
            );
        }

        /// Verifies: REQ-CI-23. Technique: partition -- the type, the
        /// release named and the body each missing in turn, and all three; a
        /// body of the hook's comments alone. Oracle: specification (§2's
        /// own justification).
        #[test]
        fn a_raise_s_message_is_a_build_naming_the_release_with_a_body() {
            let pin = [(PIN, true)];
            let (old, new) = (release("1.100.1"), release("1.101.0"));
            let judge = |message: &str| found(&old, &new, &pin, Some(message));
            let said = |missing: &str| {
                vec![format!(
                    "changes the pinned release from 1.100.1 to 1.101.0, and its message does not \
                     say so with its reason: {missing} (\u{a7}2)"
                )]
            };
            assert_eq!(judge(&justified("1.101.0")), Vec::<String>::new());
            assert_eq!(
                judge("build(ci)!: Rust 1.101.0\n\nWhy."),
                Vec::<String>::new()
            );
            assert_eq!(
                judge("feat: raise Rust to 1.101.0\n\nWhy."),
                said("its type is \"feat\", not build")
            );
            assert_eq!(
                judge("build: raise Rust\n\nWhy 1.101.0."),
                said("its subject does not name 1.101.0")
            );
            assert_eq!(judge("build: Rust 1.101.0\n\n  \n"), said("it has no body"));
            assert_eq!(
                judge("build: Rust 1.101.0\n\n# Please enter the commit message.\n#\n"),
                said("it has no body")
            );
            assert_eq!(
                judge("chore: x"),
                said(
                    "its type is \"chore\", not build; its subject does not name 1.101.0; it has \
                     no body"
                )
            );
            // A change staged and not yet committed has no message to judge.
            assert_eq!(found(&old, &new, &pin, None), Vec::<String>::new());
            let verdicts = judged((&old, &new), &pin, (&[], &[]), Some("x"));
            assert_eq!(
                verdicts[0].action,
                "write it as \"build: raise the toolchain to Rust 1.101.0\", its body saying why: \
                 the release's fixes, and what it forces"
            );
        }

        /// Verifies: REQ-CI-23. Technique: boundary -- the characters on
        /// either side of the release. Oracle: specification -- the release
        /// is named as a whole word, never as a part of a longer version.
        #[test]
        fn a_release_is_named_as_a_whole_word() {
            for subject in [
                "1.101.0",
                "to 1.101.0",
                "to Rust 1.101.0.",
                "(1.101.0)",
                "1.101.0, current",
                "1.101.0.x",
                "Rust-1.101.0",
            ] {
                assert!(names_release(subject, "1.101.0"), "{subject:?}");
            }
            for subject in [
                "",
                "1.101.01",
                "11.101.0",
                "v1.101.0",
                "0.1.101.0",
                "1.101.0.1",
                "1.101.0a",
                "1.101",
                "1.101.0\u{e9}",
            ] {
                assert!(!names_release(subject, "1.101.0"), "{subject:?}");
            }
            assert!(!names_release("anything", ""));
        }
    }

    // Property tests: the form, the length and the invisible characters
    // against the specification; the trailers against the change they name.
    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_subject_of_the_form_is_a_conventional_commit(
            kind in proptest::sample::select(TYPES),
            scope in proptest::option::of("[a-z0-9._-]{1,8}"),
            bang in any::<bool>(),
            text in "[^ \n][^\n]{0,40}",
        ) {
            let scope = scope.map_or_default(|scope| format!("({scope})"));
            let bang = if bang { "!" } else { "" };
            let subject = format!("{kind}{scope}{bang}: {text}");
            prop_assert!(!finds(&subject, NOT_CONVENTIONAL), "{:?}", subject);
        }

        #[test]
        fn a_subject_is_found_too_long_exactly_past_seventy_two_characters(
            subject in "[^\n]{0,100}",
        ) {
            let length = subject.chars().count();
            let said = format!("subject is {length} characters, the limit is {SUBJECT_MOST} (\u{a7}9)");
            prop_assert_eq!(finds(&subject, &said), length > SUBJECT_MOST);
        }

        #[test]
        fn an_invisible_character_anywhere_is_found_and_none_is_found_without(
            text in "[a-z :\n]{0,60}",
            invisible in "\\p{Cf}",
            at in any::<proptest::sample::Index>(),
        ) {
            let message = format!("fix: x\n\n{text}");
            prop_assert!(!finds(&message, INVISIBLE));
            let mut with = message.clone();
            with.insert_str(at.index(message.len() + 1), &invisible);
            prop_assert!(finds(&with, INVISIBLE), "{:?}", with);
        }

        #[test]
        fn line_ends_after_any_message_change_none_of_its_verdicts(
            message in "(?s).{0,120}",
            ends in 0..4_usize,
        ) {
            let verdicts = judged(&message, "");
            prop_assert_eq!(judged(&format!("{message}{}", "\n".repeat(ends)), ""), verdicts.clone());
            prop_assert!(verdicts.iter().all(|verdict| !verdict.action.is_empty()));
        }

        /// Verifies: REQ-CI-23. Technique: property, metamorphic against the
        /// port. Oracle: the port's expression over trailers, the one the
        /// shell's stage held (`(?m)^[a-z][a-z-]*-by:.*\b(claude|...)\b` over
        /// the message as grep reads it): whatever lines git reads as the
        /// closing block -- any of the message's, or none --, every message
        /// it found is found here too.
        #[test]
        fn every_message_the_port_s_trailer_expression_found_is_found(
            lines in proptest::collection::vec(
                proptest::sample::select(vec![
                    "Co-Authored-By: Claude <noreply@example.org>",
                    "co-authored-by: someone gpt",
                    "Signed-off-by: An Assistant",
                    "X-by: \u{131}a",
                    "\u{17f}-by: claude",
                    "Reviewed-by: Kai",
                    "Languages-Dropped: atomos-alpha de",
                    "Gated: stage 1",
                    "Plain prose, by claude.",
                    "",
                ]),
                0..6,
            ),
            read in proptest::collection::vec(any::<bool>(), 6),
        ) {
            let port = Regex::new(
                r"(?m)^[a-z][a-z-]*-by:.*\b(?:claude|gpt|chatgpt|copilot|assistant|anthropic|openai|gemini|llm|ai)\b",
            )
            .expect("the port's expression");
            let message = format!("fix: x\n\nWhy.\n\n{}", lines.join("\n"));
            let trailers = lines
                .iter()
                .zip(&read)
                .filter(|(_, read)| **read)
                .map(|(line, _)| *line)
                .collect::<Vec<&str>>()
                .join("\n");
            let outside = OUTSIDE_WORDS.as_ref().expect("built");
            if port.is_match(&as_grep_reads(outside, &message)) {
                prop_assert!(
                    finds_with(&message, &trailers, AI_MENTION),
                    "{:?} {:?}",
                    message,
                    trailers
                );
            }
        }

        /// Verifies: REQ-CI-23. Technique: property. Oracle: specification
        /// (§9) -- a closing block of the vocabulary's trailers alone
        /// passes; one key more, of any spelling but the vocabulary's, is
        /// found by its name.
        #[test]
        fn a_block_is_found_exactly_where_it_holds_a_key_outside_the_vocabulary(
            values in proptest::collection::vec("[a-z -]{0,12}", 0..4),
            key in "[A-Za-z][A-Za-z0-9-]{0,16}",
        ) {
            let trailers = values
                .iter()
                .map(|value| [TRAILERS[0], ": ", value, "\n"].concat())
                .collect::<String>();
            let said = |trailers: &str| -> Vec<String> {
                judged("fix: x\n\nWhy.", trailers)
                    .into_iter()
                    .map(|verdict| verdict.finding)
                    .collect()
            };
            prop_assert_eq!(said(&trailers), Vec::<String>::new());
            let more = format!("{trailers}{key}: x\n");
            let expected: Vec<String> = if TRAILERS.contains(&key.as_str()) {
                Vec::new()
            } else {
                vec![format!(
                    "carries a trailer the vocabulary does not hold: {key} (\u{a7}9)"
                )]
            };
            prop_assert_eq!(said(&more), expected);
        }

        /// Verifies: REQ-CI-23. Technique: property. Oracle: specification
        /// (§2) -- a change of the pin, its release kept or raised, and of
        /// any part of what a release forces, justified, passes; any path beside them that is no Rust
        /// source changed in place is named as a rider, each once.
        #[test]
        fn a_change_of_the_pin_is_found_exactly_where_a_path_rides_along(
            kept in any::<bool>(),
            forced in proptest::sample::subsequence(
                super::FORCED.iter().map(|(path, _)| *path).collect::<Vec<_>>(),
                0..=super::FORCED.len(),
            ),
            sources in proptest::collection::btree_set("crates/[a-z]{1,6}/src/[a-z]{1,6}\\.rs", 0..4),
            riders in proptest::collection::btree_set("(docs|ci|crates/[a-z]{1,4})/[a-z]{1,6}\\.(md|tsv|toml)", 0..4),
        ) {
            let mut paths: Vec<(&str, bool)> = vec![(super::PIN, true)];
            paths.extend(forced.iter().map(|path| (*path, true)));
            paths.extend(sources.iter().map(|path| (path.as_str(), true)));
            let message = raises::justified("1.101.0");
            // A release kept or raised: the riders are judged alike.
            let old = raises::release("1.100.1");
            let new = raises::release(if kept { "1.100.1" } else { "1.101.0" });
            let judge = |paths: &[(&str, bool)]| {
                raises::judged((&old, &new), paths, (&[], &[]), Some(&message))
            };
            prop_assert_eq!(judge(&paths), []);
            let added: Vec<(&str, bool)> = sources.iter().map(|path| (path.as_str(), false)).collect();
            let ridden: Vec<&str> = riders
                .iter()
                .map(String::as_str)
                .filter(|path| !super::FORCED.iter().any(|(forced, _)| forced == path))
                .chain(added.iter().map(|(path, _)| *path))
                .collect();
            paths.extend(riders.iter().map(|path| (path.as_str(), true)));
            paths.extend(added);
            let verdicts = judge(&paths);
            prop_assert_eq!(verdicts.len(), usize::from(!ridden.is_empty()));
            if let Some(verdict) = verdicts.first() {
                prop_assert_eq!(verdict.note.clone(), Some(format!("riders:   {}", ridden.join(" "))));
            }
        }

        #[test]
        fn the_languages_of_any_list_are_sorted_once_each_and_read_again_alike(
            list in "[a-z_@#A-Z \t\r\n]{0,80}",
        ) {
            let read = languages(&list);
            prop_assert!(read.windows(2).all(|pair| pair[0] < pair[1]));
            prop_assert!(read.iter().all(|word| !word.is_empty()
                && !word.contains([' ', '\t', '\r', '\n', '#'])));
            prop_assert_eq!(languages(&read.join("\n")), read);
        }

        #[test]
        fn trailers_naming_exactly_each_drop_agree_and_one_language_less_is_found(
            lists in proptest::collection::vec(
                (
                    proptest::collection::btree_set("[a-z]{2}", 0..5),
                    proptest::collection::btree_set("[a-z]{2}", 0..5),
                ),
                1..4,
            ),
        ) {
            let changes: Vec<ListChange> = lists
                .iter()
                .enumerate()
                .map(|(number, (before, after))| ListChange {
                    path: format!("crates/app-{number}/po/LINGUAS"),
                    app: format!("app-{number}"),
                    app_remains: true,
                    before: before.iter().cloned().collect(),
                    after: after.iter().cloned().collect(),
                })
                .collect();
            let named: Vec<(String, Vec<String>)> = changes
                .iter()
                .map(|change| {
                    let gone = change
                        .before
                        .iter()
                        .filter(|language| !change.after.contains(language))
                        .cloned()
                        .collect();
                    (change.app.clone(), gone)
                })
                .filter(|(_, gone): &(String, Vec<String>)| !gone.is_empty())
                .collect();
            let trailers = |named: &[(String, Vec<String>)]| -> String {
                named
                    .iter()
                    .rev()
                    .map(|(app, gone)| format!("{LANGUAGES_DROPPED}: {app} {}", gone.join(" ")))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            prop_assert_eq!(dropped(&changes, &trailers(&named)), []);
            if let Some((app, gone)) = named.first() {
                let mut less = named.clone();
                less[0].1.remove(0);
                let verdicts = dropped(&changes, &trailers(&less));
                prop_assert_eq!(verdicts.len(), 1);
                let expected = format!("drops {} from crates/{app}/po/LINGUAS", gone.join(" "));
                prop_assert!(verdicts[0].finding.starts_with(&expected), "{:?}", verdicts);
            }
        }

        #[test]
        fn any_trailers_and_lists_are_judged_without_a_panic(
            trailers in "(?s).{0,200}",
            before in "(?s).{0,60}",
            after in "(?s).{0,60}",
        ) {
            let changes = [ListChange {
                path: "crates/a/po/LINGUAS".to_owned(),
                app: "a".to_owned(),
                app_remains: true,
                before: languages(&before),
                after: languages(&after),
            }];
            let said = disagreements(&changes, &trailers);
            prop_assert_eq!(said.len(), dropped(&changes, &trailers).len());
        }
    }
}
