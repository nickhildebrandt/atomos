// SPDX-License-Identifier: Apache-2.0

//! §9 and the desktop's rulebook, R9.5: what the `commit` stage says of a
//! commit -- of its message, and of the languages its change takes out of
//! an app's `po/LINGUAS` against those its `Languages-Dropped` trailers
//! name.
//!
//! A message is a Conventional Commit: its subject `<type>(<scope>)!:
//! <subject>`, its type one of `feat`, `fix`, `docs`, `style`, `refactor`,
//! `perf`, `test`, `build`, `ci`, `chore` and `revert`, no longer than 72
//! characters, and the line after it blank, or git joins the two into one
//! subject. It carries no invisible formatting character (Unicode's
//! General Category Cf -- a zero-width space, a direction mark), whose line
//! git shows as something other than it stores; no trailer that credits a
//! model, an assistant or the company behind one; and no mention of AI
//! authorship -- without exception (§9).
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
//! messages, the lists before and after, whether an app's crate remains and
//! the trailers `git interpret-trailers --parse` reads, and prefixes each
//! verdict with its commit's label -- a short hash, or the message file's
//! name; a byte of a message that is no UTF-8 the driver reads as U+FFFD,
//! which a subject's form refuses as any other sign. The texts are those of
//! the shell's `commit` stage, word for word.
//!
//! It reads a message as the shell's stage read it in a UTF-8 locale
//! (`C.UTF-8`), measured so over every character Unicode 16 has: the
//! expressions are those of its GNU `grep -E`, and Cf is PCRE2's `\p{Cf}`
//! (`grep -P`) -- PCRE2 10.46 and this crate's `regex` both read Unicode
//! 16.0, and agree on all 170 characters of the category. A subject's
//! length is counted in characters, as bash counts it there. The AI
//! patterns read the message as `grep -i` does: a word's edge, `\b`, where
//! the C library's letters and digits end, and case as the C library pairs
//! it. Where the shell depended on the locale
//! it ran in -- `[a-z]` took `\u{e9}` in `de_DE.UTF-8`, and under `C` a
//! subject's length was its bytes and `\b` stood beside every byte that is
//! no ASCII -- this reads as `C.UTF-8` does, whatever the locale.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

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

/// A trailer that credits someone -- `Co-Authored-By`, `Assisted-by`,
/// `Generated-by`, `Signed-off-by` -- naming a model, an assistant or the
/// company behind one; on a line of its own, in a message as grep reads it
/// ([`as_grep_reads`]).
static AI_TRAILER: Pattern = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[a-z][a-z-]*-by:.*\b(?:claude|gpt|chatgpt|copilot|assistant|anthropic|openai|gemini|llm|ai)\b",
    )
});

/// A mention of AI authorship, within a line, in a message as grep reads
/// it: made with or by a model or its company, "AI-generated" and its kin,
/// and the robot's face (U+1F916).
static AI_MENTION: Pattern = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:generated|written|authored|assisted|created|made) (?:with|by|using) [^.\n]*",
        r"\b(?:claude|chatgpt|gpt-?[0-9.]*|copilot|gemini|openai|anthropic|an? (?:ai|llm|language model))\b",
        r"|\bai[- ](?:generated|assisted|written|authored)\b",
        r"|\x{1F916}",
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
    fn new(finding: impl Into<String>, note: Option<String>, action: impl Into<String>) -> Self {
        Self {
            finding: finding.into(),
            note,
            action: action.into(),
        }
    }
}

/// Every verdict on `message`, in the order the stage says them: the line
/// after the subject not blank, the subject no Conventional Commit, an
/// invisible formatting character, the subject too long, an AI co-author
/// trailer, a mention of AI authorship. `message` is as git gives it; the
/// line ends after its last line are no part of it.
#[must_use]
pub fn judged(message: &str) -> Vec<Verdict> {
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
    let read = built(&mut verdicts, &OUTSIDE_WORDS, "its words")
        .map(|outside| as_grep_reads(outside, message));
    if let Some(read) = &read
        && let Some(pattern) = built(&mut verdicts, &AI_TRAILER, "its trailers")
        && pattern.is_match(read)
    {
        verdicts.push(Verdict::new(
            "carries an AI co-author trailer (\u{a7}9, without exception)",
            None,
            "remove the trailer and amend the commit",
        ));
    }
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
/// each: each line up to a `#`, in words between blanks -- a space, a tab,
/// a carriage return, a vertical tab or a form feed.
#[must_use]
pub fn languages(linguas: &str) -> Vec<String> {
    let named: BTreeSet<&str> = linguas
        .split('\n')
        .map(|line| line.split_once('#').map_or(line, |(kept, _)| kept))
        .flat_map(|line| line.split([' ', '\t', '\r', '\u{b}', '\u{c}']))
        .filter(|word| !word.is_empty())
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
                        "list each message new in the port in po/untranslated.tsv and bless the \
                         translations again; or, where a language is to go, write the trailer \
                         \"{LANGUAGES_DROPPED}: {app} {dropped}\" and say why in the body"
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use regex::Regex;

    use super::{
        LANGUAGES_DROPPED, ListChange, OUTSIDE_WORDS, SUBJECT_MOST, TYPES, as_grep_reads, built,
        disagreements, dropped, judged, languages,
    };

    // The findings and actions of the shell's stage, word for word
    // (ci/legacy.sh, check_one_commit_message and check_dropped_languages):
    // the oracle every test below holds the port to.
    const NOT_BLANK: &str = "the line after the subject is not blank (\u{a7}9)";
    const NOT_CONVENTIONAL: &str = "subject is not a Conventional Commit (\u{a7}9)";
    const INVISIBLE: &str =
        "carries an invisible formatting character (a zero-width space, a direction mark)";
    const AI_TRAILER: &str = "carries an AI co-author trailer (\u{a7}9, without exception)";
    const AI_MENTION: &str = "mentions AI authorship (\u{a7}9, without exception)";

    /// The findings `judged` gives `message`.
    fn findings(message: &str) -> Vec<String> {
        judged(message)
            .into_iter()
            .map(|verdict| verdict.finding)
            .collect()
    }

    /// Whether `judged` finds `finding` in `message`.
    fn finds(message: &str, finding: &str) -> bool {
        findings(message).iter().any(|found| found == finding)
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
        use super::super::{SUBJECT_MOST, TYPES, Verdict, judged};
        use super::{
            AI_MENTION, AI_TRAILER, INVISIBLE, NOT_BLANK, NOT_CONVENTIONAL, findings, finds,
        };

        #[test]
        fn the_legacy_breaker_of_an_unseen_character_is_found_and_nothing_else() {
            // breaker_message_unseen: a zero-width space in the body.
            assert_eq!(
                judged("fix: a subject\n\nzero\u{200b}width\n"),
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
                judged("feat: one language\nwithout a blank line\n"),
                [Verdict {
                    finding: NOT_BLANK.to_owned(),
                    note: Some("found:    without a blank line".to_owned()),
                    action: "git joins the two into one subject; leave a blank line after it"
                        .to_owned(),
                }]
            );
            assert_eq!(
                judged("Added it"),
                [Verdict {
                    finding: NOT_CONVENTIONAL.to_owned(),
                    note: Some("found:    Added it".to_owned()),
                    action:
                        "write it as <type>(<scope>): <subject>, type one of: feat, fix, docs, \
                         style, refactor, perf, test, build, ci, chore, revert"
                            .to_owned(),
                }]
            );
            assert_eq!(judged("feat: fr in"), []);
            assert_eq!(judged("feat: nl in\n"), []);
        }

        #[test]
        fn every_verdict_comes_in_the_legacy_s_order_with_its_action() {
            // Combinatorial: all six kinds at once, in the order the stage
            // said them.
            let subject = format!("Fixed\u{200b} {}", "x".repeat(80));
            let message = format!(
                "{subject}\nsecond\n\nMade with Claude.\n\nCo-authored-by: Claude <noreply@example.org>"
            );
            let verdicts = judged(&message);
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
                        AI_TRAILER,
                        None,
                        Some("remove the trailer and amend the commit")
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
                let verdicts = judged(subject);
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
                let verdicts = judged(&format!("fix: x\n{second}\nbody"));
                assert_eq!(verdicts[0].finding, NOT_BLANK);
                assert_eq!(verdicts[0].note, Some(format!("found:    {second}")));
            }
        }

        #[test]
        fn line_ends_after_the_last_line_are_no_part_of_the_message() {
            // As the shell's command substitution reads it.
            assert_eq!(judged("fix: x\n\n\n"), judged("fix: x"));
            assert_eq!(judged("\n\n"), judged(""));
            assert_eq!(
                judged(""),
                [Verdict {
                    finding: NOT_CONVENTIONAL.to_owned(),
                    note: Some("found:    ".to_owned()),
                    action: judged("x")[0].action.clone(),
                }]
            );
            // A line end before the subject is no line end after the last.
            assert_eq!(findings("\nfix: x"), [NOT_BLANK, NOT_CONVENTIONAL]);
        }

        #[test]
        fn a_trailer_crediting_a_model_is_found_by_each_name_in_any_case() {
            // Partition: each name of the expression, in three cases, under
            // keys of each form; then the near misses it must pass.
            let names = [
                "claude",
                "gpt",
                "chatgpt",
                "copilot",
                "assistant",
                "anthropic",
                "openai",
                "gemini",
                "llm",
                "ai",
            ];
            for name in names {
                for written in [name.to_owned(), name.to_uppercase(), capitalised(name)] {
                    for key in [
                        "Co-Authored-By",
                        "co-authored-by",
                        "Assisted-by",
                        "Signed-off-by",
                        "x-by",
                    ] {
                        let message = format!("fix: x\n\nWhy.\n\n{key}: Someone {written} <a@b>");
                        assert!(finds(&message, AI_TRAILER), "{message:?}");
                    }
                }
            }
            for trailer in [
                "Reviewed-by: Claudette",
                "Reviewed-by: Mai",
                "Reviewed-by: Kai",
                "Co-authored-by: gpt4o",
                "Co-authored-by: claude_x",
                "by: claude",
                "1-by: claude",
                " Co-authored-by: claude",
                "Co-authored-by claude",
                "Co_authored-by: claude",
                "Co-authored-to: claude",
            ] {
                let message = format!("fix: x\n\nWhy.\n\n{trailer}");
                assert!(!finds(&message, AI_TRAILER), "{message:?}");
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
        fn a_trailer_is_read_as_grep_reads_case_and_the_edges_of_words() {
            // The three places the sweep over every character found Unicode's
            // reading and GNU grep's in C.UTF-8 apart, read as grep reads
            // them: the dotless i is an i, the long s an s, the Kelvin sign
            // no k nor a letter of [a-z], the dotted capital I no i; a mark
            // that combines is no letter, so a word ends before it; a letter
            // that is no ASCII is one, so none ends before it.
            for (trailer, found) in [
                ("X-by: a\u{131}", true),
                ("\u{131}-by: claude", true),
                ("\u{17f}-by: claude", true),
                ("X-by: a\u{17f}\u{17f}istant", true),
                ("\u{212a}-by: claude", false),
                ("X-by: a\u{130}", false),
                ("X-by: claude\u{301}", true),
                ("X-by: \u{301}claude", true),
                ("X-by: claude\u{203f}", true),
                ("X-by: \u{e9}claude", false),
                ("X-by: claude\u{e9}", false),
                ("X-by: claude\u{661}", false),
            ] {
                let message = format!("fix: x\n\n{trailer}");
                assert_eq!(finds(&message, AI_TRAILER), found, "{trailer:?}");
            }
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
                        "list each message new in the port in po/untranslated.tsv and bless the \
                         translations again; or, where a language is to go, write the trailer \
                         \"Languages-Dropped: atomos-alpha fr\" and say why in the body"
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
            let verdicts = judged(&message);
            prop_assert_eq!(judged(&format!("{message}{}", "\n".repeat(ends))), verdicts.clone());
            prop_assert!(verdicts.iter().all(|verdict| !verdict.action.is_empty()));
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
