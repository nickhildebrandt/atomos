// SPDX-License-Identifier: Apache-2.0

//! The commit stage (CONTRIBUTING §9, the desktop's rulebook R9.5): every
//! commit message of the scope in Conventional Commits' form, with no
//! invisible formatting character and no attribution to a tool, and every
//! language a commit takes out of an app's `po/LINGUAS` named in its
//! `Languages-Dropped` trailers.
//!
//! What a message must be is `atomos-conformance`'s, pure functions of its
//! text and of the lists of languages ([`atomos_conformance::commits`]);
//! this module reads them with Git. The scope:
//!
//! - **a message's file**, as the commit-msg hook hands it: the message
//!   judged, and the change staged judged against `HEAD` -- or against
//!   `HEAD`'s parent, which an amended commit will have and which the hook
//!   cannot tell apart, so that a message exact against either passes;
//! - **a range**, named: each of its commits, against its parent;
//! - **the block**, by default: its commits since its base
//!   ([`crate::base`]), each against its parent -- never a
//!   commit develop already has, which was judged when it landed; a block
//!   with no commit yet and a change in the tree has its staged change
//!   judged against `HEAD` without a message, so that a staged drop of
//!   languages is a finding naming the trailer its commit is to carry, and
//!   a `LINGUAS` changed and not staged is a finding of its own: the index
//!   is what is judged, and what will be committed.
//!
//! A change Git cannot read fails, and so does a block without a base:
//! the stage never passes what it did not see.

use std::fs::File;
use std::path::Path;

use atomos_conformance::commits::{self as rules, ListChange, Verdict};

use crate::base;
use crate::repository::{self, Error};
use crate::run::Outcome;

/// The apps' language lists, as a pathspec: `*` one directory, never more
/// (Git's own `*` crosses `/`, and would take a test's fixture for an app).
pub const LISTS: &str = ":(glob)crates/*/po/LINGUAS";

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

/// The commit stage over the repository at `root`, handed `arguments` --
/// a message's file, a range, or nothing for the block -- what it found
/// written to `log`, and how the job came out; `named` the base the run was
/// given ([`base::VARIABLE`]), none for the repository's own.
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

/// What the stage says of `arguments`, `named` the base
/// `ATOMOS_AFFECTED_BASE` names: a first argument that is a file readable
/// as it is named, or under `root`, a message's; any other a range, which
/// Git refuses where it names none.
fn judged(root: &Path, arguments: &[String], named: Option<&str>) -> Said {
    let mut said = Said::default();
    let message = arguments.first().and_then(|file| {
        [Path::new(file).to_owned(), root.join(file)]
            .into_iter()
            .find_map(|path| std::fs::read(&path).ok().map(|bytes| (path, bytes)))
    });
    match (arguments.first(), message) {
        (Some(file), Some((path, bytes))) => {
            let label = path
                .file_name()
                .map_or_else(|| file.clone(), |name| name.to_string_lossy().into_owned());
            let message = trimmed(&String::from_utf8_lossy(&bytes));
            said.verdicts(&label, &rules::judged(&message));
            let head = revision(root, &mut said, "HEAD");
            let parent = revision(root, &mut said, "HEAD^");
            dropped(
                root,
                &mut said,
                &label,
                &message,
                head.as_deref(),
                None,
                parent.as_deref(),
            );
        }
        (Some(range), None) => {
            if let Some(judged) = commits_of(root, &mut said, range) {
                said.note(&format!("{judged} commit(s) of {range} judged"));
            }
        }
        (None, _) => block(root, &mut said, named),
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
    let base = match base::resolved(root, named) {
        Ok(base) => base,
        Err(baseless) => {
            said.fail(
                &format!(
                    "the block has no base to compare with: {} (\u{a7}9, \u{a7}10)",
                    atomos_error::said(&baseless)
                ),
                None,
                &baseless.remedy(),
            );
            return;
        }
    };
    let Some(range) = base.commits() else {
        said.note("no commits yet");
        return;
    };
    let since = base.commit().unwrap_or("the root").to_owned();
    let Some(judged) = commits_of(root, said, &range) else {
        return;
    };
    if judged > 0 {
        said.note(&format!(
            "{judged} commit(s) of the block, since {since}, judged"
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
            "no commit of the block since {since}, and no change"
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
    dropped(
        root,
        said,
        "the staged change",
        "",
        head.as_deref(),
        None,
        None,
    );
    said.note(
        "no commit of the block yet: its staged change judged against HEAD, without a message",
    );
}

/// Every commit of `range` judged by its message and the languages it
/// drops: how many, or none where Git could not list them, which is a
/// finding -- never a range without commits.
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
                "name a range that exists; for the block's, mend what Git says (git status \
                 says more)",
            );
            return None;
        }
    };
    let commits = repository::names(&listed);
    for entry in &commits {
        let (commit, message) = entry.split_once('\n').unwrap_or((entry, ""));
        let label = &commit[..commit.len().min(8)];
        let message = trimmed(message);
        said.verdicts(label, &rules::judged(&message));
        let parent = revision(root, said, &format!("{commit}^"));
        dropped(
            root,
            said,
            label,
            &message,
            parent.as_deref(),
            Some(commit),
            None,
        );
    }
    Some(commits.len())
}

/// The languages a change drops against what `message`'s trailers name:
/// `before` against `after`, a commit, or the index where it is none;
/// passed where it is exact against `amended` too. Nothing where there is
/// no `before`: a root commit drops nothing.
fn dropped(
    root: &Path,
    said: &mut Said,
    label: &str,
    message: &str,
    before: Option<&str>,
    after: Option<&str>,
    amended: Option<&str>,
) {
    let Some(before) = before else { return };
    let read = repository::asked(
        root,
        &["interpret-trailers", "--parse"],
        Some(message.as_bytes().to_vec()),
    )
    .and_then(|trailers| {
        Ok((
            String::from_utf8_lossy(&trailers).into_owned(),
            changes(root, before, after)?,
        ))
    });
    let (trailers, changed) = match read {
        Ok(read) => read,
        Err(error) => {
            unjudged(said, label, &error);
            return;
        }
    };
    let verdicts = rules::dropped(&changed, &trailers);
    if verdicts.is_empty() {
        return;
    }
    if let Some(amended) = amended
        && changes(root, amended, after)
            .is_ok_and(|changes| rules::dropped(&changes, &trailers).is_empty())
    {
        return;
    }
    said.verdicts(label, &verdicts);
}

/// A change whose languages Git could not read: a finding, never a list
/// without languages.
fn unjudged(said: &mut Said, label: &str, error: &Error) {
    said.fail(
        &format!(
            "{label}: its languages could not be judged: {} (the desktop's rulebook, R9.5; \
             \u{a7}9, \u{a7}10)",
            atomos_error::said(error)
        ),
        None,
        "make the commits and the index readable (git fsck says what is missing) and run the \
         stage again",
    );
}

/// Each app's list of languages `before` against `after`, a commit, or the
/// index where it is none.
///
/// # Errors
///
/// Git could not compare them or read a list.
fn changes(root: &Path, before: &str, after: Option<&str>) -> Result<Vec<ListChange>, Error> {
    let mut arguments = vec!["diff", "--no-renames", "--name-only", "-z"];
    match after {
        Some(after) => arguments.extend([before, after]),
        None => arguments.extend(["--cached", before]),
    }
    arguments.extend(["--", LISTS]);
    let mut changes = Vec::new();
    for path in repository::names(&repository::asked(root, &arguments, None)?) {
        let app = path
            .strip_prefix("crates/")
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_default()
            .to_owned();
        let app_remains = tracked(root, after, &format!("crates/{app}/Cargo.toml"))?;
        changes.push(ListChange {
            before: listed(root, Some(before), &path)?,
            after: listed(root, after, &path)?,
            path,
            app,
            app_remains,
        });
    }
    Ok(changes)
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

/// Whether `path` is an app's list of languages, `crates/<app>/po/LINGUAS`:
/// one directory under `crates/`, as [`LISTS`] matches it.
fn is_list(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["crates", app, "po", "LINGUAS"] if !app.is_empty())
}

/// A message as the shell's `$(...)` read it: its trailing line ends
/// gone.
fn trimmed(message: &str) -> String {
    message.trim_end_matches('\n').to_owned()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Said, dropped, judged, run};
    use crate::run::Outcome;

    /// The trailer that names the languages a commit drops.
    const TRAILER: &str = "Languages-Dropped";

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

    /// What [`dropped`] says of the last commit against its parent.
    fn last(root: &Path) -> Said {
        let mut said = Said::default();
        let message = message(root);
        dropped(
            root,
            &mut said,
            "breaker",
            &message,
            Some("HEAD~1"),
            Some("HEAD"),
            None,
        );
        said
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
        let arguments = ["MESSAGE".to_owned()];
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
        let said = judged(root, &[file.to_string_lossy().into_owned()], None);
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
        assert!(said.lines[0].starts_with("  FAIL  breaker: its languages could not be judged: "));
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
        let said = judged(root, &["HEAD~1..HEAD".to_owned()], None);
        assert_eq!(said.findings, 0, "{}", text(&said));
        assert_eq!(said.lines, ["        1 commit(s) of HEAD~1..HEAD judged"]);
        let said = judged(root, &["nowhere..HEAD".to_owned()], None);
        assert!(
            said.lines[0].starts_with("  FAIL  the commits of nowhere..HEAD could not be listed")
        );
        // No develop and no base named: no base, never the last commit
        // alone, which is right.
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
        let said = judged(root, &[], None);
        assert_eq!(said.findings, 1, "{}", text(&said));
        assert_eq!(
            said.lines[0],
            "  FAIL  the block has no base to compare with: ATOMOS_AFFECTED_BASE is not set, and \
             the repository has no branch develop to part from (\u{a7}9, \u{a7}10)"
        );
        assert!(said.lines[1].contains("git fetch <remote> develop:develop"));
        // The base given: the block's three commits, the wrong one found.
        let said = judged(root, &[], Some("elsewhere"));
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
            Outcome::Failed("1 finding(s) of the commit messages".to_owned())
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
        // A repository Git cannot read is no repository without commits:
        // its configuration broken, which Git refuses rather than look for
        // another repository above it -- for the block, and for a message's
        // file, whose HEAD cannot be looked for.
        let message = root.join("message");
        std::fs::write(&message, "feat: a message\n").expect("written");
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
        let said = judged(root, &[message.to_string_lossy().into_owned()], None);
        assert!(
            said.lines
                .iter()
                .any(|line| line.starts_with("  FAIL  HEAD could not be looked for: ")),
            "{}",
            text(&said)
        );
    }
}
