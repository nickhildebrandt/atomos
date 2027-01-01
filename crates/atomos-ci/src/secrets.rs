// SPDX-License-Identifier: Apache-2.0

//! The secrets stage (decision 0059, CONTRIBUTING §10): no key, password or
//! token in the repository, and a vault only sealed.
//!
//! What counts as a secret is `atomos-conformance`'s, a pure scan of a
//! file's bytes ([`atomos_secret_patterns`]); this module reads what
//! the scan is handed, with Git:
//!
//! - in the commit and feature tiers, every file that changed since the
//!   block's base ([`crate::base`]) and every file Git does not
//!   yet track, as the working tree holds it -- and, where the index holds
//!   another version of it, that version too: what is staged is what the
//!   next commit takes, whatever the working tree says since;
//! - in the release tier, every file of the index and the working tree;
//! - in every tier, every version of a file each commit since the base
//!   wrote, a merge's against each of its parents: a key a block added and
//!   took out again is in the history develop takes, which is mirrored in
//!   public, though the tree at the end holds none (defect D2 of the CI
//!   research).
//!
//! A change without a base fails, saying how to give one: never a scan of
//! the last commit alone.
//!
//! A test's own key -- a fixture's, a known answer's -- is a row of
//! `ci/secrets-allowed.tsv`: its file, the finding's digest, and why. The
//! digest is the first sixteen hexadecimal digits of the SHA-256 of what
//! was found, its runs of white space as one space each: atomos's one
//! SHA-256, taken in the driver ([`crate::digest`]), which
//! chooses no cryptography of its own (CONTRIBUTING §4:
//! atomos-cryptography is the one crate that does). A row allows that one
//! finding: a second key in the same file is found as any key is. A row
//! whose file is gone, or whose file was read and held no such finding, is
//! a finding of its own, so that the list never outlives what it allows.
//!
//! A row names its file where the tree has it, and speaks of the finding
//! in that file's history too: a version a commit since the base wrote at
//! another path is allowed by it where Git's own renames along the commits
//! after that one -- each a rename whose new version still holds the
//! finding, the last the one from the last commit to the index -- take
//! that path to the row's (`carried`). So a file moves with its row in
//! one change, though a commit before the move, on its way to develop,
//! still wrote it at its old path; a row for the old path is a row whose
//! file is gone. A file written anew at a path a file left, and a version
//! whose finding a rename changed, are carried by no rename, and found. A
//! move Git reads as no rename -- onto a path that was there, less than
//! half the file kept, or two moves crossed -- carries nothing either: its
//! old versions are found, never allowed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

use atomos_secret_patterns::{self as scan, ALLOWED, Suspect};

use crate::base;
use crate::model::Tier;
use crate::repository::{self, Error, RawChange};
use crate::run::Outcome;

/// What a finding of the stage asks of the one who reads it.
const ACTION: &str = "take it out of the repository and out of its history; a test's own key \
                      goes into ci/secrets-allowed.tsv by its finding, with why it is there";

/// How many hexadecimal digits of a text's SHA-256 a row of the list names
/// it by.
const DIGITS: usize = 16;

/// The secrets scan of the repository at `root` for a run of `tier`, what
/// it found written to `log`, and how the job came out; `named` the base
/// the run was given ([`base::VARIABLE`]), none for the repository's own.
#[must_use]
pub fn run(root: &Path, log: File, tier: Tier, named: Option<&str>) -> (Outcome, u64) {
    let (lines, outcome, read) = scanned(root, tier, named);
    crate::run::written(log, &lines);
    (outcome, read)
}

/// The digest of `text` as a row of the list names it: the first sixteen
/// hexadecimal digits of its SHA-256, the driver's one ([`crate::digest`])
/// -- which the runner of the test
/// steps' programs takes its keys by too
/// ([`crate::programs::kept::keys_of`]).
#[must_use]
pub fn digest_of(text: &str) -> String {
    let mut digits = crate::digest::of_bytes(text.as_bytes());
    digits.truncate(DIGITS);
    digits
}

/// A version of a file the scan reads: where it is, where it came from,
/// and its bytes.
struct Version {
    path: String,
    place: Place,
    bytes: Vec<u8>,
}

/// Where a version the scan reads came from.
enum Place {
    /// The working tree.
    Tree,
    /// The index, where its version is not the working tree's.
    Staged,
    /// A blob commits since the base wrote at the path: the object, and
    /// each commit that wrote it there, the newest first.
    Written {
        object: String,
        commits: Vec<String>,
    },
}

/// What [`run`] writes, how the job comes out and how many files and
/// versions it read -- its work, which its time is judged for
/// ([`crate::model::Stage::counted`]) -- `named` the base
/// `ATOMOS_AFFECTED_BASE` names.
fn scanned(root: &Path, tier: Tier, named: Option<&str>) -> (Vec<String>, Outcome, u64) {
    let failed = |why: String, action: &str| {
        (
            vec![
                format!("  FAIL  {why}"),
                format!("        \u{2192} {action}"),
            ],
            Outcome::Failed(why),
            0,
        )
    };
    let base = match base::resolved(root, named) {
        Ok(base) => base,
        Err(baseless) => {
            return failed(
                format!(
                    "secrets: the change has no base to compare with: {}",
                    atomos_error::said(&baseless)
                ),
                &baseless.remedy(),
            );
        }
    };
    let since = base.commit().unwrap_or("the start").to_owned();
    let allowed_text = match std::fs::read_to_string(root.join(ALLOWED)) {
        Ok(text) => text,
        Err(error) => {
            return failed(
                format!(
                    "{ALLOWED} could not be read, and the secrets scan reads it: {} (\u{a7}10)",
                    atomos_error::said(&error)
                ),
                "put the list back: a row a finding a test holds on purpose, with why",
            );
        }
    };
    let range = base.commits();
    let said = versions(root, tier, base.compared())
        .and_then(|current| history(root, range.as_deref()).map(|written| (current, written)))
        .and_then(|(current, written)| {
            reported(root, range.as_deref(), &allowed_text, &current, &written)
        });
    let said = match said {
        Ok(said) => said,
        Err(error) => {
            return failed(
                format!(
                    "secrets: Git could not say what to read: {}",
                    atomos_error::said(&error)
                ),
                "make the repository readable (git status says why) and run the stage again",
            );
        }
    };
    let (lines, findings) = (said.lines, said.findings);
    let read = u64::try_from(said.scanned).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    for line in &lines {
        out.push(format!("  FAIL  {line}"));
        out.push(format!("        \u{2192} {ACTION}"));
    }
    if findings == 0 {
        out.push(format!(
            "        {} file(s) and version(s) since {since} read, no key, password or token in \
             them, every vault sealed",
            said.scanned
        ));
        (out, Outcome::Passed, read)
    } else {
        (
            out,
            Outcome::Failed(format!("{findings} finding(s) of the secrets scan")),
            read,
        )
    }
}

/// What the scan said: a line a finding, and how many files and versions
/// it read.
struct Report {
    lines: Vec<String>,
    findings: usize,
    scanned: usize,
}

/// The files the scan reads in `tier` against `base`, as the working tree
/// holds them, each followed by the index's version where it is another.
///
/// # Errors
///
/// Git could not say.
fn versions(root: &Path, tier: Tier, base: &str) -> Result<Vec<Version>, Error> {
    let names = |said: Vec<u8>| repository::names(&said);
    let mut paths: Vec<String> = match tier {
        Tier::Commit | Tier::Feature => {
            let mut changed = names(repository::asked(
                root,
                &["diff", "--name-only", "-z", "--diff-filter=d", base, "--"],
                None,
            )?);
            changed.extend(names(repository::asked(
                root,
                &[
                    "diff",
                    "--cached",
                    "--name-only",
                    "-z",
                    "--diff-filter=d",
                    base,
                    "--",
                ],
                None,
            )?));
            changed.extend(names(repository::asked(
                root,
                &["ls-files", "-z", "--others", "--exclude-standard"],
                None,
            )?));
            changed
        }
        // A landed tree is no change of its own: the whole tree, as a
        // release's.
        Tier::AfterLanding | Tier::Release => names(repository::asked(
            root,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            None,
        )?),
    };
    let mut seen = BTreeSet::new();
    paths.retain(|path| seen.insert(path.clone()));
    // The index's version is read only where it is not the working
    // tree's: what Git finds changed between the two, each a file the
    // index holds, asked for as `:<path>`.
    let unstaged: BTreeSet<String> = names(repository::asked(
        root,
        &["diff", "--name-only", "-z", "--no-renames"],
        None,
    )?)
    .into_iter()
    .collect();
    let indexed: Vec<String> = paths
        .iter()
        .filter(|path| unstaged.contains(*path))
        .cloned()
        .collect();
    let objects: Vec<String> = indexed.iter().map(|path| format!(":{path}")).collect();
    let mut contents: BTreeMap<String, Vec<u8>> = indexed
        .into_iter()
        .zip(repository::objects(root, &objects)?)
        .collect();
    let mut read = Vec::new();
    for path in paths {
        let on_disk = std::fs::symlink_metadata(root.join(&path))
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|_| std::fs::read(root.join(&path)).ok());
        let in_index = contents
            .remove(&path)
            .filter(|bytes| on_disk.as_ref() != Some(bytes));
        if let Some(bytes) = on_disk {
            read.push(Version {
                path: path.clone(),
                place: Place::Tree,
                bytes,
            });
        }
        if let Some(bytes) = in_index {
            read.push(Version {
                path,
                place: Place::Staged,
                bytes,
            });
        }
    }
    Ok(read)
}

/// Every version of a file a commit of `range` wrote -- the change's
/// commits, none where there is no commit yet -- a blob once for each
/// path it was written at, with every commit that wrote it there, the
/// newest first.
///
/// # Errors
///
/// Git could not say.
fn history(root: &Path, range: Option<&str>) -> Result<Vec<Version>, Error> {
    let Some(range) = range else {
        return Ok(Vec::new());
    };
    let listed = repository::asked(root, &["rev-list", range], None)?;
    // Each version once, in the order first written, with its commits
    // beside it: a version is made with its first writer, never without.
    let mut written: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut place: BTreeMap<(String, String), usize> = BTreeMap::new();
    for commit in String::from_utf8_lossy(&listed).split_whitespace() {
        let changes = repository::difference(
            root,
            &[
                "diff-tree",
                "-r",
                "-m",
                "--root",
                "--no-commit-id",
                "--no-renames",
                "--no-abbrev",
                "--diff-filter=d",
                "-z",
                commit,
            ],
        )?;
        // A submodule's commit is no file.
        for RawChange { path, object, .. } in
            changes.into_iter().filter(|change| change.mode != "160000")
        {
            // A merge writes a path once against each parent it differs
            // from: its commit is named once.
            if let Some(&at) = place.get(&(path.clone(), object.clone())) {
                let commits = &mut written[at].2;
                if commits.last().map(String::as_str) != Some(commit) {
                    commits.push(commit.to_owned());
                }
            } else {
                place.insert((path.clone(), object.clone()), written.len());
                written.push((path, object, vec![commit.to_owned()]));
            }
        }
    }
    let objects: Vec<String> = written
        .iter()
        .map(|(_, object, _)| object.clone())
        .collect();
    let contents = repository::objects(root, &objects)?;
    Ok(written
        .into_iter()
        .zip(contents)
        .map(|((path, object, commits), bytes)| Version {
            path,
            place: Place::Written { object, commits },
            bytes,
        })
        .collect())
}

/// A finding a row allows: its file's path and its digest.
type Key = (String, String);

/// What the scan says of the `current` versions and those the history
/// `written` in `range`, the list `allowed_text` holds the rows of: a line
/// a finding, each named by its text's digest ([`digest_of`]), and a row
/// that is wrong.
///
/// # Errors
///
/// Git could not say where a version of the history went ([`carried`]).
fn reported(
    root: &Path,
    range: Option<&str>,
    allowed_text: &str,
    current: &[Version],
    written: &[Version],
) -> Result<Report, Error> {
    let (allowed, wrong) = scan::allowed_rows(allowed_text);
    let mut lines: Vec<String> = wrong;
    for ((path, _), number) in &allowed {
        if !root.join(path).exists() {
            lines.push(format!(
                "{ALLOWED}:{number}: {path} is no file; remove the line"
            ));
        }
    }
    let read: BTreeSet<&str> = current
        .iter()
        .map(|version| version.path.as_str())
        .collect();
    // Every finding, in the order it was read, with its key.
    let found: Vec<(&Version, Suspect, Key)> = current
        .iter()
        .chain(written)
        .flat_map(|version| {
            scan::scan(&version.path, &version.bytes)
                .into_iter()
                .map(move |suspect| {
                    let digest = digest_of(&scan::fingerprint_input(&suspect.found));
                    (version, suspect, (version.path.clone(), digest))
                })
        })
        .collect();
    // Where a version of the history holds a finding no row names at its
    // path, the rows are followed back through the renames.
    let elsewhere = found.iter().any(|(version, _, key)| {
        matches!(version.place, Place::Written { .. }) && !allowed.contains_key(key)
    });
    let held = match range.filter(|_| elsewhere) {
        Some(range) => {
            // The index's version of a path: the one read as staged where
            // the working tree's is another, else the working tree's.
            let indexed: BTreeSet<&str> = current
                .iter()
                .filter(|version| matches!(version.place, Place::Staged))
                .map(|version| version.path.as_str())
                .collect();
            let rows: BTreeSet<Key> = allowed.keys().cloned().collect();
            carried(root, range, &rows, &found, &indexed)?
        }
        None => BTreeMap::new(),
    };
    let mut used = BTreeSet::new();
    let mut said = BTreeSet::new();
    for (version, Suspect { line, what, .. }, key) in &found {
        if allowed.contains_key(key) {
            used.insert(key.clone());
            continue;
        }
        // A version of the history is allowed where every commit that
        // wrote it carries its finding to a row; else it is said at the
        // first that does not, by its commit's first twelve digits.
        let path = &version.path;
        let label = match &version.place {
            Place::Tree => path.clone(),
            Place::Staged => format!("{path} (staged)"),
            Place::Written { commits, .. } => {
                let Some(commit) = commits
                    .iter()
                    .find(|commit| !held.get(*commit).is_some_and(|keys| keys.contains(key)))
                else {
                    continue;
                };
                format!("{}:{path}", &commit[..commit.len().min(12)])
            }
        };
        if !said.insert(key.clone()) {
            continue;
        }
        lines.push(format!("{label}:{line}: {what} [finding {}]", key.1));
    }
    for ((path, value), number) in &allowed {
        if read.contains(path.as_str()) && !used.contains(&(path.clone(), value.clone())) {
            lines.push(format!(
                "{ALLOWED}:{number}: {path} holds no finding {value}; remove the line"
            ));
        }
    }
    Ok(Report {
        findings: lines.len(),
        lines,
        scanned: current.len() + written.len(),
    })
}

/// For each commit of `range`, the findings -- a path and a digest -- that
/// the `rows` allow in its tree by Git's own renames after it: from the
/// index, which holds the rows' files, back step by step, each commit
/// before its parents, each step's renames read against each parent within
/// the change ([`pulled`]), so that one line of descent to the index
/// carries a finding. A rename carries a finding only where the new
/// version holds it (`found`, every finding the scan made): the commit's
/// own, or at the last step the index's -- the version read as staged for
/// a path of `indexed`, else the working tree's, which is the index's.
/// Git finds every rename, however many paths a step changes (`-l0`), so
/// that no host's `diff.renameLimit` decides; a commit's step is searched
/// for renames only where it adds a path the findings after it stand at.
///
/// # Errors
///
/// Git could not say.
fn carried(
    root: &Path,
    range: &str,
    rows: &BTreeSet<Key>,
    found: &[(&Version, Suspect, Key)],
    indexed: &BTreeSet<&str>,
) -> Result<BTreeMap<String, BTreeSet<Key>>, Error> {
    let mut staged: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut written: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    for (version, _, (path, digest)) in found {
        let (path, digest) = (path.as_str(), digest.as_str());
        match &version.place {
            Place::Written { object, .. } => {
                written.insert((path, object.as_str(), digest));
            }
            Place::Staged => {
                staged.insert((path, digest));
            }
            Place::Tree if !indexed.contains(path) => {
                staged.insert((path, digest));
            }
            Place::Tree => {}
        }
    }
    let listed = repository::asked(
        root,
        &["rev-list", "--topo-order", "--parents", range],
        None,
    )?;
    let listed = String::from_utf8_lossy(&listed);
    // Each commit and its parents, every child before its parents: the
    // first the newest, the one the index is staged on.
    let graph: Vec<Vec<&str>> = listed
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<&str>>())
        .filter(|commits| !commits.is_empty())
        .collect();
    let within: BTreeSet<&str> = graph.iter().map(|commits| commits[0]).collect();
    let last = repository::difference(
        root,
        &[
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-abbrev",
            "-M",
            "-l0",
            "HEAD",
        ],
    )?;
    let mut held: BTreeMap<String, BTreeSet<Key>> = BTreeMap::new();
    for (place, commits) in graph.iter().enumerate() {
        let (child, parents) = (commits[0], &commits[1..]);
        if place == 0 {
            let from_the_index = pulled(rows, &last, |change, digest| {
                staged.contains(&(change.path.as_str(), digest))
            });
            held.insert(child.to_owned(), from_the_index);
        }
        let after = held.get(child).cloned().unwrap_or_default();
        if after.is_empty() {
            continue;
        }
        for parent in parents.iter().filter(|parent| within.contains(**parent)) {
            // Only a step that adds a path the findings stand at can have
            // renamed one there: every other step passes them on as they
            // are, and Git's search for renames, quadratic in the paths a
            // step adds and takes out, is asked of none of them.
            let added = repository::difference(
                root,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--no-commit-id",
                    "--no-abbrev",
                    "--no-renames",
                    "--diff-filter=A",
                    parent,
                    child,
                ],
            )?;
            let arrived = added
                .iter()
                .any(|change| after.iter().any(|(path, _)| *path == change.path));
            if !arrived {
                held.entry((*parent).to_owned())
                    .or_default()
                    .extend(after.iter().cloned());
                continue;
            }
            let step = repository::difference(
                root,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--no-commit-id",
                    "--no-abbrev",
                    "-M",
                    "-l0",
                    parent,
                    child,
                ],
            )?;
            let before = pulled(&after, &step, |change, digest| {
                written.contains(&(change.path.as_str(), change.object.as_str(), digest))
            });
            held.entry((*parent).to_owned()).or_default().extend(before);
        }
    }
    Ok(held)
}

/// The findings a tree holds by the findings `after` that the tree after
/// it holds, `step` what changed between the two: each path that was
/// there before, and a rename's old path where its new version still holds
/// the finding (`holds`). A path added in the step was not there.
fn pulled(
    after: &BTreeSet<Key>,
    step: &[RawChange],
    holds: impl Fn(&RawChange, &str) -> bool,
) -> BTreeSet<Key> {
    let came: BTreeSet<&str> = step
        .iter()
        .filter(|change| matches!(change.status, 'A' | 'R'))
        .map(|change| change.path.as_str())
        .collect();
    let mut before: BTreeSet<Key> = after
        .iter()
        .filter(|(path, _)| !came.contains(path.as_str()))
        .cloned()
        .collect();
    let renamed = step.iter().filter_map(|change| {
        change
            .from
            .as_ref()
            .filter(|_| change.status == 'R')
            .map(|from| (change, from))
    });
    for (change, from) in renamed {
        before.extend(
            after
                .iter()
                .filter(|(path, digest)| *path == change.path && holds(change, digest))
                .map(|(_, digest)| (from.clone(), digest.clone())),
        );
    }
    before
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::Path;

    use super::{digest_of, run, scanned};
    use crate::model::Tier;
    use crate::run::Outcome;

    /// A private key's body, its armour put together where it is used, so
    /// that this file holds no key whole (as `secrets.rs`'s own cases).
    const BODY: &str = concat!(
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
        "C7VJTUt9Us8cKj"
    );

    /// A private key, armoured, with `body`.
    fn key(body: &str) -> String {
        format!("-----BEGIN {}-----\n{body}\n", "PRIVATE KEY")
    }

    /// Git asked in `root`, by a person of the test's own.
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

    /// `text` written to `path` under `root`.
    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// A repository of the test's own with an empty list, committed on
    /// develop: the base.
    fn repository() -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        write(root, "ci/secrets-allowed.tsv", "# the list\n");
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "chore: the base"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        (directory, base)
    }

    /// Where a fixture's file is before its move, and after it.
    const OLD: &str = "old/fixture.pem";
    const NEW: &str = "new/fixture.pem";

    /// A fixture's file holding `key` after twenty lines of its own, so
    /// that Git reads it as the same file when its key is changed.
    fn fixture_file(key: &str) -> String {
        let mut text = String::new();
        for number in 0..20 {
            writeln!(text, "# the fixture's line {number}").expect("written");
        }
        text.push_str(key);
        text
    }

    /// The digest of `key`'s finding.
    fn finding(key: &str) -> String {
        digest_of(&atomos_secret_patterns::fingerprint_input(key.trim_end()))
    }

    /// The list holding a row for each of `rows`, a path and a digest.
    fn listed(root: &Path, rows: &[(&str, &str)]) {
        let mut text = String::new();
        for (path, digest) in rows {
            writeln!(text, "{path}\t{digest}\ta test's key").expect("written");
        }
        write(root, "ci/secrets-allowed.tsv", &text);
    }

    /// `from` moved to `to` by Git, staged.
    fn moved(root: &Path, from: &str, to: &str) {
        let parent = Path::new(to).parent().expect("a directory");
        std::fs::create_dir_all(root.join(parent)).expect("made");
        git(root, &["mv", from, to]);
    }

    /// A repository whose base holds a fixture at [`OLD`] with its row, and
    /// one commit after the base that writes the file again there, as a
    /// block before a move does: the repository, the base, that commit and
    /// the finding's digest.
    fn before_a_move() -> (tempfile::TempDir, String, String, String) {
        let (directory, _) = repository();
        let root = directory.path();
        let digest = finding(&key(BODY));
        write(root, OLD, &fixture_file(&key(BODY)));
        listed(root, &[(OLD, &digest)]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "test: a fixture"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        write(root, OLD, &format!("# said\n{}", fixture_file(&key(BODY))));
        git(root, &["commit", "-q", "-am", "test: the fixture said"]);
        let before = git(root, &["rev-parse", "HEAD"]);
        (directory, base, before, digest)
    }

    /// The scan of `root` against `base`, which passes.
    fn passes(root: &Path, base: &str) {
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(base));
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
    }

    /// The findings of the scan of `root` against `base`, without the
    /// action said under each.
    fn findings(root: &Path, base: &str) -> Vec<String> {
        let (lines, _, _) = scanned(root, Tier::Commit, Some(base));
        lines
            .into_iter()
            .filter_map(|line| line.strip_prefix("  FAIL  ").map(str::to_owned))
            .collect()
    }

    /// Verifies: REQ-CI-26, C-SECRET-5. Technique: state-transition. Oracle: specification.
    /// Decision 0059 and D2: a key a block committed and took out again is
    /// found in the history, though the tree holds none -- exactly one private
    /// key, as the legacy's breaker expected.
    #[test]
    fn a_key_committed_and_taken_out_again_is_found_in_the_history() {
        let (directory, base) = repository();
        let root = directory.path();
        write(root, "notes.txt", &key(BODY));
        git(root, &["add", "notes.txt"]);
        git(root, &["commit", "-q", "-m", "feat: a key"]);
        let added = git(root, &["rev-parse", "HEAD"]);
        // The key in the tree and in the commit that wrote it: one finding.
        let (lines, _, _) = scanned(root, Tier::Commit, Some(&base));
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("  FAIL"))
                .count(),
            1,
            "{lines:?}"
        );
        // Taken out and written again as it was: the same version, read once.
        git(root, &["rm", "-q", "notes.txt"]);
        git(root, &["commit", "-q", "-m", "fix: the key taken out"]);
        write(root, "notes.txt", &key(BODY));
        git(root, &["add", "notes.txt"]);
        git(root, &["commit", "-q", "-m", "feat: the key again"]);
        let again = git(root, &["rev-parse", "HEAD"]);
        git(root, &["rm", "-q", "notes.txt"]);
        // A submodule's commit beside it, which is no file to read.
        let cacheinfo = format!("160000,{added},sub");
        git(root, &["update-index", "--add", "--cacheinfo", &cacheinfo]);
        git(root, &["commit", "-q", "-m", "fix: the key taken out"]);
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(&base));
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the secrets scan".to_owned()),
            "{lines:?}"
        );
        // Said where the history last wrote it, the newest commit first.
        assert!(
            lines[0].starts_with(&format!(
                "  FAIL  {}:notes.txt:1: a private key [finding ",
                &again[..12]
            )),
            "{lines:?}"
        );
        assert!(lines[1].contains("out of its history"), "{lines:?}");
        // No develop and no base named: no base, never the last commit
        // alone, which removed the key and holds none.
        git(root, &["branch", "-m", "develop", "elsewhere"]);
        let (lines, outcome, _) = scanned(root, Tier::Commit, None);
        assert_eq!(
            outcome,
            Outcome::Failed(
                "secrets: the change has no base to compare with: ATOMOS_AFFECTED_BASE is not \
                 set, and the repository has no branch develop to part from"
                    .to_owned()
            ),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("git fetch <remote> develop:develop"),
            "{lines:?}"
        );
        // The block's base found by itself where develop is: where the
        // block parts from it, its whole history read.
        git(root, &["branch", "develop", &base]);
        let (lines, outcome, _) = scanned(root, Tier::Commit, None);
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the secrets scan".to_owned()),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-26, C-SECRET-5. Technique: partition. Oracle: specification.
    /// A row of the list allows one finding, never its file: a second key
    /// beside an allowed one is found.
    #[test]
    fn a_row_allows_one_key_of_a_file_and_the_second_is_found() {
        let (directory, base) = repository();
        let root = directory.path();
        let first = key(BODY);
        let second = key(&BODY.replacen("MIIEvQIBADANBgkqhkiG", "MIIEowIBAAKCAQEAwT8x", 1));
        let allowed = digest_of(&atomos_secret_patterns::fingerprint_input(first.trim_end()));
        write(
            root,
            "ci/secrets-allowed.tsv",
            &format!("fixture.pem\t{allowed}\ta test's key\ngone.pem\t0123456789abcdef\tgone\n"),
        );
        write(root, "fixture.pem", &format!("{first}{second}"));
        let (lines, outcome, _) = scanned(root, Tier::Release, Some(&base));
        assert_eq!(
            outcome,
            Outcome::Failed("2 finding(s) of the secrets scan".to_owned()),
            "{lines:?}"
        );
        let found: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("  FAIL"))
            .collect();
        assert_eq!(
            found[0],
            "  FAIL  ci/secrets-allowed.tsv:2: gone.pem is no file; remove the line"
        );
        assert!(
            found[1].starts_with("  FAIL  fixture.pem:3: a private key [finding "),
            "{found:?}"
        );
        assert!(!found[1].contains(&allowed), "{found:?}");
        // The second key gone: the row's own key is found and allowed, and
        // a row for a key the file no longer holds is a finding.
        write(root, "fixture.pem", &first);
        write(
            root,
            "ci/secrets-allowed.tsv",
            &format!(
                "fixture.pem\t{allowed}\ta test's key\nfixture.pem\tfedcba9876543210\tanother\n"
            ),
        );
        let (lines, _, _) = scanned(root, Tier::Release, Some(&base));
        assert_eq!(
            lines[0],
            "  FAIL  ci/secrets-allowed.tsv:2: fixture.pem holds no finding fedcba9876543210; remove the line"
        );
    }

    /// Verifies: REQ-CI-26, REQ-CI-654. Technique: state transition at the
    /// history's start -- no commit yet, then develop's first. Oracle:
    /// specification -- with nothing before, everything is the change: a
    /// key staged before the first commit is found in the tree, and after
    /// it in the tree and in the commit that wrote it, said once.
    #[test]
    fn at_the_history_s_start_everything_is_the_change() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        write(root, "ci/secrets-allowed.tsv", "# the list\n");
        write(root, "notes.txt", &key(BODY));
        git(root, &["add", "."]);
        let found = Outcome::Failed("1 finding(s) of the secrets scan".to_owned());
        let (lines, outcome, _) = scanned(root, Tier::Commit, None);
        assert_eq!(outcome, found, "{lines:?}");
        assert!(
            lines[0].starts_with("  FAIL  notes.txt:1: a private key"),
            "{lines:?}"
        );
        git(root, &["commit", "-q", "-m", "feat: the start"]);
        let (lines, outcome, _) = scanned(root, Tier::Commit, None);
        assert_eq!(outcome, found, "{lines:?}");
        // With the list alone and nothing staged at the start: nothing.
        let clean = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(clean.path(), &["-b", "develop"]);
        write(clean.path(), "ci/secrets-allowed.tsv", "# the list\n");
        git(clean.path(), &["add", "."]);
        let (lines, outcome, _) = scanned(clean.path(), Tier::Commit, None);
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert!(
            lines[0].contains(" since the start read, no key, password or token in them"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: state-transition. Oracle: specification.
    /// What is staged is what the next commit takes: a key staged and since
    /// taken out of the working tree is found (defect D9).
    #[test]
    fn a_key_staged_is_found_whatever_the_working_tree_holds_since() {
        let (directory, base) = repository();
        let root = directory.path();
        write(root, "notes.txt", &key(BODY));
        git(root, &["add", "notes.txt"]);
        write(root, "notes.txt", "nothing\n");
        let (lines, outcome, _) = scanned(root, Tier::Feature, Some(&base));
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[0].starts_with("  FAIL  notes.txt (staged):1: a private key [finding "),
            "{lines:?}"
        );
        // A file not yet tracked is read as the working tree holds it.
        git(root, &["rm", "-q", "--cached", "-f", "notes.txt"]);
        write(root, "new.txt", &key(BODY));
        let (lines, _, _) = scanned(root, Tier::Commit, Some(&base));
        assert!(
            lines[0].starts_with("  FAIL  new.txt:1: a private key"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: fault-injection. Oracle: specification.
    /// The scan never passes what it could not read (D8): a base that names no
    /// commit, a list that is not there, a directory that is no repository.
    #[test]
    fn what_the_scan_cannot_read_fails_it() {
        let (directory, base) = repository();
        let root = directory.path();
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some("nowhere"));
        assert_eq!(
            outcome,
            Outcome::Failed(
                "secrets: the change has no base to compare with: ATOMOS_AFFECTED_BASE names \
                 nowhere, which is no commit of the repository"
                    .to_owned()
            )
        );
        assert!(lines[1].contains("ATOMOS_AFFECTED_BASE"));
        std::fs::remove_file(root.join("ci/secrets-allowed.tsv")).expect("removed");
        let (_, outcome, _) = scanned(root, Tier::Commit, Some(&base));
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("ci/secrets-allowed.tsv could not be read")),
            "{outcome:?}"
        );
        // An index Git cannot read: what changed cannot be listed.
        std::fs::write(root.join("ci/secrets-allowed.tsv"), "# the list\n").expect("written");
        std::fs::write(root.join(".git/index"), "no index").expect("written");
        let (_, outcome, _) = scanned(root, Tier::Commit, Some(&base));
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("secrets: Git could not say what to read: ")),
            "{outcome:?}"
        );
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let log = elsewhere.path().join("log");
        let (outcome, read) = run(
            elsewhere.path(),
            std::fs::File::create(&log).expect("made"),
            Tier::Commit,
            None,
        );
        assert_eq!(read, 0, "nothing read where the base was not found");
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            std::fs::read_to_string(&log)
                .expect("written")
                .starts_with("  FAIL  secrets: ")
        );
    }

    /// Verifies: REQ-CI-26. Technique: scenario. Oracle: specification.
    /// A run writes its findings to its log, each named by the digest of
    /// what was found, its runs of white space as one space each, and counts
    /// what it read.
    #[test]
    fn a_run_writes_each_finding_named_by_its_digest_to_its_log() {
        let (directory, base) = repository();
        let root = directory.path();
        write(root, "notes.txt", &key(BODY));
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let log = elsewhere.path().join("log");
        // The base named, as the driver names it: the change is the one file.
        let (outcome, read) = run(
            root,
            std::fs::File::create(&log).expect("made"),
            Tier::Commit,
            Some(&base),
        );
        assert_eq!(read, 1, "the one file of the change, its work");
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the secrets scan".to_owned())
        );
        let finding = digest_of(&atomos_secret_patterns::fingerprint_input(
            key(BODY).trim_end(),
        ));
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with(&format!(
                "  FAIL  notes.txt:1: a private key [finding {finding}]\n"
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: reference.
    /// The digest is the first sixteen hexadecimal digits of the SHA-256 of
    /// the text: FIPS 180-2's known answer for "abc" (B.1; 180-4 prints
    /// none), and the empty text's.
    #[test]
    fn the_digest_is_sha_256_s_first_sixteen_digits() {
        assert_eq!(digest_of("abc"), "ba7816bf8f01cfea");
        assert_eq!(digest_of(""), "e3b0c44298fc1c14");
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: specification.
    /// Every finding of a tree with many is said, the same key in two files
    /// in each, and a tree without one passes.
    #[test]
    fn every_finding_of_many_is_said_and_a_key_in_two_files_in_each() {
        let (directory, base) = repository();
        let root = directory.path();
        for index in 0..40 {
            write(
                root,
                &format!("keys/{index}.pem"),
                &key(&format!("{BODY}{index:04}")),
            );
        }
        // The same key in a second file: a finding of its own.
        write(root, "keys/again.pem", &key(&format!("{BODY}{:04}", 0)));
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(&base));
        assert_eq!(
            outcome,
            Outcome::Failed("41 finding(s) of the secrets scan".to_owned())
        );
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("a private key"))
                .count(),
            41
        );
        let (clean, clean_base) = repository();
        let (_, outcome, _) = scanned(clean.path(), Tier::Commit, Some(&clean_base));
        assert_eq!(outcome, Outcome::Passed);
    }

    /// Verifies: REQ-CI-26. Technique: state transition -- a fixture's file
    /// moved with its row, staged, committed and moved again, while a
    /// commit before the move, since the base, wrote it at its old path.
    /// Oracle: specification -- a row speaks of its finding in its file's
    /// history, followed by Git's own renames, so the move needs no row at
    /// a path the tree no longer has (movedsecretrow).
    #[test]
    fn a_file_moves_with_its_row_though_a_commit_since_the_base_wrote_its_old_path() {
        let (directory, base, _, digest) = before_a_move();
        let root = directory.path();
        passes(root, &base);
        // The move staged: the last step, from the commit to the index.
        moved(root, OLD, NEW);
        listed(root, &[(NEW, &digest)]);
        git(root, &["add", "."]);
        passes(root, &base);
        git(root, &["commit", "-q", "-m", "refactor: the fixture moved"]);
        passes(root, &base);
        // Moved once more: each rename a step back.
        moved(root, NEW, "newer/fixture.pem");
        listed(root, &[("newer/fixture.pem", &digest)]);
        git(root, &["add", "."]);
        git(
            root,
            &["commit", "-q", "-m", "refactor: the fixture moved again"],
        );
        passes(root, &base);
    }

    /// Verifies: REQ-CI-26. Technique: state transition over a merge -- a
    /// branch that wrote the file at its old path merged into one that
    /// moved it. Oracle: specification -- each parent of a merge is a step
    /// of its own, and the rename against the branch carries its version.
    #[test]
    fn a_branch_that_wrote_the_old_path_merged_after_the_move_keeps_the_row() {
        let (directory, base, before, digest) = before_a_move();
        let root = directory.path();
        git(root, &["branch", "side", &before]);
        git(root, &["reset", "-q", "--hard", &base]);
        moved(root, OLD, NEW);
        listed(root, &[(NEW, &digest)]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "refactor: the fixture moved"]);
        git(root, &["merge", "-q", "--no-edit", "side"]);
        passes(root, &base);
    }

    /// Verifies: REQ-CI-26. Technique: error guessing -- a fixture moved
    /// and its key changed in the same commit, which Git still reads as a
    /// rename. Oracle: specification -- a rename carries a finding only
    /// where its new version still holds it: the old key, which the
    /// history before the move wrote, is found there, by its commit.
    #[test]
    fn a_moved_file_whose_key_changed_is_found_in_the_history() {
        let (directory, base, before, digest) = before_a_move();
        let root = directory.path();
        let other = key(&BODY.replacen("MIIEvQIBADANBgkqhkiG", "MIIEowIBAAKCAQEAwT8x", 1));
        moved(root, OLD, NEW);
        write(root, NEW, &format!("# said\n{}", fixture_file(&other)));
        listed(root, &[(NEW, &finding(&other))]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "refactor: the fixture moved"]);
        // A rename to Git, so that the red is the finding's, not the move's.
        let renamed = git(
            root,
            &["diff-tree", "-r", "-M", "--name-status", &before, "HEAD"],
        );
        assert!(renamed.contains(&format!("\t{OLD}\t{NEW}")), "{renamed}");
        assert_eq!(
            findings(root, &base),
            [format!(
                "{}:{OLD}:22: a private key [finding {digest}]",
                &before[..12]
            )]
        );
        // The row left at the old key besides: it is no finding of the
        // file, and the new key is found.
        listed(root, &[(NEW, &digest)]);
        let found = findings(root, &base);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(
            found[0].starts_with(&format!("{NEW}:22: a private key [finding ")),
            "{found:?}"
        );
        assert_eq!(
            found[1],
            format!(
                "{}:{OLD}:22: a private key [finding {digest}]",
                &before[..12]
            )
        );
        assert_eq!(
            found[2],
            format!("ci/secrets-allowed.tsv:1: {NEW} holds no finding {digest}; remove the line")
        );
    }

    /// Verifies: REQ-CI-26. Technique: error guessing -- a move staged
    /// with its key changed, the working tree's copy of the moved file
    /// holding the old key again. Oracle: specification -- the last step's
    /// rename is the index's, and carries the old key only where the
    /// index's version holds it, whatever the working tree holds besides.
    #[test]
    fn a_staged_move_whose_key_changed_is_found_whatever_the_working_tree_holds() {
        let (directory, base, before, digest) = before_a_move();
        let root = directory.path();
        let other = key(&BODY.replacen("MIIEvQIBADANBgkqhkiG", "MIIEowIBAAKCAQEAwT8x", 1));
        let written = std::fs::read_to_string(root.join(OLD)).expect("read");
        moved(root, OLD, NEW);
        write(root, NEW, &format!("# said\n{}", fixture_file(&other)));
        listed(root, &[(NEW, &digest), (NEW, &finding(&other))]);
        git(root, &["add", "."]);
        write(root, NEW, &written);
        let found = format!(
            "{}:{OLD}:22: a private key [finding {digest}]",
            &before[..12]
        );
        assert_eq!(findings(root, &base), std::slice::from_ref(&found));
        // The index's copy of the old key again: carried.
        git(root, &["add", NEW]);
        listed(root, &[(NEW, &digest)]);
        git(root, &["add", "."]);
        passes(root, &base);
    }

    /// Verifies: REQ-CI-26. Technique: error guessing -- a version written
    /// at the old path, taken out, written again with the same bytes and
    /// then moved. Oracle: specification -- a version is allowed only where
    /// every commit that wrote it carries its finding: the newest writer's
    /// rename does not carry the oldest's, which a removal ended.
    #[test]
    fn every_commit_that_wrote_a_version_must_carry_its_finding() {
        let (directory, base, before, digest) = before_a_move();
        let root = directory.path();
        let written = std::fs::read_to_string(root.join(OLD)).expect("read");
        git(root, &["rm", "-q", OLD]);
        git(root, &["commit", "-q", "-m", "test: the fixture taken out"]);
        write(root, OLD, &written);
        git(root, &["add", OLD]);
        git(root, &["commit", "-q", "-m", "test: the fixture again"]);
        moved(root, OLD, NEW);
        listed(root, &[(NEW, &digest)]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "refactor: the fixture moved"]);
        assert_eq!(
            findings(root, &base),
            [format!(
                "{}:{OLD}:22: a private key [finding {digest}]",
                &before[..12]
            )]
        );
    }

    /// Verifies: REQ-CI-26. Technique: error guessing -- the old key
    /// written anew after the move: at another path, and at the path the
    /// file left, taken out again. Oracle: specification -- a file written
    /// anew is carried by no rename: the history's version is found by the
    /// commit that wrote it anew, though the same bytes at that path were
    /// carried for the commit before the move.
    #[test]
    fn a_new_file_with_the_moved_key_s_text_is_found() {
        let (directory, base, before, digest) = before_a_move();
        let root = directory.path();
        moved(root, OLD, NEW);
        listed(root, &[(NEW, &digest)]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "refactor: the fixture moved"]);
        let again = std::fs::read_to_string(root.join(NEW)).expect("read");
        write(root, OLD, &again);
        write(root, "copy/fixture.pem", &again);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "test: the fixture again"]);
        let anew = git(root, &["rev-parse", "HEAD"]);
        assert_eq!(
            git(root, &["rev-parse", &format!("{anew}:{OLD}")]),
            git(root, &["rev-parse", &format!("{before}:{OLD}")]),
            "the same bytes as before the move"
        );
        git(root, &["rm", "-q", OLD]);
        git(
            root,
            &["commit", "-q", "-m", "test: the old path taken out"],
        );
        assert_eq!(
            findings(root, &base),
            [
                format!("copy/fixture.pem:22: a private key [finding {digest}]"),
                format!("{}:{OLD}:22: a private key [finding {digest}]", &anew[..12]),
            ]
        );
    }

    /// Verifies: REQ-CI-26. Technique: state transition -- a row left at
    /// the path a file moved from, while the change is on its way and after
    /// its base has passed it. Oracle: specification -- a row names a file
    /// the tree has; its old path is never one.
    #[test]
    fn a_row_left_at_the_old_path_is_found_before_and_after_the_base_passes() {
        let (directory, base, _, digest) = before_a_move();
        let root = directory.path();
        moved(root, OLD, NEW);
        listed(root, &[(OLD, &digest), (NEW, &digest)]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "refactor: the fixture moved"]);
        let left = format!("ci/secrets-allowed.tsv:1: {OLD} is no file; remove the line");
        assert_eq!(findings(root, &base), std::slice::from_ref(&left));
        let passed = git(root, &["rev-parse", "HEAD"]);
        assert_eq!(findings(root, &passed), std::slice::from_ref(&left));
        // The row not moved at all: gone, and the moved file's key found.
        listed(root, &[(OLD, &digest)]);
        let found = findings(root, &base);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0], left);
        assert!(
            found[1].starts_with(&format!("{NEW}:22: a private key")),
            "{found:?}"
        );
    }
}
