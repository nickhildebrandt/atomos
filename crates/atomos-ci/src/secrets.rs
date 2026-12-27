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
//! was found, its runs of white space as one space each ([`digest`]): a
//! content name that protects nothing, so the driver computes it itself
//! with `sha2` (CONTRIBUTING §4, "A content name is no cryptographic
//! choice"). A row allows that one finding: a second key in the same file
//! is found as any key is. A row whose file is gone, or whose file was read
//! and held no such finding, is a finding of its own, so that the list
//! never outlives what it allows.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

use atomos_secret_patterns::{self as scan, ALLOWED, DIGEST_DIGITS, Suspect};
use sha2::{Digest as _, Sha256};

use crate::base;
use crate::model::Tier;
use crate::repository::{self, Error};
use crate::run::Outcome;

/// What a finding of the stage asks of the one who reads it.
const ACTION: &str = "take it out of the repository and out of its history; a test's own key \
                      goes into ci/secrets-allowed.tsv by its finding, with why it is there";

/// The secrets scan of the repository at `root` for a run of `tier`, what
/// it found written to `log`, and how the job came out; `named` the base
/// the run was given ([`base::VARIABLE`]), none for the repository's own.
#[must_use]
pub fn run(root: &Path, log: File, tier: Tier, named: Option<&str>) -> (Outcome, u64) {
    let (lines, outcome, read) = scanned(root, tier, named);
    crate::run::written(log, &lines);
    (outcome, read)
}

/// The digest a row of the list names a finding's `text` by: the first
/// sixteen hexadecimal digits of its SHA-256, in lower case.
#[must_use]
pub fn digest(text: &str) -> String {
    let mut digest = hex::encode(Sha256::digest(text.as_bytes()));
    digest.truncate(DIGEST_DIGITS);
    digest
}

/// A version of a file the scan reads: where it is, how a finding in it
/// is said, and its bytes.
struct Version {
    path: String,
    label: String,
    bytes: Vec<u8>,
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
    let read = versions(root, tier, base.compared()).and_then(|current| {
        history(root, base.commits().as_deref()).map(|written| (current, written))
    });
    let (current, written) = match read {
        Ok(read) => read,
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
    let said = reported(root, &allowed_text, &current, &written);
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
        Tier::Release => names(repository::asked(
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
    let mut contents: BTreeMap<String, Vec<u8>> =
        indexed.into_iter().zip(blobs(root, &objects)?).collect();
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
                label: path.clone(),
                bytes,
            });
        }
        if let Some(bytes) = in_index {
            read.push(Version {
                label: format!("{path} (staged)"),
                path,
                bytes,
            });
        }
    }
    Ok(read)
}

/// Every version of a file a commit of `range` wrote -- the change's
/// commits, none where there is no commit yet -- a blob once for each
/// path it was written at, labelled with its commit.
///
/// # Errors
///
/// Git could not say.
fn history(root: &Path, range: Option<&str>) -> Result<Vec<Version>, Error> {
    let Some(range) = range else {
        return Ok(Vec::new());
    };
    let listed = repository::asked(root, &["rev-list", range], None)?;
    let mut written: Vec<(String, String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for commit in String::from_utf8_lossy(&listed).split_whitespace() {
        let raw = repository::asked(
            root,
            &[
                "diff-tree",
                "-r",
                "-m",
                "--root",
                "--no-commit-id",
                "--no-renames",
                "--diff-filter=d",
                "-z",
                commit,
            ],
            None,
        )?;
        let fields: Vec<&[u8]> = raw.split(|byte| *byte == 0).collect();
        for pair in fields.chunks(2) {
            let [header, path] = pair else { continue };
            let header = String::from_utf8_lossy(header);
            let parts: Vec<&str> = header.split_whitespace().collect();
            // A submodule's commit is no file.
            if parts.len() < 5 || parts[1] == "160000" {
                continue;
            }
            let path = String::from_utf8_lossy(path).into_owned();
            if seen.insert((parts[3].to_owned(), path.clone())) {
                written.push((commit.to_owned(), path, parts[3].to_owned()));
            }
        }
    }
    let objects: Vec<String> = written.iter().map(|(_, _, blob)| blob.clone()).collect();
    let contents = blobs(root, &objects)?;
    Ok(written
        .into_iter()
        .zip(contents)
        .map(|((commit, path, _), bytes)| Version {
            label: format!("{}:{path}", &commit[..commit.len().min(12)]),
            path,
            bytes,
        })
        .collect())
}

/// The bytes of each of `objects`, read through one `git cat-file
/// --batch`.
///
/// # Errors
///
/// Git could not say, or said another number of objects.
fn blobs(root: &Path, objects: &[String]) -> Result<Vec<Vec<u8>>, Error> {
    if objects.is_empty() {
        return Ok(Vec::new());
    }
    let mut asked = String::new();
    for object in objects {
        asked.push_str(object);
        asked.push('\n');
    }
    let answered = repository::asked(root, &["cat-file", "--batch"], Some(asked.into_bytes()))?;
    repository::blobs(&answered, objects.len())
}

/// What the scan says of the `current` versions and those the history
/// `written`, and the list `allowed_text` holds the rows of: a line a
/// finding and a row that is wrong.
fn reported(root: &Path, allowed_text: &str, current: &[Version], written: &[Version]) -> Report {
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
    let digested = current.iter().chain(written).flat_map(|version| {
        scan::scan(&version.path, &version.bytes)
            .into_iter()
            .map(move |suspect| {
                let value = digest(&scan::fingerprint_input(&suspect.found));
                (version, suspect, value)
            })
    });
    let mut used = BTreeSet::new();
    let mut said = BTreeSet::new();
    for (version, Suspect { line, what, .. }, value) in digested {
        let key = (version.path.clone(), value);
        if allowed.contains_key(&key) {
            used.insert(key);
            continue;
        }
        if !said.insert(key.clone()) {
            continue;
        }
        lines.push(format!(
            "{}:{line}: {what} [finding {}]",
            version.label, key.1
        ));
    }
    for ((path, value), number) in &allowed {
        if read.contains(path.as_str()) && !used.contains(&(path.clone(), value.clone())) {
            lines.push(format!(
                "{ALLOWED}:{number}: {path} holds no finding {value}; remove the line"
            ));
        }
    }
    Report {
        findings: lines.len(),
        lines,
        scanned: current.len() + written.len(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{digest, run, scanned};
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
        git(root, &["init", "-q", "-b", "develop"]);
        write(root, "ci/secrets-allowed.tsv", "# the list\n");
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "chore: the base"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        (directory, base)
    }

    /// Verifies: REQ-CI-26, C-SECRET-3. Technique: state-transition. Oracle: specification.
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

    /// Verifies: REQ-CI-26, C-SECRET-3. Technique: partition. Oracle: specification.
    /// A row of the list allows one finding, never its file: a second key
    /// beside an allowed one is found.
    #[test]
    fn a_row_allows_one_key_of_a_file_and_the_second_is_found() {
        let (directory, base) = repository();
        let root = directory.path();
        let first = key(BODY);
        let second = key(&BODY.replacen("MIIEvQIBADANBgkqhkiG", "MIIEowIBAAKCAQEAwT8x", 1));
        let allowed = digest(&atomos_secret_patterns::fingerprint_input(first.trim_end()));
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
        git(root, &["init", "-q", "-b", "develop"]);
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
        git(clean.path(), &["init", "-q", "-b", "develop"]);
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
    /// commit, a list that is not there, an index Git cannot read, a
    /// directory that is no repository.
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
    /// A run writes what the scan found to its log, each finding by its
    /// digest, and the job fails by their number.
    #[test]
    fn a_run_writes_each_finding_to_its_log_by_its_digest() {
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
        let said = std::fs::read_to_string(&log).expect("written");
        let found = digest(&atomos_secret_patterns::fingerprint_input(
            key(BODY).trim_end(),
        ));
        assert!(
            said.starts_with(&format!(
                "  FAIL  notes.txt:1: a private key [finding {found}]"
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: boundary. Oracle: reference.
    /// The digest is the first sixteen hexadecimal digits of the SHA-256 of
    /// the text, in lower case: FIPS 180-4's known answers for the empty
    /// text, one block ("abc") and two blocks (its 448-bit message).
    #[test]
    fn the_digest_is_sha_256_s_first_sixteen_digits() {
        assert_eq!(digest(""), "e3b0c44298fc1c14");
        assert_eq!(digest("abc"), "ba7816bf8f01cfea");
        assert_eq!(
            digest("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8"
        );
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: specification.
    /// Each finding is said by the digest of its own text: forty keys give
    /// forty digests, and the same key in a second file the same digest
    /// again, said there as a finding of its own.
    #[test]
    fn a_tree_with_many_findings_says_each_by_the_digest_of_its_text() {
        let (directory, base) = repository();
        let root = directory.path();
        for index in 0..40 {
            write(
                root,
                &format!("keys/{index}.pem"),
                &key(&format!("{BODY}{index:04}")),
            );
        }
        write(root, "keys/again.pem", &key(&format!("{BODY}{:04}", 0)));
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(&base));
        assert_eq!(
            outcome,
            Outcome::Failed("41 finding(s) of the secrets scan".to_owned())
        );
        let named = |line: &String| {
            line.strip_prefix("  FAIL  ")
                .and_then(|line| line.split_once(": a private key [finding "))
                .and_then(|(place, rest)| {
                    Some((place.to_owned(), rest.strip_suffix(']')?.to_owned()))
                })
        };
        let found: Vec<(String, String)> = lines.iter().filter_map(named).collect();
        assert_eq!(found.len(), 41, "{lines:?}");
        let distinct: std::collections::BTreeSet<&String> =
            found.iter().map(|(_, value)| value).collect();
        assert_eq!(distinct.len(), 40, "{found:?}");
        let first = digest(&atomos_secret_patterns::fingerprint_input(
            key(&format!("{BODY}{:04}", 0)).trim_end(),
        ));
        for place in ["keys/0.pem:1", "keys/again.pem:1"] {
            assert!(
                found.contains(&(place.to_owned(), first.clone())),
                "{place}: {found:?}"
            );
        }
    }
}
