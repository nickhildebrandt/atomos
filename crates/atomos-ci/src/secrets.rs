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
//! was found, its runs of white space as one space each; the digests of
//! every finding are taken by one `sha256sum` (`ci/tools.tsv`), so that
//! the driver chooses no cryptography of its own (CONTRIBUTING §4:
//! atomos-cryptography is the one crate that does). A row
//! allows that one finding: a second key in the same file is found as any
//! key is. A row whose file is gone, or whose file was read and held no
//! such finding, is a finding of its own, so that the list never outlives
//! what it allows.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::time::Duration;

use atomos_secret_patterns::{self as scan, ALLOWED, Suspect};

use crate::base;
use crate::model::Tier;
use crate::process::Program;
use crate::repository::{self, Error};
use crate::run::Outcome;

/// What a finding of the stage asks of the one who reads it.
const ACTION: &str = "take it out of the repository and out of its history; a test's own key \
                      goes into ci/secrets-allowed.tsv by its finding, with why it is there";

/// How long `sha256sum` may take over the findings' texts.
const DIGEST_DEADLINE: Duration = Duration::from_mins(1);

/// The secrets scan of the repository at `root` for a run of `tier`, what
/// it found written to `log`, and how the job came out; `digests` the
/// directory, of the run's own and not yet there, the findings' texts are
/// written to for `sha256sum`, and removed from after; `named` the base the
/// run was given ([`base::VARIABLE`]), none for the repository's own.
#[must_use]
pub fn run(
    root: &Path,
    digests: &Path,
    log: File,
    tier: Tier,
    named: Option<&str>,
) -> (Outcome, u64) {
    let digest = |texts: &[String]| sha256sum(texts, digests);
    let (lines, outcome, read) = scanned(root, tier, named, &digest);
    crate::run::written(log, &lines);
    (outcome, read)
}

/// The digests of the findings' texts, in their order, all asked at once:
/// [`sha256sum`] in a run.
type Digest<'a> = dyn Fn(&[String]) -> Result<Vec<String>, Undigested> + 'a;

/// A finding's digest that could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum Undigested {
    /// The texts could not be written for `sha256sum`, or not removed after.
    #[error("the texts could not be written for sha256sum, or removed after")]
    Written(#[source] std::io::Error),
    /// `sha256sum` could not be started, or ran too long.
    #[error("sha256sum could not be asked")]
    Asked(#[from] crate::process::Error),
    /// It answered no digest.
    #[error("sha256sum answered {answer:?}: {said}")]
    Refused {
        /// What it answered.
        answer: String,
        /// What it said on its standard error.
        said: String,
    },
}

/// The digests of `texts` as rows of the list name them, in their order:
/// the first sixteen hexadecimal digits of the SHA-256 of each, by one
/// `sha256sum` over them all -- the driver's one way to a digest, which
/// the runner of the test steps' programs takes its keys by too
/// ([`crate::programs::kept::keys_of`]). Each text is a file of `directory`, made for
/// them, private, and removed after.
///
/// # Errors
///
/// The directory could not be made, written or removed, or `sha256sum`
/// could not be started, refused, or said not every digest.
pub fn sha256sum(texts: &[String], directory: &Path) -> Result<Vec<String>, Undigested> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .map_err(Undigested::Written)?;
    let digests = digests_in(texts, directory);
    let removed = std::fs::remove_dir_all(directory).map_err(Undigested::Written);
    let digests = digests?;
    removed?;
    Ok(digests)
}

/// [`sha256sum`] in `directory`, made: each text written to a file named
/// by its place among them, and `sha256sum` asked of every file.
fn digests_in(texts: &[String], directory: &Path) -> Result<Vec<String>, Undigested> {
    let names: Vec<String> = (0..texts.len()).map(|index| index.to_string()).collect();
    for (name, text) in names.iter().zip(texts) {
        std::fs::write(directory.join(name), text).map_err(Undigested::Written)?;
    }
    let said = Program::new("sha256sum")
        .arg("--")
        .args(&names)
        .current_dir(directory)
        .output(DIGEST_DEADLINE)?;
    digests_answered(said.exit.success(), &said.output, &said.errors, &names)
}

/// The digests `sha256sum` answered with `output` for the files `names`,
/// having `succeeded` or not and said `errors`: a line each, in their
/// order, its first sixteen hexadecimal digits.
///
/// # Errors
///
/// It failed, or did not answer a digest for each file, in order.
fn digests_answered(
    succeeded: bool,
    output: &[u8],
    errors: &[u8],
    names: &[String],
) -> Result<Vec<String>, Undigested> {
    let answer = String::from_utf8_lossy(output);
    let digests: Option<Vec<String>> = answer
        .lines()
        .zip(names)
        .map(|(line, name)| {
            let (digest, file) = line.split_once("  ")?;
            (file == name
                && digest.len() == 64
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| digest[..16].to_ascii_lowercase())
        })
        .collect();
    match digests {
        Some(digests) if succeeded && answer.lines().count() == names.len() => Ok(digests),
        _ => Err(Undigested::Refused {
            answer: answer.trim().to_owned(),
            said: String::from_utf8_lossy(errors).trim().to_owned(),
        }),
    }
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
/// `ATOMOS_AFFECTED_BASE` names, `digest` the digests of the findings'
/// texts, all of them at once.
fn scanned(
    root: &Path,
    tier: Tier,
    named: Option<&str>,
    digest: &Digest<'_>,
) -> (Vec<String>, Outcome, u64) {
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
    let said = match reported(root, &allowed_text, &current, &written, digest) {
        Ok(said) => said,
        Err(error) => {
            return failed(
                format!(
                    "secrets: a finding's digest could not be taken: {}",
                    atomos_error::said(&error)
                ),
                "install coreutils, whose sha256sum takes it, and make the run's directory \
                 writable",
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
/// `written`, the list `allowed_text` holds the rows of, and `digest` the
/// digests of the findings' texts, asked once for all of them: a line a
/// finding and a row that is wrong.
///
/// # Errors
///
/// The findings' digests could not be taken.
fn reported(
    root: &Path,
    allowed_text: &str,
    current: &[Version],
    written: &[Version],
    digest: &Digest<'_>,
) -> Result<Report, Undigested> {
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
    // Every version scanned first, then every distinct finding's digest
    // taken at once: one process however many there are.
    let suspects: Vec<(&Version, Suspect, String)> = current
        .iter()
        .chain(written)
        .flat_map(|version| {
            scan::scan(&version.path, &version.bytes)
                .into_iter()
                .map(move |suspect| {
                    let text = scan::fingerprint_input(&suspect.found);
                    (version, suspect, text)
                })
        })
        .collect();
    let texts: Vec<String> = suspects
        .iter()
        .map(|(_, _, text)| text.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let answered = if texts.is_empty() {
        Vec::new()
    } else {
        digest(&texts)?
    };
    // A digest for each text, or none is taken: a finding without one would
    // pass unsaid.
    if answered.len() != texts.len() {
        return Err(Undigested::Refused {
            answer: format!("{} digest(s)", answered.len()),
            said: format!("{} text(s) were asked", texts.len()),
        });
    }
    let digests: BTreeMap<&str, String> = texts.iter().map(String::as_str).zip(answered).collect();
    let mut used = BTreeSet::new();
    let mut said = BTreeSet::new();
    let digested = suspects.iter().filter_map(|(version, suspect, text)| {
        Some((version, suspect, digests.get(text.as_str())?))
    });
    for (version, Suspect { line, what, .. }, value) in digested {
        let key = (version.path.clone(), value.clone());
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
    Ok(Report {
        findings: lines.len(),
        lines,
        scanned: current.len() + written.len(),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;

    use super::{Undigested, digests_answered, run, scanned, sha256sum};
    use crate::model::Tier;
    use crate::run::Outcome;

    /// A private key's body, its armour put together where it is used, so
    /// that this file holds no key whole (as `secrets.rs`'s own cases).
    const BODY: &str = concat!(
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
        "C7VJTUt9Us8cKj"
    );

    /// The digests of `texts`, by [`sha256sum`] in a directory of the
    /// test's own.
    fn digests(texts: &[String]) -> Result<Vec<String>, Undigested> {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        sha256sum(texts, &directory.path().join("digests"))
    }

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

    /// Verifies: REQ-CI-26. Technique: state-transition. Oracle: specification.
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
        let (lines, _, _) = scanned(root, Tier::Commit, Some(&base), &digests);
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
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(&base), &digests);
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
        let (lines, outcome, _) = scanned(root, Tier::Commit, None, &digests);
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
        let (lines, outcome, _) = scanned(root, Tier::Commit, None, &digests);
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the secrets scan".to_owned()),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: specification.
    /// A row of the list allows one finding, never its file: a second key
    /// beside an allowed one is found.
    #[test]
    fn a_row_allows_one_key_of_a_file_and_the_second_is_found() {
        let (directory, base) = repository();
        let root = directory.path();
        let first = key(BODY);
        let second = key(&BODY.replacen("MIIEvQIBADANBgkqhkiG", "MIIEowIBAAKCAQEAwT8x", 1));
        let allowed = digests(&[atomos_secret_patterns::fingerprint_input(first.trim_end())])
            .expect("a digest")
            .remove(0);
        write(
            root,
            "ci/secrets-allowed.tsv",
            &format!("fixture.pem\t{allowed}\ta test's key\ngone.pem\t0123456789abcdef\tgone\n"),
        );
        write(root, "fixture.pem", &format!("{first}{second}"));
        let (lines, outcome, _) = scanned(root, Tier::Release, Some(&base), &digests);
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
        let (lines, _, _) = scanned(root, Tier::Release, Some(&base), &digests);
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
        let (lines, outcome, _) = scanned(root, Tier::Commit, None, &digests);
        assert_eq!(outcome, found, "{lines:?}");
        assert!(
            lines[0].starts_with("  FAIL  notes.txt:1: a private key"),
            "{lines:?}"
        );
        git(root, &["commit", "-q", "-m", "feat: the start"]);
        let (lines, outcome, _) = scanned(root, Tier::Commit, None, &digests);
        assert_eq!(outcome, found, "{lines:?}");
        // With the list alone and nothing staged at the start: nothing.
        let clean = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(clean.path(), &["-b", "develop"]);
        write(clean.path(), "ci/secrets-allowed.tsv", "# the list\n");
        git(clean.path(), &["add", "."]);
        let (lines, outcome, _) = scanned(clean.path(), Tier::Commit, None, &digests);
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
        let (lines, outcome, _) = scanned(root, Tier::Feature, Some(&base), &digests);
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[0].starts_with("  FAIL  notes.txt (staged):1: a private key [finding "),
            "{lines:?}"
        );
        // A file not yet tracked is read as the working tree holds it.
        git(root, &["rm", "-q", "--cached", "-f", "notes.txt"]);
        write(root, "new.txt", &key(BODY));
        let (lines, _, _) = scanned(root, Tier::Commit, Some(&base), &digests);
        assert!(
            lines[0].starts_with("  FAIL  new.txt:1: a private key"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: fault-injection. Oracle: specification.
    /// The scan never passes what it could not read (D8): a base that names no
    /// commit, a list that is not there, a digest that could not be taken, a
    /// directory that is no repository.
    #[test]
    fn what_the_scan_cannot_read_fails_it() {
        let (directory, base) = repository();
        let root = directory.path();
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some("nowhere"), &digests);
        assert_eq!(
            outcome,
            Outcome::Failed(
                "secrets: the change has no base to compare with: ATOMOS_AFFECTED_BASE names \
                 nowhere, which is no commit of the repository"
                    .to_owned()
            )
        );
        assert!(lines[1].contains("ATOMOS_AFFECTED_BASE"));
        write(root, "notes.txt", &key(BODY));
        let refuse = |_: &[String]| {
            Err(Undigested::Refused {
                answer: String::new(),
                said: "no digest".to_owned(),
            })
        };
        let (_, outcome, _) = scanned(root, Tier::Commit, Some(&base), &refuse);
        assert_eq!(
            outcome,
            Outcome::Failed(
                "secrets: a finding's digest could not be taken: sha256sum answered \"\": no digest"
                    .to_owned()
            )
        );
        std::fs::remove_file(root.join("ci/secrets-allowed.tsv")).expect("removed");
        let (_, outcome, _) = scanned(root, Tier::Commit, Some(&base), &digests);
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("ci/secrets-allowed.tsv could not be read")),
            "{outcome:?}"
        );
        // An index Git cannot read: what changed cannot be listed.
        std::fs::write(root.join("ci/secrets-allowed.tsv"), "# the list\n").expect("written");
        std::fs::write(root.join(".git/index"), "no index").expect("written");
        let (_, outcome, _) = scanned(root, Tier::Commit, Some(&base), &digests);
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("secrets: Git could not say what to read: ")),
            "{outcome:?}"
        );
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let log = elsewhere.path().join("log");
        let (outcome, read) = run(
            elsewhere.path(),
            &elsewhere.path().join("digests"),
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

    /// Verifies: REQ-CI-26. Technique: scenario. Oracle: observation.
    /// A run takes its findings' digests in the directory it is handed, of its
    /// own, and leaves nothing there: the finding's line said, the directory
    /// gone after.
    #[test]
    fn a_run_digests_its_findings_in_its_own_directory_and_leaves_none() {
        let (directory, base) = repository();
        let root = directory.path();
        write(root, "notes.txt", &key(BODY));
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let digests = elsewhere.path().join("digests");
        let log = elsewhere.path().join("log");
        // The base named, as the driver names it: the change is the one file.
        let (outcome, read) = run(
            root,
            &digests,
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
        assert!(
            said.starts_with("  FAIL  notes.txt:1: a private key [finding "),
            "{said}"
        );
        assert!(!digests.exists());
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: reference.
    /// The digest is the first sixteen hexadecimal digits of the SHA-256 of
    /// the text: FIPS 180-4's known answer for "abc", and the empty text's.
    #[test]
    fn the_digest_is_sha_256_s_first_sixteen_digits() {
        // FIPS 180-4's "abc", and the empty text's, in the order asked.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let made = directory.path().join("digests");
        assert_eq!(
            sha256sum(&["abc".to_owned(), String::new()], &made).expect("digests"),
            ["ba7816bf8f01cfea", "e3b0c44298fc1c14"]
        );
        // The texts are gone after, and a directory there already is
        // refused rather than written into.
        assert!(!made.exists());
        std::fs::create_dir(&made).expect("made");
        assert!(matches!(
            sha256sum(&["abc".to_owned()], &made),
            Err(Undigested::Written(_))
        ));
        // A directory that cannot be written: the texts cannot be put there.
        let unwritable = directory.path().join("unwritable");
        let unwritten = sha256sum(&["abc".to_owned()], &unwritable.join("digests"));
        assert!(
            matches!(unwritten, Err(Undigested::Written(_))),
            "{unwritten:?}"
        );
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: specification.
    /// sha256sum's answer is a digest for each file asked, in their order, in
    /// its form `<digest>  <file>`, or none is taken: no digest, a short one,
    /// another file's, one too few, a failure.
    #[test]
    fn an_answer_short_of_a_digest_for_each_file_is_none() {
        let names = ["0".to_owned(), "1".to_owned()];
        let digest = "a".repeat(64);
        let both = format!("{digest}  0\n{digest}  1\n");
        assert_eq!(
            digests_answered(true, both.as_bytes(), b"", &names).expect("digests"),
            ["aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa"]
        );
        for (succeeded, output) in [
            (true, "no digest\n".to_owned()),
            (true, format!("{digest}  0\nabc  1\n")),
            (true, format!("{digest}  0\n{digest}  2\n")),
            (true, format!("{digest}  0\n")),
            (true, format!("{both}{digest}  2\n")),
            (false, both.clone()),
        ] {
            let refused = digests_answered(succeeded, output.as_bytes(), b"complaint\n", &names)
                .expect_err("no digests");
            assert!(
                atomos_error::said(&refused).ends_with(": complaint"),
                "{output:?}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: observation.
    /// The digests of every finding are taken by one process, however many
    /// findings there are, each distinct text once (review of cirust3, finding
    /// 5): the times the digest is asked and the texts it is handed, as the
    /// program counts them.
    #[test]
    fn a_tree_with_many_findings_starts_one_process() {
        let (directory, base) = repository();
        let root = directory.path();
        for index in 0..40 {
            write(
                root,
                &format!("keys/{index}.pem"),
                &key(&format!("{BODY}{index:04}")),
            );
        }
        // The same key in a second file: its text is asked once.
        write(root, "keys/again.pem", &key(&format!("{BODY}{:04}", 0)));
        let asked = RefCell::new(Vec::new());
        let counted = |texts: &[String]| {
            asked.borrow_mut().push(texts.len());
            digests(texts)
        };
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(&base), &counted);
        assert_eq!(*asked.borrow(), [40], "one call, each distinct text once");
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
        // A tree without a finding asks for no digest at all.
        let (clean, clean_base) = repository();
        let none = |_: &[String]| -> Result<Vec<String>, Undigested> {
            panic!("no digest is asked of a tree without a finding")
        };
        let (_, outcome, _) = scanned(clean.path(), Tier::Commit, Some(&clean_base), &none);
        assert_eq!(outcome, Outcome::Passed);
        // A digest short of one for each text: none is taken, and nothing
        // passes.
        let short = |_: &[String]| Ok(Vec::new());
        let (lines, outcome, _) = scanned(root, Tier::Commit, Some(&base), &short);
        assert_eq!(
            outcome,
            Outcome::Failed(
                "secrets: a finding's digest could not be taken: sha256sum answered \"0 digest(s)\": 40 text(s) were asked"
                    .to_owned()
            ),
            "{lines:?}"
        );
    }
}
