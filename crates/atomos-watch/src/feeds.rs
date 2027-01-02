// SPDX-License-Identifier: Apache-2.0

//! What the watch reads from an upstream's source, each read by one pure
//! reader that answers or refuses and never asks the network itself: a
//! crate's entries in crates.io's sparse index ([`index`]), a repository's
//! tags ([`tags`]) and its commits since one followed ([`commits`]), as Git
//! lists them in the forms the watch asks for ([`TAG_FORMAT`],
//! [`COMMIT_FORMAT`]), and the security advisories GitHub publishes for a
//! repository ([`advisories`]).

use jiff::Timestamp;
use jiff::civil::Date;
use serde::Deserialize;

/// The most bytes a feed is read from: a crate's index entries are a few
/// hundred kilobytes at most (rustix's 172 releases, 0.4 MB); a repository's
/// listings stay far below.
pub const MAX_FEED: usize = 64 << 20;

/// How Git is asked to list a repository's tags: the name, the commit and
/// the day that commit was made, a tag a line, each field after a tab. An
/// annotated tag is read through to the commit it points at
/// (`*objectname`), a light one names it itself; a tag of no commit -- of a
/// tree or a blob -- has no day.
pub const TAG_FORMAT: &str = "%(refname:strip=2)%09%(if)%(*objectname)%(then)%(*objectname)\
     %09%(*committerdate:short)%(else)%(objectname)%09%(committerdate:short)%(end)";

/// How Git is asked to list commits: a commit's line -- a marker no path
/// begins with, its identity, its day and its subject, each after a tab --
/// then the paths it changed, one a line (`--name-only`).
pub const COMMIT_FORMAT: &str = "%x01%H%x09%cs%x09%s";

/// What begins a commit's line in a listing of [`COMMIT_FORMAT`].
const COMMIT_MARK: char = '\u{1}';

/// Why a feed could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// It is larger than [`MAX_FEED`].
    #[error("it is {0} bytes, more than a feed is read from")]
    Large(usize),
    /// It is no UTF-8.
    #[error("it is no UTF-8 text")]
    Text,
    /// A line is no index entry: why, by kind and place.
    #[error("line {line} is no index entry: {why}")]
    Entry {
        /// The line, from one.
        line: usize,
        /// Why, never by what it held (CONTRIBUTING §6).
        why: atomos_ci::json::Unparsed,
    },
    /// A line of an index entry names another crate.
    #[error("line {line} is an entry of another crate")]
    Another {
        /// The line, from one.
        line: usize,
    },
    /// A day or a moment that is none.
    #[error("line {line} has no day or moment of RFC 3339 where one is asked")]
    Day {
        /// The line, from one.
        line: usize,
    },
    /// A commit's identity that is no 40 hexadecimal digits.
    #[error("line {line} names no commit of 40 hexadecimal digits")]
    Commit {
        /// The line, from one.
        line: usize,
    },
    /// A line out of the listing's form.
    #[error("line {line} is not of the listing's form")]
    Form {
        /// The line, from one.
        line: usize,
    },
    /// A document that is no list of advisories: why, by kind and place.
    #[error("it is no list of advisories: {0}")]
    Advisories(crate::json::Unparsed),
    /// An advisory whose identifier is no GitHub advisory's, or whose day
    /// of publication is no moment of RFC 3339: the advisory, by its place
    /// in the list from one.
    #[error("advisory {0} has no identifier GHSA-xxxx-xxxx-xxxx or no day it was published")]
    Advisory(usize),
}

/// A release of a crate, as crates.io's index lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its version, as published.
    pub version: String,
    /// The SHA-256 of its `.crate`.
    pub checksum: String,
    /// Whether upstream withdrew it.
    pub yanked: bool,
    /// The day it was published, where the index says it (`pubtime`, which
    /// crates.io writes for every release since 2025 and wrote back for the
    /// older ones).
    pub published: Option<Date>,
}

/// A line of the index, the fields the watch reads of it.
#[derive(Deserialize)]
struct Line {
    name: String,
    vers: String,
    cksum: String,
    yanked: bool,
    #[serde(default)]
    pubtime: Option<String>,
}

/// `bytes` as text no larger than [`MAX_FEED`].
fn text(bytes: &[u8]) -> Result<&str, Unreadable> {
    if bytes.len() > MAX_FEED {
        return Err(Unreadable::Large(bytes.len()));
    }
    std::str::from_utf8(bytes).map_err(|_| Unreadable::Text)
}

/// The releases of `name` crates.io's sparse index lists in `bytes`, an
/// entry a line as the index serves them, in its order. A blank line is
/// passed over; a line of another crate, by name regardless of case and of
/// `-` and `_`, as crates.io takes names, is refused.
///
/// # Errors
///
/// [`Unreadable`]: the first line that is no entry of the crate, or a feed
/// too large or no text.
pub fn index(name: &str, bytes: &[u8]) -> Result<Vec<Entry>, Unreadable> {
    let folded = |text: &str| text.to_ascii_lowercase().replace('_', "-");
    let mut entries = Vec::new();
    for (number, line) in text(bytes)?.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let read: Line = atomos_json::from_str(line).map_err(|error| Unreadable::Entry {
            line: number + 1,
            why: atomos_ci::json::Unparsed::of(&error),
        })?;
        if folded(&read.name) != folded(name) {
            return Err(Unreadable::Another { line: number + 1 });
        }
        let published = match read.pubtime {
            Some(moment) => Some(
                jiff::tz::Offset::UTC
                    .to_datetime(
                        moment
                            .parse::<Timestamp>()
                            .map_err(|_| Unreadable::Day { line: number + 1 })?,
                    )
                    .date(),
            ),
            None => None,
        };
        entries.push(Entry {
            version: read.vers,
            checksum: read.cksum,
            yanked: read.yanked,
            published,
        });
    }
    Ok(entries)
}

/// A tag of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Its name.
    pub name: String,
    /// The commit it points at.
    pub commit: String,
    /// The day that commit was made.
    pub published: Date,
}

/// The tags of a commit `bytes` lists, as Git writes them in
/// [`TAG_FORMAT`]: a tag of no commit, without a day, is no release and
/// passed over.
///
/// # Errors
///
/// [`Unreadable`]: the first line out of the form.
pub fn tags(bytes: &[u8]) -> Result<Vec<Tag>, Unreadable> {
    let mut tags = Vec::new();
    for (number, line) in text(bytes)?.lines().enumerate() {
        let line_number = number + 1;
        let line = line.trim_end_matches('\r');
        let [name, commit, day] = fields(line, line_number)?;
        if day.is_empty() {
            continue;
        }
        tags.push(Tag {
            name: name.to_owned(),
            commit: commit_of(commit, line_number)?,
            published: day_of(day, line_number)?,
        });
    }
    Ok(tags)
}

/// A commit of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Its identity.
    pub id: String,
    /// The day it was made.
    pub published: Date,
    /// Its subject, the first line of its message.
    pub subject: String,
    /// The paths it changed, from the repository's root.
    pub paths: Vec<String>,
}

/// The commits `bytes` lists, as Git writes them in [`COMMIT_FORMAT`] with
/// the paths each changed, in its order.
///
/// # Errors
///
/// [`Unreadable`]: the first line out of the form -- a path before any
/// commit among them.
pub fn commits(bytes: &[u8]) -> Result<Vec<Commit>, Unreadable> {
    let mut commits: Vec<Commit> = Vec::new();
    for (number, line) in text(bytes)?.lines().enumerate() {
        let line_number = number + 1;
        // A line's end is every carriage return before its newline: what
        // is read is what writing it again gives back (the fuzz target's
        // finding, a subject ending in two of them).
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(COMMIT_MARK) {
            let [id, day, subject] = fields(rest, line_number)?;
            commits.push(Commit {
                id: commit_of(id, line_number)?,
                published: day_of(day, line_number)?,
                subject: subject.to_owned(),
                paths: Vec::new(),
            });
        } else if !line.is_empty() {
            commits
                .last_mut()
                .ok_or(Unreadable::Form { line: line_number })?
                .paths
                .push(line.to_owned());
        }
    }
    Ok(commits)
}

/// A security advisory GitHub publishes for a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    /// Its identifier, `GHSA-xxxx-xxxx-xxxx`.
    pub id: String,
    /// The day it was published.
    pub published: Date,
    /// Its severity, as GitHub grades it, where it is graded.
    pub severity: Option<String>,
    /// What it says, in a line.
    pub summary: String,
    /// Whether GitHub withdrew it.
    pub withdrawn: bool,
    /// What it says is vulnerable, a package each, as GitHub wrote it.
    pub affected: Vec<Affected>,
}

/// What an advisory says of one package: the versions vulnerable and the
/// versions that fix it, each as GitHub wrote it, where it wrote one.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Affected {
    /// The versions vulnerable, as constraints a comma joins (`>= 3.0, <
    /// 3.7.2`).
    #[serde(default, rename = "vulnerable_version_range")]
    pub range: Option<String>,
    /// The versions that fix it.
    #[serde(default, rename = "patched_versions")]
    pub patched: Option<String>,
}

/// An advisory of GitHub's answer, the fields the watch reads of it.
#[derive(Deserialize)]
struct Served {
    ghsa_id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    severity: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    withdrawn_at: Option<String>,
    #[serde(default)]
    vulnerabilities: Option<Vec<Affected>>,
}

/// The advisories in `bytes`, GitHub's answer to "list repository security
/// advisories" asked for the published ones (its REST API, a JSON list of
/// objects), in its order, each withdrawn one marked; one without a day it
/// was published, or with an identifier of another form, is refused.
///
/// # Errors
///
/// [`Unreadable`]: a document that is no such list, the first advisory out
/// of the form, or a feed too large or no text.
pub fn advisories(bytes: &[u8]) -> Result<Vec<Advisory>, Unreadable> {
    let listed: Vec<Served> = atomos_json::from_str(text(bytes)?)
        .map_err(|error| Unreadable::Advisories(crate::json::Unparsed::of(&error)))?;
    let mut read = Vec::new();
    for (number, one) in listed.into_iter().enumerate() {
        let refused = Unreadable::Advisory(number + 1);
        if !is_ghsa(&one.ghsa_id) {
            return Err(refused);
        }
        let published = one
            .published_at
            .and_then(|moment| moment.parse::<Timestamp>().ok())
            .ok_or(refused)?;
        read.push(Advisory {
            id: one.ghsa_id,
            published: jiff::tz::Offset::UTC.to_datetime(published).date(),
            severity: one.severity,
            // A line of the items file: what GitHub wrote, on one line.
            summary: one.summary.split_whitespace().collect::<Vec<_>>().join(" "),
            withdrawn: one.withdrawn_at.is_some(),
            affected: one.vulnerabilities.unwrap_or_default(),
        });
    }
    Ok(read)
}

/// Whether `text` is a GitHub advisory's identifier: `GHSA-` and three
/// groups of four lower-case letters or digits.
#[must_use]
pub fn is_ghsa(text: &str) -> bool {
    match text.split('-').collect::<Vec<_>>()[..] {
        ["GHSA", first, second, third] => [first, second, third].iter().all(|part| {
            part.len() == 4
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        }),
        _ => false,
    }
}

/// The three tab-separated fields of `line`.
fn fields(line: &str, number: usize) -> Result<[&str; 3], Unreadable> {
    let mut parts = line.splitn(3, '\t');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(first), Some(second), Some(third)) if !first.is_empty() => Ok([first, second, third]),
        _ => Err(Unreadable::Form { line: number }),
    }
}

/// `text` as a commit's identity.
fn commit_of(text: &str, line: usize) -> Result<String, Unreadable> {
    if is_commit(text) {
        Ok(text.to_owned())
    } else {
        Err(Unreadable::Commit { line })
    }
}

/// Whether `text` is a commit's identity: 40 lower-case hexadecimal digits.
#[must_use]
pub fn is_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// `text` as a day, `YYYY-MM-DD`.
fn day_of(text: &str, line: usize) -> Result<Date, Unreadable> {
    text.parse().map_err(|_| Unreadable::Day { line })
}

#[cfg(test)]
mod tests {
    //! Each feed's reader, by partition of what a source can answer; the
    //! oracle is the form the source documents (crates.io's index format,
    //! Git's `for-each-ref` and `log` formats as the watch asks them).

    use jiff::civil::date;

    use super::{
        Advisory, Affected, Commit, Entry, MAX_FEED, Tag, Unreadable, advisories, commits, index,
        is_commit, is_ghsa, tags,
    };

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Verifies: REQ-DEP-269.
    /// Technique: partition -- an entry as crates.io serves one (with its
    /// `pubtime`, yanked or not), one without a `pubtime`, a blank line, a
    /// name written with another case and `_`.
    #[test]
    fn a_crate_s_index_entries_are_read_with_their_day() {
        let served = format!(
            "{{\"name\":\"rust_IX\",\"vers\":\"1.1.7\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\
             \"yanked\":false,\"pubtime\":\"2026-12-22T00:41:26Z\",\"v\":2}}\n\n\
             {{\"name\":\"Rust-ix\",\"vers\":\"0.1.0\",\"cksum\":\"b\",\"yanked\":true}}\n",
            "a".repeat(64)
        );
        assert_eq!(
            index("rust_ix", served.as_bytes()),
            Ok(vec![
                Entry {
                    version: "1.1.7".to_owned(),
                    checksum: "a".repeat(64),
                    yanked: false,
                    published: Some(date(2026, 12, 22)),
                },
                Entry {
                    version: "0.1.0".to_owned(),
                    checksum: "b".to_owned(),
                    yanked: true,
                    published: None,
                },
            ])
        );
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: partition of the refusals -- no JSON, a field missing,
    /// another crate's entry, a day that is none, no text, too large.
    #[test]
    fn an_index_feed_that_is_no_crate_s_entries_is_refused_by_line() {
        let refused = |text: &[u8]| index("rustix", text).map(|_| ()).unwrap_err();
        assert_eq!(
            refused(b"{\"name\":\"rustix\"").to_string(),
            "line 1 is no index entry: it ends before it is whole, at line 1, column 16"
        );
        assert!(matches!(
            refused(b"\n{\"name\":\"rustix\",\"vers\":\"1\"}"),
            Unreadable::Entry { line: 2, .. }
        ));
        assert_eq!(
            refused(b"{\"name\":\"other\",\"vers\":\"1\",\"cksum\":\"a\",\"yanked\":false}"),
            Unreadable::Another { line: 1 }
        );
        assert_eq!(
            refused(
                b"{\"name\":\"rustix\",\"vers\":\"1\",\"cksum\":\"a\",\"yanked\":false,\"pubtime\":\"never\"}"
            ),
            Unreadable::Day { line: 1 }
        );
        assert_eq!(refused(&[0xff]), Unreadable::Text);
        assert_eq!(
            refused(&vec![b' '; MAX_FEED + 1]),
            Unreadable::Large(MAX_FEED + 1)
        );
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: partition -- a tag line as Git writes it in the watch's
    /// form, and each refusal: a field missing, an empty name, no commit,
    /// no day.
    #[test]
    fn a_repository_s_tags_are_read_and_a_line_out_of_form_refused() {
        assert_eq!(
            tags(format!("1.26.0\t{COMMIT}\t2025-07-06\nv1.0\t{COMMIT}\t2014-01-02\n").as_bytes()),
            Ok(vec![
                Tag {
                    name: "1.26.0".to_owned(),
                    commit: COMMIT.to_owned(),
                    published: date(2025, 7, 6),
                },
                Tag {
                    name: "v1.0".to_owned(),
                    commit: COMMIT.to_owned(),
                    published: date(2014, 1, 2),
                },
            ])
        );
        assert_eq!(tags(b"1.0\tabc"), Err(Unreadable::Form { line: 1 }));
        assert_eq!(
            tags(format!("tree\t{COMMIT}\t\n").as_bytes()),
            Ok(Vec::new())
        );
        assert_eq!(
            tags(format!("\t{COMMIT}\t2025-07-06").as_bytes()),
            Err(Unreadable::Form { line: 1 })
        );
        assert_eq!(
            tags(b"1.0\tABC\t2025-07-06"),
            Err(Unreadable::Commit { line: 1 })
        );
        assert_eq!(
            tags(format!("1.0\t{COMMIT}\t2025-13-01").as_bytes()),
            Err(Unreadable::Day { line: 1 })
        );
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: partition -- commits with the paths each changed, one
    /// that changed none, a path before any commit refused; lines ending in
    /// carriage returns (the fuzz target's finding).
    #[test]
    fn a_repository_s_commits_are_read_with_the_paths_each_changed() {
        let listed = format!(
            "\u{1}{COMMIT}\t2026-12-22\thayro-syntax: Remove a type parameter\nsrc/object/mod.rs\nsrc/lib.rs\n\n\
             \u{1}{COMMIT}\t2026-12-21\tci: a tab\tin a subject\n"
        );
        assert_eq!(
            commits(listed.as_bytes()),
            Ok(vec![
                Commit {
                    id: COMMIT.to_owned(),
                    published: date(2026, 12, 22),
                    subject: "hayro-syntax: Remove a type parameter".to_owned(),
                    paths: vec!["src/object/mod.rs".to_owned(), "src/lib.rs".to_owned()],
                },
                Commit {
                    id: COMMIT.to_owned(),
                    published: date(2026, 12, 21),
                    subject: "ci: a tab\tin a subject".to_owned(),
                    paths: Vec::new(),
                },
            ])
        );
        assert_eq!(commits(b"src/lib.rs\n"), Err(Unreadable::Form { line: 1 }));
        assert_eq!(
            commits(b"\x01abc\t2026-12-22\ts"),
            Err(Unreadable::Commit { line: 1 })
        );
        assert_eq!(commits(b""), Ok(Vec::new()));
        // Carriage returns before a line's end are its end, as many as
        // there are; a line of them alone is blank.
        let returns = format!("\u{1}{COMMIT}\t2026-07-22\thazbo\r\r\ns\r\n\r\r\r\n12,90\r");
        let read = commits(returns.as_bytes()).expect("read");
        assert_eq!(read[0].subject, "hazbo");
        assert_eq!(read[0].paths, ["s", "12,90"]);
        assert_eq!(
            tags(format!("1.0\r\t{COMMIT}\t2026-07-22\r\r\n").as_bytes()).expect("read")[0].name,
            "1.0\r"
        );
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: boundary -- 40 digits and 39 and 41, upper case.
    #[test]
    fn a_commit_is_forty_lower_case_hexadecimal_digits() {
        assert!(is_commit(COMMIT));
        assert!(!is_commit(&COMMIT[1..]));
        assert!(!is_commit(&format!("{COMMIT}0")));
        assert!(!is_commit(&COMMIT.to_ascii_uppercase()));
        assert!(!is_commit("v1.0"));
    }

    /// Verifies: the Shell's block K1 (fish's advisories in the upstream
    /// watch, roadmap M24.47). Technique: partition -- an advisory as
    /// GitHub serves one, one withdrawn, one with no summary, and each
    /// refusal: no list, an identifier of another form, no day. Oracle:
    /// GitHub's REST API, "List repository security advisories": a list of
    /// objects with `ghsa_id`, `summary`, `severity`, `published_at` and
    /// `withdrawn_at`.
    #[test]
    fn a_repository_s_advisories_are_read_and_the_withdrawn_marked() {
        let served = br#"[
            {"ghsa_id": "GHSA-ab12-cd34-ef56", "cve_id": null, "summary": "Command injection\n in  a completion",
             "severity": "high", "published_at": "2026-12-27T10:00:00Z", "withdrawn_at": null,
             "vulnerabilities": [{"package": {"ecosystem": "other", "name": "fish"},
                                  "vulnerable_version_range": ">= 4.0.0, < 4.10.1",
                                  "patched_versions": "4.10.1", "vulnerable_functions": []}]},
            {"ghsa_id": "GHSA-0000-1111-2222", "summary": "gone", "severity": "low",
             "published_at": "2026-12-01T00:00:00Z", "withdrawn_at": "2026-12-02T00:00:00Z"},
            {"ghsa_id": "GHSA-zz99-yy88-xx77", "published_at": "2026-12-28T23:59:59Z"}
        ]"#;
        assert_eq!(
            advisories(served),
            Ok(vec![
                Advisory {
                    id: "GHSA-ab12-cd34-ef56".to_owned(),
                    published: date(2026, 12, 27),
                    severity: Some("high".to_owned()),
                    summary: "Command injection in a completion".to_owned(),
                    withdrawn: false,
                    affected: vec![Affected {
                        range: Some(">= 4.0.0, < 4.10.1".to_owned()),
                        patched: Some("4.10.1".to_owned()),
                    }],
                },
                Advisory {
                    id: "GHSA-0000-1111-2222".to_owned(),
                    published: date(2026, 12, 1),
                    severity: Some("low".to_owned()),
                    summary: "gone".to_owned(),
                    withdrawn: true,
                    affected: Vec::new(),
                },
                Advisory {
                    id: "GHSA-zz99-yy88-xx77".to_owned(),
                    published: date(2026, 12, 28),
                    severity: None,
                    summary: String::new(),
                    withdrawn: false,
                    affected: Vec::new(),
                },
            ])
        );
        assert_eq!(advisories(b"[]"), Ok(Vec::new()));
        assert!(matches!(
            advisories(br#"{"message": "Not Found"}"#),
            Err(Unreadable::Advisories(_))
        ));
        assert_eq!(
            advisories(
                br#"[{"ghsa_id": "CVE-2026-0001", "published_at": "2026-12-27T10:00:00Z"}]"#
            ),
            Err(Unreadable::Advisory(1))
        );
        assert_eq!(
            advisories(br#"[{"ghsa_id": "GHSA-ab12-cd34-ef56", "published_at": null}]"#),
            Err(Unreadable::Advisory(1))
        );
        assert!(is_ghsa("GHSA-ab12-cd34-ef56"));
        assert!(!is_ghsa("GHSA-AB12-cd34-ef56") && !is_ghsa("GHSA-ab12-cd34"));
    }
}
