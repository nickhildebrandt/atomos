// SPDX-License-Identifier: Apache-2.0

//! The lines of the sections of an `ATTRIBUTION.md` that hold lines
//! (CONTRIBUTING §5d rule 47), each read into its type: a line that leaves
//! its form is no line, and the reader says why.
//!
//! Every line names an upstream's part as a code span, `` `<upstream>` ``
//! or `` `<upstream>:<path>` ``, and the crate's files as code spans, each
//! a path from the crate's directory; a remark follows ` -- `.

use atomos_cargo_workspace::origin::is_sha256;

/// What a file list's line names on its left for a file of atomos's own.
pub(super) const OWN: &str = "own";

/// The words a relation that changed nothing of upstream's logic opens
/// with.
const UNCHANGED: &str = "unchanged but for ";

/// The words of a relation of upstream's bytes themselves, before the
/// digest that holds them.
const IDENTICAL: &str = "unchanged, digest ";

/// The words that say a defect's mend was offered upstream.
const FORWARDED: &str = "; forwarded: ";

/// The words that say why a defect's mend is not offered upstream.
const NOT_NEEDED: &str = "; not-needed: ";

/// The words that say why a defect's mend that upstream may want is not
/// offered yet.
const NOT_FORWARDED: &str = "; not-forwarded: ";

/// The words a test's line opens its reason with where it was not ported.
const NOT_PORTED: &str = "not ported: ";

/// The words of an upstream's documentation examples' line.
const EXAMPLES: &str = " documentation examples: ";

/// The words of a name kept because an interface fixes it.
const KEPT: &str = "kept: ";

/// What a file of an adopted crate may be unchanged in but for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Aspect {
    /// The names of its items.
    Names,
    /// Its layout and comments.
    Format,
    /// The bounds of its types and the limits it checks.
    Bounds,
}

impl Aspect {
    /// Every aspect, in the order the rule names them.
    const ALL: [Self; 3] = [Self::Names, Self::Format, Self::Bounds];

    /// Its word in a relation.
    fn word(self) -> &'static str {
        match self {
            Self::Names => "names",
            Self::Format => "format",
            Self::Bounds => "bounds",
        }
    }
}

/// What became of a defect of upstream's logic the crate mends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Mend {
    /// Offered upstream, at this address.
    Forwarded(String),
    /// Not offered, and why: a reason that holds whoever asks.
    NotNeeded(String),
    /// Not offered yet, and why.
    NotForwarded(String),
}

/// How a file of the crate stands to the upstream file it follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Relation {
    /// Upstream's logic line for line, but for these aspects.
    Unchanged(Vec<Aspect>),
    /// Upstream's bytes: the file, or every file below the directory that
    /// no other line names, as this digest, lowercase hexadecimal, names
    /// them.
    Identical(String),
    /// Changed: what, and why; and what became of a defect it mends.
    Changed {
        /// What the file does otherwise than upstream's.
        what: String,
        /// Why.
        why: String,
        /// The defect of upstream's logic it mends, where it mends one.
        mend: Option<Mend>,
    },
}

/// The upstream file a line of the file list names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Followed {
    /// The upstream.
    pub(super) upstream: String,
    /// Its file's path from the upstream's root.
    pub(super) path: String,
    /// The crate that lists the file, where another crate does and this one
    /// cut its file from it.
    pub(super) listed_by: Option<String>,
}

/// A line of the file list: an upstream file and the crate's file that
/// follows it, and how; or a file of atomos's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Listed {
    /// The upstream file, or `None` for atomos's own.
    pub(super) followed: Option<Followed>,
    /// The crate's file, from the crate's directory.
    pub(super) file: String,
    /// How it stands to the upstream file; `None` for atomos's own.
    pub(super) relation: Option<Relation>,
    /// Its line, from one.
    pub(super) line: usize,
}

impl Listed {
    /// The digest of upstream's bytes the line says the file, or every file
    /// below the directory no other line names, holds; `None` where it says
    /// another relation.
    pub(super) fn identical(&self) -> Option<&str> {
        match &self.relation {
            Some(Relation::Identical(digest)) => Some(digest),
            _ => None,
        }
    }
}

/// A line of the list of what was not taken: a unit of an upstream, by its
/// path from the upstream's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Untaken {
    /// The upstream.
    pub(super) upstream: String,
    /// The unit, from the upstream's root: `src/mm/` or `src/pipe.rs`.
    pub(super) unit: String,
    /// Its line, from one.
    pub(super) line: usize,
}

/// What names a change of an upstream.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Reference {
    /// An issue, by its number.
    Issue(u64),
    /// A pull request, by its number.
    PullRequest(u64),
    /// An advisory, by its id.
    Advisory(String),
    /// A commit alone, by its hash.
    Commit(String),
}

impl Reference {
    /// How a comment cites it: `issue 12`, `pull request 12`.
    pub(super) fn cited(&self) -> String {
        match self {
            Self::Issue(number) => format!("issue {number}"),
            Self::PullRequest(number) => format!("pull request {number}"),
            Self::Advisory(id) => format!("advisory {id}"),
            Self::Commit(hash) => format!("commit {hash}"),
        }
    }
}

/// A line of the changes taken: a change of an upstream and the crate's
/// files that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Change {
    /// The upstream.
    pub(super) upstream: String,
    /// What names the change.
    pub(super) reference: Reference,
    /// The commit that made it, where the reference is no commit.
    pub(super) commit: Option<String>,
    /// The crate's files that follow it.
    pub(super) files: Vec<String>,
    /// Its line, from one.
    pub(super) line: usize,
}

/// The crate's files and tests an upstream test is ported to: each file,
/// with the test in it where the line names one.
pub(super) type Ported = Vec<(String, Option<String>)>;

/// What became of an upstream's test, or of its documentation examples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Fate {
    /// Ported: the crate's files that port it, each with its test where
    /// the line names one.
    Ported(Ported),
    /// Not ported, and why.
    NotPorted,
    /// An upstream's documentation examples: how many.
    Examples(u64),
}

/// A line of the upstream tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Tested {
    /// The upstream.
    pub(super) upstream: String,
    /// The upstream's test file, or its file holding the test; `None` for
    /// its documentation examples.
    pub(super) path: Option<String>,
    /// The upstream's test, where the line names one.
    pub(super) test: Option<String>,
    /// What became of it.
    pub(super) fate: Fate,
    /// Its line, from one.
    pub(super) line: usize,
}

/// A line of the names: an upstream item and the crate's item it became,
/// or the name kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Named {
    /// The upstream.
    pub(super) upstream: String,
    /// The upstream file that declares the item.
    pub(super) path: String,
    /// The upstream item: a name, or `<type>::<member>`.
    pub(super) item: String,
    /// The crate's file and item it became; `None` for a name kept.
    pub(super) became: Option<(String, String)>,
    /// Its line, from one.
    pub(super) line: usize,
}

/// The text of the item `item`, its marker and its line breaks gone.
pub(super) fn plain(item: &str) -> String {
    let said = item.split_whitespace().collect::<Vec<_>>().join(" ");
    said.strip_prefix("- ")
        .or_else(|| said.strip_prefix("* "))
        .map_or_else(|| said.clone(), str::to_owned)
}

/// The text of a code span at the start of `text`, and what follows it.
fn code(text: &str) -> Option<(&str, &str)> {
    let inner = text.strip_prefix('`')?;
    let end = inner.find('`')?;
    Some((&inner[..end], &inner[end + 1..]))
}

/// A code span at the start of `text` that names something whole -- not
/// empty, no space -- and what follows it.
fn word(text: &str) -> Option<(&str, &str)> {
    let (said, rest) = code(text)?;
    (!said.is_empty() && !said.contains(' ')).then_some((said, rest))
}

/// An upstream's name and a path of it, written `<upstream>:<path>` at the
/// start of `said`, and what follows; `None` where `said` does not start so.
fn pair(said: &str) -> Option<((String, String), &str)> {
    let (pair, rest) = word(said)?;
    let (name, path) = pair.split_once(':')?;
    (!name.is_empty() && !path.is_empty()).then(|| ((name.to_owned(), path.to_owned()), rest))
}

/// The remark after ` -- ` that `rest` is: `Some` of its text where it says
/// one, `None` where `rest` is anything else.
fn remark(rest: &str) -> Option<&str> {
    rest.strip_prefix(" -- ")
        .map(str::trim)
        .filter(|remark| !remark.is_empty())
}

/// The byte of `text` where `pattern` first stands outside a code span.
fn outside_code(text: &str, pattern: &str) -> Option<usize> {
    let mut inside = false;
    for (at, character) in text.char_indices() {
        if character == '`' {
            inside = !inside;
        } else if !inside && text[at..].starts_with(pattern) {
            return Some(at);
        }
    }
    None
}

/// The aspects a relation names after [`UNCHANGED`]: one or more of
/// [`Aspect::ALL`]'s words, apart by `, ` and a last ` and `, each once.
fn aspects(said: &str) -> Option<Vec<Aspect>> {
    let (head, last) = match said.rsplit_once(" and ") {
        Some((head, last)) => (head, Some(last)),
        None => (said, None),
    };
    let mut read = Vec::new();
    for word in head.split(", ").chain(last) {
        let aspect = Aspect::ALL
            .into_iter()
            .find(|aspect| aspect.word() == word)?;
        if read.contains(&aspect) {
            return None;
        }
        read.push(aspect);
    }
    Some(read)
}

/// Whether `address` may be where a mend was offered upstream: an `https`
/// URI with a host, read by the one reader of URI references (RFC 3986),
/// which holds no space.
fn is_offered_at(address: &str) -> bool {
    atomos_uri::Reference::read(address).is_ok_and(|url| {
        url.scheme() == Some("https")
            && url
                .authority()
                .is_some_and(|authority| authority.host().is_some())
    })
}

/// The relation a file list's line states, `said` after ` -- `.
pub(super) fn relation(said: &str) -> Option<Relation> {
    if let Some(rest) = said.strip_prefix(IDENTICAL) {
        let (digest, after) = word(rest)?;
        return (after.is_empty() && is_sha256(digest))
            .then(|| Relation::Identical(digest.to_owned()));
    }
    if let Some(aspects) = said.strip_prefix(UNCHANGED).and_then(aspects) {
        return Some(Relation::Unchanged(aspects));
    }
    let marked = [FORWARDED, NOT_FORWARDED, NOT_NEEDED]
        .into_iter()
        .find_map(|word| Some((outside_code(said, word)?, word)));
    let (changed, mend) = match marked {
        Some((at, FORWARDED)) => {
            let address = said[at + FORWARDED.len()..].trim();
            let address = address
                .strip_prefix('<')
                .and_then(|inner| inner.strip_suffix('>'))
                .unwrap_or(address);
            is_offered_at(address)
                .then(|| (&said[..at], Some(Mend::Forwarded(address.to_owned()))))?
        }
        Some((at, word)) => {
            let why = said[at + word.len()..].trim();
            if why.is_empty() {
                return None;
            }
            let why = why.to_owned();
            let mend = if word == NOT_NEEDED {
                Mend::NotNeeded(why)
            } else {
                Mend::NotForwarded(why)
            };
            (&said[..at], Some(mend))
        }
        None => (said, None),
    };
    let at = outside_code(changed, ": ")?;
    let (what, why) = (changed[..at].trim(), changed[at + 2..].trim());
    (!what.is_empty() && !why.is_empty() && !changed.starts_with(UNCHANGED)).then(|| {
        Relation::Changed {
            what: what.to_owned(),
            why: why.to_owned(),
            mend,
        }
    })
}

/// One item of the file list, its source `item`, on `line`; `None` where it
/// is out of its form.
pub(super) fn listed(item: &str, line: usize) -> Option<Listed> {
    let said = plain(item);
    let (followed, rest) = if let Some(rest) = said.strip_prefix(OWN) {
        (None, rest)
    } else {
        let ((upstream, path), rest) = pair(&said)?;
        let (listed_by, rest) = match rest.strip_prefix(" (listed by ") {
            Some(by) => {
                let (crate_, rest) = by.split_once(')')?;
                (!crate_.is_empty() && !crate_.contains(' '))
                    .then(|| (Some(crate_.to_owned()), rest))?
            }
            None => (None, rest),
        };
        (
            Some(Followed {
                upstream,
                path,
                listed_by,
            }),
            rest,
        )
    };
    let (file, rest) = word(rest.strip_prefix(" -> ")?)?;
    let relation = match (&followed, rest.is_empty()) {
        (None, true) => None,
        (None, false) => {
            remark(rest)?;
            None
        }
        (Some(_), _) => Some(relation(remark(rest)?)?),
    };
    Some(Listed {
        followed,
        file: file.to_owned(),
        relation,
        line,
    })
}

/// One item of the list of what was not taken, its source `item`, on
/// `line`; `None` where it is out of its form or says no reason.
pub(super) fn untaken(item: &str, line: usize) -> Option<Untaken> {
    let said = plain(item);
    let ((upstream, unit), rest) = pair(&said)?;
    remark(rest)?;
    Some(Untaken {
        upstream,
        unit,
        line,
    })
}

/// A commit's hash at the start of `said`, a code span of seven to forty
/// hexadecimal digits, and what follows.
fn commit(said: &str) -> Option<(String, &str)> {
    let (hash, rest) = word(said)?;
    ((7..=40).contains(&hash.len()) && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| (hash.to_owned(), rest))
}

/// The number at the start of `said`, and what follows.
fn number(said: &str) -> Option<(u64, &str)> {
    let end = said
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(said.len());
    Some((said[..end].parse().ok()?, &said[end..]))
}

/// The reference at the start of `said` -- `issue <N>`, `pull request <N>`,
/// `advisory <id>` or `` commit `<hash>` `` -- and what follows.
fn reference(said: &str) -> Option<(Reference, &str)> {
    if let Some(rest) = said.strip_prefix("issue ") {
        let (issue, rest) = number(rest)?;
        Some((Reference::Issue(issue), rest))
    } else if let Some(rest) = said.strip_prefix("pull request ") {
        let (request, rest) = number(rest)?;
        Some((Reference::PullRequest(request), rest))
    } else if let Some(rest) = said.strip_prefix("advisory ") {
        let end = rest.find([' ', ',']).unwrap_or(rest.len());
        let id = &rest[..end];
        (!id.is_empty()).then(|| (Reference::Advisory(id.to_owned()), &rest[end..]))
    } else {
        let (hash, rest) = commit(said.strip_prefix("commit ")?)?;
        Some((Reference::Commit(hash), rest))
    }
}

/// The crate's files a line names after ` -> `, apart by `, `, each a code
/// span with, where `tests` allows it, a test's name as a second code span
/// after a space; and what follows them.
fn files(mut said: &str, tests: bool) -> Option<(Ported, &str)> {
    let mut files = Vec::new();
    loop {
        let (file, rest) = word(said)?;
        let (test, rest) = match rest.strip_prefix(' ').and_then(word) {
            Some((test, rest)) if tests => (Some(test.to_owned()), rest),
            _ => (None, rest),
        };
        files.push((file.to_owned(), test));
        match rest.strip_prefix(", ") {
            Some(next) => said = next,
            None => return Some((files, rest)),
        }
    }
}

/// One item of the changes taken, its source `item`, on `line`; `None`
/// where it is out of its form.
pub(super) fn change(item: &str, line: usize) -> Option<Change> {
    let said = plain(item);
    let (upstream, rest) = word(&said)?;
    if upstream.contains(':') {
        return None;
    }
    let (reference, rest) = reference(rest.strip_prefix(' ')?)?;
    let (commit, rest) = match (&reference, rest.strip_prefix(", commit ")) {
        (Reference::Commit(_), _) | (_, None) => (None, rest),
        (_, Some(after)) => {
            let (hash, rest) = commit(after)?;
            (Some(hash), rest)
        }
    };
    let (files, rest) = files(rest.strip_prefix(" -> ")?, false)?;
    remark(rest)?;
    Some(Change {
        upstream: upstream.to_owned(),
        reference,
        commit,
        files: files.into_iter().map(|(file, _)| file).collect(),
        line,
    })
}

/// One item of the upstream tests, its source `item`, on `line`; `None`
/// where it is out of its form.
pub(super) fn tested(item: &str, line: usize) -> Option<Tested> {
    let said = plain(item);
    if let Some(((upstream, path), rest)) = pair(&said) {
        let (test, rest) = match rest.strip_prefix(' ').and_then(word) {
            Some((test, rest)) => (Some(test.to_owned()), rest),
            None => (None, rest),
        };
        let fate = if let Some(after) = rest.strip_prefix(" -> ") {
            let (files, rest) = files(after, true)?;
            if !rest.is_empty() {
                remark(rest)?;
            }
            Fate::Ported(files)
        } else {
            // A remark is trimmed and not empty: a reason follows the words.
            remark(rest)?
                .starts_with(NOT_PORTED)
                .then_some(Fate::NotPorted)?
        };
        return Some(Tested {
            upstream,
            path: Some(path),
            test,
            fate,
            line,
        });
    }
    let (upstream, rest) = word(&said)?;
    let (count, rest) = number(rest.strip_prefix(EXAMPLES)?)?;
    remark(rest)?;
    (!upstream.contains(':')).then(|| Tested {
        upstream: upstream.to_owned(),
        path: None,
        test: None,
        fate: Fate::Examples(count),
        line,
    })
}

/// One item of the names, its source `item`, on `line`; `None` where it is
/// out of its form.
pub(super) fn named(item: &str, line: usize) -> Option<Named> {
    let said = plain(item);
    let ((upstream, path), rest) = pair(&said)?;
    let (upstream_item, rest) = word(rest.strip_prefix(' ')?)?;
    let became = if let Some(after) = rest.strip_prefix(" -> ") {
        let (file, rest) = word(after)?;
        let (item, rest) = word(rest.strip_prefix(' ')?)?;
        if !rest.is_empty() {
            remark(rest)?;
        }
        Some((file.to_owned(), item.to_owned()))
    } else {
        // A remark is trimmed and not empty: the interface follows the
        // words.
        remark(rest)?.starts_with(KEPT).then_some(None)?
    };
    Some(Named {
        upstream,
        path,
        item: upstream_item.to_owned(),
        became,
        line,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Aspect, Change, Fate, Followed, Listed, Mend, Named, Reference, Relation, Tested, change,
        listed, named, relation, tested, untaken,
    };

    /// Verifies: REQ-CI-635 (the file list's relation, CONTRIBUTING §5d
    /// rule 47). Technique: partition, each form a relation takes. Oracle:
    /// specification (the line's grammar).
    #[test]
    fn a_relation_is_unchanged_but_for_aspects_or_a_change_and_its_reason() {
        assert_eq!(
            relation("unchanged but for names"),
            Some(Relation::Unchanged(vec![Aspect::Names]))
        );
        assert_eq!(
            relation("unchanged but for bounds, names and format"),
            Some(Relation::Unchanged(vec![
                Aspect::Bounds,
                Aspect::Names,
                Aspect::Format
            ]))
        );
        assert_eq!(
            relation("the at-calls alone, `a: b` kept: the rest is `fs`'s"),
            Some(Relation::Changed {
                what: "the at-calls alone, `a: b` kept".to_owned(),
                why: "the rest is `fs`'s".to_owned(),
                mend: None,
            })
        );
        assert_eq!(
            relation("an overflow checked: upstream wraps; forwarded: <https://example.org/i/1>"),
            Some(Relation::Changed {
                what: "an overflow checked".to_owned(),
                why: "upstream wraps".to_owned(),
                mend: Some(Mend::Forwarded("https://example.org/i/1".to_owned())),
            })
        );
        assert_eq!(
            relation("an overflow checked: upstream wraps; not-needed: upstream dropped the code"),
            Some(Relation::Changed {
                what: "an overflow checked".to_owned(),
                why: "upstream wraps".to_owned(),
                mend: Some(Mend::NotNeeded("upstream dropped the code".to_owned())),
            })
        );
        assert_eq!(
            relation("an overflow checked: upstream wraps; not-forwarded: waits for the owner"),
            Some(Relation::Changed {
                what: "an overflow checked".to_owned(),
                why: "upstream wraps".to_owned(),
                mend: Some(Mend::NotForwarded("waits for the owner".to_owned())),
            })
        );
        let digest = "5a".repeat(32);
        assert_eq!(
            relation(&format!("unchanged, digest `{digest}`")),
            Some(Relation::Identical(digest.clone()))
        );
        for refused in [
            "unchanged",
            "unchanged, digest",
            "unchanged, digest 0123",
            "unchanged, digest `0123`",
            "unchanged, digest `0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef`",
            "unchanged, digest `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` and more",
            "",
            "the at-calls alone",
            "unchanged but for",
            "unchanged but for names and names",
            "unchanged but for names, colours",
            "unchanged but for names: really",
            ": why alone",
            "what alone: ",
            "`what: why` in a span",
            "what: why; forwarded: example.org/1",
            "what: why; forwarded: <https://example.org/ 1>",
            "what: why; forwarded: https:///i/1",
            "what: why; forwarded: http://example.org/i/1",
            "what: why; forwarded: https://example.org/i/{1}",
            "what: why; not-needed: ",
            "what: why; not-forwarded: ",
            "what; not-forwarded: waits for the owner",
            "what; forwarded: https://example.org/1",
        ] {
            assert_eq!(relation(refused), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-635. Technique: partition, the forms of a file
    /// list's line. Oracle: specification.
    #[test]
    fn a_line_of_the_file_list_is_read_with_its_relation() {
        assert_eq!(
            listed(
                "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for format",
                3
            ),
            Some(Listed {
                followed: Some(Followed {
                    upstream: "up".to_owned(),
                    path: "src/a.rs".to_owned(),
                    listed_by: None,
                }),
                file: "src/a.rs".to_owned(),
                relation: Some(Relation::Unchanged(vec![Aspect::Format])),
                line: 3,
            })
        );
        assert_eq!(
            listed(
                "- `up:src/f/c.rs` (listed by atomos-b) -> `src/packed.rs` -- cut down: one \
                 decoder",
                4
            )
            .and_then(|listed| listed.followed)
            .and_then(|followed| followed.listed_by),
            Some("atomos-b".to_owned())
        );
        assert_eq!(
            listed("- own -> `src/lib.rs`", 5).map(|listed| (listed.followed, listed.relation)),
            Some((None, None))
        );
        assert!(listed("- own -> `src/lib.rs` -- the root", 5).is_some());
        for refused in [
            "src/io.rs",
            "`rustix` -> `src/io.rs` -- a: b",
            "`:src/io.rs` -> `src/io.rs` -- a: b",
            "`rustix:src/io.rs` => `src/io.rs` -- a: b",
            "`rustix:src/io.rs` -> src/io.rs -- a: b",
            "`rustix:src/io.rs` -> `src/io.rs`",
            "`rustix:src/io.rs` -> `src/io.rs` -- no reason",
            "`rustix:src/io.rs` -> `src/io.rs` and more",
            "`rustix:src/io.rs` (listed by) -> `src/io.rs` -- a: b",
            "`rustix:src/io.rs` (listed by a b) -> `src/io.rs` -- a: b",
            "`rustix:src/io.rs` (listed by a -> `src/io.rs` -- a: b",
            "own `src/lib.rs`",
            "own -> ``",
            "own -> `src/lib.rs` -- ",
            "`rustix:src/io.rs",
        ] {
            assert_eq!(listed(&format!("- {refused}"), 1), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-635. Technique: partition, each way a line of what
    /// was not taken can leave its form. Oracle: specification.
    #[test]
    fn a_line_of_what_was_not_taken_names_a_unit_and_a_reason() {
        assert!(untaken("- `rustix:src/mm/` -- the memory maps, `atomos-mmap`'s", 1).is_some());
        for refused in [
            "src/mm/",
            "`rustix:src/mm/`",
            "`rustix:src/mm/` -- ",
            "`rustix:src/mm/` because",
            "`rustix` -- no map",
            "`:src/mm/` -- no map",
            "`rustix:src/m m/` -- no map",
        ] {
            assert_eq!(untaken(refused, 1), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-635 (the changes taken). Technique: partition, each
    /// reference and the commit's place. Oracle: specification.
    #[test]
    fn a_change_names_its_reference_its_commit_and_its_files() {
        assert_eq!(
            change(
                "- `s3s` pull request 942, commit `81dccd0` -> `src/a.rs`, `tests/b.rs` -- the \
                 chunk's signature",
                7
            ),
            Some(Change {
                upstream: "s3s".to_owned(),
                reference: Reference::PullRequest(942),
                commit: Some("81dccd0".to_owned()),
                files: vec!["src/a.rs".to_owned(), "tests/b.rs".to_owned()],
                line: 7,
            })
        );
        assert_eq!(
            change("- `up` issue 5 -> `src/a.rs` -- a fix", 1).map(|change| change.reference),
            Some(Reference::Issue(5))
        );
        assert_eq!(
            change(
                "- `up` advisory RUSTSEC-2024-0001 -> `src/a.rs` -- a fix",
                1
            )
            .map(|change| change.reference),
            Some(Reference::Advisory("RUSTSEC-2024-0001".to_owned()))
        );
        assert_eq!(
            change("- `up` commit `abc33a272` -> `src/a.rs` -- a fix", 1)
                .map(|change| (change.reference, change.commit)),
            Some((Reference::Commit("abc33a272".to_owned()), None))
        );
        for refused in [
            "`up` issue 5 -> `src/a.rs`",
            "`up` issue -> `src/a.rs` -- a fix",
            "`up` issue x -> `src/a.rs` -- a fix",
            "`up` #5 -> `src/a.rs` -- a fix",
            "`up:src/a.rs` issue 5 -> `src/a.rs` -- a fix",
            "`up` issue 5, commit `xyz` -> `src/a.rs` -- a fix",
            "`up` issue 5, commit `abc` -> `src/a.rs` -- a fix",
            "`up` commit abc33a272 -> `src/a.rs` -- a fix",
            "`up` advisory  -> `src/a.rs` -- a fix",
            "`up` issue 5 `src/a.rs` -- a fix",
            "`up` issue 5 -> `src/a.rs`, -- a fix",
        ] {
            assert_eq!(change(refused, 1), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-635 (the upstream tests). Technique: partition,
    /// each fate a line states. Oracle: specification.
    #[test]
    fn a_test_s_line_says_what_ports_it_why_none_does_or_how_many_examples() {
        assert_eq!(
            tested(
                "- `calloop:src/sys.rs` `poll_once` -> `tests/poll.rs` `polls_once`, \
                 `src/poll.rs` -- in two places",
                2
            ),
            Some(Tested {
                upstream: "calloop".to_owned(),
                path: Some("src/sys.rs".to_owned()),
                test: Some("poll_once".to_owned()),
                fate: Fate::Ported(vec![
                    ("tests/poll.rs".to_owned(), Some("polls_once".to_owned())),
                    ("src/poll.rs".to_owned(), None)
                ]),
                line: 2,
            })
        );
        assert_eq!(
            tested("- `calloop:tests/signals.rs` -> `tests/signals.rs`", 1)
                .map(|tested| tested.fate),
            Some(Fate::Ported(vec![("tests/signals.rs".to_owned(), None)]))
        );
        assert_eq!(
            tested(
                "- `calloop:tests/ping.rs` -- not ported: the ping is not kept",
                1
            )
            .map(|tested| (tested.test, tested.fate)),
            Some((None, Fate::NotPorted))
        );
        assert_eq!(
            tested(
                "- `calloop` documentation examples: 12 -- each a doc test",
                1
            )
            .map(|tested| (tested.path, tested.fate)),
            Some((None, Fate::Examples(12)))
        );
        for refused in [
            "`calloop:tests/ping.rs`",
            "`calloop:tests/ping.rs` -- the ping",
            "`calloop:tests/ping.rs` -- not ported: ",
            "`calloop:tests/ping.rs` -> ",
            "`calloop:tests/ping.rs` -> `a.rs` and more",
            "`calloop` documentation examples: many -- none",
            "`calloop` documentation examples: 3",
            "`calloop:x` documentation examples: 3 -- none",
            "`calloop`",
        ] {
            assert_eq!(tested(refused, 1), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-635 (the names). Technique: partition, a name that
    /// became another and one kept. Oracle: specification.
    #[test]
    fn a_name_s_line_says_what_it_became_or_why_it_is_kept() {
        assert_eq!(
            named(
                "- `calloop:src/sys.rs` `Poll::register` -> `src/poll.rs` `Poller::watch`",
                4
            ),
            Some(Named {
                upstream: "calloop".to_owned(),
                path: "src/sys.rs".to_owned(),
                item: "Poll::register".to_owned(),
                became: Some(("src/poll.rs".to_owned(), "Poller::watch".to_owned())),
                line: 4,
            })
        );
        assert!(named("- `a:b.rs` `x` -> `src/c.rs` `y` -- a remark", 1).is_some());
        assert_eq!(
            named(
                "- `quirc:lib/quirc.h` `quirc_decode` -- kept: the C interface",
                1
            )
            .map(|named| named.became),
            Some(None)
        );
        for refused in [
            "`a:b.rs` `x`",
            "`a:b.rs` `x` -> `src/c.rs`",
            "`a:b.rs` `x` -> `src/c.rs` `y` and",
            "`a:b.rs` `x` -- renamed",
            "`a:b.rs` `x` -- kept: ",
            "`a` `x` -> `src/c.rs` `y`",
            "`a:b.rs` -> `src/c.rs` `y`",
        ] {
            assert_eq!(named(refused, 1), None, "{refused}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property, a round trip. Oracle:
        /// invariant (a line written in each grammar is read back as
        /// written).
        #[test]
        fn a_line_written_in_its_grammar_is_read_back(
            name in "[a-z][a-z0-9-]{0,10}",
            path in "[a-z][a-z0-9_/]{0,20}\\.rs",
            file in "src/[a-z][a-z0-9_/]{0,20}\\.rs",
            item in "[A-Za-z_][A-Za-z0-9_]{0,12}",
            number in 0_u64..100_000,
        ) {
            let read = listed(&format!("- `{name}:{path}` -> `{file}` -- unchanged but for names"), 1);
            prop_assert_eq!(read.map(|listed| (listed.followed.map(|followed| (followed.upstream, followed.path)), listed.file)), Some((Some((name.clone(), path.clone())), file.clone())));
            let read = change(&format!("- `{name}` issue {number} -> `{file}` -- a fix"), 1);
            prop_assert_eq!(read.map(|change| (change.upstream, change.reference, change.files)), Some((name.clone(), Reference::Issue(number), vec![file.clone()])));
            let read = named(&format!("- `{name}:{path}` `{item}` -> `{file}` `{item}`"), 1);
            prop_assert_eq!(read.and_then(|named| named.became), Some((file.clone(), item.clone())));
            let read = tested(&format!("- `{name}:{path}` `{item}` -> `{file}` `{item}`"), 1);
            prop_assert_eq!(read.map(|tested| tested.fate), Some(Fate::Ported(vec![(file, Some(item))])));
        }

        /// Verifies: REQ-CI-635. Technique: property, any text. Oracle:
        /// invariant (every reading ends, and what it reads names what its
        /// type promises).
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,200}") {
            if let Some(listed) = listed(&text, 1) {
                prop_assert!(!listed.file.is_empty());
            }
            if let Some(change) = change(&text, 1) {
                prop_assert!(!change.upstream.is_empty() && !change.files.is_empty());
            }
            if let Some(named) = named(&text, 1) {
                prop_assert!(!named.item.is_empty());
            }
            let _ = (tested(&text, 1), untaken(&text, 1));
        }
    }
}
