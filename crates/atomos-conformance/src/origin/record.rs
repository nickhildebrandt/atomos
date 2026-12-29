// SPDX-License-Identifier: Apache-2.0

//! What C-ORIGIN-1 holds an adopted crate's record to within the crate
//! (CONTRIBUTING §5d rule 47): each change taken names files the crate has,
//! and each citation of its comments is in the one form and resolves to
//! one; each upstream test's line names the crate's files and tests, and
//! each upstream's documentation examples are counted once; each name's
//! line pairs files `## Files` pairs, and the crate's side of it is
//! declared there; and each Rust file of `src/` opens its documentation
//! with the origin its lines derive -- as a ported crate's does, and a
//! studied crate's with an origin in the form (desktop rule R19.1).

use std::collections::{BTreeMap, BTreeSet};

use super::attribution::Attribution;
use super::citations::{self, Cited};
use super::header;
use super::items;
use super::lines::{Fate, Listed, Reference};
use super::{ID, finding};
use crate::syntax::{is_rust, lexed};
use crate::{Finding, Tree};

/// An adopted crate as this module reads it: its directory, its
/// `ATTRIBUTION.md`'s path and what that says, and the names of the
/// upstreams its manifest declares.
pub(super) struct Crate<'a> {
    /// Its directory, from the repository's root.
    pub(super) directory: &'a str,
    /// Its `ATTRIBUTION.md`, from the repository's root.
    pub(super) path: &'a str,
    /// What its `ATTRIBUTION.md` says.
    pub(super) read: &'a Attribution,
    /// The names of its upstreams.
    pub(super) declared: Vec<&'a str>,
}

impl Crate<'_> {
    /// Whether the crate has the file `file`, from its directory: a file,
    /// or a directory, `/`-ended, that holds one.
    fn has(&self, tree: &Tree, file: &str) -> bool {
        let path = format!("{}/{file}", self.directory);
        if file.ends_with('/') {
            tree.under(&[path.as_str()]).next().is_some()
        } else {
            tree.file(&path).is_some()
        }
    }

    /// The items the crate's Rust file `file`, from its directory,
    /// declares, or `None` where it is no Rust file the rule can read.
    fn declares(&self, tree: &Tree, file: &str) -> Option<BTreeSet<String>> {
        let path = format!("{}/{file}", self.directory);
        let bytes = tree.file(&path)?;
        crate::syntax::read(&path, bytes, ID)
            .ok()
            .map(|parsed| items::rust(&parsed))
    }
}

/// The record of the adopted crate `crate_` held to the crate's files.
pub(super) fn held(tree: &Tree, crate_: &Crate<'_>, found: &mut Vec<Finding>) {
    held_changes(tree, crate_, found);
    held_citations(tree, crate_, &citations::CITATIONS, found);
    held_tests(tree, crate_, found);
    held_names(tree, crate_, found);
    held_headers(tree, crate_, found);
}

/// Whether `upstream` is one the crate declares; a finding on `line` where
/// it is not.
fn declared(crate_: &Crate<'_>, upstream: &str, line: usize, found: &mut Vec<Finding>) -> bool {
    let is = crate_.declared.contains(&upstream);
    if !is {
        found.push(finding(
            crate_.path,
            line,
            format!("names {upstream}, which is no upstream the manifest declares"),
        ));
    }
    is
}

/// Each line of `## Changes taken`: its upstream declared, its files the
/// crate's `src/` and `tests/` files.
fn held_changes(tree: &Tree, crate_: &Crate<'_>, found: &mut Vec<Finding>) {
    for change in &crate_.read.changes {
        declared(crate_, &change.upstream, change.line, found);
        for file in &change.files {
            let placed = file.starts_with("src/") || file.starts_with("tests/");
            if !placed || !crate_.has(tree, file) {
                found.push(finding(
                    crate_.path,
                    change.line,
                    format!(
                        "names {file} as following {} {}, which is no file of {}'s src/ or \
                         tests/",
                        change.upstream,
                        change.reference.cited(),
                        crate_.directory
                    ),
                ));
            }
        }
    }
}

/// Every citation of the comments of the crate's Rust files of `src/` and
/// `tests/`, read by `pattern`: in the one form, an upstream's resolved to a
/// line of `## Changes taken` that names the citing file, another project's
/// with its address.
fn held_citations(
    tree: &Tree,
    crate_: &Crate<'_>,
    pattern: &Result<regex::Regex, regex::Error>,
    found: &mut Vec<Finding>,
) {
    let places = [
        format!("{}/src/", crate_.directory),
        format!("{}/tests/", crate_.directory),
    ];
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    let mut changes: BTreeMap<(&str, &Reference), Vec<&super::lines::Change>> = BTreeMap::new();
    for change in &crate_.read.changes {
        changes
            .entry((change.upstream.as_str(), &change.reference))
            .or_default()
            .push(change);
    }
    for (path, bytes) in tree.under(&places).filter(|(path, _)| is_rust(path)) {
        // A file that is no Rust -- a fixture -- is another rule's finding.
        let Ok((text, tokens)) = lexed(path, bytes, ID) else {
            continue;
        };
        let file = &path[crate_.directory.len() + 1..];
        let citations = match citations::read(pattern, &citations::comments(text, tokens.stream()))
        {
            Ok(citations) => citations,
            Err(refused) => {
                found.push(finding(
                    path,
                    0,
                    format!(
                        "could not be read for citations: the expression they are read by is \
                         refused ({}); mend it in atomos-conformance's origin module",
                        atomos_error::said(refused)
                    ),
                ));
                continue;
            }
        };
        for (cited, line) in citations {
            let why = match cited {
                Cited::Change {
                    project,
                    reference,
                    addressed,
                } => {
                    if crate_.declared.contains(&project.as_str()) {
                        match changes.get(&(project.as_str(), &reference)) {
                            Some(lines)
                                if lines.iter().any(|change| {
                                    change.files.iter().any(|named| named == file)
                                }) =>
                            {
                                continue;
                            }
                            Some(lines) => format!(
                                "cites {project} {}, whose line of {}'s `## Changes taken` (line \
                                 {}) does not name {file}",
                                reference.cited(),
                                crate_.path,
                                lines.first().map_or(0, |change| change.line)
                            ),
                            None => format!(
                                "cites {project} {}, which no line of {}'s `## Changes taken` \
                                 names",
                                reference.cited(),
                                crate_.path
                            ),
                        }
                    } else if addressed {
                        continue;
                    } else {
                        format!(
                            "cites {project} {} without its address: an upstream's change is cited \
                             as `<upstream> {}` (the upstreams are {}), another project's with \
                             `(<address>)` after it",
                            reference.cited(),
                            reference.cited(),
                            crate_.declared.join(", ")
                        )
                    }
                }
                Cited::Bug { addressed: true } => continue,
                Cited::Bug { addressed: false } => {
                    "cites a bug without its address: another project's bug is cited with \
                     `(<address>)` after it"
                        .to_owned()
                }
                Cited::Other(said) => format!(
                    "cites {said:?}: an upstream's change is cited as `<upstream> issue <N>` or \
                     `<upstream> pull request <N>`, another project's with `(<address>)` after it"
                ),
            };
            found.push(finding(path, line, why));
        }
    }
}

/// Each line of `## Upstream tests`: its upstream declared, the crate's
/// files and tests it names the crate's; and one line of documentation
/// examples for each upstream the crate lists files of.
fn held_tests(tree: &Tree, crate_: &Crate<'_>, found: &mut Vec<Finding>) {
    let mut examples: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for tested in &crate_.read.tests {
        declared(crate_, &tested.upstream, tested.line, found);
        match &tested.fate {
            Fate::Examples(_) => examples
                .entry(tested.upstream.as_str())
                .or_default()
                .push(tested.line),
            Fate::NotPorted => {}
            Fate::Ported(files) => {
                for (file, test) in files {
                    if !crate_.has(tree, file) {
                        found.push(finding(
                            crate_.path,
                            tested.line,
                            format!("names {file}, which is no file of {}", crate_.directory),
                        ));
                        continue;
                    }
                    if let Some(test) = test
                        && !crate_
                            .declares(tree, file)
                            .is_some_and(|declared| declared.contains(test))
                    {
                        found.push(finding(
                            crate_.path,
                            tested.line,
                            format!("names the test {test}, which {file} does not declare"),
                        ));
                    }
                }
            }
        }
    }
    let listing: BTreeSet<&str> = crate_
        .read
        .files
        .iter()
        .flatten()
        .filter_map(|listed| listed.followed.as_ref())
        .filter(|followed| followed.listed_by.is_none())
        .map(|followed| followed.upstream.as_str())
        .collect();
    for upstream in listing {
        match examples.get(upstream).map(Vec::as_slice) {
            Some([_]) => {}
            Some([_, second, ..]) => found.push(finding(
                crate_.path,
                *second,
                format!("counts {upstream}'s documentation examples twice"),
            )),
            _ => found.push(finding(
                crate_.path,
                0,
                format!(
                    "does not count {upstream}'s documentation examples: `## Upstream tests` has \
                     a line `` - `{upstream}` documentation examples: <N> -- <their fate> ``"
                ),
            )),
        }
    }
}

/// Each line of `## Names`: its upstream declared, its two files a pair of
/// `## Files`, and the crate's item declared in its file.
fn held_names(tree: &Tree, crate_: &Crate<'_>, found: &mut Vec<Finding>) {
    let files: &[Listed] = crate_.read.files.as_deref().unwrap_or_default();
    let pairs: BTreeSet<(&str, &str, &str)> = files
        .iter()
        .filter_map(|listed| {
            listed.followed.as_ref().map(|followed| {
                (
                    followed.upstream.as_str(),
                    followed.path.as_str(),
                    listed.file.as_str(),
                )
            })
        })
        .collect();
    for named in &crate_.read.names {
        if !declared(crate_, &named.upstream, named.line, found) {
            continue;
        }
        let paired = |file: Option<&str>| {
            pairs.iter().any(|(upstream, path, listed)| {
                *upstream == named.upstream
                    && *path == named.path
                    && file.is_none_or(|file| file == *listed)
            })
        };
        let Some((file, item)) = &named.became else {
            if !paired(None) {
                found.push(finding(
                    crate_.path,
                    named.line,
                    format!(
                        "keeps a name of {}:{}, which no line of `## Files` names",
                        named.upstream, named.path
                    ),
                ));
            }
            continue;
        };
        if !paired(Some(file)) {
            found.push(finding(
                crate_.path,
                named.line,
                format!(
                    "pairs {}:{} with {file}, which no line of `## Files` pairs",
                    named.upstream, named.path
                ),
            ));
        } else if !crate_
            .declares(tree, file)
            .is_some_and(|declared| declared.contains(item))
        {
            found.push(finding(
                crate_.path,
                named.line,
                format!(
                    "says {} became {item}, which {file} does not declare",
                    named.item
                ),
            ));
        }
    }
}

/// The files of the crate at `directory` that a file of its `src/`
/// `include!`s, from the crate's directory: `include!("<path>")`, the path
/// from the including file's directory.
fn included(tree: &Tree, directory: &str) -> BTreeSet<String> {
    const OPENING: &str = "include!(\"";
    let source = format!("{directory}/src/");
    let mut included = BTreeSet::new();
    for (path, bytes) in tree
        .under(&[source.as_str()])
        .filter(|(path, _)| is_rust(path))
    {
        let text = String::from_utf8_lossy(bytes);
        let within = path[directory.len() + 1..]
            .rsplit_once('/')
            .map_or("", |(parent, _)| parent);
        for (at, _) in text.match_indices(OPENING) {
            if let Some((named, _)) = text[at + OPENING.len()..].split_once('"') {
                included.insert(format!("{within}/{named}"));
            }
        }
    }
    included
}

/// Each Rust file of the crate's `src/` that `## Files` names: the first
/// paragraph of its documentation the origin its lines derive -- of its
/// leading comment, where another file `include!`s it. An adopted or a
/// ported crate's.
pub(super) fn held_headers(tree: &Tree, crate_: &Crate<'_>, found: &mut Vec<Finding>) {
    let mut origins: BTreeMap<&str, Option<header::Origin>> = BTreeMap::new();
    for listed in crate_.read.files.iter().flatten() {
        let origin = origins.entry(listed.file.as_str()).or_insert(None);
        let Some(followed) = &listed.followed else {
            continue;
        };
        let groups = origin.get_or_insert_with(Vec::new);
        match groups
            .iter_mut()
            .find(|(upstream, _)| *upstream == followed.upstream)
        {
            Some((_, paths)) => paths.push(followed.path.clone()),
            None => groups.push((followed.upstream.clone(), vec![followed.path.clone()])),
        }
    }
    let included = included(tree, crate_.directory);
    for (file, origin) in &origins {
        if !is_rust(file) || !file.starts_with("src/") {
            continue;
        }
        let path = format!("{}/{file}", crate_.directory);
        let Some(bytes) = tree.file(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let wanted = header::derived(origin.as_ref());
        // A file `include!`d holds no inner documentation: its leading
        // comment says it.
        let leader = if included.contains(*file) {
            "//"
        } else {
            "//!"
        };
        let Some((said, line)) = header::paragraph(&text, leader) else {
            found.push(finding(
                &path,
                0,
                format!(
                    "opens with no {leader} paragraph; the first is to say its origin, as {}'s \
                     `## Files` derives it: {wanted}",
                    crate_.path
                ),
            ));
            continue;
        };
        if header::stated(&said, &crate_.declared) != Some(header::Stated::of(origin.as_ref())) {
            found.push(finding(
                &path,
                line,
                format!(
                    "opens its documentation with {said:?}, not the origin {}'s `## Files` \
                     derives: {wanted}",
                    crate_.path
                ),
            ));
        }
    }
}

/// Each Rust file of the `src/` of the studied crate at `directory`, whose
/// manifest declares the upstreams `declared`: the first paragraph of its
/// documentation -- of its leading comment, where another file
/// `include!`s it -- an origin in the form, atomos's own or upstream files
/// of a declared upstream and what atomos changed; a studied crate has no
/// file list to derive it from.
pub(super) fn held_studied_headers(
    tree: &Tree,
    directory: &str,
    declared: &[&str],
    found: &mut Vec<Finding>,
) {
    let included = included(tree, directory);
    let source = format!("{directory}/src/");
    for (path, bytes) in tree
        .under(&[source.as_str()])
        .filter(|(path, _)| is_rust(path))
    {
        let leader = if included.contains(&path[directory.len() + 1..]) {
            "//"
        } else {
            "//!"
        };
        let text = String::from_utf8_lossy(bytes);
        let opening = header::paragraph(&text, leader);
        if opening
            .as_ref()
            .and_then(|(said, _)| header::stated(said, declared))
            .is_none()
        {
            let (said, line) = opening.unwrap_or_else(|| ("nothing".to_owned(), 0));
            found.push(finding(
                path,
                line,
                format!(
                    "opens its documentation with {said:?}, not its origin: {:?}, or ``Follows \
                     `<upstream>`: `<path>`; <what atomos changed>.`` of an upstream the \
                     manifest declares ({})",
                    header::OWN,
                    declared.join(", ")
                ),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Crate, held_changes, held_citations, held_headers, held_studied_headers, held_tests,
    };
    use crate::origin::attribution::{Attribution, template};
    use crate::origin::citations::CITATIONS;
    use crate::{Finding, Tree};

    /// A tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        tree
    }

    /// The adopted crate `crates/atomos-a` of the upstream `up`, its
    /// record `read`.
    fn adopted(read: &Attribution) -> Crate<'_> {
        Crate {
            directory: "crates/atomos-a",
            path: "crates/atomos-a/ATTRIBUTION.md",
            read,
            declared: vec!["up"],
        }
    }

    /// Each finding of `found`: its path, its line and why.
    fn said(found: &[Finding]) -> Vec<(&str, usize, &str)> {
        found
            .iter()
            .map(|finding| {
                (
                    finding.path.as_str(),
                    finding.line,
                    finding.message.as_str(),
                )
            })
            .collect()
    }

    /// Verifies: REQ-CI-635 (the changes taken).
    /// Technique: partition, a change naming a directory the crate has and
    /// one it lacks, of a commit alone, and a change of an advisory naming
    /// a file it lacks. Oracle: specification (a directory, `/`-ended, is
    /// the crate's where it holds a file; each change is named as a comment
    /// cites it).
    #[test]
    fn a_change_names_a_directory_that_holds_a_file() {
        let read = template(
            "## Changes taken\n\n- `up` commit `abcdef1` -> `src/`, `tests/` -- every file\n- `up` advisory RUSTSEC-2026-0001 -> `src/gone.rs` -- the bound\n",
        );
        let tree = tree(&[("crates/atomos-a/src/lib.rs", "//! atomos's own.\n")]);
        let mut found = Vec::new();
        held_changes(&tree, &adopted(&read), &mut found);
        assert_eq!(
            said(&found),
            [
                (
                    "crates/atomos-a/ATTRIBUTION.md",
                    3,
                    "names tests/ as following up commit abcdef1, which is no file of \
                     crates/atomos-a's src/ or tests/"
                ),
                (
                    "crates/atomos-a/ATTRIBUTION.md",
                    4,
                    "names src/gone.rs as following up advisory RUSTSEC-2026-0001, which is no \
                     file of crates/atomos-a's src/ or tests/"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-635 (documentation examples). Technique:
    /// partition, an upstream the crate lists files of counted once, twice
    /// and not at all, beside one whose file it lists as another crate's
    /// (`listed by`), which it never counts. Oracle: specification (rule
    /// 47: each upstream's examples are counted once, by the crate that
    /// lists its files).
    #[test]
    fn each_upstream_s_examples_are_counted_once_and_a_listed_by_one_s_by_its_lister() {
        let tree = tree(&[("crates/atomos-a/src/lib.rs", "//! atomos's own.\n")]);
        let counted = |tests: &str| {
            let read = template(&format!(
                "## Upstream tests\n\n{tests}\n## Files\n\n- `up:src/a.rs` -> `src/lib.rs` -- \
                 unchanged but for names\n- `other:src/b.rs` (listed by atomos-b) -> `src/lib.rs` -- \
                 unchanged but for names\n"
            ));
            let mut crate_ = adopted(&read);
            crate_.declared.push("other");
            let mut found = Vec::new();
            held_tests(&tree, &crate_, &mut found);
            found
                .iter()
                .map(|finding| (finding.line, finding.message.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            counted("- `up` documentation examples: 2 -- none apply\n"),
            []
        );
        assert_eq!(
            counted(
                "- `up` documentation examples: 2 -- none apply\n- `up` documentation examples: 1 \
                 -- one more\n"
            ),
            [(4, "counts up's documentation examples twice".to_owned())]
        );
        assert_eq!(
            counted("- `up:tests/a.rs` -- not ported: of the server\n"),
            [(
                0,
                "does not count up's documentation examples: `## Upstream tests` has a line `` - \
                 `up` documentation examples: <N> -- <their fate> ``"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-CI-635 (citations). Technique: partition, a bug cited
    /// with its address and one without, and a file of `tests/` that is no
    /// Rust. Oracle: specification (another project's bug is cited with
    /// its address; a file that is no Rust is another rule's finding).
    #[test]
    fn a_bug_is_cited_with_its_address_and_a_file_of_no_rust_is_passed_over() {
        let read = Attribution::default();
        let tree = tree(&[
            (
                "crates/atomos-a/src/lib.rs",
                "//! As Mozilla bug 8 (<https://bugzilla.mozilla.org/show_bug.cgi?id=8>) and\n//! Mozilla bug 9 read it.\n",
            ),
            (
                "crates/atomos-a/tests/unclosed.rs",
                "// Mozilla bug 10.\nconst S: &str = \"unclosed;\n",
            ),
        ]);
        let mut found = Vec::new();
        held_citations(&tree, &adopted(&read), &CITATIONS, &mut found);
        assert_eq!(
            said(&found),
            [(
                "crates/atomos-a/src/lib.rs",
                2,
                "cites a bug without its address: another project's bug is cited with \
                 `(<address>)` after it"
            )]
        );
    }

    /// Verifies: REQ-CI-635. Technique: error guessing, an expression of
    /// citations that cannot be built. Oracle: specification (each Rust
    /// file is said unread, and why).
    #[test]
    fn an_expression_that_cannot_be_built_is_said_of_each_file() {
        let read = Attribution::default();
        let tree = tree(&[("crates/atomos-a/src/lib.rs", "//! up issue 5.\n")]);
        // Built from a string the compiler does not see as an expression.
        let source = String::from("(");
        let broken = regex::Regex::new(&source);
        let mut found = Vec::new();
        held_citations(&tree, &adopted(&read), &broken, &mut found);
        let why = atomos_error::said(broken.as_ref().expect_err("no expression"));
        let wanted = format!(
            "could not be read for citations: the expression they are read by is refused \
             ({why}); mend it in atomos-conformance's origin module"
        );
        assert_eq!(
            said(&found),
            [("crates/atomos-a/src/lib.rs", 0, wanted.as_str())]
        );
    }

    /// Verifies: REQ-CI-635 (each file says what it follows). Technique:
    /// partition, a file `include!`d that states its origin in its leading
    /// comment and one that states it in inner documentation, an
    /// `include!` never closed, and a listed file that is no Rust. Oracle:
    /// specification (a file `include!`d states its origin in its leading
    /// `//` comment; a file of no Rust states none).
    #[test]
    fn a_file_included_states_its_origin_in_its_leading_comment() {
        let read = template(
            "## Files\n\n- own -> `src/lib.rs`\n- own -> `src/table.rs`\n- own -> `src/inner.rs`\n- own -> `src/table.dat`\n",
        );
        let tree = tree(&[
            (
                "crates/atomos-a/src/lib.rs",
                "//! atomos's own.\n\ninclude!(\"table.rs\");\ninclude!(\"inner.rs\");\n// Never closed: include!(\"",
            ),
            (
                "crates/atomos-a/src/table.rs",
                "// atomos's own.\n\nconst T: u8 = 0;\n",
            ),
            ("crates/atomos-a/src/inner.rs", "//! atomos's own.\n"),
            ("crates/atomos-a/src/table.dat", "no Rust\n"),
        ]);
        let mut found = Vec::new();
        held_headers(&tree, &adopted(&read), &mut found);
        assert_eq!(
            said(&found),
            [(
                "crates/atomos-a/src/inner.rs",
                0,
                "opens with no // paragraph; the first is to say its origin, as \
                 crates/atomos-a/ATTRIBUTION.md's `## Files` derives it: atomos's own."
            )]
        );
    }

    /// Verifies: REQ-CI-6163 (a studied crate's files state their origin).
    /// Technique: partition, a file of atomos's own, one following a
    /// declared upstream, one `include!`d stating it in its leading
    /// comment, one of no Rust, and each way out: no paragraph, a paragraph
    /// of no origin, an upstream not declared, upstream files without the
    /// clause of what atomos changed. Oracle: specification (CONTRIBUTING
    /// §5d rule 47, desktop rule R19.1).
    #[test]
    fn a_studied_crate_s_file_states_an_origin_in_the_form() {
        let tree = tree(&[
            (
                "crates/atomos-s/src/lib.rs",
                "//! atomos's own.\n\ninclude!(\"table.rs\");\n",
            ),
            (
                "crates/atomos-s/src/policy.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! Follows `dbus`: `bus/policy.c`; its rules\n//! read anew.\n",
            ),
            (
                "crates/atomos-s/src/table.rs",
                "// Follows `dbus`: `bus/table.c`; a table.\n\nconst T: u8 = 0;\n",
            ),
            ("crates/atomos-s/src/table.dat", "no Rust\n"),
            ("crates/atomos-s/src/bare.rs", "fn f() {}\n"),
            ("crates/atomos-s/src/prose.rs", "//! The policy of dbus.\n"),
            (
                "crates/atomos-s/src/other.rs",
                "//! Follows `dbus-broker`: `src/policy.c`; read anew.\n",
            ),
            (
                "crates/atomos-s/src/unsaid.rs",
                "//! Follows `dbus`: `bus/policy.c`.\n",
            ),
        ]);
        let mut found = Vec::new();
        held_studied_headers(&tree, "crates/atomos-s", &["dbus"], &mut found);
        let wanted = |said: &str| {
            format!(
                "opens its documentation with {said:?}, not its origin: \"atomos's own.\", or \
                 ``Follows `<upstream>`: `<path>`; <what atomos changed>.`` of an upstream the \
                 manifest declares (dbus)"
            )
        };
        assert_eq!(
            said(&found),
            [
                ("crates/atomos-s/src/bare.rs", 0, wanted("nothing").as_str()),
                (
                    "crates/atomos-s/src/other.rs",
                    1,
                    wanted("Follows `dbus-broker`: `src/policy.c`; read anew.").as_str()
                ),
                (
                    "crates/atomos-s/src/prose.rs",
                    1,
                    wanted("The policy of dbus.").as_str()
                ),
                (
                    "crates/atomos-s/src/unsaid.rs",
                    1,
                    wanted("Follows `dbus`: `bus/policy.c`.").as_str()
                ),
            ]
        );
    }
}
