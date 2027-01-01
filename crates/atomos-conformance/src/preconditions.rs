// SPDX-License-Identifier: Apache-2.0

//! C-UNSAFE-2 (§3, STD-TEST-55): no `unsafe` without a test that pins its
//! precondition.
//!
//! Each of §3's exceptions names the preconditions its `unsafe` rests on
//! once, in its `raw` module's documentation -- an item `- **SC-2** ...`,
//! an id of capitals, a hyphen and a number -- and each `// SAFETY:`
//! comment there names the ones it relies on. The test that pins one says
//! so in its own documentation, in the one line by which every test says
//! what it proves (decision 0259's trace line, in flight; archreview-r8's R8-4): a
//! line `Verifies: SC-2, SC-5`. The rule reads all three
//! and holds them together, crate by crate, since the ids are a crate's
//! own (atomos-syscall-process restates atomos-syscall's by the same
//! names):
//!
//! - every `SAFETY:` comment of a `raw` module names at least one
//!   precondition of its crate, and only ones its crate defines;
//! - every precondition is defined once, and held by a `#[test]` function
//!   of its crate -- a unit test or an integration test -- whose
//!   documentation says `Verifies:` with its id; or by a function a
//!   `harness = false` target of the crate runs as a test, named as the
//!   `body` of a `Test { name, body }` entry in its file, which libtest
//!   attributes cannot mark (atomos-syscall's `processes`, on
//!   atomos-test-harness);
//! - a `Verifies:` naming an id of the crate's precondition kinds names one
//!   that is defined;
//! - a test's `Verifies:` line is a paragraph of its own, as everywhere a
//!   test says what it proves: written on the line after the summary,
//!   rustdoc reads it into the summary.
//!
//! A precondition no test a CI machine runs can hold yet is a row of
//! `ci/unpinned-preconditions.tsv`, a list of exceptions: its crate, its
//! id, then the columns its header declares. This rule refuses a row that
//! names no precondition, and one a running test holds; the row's form --
//! the decision it stands on, its last day and its roadmap row -- is the
//! lists' rule's, C-LISTS-1 (standardsdebt, in flight), one owner for the
//! last day of every list's rows.
//!
//! So an `unsafe` block reaches, through the precondition its comment
//! names, a test that fails where the precondition does not hold: the
//! precondition a person justifies a block by cannot go untested, and a
//! test that is deleted or renamed away leaves its precondition found.
//! Whether the test really fails without its precondition is review's, as
//! the justification itself is (§3); a test inside a macro (`proptest!`)
//! is no function the rule sees, and so holds nothing here.

use std::collections::{BTreeMap, BTreeSet};

use atomos_tsv::list;
use syn::visit::Visit;

use crate::syntax::{self, place, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's stable id (decision 0279, in flight), which CONTRIBUTING writes beside
/// §3's sentence.
const ID: &str = "C-UNSAFE-2";

/// Where the crates are.
const PLACES: &[&str] = &["crates/", UNPINNED];

/// The preconditions no test a CI machine runs holds yet: debt, each row
/// with its last day and the roadmap row whose work pins it.
const UNPINNED: &str = "ci/unpinned-preconditions.tsv";

/// The columns of the unpinned, as its header declares them: read by the
/// lists' reader, for every row of it carries a debt's columns (C-LISTS-1).
const UNPINNED_COLUMNS: [&str; 4] = ["crate", "id", "decision or question", "why"];

/// The crate a path is in, by its folder's name: `crates/<name>/`, or
/// `crates/<place>/<name>/` after the move ([`crate::domains::in_crate`]).
fn crate_of(path: &str) -> Option<&str> {
    crate::domains::in_crate(path).map(|krate| krate.folder)
}

/// Whether `path` is of a crate's `raw` module -- `src/raw.rs`, or a file
/// under `src/raw/` -- or is §3's one test-only module
/// ([`crate::unsafety::TEST_ALLOWLIST`]), read as a `raw` module is: its
/// preconditions are its crate's, held by that crate's tests.
fn is_raw(path: &str) -> bool {
    let within = within_crate(path);
    crate::unsafety::TEST_ALLOWLIST.contains(&path)
        || (std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "rs")
            && path.starts_with("crates/")
            && (within == "src/raw.rs" || within.starts_with("src/raw/")))
}

/// `word` read as a precondition's id: capitals, a hyphen and a number of
/// no leading zero.
fn id(word: &str) -> Option<(&str, u32)> {
    let (kind, number) = word.split_once('-')?;
    (!kind.is_empty()
        && kind.bytes().all(|byte| byte.is_ascii_uppercase())
        && !number.is_empty()
        && !number.starts_with('0')
        && number.bytes().all(|byte| byte.is_ascii_digit()))
    .then(|| number.parse().ok().map(|number| (kind, number)))
    .flatten()
}

/// The words of `text` an id may be: what stands between characters that
/// are neither letters, digits nor hyphens.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .map(|word| word.trim_matches('-'))
        .filter(|word| !word.is_empty())
}

/// The id a line of a module's documentation defines: `//! - **SC-2** ...`.
fn defined(line: &str) -> Option<&str> {
    let item = line
        .trim_start()
        .strip_prefix("//!")?
        .trim_start()
        .strip_prefix("- **")?;
    let (word, _) = item.split_once("**")?;
    id(word).map(|_| word)
}

/// A precondition, where it is defined.
#[derive(Debug, Clone)]
struct Defined {
    /// The file.
    path: String,
    /// Its line, from one.
    line: usize,
}

/// A `SAFETY:` comment: where it starts, and its text, all its lines.
struct Comment<'a> {
    /// The file.
    path: &'a str,
    /// Its first line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// Its lines' text after their `//`.
    text: String,
}

/// Every `SAFETY:` comment of `text`: a line comment that starts with it,
/// and the line comments that follow it.
fn comments<'a>(path: &'a str, text: &str) -> Vec<Comment<'a>> {
    let mut found: Vec<Comment<'a>> = Vec::new();
    let mut open = false;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let plain = trimmed
            .strip_prefix("//")
            .filter(|rest| !rest.starts_with('/') && !rest.starts_with('!'));
        match plain {
            Some(rest) if rest.trim_start().starts_with("SAFETY:") => {
                found.push(Comment {
                    path,
                    line: index + 1,
                    column: line.len() - trimmed.len() + 1,
                    text: rest.to_owned(),
                });
                open = true;
            }
            Some(rest) => {
                if let (true, Some(comment)) = (open, found.last_mut()) {
                    comment.text.push('\n');
                    comment.text.push_str(rest);
                }
            }
            None => open = false,
        }
    }
    found
}

/// The ids every `#[test]` function of a file says it holds, each with
/// the function's name; and those of each function the file's entries of a
/// `harness = false` target run (`Test { name, body }`).
struct Holders<'a, 'ast> {
    /// The file's path.
    path: &'a str,
    /// Each id, and the tests that hold it.
    held: BTreeMap<String, Vec<String>>,
    /// Each `Verifies:` line written inside the paragraph before it.
    found: Vec<Finding>,
    /// The functions the file's `Test` entries name as their `body`.
    bodies: BTreeSet<String>,
    /// The functions of the file no attribute marks a test, which an entry
    /// may name.
    unmarked: Vec<&'ast syn::ItemFn>,
}

impl Holders<'_, '_> {
    /// `function`'s `Verifies:` ids held by it, and each line of them
    /// written inside the paragraph before it found.
    fn hold(&mut self, function: &syn::ItemFn) {
        let crate::trace::Trace {
            ids: said, joined, ..
        } = crate::trace::read(&function.attrs);
        for attribute in joined {
            let (line, column) = place(attribute.pound_token.span);
            self.found.push(finding(
                self.path,
                line,
                column,
                format!(
                    "the Verifies: line of {} goes on the paragraph before it, which \
                     rustdoc reads it into: write a blank `///` line before it, so that \
                     the trace line is a paragraph of its own (decision 0259, in flight)",
                    function.sig.ident
                ),
            ));
        }
        for said in said {
            self.held
                .entry(said)
                .or_default()
                .push(function.sig.ident.to_string());
        }
    }

    /// The functions the file's entries run, held as its tests are.
    fn entries_held(&mut self) {
        for function in std::mem::take(&mut self.unmarked) {
            if self.bodies.contains(&function.sig.ident.to_string()) {
                self.hold(function);
            }
        }
    }
}

impl<'ast> Visit<'ast> for Holders<'_, 'ast> {
    fn visit_expr_struct(&mut self, entry: &'ast syn::ExprStruct) {
        let is_entry = entry
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "Test");
        if is_entry {
            for field in &entry.fields {
                let is_body =
                    matches!(&field.member, syn::Member::Named(member) if member == "body");
                if is_body
                    && let syn::Expr::Path(body) = &field.expr
                    && let Some(segment) = body.path.segments.last()
                {
                    self.bodies.insert(segment.ident.to_string());
                }
            }
        }
        syn::visit::visit_expr_struct(self, entry);
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let is_test = function.attrs.iter().any(|attribute| {
            attribute
                .path()
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "test")
        });
        // An ignored test runs on no machine of the CI: it pins nothing.
        let ignored = function
            .attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("ignore"));
        if is_test && !ignored {
            self.hold(function);
        } else if !is_test {
            self.unmarked.push(function);
        }
        syn::visit::visit_item_fn(self, function);
    }
}

/// What the rule reads of one crate.
#[derive(Default)]
struct Crate<'a> {
    /// Its preconditions, each where it is defined.
    defined: BTreeMap<String, Defined>,
    /// Its `SAFETY:` comments.
    comments: Vec<Comment<'a>>,
    /// The ids its tests hold, each with the tests.
    held: BTreeMap<String, Vec<String>>,
    /// Where each id a test holds is said: its file.
    holders: BTreeMap<String, String>,
    /// Its preconditions on the list of the unpinned, each with its row's
    /// line.
    unpinned: BTreeMap<String, usize>,
}

impl Crate<'_> {
    /// The kinds of its preconditions: `SC` of `SC-2`.
    fn kinds(&self) -> BTreeSet<&str> {
        self.defined
            .keys()
            .filter_map(|defined| id(defined).map(|(kind, _)| kind))
            .collect()
    }
}

/// A finding of the rule.
fn finding(path: &str, line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// The crates with a `raw` module, each with its preconditions and its
/// `SAFETY:` comments; what cannot be read, into `found`.
fn raw_modules<'a>(tree: &'a Tree, found: &mut Vec<Finding>) -> BTreeMap<&'a str, Crate<'a>> {
    let mut crates: BTreeMap<&str, Crate<'_>> = BTreeMap::new();
    for (path, bytes) in tree.under(PLACES) {
        let (true, Some(name)) = (is_raw(path), crate_of(path)) else {
            continue;
        };
        // A raw module that is no text is no Rust either, which the
        // reading of the sources says, once.
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        let read = crates.entry(name).or_default();
        for (index, line) in text.lines().enumerate() {
            let Some(word) = defined(line) else {
                continue;
            };
            let here = Defined {
                path: path.to_owned(),
                line: index + 1,
            };
            if let Some(first) = read.defined.insert(word.to_owned(), here) {
                found.push(finding(
                    path,
                    index + 1,
                    0,
                    format!(
                        "defines {word} a second time, defined at {}:{} already: a \
                         precondition is defined once (§3)",
                        first.path, first.line
                    ),
                ));
            }
        }
        read.comments.extend(comments(path, text));
    }
    crates
}

/// What the tests of `crates` hold, read from every Rust file of theirs
/// that could be read; a trace line written into the paragraph before it,
/// into `found`.
fn tests<'a>(tree: &'a Tree, crates: &mut BTreeMap<&str, Crate<'a>>, found: &mut Vec<Finding>) {
    for (path, file) in syntax::parsed(tree, PLACES, reads_rust, ID, found) {
        let Some(read) = crate_of(path).and_then(|name| crates.get_mut(name)) else {
            continue;
        };
        let mut holders = Holders {
            path,
            held: BTreeMap::new(),
            found: Vec::new(),
            bodies: BTreeSet::new(),
            unmarked: Vec::new(),
        };
        holders.visit_file(&file);
        holders.entries_held();
        found.append(&mut holders.found);
        for (said, tests) in holders.held {
            read.holders
                .entry(said.clone())
                .or_insert_with(|| path.to_owned());
            read.held.entry(said).or_default().extend(tests);
        }
    }
}

/// Whether the rule reads the file at `path` as Rust: every Rust file of a
/// crate with a `raw` module in `tree`, or with §3's test-only module, its
/// tests' among them.
fn reads_rust(tree: &Tree, path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && crate::domains::in_crate(path).is_some_and(|krate| {
            let within = format!("{}/", krate.directory);
            tree.holds_under(&format!("{}/src/raw.rs", krate.directory))
                || tree.holds_under(&format!("{}/src/raw/", krate.directory))
                || crate::unsafety::TEST_ALLOWLIST
                    .iter()
                    .any(|module| module.starts_with(&within) && tree.holds_under(module))
        })
}

/// What breaks the rule in the crate `name`, read as `read`.
fn judged(name: &str, read: &Crate<'_>, found: &mut Vec<Finding>) {
    let kinds = read.kinds();
    for comment in &read.comments {
        let named: Vec<&str> = words(&comment.text)
            .filter(|word| id(word).is_some_and(|(kind, _)| kinds.contains(kind)))
            .collect();
        let undefined: Vec<&str> = named
            .iter()
            .copied()
            .filter(|word| !read.defined.contains_key(*word))
            .collect();
        let message = if named.is_empty() {
            format!(
                "this SAFETY comment names none of {name}'s preconditions: name the ones it rests \
                 on, each defined in its raw module and held by a test (§3)"
            )
        } else if undefined.is_empty() {
            continue;
        } else {
            format!(
                "this SAFETY comment names {}, which {name}'s raw module defines nowhere (§3)",
                undefined.join(", ")
            )
        };
        found.push(finding(comment.path, comment.line, comment.column, message));
    }
    for (said, path) in &read.holders {
        if id(said).is_some_and(|(kind, _)| kinds.contains(kind))
            && !read.defined.contains_key(said)
        {
            found.push(finding(
                path,
                0,
                0,
                format!(
                    "a test holds {said}, which {name}'s raw module defines nowhere: name a \
                     precondition it defines (§3)"
                ),
            ));
        }
    }
    for (said, line) in &read.unpinned {
        if read.held.contains_key(said) {
            found.push(finding(
                UNPINNED,
                *line,
                0,
                format!("{name}'s {said} is held by a test that runs: take its row out"),
            ));
        }
    }
    for (said, place) in &read.defined {
        if !read.held.contains_key(said) && !read.unpinned.contains_key(said) {
            found.push(finding(
                &place.path,
                place.line,
                0,
                format!(
                    "no test of {name} that runs holds {said}: say `Verifies: {said}` in the \
                     documentation of the #[test] that fails where it does not hold (§3: every \
                     precondition pinned by a test)"
                ),
            ));
        }
    }
}

/// The rows of the unpinned in `tree`, into each crate's `unpinned`; a
/// row naming no precondition a raw module defines, into `found`. A row is
/// read for its crate and its id alone, its first two columns: the rest --
/// the decision or question it stands on, its last day, its roadmap row
/// and why -- are a list's columns, which the lists' rule holds whole
/// (C-LISTS-1), one owner for every list's last day.
fn unpinned(tree: &Tree, crates: &mut BTreeMap<&str, Crate<'_>>, found: &mut Vec<Finding>) {
    let Some(bytes) = tree.under(&[UNPINNED]).map(|(_, bytes)| bytes).next() else {
        return;
    };
    let text = String::from_utf8_lossy(bytes);
    let declaration = match list::declaration(&text, &UNPINNED_COLUMNS) {
        Ok(declaration) => declaration,
        Err(undeclared) => {
            found.push(finding(UNPINNED, 0, 0, atomos_error::said(&undeclared)));
            return;
        }
    };
    let (rows, misread) = list::rows(&text, &declaration);
    found.extend(misread.into_iter().map(|(line, _)| unnamed(line)));
    for row in &rows {
        let said = row.named().nth(1).unwrap_or_default();
        match crates.get_mut::<str>(&row.first) {
            Some(read) if read.defined.contains_key(said) => {
                read.unpinned.insert(said.to_owned(), row.line);
            }
            _ => found.push(unnamed(row.line)),
        }
    }
}

/// The finding that the row of the unpinned on `line` names no
/// precondition a raw module defines.
fn unnamed(line: usize) -> Finding {
    finding(
        UNPINNED,
        line,
        0,
        "names no precondition a raw module defines: a row is <crate>, <id>, then the columns \
         its header declares; take it out, or name one"
            .to_owned(),
    )
}

/// The rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut crates = raw_modules(tree, &mut found);
    tests(tree, &mut crates, &mut found);
    unpinned(tree, &mut crates, &mut found);
    for (name, read) in &crates {
        judged(name, read, &mut found);
    }
    found
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every SAFETY comment names its crate's preconditions, each defined once and held by a \
            test of its crate that says Verifies: with its id",
    verifies: &[],
    class: Class::TestRegistry,
    set: Set::Unsafe,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a trace line written into the summary's paragraph",
            files: &[(
                "crates/atomos-a/src/raw.rs",
                "//! - **AB-1** A string is a CStr.\n// SAFETY: AB-1.\nfn f() {}\n\
                 #[cfg(test)]\nmod tests {\n    /// A string ends.\n    /// Verifies: AB-1\n    #[test]\n    fn a_string_ends() {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 7,
                says: "the Verifies: line of a_string_ends goes on the paragraph before it",
            }]),
        },
        Breaker {
            name: "a precondition no test holds",
            files: &[(
                "crates/atomos-a/src/raw.rs",
                "//! - **AB-1** A string is a CStr.\n//! - **AB-2** A length is told.\n\
                 // SAFETY: AB-1, AB-2.\nfn f() {}\n\
                 #[cfg(test)]\nmod tests {\n    /// Verifies: AB-1\n    #[test]\n    fn a_string_ends() {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 2,
                says: "no test of atomos-a that runs holds AB-2",
            }]),
        },
        Breaker {
            name: "a SAFETY comment that names no precondition",
            files: &[
                (
                    "crates/atomos-a/src/raw/mod.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/src/raw/io.rs",
                    "fn f() {\n    // SAFETY: integers only;\n    // UTF-8 is no id of this crate.\n}\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\nfn a_string_ends() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw/io.rs",
                line: 2,
                says: "this SAFETY comment names none of atomos-a's preconditions",
            }]),
        },
        Breaker {
            name: "a SAFETY comment naming a precondition the crate does not define",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n// SAFETY: AB-1,\n// AB-7.\nfn f() {}\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\nfn a_string_ends() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 2,
                says: "this SAFETY comment names AB-7, which atomos-a's raw module defines nowhere",
            }]),
        },
        Breaker {
            name: "a precondition another crate's test holds",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-b/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\nfn a_string_ends() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 1,
                says: "no test of atomos-a that runs holds AB-1",
            }]),
        },
        Breaker {
            name: "a precondition defined twice",
            files: &[
                (
                    "crates/atomos-a/src/raw/mod.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/src/raw/fs.rs",
                    "//! - **AB-1** A length is told.\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    /// Verifies: AB-1\n    #[test]\n    fn a_string_ends() {}\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw/mod.rs",
                line: 1,
                says: "defines AB-1 a second time",
            }]),
        },
        Breaker {
            name: "a test holding a precondition of the crate's kind that is not defined",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1, AB-9.\n#[test]\nfn a_string_ends() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/a.rs",
                line: 0,
                says: "a test holds AB-9, which atomos-a's raw module defines nowhere",
            }]),
        },
        Breaker {
            name: "a precondition only a function that is no test says it holds",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\nfn helper() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 1,
                says: "no test of atomos-a that runs holds AB-1",
            }]),
        },
        Breaker {
            name: "a precondition only a function no entry of a harness runs holds",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/own/main.rs",
                    "const TESTS: &[Test] = &[\n    Test { name: \"other\", body: other },\n    \
                     Test { name: \"closure\", body: || Ok(()) },\n];\n\
                     const PARTS: &[Part] = &[Part { name: \"a\", body: a_string_ends }];\n\
                     /// Verifies: AB-1\nfn a_string_ends() {}\nfn other() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 1,
                says: "no test of atomos-a that runs holds AB-1: say `Verifies: AB-1` in the documentation of the #[test] that fails where it does not hold (\u{a7}3: every precondition",
            }]),
        },
        Breaker {
            name: "a precondition only an ignored test holds",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\n#[ignore = \"a device\"]\nfn a_string_ends() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/raw.rs",
                line: 1,
                says: "no test of atomos-a that runs holds AB-1",
            }]),
        },
        Breaker {
            name: "a row of the unpinned for a precondition a running test holds",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\nfn a_string_ends() {}\n",
                ),
                (
                    UNPINNED,
                    "# The unpinned.\n# kind: exceptions\n\
                     # columns:\tcrate\tid\tdecision or question\twhy\n\
                     atomos-a\tAB-1\tdecision 0286\tuntil: 2027-03-01\trow: M0.180\ta device\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/unpinned-preconditions.tsv",
                line: 4,
                says: "atomos-a's AB-1 is held by a test that runs: take its row out",
            }]),
        },
        Breaker {
            name: "a list of the unpinned whose header declares other columns",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\nfn a_string_ends() {}\n",
                ),
                (
                    UNPINNED,
                    "# kind: exceptions\n# columns:\tcrate\tprecondition\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/unpinned-preconditions.tsv",
                line: 0,
                says: "declares the columns `crate precondition why`, where its reader reads `crate id decision or question why`",
            }]),
        },
        Breaker {
            name: "a row of the unpinned naming no precondition",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\nfn a_string_ends() {}\n",
                ),
                (
                    UNPINNED,
                    "# kind: exceptions\n# columns:\tcrate\tid\tdecision or question\twhy\n\
                     atomos-a\tAB-2\tdecision 0286\tuntil: 2027-03-01\trow: M0.180\ta device\n\
                     atomos-b\tAB-1\tdecision 0286\tuntil: 2027-03-01\trow: M0.180\ta device\n\
                     atomos-a\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/unpinned-preconditions.tsv",
                    line: 5,
                    says: "names no precondition a raw module defines: a row is <crate>, <id>, then the columns its header declares; take it out, or name one",
                },
                Expected {
                    path: "ci/unpinned-preconditions.tsv",
                    line: 3,
                    says: "names no precondition a raw module defines",
                },
                Expected {
                    path: "ci/unpinned-preconditions.tsv",
                    line: 4,
                    says: "names no precondition a raw module defines: a row is <crate>, <id>, then the columns its header declares; take it out, or name one",
                },
            ]),
        },
        Breaker {
            name: "a file of a crate with a raw module that is no Rust",
            files: &[
                ("crates/atomos-a/src/raw.rs", "//! A module.\n"),
                ("crates/atomos-a/src/lib.rs", "fn ("),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every comment and precondition tied to a test",
            files: &[
                (
                    "crates/atomos-a/src/raw/mod.rs",
                    "//! The calls.\n//!\n//! - **AB-1** A string is a CStr.\n//! - **AB-2** A length is told.\n\
                     // A plain comment, of no SAFETY: AB-9.\n\
                     /// Not a comment the rule reads: SAFETY: nothing.\n\
                     // SAFETY: AB-2 -- the length is the slice's;\n// see AB-1 for the name.\nfn f() {}\n",
                ),
                (
                    "crates/atomos-a/src/fs.rs",
                    "#[cfg(test)]\nmod tests {\n    /// A string ends.\n    ///\n    /// Verifies: AB-1, C-UNSAFE-2\n    #[test]\n    fn a_string_ends() {}\n}\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-2.\n#[tokio::test]\n#[should_panic = \"told\"]\nasync fn a_length_is_told() {}\n\
                     #[doc = concat!(\"Verifies: \", \"AB-9\")]\n#[test]\nfn a_doc_a_macro_makes() {}\n",
                ),
                ("crates/atomos-a/data/raw.rs", "// SAFETY: none.\n"),
            ],
            links: &[],
        },
        Case {
            name: "a precondition only an ignored test pins, on the list of the unpinned",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "/// Verifies: AB-1\n#[test]\n#[ignore = \"a device\"]\nfn a_string_ends() {}\n",
                ),
                (
                    UNPINNED,
                    "# The unpinned.\n# kind: exceptions\n\
                     # columns:\tcrate\tid\tdecision or question\twhy\n\n\
                     atomos-a\tAB-1\tdecision 0286\tuntil: 2027-03-01\trow: M0.180\ta device no \
                     machine has\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a precondition a harness = false target's entry runs a test of",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "//! - **AB-1** A string is a CStr.\n",
                ),
                (
                    "crates/atomos-a/tests/own/io.rs",
                    "pub(crate) const TESTS: &[Test] = &[\n    Test { name: \"a\", body: a_string_ends },\n\
                     ];\n/// A string ends.\n///\n/// Verifies: AB-1\nfn a_string_ends() -> Result<(), Failed> {\n    Ok(())\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate without a raw module",
            files: &[(
                "crates/atomos-b/src/lib.rs",
                "// SAFETY: nothing here is read.\n/// Verifies: AB-1\n#[test]\nfn a() {}\n",
            )],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, crate_of, defined, id, is_raw};
    use crate::{Finding, Tree};

    /// What the rule finds in `tree`.
    fn check(tree: &Tree) -> Vec<Finding> {
        crate::check(&[RULE], tree, crate::Scope::Whole)
    }

    #[test]
    fn an_id_is_capitals_a_hyphen_and_a_number() {
        // Technique: partition and boundary of the id's grammar.
        assert_eq!(id("SC-2"), Some(("SC", 2)));
        assert_eq!(id("PAM-15"), Some(("PAM", 15)));
        for no in [
            "UTF-8x", "sc-2", "SC-", "-2", "SC-02", "SC-2-3", "SC2", "", "S C-2",
        ] {
            assert_eq!(id(no), None, "{no}");
        }
        assert_eq!(id("SC-99999999999"), None, "a number past u32");
        assert_eq!(defined("//! - **SC-2** A descriptor."), Some("SC-2"));
        assert_eq!(defined("  //!   - **GR-14** A display."), Some("GR-14"));
        for no in [
            "// - **SC-2** x",
            "//! **SC-2** x",
            "//! - **sc-2** x",
            "//! - **SC-2 x",
        ] {
            assert_eq!(defined(no), None, "{no}");
        }
    }

    #[test]
    fn raw_modules_and_crates_are_found_by_their_paths() {
        // Technique: boundary -- one directory off each way.
        assert!(is_raw("crates/atomos-a/src/raw.rs"));
        assert!(is_raw("crates/atomos-a/src/raw/net/message.rs"));
        assert!(!is_raw("crates/atomos-a/src/rawish.rs"));
        assert!(!is_raw("crates/atomos-a/src/raw/notes.md"));
        assert!(!is_raw("crates/atomos-a/tests/raw.rs"));
        assert!(!is_raw("fuzz/src/raw.rs"));
        assert_eq!(crate_of("crates/atomos-a/src/raw.rs"), Some("atomos-a"));
        // After the move, under its place.
        assert!(is_raw("crates/foundation/atomos-a/src/raw/net/message.rs"));
        assert!(!is_raw("crates/foundation/atomos-a/tests/raw.rs"));
        // §3's test-only module is read as a raw module; a file beside it
        // is not.
        assert!(is_raw(
            "crates/atomos-wayland/tests/wire_refusals/libwayland.rs"
        ));
        assert!(!is_raw("crates/atomos-wayland/tests/wire_refusals.rs"));
        assert_eq!(
            crate_of("crates/foundation/atomos-a/src/raw.rs"),
            Some("atomos-a")
        );
        assert_eq!(
            crate_of("crates/desktop/apps/clocks/atomos-a/src/raw.rs"),
            Some("atomos-a")
        );
        assert_eq!(crate_of("crates//raw.rs"), None);
        assert_eq!(crate_of("fuzz/raw.rs"), None);
    }

    #[test]
    fn a_raw_module_that_is_no_text_is_one_finding() {
        // Technique: error guessing at the reader's one refusal; oracle:
        // one root cause, one finding (the text and the Rust it is not).
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/src/raw.rs", vec![0xff, 0xfe]);
        // The crate's other files are read, and hold nothing of a module
        // the rule could not read.
        tree.insert(
            "crates/atomos-a/tests/a.rs",
            "/// Verifies: AB-1\n#[test]\nfn a() {}\n",
        );
        let found = check(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0]
                .message
                .starts_with("is no Rust the rule can read ("),
            "{}",
            found[0].message
        );
    }
}
