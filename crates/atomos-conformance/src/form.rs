// SPDX-License-Identifier: Apache-2.0

//! STD-UNI-13, one source form: what a member manifest and a crate root
//! look like, each computed from what they hold and compared with how they
//! are written.
//!
//! - **C-FORM-1** (§5d rule 2): the keys of every table of a member
//!   manifest stand in the order the Rust Style Guide's "Cargo.toml
//!   conventions" give them -- `[package]` with `name` and `version` first,
//!   `description` last and every other key between, version-sorted; every
//!   other table, an inline one and each table of an array of tables
//!   among them, version-sorted. The order of the sections, and of the names
//!   a table of dependencies lists, is the shape rule's of §5d rule 2 (the
//!   `deps` stage), one rule for each property; this rule reads the tables
//!   inside them.
//! - **C-FORM-2** (§5d rule 6): a crate root says its `//!` first, then the
//!   `unsafe_code` attribute of §3, then whatever else applies to the whole
//!   crate (a test target's `cfg`); no other lint level, which is set in
//!   `[workspace.lints]`, the one place for levels, and a suppression is an
//!   item's `#[expect]` (rule 23). Which `unsafe_code` level a crate
//!   carries is §3's rule.
//!
//! Each finding says the order the rule computed, so that it is mended by
//! writing what it says.

use std::cmp::Ordering;

use crate::domains::is_crate_manifest;
use crate::syntax::{self, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// C-FORM-1's stable id (decision 0279, in flight), which CONTRIBUTING writes beside
/// §5d rule 2.
const MANIFESTS_ID: &str = "C-FORM-1";

/// C-FORM-2's stable id, which CONTRIBUTING writes beside §5d rule 6.
pub(crate) const ROOTS_ID: &str = "C-FORM-2";

/// Where the members are.
const PLACES: &[&str] = &["crates/"];

/// The Rust Style Guide's version sorting of two names ("Sorting"): runs of
/// ASCII digits compared by their value, the first run whose leading zeros
/// differ deciding between names alike but for them, more zeros first;
/// every other character by itself, `_` right after the space and before
/// every other, and a character that is not lowercase before one that is.
fn version_order(left: &str, right: &str) -> Ordering {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    let (mut at_left, mut at_right) = (0, 0);
    let mut zeros = Ordering::Equal;
    while at_left < left.len() && at_right < right.len() {
        let (one, other) = (left[at_left], right[at_right]);
        if one.is_ascii_digit() && other.is_ascii_digit() {
            let end_left = digits_end(left, at_left);
            let end_right = digits_end(right, at_right);
            let (run_left, run_right) = (&left[at_left..end_left], &right[at_right..end_right]);
            let (value_left, value_right) = (unpadded(run_left), unpadded(run_right));
            let by_value = value_left
                .len()
                .cmp(&value_right.len())
                .then_with(|| value_left.cmp(value_right));
            if by_value != Ordering::Equal {
                return by_value;
            }
            if zeros == Ordering::Equal {
                // More leading zeros sort first.
                zeros = run_right.len().cmp(&run_left.len());
            }
            (at_left, at_right) = (end_left, end_right);
            continue;
        }
        let by_character = character_rank(one).cmp(&character_rank(other));
        if by_character != Ordering::Equal {
            return by_character;
        }
        at_left += 1;
        at_right += 1;
    }
    (left.len() - at_left)
        .cmp(&(right.len() - at_right))
        .then(zeros)
}

/// Where the run of digits starting at `start` ends.
fn digits_end(text: &[u8], start: usize) -> usize {
    text[start..]
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .map_or(text.len(), |length| start + length)
}

/// A run of digits without its leading zeros.
fn unpadded(run: &[u8]) -> &[u8] {
    let first = run
        .iter()
        .position(|digit| *digit != b'0')
        .unwrap_or(run.len());
    &run[first..]
}

/// A byte's place in the version sorting: the space, then `_`, then every
/// byte that is no lowercase letter, then the lowercase letters, each kind
/// in the order of the bytes. A byte of a character beyond ASCII is no
/// lowercase letter, so such a character sorts before them; a key of
/// Cargo's is ASCII.
fn character_rank(byte: u8) -> (u8, u8) {
    let kind = match byte {
        b' ' => 0,
        b'_' => 1,
        b'a'..=b'z' => 3,
        _ => 2,
    };
    (kind, byte)
}

/// A finding of a manifest at `at`, its byte offset in `text`.
fn manifest_finding(path: &str, text: &str, at: usize, message: String) -> Finding {
    finding_at(path, text, at, MANIFESTS_ID, message)
}

/// A finding of `rule` in the file at `path`, whose text is `text`, at the
/// byte `at`: its line and its column, in characters, from one.
pub(crate) fn finding_at(
    path: &str,
    text: &str,
    at: usize,
    rule: &'static str,
    message: String,
) -> Finding {
    let before = &text[..at.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before
        .rfind('\n')
        .map_or(before.chars().count(), |newline| {
            before[newline + 1..].chars().count()
        })
        + 1;
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule,
        message,
    }
}

/// Whether the key at `at` of `text` is written in a header -- on a line
/// that starts with `[` -- rather than in its table's body.
fn in_header(text: &str, at: usize) -> bool {
    let start = text[..at.min(text.len())]
        .rfind('\n')
        .map_or(0, |newline| newline + 1);
    text[start..].trim_start().starts_with('[')
}

/// The canonical order of `keys`, the keys of a table: `[package]`'s, or
/// any other's.
fn canonical<'a>(keys: &[&'a str], package: bool) -> Vec<&'a str> {
    let mut sorted = keys.to_vec();
    sorted.sort_by(|left, right| {
        let rank = |key: &str| match (package, key) {
            (true, "name") => 0,
            (true, "version") => 1,
            (true, "description") => 3,
            _ => 2,
        };
        rank(left)
            .cmp(&rank(right))
            .then_with(|| version_order(left, right))
    });
    sorted
}

/// One key of a table, as it is written: where it starts, where its value
/// ends -- its last nested value's end, for a dotted key -- and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Key {
    /// The byte its key starts at.
    pub(crate) start: usize,
    /// The byte after its value's last.
    pub(crate) end: usize,
    /// Its name.
    pub(crate) name: String,
}

/// How a table of a manifest is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Written {
    /// Under a header, `[...]` or `[[...]]`, which starts at this byte.
    Header(usize),
    /// Inline, `{ ... }`: whole in one place.
    Inline,
    /// By dotted keys in another table's body.
    Dotted,
}

/// A table of a member manifest, as both the rules and the fixer read it:
/// what it is called in a message, how it is written, whether its keys are
/// names §5d rule 2's shape orders (a table of dependencies, C-MANIFEST-1)
/// rather than keys this rule orders, and its own keys in the order they
/// are written -- not those a later header adds from there
/// (`[package.metadata.deb]` adds `metadata` to `[package]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    /// Its name as a message says it: `package`, `dependencies.syn`,
    /// `test[2]`.
    pub(crate) name: String,
    /// How it is written.
    pub(crate) written: Written,
    /// Whether its keys are the names of dependencies.
    pub(crate) named: bool,
    /// Its own keys, in the order written.
    pub(crate) keys: Vec<Key>,
}

impl Table {
    /// Its keys in the order wanted, each by its place among them as
    /// written: a table of dependencies' in the order of their names
    /// ([`crate::manifests::dependency_order`]), `[package]`'s and every
    /// other's as [`canonical`] gives them.
    pub(crate) fn order(&self) -> Vec<usize> {
        let written: Vec<&str> = self.keys.iter().map(|key| key.name.as_str()).collect();
        let wanted = if self.named {
            let mut sorted = written.clone();
            sorted.sort_by(|left, right| crate::manifests::dependency_order(left, right));
            sorted
        } else {
            canonical(&written, self.name == "package")
        };
        // A table's keys are unique, so each name wanted is one key.
        wanted
            .iter()
            .filter_map(|name| written.iter().position(|each| each == name))
            .collect()
    }

    /// Its keys' names in the order wanted ([`Table::order`]).
    pub(crate) fn wanted(&self) -> Vec<&str> {
        self.order()
            .into_iter()
            .map(|at| self.keys[at].name.as_str())
            .collect()
    }

    /// Whether its keys stand out of the order wanted.
    pub(crate) fn disordered(&self) -> bool {
        self.order().into_iter().ne(0..self.keys.len())
    }
}

/// Where the last value of `value` ends: its own span's end, or a nested
/// one's beyond it -- a dotted key's table is spanned by its key alone.
fn end_of(value: &toml::Spanned<toml::de::DeValue<'_>>) -> usize {
    let nested = match value.get_ref() {
        toml::de::DeValue::Table(entries) => entries
            .iter()
            .map(|(key, value)| key.span().end.max(end_of(value)))
            .max(),
        toml::de::DeValue::Array(values) => values.iter().map(end_of).max(),
        _ => None,
    };
    nested.map_or(value.span().end, |end| end.max(value.span().end))
}

/// Every table of the manifest whose text is `text` and whose document is
/// `document`, outermost first, each with its own keys as written: the
/// document's own keys, its sections, are no table of this rule's, but
/// §5d rule 2's shape's (C-MANIFEST-1).
pub(crate) fn tables(text: &str, document: &toml::de::DeTable<'_>) -> Vec<Table> {
    let mut found = Vec::new();
    for (key, value) in document {
        let named = crate::manifests::DEPENDENCY_TABLES.contains(&key.get_ref().as_ref());
        read_value(text, key.get_ref().to_string(), value, named, &mut found);
    }
    found
}

/// `table`, whose entries are `entries`, with its own keys, and every table
/// inside it, pushed to `found`.
fn read_table(
    text: &str,
    mut table: Table,
    entries: &toml::de::DeTable<'_>,
    found: &mut Vec<Table>,
) {
    table.keys = entries
        .iter()
        .map(|(key, value)| Key {
            start: key.span().start,
            end: key.span().end.max(end_of(value)),
            name: key.get_ref().to_string(),
        })
        .filter(|key| table.written == Written::Inline || !in_header(text, key.start))
        .collect();
    table.keys.sort_by_key(|key| key.start);
    let name = table.name.clone();
    found.push(table);
    for (key, value) in entries {
        read_value(
            text,
            format!("{name}.{}", key.get_ref()),
            value,
            false,
            found,
        );
    }
}

/// The tables in `value`, named `name`, pushed to `found`; `named` where
/// its keys are the names of dependencies.
fn read_value(
    text: &str,
    name: String,
    value: &toml::Spanned<toml::de::DeValue<'_>>,
    named: bool,
    found: &mut Vec<Table>,
) {
    match value.get_ref() {
        toml::de::DeValue::Table(entries) => {
            let start = value.span().start;
            let written = match text.as_bytes().get(start) {
                Some(b'{') => Written::Inline,
                Some(b'[') => Written::Header(start),
                _ => Written::Dotted,
            };
            let table = Table {
                name,
                written,
                named,
                keys: Vec::new(),
            };
            read_table(text, table, entries, found);
        }
        toml::de::DeValue::Array(values) => {
            for (index, each) in values.iter().enumerate() {
                read_value(text, format!("{name}[{}]", index + 1), each, false, found);
            }
        }
        _ => {}
    }
}

/// The finding of `table`, a table whose keys this rule orders and that
/// stand out of their order, of the manifest `path` whose text is `text`.
fn disorder(path: &str, text: &str, table: &Table) -> Option<Finding> {
    let wanted = table.wanted();
    let (key, _) = table
        .keys
        .iter()
        .zip(&wanted)
        .find(|(key, want)| key.name != **want)?;
    let written: Vec<&str> = table.keys.iter().map(|key| key.name.as_str()).collect();
    let sorting = if table.name == "package" {
        "name and version first, description last, the rest version-sorted"
    } else {
        "version-sorted"
    };
    Some(manifest_finding(
        path,
        text,
        key.start,
        format!(
            "the keys of {} stand as {}; one source form writes them {} ({sorting}: the Rust \
             Style Guide's Cargo.toml conventions, §5d rule 2)",
            table.name,
            written.join(", "),
            wanted.join(", ")
        ),
    ))
}

/// C-FORM-1: every member manifest's keys in their canonical order.
fn manifests(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_crate_manifest(path) {
            continue;
        }
        match read_manifest(path, bytes) {
            Ok((text, document)) => found.extend(
                tables(text, document.get_ref())
                    .iter()
                    .filter(|table| !table.named)
                    .filter_map(|table| disorder(path, text, table)),
            ),
            Err(finding) => found.push(finding),
        }
    }
    found
}

/// The member manifest at `path`, whose bytes are `bytes`, read as the rule
/// reads it: its text and its document, each key with its place; or the
/// finding that it is no manifest the rule can read.
pub(crate) fn read_manifest<'a>(
    path: &str,
    bytes: &'a [u8],
) -> Result<(&'a str, toml::Spanned<toml::de::DeTable<'a>>), Finding> {
    let unread = |why: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: MANIFESTS_ID,
        message: format!("is no manifest the rule can read ({why}); Cargo refuses it too"),
    };
    let text = std::str::from_utf8(bytes).map_err(|_| unread("no UTF-8".to_owned()))?;
    let document =
        toml::de::DeTable::parse(text).map_err(|error| unread(error.message().to_owned()))?;
    Ok((text, document))
}

/// What an inner attribute of a crate root is, in the order a root says
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Said {
    /// Its `//!`.
    Documentation,
    /// §3's `unsafe_code` attribute.
    Unsafe,
    /// Anything else that applies to the whole crate: a test target's
    /// `cfg`.
    Other,
}

/// The lint levels an attribute may set.
const LEVELS: &[&str] = &["allow", "warn", "deny", "forbid", "expect"];

/// Whether the attribute `meta` sets a lint level, directly or under a
/// `cfg_attr`; and if so, whether `unsafe_code` is all it sets one for.
fn level(meta: &syn::Meta) -> Option<bool> {
    let path = meta.path();
    if path.is_ident("cfg_attr") {
        let syn::Meta::List(list) = meta else {
            return None;
        };
        let nested = list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .ok()?;
        // A cfg_attr's attributes follow its predicate; any one that sets
        // a level makes it a level.
        return nested
            .iter()
            .skip(1)
            .filter_map(level)
            .reduce(|one, other| one && other);
    }
    if !LEVELS.iter().any(|name| path.is_ident(name)) {
        return None;
    }
    let only_unsafe = match meta {
        syn::Meta::List(list) => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|lints| {
                !lints.is_empty() && lints.iter().all(|lint| lint.path().is_ident("unsafe_code"))
            }),
        _ => false,
    };
    Some(only_unsafe)
}

/// The bytes the attribute `attribute` stands on, from its `#` -- or its
/// doc comment's first -- to the byte after its closing bracket's.
pub(crate) fn bytes(attribute: &syn::Attribute) -> std::ops::Range<usize> {
    attribute.pound_token.span.byte_range().start
        ..attribute.bracket_token.span.close().byte_range().end
}

/// What the inner attribute `attribute` of a crate root is; none for a
/// lint level a root may not set, any but §3's `unsafe_code`.
pub(crate) fn said(attribute: &syn::Attribute) -> Option<Said> {
    if attribute.path().is_ident("doc") {
        return Some(Said::Documentation);
    }
    match level(&attribute.meta) {
        Some(true) => Some(Said::Unsafe),
        Some(false) => None,
        None => Some(Said::Other),
    }
}

/// Whether `path` is a crate root Cargo compiles: a library's or a
/// program's, a build script, or a target Cargo finds by itself under
/// `tests/`, `benches/`, `examples/` or `src/bin/` -- a file there, or a
/// directory's `main.rs`.
pub(crate) fn is_root(path: &str) -> bool {
    if !path.starts_with("crates/") {
        return false;
    }
    let within = within_crate(path);
    if matches!(within, "src/lib.rs" | "src/main.rs" | "build.rs") {
        return true;
    }
    ["tests/", "benches/", "examples/", "src/bin/"]
        .iter()
        .any(|kind| {
            within
                .strip_prefix(kind)
                .is_some_and(|target| match target.split_once('/') {
                    None => std::path::Path::new(target)
                        .extension()
                        .is_some_and(|extension| extension == "rs"),
                    Some((directory, file)) => !directory.is_empty() && file == "main.rs",
                })
        })
}

/// What a lint level a crate root sets is said to be.
pub(crate) const LEVEL: &str = "sets a lint level for the whole crate: levels are set in \
                                [workspace.lints], the one place for them, and a lint is \
                                suppressed on its item with #[expect(lint, reason = ...)] (§5d \
                                rules 6 and 23); only §3's unsafe_code attribute stands at a \
                                crate root";

/// C-FORM-2: every crate root says its `//!`, its `unsafe_code`
/// attribute and the rest in that order, and sets no other lint level.
fn roots(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for (path, file) in syntax::parsed(tree, PLACES, |_, path| is_root(path), ROOTS_ID, &mut found)
    {
        let mut order = Vec::new();
        for attribute in &file.attrs {
            let (line, column) = syntax::place(attribute.pound_token.span);
            let Some(kind) = said(attribute) else {
                found.push(Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ROOTS_ID,
                    message: LEVEL.to_owned(),
                });
                continue;
            };
            order.push((kind, line, column));
        }
        if let Some(window) = order.windows(2).find(|pair| pair[1].0 < pair[0].0) {
            let (_, line, column) = window[1];
            found.push(Finding {
                path: path.to_owned(),
                line,
                column,
                rule: ROOTS_ID,
                message: "stands out of a crate root's order: its //! first, then §3's \
                          unsafe_code attribute, then the rest that applies to the whole crate \
                          (§5d rule 6)"
                    .to_owned(),
            });
        }
    }
    found
}

/// C-FORM-1.
pub(crate) const MANIFESTS: Rule = Rule {
    id: MANIFESTS_ID,
    statement: "every member manifest's keys stand in the Rust Style Guide's order: [package]'s name, \
            version, the rest version-sorted, description; every other table version-sorted",
    verifies: &[],
    class: Class::Positive,
    places: PLACES,
    set: Set::Lint,
    reach: Reach::Tree,
    reads: Reads::Text,
    check: manifests,
    breakers: Cases::of(&[
        Breaker {
            name: "package's description before a key",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\nversion.workspace = true\ndescription = \"A.\"\nedition.workspace = true\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "the keys of package stand as name, version, description, edition",
            }]),
        },
        Breaker {
            name: "package's version before its name",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nversion.workspace = true\nname = \"atomos-a\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 2,
                says: "the keys of package stand as version, name",
            }]),
        },
        Breaker {
            name: "an inline table of a dependency out of order",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[dependencies]\nsyn = { workspace = true, features = [\"full\"] }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 2,
                says: "the keys of dependencies.syn stand as workspace, features",
            }]),
        },
        Breaker {
            name: "a test target's keys out of order",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[[test]]\nname = \"a\"\npath = \"tests/a.rs\"\n\n[[test]]\nname = \"b\"\nharness = false\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 6,
                says: "the keys of test[2] stand as name, harness",
            }]),
        },
        Breaker {
            name: "features by a number's digits rather than its value",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[features]\nv16 = []\nv8 = []\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 2,
                says: "the keys of features stand as v16, v8",
            }]),
        },
        Breaker {
            name: "a manifest that is no TOML",
            files: &[("crates/atomos-a/Cargo.toml", "[package\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "is no manifest the rule can read",
            }]),
        },
        Breaker {
            name: "a manifest holding a control character",
            files: &[("crates/atomos-a/Cargo.toml", "name = \"\u{0}\"\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "is no manifest the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the canonical form, a header adding to package after its body",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\nversion.workspace = true\nedition.workspace = true\n\
                 homepage = \"https://example.org/\"\ndescription = \"A.\"\n\n\
                 [package.metadata.deb]\nassets = []\ndepends = \"\"\n\n\
                 [[test]]\nharness = false\nname = \"b\"\n\n\
                 [dependencies]\nzeta = { workspace = true }\nalpha = { features = [\"x\"], workspace = true }\n\n\
                 [features]\nv8 = []\nv16 = []\nx86_64 = []\n\n[lints]\nworkspace = true\n",
            )],
            links: &[],
        },
        Case {
            name: "a manifest that is no member's",
            files: &[
                (
                    "crates/atomos-a/data/Cargo.toml",
                    "[package]\nversion = \"1\"\nname = \"x\"\n",
                ),
                (
                    "crates/Cargo.toml",
                    "[package]\nversion = \"1\"\nname = \"x\"\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// C-FORM-2.
pub(crate) const ROOTS: Rule = Rule {
    id: ROOTS_ID,
    statement: "every crate root says its //!, then §3's unsafe_code attribute, then the rest, and \
            sets no other lint level",
    verifies: &[],
    class: Class::Positive,
    places: PLACES,
    set: Set::Lint,
    reach: Reach::Tree,
    reads: Reads::Rust,
    check: roots,
    breakers: Cases::of(&[
        Breaker {
            name: "a lint level beside the unsafe_code attribute",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "//! A.\n\n#![forbid(unsafe_code)]\n#![warn(missing_docs)]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 4,
                says: "sets a lint level for the whole crate",
            }]),
        },
        Breaker {
            name: "a lint level under a cfg_attr in a test target",
            files: &[(
                "crates/atomos-a/tests/a.rs",
                "//! A.\n\n#![cfg_attr(unix, allow(dead_code))]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/a.rs",
                line: 3,
                says: "sets a lint level for the whole crate",
            }]),
        },
        Breaker {
            name: "the unsafe_code attribute together with another lint",
            files: &[(
                "crates/atomos-a/src/main.rs",
                "//! A.\n\n#![deny(unsafe_code, missing_docs)]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/main.rs",
                line: 3,
                says: "sets a lint level for the whole crate",
            }]),
        },
        Breaker {
            name: "the unsafe_code attribute before the crate's documentation",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "#![forbid(unsafe_code)]\n//! A.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "stands out of a crate root's order",
            }]),
        },
        Breaker {
            name: "a cfg before the documentation of a build script",
            files: &[(
                "crates/atomos-a/build.rs",
                "#![cfg(unix)]\n//! A.\nfn main() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/build.rs",
                line: 2,
                says: "stands out of a crate root's order",
            }]),
        },
        Breaker {
            name: "a lint level in a test target's directory of modules",
            files: &[(
                "crates/atomos-a/tests/a/main.rs",
                "//! A.\n\n#![expect(dead_code, reason = \"a helper\")]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/a/main.rs",
                line: 3,
                says: "sets a lint level for the whole crate",
            }]),
        },
        Breaker {
            name: "a root that is no Rust",
            files: &[("crates/atomos-a/benches/a.rs", "fn (")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/benches/a.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every kind of root in its order",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A.\n//! More.\n\n#![forbid(unsafe_code)]\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "//! A.\n\n#![deny(unsafe_code)]\nfn main() {}\n",
                ),
                (
                    "crates/atomos-a/tests/a.rs",
                    "//! A.\n\n#![cfg(feature = \"qemu\")]\n",
                ),
                ("crates/atomos-a/examples/a.rs", "//! A.\nfn main() {}\n"),
                ("crates/atomos-a/build.rs", "//! A.\nfn main() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "a lint level in a module that is no root",
            files: &[
                (
                    "crates/atomos-a/src/raw.rs",
                    "#![expect(dead_code, reason = \"a module of no root\")]\n//! A.\n",
                ),
                (
                    "crates/atomos-a/tests/common/mod.rs",
                    "#![allow(dead_code, reason = \"a helper not every test uses\")]\n",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::prelude::*;

    use super::{canonical, is_crate_manifest, is_root, version_order};

    /// The Rust Style Guide's own example of version sorting ("Sorting"),
    /// in its order: the specification the order is held to.
    const THE_GUIDE_S_ORDER: &[&str] = &[
        "_ZYXW", "_abcd", "A2", "ABCD", "Z_YXW", "ZY_XW", "ZY_XW", "ZYXW", "ZYXW_", "a1", "abcd",
        "u_zzz", "u8", "u16", "u32", "u64", "u128", "u256", "ua", "usize", "uz", "v000", "v00",
        "v0", "v0s", "v00t", "v0u", "v001", "v01", "v1", "v009", "v09", "v9", "v010", "v10",
        "w005s09t", "w5s009t", "x64", "x86", "x86_32", "x86_64", "x86_128", "x87", "zyxw",
    ];

    #[test]
    fn version_sorting_orders_the_style_guide_s_example_as_the_guide_does() {
        // Technique: specification-based, the guide's own list as the
        // oracle; every pair, not only neighbours.
        for (at, left) in THE_GUIDE_S_ORDER.iter().enumerate() {
            for (other, right) in THE_GUIDE_S_ORDER.iter().enumerate() {
                let expected = if left == right {
                    Ordering::Equal
                } else {
                    at.cmp(&other)
                };
                assert_eq!(
                    version_order(left, right),
                    expected,
                    "{left} against {right}"
                );
            }
        }
        // The guide's one character before `_`: the space.
        assert_eq!(version_order("a b", "a_b"), Ordering::Less);
    }

    #[test]
    fn a_manifest_or_an_attribute_the_rule_cannot_read_is_said() {
        // Technique: error guessing at each reader's refusal; oracle: a
        // manifest Cargo cannot read is a finding, an attribute that sets
        // a level in a form no level takes is still a level, and one that
        // is no level is the crate's own.
        let mut tree = crate::Tree::new();
        tree.insert("crates/atomos-a/Cargo.toml", vec![0xff, 0xfe]);
        let found = crate::check(&[super::MANIFESTS], &tree, crate::Scope::Whole);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].message,
            "is no manifest the rule can read (no UTF-8); Cargo refuses it too"
        );
        let level = |source: &str| {
            let file = syn::parse_file(source).expect("a file");
            super::level(&file.attrs[0].meta)
        };
        assert_eq!(level("#![allow]"), Some(false), "a level of no lint");
        assert_eq!(level("#![deny(unsafe_code)]"), Some(true));
        assert_eq!(level("#![cfg_attr]"), None, "a cfg_attr of nothing");
        assert_eq!(
            level("#![cfg_attr(unix = )]"),
            None,
            "a cfg_attr no reader takes"
        );
        assert_eq!(
            level("#![cfg_attr(unix, doc = \"x\")]"),
            None,
            "no level under it"
        );
        assert_eq!(level("#![cfg_attr(unix, forbid(unsafe_code))]"), Some(true));
        assert_eq!(
            level("#![cfg_attr(unix, deny(unsafe_code), allow(dead_code))]"),
            Some(false),
            "a level beside the unsafe_code one under one cfg_attr"
        );
    }

    #[test]
    fn package_s_name_and_version_lead_and_its_description_ends() {
        // Technique: partition -- package's keys of each rank, and another
        // table's same keys, which sort by version alone.
        let keys = [
            "description",
            "rust-version",
            "version",
            "edition",
            "name",
            "license",
        ];
        assert_eq!(
            canonical(&keys, true),
            [
                "name",
                "version",
                "edition",
                "license",
                "rust-version",
                "description"
            ]
        );
        assert_eq!(
            canonical(&keys, false),
            [
                "description",
                "edition",
                "license",
                "name",
                "rust-version",
                "version"
            ]
        );
    }

    #[test]
    fn members_and_roots_are_the_files_cargo_compiles_as_such() {
        // Technique: boundary -- each place one directory off.
        assert!(is_crate_manifest("crates/atomos-a/Cargo.toml"));
        assert!(is_crate_manifest("crates/foundation/atomos-a/Cargo.toml"));
        assert!(is_crate_manifest(
            "crates/desktop/apps/clocks/atomos-a/Cargo.toml"
        ));
        assert!(!is_crate_manifest("crates/Cargo.toml"));
        assert!(!is_crate_manifest("crates//Cargo.toml"));
        assert!(!is_crate_manifest("crates/atomos-a/data/Cargo.toml"));
        assert!(!is_crate_manifest(
            "crates/desktop/libraries/atomos-a/data/Cargo.toml"
        ));
        assert!(!is_crate_manifest("fuzz/Cargo.toml"));
        for root in [
            "crates/atomos-a/src/lib.rs",
            "crates/atomos-a/src/main.rs",
            "crates/atomos-a/build.rs",
            "crates/atomos-a/tests/a.rs",
            "crates/atomos-a/benches/a.rs",
            "crates/atomos-a/examples/a.rs",
            "crates/foundation/atomos-a/src/lib.rs",
            "crates/desktop/apps/clocks/atomos-a/tests/a.rs",
            "crates/desktop/libraries/atomos-a/src/bin/a/main.rs",
        ] {
            assert!(is_root(root), "{root}");
        }
        for root in [
            "crates/atomos-a/tests/a/main.rs",
            "crates/atomos-a/benches/a/main.rs",
            "crates/atomos-a/examples/a/main.rs",
            "crates/atomos-a/src/bin/a.rs",
            "crates/atomos-a/src/bin/a/main.rs",
        ] {
            assert!(is_root(root), "a directory's main.rs or a binary: {root}");
        }
        for module in [
            "crates/atomos-a/src/raw.rs",
            "crates/atomos-a/tests/common/mod.rs",
            "crates/atomos-a/tests/a/mod.rs",
            "crates/atomos-a/tests//main.rs",
            "crates/atomos-a/tests/a/b/main.rs",
            "crates/atomos-a/tests/a.txt",
            "fuzz/targets/a.rs",
            "crates/atomos-a/src/bin/a/lib.rs",
        ] {
            assert!(!is_root(module), "{module}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn version_sorting_is_a_total_order(
            one in "[a-c_0-9A]{0,6}",
            two in "[a-c_0-9A]{0,6}",
            three in "[a-c_0-9A]{0,6}",
        ) {
            // Technique: property -- antisymmetry, reflexivity, and
            // transitivity over names of the characters the order treats
            // apart; equality only for equal names.
            prop_assert_eq!(version_order(&one, &one), Ordering::Equal);
            prop_assert_eq!(version_order(&one, &two), version_order(&two, &one).reverse());
            prop_assert_eq!(version_order(&one, &two) == Ordering::Equal, one == two);
            if version_order(&one, &two) != Ordering::Greater
                && version_order(&two, &three) != Ordering::Greater
            {
                prop_assert_ne!(version_order(&one, &three), Ordering::Greater);
            }
        }
    }
}
