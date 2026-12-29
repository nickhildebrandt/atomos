// SPDX-License-Identifier: Apache-2.0

//! What every field of the schema is held to, beyond the field table
//! (`field_kinds.rs`), each field as the schema's walk finds it
//! (`common/schema.rs`) -- through serde, from the types a file is read as:
//!
//! - **Documented (§8).** A field nobody wrote about is a field nobody can
//!   use: it validates, it does something, and the only way to find it is
//!   the source. Mentioned is a low bar on purpose: the field's last step,
//!   as a whole word, in a page of `docs/schema/` -- the documentation
//!   writes `hostname` under a heading about the system block rather than
//!   the path. Whether the mention is any good is a reader's question.
//! - **A word of the rules'** (docs/schema/rules.md, "The glossary"). Every
//!   key is a whole English word in `snake_case`, and none is a word the
//!   glossary names as the one not to use -- `ip` where `address` is the
//!   word -- or a flag spelled `enable_` or `no_` where the property is
//!   named positively.
//! - **Claimed or exempt (CONTRIBUTING.md §7).** Every field produces at
//!   least one derived expectation -- the derivation, `src/expectations`,
//!   names its whole path in a string literal, the string an expectation
//!   carries so that a failure points at the declaration -- or is listed in
//!   `docs/unassertable-schema-fields.md` with the reason it cannot be
//!   asserted. A field in neither place is a silent gap.
//!
//! - **A secret's field shown as one.** Every field a secret is referred
//!   to in -- read as a vault reference -- is one of
//!   `atomos_config::diagnostic::SECRET_FIELDS`, whose values a refusal's
//!   line masks so that not even their length is shown, and every one of
//!   them is such a field (D-20261225-0413-6).
//!
//! And the walk itself, with the one reading of the source it needs:
//! whether a field is required, and that every block serde fills in is
//! reached from a file a person writes.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_yaml::Spanned;
use serde::de::{self, MapAccess};
use serde::{Deserialize, Deserializer};

use common::schema::{Kind, blocks, every_path, fields, fields_with, schema, walked};
use common::scratch;

/// This crate's directory, the paths below it a reader reads.
fn here() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

// --- Documented ----------------------------------------------------------

/// The pages of `directory` -- `docs/schema/`, not below it -- one after
/// another.
///
/// # Errors
///
/// A directory that is not there, or holds no page: nothing read is no
/// pass.
fn prose(directory: &Path) -> Result<String, String> {
    let mut pages: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|error| {
            format!(
                "{} is not there: {}",
                directory.display(),
                atomos_error::said(&error)
            )
        })?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|kind| kind == "md"))
        .collect();
    pages.sort();
    if pages.is_empty() {
        return Err(format!("{} holds no page", directory.display()));
    }
    let mut text = String::new();
    for page in pages {
        text.push_str(
            &std::fs::read_to_string(&page)
                .map_err(|error| format!("{}: {}", page.display(), atomos_error::said(&error)))?,
        );
        text.push('\n');
    }
    Ok(text)
}

/// Whether `prose` mentions `word` as a whole word on a line: not within a
/// longer name, nor as the last step of another path -- after neither a
/// letter, a digit, `_` nor `.`, and before neither a letter, a digit nor
/// `_`.
fn mentions(prose: &str, word: &str) -> bool {
    let part = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
    prose.lines().any(|line| {
        let bytes = line.as_bytes();
        line.match_indices(word).any(|(at, _)| {
            let before = at.checked_sub(1).map(|index| bytes[index]);
            let after = bytes.get(at + word.len()).copied();
            before.is_none_or(|byte| !part(byte) && byte != b'.')
                && after.is_none_or(|byte| !part(byte))
        })
    })
}

/// The fields of `paths` whose last step `prose` does not mention.
fn undocumented<'a>(paths: impl IntoIterator<Item = &'a String>, prose: &str) -> Vec<String> {
    paths
        .into_iter()
        .filter(|path| {
            let leaf = path
                .rsplit_once('.')
                .map_or(path.as_str(), |(_, leaf)| leaf);
            !mentions(prose, leaf)
        })
        .cloned()
        .collect()
}

/// Verifies: REQ-CI-58. Technique: partition. Oracle: specification.
/// The valid partition: every field of both files, held to the
/// repository's own pages, each field's last step a whole word of them (§8).
#[test]
fn every_field_is_mentioned_in_the_schema_s_pages() {
    let paths = every_path();
    let prose = prose(&here().join("../../docs/schema")).unwrap_or_else(|why| panic!("{why}"));
    let missing = undocumented(&paths, &prose);
    assert!(
        missing.is_empty(),
        "schema fields that appear nowhere in docs/schema/ (§8) -- write what each does and \
         show it in an example; being in a table is not being shown:\n{}",
        missing.join("\n")
    );
}

/// Verifies: REQ-CI-58. Technique: partition. Oracle: specification.
/// A mention, each class once: the word alone, at a line's ends, in a
/// longer name, as another path's last step, after a path's dot within a
/// longer path -- held to the whole-word rule, by hand.
#[test]
fn a_field_is_mentioned_by_its_last_step_as_a_whole_word() {
    let paths = ["system.hostname".to_owned()];
    for (prose, mentioned) in [
        ("The `hostname` names the machine.", true),
        ("hostname", true),
        ("set it -- hostname\nand more", true),
        ("Every hostname: lower case.", true),
        ("The hostnames of the machines.", false),
        ("A long_hostname is refused.", false),
        ("`system.hostname`, then", false),
        ("hostname_of the machine", false),
        ("x\nhost\nname", false),
        ("", false),
    ] {
        assert_eq!(
            undocumented(&paths, prose).is_empty(),
            mentioned,
            "{prose:?}"
        );
    }
}

/// Verifies: REQ-CI-58. Technique: fault-injection. Oracle: specification.
/// The pages' directory absent, or holding no page: a refusal naming the
/// directory, never a pass on nothing read.
#[test]
fn pages_not_there_or_none_are_no_pass() {
    let directory = scratch();
    let gone = directory.path().join("schema");
    assert!(
        prose(&gone)
            .expect_err("no directory")
            .contains("is not there")
    );
    std::fs::create_dir(&gone).expect("an empty directory");
    std::fs::write(gone.join("notes.txt"), "hostname").expect("written");
    assert!(prose(&gone).expect_err("no page").contains("holds no page"));
    std::fs::write(gone.join("system.md"), "The `hostname`.").expect("written");
    let read = prose(&gone).expect("a page");
    assert_eq!(
        undocumented(&["system.hostname".to_owned()], &read),
        Vec::<String>::new()
    );
}

// --- The rules' words ----------------------------------------------------

/// The words the glossary (docs/schema/rules.md#the-glossary) names as the
/// one not to use, beside the one to use.
const REFUSED_WORDS: &[&str] = &[
    "ip",
    "cmd",
    "exec",
    "src",
    "dst",
    "source_address",
    "interval",
    "period",
    "max_age",
    "max_size",
    "deadline",
    "egress",
    "ingress",
    "comment",
    "allowed_from",
    "expose",
    "account",
    "teams",
];

/// The beginnings of a flag named negatively or by its switch, where the
/// rules name the property positively.
const REFUSED_BEGINNINGS: &[&str] = &["enable_", "disable_", "no_", "use_"];

/// Whether `word` is `snake_case`: a lower-case letter, then letters and
/// digits, in parts joined by one `_` each.
fn snake_case(word: &str) -> bool {
    word.starts_with(|first: char| first.is_ascii_lowercase())
        && word.split('_').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// What is wrong with the words of `paths`, a finding each.
fn unworded<'a>(paths: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut out = Vec::new();
    for path in paths {
        for word in path.split('.') {
            if !snake_case(word) {
                out.push(format!("{path}: {word} is not a word in snake_case"));
            } else if REFUSED_WORDS.contains(&word)
                || REFUSED_BEGINNINGS
                    .iter()
                    .any(|beginning| word.starts_with(beginning))
            {
                out.push(format!(
                    "{path}: {word} is a word the rules name the one not to use"
                ));
            }
        }
    }
    out
}

/// Verifies: REQ-CI-60. Technique: partition. Oracle: specification.
/// The valid partition: every key of both files, held to the rules'
/// `snake_case` and the glossary's refused words (docs/schema/rules.md).
#[test]
fn every_key_is_a_word_of_the_rules() {
    let refused = unworded(&every_path());
    assert!(
        refused.is_empty(),
        "take the glossary's word in docs/schema/rules.md#the-glossary, or name the property \
         positively:\n{}",
        refused.join("\n")
    );
}

/// Verifies: REQ-CI-60. Technique: partition. Oracle: specification.
/// A key, each class once: `snake_case`, each way short of it, each refused
/// word and each refused beginning, a field renamed `src` among them --
/// held to the rules' words, by hand.
#[test]
fn a_key_short_of_the_rules_words_is_found_with_its_reason() {
    for (path, finding) in [
        ("firewall.routes.from", None),
        // What a role grants is its permissions (Q-475 as changed), and a
        // profile a word of its own (Q-487's service profiles): neither is
        // a role's other name, and both stay words a key may take.
        ("roles.permissions", None),
        ("services.profiles", None),
        ("roles.teams", Some("teams is a word the rules name")),
        ("dns.servers.v6", None),
        ("firewall.routes.src", Some("src is a word the rules name")),
        (
            "firewall.routes.source_address",
            Some("source_address is a word the rules name"),
        ),
        (
            "system.enable_ssh",
            Some("enable_ssh is a word the rules name"),
        ),
        (
            "system.disable_ssh",
            Some("disable_ssh is a word the rules name"),
        ),
        ("system.no_ssh", Some("no_ssh is a word the rules name")),
        ("system.use_ssh", Some("use_ssh is a word the rules name")),
        ("system.ip", Some("ip is a word the rules name")),
        (
            "system.hostName",
            Some("hostName is not a word in snake_case"),
        ),
        (
            "system.host-name",
            Some("host-name is not a word in snake_case"),
        ),
        (
            "system.host__name",
            Some("host__name is not a word in snake_case"),
        ),
        ("system.name_", Some("name_ is not a word in snake_case")),
        ("system.9lives", Some("9lives is not a word in snake_case")),
        ("system._name", Some("_name is not a word in snake_case")),
        ("system..name", Some(" is not a word in snake_case")),
    ] {
        let found = unworded(&[path.to_owned()]);
        match finding {
            None => assert!(found.is_empty(), "{path}: {found:?}"),
            Some(finding) => assert!(
                found.len() == 1 && found[0].contains(finding),
                "{path}: {found:?}"
            ),
        }
    }
}

// --- Claimed or exempt ---------------------------------------------------

/// Every string literal of the Rust files under `directory`, at any depth,
/// by its value -- read as Rust's tokens, in a macro's arguments too; never
/// a comment's text.
///
/// # Errors
///
/// A directory that is not there or holds no Rust file -- the derivation
/// is not optional, it is where the schema becomes checkable -- and a file
/// that is not Rust.
fn claims(directory: &Path) -> Result<BTreeSet<String>, String> {
    let mut files = Vec::new();
    let mut stack = vec![directory.to_path_buf()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(&at)
            .map_err(|error| {
                format!(
                    "{} is not there: {}",
                    at.display(),
                    atomos_error::said(&error)
                )
            })?
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                files.push(path);
            }
        }
    }
    if files.is_empty() {
        return Err(format!("{} holds no Rust file", directory.display()));
    }
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
        let tokens: proc_macro2::TokenStream = text
            .parse()
            .map_err(|error| format!("{}: not Rust: {error:?}", file.display()))?;
        literals(tokens, &mut out);
    }
    Ok(out)
}

/// The values of the string literals among `tokens`, at any depth, into
/// `out`.
fn literals(tokens: proc_macro2::TokenStream, out: &mut BTreeSet<String>) {
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Group(group) => literals(group.stream(), out),
            proc_macro2::TokenTree::Literal(literal) => {
                if let syn::Lit::Str(text) = syn::Lit::new(literal) {
                    out.insert(text.value());
                }
            }
            proc_macro2::TokenTree::Ident(_) | proc_macro2::TokenTree::Punct(_) => {}
        }
    }
}

/// The fields `table` exempts: each written in backticks in the first
/// column of a row -- one or several -- and not where a reason mentions it.
fn exempt(table: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for row in table.lines().filter(|line| line.starts_with('|')) {
        let first = row.split('|').nth(1).unwrap_or_default();
        let mut rest = first;
        while let Some(open) = rest.find('`') {
            let after = &rest[open + 1..];
            let name: &str = after
                .split(|c: char| {
                    !(c.is_ascii_lowercase() || c.is_ascii_digit() || "_.".contains(c))
                })
                .next()
                .unwrap_or_default();
            let named = name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && after[name.len()..].starts_with('`');
            if named {
                out.insert(name.to_owned());
                rest = &after[name.len() + 1..];
            } else {
                rest = after;
            }
        }
    }
    out
}

/// The fields of `paths` neither claimed nor exempt. A check's field in a
/// step, `tests.steps.<field>`, is the test's own, `tests.<field>`: a step
/// is one check written as a test is, and the derivation makes its claim
/// as it makes the test's, carried at the step's path
/// (`expectations/operator_tests.rs`) -- claimed or exempt where the
/// test's field is. An act has no test's field and is held on its own.
fn unclaimed<'a>(
    paths: impl IntoIterator<Item = &'a String>,
    claimed: &BTreeSet<String>,
    exempt: &BTreeSet<String>,
) -> Vec<String> {
    let held = |path: &str| claimed.contains(path) || exempt.contains(path);
    paths
        .into_iter()
        .filter(|path| {
            !held(path)
                && !path
                    .strip_prefix("tests.steps.")
                    .is_some_and(|field| held(&format!("tests.{field}")))
        })
        .cloned()
        .collect()
}

/// Verifies: REQ-CI-63. Technique: partition. Oracle: specification.
/// The valid partition: every field of both files, held to the derivation
/// and the table of exemptions -- each field's whole path a string literal
/// of `src/expectations` or the first column of a row of
/// `docs/unassertable-schema-fields.md` (CONTRIBUTING.md §7).
#[test]
fn every_field_is_claimed_by_an_expectation_or_listed_as_unassertable() {
    let claimed = claims(&here().join("src/expectations")).unwrap_or_else(|why| panic!("{why}"));
    let table = std::fs::read_to_string(here().join("../../docs/unassertable-schema-fields.md"))
        .expect("docs/unassertable-schema-fields.md");
    let missing = unclaimed(&every_path(), &claimed, &exempt(&table));
    assert!(
        missing.is_empty(),
        "schema fields with no derived expectation and not listed as unassertable (§7) -- \
         derive an expectation for each, including the negative cases, or add it to \
         docs/unassertable-schema-fields.md with a reason:\n{}",
        missing.join("\n")
    );
}

/// Verifies: REQ-CI-63. Technique: partition. Oracle: specification.
/// A claim, each class once: a literal, one in a macro's arguments, a raw
/// one, one with an escape before it, and a path written only in a
/// comment, only as another path's last step, or only in a reason -- the
/// whole path as a string literal's value, by hand.
#[test]
fn a_field_is_claimed_by_its_whole_path_in_a_literal_and_nowhere_else() {
    let directory = scratch();
    let derivation = directory.path().join("expectations");
    assert!(
        claims(&derivation)
            .expect_err("no directory")
            .contains("is not there")
    );
    std::fs::create_dir_all(derivation.join("deeper")).expect("a directory");
    assert!(
        claims(&derivation)
            .expect_err("no file")
            .contains("holds no Rust file")
    );
    std::fs::write(
        derivation.join("dns.rs"),
        "// \"dns.comment\" is no claim.\n\
         /// Nor is \"dns.documented\".\n\
         fn claims() {\n\
             let _ = (\"a\\\"b\\n\", \"dns.servers\");\n\
             let _ = vec![r\"dns.raw\", r#\"dns.hashed\"#];\n\
             let _ = format!(\"{}\", \"dns.formatted\");\n\
         }\n",
    )
    .expect("written");
    std::fs::write(
        derivation.join("deeper/kiosk.rs"),
        "const C: &str = \"kiosk.command\";\n",
    )
    .expect("written");
    let claimed = claims(&derivation).expect("read");
    let table = "| Field | Reason |\n\
                 | --- | --- |\n\
                 | `dns.listed` and `dns.also` | its own; not `dns.reason` |\n\
                 | `Dns.upper` `dns.ok` | |\n";
    let exempted = exempt(table);
    assert_eq!(
        exempted,
        BTreeSet::from([
            "dns.also".to_owned(),
            "dns.listed".to_owned(),
            "dns.ok".to_owned()
        ])
    );
    let paths: Vec<String> = [
        "dns.servers",
        "dns.raw",
        "dns.hashed",
        "dns.formatted",
        "kiosk.command",
        "dns.listed",
        "dns.also",
        "dns.ok",
        "dns.comment",
        "dns.documented",
        "dns.reason",
        "dns.upper",
        "variables.command",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(
        unclaimed(&paths, &claimed, &exempted),
        [
            "dns.comment",
            "dns.documented",
            "dns.reason",
            "dns.upper",
            "variables.command"
        ]
    );
}

/// Verifies: REQ-CI-63. Technique: partition. Oracle: specification.
/// A step's field, each class once: a check's field claimed as the test's,
/// one exempt as the test's, one the test's field leaves unclaimed, an act
/// claimed at its own path, one claimed nowhere, and a field below
/// `tests.steps` only by name.
#[test]
fn a_step_s_field_is_claimed_where_the_test_s_field_is() {
    let claimed = BTreeSet::from(["tests.port".to_owned(), "tests.steps.restart".to_owned()]);
    let exempted = BTreeSet::from(["tests.timeout".to_owned()]);
    let paths: Vec<String> = [
        "tests.steps.port",
        "tests.steps.timeout",
        "tests.steps.value",
        "tests.steps.restart",
        "tests.steps.disturb",
        "tests.stepsport",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(
        unclaimed(&paths, &claimed, &exempted),
        [
            "tests.steps.value",
            "tests.steps.disturb",
            "tests.stepsport"
        ]
    );
}

// --- The walk --------------------------------------------------------------

/// Read on its own, before the rest of the file it is a list of can be
/// read: the variables, which both files reach as `variables`; and what a
/// refused machine's file tells the project's others, its `networks` and
/// `pools` (`project::told::Facing`), which a machine's file reaches.
const ALONE: &[&str] = &["Declarations", "Facing"];

/// Verifies: REQ-CI-62. Technique: partition. Oracle: specification.
/// The walk all four checks hold to reaches every block: every struct
/// serde fills in under `src/schema` and `src/project`, as the sources
/// declare it, read as Rust, against the blocks the walk of both files
/// entered.
#[test]
fn every_block_serde_fills_in_is_reached_from_a_file_a_person_writes() {
    let declared = blocks(&common::schema::block_sources()).unwrap_or_else(|why| panic!("{why}"));
    let reached: BTreeSet<&str> = Kind::BOTH
        .into_iter()
        .flat_map(|kind| walked(kind).blocks())
        .collect();
    let unreached: Vec<&String> = declared
        .keys()
        .filter(|name| !reached.contains(name.as_str()) && !ALONE.contains(&name.as_str()))
        .collect();
    assert!(
        unreached.is_empty(),
        "structs read from text that no file a user writes reaches -- a file nothing checks: \
         {unreached:?}"
    );
    // Every field either file has is said required or not, by the block
    // that reads it.
    for kind in Kind::BOTH {
        assert!(fields(kind).iter().any(|field| field.required), "{kind:?}");
    }
}

/// Verifies: REQ-CI-62. Technique: decision-table. Oracle: specification.
/// Whether a field is required, by serde's derive: a field with a default,
/// one in a struct with a default, an `Option`, one skipped, one renamed,
/// one plain -- each as serde's own rule for a missing field says.
#[test]
fn the_source_says_which_fields_serde_requires() {
    let directory = scratch();
    let source = directory.path().join("schema");
    assert!(
        blocks(std::slice::from_ref(&source))
            .expect_err("no directory")
            .contains("is not there")
    );
    std::fs::create_dir(&source).expect("a directory");
    std::fs::write(source.join("plain.rs"), "struct NotFilled { a: u8 }\n").expect("written");
    assert!(
        blocks(std::slice::from_ref(&source))
            .expect_err("no struct serde fills in")
            .contains("no struct serde fills in")
    );
    std::fs::write(
        source.join("block.rs"),
        "#[derive(Debug, serde::Deserialize)]\n\
         #[serde(deny_unknown_fields)]\n\
         pub struct Block {\n\
             pub plain: Spanned<String>,\n\
             #[serde(default)]\n\
             pub defaulted: Vec<u8>,\n\
             #[serde(default = \"one\", deserialize_with = \"by_hand\")]\n\
             pub by_function: u8,\n\
             pub optional: Option<Spanned<u8>>,\n\
             pub spanned: Spanned<Option<u8>>,\n\
             #[serde(skip)]\n\
             pub bound: u8,\n\
             #[serde(rename = \"written\")]\n\
             pub internal: u8,\n\
             #[serde(rename(deserialize = \"read\"))]\n\
             pub two: u8,\n\
         }\n\
         mod inner {\n\
             #[derive(Deserialize)]\n\
             #[serde(default, rename_all = \"snake_case\")]\n\
             struct Whole { a: u8 }\n\
         }\n",
    )
    .expect("written");
    let read = blocks(std::slice::from_ref(&source)).expect("read");
    let block: Vec<(&str, bool)> = read["Block"]
        .iter()
        .map(|(name, required)| (name.as_str(), *required))
        .collect();
    assert_eq!(
        block,
        [
            ("by_function", false),
            ("defaulted", false),
            ("optional", false),
            ("plain", true),
            ("read", true),
            ("spanned", true),
            ("written", true),
        ]
    );
    assert_eq!(read["Whole"].get("a"), Some(&false));
    assert!(!read.contains_key("NotFilled"));
}

/// Verifies: REQ-CI-62. Technique: partition. Oracle: specification.
/// The invalid partition: a walk whose block the sources do not declare,
/// or declare without the field, is refused, the field and the block
/// named, never a guess.
#[test]
fn a_field_of_a_block_the_sources_do_not_declare_is_refused() {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Outer {
        field: u8,
    }
    let walk = schema::<Outer>();
    assert_eq!(walk.blocks(), BTreeSet::from(["Outer"]));
    let why = fields_with(&walk, &common::schema::Blocks::new()).expect_err("no block declared");
    assert!(why.contains("field: read by the block Outer"), "{why}");
    let other = common::schema::Blocks::from([(
        "Outer".to_owned(),
        std::collections::BTreeMap::from([("other".to_owned(), true)]),
    )]);
    let why = fields_with(&walk, &other).expect_err("no such field");
    assert!(
        why.contains("declares no field serde reads as \"field\""),
        "{why}"
    );
    let declared = common::schema::Blocks::from([(
        "Outer".to_owned(),
        std::collections::BTreeMap::from([("field".to_owned(), true)]),
    )]);
    let fields = fields_with(&walk, &declared).expect("declared");
    assert_eq!(fields.len(), 1);
    assert!(fields[0].required && fields[0].path == "field");
}

/// Verifies: REQ-CI-62. Technique: partition. Oracle: specification.
/// The walk finds every field as a file writes it: a block of the walk's
/// own with each shape a field takes, held to the paths serde reads, by
/// hand.
#[test]
fn the_walk_finds_a_field_added_to_a_block() {
    // A block of the walk's own, read as the schema's are: its fields, a
    // list of blocks, a variable's map and a value of its own reader each
    // found as the schema's are.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Inner {
        deep: Option<Spanned<String>>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Outer {
        #[serde(rename = "renamed")]
        plain: u8,
        inner: Option<Spanned<Inner>>,
        list: Vec<Inner>,
        named: std::collections::BTreeMap<String, Inner>,
        #[serde(skip)]
        skipped: u8,
    }
    let walk = schema::<Outer>();
    let fields: Vec<String> = walk.fields.keys().map(|field| field.join(".")).collect();
    assert_eq!(
        fields,
        [
            "inner",
            "inner.deep",
            "list",
            "list.deep",
            "named",
            "named.*.deep",
            "renamed"
        ]
    );
    assert_eq!(walk.named, BTreeSet::from([vec!["named".to_owned()]]));
    // Each with the block that reads it -- through `Spanned` and `Option`.
    assert_eq!(walk.blocks(), BTreeSet::from(["Inner", "Outer"]));
    let dotted: Vec<String> = walk
        .fields
        .keys()
        .map(|path| common::schema::dotted(path))
        .collect();
    assert!(dotted.contains(&"named.deep".to_owned()), "{dotted:?}");
}

/// Verifies: REQ-CI-62. Technique: partition. Oracle: specification.
/// A choice of the walk's own with each shape a variant takes, held to the
/// paths serde reads, by hand: a variant that carries something a field,
/// one that carries nothing a value.
#[test]
fn the_walk_finds_what_a_variant_carries() {
    // A choice whose variants carry a block, a value or a list is written
    // `boot: {uefi: {secure: true}}`: each variant that carries something is
    // a field, and what it carries is found below it. One that carries
    // nothing is a value, as a choice of words is.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Secure {
        secure: bool,
    }
    // A struct variant refuses a key it does not know as a block does, or
    // is found as a map of the file's own.
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case", deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    enum Boot {
        Bios,
        Uefi(Secure),
        Legacy { slot: u8 },
        Disk(u8),
        Order(Vec<Secure>),
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Role {
        Provider,
        Consumer,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Machine {
        boot: Boot,
        role: Option<Spanned<Role>>,
    }
    let walk = schema::<Machine>();
    assert_eq!(walk.named, BTreeSet::new());
    let fields: Vec<String> = walk.fields.keys().map(|field| field.join(".")).collect();
    assert_eq!(
        fields,
        [
            "boot",
            "boot.disk",
            "boot.legacy",
            "boot.legacy.slot",
            "boot.order",
            "boot.order.secure",
            "boot.uefi",
            "boot.uefi.secure",
            "role"
        ]
    );
    // A variant is read by no block: a choice, never required.
    assert_eq!(
        walk.fields[&vec!["boot".to_owned(), "uefi".to_owned()]],
        None
    );
}

/// Verifies: REQ-CI-62. Technique: partition. Oracle: specification.
/// The invalid partition: a block read by hand that hides its fields is
/// refused by the walk, rather than passed as a value.
#[test]
#[should_panic(expected = "refuses a key without naming the fields it reads")]
fn a_reader_that_hides_its_fields_fails_the_walk() {
    // A block read by hand that refuses an unknown key as any error, not as
    // one that names the fields it reads: the walk cannot tell them, and
    // says so rather than pass the block as a value.
    struct Hidden;
    impl<'de> Deserialize<'de> for Hidden {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Read;
            impl<'de> de::Visitor<'de> for Read {
                type Value = Hidden;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a block")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Hidden, A::Error> {
                    let key: Option<String> = map.next_key()?;
                    Err(de::Error::custom(format!("{key:?} is not read here")))
                }
            }
            deserializer.deserialize_map(Read)
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Holds {
        hidden: Hidden,
    }
    let _ = schema::<Holds>();
}

/// Verifies: REQ-CI-62. Technique: partition. Oracle: specification.
/// The invalid partition: a block that takes any key is found as a map of
/// the file's own, which [`walked`] refuses anywhere but the variables.
#[test]
fn a_block_that_takes_any_key_is_found_as_one() {
    // Without `deny_unknown_fields` a block reads a key it does not know,
    // and the walk could not tell its fields: it finds a map of the file's
    // own.
    #[derive(Deserialize)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Open {
        field: u8,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Holds {
        open: Open,
    }
    let walk = schema::<Holds>();
    assert_eq!(walk.named, BTreeSet::from([vec!["open".to_owned()]]));
}

/// Oracle: the schema's own types, through the walk -- a field read as a
/// vault reference says so to the reader. Both files' fields, by their
/// dotted paths, against the list a refusal masks by.
#[test]
fn every_field_a_secret_is_referred_to_in_is_masked_as_a_secret_s_and_no_other() {
    let walked: BTreeSet<String> = common::schema::Kind::BOTH
        .into_iter()
        .flat_map(|kind| common::schema::walked(kind).secrets)
        .map(|path| common::schema::dotted(&path))
        .collect();
    let listed: BTreeSet<String> = atomos_config::diagnostic::SECRET_FIELDS
        .iter()
        .map(|field| (*field).to_owned())
        .collect();
    assert_eq!(walked, listed);
}
