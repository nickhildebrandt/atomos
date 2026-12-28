// SPDX-License-Identifier: Apache-2.0

//! The manual's one terminology, `manual/terminology.yaml`: each term with
//! its definition, the words not to use for it, the words a reader may
//! search for it by, and the key word the configuration writes it with
//! where that is another, a word of `docs/schema/glossary.yaml`. From it come the glossary's
//! entries and what Vale reads: the vocabulary it accepts, and the words it
//! replaces with the manual's (§8a).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Component, Path};

use serde::Deserialize;

/// The terminology's file, in `manual/`.
pub(super) const FILE: &str = "terminology.yaml";

/// Where Vale's vocabulary of the manual is, in `manual/`.
pub(crate) const ACCEPTED: &str = "styles/config/vocabularies/atomos/accept.txt";

/// Where the rule that replaces the words not to use is, in `manual/`.
pub(super) const SUBSTITUTIONS: &str = "styles/atomos/Terminology.yml";

/// One entry of the terminology: a term, and what is said of it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    /// The word the manual uses.
    pub(super) term: String,
    /// What it is, in one sentence.
    pub(super) definition: String,
    /// The words not to use for it: Vale replaces each with the term.
    #[serde(default)]
    pub(super) not: Vec<String>,
    /// The words a reader may search for it by, which the glossary names so
    /// that the search finds them.
    #[serde(default)]
    pub(super) also: Vec<String>,
    /// The key word the configuration writes it with, where that is not the
    /// term, a word of `docs/schema/glossary.yaml`: `reachable_from`.
    #[serde(default)]
    pub(super) code: Option<String>,
    /// Written only as it is, even at the start of a sentence: `atomos`.
    #[serde(default)]
    pub(super) exact: bool,
    /// The page that explains it from the ground up, by its path beneath
    /// `src/`: `foundations/services/dhcp.md`. The glossary links the term
    /// to it.
    #[serde(default)]
    pub(super) explained: Option<String>,
}

/// Why the terminology cannot be taken.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum Malformed {
    /// It is not a list of terms.
    #[error("it does not read: {0}")]
    Unreadable(String),
    /// A term is there twice.
    #[error("{0:?} is a term twice")]
    Twice(String),
    /// A definition that is not one sentence.
    #[error("the definition of {0:?} is not a sentence ending in a full stop")]
    Undefined(String),
    /// A word to avoid that is a term too, or that two terms both avoid.
    #[error("{0:?} is a word to avoid and a term, or one two terms avoid")]
    Contradictory(String),
    /// The page said to explain a term is no page beneath `src/`.
    #[error(
        "{0:?} is explained by {1:?}, which is no page's path beneath src/: \
         `<directory>/<page>.md`, without `..`"
    )]
    Unexplained(String, String),
    /// Two terms make one constant's name in `atomos-terms`.
    #[error(
        "{0:?} and {1:?} are both the constant {2} of atomos-terms: one is to be worded otherwise"
    )]
    Clash(String, String, String),
    /// A term makes no constant's name: no letter or digit in it.
    #[error("{0:?} has no letter or digit to name its constant in atomos-terms by")]
    Nameless(String),
    /// A term with a backtick, which its constant's documentation quotes
    /// it in.
    #[error(
        "{0:?} has a backtick, which its constant's documentation in atomos-terms quotes it in"
    )]
    Backticked(String),
    /// A term whose macro in `atomos-terms` would be named by a keyword of
    /// Rust or a macro of its standard library.
    #[error(
        "{0:?} would be the macro {1}! of atomos-terms, which is Rust's own name: one is to be \
         worded otherwise"
    )]
    Reserved(String, String),
}

/// The terminology, every term checked.
///
/// # Errors
///
/// [`Malformed`]: what cannot be read, a term twice, a definition that is
/// no sentence, a word both to use and to avoid.
pub(super) fn read(text: &str) -> Result<Vec<Entry>, Malformed> {
    let terms: Vec<Entry> = atomos_yaml::read(text)
        .map_err(|error| Malformed::Unreadable(atomos_error::said(&error)))?;
    let mut used = BTreeSet::new();
    for term in &terms {
        if !used.insert(term.term.to_lowercase()) {
            return Err(Malformed::Twice(term.term.clone()));
        }
        let definition = term.definition.trim();
        if definition.is_empty() || !definition.ends_with('.') {
            return Err(Malformed::Undefined(term.term.clone()));
        }
        if let Some(page) = term.explained.as_deref().filter(|page| !is_page(page)) {
            return Err(Malformed::Unexplained(term.term.clone(), page.to_owned()));
        }
    }
    let mut avoided = BTreeSet::new();
    for word in terms.iter().flat_map(|term| &term.not) {
        if used.contains(&word.to_lowercase()) || !avoided.insert(word.to_lowercase()) {
            return Err(Malformed::Contradictory(word.clone()));
        }
    }
    Ok(terms)
}

/// Whether `path` names a page beneath `src/`: relative, every part a name,
/// ending in `.md`.
fn is_page(path: &str) -> bool {
    let path = Path::new(path);
    path.extension() == Some("md".as_ref())
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

/// Where the glossary is beneath `src/`, from which its links to the pages
/// that explain a term begin.
const FROM_GLOSSARY: &str = "../";

/// What the glossary writes before the words the manual does not use for a
/// term: mentioned, not used, and so the one text Vale's rules of words
/// leave alone (`manual/.vale.ini`).
pub(super) const NOT: &str = "Not:";

/// The glossary's entries, a definition list in the order of the terms'
/// letters.
pub(super) fn glossary(terms: &[Entry]) -> String {
    let mut sorted: Vec<&Entry> = terms.iter().collect();
    sorted.sort_by_key(|term| term.term.to_lowercase());
    let mut entries = String::from("\n");
    for term in sorted {
        match &term.explained {
            Some(page) => {
                let _ = write!(entries, "[{}]({FROM_GLOSSARY}{page})", term.term);
            }
            None => entries.push_str(&term.term),
        }
        let _ = write!(entries, "\n: {}", term.definition.trim());
        if let Some(code) = &term.code {
            let _ = write!(entries, " Written `{code}`.");
        }
        if !term.also.is_empty() {
            let _ = write!(entries, " Also called {}.", term.also.join(", "));
        }
        if !term.not.is_empty() {
            let _ = write!(entries, " {NOT} {}.", term.not.join(", "));
        }
        entries.push_str("\n\n");
    }
    entries
}

/// What each file Vale reads of the terminology opens with: the mark of a
/// generated file, which Vale reads as a comment in both (C-GENERATED-1).
pub(super) const HEADER: &str = "# @generated by `cargo xtask build generated vocabulary` from \
                                 manual/terminology.yaml;\n# never edited by hand.\n";

/// What Vale reads of the terminology, by its path in `manual/`: the
/// vocabulary, and the rule that replaces each word to avoid.
pub(super) fn vale(terms: &[Entry]) -> Vec<(String, String)> {
    let mut accepted = HEADER.to_owned();
    // The terms alone: a word the configuration writes another way is
    // written in code font, which Vale does not read.
    let words = terms
        .iter()
        .map(|term| (term.term.as_str(), term.exact))
        .collect::<BTreeSet<_>>();
    for (word, exact) in words {
        accepted.push_str(&accepting(word, exact));
        accepted.push('\n');
    }
    let mut rule = format!(
        "{HEADER}extends: substitution\nmessage: \"Use '%s' rather than '%s': the manual's word \
         for it (manual/terminology.yaml).\"\nlevel: error\nignorecase: true\nswap:\n"
    );
    let mut swaps: Vec<(&str, &str)> = terms
        .iter()
        .flat_map(|term| {
            term.not
                .iter()
                .map(|word| (word.as_str(), term.term.as_str()))
        })
        .collect();
    swaps.sort_unstable();
    if swaps.is_empty() {
        rule.push_str("  {}\n");
    }
    for (avoided, used) in swaps {
        let _ = writeln!(rule, "  {}: {}", quoted(avoided), quoted(used));
    }
    vec![
        (ACCEPTED.to_owned(), accepted),
        (SUBSTITUTIONS.to_owned(), rule),
    ]
}

/// A word as Vale's vocabulary takes it: a regular expression, its first
/// letter in either case unless it is written only as it is.
fn accepting(word: &str, exact: bool) -> String {
    let escaped: String = word
        .chars()
        .map(|character| {
            if "\\.+*?()|[]{}^$".contains(character) {
                format!("\\{character}")
            } else {
                character.to_string()
            }
        })
        .collect();
    let mut characters = escaped.chars();
    match characters.next() {
        Some(first) if !exact && first.is_ascii_lowercase() => {
            format!(
                "[{}{first}]{}",
                first.to_ascii_uppercase(),
                characters.as_str()
            )
        }
        _ => escaped,
    }
}

/// A YAML string in single quotes, a quote in it doubled.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Where the terms' constants are generated, from the workspace's root:
/// the whole of `atomos-terms`'s library.
pub(crate) const CONSTANTS: &str = "crates/atomos-terms/src/lib.rs";

/// The name of a term's constant: its letters and digits in capitals,
/// every run of anything else one underscore, none at either end, and
/// `TERM_` before a name that would begin with a digit -- `atomos Setup`
/// is `ATOMOS_SETUP`, `D-Bus` is `D_BUS`.
fn constant(term: &str) -> Option<String> {
    let mut name = String::new();
    for character in term.chars() {
        if character.is_ascii_alphanumeric() {
            name.push(character.to_ascii_uppercase());
        } else if !name.is_empty() && !name.ends_with('_') {
            name.push('_');
        }
    }
    let name = name.trim_end_matches('_');
    match name.chars().next() {
        None => None,
        Some(first) if first.is_ascii_digit() => Some(format!("TERM_{name}")),
        Some(_) => Some(name.to_owned()),
    }
}

/// A Rust string literal of `text`, every character outside printable
/// ASCII written as its escape, so that the code stays ASCII (§5d).
fn literal(text: &str) -> String {
    let mut literal = String::from('"');
    for character in text.chars() {
        match character {
            '"' | '\\' => {
                literal.push('\\');
                literal.push(character);
            }
            ' '..='~' => literal.push(character),
            other => {
                let _ = write!(literal, "\\u{{{:x}}}", u32::from(other));
            }
        }
    }
    literal.push('"');
    literal
}

/// `atomos-terms`'s library: every term of the terminology as a constant
/// of its spelling, in the terminology's order, so that a program's
/// message names a thing in the manual's word by construction -- the
/// medium, the disk, the act -- and a term renamed here renames it in
/// every message that says it (the clarity review's S3, S4 and R8).
///
/// Every term is a macro as well, named by its constant's name in small
/// letters, which expands to the term's literal: a help text, a `#[doc]`
/// attribute and `concat!` take a literal and no constant, so the command
/// line's help names a term through it (`installation_medium!()`), and the
/// constant is the macro's expansion, the spelling written once.
///
/// # Errors
///
/// [`Malformed::Clash`]: two terms of one constant's name, or a term of
/// the name of the library's own list, `EXACT`; [`Malformed::Nameless`]: a
/// term with no letter or digit to name it by; [`Malformed::Backticked`]: a
/// term with a backtick; [`Malformed::Reserved`]: a term whose macro would
/// be named by Rust's keyword or a macro of its standard library.
pub(super) fn constants(terms: &[Entry]) -> Result<String, Malformed> {
    let mut named: std::collections::BTreeMap<String, &str> = std::collections::BTreeMap::new();
    named.insert("EXACT".to_owned(), "the list of exact terms");
    let mut code = String::from(LIBRARY_OPENING);
    let mut exact = Vec::new();
    for term in terms {
        if term.term.contains('`') {
            return Err(Malformed::Backticked(term.term.clone()));
        }
        let name = constant(&term.term).ok_or_else(|| Malformed::Nameless(term.term.clone()))?;
        if let Some(first) = named.insert(name.clone(), &term.term) {
            return Err(Malformed::Clash(first.to_owned(), term.term.clone(), name));
        }
        let small = name.to_ascii_lowercase();
        if RUST_NAMES.contains(&small.as_str()) {
            return Err(Malformed::Reserved(term.term.clone(), small));
        }
        let quoted = literal(&term.term).replace('"', "`");
        let _ = write!(
            code,
            "\n/// The term {quoted} as a literal, for `concat!`, a help text and a\n/// `#[doc]` \
             attribute, which take no constant.\n#[macro_export]\nmacro_rules! {small} {{\n    () \
             => {{\n        {}\n    }};\n}}\n\n/// The term {quoted}, as \
             `manual/terminology.yaml` defines it.\npub const {name}: &str = {small}!();\n",
            literal(&term.term)
        );
        if term.exact {
            exact.push(name);
        }
    }
    // One name to a line, however many: rustfmt leaves a generated file
    // as it is written.
    let mut array = String::from("const EXACT: &[&str] = &[\n");
    for name in &exact {
        let _ = writeln!(array, "    {name},");
    }
    array.push_str("];");
    let _ = write!(
        code,
        "\n/// The terms written only as they are, even at the start of a sentence.\n{array}\n"
    );
    code.push_str(LIBRARY_CLOSING);
    Ok(code)
}

/// The names a term's macro may not take: Rust's keywords, strict and
/// reserved (the Reference's "Keywords", the 2024 edition's `gen` among
/// them), and the macros of its standard library's prelude, which a macro
/// of the library's own would shadow in its own file.
const RUST_NAMES: &[&str] = &[
    "abstract",
    "as",
    "assert",
    "assert_eq",
    "assert_ne",
    "async",
    "await",
    "become",
    "box",
    "break",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "const",
    "continue",
    "crate",
    "dbg",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "do",
    "dyn",
    "else",
    "enum",
    "env",
    "eprint",
    "eprintln",
    "extern",
    "false",
    "file",
    "final",
    "fn",
    "for",
    "format",
    "format_args",
    "gen",
    "if",
    "impl",
    "in",
    "include",
    "include_bytes",
    "include_str",
    "let",
    "line",
    "loop",
    "macro",
    "match",
    "matches",
    "mod",
    "module_path",
    "move",
    "mut",
    "option_env",
    "override",
    "panic",
    "print",
    "println",
    "priv",
    "pub",
    "ref",
    "return",
    "self",
    "static",
    "stringify",
    "struct",
    "super",
    "thread_local",
    "todo",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "unimplemented",
    "unreachable",
    "unsafe",
    "unsized",
    "use",
    "vec",
    "virtual",
    "where",
    "while",
    "write",
    "writeln",
    "yield",
];

/// What `atomos-terms`'s library opens with: the licence, the mark of a
/// generated file (C-GENERATED-1) and the crate's description.
const LIBRARY_OPENING: &str = "// SPDX-License-Identifier: Apache-2.0
//
// @generated by `cargo xtask build generated vocabulary` from
// manual/terminology.yaml; never edited by hand.

//! The one terminology's words, for the programs that say them: every term
//! of `manual/terminology.yaml` (CONTRIBUTING.md §8a) as a constant of its
//! spelling, its name the term's in capitals -- `INSTALLATION_MEDIUM` is
//! \"installation medium\" -- and as a macro of that name in small letters,
//! `installation_medium!()`, the same literal where only a literal will do:
//! in `concat!`, a `#[doc]` attribute or the command line's help.
//!
//! A message that names one of atomos's things or acts takes the term from
//! here rather than writing it, so that the command line, `atomos-init`,
//! the image's and the update's sentences say what the manual says, and a
//! term changed in the terminology changes in every message at the next
//! `cargo xtask build generated vocabulary`. A term's definition, the
//! words not to use for it and the page that explains it are in the
//! terminology and the manual's glossary.
//!
//! ```
//! use atomos_terms::{INSTALLATION_MEDIUM, capitalised};
//!
//! let title = format!(\"{} written\", capitalised(INSTALLATION_MEDIUM));
//! assert_eq!(title, \"Installation medium written\");
//!
//! // Where only a literal will do, as in a help text: the term's macro.
//! const HELP: &str = concat!(\"Write the \", atomos_terms::installation_medium!(), \".\");
//! assert_eq!(HELP, \"Write the installation medium.\");
//! ```

#![forbid(unsafe_code)]

/// `term` as the first word of a sentence or a title, its first letter in
/// capitals: `Installation medium written`. A term the terminology writes
/// only as it is, such as `atomos Setup`, keeps its spelling.
#[must_use]
pub fn capitalised(term: &str) -> String {
    let mut characters = term.chars();
    match characters.next() {
        Some(first) if !EXACT.contains(&term) => first.to_uppercase().chain(characters).collect(),
        _ => term.to_owned(),
    }
}
";

/// What `atomos-terms`'s library closes with: the test of its one function,
/// after every constant, as clippy has a test module last.
const LIBRARY_CLOSING: &str = "
#[cfg(test)]
mod tests {
    use super::{ATOMOS_SETUP, INSTALLATION_MEDIUM, capitalised};

    #[test]
    fn a_term_begins_a_sentence_in_capitals_unless_it_is_written_only_as_it_is() {
        assert_eq!(capitalised(INSTALLATION_MEDIUM), \"Installation medium\");
        assert_eq!(capitalised(ATOMOS_SETUP), \"atomos Setup\");
        assert_eq!(capitalised(\"\"), \"\");
    }
}
";

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        ACCEPTED, Entry, HEADER, LIBRARY_CLOSING, LIBRARY_OPENING, Malformed, SUBSTITUTIONS,
        constant, constants, glossary, read, vale,
    };

    const TERMS: &str = "- term: uplink\n  definition: A network the machine reaches the internet \
                         over.\n  not: [way out, WAN port]\n  also: [WAN]\n- term: atomos\n  \
                         definition: The tool.\n  exact: true\n- term: reachable from\n  \
                         definition: The networks a service answers on.\n  code: \
                         reachable_from\n";

    #[test]
    fn the_terminology_reads_with_every_field() {
        let terms = read(TERMS).expect("it reads");
        assert_eq!(
            terms[0],
            Entry {
                term: "uplink".into(),
                definition: "A network the machine reaches the internet over.".into(),
                not: vec!["way out".into(), "WAN port".into()],
                also: vec!["WAN".into()],
                code: None,
                exact: false,
                explained: None,
            }
        );
        assert!(terms[1].exact);
        assert_eq!(terms[2].code.as_deref(), Some("reachable_from"));
    }

    #[test]
    fn a_term_twice_a_definition_no_sentence_or_a_word_both_used_and_avoided_is_refused() {
        assert!(matches!(read("term: x\n"), Err(Malformed::Unreadable(_))));
        assert_eq!(
            read("- term: a\n  definition: One.\n- term: A\n  definition: Two.\n"),
            Err(Malformed::Twice("A".into()))
        );
        assert_eq!(
            read("- term: a\n  definition: no full stop\n"),
            Err(Malformed::Undefined("a".into()))
        );
        assert_eq!(
            read("- term: a\n  definition: One.\n  not: [b]\n- term: b\n  definition: Two.\n"),
            Err(Malformed::Contradictory("b".into()))
        );
        assert_eq!(
            read(
                "- term: a\n  definition: One.\n  not: [c]\n- term: b\n  definition: Two.\n  not: [C]\n"
            ),
            Err(Malformed::Contradictory("C".into()))
        );
    }

    #[test]
    fn the_glossary_lists_every_term_in_order_with_what_it_is_written_and_called() {
        let terms = read(TERMS).expect("it reads");
        assert_eq!(
            glossary(&terms),
            "\natomos\n: The tool.\n\nreachable from\n: The networks a service answers on. \
             Written `reachable_from`.\n\nuplink\n: A network the machine reaches the internet \
             over. Also called WAN. Not: way out, WAN port.\n\n"
        );
    }

    #[test]
    fn a_term_explained_is_linked_from_the_glossary_to_its_page() {
        let terms = read(
            "- term: lease\n  definition: An address lent.\n  explained: \
             foundations/services/dhcp.md\n- term: atomos\n  definition: The tool.\n",
        )
        .expect("it reads");
        assert_eq!(
            terms[0].explained.as_deref(),
            Some("foundations/services/dhcp.md")
        );
        assert_eq!(
            glossary(&terms),
            "\natomos\n: The tool.\n\n[lease](../foundations/services/dhcp.md)\n: An address \
             lent.\n\n"
        );
    }

    #[test]
    fn a_term_explained_by_no_page_beneath_the_sources_is_refused() {
        for page in [
            "../docs/dhcp.md",
            "/foundations/dhcp.md",
            "./foundations/dhcp.md",
            "foundations/dhcp.html",
            "foundations/dhcp",
        ] {
            assert_eq!(
                read(&format!(
                    "- term: lease\n  definition: An address lent.\n  explained: \"{page}\"\n"
                )),
                Err(Malformed::Unexplained("lease".into(), page.into())),
                "{page}"
            );
        }
    }

    #[test]
    fn vale_accepts_every_term_and_replaces_every_word_to_avoid() {
        let files = vale(&read(TERMS).expect("it reads"));
        assert_eq!(files[0].0, ACCEPTED);
        assert_eq!(
            files[0].1,
            format!("{HEADER}atomos\n[Rr]eachable from\n[Uu]plink\n")
        );
        assert!(files[1].1.starts_with(HEADER));
        assert_eq!(files[1].0, SUBSTITUTIONS);
        assert!(
            files[1]
                .1
                .ends_with("swap:\n  'WAN port': 'uplink'\n  'way out': 'uplink'\n")
        );
        let none = vale(&read("- term: a\n  definition: One.\n").expect("it reads"));
        assert!(none[1].1.ends_with("swap:\n  {}\n"));
        let odd = vale(
            &read("- term: \"it's\"\n  definition: One.\n  not: [\"isn't\"]\n").expect("reads"),
        );
        assert_eq!(odd[0].1, format!("{HEADER}[Ii]t's\n"));
        let dotted = vale(&read("- term: a.b\n  definition: One.\n").expect("reads"));
        assert_eq!(dotted[0].1, format!("{HEADER}[Aa]\\.b\n"));
        assert!(odd[1].1.contains("'isn''t': 'it''s'"));
    }

    #[test]
    fn the_manuals_own_terminology_reads() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../manual/terminology.yaml"
        ))
        .expect("manual/terminology.yaml is there");
        let terms = read(&text).expect("it reads");
        assert!(terms.len() >= 20, "the first seed: {}", terms.len());
    }

    #[test]
    fn every_term_is_a_constant_of_its_spelling_named_by_its_letters_in_capitals() {
        let terms = read(
            "- term: installation medium\n  definition: One.\n- term: atomos Setup\n  \
             definition: Two.\n  exact: true\n- term: D-Bus\n  definition: Three.\n- term: 6in4\n  \
             definition: Four.\n- term: \"caf\\u00e9 \\\"x\\\"\"\n  definition: Five.\n",
        )
        .expect("it reads");
        // Each term a macro of its literal and a constant of the macro's
        // expansion, the list of the exact ones last.
        let body = r#"
/// The term `installation medium` as a literal, for `concat!`, a help text and a
/// `#[doc]` attribute, which take no constant.
#[macro_export]
macro_rules! installation_medium {
    () => {
        "installation medium"
    };
}

/// The term `installation medium`, as `manual/terminology.yaml` defines it.
pub const INSTALLATION_MEDIUM: &str = installation_medium!();

/// The term `atomos Setup` as a literal, for `concat!`, a help text and a
/// `#[doc]` attribute, which take no constant.
#[macro_export]
macro_rules! atomos_setup {
    () => {
        "atomos Setup"
    };
}

/// The term `atomos Setup`, as `manual/terminology.yaml` defines it.
pub const ATOMOS_SETUP: &str = atomos_setup!();

/// The term `D-Bus` as a literal, for `concat!`, a help text and a
/// `#[doc]` attribute, which take no constant.
#[macro_export]
macro_rules! d_bus {
    () => {
        "D-Bus"
    };
}

/// The term `D-Bus`, as `manual/terminology.yaml` defines it.
pub const D_BUS: &str = d_bus!();

/// The term `6in4` as a literal, for `concat!`, a help text and a
/// `#[doc]` attribute, which take no constant.
#[macro_export]
macro_rules! term_6in4 {
    () => {
        "6in4"
    };
}

/// The term `6in4`, as `manual/terminology.yaml` defines it.
pub const TERM_6IN4: &str = term_6in4!();

/// The term `caf\u{e9} \`x\`` as a literal, for `concat!`, a help text and a
/// `#[doc]` attribute, which take no constant.
#[macro_export]
macro_rules! caf_x {
    () => {
        "caf\u{e9} \"x\""
    };
}

/// The term `caf\u{e9} \`x\``, as `manual/terminology.yaml` defines it.
pub const CAF_X: &str = caf_x!();

/// The terms written only as they are, even at the start of a sentence.
const EXACT: &[&str] = &[
    ATOMOS_SETUP,
];
"#;
        assert_eq!(
            constants(&terms).expect("named"),
            format!("{LIBRARY_OPENING}{body}{LIBRARY_CLOSING}")
        );
        assert_eq!(constant(" -- "), None);
        assert_eq!(constant("a  b--"), Some("A_B".to_owned()));
    }

    #[test]
    fn two_terms_of_one_constant_a_term_with_no_letter_a_backtick_or_rusts_own_name_are_refused() {
        let twice = read("- term: D-Bus\n  definition: One.\n- term: d bus\n  definition: Two.\n")
            .expect("it reads");
        assert_eq!(
            constants(&twice),
            Err(Malformed::Clash(
                "D-Bus".into(),
                "d bus".into(),
                "D_BUS".into()
            ))
        );
        let nameless = read("- term: \"--\"\n  definition: One.\n").expect("it reads");
        assert_eq!(constants(&nameless), Err(Malformed::Nameless("--".into())));
        // The library's own list is a name no term takes.
        let listed = read("- term: exact\n  definition: One.\n").expect("it reads");
        assert_eq!(
            constants(&listed),
            Err(Malformed::Clash(
                "the list of exact terms".into(),
                "exact".into(),
                "EXACT".into()
            ))
        );
        let quoted = read("- term: \"a `b`\"\n  definition: One.\n").expect("it reads");
        assert_eq!(
            constants(&quoted),
            Err(Malformed::Backticked("a `b`".into()))
        );
        // A macro of Rust's own name: a keyword, or one of the prelude's.
        for (term, small) in [("Type", "type"), ("format", "format"), ("gen", "gen")] {
            let named = read(&format!("- term: {term}\n  definition: One.\n")).expect("it reads");
            assert_eq!(
                constants(&named),
                Err(Malformed::Reserved(term.into(), small.into()))
            );
        }
    }

    #[test]
    fn the_manuals_own_terms_are_each_a_constant_of_atomos_terms() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../manual/terminology.yaml"
        ))
        .expect("manual/terminology.yaml is there");
        let terms = read(&text).expect("it reads");
        let library = constants(&terms).expect("every term named");
        for term in &terms {
            let name = constant(&term.term).expect("a name");
            assert!(
                library.contains(&format!("\npub const {name}: &str = ")),
                "{}",
                term.term
            );
        }
        assert_eq!(library.matches("\npub const ").count(), terms.len());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_text_whatever_it_holds_makes_the_reader_fail_other_than_by_saying_so(
            text in any::<String>()
        ) {
            let _ = read(&text);
        }
    }
}
