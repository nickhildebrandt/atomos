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

atomos_error::error! {
    /// Why the terminology cannot be taken.
    #[derive(Debug, PartialEq, Eq)]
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
    }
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

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{ACCEPTED, Entry, HEADER, Malformed, SUBSTITUTIONS, glossary, read, vale};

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
