// SPDX-License-Identifier: Apache-2.0

//! The glossary of the configuration language, `docs/schema/glossary.yaml`,
//! and the tables `docs/schema/rules.md` shows of it.
//!
//! The glossary is data: a row for every key word of the schema, every
//! enumerated value no catalogue owns, and every catalogue that owns values,
//! each with its source (rules.md, S-WORD-3). The rulebook's tables are
//! generated from it, so that the words are stated once (S-DOC-1):
//! `ATOMOS_BLESS=1 cargo test -p atomos-config --test glossary` writes them
//! again, and the test compares them otherwise.
//!
//! Whether every key and value of the schema has its row is the schema
//! walk's to check (roadmap M3.179); this file holds the rows to their own
//! form and the rulebook to the rows.

mod common;

use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;

use common::words::key_form;

/// The line the generated tables begin after.
const BEGIN: &str = "<!-- The glossary's tables are generated from glossary.yaml: \
                     `ATOMOS_BLESS=1 cargo test -p atomos-config --test glossary` \
                     writes them again. -->";

/// The line the generated tables end before.
const END: &str = "<!-- The end of the generated glossary. -->";

/// The whole file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Glossary {
    /// A row for every key word.
    keys: Vec<KeyRow>,
    /// A row for every enumerated value and reserved word no catalogue owns.
    values: Vec<ValueRow>,
    /// The catalogues that own values.
    catalogues: Vec<CatalogueRow>,
}

/// A key word's row.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRow {
    word: String,
    sense: String,
    form: Form,
    shape: Shape,
    #[serde(default)]
    variations: Vec<Variation>,
    source: Source,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    not: Vec<String>,
    #[serde(default)]
    departure: Option<String>,
}

/// A value's row.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueRow {
    value: String,
    sense: String,
    form: Form,
    /// The key words whose value it is.
    keys: Vec<String>,
    source: Source,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    not: Vec<String>,
    #[serde(default)]
    departure: Option<String>,
}

/// A catalogue's row.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogueRow {
    catalogue: String,
    sense: String,
    /// The key words whose values it owns.
    keys: Vec<String>,
    source: Source,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// Where a word comes from, with what its kind of source requires beside it:
/// a row's `source`, `reference` and `reason`.
struct Cited<'a> {
    source: Source,
    reference: Option<&'a str>,
    reason: Option<&'a str>,
}

impl KeyRow {
    /// Where the row's word comes from.
    fn cited(&self) -> Cited<'_> {
        Cited {
            source: self.source,
            reference: self.reference.as_deref(),
            reason: self.reason.as_deref(),
        }
    }
}

impl ValueRow {
    /// Where the row's word comes from.
    fn cited(&self) -> Cited<'_> {
        Cited {
            source: self.source,
            reference: self.reference.as_deref(),
            reason: self.reason.as_deref(),
        }
    }
}

impl CatalogueRow {
    /// Where the row's word comes from.
    fn cited(&self) -> Cited<'_> {
        Cited {
            source: self.source,
            reference: self.reference.as_deref(),
            reason: self.reason.as_deref(),
        }
    }
}

/// The kinds of source S-WORD-3 admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    English,
    Standard,
    Tool,
    Atomos,
}

/// A word's grammatical form.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Form {
    Singular,
    Plural,
    Mass,
    Adjective,
    Participle,
    Verb,
    Preposition,
    Determiner,
    Conjunction,
    Adverb,
}

/// The closed shapes of S-SHAPE-1.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Shape {
    Value,
    Reference,
    References,
    Values,
    Entries,
    Block,
    Variant,
}

/// The variations S-WORD-4 and S-WORD-6 state.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Variation {
    RelationWord,
    TestKind,
    OwnerTerm,
    ListReference,
    BothLevels,
}

impl Form {
    fn word(self) -> &'static str {
        match self {
            Self::Singular => "singular",
            Self::Plural => "plural",
            Self::Mass => "mass",
            Self::Adjective => "adjective",
            Self::Participle => "participle",
            Self::Verb => "verb",
            Self::Preposition => "preposition",
            Self::Determiner => "determiner",
            Self::Conjunction => "conjunction",
            Self::Adverb => "adverb",
        }
    }
}

impl Shape {
    fn word(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Reference => "reference",
            Self::References => "references",
            Self::Values => "values",
            Self::Entries => "entries",
            Self::Block => "block",
            Self::Variant => "variant",
        }
    }
}

/// A variation as the rulebook's table says it.
impl std::fmt::Display for Variation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::RelationWord => "a relation word",
            Self::TestKind => "a test's kind",
            Self::OwnerTerm => "its owner's term",
            Self::ListReference => "a reference named for its list",
            Self::BothLevels => "one noun at both levels",
        })
    }
}

/// The glossary as the repository holds it.
fn glossary() -> Glossary {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/glossary.yaml"),
    )
    .expect("docs/schema/glossary.yaml is there");
    atomos_yaml::read(&text).unwrap_or_else(|error| {
        panic!(
            "docs/schema/glossary.yaml, line {}: {}",
            error.location().line(),
            atomos_error::said(&error)
        )
    })
}

/// What is wrong with a glossary's rows, each said with its row; nothing
/// where every row has its form.
fn faults(glossary: &Glossary) -> Vec<String> {
    let mut found = Vec::new();
    let keys: Vec<&str> = glossary.keys.iter().map(|key| key.word.as_str()).collect();
    in_byte_order("keys", &keys, &mut found);
    in_byte_order(
        "values",
        &glossary
            .values
            .iter()
            .map(|value| value.value.as_str())
            .collect::<Vec<_>>(),
        &mut found,
    );
    in_byte_order(
        "catalogues",
        &glossary
            .catalogues
            .iter()
            .map(|catalogue| catalogue.catalogue.as_str())
            .collect::<Vec<_>>(),
        &mut found,
    );
    for key in &glossary.keys {
        if !key_form(&key.word) {
            found.push(format!("key `{}`: not a word in snake_case", key.word));
        }
        sentence(&key.word, &key.sense, &mut found);
        cited(&key.word, &key.cited(), &mut found);
        if let Some(departure) = &key.departure {
            sentence(&key.word, departure, &mut found);
        }
    }
    for value in &glossary.values {
        if !key_form(&value.value) {
            found.push(format!("value `{}`: not a word in snake_case", value.value));
        }
        sentence(&value.value, &value.sense, &mut found);
        cited(&value.value, &value.cited(), &mut found);
        keys_named(&value.value, &value.keys, &keys, &mut found);
        if let Some(departure) = &value.departure {
            sentence(&value.value, departure, &mut found);
        }
    }
    for catalogue in &glossary.catalogues {
        sentence(&catalogue.catalogue, &catalogue.sense, &mut found);
        cited(&catalogue.catalogue, &catalogue.cited(), &mut found);
        keys_named(&catalogue.catalogue, &catalogue.keys, &keys, &mut found);
    }
    found
}

/// A list's rows in byte order, each once.
fn in_byte_order(list: &str, words: &[&str], found: &mut Vec<String>) {
    for pair in words.windows(2) {
        if pair[0] >= pair[1] {
            found.push(format!(
                "{list}: `{}` follows `{}`; one row a word, in byte order",
                pair[1], pair[0]
            ));
        }
    }
}

/// One sentence: it begins with a capital or with code, and ends with a
/// full stop.
fn sentence(row: &str, text: &str, found: &mut Vec<String>) {
    let begins = text.starts_with(|first: char| first.is_ascii_uppercase() || first == '`');
    if !begins || !text.ends_with('.') || text.contains('\n') {
        found.push(format!(
            "`{row}`: `{text}` is no sentence: one line, a capital first, a full stop last"
        ));
    }
}

/// The source with what its kind requires beside it, and nothing else:
/// a reference for a standard or a tool, on one line, a reason for a word
/// of atomos's own, one sentence.
fn cited(row: &str, cited: &Cited<'_>, found: &mut Vec<String>) {
    if let Some(reason) = cited.reason {
        sentence(row, reason, found);
    }
    if cited
        .reference
        .is_some_and(|reference| reference.contains('\n'))
    {
        found.push(format!("`{row}`: its `reference` is not one line"));
    }
    let wanted = (
        matches!(cited.source, Source::Standard | Source::Tool),
        cited.source == Source::Atomos,
    );
    let written = (cited.reference.is_some(), cited.reason.is_some());
    if wanted != written {
        found.push(format!(
            "`{row}`: a source of its kind writes {}",
            match wanted {
                (true, _) => "its `reference`, and no `reason`",
                (_, true) => "its `reason`, and no `reference`",
                _ => "neither `reference` nor `reason`",
            }
        ));
    }
}

/// The key words a value's or a catalogue's row names, each a row of the
/// glossary.
fn keys_named(row: &str, named: &[String], keys: &[&str], found: &mut Vec<String>) {
    if named.is_empty() {
        found.push(format!("`{row}`: names no key whose value it is"));
    }
    for key in named {
        if keys.binary_search(&key.as_str()).is_err() {
            found.push(format!("`{row}`: `{key}` is no key of the glossary"));
        }
    }
}

/// A table's cell: its text, with a pipe escaped.
fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}

/// A list of words as a cell: each in code, joined by commas.
fn code_list(list: &[String]) -> String {
    list.iter()
        .map(|word| format!("`{word}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A source as its cell says it.
fn source(cited: &Cited<'_>) -> String {
    let reference = cited.reference.unwrap_or_default();
    let reason = cited.reason.unwrap_or_default();
    match cited.source {
        Source::English => "English".to_owned(),
        Source::Standard => format!("standard: {reference}"),
        Source::Tool => format!("tool: {reference}"),
        Source::Atomos => format!("atomos: {reason}"),
    }
}

/// A sense, with its departure after it where it has one.
fn meant(sense: &str, departure: Option<&String>) -> String {
    departure.map_or_else(
        || sense.to_owned(),
        |departure| format!("{sense} *Departs:* {departure}"),
    )
}

/// The tables the rulebook shows, in Markdown.
fn glossary_tables(glossary: &Glossary) -> String {
    let mut text = String::from(
        "### Keys\n\n| Word | Means | Form, shape | Source | Not |\n| --- | --- | --- | --- | --- |\n",
    );
    for key in &glossary.keys {
        let mut form = format!("{}; {}", key.form.word(), key.shape.word());
        for variation in &key.variations {
            let _ = write!(form, "; {variation}");
        }
        let _ = writeln!(
            text,
            "| `{}` | {} | {} | {} | {} |",
            key.word,
            cell(&meant(&key.sense, key.departure.as_ref())),
            form,
            cell(&source(&key.cited())),
            code_list(&key.not),
        );
    }
    text.push_str(
        "\n### Values\n\n| Value | Means | Of | Form | Source | Not |\n\
         | --- | --- | --- | --- | --- | --- |\n",
    );
    for value in &glossary.values {
        let _ = writeln!(
            text,
            "| `{}` | {} | {} | {} | {} | {} |",
            value.value,
            cell(&meant(&value.sense, value.departure.as_ref())),
            code_list(&value.keys),
            value.form.word(),
            cell(&source(&value.cited())),
            code_list(&value.not),
        );
    }
    text.push_str(
        "\n### Catalogues\n\n| Catalogue | Means | Owns the values of | Source |\n\
         | --- | --- | --- | --- |\n",
    );
    for catalogue in &glossary.catalogues {
        let _ = writeln!(
            text,
            "| {} | {} | {} | {} |",
            catalogue.catalogue,
            cell(&catalogue.sense),
            code_list(&catalogue.keys),
            cell(&source(&catalogue.cited())),
        );
    }
    text
}

/// Verifies: S-DOC-1, S-WORD-3. Technique: exhaustive. Oracle: approved.
///
/// The rulebook's glossary between its two marker lines is what [`tables`]
/// makes of every row of `glossary.yaml`, the one statement of the words;
/// under `ATOMOS_BLESS=1` it is written again, for its diff to be read --
/// never from rows out of their form, which would break the tables.
#[test]
fn the_rulebook_s_glossary_is_the_one_its_data_generates() {
    let glossary = glossary();
    assert_eq!(
        faults(&glossary),
        Vec::<String>::new(),
        "docs/schema/glossary.yaml: no table is written from rows out of their form"
    );
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/rules.md");
    let text = std::fs::read_to_string(&page).expect("docs/schema/rules.md is there");
    let (before, rest) = text
        .split_once(BEGIN)
        .expect("rules.md holds the line its generated glossary begins after");
    let (_, after) = rest
        .split_once(END)
        .expect("rules.md holds the line its generated glossary ends before");
    let generated = format!("\n\n{}\n", glossary_tables(&glossary));
    atomos_testkit::golden::held(&page, format!("{before}{BEGIN}{generated}{END}{after}"));
}

/// Verifies: S-WORD-3. Technique: exhaustive. Oracle: specification.
///
/// Every row of the repository's glossary has S-WORD-3's form: its source
/// with the reference or the reason its kind requires, each list in byte
/// order with a word once, every word in `snake_case`, every sense one
/// sentence, every key a value or a catalogue names a row of its own; and
/// every kind of source is reached, so that the pass cannot hold by reading
/// nothing.
#[test]
fn every_row_of_the_glossary_names_its_source_as_its_kind_requires() {
    let glossary = glossary();
    assert_eq!(faults(&glossary), Vec::<String>::new());
    for kind in [
        Source::English,
        Source::Standard,
        Source::Tool,
        Source::Atomos,
    ] {
        assert!(
            glossary.keys.iter().any(|key| key.source == kind),
            "no key of the source {kind:?}: every kind is reached"
        );
    }
}

/// A glossary of `keys`, `values` and `catalogues`, each its rows' text.
fn glossary_of(keys: &str, values: &str, catalogues: &str) -> Glossary {
    let text = format!("keys:\n{keys}values:\n{values}catalogues:\n{catalogues}");
    atomos_yaml::read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A key's row: `word`, with `rest` its lines after `form` and `shape`.
fn key_row(word: &str, rest: &str) -> String {
    format!(
        "  - word: {word}\n    sense: What it is called.\n    form: singular\n    \
         shape: value\n{rest}"
    )
}

/// A value's row: `value`, of the key `name`, with `rest` its source.
fn value_row(value: &str, rest: &str) -> String {
    format!(
        "  - value: {value}\n    sense: A single one.\n    form: determiner\n    \
         keys: [name]\n{rest}"
    )
}

/// A catalogue's row: `catalogue`, of the key `name`, with `rest` its
/// source.
fn catalogue_row(catalogue: &str, rest: &str) -> String {
    format!("  - catalogue: {catalogue}\n    sense: A country.\n    keys: [name]\n{rest}")
}

/// The source every row of the breakers below writes but where a case
/// says otherwise.
const ENGLISH: &str = "    source: english\n";

/// Asserts that the glossary of `keys`, `values` and `catalogues` is
/// refused, one of its faults beginning with `said`.
fn refuses_row(keys: &str, values: &str, catalogues: &str, said: &str) {
    let found = faults(&glossary_of(keys, values, catalogues));
    assert!(
        found.iter().any(|fault| fault.starts_with(said)),
        "{said}: {found:?}"
    );
}

/// Verifies: S-WORD-3. Technique: partition. Oracle: specification.
///
/// Each of the four kinds of source with what it requires beside it holds;
/// each kind with what it does not is refused, on a key, a value and a
/// catalogue alike, naming the row, and so is a reference or a reason over
/// two lines, which would break its table's row.
#[test]
fn a_row_without_what_its_source_requires_is_refused_with_its_word() {
    let value = value_row("one", ENGLISH);
    let catalogue = catalogue_row(
        "countries",
        "    source: standard\n    reference: ISO 3166-1\n",
    );
    let fine = [
        key_row("address", "    source: standard\n    reference: RFC 791\n"),
        key_row("journal", "    source: tool\n    reference: systemd\n"),
        key_row("name", ENGLISH),
        key_row(
            "socket",
            "    source: atomos\n    reason: Coined before the general word.\n",
        ),
    ]
    .concat();
    assert_eq!(
        faults(&glossary_of(&fine, &value, &catalogue)),
        Vec::<String>::new()
    );

    let name = key_row("name", ENGLISH);
    for (keys, said) in [
        (
            key_row("address", "    source: standard\n"),
            "`address`: a source of its kind writes its `reference`",
        ),
        (
            key_row("journal", "    source: tool\n    reason: Its own.\n"),
            "`journal`: a source of its kind writes its `reference`",
        ),
        (
            key_row("socket", "    source: atomos\n    reference: IEEE 802\n"),
            "`socket`: a source of its kind writes its `reason`",
        ),
        (
            key_row("name", "    source: english\n    reference: OED\n"),
            "`name`: a source of its kind writes neither",
        ),
        (
            key_row(
                "address",
                "    source: standard\n    reference: |\n      RFC\n      791\n",
            ),
            "`address`: its `reference` is not one line",
        ),
        (
            key_row(
                "socket",
                "    source: atomos\n    reason: |\n      Coined before\n      the general word.\n",
            ),
            "`socket`: `Coined before\nthe general word.\n` is no sentence",
        ),
    ] {
        refuses_row(&keys, &value, &catalogue, said);
    }
    refuses_row(
        &name,
        &value_row("one", "    source: atomos\n"),
        &catalogue,
        "`one`: a source of its kind writes its `reason`",
    );
    refuses_row(
        &name,
        &value,
        &catalogue_row("countries", "    source: tool\n"),
        "`countries`: a source of its kind writes its `reference`",
    );
}

/// Verifies: S-WORD-3. Technique: partition. Oracle: specification.
///
/// A list out of byte order or with a word twice, a word out of the
/// grammar, a sense or a departure that is no sentence, a value of no key,
/// and a value or a catalogue naming a key no row has: each refused, naming
/// its row.
#[test]
fn a_row_out_of_the_glossary_s_form_is_refused_with_its_word() {
    let name = key_row("name", ENGLISH);
    let value = value_row("one", ENGLISH);
    let catalogue = catalogue_row("countries", ENGLISH);
    refuses_row(
        &[name.clone(), key_row("address", ENGLISH)].concat(),
        &value,
        &catalogue,
        "keys: `address` follows `name`",
    );
    refuses_row(
        &[name.clone(), name.clone()].concat(),
        &value,
        &catalogue,
        "keys: `name` follows `name`",
    );
    refuses_row(
        &name,
        &[value.clone(), value_row("many", ENGLISH)].concat(),
        &catalogue,
        "values: `many` follows `one`",
    );
    refuses_row(
        &name,
        &value,
        &[catalogue_row("rights", ENGLISH), catalogue.clone()].concat(),
        "catalogues: `countries` follows `rights`",
    );
    refuses_row(
        &key_row("Name", ENGLISH),
        &value,
        &catalogue,
        "key `Name`: not a word in snake_case",
    );
    refuses_row(
        &name,
        &value_row("One", ENGLISH),
        &catalogue,
        "value `One`: not a word in snake_case",
    );
    refuses_row(
        &name.replace("What it is called.", "what it is called"),
        &value,
        &catalogue,
        "`name`: `what it is called` is no sentence",
    );
    refuses_row(
        &key_row("name", "    source: english\n    departure: no sentence\n"),
        &value,
        &catalogue,
        "`name`: `no sentence` is no sentence",
    );
    refuses_row(
        &name,
        &value.replace("keys: [name]", "keys: []"),
        &catalogue,
        "`one`: names no key whose value it is",
    );
    let other = key_row("word", ENGLISH);
    refuses_row(
        &other,
        &value,
        &catalogue,
        "`one`: `name` is no key of the glossary",
    );
    refuses_row(
        &other,
        &value,
        &catalogue,
        "`countries`: `name` is no key of the glossary",
    );
}

/// Verifies: S-WORD-3. Technique: partition. Oracle: specification.
///
/// What a row may write is closed: a field no row has is refused at its
/// line, naming it, and a source, a form and a shape outside their closed
/// sets are refused at theirs, naming the words the set has -- the reader
/// refusing them as every file of the language refuses an unknown key.
#[test]
fn a_row_outside_the_glossary_s_closed_sets_is_refused_at_its_line() {
    let read = |form: &str, shape: &str, rest: &str| {
        let text = format!(
            "keys:\n  - word: name\n    sense: What it is called.\n    form: {form}\n    \
             shape: {shape}\n{rest}values: []\ncatalogues: []\n"
        );
        atomos_yaml::read::<Glossary>(&text).expect_err("refused")
    };

    let error = read(
        "singular",
        "value",
        "    source: english\n    default: none\n",
    );
    assert_eq!(error.location().line(), 7, "{}", atomos_error::said(&error));
    assert!(
        matches!(error.kind(), atomos_yaml::Kind::UnknownField { field, .. } if field.as_str() == "default"),
        "{}",
        atomos_error::said(&error)
    );

    for (error, line, among) in [
        (
            read("singular", "value", "    source: wikipedia\n"),
            6,
            "atomos",
        ),
        (
            read("noun", "value", "    source: english\n"),
            4,
            "singular",
        ),
        (
            read("singular", "map", "    source: english\n"),
            5,
            "entries",
        ),
    ] {
        assert_eq!(
            error.location().line(),
            line,
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            matches!(
                error.kind(),
                atomos_yaml::Kind::UnknownVariant { expected, .. } if expected.contains(&among)
            ),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// A term of the manual's terminology, as far as the glossary is concerned.
#[derive(Debug, Deserialize)]
struct Term {
    term: String,
    /// How the configuration writes it, where that is not the term.
    #[serde(default)]
    code: Option<String>,
}

/// The terms whose `code` is no key word of `glossary`, each said with its
/// term.
fn unknown_codes(terms: &[Term], glossary: &Glossary) -> Vec<String> {
    terms
        .iter()
        .filter_map(|term| {
            let code = term.code.as_deref()?;
            glossary
                .keys
                .binary_search_by(|key| key.word.as_str().cmp(code))
                .is_err()
                .then(|| format!("{}: `{code}`", term.term))
        })
        .collect()
}

/// Verifies: S-DOC-3. Technique: exhaustive. Oracle: specification.
///
/// The manual's terminology and the glossary are one vocabulary: every
/// term the manual says the configuration writes (`code`) is a key word of
/// the glossary, and at least one term says so, so that the pass cannot
/// hold by reading nothing; a term naming a word the glossary lacks is
/// refused with its term.
#[test]
fn every_word_the_manual_s_terms_write_is_a_word_of_the_glossary() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../manual/terminology.yaml"),
    )
    .expect("manual/terminology.yaml is there");
    let terms: Vec<Term> =
        atomos_yaml::read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let glossary = glossary();
    assert!(terms.iter().any(|term| term.code.is_some()));
    assert_eq!(unknown_codes(&terms, &glossary), Vec::<String>::new());

    let stray = [Term {
        term: "way out".to_owned(),
        code: Some("way_outward".to_owned()),
    }];
    assert_eq!(unknown_codes(&stray, &glossary), ["way out: `way_outward`"]);
}

/// Each key word of the schema registry -- a removed key's none, which
/// names nothing there is -- with the helps of the fields that write it,
/// one for each field however many paths reach it.
fn registry_words() -> std::collections::BTreeMap<&'static str, Vec<String>> {
    use atomos_config::schema::registry::{Kind, registry};
    let mut words: std::collections::BTreeMap<&str, Vec<(&str, String)>> =
        std::collections::BTreeMap::new();
    for block in registry().blocks() {
        for field in block
            .fields
            .iter()
            .filter(|field| field.kind != Kind::Removed)
        {
            words
                .entry(field.key)
                .or_default()
                .push((block.name, field.said()));
        }
    }
    words
        .into_iter()
        .map(|(word, fields)| (word, fields.into_iter().map(|(_, help)| help).collect()))
        .collect()
}

/// The keys the settings file writes -- a file a person writes that the
/// schema registry does not describe -- as its own writer writes settings
/// with every part given (`atomos_settings::Settings::written`): a word the
/// registry's one field and the settings file both write is a word of
/// several paths, whose sense is the word's. The settings are named field
/// by field, so that a part the settings gain is a part this names.
fn settings_keys() -> std::collections::BTreeSet<String> {
    use atomos_settings::{Bond, Mode, Pool, Settings, Wiring};
    let every = Settings {
        hostname: Some("host".to_owned()),
        bonds: vec![Bond {
            name: "bond0".to_owned(),
            mode: Mode::ActiveBackup,
            sockets: vec![
                "02:00:00:00:00:01".to_owned(),
                "02:00:00:00:00:02".to_owned(),
            ],
        }],
        networks: vec![Wiring {
            network: "lan".to_owned(),
            socket: "bond0".to_owned(),
            tagged: true,
        }],
        pools: vec![Pool {
            pool: "data".to_owned(),
            disks: vec!["SERIAL1".to_owned()],
            adopt: true,
        }],
        layout: Some("0".to_owned()),
    };
    every
        .written()
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let (key, _) = line.trim_start().trim_start_matches("- ").split_once(':')?;
            (!key.is_empty()
                && key
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '_'))
            .then(|| key.to_owned())
        })
        .collect()
}

/// `text` as a YAML scalar on one line: plain where YAML reads it back as
/// the same text, in double quotes otherwise.
fn scalar(text: &str) -> String {
    let plain = !text.is_empty()
        && !text.starts_with(|first: char| "`'\"[]{}>|*&!%@,?-:#".contains(first))
        && !text.contains(": ")
        && !text.contains(" #")
        && !text.ends_with(':');
    if plain {
        text.to_owned()
    } else {
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// The glossary's text `text` with the sense of each key word of `senses`
/// written as given: the `sense:` line of the word's row replaced.
fn with_senses(text: &str, senses: &std::collections::BTreeMap<&str, String>) -> String {
    let mut out = String::new();
    let mut word: Option<&str> = None;
    let mut in_keys = false;
    for line in text.split_inclusive('\n') {
        if !line.starts_with(' ') && !line.starts_with('#') && !line.trim().is_empty() {
            in_keys = line.starts_with("keys:");
        }
        if let Some(row) = line.strip_prefix("  - word: ") {
            word = in_keys
                .then(|| row.trim().trim_matches('"'))
                .and_then(|found| senses.keys().find(|known| **known == found).copied());
        } else if line.starts_with("    sense: ")
            && let Some(sense) = word.and_then(|word| senses.get(word))
        {
            let _ = writeln!(out, "    sense: {}", scalar(sense));
            continue;
        }
        out.push_str(line);
    }
    out
}

/// Verifies: S-WORD-3, S-DOC-1. Technique: exhaustive. Oracle: approved.
///
/// Each field is described once, by the schema registry (decision 0320 as
/// amended on 2027-01-01): a key word only one field writes has its
/// glossary sense generated from that field's help, held here and written
/// again with `ATOMOS_BLESS=1`, so that a sense edited by hand fails; a
/// word several fields write has a row of its own, whose sense is the
/// word's, and a help on each of its fields, which names what the field
/// adds. A removed key names nothing there is, and has no row.
#[test]
fn a_key_word_s_sense_is_its_one_field_s_help_and_every_key_word_has_a_row() {
    let words = registry_words();
    let glossary = glossary();
    let rows: Vec<&str> = glossary.keys.iter().map(|key| key.word.as_str()).collect();
    let rowless: Vec<&str> = words
        .keys()
        .filter(|word| !rows.contains(word))
        .copied()
        .collect();
    assert_eq!(rowless, Vec::<&str>::new(), "a key word with no row");
    for (word, helps) in &words {
        assert!(
            helps.iter().all(|help| !help.is_empty()),
            "{word}: a field without its help"
        );
    }
    let settings = settings_keys();
    let senses: std::collections::BTreeMap<&str, String> = words
        .iter()
        .filter(|(word, helps)| helps.len() == 1 && !settings.contains(**word))
        .map(|(word, helps)| (*word, helps[0].clone()))
        .collect();
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/glossary.yaml");
    let text = std::fs::read_to_string(&page).expect("docs/schema/glossary.yaml is there");
    atomos_testkit::golden::held(&page, with_senses(&text, &senses));
}

/// Verifies: S-WORD-3. Technique: partition. Oracle: specification.
///
/// The breakers of the check above and its passers: a sense written by hand
/// in a word's row is replaced by its field's help, quoted where YAML would
/// read it otherwise, a value's row of the same word and another word's row
/// are not, and a text YAML reads as itself stays plain.
#[test]
fn a_sense_written_by_hand_is_replaced_by_its_field_s_help() {
    let senses = std::collections::BTreeMap::from([("port", "The port: `22`.".to_owned())]);
    let text = "keys:\n  - word: port\n    sense: A port, by hand.\n    form: singular\n  - \
                word: path\n    sense: A path.\nvalues:\n  - word: port\n    sense: A value.\n";
    assert_eq!(
        with_senses(text, &senses),
        "keys:\n  - word: port\n    sense: \"The port: `22`.\"\n    form: singular\n  - word: \
         path\n    sense: A path.\nvalues:\n  - word: port\n    sense: A value.\n"
    );
    for written in ["disks", "socket", "adopt"] {
        assert!(settings_keys().contains(written), "{written}");
    }
    assert_eq!(scalar("A port, by hand."), "A port, by hand.");
    assert_eq!(scalar("`22`, a port."), "\"`22`, a port.\"");
    assert_eq!(
        scalar("Say \"no\" \\ yes: so."),
        "\"Say \\\"no\\\" \\\\ yes: so.\""
    );
}
