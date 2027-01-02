// SPDX-License-Identifier: Apache-2.0

//! The IANA Language Subtag Registry the crate pins in
//! `data/language-subtag-registry`, and the one predicate of a language
//! tag held to it: the file is the one fetched, by its File-Date and its
//! SHA-256 as `data/sources.tsv` records them; `src/subtags.rs` is what
//! the file makes, generated here (`cargo xtask build golden --package
//! atomos-doc-model --test subtags`); and every record of the registry a
//! tag of the form `language[-Script][-REGION]` can hold is taken or
//! refused as the record's own fields say -- a current subtag taken, a
//! deprecated one refused naming its `Preferred-Value`, a tag of another
//! form refused by its form (REQ-DOCUMENT-22, REQ-DOCUMENT-26).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_doc_model::{NotALanguage, SubtagKind, language_tag};

/// The crate's directory.
fn crate_directory() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The registry as the tree holds it.
fn registry_text() -> String {
    std::fs::read_to_string(crate_directory().join("data/language-subtag-registry"))
        .expect("the registry")
}

/// A record of the registry: its fields by name, each field's values in
/// the order written, a continued line joined to its value by a space
/// (RFC 5646 section 3.1.1).
type Record = BTreeMap<String, Vec<String>>;

/// The registry's records after its first, which holds its File-Date.
fn records(text: &str) -> Vec<Record> {
    text.split("\n%%\n")
        .skip(1)
        .map(|record| {
            let mut fields = Record::new();
            let mut last: Option<String> = None;
            for line in record.lines() {
                if let Some(continued) = line.strip_prefix(' ') {
                    let name = last.clone().expect("a continued field follows a field");
                    let value = fields
                        .get_mut(&name)
                        .and_then(|values| values.last_mut())
                        .expect("the field continued");
                    value.push(' ');
                    value.push_str(continued.trim());
                } else {
                    let (name, value) = line.split_once(':').expect("a field's name and value");
                    fields
                        .entry(name.to_owned())
                        .or_default()
                        .push(value.trim().to_owned());
                    last = Some(name.to_owned());
                }
            }
            fields
        })
        .collect()
}

/// A record's one value of `field`, where it has one.
fn field<'a>(record: &'a Record, name: &str) -> Option<&'a str> {
    record
        .get(name)
        .and_then(|values| values.first())
        .map(String::as_str)
}

/// The subtags a record names: its subtag, or every subtag of its range
/// (`qaa..qtz`), which the registry registers each (section 3.1.4).
fn named(subtag: &str) -> Vec<String> {
    let Some((first, last)) = subtag.split_once("..") else {
        return vec![subtag.to_owned()];
    };
    let mut every = vec![first.to_owned()];
    let mut now = first.as_bytes().to_vec();
    while now != last.as_bytes() {
        let mut at = now.len() - 1;
        loop {
            let (z, a) = if now[at].is_ascii_uppercase() {
                (b'Z', b'A')
            } else {
                (b'z', b'a')
            };
            if now[at] == z {
                now[at] = a;
                at -= 1;
            } else {
                now[at] += 1;
                break;
            }
        }
        every.push(String::from_utf8(now.clone()).expect("letters"));
    }
    every
}

/// The table of the registry's `text`, as `src/subtags.rs` holds it.
fn table(text: &str) -> String {
    let date = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("File-Date: "))
        .expect("the registry's File-Date");
    let mut registered: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut deprecated: BTreeMap<&str, Vec<(String, String)>> = BTreeMap::new();
    for record in records(text) {
        let kind = field(&record, "Type").expect("a record's type");
        let Some(key) = (match kind {
            "language" | "script" | "region" => field(&record, "Subtag"),
            "grandfathered" | "redundant" => field(&record, "Tag"),
            _ => None,
        }) else {
            continue;
        };
        let place = match kind {
            "language" => "language",
            "script" => "script",
            "region" => "region",
            _ => "tag",
        };
        if place != "tag" {
            registered.entry(place).or_default().extend(named(key));
        }
        if field(&record, "Deprecated").is_some() {
            let preferred = field(&record, "Preferred-Value").unwrap_or_default();
            deprecated
                .entry(place)
                .or_default()
                .push((key.to_owned(), preferred.to_owned()));
        }
    }
    let mut table = format!(
        "// SPDX-License-Identifier: Apache-2.0\n\
         // @generated by `cargo xtask build golden --package atomos-doc-model\n\
         // --test subtags` from data/language-subtag-registry (tests/subtags.rs):\n\
         // never edited by hand.\n\
         \n\
         //! The subtags of the IANA Language Subtag Registry of File-Date\n\
         //! {date}, as the one predicate of a language tag reads them\n\
         //! ([`crate::language`]): every language, script and region subtag it\n\
         //! registers, a range's each, and every subtag and tag it deprecates\n\
         //! with the value it names in its place.\n\
         \n\
         /// The registry's File-Date.\n\
         pub(crate) const FILE_DATE: &str = \"{date}\";\n"
    );
    for (place, name, width, says) in [
        (
            "language",
            "LANGUAGES",
            3,
            "in small letters, one of two letters padded with a space",
        ),
        ("script", "SCRIPTS", 4, "a capital and three small letters"),
        (
            "region",
            "REGIONS",
            3,
            "in capitals or digits, one of two letters padded with a space",
        ),
    ] {
        let mut subtags: Vec<String> = registered[place]
            .iter()
            .map(|subtag| format!("{subtag:<width$}"))
            .collect();
        subtags.sort();
        let _infallible = write!(
            table,
            "\n/// Every {place} subtag the registry holds, {} of {width} bytes each:\n\
             /// {says}, in the order of their bytes.\n\
             pub(crate) const {name}: &str = concat!(\n",
            subtags.len(),
        );
        for line in subtags.chunks(88 / width) {
            let _infallible = writeln!(table, "    \"{}\",", line.concat());
        }
        table.push_str(");\n");
    }
    for (place, name) in [
        ("language", "DEPRECATED_LANGUAGES"),
        ("script", "DEPRECATED_SCRIPTS"),
        ("region", "DEPRECATED_REGIONS"),
        ("tag", "DEPRECATED_TAGS"),
    ] {
        let mut entries = deprecated.remove(place).unwrap_or_default();
        entries.sort();
        let _infallible = write!(
            table,
            "\n/// Every {place} the registry deprecates, with its `Preferred-Value`, or\n\
             /// nothing where it names none, in the order of their bytes.\n\
             pub(crate) const {name}: &[(&str, &str)] = &["
        );
        if !entries.is_empty() {
            table.push('\n');
        }
        for (key, preferred) in entries {
            let _infallible = writeln!(table, "    ({key:?}, {preferred:?}),");
        }
        table.push_str("];\n");
    }
    table
}

/// The place of `src/subtags.rs`.
fn generated() -> PathBuf {
    crate_directory().join("src/subtags.rs")
}

/// Verifies: REQ-DOCUMENT-26. Technique: reference (the file's SHA-256
/// and File-Date as the fetch recorded them). Oracle: the record in
/// `data/sources.tsv`, of the registry IANA published.
#[test]
fn the_registry_is_the_file_fetched_by_its_date_and_digest() {
    let record = std::fs::read_to_string(crate_directory().join("data/sources.tsv"))
        .expect("the record of the source");
    let rows: Vec<Vec<&str>> = record
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect();
    let [row] = rows.as_slice() else {
        panic!("one source: {rows:?}");
    };
    let [file, place, date, digest] = row.as_slice() else {
        panic!("a file, its place, its date and its digest: {row:?}");
    };
    assert_eq!(*file, "language-subtag-registry");
    assert_eq!(
        *place,
        "https://www.iana.org/assignments/language-subtag-registry/language-subtag-registry"
    );
    let bytes = std::fs::read(crate_directory().join("data").join(file)).expect("the registry");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
        *digest
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert_eq!(
        text.lines().next(),
        Some(format!("File-Date: {date}").as_str())
    );
}

/// Verifies: REQ-DOCUMENT-26. Technique: reference (the table generated
/// again from the file, byte for byte). Oracle: the registry's records,
/// read by this test's own reader of its format (RFC 5646 section 3.1).
#[test]
fn the_table_is_what_the_registry_makes() {
    atomos_testkit::golden::held(generated(), table(&registry_text()));
}

/// A tag made of `subtag` of `kind`: the subtag alone for a language,
/// after `und` (Undetermined) for a script or a region.
fn tag_of(kind: &str, subtag: &str) -> String {
    if kind == "language" {
        subtag.to_owned()
    } else {
        format!("und-{subtag}")
    }
}

/// Verifies: REQ-DOCUMENT-22, REQ-DOCUMENT-26. Technique: exhaustive
/// (every language, script and region record, every tag of a range, every
/// grandfathered and redundant tag). Oracle: the registry's own fields --
/// `Type`, `Deprecated` and `Preferred-Value` (RFC 5646 sections 2.2.9,
/// 3.1 and 4.5).
#[test]
fn every_record_of_the_registry_is_taken_or_refused_as_its_fields_say() {
    let mut judged = 0;
    for record in records(&registry_text()) {
        let kind = field(&record, "Type").expect("a type");
        let deprecated = field(&record, "Deprecated").is_some();
        let preferred = field(&record, "Preferred-Value");
        match kind {
            "language" | "script" | "region" => {
                for subtag in named(field(&record, "Subtag").expect("a subtag")) {
                    let tag = tag_of(kind, &subtag);
                    let judgement = language_tag(&tag);
                    if deprecated {
                        assert_eq!(
                            judgement,
                            Err(NotALanguage::Deprecated {
                                deprecated: subtag.clone(),
                                preferred: preferred.map(|value| tag_of(kind, value)),
                            }),
                            "{tag}"
                        );
                    } else {
                        assert_eq!(judgement, Ok(()), "{tag}");
                    }
                    judged += 1;
                }
            }
            "grandfathered" | "redundant" => {
                let tag = field(&record, "Tag").expect("a tag");
                match language_tag(tag) {
                    Err(NotALanguage::Form) => {}
                    Err(NotALanguage::Deprecated {
                        deprecated: refused,
                        preferred: written,
                    }) if deprecated && refused == tag => {
                        assert_eq!(written.as_deref(), preferred, "{tag}");
                    }
                    judgement => assert!(!deprecated && judgement.is_ok(), "{tag}: {judgement:?}"),
                }
                judged += 1;
            }
            _ => {}
        }
    }
    assert!(judged > 9_000, "{judged} records judged");
}

/// Verifies: REQ-DOCUMENT-22. Technique: partition (a tag the registry
/// takes, in its case and in another; a subtag it lacks of each kind; a
/// deprecated subtag among others and a deprecated whole tag; each form
/// refused). Oracle: RFC 5646 sections 2.1.1, 2.2.9 and 4.5, and the
/// registry's records of the subtags named.
#[test]
fn a_tag_is_read_without_case_and_taken_only_in_its_own() {
    for tag in [
        "en",
        "de-DE",
        "sr-Latn-RS",
        "es-419",
        "zh-Hans",
        "qaa",
        "und-Qabx-XZ",
    ] {
        assert_eq!(language_tag(tag), Ok(()), "{tag}");
    }
    for (tag, canonical) in [
        ("EN", "en"),
        ("en-de", "en-DE"),
        ("sr-LATN", "sr-Latn"),
        ("SR-lATN-rs", "sr-Latn-RS"),
    ] {
        assert_eq!(
            language_tag(tag),
            Err(NotALanguage::Case {
                canonical: canonical.to_owned()
            }),
            "{tag}"
        );
    }
    for (tag, kind, subtag) in [
        ("xx", SubtagKind::Language, "xx"),
        ("QQ-Abcd-DE", SubtagKind::Language, "qq"),
        ("de-Abcd-DE", SubtagKind::Script, "Abcd"),
        ("de-Latn-YY", SubtagKind::Region, "YY"),
        ("de-999", SubtagKind::Region, "999"),
    ] {
        assert_eq!(
            language_tag(tag),
            Err(NotALanguage::Unregistered {
                kind,
                subtag: subtag.to_owned()
            }),
            "{tag}"
        );
    }
    for (tag, deprecated, preferred) in [
        ("iw", "iw", Some("he")),
        ("in-ID", "in", Some("id-ID")),
        ("IW-hebr-il", "iw", Some("he-Hebr-IL")),
        ("mo", "mo", Some("ro")),
        ("de-DD", "DD", Some("de-DE")),
        ("iw-DD", "iw", Some("he-DE")),
        ("sr-Latn-CS", "CS", None),
        ("iw-YU", "iw", None),
        ("sgn-BR", "sgn-BR", Some("bzs")),
    ] {
        assert_eq!(
            language_tag(tag),
            Err(NotALanguage::Deprecated {
                deprecated: deprecated.to_owned(),
                preferred: preferred.map(str::to_owned)
            }),
            "{tag}"
        );
    }
    for tag in [
        "",
        "e",
        "english",
        "de_DE",
        "de-DE-1996",
        "zh-min-nan",
        "en-",
        "-en",
        "de-Latn-DE-x",
        "de-12",
        "de-DEU",
        "en-Lat",
        "i-klingon",
        "x-private",
    ] {
        assert_eq!(language_tag(tag), Err(NotALanguage::Form), "{tag}");
    }
}

/// Verifies: REQ-DOCUMENT-22. Technique: partition (each refusal). Oracle:
/// the words each refusal is to say, the tag to write among them.
#[test]
fn each_refusal_says_why_and_what_to_write() {
    let said = |tag: &str| language_tag(tag).expect_err(tag).to_string();
    assert_eq!(
        said("EN"),
        "not in the canonical case, which RFC 5646 section 2.1.1 writes a language tag in, the \
         language in small letters, a script with a capital first, a region in capitals: write `en`"
    );
    assert_eq!(
        said("xx"),
        "`xx` is no language subtag of the IANA Language Subtag Registry (File-Date 2026-12-29)"
    );
    assert_eq!(
        said("iw"),
        "`iw` is deprecated by the IANA Language Subtag Registry (File-Date 2026-12-29): write `he`"
    );
    assert_eq!(
        said("sr-CS"),
        "`CS` is deprecated by the IANA Language Subtag Registry (File-Date 2026-12-29), which \
         names nothing in its place"
    );
    assert_eq!(
        said("de_DE"),
        "not a language tag of RFC 5646's form language[-Script][-REGION]: a language of two or \
         three letters, then where it says more a script of four letters, then a region of two \
         letters or three digits"
    );
    assert_eq!(SubtagKind::Script.to_string(), "script");
    assert_eq!(SubtagKind::Region.to_string(), "region");
}
