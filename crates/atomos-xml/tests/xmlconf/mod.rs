// SPDX-License-Identifier: Apache-2.0

//! The W3C's XML Conformance Test Suite read and judged, shared by the
//! test of the cases the repository keeps (`conformance`) and the test of
//! the whole release (`w3c_suite`).
//!
//! Every case of every catalogue the suite's `xmlconf.xml` includes is
//! read and meets its verdict, or is set aside by the clause that lets an
//! XML 1.0 processor of atomos's kind differ, each counted:
//!
//! - a case of another edition than XML 1.0's fifth, or for an XML 1.1 or
//!   Namespaces 1.1 processor alone, judges another processor, and is
//!   counted apart ([`Totals::other`]);
//! - a document the suite calls not well-formed is refused -- or, where
//!   it refers to an external entity (`ENTITIES` other than `none`), read:
//!   a processor that does not validate need not read an external entity
//!   (XML 1.0 section 5.1), and this reader reads none, so a fault the
//!   suite put in one is never met ([`Ending::read`] of `not-wf`);
//! - a well-formed one, valid or not, is read, or refused only for what
//!   the reader refuses by design ([`designed`]): a document type's
//!   internal subset, which declares entities; a reference to an entity
//!   so declared; an encoding but UTF-8, and so a document that is no
//!   UTF-8. A document of a version 1.x is read as one of 1.0, as XML
//!   1.0's fifth edition reads it (section 2.8). A well-formed case the
//!   suite marks as no namespace's (`NAMESPACE="no"`) may be refused as
//!   well, but only for what Namespaces in XML forbids ([`namespaces`]),
//!   which this reader always holds;
//! - an invalid case may be refused besides for the one validity
//!   constraint the reader holds: the root element's type, where the
//!   document declares one (section 2.8) -- a violation of a validity
//!   constraint is an error, which a processor may report (section 1.2);
//! - a case the suite leaves to the processor (`error`) is read either way.
//!
//! The cases are read from an archive by atomos's own gzip decoder and tar
//! reader, and the catalogues by this reader itself.

use std::collections::BTreeMap;

use atomos_archive_decoder::{Bounds as Decoded, Decoder};
use atomos_archive_methods::Gzip;
use atomos_xml::{Bounds, Element, Error, Malformed, Refused, Spaces, Unread, read, read_declared};

/// The most bytes a release unpacks to: the release of 2013-09-23 unpacks
/// to some 16 MiB.
const UNPACKED: u64 = 64 << 20;

/// Room for any case and any catalogue of the suite.
const ROOMY: Bounds = Bounds {
    bytes: 1 << 20,
    depth: 64,
    elements: 1 << 16,
    attributes: 64,
    declarations: 64,
    text: 1 << 20,
    namespaces: 1 << 10,
    definitions: 1 << 16,
};

/// How the cases of one type ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Ending {
    /// Read.
    pub(crate) read: usize,
    /// Refused for what the reader refuses by design.
    pub(crate) designed: usize,
    /// Refused for another reason.
    pub(crate) refused: usize,
}

/// How every case ended, by the suite's type in the order `error`,
/// `invalid`, `not-wf`, `valid`, and how many judge another processor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Totals {
    /// The cases of XML 1.0's fifth edition and of Namespaces in XML 1.0,
    /// by type.
    pub(crate) endings: Vec<(&'static str, Ending)>,
    /// The cases of another edition, or of XML 1.1 or Namespaces 1.1
    /// alone.
    pub(crate) other: usize,
}

/// The namespaces a catalogue is read in: none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Any;

impl Spaces for Any {
    fn named(_: Option<&[u8]>) -> Self {
        Self
    }
}

/// A case of the suite.
struct Case {
    /// Its identifier.
    id: String,
    /// Its type: `valid`, `invalid`, `not-wf` or `error`.
    kind: String,
    /// Its document's path in the release, from `xmlconf/`.
    path: String,
    /// Whether it holds to Namespaces in XML too.
    namespaced: bool,
    /// Whether it refers to an external entity.
    external: bool,
    /// Whether it judges an XML 1.0 processor of the fifth edition.
    applies: bool,
}

/// Every regular file of the archive `tarball`, held to `digest` first, by
/// its path from `xmlconf/`.
pub(crate) fn unpacked(tarball: &[u8], digest: [u8; 32]) -> BTreeMap<String, Vec<u8>> {
    assert_eq!(
        atomos_cryptography::digest::content(tarball),
        digest,
        "the cases as published"
    );
    let decoded = Decoder::new(
        Gzip::default(),
        tarball,
        Decoded {
            expanded_bytes: UNPACKED,
            memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
        },
    );
    let mut reader = atomos_archive_read::tar::Reader::new(decoded);
    let mut files = BTreeMap::new();
    while let Some(member) = reader.next_member().expect("a member") {
        if member.kind != atomos_archive::tar::Kind::Regular {
            continue;
        }
        let name = String::from_utf8(member.name).expect("a name");
        let contents = reader.contents(UNPACKED).expect("its contents");
        if let Some(path) = name.strip_prefix("xmlconf/") {
            files.insert(path.to_owned(), contents);
        }
    }
    files
}

/// Whether the attribute `written` of a case -- its `EDITION`, its
/// `RECOMMENDATION`, its `VERSION` -- lets it judge an XML 1.0 processor of
/// the fifth edition.
fn of_the_fifth_edition(edition: &str, recommendation: &str, version: &str) -> bool {
    (edition.is_empty() || edition.split(' ').any(|one| one == "5"))
        && (recommendation.is_empty()
            || recommendation.starts_with("XML1.0")
            || recommendation.starts_with("NS1.0"))
        && (version.is_empty() || version.split(' ').any(|one| one == "1.0"))
}

/// The catalogue at `path`, its cases read: a catalogue that is a
/// fragment of `TEST` elements, which `xmlconf.xml` includes as an
/// entity, read inside an element of its own.
fn catalogue(files: &BTreeMap<String, Vec<u8>>, path: &str) -> Vec<Case> {
    let text = std::str::from_utf8(&files[path]).expect("a catalogue in UTF-8");
    let body = text
        .strip_prefix("<?xml")
        .and_then(|declared| declared.split_once("?>"))
        .map_or(text, |(_, body)| body);
    let wrapped = format!("<catalogue>{body}</catalogue>");
    let read: Element<Any> = read(wrapped.as_bytes(), &ROOMY)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    let base = path.rsplit_once('/').map_or("", |(base, _)| base);
    let mut cases = Vec::new();
    let mut sets = vec![&read];
    while let Some(set) = sets.pop() {
        for child in &set.children {
            if child.name != "TEST" {
                sets.push(child);
                continue;
            }
            let attribute = |name: &str| child.attribute(name).unwrap_or_default();
            cases.push(Case {
                id: attribute("ID").to_owned(),
                kind: attribute("TYPE").to_owned(),
                path: format!("{base}/{}", attribute("URI")),
                namespaced: attribute("NAMESPACE") != "no",
                external: !matches!(attribute("ENTITIES"), "" | "none"),
                applies: of_the_fifth_edition(
                    attribute("EDITION"),
                    attribute("RECOMMENDATION"),
                    attribute("VERSION"),
                ),
            });
        }
    }
    cases
}

/// What reading `document` ends in: a document that declares its type is
/// read as of that type, so that a declaration with no internal subset is
/// read.
fn reading(document: &[u8]) -> Result<Element<Any>, Error> {
    match read_declared(document, &ROOMY, "\u{0}") {
        Err(Error {
            why: Refused::Unread(Unread::Typed { found, .. }),
            ..
        }) => read_declared(document, &ROOMY, &found),
        ended => ended,
    }
}

/// Whether `why` is what the reader refuses by design: what a document
/// type declares but element types and attribute lists, a reference to an
/// entity of its own, and an encoding but UTF-8, declared or not.
fn designed(why: &Refused) -> bool {
    matches!(
        why,
        Refused::Unread(
            Unread::DocumentType
                | Unread::EntityDeclaration
                | Unread::NotationDeclaration
                | Unread::SubsetInstruction
                | Unread::ParameterEntity
                | Unread::Defaulted { .. }
                | Unread::Entity(_)
                | Unread::Encoding(_)
        ) | Refused::Malformed(Malformed::Undecodable)
    )
}

/// Whether `why` breaks a validity constraint alone: the root element's
/// type, which the reader holds where a document declares its type (XML
/// 1.0 section 2.8, the validity constraint "Root Element Type"). Such a
/// violation is an error, which a processor may report and need not
/// recover from (section 1.2), so an invalid case may be refused for it.
fn validity(why: &Refused) -> bool {
    matches!(why, Refused::Unread(Unread::Rooted { .. }))
}

/// Whether `why` is what Namespaces in XML 1.0 forbids and XML 1.0 alone
/// does not: a prefix no declaration binds, a reserved prefix or namespace,
/// an attribute twice under one expanded name, a name that is no qualified
/// name, a processing instruction's target with a colon (section 7) -- the
/// refusals of a case the suite marks as no namespace's that the reader
/// makes because it always holds Namespaces in XML.
fn namespaces(why: &Refused) -> bool {
    match why {
        Refused::Malformed(
            Malformed::Unbound(_)
            | Malformed::Reserved(_)
            | Malformed::Repeated(_)
            | Malformed::Qualified(_),
        ) => true,
        Refused::Malformed(Malformed::Target(target)) => target.contains(':'),
        _ => false,
    }
}

/// Whether a case of the suite's type `kind` -- held to Namespaces in XML
/// too where `namespaced`, referring to an external entity where
/// `external` -- meets its verdict, read (`Ok`) or refused for `why`.
pub(crate) fn meets(
    kind: &str,
    (namespaced, external): (bool, bool),
    ended: Result<(), &Refused>,
) -> bool {
    let unnamespaced = |why: &Refused| !namespaced && namespaces(why);
    match (kind, ended) {
        ("not-wf", Ok(())) => external,
        ("invalid", Err(why)) => designed(why) || validity(why) || unnamespaced(why),
        ("valid", Err(why)) => designed(why) || unnamespaced(why),
        _ => true,
    }
}

/// How the cases of `catalogues` in `files` ended, every case's verdict
/// met.
pub(crate) fn verdicts<S: AsRef<str>>(
    files: &BTreeMap<String, Vec<u8>>,
    catalogues: &[S],
) -> Totals {
    let mut endings: BTreeMap<&'static str, Ending> = ["error", "invalid", "not-wf", "valid"]
        .into_iter()
        .map(|kind| (kind, Ending::default()))
        .collect();
    let mut other = 0;
    let mut wrong = Vec::new();
    let cases: Vec<Case> = catalogues
        .iter()
        .flat_map(|path| catalogue(files, path.as_ref()))
        .collect();
    for case in &cases {
        if !case.applies {
            other += 1;
            continue;
        }
        let document = files
            .get(&case.path)
            .unwrap_or_else(|| panic!("{}: {} is in the release", case.id, case.path));
        let ended = reading(document);
        let ending = endings
            .entry(match case.kind.as_str() {
                "not-wf" => "not-wf",
                "valid" => "valid",
                "invalid" => "invalid",
                _ => "error",
            })
            .or_default();
        match &ended {
            Ok(_) => ending.read += 1,
            Err(error) if designed(&error.why) => ending.designed += 1,
            Err(_) => ending.refused += 1,
        }
        let met = meets(
            &case.kind,
            (case.namespaced, case.external),
            ended.as_ref().map(|_| ()).map_err(|error| &error.why),
        );
        if !met {
            wrong.push(format!(
                "{} ({}, {}): {}",
                case.id,
                case.kind,
                case.path,
                ended.map_or_else(|error| atomos_error::said(&error), |_| "read".to_owned())
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} cases miss their verdict:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
    Totals {
        endings: endings.into_iter().collect(),
        other,
    }
}
