// SPDX-License-Identifier: Apache-2.0

//! The reader held to the W3C's XML Conformance Test Suite: every case of
//! XML 1.0 (its fifth edition) and of Namespaces in XML 1.0 that refers
//! to no external entity -- the suite's `ENTITIES="none"` -- is read, and
//! each meets the verdict its catalogue gives it: a document the suite
//! calls not well-formed is refused; a well-formed one, valid or not, is
//! read, or refused only for what this reader refuses by design (a
//! document type's internal subset, which declares entities; a reference
//! to an entity so declared; an encoding but UTF-8, and so a document that
//! is no UTF-8; a version but 1.0). A well-formed case the suite marks as
//! no namespace's (`NAMESPACE="no"`) may be refused as well, for what
//! Namespaces in XML forbids, which this reader always holds. A case the
//! suite leaves to the processor ("error") is read either way. How many
//! cases end each way is written below, so that a change of any is seen.
//! A not well-formed case refused by design meets its verdict before the
//! reader's own rules are reached: of the release's 951, 621 are refused
//! so, and 330 for what XML or its namespaces forbid.
//!
//! The suite is the W3C's release of 2013-09-23, `xmlts20130923.tar.gz`
//! from <https://www.w3.org/XML/Test/>, SHA-256
//! `9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f`.
//! Its contributors' terms differ: the University of Edinburgh's cases
//! "may be freely redistributed provided copyright notice is retained";
//! James Clark's, Sun's, OASIS's and IBM's grant no redistribution in
//! another form than their own. So the repository keeps the Edinburgh
//! cases alone, each file's bytes as published with the notices of their
//! directories, in `tests/fixtures/xmlconf/eduni.tar.gz`, made from the
//! release's `xmlconf/` by
//! `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0
//! --format=ustar -cf - xmlconf/eduni/errata-2e xmlconf/eduni/errata-3e
//! xmlconf/eduni/errata-4e xmlconf/eduni/namespaces/xmlconf.xml
//! xmlconf/eduni/namespaces/1.0 xmlconf/eduni/namespaces/errata-1e | gzip
//! -n -9` (GNU tar 1.35, gzip 1.13), and held to that archive's SHA-256:
//! the test every gate runs. The whole release is read by a measurement,
//! run by hand on the release downloaded and held to its SHA-256.
//!
//! The cases are read from an archive by atomos's own gzip decoder and tar
//! reader, and the catalogues by this reader itself.
//!
//! Technique: specification conformance over the suite's corpus, each case
//! an example. Oracle: each case's `TYPE` in its catalogue.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use atomos_archive_decoder::{Bounds as Decoded, Decoder};
use atomos_archive_methods::Gzip;
use atomos_xml::{Bounds, Element, Error, Malformed, Refused, Spaces, Unread, read, read_declared};

/// The Edinburgh cases of the suite, as the repository keeps them.
const KEPT: &str = "tests/fixtures/xmlconf/eduni.tar.gz";

/// The SHA-256 of the archive of the Edinburgh cases.
const KEPT_DIGEST: [u8; 32] = [
    0x65, 0x1e, 0xb2, 0x7d, 0x24, 0x2e, 0xcd, 0x83, 0x26, 0xdc, 0x66, 0x01, 0xe5, 0xc8, 0x96, 0xa3,
    0x39, 0x06, 0x21, 0x3d, 0x04, 0x81, 0x76, 0x41, 0xe1, 0x9c, 0xe3, 0xab, 0x02, 0xbe, 0x46, 0x28,
];

/// The catalogues of the Edinburgh cases kept.
const KEPT_CATALOGUES: [&str; 5] = [
    "eduni/errata-2e/errata2e.xml",
    "eduni/namespaces/1.0/rmt-ns10.xml",
    "eduni/errata-3e/errata3e.xml",
    "eduni/namespaces/errata-1e/errata1e.xml",
    "eduni/errata-4e/errata4e.xml",
];

/// How the Edinburgh cases end, by the suite's type: read, refused by
/// design, refused for another reason. The four valid cases refused are
/// the fourth edition's names with a colon where Namespaces in XML allows
/// none (errata-4e's ibm04v01, ibm05v01 to ibm05v03): XML 1.0 reads them,
/// a reader of namespaces refuses them. A version 1.x is read as 1.0
/// (section 2.8), as the fifth edition's x-rmt-008b, of version 1.7, is.
const KEPT_ENDINGS: [(&str, Ending); 4] = [
    (
        "error",
        Ending {
            read: 4,
            designed: 2,
            refused: 0,
        },
    ),
    (
        "invalid",
        Ending {
            read: 38,
            designed: 10,
            refused: 0,
        },
    ),
    (
        "not-wf",
        Ending {
            read: 0,
            designed: 14,
            refused: 74,
        },
    ),
    (
        "valid",
        Ending {
            read: 22,
            designed: 306,
            refused: 4,
        },
    ),
];

/// The W3C's release's SHA-256.
const RELEASE_DIGEST: [u8; 32] = [
    0x9b, 0x61, 0xdb, 0x9f, 0x5d, 0xbf, 0xfa, 0x54, 0x5f, 0x4b, 0x8d, 0x78, 0x42, 0x21, 0x67, 0x08,
    0x3a, 0x85, 0x68, 0xc5, 0x9b, 0xd1, 0x12, 0x9f, 0x94, 0x13, 0x8f, 0x93, 0x6c, 0xf6, 0xfc, 0x1f,
];

/// The most bytes the release unpacks to: it unpacks to some 16 MiB.
const UNPACKED: u64 = 64 << 20;

/// The catalogues of XML 1.0 and of Namespaces in XML 1.0, as the suite's
/// `xmlconf.xml` includes them; the ones of XML 1.1 are left out.
const RELEASE_CATALOGUES: [&str; 16] = [
    "xmltest/xmltest.xml",
    "japanese/japanese.xml",
    "sun/sun-valid.xml",
    "sun/sun-invalid.xml",
    "sun/sun-not-wf.xml",
    "sun/sun-error.xml",
    "oasis/oasis.xml",
    "ibm/ibm_oasis_invalid.xml",
    "ibm/ibm_oasis_not-wf.xml",
    "ibm/ibm_oasis_valid.xml",
    "eduni/errata-2e/errata2e.xml",
    "eduni/namespaces/1.0/rmt-ns10.xml",
    "eduni/errata-3e/errata3e.xml",
    "eduni/namespaces/errata-1e/errata1e.xml",
    "eduni/errata-4e/errata4e.xml",
    "eduni/misc/ht-bh.xml",
];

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

/// How the cases of the whole release end, by the suite's type, in that
/// order: read, refused by design, refused for another reason. Every
/// valid case of the suite declares its elements in an internal subset,
/// and so is refused by design; the reader's own work shows in the not
/// well-formed cases it refuses for another reason than a document type's,
/// and in the invalid ones it reads. The two invalid cases refused for
/// another reason are no namespace's, and break Namespaces in XML.
///
/// These counts were measured before the reader read an internal subset
/// of element types and attribute lists and applied its attribute types:
/// they no longer say how the release ends, and are to be measured anew
/// once the release may be downloaded (roadmap M3.331).
const RELEASE_ENDINGS: [(&str, Ending); 4] = [
    (
        "error",
        Ending {
            read: 1,
            designed: 8,
            refused: 0,
        },
    ),
    (
        "invalid",
        Ending {
            read: 71,
            designed: 102,
            refused: 2,
        },
    ),
    (
        "not-wf",
        Ending {
            read: 0,
            designed: 621,
            refused: 330,
        },
    ),
    (
        "valid",
        Ending {
            read: 0,
            designed: 601,
            refused: 0,
        },
    ),
];

/// How the cases of one type ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Ending {
    /// Read.
    read: usize,
    /// Refused for what the reader refuses by design.
    designed: usize,
    /// Refused for another reason.
    refused: usize,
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
}

/// Every regular file of the archive `tarball`, held to `digest` first, by
/// its path from `xmlconf/`.
fn unpacked(tarball: &[u8], digest: [u8; 32]) -> HashMap<String, Vec<u8>> {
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
    let mut files = HashMap::new();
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

/// The catalogue at `path`, its cases read: a catalogue that is a
/// fragment of `TEST` elements, which `xmlconf.xml` includes as an
/// entity, read inside an element of its own.
fn catalogue(files: &HashMap<String, Vec<u8>>, path: &str) -> Vec<Case> {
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
            let recommendation = attribute("RECOMMENDATION");
            let applies = matches!(attribute("ENTITIES"), "" | "none")
                && (recommendation.is_empty()
                    || recommendation.starts_with("XML1.0")
                    || recommendation.starts_with("NS1.0"))
                && (attribute("VERSION").is_empty() || attribute("VERSION").contains("1.0"))
                && (attribute("EDITION").is_empty() || attribute("EDITION").contains('5'));
            if applies {
                cases.push(Case {
                    id: attribute("ID").to_owned(),
                    kind: attribute("TYPE").to_owned(),
                    path: format!("{base}/{}", attribute("URI")),
                    namespaced: attribute("NAMESPACE") != "no",
                });
            }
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

/// How the cases of `catalogues` in `files` ended, by the suite's type,
/// every case's verdict met.
fn verdicts(files: &HashMap<String, Vec<u8>>, catalogues: &[&str]) -> Vec<(&'static str, Ending)> {
    let mut endings: BTreeMap<&'static str, Ending> = ["error", "invalid", "not-wf", "valid"]
        .into_iter()
        .map(|kind| (kind, Ending::default()))
        .collect();
    let mut wrong = Vec::new();
    let cases: Vec<Case> = catalogues
        .iter()
        .flat_map(|path| catalogue(files, path))
        .collect();
    for case in &cases {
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
        let met = match (case.kind.as_str(), &ended) {
            ("not-wf", ended) => ended.is_err(),
            ("valid" | "invalid", Err(error)) if case.namespaced => designed(&error.why),
            _ => true,
        };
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
    endings.into_iter().collect()
}

#[test]
fn every_edinburgh_case_without_external_entities_meets_its_verdict() {
    let kept = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(KEPT))
        .expect("the Edinburgh cases");
    let files = unpacked(&kept, KEPT_DIGEST);
    assert_eq!(verdicts(&files, &KEPT_CATALOGUES), KEPT_ENDINGS);
}

#[test]
#[ignore = "a measurement: run it with --ignored when the W3C's xmlts20130923.tar.gz is downloaded to the file ATOMOS_XMLCONF names"]
fn every_case_of_the_w3c_release_without_external_entities_meets_its_verdict() {
    let release = std::env::var_os("ATOMOS_XMLCONF")
        .map(std::fs::read)
        .expect("ATOMOS_XMLCONF names the W3C's release")
        .expect("the W3C's release");
    let files = unpacked(&release, RELEASE_DIGEST);
    assert_eq!(verdicts(&files, &RELEASE_CATALOGUES), RELEASE_ENDINGS);
}
