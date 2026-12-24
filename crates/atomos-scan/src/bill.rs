// SPDX-License-Identifier: Apache-2.0

//! A bill of materials, as CycloneDX writes one (decision 0046): what a scan
//! reads an image's packages from.
//!
//! What `atomos build` writes beside every image, `<image>.cdx.json`: the
//! image itself as the document's subject, and every package in it as a
//! component with its package URL -- and, as the component's pedigree, the
//! source package it was built from and those it was built using, which is
//! what a vulnerability is filed against -- and every program atomos laid,
//! with the crates it is built from within it (roadmap M4.102). A
//! component within another is read as one of the document's own, after
//! the one it is in: what a program is built from is in the image as much
//! as the program. A component scoped `excluded` is not -- CycloneDX's word
//! for one no part of what runs, a crate only a procedural macro brings
//! in -- and is passed over. So is the document's `formulation`: what the
//! image was formed with and does not hold, the package tooling taken out
//! (decision 0064). Only what a scan needs is read, and the rest of the
//! document passed over, as a tolerant reader does: a later CycloneDX, or a
//! bill another tool wrote, still reads.

use atomos_engine::sbom::{CRATES, PART, RELATION, UNKNOWN};
use serde::Deserialize;

use crate::purl::{self, Purl};

/// What a bill of materials says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bill {
    /// What the document describes: the image, by its name and SHA-256,
    /// where it names one.
    pub subject: Option<Subject>,
    /// Every component, each one within another after it, in the
    /// document's order: none scoped `excluded`.
    pub components: Vec<Component>,
}

/// What a bill of materials describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// Its name: the configuration's, for an image of atomos's.
    pub name: String,
    /// Its SHA-256, where the document names one.
    pub sha256: Option<String>,
}

/// One component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Its name.
    pub name: String,
    /// Its version, where the document names one.
    pub version: Option<String>,
    /// Its package URL, where it has one: a file the build wrote has none.
    pub purl: Option<Purl>,
    /// The part of the image it is in, where that is not the root
    /// filesystem: `initramfs`.
    pub part: Option<String>,
    /// The packages it was made from.
    pub ancestors: Vec<Ancestor>,
    /// Where the source it was built from is, where the bill names it
    /// (CycloneDX's external reference `source-distribution`): what a
    /// package atomos built is built from (Q-084).
    pub source_distribution: Option<String>,
    /// Whether the bill says the crates it is built from are not known: a
    /// program atomos laid that was handed with no list of them, whose
    /// code no component within it names.
    pub crates_unknown: bool,
    /// The component of the document's own it is within, by its name,
    /// where it is within one, however deep: the program atomos laid a
    /// crate is built into.
    pub within: Option<String>,
}

/// A package a component was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    /// It, by its package URL.
    pub purl: Purl,
    /// How the component came from it.
    pub relation: Relation,
}

/// How a package came from an ancestor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Relation {
    /// It was built from it: its source package.
    Source,
    /// It carries its code, built in (`Built-Using`).
    BuiltUsing,
    /// It carries its code, linked statically (`Static-Built-Using`): a Go
    /// or Rust program's standard library and crates.
    StaticBuiltUsing,
}

impl Relation {
    /// The word the bill writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::BuiltUsing => "built-using",
            Self::StaticBuiltUsing => "static-built-using",
        }
    }
}

/// Why a document is no bill of materials a scan reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no JSON, or no CycloneDX's shape.
    #[error("it is no CycloneDX document: {why}")]
    Unread {
        /// What the reader said.
        why: String,
    },
    /// Its `bomFormat` is not CycloneDX.
    #[error("its bomFormat is `{0}`, not CycloneDX")]
    Format(String),
    /// A component's or an ancestor's package URL does not read.
    #[error("the package URL of `{component}`")]
    Purl {
        /// The component, by its name.
        component: String,
        /// Why it does not read.
        #[source]
        error: purl::Error,
    },
    /// An ancestor that says no relation atomos knows.
    #[error(
        "an ancestor of `{component}` says no relation of source, built-using or \
         static-built-using"
    )]
    Relation {
        /// The component, by its name.
        component: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    bom_format: String,
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    components: Vec<Written>,
}

#[derive(Default, Deserialize)]
struct Metadata {
    component: Option<Written>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Written {
    name: String,
    version: Option<String>,
    purl: Option<String>,
    #[serde(default)]
    hashes: Vec<Hash>,
    #[serde(default)]
    properties: Vec<Property>,
    pedigree: Option<Pedigree>,
    #[serde(default)]
    external_references: Vec<Reference>,
    scope: Option<String>,
    #[serde(default)]
    components: Vec<Written>,
}

#[derive(Deserialize)]
struct Reference {
    #[serde(rename = "type")]
    kind: String,
    url: String,
}

#[derive(Deserialize)]
struct Hash {
    alg: String,
    content: String,
}

#[derive(Deserialize)]
struct Property {
    name: String,
    value: Option<String>,
}

#[derive(Deserialize)]
struct Pedigree {
    #[serde(default)]
    ancestors: Vec<Written>,
}

impl Written {
    /// The value of its property `name`, where it has it.
    fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|property| property.name == name)
            .and_then(|property| property.value.as_deref())
    }

    /// Its package URL, read, where it has one.
    fn purl(&self) -> Result<Option<Purl>, Error> {
        self.purl
            .as_deref()
            .map(|text| {
                purl::read(text).map_err(|error| Error::Purl {
                    component: self.name.clone(),
                    error,
                })
            })
            .transpose()
    }
}

/// `written` and every component within it, in the document's order, onto
/// `components`; none of those scoped `excluded`, which are no part of what
/// runs.
///
/// # Errors
///
/// [`Error`], for a package URL or an ancestor that does not read.
fn read_into(
    written: Written,
    within: Option<&str>,
    components: &mut Vec<Component>,
) -> Result<(), Error> {
    if written.scope.as_deref() == Some("excluded") {
        return Ok(());
    }
    let ancestors = written
        .pedigree
        .iter()
        .flat_map(|pedigree| &pedigree.ancestors)
        .map(|ancestor| {
            let relation = match ancestor.property(RELATION) {
                Some("source") => Relation::Source,
                Some("built-using") => Relation::BuiltUsing,
                Some("static-built-using") => Relation::StaticBuiltUsing,
                _ => {
                    return Err(Error::Relation {
                        component: written.name.clone(),
                    });
                }
            };
            let purl = ancestor.purl()?.ok_or_else(|| Error::Purl {
                component: written.name.clone(),
                error: purl::Error::Scheme,
            })?;
            Ok(Ancestor { purl, relation })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    // What within it is within: the component of the document's own.
    let outermost = within.map_or_else(|| written.name.clone(), str::to_owned);
    components.push(Component {
        purl: written.purl()?,
        part: written.property(PART).map(str::to_owned),
        crates_unknown: written.property(CRATES) == Some(UNKNOWN),
        ancestors,
        source_distribution: written
            .external_references
            .iter()
            .find(|reference| reference.kind == "source-distribution")
            .map(|reference| reference.url.clone()),
        within: within.map(str::to_owned),
        name: written.name,
        version: written.version,
    });
    for inner in written.components {
        read_into(inner, Some(&outermost), components)?;
    }
    Ok(())
}

/// The bill of materials `input` holds.
///
/// # Errors
///
/// [`Error`], for a document that is no CycloneDX, or whose package URLs or
/// ancestors do not read.
pub fn read(input: &[u8]) -> Result<Bill, Error> {
    let document: Document = serde_json::from_slice(input).map_err(|error| Error::Unread {
        why: atomos_error::said(&error),
    })?;
    if document.bom_format != "CycloneDX" {
        return Err(Error::Format(document.bom_format));
    }
    let subject = document.metadata.component.map(|subject| Subject {
        sha256: subject
            .hashes
            .iter()
            .find(|hash| hash.alg == "SHA-256")
            .map(|hash| hash.content.clone()),
        name: subject.name,
    });
    let mut components = Vec::new();
    for written in document.components {
        read_into(written, None, &mut components)?;
    }
    Ok(Bill {
        subject,
        components,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, Relation, read};

    /// A bill as `atomos build` writes one, in short: the image, a file, a
    /// package of the root and one of the initramfs.
    const BILL: &str = r#"{
      "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
      "metadata": {"component": {"type": "operating-system", "name": "gw",
        "hashes": [{"alg": "SHA-512", "content": "00"}, {"alg": "SHA-256", "content": "ab"}]}},
      "components": [
        {"type": "file", "name": "gw as qcow2"},
        {"type": "library", "name": "libssl3t64", "version": "3.5.1-1",
         "purl": "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=trixie",
         "pedigree": {"ancestors": [
           {"type": "library", "name": "openssl", "version": "3.5.1-1",
            "purl": "pkg:deb/debian/openssl@3.5.1-1?arch=source&distro=trixie",
            "properties": [{"name": "atomos:relation", "value": "source"}]},
           {"type": "library", "name": "glibc",
            "purl": "pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie",
            "properties": [{"name": "other"}, {"name": "atomos:relation", "value": "built-using"}]},
           {"type": "library", "name": "golang-1.24",
            "purl": "pkg:deb/debian/golang-1.24@1.24.4-1?arch=source&distro=trixie",
            "properties": [{"name": "atomos:relation", "value": "static-built-using"}]}
         ]}},
        {"type": "library", "name": "busybox-static", "version": "1:1.37.0-6+b9",
         "purl": "pkg:deb/debian/busybox-static@1%3A1.37.0-6%2Bb9?arch=amd64&distro=trixie",
         "properties": [{"name": "atomos:part", "value": "initramfs"}]}
      ]}"#;

    #[test]
    fn an_images_bill_is_read_for_its_packages_their_parts_and_their_sources() {
        let bill = read(BILL.as_bytes()).expect("a bill");
        let subject = bill.subject.expect("the image");
        assert_eq!(
            (subject.name.as_str(), subject.sha256.as_deref()),
            ("gw", Some("ab"))
        );
        assert_eq!(bill.components.len(), 3);
        assert_eq!(bill.components[0].purl, None, "a file has no package URL");
        let libssl = &bill.components[1];
        assert_eq!(libssl.version.as_deref(), Some("3.5.1-1"));
        assert_eq!(
            libssl
                .ancestors
                .iter()
                .map(|ancestor| (ancestor.purl.name.as_str(), ancestor.relation.word()))
                .collect::<Vec<_>>(),
            [
                ("openssl", "source"),
                ("glibc", "built-using"),
                ("golang-1.24", "static-built-using")
            ]
        );
        assert_eq!(libssl.part, None);
        assert_eq!(bill.components[2].part.as_deref(), Some("initramfs"));
        assert_eq!(Relation::BuiltUsing.word(), "built-using");
        assert_eq!(Relation::StaticBuiltUsing.word(), "static-built-using");
        let bare = read(br#"{"bomFormat": "CycloneDX"}"#).expect("a bill of nothing");
        assert_eq!((bare.subject, bare.components.len()), (None, 0));
    }

    #[test]
    fn a_document_that_is_no_bill_a_scan_reads_is_refused_saying_why() {
        let unread = read(b"[]").expect_err("no object");
        assert!(
            unread
                .to_string()
                .starts_with("it is no CycloneDX document: ")
        );
        assert_eq!(
            read(br#"{"bomFormat": "SPDX"}"#),
            Err(Error::Format("SPDX".to_owned()))
        );
        let broken = BILL.replace("pkg:deb/debian/libssl3t64", "deb/debian/libssl3t64");
        let refused = read(broken.as_bytes()).expect_err("no purl");
        assert_eq!(refused.to_string(), "the package URL of `libssl3t64`");
        assert!(
            std::error::Error::source(&refused).is_some(),
            "said as its cause"
        );
        let broken = BILL.replace("pkg:deb/debian/openssl", "debian/openssl");
        assert!(matches!(read(broken.as_bytes()), Err(Error::Purl { .. })));
        let unrelated = BILL.replace("\"value\": \"built-using\"", "\"value\": \"vendored\"");
        let refused = read(unrelated.as_bytes()).expect_err("no relation");
        assert_eq!(
            refused.to_string(),
            "an ancestor of `libssl3t64` says no relation of source, built-using or \
             static-built-using"
        );
        let unnamed = BILL.replace(
            "\"purl\": \"pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie\",",
            "",
        );
        assert!(
            matches!(
                read(unnamed.as_bytes()),
                Err(Error::Purl {
                    error: crate::purl::Error::Scheme,
                    ..
                })
            ),
            "an ancestor without a package URL names nothing a scan could match"
        );
    }

    #[test]
    fn what_a_program_is_built_from_is_read_after_it_and_what_does_not_run_passed_over() {
        // Requirement: the scan reads the crates atomos's programs are
        // built from, where they are not known, and nothing the image does
        // not hold (roadmap M4.102, decision 0162). Technique: an example of each form. Oracle:
        // CycloneDX 1.7 -- a component's `components` are within it, the
        // scope `excluded` names one no part of what runs, and
        // `formulation` what formed the subject.
        let bill = read(
            br#"{"bomFormat": "CycloneDX",
              "components": [
                {"type": "application", "name": "atomos-init",
                 "properties": [{"name": "atomos:part", "value": "initramfs"}],
                 "components": [
                   {"type": "library", "name": "libc", "version": "0.2.191",
                    "scope": "required", "purl": "pkg:cargo/libc@0.2.191"},
                   {"type": "library", "name": "syn", "version": "3.0.10",
                    "scope": "excluded", "purl": "pkg:cargo/syn@3.0.10"},
                   {"type": "library", "name": "inner", "version": "1",
                    "purl": "pkg:cargo/inner@1",
                    "components": [{"type": "library", "name": "deepest",
                                    "purl": "pkg:cargo/deepest@2"}]}
                 ]},
                {"type": "data", "name": "atomos-manual",
                 "components": [{"type": "file", "name": "/usr/share/atomos/manual/index.html"}]},
                {"type": "application", "name": "atomos-keyring",
                 "properties": [{"name": "atomos:crates", "value": "unknown"}]}
              ],
              "formulation": [{"bom-ref": "package-tooling", "components": [
                {"type": "library", "name": "dpkg",
                 "purl": "pkg:deb/debian/dpkg@1.22.21?arch=amd64&distro=trixie"}]}]}"#,
        )
        .expect("a bill");
        assert_eq!(
            bill.components
                .iter()
                .map(|component| (
                    component.name.as_str(),
                    component.purl.as_ref().map(|purl| purl.kind.as_str())
                ))
                .collect::<Vec<_>>(),
            [
                ("atomos-init", None),
                ("libc", Some("cargo")),
                ("inner", Some("cargo")),
                ("deepest", Some("cargo")),
                ("atomos-manual", None),
                ("/usr/share/atomos/manual/index.html", None),
                ("atomos-keyring", None)
            ]
        );
        assert_eq!(bill.components[0].part.as_deref(), Some("initramfs"));
        // Each within the component of the document's own it is in,
        // however deep.
        assert_eq!(
            bill.components
                .iter()
                .map(|component| component.within.as_deref())
                .collect::<Vec<_>>(),
            [
                None,
                Some("atomos-init"),
                Some("atomos-init"),
                Some("atomos-init"),
                None,
                Some("atomos-manual"),
                None
            ]
        );
        // A program handed with no list of its crates, as the bill says.
        assert_eq!(
            bill.components
                .iter()
                .map(|component| component.crates_unknown)
                .collect::<Vec<_>>(),
            [false, false, false, false, false, false, true]
        );
        // A crate within whose package URL does not read is refused, named.
        let broken = read(
            br#"{"bomFormat": "CycloneDX", "components": [{"name": "atomos-init",
                 "components": [{"name": "libc", "purl": "cargo/libc@1"}]}]}"#,
        )
        .expect_err("no purl");
        assert_eq!(broken.to_string(), "the package URL of `libc`");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_bill_or_its_error(bytes in any::<Vec<u8>>()) {
            let _ = read(&bytes);
        }
    }
}
