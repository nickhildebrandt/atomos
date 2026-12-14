// SPDX-License-Identifier: Apache-2.0

//! A bill of materials, as CycloneDX writes one (decision 0046): what a scan
//! reads an image's packages from.
//!
//! What `atomos build` writes beside every image, `<image>.cdx.json`: the
//! image itself as the document's subject, and every package in it as a
//! component with its package URL -- and, as the component's pedigree, the
//! source package it was built from and those it was built using, which is
//! what a vulnerability is filed against. Only what a scan needs is read,
//! and the rest of the document passed over, as a tolerant reader does: a
//! later CycloneDX, or a bill another tool wrote, still reads.

use serde::Deserialize;

use crate::purl::{self, Purl};

/// The property atomos writes on an ancestor to say how a package came
/// from it.
const RELATION: &str = "atomos:relation";

/// The property atomos writes on a package the initramfs carries.
const PART: &str = "atomos:part";

/// What a bill of materials says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bill {
    /// What the document describes: the image, by its name and SHA-256,
    /// where it names one.
    pub subject: Option<Subject>,
    /// Every component, in the document's order.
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

/// The bill of materials `input` holds.
///
/// # Errors
///
/// [`Error`], for a document that is no CycloneDX, or whose package URLs or
/// ancestors do not read.
pub fn read(input: &[u8]) -> Result<Bill, Error> {
    let document: Document = serde_json::from_slice(input).map_err(|error| Error::Unread {
        why: atomos_journal::said(&error),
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
    let components = document
        .components
        .into_iter()
        .map(|written| {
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
            Ok(Component {
                purl: written.purl()?,
                part: written.property(PART).map(str::to_owned),
                ancestors,
                source_distribution: written
                    .external_references
                    .iter()
                    .find(|reference| reference.kind == "source-distribution")
                    .map(|reference| reference.url.clone()),
                name: written.name,
                version: written.version,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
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

    proptest! {
        #[test]
        fn any_bytes_end_in_a_bill_or_its_error(bytes in any::<Vec<u8>>()) {
            let _ = read(&bytes);
        }
    }
}
