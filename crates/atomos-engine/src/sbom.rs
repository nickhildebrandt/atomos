// SPDX-License-Identifier: Apache-2.0

//! The software bill of materials: CycloneDX 1.7, as JSON (decision 0046,
//! Q-084, §12).
//!
//! Made from the build's record and nothing else, so that the two cannot say
//! different things: the image, every file a build wrote it into, every
//! package `dpkg` says the image holds and the initramfs carries -- each with
//! its version, a package URL, and, where it
//! is known, its SHA-256 and where it came from. CycloneDX because it is the
//! one format atomos writes a bill of materials in, for images, for itself
//! and for a scan's findings alike (ECMA-424).
//!
//! The same image gives the same document: the serial number is made from
//! the image's own hash, and nothing in it is read from a clock.

use serde::Serialize;

use crate::manifest::Manifest;

/// The version of the specification the document is written to, and the
/// schema the tests hold it to.
pub const SPEC_VERSION: &str = "1.7";

/// The document.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    bom_format: &'static str,
    spec_version: &'static str,
    serial_number: String,
    version: u32,
    metadata: Metadata,
    components: Vec<Component>,
    dependencies: Vec<Dependency>,
}

#[derive(Serialize)]
struct Metadata {
    timestamp: String,
    lifecycles: [Lifecycle; 1],
    tools: Tools,
    component: Component,
}

#[derive(Serialize)]
struct Lifecycle {
    phase: &'static str,
}

#[derive(Serialize)]
struct Tools {
    components: [Component; 1],
}

#[derive(Default, Serialize)]
struct Component {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref", skip_serializing_if = "String::is_empty")]
    reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    supplier: Option<Supplier>,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<Hash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
    #[serde(rename = "externalReferences", skip_serializing_if = "Vec::is_empty")]
    external_references: Vec<ExternalReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pedigree: Option<Pedigree>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property>,
}

/// What a component was made from: a package's source packages, as
/// CycloneDX's `ancestors`.
#[derive(Serialize)]
struct Pedigree {
    ancestors: Vec<Component>,
}

#[derive(Serialize)]
struct Supplier {
    name: &'static str,
}

#[derive(Serialize)]
struct Hash {
    alg: &'static str,
    content: String,
}

#[derive(Serialize)]
struct ExternalReference {
    #[serde(rename = "type")]
    kind: &'static str,
    url: String,
}

#[derive(Serialize)]
struct Property {
    name: &'static str,
    value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Dependency {
    #[serde(rename = "ref")]
    reference: String,
    depends_on: Vec<String>,
}

/// The `bom-ref` of the image, which the document describes.
const IMAGE: &str = "image";

/// The SBOM of the build a record describes, as JSON.
#[must_use]
pub fn cyclonedx(record: &Manifest) -> String {
    let mut components = Vec::new();
    let mut dependencies = Vec::new();
    // Every file the build wrote but the UKI itself, which is the image:
    // what goes with it -- its system, the verity partition and the boot
    // loader.
    for output in record
        .outputs
        .iter()
        .filter(|output| output.format != "uki")
    {
        let reference = format!("output-{}", identifier(output.format));
        components.push(Component {
            kind: "file",
            reference: reference.clone(),
            name: format!("{} as {}", record.configuration, output.format),
            hashes: sha256(&output.sha256),
            ..Component::default()
        });
        dependencies.push(Dependency {
            reference,
            depends_on: vec![IMAGE.to_owned()],
        });
    }
    // What the root filesystem has installed, and what the initramfs carries
    // beside it: both are in the image, and which one says where.
    let mut contained = Vec::new();
    let parts = record.packages.iter().map(|package| (package, None)).chain(
        record
            .initramfs
            .iter()
            .map(|package| (package, Some("initramfs"))),
    );
    for (number, (package, part)) in parts.enumerate() {
        let reference = format!("package-{number}-{}", identifier(&package.name));
        components.push(installed(&reference, package, &record.release, part));
        contained.push(reference);
    }
    dependencies.insert(
        0,
        Dependency {
            reference: IMAGE.to_owned(),
            depends_on: contained,
        },
    );
    let bom = Document {
        bom_format: "CycloneDX",
        spec_version: SPEC_VERSION,
        serial_number: serial_number(&record.image.sha256),
        version: 1,
        metadata: Metadata {
            timestamp: record.built.clone(),
            lifecycles: [Lifecycle { phase: "build" }],
            tools: Tools {
                components: [Component {
                    kind: "application",
                    name: "atomos".to_owned(),
                    version: Some(record.atomos.to_owned()),
                    // The commit it was built from, where it knew it
                    // (decision 0068): CycloneDX has no field of its own
                    // for a tool's revision.
                    properties: record
                        .commit
                        .iter()
                        .map(|commit| Property {
                            name: "atomos:commit",
                            value: commit.clone(),
                        })
                        .collect(),
                    ..Component::default()
                }],
            },
            component: Component {
                kind: "operating-system",
                reference: IMAGE.to_owned(),
                name: record.configuration.clone(),
                hashes: sha256(&record.image.sha256),
                ..Component::default()
            },
        },
        components,
        dependencies,
    };
    // Strings, numbers and lists of them: nothing here can fail to serialise.
    let mut text = serde_json::to_string_pretty(&bom).unwrap_or_default();
    text.push('\n');
    text
}

/// A SHA-256 as CycloneDX lists hashes. Where none is known, the caller
/// lists none.
fn sha256(hex: &str) -> Vec<Hash> {
    vec![Hash {
        alg: "SHA-256",
        content: hex.to_owned(),
    }]
}

/// What a property `atomos:relation` names: which of a package's ancestors
/// it was built from (`source`), and which it carries the code of --
/// built in (`built-using`, Debian's `Built-Using`) or linked statically
/// (`static-built-using`, Debian's `Static-Built-Using`).
pub const RELATION: &str = "atomos:relation";

/// One installed package, with its package URL and, where it is known, its
/// checksum and where it came from: one of Debian's, by where the archive's
/// index names it; or one atomos built (Q-084), supplied by no archive, by
/// the source it was built from -- under a namespace of atomos's own, for a
/// Debian package it is not. With a Debian package, the source packages it
/// was built from and carries, as its ancestors ([`ancestors`]): what a
/// vulnerability is filed against.
fn installed(
    reference: &str,
    package: &crate::manifest::Package,
    release: &str,
    part: Option<&'static str>,
) -> Component {
    let (supplier, namespace) = match package.built_from {
        Some(_) => (None, "atomos"),
        None => (Some(Supplier { name: "Debian" }), "debian"),
    };
    // Debian's own address of the file, whichever mirror the build machine
    // fetched it from: the bill names where it is published, and is the
    // same on every builder (decision 0155).
    let distribution = package.path.iter().map(|path| ExternalReference {
        kind: "distribution",
        url: crate::mirror::address(path),
    });
    let source = package.built_from.iter().map(|url| ExternalReference {
        kind: "source-distribution",
        url: url.clone(),
    });
    Component {
        kind: "library",
        reference: reference.to_owned(),
        supplier,
        name: package.name.clone(),
        version: Some(package.version.clone()),
        hashes: package.sha256.as_deref().map_or_default(sha256),
        purl: Some(format!(
            "pkg:deb/{namespace}/{}@{}?arch={}&distro={}",
            encoded(&package.name),
            encoded(&package.version),
            encoded(&package.architecture),
            encoded(release)
        )),
        external_references: distribution.chain(source).collect(),
        pedigree: ancestors(package, release),
        properties: part
            .map(|value| Property {
                name: "atomos:part",
                value: value.to_owned(),
            })
            .into_iter()
            .collect(),
    }
}

/// A Debian package's source package and those it was built using, as
/// CycloneDX's ancestors; none where the record does not know its source,
/// and none for a package atomos built, which is no Debian source package's
/// and whose pedigree, the upstream source it was built from, is still to
/// come (roadmap M15.25).
fn ancestors(package: &crate::manifest::Package, release: &str) -> Option<Pedigree> {
    if package.built_from.is_some() {
        return None;
    }
    let source = package.source.as_ref()?;
    let related = std::iter::once((source, "source"))
        .chain(package.built_using.iter().map(|used| (used, "built-using")))
        .chain(
            package
                .static_built_using
                .iter()
                .map(|linked| (linked, "static-built-using")),
        );
    Some(Pedigree {
        ancestors: related
            .map(|(ancestor, relation)| Component {
                kind: "library",
                supplier: Some(Supplier { name: "Debian" }),
                name: ancestor.name.clone(),
                version: Some(ancestor.version.clone()),
                purl: Some(format!(
                    "pkg:deb/debian/{}@{}?arch=source&distro={}",
                    encoded(&ancestor.name),
                    encoded(&ancestor.version),
                    encoded(release)
                )),
                properties: vec![Property {
                    name: RELATION,
                    value: relation.to_owned(),
                }],
                ..Component::default()
            })
            .collect(),
    })
}

/// The document's serial number: a UUID made from the image's hash, so that
/// the same image is always described under the same number (RFC 9562's
/// version 8, whose bits are the maker's own).
fn serial_number(sha256: &str) -> String {
    let mut hex: Vec<u8> = sha256
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|byte| byte.to_ascii_lowercase())
        .chain(std::iter::repeat(b'0'))
        .take(32)
        .collect();
    // The version nibble, and the variant's two high bits (10xx).
    hex[12] = b'8';
    hex[16] = b"89ab"[usize::from(hex_value(hex[16]) & 0b11)];
    let text = String::from_utf8_lossy(&hex);
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &text[..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..]
    )
}

/// The value of one lower-case hexadecimal digit.
fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        _ => digit - b'a' + 10,
    }
}

/// A name as a `bom-ref` holds it here: letters, digits, `.` and `-`.
fn identifier(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-') {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// A component of a package URL: what purl leaves as it is, and every other
/// byte as `%XX` -- an epoch's `:` and a version's `+` included.
fn encoded(text: &str) -> String {
    use std::fmt::Write as _;
    text.bytes()
        .fold(String::with_capacity(text.len()), |mut out, byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
            out
        })
}

#[cfg(test)]
mod tests {
    use super::{encoded, identifier, serial_number};

    #[test]
    fn what_a_package_is_called_survives_into_a_reference_and_a_purl() {
        assert_eq!(identifier("libstdc++6"), "libstdc--6");
        assert_eq!(identifier("python3.13"), "python3.13");
        assert_eq!(encoded("1:1.37.0-6+b9"), "1%3A1.37.0-6%2Bb9");
        assert_eq!(encoded("libstdc++6"), "libstdc%2B%2B6");
        assert_eq!(encoded("2.4~rc1"), "2.4~rc1");
    }

    #[test]
    fn the_serial_number_is_a_uuid_of_version_8_made_from_the_image() {
        assert_eq!(
            serial_number(&"ab".repeat(32)),
            "urn:uuid:abababab-abab-8bab-abab-abababababab"
        );
        // Every variant digit lands in 8..b, whatever the hash said there.
        for (digit, variant) in [('0', '8'), ('7', 'b'), ('c', '8'), ('f', 'b')] {
            let hash = format!("{}{digit}{}", "0".repeat(16), "0".repeat(47));
            assert_eq!(
                serial_number(&hash).chars().nth(9 + 19),
                Some(variant),
                "{digit}"
            );
        }
        // A hash too short, or none, still gives a well-formed number.
        assert_eq!(
            serial_number(""),
            "urn:uuid:00000000-0000-8000-8000-000000000000"
        );
    }
}
