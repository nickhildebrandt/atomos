// SPDX-License-Identifier: Apache-2.0

//! The software bill of materials: CycloneDX 1.7, as JSON (decision 0046,
//! Q-084, §12).
//!
//! Made from the build's record and nothing else, so that the two cannot say
//! different things, and of the finished image, as decision 0162's one
//! advisory step reads it (roadmap M4.102): the image, every file a build
//! wrote it into, every package the image holds and the initramfs carries
//! -- each with its version, a package URL, and, where it is known, its
//! SHA-256 and where it came from -- and what atomos laid itself, each
//! program with the crates it is built from ([`crates`]). The package
//! tooling the build installed to lay the image and took out before it was
//! packed (decision 0064) is no component of the image: it is named as what
//! the image was formed with, CycloneDX's `formulation`. CycloneDX because
//! it is the one format atomos writes a bill of materials in, for images,
//! for itself and for a scan's findings alike (ECMA-424).
//!
//! The same image gives the same document: the serial number is made from
//! the image's own hash, and nothing in it is read from a clock.
//!
//! A release's Debian package is described by the same writer
//! ([`package`]): the package, and each program of atomos's it carries as
//! the same component an image's bill names it by, with the crates it is
//! built from within it -- one writer, so that what a release says of a
//! program and what an image built with it says are one description
//! (roadmap M0.345, M15.69).

pub mod crates;

use serde::Serialize;

use crate::manifest::{Kind, Laid, Manifest};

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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    formulation: Vec<Formula>,
}

/// How the image was formed, beside what it holds: the package tooling the
/// build installed and took out again.
#[derive(Serialize)]
struct Formula {
    #[serde(rename = "bom-ref")]
    reference: &'static str,
    components: Vec<Component>,
    properties: Vec<Property>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    components: Vec<Component>,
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

/// The property naming the commit atomos was built from (decision 0068):
/// of the `atomos` that built the image, and of each of its programs the
/// image holds. CycloneDX has no field of its own for a revision.
pub const COMMIT: &str = "atomos:commit";

/// The property naming the part of the image a component is in, where that
/// is not the system: `initramfs`.
pub const PART: &str = "atomos:part";

/// The property naming where in its part a file atomos laid is.
const PATH: &str = "atomos:path";

/// The property a program atomos laid has where the crates it is built
/// from are not known -- it was handed with no list of them ([`crates`])
/// -- with the value [`UNKNOWN`]: it names none, and its code is not said
/// to be its version's and commit's alone.
pub const CRATES: &str = "atomos:crates";

/// The value of [`CRATES`].
pub const UNKNOWN: &str = "unknown";

/// The property naming what a formula of the image's is: `package-tooling`.
const FORMULA: &str = "atomos:formula";

/// The formula of the package tooling, by its `bom-ref` and its
/// [`FORMULA`].
const TOOLING: &str = "package-tooling";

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
    // beside it: both are in the image, and which one says where. The
    // tooling taken out of the root is not: it is what the image was formed
    // with.
    let removed: std::collections::BTreeSet<&str> =
        record.tooling.removed.iter().map(String::as_str).collect();
    let mut contained = Vec::new();
    let mut tooling = Vec::new();
    let parts = record.packages.iter().map(|package| (package, None)).chain(
        record
            .initramfs
            .iter()
            .map(|package| (package, Some("initramfs"))),
    );
    for (number, (package, part)) in parts.enumerate() {
        let reference = format!("package-{number}-{}", identifier(&package.name));
        let component = installed(&reference, package, &record.release, part);
        if part.is_none() && removed.contains(package.name.as_str()) {
            tooling.push(component);
        } else {
            components.push(component);
            contained.push(reference);
        }
    }
    // And what atomos laid itself.
    let commit = record.commit.as_deref();
    for laid in &record.laid {
        let component = own(laid, record.atomos, commit);
        contained.push(component.reference.clone());
        components.push(component);
    }
    dependencies.insert(
        0,
        Dependency {
            reference: IMAGE.to_owned(),
            depends_on: contained,
        },
    );
    let formulation = if tooling.is_empty() {
        Vec::new()
    } else {
        vec![Formula {
            reference: TOOLING,
            components: tooling,
            properties: vec![Property {
                name: FORMULA,
                value: TOOLING.to_owned(),
            }],
        }]
    };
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
                    // (decision 0068).
                    properties: committed(commit),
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
        formulation,
    };
    // Strings, numbers and lists of them: nothing here can fail to serialise.
    let mut text = serde_json::to_string_pretty(&bom).unwrap_or_default();
    text.push('\n');
    text
}

/// The `bom-ref` of a release's Debian package, which its bill describes.
const PACKAGE: &str = "package";

/// A release's Debian package (decision 0069), as its bill describes it:
/// the file itself, and what atomos built into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// The package's name in Debian's archive: `atomos`.
    pub name: String,
    /// Its version as Debian writes it: `0.1.0~nightly.20261213-1`.
    pub debian_version: String,
    /// The architecture it is built for: `amd64`.
    pub architecture: String,
    /// The Debian release it is built for: `trixie`.
    pub distribution: String,
    /// The SHA-256 of the package's file, as `sha256sum` says it.
    pub sha256: String,
    /// The release's version, which every program in it says:
    /// `0.1.0-nightly.20261213`.
    pub version: String,
    /// The commit its programs were built from (decision 0068).
    pub commit: String,
    /// When its commit was made, RFC 3339 in UTC: `SOURCE_DATE_EPOCH`,
    /// which every time in the package is.
    pub built: String,
    /// The programs it carries, each with the file the package holds it in
    /// and the crates it is built from, as [`cyclonedx`] names a program an
    /// image holds.
    pub programs: Vec<Laid>,
}

/// The bill of materials of a release's Debian package, as JSON: the
/// package, every program of atomos's it carries -- each, as in an image's
/// bill, a component supplied by atomos at the release's version and
/// commit, with its file's SHA-256 and place and the crates it is built
/// from within it -- and the package's dependency on each.
///
/// The same package gives the same document: the serial number is made
/// from the package's own hash, the time is its commit's, and the programs
/// are in the order they are handed.
#[must_use]
pub fn package(described: &Package) -> String {
    let commit = Some(described.commit.as_str());
    let components: Vec<Component> = described
        .programs
        .iter()
        .map(|laid| own(laid, &described.version, commit))
        .collect();
    let dependencies = vec![Dependency {
        reference: PACKAGE.to_owned(),
        depends_on: components
            .iter()
            .map(|component| component.reference.clone())
            .collect(),
    }];
    let bom = Document {
        bom_format: "CycloneDX",
        spec_version: SPEC_VERSION,
        serial_number: serial_number(&described.sha256),
        version: 1,
        metadata: Metadata {
            timestamp: described.built.clone(),
            lifecycles: [Lifecycle { phase: "build" }],
            tools: Tools {
                components: [Component {
                    kind: "application",
                    name: "atomos".to_owned(),
                    version: Some(described.version.clone()),
                    properties: committed(commit),
                    ..Component::default()
                }],
            },
            component: Component {
                kind: "application",
                reference: PACKAGE.to_owned(),
                supplier: Some(Supplier { name: "atomos" }),
                name: described.name.clone(),
                version: Some(described.version.clone()),
                hashes: sha256(&described.sha256),
                // A package atomos made, under atomos's namespace, as an
                // image's bill names one: no Debian package it is.
                purl: Some(format!(
                    "pkg:deb/atomos/{}@{}?arch={}&distro={}",
                    encoded(&described.name),
                    encoded(&described.debian_version),
                    encoded(&described.architecture),
                    encoded(&described.distribution)
                )),
                properties: committed(commit),
                ..Component::default()
            },
        },
        components,
        dependencies,
        formulation: Vec::new(),
    };
    // Strings, numbers and lists of them: nothing here can fail to serialise.
    let mut text = serde_json::to_string_pretty(&bom).unwrap_or_default();
    text.push('\n');
    text
}

/// The commit atomos was built from, as a property, where it is known:
/// none where it is not.
fn committed(commit: Option<&str>) -> Vec<Property> {
    commit
        .iter()
        .map(|commit| Property {
            name: COMMIT,
            value: (*commit).to_owned(),
        })
        .collect()
}

/// What atomos laid itself, as a component supplied by atomos at its
/// `version` and `commit` -- the atomos that built the image laid what it
/// was released with, and a release's package holds what it was built
/// from: a program, as an application of its file's SHA-256 and
/// place, with the crates the list handed with it names within it
/// ([`crates`]), or [`CRATES`] where none was; the
/// object a step compiled from atomos's own source the same, of no crate;
/// a tree, as data with each of its files within it. None has a package
/// URL: atomos publishes them in no ecosystem a feed knows, and what a
/// feed knows of them is the crates they are built from.
fn own(laid: &Laid, version: &str, commit: Option<&str>) -> Component {
    let crates = laid.crates.iter().flatten().map(|linked| Component {
        kind: "library",
        name: linked.name.clone(),
        version: Some(linked.version.clone()),
        scope: Some(linked.scope.word()),
        hashes: sha256(&linked.sha256),
        purl: Some(format!(
            "pkg:cargo/{}@{}",
            encoded(&linked.name),
            encoded(&linked.version)
        )),
        ..Component::default()
    });
    // A program whose crates are not known says so.
    let unknown = (laid.kind == Kind::Program && laid.crates.is_none()).then_some(Property {
        name: CRATES,
        value: UNKNOWN.to_owned(),
    });
    // A program's or an object's one file is the component; a tree's are
    // within it.
    let (kind, hashes, placed, files) = if laid.kind == Kind::Tree {
        let files = laid.files.iter().map(|file| Component {
            kind: "file",
            name: file.path.clone(),
            hashes: sha256(&file.sha256),
            ..Component::default()
        });
        ("data", Vec::new(), Vec::new(), files.collect())
    } else {
        let hashes = laid.files.iter().flat_map(|file| sha256(&file.sha256));
        let placed = laid.files.iter().map(|file| Property {
            name: PATH,
            value: file.path.clone(),
        });
        (
            "application",
            hashes.collect(),
            placed.collect(),
            Vec::new(),
        )
    };
    let part = laid.part.map(|part| Property {
        name: PART,
        value: part.to_owned(),
    });
    Component {
        kind,
        // By its kind too: the XDP object `atomos_ingress` and the program
        // `atomos-ingress` that loads it are one identifier apart.
        reference: format!("laid-{}-{}", laid.kind.word(), identifier(&laid.name)),
        supplier: Some(Supplier { name: "atomos" }),
        name: laid.name.clone(),
        version: Some(version.to_owned()),
        hashes,
        properties: committed(commit)
            .into_iter()
            .chain(placed)
            .chain(part)
            .chain(unknown)
            .collect(),
        components: crates.chain(files).collect(),
        ..Component::default()
    }
}

/// A SHA-256 as CycloneDX lists hashes. Where none is known, the caller
/// lists none.
fn sha256(hex: &str) -> Vec<Hash> {
    vec![Hash {
        alg: "SHA-256",
        content: hex.to_owned(),
    }]
}

/// The property naming which of a package's ancestors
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
    let distribution = package.url.iter().map(|url| ExternalReference {
        kind: "distribution",
        url: url.clone(),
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
                name: PART,
                value: value.to_owned(),
            })
            .into_iter()
            .collect(),
        ..Component::default()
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
