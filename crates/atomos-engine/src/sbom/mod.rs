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
//! program with the crates it is built from ([`crates`]) -- and what it
//! answers on, its services (roadmap M4.113): every opening of its
//! configuration's, as the record keeps it, with its zone of trust, whether
//! its callers prove who they are and the machine of the project it is
//! opened for, so that whoever receives the image knows its surface of
//! attack without taking it apart (decision 0281, Q10). The package
//! tooling the build installed to lay the image and took out before it was
//! packed (decision 0064) is no component of the image: it is named as what
//! the image was formed with, CycloneDX's `formulation`. CycloneDX because
//! it is the one format atomos writes a bill of materials in, for images,
//! for itself and for a scan's findings alike (ECMA-424).
//!
//! What the configuration copied into the image (`files`) is a component
//! too, of the SHA-256 the image holds at its place; the documents its
//! supplier attached to it -- a bill of materials, statements on
//! vulnerabilities -- are referred to from it by their SHA-256, never nested
//! into the bill, which holds what atomos measured alone (decision 0281, R7;
//! roadmap M4.105).
//!
//! The same image and the same documents it refers to give the same
//! document: the serial number is made from the image's own hash and the
//! digests of the documents it refers to (decision 0046 as decision 0281
//! amends it), and nothing in it is read from a clock.

pub mod crates;

use atomos_config::openings::Direction;
use atomos_security_documents::cyclonedx::{CRATES, PART, PORT, RELATION, Relation, UNKNOWN};
use serde::Serialize;

use crate::manifest::{Copied, Kind, Laid, Manifest};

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
    services: Vec<Service>,
    dependencies: Vec<Dependency>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    formulation: Vec<Formula>,
}

/// A service of the image: one port it answers on, on one network
/// (roadmap M4.113).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Service {
    #[serde(rename = "bom-ref")]
    reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<Supplier>,
    name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authenticated: Option<bool>,
    #[serde(rename = "x-trust-boundary")]
    trust_boundary: bool,
    trust_zone: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    data: Vec<DataFlow>,
    properties: Vec<Property>,
}

/// What flows through a service, and with whom.
#[derive(PartialEq, Serialize)]
struct DataFlow {
    flow: Direction,
    classification: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    source: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    destination: Vec<String>,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<Hash>,
}

#[derive(PartialEq, Serialize)]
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
const COMMIT: &str = "atomos:commit";

/// The property naming where in its part a file atomos laid is.
const PATH: &str = "atomos:path";

/// The property naming what a link a copy laid points at, exactly as it
/// is stored (roadmap M4.105): a link has no bytes of its own to hash.
const TARGET: &str = "atomos:target";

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
    // And what atomos laid itself, and what the configuration copied, each
    // copy with the documents its supplier attached.
    let laid = record.laid.iter().map(|laid| own(laid, record));
    let copied = record.copied.iter().enumerate();
    for component in laid.chain(copied.map(|(number, copied)| copy(number, copied))) {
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
        serial_number: serial_number(&record.image.sha256, &referenced(record)),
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
                    properties: committed(record),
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
        services: services(record),
        dependencies,
        formulation,
    };
    // Strings, numbers and lists of them: nothing here can fail to serialise.
    let mut text = serde_json::to_string_pretty(&bom).unwrap_or_default();
    text.push('\n');
    text
}

/// What the image answers on (the record's `services`, one port of a
/// service on one network each), as CycloneDX's services: one for each
/// service on each network, in the order the record first names it.
fn services(record: &Manifest) -> Vec<Service> {
    // Each service on a network, by its first port, with all of its ports.
    let mut grouped: Vec<(&crate::manifest::Service, Vec<&crate::manifest::Service>)> = Vec::new();
    for served in &record.services {
        let key = (&served.name, served.runs_from_atomos, &served.network);
        if let Some((_, ports)) = grouped
            .iter_mut()
            .find(|(first, _)| (&first.name, first.runs_from_atomos, &first.network) == key)
        {
            ports.push(served);
        } else {
            grouped.push((served, vec![served]));
        }
    }
    grouped.iter().enumerate().map(service).collect()
}

/// A service of the image on one network, from every port the record says
/// it answers on there: by the service's name -- provided by atomos where
/// atomos runs it, by no one named where the operator's entry names its
/// program -- the network as its zone of trust; whether using it crosses a
/// boundary of trust, as it does unless every port of it is opened for
/// other machines of the project alone; whether its callers prove who
/// they are, the weakest its ports say -- unknown where any is, no where
/// any port takes anyone; each port as an endpoint where the machine's
/// address on the network is written, and as the property `atomos:port`,
/// `<transport>/<port>`, always, the address being handed out where it is
/// not; and what flows between it and each other machine of the project it
/// is opened for. Which components run it is the dependency model's to say
/// (roadmap M15.69, REQ-SEC-237).
fn service(
    (number, (first, ports)): (
        usize,
        &(&crate::manifest::Service, Vec<&crate::manifest::Service>),
    ),
) -> Service {
    let mut endpoints = Vec::new();
    let mut properties = Vec::new();
    let mut data = Vec::new();
    for served in ports {
        endpoints.extend(
            served
                .address
                .iter()
                .map(|address| format!("{}://{address}:{}", served.protocol, served.port)),
        );
        properties.push(Property {
            name: PORT,
            value: format!("{}/{}", served.protocol, served.port),
        });
        data.extend(served.peer.iter().map(|peer| {
            let other = vec![format!("{}://{}", served.protocol, peer.address)];
            // Seen from the service: what leaves it goes to the other
            // machine, and what goes both ways comes from it too.
            let source = match peer.flow {
                Direction::Outbound => Vec::new(),
                Direction::BiDirectional => other.clone(),
            };
            DataFlow {
                flow: peer.flow,
                classification: peer.data,
                source,
                destination: other,
            }
        }));
    }
    Service {
        reference: format!(
            "service-{number}-{}-{}",
            identifier(&first.name),
            identifier(&first.network)
        ),
        provider: first
            .runs_from_atomos
            .then_some(Supplier { name: "atomos" }),
        name: first.name.clone(),
        endpoints: once_each(endpoints),
        authenticated: ports
            .iter()
            .map(|served| served.authenticated)
            .min()
            .flatten(),
        trust_boundary: ports.iter().any(|served| served.trust_boundary),
        trust_zone: first.network.clone(),
        data: once_each(data),
        properties: once_each(properties),
    }
}

/// `items`, each once, in the order they first come.
fn once_each<T: PartialEq>(items: Vec<T>) -> Vec<T> {
    let mut out: Vec<T> = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// The commit the atomos that built the image was built from, as a
/// property, where it knew it: none where it did not.
fn committed(record: &Manifest) -> Vec<Property> {
    record
        .commit
        .iter()
        .map(|commit| Property {
            name: COMMIT,
            value: commit.clone(),
        })
        .collect()
}

/// What atomos laid itself, as a component supplied by atomos at its
/// version and commit -- the atomos that built the image laid what it was
/// released with: a program, as an application of its file's SHA-256 and
/// place, with the crates the list handed with it names within it
/// ([`crates`]), or [`CRATES`] where none was; the
/// object a step compiled from atomos's own source the same, of no crate;
/// a tree, as data with each of its files within it. None has a package
/// URL: atomos publishes them in no ecosystem a feed knows, and what a
/// feed knows of them is the crates they are built from.
fn own(laid: &Laid, record: &Manifest) -> Component {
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
        version: Some(record.atomos.to_owned()),
        hashes,
        properties: committed(record)
            .into_iter()
            .chain(placed)
            .chain(part)
            .chain(unknown)
            .collect(),
        components: crates.chain(files).collect(),
        ..Component::default()
    }
}

/// A copy the configuration made (roadmap M4.105): one file as a file of
/// the SHA-256 the image holds at its place, a link as a file of no hash
/// and its target ([`TARGET`]), a tree as data with each of its files and
/// links within it -- supplied by no one the bill can name -- and each
/// document its supplier attached as a reference of the type it is, a bill
/// (`bom`) or statements (`exploitability-statement`), with its SHA-256 and
/// where the configuration names it: referred to, never nested, so that
/// the bill holds what atomos measured alone and the supplier's components
/// enter the advisory step's inventory from the document itself (decision
/// 0281, R7).
fn copy(number: usize, copied: &Copied) -> Component {
    let external_references = copied
        .documents
        .iter()
        .map(|document| ExternalReference {
            kind: document.kind,
            url: reference_of(&document.from),
            hashes: sha256(&document.sha256),
        })
        .collect();
    let file = |file: &crate::manifest::LaidFile| Component {
        kind: "file",
        name: file.path.clone(),
        hashes: sha256(&file.sha256),
        ..Component::default()
    };
    let target = |link: &crate::manifest::LaidLink| Property {
        name: TARGET,
        value: link.target.clone(),
    };
    let link = |link: &crate::manifest::LaidLink| Component {
        kind: "file",
        name: link.path.clone(),
        properties: vec![target(link)],
        ..Component::default()
    };
    let placed = Property {
        name: PATH,
        value: copied.to.clone(),
    };
    let (kind, hashes, components, linked) = if copied.tree {
        let within = copied
            .files
            .iter()
            .map(file)
            .chain(copied.links.iter().map(link));
        ("data", Vec::new(), within.collect(), Vec::new())
    } else {
        let hashes = copied.files.iter().flat_map(|file| sha256(&file.sha256));
        let linked = copied.links.iter().map(target);
        ("file", hashes.collect(), Vec::new(), linked.collect())
    };
    Component {
        kind,
        reference: format!(
            "copied-{number}-{}",
            identifier(copied.to.trim_start_matches('/'))
        ),
        name: copied.to.clone(),
        hashes,
        external_references,
        properties: std::iter::once(placed).chain(linked).collect(),
        components,
        ..Component::default()
    }
}

/// The digests of every document the bill refers to, as its serial number
/// is made from them ([`serial_number`]): those attached to the copies, each
/// once, in order.
fn referenced(record: &Manifest) -> Vec<&str> {
    let every: std::collections::BTreeSet<&str> = record
        .copied
        .iter()
        .flat_map(|copied| &copied.documents)
        .map(|document| document.sha256.as_str())
        .collect();
    every.into_iter().collect()
}

/// A path as the configuration names it, as a reference to a document: an
/// IRI's relative reference, every byte but a letter, a digit, `-`, `.`,
/// `_`, `~` and `/` percent-encoded (RFC 3986).
fn reference_of(path: &str) -> String {
    path.split('/').map(encoded).collect::<Vec<_>>().join("/")
}

/// A SHA-256 as CycloneDX lists hashes. Where none is known, the caller
/// lists none.
fn sha256(hex: &str) -> Vec<Hash> {
    vec![Hash {
        alg: "SHA-256",
        content: hex.to_owned(),
    }]
}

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
        hashes: Vec::new(),
    });
    let source = package.built_from.iter().map(|url| ExternalReference {
        kind: "source-distribution",
        url: url.clone(),
        hashes: Vec::new(),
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
    let related = std::iter::once((source, Relation::Source))
        .chain(
            package
                .built_using
                .iter()
                .map(|used| (used, Relation::BuiltUsing)),
        )
        .chain(
            package
                .static_built_using
                .iter()
                .map(|linked| (linked, Relation::StaticBuiltUsing)),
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
                    value: relation.word().to_owned(),
                }],
                ..Component::default()
            })
            .collect(),
    })
}

/// The document's serial number: a UUID made from the image's hash and the
/// digests of the documents it refers to, `referenced` -- the image's hash
/// itself where it refers to none, and else the SHA-256 of the image's hash
/// and each digest in order, a line each -- so that the same image and the
/// same documents are always described under the same number, and another
/// document referred to is another bill (RFC 9562's version 8, whose bits
/// are the maker's own; decision 0046 as decision 0281 amends it).
fn serial_number(sha256: &str, referenced: &[&str]) -> String {
    let made = if referenced.is_empty() {
        sha256.to_owned()
    } else {
        let mut whole = String::from(sha256);
        for digest in referenced {
            whole.push('\n');
            whole.push_str(digest);
        }
        crate::manifest::digest(whole.as_bytes())
    };
    let mut hex: Vec<u8> = made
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
            serial_number(&"ab".repeat(32), &[]),
            "urn:uuid:abababab-abab-8bab-abab-abababababab"
        );
        // Every variant digit lands in 8..b, whatever the hash said there.
        for (digit, variant) in [('0', '8'), ('7', 'b'), ('c', '8'), ('f', 'b')] {
            let hash = format!("{}{digit}{}", "0".repeat(16), "0".repeat(47));
            assert_eq!(
                serial_number(&hash, &[]).chars().nth(9 + 19),
                Some(variant),
                "{digit}"
            );
        }
        // A hash too short, or none, still gives a well-formed number.
        assert_eq!(
            serial_number("", &[]),
            "urn:uuid:00000000-0000-8000-8000-000000000000"
        );
    }

    #[test]
    fn the_serial_number_covers_the_documents_the_bill_refers_to() {
        // Requirement: the same image and the same referenced documents are
        // the same document, and another document referred to is another
        // (decision 0046 as decision 0281 amends it, R9). Technique:
        // examples, one image with no, one and two documents referred to.
        // Oracle: the rule computed outside atomos -- Python's hashlib over
        // the image's hash and each digest, a line each, laid out as RFC
        // 9562's version 8 (2026-12-26).
        let image = "ab".repeat(32);
        let one = "01".repeat(32);
        let two = "02".repeat(32);
        assert_eq!(
            serial_number(&image, &[]),
            "urn:uuid:abababab-abab-8bab-abab-abababababab"
        );
        assert_eq!(
            serial_number(&image, &[&one]),
            "urn:uuid:aa07fe24-ed7a-81c8-a224-5c614e420b9e"
        );
        assert_eq!(
            serial_number(&image, &[&one, &two]),
            "urn:uuid:4b7aa1fb-f87b-8756-8d86-172d2aa18c9c"
        );
    }
}
