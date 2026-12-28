// SPDX-License-Identifier: Apache-2.0

//! The software bill of materials: CycloneDX 1.7, as JSON (decision 0046,
//! Q-084, §12).
//!
//! Made from the build's record and nothing else, so that the two cannot say
//! different things, and of the finished image, as decision 0162's one
//! advisory step reads it (roadmap M4.102): the image, every file a build
//! wrote it into, every package the image holds -- each with its version,
//! a package URL, and, where it is known, its SHA-256 and where it came
//! from -- and what atomos laid itself, each program with the crates it is
//! built from ([`crates`]) -- and what it answers on, its services (roadmap
//! M4.113): every opening of its configuration's, as the record keeps it,
//! with its zone of trust, whether its callers prove who they are and the
//! machine of the project it is opened for, so that whoever receives the
//! image knows its surface of attack without taking it apart (decision
//! 0281, Q10). The package
//! tooling the build installed to lay the image and took out before it was
//! packed (decision 0064) is no component of the image: it is named as what
//! the image was formed with, CycloneDX's `formulation`. CycloneDX because
//! it is the one format atomos writes a bill of materials in, for images,
//! for itself and for a scan's findings alike (ECMA-424).
//!
//! The same image gives the same document: the serial number is made from
//! the image's own hash, and nothing in it is read from a clock.

pub mod crates;

use atomos_cyclonedx_form::{
    Algorithm, Component, DataFlow, Dependency, Document, Entity, ExternalReference, Flow, Formula,
    Hash, Kind, Lifecycle, Metadata, Pedigree, Property, Scope, Service, Tools,
};
use atomos_security_documents::cyclonedx::{CRATES, PART, PORT, RELATION, Relation, UNKNOWN};

use crate::manifest::{self, Laid, Manifest};

/// The `bom-ref` of the image, which the document describes.
const IMAGE: &str = "image";

/// The property naming the commit atomos was built from (decision 0068):
/// of the `atomos` that built the image, and of each of its programs the
/// image holds. CycloneDX has no field of its own for a revision.
const COMMIT: &str = "atomos:commit";

/// The property naming where in its part a file atomos laid is.
const PATH: &str = "atomos:path";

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
            reference: Some(reference.clone()),
            hashes: sha256(&output.sha256),
            ..Component::new(
                Kind::File,
                format!("{} as {}", record.configuration, output.format),
            )
        });
        dependencies.push(Dependency {
            reference,
            depends_on: vec![IMAGE.to_owned()],
        });
    }
    // What the root filesystem has installed. The tooling taken out of the
    // root is not: it is what the image was formed with.
    let removed: std::collections::BTreeSet<&str> =
        record.tooling.removed.iter().map(String::as_str).collect();
    let mut contained = Vec::new();
    let mut tooling = Vec::new();
    for (number, package) in record.packages.iter().enumerate() {
        let reference = format!("package-{number}-{}", identifier(&package.name));
        let component = installed(&reference, package, &record.release);
        if removed.contains(package.name.as_str()) {
            tooling.push(component);
        } else {
            components.push(component);
            contained.push(reference);
        }
    }
    // And what atomos laid itself, each by its kind too: the XDP object
    // `atomos_ingress` and the program `atomos-ingress` that loads it are one
    // identifier apart.
    for laid in &record.laid {
        let reference = format!("laid-{}-{}", laid.kind.word(), identifier(&laid.name));
        components.push(own(&reference, laid, record));
        contained.push(reference);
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
            reference: Some(TOOLING.to_owned()),
            components: tooling,
            properties: vec![Property::new(FORMULA, TOOLING)],
        }]
    };
    let tool = Component {
        version: Some(record.atomos.to_owned()),
        // The commit it was built from, where it knew it (decision 0068).
        properties: committed(record),
        ..Component::new(Kind::Application, "atomos")
    };
    let image = Component {
        reference: Some(IMAGE.to_owned()),
        hashes: sha256(&record.image.sha256),
        ..Component::new(Kind::OperatingSystem, record.configuration.clone())
    };
    let metadata = Metadata {
        timestamp: Some(record.built.clone()),
        lifecycles: vec![Lifecycle::Phase {
            phase: "build".to_owned(),
        }],
        tools: Some(Tools {
            components: vec![tool],
        }),
        component: Some(image),
        ..Metadata::default()
    };
    Document {
        serial_number: Some(serial_number(&record.image.sha256)),
        services: Some(services(record)),
        dependencies,
        formulation,
        ..Document::new(metadata, components)
    }
    .written()
}

/// What the image answers on (the record's `services`, one port of a
/// service on one network each), as CycloneDX's services: one for each
/// service on each network, in the order the record first names it.
fn services(record: &Manifest) -> Vec<Service> {
    // Each service on a network, by its first port, with all of its ports.
    let mut grouped: Vec<(&manifest::Service, Vec<&manifest::Service>)> = Vec::new();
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
    (number, (first, ports)): (usize, &(&manifest::Service, Vec<&manifest::Service>)),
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
        properties.push(Property::new(
            PORT,
            format!("{}/{}", served.protocol, served.port),
        ));
        data.extend(served.peer.iter().map(|peer| {
            let other = vec![format!("{}://{}", served.protocol, peer.address)];
            // Seen from the service: the other machine is where what leaves
            // it goes, and where what comes into it is from.
            let (source, destination) = match peer.flow {
                Flow::Outbound => (Vec::new(), other),
                Flow::Inbound => (other, Vec::new()),
                Flow::BiDirectional | Flow::Unknown => (other.clone(), other),
            };
            DataFlow {
                flow: peer.flow,
                classification: peer.data.to_owned(),
                source,
                destination,
            }
        }));
    }
    Service {
        reference: Some(format!(
            "service-{number}-{}-{}",
            identifier(&first.name),
            identifier(&first.network)
        )),
        provider: first.runs_from_atomos.then(|| Entity::named("atomos")),
        endpoints: once_each(endpoints),
        authenticated: ports
            .iter()
            .map(|served| served.authenticated)
            .min()
            .flatten(),
        trust_boundary: Some(ports.iter().any(|served| served.trust_boundary)),
        trust_zone: Some(first.network.clone()),
        data: once_each(data),
        properties: once_each(properties),
        ..Service::new(first.name.clone())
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
        .map(|commit| Property::new(COMMIT, commit.clone()))
        .collect()
}

/// What atomos laid itself, as the component `reference`, supplied by
/// atomos at its version and commit -- the atomos that built the image laid
/// what it was released with: a program, as an application of its file's
/// SHA-256 and place, with the crates the list handed with it names within
/// it ([`crates`]), or [`CRATES`] where none was; the object a step
/// compiled from atomos's own source the same, of no crate; a tree, as data
/// with each of its files within it; the firmware of a release, as firmware
/// at the release's version with each file of it the image holds within it,
/// supplied by its project and not by atomos. None has a package URL:
/// atomos publishes them in no ecosystem a feed knows, and what a feed
/// knows of them is the crates they are built from.
fn own(reference: &str, laid: &Laid, record: &Manifest) -> Component {
    let crates = laid.crates.iter().flatten().map(|linked| Component {
        version: Some(linked.version.clone()),
        scope: Some(match linked.scope {
            manifest::Scope::Required => Scope::Required,
            manifest::Scope::Excluded => Scope::Excluded,
        }),
        hashes: sha256(&linked.sha256),
        purl: Some(format!(
            "pkg:cargo/{}@{}",
            encoded(&linked.name),
            encoded(&linked.version)
        )),
        ..Component::new(Kind::Library, linked.name.clone())
    });
    // A program whose crates are not known says so.
    let unknown = (laid.kind == manifest::Kind::Program && laid.crates.is_none())
        .then(|| Property::new(CRATES, UNKNOWN));
    // A program's or an object's one file is the component; a tree's are
    // within it.
    let (kind, hashes, placed, files) =
        if matches!(laid.kind, manifest::Kind::Tree | manifest::Kind::Firmware) {
            let files = laid.files.iter().map(|file| Component {
                hashes: sha256(&file.sha256),
                ..Component::new(Kind::File, file.path.clone())
            });
            let kind = if laid.kind == manifest::Kind::Firmware {
                Kind::Firmware
            } else {
                Kind::Data
            };
            (kind, Vec::new(), Vec::new(), files.collect())
        } else {
            let hashes = laid.files.iter().flat_map(|file| sha256(&file.sha256));
            let placed = laid
                .files
                .iter()
                .map(|file| Property::new(PATH, file.path.clone()));
            (
                Kind::Application,
                hashes.collect(),
                placed.collect(),
                Vec::new(),
            )
        };
    let part = laid.part.map(|part| Property::new(PART, part));
    Component {
        reference: Some(reference.to_owned()),
        // The firmware's supplier is its project, which the bill names by
        // the release: atomos only laid it.
        supplier: (laid.kind != manifest::Kind::Firmware).then(|| Entity::named("atomos")),
        version: Some(
            laid.version
                .clone()
                .unwrap_or_else(|| record.atomos.to_owned()),
        ),
        hashes,
        properties: committed(record)
            .into_iter()
            .chain(placed)
            .chain(part)
            .chain(unknown)
            .collect(),
        components: crates.chain(files).collect(),
        ..Component::new(kind, laid.name.clone())
    }
}

/// A SHA-256 as CycloneDX lists hashes. Where none is known, the caller
/// lists none.
fn sha256(hex: &str) -> Vec<Hash> {
    vec![Hash {
        algorithm: Algorithm::Sha256,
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
fn installed(reference: &str, package: &manifest::Package, release: &str) -> Component {
    let (supplier, namespace) = match package.built_from {
        Some(_) => (None, "atomos"),
        None => (Some(Entity::named("Debian")), "debian"),
    };
    // Where Debian publishes it: its path on Debian's own network, the same
    // whichever mirror the build machine fetched it from.
    let distribution = package.path.iter().map(|path| ExternalReference {
        kind: "distribution".to_owned(),
        url: crate::mirror::address(path),
        hashes: Vec::new(),
    });
    let source = package.built_from.iter().map(|url| ExternalReference {
        kind: "source-distribution".to_owned(),
        url: url.clone(),
        hashes: Vec::new(),
    });
    Component {
        reference: Some(reference.to_owned()),
        supplier,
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
        ..Component::new(Kind::Library, package.name.clone())
    }
}

/// A Debian package's source package and those it was built using, as
/// CycloneDX's ancestors; none where the record does not know its source,
/// and none for a package atomos built, which is no Debian source package's
/// and whose pedigree, the upstream source it was built from, is still to
/// come (roadmap M15.25).
fn ancestors(package: &manifest::Package, release: &str) -> Option<Pedigree> {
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
                supplier: Some(Entity::named("Debian")),
                version: Some(ancestor.version.clone()),
                purl: Some(format!(
                    "pkg:deb/debian/{}@{}?arch=source&distro={}",
                    encoded(&ancestor.name),
                    encoded(&ancestor.version),
                    encoded(release)
                )),
                properties: vec![Property::new(RELATION, relation.word())],
                ..Component::new(Kind::Library, ancestor.name.clone())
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

    /// Verifies: REQ-SEC-236. Technique: partition, by each of CycloneDX's
    /// four directions. Oracle: specification (seen from the service, the
    /// other machine is where what leaves it goes and where what comes into
    /// it is from; a way both or unknown names it on both sides).
    #[test]
    fn a_peer_is_where_what_flows_in_comes_from_and_where_what_flows_out_goes() {
        use atomos_cyclonedx_form::{DataFlow, Flow};

        use crate::manifest::{Peer, Service};

        let other = "tcp://192.168.10.2".to_owned();
        for (flow, source, destination) in [
            (Flow::Inbound, vec![other.clone()], Vec::new()),
            (Flow::Outbound, Vec::new(), vec![other.clone()]),
            (
                Flow::BiDirectional,
                vec![other.clone()],
                vec![other.clone()],
            ),
            (Flow::Unknown, vec![other.clone()], vec![other.clone()]),
        ] {
            let served = Service {
                name: "backup".to_owned(),
                runs_from_atomos: true,
                network: "lan".to_owned(),
                protocol: "tcp",
                port: 7,
                address: None,
                authenticated: Some(true),
                trust_boundary: false,
                peer: Some(Peer {
                    address: "192.168.10.2".to_owned(),
                    flow,
                    data: "backups",
                }),
            };
            assert_eq!(
                super::service((0, &(&served, vec![&served]))).data,
                [DataFlow {
                    flow,
                    classification: "backups".to_owned(),
                    source,
                    destination,
                }],
                "{flow:?}"
            );
        }
    }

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
