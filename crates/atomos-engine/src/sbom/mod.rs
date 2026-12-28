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
//! built from ([`crates`]), and the project's own fonts, each under the
//! licence the project names (D-20261227-1526-29) -- and what it answers
//! on, its services (roadmap M4.113): every opening of its configuration's,
//! as the record keeps it, with its zone of trust, whether its callers
//! prove who they are and the machine of the project it is opened for, so
//! that whoever receives the image knows its surface of attack without
//! taking it apart (decision 0281, Q10). The package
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
//! What a step downloaded and laid into the image as it is is a component
//! too (decision 0047; roadmap M4.82, M15.69): by its name, its version and
//! its publisher's package URL -- a generic one of its SHA-256 and address
//! where the publisher has none --, the SHA-256 the image holds at its place
//! and where it was published; a program of data. A Go program names within
//! it the Go that built it, as `pkg:golang/stdlib`, and every module its own
//! build information names as `pkg:golang/<module>@<version>` -- the module
//! whose code it holds, a replacement's in the place of the module it
//! replaces, the module replaced said beside it ([`REPLACES`], or
//! [`DIRECTORY`] for a directory) -- so that the advisory step holds each to
//! the Go ecosystem's records; and what it carries that no reader opens is
//! said beside it ([`CARRIED`]), not left out unsaid.
//!
//! The same image and the same documents it refers to give the same
//! document: the serial number is made from the image's own hash and the
//! digests of the documents it refers to (decision 0046 as decision 0281
//! amends it), and nothing in it is read from a clock.

pub mod crates;

use atomos_cyclonedx_form::{
    Algorithm, Component, DataFlow, Dependency, Document, Entity, ExternalReference, Flow, Formula,
    Hash, Kind, Licensed, Lifecycle, Metadata, Pedigree, Property, Scope, Service, Tools,
};
use atomos_security_documents::cyclonedx::{
    CARRIED, CRATES, DIRECTORY, PART, PORT, RELATION, REPLACES, Relation, UNKNOWN,
};

use crate::manifest::{self, Copied, Downloaded, Laid, Manifest};

/// The `bom-ref` of the image, which the document describes.
const IMAGE: &str = "image";

/// The `bom-ref` of the base layer a container image is packed on.
const BASE_LAYER: &str = "base-layer";

/// The property naming the commit atomos was built from (decision 0068):
/// of the `atomos` that built the image, and of each of its programs the
/// image holds. CycloneDX has no field of its own for a revision.
const COMMIT: &str = "atomos:commit";

/// The property naming where in its part a file atomos laid is.
const PATH: &str = "atomos:path";

/// The property naming what a link a copy laid points at, exactly as it
/// is stored (roadmap M4.105): a link has no bytes of its own to hash.
const TARGET: &str = "atomos:target";

/// The property naming the runtime output of a recipe that declared a file
/// or a link the image took of the line (roadmap M24.21), by its path.
const OUTPUT: &str = "atomos:output";

/// The property naming a project's font's embedding right, as the project
/// names it and every face of it states it.
const EMBEDDING: &str = "atomos:embedding";

/// The property naming a face a project's font file holds, its family and
/// style, once for each face.
const FACE: &str = "atomos:face";

/// The property naming a face that a document may embed only whole, never a
/// subset of: its family and style.
const WHOLE_ONLY: &str = "atomos:embedding-whole-only";

/// The property naming a face of which a document may embed only the
/// bitmaps: its family and style.
const BITMAPS_ONLY: &str = "atomos:embedding-bitmaps-only";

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
    // identifier apart; and what the configuration copied, each copy with
    // the documents its supplier attached.
    for laid in &record.laid {
        let reference = format!("laid-{}-{}", laid.kind.word(), identifier(&laid.name));
        components.push(own(&reference, laid, record));
        contained.push(reference);
    }
    // And each recipe of the line whose runtime part met a step's need
    // (roadmap M24.21), at its version.
    for taken in &record.taken {
        let reference = format!("taken-{}", identifier(&taken.recipe));
        components.push(line_recipe(&reference, taken));
        contained.push(reference);
    }
    brought(record, &mut components, &mut contained);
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
        serial_number: Some(serial_number(&record.image.sha256, &referenced(record))),
        services: Some(services(record)),
        dependencies,
        formulation,
        ..Document::new(metadata, components)
    }
    .written()
}

/// The bill of materials of one container image of atomos's own the
/// build `record` describes packed (decision 0046; roadmap M15.27), as
/// JSON: the image, by the SHA-256 of its manifest; the program it runs,
/// as [`cyclonedx`] names a program atomos laid, with the crates it is
/// built from; and the base layer it is packed on, by its digest (roadmap
/// M15.132) -- what the base holds is the base's own bill's to say. Made
/// from the record and nothing else, its serial number from the image's
/// manifest; nothing of `image`'s bill goes into it.
#[must_use]
pub fn container(record: &Manifest, image: &manifest::Container) -> String {
    let hex = |digest: &str| digest.trim_start_matches("sha256:").to_owned();
    let manifest = hex(&image.manifest);
    let program = format!("program-{}", identifier(&image.program.name));
    let base = record
        .containers
        .as_ref()
        .map_or_else(String::new, |containers| hex(&containers.base));
    let components = vec![
        own(&program, &image.program, record),
        Component {
            reference: Some(BASE_LAYER.to_owned()),
            supplier: Some(Entity::named("atomos")),
            hashes: sha256(&base),
            ..Component::new(Kind::File, "the release's base layer")
        },
    ];
    let dependencies = vec![Dependency {
        reference: IMAGE.to_owned(),
        depends_on: vec![BASE_LAYER.to_owned(), program],
    }];
    let tool = Component {
        version: Some(record.atomos.to_owned()),
        properties: committed(record),
        ..Component::new(Kind::Application, "atomos")
    };
    let metadata = Metadata {
        timestamp: Some(record.built.clone()),
        lifecycles: vec![Lifecycle::Phase {
            phase: "build".to_owned(),
        }],
        tools: Some(Tools {
            components: vec![tool],
        }),
        component: Some(Component {
            reference: Some(IMAGE.to_owned()),
            supplier: Some(Entity::named("atomos")),
            hashes: sha256(&manifest),
            ..Component::new(Kind::Container, image.name.clone())
        }),
        ..Metadata::default()
    };
    Document {
        serial_number: Some(serial_number(&manifest, &[])),
        dependencies,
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
    let unknown = (laid.kind == atomos_concordance::Kind::Program && laid.crates.is_none())
        .then(|| Property::new(CRATES, UNKNOWN));
    // A program's or an object's one file is the component; a tree's are
    // within it.
    let (kind, hashes, placed, files) = if matches!(
        laid.kind,
        atomos_concordance::Kind::Tree | atomos_concordance::Kind::Firmware
    ) {
        let files = laid.files.iter().map(|file| Component {
            hashes: sha256(&file.sha256),
            ..Component::new(Kind::File, file.path.clone())
        });
        let kind = if laid.kind == atomos_concordance::Kind::Firmware {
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
        supplier: (laid.kind != atomos_concordance::Kind::Firmware)
            .then(|| Entity::named("atomos")),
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

/// A recipe of the line whose runtime part the image took (roadmap M24.21),
/// as the component `reference`: a library at the recipe's version,
/// supplied by atomos, whose line built it, with each file it laid within
/// it by its SHA-256 and each link by its target ([`TARGET`]), each naming
/// the output that declared it ([`OUTPUT`]). Its package URL is of the
/// generic type under atomos's namespace (`pkg:generic/atomos/...`): the
/// line publishes its recipes in no ecosystem a feed knows, and a scan
/// holds it to Debian's feeds as the source package of its upstream where
/// it knows that (`atomos_scan::upstream::LINE`), and names it not
/// assessed where it does not, never passing over it.
fn line_recipe(reference: &str, taken: &manifest::Taken) -> Component {
    let files = taken.files.iter().map(|file| Component {
        hashes: sha256(&file.sha256),
        properties: vec![Property::new(OUTPUT, file.output.clone())],
        ..Component::new(Kind::File, file.path.clone())
    });
    let links = taken.links.iter().map(|link| Component {
        properties: vec![
            Property::new(TARGET, link.target.clone()),
            Property::new(OUTPUT, link.output.clone()),
        ],
        ..Component::new(Kind::File, link.path.clone())
    });
    Component {
        reference: Some(reference.to_owned()),
        supplier: Some(Entity::named("atomos")),
        version: Some(taken.version.clone()),
        purl: Some(format!(
            "pkg:generic/atomos/{}@{}",
            encoded(&taken.recipe),
            encoded(&taken.version)
        )),
        components: files.chain(links).collect(),
        ..Component::new(Kind::Library, taken.recipe.clone())
    }
}

/// What the configuration brought into the image: each copy, each
/// download and each of the project's own fonts, in that order, into
/// `components`, and each one's reference into `contained`.
fn brought(record: &Manifest, components: &mut Vec<Component>, contained: &mut Vec<String>) {
    let mut each = |component: Component| {
        contained.extend(component.reference.clone());
        components.push(component);
    };
    for (number, copied) in record.copied.iter().enumerate() {
        each(copy(number, copied));
    }
    for (number, downloaded) in record.downloaded.iter().enumerate() {
        each(download(number, downloaded));
    }
    for (number, font) in record.fonts.iter().enumerate() {
        each(project_font(number, font));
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
            kind: document.kind.to_owned(),
            url: reference_of(&document.from),
            hashes: sha256(&document.sha256),
        })
        .collect();
    let file = |file: &crate::manifest::LaidFile| Component {
        hashes: sha256(&file.sha256),
        ..Component::new(Kind::File, file.path.clone())
    };
    let target = |link: &crate::manifest::LaidLink| Property::new(TARGET, link.target.clone());
    let link = |link: &crate::manifest::LaidLink| Component {
        properties: vec![target(link)],
        ..Component::new(Kind::File, link.path.clone())
    };
    let placed = Property::new(PATH, copied.to.clone());
    let (kind, hashes, components, linked) = if copied.tree {
        let within = copied
            .files
            .iter()
            .map(file)
            .chain(copied.links.iter().map(link));
        (Kind::Data, Vec::new(), within.collect(), Vec::new())
    } else {
        let hashes = copied.files.iter().flat_map(|file| sha256(&file.sha256));
        let linked = copied.links.iter().map(target);
        (Kind::File, hashes.collect(), Vec::new(), linked.collect())
    };
    Component {
        reference: Some(format!(
            "copied-{number}-{}",
            identifier(copied.to.trim_start_matches('/'))
        )),
        hashes,
        external_references,
        properties: std::iter::once(placed).chain(linked).collect(),
        components,
        ..Component::new(kind, copied.to.clone())
    }
}

/// What a step downloaded and laid (roadmap M15.69): an application of
/// its name, version, package URL and the SHA-256 the image holds at its
/// place, or data, with where its publisher published it, what it carries
/// unread, and -- a Go program -- its Go and its modules within it
/// ([`go_components`]).
fn download(number: usize, downloaded: &Downloaded) -> Component {
    let kind = if downloaded.program {
        Kind::Application
    } else {
        Kind::Data
    };
    let carried = downloaded
        .carried
        .iter()
        .map(|carried| Property::new(CARRIED, carried.clone()));
    Component {
        reference: Some(format!(
            "download-{number}-{}",
            identifier(&downloaded.name)
        )),
        version: downloaded.version.clone(),
        hashes: sha256(&downloaded.sha256),
        purl: Some(downloaded.purl.clone()),
        external_references: vec![ExternalReference {
            kind: "distribution".to_owned(),
            url: downloaded.url.clone(),
            hashes: Vec::new(),
        }],
        properties: std::iter::once(Property::new(PATH, downloaded.path.clone()))
            .chain(carried)
            .collect(),
        components: downloaded.go.iter().flat_map(go_components).collect(),
        ..Component::new(kind, downloaded.name.clone())
    }
}

/// A Go program's Go and modules, as components within it: the standard
/// library at the Go that built it, the main module, and every module it
/// links -- each as the module whose code it holds, at its version, a
/// module replaced by another named by the module it requires and said
/// replaced ([`REPLACES`]), one replaced by a directory of no version and
/// said so ([`DIRECTORY`]); a version Go writes for a module built from its
/// own checkout, `(devel)`, is none.
fn go_components(go: &manifest::GoProgram) -> Vec<Component> {
    let library = Component {
        version: Some(go.go.clone()),
        purl: Some(format!("pkg:golang/stdlib@{}", encoded(&go.go))),
        ..Component::new(Kind::Library, "stdlib")
    };
    let module = |module: &manifest::GoModule| {
        let (path, version) = module.linked();
        let version = version.filter(|version| *version != "(devel)");
        let (named, property) = match (&module.replaced_by, version) {
            (Some(_), Some(_)) if path != module.path => {
                (path, Some(Property::new(REPLACES, module.path.clone())))
            }
            (Some(directory), None) => (
                module.path.as_str(),
                Some(Property::new(DIRECTORY, directory.path.clone())),
            ),
            _ => (path, None),
        };
        let at = version.map_or_else(String::new, |version| format!("@{}", encoded(version)));
        Component {
            version: version.map(str::to_owned),
            purl: Some(format!("pkg:golang/{}{at}", reference_of(named))),
            properties: property.into_iter().collect(),
            ..Component::new(Kind::Library, module.path.clone())
        }
    };
    std::iter::once(library)
        .chain(go.main.iter().map(module))
        .chain(go.modules.iter().map(module))
        .collect()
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

/// A font of the project's the image carries (D-20261227-1526-29): a file
/// of its SHA-256 and place, supplied by nobody named -- the project brings
/// it -- under the licence the project names it under, with its embedding
/// right and each face it holds, and the conditions a face sets on
/// embedding it.
fn project_font(number: usize, font: &manifest::Font) -> Component {
    let face = |face: &manifest::FontFace| {
        format!("{} {}", face.family, face.style)
            .trim_end()
            .to_owned()
    };
    let faces = font
        .faces
        .iter()
        .map(|held| Property::new(FACE, face(held)));
    let whole = font
        .faces
        .iter()
        .filter(|held| held.whole_only)
        .map(|held| Property::new(WHOLE_ONLY, face(held)));
    let bitmaps = font
        .faces
        .iter()
        .filter(|held| held.bitmaps_only)
        .map(|held| Property::new(BITMAPS_ONLY, face(held)));
    Component {
        reference: Some(format!(
            "font-{number}-{}",
            identifier(font.path.trim_start_matches('/'))
        )),
        hashes: sha256(&font.sha256),
        licenses: vec![Licensed {
            expression: font.licence.clone(),
        }],
        properties: [
            Property::new(PATH, font.path.clone()),
            Property::new(EMBEDDING, font.embedding),
        ]
        .into_iter()
        .chain(faces)
        .chain(whole)
        .chain(bitmaps)
        .collect(),
        ..Component::new(Kind::File, font.path.clone())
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

/// A component of a package URL: RFC 3986's unreserved characters as they
/// are, and every other byte as `%XX` by the one encoder (decision 0366)
/// -- an epoch's `:` and a version's `+` included.
pub(crate) fn encoded(text: &str) -> String {
    atomos_uri::percent::write(text.as_bytes(), atomos_uri::percent::UNRESERVED)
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

    /// Verifies: REQ-CONTAINER-105. Technique: specification-based, one
    /// image of a record. Oracle: specification -- CycloneDX's container
    /// component, named by the image's manifest digest, made of the
    /// program packed and the release's base layer, each by its SHA-256,
    /// and the record naming the bill by the SHA-256 of its bytes among the
    /// bills it names as its build's (roadmap M4.105).
    #[test]
    fn a_container_image_s_bill_names_its_program_and_its_base_layer() {
        use atomos_concordance::Kind;

        use crate::manifest::{Container, Containers, Laid, LaidFile};

        let image = Container {
            name: "pools".to_owned(),
            manifest: format!("sha256:{}", "ab".repeat(32)),
            configuration: format!("sha256:{}", "ef".repeat(32)),
            layers: vec![format!("sha256:{}", "cd".repeat(32))],
            program: Laid {
                name: "atomos-pools".to_owned(),
                kind: Kind::Program,
                part: None,
                files: vec![LaidFile {
                    path: "usr/bin/atomos-pools".to_owned(),
                    sha256: "01".repeat(32),
                }],
                crates: None,
                version: None,
            },
            bill: String::new(),
        };
        let mut record = crate::manifest::tests::a_record();
        record.containers = Some(Containers {
            base: format!("sha256:{}", "cd".repeat(32)),
            images: vec![image.clone()],
        });
        let record = record.writing();
        let bill = super::container(&record, &image);
        let named = record
            .containers
            .as_ref()
            .map(|containers| &containers.images[0].bill);
        assert_eq!(named, Some(&crate::manifest::digest(bill.as_bytes())));
        // Read as atomos's by the record's naming it, beside the image's.
        let written = crate::manifest::bills_written(record.json().as_bytes()).expect("a record");
        assert_eq!(written.len(), 2);
        assert_eq!(written[1], crate::manifest::digest(bill.as_bytes()));
        let read: atomos_json::Value = atomos_json::from_str(&bill).expect("JSON");
        let component = &read["metadata"]["component"];
        assert_eq!(component["type"], "container");
        assert_eq!(component["name"], "pools");
        assert_eq!(component["hashes"][0]["content"], "ab".repeat(32).as_str());
        let components = read["components"].as_array().expect("components");
        let hashed: Vec<(&str, &str)> = (components.iter())
            .map(|component| {
                (
                    component["bom-ref"].as_str().unwrap_or_default(),
                    component["hashes"][0]["content"]
                        .as_str()
                        .unwrap_or_default(),
                )
            })
            .collect();
        let (program, base) = ("01".repeat(32), "cd".repeat(32));
        assert_eq!(
            hashed,
            [
                ("program-atomos-pools", program.as_str()),
                (super::BASE_LAYER, base.as_str())
            ]
        );
        assert_eq!(
            read["dependencies"],
            atomos_json::json!([{
                "ref": super::IMAGE,
                "dependsOn": [super::BASE_LAYER, "program-atomos-pools"],
            }])
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// D-20261231-2152's check 4, both C libraries in the bill: a record of
    /// Debian's C library that took two recipes of the line, the line's C
    /// library with a link among them -- each recipe a library of its
    /// version supplied by atomos, of a generic package URL, the image
    /// depending on it, each file within it by its SHA-256 and each link by
    /// its target, each naming its declaring output, beside Debian's C
    /// library by its Debian package URL; the line's C library left out of
    /// the bill fails this.
    #[test]
    fn the_bill_names_each_recipe_the_image_took_of_the_line() {
        use crate::manifest::{Package, Source, Taken, TakenFile, TakenLink};

        let mut record = crate::manifest::tests::a_record();
        record.release = "trixie".to_owned();
        record.packages = vec![Package {
            name: "libc6".to_owned(),
            version: "2.41-12".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: Some(Source {
                name: "glibc".to_owned(),
                version: "2.41-12".to_owned(),
            }),
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }];
        record.taken = vec![
            Taken {
                recipe: "glibc".to_owned(),
                version: "2.41".to_owned(),
                files: vec![TakenFile {
                    path: "usr/lib/libc.so.6".to_owned(),
                    sha256: "0a".repeat(32),
                    output: "/usr/lib/libc.so.6".to_owned(),
                }],
                links: vec![TakenLink {
                    path: "usr/lib64/ld-linux-x86-64.so.2".to_owned(),
                    target: "../lib/ld-linux-x86-64.so.2".to_owned(),
                    output: "/usr/lib64/ld-linux-x86-64.so.2".to_owned(),
                }],
            },
            Taken {
                recipe: "k3s".to_owned(),
                version: "1.33.1".to_owned(),
                files: vec![TakenFile {
                    path: "usr/bin/k3s".to_owned(),
                    sha256: "0b".repeat(32),
                    output: "/usr/bin/k3s".to_owned(),
                }],
                links: Vec::new(),
            },
        ];
        let read: atomos_json::Value =
            atomos_json::from_str(&super::cyclonedx(&record)).expect("JSON");
        let components = read["components"].as_array().expect("components");
        let took: Vec<&atomos_json::Value> = (components.iter())
            .filter(|component| {
                (component["bom-ref"].as_str()).is_some_and(|named| named.starts_with("taken-"))
            })
            .collect();
        assert_eq!(took.len(), 2, "{components:?}");
        let glibc = took[0];
        assert_eq!(
            (&glibc["bom-ref"], &glibc["type"], &glibc["name"]),
            (&"taken-glibc".into(), &"library".into(), &"glibc".into())
        );
        assert_eq!(glibc["version"], "2.41");
        assert_eq!(glibc["supplier"]["name"], "atomos");
        assert_eq!(glibc["purl"], "pkg:generic/atomos/glibc@2.41");
        let debian = (components.iter())
            .find(|component| component["name"] == "libc6")
            .expect("Debian's C library");
        assert_eq!(
            debian["purl"],
            "pkg:deb/debian/libc6@2.41-12?arch=amd64&distro=trixie"
        );
        assert_eq!(glibc["components"][0]["name"], "usr/lib/libc.so.6");
        assert_eq!(
            glibc["components"][0]["hashes"][0]["content"],
            "0a".repeat(32).as_str()
        );
        assert_eq!(
            glibc["components"][0]["properties"],
            atomos_json::json!([{"name": super::OUTPUT, "value": "/usr/lib/libc.so.6"}])
        );
        assert_eq!(
            glibc["components"][1]["properties"],
            atomos_json::json!([
                {"name": super::TARGET, "value": "../lib/ld-linux-x86-64.so.2"},
                {"name": super::OUTPUT, "value": "/usr/lib64/ld-linux-x86-64.so.2"},
            ])
        );
        assert_eq!(
            (&took[1]["name"], &took[1]["version"]),
            (&"k3s".into(), &"1.33.1".into())
        );
        let image = &read["dependencies"][0];
        assert_eq!(image["ref"], super::IMAGE);
        let depended = image["dependsOn"].as_array().expect("depends");
        for named in ["taken-glibc", "taken-k3s"] {
            assert!(
                depended.iter().any(|each| each == named),
                "{named}: {depended:?}"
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
