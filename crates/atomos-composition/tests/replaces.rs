// SPDX-License-Identifier: Apache-2.0

//! A declared file or link drawn into the composition (decision 0275 point
//! 5 (b) to (d); roadmap M3.139): the owner and the writer of a path are two
//! facts, and `replaces` is held to the list of the component that ships
//! the path. Over every combination of who ships the path (a package of
//! Debian's, a package atomos builds, a build product, nobody), whether
//! the resource says `replaces` and whether it is a file or a link, the
//! record gives exactly point 5 (b)'s verdict: the resource writes a
//! package's file only by `replaces`, and is then its writer beside the
//! package, its owner; it owns a file nobody ships, and says no `replaces`
//! there; and it writes over no build product's.

mod common;

use atomos_composition::resource::{Content, Download, File, Link, Mode, Owner, Reviewed};
use atomos_composition::{
    Attributes, Builder, Composition, Declared, Derivation, Error, Frame, Node, Provenance,
    Resource,
};
use atomos_graph::Relation;
use atomos_objects::{HttpsUrl, Name, NormalPath, TreePath};

use common::{node, reason};

/// The path every case draws.
const PATH: &str = "/usr/lib/os-release";

/// The file node at it.
const FILE: &str = "file:system:/usr/lib/os-release";

/// Who ships the path before the resource is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shipper {
    /// A package of Debian's archive.
    Debian,
    /// A package atomos builds.
    Local,
    /// A build step's product.
    Product,
    /// Nobody.
    Nobody,
}

impl Shipper {
    /// Every shipper, once.
    const EVERY: [Self; 4] = [Self::Debian, Self::Local, Self::Product, Self::Nobody];

    /// Its component's text, where there is one.
    fn component(self) -> Option<&'static str> {
        match self {
            Self::Debian => Some("component:debian:base-files_13.8_amd64"),
            Self::Local => Some("component:local:base-files@0.1.0"),
            Self::Product => Some("component:product:os-release"),
            Self::Nobody => None,
        }
    }
}

/// A name the vocabulary takes, or a panic naming why not.
fn vocabulary_name(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// The resource a case declares at [`PATH`]: a file or a link.
fn resource(link: bool, replaces: bool) -> Resource {
    let path =
        NormalPath::read(PATH).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if link {
        Resource::Link(Link {
            path,
            target: TreePath::read("/usr/share/atomos/os-release")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            replaces,
        })
    } else {
        Resource::File(File {
            path,
            content: Content::Lines(Vec::new()),
            mode: Mode::READ_BY_ALL,
            owner: Owner {
                user: vocabulary_name("root"),
                group: vocabulary_name("root"),
            },
            replaces,
        })
    }
}

/// The resource's component's text.
fn component(link: bool) -> String {
    let kind = if link { "link" } else { "file" };
    format!("component:resource:{kind}:path:{PATH}")
}

/// The composition `shipper` ships the path in, with `declared` drawn into
/// it by its declaration.
fn drawn_beside_its_shipper(shipper: Shipper, declared: &Declared) -> Result<Composition, Error> {
    let mut builder = Builder::new();
    if let Some(shipping) = shipper.component() {
        let derivation = if shipper == Shipper::Product {
            Derivation::Product
        } else {
            Derivation::Listed
        };
        builder
            .node(node(shipping))
            .node(node(FILE))
            .edge(
                node(shipping),
                Relation::Contains,
                node(FILE),
                reason(derivation, ""),
            )
            .attributes(
                node(FILE),
                Attributes {
                    kind: Some(atomos_composition::FileKind::Data),
                    ..Attributes::default()
                },
            );
    }
    builder.declared(declared);
    builder.build()
}

/// Verifies: REQ-RESOURCE-82. Technique: combinatorial -- every shipper,
/// with and without `replaces`, a file and a link. Oracle: decision 0275
/// point 5 (b) (owner and writer two facts; a writer only over a
/// package's file, by `replaces`), decision 0264 C1 (one owner) and §11c.
#[test]
fn replaces_is_held_to_the_list_of_the_component_that_ships_the_path() {
    let declared = |link, replaces| Declared {
        resource: resource(link, replaces),
        provenance: Provenance::new(Frame {
            module: vocabulary_name("identity"),
            instance: vocabulary_name("identity"),
        }),
    };
    for link in [false, true] {
        let written = node(&component(link));
        for shipper in Shipper::EVERY {
            for replaces in [false, true] {
                let made = drawn_beside_its_shipper(shipper, &declared(link, replaces));
                let case = format!("{shipper:?}, replaces {replaces}, link {link}");
                held_to_0275_point_5_b((shipper, replaces), &written, made, &case);
            }
        }
    }
}

/// Verifies: REQ-RESOURCE-82. Technique: partition -- a download, which no
/// object identifies, drawn alone; a node given one attribute twice with
/// two values. Oracle: decision 0275 point 5 (c) (a resource is a component
/// by its identity; a download has none) and the record's one value of an
/// attribute.
#[test]
fn a_download_draws_nothing_and_an_attribute_has_one_value() {
    let mut builder = Builder::new();
    builder.declared(&Declared {
        resource: Resource::Download(Download {
            name: vocabulary_name("ca"),
            url: HttpsUrl::read("https://example.org/ca.crt")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            reviewed: Reviewed::Unreviewed,
        }),
        provenance: Provenance::new(Frame {
            module: vocabulary_name("trust"),
            instance: vocabulary_name("trust"),
        }),
    });
    let made = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(made.graph().nodes().count(), 0);
    let mut twice = Builder::new();
    let package = node("component:debian:base-files_13.8_amd64");
    twice
        .node(package.clone())
        .node(node(FILE))
        .edge(
            package,
            Relation::Contains,
            node(FILE),
            reason(Derivation::Listed, ""),
        )
        .attributes(
            node(FILE),
            Attributes {
                sha256: Some([1; 32]),
                ..Attributes::default()
            },
        )
        .attributes(
            node(FILE),
            Attributes {
                sha256: Some([2; 32]),
                ..Attributes::default()
            },
        );
    let refused: Result<(), Node> = twice.build().map(drop).map_err(|error| {
        assert_eq!(
            atomos_error::said(&error),
            format!("{FILE} is given one attribute twice, with two different values")
        );
        node(FILE)
    });
    assert_eq!(refused, Err(node(FILE)));
}

/// Verifies: REQ-RESOURCE-82. Technique: metamorphic -- one resource two
/// module chains declared, drawn in either order, against each chain
/// drawn alone. Oracle: REQ-RESOURCE-37 (equal declarations are one
/// resource with every chain that made it): one record, its provenance
/// every instance of both, whichever is drawn first.
#[test]
fn a_resource_two_chains_declare_is_one_whose_provenance_is_both() {
    let by = |outer: &str, inner: Option<&str>| {
        let outermost = Provenance::new(Frame {
            module: vocabulary_name(outer),
            instance: vocabulary_name(outer),
        });
        let provenance = match inner {
            Some(inner) => outermost.through(Frame {
                module: vocabulary_name(inner),
                instance: vocabulary_name(inner),
            }),
            None => outermost,
        };
        Declared {
            resource: resource(false, true),
            provenance,
        }
    };
    let (identity, release) = (by("identity", None), by("release", Some("identity")));
    let both = |first: &Declared, second: &Declared| {
        let mut builder = Builder::new();
        builder
            .node(node("component:debian:base-files_13.8_amd64"))
            .node(node(FILE))
            .edge(
                node("component:debian:base-files_13.8_amd64"),
                Relation::Contains,
                node(FILE),
                reason(Derivation::Listed, ""),
            );
        builder
            .declared(first)
            .declared(second)
            .attributes(node(&component(false)), Attributes::default());
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let (one, other) = (both(&identity, &release), both(&release, &identity));
    assert_eq!(one.canonical(), other.canonical());
    assert_eq!(
        one.attributes(&node(&component(false)))
            .map(|held| held.provenance.clone()),
        Some(vec![
            node("intent:module:identity"),
            node("intent:module:release"),
        ])
    );
}

/// Verifies: REQ-RESOURCE-82. Technique: partition over what a
/// declaration draws -- a resource of no file (a directory), one that
/// contributes to its kind's aggregate (a group), one that contributes to
/// another's (a drop-in's directive to its unit's drop-ins), read from a
/// catalogue. Oracle: decision 0275 point 5 (b) to (d): a contribution
/// its kind's aggregate holds is contained, another is not; only a file
/// or a link draws the system tree's file.
#[test]
fn a_declaration_draws_its_claims_and_its_kind_s_contributions_alone() {
    let catalogue = atomos_composition::Catalogue::read(
        "atomos-catalogue\ndeclarations 3\n\
         (directory /srv/data 0750 (owner root root) yes)\t(data/data)\n\
         (drop-in nftables.service atomos ((Service ((Environment (A=1))))))\t(firewall/firewall)\n\
         (group render allocated)\t(desktop/desktop)\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut builder = Builder::new();
    for declared in catalogue.declared() {
        builder.declared(declared);
    }
    let made = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let graph = made.graph();
    let holders = |object: &str| {
        graph.node(&node(object)).map(|at| {
            graph
                .dependents(at)
                .map(|step| step.from.to_string())
                .collect::<Vec<_>>()
        })
    };
    let directory = holders("object:path:/srv/data/").unwrap_or_default();
    assert!(
        matches!(&directory[..], [one] if one.starts_with("component:resource:directory:")),
        "{directory:?}"
    );
    assert_eq!(
        holders("object:group:render"),
        Some(vec!["component:resource:group:group:render".to_owned()])
    );
    assert_eq!(
        holders("object:unit:nftables.service#Service.Environment"),
        None
    );
    assert!(
        !made.canonical().contains("file:system:"),
        "{}",
        made.canonical()
    );
}

/// The verdict of 0275 point 5 (b) on `made`, the record of `shipper`'s
/// file written by the resource `written`, with `replaces` said or not.
fn held_to_0275_point_5_b(
    (shipper, replaces): (Shipper, bool),
    written: &Node,
    made: Result<Composition, Error>,
    case: &str,
) {
    match (shipper, replaces) {
        (Shipper::Debian | Shipper::Local, true) => {
            let made =
                made.unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
            let package = node(shipper.component().unwrap_or_default());
            assert_eq!(made.owner(&node(FILE)), Some(&package), "{case}");
            assert_eq!(
                made.attributes(&node(FILE)),
                Some(&Attributes {
                    kind: Some(atomos_composition::FileKind::Data),
                    writer: Some(written.clone()),
                    ..Attributes::default()
                }),
                "{case}: the package's kind and the resource's writing, joined"
            );
            assert_eq!(
                made.attributes(written).map(|held| held.provenance.clone()),
                Some(vec![node("intent:module:identity")]),
                "{case}"
            );
        }
        (Shipper::Debian | Shipper::Local, false) => {
            let refused = made
                .map(drop)
                .map_err(|error| (error.rule(), error.class(), atomos_error::said(&error)));
            assert_eq!(
                refused,
                Err((
                    "C-COMPOSITION-9",
                    "C",
                    format!(
                        "{written} writes {FILE}, which {} ships: a resource takes \
                         the place of a package's file only where it says \
                         `replaces`, and is then its writer beside the package, its \
                         owner (decision 0275 point 5 (b))",
                        shipper.component().unwrap_or_default()
                    )
                )),
                "{case}"
            );
        }
        (Shipper::Nobody, false) => {
            let made =
                made.unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
            assert_eq!(made.owner(&node(FILE)), Some(written), "{case}");
        }
        (Shipper::Nobody, true) => {
            let refused = made
                .map(drop)
                .map_err(|error| (error.rule(), atomos_error::said(&error)));
            assert_eq!(
                refused,
                Err((
                    "C-COMPOSITION-9",
                    format!(
                        "{written} says it replaces {FILE}, which no package ships: \
                         it is the file's owner, and says no `replaces`"
                    )
                )),
                "{case}"
            );
        }
        (Shipper::Product, true) => {
            let refused = made
                .map(drop)
                .map_err(|error| (error.rule(), atomos_error::said(&error)));
            assert_eq!(
                refused,
                Err((
                    "C-COMPOSITION-9",
                    format!(
                        "{written} cannot be the writer of {FILE}: a writer is a \
                         resource that claims the file's path and decides it over a \
                         package's"
                    )
                )),
                "{case}"
            );
        }
        (Shipper::Product, false) => {
            // Two owners of one file, or a claim of a path whose
            // file another ships: either is 0264's C1 and 0275's
            // one claimant, said by its first rule met.
            let refused = made.map(drop).map_err(|error| error.rule());
            assert!(
                matches!(refused, Err("C-COMPOSITION-1" | "C-COMPOSITION-8")),
                "{case}: {refused:?}"
            );
        }
    }
}
