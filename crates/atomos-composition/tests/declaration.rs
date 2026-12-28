// SPDX-License-Identifier: Apache-2.0

//! The resource vocabulary held to decision 0275 (roadmap M3.136): every
//! kind of the closed set derives its footprint, place, grants, identity
//! and canonical text from its parameters; a resource and an object read
//! back from their texts as themselves; equal declarations have equal
//! digests and different ones different digests; two spellings of one
//! object are one object; a subtree includes exactly what lies below it;
//! and a catalogue has one text and one digest whatever order it was
//! handed in.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_composition::resource::{
    Account, BootCritical, Class, Cmdline, Command, Content, Credential, Directory, Download,
    DropIn, Edit, Enablement, File, Form, Format, Group, Identifier, KernelModule, Link, Mode,
    Opening, Output, Owner, Owns, Piece, Setting, Start, Structured, Sysctl, Tmpfiles, Unit, Value,
};
use atomos_composition::{
    Builder, Catalogue, Claim, Declared, Derivation, Error, Footprint, Frame, Grants, NoCatalogue,
    Node, Place, Provenance, Read, Resolved, Resource, ResourceKind,
};
use atomos_graph::Relation;
use atomos_objects::{
    Aggregate, Core, DeviceName, DropInTarget, Endpoint, HttpsUrl, InetSocket, Line, Lock,
    ModuleName, Name, NetworkNamespace, NormalPath, Object, ParameterName, Port, ProjectPath,
    SectionName, Sharing, SocketKey, SysctlKey, TreePath, UnitName, Variable, Word,
};
use proptest::prelude::{
    BoxedStrategy, Just, Strategy, any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

use common::{node, reason};

fn valid_name(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The structured value `form` is.
fn structured_of(form: Form) -> Structured {
    Structured::new(form).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn line(text: &str) -> Line {
    Line::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn unit(text: &str) -> UnitName {
    UnitName::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn path(text: &str) -> NormalPath {
    NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn section(text: &str) -> SectionName {
    SectionName::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn mode(text: &str) -> Mode {
    Mode::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn owner(user: &str, group: &str) -> Owner {
    Owner {
        user: valid_name(user),
        group: valid_name(group),
    }
}

/// A section of directives, each a value of text alone.
fn directives(
    entries: &[(&str, &[(&str, &str)])],
) -> BTreeMap<SectionName, Vec<(atomos_objects::DirectiveName, Value)>> {
    entries
        .iter()
        .map(|(name, directives)| {
            (
                section(name),
                directives
                    .iter()
                    .map(|(directive, value)| {
                        (
                            atomos_objects::DirectiveName::read(directive)
                                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                            Value::text(line(value)),
                        )
                    })
                    .collect(),
            )
        })
        .collect()
}

/// A footprint written out: each claim, read and need as a line of text.
fn written(footprint: &Footprint) -> (Vec<String>, Vec<String>, Vec<String>) {
    let claims = footprint
        .claims
        .iter()
        .map(|claim| match claim {
            Claim::Exclusive(object) => format!("exclusive {object}"),
            Claim::Contributes { to, at } => format!("{to} {at}"),
        })
        .collect();
    let reads = footprint
        .reads
        .iter()
        .map(|read| match read {
            Read::Path(path) => format!("path {path}"),
            Read::Listing(path) => format!("listing {path}"),
            Read::Absence(path) => format!("absence {path}"),
            Read::Object(object) => format!("object {object}"),
            Read::Project(path) => format!("project {path}"),
            Read::Contributions(aggregate) => format!("contributions {aggregate}"),
            Read::Pin(name) => format!("pin {name}"),
            Read::Tree => "tree".to_owned(),
            Read::Closure(package) => format!("closure {package}"),
            Read::SourceDate => "source-date".to_owned(),
        })
        .collect();
    let needs = footprint
        .needs
        .iter()
        .map(|need| Node::Interface(need.0.clone()).to_string())
        .collect();
    (claims, reads, needs)
}

/// One resource of every kind, by its kind, with the footprint, place and
/// grants decision 0275 gives it, written by hand from the decision and
/// the module's documentation: the oracle.
#[expect(
    clippy::too_many_lines,
    reason = "a table of one example of every kind, read best whole"
)]
fn example(kind: ResourceKind) -> (Resource, [&'static [&'static str]; 3], Place, usize) {
    match kind {
        ResourceKind::File => (
            Resource::File(File {
                path: path("/etc/motd"),
                content: Content::Lines(vec![Value(vec![
                    Piece::Text(line("kea runs as ")),
                    Piece::Uid(valid_name("kea")),
                ])]),
                mode: mode("0644"),
                owner: owner("kea", "adm"),
                replaces: false,
            }),
            [
                &["exclusive path:/etc/motd"],
                &["object account:kea", "object group:adm"],
                &["interface:account:kea", "interface:group:adm"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Directory => (
            Resource::Directory(Directory {
                path: path("/srv/data"),
                mode: mode("0750"),
                owner: owner("root", "root"),
                exclusive: true,
            }),
            [&["exclusive path:/srv/data/"], &[], &[]],
            Place::Computed,
            0,
        ),
        ResourceKind::Link => (
            Resource::Link(Link {
                path: path("/etc/localtime"),
                target: TreePath::read("/usr/share/zoneinfo/UTC")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                replaces: true,
            }),
            [
                &["exclusive path:/etc/localtime"],
                &[],
                &["interface:path:/usr/share/zoneinfo/UTC"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Unit => (
            Resource::Unit(Unit {
                name: unit("x"),
                sections: directives(&[
                    ("Unit", &[("After", "network.target")]),
                    (
                        "Service",
                        &[("ExecStart", "-/usr/bin/x --y"), ("User", "kea")],
                    ),
                ]),
            }),
            [
                &[
                    "exclusive path:/etc/systemd/system/x.service",
                    "exclusive unit:x.service",
                    "exclusive unit:x.service#Service.ExecStart",
                    "exclusive unit:x.service#Service.User",
                    "drop-ins:x.service unit:x.service#Unit.After",
                ],
                &[],
                &["interface:account:kea", "interface:path:/usr/bin/x"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::DropIn => (
            Resource::DropIn(DropIn {
                target: DropInTarget::Unit(unit("nftables.service")),
                name: valid_name("atomos"),
                sections: directives(&[(
                    "Service",
                    &[("Environment", "A=1"), ("NoNewPrivileges", "yes")],
                )]),
            }),
            [
                &[
                    "drop-ins:nftables.service unit:nftables.service#Service.Environment",
                    "exclusive path:/etc/systemd/system/nftables.service.d/atomos.conf",
                    "exclusive unit:nftables.service#Service.NoNewPrivileges",
                ],
                &[],
                &["interface:unit:nftables.service"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Enablement => (
            Resource::Enablement(Enablement {
                unit: unit("x.service"),
                start: Start::WantedBy(unit("multi-user.target")),
            }),
            [
                &["exclusive path:/etc/systemd/system/multi-user.target.wants/x.service"],
                &[],
                &["interface:unit:x.service"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Account => (
            Resource::Account(Account {
                name: valid_name("kea"),
                class: Class::System,
                uid: Identifier::Fixed(100),
                groups: [valid_name("video")].into_iter().collect(),
                shell: path("/sbin/nologin"),
                home: Some(path("/var/lib/kea")),
            }),
            [
                &[
                    "accounts account:kea",
                    "accounts group:video#kea",
                    "accounts uid:100",
                    "exclusive path:/var/lib/kea",
                ],
                &["object account:kea"],
                &["interface:path:/usr/sbin/nologin", "interface:group:video"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Group => (
            Resource::Group(Group {
                name: valid_name("render"),
                gid: Identifier::Allocated,
            }),
            [&["accounts group:render"], &[], &[]],
            Place::Computed,
            0,
        ),
        ResourceKind::Sysctl => (
            Resource::Sysctl(Sysctl {
                key: SysctlKey::read("net/ipv4/ip_forward")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                value: line("1"),
            }),
            [&["exclusive sysctl:net.ipv4.ip_forward"], &[], &[]],
            Place::Computed,
            0,
        ),
        ResourceKind::KernelModule => (
            Resource::KernelModule(KernelModule {
                name: ModuleName::read("usb-storage")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                setting: Setting::Block,
            }),
            [&["exclusive kmod:usb_storage"], &[], &[]],
            Place::Computed,
            0,
        ),
        ResourceKind::Cmdline => (
            Resource::Cmdline(Cmdline {
                parameter: ParameterName::read("console")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                value: Word::read("ttyS0,115200n8").ok(),
            }),
            [&["cmdline cmdline:console"], &[], &[]],
            Place::Computed,
            0,
        ),
        ResourceKind::Tmpfiles => (
            Resource::Tmpfiles(Tmpfiles {
                path: path("/var/lib/x"),
                mode: mode("0700"),
                owner: owner("kea", "kea"),
            }),
            [
                &["exclusive tmpfiles:/var/lib/x"],
                &["object account:kea", "object group:kea"],
                &["interface:account:kea", "interface:group:kea"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Opening => (
            Resource::Opening(Opening {
                unit: unit("sshd.service"),
                port: Port::read("tcp/22")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                zones: [valid_name("lan")].into_iter().collect(),
            }),
            [
                &["firewall listen:inet:host:tcp/22:[::]"],
                &[],
                &["interface:unit:sshd.service"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Credential => (
            Resource::Credential(Credential {
                unit: unit("kea-dhcp4.service"),
                name: valid_name("tsig"),
                entry: valid_name("kea-tsig"),
            }),
            [
                &["credentials credential:kea-dhcp4.service#tsig"],
                &[],
                &["interface:unit:kea-dhcp4.service"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::BootCritical => (
            Resource::BootCritical(BootCritical {
                unit: unit("x.service"),
            }),
            [
                &["boot-assessment unit:x.service"],
                &[],
                &["interface:unit:x.service"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Owns => (
            Resource::Owns(Owns {
                aggregate: Aggregate::Accounts,
                paths: [path("/etc/passwd"), path("/etc/group")]
                    .into_iter()
                    .collect(),
                parameters: structured_of(Form::Map(BTreeMap::new())),
            }),
            [
                &[
                    "exclusive aggregate:accounts",
                    "exclusive path:/etc/group",
                    "exclusive path:/etc/passwd",
                ],
                &["contributions accounts"],
                &[],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Edit => (
            Resource::Edit(Edit {
                path: path("/usr/lib/os-release"),
                format: Format::KeyValue,
                key: valid_name("NAME"),
                value: line("atomos"),
            }),
            [
                &["exclusive key:/usr/lib/os-release#NAME"],
                &["path /usr/lib/os-release"],
                &["interface:path:/usr/lib/os-release"],
            ],
            Place::Computed,
            0,
        ),
        ResourceKind::Download => (
            Resource::Download(Download {
                name: valid_name("zfs"),
                url: HttpsUrl::read("https://example.org/zfs.tar.gz")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            }),
            [&[], &["pin zfs"], &[]],
            Place::Outside,
            0,
        ),
        ResourceKind::Command => (
            Resource::Command(Command {
                program: path("/usr/sbin/update-ca-certificates"),
                arguments: vec![line("--fresh")],
                environment: [(
                    Variable::read("LANG")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    line("C.UTF-8"),
                )]
                .into_iter()
                .collect(),
                input: Vec::new(),
                outputs: [
                    Output::Path(path("/etc/ssl/certs/ca-certificates.crt")),
                    Output::Subtree(path("/etc/ssl/certs/java")),
                ]
                .into_iter()
                .collect(),
                grants: Grants {
                    project: [ProjectPath::read("certs/ca.pem")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))]
                    .into_iter()
                    .collect(),
                    time: NonZeroU32::new(60),
                    ..Grants::default()
                },
                reads: [Read::Path(path("/etc/ca-certificates.conf"))]
                    .into_iter()
                    .collect(),
            }),
            [
                &[
                    "exclusive path:/etc/ssl/certs/ca-certificates.crt",
                    "exclusive path:/etc/ssl/certs/java/",
                ],
                &[
                    "path /etc/ca-certificates.conf",
                    "project certs/ca.pem",
                    "tree",
                    "source-date",
                ],
                &["interface:path:/usr/sbin/update-ca-certificates"],
            ],
            Place::ImageSandbox,
            2,
        ),
    }
}

/// Verifies: REQ-RESOURCE-4. Technique: partition, one representative of
/// every kind. Oracle: specification (decision 0275 points 1, 2 and 8,
/// each kind's footprint, place and grants written out by hand).
#[test]
fn every_kind_derives_its_footprint_place_grants_and_text_from_its_parameters() {
    for kind in ResourceKind::EVERY {
        let (resource, [claims, reads, needs], place, grants) = example(kind);
        assert_eq!(resource.kind(), kind);
        let (mut claimed, mut read, mut needed) = written(&resource.footprint());
        claimed.sort();
        read.sort();
        needed.sort();
        let mut expected: Vec<Vec<String>> = [claims, reads, needs]
            .iter()
            .map(|lines| lines.iter().map(|&line| line.to_owned()).collect())
            .collect();
        for lines in &mut expected {
            lines.sort();
        }
        assert_eq!(vec![claimed, read, needed], expected, "{}", kind.word());
        assert_eq!(resource.place(), place, "{}", kind.word());
        assert_eq!(resource.grants().count(), grants, "{}", kind.word());
        let text = resource.canonical();
        assert!(
            text.starts_with(&format!("({} ", kind.word())),
            "a resource's text is headed by its kind's word: {text}"
        );
        assert_eq!(Resource::read(&text), Ok(resource.clone()), "{text}");
        assert_eq!(
            <Resource as atomos_graph::Canonical>::read(&text).map(|read| read.digest()),
            Ok(resource.digest())
        );
        assert_eq!(
            <Resource as atomos_graph::Canonical>::canonical(&resource),
            text
        );
    }
}

/// Verifies: REQ-RESOURCE-4. Technique: partition, every kind. Oracle:
/// specification (the kind's namespace, decision 0275 point 5 (c)) and
/// invariant (the identity is claimed exclusively, or contributed to the
/// kind's aggregate).
#[test]
fn a_resource_is_identified_by_an_object_it_claims_in_its_kind_s_namespace() {
    for kind in ResourceKind::EVERY {
        let (resource, ..) = example(kind);
        let identity = resource.identity();
        assert_eq!(
            identity
                .as_ref()
                .map(|identity| identity.object.namespace()),
            kind.namespace(),
            "{}",
            kind.word()
        );
        if let Some(identity) = identity {
            assert_eq!(identity.kind, kind);
            let claim = match kind.aggregate() {
                None => Claim::Exclusive(identity.object.clone()),
                Some(to) => Claim::Contributes {
                    to,
                    at: identity.object.clone(),
                },
            };
            assert!(
                resource.footprint().claims.contains(&claim),
                "{} claims {claim:?}",
                kind.word(),
            );
            let text = Node::Component(atomos_composition::Component::Resource(identity.clone()))
                .to_string();
            assert_eq!(
                node(&text),
                Node::Component(atomos_composition::Component::Resource(identity))
            );
        }
    }
}

/// Verifies: REQ-RESOURCE-13. Technique: syntax. Oracle: specification
/// (the term's grammar, written out by hand).
#[test]
fn a_resource_s_text_is_its_kind_s_word_and_its_fields_in_order() {
    let cases = [
        (ResourceKind::Sysctl, "(sysctl net.ipv4.ip_forward 1)"),
        (ResourceKind::KernelModule, "(kmod usb_storage block)"),
        (ResourceKind::Group, "(group render allocated)"),
        (
            ResourceKind::File,
            "(file /etc/motd (lines (\"kea runs as \" (uid kea))) 0644 (owner kea adm) no)",
        ),
        (
            ResourceKind::Download,
            "(download zfs https://example.org/zfs.tar.gz)",
        ),
        (
            ResourceKind::Command,
            "(command /usr/sbin/update-ca-certificates (--fresh) ((LANG C.UTF-8)) () \
             ((path /etc/ssl/certs/ca-certificates.crt) (subtree /etc/ssl/certs/java)) \
             (grants () (certs/ca.pem) no (60) ()) ((path /etc/ca-certificates.conf)))",
        ),
    ];
    for (kind, text) in cases {
        assert_eq!(example(kind).0.canonical(), text);
    }
}

/// Verifies: REQ-RESOURCE-1. Technique: metamorphic -- two spellings of
/// one object. Oracle: relation (the two claim one object exclusively, so
/// they contradict; the composition refuses two claimants of it).
#[test]
fn two_spellings_of_one_object_are_one_object_claimed_twice() {
    let file = |text: &str| {
        Resource::File(File {
            path: path(text),
            content: Content::Lines(Vec::new()),
            mode: mode("0644"),
            owner: owner("root", "root"),
            replaces: false,
        })
    };
    let module = |text: &str, setting: Setting| {
        Resource::KernelModule(KernelModule {
            name: ModuleName::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            setting,
        })
    };
    let sysctl = |text: &str, value: &str| {
        Resource::Sysctl(Sysctl {
            key: SysctlKey::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            value: line(value),
        })
    };
    let pairs = [
        (file("/lib/x"), file("/usr/lib/x")),
        (module("a-b", Setting::Load), module("a_b", Setting::Block)),
        (sysctl("net/ipv4/x", "0"), sysctl("net.ipv4.x", "1")),
        (
            Resource::Unit(Unit {
                name: unit("x"),
                sections: BTreeMap::new(),
            }),
            Resource::Unit(Unit {
                name: unit("x.service"),
                sections: directives(&[("Service", &[("Type", "oneshot")])]),
            }),
        ),
    ];
    for (first, second) in pairs {
        let objects = |resource: &Resource| -> BTreeSet<Object> {
            resource
                .footprint()
                .claims
                .iter()
                .filter_map(|claim| match claim {
                    Claim::Exclusive(object) => Some(object.clone()),
                    Claim::Contributes { .. } => None,
                })
                .collect()
        };
        assert!(
            objects(&first)
                .intersection(&objects(&second))
                .next()
                .is_some(),
            "{first:?} and {second:?} claim no object in common exclusively"
        );
    }
    // The record holds the contradiction: a file at /lib/x and a link at
    // /usr/lib/x both claim path:/usr/lib/x.
    let link = Resource::Link(Link {
        path: path("/usr/lib/x"),
        target: TreePath::read("/etc/x")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        replaces: false,
    });
    let mut builder = Builder::new();
    for resource in [file("/lib/x"), link] {
        let identity = resource
            .identity()
            .unwrap_or_else(|| panic!("{resource:?} has no identity"));
        let component = Node::Component(atomos_composition::Component::Resource(identity.clone()));
        builder
            .node(component.clone())
            .node(Node::Object(identity.object.clone()))
            .edge(
                component,
                Relation::Contains,
                Node::Object(identity.object),
                reason(Derivation::Realised, ""),
            );
    }
    assert!(
        matches!(builder.build(), Err(Error::Claims { object, .. }) if object == "object:path:/usr/lib/x")
    );
}

/// Verifies: REQ-RESOURCE-18. Technique: decision table: loading a module
/// and giving it options, one port to two zones, a directive set by two
/// drop-ins -- lists, conditions, assertions and filters systemd adds to,
/// the empty value that resets a list, and scalars it replaces --, two
/// members of one group. Oracle:
/// specification (the review's finding D4; systemd.unit(5),
/// systemd.exec(5), systemd.resource-control(5)).
#[test]
fn what_holds_together_claims_apart_or_contributes() {
    let module = |setting: Setting| {
        Resource::KernelModule(KernelModule {
            name: ModuleName::read("dummy")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            setting,
        })
    };
    let load = module(Setting::Load).footprint();
    let options = module(Setting::Options(line("numdummies=2"))).footprint();
    assert!(load.claims.is_disjoint(&options.claims));
    let (claims, _, needs) = written(&load);
    assert_eq!(
        (claims, needs),
        (
            vec!["exclusive kmod:dummy".to_owned()],
            vec!["interface:kmod:dummy".to_owned()]
        )
    );
    assert_eq!(written(&options).0, ["exclusive kmod:dummy#options"]);
    // Two drop-ins on one unit: systemd adds a list's entries, a
    // condition's, a filter's; it replaces a scalar's, and an empty value
    // resets a list, deciding it whole.
    for (section_of, directive, value, contributes) in [
        ("Unit", "After", "a.service", true),
        ("Unit", "ConditionPathExists", "/etc/x", true),
        ("Unit", "AssertPathExists", "/etc/x", true),
        ("Service", "SystemCallFilter", "@system-service", true),
        (
            "Service",
            "CapabilityBoundingSet",
            "CAP_NET_BIND_SERVICE",
            true,
        ),
        ("Service", "StateDirectory", "x", true),
        ("Service", "IPAddressDeny", "any", true),
        ("Service", "SystemCallFilter", "", false),
        ("Service", "CapabilityBoundingSet", " ", false),
        ("Service", "ReadOnlyPaths", "", false),
        ("Service", "User", "kea", false),
        ("Service", "Type", "notify", false),
    ] {
        let drop_in = |name_of: &str| {
            Resource::DropIn(DropIn {
                target: DropInTarget::Unit(unit("x.service")),
                name: valid_name(name_of),
                sections: directives(&[(section_of, &[(directive, value)])]),
            })
            .footprint()
        };
        let (first, second) = (drop_in("a"), drop_in("b"));
        let shared: Vec<&Claim> = first
            .claims
            .intersection(&second.claims)
            .filter(|claim| matches!(claim.object(), Object::Directive { .. }))
            .collect();
        assert_eq!(shared.len(), 1, "{directive}");
        assert_eq!(
            matches!(shared[0], Claim::Contributes { .. }),
            contributes,
            "{directive}"
        );
    }
    let opening = Resource::Opening(Opening {
        unit: unit("sshd.service"),
        port: Port::read("tcp/22").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        zones: [valid_name("lan"), valid_name("wan")].into_iter().collect(),
    });
    assert_eq!(opening.footprint().claims.len(), 1);
    let member = |account: &str| {
        Resource::Account(Account {
            name: valid_name(account),
            class: Class::Person,
            uid: Identifier::Allocated,
            groups: [valid_name("video")].into_iter().collect(),
            shell: path("/usr/bin/bash"),
            home: None,
        })
        .footprint()
        .claims
    };
    assert!(member("alice").is_disjoint(&member("bob")));
}

/// The composition of resources, each holding the objects given by one
/// `contains` edge.
fn recorded(holdings: &[(&Resource, &[Object])]) -> Result<(), Error> {
    let mut builder = Builder::new();
    for (resource, objects) in holdings {
        let identity = resource
            .identity()
            .unwrap_or_else(|| panic!("{resource:?} has no identity"));
        let component = Node::Component(atomos_composition::Component::Resource(identity));
        builder.node(component.clone());
        for object in *objects {
            builder.node(Node::Object(object.clone())).edge(
                component.clone(),
                Relation::Contains,
                Node::Object(object.clone()),
                reason(Derivation::Realised, ""),
            );
        }
    }
    builder.build().map(|_| ())
}

/// Verifies: REQ-RESOURCE-18. Technique: decision table over resources of
/// distinct identities at one object: a unit and its being boot-critical
/// (a contribution beside an exclusive claim), an account's home and a
/// directory there (two exclusive claims, though an account contributes
/// what its aggregate holds). Oracle: specification (the review's finding
/// D4; decision 0275 points 1 and 4) -- a contribution is no claimant of
/// an object its aggregate holds, and nothing else.
#[test]
fn a_contribution_beside_a_claim_is_recorded_and_two_claims_are_not() {
    let unit_x = Resource::Unit(Unit {
        name: unit("x.service"),
        sections: BTreeMap::new(),
    });
    let critical = Resource::BootCritical(BootCritical {
        unit: unit("x.service"),
    });
    let at_unit = [Object::Unit(unit("x.service"))];
    assert_ne!(unit_x.identity(), critical.identity());
    if let Err(error) = recorded(&[(&unit_x, &at_unit), (&critical, &at_unit)]) {
        panic!("{}", atomos_error::said(&error));
    }
    let home = path("/var/lib/kea");
    let account = Resource::Account(Account {
        name: valid_name("kea"),
        class: Class::System,
        uid: Identifier::Allocated,
        groups: BTreeSet::new(),
        shell: path("/usr/sbin/nologin"),
        home: Some(home.clone()),
    });
    assert!(
        account
            .footprint()
            .claims
            .contains(&Claim::Exclusive(Object::Path(home.clone())))
    );
    let directory = Resource::Directory(Directory {
        path: home.clone(),
        mode: mode("0750"),
        owner: owner("kea", "kea"),
        exclusive: false,
    });
    let claimed = [Object::Account(valid_name("kea")), Object::Path(home)];
    assert!(matches!(
        recorded(&[(&account, &claimed), (&directory, &claimed[1..])]),
        Err(Error::Claims { object, .. }) if object == "object:path:/var/lib/kea"
    ));
    if let Err(error) = recorded(&[(&account, &claimed)]) {
        panic!("{}", atomos_error::said(&error));
    }
}

/// Verifies: REQ-RESOURCE-18. Technique: equivalence partitioning -- two
/// openings of one port by two modules. Oracle: specification (decision
/// 0275 point 4: contributions are composed by the aggregate's owner) --
/// neither claims anything exclusively; both are one identity, so the
/// composition holds them as one component, and the catalogue keeps both
/// declarations for the judgement over claimants.
#[test]
fn two_openings_of_one_port_contribute_and_the_catalogue_keeps_both() {
    let opening = |unit_of: &str, zone: &str| {
        Resource::Opening(Opening {
            unit: unit(unit_of),
            port: Port::read("tcp/22")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            zones: [valid_name(zone)].into_iter().collect(),
        })
    };
    let (lan, wan) = (
        opening("sshd.service", "lan"),
        opening("ssh-wan.service", "wan"),
    );
    for resource in [&lan, &wan] {
        assert!(resource.footprint().claims.iter().all(|claim| matches!(
            claim,
            Claim::Contributes {
                to: Aggregate::Firewall,
                ..
            }
        )));
    }
    assert_eq!(lan.identity(), wan.identity());
    let declared = |resource: &Resource, module: &str| Declared {
        resource: resource.clone(),
        provenance: Provenance::new(Frame {
            module: valid_name(module),
            instance: valid_name(module),
        }),
    };
    let catalogue = Catalogue::new([declared(&lan, "ssh"), declared(&wan, "remote")]);
    assert_eq!(catalogue.declared().len(), 2);
}

/// Verifies: REQ-RESOURCE-4. Technique: decision table over links,
/// enablements and drop-in targets. Oracle: systemd's search paths
/// (systemd.unit(5), systemd.link(5), logind.conf(5)).
#[test]
fn links_and_drop_ins_are_derived_where_systemd_reads_them() {
    // A link into a file system the booted machine mounts needs nothing of
    // the image; a mask needs no unit.
    let mask = Resource::Link(Link {
        path: path("/etc/systemd/system/x.service"),
        target: TreePath::read("/dev/null")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        replaces: false,
    });
    assert!(mask.footprint().needs.is_empty());
    let masked = Resource::Enablement(Enablement {
        unit: unit("x.service"),
        start: Start::Masked,
    });
    assert_eq!(
        written(&masked.footprint()),
        (
            vec!["exclusive path:/etc/systemd/system/x.service".to_owned()],
            Vec::new(),
            Vec::new()
        )
    );
    for (start, link) in [
        (
            Start::RequiredBy(unit("a.target")),
            "/etc/systemd/system/a.target.requires/x.service",
        ),
        (
            Start::Alias(unit("y.service")),
            "/etc/systemd/system/y.service",
        ),
    ] {
        let enablement = Enablement {
            unit: unit("x.service"),
            start,
        };
        assert_eq!(enablement.link().text(), link);
    }
    for (target, file) in [
        ("logind.conf", "/etc/systemd/logind.conf.d/atomos.conf"),
        (
            "99-default.link",
            "/etc/systemd/network/99-default.link.d/atomos.conf",
        ),
    ] {
        let drop_in = DropIn {
            target: DropInTarget::read(target)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            name: valid_name("atomos"),
            sections: directives(&[("Service", &[("User", "kea")])]),
        };
        assert_eq!(drop_in.path().text(), file);
        let (_, _, needs) = written(&Resource::DropIn(drop_in).footprint());
        assert!(
            needs.is_empty(),
            "a daemon's or a link's drop-in needs no unit: {needs:?}"
        );
    }
}

/// Verifies: REQ-RESOURCE-4. Technique: partition over a service's
/// directives: an absolute program with each prefix systemd takes, a
/// program found by its search path, an account by its name and one that
/// is no name, a value that starts with an identifier, a search path that
/// names directories, and a section and a target that run nothing.
/// Oracle: specification (systemd.service(5), systemd.exec(5)).
#[test]
fn a_service_needs_its_programs_and_accounts_by_their_names() {
    let resource = Resource::Unit(Unit {
        name: unit("x"),
        sections: directives(&[
            (
                "Service",
                &[
                    ("ExecStartPre", "+/usr/bin/a"),
                    ("ExecStart", "true"),
                    ("ExecStop", "!!/lib/b --c"),
                    ("ExecReload", ""),
                    ("ExecSearchPath", "/usr/local/bin:/usr/bin"),
                    ("User", "a b"),
                    ("Group", "video"),
                    ("Group", "$x"),
                ],
            ),
            ("Unit", &[("ExecStart", "/usr/bin/d")]),
        ]),
    });
    let (_, _, needs) = written(&resource.footprint());
    assert_eq!(
        needs,
        [
            "interface:path:/usr/bin/a",
            "interface:path:/usr/lib/b",
            "interface:group:video",
        ]
    );
    let mut sections = directives(&[("Service", &[("User", "kea")])]);
    if let Some(directives) = sections.values_mut().next() {
        directives[0].1 = Value(vec![Piece::Uid(valid_name("kea"))]);
    }
    let (_, reads, needs) = written(
        &Resource::Unit(Unit {
            name: unit("y"),
            sections,
        })
        .footprint(),
    );
    assert_eq!(
        (reads, needs),
        (vec!["object account:kea".to_owned()], Vec::new())
    );
}

/// Verifies: REQ-RESOURCE-16. Technique: decision table over the
/// aggregates and the objects. Oracle: specification (the primitivesplan
/// review's finding C3: what each aggregate's contributions can be at).
#[test]
fn each_aggregate_holds_the_objects_its_contributions_can_be_at() {
    let object = |text: &str| {
        Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    for (text, held) in [
        ("account:kea", true),
        ("group:kea", true),
        ("group:video#kea", true),
        ("uid:7", true),
        ("gid:7", true),
        ("sysctl:a.b", false),
    ] {
        assert_eq!(Aggregate::Accounts.holds(&object(text)), held, "{text}");
    }
    let drop_ins = |text: &str| {
        Aggregate::DropIns(
            DropInTarget::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
    };
    for (aggregate, text) in [
        (Aggregate::Credentials, "credential:x.service#c"),
        (Aggregate::Firewall, "listen:inet:host:tcp/22:[::]"),
        (Aggregate::BootAssessment, "unit:x.service"),
        (Aggregate::Cmdline, "cmdline:quiet"),
        (drop_ins("x.service"), "unit:x.service#Unit.After"),
    ] {
        assert!(aggregate.holds(&object(text)), "{aggregate} {text}");
        assert!(!aggregate.holds(&object("unit:y.service#Unit.After")));
    }
    for aggregate in [
        Aggregate::Pam,
        Aggregate::Nsswitch,
        Aggregate::UnboundFragments,
    ] {
        assert!(!aggregate.holds(&object("account:kea")));
    }
}

/// Verifies: REQ-RESOURCE-16, REQ-BUILD-727. Technique: decision table
/// over the reads, the objects and what the contributions are at. Oracle:
/// specification (the primitivesplan review's finding C3; decision 0275
/// point 7: an aggregate's owner reads the accounts and groups its
/// contributions are at, the set its key answers).
#[test]
fn a_footprint_covers_what_it_reads_and_what_its_contributions_and_tree_hold() {
    let footprint = |reads: Vec<Read>| Footprint {
        reads: reads.into_iter().collect(),
        ..Footprint::default()
    };
    let object = |text: &str| {
        Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let accounts = footprint(vec![Read::Contributions(Aggregate::Accounts)]);
    // kea, a member of video, and the group render: what the accounts'
    // owner resolves is the accounts and groups they are at, a membership
    // naming both, and nothing else the aggregate could hold.
    let (kea, ..) = example(ResourceKind::Account);
    let (render, ..) = example(ResourceKind::Group);
    let mut resolved = Resolved::new();
    resolved.add(&Aggregate::Accounts, &[kea.clone(), render]);
    for (text, held) in [
        ("account:kea", true),
        ("group:video", true),
        ("group:render", true),
        ("account:nobody", false),
        ("group:kea", false),
        ("group:video#kea", false),
        ("uid:100", false),
        ("sysctl:a.b", false),
    ] {
        assert_eq!(
            accounts.covers(&Read::Object(object(text)), &resolved),
            held,
            "{text}"
        );
    }
    let kea_read = Read::Object(object("account:kea"));
    assert!(!accounts.covers(&kea_read, &Resolved::new()));
    let mut elsewhere = Resolved::new();
    elsewhere.add(&Aggregate::Firewall, std::slice::from_ref(&kea));
    assert!(
        !footprint(vec![Read::Contributions(Aggregate::Firewall)]).covers(&kea_read, &elsewhere)
    );
    assert!(!footprint(Vec::new()).covers(&kea_read, &resolved));
    let tree = footprint(vec![Read::Tree]);
    for read in [
        Read::Path(path("/etc/x")),
        Read::Listing(path("/etc")),
        Read::Absence(path("/x")),
    ] {
        assert!(tree.covers(&read, &Resolved::new()));
    }
    assert!(!tree.covers(&Read::SourceDate, &Resolved::new()));
    assert!(footprint(vec![Read::SourceDate]).covers(&Read::SourceDate, &Resolved::new()));
    assert!(!footprint(Vec::new()).covers(&Read::Tree, &Resolved::new()));
}

/// Verifies: REQ-RESOURCE-5. Technique: partition: none, each one, all.
/// Oracle: specification (decision 0275 point 8).
#[test]
fn each_right_a_command_is_granted_counts_once() {
    let project = |text: &str| {
        ProjectPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(Grants::default().count(), 0);
    let each = [
        Grants {
            secrets: [valid_name("tsig")].into_iter().collect(),
            ..Grants::default()
        },
        Grants {
            project: [project("a")].into_iter().collect(),
            ..Grants::default()
        },
        Grants {
            writes_tree: true,
            ..Grants::default()
        },
        Grants {
            time: NonZeroU32::new(1),
            ..Grants::default()
        },
        Grants {
            memory: NonZeroU32::new(1),
            ..Grants::default()
        },
    ];
    for grants in &each {
        assert_eq!(grants.count(), 1, "{grants:?}");
    }
    let all = Grants {
        secrets: [valid_name("a"), valid_name("b")].into_iter().collect(),
        project: [project("a")].into_iter().collect(),
        writes_tree: true,
        time: NonZeroU32::new(1),
        memory: NonZeroU32::new(1),
    };
    assert_eq!(all.count(), 6);
    for kind in ResourceKind::EVERY
        .into_iter()
        .filter(|&kind| kind != ResourceKind::Command)
    {
        assert_eq!(
            example(kind).0.grants(),
            Grants::default(),
            "{}",
            kind.word()
        );
    }
}

fn frame(module: &str, instance: &str) -> Frame {
    Frame {
        module: valid_name(module),
        instance: valid_name(instance),
    }
}

/// Verifies: REQ-RESOURCE-13. Technique: syntax and partition. Oracle:
/// specification (the catalogue's form, written out).
#[test]
fn a_catalogue_is_written_in_its_order_with_each_provenance() {
    let sysctl = example(ResourceKind::Sysctl).0;
    let group = example(ResourceKind::Group).0;
    let outer = Provenance::new(frame("hardening", "hardening"));
    let inner = Provenance::new(frame("desktop", "desktop")).through(frame("account", "render"));
    assert_eq!(
        inner.frames(),
        [frame("desktop", "desktop"), frame("account", "render")]
    );
    let catalogue = Catalogue::new([
        Declared {
            resource: sysctl.clone(),
            provenance: outer.clone(),
        },
        Declared {
            resource: group.clone(),
            provenance: inner.clone(),
        },
        Declared {
            resource: sysctl.clone(),
            provenance: outer.clone(),
        },
        Declared {
            resource: sysctl.clone(),
            provenance: inner.clone(),
        },
    ]);
    let text = "atomos-catalogue\ndeclarations 3\n\
        (group render allocated)\t(desktop/desktop account/render)\n\
        (sysctl net.ipv4.ip_forward 1)\t(desktop/desktop account/render)\n\
        (sysctl net.ipv4.ip_forward 1)\t(hardening/hardening)\n";
    assert_eq!(catalogue.canonical(), text);
    assert_eq!(Catalogue::read(text), Ok(catalogue.clone()));
    assert_eq!(catalogue.declared().len(), 3);
    assert_eq!(
        catalogue.digest(),
        Catalogue::read(text).map_or([0; 32], |read| read.digest())
    );
    assert_eq!(
        Catalogue::default().canonical(),
        "atomos-catalogue\ndeclarations 0\n"
    );
    assert_eq!(frame("account", "render").to_string(), "account/render");
}

/// Verifies: REQ-RESOURCE-13. Technique: syntax, each production mutated
/// once. Oracle: specification.
#[test]
fn a_text_that_is_no_catalogue_is_refused_naming_its_line() {
    let line = "(sysctl net.ipv4.ip_forward 1)\t(hardening/hardening)\n";
    let head = "atomos-catalogue\ndeclarations 1\n";
    let two =
        |first: &str, second: &str| format!("atomos-catalogue\ndeclarations 2\n{first}{second}");
    let cases = [
        (String::new(), 1, "it is not \"atomos-catalogue\""),
        (
            "atomos-catalogue 2\n".to_owned(),
            1,
            "it is not \"atomos-catalogue\"",
        ),
        (
            "atomos-catalogue\n".to_owned(),
            2,
            "it is not \"declarations <n>\"",
        ),
        (
            "atomos-catalogue\ndeclarations 01\n".to_owned(),
            2,
            "it is not \"declarations <n>\"",
        ),
        (
            "atomos-catalogue\ndeclarations 1".to_owned(),
            2,
            "it is not \"declarations <n>\"",
        ),
        (
            head.to_owned(),
            3,
            "the catalogue ends before its last declaration",
        ),
        (
            format!("{head}{}", line.trim_end()),
            3,
            "the catalogue ends before its last declaration",
        ),
        (
            format!("{head}(sysctl a 1)\n"),
            3,
            "it is not <resource>\\t<provenance>",
        ),
        (
            format!("{head}(sysctl a 1)\t()\n"),
            3,
            "it names no module instance",
        ),
        (
            format!("{head}(sysctl a 1)\t(x)\n"),
            3,
            "it is not module/instance",
        ),
        (
            format!("{head}(sysctl a 1)\t(a/b) \n"),
            3,
            "something follows the term",
        ),
        (
            format!("{head}(sysctl net/ipv4/x 1)\t(a/b)\n"),
            3,
            "it is not the resource's one spelling",
        ),
        (
            format!("{head}(sysctl a)\t(a/b)\n"),
            3,
            "it has too few fields",
        ),
        (
            format!("{head}(script a)\t(a/b)\n"),
            3,
            "it names no kind of resource",
        ),
        (
            two(line, line),
            4,
            "it does not follow the line before it in the catalogue's order",
        ),
        (
            two(line, "(group render allocated)\t(a/b)\n"),
            4,
            "it does not follow the line before it in the catalogue's order",
        ),
        (
            format!("{head}{line}x\n"),
            4,
            "something follows the last declaration",
        ),
    ];
    for (text, at, why) in cases {
        assert_eq!(
            Catalogue::read(&text),
            Err(NoCatalogue { line: at, why }),
            "{text:?}"
        );
    }
    assert_eq!(
        Catalogue::read("").map_err(|error| error.to_string()),
        Err("line 1 of the catalogue cannot be read: it is not \"atomos-catalogue\"".to_owned())
    );
}

/// A small choice of names, so that drawn resources are often equal.
fn names() -> impl Strategy<Value = Name> {
    prop::sample::select(vec!["a", "b", "kea", "root"]).prop_map(valid_name)
}

/// Lines from a small alphabet that holds every character a term quotes.
fn line_texts() -> impl Strategy<Value = Line> {
    // A final backslash joins a line to the next: no line ends in one.
    "([ a\"\\\\()\u{e9}]{0,2}[ a\"()\u{e9}])?".prop_map(|text| line(&text))
}

fn units() -> impl Strategy<Value = UnitName> {
    prop::sample::select(vec!["a", "b.socket", "c@d.service", "e@.timer"]).prop_map(unit)
}

fn paths() -> impl Strategy<Value = NormalPath> {
    prop::sample::select(vec!["/", "/etc/a", "/lib/b", "/srv/a b", "/x(y)"]).prop_map(path)
}

fn values() -> impl Strategy<Value = Value> {
    prop::collection::vec(
        prop_oneof![
            line_texts().prop_map(Piece::Text),
            names().prop_map(Piece::Uid),
            names().prop_map(Piece::Gid),
        ],
        0..=2,
    )
    .prop_map(Value)
}

fn structured() -> impl Strategy<Value = Structured> {
    prop_oneof![
        line_texts().prop_map(Form::Text),
        prop_oneof![Just(0), Just(-1), Just(i64::MIN), Just(i64::MAX)].prop_map(Form::Integer),
        any::<bool>().prop_map(Form::Boolean),
    ]
    .prop_map(structured_of)
    .prop_recursive(3, 8, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=2).prop_map(Form::List),
            prop::collection::btree_map(line_texts(), inner, 0..=2).prop_map(Form::Map),
        ]
        .prop_map(structured_of)
    })
}

fn modes() -> impl Strategy<Value = Mode> {
    prop::sample::select(vec![0_u16, 0o644, 0o7777]).prop_map(|bits| {
        Mode::new(bits).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

fn owners() -> impl Strategy<Value = Owner> {
    (names(), names()).prop_map(|(user, group)| Owner { user, group })
}

fn sections()
-> impl Strategy<Value = BTreeMap<SectionName, Vec<(atomos_objects::DirectiveName, Value)>>> {
    prop::collection::btree_map(
        prop::sample::select(vec!["Unit", "Service"]).prop_map(section),
        prop::collection::vec(
            (
                prop::sample::select(vec!["After", "ExecStart", "User"]).prop_map(|text| {
                    atomos_objects::DirectiveName::read(text)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                }),
                values(),
            ),
            0..=2,
        ),
        0..=2,
    )
}

fn targets() -> impl Strategy<Value = DropInTarget> {
    prop::sample::select(vec!["a.service", "logind.conf", "99-default.link"]).prop_map(|text| {
        DropInTarget::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

fn aggregates() -> impl Strategy<Value = Aggregate> {
    prop_oneof![
        Just(Aggregate::Accounts),
        Just(Aggregate::Credentials),
        Just(Aggregate::Firewall),
        targets().prop_map(Aggregate::DropIns),
        Just(Aggregate::BootAssessment),
        Just(Aggregate::Cmdline),
        Just(Aggregate::Pam),
        Just(Aggregate::Nsswitch),
        Just(Aggregate::UnboundFragments),
    ]
}

fn identifiers() -> impl Strategy<Value = Identifier> {
    prop_oneof![
        Just(Identifier::Allocated),
        Just(Identifier::Fixed(0)),
        Just(Identifier::Fixed(u32::MAX))
    ]
}

fn projects() -> impl Strategy<Value = ProjectPath> {
    prop::sample::select(vec!["a", "b c/d"]).prop_map(|text| {
        ProjectPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

fn reads() -> impl Strategy<Value = Read> {
    prop_oneof![
        paths().prop_map(Read::Path),
        paths().prop_map(Read::Listing),
        paths().prop_map(Read::Absence),
        objects().prop_map(Read::Object),
        projects().prop_map(Read::Project),
        aggregates().prop_map(Read::Contributions),
        names().prop_map(Read::Pin),
        Just(Read::Tree),
        prop::sample::select(vec!["libc6", "zfs"]).prop_map(|text| Read::Closure(
            atomos_objects::PackageName::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        )),
        Just(Read::SourceDate),
    ]
}

fn grants() -> impl Strategy<Value = Grants> {
    (
        prop::collection::btree_set(names(), 0..=2),
        prop::collection::btree_set(projects(), 0..=1),
        any::<bool>(),
        prop::option::of(Just(NonZeroU32::MIN)),
        prop::option::of(Just(NonZeroU32::MAX)),
    )
        .prop_map(|(secrets, project, writes_tree, time, memory)| Grants {
            secrets,
            project,
            writes_tree,
            time,
            memory,
        })
}

/// An object of every variant of every namespace, every aggregate among
/// them.
const OBJECTS: [&str; 36] = [
    "path:/",
    "path:/etc/a",
    "path:/lib/a",
    "path:/srv/",
    "path://",
    "key:/etc/a#K",
    "unit:a.service",
    "unit:logind.conf#Login.X",
    "unit:a.service#Service.User",
    "dbus:system:org.a",
    "dbus:session:org.a",
    "kmod:a-b",
    "kmod:a_b#options",
    "account:a",
    "group:a",
    "group:a#b",
    "uid:0",
    "gid:4294967295",
    "sysctl:net/a/b",
    "cmdline:a-b",
    "alternative:editor",
    "tmpfiles:/run/a",
    "listen:inet:netns=a:udp/1:[::];v6only;device=lo;reuseaddr;reuseport=0",
    "listen:unix:/run/a",
    "listen:abstract:host:stream:a b",
    "control:clock",
    "credential:a.service#b",
    "aggregate:accounts",
    "aggregate:credentials",
    "aggregate:firewall",
    "aggregate:drop-ins:a.link",
    "aggregate:boot-assessment",
    "aggregate:cmdline",
    "aggregate:pam",
    "aggregate:nsswitch",
    "aggregate:unbound-fragments",
];

/// Whether `pattern` matches all of `text`, `*` any run of characters:
/// the tests' own matcher, by recursion, apart from the crate's.
fn matched(pattern: &[u8], text: &[u8]) -> bool {
    match (pattern.split_first(), text.split_first()) {
        (None, None) => true,
        (Some((b'*', rest)), _) => {
            matched(rest, text)
                || text
                    .split_first()
                    .is_some_and(|(_, after)| matched(pattern, after))
        }
        (Some((byte, rest)), Some((first, after))) => byte == first && matched(rest, after),
        _ => false,
    }
}

fn sysctl(text: &str) -> SysctlKey {
    SysctlKey::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Every object of every namespace.
fn objects() -> BoxedStrategy<Object> {
    prop::sample::select(OBJECTS.to_vec())
        .prop_map(|text| {
            Object::read(text)
                .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
        })
        .boxed()
}

/// A resource of every kind, from small choices: often equal, and every
/// variant of every field reached.
#[expect(
    clippy::too_many_lines,
    reason = "one generator per kind of the closed set, read best whole"
)]
fn drawn_resources() -> BoxedStrategy<Resource> {
    let contents = prop_oneof![
        prop::collection::vec(values(), 0..=2).prop_map(Content::Lines),
        (prop::sample::select(Format::EVERY.to_vec()), structured())
            .prop_map(|(format, value)| Content::Structured { format, value }),
        (prop::collection::vec(line_texts(), 0..=2), structured())
            .prop_map(|(source, values)| Content::Template { source, values }),
        projects().prop_map(Content::Project),
        names().prop_map(Content::Download),
    ];
    let starts = prop_oneof![
        units().prop_map(Start::WantedBy),
        units().prop_map(Start::RequiredBy),
        units().prop_map(Start::Alias),
        Just(Start::Masked),
    ];
    let settings = prop_oneof![
        Just(Setting::Load),
        line_texts().prop_map(Setting::Options),
        Just(Setting::Block),
    ];
    prop_oneof![
        (paths(), contents, modes(), owners(), any::<bool>()).prop_map(
            |(path, content, mode, owner, replaces)| Resource::File(File {
                path,
                content,
                mode,
                owner,
                replaces
            })
        ),
        (paths(), modes(), owners(), any::<bool>()).prop_map(|(path, mode, owner, exclusive)| {
            Resource::Directory(Directory {
                path,
                mode,
                owner,
                exclusive,
            })
        }),
        (paths(), paths(), any::<bool>()).prop_map(|(path, target, replaces)| Resource::Link(
            Link {
                path,
                target: target.path().clone(),
                replaces
            }
        )),
        (units(), sections()).prop_map(|(name, sections)| Resource::Unit(Unit { name, sections })),
        (targets(), names(), sections()).prop_map(|(target, name, sections)| {
            Resource::DropIn(DropIn {
                target,
                name,
                sections,
            })
        }),
        (units(), starts)
            .prop_map(|(unit, start)| Resource::Enablement(Enablement { unit, start })),
        (
            names(),
            prop::sample::select(Class::EVERY.to_vec()),
            identifiers(),
            prop::collection::btree_set(names(), 0..=2),
            paths(),
            prop::option::of(paths()),
        )
            .prop_map(|(name, class, uid, groups, shell, home)| {
                Resource::Account(Account {
                    name,
                    class,
                    uid,
                    groups,
                    shell,
                    home,
                })
            }),
        (names(), identifiers()).prop_map(|(name, gid)| Resource::Group(Group { name, gid })),
        (prop::sample::select(vec!["a.b", "a/b", "c"]), line_texts()).prop_map(|(key, value)| {
            Resource::Sysctl(Sysctl {
                key: SysctlKey::read(key)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                value,
            })
        }),
        (prop::sample::select(vec!["a-b", "a_b", "c"]), settings).prop_map(|(name, setting)| {
            Resource::KernelModule(KernelModule {
                name: ModuleName::read(name)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                setting,
            })
        }),
        (
            prop::sample::select(vec!["a-b", "quiet"]),
            prop::option::of(prop::sample::select(vec!["1", "x,y=z"]))
        )
            .prop_map(|(parameter, value)| Resource::Cmdline(Cmdline {
                parameter: ParameterName::read(parameter)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                value: value.and_then(|value| Word::read(value).ok()),
            })),
        (paths(), modes(), owners())
            .prop_map(|(path, mode, owner)| { Resource::Tmpfiles(Tmpfiles { path, mode, owner }) }),
        (
            units(),
            prop::sample::select(vec!["tcp/1", "udp/65535"]),
            prop::collection::btree_set(names(), 0..=2)
        )
            .prop_map(|(unit, port, zones)| Resource::Opening(Opening {
                unit,
                port: Port::read(port)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                zones,
            })),
        (units(), names(), names()).prop_map(|(unit, name, entry)| {
            Resource::Credential(Credential { unit, name, entry })
        }),
        units().prop_map(|unit| Resource::BootCritical(BootCritical { unit })),
        (
            aggregates(),
            prop::collection::btree_set(paths(), 0..=2),
            structured()
        )
            .prop_map(|(aggregate, paths, parameters)| Resource::Owns(Owns {
                aggregate,
                paths,
                parameters
            })),
        (
            paths(),
            prop::sample::select(Format::EVERY.to_vec()),
            names(),
            line_texts()
        )
            .prop_map(|(path, format, key, value)| Resource::Edit(Edit {
                path,
                format,
                key,
                value
            })),
        (
            names(),
            prop::sample::select(vec!["https://a", "https://a/\"b\""])
        )
            .prop_map(|(name, url)| {
                Resource::Download(Download {
                    name,
                    url: HttpsUrl::read(url)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                })
            }),
        (
            paths(),
            prop::collection::vec(line_texts(), 0..=2),
            prop::collection::btree_map(
                prop::sample::select(vec!["A", "_b"]).prop_map(|text| Variable::read(text)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))),
                line_texts(),
                0..=2
            ),
            prop::collection::vec(line_texts(), 0..=1),
            prop::collection::btree_set(
                prop_oneof![
                    paths().prop_map(Output::Path),
                    paths().prop_map(Output::Subtree)
                ],
                0..=2
            ),
            grants(),
            prop::collection::btree_set(reads(), 0..=2),
        )
            .prop_map(
                |(program, arguments, environment, input, outputs, grants, reads)| {
                    Resource::Command(Command {
                        program,
                        arguments,
                        environment,
                        input,
                        outputs,
                        grants,
                        reads,
                    })
                }
            ),
    ]
    .boxed()
}

/// One resource for every variant of every field's type: each kind's
/// identifiers given and fixed, each content, start, setting, class,
/// piece, structured value, read and aggregate.
#[expect(
    clippy::too_many_lines,
    reason = "a table of every variant of every field, read best whole"
)]
fn every_variant() -> Vec<Resource> {
    let file = |content| {
        Resource::File(File {
            path: path("/etc/a"),
            content,
            mode: mode("0600"),
            owner: owner("root", "root"),
            replaces: true,
        })
    };
    let structured = structured_of(Form::Map(
        [
            (line("a"), structured_of(Form::Text(line("x y")))),
            (line("b"), structured_of(Form::Integer(-7))),
            (line("c"), structured_of(Form::Boolean(false))),
            (
                line("d"),
                structured_of(Form::List(vec![
                    structured_of(Form::Boolean(true)),
                    structured_of(Form::List(Vec::new())),
                ])),
            ),
        ]
        .into_iter()
        .collect(),
    ));
    let mut resources = vec![
        file(Content::Lines(vec![
            Value(vec![
                Piece::Text(line("")),
                Piece::Uid(valid_name("a")),
                Piece::Gid(valid_name("b")),
            ]),
            Value::default(),
        ])),
        file(Content::Structured {
            format: Format::Json,
            value: structured.clone(),
        }),
        file(Content::Template {
            source: vec![line("{{ a }}")],
            values: structured.clone(),
        }),
        file(Content::Project(
            ProjectPath::read("files/a")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )),
        file(Content::Download(valid_name("a"))),
        Resource::Directory(Directory {
            path: path("/srv/a"),
            mode: mode("0755"),
            owner: owner("a", "b"),
            exclusive: false,
        }),
        Resource::Owns(Owns {
            aggregate: Aggregate::Firewall,
            paths: BTreeSet::new(),
            parameters: structured,
        }),
        Resource::Group(Group {
            name: valid_name("a"),
            gid: Identifier::Fixed(7),
        }),
        Resource::Account(Account {
            name: valid_name("a"),
            class: Class::Person,
            uid: Identifier::Allocated,
            groups: BTreeSet::new(),
            shell: path("/usr/bin/bash"),
            home: None,
        }),
        Resource::Edit(Edit {
            path: path("/etc/a.json"),
            format: Format::Json,
            key: valid_name("a"),
            value: line("1"),
        }),
    ];
    for start in [
        Start::WantedBy(unit("a.target")),
        Start::RequiredBy(unit("a.target")),
        Start::Alias(unit("b")),
        Start::Masked,
    ] {
        resources.push(Resource::Enablement(Enablement {
            unit: unit("a"),
            start,
        }));
    }
    for setting in [
        Setting::Load,
        Setting::Options(line("a=1 b")),
        Setting::Block,
    ] {
        resources.push(Resource::KernelModule(KernelModule {
            name: ModuleName::read("a")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            setting,
        }));
    }
    let reads: BTreeSet<Read> = [
        Read::Path(path("/a")),
        Read::Listing(path("/a")),
        Read::Absence(path("/a")),
        Read::Project(
            ProjectPath::read("a").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
        Read::Contributions(Aggregate::Pam),
        Read::Pin(valid_name("a")),
        Read::Tree,
        Read::Closure(
            atomos_objects::PackageName::read("zfs")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
        Read::SourceDate,
    ]
    .into_iter()
    .chain(OBJECTS.iter().map(|text| {
        Read::Object(
            Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
    }))
    .collect();
    resources.push(Resource::Command(Command {
        program: path("/usr/bin/a"),
        arguments: Vec::new(),
        environment: BTreeMap::new(),
        input: vec![line("y"), line("")],
        outputs: [Output::Path(path("/a")), Output::Subtree(path("/"))]
            .into_iter()
            .collect(),
        grants: Grants {
            secrets: [valid_name("a")].into_iter().collect(),
            writes_tree: true,
            memory: NonZeroU32::new(512),
            ..Grants::default()
        },
        reads,
    }));
    resources
}

/// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-14. Technique: partition, every
/// variant of every field's type once. Oracle: relation (the round trip is
/// the identity, and the digest one declaration's).
#[test]
fn every_variant_of_every_field_reads_back_from_its_text_as_itself() {
    let every = every_variant();
    let digests: BTreeSet<[u8; 32]> = every.iter().map(Resource::digest).collect();
    assert_eq!(digests.len(), every.len());
    for resource in every {
        let text = resource.canonical();
        let claims = resource.footprint().claims;
        assert!(
            resource.identity().is_none_or(|identity| claims
                .iter()
                .any(|claim| *claim.object() == identity.object)),
            "{text} claims what it is identified by"
        );
        assert_eq!(Resource::read(&text), Ok(resource), "{text}");
    }
    for text in OBJECTS {
        let object = Object::read(text)
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)));
        assert_eq!(
            Object::read(&object.to_string()),
            Ok(object.clone()),
            "{text}"
        );
        assert!(object.includes(&object));
    }
    let subtree =
        Object::read("path:/srv/").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (text, included) in [
        ("path:/srv/a", true),
        ("path:/srv/a/", true),
        ("path:/srvx", false),
        ("tmpfiles:/srv/a", false),
    ] {
        let other =
            Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(subtree.includes(&other), included, "{text}");
    }
}

/// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-13. Technique: partition over
/// objects built rather than read -- the root as a path and as a subtree, a
/// key in a file whose name holds `#`, a socket on every device and every
/// sharing a key may name. Oracle: relation (the text reads back as the
/// object built; two objects never share a text).
#[test]
fn an_object_built_is_written_in_a_text_that_reads_back_as_it() {
    let inet = |device: Option<&str>, reuse_port: Option<u32>| {
        Object::Listen(SocketKey::Inet(
            InetSocket::new(
                NetworkNamespace::Named(valid_name("lan")),
                Port::read("udp/53")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                Endpoint::ipv6(std::net::Ipv6Addr::LOCALHOST, true)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                device.map(|text| {
                    DeviceName::read(text)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                }),
                Sharing {
                    reuse_address: reuse_port.is_none() && device.is_some(),
                    reuse_port,
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ))
    };
    let built = [
        Object::Path(path("/")),
        Object::Subtree(path("/")),
        Object::Path(path("/lib")),
        Object::Subtree(path("/lib")),
        Object::Key {
            path: path("/etc/a#b"),
            key: valid_name("c"),
        },
        inet(None, None),
        inet(Some("br_0"), None),
        inet(None, Some(0)),
        inet(Some("veth+1@x"), Some(u32::MAX)),
    ];
    let texts: BTreeSet<String> = built.iter().map(ToString::to_string).collect();
    assert_eq!(texts.len(), built.len(), "two objects share a text");
    for object in built {
        assert_eq!(
            Object::read(&object.to_string()),
            Ok(object.clone()),
            "{object}"
        );
    }
}

/// Verifies: REQ-RESOURCE-13. Technique: boundary value analysis over how
/// deep a structured value nests -- as deep as it may be and one level
/// deeper -- at every place a declaration holds one, of maps, the deepest
/// form. Oracle: specification (what can be made can be read back; what is
/// deeper is refused as it is made and as it is read).
#[test]
fn a_structured_value_as_deep_as_it_may_be_reads_back_and_a_deeper_one_is_refused() {
    let nested = |levels: usize| -> Result<Structured, atomos_objects::Invalid> {
        let mut value = structured_of(Form::Text(line("x")));
        for _ in 0..levels {
            value = Structured::new(Form::Map([(line("k"), value)].into_iter().collect()))?;
        }
        Ok(value)
    };
    let deepest = nested(Structured::NESTING)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at_every_place = |value: &Structured| {
        let file = |content| {
            Resource::File(File {
                path: path("/etc/x.json"),
                content,
                mode: mode("0644"),
                owner: owner("root", "root"),
                replaces: false,
            })
        };
        [
            file(Content::Structured {
                format: Format::Json,
                value: value.clone(),
            }),
            file(Content::Template {
                source: vec![line("{{ k }}")],
                values: value.clone(),
            }),
            Resource::Owns(Owns {
                aggregate: Aggregate::Firewall,
                paths: BTreeSet::new(),
                parameters: value.clone(),
            }),
        ]
    };
    assert!(matches!(deepest.form(), Form::Map(entries) if entries.len() == 1));
    for resource in at_every_place(&deepest) {
        assert_eq!(Resource::read(&resource.canonical()), Ok(resource.clone()));
    }
    assert_eq!(
        nested(Structured::NESTING + 1).map_err(|error| error.why),
        Err("its lists and maps nest deeper than 20")
    );
    // One level deeper, written by hand: the reader refuses it too.
    let canonical = at_every_place(&deepest)[2].canonical();
    let inner = canonical
        .strip_prefix("(owns firewall () ")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or_else(|| panic!("{canonical} is no owner's text"));
    let deeper = format!("(owns firewall () (map (k {inner})))");
    assert_eq!(
        Resource::read(&deeper).map_err(|error| error.why),
        Err("its lists and maps nest deeper than 20")
    );
}

/// Verifies: REQ-RESOURCE-19. Technique: decision table over core and object.
/// Oracle: the owner's CD-F5 (b) -- an object of the core, one a locked
/// subtree or file includes (a path below it, a key inside it), and one
/// that includes a locked object (a subtree above it) is locked; every
/// other is displaceable.
#[test]
fn an_object_of_the_locked_core_or_below_it_carries_the_mark() {
    let object = |text: &str| {
        Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let core = Core::new([
        object("uid:0"),
        object("account:root"),
        object("path:/boot/"),
        object("path:/etc/os-release"),
        object("uid:0"),
    ]);
    assert_eq!(core.objects().len(), 4, "each object is marked once");
    for (text, lock) in [
        ("uid:0", Lock::Locked),
        ("account:root", Lock::Locked),
        ("path:/boot", Lock::Locked),
        ("path:/boot/efi/x", Lock::Locked),
        ("path:/boot/efi/", Lock::Locked),
        ("key:/boot/x#k", Lock::Locked),
        ("key:/etc/os-release#ID", Lock::Locked),
        ("key:/etc/os-release.d#ID", Lock::Displaceable),
        ("path:/etc/os-release/", Lock::Locked),
        ("path:/etc/", Lock::Locked),
        ("path://", Lock::Locked),
        ("uid:1", Lock::Displaceable),
        ("gid:0", Lock::Displaceable),
        ("account:rooted", Lock::Displaceable),
        ("path:/bootx", Lock::Displaceable),
        ("path:/", Lock::Displaceable),
    ] {
        assert_eq!(core.lock(&object(text)), lock, "{text}");
    }
    assert_eq!(
        Core::default().lock(&object("uid:0")),
        Lock::Displaceable,
        "nothing is locked by default"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-RESOURCE-13. Technique: property, every kind and every
    /// field's variants drawn. Oracle: relation (the round trip is the
    /// identity).
    #[test]
    fn a_resource_reads_back_from_its_text_as_itself(resource in drawn_resources()) {
        let text = resource.canonical();
        prop_assert!(!text.contains(['\t', '\n']));
        prop_assert_eq!(Resource::read(&text), Ok(resource.clone()));
        let claimed = resource.identity().is_none_or(|identity| {
            resource.footprint().claims.iter().any(|claim| *claim.object() == identity.object)
        });
        prop_assert!(claimed);
    }

    /// Verifies: REQ-RESOURCE-14. Technique: property over pairs from small
    /// choices, so that equal pairs and pairs one field apart are drawn.
    /// Oracle: invariant (the digest is injective on declarations).
    #[test]
    fn equal_declarations_have_equal_digests_and_others_different_ones(
        first in drawn_resources(),
        second in drawn_resources(),
    ) {
        prop_assert_eq!(first == second, first.digest() == second.digest());
        prop_assert_eq!(first.clone().digest(), first.digest());
    }

    /// Verifies: REQ-RESOURCE-1. Technique: property, every namespace.
    /// Oracle: relation (the round trip is the identity).
    #[test]
    fn an_object_reads_back_from_its_text_as_itself(object in objects()) {
        let text = object.to_string();
        prop_assert_eq!(Object::read(&text), Ok(object.clone()));
        prop_assert_eq!(node(&format!("object:{text}")), Node::Object(object));
    }

    /// Verifies: REQ-RESOURCE-15. Technique: property over globs and keys
    /// drawn from a few components, `*` among them. Oracle: a reference
    /// matcher written apart (`matched`, by recursion) -- a glob includes
    /// exactly the keys of as many components, each matched.
    #[test]
    fn a_sysctl_glob_includes_exactly_the_keys_a_reference_matcher_matches(
        pattern in prop::collection::vec("a|b|ab|\\*|a\\*|\\*b|\\*a\\*|\\*\\*", 1..=3),
        key in prop::collection::vec("a|b|ab|ba|aab|bb", 1..=3),
    ) {
        let glob = Object::Sysctl(sysctl(&pattern.join(".")));
        let named = Object::Sysctl(sysctl(&key.join(".")));
        let expected = pattern.len() == key.len()
            && pattern.iter().zip(&key).all(|(pattern, component)| {
                matched(pattern.as_bytes(), component.as_bytes())
            });
        prop_assert_eq!(glob.includes(&named), expected);
    }

    /// Verifies: REQ-RESOURCE-15. Technique: property over prefixes, the
    /// links of the merged `/usr` among their components, and the paths and
    /// keys below and beside them. Oracle: specification (a subtree includes
    /// every path and key at or below its prefix, by component, through a
    /// link of the merged `/usr`, and nothing else; a path every key of its
    /// file).
    #[test]
    fn a_subtree_includes_every_path_at_or_below_its_prefix_and_none_beside_it(
        prefix in prop::collection::vec("[a-c]{1,2}|lib|lib64|bin|sbin", 0..=3),
        below in prop::collection::vec("[a-c]{1,2}", 0..=3),
        sibling in "[a-c]{1,2}",
    ) {
        let join = |parts: &[String]| format!("/{}", parts.join("/"));
        let prefix_path = path(&join(&prefix));
        let subtree = Object::Subtree(prefix_path.clone());
        let mut deeper = prefix.clone();
        deeper.extend(below.iter().cloned());
        prop_assert!(subtree.includes(&Object::Path(path(&join(&deeper)))));
        prop_assert!(subtree.includes(&Object::Subtree(path(&join(&deeper)))));
        let key = |at: &str| Object::Key { path: path(at), key: valid_name("K") };
        prop_assert!(subtree.includes(&key(&join(&deeper))));
        prop_assert!(Object::Path(prefix_path.clone()).includes(&key(&join(&prefix))));
        prop_assert!(Object::Path(prefix_path.clone()).includes(&Object::Path(prefix_path.clone())));
        if let Some(last) = prefix.last() {
            let mut beside = prefix.clone();
            let other = format!("{last}{sibling}");
            if let Some(end) = beside.last_mut() {
                *end = other;
            }
            prop_assert!(!subtree.includes(&Object::Path(path(&join(&beside)))));
            prop_assert!(!subtree.includes(&key(&join(&beside))));
        }
        prop_assert_eq!(
            Object::Path(prefix_path).includes(&Object::Path(path(&join(&deeper)))),
            below.is_empty()
        );
    }

    /// Verifies: REQ-RESOURCE-14. Technique: metamorphic -- the same
    /// declarations handed in another order and twice. Oracle: relation.
    #[test]
    fn a_catalogue_has_one_text_whatever_order_its_declarations_came_in(
        drawn in prop::collection::vec((drawn_resources(), names(), names()), 0..=6),
        seed in any::<prop::sample::Index>(),
    ) {
        let declared: Vec<Declared> = drawn
            .into_iter()
            .map(|(resource, module, instance)| Declared {
                resource,
                provenance: Provenance::new(Frame { module, instance }),
            })
            .collect();
        let catalogue = Catalogue::new(declared.clone());
        let mut again = declared.clone();
        again.extend(declared);
        if !again.is_empty() {
            let at = seed.index(again.len());
            again.rotate_left(at);
        }
        again.reverse();
        let other = Catalogue::new(again);
        prop_assert_eq!(other.canonical(), catalogue.canonical());
        prop_assert_eq!(other.digest(), catalogue.digest());
        prop_assert_eq!(Catalogue::read(&catalogue.canonical()), Ok(catalogue));
    }
}

/// Realisation (roadmap M3.137): every kind's realisation reads the
/// composition through one view, held to its resource's footprint.
mod realisation {
    use std::collections::BTreeSet;

    use atomos_composition::realise::{
        Body, Entry, Identifiers, Instance, Nothing, Patch, Recording, Refusal, View,
    };
    use atomos_composition::realisers::{
        Realised, Realiser, Realisers, Registered, SetRealiser, TwoRealisers,
    };
    use atomos_composition::resource::{Directory, Mode};
    use atomos_composition::{Read, Resource, ResourceKind};
    use atomos_objects::{Aggregate, Name, NormalPath, Object, ProjectPath};
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{drawn_resources, example, path, valid_name};

    /// A composition's answers, each read counted.
    #[derive(Default)]
    struct World {
        /// The reads made, each as often as it was made.
        asked: usize,
        /// Every aggregate's contributions.
        contributions: Vec<Resource>,
    }

    impl View for World {
        fn account(&mut self, name: &Name) -> Option<Identifiers> {
            self.asked += 1;
            (name.text() != "nobody-here").then_some(Identifiers { uid: 100, gid: 101 })
        }

        fn group(&mut self, name: &Name) -> Option<u32> {
            self.asked += 1;
            (name.text() != "nobody-here").then_some(102)
        }

        fn path(&mut self, _: &NormalPath) -> Option<[u8; 32]> {
            self.asked += 1;
            Some([1; 32])
        }

        fn listing(&mut self, _: &NormalPath) -> Option<Vec<String>> {
            self.asked += 1;
            Some(vec!["a".to_owned()])
        }

        fn absent(&mut self, _: &NormalPath) -> bool {
            self.asked += 1;
            true
        }

        fn project(&mut self, _: &ProjectPath) -> Option<Vec<u8>> {
            self.asked += 1;
            Some(b"project".to_vec())
        }

        fn contributions(&mut self, _: &Aggregate) -> Vec<Resource> {
            self.asked += 1;
            self.contributions.clone()
        }

        fn pin(&mut self, _: &Name) -> Option<[u8; 32]> {
            self.asked += 1;
            Some([2; 32])
        }

        fn source_date(&mut self) -> u64 {
            self.asked += 1;
            1_700_000_000
        }
    }

    /// Read `read` through `view`, where a view has a method for it: every
    /// read but the whole tree, a closure and an object without a value of
    /// its own, which program steps read in their sandbox.
    fn through(view: &mut dyn View, read: &Read) -> bool {
        match read {
            Read::Object(Object::Account(name)) => {
                let _ = view.account(name);
            }
            Read::Object(Object::Group(name)) => {
                let _ = view.group(name);
            }
            Read::Path(at) => {
                let _ = view.path(at);
            }
            Read::Listing(at) => {
                let _ = view.listing(at);
            }
            Read::Absence(at) => {
                let _ = view.absent(at);
            }
            Read::Project(at) => {
                let _ = view.project(at);
            }
            Read::Contributions(aggregate) => {
                let _ = view.contributions(aggregate);
            }
            Read::Pin(name) => {
                let _ = view.pin(name);
            }
            Read::SourceDate => {
                let _ = view.source_date();
            }
            Read::Object(_) | Read::Tree | Read::Closure(_) => return false,
        }
        true
    }

    /// A realiser of one kind that reads its resource's footprint through
    /// its view, and `beyond` besides, and makes `made`.
    struct Probe {
        kind: ResourceKind,
        beyond: Vec<Read>,
        made: Result<Patch, Refusal>,
    }

    impl Realiser for Probe {
        fn kind(&self) -> ResourceKind {
            self.kind
        }

        fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
            for read in resource.footprint().reads.iter().chain(&self.beyond) {
                through(view, read);
            }
            self.made.clone()
        }
    }

    /// Every kind's probe, each reading `beyond` besides its footprint and
    /// making nothing.
    fn probes(beyond: &[Read]) -> Realisers {
        Realisers::new(
            ResourceKind::EVERY
                .into_iter()
                .map(|kind| {
                    Registered::One(Box::new(Probe {
                        kind,
                        beyond: beyond.to_vec(),
                        made: Ok(Patch::new()),
                    }))
                })
                .collect(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-39. Technique: exhaustive over every kind of
    /// the closed set. Oracle: decision 0275 points 1 and 7: a realisation
    /// that reads what its footprint declares is accepted, and what it read
    /// is every read of the footprint a view can make, each once.
    #[test]
    fn every_kind_s_realisation_that_reads_its_footprint_is_accepted_with_its_reads() {
        let realisers = probes(&[]);
        assert_eq!(realisers.kinds().collect::<Vec<_>>(), ResourceKind::EVERY);
        for kind in ResourceKind::EVERY {
            let (resource, ..) = example(kind);
            let mut world = World::default();
            let realised = realisers
                .realise(&resource, &mut world)
                .unwrap_or_else(|error| panic!("{kind:?}: {}", atomos_error::said(&error)));
            let readable: BTreeSet<Read> = resource
                .footprint()
                .reads
                .into_iter()
                .filter(|read| through(&mut World::default(), read))
                .collect();
            assert_eq!(realised.reads, readable, "{kind:?}");
            assert_eq!(
                world.asked,
                readable.len(),
                "{kind:?}: each read reached the world"
            );
            assert_eq!(realised.patch, Patch::new(), "{kind:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-RESOURCE-39. Technique: property over resources of
        /// every kind, every field's variants reached. Oracle: decision 0275
        /// point 7 and the primitivesplan study §2.4: a realisation that
        /// reads its footprint is accepted with exactly those reads, and one
        /// read beyond it is refused, naming it.
        #[test]
        fn any_resource_s_realisation_is_held_to_its_footprint(resource in drawn_resources()) {
            let readable: BTreeSet<Read> = resource
                .footprint()
                .reads
                .into_iter()
                .filter(|read| through(&mut World::default(), read))
                .collect();
            prop_assert_eq!(
                probes(&[]).realise(&resource, &mut World::default()).map(|realised| realised.reads),
                Ok(readable)
            );
            let beyond = Read::Pin(valid_name("not-declared"));
            prop_assert_eq!(
                probes(std::slice::from_ref(&beyond)).realise(&resource, &mut World::default()),
                Err(Refusal::Undeclared {
                    kind: resource.kind(),
                    reads: vec![beyond],
                })
            );
        }
    }

    /// Verifies: REQ-RESOURCE-39. Technique: fault-injection, exhaustive over every
    /// kind -- one read beyond the footprint, by a realiser that succeeds and
    /// by one that fails. Oracle: decision 0275 point 7 (a read outside the
    /// footprint is a read outside the key) and the primitivesplan study
    /// §2.4: refused, naming the read, whatever the realiser made.
    #[test]
    fn a_read_beyond_the_footprint_is_refused_naming_it_whatever_was_made() {
        let beyond = Read::Pin(valid_name("not-declared"));
        for made in [Ok(Patch::new()), Err(Refusal::Unmet("no owner".to_owned()))] {
            let realisers = Realisers::new(
                ResourceKind::EVERY
                    .into_iter()
                    .map(|kind| {
                        Registered::One(Box::new(Probe {
                            kind,
                            beyond: vec![beyond.clone()],
                            made: made.clone(),
                        }))
                    })
                    .collect(),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            for kind in ResourceKind::EVERY {
                let (resource, ..) = example(kind);
                assert_eq!(
                    realisers.realise(&resource, &mut World::default()),
                    Err(Refusal::Undeclared {
                        kind,
                        reads: vec![beyond.clone()]
                    }),
                    "{kind:?}"
                );
            }
        }
        let (unit, ..) = example(ResourceKind::Unit);
        let refused = probes(&[beyond, Read::SourceDate])
            .realise(&unit, &mut World::default())
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(
            refused,
            Err(
                "the realiser of the kind unit read what its resource's footprint does not \
                 declare: (pin not-declared), source-date"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-RESOURCE-39, REQ-BUILD-727. Technique: scenario -- the
    /// class of the study's first run, which failed three of 150
    /// realisations: a home reading its own account, and the accounts'
    /// owner reading each member. Oracle: the study §2.4's fix in the
    /// vocabulary: an account with a home reads its own identifiers, and
    /// the owner's read of the contributions covers every account and
    /// group they are at -- a membership's group too -- and no other, the
    /// set its key answers (decision 0275 point 7); another account read
    /// by a home is refused.
    #[test]
    fn a_home_reads_its_own_account_and_the_accounts_owner_reads_each_member() {
        let (account, ..) = example(ResourceKind::Account);
        let (owner, ..) = example(ResourceKind::Owns);
        let composed = || World {
            contributions: vec![account.clone()],
            ..World::default()
        };
        let member = Read::Object(Object::Account(valid_name("kea")));
        let joined = Read::Object(Object::Group(valid_name("video")));
        let realisers = probes(&[member.clone(), joined.clone()]);
        let realised = realisers
            .realise(&owner, &mut composed())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(realised.reads.contains(&member) && realised.reads.contains(&joined));
        let stranger = Read::Object(Object::Account(valid_name("any-member")));
        assert_eq!(
            probes(std::slice::from_ref(&stranger)).realise(&owner, &mut composed()),
            Err(Refusal::Undeclared {
                kind: ResourceKind::Owns,
                reads: vec![stranger.clone()]
            })
        );
        assert_eq!(
            probes(std::slice::from_ref(&stranger)).realise(&account, &mut World::default()),
            Err(Refusal::Undeclared {
                kind: ResourceKind::Account,
                reads: vec![stranger]
            })
        );
        let own = Read::Object(Object::Account(valid_name("kea")));
        assert!(
            probes(std::slice::from_ref(&own))
                .realise(&account, &mut World::default())
                .is_ok_and(|realised| realised.reads.contains(&own))
        );
    }

    /// A realiser of directories that makes one, its owner read through
    /// its view -- root's too where it does not know that root is 0, which
    /// the vocabulary fixes and no footprint reads.
    struct Directories {
        /// Whether it takes root as 0 rather than asking.
        root_known: bool,
    }

    impl Directories {
        /// The identifier of `name` by `read`, root's 0 where it knows it.
        fn identifier(&self, name: &Name, read: impl FnOnce() -> Option<u32>) -> Option<u32> {
            if self.root_known && name.text() == "root" {
                Some(0)
            } else {
                read()
            }
        }
    }

    impl Realiser for Directories {
        fn kind(&self) -> ResourceKind {
            ResourceKind::Directory
        }

        fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
            let Resource::Directory(directory) = resource else {
                return Err(Refusal::Unmet("not a directory".to_owned()));
            };
            let owner = &directory.owner;
            let uid = self
                .identifier(&owner.user, || view.account(&owner.user).map(|ids| ids.uid))
                .ok_or_else(|| Refusal::Unmet(format!("no account {}", owner.user)))?;
            let gid = self
                .identifier(&owner.group, || view.group(&owner.group))
                .ok_or_else(|| Refusal::Unmet(format!("no group {}", owner.group)))?;
            Patch::new().with(
                directory.path.clone(),
                Entry {
                    body: Body::Directory,
                    mode: directory.mode,
                    uid,
                    gid,
                },
            )
        }
    }

    /// The example directory, owned by `user` and `group`.
    fn owned(user: &str, group: &str) -> (Resource, Directory) {
        let (directory, ..) = example(ResourceKind::Directory);
        let Resource::Directory(mut declared) = directory else {
            panic!("the example of a directory is one");
        };
        declared.owner.user = valid_name(user);
        declared.owner.group = valid_name(group);
        (Resource::Directory(declared.clone()), declared)
    }

    /// The realisers of directories alone, root's identifiers known.
    fn directories() -> Realisers {
        Realisers::new(vec![Registered::One(Box::new(Directories {
            root_known: true,
        }))])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-39. Technique: scenario -- an honest realiser
    /// of one kind, its answers from the world, and one that asks for what
    /// the vocabulary fixes. Oracle: decision 0275 point 1 (a realisation
    /// is a pure function of the resource and what it reads; the view the
    /// recording wraps answers as the world does) and point 7 (root's
    /// identifiers are fixed, so no footprint reads them, and a realiser
    /// that asks anyway reads beyond its footprint).
    #[test]
    fn an_honest_realisation_makes_its_patch_from_what_the_view_answers() {
        let (directory, declared) = owned("kea", "adm");
        let realised = directories()
            .realise(&directory, &mut World::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let patch = |uid, gid| {
            Patch::new()
                .with(
                    declared.path.clone(),
                    Entry {
                        body: Body::Directory,
                        mode: declared.mode,
                        uid,
                        gid,
                    },
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert_eq!(
            realised,
            Realised {
                patch: patch(100, 102),
                reads: [
                    Read::Object(Object::Account(valid_name("kea"))),
                    Read::Object(Object::Group(valid_name("adm"))),
                ]
                .into_iter()
                .collect(),
            }
        );
        assert_eq!(realised.patch.entries().len(), 1);
        let (root, _) = owned("root", "root");
        assert_eq!(
            directories().realise(&root, &mut World::default()),
            Ok(Realised {
                patch: patch(0, 0),
                reads: BTreeSet::new(),
            })
        );
        let asking = Realisers::new(vec![Registered::One(Box::new(Directories {
            root_known: false,
        }))])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            asking
                .realise(&root, &mut World::default())
                .map_err(|error| atomos_error::said(&error)),
            Err(
                "the realiser of the kind directory read what its resource's footprint does \
                 not declare: (object account:root), (object group:root)"
                    .to_owned()
            )
        );
    }

    /// A realiser that says it makes files and makes directories.
    struct Mislabelled;

    impl Realiser for Mislabelled {
        fn kind(&self) -> ResourceKind {
            ResourceKind::File
        }

        fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
            Directories { root_known: true }.realise(resource, view)
        }
    }

    /// Verifies: REQ-RESOURCE-39. Technique: partition -- a kind no
    /// realiser makes, two realisers of one kind, two entries at one path,
    /// a realiser handed a kind it does not make, and a realiser's own
    /// refusal after honest reads. Oracle: §11c (one writer) and decision
    /// 0275 point 1 (each kind realised by its base module's realiser):
    /// each refused, saying why.
    #[test]
    fn a_kind_without_a_realiser_two_of_one_kind_and_two_entries_at_a_path_are_refused() {
        let (file, ..) = example(ResourceKind::File);
        let none = Realisers::new(Vec::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            none.realise(&file, &mut World::default())
                .map_err(|error| atomos_error::said(&error)),
            Err("no realiser makes a resource of the kind file".to_owned())
        );
        assert_eq!(
            Realisers::new(vec![
                Registered::One(Box::new(Directories { root_known: true })),
                Registered::One(Box::new(Directories { root_known: true })),
            ])
            .map(|_| ())
            .map_err(|error| (error, atomos_error::said(&error))),
            Err((
                TwoRealisers(ResourceKind::Directory),
                "two realisers make the kind directory: one kind, one realiser".to_owned()
            ))
        );
        let entry = Entry {
            body: Body::Link(
                atomos_objects::TreePath::read("/usr/lib/target")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            mode: Mode::new(0o777).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            uid: 0,
            gid: 0,
        };
        let at = path("/etc/a");
        assert_eq!(
            Patch::new()
                .with(at.clone(), entry.clone())
                .and_then(|patch| patch.with(at, entry))
                .map_err(|error| atomos_error::said(&error)),
            Err("the realisation puts two entries at /etc/a".to_owned())
        );
        for (user, group, refusal) in [
            ("nobody-here", "adm", "no account nobody-here"),
            ("kea", "nobody-here", "no group nobody-here"),
        ] {
            let (directory, _) = owned(user, group);
            assert_eq!(
                directories()
                    .realise(&directory, &mut World::default())
                    .map_err(|error| atomos_error::said(&error)),
                Err(refusal.to_owned()),
                "{user}:{group}"
            );
        }
        let mislabelled = Realisers::new(vec![Registered::One(Box::new(Mislabelled))])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            mislabelled
                .realise(&file, &mut World::default())
                .map_err(|error| atomos_error::said(&error)),
            Err("not a directory".to_owned())
        );
        assert_eq!(
            format!("{:?}", directories()),
            "Realisers { kinds: [Directory] }"
        );
        assert_eq!(
            format!(
                "{:?}",
                Registered::One(Box::new(Directories { root_known: true }))
            ),
            "One(Directory)"
        );
    }

    /// A realiser of one kind a set at a time: it reads every footprint of
    /// the set through its view, and `beyond` besides, and makes one
    /// directory an instance, named after it.
    struct Sets {
        kind: ResourceKind,
        beyond: Vec<Read>,
    }

    impl SetRealiser for Sets {
        fn kind(&self) -> ResourceKind {
            self.kind
        }

        fn realise(
            &self,
            instance: &Instance,
            resources: &[Resource],
            view: &mut dyn View,
        ) -> Result<Patch, Refusal> {
            for read in resources
                .iter()
                .flat_map(|resource| resource.footprint().reads)
                .chain(self.beyond.iter().cloned())
            {
                through(view, &read);
            }
            Patch::new().with(
                path(&format!("/etc/{}", instance.name)),
                Entry {
                    body: Body::Directory,
                    mode: Mode::new(0o755)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    uid: 0,
                    gid: 0,
                },
            )
        }
    }

    /// The instance `name`, which declares because of a test.
    fn instance(name: &str) -> Instance {
        Instance {
            name: valid_name(name),
            reason: atomos_objects::Line::read("a test")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        }
    }

    /// The realisers of `kind` alone, a set at a time, reading `beyond`
    /// besides the set's footprints.
    fn sets(kind: ResourceKind, beyond: &[Read]) -> Realisers {
        Realisers::new(vec![Registered::Set(Box::new(Sets {
            kind,
            beyond: beyond.to_vec(),
        }))])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-63. Technique: exhaustive over every kind of
    /// the closed set, each realised a set at a time -- honest, and one read
    /// beyond. Oracle: decision 0275 as amended on 2026-12-28 and point 7:
    /// an instance's resources realised together, every read held to the
    /// footprints of the set -- a read one of them declares is declared --
    /// and a read none declares refused, naming it, whatever was made.
    #[test]
    fn every_kind_s_set_is_realised_together_and_held_to_its_footprints() {
        let beyond = Read::Pin(valid_name("not-declared"));
        for kind in ResourceKind::EVERY {
            let (resource, ..) = example(kind);
            let readable: BTreeSet<Read> = resource
                .footprint()
                .reads
                .into_iter()
                .filter(|read| through(&mut World::default(), read))
                .collect();
            let realised = sets(kind, &[])
                .realise_set(
                    &instance("one"),
                    kind,
                    &[resource.clone(), resource.clone()],
                    &mut World::default(),
                )
                .unwrap_or_else(|error| panic!("{kind:?}: {}", atomos_error::said(&error)));
            assert_eq!(realised.reads, readable, "{kind:?}");
            assert_eq!(
                realised
                    .patch
                    .entries()
                    .keys()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                ["/etc/one"],
                "{kind:?}"
            );
            assert_eq!(
                sets(kind, std::slice::from_ref(&beyond)).realise_set(
                    &instance("one"),
                    kind,
                    std::slice::from_ref(&resource),
                    &mut World::default()
                ),
                Err(Refusal::Undeclared {
                    kind,
                    reads: vec![beyond.clone()]
                }),
                "{kind:?}"
            );
            // Asked for alone, a kind realised a set at a time is refused.
            assert_eq!(
                sets(kind, &[]).realise(&resource, &mut World::default()),
                Err(Refusal::Alone(kind)),
                "{kind:?}"
            );
        }
        // Two members' accounts: each read one footprint of the set declares.
        let (kea, ..) = owned("kea", "adm");
        let (other, ..) = owned("dhcp", "dhcp");
        let realised = sets(ResourceKind::Directory, &[])
            .realise_set(
                &instance("two"),
                ResourceKind::Directory,
                &[kea, other],
                &mut World::default(),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for name in ["kea", "dhcp"] {
            assert!(
                realised
                    .reads
                    .contains(&Read::Object(Object::Account(valid_name(name)))),
                "{name}: {:?}",
                realised.reads
            );
        }
    }

    /// Verifies: REQ-RESOURCE-63. Technique: partition -- a kind realised a
    /// resource at a time asked by instance (nothing, one, two at one path),
    /// a set holding another kind, a kind no realiser makes, and a kind
    /// registered twice, alone and a set at a time. Oracle: decision 0275 as
    /// amended on 2026-12-28 (every kind asked by instance through one
    /// entry; one realiser a kind) and §11c (one path, one entry).
    #[test]
    fn a_set_of_a_kind_realised_alone_is_each_alone_and_joined_and_one_kind_one_realiser() {
        let (directory, ..) = owned("kea", "adm");
        let one = directories()
            .realise(&directory, &mut World::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let set = |resources: &[Resource]| {
            directories().realise_set(
                &instance("i"),
                ResourceKind::Directory,
                resources,
                &mut World::default(),
            )
        };
        assert_eq!(set(std::slice::from_ref(&directory)), Ok(one));
        assert_eq!(
            set(&[]),
            Ok(Realised {
                patch: Patch::new(),
                reads: BTreeSet::new(),
            })
        );
        assert!(
            matches!(
                set(&[directory.clone(), directory.clone()]),
                Err(Refusal::Twice(_))
            ),
            "two entries at one path"
        );
        let (file, ..) = example(ResourceKind::File);
        assert_eq!(
            set(&[directory.clone(), file.clone()]).map_err(|error| atomos_error::said(&error)),
            Err(format!(
                "{} is no resource of the kind directory, the set's",
                file.canonical()
            ))
        );
        assert_eq!(
            directories().realise_set(
                &instance("i"),
                ResourceKind::File,
                std::slice::from_ref(&file),
                &mut World::default()
            ),
            Err(Refusal::Unrealised(ResourceKind::File))
        );
        let set_of_directories = || {
            Registered::Set(Box::new(Sets {
                kind: ResourceKind::Directory,
                beyond: Vec::new(),
            }))
        };
        for twice in [
            Realisers::new(vec![
                Registered::One(Box::new(Directories { root_known: true })),
                set_of_directories(),
            ]),
            Realisers::new(vec![set_of_directories(), set_of_directories()]),
        ] {
            assert_eq!(
                twice.map(|_| ()),
                Err(TwoRealisers(ResourceKind::Directory))
            );
        }
    }

    /// Verifies: REQ-RESOURCE-39. Technique: scenario -- each method of the
    /// view once through a recording. Oracle: the view's documentation:
    /// each method is one read of the vocabulary, recorded once however
    /// often it is made, and answered as the view it wraps answers.
    #[test]
    fn a_recording_records_each_method_as_its_read_and_answers_as_its_view() {
        let mut world = World::default();
        let mut recording = Recording::new(&mut world);
        let name = valid_name("kea");
        let at = path("/etc/kea");
        let project =
            ProjectPath::read("a").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            recording.account(&name),
            Some(Identifiers { uid: 100, gid: 101 })
        );
        assert_eq!(recording.account(&name).map(|ids| ids.uid), Some(100));
        assert_eq!(recording.group(&name), Some(102));
        assert_eq!(recording.path(&at), Some([1; 32]));
        assert_eq!(recording.listing(&at), Some(vec!["a".to_owned()]));
        assert!(recording.absent(&at));
        assert_eq!(recording.project(&project), Some(b"project".to_vec()));
        assert_eq!(recording.contributions(&Aggregate::Accounts), Vec::new());
        assert_eq!(recording.pin(&name), Some([2; 32]));
        assert_eq!(recording.source_date(), 1_700_000_000);
        let expected: BTreeSet<Read> = [
            Read::Object(Object::Account(name.clone())),
            Read::Object(Object::Group(name.clone())),
            Read::Path(at.clone()),
            Read::Listing(at.clone()),
            Read::Absence(at),
            Read::Project(project),
            Read::Contributions(Aggregate::Accounts),
            Read::Pin(name),
            Read::SourceDate,
        ]
        .into_iter()
        .collect();
        assert_eq!(recording.reads(), &expected);
        assert_eq!(
            format!("{recording:?}")
                .split_once('{')
                .map(|(name, _)| name),
            Some("Recording ")
        );
        assert_eq!(
            recording.undeclared(&atomos_composition::Footprint::default()),
            expected.iter().cloned().collect::<Vec<_>>()
        );
        drop(recording);
        assert_eq!(world.asked, 10);
    }

    /// Verifies: REQ-RESOURCE-63. Technique: exhaustive over the view's
    /// methods. Oracle: the view's documentation -- a composition with
    /// nothing in it answers each read with nothing, and its date is the
    /// epoch's start.
    #[test]
    fn the_view_of_nothing_answers_every_read_with_nothing() {
        let mut nothing = Nothing;
        let name = valid_name("kea");
        let at = path("/etc/kea");
        let project =
            ProjectPath::read("a").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(nothing.account(&name), None);
        assert_eq!(nothing.group(&name), None);
        assert_eq!(nothing.path(&at), None);
        assert_eq!(nothing.listing(&at), None);
        assert!(nothing.absent(&at));
        assert_eq!(nothing.project(&project), None);
        assert_eq!(nothing.contributions(&Aggregate::Accounts), Vec::new());
        assert_eq!(nothing.pin(&name), None);
        assert_eq!(nothing.source_date(), 0);
    }
}
