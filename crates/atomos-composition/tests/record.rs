// SPDX-License-Identifier: Apache-2.0

//! The composition record held to its laws over any composition (roadmap
//! M15.60, §7): one text for one composition whatever order it was handed
//! over in, read back as the same composition with the same digest and the
//! same attributes -- a provenance in its order, the outermost first; and
//! whatever the reader accepts -- a record with characters changed -- is
//! written back as exactly the bytes it read. A composition drawn holds
//! packages, files and sonames, module instances, resources of every kind
//! with their claims in every namespace of objects, writers over packages'
//! files, provenance, and needs on an interface of every namespace.

mod common;

use atomos_composition::{
    Attributes, Builder, Composition, Derivation, Field, FileKind, Node, Reason,
};
use atomos_graph::{Relation, Strength};
use proptest::prelude::{Just, Strategy, any, prop, prop_assert_eq, prop_oneof, proptest};

use common::{node, reason};

/// Package names a drawn index picks from.
const PACKAGES: [&str; 5] = [
    "libc6",
    "libssl3t64",
    "unbound",
    "kea-dhcp4-server",
    "zlib1g",
];

/// A resource's kind and the object it is identified by, `{at}` its
/// number: every kind, so every namespace a resource is identified in.
const KINDS: [(&str, &str); 17] = [
    ("file", "path:/etc/r{at}"),
    ("directory", "path:/srv/r{at}"),
    ("link", "path:/etc/l{at}"),
    ("unit", "unit:r{at}.service"),
    (
        "drop-in",
        "path:/etc/systemd/system/r{at}.service.d/atomos.conf",
    ),
    (
        "enablement",
        "path:/etc/systemd/system/multi-user.target.wants/r{at}.service",
    ),
    ("account", "account:r{at}"),
    ("group", "group:r{at}"),
    ("sysctl", "sysctl:r.n{at}"),
    ("kmod", "kmod:r{at}"),
    ("cmdline", "cmdline:r{at}"),
    ("tmpfiles", "tmpfiles:/var/lib/r{at}"),
    ("opening", "listen:inet:host:tcp/2{at}:[::]"),
    ("credential", "credential:r{at}.service#c"),
    ("boot-critical", "unit:b{at}.service"),
    ("owns", "aggregate:drop-ins:r{at}.service"),
    ("edit", "key:/etc/e{at}#k"),
];

/// An object a resource claims besides its own: in the namespaces no kind
/// is identified in, and the further objects of the namespaces some are.
const CLAIMS: [&str; 10] = [
    "key:/etc/r{at}.conf#Section.k",
    "dbus:system:org.r{at}",
    "uid:100{at}",
    "gid:100{at}",
    "alternative:r{at}",
    "listen:inet:host:udp/100{at}:[::]",
    "control:dhcpv4@r{at}",
    "unit:r{at}.service#Service.User",
    "group:r{at}#a{at}",
    "path:/srv/s{at}/",
];

/// An interface of every namespace of interfaces, as a need names it.
const NEEDS: [&str; 11] = [
    "path:/usr/bin/env",
    "soname:libssl.so.3",
    "slot:gst:element:pulsesrc",
    "feature:systemd:tpm2",
    "firmware:i915/tgl_dmc.bin",
    "unit:dbus.socket",
    "dbus:system:org.freedesktop.login1",
    "kmod:dm_verity",
    "account:unbound",
    "group:render",
    "package:logind",
];

/// One thing to hand to a builder: a node, an edge or a node's
/// attributes.
#[derive(Debug, Clone)]
enum Given {
    Node(Node),
    Edge(Node, Relation, Node, Reason),
    Attributes(Node, Attributes),
}

fn package(at: usize) -> Node {
    node(&format!("component:debian:{}_1.{at}-1_amd64", PACKAGES[at]))
}

fn name(at: usize) -> Node {
    node(&format!("interface:package:{}", PACKAGES[at]))
}

/// A resource drawn: its kind, the module instances that declared it
/// (the outermost first), the object it claims besides its own, and
/// whether it writes a package's file at its path, and which package's.
type Drawn = (usize, Vec<usize>, Option<usize>, bool, usize);

/// A sound composition as what a builder is handed: two to five packages,
/// each meeting its name; dependencies between them; files each owned by
/// one package, some needing a soname another package ships; kinds and
/// digests on some of them; one to three module instances, each needing
/// the one before it; resources (see [`resources`]); needs on interfaces
/// of every namespace -- and the same, in another order.
fn compositions() -> impl Strategy<Value = (Vec<Given>, Vec<Given>)> {
    (
        2usize..=5,
        prop::collection::vec((0usize..5, 0usize..5), 0..=6),
        prop::collection::vec(
            (0usize..5, any::<bool>(), 0usize..5, 0usize..7, any::<u8>()),
            0..=8,
        ),
        1usize..=3,
        prop::collection::vec(
            (
                0usize..KINDS.len(),
                prop::collection::vec(0usize..3, 0..=3),
                prop::option::of(0usize..CLAIMS.len()),
                any::<bool>(),
                0usize..5,
            ),
            0..=6,
        ),
        prop::sample::subsequence(NEEDS.to_vec(), 0..=NEEDS.len()),
    )
        .prop_map(|(count, depends, files, modules, drawn, needs)| {
            let mut given = vec![
                Given::Node(node("artefact:system")),
                Given::Node(node("intent:base")),
                Given::Edge(
                    node("artefact:system"),
                    Relation::Contains,
                    node("intent:base"),
                    reason(Derivation::Root, ""),
                ),
            ];
            for at in 0..count {
                given.push(Given::Node(package(at)));
                given.push(Given::Node(name(at)));
                given.push(Given::Edge(
                    name(at),
                    Relation::HasMember,
                    package(at),
                    reason(Derivation::Field(Field::Package), ""),
                ));
            }
            given.push(Given::Edge(
                node("intent:base"),
                Relation::Requires(Strength::Hard),
                name(0),
                reason(Derivation::Root, ""),
            ));
            for (from, to) in depends {
                given.push(Given::Edge(
                    package(from % count),
                    Relation::Requires(Strength::Hard),
                    name(to % count),
                    reason(Derivation::Field(Field::Depends), PACKAGES[to % count]),
                ));
            }
            packaged_files(&mut given, count, files);
            for need in needs {
                let interface = node(&format!("interface:{need}"));
                given.push(Given::Node(interface.clone()));
                given.push(Given::Edge(
                    node("intent:base"),
                    Relation::Requires(Strength::Hard),
                    interface,
                    reason(Derivation::TypedNeed, ""),
                ));
            }
            resources(&mut given, count, modules, drawn);
            given
        })
        .prop_flat_map(|given| (Just(given.clone()), Just(given).prop_shuffle()))
}

/// Files each owned by one package, some needing a soname another
/// package ships, with kinds and digests on some of them.
fn packaged_files(
    given: &mut Vec<Given>,
    count: usize,
    files: Vec<(usize, bool, usize, usize, u8)>,
) {
    for (at, (owner, needs, provider, kind, digest)) in files.into_iter().enumerate() {
        let file = node(&format!("file:system:/usr/lib/f{at}"));
        given.push(Given::Node(file.clone()));
        given.push(Given::Edge(
            package(owner % count),
            Relation::Contains,
            file.clone(),
            reason(Derivation::Listed, ""),
        ));
        if needs {
            let soname = node(&format!("interface:soname:libf{at}.so.1"));
            given.push(Given::Node(soname.clone()));
            given.push(Given::Edge(
                soname.clone(),
                Relation::HasMember,
                package(provider % count),
                reason(Derivation::Contents, ""),
            ));
            given.push(Given::Edge(
                file.clone(),
                Relation::Requires(Strength::Hard),
                soname,
                reason(Derivation::Needed, ""),
            ));
        }
        given.push(Given::Attributes(
            file,
            Attributes {
                kind: FileKind::EVERY.get(kind).copied(),
                sha256: (digest % 2 == 0).then_some([digest; 32]),
                ..Attributes::default()
            },
        ));
    }
}

/// Module instances and the resources they declared: each resource
/// identified by its kind's object and claiming it, with one more object
/// of another namespace perhaps; needed by the first module that declared
/// it, which is a member of an interface where its namespace is one; a
/// file resource perhaps the writer of a package's file at its path.
fn resources(given: &mut Vec<Given>, count: usize, modules: usize, drawn: Vec<Drawn>) {
    let module = |at: usize| node(&format!("intent:module:m{at}"));
    for at in 0..modules {
        given.push(Given::Node(module(at)));
        given.push(Given::Edge(
            node("artefact:system"),
            Relation::Contains,
            module(at),
            reason(Derivation::Root, ""),
        ));
        if at > 0 {
            given.push(Given::Edge(
                module(at),
                Relation::Requires(Strength::Hard),
                module(at - 1),
                reason(Derivation::Module, ""),
            ));
        }
    }
    for (at, (kind, declared, claim, writes, owner)) in drawn.into_iter().enumerate() {
        let (word, object) = KINDS[kind];
        let object = object.replace("{at}", &at.to_string());
        let resource = node(&format!("component:resource:{word}:{object}"));
        let claimed = node(&format!("object:{object}"));
        given.push(Given::Node(resource.clone()));
        given.push(Given::Node(claimed.clone()));
        given.push(Given::Edge(
            resource.clone(),
            Relation::Contains,
            claimed,
            reason(Derivation::Realised, ""),
        ));
        if let Some(claim) = claim {
            let other = node(&format!(
                "object:{}",
                CLAIMS[claim].replace("{at}", &at.to_string())
            ));
            given.push(Given::Node(other.clone()));
            given.push(Given::Edge(
                resource.clone(),
                Relation::Contains,
                other,
                reason(Derivation::Realised, ""),
            ));
        }
        if matches!(word, "unit" | "account" | "group") {
            let interface = node(&format!("interface:{object}"));
            given.push(Given::Node(interface.clone()));
            given.push(Given::Edge(
                interface,
                Relation::HasMember,
                resource.clone(),
                reason(Derivation::Realised, ""),
            ));
        }
        let mut provenance: Vec<Node> = Vec::new();
        for instance in declared.into_iter().map(|at| module(at % modules)) {
            if !provenance.contains(&instance) {
                provenance.push(instance);
            }
        }
        given.push(Given::Edge(
            provenance.first().cloned().unwrap_or_else(|| module(0)),
            Relation::Requires(Strength::Hard),
            resource.clone(),
            reason(Derivation::Root, ""),
        ));
        given.push(Given::Attributes(
            resource.clone(),
            Attributes {
                provenance,
                ..Attributes::default()
            },
        ));
        if word == "file" && writes {
            let file = node(&format!("file:system:{}", &object["path:".len()..]));
            given.push(Given::Node(file.clone()));
            given.push(Given::Edge(
                package(owner % count),
                Relation::Contains,
                file.clone(),
                reason(Derivation::Listed, ""),
            ));
            given.push(Given::Attributes(
                file,
                Attributes {
                    writer: Some(resource),
                    ..Attributes::default()
                },
            ));
        }
    }
}

fn built(given: &[Given]) -> Composition {
    let mut builder = Builder::new();
    for item in given.iter().cloned() {
        match item {
            Given::Node(node) => builder.node(node),
            Given::Edge(from, relation, to, reason) => builder.edge(from, relation, to, reason),
            Given::Attributes(node, attributes) => builder.attributes(node, attributes),
        };
    }
    builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_composition_has_one_record_whatever_order_it_came_in_and_reads_back_as_itself(
        (given, shuffled) in compositions()
    ) {
        let (one, two) = (built(&given), built(&shuffled));
        let text = one.canonical();
        prop_assert_eq!(&text, &two.canonical());
        prop_assert_eq!(one.digest(), two.digest());
        let read = Composition::read(&text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert_eq!(read.canonical(), text);
        prop_assert_eq!(read.digest(), one.digest());
        // Each node's attributes as given: a provenance in its order.
        for item in &given {
            if let Given::Attributes(node, attributes) = item {
                prop_assert_eq!(&read.attributes(node).cloned().unwrap_or_default(), attributes);
            }
        }
    }

    #[test]
    fn a_record_begins_with_its_name_alone_and_no_other_first_line_reads(
        (given, _) in compositions(),
        first in prop_oneof![Just("atomos-composition".to_owned()), "[ -~]{0,20}"],
    ) {
        // Q-535: the record's first line names it, with no number of a
        // form, and the reader takes that line alone.
        let text = built(&given).canonical();
        let (head, rest) = text.split_once('\n').expect("a first line");
        prop_assert_eq!(head, "atomos-composition");
        let read = Composition::read(&format!("{first}\n{rest}"));
        prop_assert_eq!(read.is_ok(), first == "atomos-composition");
        if let Err(error) = read {
            prop_assert_eq!(
                atomos_error::said(&error),
                "line 1 of the record: \"atomos-composition\" was expected"
            );
        }
    }

    #[test]
    fn whatever_the_record_s_reader_accepts_is_written_back_as_the_bytes_it_read(
        (given, _) in compositions(),
        at in any::<prop::sample::Index>(),
        change in prop::sample::select(vec!["", "0", "1", "\t", "\n", "a", "5", ":", "_"]),
        removed in 0usize..3,
    ) {
        // Metamorphic: up to two characters taken out anywhere, a short
        // text put in their place; the graph's length line is not mended,
        // so most changes are refused, and any that is not must be canonical.
        let text = built(&given).canonical();
        let mut characters: Vec<char> = text.chars().collect();
        let at = at.index(characters.len() + 1);
        let end = (at + removed).min(characters.len());
        characters.splice(at..end, change.chars());
        let changed: String = characters.into_iter().collect();
        if let Ok(read) = Composition::read(&changed) {
            prop_assert_eq!(read.canonical(), changed);
        }
    }
}
