// SPDX-License-Identifier: Apache-2.0

//! The generated tables held to the model they are generated from, for any
//! protocol: a random protocol the reader would read, generated, its
//! `interfaces.rs` read back from its text, is the tables
//! `tables::expected` works out from the model apart from the generator --
//! the same comparison the fuzz target makes of every protocol it reads,
//! and the protocols' crate of the pinned ones as compiled. Each side file
//! of each interface is held the same way to the enumerations its arguments
//! name (`attribution::expected`).

use std::collections::BTreeMap;
use std::path::Path;

use atomos_wayland_scanner::protocol::{
    Argument, Entry, Enumeration, Interface, Kind, Message, Protocol,
};
use atomos_wayland_scanner::{Side, Source, attribution, generate, tables};
use proptest::prelude::*;

/// An argument of `kind`, named by its place, of one of `interfaces`
/// (chosen by `pick`) where it is an object or a new object; an integer
/// takes, where `enumerated` says one, an enumeration of one of them or
/// its own interface's, named bare -- for an unsigned one, either the
/// enumeration or the bit field.
fn drawn_argument(
    at: usize,
    (kind, nullable): (Kind, bool),
    pick: usize,
    named: bool,
    enumerated: Option<(usize, bool)>,
    interfaces: usize,
) -> Argument {
    let interface = match kind {
        Kind::NewId => Some(format!("i{}", pick % interfaces)),
        Kind::Object if named => Some(format!("i{}", pick % interfaces)),
        _ => None,
    };
    let enumeration = match (kind, enumerated) {
        (Kind::Int | Kind::Uint, Some((pick, bits))) => {
            let name = if bits && kind == Kind::Uint {
                "bits"
            } else {
                "kind"
            };
            match pick % (interfaces + 1) {
                owner if owner == interfaces => Some(name.to_owned()),
                owner => Some(format!("i{owner}.{name}")),
            }
        }
        _ => None,
    };
    Argument {
        name: format!("a{at}"),
        kind,
        interface,
        summary: None,
        description: None,
        nullable: nullable && kind.nullable(),
        enumeration,
    }
}

const KINDS: [Kind; 8] = [
    Kind::Int,
    Kind::Uint,
    Kind::Fixed,
    Kind::String,
    Kind::Object,
    Kind::NewId,
    Kind::Array,
    Kind::Fd,
];

/// The arguments of a message: any kinds, a `new_id` at most once, each
/// `new_id` of a named interface -- what the reader reads and the generator
/// generates.
fn arguments(interfaces: usize) -> impl Strategy<Value = Vec<Argument>> {
    prop::collection::vec(
        (
            0..KINDS.len(),
            any::<bool>(),
            any::<usize>(),
            any::<bool>(),
            any::<Option<(usize, bool)>>(),
        ),
        0..5,
    )
    .prop_map(move |drawn| {
        let mut made = false;
        drawn
            .into_iter()
            .enumerate()
            .map(|(at, (kind, nullable, pick, named, enumerated))| {
                let mut kind = KINDS[kind];
                if kind == Kind::NewId {
                    if made {
                        kind = Kind::Uint;
                    }
                    made = true;
                }
                drawn_argument(at, (kind, nullable), pick, named, enumerated, interfaces)
            })
            .collect()
    })
}

/// The messages of an interface of `version`: `since` in order, as the
/// reader asks.
fn messages(
    prefix: &'static str,
    version: u32,
    interfaces: usize,
) -> impl Strategy<Value = Vec<Message>> {
    prop::collection::vec((arguments(interfaces), 1..=version, any::<bool>()), 0..4).prop_map(
        move |drawn| {
            let mut sinces: Vec<u32> = drawn.iter().map(|(_, since, _)| *since).collect();
            sinces.sort_unstable();
            drawn
                .into_iter()
                .zip(sinces)
                .enumerate()
                .map(|(at, ((arguments, _, destructor), since))| Message {
                    name: format!("{prefix}{at}"),
                    destructor,
                    since,
                    deprecated_since: None,
                    description: None,
                    arguments,
                })
                .collect()
        },
    )
}

/// An interface named `i<at>` among `interfaces`.
fn drawn_interface(at: usize, interfaces: usize) -> impl Strategy<Value = Interface> {
    (1..=4_u32).prop_flat_map(move |version| {
        (
            messages("r", version, interfaces),
            messages("e", version, interfaces),
            prop::collection::vec(any::<u32>(), 1..3),
        )
            .prop_map(move |(requests, events, values)| {
                let mut values = values;
                values.sort_unstable();
                values.dedup();
                Interface {
                    name: format!("i{at}"),
                    version,
                    frozen: false,
                    description: None,
                    requests,
                    events,
                    enumerations: ["kind", "bits"]
                        .into_iter()
                        .map(|name| Enumeration {
                            name: name.to_owned(),
                            since: 1,
                            bitfield: name == "bits",
                            description: None,
                            entries: values
                                .iter()
                                .enumerate()
                                .map(|(at, value)| Entry {
                                    name: format!("v{at}"),
                                    value: *value,
                                    hexadecimal: false,
                                    since: 1,
                                    deprecated_since: None,
                                    summary: None,
                                    description: None,
                                })
                                .collect(),
                        })
                        .collect(),
                }
            })
    })
}

/// A protocol of one to three interfaces, each naming any of them.
fn drawn_protocol() -> impl Strategy<Value = Protocol> {
    (1..=3_usize).prop_flat_map(|count| {
        (0..count)
            .map(|at| drawn_interface(at, count))
            .collect::<Vec<_>>()
            .prop_map(|interfaces| Protocol {
                name: "drawn".to_owned(),
                copyright: None,
                description: None,
                interfaces,
            })
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Fewer than the tier's count: each case generates a protocol's code and parses it \
         back with syn, where other properties stay in memory."
    ))]

    /// Verifies: M22.74 (the tables, and the enumerations arguments are
    /// typed by, are the XML's). Technique: property. Oracle: the model,
    /// through `tables::expected` and `attribution::expected`.
    #[test]
    fn the_generated_tables_are_what_the_model_says(protocol in drawn_protocol()) {
        let source = Source {
            module: "drawn".to_owned(),
            file: "protocols/drawn.xml".to_owned(),
            protocol: protocol.clone(),
            sides: vec![Side::Server, Side::Client],
            interfaces: BTreeMap::new(),
        };
        let tree = generate(&[source])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let text = &tree[Path::new("drawn/interfaces.rs")];
        let read = tables::generated(text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert_eq!(read, tables::expected(&protocol));
        for side in [Side::Server, Side::Client] {
            for interface in &protocol.interfaces {
                let word = match side {
                    Side::Server => "server",
                    Side::Client => "client",
                };
                let path = format!("drawn/{word}/{}.rs", interface.name);
                let read = attribution::generated(&tree[Path::new(&path)], &interface.name)
                    .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
                prop_assert_eq!(read, attribution::expected(interface, side), "{}", path);
            }
        }
    }
}
