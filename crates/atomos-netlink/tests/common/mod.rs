// SPDX-License-Identifier: Apache-2.0

//! The rules of `data/nft-netlink/constructs.nft`, a rule of every construct
//! the firewall module's rulesets write, as atomos sends them: held to
//! nft's own compile of them (`nft_netlink.rs`) and sent to the kernel and
//! read back (`owned.rs`).

use atomos_netlink::nftables::expressions::{
    Access, Anonymous, Comparison, CtKey, Direction, Dynamic, Expression, Extension, Fib,
    FibAddress, FibResult, Header, Immediate, Limit, MetaKey, ObjectKind, Register, SetReference,
    Unit, Verdict, synproxy,
};
use atomos_netlink::nftables::rules::Rule;
use atomos_netlink::nftables::sets::{Element, Field, Key, Range, Value, intervals};

pub(crate) fn reg(number: u32) -> Register {
    Register::of(number).expect("a register")
}

fn meta(key: MetaKey) -> Expression {
    Expression::Meta {
        key,
        destination: reg(1),
    }
}

fn compare(comparison: Comparison, data: &[u8]) -> Expression {
    Expression::Compare {
        source: reg(1),
        comparison,
        data: data.to_vec(),
    }
}

fn equal(data: &[u8]) -> Expression {
    compare(Comparison::Equal, data)
}

fn name(name: &str) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.resize(16, 0);
    bytes
}

fn family(number: u8) -> Vec<Expression> {
    vec![meta(MetaKey::Family), equal(&[number])]
}

fn protocol(number: u8) -> Vec<Expression> {
    vec![meta(MetaKey::Protocol), equal(&[number])]
}

fn input(interface: &str) -> Vec<Expression> {
    vec![meta(MetaKey::InputName), equal(&name(interface))]
}

fn output(interface: &str) -> Vec<Expression> {
    vec![meta(MetaKey::OutputName), equal(&name(interface))]
}

fn payload(header: Header, offset: u32, length: u32) -> Expression {
    payload_into(header, offset, length, reg(1))
}

fn payload_into(header: Header, offset: u32, length: u32, destination: Register) -> Expression {
    Expression::Payload {
        header,
        offset,
        length,
        destination,
    }
}

fn port(header_offset: u32, port: u16) -> Vec<Expression> {
    vec![
        payload(Header::Transport, header_offset, 2),
        equal(&port.to_be_bytes()),
    ]
}

fn masked(mask: &[u8]) -> Expression {
    Expression::Bitwise {
        source: reg(1),
        destination: reg(1),
        length: u32::try_from(mask.len()).expect("short"),
        mask: mask.to_vec(),
        xor: vec![0; mask.len()],
    }
}

fn state(bits: u8) -> Vec<Expression> {
    vec![
        Expression::Ct {
            key: CtKey::State,
            destination: reg(1),
            direction: None,
        },
        masked(&[bits, 0, 0, 0]),
        compare(Comparison::NotEqual, &[0; 4]),
    ]
}

fn state_load() -> Expression {
    Expression::Ct {
        key: CtKey::State,
        destination: reg(1),
        direction: None,
    }
}

/// The connection's mark, loaded.
fn mark() -> Expression {
    Expression::Ct {
        key: CtKey::Mark,
        destination: reg(1),
        direction: None,
    }
}

/// The connection's time left, loaded: milliseconds in the host's order.
fn expiration() -> Expression {
    Expression::Ct {
        key: CtKey::Expiration,
        destination: reg(1),
        direction: None,
    }
}

/// The first register's word turned to the network's order, as nft
/// turns a value it orders.
fn byteorder() -> Expression {
    Expression::ByteOrder {
        source: reg(1),
        destination: reg(1),
        to_host: false,
        length: 4,
        size: 4,
    }
}

fn verdict(verdict: Verdict) -> Expression {
    Expression::Immediate {
        destination: Register::VERDICT,
        data: Immediate::Verdict(verdict),
    }
}

fn counted_drop() -> Vec<Expression> {
    vec![Expression::Counter, verdict(Verdict::Drop)]
}

fn named(set: &str, inverted: bool) -> Expression {
    Expression::Lookup {
        source: reg(1),
        set: SetReference::Named(set.to_owned()),
        destination: None,
        inverted,
    }
}

fn own(field: Field, values: &[Value], inverted: bool) -> Expression {
    let key = Key::of(field);
    let elements = values
        .iter()
        .map(|value| Element::of(&key, &[*value]).expect("an element"))
        .collect();
    Expression::Lookup {
        source: reg(1),
        set: SetReference::Anonymous(Anonymous {
            key,
            interval: false,
            data: None,
            elements,
        }),
        destination: None,
        inverted,
    }
}

/// A set of the rule's own of IPv4 `ranges`, each `(first, last)`.
fn own_ranges(ranges: &[([u8; 4], [u8; 4])], inverted: bool) -> Expression {
    let key = Key::of(Field::Ipv4);
    let ranges: Vec<Range> = ranges
        .iter()
        .map(|(first, last)| Range {
            first: u128::from(u32::from_be_bytes(*first)),
            last: u128::from(u32::from_be_bytes(*last)),
        })
        .collect();
    Expression::Lookup {
        source: reg(1),
        set: SetReference::Anonymous(Anonymous {
            elements: intervals(&key, &ranges, None).expect("ranges"),
            key,
            interval: true,
            data: None,
        }),
        destination: None,
        inverted,
    }
}

fn interfaces(names: &[&str]) -> Vec<Value> {
    names
        .iter()
        .map(|name| Value::interface(name).expect("a name"))
        .collect()
}

fn fib(address: FibAddress, input: bool, result: FibResult) -> Expression {
    Expression::Fib(Fib {
        address,
        mark: false,
        input,
        output: false,
        result,
        present: false,
        destination: reg(1),
    })
}

fn local(input: bool) -> Vec<Expression> {
    vec![
        fib(FibAddress::Destination, input, FibResult::AddressType),
        equal(&2_u32.to_ne_bytes()),
    ]
}

fn no_route_back(mark_and_input: bool) -> Vec<Expression> {
    vec![
        Expression::Fib(Fib {
            address: FibAddress::Source,
            mark: mark_and_input,
            input: mark_and_input,
            output: false,
            result: FibResult::OutputIndex,
            present: true,
            destination: reg(1),
        }),
        equal(&[0; 4]),
    ]
}

fn limit(rate: u64, unit: Unit, burst: u32, over: bool) -> Limit {
    Limit {
        rate,
        unit,
        burst,
        bytes: false,
        over,
    }
}

fn update(set: &str, expressions: Vec<Expression>) -> Expression {
    Expression::Dynamic {
        operation: Dynamic::Update,
        set: set.to_owned(),
        key: reg(1),
        timeout: None,
        expressions,
    }
}

fn object(kind: ObjectKind, name: &str) -> Expression {
    Expression::Object {
        kind,
        name: name.to_owned(),
    }
}

fn source_v4() -> Vec<Expression> {
    [family(2), vec![payload(Header::Network, 12, 4)]].concat()
}

fn rule(chain: &str, parts: Vec<Vec<Expression>>) -> Rule {
    Rule {
        chain: chain.to_owned(),
        expressions: parts.into_iter().flatten().collect(),
    }
}

fn one(expression: Expression) -> Vec<Expression> {
    vec![expression]
}

/// `iifname . meta l4proto . th dport != { "admin" . tcp . 22 }`'s set of
/// its own, its one element a concatenation.
fn way_in() -> Expression {
    let key = Key::new(vec![Field::Interface, Field::Protocol, Field::Port]).expect("a key");
    let element = Element::of(
        &key,
        &[
            Value::interface("admin").expect("a name"),
            Value::Protocol(6),
            Value::Port(22),
        ],
    )
    .expect("an element");
    Expression::Lookup {
        source: reg(1),
        set: SetReference::Anonymous(Anonymous {
            key,
            interval: false,
            data: None,
            elements: vec![element],
        }),
        destination: None,
        inverted: true,
    }
}

/// The rules of `constructs.nft`, in its order, as atomos would send them.
#[expect(
    clippy::too_many_lines,
    reason = "the fixture's 57 rules, each written once in its order"
)]
pub(crate) fn rules() -> Vec<Rule> {
    let v4 = |octets: [u8; 4]| Value::Ipv4(octets.into());
    let limited = |rate, unit, burst| one(Expression::Limit(limit(rate, unit, burst, true)));
    let state_set = |states: &[u32]| {
        own(
            Field::State,
            &states
                .iter()
                .map(|state| Value::State(*state))
                .collect::<Vec<_>>(),
            false,
        )
    };
    vec![
        rule("boundary", vec![input("lo"), one(verdict(Verdict::Accept))]),
        rule(
            "boundary",
            vec![
                vec![meta(MetaKey::InputIndex), equal(&1_u32.to_ne_bytes())],
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "boundary",
            vec![
                family(10),
                one(meta(MetaKey::InputName)),
                one(named("ipv6.links", true)),
                counted_drop(),
            ],
        ),
        rule(
            "fragments",
            vec![
                one(meta(MetaKey::InputName)),
                one(own(
                    Field::Interface,
                    &interfaces(&["private", "admin"]),
                    false,
                )),
                family(2),
                one(payload(Header::Network, 6, 2)),
                one(masked(&[0x3f, 0xff])),
                one(compare(Comparison::NotEqual, &[0, 0])),
                local(false),
                counted_drop(),
            ],
        ),
        rule(
            "fragments",
            vec![
                family(10),
                input("home"),
                one(Expression::Extension {
                    extension: Extension::Ipv6,
                    kind: 44,
                    offset: 0,
                    length: 1,
                    access: Access::Load {
                        destination: reg(1),
                        present: true,
                    },
                }),
                one(equal(&[1])),
                local(false),
                counted_drop(),
            ],
        ),
        rule(
            "early",
            vec![
                source_v4(),
                one(own_ranges(
                    &[
                        ([127, 0, 0, 0], [127, 255, 255, 255]),
                        ([224, 0, 0, 0], [255, 255, 255, 255]),
                    ],
                    false,
                )),
                counted_drop(),
            ],
        ),
        rule(
            "early",
            vec![
                family(2),
                one(payload(Header::Network, 12, 1)),
                one(equal(&[0])),
                one(payload(Header::Network, 16, 4)),
                one(own_ranges(
                    &[
                        ([224, 0, 0, 0], [224, 0, 0, 255]),
                        ([255, 255, 255, 255], [255, 255, 255, 255]),
                    ],
                    true,
                )),
                counted_drop(),
            ],
        ),
        rule(
            "early",
            vec![
                family(10),
                one(payload(Header::Network, 8, 16)),
                one(equal(&[0; 16])),
                one(payload(Header::Network, 24, 2)),
                one(compare(Comparison::NotEqual, &[0xff, 0x02])),
                counted_drop(),
            ],
        ),
        rule(
            "early",
            vec![
                protocol(6),
                one(payload(Header::Transport, 13, 1)),
                one(masked(&[0x3f])),
                one(equal(&[0])),
                counted_drop(),
            ],
        ),
        rule(
            "early",
            vec![
                protocol(6),
                one(payload(Header::Transport, 13, 1)),
                one(masked(&[0x03])),
                one(equal(&[0x03])),
                counted_drop(),
            ],
        ),
        rule(
            "early",
            vec![family(2), no_route_back(true), counted_drop()],
        ),
        rule(
            "early",
            vec![
                vec![
                    meta(MetaKey::InputName),
                    compare(Comparison::NotEqual, b"veth"),
                ],
                family(2),
                no_route_back(true),
                counted_drop(),
            ],
        ),
        rule("early", vec![no_route_back(false), counted_drop()]),
        rule(
            "early",
            vec![
                input("home"),
                family(2),
                protocol(6),
                port(2, 80),
                one(payload(Header::Transport, 13, 1)),
                one(masked(&[0x17])),
                one(equal(&[0x02])),
                local(true),
                one(object(ObjectKind::Limit, "handshakes.home.tcp80")),
                one(Expression::Notrack),
            ],
        ),
        rule(
            "early",
            vec![
                one(meta(MetaKey::InputName)),
                one(own(
                    Field::Interface,
                    &interfaces(&["private", "admin"]),
                    false,
                )),
                one(meta(MetaKey::InputName)),
                one(Expression::Lookup {
                    source: reg(1),
                    set: SetReference::Anonymous(Anonymous {
                        key: Key::of(Field::Interface),
                        interval: false,
                        data: Some(Field::Mark),
                        elements: interfaces(&["private", "admin"])
                            .into_iter()
                            .zip([101_u32, 102])
                            .map(|(interface, mark)| Element {
                                data: Some(mark.to_ne_bytes().to_vec()),
                                ..Element::of(&Key::of(Field::Interface), &[interface])
                                    .expect("an element")
                            })
                            .collect(),
                    }),
                    destination: Some(reg(1)),
                    inverted: false,
                }),
                one(Expression::SetMeta {
                    key: MetaKey::Mark,
                    source: reg(1),
                }),
            ],
        ),
        rule(
            "early",
            vec![
                one(Expression::Immediate {
                    destination: reg(1),
                    data: Immediate::Value(vec![0; 4]),
                }),
                one(Expression::SetMeta {
                    key: MetaKey::Mark,
                    source: reg(1),
                }),
            ],
        ),
        rule(
            "early",
            vec![protocol(17), port(2, 51_820), one(Expression::Notrack)],
        ),
        rule(
            "early",
            vec![
                input("external"),
                protocol(17),
                port(2, 51_820),
                one(payload(Header::Transport, 8, 4)),
                one(equal(&[1, 0, 0, 0])),
                source_v4(),
                one(update(
                    "ssh.admin",
                    vec![Expression::Limit(limit(60, Unit::Second, 5, true))],
                )),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "early_output",
            vec![
                family(2),
                protocol(6),
                port(0, 80),
                one(payload(Header::Transport, 13, 1)),
                one(masked(&[0x17])),
                one(equal(&[0x12])),
                one(payload(Header::Transport, 14, 2)),
                one(equal(&[0, 0])),
                one(Expression::Notrack),
            ],
        ),
        rule(
            "early_output",
            vec![
                source_v4(),
                one(named("own.external", false)),
                one(Expression::Immediate {
                    destination: reg(1),
                    data: Immediate::Value(101_u32.to_ne_bytes().to_vec()),
                }),
                one(Expression::SetMeta {
                    key: MetaKey::Mark,
                    source: reg(1),
                }),
            ],
        ),
        rule(
            "input",
            vec![
                input("external"),
                one(state_load()),
                one(state_set(&[8, 64])),
                source_v4(),
                one(named("bogons", false)),
                one(payload(Header::Network, 16, 4)),
                one(named("bogons", true)),
                counted_drop(),
            ],
        ),
        rule(
            "input",
            vec![
                state(8),
                family(10),
                one(payload(Header::Network, 8, 16)),
                one(named("bogons.6", false)),
                one(payload(Header::Network, 24, 16)),
                one(named("bogons.6", true)),
                counted_drop(),
            ],
        ),
        rule(
            "input",
            vec![
                one(state_load()),
                one(state_set(&[8, 64])),
                one(meta(MetaKey::InputName)),
                one(Expression::Meta {
                    key: MetaKey::Protocol,
                    destination: Register::word(4).expect("a register"),
                }),
                one(payload_into(
                    Header::Transport,
                    2,
                    2,
                    Register::word(5).expect("a register"),
                )),
                one(way_in()),
                source_v4(),
                one(named("blocked.feodo", false)),
                one(object(ObjectKind::Counter, "clear.unbound")),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                input("admin"),
                protocol(6),
                port(2, 22),
                state(8),
                source_v4(),
                one(update("ssh.admin", limited(30, Unit::Minute, 5))),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                input("admin"),
                protocol(6),
                port(2, 22),
                state(8),
                family(10),
                one(payload(Header::Network, 8, 16)),
                one(update("ssh.admin.6", limited(30, Unit::Minute, 5))),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                input("private"),
                protocol(17),
                port(2, 67),
                vec![meta(MetaKey::InputType), equal(&1_u16.to_ne_bytes())],
                one(payload(Header::Link, 6, 6)),
                one(update("served.dhcp.private", limited(60, Unit::Minute, 5))),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                input("private"),
                family(2),
                protocol(1),
                one(payload(Header::Transport, 0, 1)),
                one(equal(&[8])),
                one(payload(Header::Network, 12, 4)),
                one(update("ssh.admin", limited(10, Unit::Second, 20))),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule("input", vec![state(6), one(verdict(Verdict::Accept))]),
        rule("input", vec![state(1), one(verdict(Verdict::Drop))]),
        rule(
            "input",
            vec![
                one(state_load()),
                one(state_set(&[1, 64])),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                one(fib(FibAddress::Destination, true, FibResult::AddressType)),
                one(own(
                    Field::AddressType,
                    &[2, 3, 5].map(Value::AddressType),
                    true,
                )),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                input("admin"),
                protocol(6),
                port(2, 22),
                source_v4(),
                one(update("ssh.admin", Vec::new())),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "input",
            vec![
                input("private"),
                protocol(17),
                port(2, 67),
                vec![meta(MetaKey::InputType), equal(&1_u16.to_ne_bytes())],
                one(payload(Header::Link, 6, 6)),
                one(update("served.dhcp.private", Vec::new())),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "input",
            vec![
                family(10),
                protocol(58),
                one(payload(Header::Transport, 0, 1)),
                one(equal(&[130])),
                one(payload(Header::Network, 7, 1)),
                one(equal(&[1])),
                one(payload(Header::Network, 8, 16)),
                one(masked(&[
                    0xff, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ])),
                one(equal(&[
                    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ])),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "input",
            vec![
                family(10),
                protocol(58),
                one(payload(Header::Transport, 0, 1)),
                one(own(
                    Field::Icmpv6Type,
                    &[135, 136].map(Value::Icmpv6Type),
                    false,
                )),
                one(payload(Header::Network, 7, 1)),
                one(equal(&[255])),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "input",
            vec![
                input("home"),
                family(2),
                protocol(6),
                port(2, 80),
                local(true),
                one(state_load()),
                one(state_set(&[1, 64])),
                one(Expression::Synproxy {
                    mss: 1380,
                    window_scale: 7,
                    flags: synproxy::MSS
                        | synproxy::WINDOW_SCALE
                        | synproxy::TIMESTAMP
                        | synproxy::SACK,
                }),
            ],
        ),
        rule(
            "input",
            vec![
                vec![meta(MetaKey::InputIndex), equal(&1_u32.to_ne_bytes())],
                protocol(6),
                port(2, 80),
                state(8),
                vec![
                    fib(FibAddress::Source, false, FibResult::AddressType),
                    compare(Comparison::NotEqual, &2_u32.to_ne_bytes()),
                ],
                source_v4(),
                one(update("ssh.admin", limited(300, Unit::Second, 50))),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "input",
            vec![
                input("cni0"),
                output("lab"),
                family(2),
                one(payload(Header::Network, 12, 2)),
                one(equal(&[10, 42])),
                one(payload(Header::Network, 16, 4)),
                one(own(
                    Field::Ipv4,
                    &[v4([10, 9, 1, 12]), v4([10, 9, 1, 13])],
                    false,
                )),
                protocol(6),
                port(2, 6443),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "input",
            vec![
                protocol(6),
                one(payload(Header::Transport, 2, 2)),
                one(Expression::Range {
                    source: reg(1),
                    outside: false,
                    from: 1000_u16.to_be_bytes().to_vec(),
                    to: 2000_u16.to_be_bytes().to_vec(),
                }),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule("input", vec![protocol(58), counted_drop()]),
        rule(
            "forward",
            vec![
                family(2),
                one(payload(Header::Network, 16, 4)),
                one(named("blocked.feodo", false)),
                one(Expression::Limit(limit(10, Unit::Second, 20, false))),
                one(Expression::Log {
                    prefix: Some("atomos-blocked feodo: ".to_owned()),
                    level: 4,
                }),
            ],
        ),
        rule(
            "forward",
            vec![
                state(8),
                source_v4(),
                one(Expression::Dynamic {
                    operation: Dynamic::Add,
                    set: "atomos_concurrent".to_owned(),
                    key: reg(1),
                    timeout: None,
                    expressions: vec![Expression::Connections {
                        count: 8192,
                        over: true,
                    }],
                }),
                counted_drop(),
            ],
        ),
        rule(
            "forward",
            vec![
                output("external"),
                protocol(6),
                one(payload(Header::Transport, 13, 1)),
                one(masked(&[0x02])),
                one(compare(Comparison::NotEqual, &[0])),
                one(Expression::RouteSegment {
                    destination: reg(1),
                }),
                one(Expression::ByteOrder {
                    source: reg(1),
                    destination: reg(1),
                    to_host: false,
                    length: 2,
                    size: 2,
                }),
                one(Expression::Extension {
                    extension: Extension::TcpOption,
                    kind: 2,
                    offset: 2,
                    length: 2,
                    access: Access::Write { source: reg(1) },
                }),
            ],
        ),
        rule(
            "forward",
            vec![
                input("private"),
                output("external"),
                one(meta(MetaKey::Protocol)),
                one(own(Field::Protocol, &[6, 17].map(Value::Protocol), false)),
                one(verdict(Verdict::Accept)),
            ],
        ),
        rule(
            "forward",
            vec![
                input("private"),
                output("private"),
                source_v4(),
                one(update(
                    "network.private.peer_attempts",
                    vec![Expression::Counter],
                )),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "forward",
            vec![
                input("lab"),
                output("wan"),
                protocol(6),
                one(payload(Header::Transport, 2, 2)),
                one(own(Field::Port, &[80, 443].map(Value::Port), false)),
                one(object(ObjectKind::Limit, "carried.lab")),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "forward",
            vec![
                input("wan"),
                output("lab"),
                vec![
                    Expression::Ct {
                        key: CtKey::Direction,
                        destination: reg(1),
                        direction: None,
                    },
                    equal(&[1]),
                ],
                protocol(6),
                one(Expression::Ct {
                    key: CtKey::DestinationPort,
                    destination: reg(1),
                    direction: Some(Direction::Original),
                }),
                one(own(Field::Port, &[80, 443].map(Value::Port), false)),
                one(object(ObjectKind::Limit, "carried.lab")),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "forward",
            vec![
                input("wan"),
                output("lab"),
                vec![
                    Expression::Ct {
                        key: CtKey::Direction,
                        destination: reg(1),
                        direction: None,
                    },
                    equal(&[1]),
                ],
                family(2),
                protocol(1),
                one(payload(Header::Transport, 0, 1)),
                one(equal(&[0])),
                one(object(ObjectKind::Limit, "carried.lab")),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "forward",
            vec![
                family(2),
                one(payload(Header::Network, 16, 2)),
                one(equal(&[10, 42])),
                one(meta(MetaKey::OutputName)),
                one(own(
                    Field::Interface,
                    &interfaces(&["lo", "cni0", "flannel-wg"]),
                    true,
                )),
                one(meta(MetaKey::OutputName)),
                one(compare(Comparison::NotEqual, b"veth")),
                counted_drop(),
            ],
        ),
        rule(
            "forward",
            vec![
                one(Expression::Limit(limit(10, Unit::Second, 20, false))),
                one(Expression::Log {
                    prefix: Some("atomos-dropped forward: ".to_owned()),
                    level: 6,
                }),
            ],
        ),
        rule(
            "output",
            vec![
                vec![meta(MetaKey::SocketUser), equal(&[0; 4])],
                output("external"),
                one(meta(MetaKey::Protocol)),
                one(own(Field::Protocol, &[6, 17].map(Value::Protocol), false)),
                port(2, 53),
                one(object(ObjectKind::Counter, "clear.unbound")),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "output",
            vec![
                protocol(6),
                port(2, 53),
                vec![expiration(), byteorder()],
                one(compare(Comparison::Greater, &60_000_u32.to_be_bytes())),
                vec![
                    mark(),
                    masked(&0x4000_0000_u32.to_ne_bytes()),
                    equal(&[0; 4]),
                ],
                vec![
                    mark(),
                    Expression::Bitwise {
                        source: reg(1),
                        destination: reg(1),
                        length: 4,
                        mask: 0xbfff_ffff_u32.to_ne_bytes().to_vec(),
                        xor: 0x4000_0000_u32.to_ne_bytes().to_vec(),
                    },
                    Expression::SetCt {
                        key: CtKey::Mark,
                        source: reg(1),
                    },
                ],
                one(Expression::TcpReset),
            ],
        ),
        rule(
            "output",
            vec![
                vec![expiration(), byteorder()],
                one(compare(Comparison::LessOrEqual, &1500_u32.to_be_bytes())),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "output",
            vec![
                one(expiration()),
                one(compare(Comparison::NotEqual, &2000_u32.to_ne_bytes())),
                one(verdict(Verdict::Drop)),
            ],
        ),
        rule(
            "output",
            vec![
                protocol(6),
                port(0, 80),
                vec![
                    Expression::Immediate {
                        destination: reg(1),
                        data: Immediate::Value(1_u16.to_be_bytes().to_vec()),
                    },
                    Expression::SetPayload {
                        header: Header::Transport,
                        offset: 14,
                        length: 2,
                        source: reg(1),
                        checksum: 16,
                    },
                ],
            ],
        ),
        rule(
            "translation",
            vec![
                output("external"),
                one(object(ObjectKind::CtTimeout, "translated")),
            ],
        ),
        rule(
            "translation",
            vec![output("external"), one(Expression::Masquerade)],
        ),
    ]
}
