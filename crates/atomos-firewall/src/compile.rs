// SPDX-License-Identifier: Apache-2.0

//! The ruleset's value made what the kernel is sent (roadmap M21.57): each
//! set with the elements the ruleset gives it, each named object, each
//! chain and each rule as the expressions `nf_tables` evaluates -- the
//! same expressions, register for register, that nft compiles the value's
//! text into ([`atomos_ruleset::rules::shown`]), so that what the owner
//! loads is what a person is shown and the proof evaluated.
//!
//! **nft's compile, followed.** Measured against nft 1.1.3's own
//! (`nft --debug=netlink`, the tests' oracle `constructs.netlink` of
//! `atomos-netlink`):
//!
//! - A field is loaded into the first register and compared there; the
//!   fields of a concatenation and a set's key joined to a port into the
//!   registers after it, each field from the next 32-bit word.
//! - A field of a header the family or the transport protocol decides is
//!   preceded by its dependency -- `meta nfproto`, `meta l4proto`, `meta
//!   iiftype` --, once a rule: a comparison of either with one value, or a
//!   dependency before, stands for every later one. An IPv6 extension
//!   header's goes first of all the rule's.
//! - One value is compared; a prefix of an address by the bytes it covers,
//!   its last byte masked where it covers part of one; a range of another
//!   field by a range; several values by a set of the rule's own --
//!   anonymous and constant, of intervals where one is a range.
//! - One connection state is its bit masked, several a set; a limit
//!   without a burst has nft's five packets, of bytes none.
//!
//! **Of the machine.** A limit sized by the connection table
//! ([`rules::Sized`]) takes the threshold of the table in force where its
//! size is known ([`Machine::entries`]), else keeps the least table's the
//! build gave it. An account's name (`meta skuid`) is the number
//! `/etc/passwd` gives it, one the image does not have refused, as the
//! declaration refuses it.
//!
//! What the value says that this compile has no expressions for is refused
//! with the rule's chain and line ([`Refusal::Unsupported`]), never
//! dropped.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_netlink::nftables::TableName;
use atomos_netlink::nftables::expressions::{
    Access, Anonymous, Comparison, CtKey, Direction, Dynamic, Expression, Extension, Fib,
    FibAddress, FibResult, Header, Immediate, Limit, MetaKey, ObjectKind, Register, SetReference,
    Unit, Verdict, synproxy,
};
use atomos_netlink::nftables::rules::{self as kernel, Named, Object, Timeouts};
use atomos_netlink::nftables::sets::{self, Element, Key, Range, Set, Value};
use atomos_ruleset::rules::{
    self, AddressKind, Field, Interval, Match, Meter, Per, Rate, Statement, Term, TimedProtocol,
    TimedState, Values,
};
use atomos_terminal_text::Foreign;

/// The netfilter family of IPv4 (`NFPROTO_IPV4`), which a timeout
/// policy's `l3proto ip` names.
const IPV4: u16 = 2;

/// nft's burst of a limit of packets that says none.
const BURST: u32 = 5;

/// An interface's name as the kernel compares it: its bytes, padded.
const NAME: usize = 16;

/// What the owner knows of the machine the ruleset is loaded on.
#[derive(Debug, Clone, Copy)]
pub struct Machine<'a> {
    /// The image's accounts, passwd(5): what `meta skuid` names.
    pub passwd: &'a str,
    /// How many entries the connection table holds, where known: what
    /// the SYN proxy's thresholds are sized by.
    pub entries: Option<u64>,
}

/// Why the value cannot be made the kernel's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A set whose key the owner has no field of the kernel's for.
    #[error("set {} has a key the owner does not declare", quoted(.0))]
    Key(String),
    /// A set's elements its key cannot hold.
    #[error("the elements of set {} are not of its key: {refusal}", quoted(.set))]
    Elements {
        /// The set.
        set: String,
        /// Why.
        refusal: sets::Refusal,
    },
    /// A rule that says what the compile has no expressions for.
    #[error("the rule at line {line} of chain {} says {what}, which the owner does not compile", quoted(.chain))]
    Unsupported {
        /// The rule's chain.
        chain: String,
        /// The line it is shown at.
        line: usize,
        /// What it says.
        what: String,
    },
    /// An account `meta skuid` names that the image does not have.
    #[error("the rule at line {line} of chain {} names account {}, which the image does not have", quoted(.chain), quoted(.account))]
    Account {
        /// The rule's chain.
        chain: String,
        /// The line it is shown at.
        line: usize,
        /// The account.
        account: String,
    },
}

/// A name of the value, quoted.
fn quoted(name: &str) -> String {
    Foreign::new(name.as_bytes()).quoted()
}

/// A table of the value as the kernel is sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    /// The table.
    pub table: TableName,
    /// Each named set, with the elements the ruleset gives it.
    pub sets: Vec<(Set, Vec<Element>)>,
    /// Each named object: counters, limits, timeout policies.
    pub objects: Vec<Named>,
    /// Each chain, in the order the table declares them.
    pub chains: Vec<kernel::Chain>,
    /// Each rule, chain by chain, each chain's in its order.
    pub rules: Vec<kernel::Rule>,
}

/// `table` of the value as the kernel is sent it, on `machine`.
///
/// # Errors
///
/// [`Refusal`]: a set's key or elements the kernel cannot hold, a rule the
/// compile has no expressions for, an account the image does not have.
pub fn compile(table: &rules::Table, machine: &Machine<'_>) -> Result<Compiled, Refusal> {
    let sets = table
        .sets
        .iter()
        .map(|set| {
            let kernel =
                crate::file::kernel_set(set).map_err(|_| Refusal::Key(set.name.clone()))?;
            let elements = elements(set, &kernel.key).map_err(|refusal| Refusal::Elements {
                set: set.name.clone(),
                refusal,
            })?;
            Ok((kernel, elements))
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    let mut objects: Vec<Named> = table
        .counters
        .iter()
        .map(|counter| Named {
            name: counter.name.clone(),
            object: Object::Counter,
        })
        .collect();
    objects.extend(table.limits.iter().map(|limit| {
        let rate = match (limit.sized, machine.entries) {
            (Some(sized), Some(entries)) => Rate {
                count: rules::threshold(entries, sized.openings),
                ..limit.rate
            },
            _ => limit.rate,
        };
        Named {
            name: limit.name.clone(),
            object: Object::Limit(limited(rate)),
        }
    }));
    objects.extend(table.timeouts.iter().map(|timeout| {
        Named {
            name: timeout.name.clone(),
            object: Object::Timeouts(Timeouts {
                family: IPV4,
                protocol: match timeout.protocol {
                    TimedProtocol::Tcp => 6,
                    TimedProtocol::Udp => 17,
                },
                policy: timeout
                    .policy
                    .iter()
                    .map(|(state, seconds)| (timed(*state), *seconds))
                    .collect(),
            }),
        }
    }));
    let chains = table.chains.iter().map(chain).collect();
    let mut compiled = Vec::new();
    for chain in &table.chains {
        for rule in &chain.rules {
            compiled.push(kernel::Rule {
                chain: chain.name.clone(),
                expressions: Writing::new(&chain.name, rule.line, machine).rule(&rule.terms)?,
            });
        }
    }
    Ok(Compiled {
        table: TableName {
            family: atomos_netlink::nftables::TableFamily::Inet,
            name: table.name.clone(),
        },
        sets,
        objects,
        chains,
        rules: compiled,
    })
}

/// The kernel's number of a timed state (`CTA_TIMEOUT_TCP_ESTABLISHED`,
/// `CTA_TIMEOUT_UDP_UNREPLIED`, `_REPLIED`).
fn timed(state: TimedState) -> u16 {
    match state {
        TimedState::Established => 3,
        TimedState::Unreplied => 1,
        TimedState::Replied => 2,
    }
}

/// A chain of the value as the kernel's.
fn chain(chain: &rules::Chain) -> kernel::Chain {
    kernel::Chain {
        name: chain.name.clone(),
        base: chain.base.map(|base| kernel::Base {
            kind: match base.kind {
                rules::ChainKind::Filter => kernel::ChainKind::Filter,
                rules::ChainKind::Nat => kernel::ChainKind::Nat,
                rules::ChainKind::Route => kernel::ChainKind::Route,
            },
            hook: match base.hook {
                rules::Hook::Prerouting => kernel::Hook::Prerouting,
                rules::Hook::Input => kernel::Hook::Input,
                rules::Hook::Forward => kernel::Hook::Forward,
                rules::Hook::Output => kernel::Hook::Output,
                rules::Hook::Postrouting => kernel::Hook::Postrouting,
            },
            priority: base.priority,
            policy: match base.policy {
                rules::Policy::Accept => kernel::Policy::Accept,
                rules::Policy::Drop => kernel::Policy::Drop,
            },
        }),
    }
}

/// A rate as the kernel's limit.
fn limited(rate: Rate) -> Limit {
    let bytes = rate.unit == rules::Unit::Bytes;
    Limit {
        rate: rate.count,
        unit: match rate.per {
            Per::Second => Unit::Second,
            Per::Minute => Unit::Minute,
            Per::Hour => Unit::Hour,
            Per::Day => Unit::Day,
        },
        burst: rate.burst.unwrap_or(if bytes { 0 } else { BURST }),
        bytes,
        over: rate.over,
    }
}

/// The elements `set` is given, of `key`: ranges where its elements are
/// intervals, each value apart where not; none where it is given none.
fn elements(set: &rules::Set, key: &Key) -> Result<Vec<Element>, sets::Refusal> {
    let Some(values) = &set.elements else {
        return Ok(Vec::new());
    };
    let [field] = key.fields() else {
        return Err(sets::Refusal::Fields);
    };
    match values {
        Values::Names(names) => names
            .iter()
            .map(|name| {
                let value = Value::interface(name).ok_or(sets::Refusal::Fields)?;
                Element::of(key, &[value])
            })
            .collect(),
        Values::Intervals(intervals) if set.interval => sets::intervals(
            key,
            &intervals
                .iter()
                .map(|interval| Range {
                    first: interval.first,
                    last: interval.last,
                })
                .collect::<Vec<_>>(),
            None,
        ),
        Values::Intervals(intervals) => intervals
            .iter()
            .map(|interval| {
                let value = (interval.first == interval.last)
                    .then(|| value(*field, interval.first))
                    .flatten()
                    .ok_or(sets::Refusal::Range)?;
                Element::of(key, &[value])
            })
            .collect(),
    }
}

/// The value of the kernel's `field` that `number` is, where it is one.
fn value(field: sets::Field, number: u128) -> Option<Value> {
    match field {
        sets::Field::Ipv4 => u32::try_from(number)
            .ok()
            .map(|n| Value::Ipv4(Ipv4Addr::from(n))),
        sets::Field::Ipv6 => Some(Value::Ipv6(Ipv6Addr::from(number))),
        sets::Field::Ether => {
            let bytes = number.to_be_bytes();
            (number >> 48 == 0)
                .then(|| <[u8; 6]>::try_from(&bytes[10..]).ok())
                .flatten()
                .map(Value::Ether)
        }
        sets::Field::Port => u16::try_from(number).ok().map(Value::Port),
        sets::Field::Protocol => u8::try_from(number).ok().map(Value::Protocol),
        sets::Field::State => u32::try_from(number).ok().map(Value::State),
        sets::Field::AddressType => u32::try_from(number).ok().map(Value::AddressType),
        sets::Field::Icmpv6Type => u8::try_from(number).ok().map(Value::Icmpv6Type),
        sets::Field::Mark => u32::try_from(number).ok().map(Value::Mark),
        sets::Field::Interface => None,
    }
}

/// What a header's field needs before it: that the packet is of a family,
/// of a transport protocol, or came in on an Ethernet interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Dependency {
    /// `meta nfproto`.
    Family(u8),
    /// `meta l4proto`.
    Protocol(u8),
    /// `meta iiftype ether`.
    Ethernet,
}

/// `ARPHRD_ETHER`, as `meta iiftype` says it.
const ETHER: u16 = 1;

/// How a field's value is laid in its register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// In network byte order.
    Network,
    /// In the machine's.
    Host,
}

/// Where a field is loaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Load {
    /// `meta`.
    Meta(MetaKey),
    /// `payload`.
    Payload(Header, u32),
    /// `ct`.
    Ct(CtKey, Option<Direction>),
}

/// A field of the value as nft loads it: whence, how many bytes in what
/// order, what it needs before it, and the kernel's field of a set of it.
#[derive(Debug, Clone, Copy)]
struct Shape {
    load: Load,
    width: u32,
    order: Order,
    needs: &'static [Dependency],
    key: Option<sets::Field>,
}

const V4: &[Dependency] = &[Dependency::Family(2)];
const V6: &[Dependency] = &[Dependency::Family(10)];
const TCP: &[Dependency] = &[Dependency::Protocol(6)];
const UDP: &[Dependency] = &[Dependency::Protocol(17)];
const ICMP: &[Dependency] = &[Dependency::Family(2), Dependency::Protocol(1)];
const ICMPV6: &[Dependency] = &[Dependency::Family(10), Dependency::Protocol(58)];
const ETHERNET: &[Dependency] = &[Dependency::Ethernet];

/// How nft loads `field`.
fn shape(field: Field) -> Shape {
    let network = |header, offset, width, needs, key| Shape {
        load: Load::Payload(header, offset),
        width,
        order: Order::Network,
        needs,
        key,
    };
    let meta = |key, width, order, set| Shape {
        load: Load::Meta(key),
        width,
        order,
        needs: &[],
        key: set,
    };
    let port = Some(sets::Field::Port);
    match field {
        Field::InputInterface => meta(
            MetaKey::InputName,
            16,
            Order::Network,
            Some(sets::Field::Interface),
        ),
        Field::OutputInterface => meta(
            MetaKey::OutputName,
            16,
            Order::Network,
            Some(sets::Field::Interface),
        ),
        Field::Family => meta(MetaKey::Family, 1, Order::Network, None),
        Field::Protocol => meta(
            MetaKey::Protocol,
            1,
            Order::Network,
            Some(sets::Field::Protocol),
        ),
        Field::SocketUser => meta(MetaKey::SocketUser, 4, Order::Host, None),
        Field::Ipv4Source => network(Header::Network, 12, 4, V4, Some(sets::Field::Ipv4)),
        Field::Ipv4Destination => network(Header::Network, 16, 4, V4, Some(sets::Field::Ipv4)),
        Field::Ipv6Source => network(Header::Network, 8, 16, V6, Some(sets::Field::Ipv6)),
        Field::Ipv6Destination => network(Header::Network, 24, 16, V6, Some(sets::Field::Ipv6)),
        Field::Ipv6HopLimit => network(Header::Network, 7, 1, V6, None),
        Field::HardwareSource => network(Header::Link, 6, 6, ETHERNET, Some(sets::Field::Ether)),
        Field::TcpSourcePort => network(Header::Transport, 0, 2, TCP, port),
        Field::TcpDestinationPort => network(Header::Transport, 2, 2, TCP, port),
        Field::TcpWindow => network(Header::Transport, 14, 2, TCP, None),
        Field::UdpSourcePort => network(Header::Transport, 0, 2, UDP, port),
        Field::UdpDestinationPort => network(Header::Transport, 2, 2, UDP, port),
        Field::TransportDestinationPort => network(Header::Transport, 2, 2, &[], port),
        Field::IcmpType => network(Header::Transport, 0, 1, ICMP, None),
        Field::Icmpv6Type => network(
            Header::Transport,
            0,
            1,
            ICMPV6,
            Some(sets::Field::Icmpv6Type),
        ),
        Field::ConnectionState => Shape {
            load: Load::Ct(CtKey::State, None),
            width: 4,
            order: Order::Host,
            needs: &[],
            key: Some(sets::Field::State),
        },
        Field::ConnectionDirection => Shape {
            load: Load::Ct(CtKey::Direction, None),
            width: 1,
            order: Order::Network,
            needs: &[],
            key: None,
        },
        Field::OriginalDestinationPort => Shape {
            load: Load::Ct(CtKey::DestinationPort, Some(Direction::Original)),
            width: 2,
            order: Order::Network,
            needs: &[],
            key: port,
        },
    }
}

/// `number` as `width` bytes in `order`.
fn laid(number: u128, width: u32, order: Order) -> Option<Vec<u8>> {
    let width = usize::try_from(width).ok()?;
    if width < 16 && number >> (8 * width) != 0 {
        return None;
    }
    let big = number.to_be_bytes();
    let mut bytes = big.get(16 - width..)?.to_vec();
    if order == Order::Host && cfg!(target_endian = "little") {
        bytes.reverse();
    }
    Some(bytes)
}

/// The mask of the leading `bits` of `width` bytes.
fn mask(bits: u32, width: u32) -> Vec<u8> {
    (0..width)
        .map(|byte| {
            let covered = bits.saturating_sub(byte * 8).min(8);
            u8::MAX.checked_shl(8 - covered).unwrap_or(0)
        })
        .collect()
}

/// The comparison a match of `negated` makes.
fn comparison(negated: bool) -> Comparison {
    if negated {
        Comparison::NotEqual
    } else {
        Comparison::Equal
    }
}

/// One rule being compiled: its expressions so far, what its matches have
/// said of the packet's family and protocol, and where it is.
struct Writing<'a> {
    expressions: Vec<Expression>,
    known: BTreeSet<Dependency>,
    chain: &'a str,
    line: usize,
    machine: &'a Machine<'a>,
}

impl<'a> Writing<'a> {
    fn new(chain: &'a str, line: usize, machine: &'a Machine<'a>) -> Self {
        Self {
            expressions: Vec::new(),
            known: BTreeSet::new(),
            chain,
            line,
            machine,
        }
    }

    /// The refusal of what the rule says that the compile has no
    /// expressions for.
    fn unsupported(&self, what: impl Into<String>) -> Refusal {
        Refusal::Unsupported {
            chain: self.chain.to_owned(),
            line: self.line,
            what: what.into(),
        }
    }

    /// `terms` as the kernel's expressions.
    fn rule(mut self, terms: &[Term]) -> Result<Vec<Expression>, Refusal> {
        for term in terms {
            match term {
                Term::Match(test) => self.matched(test)?,
                Term::Statement(statement) => self.done(statement)?,
                Term::Verdict(verdict) => self.decided(*verdict),
            }
        }
        Ok(self.expressions)
    }

    fn push(&mut self, expression: Expression) {
        self.expressions.push(expression);
    }

    /// `dependency`'s match, where the rule has not said it yet.
    fn depend(&mut self, dependency: Dependency) {
        if self.known.insert(dependency) {
            let (key, data) = said(dependency);
            self.push(Expression::Meta {
                key,
                destination: Register::FIRST,
            });
            self.push(equal(Register::FIRST, data));
        }
    }

    /// `field` loaded into `register`, its dependencies said first.
    fn load(&mut self, field: Field, register: Register) {
        let shape = shape(field);
        for dependency in shape.needs {
            self.depend(*dependency);
        }
        self.push(loaded(shape.load, shape.width, register));
    }

    /// A comparison of the first register with `data`.
    fn compare(&mut self, negated: bool, data: Vec<u8>) {
        self.push(Expression::Compare {
            source: Register::FIRST,
            comparison: comparison(negated),
            data,
        });
    }

    fn matched(&mut self, test: &Match) -> Result<(), Refusal> {
        match test {
            Match::Field {
                field,
                negated,
                values,
            } => self.field(*field, *negated, values),
            Match::Concatenation {
                fields,
                negated,
                tuples,
            } => self.concatenation(fields, *negated, tuples),
            Match::Member {
                field,
                port,
                negated,
                set,
            } => {
                self.keyed(*field, *port)?;
                self.push(Expression::Lookup {
                    source: Register::FIRST,
                    set: SetReference::Named(set.clone()),
                    destination: None,
                    inverted: *negated,
                });
                Ok(())
            }
            Match::Flags {
                mask,
                value,
                negated,
            } => {
                self.load_at(TCP, Header::Transport, 13, 1);
                self.push(masked(vec![*mask]));
                self.compare(*negated, vec![*value]);
                Ok(())
            }
            Match::Fragment => {
                self.load_at(V4, Header::Network, 6, 2);
                self.push(masked(vec![0x3f, 0xff]));
                self.compare(true, vec![0, 0]);
                Ok(())
            }
            Match::Ipv6Fragment => {
                self.ipv6_fragment();
                Ok(())
            }
            Match::ConnectionMark { mask, value } => {
                self.mark_matched(*mask, *value);
                Ok(())
            }
            Match::Expiration {
                comparison,
                milliseconds,
            } => self.expiring(*comparison, *milliseconds),
            Match::Carried {
                offset,
                length,
                value,
            } => self.carried(*offset, *length, *value),
            Match::Destination {
                per_interface,
                negated,
                kinds,
            } => self.routed(FibAddress::Destination, *per_interface, *negated, kinds),
            Match::Source { negated, kinds } => {
                self.routed(FibAddress::Source, false, *negated, kinds)
            }
            Match::ReversePathMissing { strict } => {
                self.reverse_path_missing(*strict);
                Ok(())
            }
            Match::Update {
                renews,
                set,
                key,
                port,
                prefix,
                meter,
                counted,
            } => self.update(*renews, set, (*key, *port, *prefix), *meter, *counted),
            Match::Limit(rate) => {
                self.push(Expression::Limit(limited(*rate)));
                Ok(())
            }
            Match::NamedLimit(name) => {
                self.push(Expression::Object {
                    kind: ObjectKind::Limit,
                    name: name.clone(),
                });
                Ok(())
            }
        }
    }

    /// A source with no route back: `strict`, through the interface it
    /// came in on, by the packet's mark (`fib saddr . mark . iif oif
    /// missing`); else through any (`fib saddr oif missing`).
    fn reverse_path_missing(&mut self, strict: bool) {
        self.push(Expression::Fib(Fib {
            address: FibAddress::Source,
            mark: strict,
            input: strict,
            output: false,
            result: FibResult::OutputIndex,
            present: true,
            destination: Register::FIRST,
        }));
        self.compare(false, vec![0; 4]);
    }

    /// An IPv6 packet that carries a fragment header: its family said
    /// first of all the rule's, as nft says an extension header's.
    fn ipv6_fragment(&mut self) {
        // nft says an extension header's family first of all the
        // rule's.
        let family = Dependency::Family(10);
        if self.known.insert(family) {
            let (key, data) = said(family);
            self.expressions.insert(0, equal(Register::FIRST, data));
            self.expressions.insert(
                0,
                Expression::Meta {
                    key,
                    destination: Register::FIRST,
                },
            );
        }
        self.push(Expression::Extension {
            extension: Extension::Ipv6,
            kind: 44,
            offset: 0,
            length: 1,
            access: Access::Load {
                destination: Register::FIRST,
                present: true,
            },
        });
        self.compare(false, vec![1]);
    }

    /// Bits of the transport header compared with `value`, in whole
    /// bytes.
    fn carried(&mut self, offset: u32, length: u32, value: u128) -> Result<(), Refusal> {
        if offset % 8 != 0 || length % 8 != 0 || length == 0 || length > 128 {
            return Err(self.unsupported("bits of the transport header not of whole bytes"));
        }
        let data = laid(value, length / 8, Order::Network)
            .ok_or_else(|| self.unsupported("a value longer than its bits"))?;
        self.push(loaded(
            Load::Payload(Header::Transport, offset / 8),
            length / 8,
            Register::FIRST,
        ));
        self.compare(false, data);
        Ok(())
    }

    /// A header's bytes loaded after `needs`.
    fn load_at(&mut self, needs: &[Dependency], header: Header, offset: u32, length: u32) {
        for dependency in needs {
            self.depend(*dependency);
        }
        self.push(loaded(
            Load::Payload(header, offset),
            length,
            Register::FIRST,
        ));
    }

    /// `field`, with `port` joined to it, loaded as a set's key: each
    /// dependency first, the port in the word after the field's.
    fn keyed(&mut self, field: Field, port: Option<Field>) -> Result<(), Refusal> {
        let Some(port) = port else {
            self.load(field, Register::FIRST);
            return Ok(());
        };
        for dependency in shape(field).needs.iter().chain(shape(port).needs) {
            self.depend(*dependency);
        }
        let first = shape(field);
        self.push(loaded(first.load, first.width, Register::FIRST));
        let next = Register::word(first.width.div_ceil(4))
            .ok_or_else(|| self.unsupported("a key longer than the registers"))?;
        let second = shape(port);
        self.push(loaded(second.load, second.width, next));
        Ok(())
    }

    /// `field` compared with `values`.
    fn field(&mut self, field: Field, negated: bool, values: &Values) -> Result<(), Refusal> {
        let shape = shape(field);
        match values {
            Values::Names(names) => {
                if names.is_empty() {
                    // An empty set of its own would match no packet, and
                    // its negation every one: the value says neither.
                    return Err(self.unsupported(format!("{} of no name", field.word())));
                }
                if let [name] = names.as_slice() {
                    let data = self.named(field, name)?;
                    self.load(field, Register::FIRST);
                    self.compare(negated, data);
                    return Ok(());
                }
                if shape.key != Some(sets::Field::Interface) {
                    return Err(self.unsupported(format!("several names of {}", field.word())));
                }
                let key = Key::of(sets::Field::Interface);
                let elements = names
                    .iter()
                    .map(|name| {
                        Value::interface(name)
                            .filter(|_| !name.ends_with('*'))
                            .and_then(|value| Element::of(&key, &[value]).ok())
                            .ok_or_else(|| self.unsupported(format!("the name {name:?} in a set")))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.load(field, Register::FIRST);
                self.own(key, false, elements, negated);
                Ok(())
            }
            Values::Intervals(intervals) => match intervals.as_slice() {
                [] => Err(self.unsupported(format!("{} of no value", field.word()))),
                [one] if field == Field::ConnectionState && one.first == one.last => {
                    let bits = laid(one.first, 4, Order::Host)
                        .ok_or_else(|| self.unsupported("a state beyond the kernel's"))?;
                    self.load(field, Register::FIRST);
                    self.push(masked(bits));
                    // The state's bit set where it is equal.
                    self.compare(!negated, vec![0; 4]);
                    Ok(())
                }
                [one] => self.interval(field, negated, *one),
                several => self.set_of(field, negated, several),
            },
        }
    }

    /// The bytes one name of `field` is compared by: an interface's, all
    /// sixteen, or those before the `*` of a pattern; an account's number.
    fn named(&self, field: Field, name: &str) -> Result<Vec<u8>, Refusal> {
        match field {
            Field::InputInterface | Field::OutputInterface => {
                if let Some(stem) = name.strip_suffix('*') {
                    if stem.len() < NAME && !stem.contains('*') {
                        return Ok(stem.as_bytes().to_vec());
                    }
                } else if let Some(Value::Interface(bytes)) = Value::interface(name) {
                    return Ok(bytes.to_vec());
                }
                Err(self.unsupported(format!("the interface's name {name:?}")))
            }
            Field::SocketUser => crate::file::uid_of(self.machine.passwd, name)
                .map(|uid| uid.to_ne_bytes().to_vec())
                .ok_or_else(|| Refusal::Account {
                    chain: self.chain.to_owned(),
                    line: self.line,
                    account: name.to_owned(),
                }),
            _ => Err(self.unsupported(format!("a name of {}", field.word()))),
        }
    }

    /// `field` compared with one interval: a value, an address's prefix,
    /// or a range.
    fn interval(&mut self, field: Field, negated: bool, interval: Interval) -> Result<(), Refusal> {
        let shape = shape(field);
        let Interval { first, last } = interval;
        let data = |number| {
            laid(number, shape.width, shape.order)
                .ok_or_else(|| self.unsupported(format!("a value of {} beyond it", field.word())))
        };
        if first == last {
            let data = data(first)?;
            self.load(field, Register::FIRST);
            self.compare(negated, data);
            if !negated {
                match field {
                    Field::Family => {
                        self.known
                            .extend(u8::try_from(first).ok().map(Dependency::Family));
                    }
                    Field::Protocol => {
                        self.known
                            .extend(u8::try_from(first).ok().map(Dependency::Protocol));
                    }
                    _ => {}
                }
            }
            return Ok(());
        }
        let address = matches!(
            field,
            Field::Ipv4Source | Field::Ipv4Destination | Field::Ipv6Source | Field::Ipv6Destination
        );
        let span = last.wrapping_sub(first);
        let aligned = span.checked_add(1).is_some_and(u128::is_power_of_two) && first & span == 0;
        let whole = first == 0 && span.checked_add(1).is_none();
        if address && (aligned || whole) {
            let host = 128 - span.leading_zeros();
            let prefix = (shape.width * 8).saturating_sub(host);
            if prefix == 0 {
                return Err(self.unsupported("a prefix of no bits"));
            }
            let network = data(first)?;
            let Load::Payload(header, offset) = shape.load else {
                return Err(self.unsupported("an address not of a header"));
            };
            for dependency in shape.needs {
                self.depend(*dependency);
            }
            if prefix % 8 == 0 {
                let bytes = prefix / 8;
                self.push(loaded(
                    Load::Payload(header, offset),
                    bytes,
                    Register::FIRST,
                ));
                self.compare(
                    negated,
                    network
                        .get(..usize::try_from(bytes).unwrap_or(usize::MAX))
                        .unwrap_or_default()
                        .to_vec(),
                );
            } else {
                self.push(loaded(shape.load, shape.width, Register::FIRST));
                self.push(masked(mask(prefix, shape.width)));
                self.compare(negated, network);
            }
            return Ok(());
        }
        let (from, to) = (data(first)?, data(last)?);
        if shape.order != Order::Network {
            return Err(self.unsupported(format!("a range of {}", field.word())));
        }
        self.load(field, Register::FIRST);
        self.push(Expression::Range {
            source: Register::FIRST,
            outside: negated,
            from,
            to,
        });
        Ok(())
    }

    /// `field` looked up in a set of the rule's own of `intervals`: of
    /// ranges where one is.
    fn set_of(
        &mut self,
        field: Field,
        negated: bool,
        intervals: &[Interval],
    ) -> Result<(), Refusal> {
        let kernel = shape(field)
            .key
            .filter(|key| *key != sets::Field::Interface)
            .ok_or_else(|| self.unsupported(format!("a set of {}", field.word())))?;
        let key = Key::of(kernel);
        let ranged = intervals
            .iter()
            .any(|interval| interval.first != interval.last);
        let elements = if ranged {
            let spans = intervals
                .iter()
                .map(|interval| Range {
                    first: interval.first,
                    last: interval.last,
                })
                .collect::<Vec<_>>();
            sets::intervals(&key, &spans, None).ok()
        } else {
            intervals
                .iter()
                .map(|interval| {
                    value(kernel, interval.first).and_then(|value| Element::of(&key, &[value]).ok())
                })
                .collect::<Option<Vec<_>>>()
        }
        .ok_or_else(|| self.unsupported(format!("values beyond {}", field.word())))?;
        self.load(field, Register::FIRST);
        self.own(key, ranged, elements, negated);
        Ok(())
    }

    /// A lookup of the first register in a set of the rule's own.
    fn own(&mut self, key: Key, interval: bool, elements: Vec<Element>, inverted: bool) {
        self.push(Expression::Lookup {
            source: Register::FIRST,
            set: SetReference::Anonymous(Anonymous {
                key,
                interval,
                data: None,
                elements,
            }),
            destination: None,
            inverted,
        });
    }

    /// Several fields together looked up in a set of the rule's own, of
    /// one value of each a tuple.
    fn concatenation(
        &mut self,
        fields: &[Field],
        negated: bool,
        tuples: &[Vec<Values>],
    ) -> Result<(), Refusal> {
        let shapes: Vec<Shape> = fields.iter().map(|field| shape(*field)).collect();
        let kernel = shapes
            .iter()
            .map(|shape| shape.key)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| self.unsupported("a concatenation of a field no set holds"))?;
        let key =
            Key::new(kernel.clone()).map_err(|_| self.unsupported("a concatenation too long"))?;
        let elements = tuples
            .iter()
            .map(|tuple| {
                let values = tuple
                    .iter()
                    .zip(&kernel)
                    .map(|(values, field)| match values {
                        Values::Names(names) => match names.as_slice() {
                            [name] if !name.ends_with('*') => Value::interface(name),
                            _ => None,
                        },
                        Values::Intervals(intervals) => match intervals.as_slice() {
                            [one] if one.first == one.last => value(*field, one.first),
                            _ => None,
                        },
                    })
                    .collect::<Option<Vec<_>>>()?;
                Element::of(&key, &values).ok()
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| self.unsupported("a tuple of other than one value of each field"))?;
        for shape in &shapes {
            for dependency in shape.needs {
                self.depend(*dependency);
            }
        }
        let mut word = 0;
        for shape in &shapes {
            let register =
                Register::word(word).ok_or_else(|| self.unsupported("a concatenation too long"))?;
            self.push(loaded(shape.load, shape.width, register));
            word += shape.width.div_ceil(4);
        }
        self.own(key, false, elements, negated);
        Ok(())
    }

    /// What the routing table says of an address compared with `kinds`:
    /// one, or a set.
    fn routed(
        &mut self,
        address: FibAddress,
        input: bool,
        negated: bool,
        kinds: &[AddressKind],
    ) -> Result<(), Refusal> {
        self.push(Expression::Fib(Fib {
            address,
            mark: false,
            input,
            output: false,
            result: FibResult::AddressType,
            present: false,
            destination: Register::FIRST,
        }));
        let number = |kind: &AddressKind| match kind {
            AddressKind::Unicast => 1_u32,
            AddressKind::Local => 2,
            AddressKind::Broadcast => 3,
            AddressKind::Multicast => 5,
        };
        match kinds {
            [] => Err(self.unsupported("an address of no kind")),
            [kind] => {
                self.compare(negated, number(kind).to_ne_bytes().to_vec());
                Ok(())
            }
            several => {
                let key = Key::of(sets::Field::AddressType);
                // Refused, never left out: a kind dropped from a negated
                // set would let the rule match that kind too.
                let elements = several
                    .iter()
                    .map(|kind| Element::of(&key, &[Value::AddressType(number(kind))]).ok())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| self.unsupported("an address's kind"))?;
                self.own(key, false, elements, negated);
                Ok(())
            }
        }
    }

    /// A set a rule writes as packets pass: its key loaded -- masked to
    /// its prefix, a port joined --, and the element's meter and counter.
    fn update(
        &mut self,
        renews: bool,
        set: &str,
        (key, port, prefix): (Field, Option<Field>, Option<u8>),
        meter: Option<Meter>,
        counted: bool,
    ) -> Result<(), Refusal> {
        self.keyed(key, port)?;
        if let Some(prefix) = prefix {
            let width = shape(key).width;
            self.push(masked(mask(u32::from(prefix), width)));
        }
        let mut inside = Vec::new();
        match meter {
            Some(Meter::Rate(rate)) => inside.push(Expression::Limit(limited(rate))),
            Some(Meter::CountOver(count)) => {
                inside.push(Expression::Connections { count, over: true });
            }
            None => {}
        }
        if counted {
            inside.push(Expression::Counter);
        }
        self.push(Expression::Dynamic {
            operation: if renews {
                Dynamic::Update
            } else {
                Dynamic::Add
            },
            set: set.to_owned(),
            key: Register::FIRST,
            timeout: None,
            expressions: inside,
        });
        Ok(())
    }

    fn done(&mut self, statement: &Statement) -> Result<(), Refusal> {
        match statement {
            Statement::Counter(None) => self.push(Expression::Counter),
            Statement::Counter(Some(name)) => self.push(Expression::Object {
                kind: ObjectKind::Counter,
                name: name.clone(),
            }),
            Statement::Log { prefix, level } => self.push(Expression::Log {
                prefix: Some(prefix.clone()),
                level: level.number(),
            }),
            Statement::Notrack => self.push(Expression::Notrack),
            Statement::Mark(mark) => {
                self.push(Expression::Immediate {
                    destination: Register::FIRST,
                    data: Immediate::Value(mark.to_ne_bytes().to_vec()),
                });
                self.push(set_mark());
            }
            Statement::MarkByInterface(pairs) => {
                let key = Key::of(sets::Field::Interface);
                let elements = pairs
                    .iter()
                    .map(|(name, mark)| {
                        let element = Value::interface(name)
                            .and_then(|value| Element::of(&key, &[value]).ok())?;
                        Some(Element {
                            data: Some(mark.to_ne_bytes().to_vec()),
                            ..element
                        })
                    })
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| self.unsupported("an interface's name in a map"))?;
                self.load(Field::InputInterface, Register::FIRST);
                self.push(Expression::Lookup {
                    source: Register::FIRST,
                    set: SetReference::Anonymous(Anonymous {
                        key,
                        interval: false,
                        data: Some(sets::Field::Mark),
                        elements,
                    }),
                    destination: Some(Register::FIRST),
                    inverted: false,
                });
                self.push(set_mark());
            }
            Statement::Timeout(name) => self.push(Expression::Object {
                kind: ObjectKind::CtTimeout,
                name: name.clone(),
            }),
            Statement::ClampSegment => {
                self.depend(Dependency::Protocol(6));
                self.push(Expression::RouteSegment {
                    destination: Register::FIRST,
                });
                self.push(Expression::ByteOrder {
                    source: Register::FIRST,
                    destination: Register::FIRST,
                    to_host: false,
                    length: 2,
                    size: 2,
                });
                self.push(Expression::Extension {
                    extension: Extension::TcpOption,
                    kind: 2,
                    offset: 2,
                    length: 2,
                    access: Access::Write {
                        source: Register::FIRST,
                    },
                });
            }
            Statement::Masquerade => self.push(Expression::Masquerade),
            Statement::Window(window) => self.window(*window),
            Statement::ConnectionMark(bits) => self.marked(*bits),
        }
        Ok(())
    }

    /// `tcp window set`: the window written into the segment's header, its
    /// checksum mended, as nft compiles it.
    fn window(&mut self, window: u16) {
        self.push(Expression::Immediate {
            destination: Register::FIRST,
            data: Immediate::Value(window.to_be_bytes().to_vec()),
        });
        self.push(Expression::SetPayload {
            header: Header::Transport,
            offset: TCP_WINDOW,
            length: 2,
            source: Register::FIRST,
            checksum: TCP_CHECKSUM,
        });
    }

    /// `ct mark set ct mark | bits`: the connection's mark with `bits`
    /// added, the others kept, as nft compiles it.
    fn marked(&mut self, bits: u32) {
        self.push(connection_mark());
        self.push(Expression::Bitwise {
            source: Register::FIRST,
            destination: Register::FIRST,
            length: 4,
            mask: (!bits).to_ne_bytes().to_vec(),
            xor: bits.to_ne_bytes().to_vec(),
        });
        self.push(Expression::SetCt {
            key: CtKey::Mark,
            source: Register::FIRST,
        });
    }

    /// `ct mark & mask == value`: the connection's mark loaded, masked and
    /// compared, as nft compiles it.
    fn mark_matched(&mut self, mask: u32, value: u32) {
        self.push(connection_mark());
        self.push(masked(mask.to_ne_bytes().to_vec()));
        self.compare(false, value.to_ne_bytes().to_vec());
    }

    /// `ct expiration <comparison> <milliseconds>`: the time the
    /// connection has left, compared as nft compiles it.
    fn expiring(
        &mut self,
        comparison: rules::Comparison,
        milliseconds: u64,
    ) -> Result<(), Refusal> {
        let milliseconds = u32::try_from(milliseconds)
            .map_err(|_| self.unsupported(format!("ct expiration of {milliseconds} ms")))?;
        self.push(Expression::Ct {
            key: CtKey::Expiration,
            destination: Register::FIRST,
            direction: None,
        });
        // The kernel compares bytes in their order: a value in the host's
        // order is ordered only once turned into the network's, as nft
        // turns it (equality needs no turn).
        let data = match comparison {
            rules::Comparison::Equal | rules::Comparison::NotEqual => {
                milliseconds.to_ne_bytes().to_vec()
            }
            _ => {
                self.push(Expression::ByteOrder {
                    source: Register::FIRST,
                    destination: Register::FIRST,
                    to_host: false,
                    length: 4,
                    size: 4,
                });
                milliseconds.to_be_bytes().to_vec()
            }
        };
        self.push(Expression::Compare {
            source: Register::FIRST,
            comparison: ordered(comparison),
            data,
        });
        Ok(())
    }

    /// `verdict` as the kernel's expression.
    fn decided(&mut self, verdict: rules::Verdict) {
        let expression = match verdict {
            rules::Verdict::Accept => decision(Verdict::Accept),
            rules::Verdict::Drop => decision(Verdict::Drop),
            rules::Verdict::Synproxy(proxy) => {
                let mut flags = synproxy::MSS | synproxy::WINDOW_SCALE;
                if proxy.timestamp {
                    flags |= synproxy::TIMESTAMP;
                }
                if proxy.selective {
                    flags |= synproxy::SACK;
                }
                Expression::Synproxy {
                    mss: proxy.mss,
                    window_scale: proxy.window_scale,
                    flags,
                }
            }
            rules::Verdict::Reset => Expression::TcpReset,
            // To the machine's own address, the port kept: `[ redir ]`.
            rules::Verdict::Redirect => Expression::Redirect,
        };
        self.push(expression);
    }
}

/// The meta key and the value a dependency compares.
fn said(dependency: Dependency) -> (MetaKey, Vec<u8>) {
    match dependency {
        Dependency::Family(family) => (MetaKey::Family, vec![family]),
        Dependency::Protocol(protocol) => (MetaKey::Protocol, vec![protocol]),
        Dependency::Ethernet => (MetaKey::InputType, ETHER.to_ne_bytes().to_vec()),
    }
}

fn equal(source: Register, data: Vec<u8>) -> Expression {
    Expression::Compare {
        source,
        comparison: Comparison::Equal,
        data,
    }
}

/// `width` bytes of `load` into `register`.
fn loaded(load: Load, width: u32, register: Register) -> Expression {
    match load {
        Load::Meta(key) => Expression::Meta {
            key,
            destination: register,
        },
        Load::Payload(header, offset) => Expression::Payload {
            header,
            offset,
            length: width,
            destination: register,
        },
        Load::Ct(key, direction) => Expression::Ct {
            key,
            destination: register,
            direction,
        },
    }
}

/// The first register masked by `mask`.
fn masked(mask: Vec<u8>) -> Expression {
    Expression::Bitwise {
        source: Register::FIRST,
        destination: Register::FIRST,
        length: u32::try_from(mask.len()).unwrap_or(u32::MAX),
        xor: vec![0; mask.len()],
        mask,
    }
}

/// Where a TCP header holds its window, in bytes (RFC 9293 section 3.1).
const TCP_WINDOW: u32 = 14;

/// Where a TCP header holds its checksum, in bytes (RFC 9293 section 3.1).
const TCP_CHECKSUM: u32 = 16;

/// The connection's mark loaded into the first register.
fn connection_mark() -> Expression {
    Expression::Ct {
        key: CtKey::Mark,
        destination: Register::FIRST,
        direction: None,
    }
}

/// The kernel's comparison of the value's.
fn ordered(comparison: rules::Comparison) -> Comparison {
    match comparison {
        rules::Comparison::Equal => Comparison::Equal,
        rules::Comparison::NotEqual => Comparison::NotEqual,
        rules::Comparison::Less => Comparison::Less,
        rules::Comparison::LessOrEqual => Comparison::LessOrEqual,
        rules::Comparison::Greater => Comparison::Greater,
        rules::Comparison::GreaterOrEqual => Comparison::GreaterOrEqual,
    }
}

fn set_mark() -> Expression {
    Expression::SetMeta {
        key: MetaKey::Mark,
        source: Register::FIRST,
    }
}

fn decision(verdict: Verdict) -> Expression {
    Expression::Immediate {
        destination: Register::VERDICT,
        data: Immediate::Verdict(verdict),
    }
}

#[cfg(test)]
mod tests {
    use atomos_netlink::nftables::expressions::{Expression, Unit, synproxy};
    use atomos_netlink::nftables::sets::{self, Field as Kernel, Value};
    use atomos_ruleset::rules::{
        self, AddressKind, Base, Chain, ChainKind, Field, Hook, Interval, Match, Per, Policy, Rate,
        Rule, Statement, Synproxy, Term, Values, make,
    };

    use super::{Compiled, Machine, Order, Refusal, compile, laid, mask, value};

    /// The interval of the one number `number`.
    fn one(number: u128) -> Interval {
        Interval {
            first: number,
            last: number,
        }
    }

    /// `sets` and one rule of `terms` in the base chain `input`, compiled
    /// for an image of root alone.
    fn compiled(sets: Vec<rules::Set>, terms: Vec<Term>) -> Result<Compiled, Refusal> {
        let table = rules::Table {
            name: "atomos".to_owned(),
            line: 0,
            sets,
            limits: Vec::new(),
            counters: Vec::new(),
            timeouts: Vec::new(),
            chains: vec![Chain {
                name: "input".to_owned(),
                line: 0,
                comment: None,
                base: Some(Base {
                    kind: ChainKind::Filter,
                    hook: Hook::Input,
                    priority: 0,
                    policy: Policy::Accept,
                }),
                rules: vec![Rule::of(terms)],
            }],
        };
        compile(
            &table,
            &Machine {
                passwd: "root:x:0:0::/root:/bin/sh\n",
                entries: None,
            },
        )
    }

    /// What the compile says it has no expressions for in a rule of
    /// `terms`.
    fn unsupported(terms: Vec<Term>) -> String {
        match compiled(Vec::new(), terms) {
            Err(Refusal::Unsupported { what, .. }) => what,
            Err(refusal) => panic!("{}", atomos_error::said(&refusal)),
            Ok(_) => panic!("compiled"),
        }
    }

    /// `field` compared with `values`.
    fn field(field: Field, values: Values) -> Term {
        Term::Match(Match::Field {
            field,
            negated: false,
            values,
        })
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition -- each value of
    /// one field the kernel's expressions cannot say. Oracle:
    /// specification (the compile refuses what it cannot load, said).
    /// Several names of a field no set of names holds, a pattern among a
    /// set's names, no value, a value or a state beyond its field, a name
    /// of a field of numbers, an interface's name past the kernel's bound,
    /// a prefix of no bits, a range of a field in the host's order, and a
    /// set of a field no set holds are refused, each said.
    #[test]
    fn what_the_kernel_s_expressions_cannot_say_of_one_field_is_refused_said() {
        let names =
            |names: &[&str]| Values::Names(names.iter().map(|&name| name.to_owned()).collect());
        let intervals = |intervals: &[Interval]| Values::Intervals(intervals.to_vec());
        let cases = [
            (
                vec![field(Field::SocketUser, names(&["root", "daemon"]))],
                "several names",
            ),
            (
                vec![field(Field::InputInterface, names(&["lan", "wan*"]))],
                "in a set",
            ),
            (vec![field(Field::Protocol, intervals(&[]))], "of no value"),
            (
                vec![field(Field::ConnectionState, intervals(&[one(1 << 40)]))],
                "a state beyond",
            ),
            (
                vec![field(Field::InputInterface, names(&["abcdefghijklmnop*"]))],
                "the interface's name",
            ),
            (
                vec![field(Field::InputInterface, names(&["abcdefghijklmnop"]))],
                "the interface's name",
            ),
            (vec![field(Field::Family, names(&["ipv4"]))], "a name of"),
            (
                vec![field(Field::Protocol, intervals(&[one(300)]))],
                "beyond it",
            ),
            (
                vec![field(
                    Field::Ipv4Source,
                    intervals(&[Interval {
                        first: 0,
                        last: 0xffff_ffff,
                    }]),
                )],
                "a prefix of no bits",
            ),
            (
                vec![field(
                    Field::SocketUser,
                    intervals(&[Interval { first: 1, last: 5 }]),
                )],
                "a range of",
            ),
            (
                vec![field(Field::Family, intervals(&[one(2), one(10)]))],
                "a set of",
            ),
            (
                vec![field(Field::Protocol, intervals(&[one(300), one(6)]))],
                "values beyond",
            ),
        ];
        for (terms, said) in cases {
            let what = unsupported(terms);
            assert!(what.contains(said), "{what:?}, not {said:?}");
        }
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition -- each construct
    /// beyond one field's values the kernel's expressions cannot say.
    /// Oracle: specification (the compile refuses what it cannot load,
    /// said). Bits of the transport header not of whole bytes or a value
    /// longer than its bits, a concatenation no set holds, a tuple of
    /// other than one value of each field, an address of no kind, a map
    /// of an overlong name are refused, each said.
    #[test]
    fn what_the_kernel_s_expressions_cannot_say_is_refused_said() {
        let names =
            |names: &[&str]| Values::Names(names.iter().map(|&name| name.to_owned()).collect());
        let intervals = |intervals: &[Interval]| Values::Intervals(intervals.to_vec());
        let cases = [
            (
                vec![Term::Match(Match::Carried {
                    offset: 3,
                    length: 8,
                    value: 1,
                })],
                "not of whole bytes",
            ),
            (
                vec![Term::Match(Match::Carried {
                    offset: 8,
                    length: 8,
                    value: 256,
                })],
                "a value longer than its bits",
            ),
            (
                vec![Term::Match(Match::Concatenation {
                    fields: vec![Field::Family, Field::Protocol],
                    negated: false,
                    tuples: vec![vec![intervals(&[one(2)]), intervals(&[one(6)])]],
                })],
                "no set holds",
            ),
            (
                vec![Term::Match(Match::Concatenation {
                    fields: vec![Field::Ipv4Source, Field::TcpDestinationPort],
                    negated: false,
                    tuples: vec![vec![names(&["a", "b"]), intervals(&[one(22)])]],
                })],
                "a tuple of other than one value",
            ),
            (
                vec![Term::Match(Match::Concatenation {
                    fields: vec![Field::Ipv4Source, Field::TcpDestinationPort],
                    negated: false,
                    tuples: vec![vec![
                        intervals(&[Interval { first: 1, last: 2 }]),
                        intervals(&[one(22)]),
                    ]],
                })],
                "a tuple of other than one value",
            ),
            (
                vec![Term::Match(Match::Destination {
                    per_interface: false,
                    negated: false,
                    kinds: Vec::new(),
                })],
                "an address of no kind",
            ),
            (
                vec![Term::Statement(Statement::MarkByInterface(vec![(
                    "abcdefghijklmnopq".to_owned(),
                    1,
                )]))],
                "an interface's name in a map",
            ),
        ];
        for (terms, said) in cases {
            let what = unsupported(terms);
            assert!(what.contains(said), "{what:?}, not {said:?}");
        }
    }

    /// A rule's terms, and whether the expressions it compiles to say
    /// them.
    type Construct = (Vec<Term>, fn(&[Expression]) -> bool);

    /// Whether `said` holds a limit of ten a `unit`.
    fn ten_a(said: &[Expression], unit: Unit) -> bool {
        said.iter().any(|expression| match expression {
            Expression::Limit(limit) => limit.rate == 10 && limit.unit == unit,
            _ => false,
        })
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition -- the constructs
    /// the module's rulesets do not write yet. Oracle: specification (the
    /// kernel's expression for each: `limit` with its unit, `fib` and
    /// `cmp`, `bitwise` and `dynset`, `synproxy` with its options,
    /// `exthdr`, `lookup`).
    /// Rates per hour and per day, a destination of one kind, an update by
    /// a prefix, a SYN proxy without timestamps or selective
    /// acknowledgements, an IPv6 fragment after the family said, and a
    /// concatenation of an address and a port each compile to the
    /// expression that says it.
    #[test]
    fn the_constructs_no_ruleset_of_the_module_writes_yet_compile() {
        let cases: [Construct; 8] = [
            (vec![make::limit(Rate::within(10, Per::Hour))], |said| {
                ten_a(said, Unit::Hour)
            }),
            (vec![make::limit(Rate::within(10, Per::Day))], |said| {
                ten_a(said, Unit::Day)
            }),
            (
                vec![Term::Match(Match::Destination {
                    per_interface: false,
                    negated: false,
                    kinds: vec![AddressKind::Unicast],
                })],
                |said| {
                    let mut compared = said.iter().filter_map(|expression| match expression {
                        Expression::Compare { data, .. } => Some(data.as_slice()),
                        _ => None,
                    });
                    said.iter()
                        .any(|expression| matches!(expression, Expression::Fib(_)))
                        && compared.any(|data| data == 1_u32.to_ne_bytes().as_slice())
                },
            ),
            (
                vec![make::update_by_prefix("seen", Field::Ipv4Source, 24, None)],
                |said| {
                    let mut masks = said.iter().filter_map(|expression| match expression {
                        Expression::Bitwise { mask, .. } => Some(mask.as_slice()),
                        _ => None,
                    });
                    let mut sets = said.iter().filter_map(|expression| match expression {
                        Expression::Dynamic { set, .. } => Some(set.as_str()),
                        _ => None,
                    });
                    masks.any(|mask| mask == [255, 255, 255, 0].as_slice())
                        && sets.any(|set| set == "seen")
                },
            ),
            (
                vec![Term::Verdict(rules::Verdict::Synproxy(Synproxy {
                    mss: 1460,
                    window_scale: 7,
                    timestamp: false,
                    selective: false,
                }))],
                |said| {
                    said.contains(&Expression::Synproxy {
                        mss: 1460,
                        window_scale: 7,
                        flags: synproxy::MSS | synproxy::WINDOW_SCALE,
                    })
                },
            ),
            (vec![Term::Verdict(rules::Verdict::Redirect)], |said| {
                said.contains(&Expression::Redirect)
            }),
            (
                vec![make::family(10), Term::Match(Match::Ipv6Fragment)],
                |said| {
                    said.iter().any(|expression| {
                        matches!(expression, Expression::Extension { kind: 44, .. })
                    })
                },
            ),
            (
                vec![Term::Match(Match::Concatenation {
                    fields: vec![Field::Ipv4Source, Field::TcpDestinationPort],
                    negated: false,
                    tuples: vec![vec![
                        Values::Intervals(vec![one(0xc000_0201)]),
                        Values::Intervals(vec![one(22)]),
                    ]],
                })],
                |said| {
                    said.iter()
                        .any(|expression| matches!(expression, Expression::Lookup { .. }))
                },
            ),
        ];
        for (terms, says) in cases {
            let shown = format!("{terms:?}");
            let compiled = compiled(Vec::new(), terms)
                .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
            let rule = compiled.rules.first().expect("a rule");
            assert!(says(&rule.expressions), "{shown}: {:?}", rule.expressions);
        }
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition -- a set's given
    /// elements. Oracle: specification (`nft_set_elem`: a value per
    /// element, or ranges where the set is of intervals).
    /// A set of one field not of intervals is given each value apart; a
    /// range there, or elements of a set of two fields, are refused as not
    /// of its key.
    #[test]
    fn a_set_s_elements_are_its_key_s_values_or_refused() {
        let given = |key: rules::Key, elements: Vec<Interval>| {
            let mut set = rules::Set::new("given", key);
            set.elements = Some(Values::Intervals(elements));
            compiled(vec![set], Vec::new())
        };
        let apart = given(rules::Key::Ipv4, vec![one(1), one(2)])
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(apart.sets[0].1.len(), 2);
        for (key, elements, refusal) in [
            (
                rules::Key::Ipv4,
                vec![Interval { first: 1, last: 2 }],
                sets::Refusal::Range,
            ),
            (rules::Key::Ipv4AndPort, vec![one(1)], sets::Refusal::Fields),
        ] {
            let Err(Refusal::Elements { set, refusal: said }) = given(key, elements) else {
                panic!("not refused");
            };
            assert_eq!((set.as_str(), said), ("given", refusal));
        }
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition, each field of
    /// the kernel's. Oracle: specification (each field's width).
    /// A number is a value of the kernel's field where the field holds it,
    /// and none where it does not or the field is of names.
    #[test]
    fn a_number_is_a_value_of_each_field_that_holds_it() {
        assert_eq!(
            value(Kernel::Ipv6, 1),
            Some(Value::Ipv6(std::net::Ipv6Addr::LOCALHOST))
        );
        assert_eq!(
            value(Kernel::Ether, 0x0200_0000_0001),
            Some(Value::Ether([2, 0, 0, 0, 0, 1]))
        );
        assert_eq!(value(Kernel::Ether, 1 << 48), None);
        assert_eq!(value(Kernel::AddressType, 2), Some(Value::AddressType(2)));
        assert_eq!(value(Kernel::Mark, 7), Some(Value::Mark(7)));
        assert_eq!(value(Kernel::Mark, 1 << 32), None);
        assert_eq!(value(Kernel::Interface, 1), None);
    }

    /// Verifies: REQ-FIREWALL-206. Technique: boundary. Oracle:
    /// specification.
    /// A value is laid in as many bytes as its field, in its order, none
    /// beyond them; a prefix's mask covers its leading bits.
    #[test]
    fn a_value_is_laid_in_its_field_s_bytes_and_a_mask_covers_its_prefix() {
        assert_eq!(laid(0x0a2a, 2, Order::Network), Some(vec![0x0a, 0x2a]));
        assert_eq!(laid(0x1_0000, 2, Order::Network), None);
        assert_eq!(laid(8, 4, Order::Host), Some(8_u32.to_ne_bytes().to_vec()));
        assert_eq!(laid(u128::MAX, 16, Order::Network), Some(vec![0xff; 16]));
        assert_eq!(mask(10, 4), [0xff, 0xc0, 0, 0]);
        assert_eq!(mask(0, 2), [0, 0]);
        assert_eq!(mask(16, 2), [0xff, 0xff]);
    }
}
