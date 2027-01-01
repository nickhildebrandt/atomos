// SPDX-License-Identifier: Apache-2.0

//! The parts a ruleset is built of, each made as its writer means it: the
//! terms of a rule by the field they read and the values they compare it
//! with, a rule of its terms and the comment that says why it is there, a
//! rate, a set -- what the `firewall` module writes the value with, and
//! the tests beside it.
//!
//! ```
//! use atomos_ruleset::rules::make::{self, ACCEPT};
//! use atomos_ruleset::rules::{Field, Rule};
//!
//! let rule = Rule::of(vec![
//!     make::names(Field::InputInterface, &["admin"]),
//!     make::port(Field::TcpDestinationPort, 22),
//!     ACCEPT,
//! ])
//! .commented("ssh");
//! assert_eq!(rule.text(), "iifname \"admin\" tcp dport 22 accept");
//! ```

use std::net::{Ipv4Addr, Ipv6Addr};

use super::{
    Comparison, Field, Interval, Key, Level, Match, Meter, Per, Rate, Rule, Set, Statement, Term,
    Unit, Values, Verdict, protocols,
};

/// `accept`.
pub const ACCEPT: Term = Term::Verdict(Verdict::Accept);

/// `drop`.
pub const DROP: Term = Term::Verdict(Verdict::Drop);

/// `reject with tcp reset`.
pub const RESET: Term = Term::Verdict(Verdict::Reset);

/// `counter`.
pub const COUNTER: Term = Term::Statement(Statement::Counter(None));

/// `notrack`.
pub const NOTRACK: Term = Term::Statement(Statement::Notrack);

/// `masquerade`.
pub const MASQUERADE: Term = Term::Statement(Statement::Masquerade);

/// `tcp option maxseg size set rt mtu`.
pub const CLAMP: Term = Term::Statement(Statement::ClampSegment);

/// `ip frag-off & 0x3fff != 0`.
pub const FRAGMENT: Term = Term::Match(Match::Fragment);

/// `exthdr frag exists`.
pub const IPV6_FRAGMENT: Term = Term::Match(Match::Ipv6Fragment);

impl Rule {
    /// A rule of `terms`, with no comment: its line is the one the text
    /// lays it out at ([`super::Ruleset::lay_out`]).
    #[must_use]
    pub fn of(terms: Vec<Term>) -> Self {
        Self {
            line: 0,
            heading: None,
            comment: None,
            terms,
        }
    }

    /// The rule, `comment` said after it: why it is there.
    #[must_use]
    pub fn commented(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// The rule, `heading` said above it: what the rules from it on are
    /// for.
    #[must_use]
    pub fn headed(mut self, heading: impl Into<String>) -> Self {
        self.heading = Some(heading.into());
        self
    }
}

impl Rate {
    /// A rate of packets a limit matches what goes over: `over
    /// <packets>/<per>`.
    #[must_use]
    pub fn over(packets: u64, per: Per) -> Self {
        Self {
            over: true,
            count: packets,
            unit: Unit::Packets,
            per,
            burst: None,
        }
    }

    /// A rate of packets a limit matches what stays within:
    /// `<packets>/<per>`.
    #[must_use]
    pub fn within(packets: u64, per: Per) -> Self {
        Self {
            over: false,
            count: packets,
            unit: Unit::Packets,
            per,
            burst: None,
        }
    }

    /// A rate of bytes a limit matches what goes over: `over <n>
    /// bytes/<per>`.
    #[must_use]
    pub fn bytes_over(bytes: u64, per: Per) -> Self {
        Self {
            over: true,
            count: bytes,
            unit: Unit::Bytes,
            per,
            burst: None,
        }
    }

    /// The rate, `burst` packets let through at once above it.
    #[must_use]
    pub fn burst(mut self, burst: u32) -> Self {
        self.burst = Some(burst);
        self
    }
}

impl Set {
    /// A set of `name` holding what `key` says, declared with nothing
    /// else: no flag, no element, the kernel's size.
    #[must_use]
    pub fn new(name: impl Into<String>, key: Key) -> Self {
        Self {
            name: name.into(),
            line: 0,
            comment: None,
            key,
            constant: false,
            interval: false,
            dynamic: false,
            timeout: None,
            sweep: None,
            size: None,
            elements: None,
        }
    }

    /// The set, `comment` said above it.
    #[must_use]
    pub fn commented(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }
}

/// `field` equal to one of `names`: interfaces', or accounts'.
#[must_use]
pub fn names(field: Field, names: &[impl AsRef<str>]) -> Term {
    compared(field, false, named(names))
}

/// `field` equal to none of `names`.
#[must_use]
pub fn not_names(field: Field, names: &[impl AsRef<str>]) -> Term {
    compared(field, true, named(names))
}

/// `names` as the values a field of names is compared with.
#[must_use]
pub fn named(names: &[impl AsRef<str>]) -> Values {
    Values::Names(names.iter().map(|name| name.as_ref().to_owned()).collect())
}

/// `field` in one of `intervals`.
#[must_use]
pub fn is(field: Field, intervals: &[Interval]) -> Term {
    compared(field, false, Values::Intervals(intervals.to_vec()))
}

/// `field` in none of `intervals`.
#[must_use]
pub fn is_not(field: Field, intervals: &[Interval]) -> Term {
    compared(field, true, Values::Intervals(intervals.to_vec()))
}

/// `field` compared with `values`, `!=` where `negated`.
#[must_use]
pub fn compared(field: Field, negated: bool, values: Values) -> Term {
    Term::Match(Match::Field {
        field,
        negated,
        values,
    })
}

/// `field` equal to `port`.
#[must_use]
pub fn port(field: Field, port: u16) -> Term {
    is(field, &[Interval::of(port.into())])
}

/// `field` equal to one of `ports`.
#[must_use]
pub fn ports(field: Field, ports: &[u16]) -> Term {
    let intervals: Vec<Interval> = ports
        .iter()
        .map(|port| Interval::of((*port).into()))
        .collect();
    is(field, &intervals)
}

/// `ct state` one of `states` ([`super::states`]).
#[must_use]
pub fn state(states: &[u128]) -> Term {
    let intervals: Vec<Interval> = states.iter().map(|state| Interval::of(*state)).collect();
    is(Field::ConnectionState, &intervals)
}

/// `meta l4proto` one of `protocols` ([`protocols`]).
#[must_use]
pub fn protocol(protocols: &[u128]) -> Term {
    let intervals: Vec<Interval> = protocols
        .iter()
        .map(|protocol| Interval::of(*protocol))
        .collect();
    is(Field::Protocol, &intervals)
}

/// `meta l4proto { tcp, udp }`.
#[must_use]
pub fn tcp_or_udp() -> Term {
    protocol(&[protocols::TCP, protocols::UDP])
}

/// `meta nfproto` `family` ([`super::families`]).
#[must_use]
pub fn family(family: u128) -> Term {
    is(Field::Family, &[Interval::of(family)])
}

/// `field` looked up in the set `set`.
#[must_use]
pub fn member(field: Field, set: impl Into<String>) -> Term {
    Term::Match(Match::Member {
        field,
        port: None,
        negated: false,
        set: set.into(),
    })
}

/// `field` not in the set `set`.
#[must_use]
pub fn not_member(field: Field, set: impl Into<String>) -> Term {
    Term::Match(Match::Member {
        field,
        port: None,
        negated: true,
        set: set.into(),
    })
}

/// `address . port` looked up in the set `set`, of addresses and ports.
#[must_use]
pub fn pair_member(address: Field, port: Field, set: impl Into<String>) -> Term {
    Term::Match(Match::Member {
        field: address,
        port: Some(port),
        negated: false,
        set: set.into(),
    })
}

/// `update @set { address . port }`: the pair's element renewed as
/// packets pass.
#[must_use]
pub fn update_pair(set: impl Into<String>, address: Field, port: Field) -> Term {
    Term::Match(Match::Update {
        renews: true,
        set: set.into(),
        key: address,
        port: Some(port),
        prefix: None,
        meter: None,
        counted: false,
    })
}

/// The TCP flags under `mask` equal to `value`; `!=` where `negated`.
#[must_use]
pub fn flags(mask: u8, value: u8, negated: bool) -> Term {
    Term::Match(Match::Flags {
        mask,
        value,
        negated,
    })
}

/// `update @set { key [meter] }`: the key's element renewed as packets
/// pass.
#[must_use]
pub fn update(set: impl Into<String>, key: Field, meter: Option<Meter>) -> Term {
    written(true, set, key, None, meter)
}

/// `add @set { key [meter] }`: the key's element added where it is not
/// there, kept as it is where it is.
#[must_use]
pub fn add(set: impl Into<String>, key: Field, meter: Option<Meter>) -> Term {
    written(false, set, key, None, meter)
}

/// `update @set { key and <mask of prefix bits> [meter] }`: the key
/// counted by its leading `prefix` bits.
#[must_use]
pub fn update_by_prefix(
    set: impl Into<String>,
    key: Field,
    prefix: u8,
    meter: Option<Meter>,
) -> Term {
    written(true, set, key, Some(prefix), meter)
}

/// `update @set { key counter }`: the key's element renewed, counting
/// what matched it.
#[must_use]
pub fn update_counted(set: impl Into<String>, key: Field) -> Term {
    Term::Match(Match::Update {
        renews: true,
        set: set.into(),
        key,
        port: None,
        prefix: None,
        meter: None,
        counted: true,
    })
}

fn written(
    renews: bool,
    set: impl Into<String>,
    key: Field,
    prefix: Option<u8>,
    meter: Option<Meter>,
) -> Term {
    Term::Match(Match::Update {
        renews,
        set: set.into(),
        key,
        port: None,
        prefix,
        meter,
        counted: false,
    })
}

/// `limit rate ...`.
#[must_use]
pub fn limit(rate: Rate) -> Term {
    Term::Match(Match::Limit(rate))
}

/// `limit name "name"`.
#[must_use]
pub fn named_limit(name: impl Into<String>) -> Term {
    Term::Match(Match::NamedLimit(name.into()))
}

/// `counter name "name"`.
#[must_use]
pub fn counter(name: impl Into<String>) -> Term {
    Term::Statement(Statement::Counter(Some(name.into())))
}

/// `log prefix "prefix" level warn`.
#[must_use]
pub fn log(prefix: impl Into<String>) -> Term {
    Term::Statement(Statement::Log {
        prefix: prefix.into(),
        level: Level::Warning,
    })
}

/// `meta mark set <mark>`.
#[must_use]
pub fn mark(mark: u32) -> Term {
    Term::Statement(Statement::Mark(mark))
}

/// `ct timeout set "name"`.
#[must_use]
pub fn timeout(name: impl Into<String>) -> Term {
    Term::Statement(Statement::Timeout(name.into()))
}

/// `ct mark & <mask> == <value>`: the connection's mark, under `mask`, as
/// `value` has it.
#[must_use]
pub fn connection_marked(mask: u32, value: u32) -> Term {
    Term::Match(Match::ConnectionMark { mask, value })
}

/// `ct mark set ct mark | <bits>`: `bits` added to the connection's mark.
#[must_use]
pub fn mark_connection(bits: u32) -> Term {
    Term::Statement(Statement::ConnectionMark(bits))
}

/// `ct expiration <comparison> <time>`: the time the connection has left,
/// in milliseconds, compared.
#[must_use]
pub fn expiration(comparison: Comparison, milliseconds: u64) -> Term {
    Term::Match(Match::Expiration {
        comparison,
        milliseconds,
    })
}

/// `tcp window set <window>`.
#[must_use]
pub fn window(window: u16) -> Term {
    Term::Statement(Statement::Window(window))
}

/// An IPv4 address, prefix `a/n` or range `a-b`, as the interval of its
/// addresses' numbers.
#[must_use]
pub fn ipv4(written: &str) -> Option<Interval> {
    let number = |text: &str| text.parse::<Ipv4Addr>().ok().map(u32::from);
    if let Some((address, length)) = written.split_once('/') {
        let length = length.parse::<u32>().ok().filter(|length| *length <= 32)?;
        let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
        let first = number(address)? & mask;
        return Some(Interval {
            first: first.into(),
            last: (first | !mask).into(),
        });
    }
    let (first, last) = if let Some((first, last)) = written.split_once('-') {
        (number(first)?, number(last)?)
    } else {
        let only = number(written)?;
        (only, only)
    };
    (first <= last).then_some(Interval {
        first: first.into(),
        last: last.into(),
    })
}

/// An IPv6 address, prefix `a/n` or range `a-b`, as the interval of its
/// addresses' numbers.
#[must_use]
pub fn ipv6(written: &str) -> Option<Interval> {
    let number = |text: &str| text.parse::<Ipv6Addr>().ok().map(u128::from);
    if let Some((address, length)) = written.split_once('/') {
        let length = length.parse::<u32>().ok().filter(|length| *length <= 128)?;
        let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
        let first = number(address)? & mask;
        return Some(Interval {
            first,
            last: first | !mask,
        });
    }
    let (first, last) = if let Some((first, last)) = written.split_once('-') {
        (number(first)?, number(last)?)
    } else {
        let only = number(written)?;
        (only, only)
    };
    (first <= last).then_some(Interval { first, last })
}

/// Each of `written`, IPv4 addresses, prefixes or ranges, as its interval;
/// none where one is no address.
#[must_use]
pub fn ipv4s(written: &[impl AsRef<str>]) -> Option<Vec<Interval>> {
    written.iter().map(|one| ipv4(one.as_ref())).collect()
}

/// The number of the ICMP type nftables names `name`, of `ICMPv6` where
/// `version_6`, or writes as that number.
#[must_use]
pub fn icmp_type(name: &str, version_6: bool) -> Option<u128> {
    let named = if version_6 {
        super::icmp::V6
    } else {
        super::icmp::V4
    };
    named
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, number)| *number)
        .or_else(|| name.parse::<u8>().ok().map(u128::from))
}

/// A transport protocol's number by its name in nftables' language, or
/// the number it writes.
#[must_use]
pub fn protocol_number(name: &str) -> Option<u128> {
    Some(match name {
        "icmp" => protocols::ICMP,
        "tcp" => protocols::TCP,
        "udp" => protocols::UDP,
        "icmpv6" => protocols::ICMPV6,
        number => number.parse::<u8>().ok()?.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::{Interval, icmp_type, ipv4, ipv6, protocol_number};

    #[test]
    fn an_address_a_prefix_and_a_range_are_each_their_interval() {
        assert_eq!(
            ipv4("10.0.0.0/8"),
            Some(Interval {
                first: 0x0a00_0000,
                last: 0x0aff_ffff
            })
        );
        assert_eq!(ipv4("10.0.0.1"), Some(Interval::of(0x0a00_0001)));
        assert_eq!(ipv4("10.0.0.2-10.0.0.1"), None);
        assert_eq!(ipv4("10.0.0.0/33"), None);
        assert_eq!(
            ipv6("fe80::/10").map(|interval| interval.first),
            Some(0xfe80 << 112)
        );
        assert_eq!(ipv6("::1-::"), None);
        assert_eq!(icmp_type("echo-request", false), Some(8));
        assert_eq!(icmp_type("nd-router-advert", true), Some(134));
        assert_eq!(icmp_type("42", true), Some(42));
        assert_eq!(protocol_number("udp"), Some(17));
        assert_eq!(protocol_number("300"), None);
    }
}
