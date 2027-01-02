// SPDX-License-Identifier: Apache-2.0

//! The ruleset as a person is shown it: the value written in nftables'
//! language, each part with the comment that says why it is there, in
//! the form `nft --check` takes ([`fmt::Display`] of [`Ruleset`]), and
//! each part's line in that text ([`Ruleset::lay_out`]), which a
//! refutation names. The text is written from the value and never read
//! back by a program of atomos's: what the kernel loads is the value
//! itself (decision 0309 as amended 2026-12-30).
//!
//! One form for each part, whatever its history: a set's flags in one
//! order, several values always in braces, an interface always by
//! `iifname`/`oifname` and its name quoted, an address as its prefix where
//! it is one.

use std::fmt::{self, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{
    AddressKind, Base, Chain, ChainKind, Comparison, Counter, Field, Hook, Interval, Key, Limit,
    Match, Meter, Policy, Rate, Rule, Ruleset, Set, Statement, Synproxy, Table, Term, Timeout,
    Unit, Values, Verdict, families, icmp, protocols, states,
};

impl fmt::Display for Ruleset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Text::default();
        write_ruleset(self, &mut text, &mut Vec::new());
        formatter.write_str(&text.out)
    }
}

impl Ruleset {
    /// Each table, set, limit, counter, timeout policy, chain and rule
    /// given the line the text shows it at (its `line`): what a value
    /// built in code, or read back from its file, has before a refutation
    /// names it.
    pub fn lay_out(&mut self) {
        let mut text = Text::default();
        let mut lines = Vec::new();
        write_ruleset(self, &mut text, &mut lines);
        let mut lines = lines.into_iter();
        let mut next = || lines.next().unwrap_or_default();
        for table in &mut self.tables {
            table.line = next();
            for set in &mut table.sets {
                set.line = next();
            }
            for limit in &mut table.limits {
                limit.line = next();
            }
            for counter in &mut table.counters {
                counter.line = next();
            }
            for timeout in &mut table.timeouts {
                timeout.line = next();
            }
            for chain in &mut table.chains {
                chain.line = next();
                for rule in &mut chain.rules {
                    rule.line = next();
                }
            }
        }
    }
}

/// The text being written, and the number of its next line.
#[derive(Debug)]
struct Text {
    out: String,
    line: usize,
}

impl Default for Text {
    fn default() -> Self {
        Self {
            out: String::new(),
            line: 1,
        }
    }
}

impl Text {
    /// `line`, indented by `depth` tabs; the number of the line it is.
    fn line(&mut self, depth: usize, line: &str) -> usize {
        let number = self.line;
        for _ in 0..depth {
            self.out.push('\t');
        }
        self.out.push_str(line);
        self.out.push('\n');
        self.line += 1;
        number
    }

    /// An empty line.
    fn empty(&mut self) {
        self.out.push('\n');
        self.line += 1;
    }

    /// `comment`, each of its lines a comment indented by `depth` tabs.
    fn comment(&mut self, depth: usize, comment: Option<&str>) {
        for line in comment.into_iter().flat_map(str::lines) {
            if line.is_empty() {
                self.line(depth, "#");
            } else {
                self.line(depth, &format!("# {line}"));
            }
        }
    }
}

/// `ruleset` into `text`, the line of each part it shows pushed to
/// `lines` in the order [`Ruleset::lay_out`] gives them out.
fn write_ruleset(ruleset: &Ruleset, text: &mut Text, lines: &mut Vec<usize>) {
    for (index, table) in ruleset.tables.iter().enumerate() {
        if index > 0 {
            text.empty();
        }
        write_table(table, text, lines);
    }
}

fn write_table(table: &Table, text: &mut Text, lines: &mut Vec<usize>) {
    lines.push(text.line(0, &format!("table inet {} {{", table.name)));
    let mut first = true;
    let mut gap = |text: &mut Text| {
        if !std::mem::take(&mut first) {
            text.empty();
        }
    };
    for set in &table.sets {
        gap(text);
        lines.push(write_set(set, text));
    }
    for limit in &table.limits {
        gap(text);
        lines.push(write_limit(limit, text));
    }
    for counter in &table.counters {
        gap(text);
        lines.push(write_counter(counter, text));
    }
    for timeout in &table.timeouts {
        gap(text);
        lines.push(write_timeout(timeout, text));
    }
    for chain in &table.chains {
        gap(text);
        write_chain(chain, text, lines);
    }
    text.line(0, "}");
}

fn write_set(set: &Set, text: &mut Text) -> usize {
    text.comment(1, set.comment.as_deref());
    let line = text.line(1, &format!("set {} {{", set.name));
    text.line(2, &format!("type {}", set.key.word()));
    let flags: Vec<&str> = [
        (set.constant, "constant"),
        (set.dynamic, "dynamic"),
        (set.interval, "interval"),
        (set.timeout.is_some(), "timeout"),
    ]
    .into_iter()
    .filter_map(|(holds, word)| holds.then_some(word))
    .collect();
    if !flags.is_empty() {
        text.line(2, &format!("flags {}", flags.join(", ")));
    }
    if let Some(size) = set.size {
        text.line(2, &format!("size {size}"));
    }
    if let Some(timeout) = set.timeout {
        text.line(2, &format!("timeout {}", milliseconds(timeout)));
    }
    if let Some(sweep) = set.sweep {
        text.line(2, &format!("gc-interval {}", milliseconds(sweep)));
    }
    let field = match set.key {
        Key::Ipv4 => Some(Field::Ipv4Source),
        Key::Ipv6 => Some(Field::Ipv6Source),
        Key::Ether => Some(Field::HardwareSource),
        Key::Interface => Some(Field::InputInterface),
        // A set of pairs is written as packets pass, never given elements.
        Key::Ipv4AndPort | Key::Ipv6AndPort => None,
    };
    if let (Some(elements), Some(field)) = (&set.elements, field) {
        text.line(
            2,
            &format!("elements = {{ {} }}", each(field, elements).join(", ")),
        );
    }
    text.line(1, "}");
    line
}

fn write_limit(limit: &Limit, text: &mut Text) -> usize {
    text.comment(1, limit.comment.as_deref());
    let line = text.line(1, &format!("limit {} {{", limit.name));
    text.line(2, &format!("rate {}", rate(limit.rate)));
    text.line(1, "}");
    line
}

fn write_counter(counter: &Counter, text: &mut Text) -> usize {
    text.comment(1, counter.comment.as_deref());
    let line = text.line(1, &format!("counter {} {{", counter.name));
    text.line(1, "}");
    line
}

fn write_timeout(timeout: &Timeout, text: &mut Text) -> usize {
    text.comment(1, timeout.comment.as_deref());
    let line = text.line(1, &format!("ct timeout {} {{", timeout.name));
    text.line(2, &format!("protocol {}", timeout.protocol.word()));
    text.line(2, "l3proto ip");
    let policy: Vec<String> = timeout
        .policy
        .iter()
        .map(|(state, seconds)| format!("{}: {seconds}", state.word()))
        .collect();
    text.line(2, &format!("policy = {{ {} }}", policy.join(", ")));
    text.line(1, "}");
    line
}

fn write_chain(chain: &Chain, text: &mut Text, lines: &mut Vec<usize>) {
    lines.push(text.line(1, &format!("chain {} {{", chain.name)));
    text.comment(2, chain.comment.as_deref());
    if let Some(base) = chain.base {
        text.line(2, &base_line(base));
    }
    for rule in &chain.rules {
        if rule.heading.is_some() {
            text.empty();
            text.comment(2, rule.heading.as_deref());
        }
        lines.push(text.line(2, &rule_line(rule)));
    }
    text.line(1, "}");
}

/// A base chain's line: `type filter hook input priority filter; policy
/// drop;`.
fn base_line(base: Base) -> String {
    let kind = match base.kind {
        ChainKind::Filter => "filter",
        ChainKind::Nat => "nat",
        ChainKind::Route => "route",
    };
    let hook = match base.hook {
        Hook::Prerouting => "prerouting",
        Hook::Input => "input",
        Hook::Forward => "forward",
        Hook::Output => "output",
        Hook::Postrouting => "postrouting",
    };
    let policy = match base.policy {
        Policy::Accept => "accept",
        Policy::Drop => "drop",
    };
    format!(
        "type {kind} hook {hook} priority {}; policy {policy};",
        priority(base.priority, base.hook)
    )
}

/// A priority by nftables' name for it at `hook` in the `inet` family,
/// where it has one, else its number.
fn priority(priority: i32, hook: Hook) -> String {
    let named = match (priority, hook) {
        (-300, _) => Some("raw"),
        (-150, _) => Some("mangle"),
        (-100, Hook::Prerouting) => Some("dstnat"),
        (0, _) => Some("filter"),
        (50, _) => Some("security"),
        (100, Hook::Postrouting) => Some("srcnat"),
        _ => None,
    };
    named.map_or_else(|| priority.to_string(), str::to_owned)
}

/// A rule's line: its terms, then its comment after a tab.
fn rule_line(rule: &Rule) -> String {
    let mut line = terms(&rule.terms);
    if let Some(comment) = &rule.comment {
        let _ = write!(line, "\t# {comment}");
    }
    line
}

/// `terms` in nftables' language, one after the other.
#[must_use]
pub fn terms(terms: &[Term]) -> String {
    let said: Vec<String> = terms.iter().map(term).collect();
    said.join(" ")
}

fn term(term: &Term) -> String {
    match term {
        Term::Match(test) => matched(test),
        Term::Statement(statement) => done(statement),
        Term::Verdict(Verdict::Accept) => "accept".to_owned(),
        Term::Verdict(Verdict::Drop) => "drop".to_owned(),
        Term::Verdict(Verdict::Synproxy(synproxy)) => proxied(*synproxy),
        Term::Verdict(Verdict::Reset) => "reject with tcp reset".to_owned(),
        Term::Verdict(Verdict::Redirect) => "redirect".to_owned(),
    }
}

fn proxied(synproxy: Synproxy) -> String {
    let mut said = format!(
        "synproxy mss {} wscale {}",
        synproxy.mss, synproxy.window_scale
    );
    if synproxy.timestamp {
        said.push_str(" timestamp");
    }
    if synproxy.selective {
        said.push_str(" sack-perm");
    }
    said
}

/// A concatenation of `fields` compared with `tuples`: `a . b { x . y }`.
fn concatenation(fields: &[Field], negated: bool, tuples: &[Vec<Values>]) -> String {
    let words: Vec<&str> = fields.iter().map(|field| field.word()).collect();
    let tuples: Vec<String> = tuples
        .iter()
        .map(|tuple| {
            let values: Vec<String> = fields
                .iter()
                .zip(tuple)
                .map(|(field, values)| each(*field, values).join(", "))
                .collect();
            values.join(" . ")
        })
        .collect();
    format!(
        "{}{} {{ {} }}",
        words.join(" . "),
        unequal(negated),
        tuples.join(", ")
    )
}

/// A test of TCP's flags: `tcp flags syn` where one flag is asked alone,
/// `tcp flags & (<mask>) == <value>` otherwise.
fn flags(mask: u8, value: u8, negated: bool) -> String {
    if negated && value == 0 && mask.is_power_of_two() {
        format!("tcp flags {}", tcp_flags(mask))
    } else {
        format!(
            "tcp flags & ({}) {} {}",
            tcp_flags(mask),
            if negated { "!=" } else { "==" },
            tcp_flags(value)
        )
    }
}

/// What an update's element is metered by, with its space before it:
/// nothing where it is metered by nothing.
fn metered(meter: Option<&Meter>) -> String {
    match meter {
        Some(Meter::Rate(limit)) => format!(" limit rate {}", rate(*limit)),
        Some(Meter::CountOver(count)) => format!(" ct count over {count}"),
        None => String::new(),
    }
}

fn matched(test: &Match) -> String {
    match test {
        Match::Field {
            field,
            negated,
            values,
        } => format!(
            "{}{} {}",
            field.word(),
            unequal(*negated),
            braced(each(*field, values))
        ),
        Match::Concatenation {
            fields,
            negated,
            tuples,
        } => concatenation(fields, *negated, tuples),
        Match::Member {
            field,
            port,
            negated,
            set,
        } => format!(
            "{}{}{} @{set}",
            field.word(),
            joined(*port),
            unequal(*negated)
        ),
        Match::Flags {
            mask,
            value,
            negated,
        } => flags(*mask, *value, *negated),
        Match::Fragment => "ip frag-off & 0x3fff != 0".to_owned(),
        Match::Ipv6Fragment => "exthdr frag exists".to_owned(),
        Match::Destination {
            per_interface,
            negated,
            kinds,
        } => format!(
            "fib daddr{} type{} {}",
            if *per_interface { " . iif" } else { "" },
            unequal(*negated),
            address_kinds(kinds)
        ),
        Match::Source { negated, kinds } => format!(
            "fib saddr type{} {}",
            unequal(*negated),
            address_kinds(kinds)
        ),
        Match::ReversePathMissing { strict: true } => {
            "fib saddr . mark . iif oif missing".to_owned()
        }
        Match::ReversePathMissing { strict: false } => "fib saddr oif missing".to_owned(),
        Match::Update {
            renews,
            set,
            key,
            port,
            prefix,
            meter,
            counted,
        } => {
            let mut inside = key.word().to_owned();
            if let Some(prefix) = prefix {
                let _ = write!(inside, " and {}", mask(*key, *prefix));
            }
            inside.push_str(&joined(*port));
            inside.push_str(&metered(meter.as_ref()));
            if *counted {
                inside.push_str(" counter");
            }
            format!(
                "{} @{set} {{ {inside} }}",
                if *renews { "update" } else { "add" }
            )
        }
        Match::Limit(limit) => format!("limit rate {}", rate(*limit)),
        Match::NamedLimit(name) => format!("limit name \"{name}\""),
        Match::Carried {
            offset,
            length,
            value,
        } => format!("@th,{offset},{length} {value:#x}"),
        Match::ConnectionMark { mask, value } => {
            format!("ct mark & {mask:#010x} == {value:#010x}")
        }
        Match::Expiration {
            comparison,
            milliseconds,
        } => format!(
            "ct expiration {}{}",
            compared(*comparison),
            time(*milliseconds)
        ),
    }
}

fn done(statement: &Statement) -> String {
    match statement {
        Statement::Counter(None) => "counter".to_owned(),
        Statement::Counter(Some(name)) => format!("counter name \"{name}\""),
        Statement::Log { prefix, level } => {
            format!("log prefix \"{prefix}\" level {}", level.word())
        }
        Statement::Notrack => "notrack".to_owned(),
        Statement::Mark(mark) => format!("meta mark set {mark}"),
        Statement::MarkByInterface(map) => {
            let pairs: Vec<String> = map
                .iter()
                .map(|(name, mark)| format!("\"{name}\" : {mark}"))
                .collect();
            format!("meta mark set iifname map {{ {} }}", pairs.join(", "))
        }
        Statement::Timeout(name) => format!("ct timeout set \"{name}\""),
        Statement::ClampSegment => "tcp option maxseg size set rt mtu".to_owned(),
        Statement::Masquerade => "masquerade".to_owned(),
        Statement::Window(window) => format!("tcp window set {window}"),
        Statement::ConnectionMark(bits) => format!("ct mark set ct mark | {bits:#010x}"),
    }
}

/// A comparison as nftables prints it, with the space after it: nothing
/// for `==`.
fn compared(comparison: Comparison) -> &'static str {
    match comparison {
        Comparison::Equal => "",
        Comparison::NotEqual => "!= ",
        Comparison::Less => "< ",
        Comparison::LessOrEqual => "<= ",
        Comparison::Greater => "> ",
        Comparison::GreaterOrEqual => ">= ",
    }
}

/// ` !=` where `negated`.
fn unequal(negated: bool) -> &'static str {
    if negated { " !=" } else { "" }
}

/// One value as it is, several in braces.
fn braced(values: Vec<String>) -> String {
    if values.len() == 1 {
        values.into_iter().collect()
    } else {
        format!("{{ {} }}", values.join(", "))
    }
}

/// A rate after `rate`: `over 30/minute burst 5 packets`, `over 2
/// mbytes/second`.
fn rate(rate: Rate) -> String {
    let over = if rate.over { "over " } else { "" };
    let mut said = match rate.unit {
        Unit::Packets => format!("{over}{}/{}", rate.count, rate.per.word()),
        Unit::Bytes => {
            let (count, unit) = bytes(rate.count);
            format!("{over}{count} {unit}/{}", rate.per.word())
        }
    };
    if let Some(burst) = rate.burst {
        let _ = match rate.unit {
            Unit::Packets => write!(said, " burst {burst} packets"),
            Unit::Bytes => {
                let (count, unit) = bytes(burst.into());
                write!(said, " burst {count} {unit}")
            }
        };
    }
    said
}

/// `count` bytes in the largest unit nftables reads that holds it whole.
fn bytes(count: u64) -> (u64, &'static str) {
    const KILO: u64 = 1_024;
    if count > 0 && count.is_multiple_of(KILO * KILO) {
        (count / (KILO * KILO), "mbytes")
    } else if count > 0 && count.is_multiple_of(KILO) {
        (count / KILO, "kbytes")
    } else {
        (count, "bytes")
    }
}

/// The kinds of address `fib ... type` compares with, one or a set.
fn address_kinds(kinds: &[AddressKind]) -> String {
    braced(kinds.iter().map(|kind| kind.word().to_owned()).collect())
}

/// TCP flags joined by `|`, `0x0` for none.
fn tcp_flags(flags: u8) -> String {
    const NAMES: [&str; 6] = ["fin", "syn", "rst", "psh", "ack", "urg"];
    let named: Vec<&str> = NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| flags & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    if named.is_empty() {
        "0x0".to_owned()
    } else {
        named.join("|")
    }
}

/// The mask of the leading `prefix` bits of `key`'s value, as nftables
/// writes one after `and`.
fn mask(key: Field, prefix: u8) -> String {
    if matches!(key, Field::Ipv6Source | Field::Ipv6Destination) {
        // A prefix wider than the address, which no value the module builds
        // holds, shown as the whole address's rather than taken apart.
        let mask = 128_u32
            .checked_sub(u32::from(prefix))
            .map_or(u128::MAX, |shift| u128::MAX.checked_shl(shift).unwrap_or(0));
        Ipv6Addr::from(mask).to_string()
    } else {
        let mask = 32_u32
            .checked_sub(u32::from(prefix))
            .map_or(u32::MAX, |shift| u32::MAX.checked_shl(shift).unwrap_or(0));
        Ipv4Addr::from(mask).to_string()
    }
}

/// Each of `values` of `field` in nftables' language.
fn each(field: Field, values: &Values) -> Vec<String> {
    match values {
        Values::Names(names) => names.iter().map(|name| format!("\"{name}\"")).collect(),
        Values::Intervals(intervals) => intervals
            .iter()
            .map(|interval| value(field, *interval))
            .collect(),
    }
}

/// One interval of `field`'s numbers in nftables' language.
fn value(field: Field, interval: Interval) -> String {
    let Interval { first, last } = interval;
    match field {
        Field::Ipv4Source | Field::Ipv4Destination => {
            let address = |number: u128| {
                Ipv4Addr::from(u32::try_from(number).unwrap_or(u32::MAX)).to_string()
            };
            prefixed(first, last, 32, address)
        }
        Field::Ipv6Source | Field::Ipv6Destination => prefixed(first, last, 128, |number| {
            Ipv6Addr::from(number).to_string()
        }),
        Field::Family => match first {
            families::IPV4 => "ipv4".to_owned(),
            families::IPV6 => "ipv6".to_owned(),
            other => other.to_string(),
        },
        Field::Protocol => match first {
            protocols::ICMP => "icmp".to_owned(),
            protocols::TCP => "tcp".to_owned(),
            protocols::UDP => "udp".to_owned(),
            protocols::ICMPV6 => "icmpv6".to_owned(),
            other => other.to_string(),
        },
        Field::IcmpType => named(first, icmp::V4),
        Field::Icmpv6Type => named(first, icmp::V6),
        Field::ConnectionState => match first {
            states::INVALID => "invalid".to_owned(),
            states::ESTABLISHED => "established".to_owned(),
            states::RELATED => "related".to_owned(),
            states::NEW => "new".to_owned(),
            states::UNTRACKED => "untracked".to_owned(),
            other => other.to_string(),
        },
        Field::ConnectionDirection => {
            if first == 0 {
                "original".to_owned()
            } else {
                "reply".to_owned()
            }
        }
        _ => {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        }
    }
}

/// An address's interval as the address, the prefix it is, or the range.
fn prefixed(first: u128, last: u128, width: u32, address: impl Fn(u128) -> String) -> String {
    if first == last {
        return address(first);
    }
    // An interval backwards or wider than the field, which no value the
    // module builds holds but a file may, is shown as the range it says.
    let range = || format!("{}-{}", address(first), address(last));
    let Some(span) = last.checked_sub(first) else {
        return range();
    };
    let aligned = span.checked_add(1).is_some_and(u128::is_power_of_two) && first & span == 0;
    let whole = first == 0 && last == u128::MAX >> (128 - width);
    if aligned || whole {
        let bits = 128 - span.leading_zeros();
        if let Some(prefix) = width.checked_sub(bits) {
            return format!("{}/{prefix}", address(first));
        }
    }
    range()
}

/// A number by the first name `names` give it, else the number.
fn named(number: u128, names: &[(&str, u128)]) -> String {
    names
        .iter()
        .find(|(_, known)| *known == number)
        .map_or_else(|| number.to_string(), |(name, _)| (*name).to_owned())
}

/// ` . <port>` where a port is joined to a set's key.
fn joined(port: Option<Field>) -> String {
    port.map_or_else(String::new, |port| format!(" . {}", port.word()))
}

/// `milliseconds` as [`duration`] says it where they are whole seconds,
/// else `1500ms`.
#[must_use]
pub fn milliseconds(milliseconds: u32) -> String {
    if milliseconds % 1_000 == 0 {
        duration(milliseconds / 1_000)
    } else {
        format!("{milliseconds}ms")
    }
}

/// A time of `milliseconds`, as [`milliseconds`] says one: `2m`, `1500ms`.
fn time(milliseconds: u64) -> String {
    match u32::try_from(milliseconds / 1_000) {
        Ok(seconds) if milliseconds.is_multiple_of(1_000) => duration(seconds),
        _ => format!("{milliseconds}ms"),
    }
}

/// `seconds` in the largest unit nftables reads that holds it whole: `5d`,
/// `12h`, `10m`, `6s`.
#[must_use]
pub fn duration(seconds: u32) -> String {
    [(86_400, 'd'), (3_600, 'h'), (60, 'm')]
        .into_iter()
        .find(|(unit, _)| seconds >= *unit && seconds.is_multiple_of(*unit))
        .map_or_else(
            || format!("{seconds}s"),
            |(unit, letter)| format!("{}{letter}", seconds / unit),
        )
}

#[cfg(test)]
mod tests {
    use super::{
        Field, Hook, Interval, Rate, Unit, bytes, duration, mask, milliseconds, prefixed, priority,
        protocols, rate, value,
    };
    use crate::rules::Per;

    #[test]
    fn a_duration_is_said_in_the_largest_unit_that_holds_it_whole() {
        assert_eq!(duration(432_000), "5d");
        assert_eq!(duration(7_200), "2h");
        assert_eq!(duration(600), "10m");
        assert_eq!(duration(90), "90s");
        assert_eq!(duration(0), "0s");
        assert_eq!(milliseconds(1_500), "1500ms");
        assert_eq!(milliseconds(432_000_000), "5d");
    }

    #[test]
    fn an_interval_of_addresses_is_said_as_its_prefix_where_it_is_one() {
        let address = |number: u128| number.to_string();
        assert_eq!(prefixed(8, 15, 32, address), "8/29");
        assert_eq!(prefixed(8, 8, 32, address), "8");
        assert_eq!(prefixed(8, 16, 32, address), "8-16");
        assert_eq!(prefixed(0, u128::from(u32::MAX), 32, address), "0/0");
        assert_eq!(prefixed(0, u128::MAX, 128, address), "0/0");
        // Backwards, and a prefix wider than the field: each the range it
        // says.
        assert_eq!(prefixed(2, 1, 32, address), "2-1");
        assert_eq!(prefixed(0, (1 << 33) - 1, 32, address), "0-8589934591");
    }

    #[test]
    fn a_mask_is_said_as_the_address_of_its_leading_bits() {
        assert_eq!(mask(Field::Ipv4Source, 24), "255.255.255.0");
        assert_eq!(mask(Field::Ipv4Destination, 0), "0.0.0.0");
        assert_eq!(mask(Field::Ipv4Source, 40), "255.255.255.255");
        assert_eq!(mask(Field::Ipv6Source, 64), "ffff:ffff:ffff:ffff::");
    }

    #[test]
    fn a_priority_is_said_by_its_name_at_the_hook_that_has_one() {
        assert_eq!(priority(-100, Hook::Prerouting), "dstnat");
        assert_eq!(priority(-100, Hook::Input), "-100");
        assert_eq!(priority(50, Hook::Forward), "security");
        assert_eq!(priority(100, Hook::Postrouting), "srcnat");
    }

    #[test]
    fn a_rate_of_bytes_is_said_in_the_largest_unit_that_holds_it_whole() {
        assert_eq!(bytes(5), (5, "bytes"));
        assert_eq!(bytes(0), (0, "bytes"));
        assert_eq!(bytes(2_048), (2, "kbytes"));
        assert_eq!(bytes(3_145_728), (3, "mbytes"));
        let said = rate(Rate {
            over: true,
            count: 1_024,
            unit: Unit::Bytes,
            per: Per::Second,
            burst: Some(2_048),
        });
        assert_eq!(said, "over 1 kbytes/second burst 2 kbytes");
    }

    #[test]
    fn a_number_no_name_is_given_to_is_said_as_the_number() {
        let one = |field, number| value(field, Interval::of(number));
        assert_eq!(one(Field::Family, 7), "7");
        assert_eq!(one(Field::Protocol, protocols::ICMP), "icmp");
        assert_eq!(one(Field::Protocol, 47), "47");
        assert_eq!(one(Field::ConnectionState, 99), "99");
        assert_eq!(one(Field::ConnectionDirection, 0), "original");
        assert_eq!(one(Field::ConnectionDirection, 1), "reply");
    }
}
