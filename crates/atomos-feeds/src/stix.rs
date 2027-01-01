// SPDX-License-Identifier: Apache-2.0

//! The reader of an organisation's TAXII 2.1 collection (roadmap M5.175):
//! one page of it as its server answers `objects/`, a TAXII 2.1 envelope
//! (OASIS TAXII 2.1, section 3.7) of STIX 2.1 objects (OASIS STIX 2.1),
//! of which the indicators are taken whose pattern names one observable a
//! resolver or a firewall can refuse.
//!
//! An indicator is taken where it is a STIX 2.1 indicator
//! (`spec_version` `2.1`) of the STIX pattern language (`pattern_type`
//! `stix`), not revoked, valid at the moment it is read -- `valid_from`
//! reached and `valid_until` not, STIX 2.1 section 4.7 -- and its pattern
//! is a single equality comparison of one of four objects' `value`: an
//! IPv4 address or network (`ipv4-addr`), an IPv6 address (`ipv6-addr`), a
//! domain name (`domain-name`) or a URL (`url`), whose host is what a
//! resolver and a firewall refuse. Its grammar is OASIS's `STIXPattern.g4`
//! narrowed to that one form: `[`, the object's path, `=` or `==`, a string
//! literal with `\'` and `\\` its only escapes, `]`, white space between.
//!
//! Every other indicator is passed over whole, never half read -- a pattern
//! of two comparisons is no list of two -- and counted with the reason and
//! named by its id ([`PassedOver`]), so that the organisation can see what
//! of its collection a machine does not enforce. An object of another type
//! than an indicator is passed over the same way. What is no envelope at
//! all -- no JSON, no object, `objects` not a list -- refuses the page, and
//! with it the version ([`Error`]).
//!
//! Strict on what it uses, open to the rest: a property it does not read,
//! an extension, a custom property passes. The page's size is bounded where
//! it is fetched ([`crate::collection::HEAVIEST_PAGE`]), its nesting by the
//! JSON reader's own depth limit, and a pattern's parentheses to eight
//! deep.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use crate::addresses;
use crate::name::{self, Name};
use crate::networks::Network;

/// What one page of a collection holds: the indicators taken, those passed
/// over, and whether the server has more.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    /// The indicators taken, in the order the page lists them.
    pub taken: Vec<Indicator>,
    /// The objects passed over, each with why.
    pub passed_over: Vec<PassedOver>,
    /// Whether the server has more of the collection to send (`more`).
    pub more: bool,
    /// What the next page is asked with (`next`), where the server named it.
    pub next: Option<String>,
}

/// An indicator taken: its id, what it names, and until when it is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indicator {
    /// Its STIX identifier, `indicator--<UUID>`.
    pub id: String,
    /// What it names.
    pub observable: Observable,
    /// Until when it is valid, in seconds since 1970: none where it names no
    /// end (`valid_until` omitted).
    pub until: Option<u64>,
}

/// What an indicator names, as a resolver and a firewall refuse it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Observable {
    /// A name: a domain, or the host of a URL.
    Name(Name),
    /// An address: of `ipv4-addr` or `ipv6-addr`, or a URL's host.
    Address(IpAddr),
    /// An IPv4 network, an `ipv4-addr` in CIDR notation.
    Network(Network),
}

/// An object passed over, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassedOver {
    /// Its id, as the object says it: empty where it says none.
    pub id: String,
    /// Why it was passed over.
    pub why: Why,
}

/// Why an object of a page is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// It is no indicator: a relationship, a malware, a report.
    NoIndicator,
    /// An indicator of another version of STIX than 2.1.
    OtherVersion,
    /// An indicator of another pattern language: Snort, YARA, Sigma.
    OtherLanguage,
    /// An indicator whose pattern is no single equality comparison of an
    /// address, a domain name or a URL: two comparisons, another operator,
    /// another object, a qualifier.
    Pattern,
    /// An indicator whose value is no address, network, name or URL a feed
    /// may list: a network of somebody's own, a top-level domain, a URL
    /// without a host, or with a path or a query, of which a resolver could
    /// refuse only the whole host.
    Value,
    /// An indicator of a network wider than one indicator may refuse: an
    /// IPv4 network wider than a `/12` ([`WIDEST`]), an IPv6 network.
    Wide,
    /// An indicator revoked by its creator.
    Revoked,
    /// An indicator not valid yet: its `valid_from` is to come.
    NotYetValid,
    /// An indicator valid no more: its `valid_until` is past.
    Expired,
    /// An object without the properties STIX 2.1 requires of it, or with
    /// one of another type.
    Malformed,
}

impl Why {
    /// Every reason, in the order a run says them.
    pub const ALL: [Self; 10] = [
        Self::NoIndicator,
        Self::OtherVersion,
        Self::OtherLanguage,
        Self::Pattern,
        Self::Value,
        Self::Wide,
        Self::Revoked,
        Self::NotYetValid,
        Self::Expired,
        Self::Malformed,
    ];
}

impl fmt::Display for Why {
    /// The reason as a run's line says it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoIndicator => "no indicator",
            Self::OtherVersion => "not of STIX 2.1",
            Self::OtherLanguage => "a pattern of another language than STIX's",
            Self::Pattern => {
                "a pattern that is no single equality comparison of an address, a domain name \
                 or a URL"
            }
            Self::Value => {
                "a value that is no address the internet routes, no name a feed may list and no \
                 URL of such a host alone"
            }
            Self::Wide => {
                "a network wider than one indicator may refuse: an IPv4 network wider than a /12, \
                 an IPv6 network"
            }
            Self::Revoked => "revoked",
            Self::NotYetValid => "not valid yet",
            Self::Expired => "valid no more",
            Self::Malformed => "without what STIX 2.1 requires of it",
        })
    }
}

atomos_error::error! {
    /// Why a page is no TAXII 2.1 envelope.
    #[error("what was fetched is no TAXII 2.1 envelope: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// What the JSON reader said.
        pub why: String,
    }
}

/// The shortest prefix of an IPv4 network an indicator may name: a `/12`,
/// 2^20 addresses -- the reach a collection is reckoned at
/// ([`crate::feed::Feed::usual_reach`]). A wider one is passed over
/// ([`Why::Wide`]): with it, a version would reach past what the
/// collection's own checks let through, and every version of the
/// collection would be refused for one indicator.
pub const WIDEST: u8 = 12;

/// The longest `next` a page may name: TAXII leaves its form to the server,
/// and a server's is an offset or a token, far shorter.
pub const LONGEST_NEXT: usize = 512;

/// The page `text` says, its indicators judged valid or not at `now`, in
/// seconds since 1970.
///
/// # Errors
///
/// [`Error`] where it is no TAXII 2.1 envelope, or names a `next` that is
/// no printable text of at most [`LONGEST_NEXT`] characters.
pub fn read(text: &str, now: u64) -> Result<Page, Error> {
    use atomos_json::Value;
    let refused = |why: &str| Error {
        why: why.to_owned(),
    };
    let envelope: atomos_json::Map<String, Value> =
        atomos_json::from_str(text).map_err(|error| Error {
            why: atomos_error::said(&error),
        })?;
    let more = match envelope.get("more") {
        None => false,
        Some(Value::Bool(more)) => *more,
        Some(_) => return Err(refused("its `more` is no boolean")),
    };
    let next = match envelope.get("next") {
        None => None,
        Some(Value::String(next))
            if !next.is_empty()
                && next.len() <= LONGEST_NEXT
                && next.bytes().all(|byte| (b' '..=b'~').contains(&byte)) =>
        {
            Some(next.clone())
        }
        Some(_) => {
            return Err(Error {
                why: format!("its `next` is no printable text of 1 to {LONGEST_NEXT} characters"),
            });
        }
    };
    let objects: &[Value] = match envelope.get("objects") {
        None => &[],
        Some(Value::Array(objects)) => objects,
        Some(_) => return Err(refused("its `objects` is no list")),
    };
    let mut page = Page {
        more,
        next,
        ..Page::default()
    };
    for object in objects {
        match indicator(object, now) {
            Ok(taken) => page.taken.push(taken),
            Err(why) => page.passed_over.push(PassedOver {
                id: object
                    .get("id")
                    .and_then(atomos_json::Value::as_str)
                    .filter(|id| id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic()))
                    .unwrap_or_default()
                    .to_owned(),
                why,
            }),
        }
    }
    Ok(page)
}

/// `object` as an indicator taken at `now`, or why it is not.
fn indicator(object: &atomos_json::Value, now: u64) -> Result<Indicator, Why> {
    let text = |name: &str| object.get(name).and_then(atomos_json::Value::as_str);
    match text("type") {
        Some("indicator") => {}
        Some(_) => return Err(Why::NoIndicator),
        None => return Err(Why::Malformed),
    }
    let id = text("id")
        .filter(|id| identifier(id))
        .ok_or(Why::Malformed)?;
    if text("spec_version") != Some("2.1") {
        return Err(Why::OtherVersion);
    }
    let (Some(pattern_type), Some(pattern), Some(from)) =
        (text("pattern_type"), text("pattern"), text("valid_from"))
    else {
        return Err(Why::Malformed);
    };
    let from = timestamp(from).ok_or(Why::Malformed)?;
    let until = match object.get("valid_until") {
        None => None,
        Some(until) => Some(until.as_str().and_then(timestamp).ok_or(Why::Malformed)?),
    };
    let revoked = match object.get("revoked") {
        None => false,
        Some(revoked) => revoked.as_bool().ok_or(Why::Malformed)?,
    };
    if pattern_type != "stix" {
        return Err(Why::OtherLanguage);
    }
    if revoked {
        return Err(Why::Revoked);
    }
    if now < from {
        return Err(Why::NotYetValid);
    }
    if until.is_some_and(|until| now >= until) {
        return Err(Why::Expired);
    }
    let (object_type, value) = compared(pattern).ok_or(Why::Pattern)?;
    Ok(Indicator {
        id: id.to_owned(),
        observable: observable(object_type, &value)?,
        until,
    })
}

/// Whether `id` is an indicator's identifier: `indicator--` and an RFC
/// 9562 UUID in lower case, as STIX 2.1 section 2.9 writes one.
fn identifier(id: &str) -> bool {
    id.strip_prefix("indicator--").is_some_and(|uuid| {
        uuid.len() == 36
            && uuid.bytes().enumerate().all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            })
    })
}

/// The objects whose `value` a pattern may compare.
const COMPARED: [&str; 4] = ["ipv4-addr", "ipv6-addr", "domain-name", "url"];

/// How deep parentheses may nest around an observation or a comparison: a
/// pattern a person or a tool writes uses one or two; a page that nests
/// further is hostile, and is not followed down.
const DEEPEST: usize = 8;

/// The object and the value `pattern` compares, where it is one equality
/// comparison of the `value` of one of the four objects -- `ipv4-addr`,
/// `ipv6-addr`, `domain-name`, `url` -- and nothing else: the
/// grammar of `STIXPattern.g4` narrowed to that form -- the observation in
/// brackets, the comparison in them, either in parentheses at will, white
/// space between any two tokens, the path's `value` an identifier or a
/// string literal.
#[must_use]
pub fn compared(pattern: &str) -> Option<(&'static str, String)> {
    let (object_type, value, rest) = observation(pattern, 0)?;
    blank(rest).is_empty().then_some((object_type, value))
}

/// The observation at the start of `text`, `depth` parentheses down: the
/// object and the value it compares, and what follows it.
fn observation(text: &str, depth: usize) -> Option<(&'static str, String, &str)> {
    let text = blank(text);
    if let Some(inner) = text.strip_prefix('(') {
        if depth == DEEPEST {
            return None;
        }
        let (object_type, value, rest) = observation(inner, depth + 1)?;
        return Some((object_type, value, blank(rest).strip_prefix(')')?));
    }
    let (object_type, value, rest) = comparison(text.strip_prefix('[')?, 0)?;
    Some((object_type, value, blank(rest).strip_prefix(']')?))
}

/// The comparison at the start of `text`, `depth` parentheses down: the
/// object and the value it compares, and what follows it.
fn comparison(text: &str, depth: usize) -> Option<(&'static str, String, &str)> {
    let text = blank(text);
    if let Some(inner) = text.strip_prefix('(') {
        if depth == DEEPEST {
            return None;
        }
        let (object_type, value, rest) = comparison(inner, depth + 1)?;
        return Some((object_type, value, blank(rest).strip_prefix(')')?));
    }
    let (object_type, rest) = COMPARED
        .into_iter()
        .find_map(|object_type| Some((object_type, text.strip_prefix(object_type)?)))?;
    let rest = blank(blank(rest).strip_prefix(':')?);
    let rest = match rest.strip_prefix("value") {
        // `value` is the whole of the path: a property is named by an
        // identifier, which goes on past it.
        Some(after)
            if !after.starts_with(|character: char| {
                character.is_ascii_alphanumeric() || character == '_' || character == '-'
            }) =>
        {
            after
        }
        Some(_) => return None,
        None => match literal(rest)? {
            (path, after) if path == "value" => after,
            _ => return None,
        },
    };
    let rest = blank(rest);
    let rest = rest.strip_prefix("==").or_else(|| rest.strip_prefix('='))?;
    let (value, rest) = literal(blank(rest))?;
    Some((object_type, value, rest))
}

/// The string literal at the start of `text` -- in single quotes, `\'` and
/// `\\` its only escapes -- and what follows it.
fn literal(text: &str) -> Option<(String, &str)> {
    let rest = text.strip_prefix('\'')?;
    let mut value = String::new();
    let mut characters = rest.char_indices();
    let end = loop {
        match characters.next()? {
            (index, '\'') => break index,
            (_, '\\') => match characters.next()? {
                (_, escaped @ ('\'' | '\\')) => value.push(escaped),
                _ => return None,
            },
            (_, character) => value.push(character),
        }
    };
    Some((value, &rest[end + 1..]))
}

/// `text` with the white space STIX's grammar skips taken off its front.
fn blank(text: &str) -> &str {
    text.trim_start_matches(|character: char| {
        matches!(
            character,
            ' ' | '\t'
                | '\r'
                | '\n'
                | '\u{b}'
                | '\u{c}'
                | '\u{85}'
                | '\u{a0}'
                | '\u{1680}'
                | '\u{2000}'
                ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
    })
}

/// What `value` of an object of `object_type` names, where a feed may list
/// it, or why it may not.
fn observable(object_type: &str, value: &str) -> Result<Observable, Why> {
    match object_type {
        "ipv4-addr" => ipv4(value),
        "ipv6-addr" => {
            // A single address, with or without its whole length.
            let (address, length) = value.split_once('/').unwrap_or((value, "128"));
            let address: std::net::Ipv6Addr = address.parse().map_err(|_| Why::Value)?;
            match length.parse::<u8>() {
                Ok(128) if !length.starts_with('+') => {
                    routed(IpAddr::V6(address)).ok_or(Why::Value)
                }
                Ok(0..128) if !length.starts_with('+') => Err(Why::Wide),
                _ => Err(Why::Value),
            }
        }
        "domain-name" => name::read(value)
            .map(Observable::Name)
            .map_err(|_| Why::Value),
        _ => host(value).ok_or(Why::Value),
    }
}

/// An `ipv4-addr`'s value: an address, or a network in CIDR notation
/// (STIX 2.1 section 6.4.1) of the internet's, no wider than [`WIDEST`].
fn ipv4(value: &str) -> Result<Observable, Why> {
    let Some((address, length)) = value.split_once('/') else {
        return value
            .parse()
            .ok()
            .and_then(|address| routed(IpAddr::V4(address)))
            .ok_or(Why::Value);
    };
    let address: Ipv4Addr = address.parse().map_err(|_| Why::Value)?;
    let length: u8 = length
        .parse()
        .ok()
        .filter(|length| *length <= 32 && !value.contains('+'))
        .ok_or(Why::Value)?;
    if length == 32 {
        return routed(IpAddr::V4(address)).ok_or(Why::Value);
    }
    let network = Network::new(address, length).ok_or(Why::Value)?;
    if network.unrouted() {
        return Err(Why::Value);
    }
    if length < WIDEST {
        return Err(Why::Wide);
    }
    Ok(Observable::Network(network))
}

/// `address`, where the internet routes it.
fn routed(address: IpAddr) -> Option<Observable> {
    addresses::routed(address).then_some(Observable::Address(address))
}

/// The host of the URL `value` (RFC 3986): its authority's, without the
/// user's part and the port -- a name, an IPv4 address or an IPv6 address
/// in brackets -- where a feed may list it, and where the URL names the
/// host alone: no path beyond `/`, no query. A resolver and a firewall
/// refuse a host whole; a URL of one page of a shared host -- a repository
/// of a code forge's, a file of a cloud drive's -- would refuse every other
/// page of it with the one, and is passed over (the coordinator's ruling on
/// the review of 2026-12-23).
///
/// Read here, not by atomos-uri's one reader of URI references: an
/// indicator is a hostile URL, and its host is the one a browser would
/// reach -- read as the WHATWG URL standard reads it, a backslash ending
/// the authority as a slash does -- where atomos-uri reads RFC 3986
/// strictly and refuses the backslash; decision 0366 refused the WHATWG
/// reading for atomos-uri.
fn host(value: &str) -> Option<Observable> {
    let (scheme, rest) = value.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    // A backslash ends the authority as a slash does: browsers read it so
    // (the WHATWG URL standard, for the special schemes), and a host taken
    // from past it would be one the URL never reached.
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    // The rest up to a fragment, which no server is sent: nothing, or `/`.
    let path = rest[authority.len()..]
        .split('#')
        .next()
        .unwrap_or_default();
    if !matches!(path, "" | "/") {
        return None;
    }
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after)| after);
    if let Some(bracketed) = host_and_port.strip_prefix('[') {
        let (address, _) = bracketed.split_once(']')?;
        return routed(IpAddr::V6(address.parse().ok()?));
    }
    let host = host_and_port
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(host_and_port, |(host, _)| host);
    match host.parse::<Ipv4Addr>() {
        Ok(address) => routed(IpAddr::V4(address)),
        Err(_) => name::read(host).ok().map(Observable::Name),
    }
}

/// A STIX 2.1 timestamp (section 3.2) in seconds since 1970: RFC 3339 in
/// UTC, `YYYY-MM-DDTHH:MM:SS`, a fraction of a second at will, and `Z`.
#[must_use]
pub fn timestamp(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<u64> {
        let part = bytes.get(range)?;
        part.iter().all(u8::is_ascii_digit).then(|| {
            part.iter()
                .fold(0, |sum, digit| sum * 10 + u64::from(digit - b'0'))
        })
    };
    if bytes.len() < 20
        || [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
            .iter()
            .any(|(index, byte)| bytes[*index] != *byte)
    {
        return None;
    }
    // Bytes, not characters: a character of several bytes may stand
    // anywhere in what a server sends.
    let fraction = bytes[19..].strip_suffix(b"Z")?;
    if !fraction.is_empty()
        && !fraction
            .strip_prefix(b".")
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let start = jiff::civil::DateTime::new(
        i16::try_from(digits(0..4)?).ok()?,
        i8::try_from(digits(5..7)?).ok()?,
        i8::try_from(digits(8..10)?).ok()?,
        i8::try_from(hour).ok()?,
        i8::try_from(minute).ok()?,
        0,
        0,
    )
    .ok()?;
    // The minute's first second counted by jiff's civil calendar (decision
    // 0107) -- civil, so that 9999-12-31 is a date -- and its seconds after
    // it, a leap second's `:60` the next minute's first; none before 1970.
    let since = start.duration_since(jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0));
    Some(u64::try_from(since.as_secs()).ok()? + second)
}

#[cfg(test)]
mod tests {
    use super::{Indicator, Observable, Page, Why, compared, read, timestamp};
    use crate::networks::Network;

    /// 2026-12-23T00:00:00Z.
    const NOW: u64 = 1_797_984_000;

    /// An indicator of STIX 2.1 with `pattern` and `extra` properties.
    fn indicator(id: &str, pattern: &str, extra: &str) -> String {
        format!(
            r#"{{"type": "indicator", "spec_version": "2.1", "id": "indicator--{id}",
                "created": "2016-04-06T20:03:48.000Z", "modified": "2016-04-06T20:03:48.000Z",
                "pattern": {pattern:?}, "pattern_type": "stix",
                "valid_from": "2016-01-01T00:00:00Z"{extra}}}"#
        )
    }

    /// An envelope of `objects`.
    fn envelope(objects: &[String], tail: &str) -> String {
        format!(r#"{{"objects": [{}]{tail}}}"#, objects.join(","))
    }

    const ID: &str = "8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f";

    #[test]
    fn a_single_equality_comparison_of_each_object_is_taken() {
        for (pattern, observable) in [
            (
                "[ipv4-addr:value = '219.76.208.163']",
                Observable::Address("219.76.208.163".parse().expect("an address")),
            ),
            (
                "[ipv4-addr:value = '58.246.0.0/15']",
                Observable::Network(
                    Network::new("58.246.0.0".parse().expect("an address"), 15).expect("a network"),
                ),
            ),
            (
                "[ipv4-addr:value = '219.76.208.163/32']",
                Observable::Address("219.76.208.163".parse().expect("an address")),
            ),
            (
                "[ipv6-addr:value == '2a00:1450:4001:80b::200e']",
                Observable::Address("2a00:1450:4001:80b::200e".parse().expect("an address")),
            ),
            (
                "[domain-name:value = 'Hugesoft.org.']",
                Observable::Name(crate::name::read("hugesoft.org").expect("a name")),
            ),
            (
                "[url:value = 'http://user@weile3322b.3322.org:8080/#c']",
                Observable::Name(crate::name::read("weile3322b.3322.org").expect("a name")),
            ),
            (
                "[url:value = 'https://[2a00:1450:4001:80b::200e]/']",
                Observable::Address("2a00:1450:4001:80b::200e".parse().expect("an address")),
            ),
            (
                "[url:value = 'http://60.2.148.167']",
                Observable::Address("60.2.148.167".parse().expect("an address")),
            ),
            // The widest network one indicator may name (boundary value).
            (
                "[ipv4-addr:value = '1.0.0.0/12']",
                Observable::Network(
                    Network::new("1.0.0.0".parse().expect("an address"), 12).expect("a network"),
                ),
            ),
        ] {
            let page =
                read(&envelope(&[indicator(ID, pattern, "")], ""), NOW).expect("an envelope");
            assert_eq!(
                page.taken,
                [Indicator {
                    id: format!("indicator--{ID}"),
                    observable,
                    until: None,
                }],
                "{pattern}"
            );
            assert!(page.passed_over.is_empty(), "{pattern}");
        }
    }

    /// OASIS's example of `file`, under `tests/fixtures/stix`.
    fn oasis(file: &str) -> String {
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/stix")
                .join(file),
        )
        .expect("an example of OASIS's")
    }

    #[test]
    fn oasis_s_threat_reports_give_their_single_comparisons_and_name_every_other() {
        // A bundle's properties beside `objects` are an envelope's unknown
        // ones, which pass: the report reads as one page of a collection.
        let apt1 = read(&oasis("apt1.json"), NOW).expect("an envelope");
        let network = |text: &str| {
            Observable::Network(Network::new(text.parse().expect("an address"), 15).expect("a /15"))
        };
        let name = |text: &str| Observable::Name(crate::name::read(text).expect("a name"));
        let taken: Vec<Observable> = apt1
            .taken
            .iter()
            .map(|taken| taken.observable.clone())
            .collect();
        assert_eq!(
            taken,
            [
                network("223.166.0.0"),
                network("58.246.0.0"),
                network("112.64.0.0"),
                network("139.226.0.0"),
                name("hugesoft.org"),
                name("arrowservice.net"),
                name("msnhome.org"),
            ]
        );
        let count = |page: &Page, why: Why| {
            page.passed_over
                .iter()
                .filter(|over| over.why == why)
                .count()
        };
        // Three MD5s and two certificates' AND: no single comparison of an
        // address, a name or a URL; the report's other 64 objects no
        // indicators.
        assert_eq!(count(&apt1, Why::Pattern), 5);
        assert_eq!(count(&apt1, Why::NoIndicator), 64);
        assert_eq!(apt1.passed_over.len(), 69);
        assert!(!apt1.more);
        let poison_ivy = read(&oasis("poisonivy.json"), NOW).expect("an envelope");
        let taken: Vec<Observable> = poison_ivy
            .taken
            .iter()
            .map(|taken| taken.observable.clone())
            .collect();
        assert_eq!(
            taken,
            [
                Observable::Address("219.76.208.163".parse().expect("an address")),
                name("send.have8000.com"),
                name("weile3322b.3322.org"),
                name("ngcc.8800.org"),
            ]
        );
        // Every other indicator compares two or more, or a file.
        assert_eq!(count(&poison_ivy, Why::Pattern), 21);
        // The command-and-control example names RFC 1918's 10.0.0.0: no
        // address of the internet's, never refused.
        let c2 = read(&oasis("indicator-for-c2-ip-address.json"), NOW).expect("an envelope");
        assert_eq!(c2.taken, []);
        assert_eq!(count(&c2, Why::Value), 1);
    }

    #[test]
    fn the_grammar_s_white_space_and_escapes_are_read_and_nothing_more() {
        assert_eq!(
            compared("\u{a0}[\t domain-name:value\u{3000}==\n'a\\'b.example' ]\r\n"),
            Some(("domain-name", "a'b.example".to_owned()))
        );
        assert_eq!(
            compared("[url:value = 'http://a.example/\\\\']"),
            Some(("url", "http://a.example/\\".to_owned()))
        );
        // White space between any two tokens, the path's component a
        // string literal, and parentheses around the observation or the
        // comparison: each STIXPattern.g4's.
        for pattern in [
            "[ipv4-addr : value = '1.1.1.1']",
            "[ipv4-addr:'value' = '1.1.1.1']",
            "([ipv4-addr:value = '1.1.1.1'])",
            "[(ipv4-addr:value = '1.1.1.1')]",
            "( ( [ ( ipv4-addr:value = '1.1.1.1' ) ] ) )",
        ] {
            assert_eq!(
                compared(pattern),
                Some(("ipv4-addr", "1.1.1.1".to_owned())),
                "{pattern}"
            );
        }
        // Eight parentheses deep is read, nine is not (boundary value).
        let nested = |depth: usize| {
            format!(
                "{}[ipv4-addr:value = '1.1.1.1']{}",
                "(".repeat(depth),
                ")".repeat(depth)
            )
        };
        assert!(compared(&nested(8)).is_some());
        assert_eq!(compared(&nested(9)), None);
        // The same inside the brackets, around the comparison.
        let inside = |depth: usize| {
            format!(
                "[{}ipv4-addr:value = '1.1.1.1'{}]",
                "(".repeat(depth),
                ")".repeat(depth)
            )
        };
        assert!(compared(&inside(8)).is_some());
        assert_eq!(compared(&inside(9)), None);
        assert_eq!(compared(&"(".repeat(100_000)), None);
        for pattern in [
            "[ipv4-addr:value != '1.1.1.1']",
            "[ipv4-addr:value = '1.1.1.1'] WITHIN 300 SECONDS",
            "[ipv4-addr:value = '1.1.1.1' OR ipv4-addr:value = '1.0.0.1']",
            "[ipv4-addr:value = '1.1.1.1'] AND [ipv4-addr:value = '1.0.0.1']",
            "[ipv4-addr:value ISSUBSET '1.1.1.0/24']",
            "[ipv4-addr:values = '1.1.1.1']",
            "[ipv4-addr:value_x = '1.1.1.1']",
            "[ipv4-addr:'values' = '1.1.1.1']",
            "[ipv4-addr:value-x = '1.1.1.1']",
            "[ipv4-addr:value:x = '1.1.1.1']",
            "([ipv4-addr:value = '1.1.1.1']",
            "[(ipv4-addr:value = '1.1.1.1']",
            "(([ipv4-addr:value = '1.1.1.1'])",
            "[email-addr:value = 'a@example.com']",
            "[file:hashes.'SHA-256' = 'ef53']",
            "[domain-name:value = 'a.example\\n']",
            "[domain-name:value = 'a.example]",
            "[domain-name:value = 'a.example'",
            "domain-name:value = 'a.example'",
            "[domain-name:value = \"a.example\"]",
            "",
        ] {
            assert_eq!(compared(pattern), None, "{pattern}");
        }
    }

    /// An object of each kind the reader passes over, with the reason it
    /// says: in the order the test of them reads them.
    fn passed_over_objects() -> Vec<(String, Why)> {
        let until = |moment: &str| format!(r#", "valid_until": "{moment}""#);
        vec![
            (
                r#"{"type": "relationship", "id": "relationship--1"}"#.to_owned(),
                Why::NoIndicator,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", "")
                    .replace(r#""spec_version": "2.1""#, r#""spec_version": "2.0""#),
                Why::OtherVersion,
            ),
            (
                indicator(ID, "alert tcp any any", "")
                    .replace(r#""pattern_type": "stix""#, r#""pattern_type": "snort""#),
                Why::OtherLanguage,
            ),
            (
                indicator(
                    ID,
                    "[domain-name:value = 'a.example' OR ipv4-addr:value = '1.1.1.1']",
                    "",
                ),
                Why::Pattern,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '10.0.0.0']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '2.0.0.0/7']", ""),
                Why::Wide,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '172.0.0.0/8']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1/+2']", ""),
                Why::Value,
            ),
            (indicator(ID, "[domain-name:value = 'com']", ""), Why::Value),
            (
                indicator(ID, "[url:value = 'mailto:a@example.com']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[url:value = '://a.example/']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[url:value = 'http://[fe80::1]/']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[ipv6-addr:value = '2001:db8::1']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", r#", "revoked": true"#),
                Why::Revoked,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", "")
                    .replace("2016-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
                Why::NotYetValid,
            ),
            (
                indicator(
                    ID,
                    "[ipv4-addr:value = '1.1.1.1']",
                    &until("2026-12-23T00:00:00Z"),
                ),
                Why::Expired,
            ),
            (r#"{"id": "indicator--x"}"#.to_owned(), Why::Malformed),
            ("[1, 2]".to_owned(), Why::Malformed),
            (
                indicator("not-a-uuid", "[ipv4-addr:value = '1.1.1.1']", ""),
                Why::Malformed,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", "")
                    .replace("2016-01-01T00:00:00Z", "yesterday"),
                Why::Malformed,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", &until("soon")),
                Why::Malformed,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", r#", "revoked": "yes""#),
                Why::Malformed,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.1.1.1']", "")
                    .replace(r#""pattern_type": "stix","#, ""),
                Why::Malformed,
            ),
        ]
    }

    /// More objects the reader passes over, after [`passed_over_objects`]'s:
    /// networks too wide, and ids no line may say.
    fn passed_over_too() -> Vec<(String, Why)> {
        vec![
            // A URL of more than its host: a page of a shared host would
            // refuse the whole host with it (equivalence classes: a path, a
            // query, both).
            (
                indicator(ID, "[url:value = 'https://github.com/x/payload']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[url:value = 'https://a.example.net?id=1']", ""),
                Why::Value,
            ),
            (
                indicator(ID, "[url:value = 'http://60.2.148.167/a?b']", ""),
                Why::Value,
            ),
            // A backslash ends the authority, as a browser reads it: what
            // follows is a path, and the host past it is never taken.
            (
                indicator(
                    ID,
                    "[url:value = 'http://payload.example.net\\\\@mirror.example.org/']",
                    "",
                ),
                Why::Value,
            ),
            (
                indicator(ID, "[ipv4-addr:value = '1.0.0.0/11']", ""),
                Why::Wide,
            ),
            (
                indicator(ID, "[ipv6-addr:value = '2a00:1450::/32']", ""),
                Why::Wide,
            ),
            (
                indicator(ID, "[ipv6-addr:value = '2a00:1450::1/+128']", ""),
                Why::Value,
            ),
            // Ids no line may say: too long, or with a control character.
            (
                format!(r#"{{"type": "relationship", "id": "{}"}}"#, "r".repeat(129)),
                Why::NoIndicator,
            ),
            (
                r#"{"type": "relationship", "id": "relationship--\u0007"}"#.to_owned(),
                Why::NoIndicator,
            ),
        ]
    }

    #[test]
    fn every_other_object_is_passed_over_whole_with_its_reason_and_id() {
        let mut objects = passed_over_objects();
        objects.extend(passed_over_too());
        let texts: Vec<String> = objects.iter().map(|(text, _)| text.clone()).collect();
        let page = read(&envelope(&texts, ""), NOW).expect("an envelope");
        assert_eq!(page.taken, []);
        let whys: Vec<Why> = page.passed_over.iter().map(|over| over.why).collect();
        let wanted: Vec<Why> = objects.iter().map(|(_, why)| *why).collect();
        assert_eq!(whys, wanted);
        assert_eq!(page.passed_over[0].id, "relationship--1");
        assert_eq!(page.passed_over[1].id, format!("indicator--{ID}"));
        // An id that is no printable text of a sensible length is not said.
        assert_eq!(page.passed_over[17].id, "");
        let last = page.passed_over.len() - 1;
        assert_eq!(page.passed_over[last - 1].id, "");
        assert_eq!(page.passed_over[last].id, "");
        // The longest id that is said (boundary value).
        let said = format!(r#"{{"type": "relationship", "id": "{}"}}"#, "r".repeat(128));
        let page = read(&envelope(&[said], ""), NOW).expect("an envelope");
        assert_eq!(page.passed_over[0].id, "r".repeat(128));
    }

    #[test]
    fn a_page_nested_deeper_than_the_reader_follows_is_no_envelope() {
        // Hostile input: a hundred thousand arrays inside `objects`, and as
        // the envelope itself -- refused by the JSON reader's own depth
        // limit, never a stack that overflows.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(read(&format!(r#"{{"objects": [{deep}]}}"#), NOW).is_err());
        assert!(read(&deep, NOW).is_err());
        // Within the limit, an object that is a list is no object: passed
        // over, the page read.
        let shallow = format!("{}{}", "[".repeat(100), "]".repeat(100));
        let page = read(&format!(r#"{{"objects": [{shallow}]}}"#), NOW).expect("an envelope");
        assert_eq!(page.passed_over[0].why, Why::Malformed);
    }

    #[test]
    fn every_reason_is_said_apart_from_every_other() {
        // Equivalence classes: a journal line names the reason, so no two
        // reasons may read alike, and none reads as nothing.
        let said: std::collections::BTreeSet<String> = Why::ALL
            .iter()
            .map(ToString::to_string)
            .filter(|said| !said.is_empty())
            .collect();
        assert_eq!(said.len(), Why::ALL.len());
    }

    #[test]
    fn an_indicator_valid_until_a_moment_says_it_and_is_valid_before() {
        let page = read(
            &envelope(
                &[indicator(
                    ID,
                    "[ipv4-addr:value = '1.1.1.1']",
                    r#", "valid_until": "2026-12-23T00:00:01.5Z", "revoked": false"#,
                )],
                "",
            ),
            NOW,
        )
        .expect("an envelope");
        assert_eq!(page.taken[0].until, Some(NOW + 1));
    }

    #[test]
    fn a_page_says_whether_more_is_to_be_had_and_how_it_is_asked() {
        assert_eq!(
            read(r#"{"more": true, "next": "2", "objects": []}"#, NOW),
            Ok(Page {
                more: true,
                next: Some("2".to_owned()),
                ..Page::default()
            })
        );
        // An empty collection's page: no objects at all.
        assert_eq!(read("{}", NOW), Ok(Page::default()));
        for text in [
            "",
            "[]",
            r#"{"objects": {}}"#,
            r#"{"more": "yes"}"#,
            r#"{"next": ""}"#,
            r#"{"next": 2}"#,
            r#"{"next": "a\nb"}"#,
            &format!(r#"{{"next": "{}"}}"#, "a".repeat(513)),
        ] {
            assert!(read(text, NOW).is_err(), "{text:?}");
        }
        assert!(
            read("[]", NOW)
                .expect_err("refused")
                .to_string()
                .starts_with("what was fetched is no TAXII 2.1 envelope: ")
        );
    }

    #[test]
    fn a_stix_timestamp_is_read_to_the_second() {
        assert_eq!(timestamp("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(timestamp("2026-12-23T00:00:00.000Z"), Some(NOW));
        assert_eq!(
            timestamp("2016-02-29T23:59:60.123456Z"),
            Some(1_456_790_400)
        );
        // The leap days the rules of 4, 100 and 400 make, and the last
        // second the calendar holds.
        assert_eq!(timestamp("2000-02-29T00:00:00Z"), Some(951_782_400));
        assert_eq!(timestamp("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        assert_eq!(timestamp("9999-12-31T23:59:59Z"), Some(253_402_300_799));
        for text in [
            "1969-12-31T23:59:59Z",
            "1900-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-12-23T00:00:00",
            "2026-12-23T00:00:00+01:00",
            "2026-12-23 00:00:00Z",
            "2026-12-23T00:00:00.Z",
            "2026-12-23T00:00:00.1aZ",
            "2026-13-23T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-12-23T24:00:00Z",
            "2026-12-23T00:60:00Z",
            "2026-12-23T00:00:61Z",
            "2026-1a-23T00:00:00Z",
            // A character of two bytes across the end of the seconds: no
            // character boundary where the fraction would start.
            "2026-12-23T00:00:0\u{e9}Z",
            "2026-12-23T00:00:00\u{e9}Z",
            "short",
        ] {
            assert_eq!(timestamp(text), None, "{text}");
        }
    }
}
