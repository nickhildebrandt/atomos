// SPDX-License-Identifier: Apache-2.0

//! Where this machine asks about names it does not serve.
//!
//! A machine that only *joins* networks needs nothing here: it is told where
//! to ask by whoever runs the network it joined. A machine that **serves** one
//! answers for the names on it and has to ask somebody about everything else,
//! and who that is belongs to the operator rather than to this project — it is
//! their network, their contract and, often, their regulator. So does a
//! machine at a fixed address on a network nobody here runs, which no server
//! tells a resolver -- a server behind somebody else's router -- and both ask
//! what this block names through a resolver of their own ([`Resolution`]).
//!
//! So this is a field, deliberately, where the assignment of hardware in
//! [Q-034](../../../../docs/QUESTIONS.md) is not: one is the operator's
//! business and the other is the machine's.
//!
//! **Two of them, never one.** A resolver is a single point of failure that
//! takes every name with it when it goes, and the failure looks like "the
//! internet is broken" rather than like a resolver being down. Two is not a
//! recommendation here; a list with one entry is refused.
//!
//! **Every answer checked** (Q-151): the resolver checks each answer's
//! signatures against the root's keys before it passes it on, to the machine
//! and to every client it serves. `dnssec: false` is the one way to pass
//! answers on unchecked -- a field, never a mode -- and every build that has
//! it warns ([`crate::warnings::DNS_WITHOUT_DNSSEC`]).
//!
//! **Asked over TLS, never in the clear** (M5.4, M3.55): every question goes
//! to port 853 over TLS 1.3 alone, which nobody on the way reads or
//! changes, to resolvers that prove a name with their certificates -- one
//! provider's pair answers as one name. The name is a fact of the
//! resolvers: derived where atomos knows them ([`KNOWN`]: Quad9, Cloudflare,
//! DNS4EU and Google, the owner's of 2026-12-15) and said; written as
//! `tls_name` otherwise, which is then required. Asked in the clear is the
//! deviation `tls_name: none`, a weakening acknowledged as
//! [`crate::warnings::DNS_IN_THE_CLEAR`] -- a resolver of a network of
//! somebody's own that speaks no TLS -- where DNSSEC alone holds the signed
//! answers (Q-518, decision 0100).
//!
//! **Answers checked against security lists** (decision 0089): the resolver
//! refuses a name a feed of the catalogue lists as malware's, phishing's or a
//! botnet's -- a list of advertising is to be a category a project opts into,
//! never recommended (Q-569), and none is in the catalogue yet (roadmap M5.54)
//! -- and says each refusal in the journal. `allowances` lets a name through,
//! for the networks it names, with the reason it is safe; the project's own
//! `dns.allowances` lets one through on every machine of it. Which feeds, and a
//! keyed feed's key, the project's `threats` says ([`super::threats`]).

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::removed::{ClientGroups, FeedsKey, Removed, ThreatProtection};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// How many resolvers a machine that serves DNS needs.
///
/// Not a minimum that could be raised by configuration: it is the number below
/// which the answer stops being an answer.
pub const RESILIENT: usize = 2;

/// What `tls_name` is written as where the resolvers are asked in the
/// clear: the deviation from the standard, acknowledged.
pub const IN_THE_CLEAR: &str = "none";

/// The resolvers atomos knows, each address with the name its certificate
/// proves over TLS, as each provider publishes them: Quad9's
/// (<https://quad9.net/service/service-addresses-and-features/>),
/// Cloudflare's (<https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/>),
/// DNS4EU's (<https://www.joindns4.eu/for-public>) and Google's
/// (<https://developers.google.com/speed/public-dns/docs/dns-over-tls>).
/// Where every resolver a machine names is one of these, and all prove one
/// name, `tls_name` follows and is not written.
pub const KNOWN: &[(&str, &str)] = &[
    ("9.9.9.9", "dns.quad9.net"),
    ("149.112.112.112", "dns.quad9.net"),
    ("9.9.9.10", "dns10.quad9.net"),
    ("149.112.112.10", "dns10.quad9.net"),
    ("9.9.9.11", "dns11.quad9.net"),
    ("149.112.112.11", "dns11.quad9.net"),
    ("1.1.1.1", "cloudflare-dns.com"),
    ("1.0.0.1", "cloudflare-dns.com"),
    ("1.1.1.2", "security.cloudflare-dns.com"),
    ("1.0.0.2", "security.cloudflare-dns.com"),
    ("1.1.1.3", "family.cloudflare-dns.com"),
    ("1.0.0.3", "family.cloudflare-dns.com"),
    ("86.54.11.1", "protective.joindns4.eu"),
    ("86.54.11.201", "protective.joindns4.eu"),
    ("86.54.11.12", "child.joindns4.eu"),
    ("86.54.11.212", "child.joindns4.eu"),
    ("86.54.11.13", "noads.joindns4.eu"),
    ("86.54.11.213", "noads.joindns4.eu"),
    ("86.54.11.11", "child-noads.joindns4.eu"),
    ("86.54.11.211", "child-noads.joindns4.eu"),
    ("86.54.11.100", "unfiltered.joindns4.eu"),
    ("86.54.11.200", "unfiltered.joindns4.eu"),
    ("8.8.8.8", "dns.google"),
    ("8.8.4.4", "dns.google"),
];

/// Where a machine asks about names (Q-053): a fact derived from its roles,
/// its addresses and its `dns` block, never written, and read by every place
/// that acts on it -- the resolver file, the resolver, the network
/// backend's settings and profiles, the decisions printed and the claims
/// ([`super::Config::resolution`]).
#[derive(Debug, Clone, Copy)]
pub enum Resolution<'a> {
    /// It runs a resolver of its own, Unbound, and asks it on the loopback:
    /// where it provides a network, whose clients ask it too, and where its
    /// `dns` block names the resolvers it forwards to -- over TLS, its
    /// answers checked, as the block says.
    Local(Forwarding<'a>),
    /// It asks the resolvers its networks name: a DHCP server's or a PPPoE
    /// session's, or the address of the project's machine that runs a
    /// network it holds a fixed address on ([`Told`]).
    Assigned,
    /// Nothing names one: no network at all, or fixed addresses on networks
    /// nobody here runs, and no `dns` block. Refused where one of them is
    /// its way out; elsewhere it asks nothing beyond its networks -- or,
    /// with none, beyond itself.
    Absent,
}

/// Where the machine's own resolver sends what it cannot answer.
#[derive(Debug, Clone, Copy)]
pub enum Forwarding<'a> {
    /// To the resolvers its `dns` block names.
    Upstream(&'a Spanned<Dns>),
    /// To nobody: it provides networks and has no way out (Q-268), so it
    /// answers its own names and refuses every other at once.
    Alone,
}

/// A zone of the project's names that a machine running its own resolver
/// asks the project's resolver for, rather than the resolvers its `dns`
/// block names, which know none of them: the instance's domain, and the
/// reverse zone of each network a machine of the project runs that this one
/// is on ([`super::Config::project_zones`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectZone {
    /// The zone, without its final dot: `office.example.com`,
    /// `10.168.192.in-addr.arpa`.
    pub zone: String,
    /// The resolvers that answer it: each the address of the project's
    /// machine that runs a network this machine is on, there.
    pub resolvers: Vec<String>,
    /// The network it is first asked on: where the claim of it points.
    pub network: String,
}

/// The reverse zones (RFC 1035, 3.5) that hold the names of the addresses of
/// the network `octets`/`prefix`, and no other address's: at the octet
/// boundary at or below its prefix length -- one zone on a boundary, every
/// zone of the next one between two, and past a `/24` each address's own
/// name, since the `/24`'s zone would hold names of a neighbour's addresses
/// too, which another machine's resolver may answer.
#[must_use]
pub fn reverse_zones((octets, prefix): ([u8; 4], u8)) -> Vec<String> {
    let octets_named = prefix.div_ceil(8).clamp(1, 4);
    let bits = octets_named * 8;
    let first = u32::from_be_bytes(octets) & super::networks::mask(prefix.min(bits));
    (0..1u32 << (bits - prefix.min(bits)))
        .map(|index| {
            let address = (first + (index << (32 - bits))).to_be_bytes();
            let mut labels: Vec<String> = address[..usize::from(octets_named)]
                .iter()
                .rev()
                .map(u8::to_string)
                .collect();
            labels.push("in-addr.arpa".to_owned());
            labels.join(".")
        })
        .collect()
}

/// What a network tells the machine of a resolver to ask (Q-053):
/// [`super::networks::Network::told`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told<'a> {
    /// Nothing, as the machine provides it: it runs the resolver there.
    Provided,
    /// Its DHCP server or the session dialled on it names one, with the
    /// address.
    Handed,
    /// The project's machine that runs it names its own address, where this
    /// machine holds a fixed one there (`networks.named_by`).
    ByItsProvider(&'a str),
    /// Nothing: a fixed address on a network nobody here runs, which no
    /// server tells a resolver to.
    Nothing,
}

/// Where queries go that this machine cannot answer itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// The resolvers to forward to, each asked by how fast it answers, never
    /// by the order written (docs/modules/unbound.md). At least
    /// [`RESILIENT`] of them.
    pub upstream: Vec<Spanned<String>>,

    /// `false`: answers are passed on without their signatures checked, and
    /// the build warns (Q-151, Q-220). Absent means every answer is checked
    /// against the root's keys before this machine passes it on, the
    /// standard; `true` written states the standard, and is refused.
    #[serde(default)]
    pub dnssec: Option<Spanned<bool>>,

    /// The name the resolvers prove with their certificates, as they are
    /// asked over TLS (DNS over TLS, RFC 7858): `dns.quad9.net` -- a fact of
    /// the resolvers, derived where atomos knows them ([`KNOWN`]), required
    /// otherwise; [`IN_THE_CLEAR`] for resolvers asked in the clear, a
    /// weakening. Read it through [`Dns::proven_name`].
    #[serde(default)]
    pub tls_name: Option<Spanned<String>>,

    /// The names the threat feeds never block here, each with why it is
    /// safe, for the networks it names -- every client of the machine where it
    /// names none (decision 0089). Absent, every
    /// name a feed lists is refused but those atomos needs itself and those
    /// the project allows.
    #[serde(default)]
    pub allowances: Vec<Allowance>,

    /// abuse.ch's key: removed, and refused where written ([`FeedsKey`]).
    #[serde(default)]
    pub feeds_key: Removed<FeedsKey>,
}

impl Described for Dns {
    const BLOCK: &'static Block = {
        let (upstream, dnssec, tls_name, allowances, feeds_key) = match None::<&Self> {
            Some(Self {
                upstream,
                dnssec,
                tls_name,
                allowances,
                feeds_key,
            }) => (
                Some(upstream),
                Some(dnssec),
                Some(tls_name),
                Some(allowances),
                Some(feeds_key),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "Dns",
            help: "Where queries go that this machine cannot answer itself.",
            closed: true,
            fields: &[
                Field::of(
                    upstream,
                    "upstream",
                    Kind::Fact,
                    Absence::Refused(
                        "which resolvers; `dns` written is written for them, and atomos cannot \
                            know whose the operator trusts",
                    ),
                    "The resolvers to forward to, each asked by how fast it answers, never by the \
                        order written (docs/modules/unbound.md). At least `RESILIENT` of them.",
                ),
                Field::of(
                    dnssec,
                    "dnssec",
                    Kind::Standard,
                    Absence::Standard(
                        "true, the standard: every answer checked against the root's keys; written \
                            only as `false`, which passes answers on unchecked \
                            (`dns-without-dnssec`); `true` written states nothing, and is turned \
                            away",
                    ),
                    "`false`: answers are passed on without their signatures checked, and the \
                        build warns (Q-151, Q-220). Absent means every answer is checked against \
                        the root's keys before this machine passes it on, the standard; `true` \
                        written states the standard, and is refused.",
                ),
                Field::of(
                    tls_name,
                    "tls_name",
                    Kind::Fact,
                    Absence::Derived(
                        "derived where every resolver `upstream` names is one atomos knows -- \
                            Quad9's, Cloudflare's, DNS4EU's, Google's -- and all prove one name; \
                            refused where atomos knows not every one (D4, M3.55); `none` asks in \
                            the clear (`dns-in-the-clear`)",
                    ),
                    "The name the resolvers prove with their certificates, as they are asked over \
                        TLS (DNS over TLS, RFC 7858): `dns.quad9.net` -- a fact of the resolvers, \
                        derived where atomos knows them (`KNOWN`), required otherwise; \
                        `IN_THE_CLEAR` for resolvers asked in the clear, a weakening. Read it \
                        through `Dns::proven_name`.",
                ),
                Field::of(
                    allowances,
                    "allowances",
                    Kind::List,
                    Absence::Nothing(
                        "none: every name a threat feed lists is refused, but those the machine \
                            and atomos need and those the project lets through (decision 0089)",
                    ),
                    "The names the threat feeds never block here, each with why it is safe, for \
                        the networks it names -- every client of the machine where it names none \
                        (decision 0089). Absent, every name a feed lists is refused but those \
                        atomos needs itself and those the project allows.",
                ),
                Field::of(
                    feeds_key,
                    "feeds_key",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: a keyed feed's key is its entry's \
                            `key` in the project's `threats` (Q-518, decision 0100)",
                    ),
                    "abuse.ch's key: removed, and refused where written (`FeedsKey`).",
                ),
            ],
        }
    };
}

/// The project's `dns` block: what holds for the resolver of every machine
/// of it (decision 0089).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectDns {
    /// The names the threat feeds never block on any machine of the
    /// project, each with why it is safe -- for every client, or for the
    /// clients of the project's networks it names. Said among each
    /// machine's decisions.
    #[serde(default)]
    pub allowances: Vec<Allowance>,

    /// The threat protection's switch: removed, and refused where written
    /// ([`ThreatProtection`]).
    #[serde(default)]
    pub threat_protection: Removed<ThreatProtection>,
}

impl Described for ProjectDns {
    const BLOCK: &'static Block = {
        let (allowances, threat_protection) = match None::<&Self> {
            Some(Self {
                allowances,
                threat_protection,
            }) => (Some(allowances), Some(threat_protection)),
            None => (None, None),
        };
        &Block {
            name: "ProjectDns",
            help: "The project's `dns` block: what holds for the resolver of every machine of it \
                (decision 0089).",
            closed: true,
            fields: &[
                Field::of(
                    allowances,
                    "allowances",
                    Kind::List,
                    Absence::Nothing("none"),
                    "The names the threat feeds never block on any machine of the project, each \
                        with why it is safe -- for every client, or for the clients of the \
                        project's networks it names. Said among each machine's decisions.",
                ),
                Field::of(
                    threat_protection,
                    "threat_protection",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written: the feeds a machine that asks \
                            upstream takes are the project's `threats` (Q-518, decision 0100)",
                    ),
                    "The threat protection's switch: removed, and refused where written \
                        (`ThreatProtection`).",
                ),
            ],
        }
    };
}

/// A name the threat feeds never block, for whom, and why: a machine's,
/// for the networks it serves, and the project's, on every machine of it,
/// for the project's networks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowance {
    /// The name, which lets every name below it through too.
    pub name: Spanned<String>,
    /// Why it is safe: a sentence, required, as an acknowledgement's is.
    pub because: Spanned<String>,
    /// The networks whose clients it is let through for. Absent, every
    /// client's.
    #[serde(default)]
    pub networks: Vec<Spanned<String>>,
    /// A scope of named clients inside a network: removed, and refused
    /// where written ([`ClientGroups`]).
    #[serde(default)]
    pub client_groups: Removed<ClientGroups>,
}

impl Described for Allowance {
    const BLOCK: &'static Block = {
        let (name, because, networks, client_groups) = match None::<&Self> {
            Some(Self {
                name,
                because,
                networks,
                client_groups,
            }) => (
                Some(name),
                Some(because),
                Some(networks),
                Some(client_groups),
            ),
            None => (None, None, None, None),
        };
        &Block {
            name: "Allowance",
            help: "A name the threat feeds never block, for whom, and why: a machine's, for the \
                networks it serves, and the project's, on every machine of it, for the project's \
                networks.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the name let through, with every name below it, on every machine the \
                            block is written for",
                    ),
                    "The name, which lets every name below it through too.",
                ),
                Field::of(
                    because,
                    "because",
                    Kind::Fact,
                    Absence::Refused(
                        "why the name is safe; a name a security list blocks is let through only \
                            for a reason somebody can read later",
                    ),
                    "Why it is safe: a sentence, required, as an acknowledgement's is.",
                ),
                Field::of(
                    networks,
                    "networks",
                    Kind::Narrowing,
                    Absence::Nothing(
                        "every network the machine serves; in the project's block, every client of \
                            every machine",
                    ),
                    "The networks whose clients it is let through for. Absent, every client's.",
                ),
                Field::of(
                    client_groups,
                    "client_groups",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- atomos manages networks alone, \
                            and a device's network comes from its 802.1X certificate or its port \
                            (the owner's decision of 2026-12-16)",
                    ),
                    "A scope of named clients inside a network: removed, and refused where written \
                        (`ClientGroups`).",
                ),
            ],
        }
    };
}

impl Dns {
    /// Whether every answer is checked before it is passed on: unless
    /// `dnssec: false` deviates from the standard.
    #[must_use]
    pub fn validates(&self) -> bool {
        self.dnssec.as_ref().is_none_or(|dnssec| dnssec.value)
    }

    /// The name the resolvers prove over TLS, which every question is asked
    /// under on port 853: written, or derived from the resolvers where
    /// atomos knows them all and they prove one name ([`KNOWN`]) -- then at
    /// the first resolver's line. None where `tls_name: none` asks them in
    /// the clear, and where it is neither written nor derived, which the
    /// check of the file refuses.
    #[must_use]
    pub fn proven_name(&self) -> Option<Spanned<String>> {
        match &self.tls_name {
            Some(written) if written.value == IN_THE_CLEAR => None,
            Some(written) => Some(written.clone()),
            None => {
                let first = self.upstream.first()?;
                Some(Spanned::new(self.known_name()?.to_owned(), first.defined))
            }
        }
    }

    /// Where `tls_name: none` asks the resolvers in the clear: its line.
    #[must_use]
    pub fn in_the_clear(&self) -> Option<&Spanned<String>> {
        self.tls_name
            .as_ref()
            .filter(|written| written.value == IN_THE_CLEAR)
    }

    /// The one name every resolver this block names proves, where atomos
    /// knows them all ([`KNOWN`]).
    #[must_use]
    pub fn known_name(&self) -> Option<&'static str> {
        let mut names = self.upstream.iter().map(|resolver| {
            KNOWN
                .iter()
                .find(|(address, _)| *address == resolver.value)
                .map(|(_, name)| *name)
        });
        let first = names.next()??;
        names.all(|name| name == Some(first)).then_some(first)
    }

    /// Whether every resolver is on the internet rather than on a network of
    /// somebody's own. Then no answer that comes back may name an address of
    /// a private network -- which is how a page in a browser on a served
    /// network is pointed at something behind the firewall, DNS rebinding --
    /// and the resolver refuses one that does. An office's own resolver answers
    /// with its private addresses as a matter of course, and is not doubted.
    #[must_use]
    pub fn asks_only_the_internet(&self) -> bool {
        self.upstream.iter().all(|resolver| {
            super::networks::parse_octets(&resolver.value).is_some_and(|octets| !private(octets))
        })
    }
}

/// Whether this machine has a way to a resolver at `address`: through a
/// network the internet is behind -- its way out, which carries its default
/// route, whether its file says so or its project derived it (Q-272, Q-330)
/// -- or on a network of its own whose addresses hold the resolver's.
#[must_use]
pub fn reached(config: &super::Config, address: &str) -> bool {
    use super::networks::{Fixed, mask, parse_octets};
    let on = |network: &super::networks::Network| {
        let (Some((own, prefix)), Some(asked)) = (
            network.address.value.fixed().map(Fixed::cidr),
            parse_octets(address),
        ) else {
            return false;
        };
        let mask = mask(prefix);
        u32::from_be_bytes(own) & mask == u32::from_be_bytes(asked) & mask
    };
    config
        .networks
        .iter()
        .any(|network| network.reaches_internet().is_some() || on(network))
}

/// An address of a network of somebody's own: RFC 1918's three, the shared
/// space carriers number their customers in (RFC 6598), and link-local.
fn private(octets: [u8; 4]) -> bool {
    matches!(octets, [10, ..] | [192, 168, ..] | [169, 254, ..])
        || (octets[0] == 172 && (16..32).contains(&octets[1]))
        || (octets[0] == 100 && (64..128).contains(&octets[1]))
}

/// Check the block on its own terms.
///
/// Whether a machine needs one at all is coherence, and lives in
/// [`crate::coherence`].
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, block: &Spanned<Dns>) -> Result<(), Error> {
    let dns = &block.value;
    if dns.upstream.len() < RESILIENT {
        // An empty list has no line of its own, so the error points at the
        // block it is in.
        let location = dns.upstream.first().map_or_else(|| at(block), at);
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "dns.upstream".to_owned(),
            problem: format!(
                "{} resolver(s), which is not resilience",
                dns.upstream.len()
            ),
            expected: format!("at least {RESILIENT}"),
            found: format!("{}", dns.upstream.len()),
            remedy: "one resolver is a single point of failure that takes every name with it, \
                     and the failure looks like the internet being broken rather than like a \
                     resolver being down"
                .to_owned(),
        }
        .at());
    }

    for resolver in &dns.upstream {
        validate_one(path, resolver)?;
    }
    proven(path, block)?;
    if let Some(dnssec) = dns.dnssec.as_ref().filter(|dnssec| dnssec.value) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(dnssec),
            field: "dns.dnssec".to_owned(),
            problem: "the standard written: every answer is checked without it".to_owned(),
            expected: "no `dnssec`, or `dnssec: false` to pass answers on unchecked".to_owned(),
            found: "dnssec: true".to_owned(),
            remedy: "take it out: atomos's standard is written only to depart from it (Q-518, \
                     decision 0100)"
                .to_owned(),
        }
        .at());
    }
    validate_allowances(path, "dns.allowances", &dns.allowances)
}

/// The name the resolvers prove over TLS, which every question is asked
/// under: written, a name or `none`; or derived where atomos knows every
/// resolver ([`KNOWN`]) -- and a name written there that is not theirs is
/// refused, as a question asked under it would be refused by them.
fn proven(path: &str, block: &Spanned<Dns>) -> Result<(), Error> {
    let dns = &block.value;
    let known = dns.known_name();
    match (&dns.tls_name, known) {
        (Some(written), _) if written.value == IN_THE_CLEAR => Ok(()),
        (Some(written), Some(known)) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(written),
            field: "dns.tls_name".to_owned(),
            problem: if written.value == known {
                format!("{known} follows from the resolvers, which atomos knows")
            } else {
                format!("not the name these resolvers prove: {known}")
            },
            expected: "no tls_name, as the name follows from the resolvers".to_owned(),
            found: format!("{:?}", written.value),
            remedy: format!(
                "the resolvers named are ones atomos knows, whose certificates prove {known} \
                 and no other name: take tls_name out (decision 0100)"
            ),
        }
        .at()),
        (Some(written), _) => validate_tls(path, written),
        (None, Some(_)) => Ok(()),
        (None, None) => {
            let first = dns.upstream.first().map_or_else(|| at(block), at);
            Err(crate::error::Invalid {
                path: path.to_owned(),
                location: first,
                field: "dns.tls_name".to_owned(),
                problem: "the name the resolvers prove over TLS is not written, and atomos does \
                          not know these resolvers"
                    .to_owned(),
                expected: "tls_name: the name their certificates prove, such as \
                           dns.example.net"
                    .to_owned(),
                found: dns
                    .upstream
                    .iter()
                    .map(|resolver| resolver.value.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                remedy: "every question goes to the resolvers over TLS, so that nobody on the \
                         way reads or changes it: write the name they prove; `tls_name: none` \
                         asks them in the clear, a weakening acknowledged as dns-in-the-clear"
                    .to_owned(),
            }
            .at())
        }
    }
}

/// The project's block: its allowances, as a machine's are held, each
/// network one of the project's.
///
/// # Errors
///
/// [`Error::Invalid`] at the first field that is not one of these.
pub fn validate_project(path: &str, dns: &ProjectDns, networks: &[&str]) -> Result<(), Error> {
    validate_allowances(path, "dns.allowances", &dns.allowances)?;
    let unknown = dns
        .allowances
        .iter()
        .flat_map(|allowance| &allowance.networks)
        .find(|network| !networks.contains(&network.value.as_str()));
    if let Some(network) = unknown {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(network),
            field: "dns.allowances.networks".to_owned(),
            problem: format!("{} is no network of the project", network.value),
            expected: "a network the project declares".to_owned(),
            found: format!("{:?}", network.value),
            remedy: "name a network under `networks`, whose clients the name is let through for"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Each allowance of `field` a name a feed could list, said once, with a
/// reason, and naming each network at most once.
fn validate_allowances(path: &str, field: &str, allowances: &[Allowance]) -> Result<(), Error> {
    let refuse =
        |field: &str, location, problem: String, expected: &str, found: String, remedy: &str| {
            Err(crate::error::Invalid {
                path: path.to_owned(),
                location,
                field: field.to_owned(),
                problem,
                expected: expected.to_owned(),
                found,
                remedy: remedy.to_owned(),
            }
            .at())
        };
    let mut seen: Vec<(String, &Spanned<String>)> = Vec::new();
    for allowance in allowances {
        let name = match atomos_feeds::name::read(&allowance.name.value) {
            Ok(name) => name.as_text().to_owned(),
            Err(error) => {
                return refuse(
                    &format!("{field}.name"),
                    at(&allowance.name),
                    format!("not a name a feed can list: {}", error.why),
                    "a DNS name of two labels at least, such as files.example.com",
                    format!("{:?}", allowance.name.value),
                    "the name is let through with every name below it; a feed never blocks a \
                     whole top-level domain, so none is to be allowed",
                );
            }
        };
        if let Some((_, first)) = seen.iter().find(|(seen, _)| *seen == name) {
            return refuse(
                &format!("{field}.name"),
                at(&allowance.name),
                format!(
                    "{name} is allowed already, at line {}",
                    first.defined.line()
                ),
                "each name once",
                format!("{:?}", allowance.name.value),
                "one entry says every network the name is let through for",
            );
        }
        seen.push((name, &allowance.name));
        if allowance.because.value.trim().is_empty() {
            return refuse(
                &format!("{field}.because"),
                at(&allowance.because),
                "no reason".to_owned(),
                "a sentence saying why the name is safe",
                format!("{:?}", allowance.because.value),
                "a name a security list blocks is let through only for a reason somebody can \
                 read later",
            );
        }
        let list = &allowance.networks;
        for (index, entry) in list.iter().enumerate() {
            if list[..index]
                .iter()
                .any(|before| before.value == entry.value)
            {
                return refuse(
                    &format!("{field}.networks"),
                    at(entry),
                    format!("{} is named twice", entry.value),
                    "each once",
                    format!("{:?}", entry.value),
                    "a network is named once in an allowance",
                );
            }
        }
    }
    Ok(())
}

/// The name a resolver over TLS proves: a DNS name of two labels at least,
/// which its certificate names -- never an address, which a certificate of
/// the web's names rarely and the field's purpose never does.
fn validate_tls(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    let value = &name.value;
    // A host name's top label is never a number: no address passes.
    if value.contains('.')
        && atomos_dns::name::is_host_name(value)
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "dns.tls_name".to_owned(),
        problem: "not the name a resolver's certificate proves".to_owned(),
        expected: "a DNS name in lower case, such as dns.quad9.net".to_owned(),
        found: format!("{value:?}"),
        remedy: "the resolvers are asked by their addresses in `upstream`, and prove over TLS \
                 that they are the name written here"
            .to_owned(),
    }
    .at())
}

/// An address, and one a query could actually go to.
fn validate_one(path: &str, resolver: &Spanned<String>) -> Result<(), Error> {
    let refuse = |problem: &str, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(resolver),
            field: "dns.upstream".to_owned(),
            problem: problem.to_owned(),
            expected: "an IPv4 address a query can be sent to, such as 9.9.9.9".to_owned(),
            found: format!("{:?}", resolver.value),
            remedy: remedy.to_owned(),
        }
        .at())
    };

    let Some(octets) = super::networks::parse_octets(&resolver.value) else {
        return refuse(
            "not an IPv4 address",
            "a name would need a resolver to look up, which is what this is for. IPv6 is off \
             as a stack, so this is an IPv4 address",
        );
    };

    match octets {
        // Asking ourselves is a loop, and the symptom is a machine where every
        // query times out rather than fails.
        [127, ..] => refuse(
            "the loopback address, which is this machine",
            "a machine that forwards to itself answers nothing; name the resolver the queries \
             should actually reach",
        ),
        [0, ..] => refuse(
            "not an address a query can be sent to",
            "0.0.0.0 means \"this host\" or \"any\", depending on who is asked, and neither is a \
             resolver",
        ),
        // 224/4 upwards: multicast and the reserved range above it, plus the
        // broadcast address itself.
        [first, ..] if first >= 224 => refuse(
            "a multicast or reserved address",
            "a resolver is one machine; an address that means \"many\" or \"none\" is not one",
        ),
        _ => Ok(()),
    }
}
