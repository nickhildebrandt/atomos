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
//! resolvers: derived where atomos knows them ([`KNOWN`]: Quad9, Cloudflare
//! and Google, the owner's of 2026-12-15; DNS4EU's refused over TLS until
//! they agree a post-quantum exchange, [`WITHOUT_POST_QUANTUM`]) and said;
//! written as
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
//! -- and says each refusal in the journal. The project's `allowances` lets a
//! name through on every machine of it, for the networks it names, with the
//! reason it is safe: its one home, as the networks are the project's
//! (decision 0282's layout, L4). Which feeds, and a keyed feed's key, the
//! project's `threats` says ([`super::threats`]).

use atomos_ip_address::Scope;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::removed::{ClientGroups, FeedsKey, Removed};
use super::text::TextField;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// How many resolvers a machine that serves DNS needs.
///
/// Not a minimum that could be raised by configuration: it is the number below
/// which the answer stops being an answer.
pub const RESILIENT: usize = 2;

/// The service that serves DNS over TLS for the resolver of a machine that
/// runs networks (Q-634), `atomos-resolver-tls`: a unit of its own, which
/// alone waits for the keyring's certificate, so that nothing of the
/// resolver does (decision 0152 §7) -- Unbound binds its ports only when it
/// starts, and serves a port of TLS without its key in the clear.
pub const SERVED_UNIT: &str = "atomos-resolver-tls.service";

/// The account [`SERVED_UNIT`] runs as, `atomos-resolver-tls`: a service
/// account of its own, as the time service's server has one, so that the
/// firewall can name it -- the one account whose connections reach
/// Unbound's port of the front on the loopback, where the header each
/// begins with says which client Unbound answers as (Q-634; measured on
/// Unbound 1.26.3, 2026-12-28: Unbound itself takes that header from
/// whoever connects).
pub const SERVED_ACCOUNT: &str = "atomos-resolver-tls";

/// The port of the loopback Unbound takes [`SERVED_UNIT`]'s connections on,
/// each begun with the header that names the client it answers as
/// (`proxy-protocol-port`): [`SERVED_ACCOUNT`]'s datagrams and connections
/// alone reach it -- Unbound takes both there, and believes the header of a
/// datagram as of a connection (measured on Unbound 1.26.3, 2026-12-29).
pub const SERVED_PROXIED: u16 = 8853;

/// How many connections [`SERVED_UNIT`] carries at once, every client's
/// together -- each its own connection to Unbound at [`SERVED_PROXIED`] --
/// and so how many Unbound takes on each of its ports of TCP
/// (`incoming-num-tcp`, per thread; it runs one): one number, written into
/// both, so that the front never holds more than Unbound takes. Unbound
/// reserves a buffer of its message size for each, which it touches only as
/// a connection uses it (measured on Unbound 1.26.3, 2026-12-29: 256 on
/// each of three ports, 4 MB more resident at rest than its default of 10).
pub const SERVED_CONNECTIONS: usize = 256;

/// The keyring's table that has it issue [`SERVED_UNIT`] the resolver's
/// certificate for DNS over TLS (Q-634), for the machine's names on the
/// networks it runs, at every start: its `issue` line, beside the clock's
/// ([`super::time::server_table`]): named for the unit it issues them to,
/// as every table is.
#[must_use]
pub fn served_table() -> String {
    format!("{}/atomos-resolver-tls", atomos_vault::CREDENTIAL_TABLES)
}

/// The names this machine serves DNS over TLS under (Q-634), certified
/// from the internal CA: where it runs a network it serves the DNS of
/// (roadmap M3.172) and the instance has a domain, its own name -- and a
/// pair's -- under the domain, and under the subdomain of each such network
/// that has one, as its resolver answers them. None elsewhere: a machine
/// that serves the DNS of no network serves none over TLS, and one with no
/// domain has no CA to vouch for it (Q-278). As the clock's names over NTS
/// are of the networks it serves time on ([`super::time::certified_names`]).
#[must_use]
pub fn served_names(config: &super::Config) -> Option<Vec<String>> {
    super::time::names_serving(config, super::networks::Served::Dns)
}

/// The addresses this machine serves DNS over TLS on, each once: on every
/// network it runs and serves the DNS of, its own address there, and where
/// it is a member of a router pair (decision 0128) the pair's virtual
/// address there too.
#[must_use]
pub fn served_addresses(config: &super::Config) -> Vec<String> {
    super::time::addresses_serving(config, super::networks::Served::Dns)
}

/// The networks this machine serves DNS over TLS to, as the subnets they
/// are (`192.168.10.0/24`): every network it runs and serves the DNS of.
#[must_use]
pub fn served_networks(config: &super::Config) -> Vec<String> {
    super::time::networks_serving(config, super::networks::Served::Dns)
}

/// The credential the certificate the resolver serves DNS over TLS with is
/// given as (Q-634), the chain a client is handed.
pub const SERVED_CERTIFICATE: &str = "dns.pem";

/// The credential its key is given as.
pub const SERVED_KEY: &str = "dns.key";

/// What `tls_name` is written as where the resolvers are asked in the
/// clear: the deviation from the standard, acknowledged.
pub const IN_THE_CLEAR: &str = "none";

/// The resolver's unit, Unbound's under a unit of atomos's own
/// (`atomos_modules::unbound`): the name the unbound module writes it under
/// and the units that follow the resolver name, and the claims stop, start
/// and reload it by.
pub const RESOLVER_UNIT: &str = "unbound.service";

/// The source ports the resolver draws a question in the clear from (RFC
/// 5452 section 9.2: as large a range as possible and practicable): every
/// port above the privileged ones and the first registered, 1024 -- of
/// which Unbound, by its own default, leaves out those IANA assigns, so
/// that a service of the machine's that binds one later finds it free. The
/// unbound module writes the ports below it left out, so that no default
/// moves it; the claim that the resolver's questions are unpredictable
/// (`dns:unpredictable`) holds its ports to it, and the claim's breaker
/// narrows it to its first port alone.
pub const QUESTION_PORTS: std::ops::RangeInclusive<u16> = 1025..=65535;

/// The lines of the resolver's configuration that leave out every port
/// below [`QUESTION_PORTS`], as the unbound module writes them under
/// `server:` (unbound.conf(5): the avoided ports taken out of the set it
/// draws from, which starts as the unassigned ports above 1024).
#[must_use]
pub fn question_ports() -> String {
    format!(
        "    outgoing-port-avoid: 0-{}",
        QUESTION_PORTS.start().saturating_sub(1)
    )
}

/// What the breaker of the claim that the resolver's questions are
/// unpredictable tells it, after what the module wrote: every port left
/// out, and only the first of [`QUESTION_PORTS`] let in again -- each
/// question in the clear sent from that one port.
#[must_use]
pub fn one_question_port() -> [String; 3] {
    [
        "server:".to_owned(),
        "    outgoing-port-avoid: 0-65535".to_owned(),
        format!("    outgoing-port-permit: {}", QUESTION_PORTS.start()),
    ]
}

/// The resolvers atomos knows, each address with the name its certificate
/// proves over TLS, as each provider publishes them: Quad9's
/// (<https://quad9.net/service/service-addresses-and-features/>),
/// Cloudflare's (<https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/>)
/// and Google's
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
    ("8.8.8.8", "dns.google"),
    ("8.8.4.4", "dns.google"),
];

/// The resolvers atomos knows that agree no post-quantum key exchange over
/// TLS, each address with the name its certificate proves: DNS4EU's
/// (<https://www.joindns4.eu/for-public>), which agree X25519 alone
/// (measured 2026-12-28). Asked over TLS, each is refused where it is
/// written, until it offers ML-KEM: atomos asks every server of the
/// outside for a post-quantum exchange (D-20261227-1555-8), and Unbound
/// holds one TLS context for every resolver, so no declared exception can
/// let one of them in. Quad9's are the European resolvers that have it.
pub const WITHOUT_POST_QUANTUM: &[(&str, &str)] = &[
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
    /// To the project's resolvers that run the networks it is on, over TLS
    /// under each one's name there and nothing else
    /// ([`super::Config::project_resolvers`]): a machine that names no
    /// resolvers and runs no network, on a network a machine of its project
    /// runs (`networks.named_by`). It asks its own resolver too, as every
    /// machine whose networks name it one does (Q-053 as amended by the
    /// coordinator's decision of 2026-12-22 on item 11.8, which the owner's
    /// answer to cp-1 confirmed, D-20261231-1858-2; roadmap M3.196's first
    /// sentence), and checks every answer itself, so that
    /// what it asks the project's is encrypted and proven (Q-634;
    /// D-20261224-0545: from 2027-01-15 always).
    Project,
}

/// A resolver of the project's own: a machine of the project that runs a
/// network this one is on, by its address there and the name its
/// certificate proves on port [`atomos_dns::TLS_PORT`] (Q-634) -- a name,
/// never an address, as the internal CA certifies names alone (Q-365).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectResolver {
    /// Its address on the network, without its prefix length: a pair's
    /// virtual one, where a pair runs it.
    pub address: String,
    /// Its name there under the instance's domain, which its certificate
    /// is for: `gw.lan.office.example.com`.
    pub name: String,
}

impl ProjectResolver {
    /// As Unbound's `forward-addr` asks it over TLS:
    /// `192.168.10.1@853#gw.lan.office.example.com`.
    #[must_use]
    pub fn forwarded_to(&self) -> String {
        format!("{}@{}#{}", self.address, atomos_dns::TLS_PORT, self.name)
    }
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
    /// The resolvers that answer it: each the project's machine that runs a
    /// network this machine is on, asked over TLS under its name there.
    pub resolvers: Vec<ProjectResolver>,
    /// The network it is first asked on: where the claim of it points.
    pub network: String,
}

/// The reverse zones (RFC 1035, 3.5) that hold the names of the addresses of
/// the network `network`, and no other address's: at the octet
/// boundary at or below its prefix length -- one zone on a boundary, every
/// zone of the next one between two, and past a `/24` each address's own
/// name, since the `/24`'s zone would hold names of a neighbour's addresses
/// too, which another machine's resolver may answer.
#[must_use]
pub fn reverse_zones(network: super::networks::Fixed) -> Vec<String> {
    let prefix = network.prefix();
    let octets_named = prefix.div_ceil(8).clamp(1, 4);
    let bits = octets_named * 8;
    let first = u32::from(network.within(bits).first());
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
#[derive(Debug, Clone, Deserialize)]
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

    /// abuse.ch's key: removed, and refused where written ([`FeedsKey`]).
    #[serde(default)]
    pub feeds_key: Removed<FeedsKey>,
}

impl Described for Dns {
    const BLOCK: &'static Block = {
        let (upstream, dnssec, tls_name, feeds_key) = match None::<&Self> {
            Some(Self {
                upstream,
                dnssec,
                tls_name,
                feeds_key,
            }) => (
                Some(upstream),
                Some(dnssec),
                Some(tls_name),
                Some(feeds_key),
            ),
            None => (None, None, None, None),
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
                        order written (docs/modules/unbound.md). At least two of them; asked over \
                        TLS, each agrees a post-quantum key exchange, and DNS4EU's, which do not \
                        yet, are refused.",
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
                            Quad9's, Cloudflare's, Google's -- and all prove one name; DNS4EU's \
                            refused over TLS, as they agree no post-quantum exchange; refused \
                            where atomos knows not every one (D4, M3.55); `none` asks in \
                            the clear (`dns-in-the-clear`)",
                    ),
                    "The name the resolvers prove with their certificates, as they are asked over \
                        TLS (DNS over TLS, RFC 7858): `dns.quad9.net`. A fact of the resolvers, \
                        derived where atomos knows them all -- Quad9's, Cloudflare's, Google's \
                        --, required otherwise; `none` for resolvers asked in the clear, \
                        a weakening.",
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

/// A name the threat feeds never block, for whom, and why: an entry of the
/// project's `allowances`, on every machine of it whose clients it is for --
/// every client, or the clients of the project's networks it names.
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
    /// The machines it holds on, each by the name the project file knows
    /// it by -- a router pair by its pair's. Absent, every machine of the
    /// project that asks upstream.
    #[serde(default)]
    pub machines: Vec<Spanned<String>>,
    /// A scope of named clients inside a network: removed, and refused
    /// where written ([`ClientGroups`]).
    #[serde(default)]
    pub client_groups: Removed<ClientGroups>,
}

impl Described for Allowance {
    const BLOCK: &'static Block = {
        let (name, because, networks, machines, client_groups) = match None::<&Self> {
            Some(Self {
                name,
                because,
                networks,
                machines,
                client_groups,
            }) => (
                Some(name),
                Some(because),
                Some(networks),
                Some(machines),
                Some(client_groups),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "Allowance",
            help: "A name the threat feeds never block, for whom, and why: an entry of the \
                project's `allowances`, on every machine of it whose clients it is for.",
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
                    Absence::Nothing("every client's, on the machines it holds on"),
                    "The networks whose clients it is let through for. Absent, every client's.",
                ),
                Field::of(
                    machines,
                    "machines",
                    Kind::Narrowing,
                    Absence::Nothing("every machine of the project that asks upstream"),
                    "The machines it holds on, each by the name the project file knows it by -- \
                        a router pair by its pair's. Absent, every machine of the project that \
                        asks upstream.",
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
    /// somebody's own: at no address of the local network's scopes
    /// ([`atomos_ip_address::LOCAL_NETWORK`], private, shared and
    /// link-local). Then no answer that comes back may name the machine
    /// itself or an address of somebody's own network -- which is how a page
    /// in a browser on a served network is pointed at something behind the
    /// firewall, DNS rebinding -- and the resolver refuses one that does:
    /// the blocks of the same scope table not globally reachable whose scope
    /// is one of those, the unspecified, the loopback or the documentation's,
    /// with IPv4's broadcast and IANA's own blocks and IPv6's IPv4-mapped and
    /// former site-local ones (`atomos_modules::unbound`, decision 0364);
    /// not the benchmarks', multicast or reserved space. An office's own
    /// resolver answers with its private addresses as a matter of course,
    /// and is not doubted.
    #[must_use]
    pub fn asks_only_the_internet(&self) -> bool {
        self.upstream.iter().all(|resolver| {
            super::networks::parse_octets(&resolver.value).is_some_and(|octets| {
                !atomos_ip_address::LOCAL_NETWORK.contains(&atomos_ip_address::scope(octets.into()))
            })
        })
    }
}

/// Whether this machine has a way to a resolver at `address`: through a
/// network the internet is behind -- its way out, which carries its default
/// route, whether its file says so or its project derived it (Q-272, Q-330)
/// -- or on a network of its own whose addresses hold the resolver's.
#[must_use]
pub fn reached(config: &super::Config, address: &str) -> bool {
    use super::networks::{Fixed, parse_octets};
    let on = |network: &super::networks::Network| {
        let (Some(own), Some(asked)) = (
            network.address.value.fixed().map(Fixed::network),
            parse_octets(address),
        ) else {
            return false;
        };
        own.contains(asked.into())
    };
    config
        .networks
        .iter()
        .any(|network| network.reaches_internet().is_some() || on(network))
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
    without_post_quantum(path, dns)?;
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
    Ok(())
}

/// A resolver asked over TLS that agrees no post-quantum key exchange
/// ([`WITHOUT_POST_QUANTUM`]), refused at its line with why: Unbound would
/// be refused by it, and no exception can let it in.
fn without_post_quantum(path: &str, dns: &Dns) -> Result<(), Error> {
    if dns.in_the_clear().is_some() {
        return Ok(());
    }
    let Some((resolver, name)) = dns.upstream.iter().find_map(|resolver| {
        WITHOUT_POST_QUANTUM
            .iter()
            .find(|(address, _)| *address == resolver.value)
            .map(|(_, name)| (resolver, *name))
    }) else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(resolver),
        field: "dns.upstream".to_owned(),
        problem: format!(
            "{} is the resolver {name}, which agrees no post-quantum key exchange over TLS \
             (measured 2026-12-28)",
            resolver.value
        ),
        expected: "resolvers that agree X25519MLKEM768 or better over TLS, such as Quad9's \
                   9.9.9.9 and 149.112.112.112"
            .to_owned(),
        found: resolver.value.clone(),
        remedy: "name another provider's resolvers, Quad9's in Europe: atomos asks every \
                 resolver for a post-quantum key exchange and refuses one without \
                 (D-20261227-1555-8), and Unbound asks every resolver in one TLS context, so \
                 no declared exception can let one of them in"
            .to_owned(),
    }
    .at())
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

/// The project's `allowances`: each a name a feed could list, said once,
/// with a reason, each network it names one of the project's and each
/// machine one of its entries, by the name the project file knows it by
/// (`machines`).
///
/// # Errors
///
/// [`Error::Invalid`] at the first field that is not one of these.
pub fn validate_allowances(
    path: &str,
    allowances: &[Allowance],
    networks: &[&str],
    machines: &[&str],
) -> Result<(), Error> {
    each_allowance(path, allowances)?;
    let stranger = allowances
        .iter()
        .flat_map(|allowance| &allowance.machines)
        .find(|machine| !machines.contains(&machine.value.as_str()));
    if let Some(machine) = stranger {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(machine),
            field: "allowances.machines".to_owned(),
            problem: format!("{} is no machine of the project", machine.value),
            expected: format!(
                "a machine under `machines`, by the name the project file knows it by: {}",
                machines.join(", ")
            ),
            found: format!("{:?}", machine.value),
            remedy: "name a machine of the project, a router pair by its pair's name".to_owned(),
        }
        .at());
    }
    let unknown = allowances
        .iter()
        .flat_map(|allowance| &allowance.networks)
        .find(|network| !networks.contains(&network.value.as_str()));
    if let Some(network) = unknown {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(network),
            field: "allowances.networks".to_owned(),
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

/// Each allowance a name a feed could list, said once, with a reason, and
/// naming each network and each machine at most once.
fn each_allowance(path: &str, allowances: &[Allowance]) -> Result<(), Error> {
    let field = "allowances";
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
        let because = super::text::read(path, TextField::Allowance, &allowance.because)?;
        if because.trim().is_empty() {
            return refuse(
                TextField::Allowance.word(),
                at(&allowance.because),
                "no reason".to_owned(),
                &TextField::Allowance.expected(),
                format!("{because:?}"),
                "a name a security list blocks is let through only for a reason somebody can \
                 read later",
            );
        }
        for (list, scope, what) in [
            (&allowance.networks, "networks", "a network"),
            (&allowance.machines, "machines", "a machine"),
        ] {
            for (index, entry) in list.iter().enumerate() {
                if list[..index]
                    .iter()
                    .any(|before| before.value == entry.value)
                {
                    return refuse(
                        &format!("{field}.{scope}"),
                        at(entry),
                        format!("{} is named twice", entry.value),
                        "each once",
                        format!("{:?}", entry.value),
                        &format!("{what} is named once in an allowance"),
                    );
                }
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

    match atomos_ip_address::scope(octets.into()) {
        // Asking ourselves is a loop, and the symptom is a machine where every
        // query times out rather than fails.
        Scope::Loopback => refuse(
            "the loopback address, which is this machine",
            "a machine that forwards to itself answers nothing; name the resolver the queries \
             should actually reach",
        ),
        Scope::Unspecified => refuse(
            "not an address a query can be sent to",
            "0.0.0.0 means \"this host\" or \"any\", depending on who is asked, and neither is a \
             resolver",
        ),
        // 224/4 upwards: multicast and the reserved range above it, plus the
        // broadcast address itself.
        Scope::Multicast | Scope::Reserved | Scope::Broadcast => refuse(
            "a multicast or reserved address",
            "a resolver is one machine; an address that means \"many\" or \"none\" is not one",
        ),
        _ => Ok(()),
    }
}
