// SPDX-License-Identifier: Apache-2.0

//! Where this machine asks about names it does not serve.
//!
//! A machine that only *joins* networks needs nothing here: it is told where
//! to ask by whoever runs the network it joined. A machine that **serves** one
//! answers for the names on it and has to ask somebody about everything else,
//! and who that is belongs to the operator rather than to this project — it is
//! their network, their contract and, often, their regulator.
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
//! **Asked over TLS, where the resolvers prove a name** (M5.4): `tls_name` names
//! the name the resolvers prove with their certificates -- one provider's
//! pair answers as one name -- and every question then goes to port 853 over
//! TLS 1.3 alone, which nobody on the way reads or changes. Absent, the
//! resolvers are asked as DNS always was, in the clear, and DNSSEC is what
//! holds the answers.
//!
//! **Answers checked against security lists** (decision 0089): the resolver
//! refuses a name a feed of the catalogue lists as malware's, phishing's or
//! a botnet's -- never an advertiser's -- and says each refusal in the
//! journal. `allowances` lets a name through, for the networks or the
//! firewall's client groups it names, with the reason it is safe; the project's
//! own `dns.allowances` lets one through on every machine of it. `feeds_key`
//! is abuse.ch's key, which two of the feeds need and which a project whose
//! `use` is `not_for_profit` or `licensed` may give. Only the project turns
//! the protection off (`dns.threat_protection: false`, [`ProjectDns`]), and
//! only with an acknowledgement: a risk accepted, said at every build.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::vault_ref::VaultRef;
use crate::error::Error;

/// How many resolvers a machine that serves DNS needs.
///
/// Not a minimum that could be raised by configuration: it is the number below
/// which the answer stops being an answer.
pub const RESILIENT: usize = 2;

/// Where queries go that this machine cannot answer itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// The resolvers to forward to, in the order they are asked. At least
    /// [`RESILIENT`] of them.
    pub upstream: Vec<Spanned<String>>,

    /// `false`: answers are passed on without their signatures checked, and
    /// the build warns (Q-151, Q-220). Absent means every answer is checked
    /// against the root's keys before this machine passes it on.
    #[serde(default)]
    pub dnssec: Option<Spanned<bool>>,

    /// The name the resolvers prove with their certificates, where they are
    /// asked over TLS (DNS over TLS, RFC 7858): `dns.quad9.net`. Absent, they
    /// are asked in the clear.
    #[serde(default)]
    pub tls_name: Option<Spanned<String>>,

    /// The names the threat feeds never block here, each with why it is
    /// safe, for the networks or the firewall's client groups it names -- every client of
    /// the machine where it names neither (decision 0089). Absent, every
    /// name a feed lists is refused but those atomos needs itself and those
    /// the project allows.
    #[serde(default)]
    pub allowances: Vec<Allowance>,

    /// abuse.ch's key (its Auth-Key), from the vault, with which URLhaus and
    /// ThreatFox are fetched beside Feodo Tracker: for a project whose `use`
    /// is `not_for_profit`, or `licensed` (decision 0089). Absent, the feeds
    /// that need none.
    #[serde(default)]
    pub feeds_key: Option<Spanned<VaultRef>>,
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
    pub allowances: Vec<ProjectAllowance>,

    /// `false`: no machine of the project refuses what the threat feeds
    /// list -- a build error until the project acknowledges
    /// `threat-protection-off`, a risk accepted. Absent or `true`, every
    /// machine that asks upstream is protected.
    #[serde(default)]
    pub threat_protection: Option<Spanned<bool>>,
}

/// What a project uses its machines for, as its file says it in `use`: what
/// the threat feeds' terms are held to (decision 0089).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Usage {
    /// A company's, the default where the file says nothing: the safe
    /// reading of a licence.
    Commercial,
    /// A home's, a club's or a charity's.
    NotForProfit,
    /// A company's that holds a commercial licence of abuse.ch's data,
    /// which Spamhaus sells.
    Licensed,
}

impl Usage {
    /// The use, as the feeds' terms are held to it.
    #[must_use]
    pub fn of_the_feeds(self) -> atomos_threats::feed::Use {
        match self {
            Self::Commercial => atomos_threats::feed::Use::Commercial,
            Self::NotForProfit => atomos_threats::feed::Use::NotForProfit,
            Self::Licensed => atomos_threats::feed::Use::Licensed,
        }
    }
}

impl ProjectDns {
    /// Whether every machine of the project that asks upstream refuses what
    /// the threat feeds list: unless `threat_protection` says `false`.
    #[must_use]
    pub fn protects(&self) -> bool {
        self.threat_protection
            .as_ref()
            .is_none_or(|protection| protection.value)
    }
}

/// A name the threat feeds never block on every machine of the project,
/// for whom, and why: a machine's [`Allowance`] without its `client_groups`,
/// which are one machine's firewall's and so said in that machine's file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAllowance {
    /// The name, which lets every name below it through too.
    pub name: Spanned<String>,
    /// Why it is safe: a sentence, required, as an acknowledgement's is.
    pub because: Spanned<String>,
    /// The project's networks whose clients it is let through for. Absent,
    /// every client of every machine.
    #[serde(default)]
    pub networks: Vec<Spanned<String>>,
}

impl ProjectAllowance {
    /// The allowance, as a machine of the project holds it: for no group.
    #[must_use]
    pub fn as_allowance(&self) -> Allowance {
        Allowance {
            name: self.name.clone(),
            because: self.because.clone(),
            networks: self.networks.clone(),
            client_groups: Vec::new(),
        }
    }
}

/// A name the threat feeds never block, for whom, and why.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowance {
    /// The name, which lets every name below it through too.
    pub name: Spanned<String>,
    /// Why it is safe: a sentence, required, as an acknowledgement's is.
    pub because: Spanned<String>,
    /// The networks whose clients it is let through for. With `client_groups`
    /// absent too, every client's.
    #[serde(default)]
    pub networks: Vec<Spanned<String>>,
    /// The firewall's client groups whose clients it is let through for.
    #[serde(default)]
    pub client_groups: Vec<Spanned<String>>,
}

impl Dns {
    /// Whether every answer is checked before it is passed on.
    #[must_use]
    pub fn validates(&self) -> bool {
        self.dnssec.as_ref().is_none_or(|dnssec| dnssec.value)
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
    use super::networks::{mask, parse_cidr, parse_octets};
    let on = |network: &super::networks::Network| {
        let (Some((own, prefix)), Some(asked)) =
            (parse_cidr(&network.address.value), parse_octets(address))
        else {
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
    if let Some(name) = &dns.tls_name {
        validate_tls(path, name)?;
    }
    if let Some(key) = &dns.feeds_key {
        super::vault_ref::validate(path, "dns.feeds_key", key)?;
    }
    validate_allowances(path, "dns.allowances", &dns.allowances)
}

/// The project's block: its allowances, as a machine's are held, each
/// network one of the project's. A group is a machine's firewall's, which
/// the project's allowance has no field for.
///
/// # Errors
///
/// [`Error::Invalid`] at the first field that is not one of these.
pub fn validate_project(path: &str, dns: &ProjectDns, networks: &[&str]) -> Result<(), Error> {
    let allowances: Vec<Allowance> = dns
        .allowances
        .iter()
        .map(ProjectAllowance::as_allowance)
        .collect();
    validate_allowances(path, "dns.allowances", &allowances)?;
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
/// reason, and naming each network and group at most once and never with an
/// empty list.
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
        let name = match atomos_threats::name::read(&allowance.name.value) {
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
                "one entry says every network and group the name is let through for",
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
        for (field, list) in [
            (format!("{field}.networks"), &allowance.networks),
            (format!("{field}.client_groups"), &allowance.client_groups),
        ] {
            for (index, entry) in list.iter().enumerate() {
                if list[..index]
                    .iter()
                    .any(|before| before.value == entry.value)
                {
                    return refuse(
                        &field,
                        at(entry),
                        format!("{} is named twice", entry.value),
                        "each once",
                        format!("{:?}", entry.value),
                        "a network or a group is named once in an allowance",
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
    if value.contains('.')
        && super::dns_name(value)
        && super::networks::parse_octets(value).is_none()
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
