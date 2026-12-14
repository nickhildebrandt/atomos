// SPDX-License-Identifier: Apache-2.0

//! What a machine's DNS threat protection is, derived from its configuration
//! (decision 0089): the feeds it fetches, the names it never blocks, and
//! the names the operator lets through, for whom and why.
//!
//! - **The feeds** are the catalogue's ([`atomos_threats::feed`]) whose terms
//!   allow the project's `use`: Feodo Tracker, free for any use, always;
//!   URLhaus and ThreatFox, free for not-for-profit use and under Spamhaus's
//!   licence, where the project's `use` is one of those and the machine
//!   gives abuse.ch's key. Never a list of advertising or tracking.
//! - **The names never blocked** are derived, and nobody edits them: what
//!   the machine and atomos need to stay themselves whatever a feed says --
//!   the instance's domain, every name the configuration serves or reaches
//!   (its tests' sites, its clock's servers, its backup target, the server
//!   that keeps its domain), the address it takes its updates from, the
//!   name its resolvers prove over TLS, each feed's own host, and every host
//!   atomos's own tools reach from a network the machine serves
//!   ([`REACHED`]): Debian's archive, the scanner's sources, the certificate
//!   authorities' issuance and revocation. The resolver asks them first, and
//!   a pass there ends the search: a feed that lists one, poisoned or by
//!   mistake, cannot cut the machine off from its own next version.
//! - **The names let through** are the machine's `dns.allowances` and the
//!   project's, each scoped to networks and groups, with its reason.
//!
//! A machine runs it wherever it runs a resolver that asks upstream: where it
//! serves a network and its `dns` block names resolvers -- unless the
//! project turned it off, a risk it acknowledges ([`turned_off`]). One with
//! no way out asks nobody, and has nothing to protect a client from.

use atomos_threats::feed::Feed;
use serde_saphyr::Spanned;

use crate::error::Location;
use crate::schema::dns::{Allowance, Dns};
use crate::schema::networks::Role;
use crate::schema::{Config, at};

/// Where the build puts the fetcher (decision 0089).
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-threats";

/// The account the fetcher runs as, which owns the zones it keeps: they
/// outlive each run, and a user of the moment would leave them to whoever
/// is given its uid next (§12b).
pub const ACCOUNT: &str = "atomos-threats";

/// The fetcher's service, which its timer starts.
pub const FETCHER: &str = "atomos-threats";

/// The service that tells the resolver to read the zones again, once the
/// fetcher changed one: the one part with the resolver's control socket,
/// and no network.
pub const LOADER: &str = "atomos-threats-load";

/// The hosts atomos's own tools reach from a network a machine serves --
/// the builder, `atomos scan`, a client's certificate checks -- each with
/// what it is: never refused, whatever a feed lists. A host a tool of
/// atomos's reaches is added here, which a guard test holds every address
/// in the code base to.
pub const REACHED: &[(&str, &str)] = &[
    (
        "deb.debian.org",
        "Debian's archive, which atomos builds from",
    ),
    (
        "snapshot.debian.org",
        "Debian's archive as it was, which a lock list pins",
    ),
    (
        "security-tracker.debian.org",
        "Debian's security tracker, which atomos scan reads",
    ),
    (
        "nvd.nist.gov",
        "NIST's vulnerability database, which atomos scan reads",
    ),
    (
        "osv-vulnerabilities.storage.googleapis.com",
        "OSV's vulnerability database, which atomos scan reads",
    ),
    (
        "epss.empiricalsecurity.com",
        "FIRST's exploit prediction scores, which atomos scan reads",
    ),
    (
        "www.cisa.gov",
        "CISA's catalogue of exploited vulnerabilities, which atomos scan reads",
    ),
    (
        "github.com",
        "where OpenZFS publishes the releases atomos builds",
    ),
    (
        "release-assets.githubusercontent.com",
        "where GitHub serves a release's files",
    ),
    (
        "objects.githubusercontent.com",
        "where GitHub serves a release's files",
    ),
    (
        "letsencrypt.org",
        "Let's Encrypt, the ACME certificate authority, its issuance",
    ),
    ("lencr.org", "Let's Encrypt's revocation lists and OCSP"),
    ("digicert.com", "DigiCert's revocation lists and OCSP"),
    ("sectigo.com", "Sectigo's revocation lists and OCSP"),
    ("usertrust.com", "Sectigo's revocation lists and OCSP"),
    ("globalsign.com", "GlobalSign's revocation lists and OCSP"),
    (
        "pki.goog",
        "Google Trust Services' revocation lists and OCSP",
    ),
];

/// A machine's DNS threat protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    /// The feeds it fetches, in the order the resolver asks them.
    pub feeds: Vec<Feed>,
    /// The names it never blocks, each with why, each once: none below
    /// another of them.
    pub passed: Vec<Passed>,
    /// The names the operator lets through.
    pub allowed: Vec<Allowed>,
}

/// A name never blocked, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The name, which passes every name below it too.
    pub name: String,
    /// What it is, in a phrase: `the instance's domain`.
    pub why: String,
}

/// A name the operator lets through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// The name, in lower case, which lets every name below it through too.
    pub name: String,
    /// Why it is safe, as written.
    pub because: String,
    /// The networks whose clients it is let through for.
    pub networks: Vec<String>,
    /// The firewall's client groups whose clients it is let through for.
    pub client_groups: Vec<String>,
    /// Where it is written.
    pub at: Location,
    /// Whether it is written in the project's file, rather than the
    /// machine's.
    pub project: bool,
}

impl Allowed {
    /// Whether it is let through for every client of the machine.
    #[must_use]
    pub fn everywhere(&self) -> bool {
        self.networks.is_empty() && self.client_groups.is_empty()
    }

    /// `allowance`, written in the project's file where `project` says so.
    fn of(allowance: &Allowance, project: bool) -> Self {
        let values = |list: &[Spanned<String>]| -> Vec<String> {
            list.iter().map(|entry| entry.value.clone()).collect()
        };
        Self {
            name: allowance
                .name
                .value
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            because: allowance.because.value.clone(),
            networks: values(&allowance.networks),
            client_groups: values(&allowance.client_groups),
            at: at(&allowance.name),
            project,
        }
    }

    /// The tags of the clients it is let through for, as the resolver tells
    /// them apart: each network's, then each group's, as written. None for
    /// every client.
    #[must_use]
    pub fn tags(&self) -> Vec<String> {
        self.networks
            .iter()
            .map(|network| network_tag(network))
            .chain(self.client_groups.iter().map(|group| group_tag(group)))
            .collect()
    }

    /// Why, as its zone says it: its words, each one space apart.
    #[must_use]
    pub fn reason(&self) -> String {
        self.because
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The tag the resolver gives the clients of a network the machine serves.
#[must_use]
pub fn network_tag(network: &str) -> String {
    format!("network-{network}")
}

/// The tag the resolver gives the clients of a group of the firewall's.
#[must_use]
pub fn group_tag(group: &str) -> String {
    format!("group-{group}")
}

/// The protection `config` derives: none where the machine asks no resolver
/// upstream -- says nothing of `dns`, as one that does names at least
/// [`crate::schema::dns::RESILIENT`] resolvers -- or the project turned it
/// off.
#[must_use]
pub fn of(config: &Config) -> Option<Protection> {
    if turned_off(config).is_some() {
        return None;
    }
    config.dns.as_ref().map(|dns| derived(config, &dns.value))
}

/// Where the project turns the protection off for `config`, a machine that
/// would have it: the line that says so.
#[must_use]
pub fn turned_off(config: &Config) -> Option<&Spanned<bool>> {
    config.dns.as_ref()?;
    let project = config.project_dns.as_ref()?;
    if project.protects() {
        None
    } else {
        project.threat_protection.as_ref()
    }
}

/// The protection of `config`, which asks upstream as `dns` says.
fn derived(config: &Config, dns: &Dns) -> Protection {
    let feeds: Vec<Feed> = Feed::ALL
        .into_iter()
        .filter(|feed| {
            feed.terms().allow(config.usage())
                && (!feed.keyed() || (dns.feeds_key.is_some() && key_at_boot(config)))
        })
        .collect();
    let served: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect();
    // The project's, where it holds for some client of this machine: every
    // client, or one of a network it serves.
    let project = config
        .project_dns
        .iter()
        .flat_map(|project| &project.allowances)
        .filter(|allowance| {
            allowance.networks.is_empty()
                || allowance
                    .networks
                    .iter()
                    .any(|network| served.contains(&network.value.as_str()))
        })
        .map(|allowance| {
            let mut allowed = Allowed::of(&allowance.as_allowance(), true);
            allowed
                .networks
                .retain(|network| served.contains(&network.as_str()));
            allowed
        });
    Protection {
        passed: passed(config, &feeds),
        feeds,
        allowed: dns
            .allowances
            .iter()
            .map(|allowance| Allowed::of(allowance, false))
            .chain(project)
            .collect(),
    }
}

/// Whether abuse.ch's key reaches the fetcher: it is given from the vault,
/// which a TPM does not open at boot until the installer that seals it to
/// the machine is built -- as `atomos-dyndns`'s secret waits.
#[must_use]
pub fn key_at_boot(config: &Config) -> bool {
    config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value.opens_at_boot())
}

/// The names `config` never blocks, fetching `feeds`: each a name a feed
/// could list, once, none below another, in order.
fn passed(config: &Config, feeds: &[Feed]) -> Vec<Passed> {
    let mut wanted: Vec<(String, String)> = Vec::new();
    let domain = config.domain.as_ref().map(|domain| domain.value.as_str());
    if let Some(domain) = domain {
        wanted.push((domain.to_owned(), "the instance's domain".to_owned()));
    }
    // A test asks of a name; it is no need of the machine's. A name a test
    // asks that a feed lists is refused, and the test says so, until an
    // allowance lets it through with its reason.
    for in_use in config
        .names_in_use(domain)
        .into_iter()
        .filter(|in_use| !in_use.field.starts_with("tests."))
    {
        wanted.push((in_use.name, in_use.what.to_owned()));
    }
    if config.time.is_none() {
        for server in crate::schema::time::SERVERS {
            wanted.push((
                server.to_owned(),
                "a server the clock is kept from".to_owned(),
            ));
        }
    }
    if let Some(published) = &config.published
        && let Some(host) = crate::schema::url_host(&published.from)
    {
        wanted.push((
            host.to_owned(),
            "the address the machine takes its updates from".to_owned(),
        ));
    }
    if let Some(name) = config
        .dns
        .as_ref()
        .and_then(|dns| dns.value.tls_name.as_ref())
    {
        wanted.push((
            name.value.clone(),
            "the name the resolvers prove over TLS".to_owned(),
        ));
    }
    for feed in feeds {
        wanted.push((
            feed.host().to_owned(),
            format!("where {} is fetched from", feed.provider()),
        ));
    }
    for (host, what) in REACHED {
        wanted.push(((*host).to_owned(), (*what).to_owned()));
    }
    let mut names: Vec<(atomos_threats::name::Name, String)> = Vec::new();
    for (name, why) in wanted {
        // A name of one label, a test's address: no feed lists either.
        let Ok(name) = atomos_threats::name::read(&name) else {
            continue;
        };
        if names.iter().any(|(kept, _)| name.is_within(kept)) {
            continue;
        }
        names.retain(|(kept, _)| !kept.is_within(&name));
        names.push((name, why));
    }
    names.sort();
    names
        .into_iter()
        .map(|(name, why)| Passed {
            name: name.as_text().to_owned(),
            why,
        })
        .collect()
}
