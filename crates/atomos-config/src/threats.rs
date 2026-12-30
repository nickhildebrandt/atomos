// SPDX-License-Identifier: Apache-2.0

//! What a machine's DNS threat protection is, derived from its configuration
//! (decision 0089): the feeds it fetches, the names it never blocks, and
//! the names the operator lets through, for whom and why.
//!
//! - **The feeds** are those of the catalogue ([`atomos_feeds::feed`]) the
//!   project's `threats` names (Q-496, Q-518, decision 0100), each under
//!   the terms the project accepts by naming it: Feodo Tracker's and
//!   Spamhaus's free of charge; URLhaus's and ThreatFox's with the key of
//!   an account at abuse.ch, which the list names; and the organisation's
//!   own TAXII 2.1 collection, where the project declares one, with the
//!   credentials of an account of its server (roadmap M5.175). Security
//!   lists are
//!   what atomos recommends; a list of advertising or tracking is to be an
//!   opt-in category, never recommended (Q-569), and none is in the
//!   catalogue yet (roadmap M5.54).
//! - **The names never blocked** are derived, and nobody edits them: what
//!   the machine and atomos need to stay themselves whatever a feed says --
//!   the instance's domain, every name the configuration serves or reaches
//!   (its tests' sites, its clock's servers, its backup target, the server
//!   that keeps its domain), the name its resolvers prove over TLS, each
//!   feed's own host, the service the project's desktops look their
//!   position up with, every host a program of atomos's own code asks over
//!   HTTPS -- the register of its policies, `atomos_http_agent::policy::ALL`:
//!   the scanner's sources, MET's forecasts, the central bank's rates, but
//!   not a policy's whose hosts are passed only where its program's unit
//!   runs (`atomos_http_agent::policy::Passed`), which its module passes there;
//!   every base the build's own code fetches below,
//!   `atomos_oci::bases::ALL`: Debian's archive and its history, and
//!   crates.io's crates -- and the hosts the build and
//!   the certificate checks reach by what their data names alone
//!   ([`REACHED`]): the downloads a recipe pins, the certificate
//!   authorities' issuance and revocation.
//!   The resolver asks them first, and
//!   a pass there ends the search: a feed that lists one, poisoned or by
//!   mistake, cannot cut the machine off from its own next version.
//! - **The names let through** are the project's `allowances`, each for
//!   every client or the clients of the networks it names, with its reason.
//!
//! A machine runs it wherever it runs a resolver that asks upstream: where
//! its `dns` block names resolvers. One with no way out asks nobody, and has
//! nothing to protect a client from. A free feed the project leaves out of
//! its `threats`, or the list written empty, is a weakening that holds the
//! build until it is acknowledged ([`left_out`]).
//!
//! The firewall's side (decision 0092) is derived here too, as the one
//! fetcher keeps both: a machine that forwards for others drops what the
//! project's feeds of addresses and networks list ([`blocking`]) -- Feodo
//! Tracker's and Spamhaus's DROP -- and a machine with a service narrowed to
//! countries fetches DB-IP's database for it ([`narrowings`]). What the fetcher fetches for all of it is
//! [`fetched`]; where nothing is, nothing is fetched and no unit written.

use std::net::IpAddr;
use std::sync::OnceLock;

use atomos_feeds::feed::Feed;
use atomos_feeds::name::Name;
use atomos_feeds::settings::Needed;
use atomos_yaml::Spanned;

use crate::error::Location;
use crate::schema::dns::Allowance;
use crate::schema::services::Service;
use crate::schema::{Config, at};

/// Where the build puts the fetcher (decision 0089).
pub const PROGRAM: &str = atomos_programs::FEEDS.path;

/// The account the fetcher runs as, which owns the zones it keeps: they
/// outlive each run, and a user of the moment would leave them to whoever
/// is given its uid next (§12b).
pub const ACCOUNT: &str = "atomos-feeds";

/// The fetcher's service, which its timer starts.
pub const FETCHER: &str = "atomos-feeds";

/// The service that tells the resolver to read the zones again, once the
/// fetcher changed one: the one part with the resolver's control socket,
/// and no network.
pub const LOADER: &str = "atomos-feeds-load";

/// The service that fills the firewall's sets again, once the fetcher
/// changed a list, and whenever the ruleset is loaded: the one part that
/// holds the firewall, with netlink to the kernel and no network.
pub const SETS: &str = atomos_feeds::program::SETS;

/// What a machine's fetcher fetches, and what its firewall loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// Every feed it fetches: the resolver's, in the order it asks them,
    /// then the firewall's.
    pub feeds: Vec<Feed>,
    /// The feeds whose lists the firewall drops by.
    pub blocked: Vec<Feed>,
    /// The sets of countries its services are narrowed to, each once.
    pub countries: Vec<Vec<String>>,
    /// The names it never refuses, each with why ([`Protection::passed`]).
    pub passed: Vec<Passed>,
    /// The addresses it reaches by their address, each with what it is,
    /// which no feed's list is loaded with ([`needed`]).
    pub needed: Vec<Needed>,
    /// The project's collection, where it fetches it.
    pub collection: Option<atomos_feeds::collection::Collection>,
}

/// The hosts atomos's tools reach from a network a machine serves by what
/// their data names alone, which no code of atomos's names -- the
/// downloads a recipe pins, a client's certificate checks -- each with
/// what it is: never refused, whatever a feed lists. A host a program's
/// own code asks is its policy's, in the register
/// `atomos_http_agent::policy::ALL`, and a base the build's own code fetches
/// below is `atomos_oci::bases::ALL`'s: both are never refused by that.
pub const REACHED: &[(&str, &str)] = &[
    (
        "github.com",
        "where OpenZFS publishes the releases atomos builds, k3s the binary a cluster runs, and \
         Noto's projects the archives a desktop's faces are taken from",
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
    /// The machines it holds on, each by the name the project file knows it
    /// by: none for every machine of the project.
    pub machines: Vec<String>,
    /// Where it is written, in the project's file: its name's place.
    pub at: Location,
    /// Where why is written.
    pub because_at: Location,
    /// Where the first network it is let through for is written, where one
    /// is.
    pub networks_at: Option<Location>,
    /// Where the first machine it holds on is written, where one is.
    pub machines_at: Option<Location>,
}

impl Allowed {
    /// Whether it is let through for every client of the machine.
    #[must_use]
    pub fn everywhere(&self) -> bool {
        self.networks.is_empty()
    }

    /// Whether it holds on the machine the project file knows as
    /// `known_as`: on every machine where it names none.
    #[must_use]
    pub fn holds_on(&self, known_as: &str) -> bool {
        self.machines.is_empty() || self.machines.iter().any(|machine| machine == known_as)
    }

    /// `allowance`, as the project's file writes it.
    pub(crate) fn of(allowance: &Allowance) -> Self {
        Self {
            name: allowance
                .name
                .value
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            because: allowance.because.value.clone(),
            networks: allowance
                .networks
                .iter()
                .map(|network| network.value.clone())
                .collect(),
            machines: allowance
                .machines
                .iter()
                .map(|machine| machine.value.clone())
                .collect(),
            at: at(&allowance.name),
            because_at: at(&allowance.because),
            networks_at: allowance.networks.first().map(at),
            machines_at: allowance.machines.first().map(at),
        }
    }

    /// The tags of the clients it is let through for, as the resolver tells
    /// them apart: each network's, as written. None for every client.
    #[must_use]
    pub fn tags(&self) -> Vec<String> {
        self.networks
            .iter()
            .map(|network| network_tag(network))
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

/// A layer of a machine's protection: its rules of one kind, which answer
/// every name they hold alike -- a pass, or a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// The names never refused: each passed, for every client.
    Passed,
    /// The names let through: each passed, for the clients it names.
    Allowed,
    /// The feeds: what each lists, refused.
    Fed,
}

impl Layer {
    /// The layers in the one order the resolver asks them (decision 0089),
    /// which every reader of the protection follows -- the resolver's
    /// configuration ([`Protection::rules`]) as `atomos dns why`: the names
    /// never refused first, so that a feed that lists one, poisoned or by
    /// mistake, cannot cut the machine off from what it needs; then the
    /// names let through, which the operator vouches for; the feeds last.
    /// The first rule that holds a name for a client decides it.
    pub const ORDER: [Self; 3] = [Self::Passed, Self::Allowed, Self::Fed];
}

/// One rule of a machine's protection, as its resolver holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule<'a> {
    /// A name never refused.
    Passed(&'a Passed),
    /// A name let through.
    Allowed(&'a Allowed),
    /// A feed.
    Fed(Feed),
}

impl Rule<'_> {
    /// Whether it holds `name`: a pass or an allowance where the name is
    /// its own or lies below it; a feed where `listed` says it lists the
    /// name -- what only the feed's version on the machine knows.
    #[must_use]
    pub fn holds(self, name: &Name, listed: impl Fn(Feed) -> bool) -> bool {
        let below =
            |text: &str| atomos_feeds::name::read(text).is_ok_and(|its| name.is_within(&its));
        match self {
            Self::Passed(passed) => below(&passed.name),
            Self::Allowed(allowed) => below(&allowed.name),
            Self::Fed(feed) => listed(feed),
        }
    }

    /// Whether it applies to a client on `network`, the network the machine
    /// serves it on where an allowance may name it, none otherwise: every
    /// rule but an allowance for some clients applies to every client.
    #[must_use]
    pub fn applies_to(self, network: Option<&str>) -> bool {
        match self {
            Self::Allowed(allowed) => {
                allowed.everywhere()
                    || network
                        .is_some_and(|network| allowed.networks.iter().any(|its| its == network))
            }
            Self::Passed(_) | Self::Fed(_) => true,
        }
    }
}

impl Protection {
    /// Its rules of `layer`, in the order the protection holds them.
    fn layer(&self, layer: Layer) -> Vec<Rule<'_>> {
        match layer {
            Layer::Passed => self.passed.iter().map(Rule::Passed).collect(),
            Layer::Allowed => self.allowed.iter().map(Rule::Allowed).collect(),
            Layer::Fed => self.feeds.iter().copied().map(Rule::Fed).collect(),
        }
    }

    /// Its rules, in the order the resolver asks them: layer by layer in
    /// [`Layer::ORDER`], each in its own order.
    pub fn rules(&self) -> impl Iterator<Item = Rule<'_>> {
        Layer::ORDER.into_iter().flat_map(|layer| self.layer(layer))
    }

    /// The rule that decides `name` for a client on `network` (as
    /// [`Rule::applies_to`] reads it), each feed listing it where `listed`
    /// says so: the first of [`Self::rules`] that holds it and applies to
    /// the client. None, and the resolver answers as the resolvers it asks
    /// upstream answer.
    #[must_use]
    pub fn deciding(
        &self,
        name: &Name,
        network: Option<&str>,
        listed: impl Fn(Feed) -> bool,
    ) -> Option<Rule<'_>> {
        self.rules()
            .find(|rule| rule.applies_to(network) && rule.holds(name, &listed))
    }
}

/// The protection `config` derives: none where the machine asks no resolver
/// upstream -- says nothing of `dns`, as one that does names at least
/// [`crate::schema::dns::RESILIENT`] resolvers.
///
/// The dearest reading of the feeds, for the names it never refuses:
/// whether there is one is [`protected`], and its feeds are [`resolved`].
#[must_use]
pub fn of(config: &Config) -> Option<Protection> {
    protected(config).then(|| derived(config))
}

/// Whether `config` derives a protection ([`of`]): whether its resolver
/// asks upstream. Answered of the `dns` block alone, without deriving the
/// names the protection never refuses, which only a reader of them asks
/// for.
#[must_use]
pub fn protected(config: &Config) -> bool {
    config.forwards_to().is_some()
}

/// The feeds `config`'s resolver refuses by ([`Protection::feeds`]), in
/// the order it asks them: none where it asks no resolver upstream.
#[must_use]
pub fn resolved(config: &Config) -> Vec<Feed> {
    if protected(config) {
        resolver_feeds(config)
    } else {
        Vec::new()
    }
}

/// The feeds of `config`'s resolver, where it asks upstream.
fn resolver_feeds(config: &Config) -> Vec<Feed> {
    taken(config)
        .into_iter()
        .filter(|feed| feed.resolved())
        .collect()
}

/// The project's feeds `config` takes, in the catalogue's order: each its
/// `threats` names, and one fetched with a secret -- abuse.ch's key, the
/// collection's credentials -- only where it reaches the fetcher: it is
/// given from the vault, so where the vault opens at boot
/// ([`Config::vault_opened_at_boot`]); a machine with none has no key.
fn taken(config: &Config) -> Vec<Feed> {
    let named: Vec<Feed> = config
        .threats
        .iter()
        .flat_map(|threats| &threats.value)
        .filter_map(crate::schema::threats::Threat::of)
        .collect();
    Feed::ALL
        .into_iter()
        .filter(|feed| {
            named.contains(feed)
                && (feed.credential().is_none() || config.vault_opened_at_boot().is_some())
        })
        .collect()
}

/// The keys of the keyed feeds `config`'s fetcher is given (decision 0089):
/// each the project's `threats` names a key for, where the machine resolves
/// upstream -- carried in its vault.
#[must_use]
pub fn keys(config: &Config) -> Vec<&Spanned<crate::schema::VaultRef>> {
    if !protected(config) {
        return Vec::new();
    }
    config
        .threats
        .iter()
        .flat_map(|threats| &threats.value)
        .filter_map(|threat| threat.key.as_ref())
        .collect()
}

/// The key the project's `threats` gives `feed`, where it names the feed
/// with one.
#[must_use]
pub fn key_of(config: &Config, feed: Feed) -> Option<&Spanned<crate::schema::VaultRef>> {
    config
        .threats
        .iter()
        .flat_map(|threats| &threats.value)
        .find(|threat| threat.of() == Some(feed))
        .and_then(|threat| threat.key.as_ref())
}

/// The free feeds of the catalogue the project's `threats` leaves out where
/// `config` would take them: the resolver's where it asks upstream, the
/// firewall's where it forwards for others -- a weakening, said at the
/// list's line ([`crate::warnings::THREAT_FEED_LEFT_OUT`]).
#[must_use]
pub fn left_out(config: &Config) -> Vec<Feed> {
    let Some(threats) = &config.threats else {
        return Vec::new();
    };
    let named: Vec<Feed> = threats
        .value
        .iter()
        .filter_map(crate::schema::threats::Threat::of)
        .collect();
    let resolves = protected(config);
    let forwards = !config.firewall.routes.is_empty();
    crate::schema::threats::recommended()
        .into_iter()
        .map(|(feed, _)| feed)
        .filter(|feed| {
            !named.contains(feed) && ((resolves && feed.resolved()) || (forwards && feed.dropped()))
        })
        .collect()
}

/// The protection of `config`, which asks upstream.
pub(crate) fn derived(config: &Config) -> Protection {
    let feeds = resolver_feeds(config);
    // The networks whose clients ask its resolver: an allowance lets the
    // DNS bypass through nowhere else, and leaves with the resolver where a
    // network's `without` leaves its DNS out (roadmap M3.172).
    let served: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.serves(crate::schema::networks::Served::Dns))
        .map(|network| network.name.value.as_str())
        .collect();
    let known_as = config.known_as();
    // The project's, where it holds on this machine and for some client of
    // it: every client, or one of a network it serves.
    let allowed = config
        .allowances
        .iter()
        .map(Allowed::of)
        .filter(|allowed| allowed.holds_on(known_as))
        .filter(|allowed| {
            allowed.everywhere()
                || allowed
                    .networks
                    .iter()
                    .any(|network| served.contains(&network.as_str()))
        })
        .map(|mut allowed| {
            allowed
                .networks
                .retain(|network| served.contains(&network.as_str()));
            allowed
        })
        .collect();
    Protection {
        passed: passed(config, &every_feed(config, feeds.clone())),
        feeds,
        allowed,
    }
}

/// The feeds whose lists the firewall of `config` drops by (decision
/// 0092): on a machine that forwards for others -- one a route crosses --
/// the project's feeds of addresses and networks, Feodo Tracker's botnet
/// controllers and Spamhaus's hijacked netblocks.
#[must_use]
pub fn blocking(config: &Config) -> Vec<Feed> {
    if config.firewall.routes.is_empty() {
        return Vec::new();
    }
    taken(config)
        .into_iter()
        .filter(|feed| feed.dropped())
        .collect()
}

/// The networks `service` is reached from that the internet reaches into:
/// those its countries narrow.
#[must_use]
pub fn exposed<'a>(config: &'a Config, service: &'a Service) -> Vec<&'a str> {
    service
        .reachable_from
        .iter()
        .map(|network| network.value.as_str())
        .filter(|network| config.is_exposed(network))
        .collect()
}

/// The service narrowed to countries that `port` over `protocol` opens
/// for on `network`, where the internet reaches into it (decision 0092):
/// the opening the early chain drops what comes from outside the countries
/// of. None where the port is no such service's.
#[must_use]
pub fn narrowed_on<'a>(
    config: &'a Config,
    network: &str,
    protocol: crate::schema::firewall::Protocol,
    port: u16,
) -> Option<&'a Service> {
    config.services.iter().find(|service| {
        !service.countries.is_empty()
            && exposed(config, service).contains(&network)
            && service
                .ports()
                .any(|(its, _)| its.protocol == protocol && its.number == port)
    })
}

/// The countries `service` is narrowed to, in order, each once: none where
/// it names none.
#[must_use]
pub fn countries_of(service: &Service) -> Vec<String> {
    let mut countries: Vec<String> = service
        .countries
        .iter()
        .map(|country| country.value.clone())
        .collect();
    countries.sort();
    countries.dedup();
    countries
}

/// The firewall's set of `countries`, codes as a service writes them --
/// `countries.at.ch.de` -- as the loader names it
/// ([`atomos_feeds::sets::countries`]).
#[must_use]
pub fn country_set(countries: &[String]) -> String {
    let parsed: Vec<atomos_feeds::countries::Country> = countries
        .iter()
        .filter_map(|code| code.parse().ok())
        .collect();
    atomos_feeds::sets::countries(&parsed)
}

/// The sets of countries `config`'s services are narrowed to, each once,
/// in order: what the firewall declares a set for, and DB-IP's database is
/// fetched for.
#[must_use]
pub fn narrowings(config: &Config) -> Vec<Vec<String>> {
    let mut sets: Vec<Vec<String>> = config
        .services
        .iter()
        .filter(|service| !exposed(config, service).is_empty())
        .map(countries_of)
        .filter(|countries| !countries.is_empty())
        .collect();
    sets.sort();
    sets.dedup();
    sets
}

/// Whether this machine's firewall's sets are filled -- a feed's list
/// dropped by, or a service narrowed to countries -- and so whether the
/// loader [`SETS`] runs, which keeps the record of what each set holds that
/// the sets' provider of `io.systemd.Metrics` answers from (decision 0324,
/// roadmap M7.2).
#[must_use]
pub fn fills_sets(config: &Config) -> bool {
    !blocking(config).is_empty() || !narrowings(config).is_empty()
}

/// Every feed `config`'s fetcher fetches ([`Fetched::feeds`]): the
/// resolver's, in the order it asks them, then the firewall's. None where
/// it fetches nothing, and no fetcher runs.
#[must_use]
pub fn feeds(config: &Config) -> Vec<Feed> {
    every_feed(config, resolved(config))
}

/// Whether `config`'s fetcher fetches anything ([`fetched`]), answered of
/// the feeds alone.
#[must_use]
pub fn fetches(config: &Config) -> bool {
    !feeds(config).is_empty()
}

/// What `config`'s fetcher fetches, for the resolver and the firewall
/// together: none where it fetches nothing.
///
/// Derived with the names it never refuses: whether it fetches anything is
/// [`fetches`], what it fetches [`feeds`], and whether the firewall's sets
/// are filled [`fills_sets`].
#[must_use]
pub fn fetched(config: &Config) -> Option<Fetched> {
    let protection = of(config);
    let resolved = protection
        .as_ref()
        .map_or_else(Vec::new, |protection| protection.feeds.clone());
    let feeds = every_feed(config, resolved);
    if feeds.is_empty() {
        return None;
    }
    // The resolver's own list where the machine is protected, so that the
    // fetcher, the resolver and `atomos dns why` hold one list; derived for
    // the fetcher alone where only the firewall's lists are fetched.
    let passed = match protection {
        Some(protection) => protection.passed,
        None => passed(config, &feeds),
    };
    Some(Fetched {
        passed,
        needed: needed(config),
        collection: fetched_collection(config, &feeds),
        feeds,
        blocked: blocking(config),
        countries: narrowings(config),
    })
}

/// Every feed `config`'s fetcher fetches: `resolved`, the resolver's, then
/// those of the firewall's not among them.
fn every_feed(config: &Config, resolved: Vec<Feed>) -> Vec<Feed> {
    let mut feeds = resolved;
    for feed in blocking(config) {
        if !feeds.contains(&feed) {
            feeds.push(feed);
        }
    }
    if !narrowings(config).is_empty() {
        feeds.push(Feed::Countries);
    }
    feeds
}

/// The project's collection the fetcher of `config` fetches, fetching
/// `feeds` ([`feeds`]): its `threats`' collection where `feeds` holds it
/// ([`Fetched::collection`]), none otherwise.
#[must_use]
pub fn fetched_collection(
    config: &Config,
    feeds: &[Feed],
) -> Option<atomos_feeds::collection::Collection> {
    feeds
        .contains(&Feed::Collection)
        .then(|| collection(config))
        .flatten()
}

/// The project's collection, where its `threats` declares one.
#[must_use]
pub fn collection(config: &Config) -> Option<atomos_feeds::collection::Collection> {
    config
        .threats
        .iter()
        .flat_map(|threats| &threats.value)
        .find_map(crate::schema::threats::Threat::collection)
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
    if let Some(name) = config.forwards_to().and_then(|dns| dns.value.proven_name()) {
        wanted.push((
            name.value.clone(),
            "the name the resolvers prove over TLS".to_owned(),
        ));
    }
    // Each feed's host; the collection's, its URL's.
    wanted.extend(feeds.iter().filter_map(|feed| {
        let host = feed
            .host()
            .map(str::to_owned)
            .or_else(|| collection(config).map(|collection| collection.host().to_owned()))?;
        Some((host, format!("where {} is fetched from", feed.provider())))
    }));
    for link in &config.links {
        if let Some(host) = link.peer.reached.as_ref().and_then(endpoint_host) {
            wanted.push((
                host,
                format!("the other end of the site link {}", link.name),
            ));
        }
    }
    // The service the project's desktops look their position up with
    // (decision 0201): its host alone, and nobody else's.
    if let Some(host) = config
        .location
        .as_ref()
        .and_then(|location| location.value.lookup.as_ref())
        .and_then(|lookup| lookup.value.host())
    {
        wanted.push((
            host.to_owned(),
            "where the project's desktops look their position up".to_owned(),
        ));
    }
    joined(narrowest(wanted), reached_by_atomos())
        .into_iter()
        .map(|(name, why)| Passed {
            name: name.as_text().to_owned(),
            why,
        })
        .collect()
}

/// The configuration's names `own`, then atomos's `atomos`, each already
/// as [`narrowest`] makes it, joined as [`narrowest`] makes of all of them
/// in that order, sorted: each of `atomos` held against the configuration's
/// alone, which keep a name they share.
fn joined(
    mut own: Vec<(atomos_feeds::name::Name, String)>,
    atomos: &[(atomos_feeds::name::Name, String)],
) -> Vec<(atomos_feeds::name::Name, String)> {
    let mut joined = Vec::with_capacity(own.len() + atomos.len());
    for (name, why) in atomos {
        if own.iter().any(|(kept, _)| name.is_within(kept)) {
            continue;
        }
        own.retain(|(kept, _)| !kept.is_within(name));
        joined.push((name.clone(), why.clone()));
    }
    joined.extend(own);
    joined.sort();
    joined
}

/// The names atomos's own code reaches on every machine, whatever its
/// configuration says, each a name a feed could list, once, none below
/// another, in the order its registers give them: the downloads a recipe
/// pins and the certificates' checks ([`REACHED`]), every base the build's
/// own code fetches below, and every host a program's own code asks over
/// HTTPS, as the register of its policies names it -- but a policy's whose
/// hosts are passed only where its program's unit runs, which its module
/// passes there. An index of constants,
/// not a cache: narrowed from those registers, which are compiled into
/// atomos, once per process, the first time it is asked, and never stale, as
/// the registers cannot change while the process runs; a check of a
/// configuration asks it of every machine it assembles (roadmap M15.144).
fn reached_by_atomos() -> &'static [(atomos_feeds::name::Name, String)] {
    static REACHED_BY_ATOMOS: OnceLock<Vec<(atomos_feeds::name::Name, String)>> = OnceLock::new();
    REACHED_BY_ATOMOS.get_or_init(|| {
        let mut wanted: Vec<(String, String)> = REACHED
            .iter()
            .map(|(host, what)| ((*host).to_owned(), (*what).to_owned()))
            .collect();
        wanted.extend(atomos_oci::bases::ALL.iter().filter_map(|(base, what)| {
            atomos_http_agent::Address::read(base)
                .ok()
                .map(|address| (address.host().to_owned(), (*what).to_owned()))
        }));
        // But a policy's whose hosts are passed only where its program's
        // unit runs, which its module passes there.
        for policy in atomos_http_agent::policy::ALL
            .iter()
            .filter(|policy| policy.passed() == atomos_http_agent::policy::Passed::Everywhere)
        {
            if let atomos_http_agent::policy::Reach::Named(hosts) = policy.reach() {
                wanted.extend(hosts.iter().map(|host| {
                    (
                        (*host).to_owned(),
                        format!("{}, which {} asks for", policy.asks(), policy.program()),
                    )
                }));
            }
        }
        narrowest(wanted)
    })
}

/// Each of `wanted` that is a name a feed could list, once, none below
/// another, each with why it is wanted: a name below one kept is dropped,
/// one above names kept takes their place, and a name wanted twice keeps
/// its first why.
fn narrowest(wanted: Vec<(String, String)>) -> Vec<(atomos_feeds::name::Name, String)> {
    let mut names: Vec<(atomos_feeds::name::Name, String)> = Vec::new();
    for (name, why) in wanted {
        // A name of one label, a test's address: no feed lists either.
        let Ok(name) = atomos_feeds::name::read(&name) else {
            continue;
        };
        if names.iter().any(|(kept, _)| name.is_within(kept)) {
            continue;
        }
        names.retain(|(kept, _)| !kept.is_within(&name));
        names.push((name, why));
    }
    names
}

/// The host of an endpoint, `<host>:<port>`, as atomos-uri's one reader of
/// an authority read it where the link was made: a name, an IPv4 address,
/// or an IPv6 address without its brackets; none where it names no port.
fn endpoint_host(read: &atomos_uri::Authority) -> Option<String> {
    read.port()?;
    read.host().map(atomos_uri::Host::bare)
}

/// Every address `config` reaches by its address rather than by a name,
/// each once, with what it is: the resolvers it asks upstream, the servers
/// its clock is kept from, the other end of each site link, its backup hub
/// and the machines it pulls as one, the server that keeps its domain and
/// the page its kiosk shows -- what the firewall never drops, whatever a
/// feed lists (decision 0092). A name the machine reaches is no address
/// here: it is never refused, and the fetcher resolves it
/// ([`Fetched::passed`]).
#[must_use]
pub fn needed(config: &Config) -> Vec<Needed> {
    let mut out: Vec<Needed> = Vec::new();
    let mut add = |written: &str, what: String| {
        if let Ok(address) = written.parse::<IpAddr>()
            && !out.iter().any(|known| known.address == address)
        {
            out.push(Needed { address, what });
        }
    };
    for upstream in config
        .forwards_to()
        .into_iter()
        .flat_map(|dns| &dns.value.upstream)
    {
        add(
            &upstream.value,
            "a resolver the machine asks upstream".to_owned(),
        );
    }
    // The collection's server, where its URL names it by its address.
    if let Some(address) = collection(config).and_then(|collection| collection.address()) {
        add(
            &address.to_string(),
            "the server of the project's collection".to_owned(),
        );
    }
    for (_, server) in config.time.iter().flat_map(|time| time.value.named()) {
        add(server, "a server the clock is kept from".to_owned());
    }
    if let Some(host) = config
        .kiosk
        .as_ref()
        .and_then(|kiosk| kiosk.value.url.as_ref())
        .and_then(|url| url.value.reference())
        .and_then(crate::schema::address::host_of)
    {
        add(&host, "the page the kiosk shows".to_owned());
    }
    if let Some(dyndns) = &config.dyndns
        && let Some(host) = dyndns.server.value.host()
    {
        add(
            &host,
            "the server that keeps the instance's domain".to_owned(),
        );
    }
    for link in &config.links {
        if let Some(host) = link.peer.reached.as_ref().and_then(endpoint_host) {
            add(
                &host,
                format!("the other end of the site link {}", link.name),
            );
        }
    }
    if let Some(backup) = &config.backup {
        if let Some(hub) = &backup.to {
            add(&hub.address, format!("the backup hub {}", hub.name));
        }
        for source in backup.holding.iter().flat_map(|holding| &holding.sources) {
            add(
                &source.address,
                format!("{}, a machine this backup hub pulls", source.name),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{REACHED, endpoint_host, joined, narrowest, reached_by_atomos};

    /// Requirement: a site link's endpoint is a host and a port, an IPv6
    /// address in brackets read as one, never split at its colons.
    /// Technique: partition, each kind of host, a port and none. Oracle:
    /// RFC 3986 section 3.2.2, WireGuard's `Endpoint`.
    #[test]
    fn an_endpoint_s_host_is_read_whole() {
        // The endpoint read as a link reads it where it is made.
        let endpoint_host = |endpoint: &str| {
            atomos_uri::Authority::read(endpoint)
                .ok()
                .as_ref()
                .and_then(endpoint_host)
        };
        for (endpoint, host) in [
            ("[2001:db8::1]:51820", Some("2001:db8::1")),
            ("198.51.100.1:51820", Some("198.51.100.1")),
            ("Hub.Example.net:51820", Some("hub.example.net")),
            ("[2001:db8::1]", None),
            ("2001:db8::1:51820", None),
            ("hub.example.net", None),
        ] {
            assert_eq!(endpoint_host(endpoint).as_deref(), host, "{endpoint}");
        }
    }

    /// A name of one to four labels of a small alphabet, so that names
    /// below others, the same name twice and names of one label all come.
    fn a_name() -> impl Strategy<Value = String> {
        prop::collection::vec(prop::sample::select(vec!["a", "b", "ex", "com"]), 1..=4)
            .prop_map(|labels| labels.join("."))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-81. Technique: property.
        /// Oracle: every name narrowed together, the configuration's first
        /// and atomos's after, as one list, and sorted -- what the names
        /// never refused were before atomos's own were narrowed once.
        #[test]
        fn joining_atomos_s_own_names_narrowed_once_is_narrowing_all_together(
            own in prop::collection::vec((a_name(), "[a-z]{1,3}"), 0..8),
            atomos in prop::collection::vec((a_name(), "[A-Z]{1,3}"), 0..8),
        ) {
            let mut together = own.clone();
            together.extend(atomos.clone());
            let mut expected = narrowest(together);
            expected.sort();
            prop_assert_eq!(joined(narrowest(own), &narrowest(atomos)), expected);
        }
    }

    /// Verifies: REQ-NET-81. Technique: partition -- a name of atomos's
    /// the configuration names too, one below a configuration's, one above
    /// one, and one apart. Oracle: specification -- the configuration's
    /// keeps a name both name, with its why; a name below one passed is
    /// passed by it; one above names passed takes their place.
    #[test]
    fn atomos_s_names_join_the_configuration_s_as_one_narrowing() {
        let named = |list: &[(&str, &str)]| {
            narrowest(
                list.iter()
                    .map(|(name, why)| ((*name).to_owned(), (*why).to_owned()))
                    .collect(),
            )
        };
        let own = named(&[
            ("github.com", "the configuration's"),
            ("pki.goog", "the configuration's"),
            ("ocsp.digicert.com", "the configuration's"),
        ]);
        let atomos = named(&[
            ("github.com", "atomos's"),
            ("ocsp.pki.goog", "atomos's"),
            ("digicert.com", "atomos's"),
            ("lencr.org", "atomos's"),
        ]);
        let joined: Vec<(String, String)> = joined(own, &atomos)
            .into_iter()
            .map(|(name, why)| (name.as_text().to_owned(), why))
            .collect();
        assert_eq!(
            joined,
            [
                ("digicert.com".to_owned(), "atomos's".to_owned()),
                ("github.com".to_owned(), "the configuration's".to_owned()),
                ("lencr.org".to_owned(), "atomos's".to_owned()),
                ("pki.goog".to_owned(), "the configuration's".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-NET-81. Technique: partition. Oracle: the
    /// registers it is read from -- every host `REACHED` names is passed,
    /// by itself or by a name above it -- each name once, none below
    /// another.
    #[test]
    fn atomos_s_own_names_are_each_once_and_none_below_another() {
        let own = reached_by_atomos();
        for (host, _) in REACHED {
            let host = atomos_feeds::name::read(host).expect("a name");
            assert!(
                own.iter().any(|(name, _)| host.is_within(name)),
                "{host}: {own:?}"
            );
        }
        for (index, (name, _)) in own.iter().enumerate() {
            for (other, _) in &own[index + 1..] {
                assert!(
                    !name.is_within(other) && !other.is_within(name),
                    "{name} {other}"
                );
            }
        }
    }
}
