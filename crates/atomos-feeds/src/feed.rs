// SPDX-License-Identifier: Apache-2.0

//! The feeds atomos fetches, a closed catalogue (decisions 0089 and 0092):
//! security lists -- malware, phishing, botnet command and control,
//! hijacked netblocks -- each published by a provider that maintains it for
//! this use, and one database that refuses nothing by itself, DB-IP's
//! countries, which narrows a public service to the countries its
//! configuration names. A list of advertising or tracking, which blocks
//! what people need and costs hours to find (the owner, 2026-12-14), is no
//! feed of it: such lists are to be categories a project opts into, which
//! atomos never recommends (Q-569, roadmap M5.54).
//!
//! What a feed lists reaches the machine two ways: the resolver refuses
//! what the feeds of names and addresses list ([`Feed::resolved`]), and the
//! firewall drops what the feeds of addresses and networks list
//! ([`Feed::dropped`]) -- Feodo Tracker both, fetched once.
//!
//! Each feed says the terms it is published under ([`Terms`]): a project
//! takes a feed by naming it in its `threats`, which accepts the feed's
//! terms -- never silently, and never by a feed atomos chose for it (Q-496,
//! decision 0100).
//!
//! Each feed also says how far it is trusted, so that a doubtful version
//! refuses nothing rather than too much (the owner's line: never overblock):
//! how many entries it usually lists and the most a version may
//! ([`Feed::usual`], [`Feed::most`]), and how long a version is believed
//! once its publisher can no longer be asked ([`Feed::oldest`]).

use std::fmt;
use std::str::FromStr;

use atomos_secret::SecretString;

/// A feed of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feed {
    /// abuse.ch's Feodo Tracker: the addresses of botnets' command-and-control
    /// servers active now or in the last hours, its recommended list.
    Feodo,
    /// abuse.ch's URLhaus: the hosts of URLs that serve malware now, or were
    /// added in the last 48 hours, the Tranco top million left out.
    Urlhaus,
    /// abuse.ch's ThreatFox: the domains of indicators of compromise --
    /// command and control, payload delivery -- of the last six months.
    Threatfox,
    /// Spamhaus's DROP list (Don't Route Or Peer): netblocks hijacked or
    /// leased by professional spam and cybercrime operations, EDROP merged
    /// into it since 2024.
    Drop,
    /// DB-IP's IP to Country Lite: the country of every range of the
    /// internet's addresses, monthly.
    Countries,
    /// The project's own TAXII 2.1 collection (roadmap M5.175): the
    /// indicators of compromise its organisation shares, those of an
    /// address, a network, a domain name or a URL's host
    /// ([`crate::stix`]), at the URL the project names
    /// ([`crate::collection`]).
    Collection,
}

/// What a feed publishes, and so how it is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Addresses, one a line: an answer that names one is blocked, whatever
    /// name was asked (RPZ's response IP trigger). atomos writes the zone,
    /// which the feed's terms (CC0) allow.
    Addresses,
    /// A response policy zone the provider publishes itself, each name
    /// blocked exactly (RPZ's QNAME trigger): checked, and kept as it was
    /// published, byte for byte -- the provider's terms allow no work
    /// derived from it ([`Terms::NotForProfit`]).
    Zone,
    /// Networks, a prefix a line ([`crate::networks`]): the firewall drops
    /// what they hold.
    Networks,
    /// Ranges and their countries, as DB-IP publishes them packed with gzip
    /// ([`crate::countries`]): the firewall narrows a service by them.
    Countries,
    /// STIX 2.1 indicators in TAXII 2.1's envelopes ([`crate::stix`]): the
    /// resolver refuses the names and addresses they name, and the firewall
    /// drops the IPv4 addresses and networks. atomos writes the zone and the
    /// list: the organisation's own intelligence, for its own machines.
    Indicators,
}

/// The terms a feed is published under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terms {
    /// Creative Commons Zero: anybody may use it for anything -- abuse.ch's
    /// terms of use, clause 3.4, for Feodo Tracker.
    Cc0,
    /// abuse.ch's terms of use, effective 4 November 2025 and last updated
    /// 21 October 2026: an authenticated user may use the data for
    /// not-for-profit purposes (clause 3.1); a commercial use may need
    /// Spamhaus's paid subscription (clause 4.1); and nobody may "copy,
    /// adapt, alter, translate, modify or make derivative works" without
    /// abuse.ch's consent (clause 7.3) -- so atomos fetches the provider's
    /// own response policy zone and keeps it unchanged.
    NotForProfit,
    /// Spamhaus's DROP Fair Use Policy (read 2026-12-15): "provided to you
    /// free of charge" (clause 2.1), revocable "for any reason" (3.3), and
    /// the name Spamhaus never used "in your marketing, promotional or any
    /// other commercial materials" (3.2). Nothing in it forbids a commercial
    /// product; the DROP page asks of one that "credit must be given to
    /// Spamhaus Project, and the date and (c) text should remain with the
    /// file and data" -- which the list kept does, as published -- and that
    /// it is fetched no more than once a day.
    Spamhaus,
    /// Creative Commons Attribution 4.0: anybody may use and adapt it, for
    /// anything, naming DB-IP as its source -- which `atomos doc` does.
    CcBy,
    /// The organisation's own: its intelligence, shared with its own
    /// machines under whatever terms it keeps it by.
    Organisation,
}

impl Terms {
    /// Where they are published.
    #[must_use]
    pub fn published(self) -> &'static str {
        match self {
            Self::Cc0 | Self::NotForProfit => TERMS,
            Self::Spamhaus => "https://www.spamhaus.org/blocklists/drop-fair-use-policy/",
            Self::CcBy => "https://creativecommons.org/licenses/by/4.0/",
            Self::Organisation => "the project's own collection",
        }
    }
}

impl fmt::Display for Terms {
    /// The terms as the documentation names them.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Cc0 => "CC0 1.0, for any use",
            Self::NotForProfit => {
                "abuse.ch's terms of use of 21 October 2026, for not-for-profit use or under \
                 Spamhaus's licence"
            }
            Self::Spamhaus => {
                "Spamhaus's DROP Fair Use Policy, free of charge and revocable, credit to The \
                 Spamhaus Project"
            }
            Self::CcBy => "CC BY 4.0, for any use, IP Geolocation by DB-IP (https://db-ip.com)",
            Self::Organisation => "the organisation's own, for its own machines",
        })
    }
}

/// Where abuse.ch's terms are published, which every feed of its names.
pub const TERMS: &str = "https://abuse.ch/terms-of-use/";

/// The most a feed's version may weigh, in bytes: four times the largest any
/// of the catalogue has published, so that a server sending without end is
/// stopped long before the machine's memory is.
pub const HEAVIEST: u64 = 64 * 1024 * 1024;

/// The most a packed version may weigh once unpacked, in bytes: four times
/// DB-IP's 29.6 MB of December 2026, so that a version packed to unpack
/// without end is stopped long before the machine's memory is.
pub const UNPACKED: u64 = 128 * 1024 * 1024;

/// How many times its usual count a feed's version may list at the most:
/// the bound of a first version, and of every version past it.
pub const FIRST: usize = 5;

/// A day, in seconds.
pub(crate) const DAY: u64 = 24 * 60 * 60;

impl Feed {
    /// Every feed: first the catalogue's, those the resolver refuses by in
    /// the order it asks their zones, then the firewall's; then the
    /// project's own collection, asked after them -- an index each, which
    /// its set's canary is numbered by ([`crate::sets::canary`]).
    pub const ALL: [Self; 6] = [
        Self::Feodo,
        Self::Urlhaus,
        Self::Threatfox,
        Self::Drop,
        Self::Countries,
        Self::Collection,
    ];

    /// The word the settings, the zones and the log name it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Feodo => "feodo",
            Self::Urlhaus => "urlhaus",
            Self::Threatfox => "threatfox",
            Self::Drop => "drop",
            Self::Countries => "countries",
            Self::Collection => "collection",
        }
    }

    /// Who publishes it, and what it is called.
    #[must_use]
    pub fn provider(self) -> &'static str {
        match self {
            Self::Feodo => "abuse.ch Feodo Tracker",
            Self::Urlhaus => "abuse.ch URLhaus",
            Self::Threatfox => "abuse.ch ThreatFox",
            Self::Drop => "Spamhaus DROP",
            Self::Countries => "DB-IP IP to Country Lite",
            Self::Collection => "the project's TAXII 2.1 collection",
        }
    }

    /// What it lists, as a person reads it.
    #[must_use]
    pub fn lists(self) -> &'static str {
        match self {
            Self::Feodo => "the addresses of botnets' command-and-control servers",
            Self::Urlhaus => "the hosts that serve malware",
            Self::Threatfox => "the domains of malware's command and control and delivery",
            Self::Drop => "the netblocks hijacked or leased by spam and cybercrime operations",
            Self::Countries => "the country of every range of the internet's addresses",
            Self::Collection => {
                "the addresses, networks, domains and URLs' hosts of the indicators its \
                 organisation shares"
            }
        }
    }

    /// What it publishes, and so what it blocks.
    #[must_use]
    pub fn format(self) -> Format {
        match self {
            Self::Feodo => Format::Addresses,
            Self::Urlhaus | Self::Threatfox => Format::Zone,
            Self::Drop => Format::Networks,
            Self::Countries => Format::Countries,
            Self::Collection => Format::Indicators,
        }
    }

    /// Whether the resolver refuses by it: a response policy zone is
    /// written of every version (decision 0089).
    #[must_use]
    pub fn resolved(self) -> bool {
        matches!(
            self.format(),
            Format::Addresses | Format::Zone | Format::Indicators
        )
    }

    /// Whether the firewall drops what it lists: a list of networks is kept
    /// of every version, which a set of the firewall's is loaded with
    /// (decision 0092).
    #[must_use]
    pub fn dropped(self) -> bool {
        matches!(
            self.format(),
            Format::Addresses | Format::Networks | Format::Indicators
        )
    }

    /// The terms it is published under.
    #[must_use]
    pub fn terms(self) -> Terms {
        match self {
            Self::Feodo => Terms::Cc0,
            Self::Urlhaus | Self::Threatfox => Terms::NotForProfit,
            Self::Drop => Terms::Spamhaus,
            Self::Countries => Terms::CcBy,
            Self::Collection => Terms::Organisation,
        }
    }

    /// Whether it is fetched with abuse.ch's key -- the Auth-Key an account
    /// at auth.abuse.ch is given -- in its address: abuse.ch has refused
    /// every export of these without one since 2026-10-21.
    #[must_use]
    pub fn keyed(self) -> bool {
        matches!(self, Self::Urlhaus | Self::Threatfox)
    }

    /// The credential its secret reaches the fetcher as, where it is fetched
    /// with one: abuse.ch's key ([`crate::settings::CREDENTIAL`]), or the
    /// collection's credentials ([`crate::collection::CREDENTIAL`]).
    #[must_use]
    pub fn credential(self) -> Option<&'static str> {
        match self {
            Self::Urlhaus | Self::Threatfox => Some(crate::settings::CREDENTIAL),
            Self::Collection => Some(crate::collection::CREDENTIAL),
            Self::Feodo | Self::Drop | Self::Countries => None,
        }
    }

    /// The host it is fetched from: a name the resolver never blocks, so
    /// that no feed can cut the machine off from its own next version. None
    /// for the project's collection, whose host its URL names
    /// ([`crate::collection::Collection::host`]).
    #[must_use]
    pub fn host(self) -> Option<&'static str> {
        match self {
            Self::Feodo => Some("feodotracker.abuse.ch"),
            Self::Urlhaus => Some("urlhaus-api.abuse.ch"),
            Self::Threatfox => Some("threatfox-api.abuse.ch"),
            Self::Drop => Some("www.spamhaus.org"),
            Self::Countries => Some("download.db-ip.com"),
            Self::Collection => None,
        }
    }

    /// The addresses it is fetched from at `now`, in the order they are
    /// asked -- the first that has a version decides -- `key` in each where
    /// it is [`Feed::keyed`]: Feodo Tracker's recommended list, URLhaus's
    /// and ThreatFox's own response policy zones, Spamhaus's DROP list, and
    /// DB-IP's database of this month and, until it is published on the
    /// first, of the month before. A secret: said nowhere --
    /// [`Feed::address`] is what a line says. None for the project's
    /// collection, which is asked page by page at the URL the project names
    /// ([`crate::collection::Collection::objects`]).
    #[must_use]
    pub fn urls(self, key: &str, now: u64) -> Vec<String> {
        // Every feed of the catalogue has its host; the collection none.
        let host = self.host().unwrap_or_default();
        match self {
            Self::Feodo => vec![format!(
                "https://{host}/downloads/ipblocklist_recommended.txt"
            )],
            Self::Urlhaus => vec![format!("https://{host}/v2/files/exports/{key}/rpz.txt")],
            Self::Threatfox => vec![format!(
                "https://{host}/v2/files/exports/{key}/threatfox.rpz"
            )],
            Self::Drop => vec![format!("https://{host}/drop/drop.txt")],
            Self::Countries => {
                let (year, month) = month_of(now);
                let (before_year, before) = if month == 1 {
                    (year.saturating_sub(1), 12)
                } else {
                    (year, month - 1)
                };
                [(year, month), (before_year, before)]
                    .into_iter()
                    .map(|(year, month)| {
                        format!("https://{host}/free/dbip-country-lite-{year}-{month:02}.csv.gz")
                    })
                    .collect()
            }
            Self::Collection => Vec::new(),
        }
    }

    /// The address as a line may say it: the key replaced by `<key>`, a
    /// month by `<month>`; the project's collection's is its URL
    /// ([`crate::collection::Collection::url`]).
    #[must_use]
    pub fn address(self) -> String {
        match self {
            Self::Countries => {
                "https://download.db-ip.com/free/dbip-country-lite-<month>.csv.gz".to_owned()
            }
            Self::Collection => "the project's collection".to_owned(),
            _ => self.urls("<key>", 0).concat(),
        }
    }

    /// How long after a version was fetched or confirmed its publisher is
    /// asked again, in seconds: at every run for abuse.ch's, which publish
    /// every five minutes; daily for Spamhaus, whose DROP page asks that the
    /// list "should not be downloaded from our website more than once per
    /// day" -- the stricter of its two sentences, an hour being the other --
    /// and for DB-IP, which publishes once a month.
    #[must_use]
    pub fn interval(self) -> u64 {
        match self {
            Self::Feodo | Self::Urlhaus | Self::Threatfox | Self::Collection => 0,
            Self::Drop | Self::Countries => DAY,
        }
    }

    /// How many entries it usually lists, rounded up: what its bounds are
    /// reckoned from. Feodo Tracker's recommended list has held between one
    /// and a few hundred addresses; URLhaus's zone a few thousand hosts;
    /// ThreatFox's the domains of six months, tens of thousands; Spamhaus's
    /// DROP 1,754 netblocks on 15 December 2026; DB-IP's 366,769 ranges of
    /// IPv4, fewer once a country's adjacent ranges are one. An
    /// organisation's own collection is reckoned at ten thousand indicators
    /// that name what a resolver or a firewall refuses, a hundred times the
    /// threat reports OASIS's examples are of: an organisation that shares
    /// more shares a feed of others', which is a feed of the catalogue's.
    #[must_use]
    pub fn usual(self) -> usize {
        match self {
            Self::Feodo => 1_000,
            Self::Collection | Self::Urlhaus => 10_000,
            Self::Threatfox => 40_000,
            Self::Drop => 2_000,
            Self::Countries => 400_000,
        }
    }

    /// How many addresses a list of networks usually holds together,
    /// rounded up to a power of two: what a version's growth in addresses is
    /// bounded by beside its count ([`crate::kept::widened`]). Spamhaus's DROP
    /// held 15,117,824 addresses in 1,752 networks on 15 December 2026,
    /// under 2^24; a feed of single addresses as many as its entries. An
    /// organisation's collection may name networks beside its addresses:
    /// reckoned at 2^20, sixteen of the `/15`s OASIS's APT1 report names.
    #[must_use]
    pub fn usual_reach(self) -> u64 {
        match self {
            Self::Drop => 1 << 24,
            Self::Collection => 1 << 20,
            _ => u64::try_from(self.usual()).unwrap_or(u64::MAX),
        }
    }

    /// The most entries a version may ever list: [`FIRST`] times its usual
    /// count -- for Feodo Tracker, five thousand addresses -- so that a feed
    /// that grows is followed and one that floods is not.
    #[must_use]
    pub fn most(self) -> usize {
        FIRST * self.usual()
    }

    /// The most addresses a list of networks may ever hold together:
    /// [`FIRST`] times its usual reach -- for Spamhaus's DROP 83,886,080,
    /// five `/8`s' worth and under two per cent of IPv4 -- whatever the
    /// version before held. A version that widens by [`crate::kept::WIDENING`]
    /// at each fetch reaches it within a few days and no further, and the
    /// firewall's loader holds every list to it again
    /// ([`crate::kept::overreaching`]): it is the bound no history the fetcher
    /// keeps can move.
    #[must_use]
    pub fn most_reach(self) -> u64 {
        u64::try_from(FIRST)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.usual_reach())
    }

    /// How long a version of it is believed, in seconds, once its publisher
    /// can no longer be asked: past it, the version is withdrawn and the
    /// feed refuses nothing. A week for Feodo Tracker, whose servers are
    /// rented machines given to somebody else within days; two days for
    /// URLhaus, which lists what is active or of the last 48 hours; a week
    /// for ThreatFox and for Spamhaus's DROP, whose netblocks are dropped
    /// from it once their holder cleaned them; and 92 days for DB-IP's
    /// countries, two monthly versions missed and a month beside, as a
    /// country's ranges move slowly. A week for the project's collection,
    /// whose indicators say how long each is valid themselves: a version is
    /// believed no longer than its last indicator to end
    /// ([`crate::kept::Kept::until`]).
    #[must_use]
    pub fn oldest(self) -> u64 {
        match self {
            Self::Feodo | Self::Threatfox | Self::Drop | Self::Collection => 7 * DAY,
            Self::Urlhaus => 2 * DAY,
            Self::Countries => 92 * DAY,
        }
    }

    /// The response policy zone it is written as, which the resolver's
    /// configuration names.
    #[must_use]
    pub fn zone(self) -> String {
        format!("{}.{}", self.word(), crate::zone::THREATS)
    }

    /// The name every version of its zone the fetcher keeps refuses beside
    /// what the feed lists: `canary.<zone>`, under the project's namespace,
    /// which nobody else answers. Asked, it says the zone is loaded and
    /// applies -- what a claim on a running machine asks, whatever the feed
    /// lists that day.
    #[must_use]
    pub fn canary(self) -> crate::name::Name {
        // Of atomos's own labels, each a name's: what `name::read` gives
        // for it, which the tests hold it to.
        crate::name::Name(format!("canary.{}", self.zone()))
    }

    /// The name the machine says the version it keeps under, as a TXT
    /// record of the versions' zone ([`crate::zone::VERSIONS`]).
    #[must_use]
    pub fn version(self) -> crate::name::Name {
        // As the canary's.
        crate::name::Name(format!("{}.{}", self.word(), crate::zone::VERSIONS))
    }
}

impl fmt::Display for Feed {
    /// The provider's name for it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.provider())
    }
}

atomos_error::error! {
    /// A word that names no feed of the catalogue.
    #[error(
        "{word:?} is no feed atomos fetches: feodo, urlhaus, threatfox, drop, countries or collection"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown {
        /// The word.
        pub word: String,
    }
}

impl FromStr for Feed {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|feed| feed.word() == word)
            .ok_or_else(|| Unknown {
                word: word.to_owned(),
            })
    }
}

/// The year and month of `now`, in seconds since 1970, in UTC, by jiff's
/// calendar (decision 0107): the last month it holds for a moment past it.
#[must_use]
pub fn month_of(now: u64) -> (u64, u64) {
    let moment = i64::try_from(now)
        .ok()
        .and_then(|now| jiff::Timestamp::from_second(now).ok())
        .unwrap_or(jiff::Timestamp::MAX);
    let date = jiff::tz::Offset::UTC.to_datetime(moment).date();
    (
        u64::from(date.year().unsigned_abs()),
        u64::from(date.month().unsigned_abs()),
    )
}

/// The longest key taken: abuse.ch's are 48 digits.
const LONGEST_KEY: usize = 128;

atomos_error::error! {
    /// Why a text is no key abuse.ch issues. It never holds the text, which is
    /// a secret.
    #[error("abuse.ch's key is hexadecimal digits alone, 16 to 128 of them, and the one given is not")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NoKey;
}

/// `text` as abuse.ch's key, the white space around it taken away, and
/// checked: hexadecimal digits alone, as abuse.ch issues them, so that
/// nothing else reaches the path of a request. A secret, wiped when it goes
/// and never printed (decision 0156).
///
/// # Errors
///
/// [`NoKey`] where it is shorter than 16 digits, longer than 128, or holds
/// anything but hexadecimal digits.
pub fn key(text: &str) -> Result<SecretString, NoKey> {
    let text = text.trim();
    if (16..=LONGEST_KEY).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        Ok(SecretString::from(text))
    } else {
        Err(NoKey)
    }
}

#[cfg(test)]
mod tests {
    use super::{Feed, Format, NoKey, Terms, Unknown, key};

    #[test]
    fn every_feed_is_read_back_from_its_word() {
        for feed in Feed::ALL {
            assert_eq!(feed.word().parse::<Feed>(), Ok(feed));
            assert_eq!(feed.to_string(), feed.provider());
            assert!(feed.zone().starts_with(feed.word()));
            assert_eq!(feed.canary().as_text(), format!("canary.{}", feed.zone()));
            assert_eq!(
                crate::name::read(feed.canary().as_text()),
                Ok(feed.canary())
            );
            assert_eq!(
                crate::name::read(feed.version().as_text()),
                Ok(feed.version())
            );
            assert!(
                feed.version()
                    .as_text()
                    .starts_with(&format!("{}.versions.", feed.word()))
            );
            assert_ne!(feed.lists(), "");
            if let Some(host) = feed.host() {
                assert!(feed.address().starts_with(&format!("https://{host}/")));
            }
        }
        assert_eq!(
            "adblock".parse::<Feed>(),
            Err(Unknown {
                word: "adblock".to_owned()
            })
        );
        assert_eq!(
            Unknown {
                word: "adblock".to_owned()
            }
            .to_string(),
            "\"adblock\" is no feed atomos fetches: feodo, urlhaus, threatfox, drop, countries or \
             collection"
        );
        let resolved: Vec<Feed> = Feed::ALL
            .into_iter()
            .filter(|feed| feed.resolved())
            .collect();
        assert_eq!(
            resolved,
            [
                Feed::Feodo,
                Feed::Urlhaus,
                Feed::Threatfox,
                Feed::Collection
            ]
        );
        let dropped: Vec<Feed> = Feed::ALL
            .into_iter()
            .filter(|feed| feed.dropped())
            .collect();
        assert_eq!(dropped, [Feed::Feodo, Feed::Drop, Feed::Collection]);
    }

    #[test]
    fn the_project_s_collection_is_its_own_and_asked_at_the_url_it_names() {
        let feed = Feed::Collection;
        assert_eq!(feed.format(), Format::Indicators);
        assert_eq!(feed.terms(), Terms::Organisation);
        assert_eq!(
            Terms::Organisation.published(),
            "the project's own collection"
        );
        assert_eq!(
            Terms::Organisation.to_string(),
            "the organisation's own, for its own machines"
        );
        assert_eq!(feed.host(), None);
        assert_eq!(feed.urls("key", 0), Vec::<String>::new());
        assert_eq!(feed.address(), "the project's collection");
        assert_eq!(feed.credential(), Some(crate::collection::CREDENTIAL));
        assert!(!feed.keyed());
        assert_eq!(
            Feed::Urlhaus.credential(),
            Some(crate::settings::CREDENTIAL)
        );
        assert_eq!(Feed::Feodo.credential(), None);
        assert_eq!(feed.interval(), 0);
        assert_eq!(feed.most(), 50_000);
        assert_eq!(feed.most_reach(), 5 << 20);
        assert_eq!(feed.oldest(), 7 * 24 * 3600);
        assert_eq!(feed.zone(), "collection.threats.atomos.ts13.de");
    }

    #[test]
    fn the_firewall_s_feeds_say_their_terms_and_where_they_are() {
        assert_eq!(Feed::Drop.terms(), Terms::Spamhaus);
        assert_eq!(Feed::Countries.terms(), Terms::CcBy);
        assert_eq!(Terms::Cc0.published(), super::TERMS);
        assert_eq!(Terms::NotForProfit.published(), super::TERMS);
        assert_eq!(
            Terms::Spamhaus.published(),
            "https://www.spamhaus.org/blocklists/drop-fair-use-policy/"
        );
        assert!(
            Terms::Spamhaus
                .to_string()
                .contains("credit to The Spamhaus Project")
        );
        assert!(Terms::CcBy.published().contains("by/4.0"));
        assert!(Terms::CcBy.to_string().contains("IP Geolocation by DB-IP"));
        assert!(Terms::Spamhaus.to_string().contains("revocable"));
        assert_eq!(Feed::Drop.format(), Format::Networks);
        assert_eq!(Feed::Countries.format(), Format::Countries);
        assert_eq!(Feed::Drop.most(), 10_000);
        assert_eq!(Feed::Countries.most(), 2_000_000);
        assert_eq!(Feed::Drop.oldest(), 7 * 24 * 3600);
        assert_eq!(Feed::Countries.oldest(), 92 * 24 * 3600);
        assert_eq!(Feed::Feodo.interval(), 0);
        assert_eq!(Feed::Drop.interval(), 24 * 3600);
        assert_eq!(Feed::Drop.usual_reach(), 1 << 24);
        assert_eq!(Feed::Feodo.usual_reach(), 1_000);
        // Five /8s for DROP; as many addresses as entries for Feodo.
        assert_eq!(Feed::Drop.most_reach(), 83_886_080);
        assert_eq!(Feed::Feodo.most_reach(), 5_000);
        assert_eq!(Feed::Countries.interval(), 24 * 3600);
        assert_eq!(
            Feed::Drop.urls("", 0),
            ["https://www.spamhaus.org/drop/drop.txt"]
        );
    }

    #[test]
    fn db_ip_s_database_is_asked_for_this_month_and_then_the_one_before() {
        // 15 December 2026, 17:23 UTC.
        assert_eq!(
            Feed::Countries.urls("", 1_797_355_416),
            [
                "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
                "https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz",
            ]
        );
        // 1 January 2027, the first second: December's is the one before.
        assert_eq!(
            Feed::Countries.urls("", 1_798_761_600),
            [
                "https://download.db-ip.com/free/dbip-country-lite-2027-01.csv.gz",
                "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
            ]
        );
        assert_eq!(
            Feed::Countries.address(),
            "https://download.db-ip.com/free/dbip-country-lite-<month>.csv.gz"
        );
        assert_eq!(super::month_of(0), (1970, 1));
        assert_eq!(super::month_of(949_363_200), (2000, 2));
        assert_eq!(super::month_of(951_868_799), (2000, 2));
        assert_eq!(super::month_of(951_868_800), (2000, 3));
        assert_eq!(super::month_of(1_798_761_599), (2026, 12));
        assert_eq!(super::month_of(1_798_761_600), (2027, 1));
        assert_eq!(super::month_of(253_402_300_799), (9999, 12));
        assert_eq!(super::month_of(u64::MAX), (9999, 12));
    }

    #[test]
    fn a_feed_says_the_terms_it_is_published_under() {
        assert_eq!(Feed::Feodo.terms(), Terms::Cc0);
        assert_eq!(Feed::Urlhaus.terms(), Terms::NotForProfit);
        assert_eq!(Feed::Threatfox.terms(), Terms::NotForProfit);
        assert_eq!(Terms::Cc0.to_string(), "CC0 1.0, for any use");
        assert!(Terms::NotForProfit.to_string().contains("21 October 2026"));
    }

    #[test]
    fn a_key_is_in_the_address_of_a_keyed_feed_and_said_as_a_placeholder() {
        assert!(!Feed::Feodo.keyed());
        assert_eq!(
            Feed::Feodo.urls("secret", 0),
            ["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"]
        );
        assert_eq!(
            Feed::Urlhaus.urls("secret", 0),
            ["https://urlhaus-api.abuse.ch/v2/files/exports/secret/rpz.txt"]
        );
        assert_eq!(
            Feed::Threatfox.address(),
            "https://threatfox-api.abuse.ch/v2/files/exports/<key>/threatfox.rpz"
        );
        assert!(Feed::Urlhaus.keyed() && Feed::Threatfox.keyed());
    }

    #[test]
    fn a_key_is_hexadecimal_and_never_said() {
        let given = key(" 0123456789abcdefABCDEF0123456789abcdef0123456789\n").expect("a key");
        assert_eq!(
            given.expose_secret(),
            "0123456789abcdefABCDEF0123456789abcdef0123456789"
        );
        assert_eq!(format!("{given:?}"), "SecretBox<str>(withheld)");
        for text in [
            "",
            "0123456789abcde",
            "../../downloads/ipblocklist",
            "0123456789abcdef0123456789abcdeg",
            &"a".repeat(129),
        ] {
            assert_eq!(key(text).err(), Some(NoKey), "{text:?}");
        }
        assert_eq!(
            key(&"a".repeat(128)).map(|key| key.expose_secret().len()),
            Ok(128)
        );
        assert!(!NoKey.to_string().contains("abcdef"));
    }

    #[test]
    fn an_address_list_blocks_answers_and_a_zone_names() {
        assert_eq!(Feed::Feodo.format(), Format::Addresses);
        assert_eq!(Feed::Urlhaus.format(), Format::Zone);
        assert_eq!(Feed::Threatfox.format(), Format::Zone);
        assert_eq!(Feed::Feodo.most(), 5_000);
        assert_eq!(Feed::Urlhaus.most(), 50_000);
        assert_eq!(Feed::Threatfox.most(), 200_000);
        assert_eq!(Feed::Feodo.oldest(), 7 * 24 * 3600);
        assert_eq!(Feed::Urlhaus.oldest(), 2 * 24 * 3600);
        assert_eq!(Feed::Threatfox.oldest(), Feed::Feodo.oldest());
    }
}
