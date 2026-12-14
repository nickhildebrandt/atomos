// SPDX-License-Identifier: Apache-2.0

//! The feeds atomos fetches, a closed catalogue (decision 0089): security
//! lists alone -- malware, phishing, botnet command and control -- each
//! published by a provider that maintains it for this use, and never a list
//! of advertising or tracking, which blocks what people need and costs hours
//! to find (the owner, 2026-12-14).
//!
//! Each feed says the terms it is published under and which use of a
//! project's they allow ([`Use`]): a project is taken to be a company's
//! unless its file says otherwise, and a feed whose terms do not allow its
//! use is never fetched for it.
//!
//! Each feed also says how far it is trusted, so that a doubtful version
//! refuses nothing rather than too much (the owner's line: never overblock):
//! how many entries it usually lists and the most a version may
//! ([`Feed::usual`], [`Feed::most`]), and how long a version is believed
//! once its publisher can no longer be asked ([`Feed::oldest`]).

use std::fmt;
use std::str::FromStr;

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
}

/// What a project uses the feeds for, as `atomos.project.yaml` says it in
/// `use` -- and so which terms it may fetch under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// A company's, the default where the file says nothing: the safe
    /// reading of a licence.
    Commercial,
    /// A home's, a club's or a charity's.
    NotForProfit,
    /// A company's that holds a commercial licence of abuse.ch's data,
    /// which Spamhaus sells.
    Licensed,
}

impl Use {
    /// Every use, in the order the documentation names them.
    pub const ALL: [Self; 3] = [Self::Commercial, Self::NotForProfit, Self::Licensed];

    /// The word the project's file says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Commercial => "commercial",
            Self::NotForProfit => "not_for_profit",
            Self::Licensed => "licensed",
        }
    }
}

impl fmt::Display for Use {
    /// Its word.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A word that names no use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{word:?} is no use: commercial, not_for_profit or licensed")]
pub struct UnknownUse {
    /// The word.
    pub word: String,
}

impl FromStr for Use {
    type Err = UnknownUse;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|known| known.word() == word)
            .ok_or_else(|| UnknownUse {
                word: word.to_owned(),
            })
    }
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
}

impl Terms {
    /// Whether a project of `use` may fetch what is published under them.
    #[must_use]
    pub fn allow(self, project: Use) -> bool {
        match self {
            Self::Cc0 => true,
            Self::NotForProfit => matches!(project, Use::NotForProfit | Use::Licensed),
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
        })
    }
}

/// Where abuse.ch's terms are published, which every feed of its names.
pub const TERMS: &str = "https://abuse.ch/terms-of-use/";

/// The most a feed's version may weigh, in bytes: four times the largest any
/// of the catalogue has published, so that a server sending without end is
/// stopped long before the machine's memory is.
pub const HEAVIEST: u64 = 64 * 1024 * 1024;

/// How many times its usual count a feed's version may list at the most:
/// the bound of a first version, and of every version past it.
pub const FIRST: usize = 5;

/// A day, in seconds.
const DAY: u64 = 24 * 60 * 60;

impl Feed {
    /// Every feed, in the order the resolver asks their zones.
    pub const ALL: [Self; 3] = [Self::Feodo, Self::Urlhaus, Self::Threatfox];

    /// The word the settings, the zones and the log name it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Feodo => "feodo",
            Self::Urlhaus => "urlhaus",
            Self::Threatfox => "threatfox",
        }
    }

    /// Who publishes it, and what it is called.
    #[must_use]
    pub fn provider(self) -> &'static str {
        match self {
            Self::Feodo => "abuse.ch Feodo Tracker",
            Self::Urlhaus => "abuse.ch URLhaus",
            Self::Threatfox => "abuse.ch ThreatFox",
        }
    }

    /// What it lists, as a person reads it.
    #[must_use]
    pub fn lists(self) -> &'static str {
        match self {
            Self::Feodo => "the addresses of botnets' command-and-control servers",
            Self::Urlhaus => "the hosts that serve malware",
            Self::Threatfox => "the domains of malware's command and control and delivery",
        }
    }

    /// What it publishes, and so what it blocks.
    #[must_use]
    pub fn format(self) -> Format {
        match self {
            Self::Feodo => Format::Addresses,
            Self::Urlhaus | Self::Threatfox => Format::Zone,
        }
    }

    /// The terms it is published under.
    #[must_use]
    pub fn terms(self) -> Terms {
        match self {
            Self::Feodo => Terms::Cc0,
            Self::Urlhaus | Self::Threatfox => Terms::NotForProfit,
        }
    }

    /// Whether it is fetched with abuse.ch's key -- the Auth-Key an account
    /// at auth.abuse.ch is given -- in its address: abuse.ch has refused
    /// every export of these without one since 2026-10-21.
    #[must_use]
    pub fn keyed(self) -> bool {
        matches!(self, Self::Urlhaus | Self::Threatfox)
    }

    /// The host it is fetched from: a name the resolver never blocks, so
    /// that no feed can cut the machine off from its own next version.
    #[must_use]
    pub fn host(self) -> &'static str {
        match self {
            Self::Feodo => "feodotracker.abuse.ch",
            Self::Urlhaus => "urlhaus-api.abuse.ch",
            Self::Threatfox => "threatfox-api.abuse.ch",
        }
    }

    /// The address it is fetched from, `key` in it where it is
    /// [`Feed::keyed`]: Feodo Tracker's recommended list, and URLhaus's and
    /// ThreatFox's own response policy zones. A secret: said nowhere --
    /// [`Feed::address`] is what a line says.
    #[must_use]
    pub fn url(self, key: &str) -> String {
        match self {
            Self::Feodo => format!(
                "https://{}/downloads/ipblocklist_recommended.txt",
                self.host()
            ),
            Self::Urlhaus => format!("https://{}/v2/files/exports/{key}/rpz.txt", self.host()),
            Self::Threatfox => format!(
                "https://{}/v2/files/exports/{key}/threatfox.rpz",
                self.host()
            ),
        }
    }

    /// The address as a line may say it: the key replaced by `<key>`.
    #[must_use]
    pub fn address(self) -> String {
        self.url("<key>")
    }

    /// How many entries it usually lists, rounded up: what its bounds are
    /// reckoned from. Feodo Tracker's recommended list has held between one
    /// and a few hundred addresses; URLhaus's zone a few thousand hosts;
    /// ThreatFox's the domains of six months, tens of thousands.
    #[must_use]
    pub fn usual(self) -> usize {
        match self {
            Self::Feodo => 1_000,
            Self::Urlhaus => 10_000,
            Self::Threatfox => 40_000,
        }
    }

    /// The most entries a version may ever list: [`FIRST`] times its usual
    /// count -- for Feodo Tracker, five thousand addresses -- so that a feed
    /// that grows is followed and one that floods is not.
    #[must_use]
    pub fn most(self) -> usize {
        FIRST * self.usual()
    }

    /// How long a version of it is believed, in seconds, once its publisher
    /// can no longer be asked: past it, the version is withdrawn and the
    /// feed refuses nothing. A week for Feodo Tracker, whose servers are
    /// rented machines given to somebody else within days; two days for
    /// URLhaus, which lists what is active or of the last 48 hours; a week
    /// for ThreatFox.
    #[must_use]
    pub fn oldest(self) -> u64 {
        match self {
            Self::Feodo | Self::Threatfox => 7 * DAY,
            Self::Urlhaus => 2 * DAY,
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

/// A word that names no feed of the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{word:?} is no feed atomos fetches: feodo, urlhaus or threatfox")]
pub struct Unknown {
    /// The word.
    pub word: String,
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

/// abuse.ch's key, checked: hexadecimal digits alone, as abuse.ch issues
/// them, so that nothing else reaches the path of a request.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(String);

impl Key {
    /// The key, to go into a feed's address.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Key {
    /// Never the key itself: it is a secret.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Key(<key>)")
    }
}

/// The longest key taken: abuse.ch's are 48 digits.
const LONGEST_KEY: usize = 128;

/// Why a text is no key abuse.ch issues. It never holds the text, which is
/// a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("abuse.ch's key is hexadecimal digits alone, 16 to 128 of them, and the one given is not")]
pub struct NoKey;

/// `text` as abuse.ch's key, the white space around it taken away.
///
/// # Errors
///
/// [`NoKey`] where it is shorter than 16 digits, longer than 128, or holds
/// anything but hexadecimal digits.
pub fn key(text: &str) -> Result<Key, NoKey> {
    let text = text.trim();
    if (16..=LONGEST_KEY).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        Ok(Key(text.to_owned()))
    } else {
        Err(NoKey)
    }
}

#[cfg(test)]
mod tests {
    use super::{Feed, Format, NoKey, Terms, Unknown, UnknownUse, Use, key};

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
            assert!(
                feed.address()
                    .starts_with(&format!("https://{}/", feed.host()))
            );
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
            "\"adblock\" is no feed atomos fetches: feodo, urlhaus or threatfox"
        );
    }

    #[test]
    fn a_feed_is_fetched_where_its_terms_allow_the_project_s_use() {
        for project in Use::ALL {
            assert!(Feed::Feodo.terms().allow(project), "{project}");
            assert_eq!(project.word().parse::<Use>(), Ok(project));
            assert_eq!(project.to_string(), project.word());
        }
        assert!(!Terms::NotForProfit.allow(Use::Commercial));
        assert!(Terms::NotForProfit.allow(Use::NotForProfit));
        assert!(Terms::NotForProfit.allow(Use::Licensed));
        assert_eq!(Feed::Urlhaus.terms(), Terms::NotForProfit);
        assert_eq!(Feed::Threatfox.terms(), Terms::NotForProfit);
        assert_eq!(Terms::Cc0.to_string(), "CC0 1.0, for any use");
        assert!(Terms::NotForProfit.to_string().contains("21 October 2026"));
        assert_eq!(
            "company".parse::<Use>(),
            Err(UnknownUse {
                word: "company".to_owned()
            })
        );
        assert_eq!(
            UnknownUse {
                word: "x".to_owned()
            }
            .to_string(),
            "\"x\" is no use: commercial, not_for_profit or licensed"
        );
    }

    #[test]
    fn a_key_is_in_the_address_of_a_keyed_feed_and_said_as_a_placeholder() {
        assert!(!Feed::Feodo.keyed());
        assert_eq!(
            Feed::Feodo.url("secret"),
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
        );
        assert_eq!(
            Feed::Urlhaus.url("secret"),
            "https://urlhaus-api.abuse.ch/v2/files/exports/secret/rpz.txt"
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
            given.as_text(),
            "0123456789abcdefABCDEF0123456789abcdef0123456789"
        );
        assert_eq!(format!("{given:?}"), "Key(<key>)");
        for text in [
            "",
            "0123456789abcde",
            "../../downloads/ipblocklist",
            "0123456789abcdef0123456789abcdeg",
            &"a".repeat(129),
        ] {
            assert_eq!(key(text), Err(NoKey), "{text:?}");
        }
        assert_eq!(key(&"a".repeat(128)).map(|key| key.0.len()), Ok(128));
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
