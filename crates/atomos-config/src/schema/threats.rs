// SPDX-License-Identifier: Apache-2.0

//! The threat feeds a project takes: its `threats`, one list for the
//! resolver and the firewall alike (Q-496, Q-518, decision 0100).
//!
//! ```yaml
//! threats:
//!   - feed: feodo
//!   - feed: drop
//!   - feed: urlhaus
//!     key: vault:abuse-ch
//!   - collection: https://cti.example.org/taxii2/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/
//!     key: vault:cti
//! ```
//!
//! Each feed is written with its terms as its comment, the one [`comment`]
//! says. An entry is one of two kinds, its kind its key (rule S3): a feed
//! of atomos's catalogue by its word (`feed`), or the organisation's own
//! TAXII 2.1 collection by its URL (`collection`, roadmap M5.175), which no
//! project has unless it declares it and which is fetched with the
//! credentials of an account of its server, a vault entry
//! (`key`, `<user>:<password>` as HTTP Basic sends them). One collection a
//! project: its zone, its set and its claims are the collection's, and an
//! organisation composes what it shares on its server.
//!
//! Which lists a project's machines refuse and drop by, under whose terms,
//! is the project's choice: a licence is accepted by the organisation that
//! names the feed, never by atomos for it. Every free feed of the catalogue
//! is recommended: where the list is missing, `validate` refuses it and
//! proposes each with its terms as its comment ([`crate::choices`]); a feed
//! that needs an account names its key, a vault entry. The
//! feed's kind decides where it applies ([`atomos_feeds::feed::Feed`]): a
//! feed of names or addresses where a machine resolves upstream, a feed of
//! addresses or networks where a machine forwards for others. A free feed
//! left out, or the list written empty, is a weakening that holds the build
//! until it is acknowledged ([`crate::warnings::THREAT_FEED_LEFT_OUT`]). The list is a choice
//! written where it applies -- where a machine of the project resolves
//! upstream or forwards -- and refused where none does ([`crate::choices`]).

use atomos_feeds::feed::Feed;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::address::Url;
use super::at;
use super::vault_ref::VaultRef;
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One feed the project takes.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threat {
    /// A feed of the catalogue, by its word: `feodo`, `urlhaus`,
    /// `threatfox`, `drop`.
    #[serde(default)]
    pub feed: Option<Spanned<String>>,
    /// The organisation's own TAXII 2.1 collection, by its URL
    /// ([`atomos_feeds::collection`]), read as written ([`Url`]).
    #[serde(default)]
    pub collection: Option<Spanned<Url>>,
    /// The account's key a feed that needs one is fetched with -- for the
    /// collection, the credentials of an account of its server: a vault
    /// entry. Refused beside a free feed.
    #[serde(default)]
    pub key: Option<Spanned<VaultRef>>,
}

impl Described for Threat {
    const BLOCK: &'static Block = {
        let (feed, collection, key) = match None::<&Self> {
            Some(Self {
                feed,
                collection,
                key,
            }) => (Some(feed), Some(collection), Some(key)),
            None => (None, None, None),
        };
        &Block {
            name: "Threat",
            help: "One feed the project takes.",
            closed: true,
            fields: &[
                Field::of(
                    feed,
                    "feed",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; one of `feed` and `collection` is written: a feed of the catalogue, \
                            by its word",
                    ),
                    "A feed of the catalogue, by its word: `feodo`, `urlhaus`, `threatfox`, \
                        `drop`.",
                ),
                Field::of(
                    collection,
                    "collection",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; one of `feed` and `collection` is written: the organisation's own \
                            TAXII 2.1 collection, taken only where declared, by its URL, \
                            `https://<host>/<api root>/collections/<UUID>/`, one a project \
                            (roadmap M5.175)",
                    ),
                    "The organisation's own TAXII 2.1 collection, by its URL.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, for a free feed, where it is refused; refused where not written \
                            beside a feed published under a key, or a collection, whose key is its \
                            credentials, `<user>:<password>`",
                    ),
                    "The account's key a feed that needs one is fetched with -- for the \
                        collection, the credentials of an account of its server: a vault entry. \
                        Refused beside a free feed.",
                ),
            ],
        }
    };
}

impl Threat {
    /// A feed of the catalogue's, by its word.
    #[must_use]
    pub fn feed(word: Spanned<String>) -> Self {
        Self {
            feed: Some(word),
            collection: None,
            key: None,
        }
    }

    /// The feed it names: a feed of the catalogue's by its word, or the
    /// project's collection where it names no feed; none where it names
    /// neither. An entry of both, which [`validate`] refuses, is its feed.
    #[must_use]
    pub fn of(&self) -> Option<Feed> {
        match &self.feed {
            Some(word) => word
                .value
                .parse::<Feed>()
                .ok()
                .filter(|feed| is_a_threat_feed(*feed)),
            None => self.collection.as_ref().map(|_| Feed::Collection),
        }
    }

    /// The collection's URL, where it names the project's collection.
    #[must_use]
    pub fn collection(&self) -> Option<atomos_feeds::collection::Collection> {
        self.collection
            .as_ref()
            .and_then(|url| atomos_feeds::collection::read(url.value.as_written()).ok())
    }

    /// Where it is written: at its kind's key, or at its key where it names
    /// no kind; nowhere where it is empty.
    #[must_use]
    pub fn at(&self) -> Option<Location> {
        self.feed
            .as_ref()
            .map(at)
            .or_else(|| self.collection.as_ref().map(at))
            .or_else(|| self.key.as_ref().map(at))
    }
}

/// Whether `feed` lists threats of the catalogue's -- a feed of names,
/// addresses or networks -- rather than the countries a service may be
/// narrowed to, which the project's `threats` never names: DB-IP's database
/// refuses nothing by itself, and is fetched where a service names its
/// countries. The project's own collection is no feed of the catalogue's:
/// it is named by its URL.
#[must_use]
pub fn is_a_threat_feed(feed: Feed) -> bool {
    (feed.resolved() || feed.dropped()) && feed != Feed::Collection
}

/// The feeds atomos recommends: every free threat feed of the catalogue,
/// each with the comment a refusal proposes beside it -- who publishes it,
/// its terms, and what it lists.
#[must_use]
pub fn recommended() -> Vec<(Feed, String)> {
    Feed::ALL
        .into_iter()
        .filter(|feed| is_a_threat_feed(*feed) && !feed.keyed())
        .map(|feed| (feed, comment(feed)))
        .collect()
}

/// The one-line comment a feed is written with: who publishes it, under
/// what terms, and what it lists.
#[must_use]
pub fn comment(feed: Feed) -> String {
    let terms = match feed {
        Feed::Feodo => "CC0",
        Feed::Drop => "free of charge, credit to Spamhaus",
        Feed::Urlhaus | Feed::Threatfox => "not-for-profit use, or Spamhaus's licence",
        Feed::Countries => "CC BY 4.0",
        Feed::Collection => "the organisation's own",
    };
    format!("{}, {terms}: {}", feed.provider(), feed.lists())
}

/// Check the list on its own terms: each a threat feed of the catalogue,
/// once, a feed that needs an account with its key and a free one without;
/// or the project's one collection, with its credentials.
///
/// # Errors
///
/// [`Error::Invalid`] at the first entry that is none of these.
pub fn validate(path: &str, list: &Spanned<Vec<Threat>>) -> Result<(), Error> {
    let threats = list.value.as_slice();
    let somewhere = |threat: &Threat| threat.at().unwrap_or_else(|| at(list));
    let refuse = |location, field: &str, problem: String, expected: &str, found: String, remedy| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: field.to_owned(),
            problem,
            expected: expected.to_owned(),
            found,
            remedy,
        }
        .at())
    };
    let words: Vec<&str> = Feed::ALL
        .into_iter()
        .filter(|feed| is_a_threat_feed(*feed))
        .map(Feed::word)
        .collect();
    for (index, threat) in threats.iter().enumerate() {
        let (word, url) = match (&threat.feed, &threat.collection) {
            (Some(word), None) => (Some(word), None),
            (None, Some(url)) => (None, Some(url)),
            (Some(word), Some(url)) => {
                return Err(crate::error::Invalid::of_address(
                    path,
                    "threats.collection",
                    url,
                    (
                        &format!(
                            "a feed and a collection in one entry, the feed at line {}",
                            word.defined.line()
                        ),
                        "one of `feed` and `collection`",
                        "write each in an entry of its own",
                    ),
                )
                .at());
            }
            (None, None) => {
                return refuse(
                    somewhere(threat),
                    "threats.feed",
                    "an entry that names no feed".to_owned(),
                    "one of `feed` and `collection`",
                    if threat.key.is_some() {
                        "a key alone"
                    } else {
                        "an empty entry"
                    }
                    .to_owned(),
                    "name a feed of the catalogue by its word, or the organisation's TAXII 2.1 \
                     collection by its URL"
                        .to_owned(),
                );
            }
        };
        if let Some(url) = url {
            collection(path, url, threats, index)?;
        }
        let Some(feed) = threat.of() else {
            let word = word.map_or_else(String::new, |word| word.value.clone());
            return refuse(
                somewhere(threat),
                "threats.feed",
                "no threat feed of atomos's catalogue".to_owned(),
                &words.join(", "),
                format!("{word:?}"),
                "name a feed of the catalogue (docs/modules/threats.md); the countries a \
                 service is narrowed to are its own `countries`, never a threat feed; the \
                 organisation's own TAXII 2.1 collection is a `collection`, by its URL"
                    .to_owned(),
            );
        };
        if let Some(word) = word
            && let Some(first) = threats[..index].iter().find(|earlier| {
                earlier
                    .feed
                    .as_ref()
                    .is_some_and(|earlier| earlier.value == word.value)
            })
        {
            return refuse(
                at(word),
                "threats.feed",
                format!(
                    "{} is taken already, at line {}",
                    feed.word(),
                    somewhere(first).line
                ),
                "each feed once",
                format!("{:?}", word.value),
                "delete one of them: a feed is fetched once, for the resolver and the firewall \
                 alike"
                    .to_owned(),
            );
        }
        key(path, threat, feed, somewhere(threat))?;
    }
    Ok(())
}

/// Check `threat`'s key, at `location` where it has none, as `feed` is
/// fetched: the collection with an account's credentials, abuse.ch's keyed
/// feeds with its key, every other feed with none.
///
/// # Errors
///
/// [`Error::Invalid`] for a key missing or one too many.
fn key(path: &str, threat: &Threat, feed: Feed, location: Location) -> Result<(), Error> {
    let refuse = |location, problem: String, expected: &str, found: String, remedy| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "threats.key".to_owned(),
            problem,
            expected: expected.to_owned(),
            found,
            remedy,
        }
        .at())
    };
    if feed == Feed::Collection {
        match &threat.key {
            Some(key) => super::vault_ref::validate(path, "threats.key", key)?,
            None => {
                return refuse(
                    location,
                    "the collection is fetched with an account's credentials, and none are \
                     named"
                        .to_owned(),
                    "key: vault:<entry>, the entry its credentials are kept in, \
                     `<user>:<password>`",
                    "a collection without a key".to_owned(),
                    "TAXII 2.1 servers ask HTTP Basic credentials of every client (TAXII \
                     2.1, section 1.6.8.1): an account of the server's for the project's \
                     machines, its user and password in one vault entry"
                        .to_owned(),
                );
            }
        }
        return Ok(());
    }
    match (&threat.key, feed.keyed()) {
        (Some(key), true) => super::vault_ref::validate(path, "threats.key", key)?,
        (None, true) => {
            return refuse(
                location,
                format!("{feed} is fetched with an account's key, and none is named"),
                "key: vault:<entry>, the entry abuse.ch's Auth-Key is kept in",
                format!("{:?} without a key", feed.word()),
                format!(
                    "abuse.ch refuses every export of {} without the key an account at \
                     auth.abuse.ch is given; its terms are {} ({})",
                    feed,
                    feed.terms(),
                    feed.terms().published()
                ),
            );
        }
        (Some(key), false) => {
            return refuse(
                at(key),
                format!("a key for {feed}, which is fetched without one"),
                "no key",
                format!("{:?}", key.value.entry()),
                "take it out: the feed is published for anybody to fetch".to_owned(),
            );
        }
        (None, false) => {}
    }
    Ok(())
}

/// Check the collection `url`, the `index`th entry of `threats`: a TAXII
/// 2.1 collection's URL, and the project's one.
///
/// # Errors
///
/// [`Error::Invalid`] where it is not, or an earlier entry names one.
fn collection(
    path: &str,
    url: &Spanned<Url>,
    threats: &[Threat],
    index: usize,
) -> Result<(), Error> {
    let refuse = |problem: String, expected: &str, remedy: &str| {
        Err(crate::error::Invalid::of_address(
            path,
            "threats.collection",
            url,
            (&problem, expected, remedy),
        )
        .at())
    };
    if let Err(error) = atomos_feeds::collection::read(url.value.as_written()) {
        return refuse(
            error.to_string(),
            "a TAXII 2.1 collection's URL: \
             https://<host>/<api root>/collections/<UUID>/",
            "write the URL the server gives the collection: its API root, `collections/` and \
             its id (TAXII 2.1, section 5.2)",
        );
    }
    if let Some(first) = threats[..index]
        .iter()
        .find_map(|earlier| earlier.collection.as_ref())
    {
        return refuse(
            format!(
                "a second collection, the first at line {}",
                first.defined.line()
            ),
            "one collection",
            "compose what the machines enforce on the server, in the one collection: a \
             project's collection is one zone and one set of its machines",
        );
    }
    Ok(())
}
