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
//! ```
//!
//! Each feed is written with its terms as its comment, the one [`comment`]
//! says.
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

use super::at;
use super::vault_ref::VaultRef;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One feed the project takes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threat {
    /// The feed, by the catalogue's word: `feodo`, `urlhaus`, `threatfox`,
    /// `drop`.
    pub feed: Spanned<String>,
    /// The account's key a feed that needs one is fetched with: a vault
    /// entry. Refused beside a free feed.
    #[serde(default)]
    pub key: Option<Spanned<VaultRef>>,
}

impl Described for Threat {
    const BLOCK: &'static Block = {
        let (feed, key) = match None::<&Self> {
            Some(Self { feed, key }) => (Some(feed), Some(key)),
            None => (None, None),
        };
        &Block {
            name: "Threat",
            help: "One feed the project takes.",
            closed: true,
            fields: &[
                Field::of(
                    feed,
                    "feed",
                    Kind::Identity,
                    Absence::Refused("the feed, by its word in the catalogue"),
                    "The feed, by the catalogue's word: `feodo`, `urlhaus`, `threatfox`, `drop`.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, for a free feed, where it is refused; refused where not written \
                            beside a feed published under a key",
                    ),
                    "The account's key a feed that needs one is fetched with: a vault entry. \
                        Refused beside a free feed.",
                ),
            ],
        }
    };
}

impl Threat {
    /// The feed of the catalogue it names: none where it names none, which
    /// [`validate`] refuses.
    #[must_use]
    pub fn of(&self) -> Option<Feed> {
        self.feed
            .value
            .parse::<Feed>()
            .ok()
            .filter(|feed| is_a_threat_feed(*feed))
    }
}

/// Whether `feed` lists threats -- a feed of names, addresses or networks --
/// rather than the countries a service may be narrowed to, which the
/// project's `threats` never names: DB-IP's database refuses nothing by
/// itself, and is fetched where a service names its countries.
#[must_use]
pub fn is_a_threat_feed(feed: Feed) -> bool {
    feed.resolved() || feed.dropped()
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
    };
    format!("{}, {terms}: {}", feed.provider(), feed.lists())
}

/// Check the list on its own terms: each a threat feed of the catalogue,
/// once, a feed that needs an account with its key and a free one without.
///
/// # Errors
///
/// [`Error::Invalid`] at the first entry that is none of these.
pub fn validate(path: &str, threats: &[Threat]) -> Result<(), Error> {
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
        let Some(feed) = threat.of() else {
            return refuse(
                at(&threat.feed),
                "threats.feed",
                "no threat feed of atomos's catalogue".to_owned(),
                &words.join(", "),
                format!("{:?}", threat.feed.value),
                "name a feed of the catalogue (docs/modules/threats.md); the countries a \
                 service is narrowed to are its own `countries`, never a threat feed"
                    .to_owned(),
            );
        };
        if let Some(first) = threats[..index]
            .iter()
            .find(|earlier| earlier.feed.value == threat.feed.value)
        {
            return refuse(
                at(&threat.feed),
                "threats.feed",
                format!(
                    "{} is taken already, at line {}",
                    feed.word(),
                    first.feed.defined.line()
                ),
                "each feed once",
                format!("{:?}", threat.feed.value),
                "delete one of them: a feed is fetched once, for the resolver and the firewall \
                 alike"
                    .to_owned(),
            );
        }
        match (&threat.key, feed.keyed()) {
            (Some(key), true) => super::vault_ref::validate(path, "threats.key", key)?,
            (None, true) => {
                return refuse(
                    at(&threat.feed),
                    "threats.key",
                    format!("{feed} is fetched with an account's key, and none is named"),
                    "key: vault:<entry>, the entry abuse.ch's Auth-Key is kept in",
                    format!("{:?} without a key", threat.feed.value),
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
                    "threats.key",
                    format!("a key for {feed}, which is fetched without one"),
                    "no key",
                    format!("{:?}", key.value.entry()),
                    "take it out: the feed is published for anybody to fetch".to_owned(),
                );
            }
            (None, false) => {}
        }
    }
    Ok(())
}
