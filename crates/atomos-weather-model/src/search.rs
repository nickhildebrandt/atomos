// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider's matching: GNOME Weather's `WeatherSearchProvider`
//! (`src/service/searchProvider.ts:94-228`), its results named by what
//! they are.
//!
//! Upstream named each result by its index in one order of the places and
//! resolved it in another, so that a result opened the wrong place or none
//! (`world.ts:84-115`; gw#209, gw#539, gw#110); it folded only the first
//! accent of a text (`src/misc/util.ts:93-96`, a pattern without `/g`); and
//! its separate service fetched every kept place for each search session.
//! Here:
//!
//! - a result is named by what it is ([`Found`]): `place:<identifier>` or
//!   `current`, read back by [`Found::from_str`](std::str::FromStr);
//! - every text is folded as the places' table folds it
//!   ([`atomos_places::folded`]);
//! - a place matches when each term is in its name -- in the reader's
//!   language or libgweather's English -- its state or its country, and
//!   ranks by the best field a term found it in, name before state before
//!   country, as upstream ranked name, city and country (`:116-143`); ties
//!   keep the places' order, the current location first;
//! - a term of three characters or more that begins one of the app's
//!   keywords, which the program hands in translated, matches every place;
//!   terms that are all keywords answer the place shown last, where it is
//!   still one of the candidates, and the current location (decision 0206,
//!   point 8): only places the provider can describe;
//! - a result's description is upstream's "Clear sky, 14 °C" (`:211-214`)
//!   from the forecast the service holds, never one fetched for it.
//!
//! The search is bounded: [`TERMS`] terms of [`atomos_places::QUERY_LIMIT`]
//! characters at most, over the kept places' [`LIMIT`](crate::kept::LIMIT)
//! and the current location.

use std::fmt;
use std::str::FromStr;

use atomos_gettext::Message;
use atomos_places::{Name, Place, QUERY_LIMIT, folded};
use jiff::Timestamp;

use crate::forecast::Forecast;
use crate::text::{self, Domain, Text};
use crate::units::Units;

/// The terms of a query read at most.
pub const TERMS: usize = 16;

/// The characters a term needs to stand for a keyword.
const KEYWORD_PREFIX: usize = 3;

/// The prefix of a kept place's result.
const PLACE: &str = "place:";

/// A result: a kept place or the current location.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Found {
    /// The current location.
    Current,
    /// A kept place, by its identifier.
    Place(String),
}

/// A result's name that is no result's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} names no result of the Weather's")]
pub struct Unnamed(pub String);

/// A place the search may answer, with its result.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    /// Whether it is the current location.
    pub current: bool,
    /// The place: a kept one, or the city of the current location.
    pub place: &'a Place,
}

/// What a search searches: the places, the place shown last, and the
/// app's keywords.
#[derive(Debug, Clone)]
pub struct Searched<'a> {
    /// The current location's city first, where there is one, then the
    /// kept places in their order.
    pub candidates: Vec<Candidate<'a>>,
    /// The result shown last, which the keywords alone answer.
    pub shown: Option<Found>,
    /// The app's keywords, translated.
    pub keywords: &'a [String],
}

impl Found {
    /// The result's name, which the shell hands back.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            Self::Current => String::from("current"),
            Self::Place(identifier) => format!("{PLACE}{identifier}"),
        }
    }

    /// The result of `candidate`.
    fn of(candidate: &Candidate<'_>) -> Self {
        if candidate.current {
            Self::Current
        } else {
            Self::Place(candidate.place.identifier.to_owned())
        }
    }
}

impl fmt::Display for Found {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.word())
    }
}

impl FromStr for Found {
    type Err = Unnamed;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        if word == "current" {
            return Ok(Self::Current);
        }
        match word.strip_prefix(PLACE) {
            Some(identifier) if !identifier.is_empty() => Ok(Self::Place(identifier.to_owned())),
            _ => Err(Unnamed(word.chars().take(64).collect())),
        }
    }
}

/// The terms folded, empty ones dropped, at most [`TERMS`] of at most
/// [`QUERY_LIMIT`] characters.
fn terms(terms: &[String]) -> Vec<String> {
    terms
        .iter()
        .map(|term| folded(&term.chars().take(QUERY_LIMIT).collect::<String>()))
        .map(|term| term.trim().to_owned())
        .filter(|term| !term.is_empty())
        .take(TERMS)
        .collect()
}

impl Searched<'_> {
    /// Whether `term`, folded, stands for one of the keywords.
    fn is_keyword(&self, term: &str) -> bool {
        term.chars().count() >= KEYWORD_PREFIX
            && self
                .keywords
                .iter()
                .any(|keyword| folded(keyword).starts_with(term))
    }

    /// How `candidate` matches `terms`: 0 where a term is in its name, 1 in
    /// its state, 2 in its country; none where a term is in none.
    fn rank(
        &self,
        candidate: &Candidate<'_>,
        terms: &[String],
        localised: &dyn Fn(&Name) -> String,
    ) -> Option<u8> {
        let place = candidate.place;
        let localised = |name: Option<Name>| name.map(|name| folded(&localised(&name)));
        let name = [
            localised(Some(place.name)),
            Some(folded(place.name.english)),
        ];
        let state = localised(place.state);
        let country = localised(place.country);
        let mut best: Option<u8> = None;
        for term in terms {
            let found = |field: &Option<String>| {
                field
                    .as_deref()
                    .is_some_and(|field| field.contains(term.as_str()))
            };
            let rank = if name.iter().any(found) {
                0
            } else if found(&state) {
                1
            } else if found(&country) {
                2
            } else if self.is_keyword(term) {
                continue;
            } else {
                return None;
            };
            best = Some(best.map_or(rank, |best| best.min(rank)));
        }
        best
    }

    /// The results of a query's terms (`GetInitialResultSet`); `localised`
    /// gives a name in the reader's language, as libgweather's catalogue
    /// translates it ([`atomos_places::DOMAIN`]).
    #[must_use]
    pub fn results(&self, query: &[String], localised: &dyn Fn(&Name) -> String) -> Vec<Found> {
        let terms = terms(query);
        if terms.is_empty() {
            return Vec::new();
        }
        if terms.iter().all(|term| self.is_keyword(term)) {
            let current = self
                .candidates
                .iter()
                .any(|candidate| candidate.current)
                .then_some(Found::Current);
            let shown = self
                .shown
                .clone()
                .filter(|shown| self.place(shown).is_some());
            let mut found: Vec<Found> = shown.into_iter().collect();
            found.extend(current.filter(|current| self.shown.as_ref() != Some(current)));
            return found;
        }
        let mut ranked: Vec<(u8, Found)> = self
            .candidates
            .iter()
            .filter_map(|candidate| {
                self.rank(candidate, &terms, localised)
                    .map(|rank| (rank, Found::of(candidate)))
            })
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        ranked.into_iter().map(|(_, found)| found).collect()
    }

    /// The results of `previous` the narrower query's terms still match, in
    /// their order (`GetSubsearchResultSet`); a name that is no result's,
    /// or names a place no longer there, is dropped.
    #[must_use]
    pub fn subsearch(
        &self,
        previous: &[String],
        query: &[String],
        localised: &dyn Fn(&Name) -> String,
    ) -> Vec<String> {
        let now = self.results(query, localised);
        previous
            .iter()
            .take(crate::kept::LIMIT + 1)
            .filter(|word| {
                word.parse::<Found>()
                    .is_ok_and(|found| now.contains(&found))
            })
            .cloned()
            .collect()
    }

    /// The place a result names.
    #[must_use]
    pub fn place(&self, found: &Found) -> Option<&Place> {
        self.candidates
            .iter()
            .find(|candidate| Found::of(candidate) == *found)
            .map(|candidate| candidate.place)
    }
}

/// A place's name, looked up in libgweather's places' catalogue.
#[must_use]
pub fn name(place: &Place) -> Text {
    let message = match place.name.context {
        Some(context) => Message::in_context(context, place.name.english),
        None => Message::new(place.name.english),
    };
    Text::Message {
        domain: Domain::Places,
        message,
        count: None,
        values: Vec::new(),
    }
}

/// A result's description, "Clear sky, 14 °C", and its symbolic icon, from
/// the forecast the service holds; none where no step is in force or it
/// has no period.
#[must_use]
pub fn description(
    forecast: &Forecast,
    now: Timestamp,
    units: Units,
) -> Option<(Text, &'static str)> {
    let step = forecast.step_at(now)?;
    let symbol = step.shortest()?.symbol;
    let text = Text::with(
        text::SUMMARY,
        vec![symbol.text(), units.temperature(Some(step.temperature))],
    );
    Some((text, symbol.icon().symbolic()))
}
