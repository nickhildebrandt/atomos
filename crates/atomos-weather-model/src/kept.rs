// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/shared/world.ts`; ported to Rust, the places identifiers of the
//! table, more than the limit refused rather than cut.
//!
//! The places a person keeps: the setting `places`, an array of place
//! identifiers (`atomos-places`), most recent first, beside
//! `automatic-location` -- GNOME Weather's `WorldModel`
//! (`src/shared/world.ts:84-347`).
//!
//! Upstream kept serialised libgweather locations, which it matched loosely
//! when read back, cut the list to ten silently (`world.ts:139-145`,
//! `:341-346`), and could not remove the place shown (gw#291). Here a place
//! is its identifier in the table: the setting is read against the table --
//! an identifier it does not hold, or one of a zone without a position, is
//! dropped and reported, a repeated one
//! taken once, and more than [`LIMIT`] are refused rather than cut -- and a
//! place is added at the front, as upstream unshifts it, removed whatever
//! it is, or moved. The places' list a popover shows puts the current
//! location first where `automatic-location` is on, as upstream's `getAll`
//! does (`world.ts:84-102`).

use atomos_places::Table;

/// The places kept at most: a bound on what a setting may make the app
/// ask the service for, and far above the ten upstream kept.
pub const LIMIT: usize = 64;

/// The places kept, each a place of the table, each once, most recent
/// first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// The identifiers.
    identifiers: Vec<String>,
}

/// The setting read, and what it held that is not kept.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reading {
    /// The places kept.
    pub kept: Kept,
    /// Identifiers that name no place of the table with a position -- none
    /// it holds, or a named zone such as `@UTC`, which has no weather --
    /// each once, their first 64 characters.
    pub unknown: Vec<String>,
    /// Identifiers held twice or more, each once.
    pub repeated: Vec<String>,
    /// Places beyond the [`LIMIT`], not kept.
    pub beyond: Vec<String>,
}

/// A row of the places' list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Row {
    /// The current location.
    Current,
    /// A kept place, by its identifier.
    Place(String),
}

/// Why a place could not be added.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The table holds no such place with a position.
    #[error("{identifier:?} names no place of the table with a position")]
    Unknown {
        /// The identifier, its first 64 characters.
        identifier: String,
    },
    /// As many places are kept as may be.
    #[error("{LIMIT} places are kept already")]
    Full,
}

/// Whether `identifier` names a place of `table` with a position: a city,
/// whose weather can be asked for.
fn placed(table: &Table, identifier: &str) -> bool {
    table
        .find(identifier)
        .is_some_and(|place| place.coordinates.is_some())
}

/// An identifier cut to what an error or a report repeats.
fn quoted(identifier: &str) -> String {
    identifier.chars().take(64).collect()
}

impl Kept {
    /// The setting's identifiers read against `table`.
    #[must_use]
    pub fn of(setting: &[String], table: &Table) -> Reading {
        let mut reading = Reading::default();
        for identifier in setting {
            if !placed(table, identifier) {
                let identifier = quoted(identifier);
                if !reading.unknown.contains(&identifier) {
                    reading.unknown.push(identifier);
                }
            } else if reading.kept.identifiers.contains(identifier) {
                if !reading.repeated.contains(identifier) {
                    reading.repeated.push(identifier.clone());
                }
            } else if reading.kept.identifiers.len() == LIMIT {
                reading.beyond.push(identifier.clone());
            } else {
                reading.kept.identifiers.push(identifier.clone());
            }
        }
        reading
    }

    /// The identifiers, most recent first: what the setting holds.
    #[must_use]
    pub fn identifiers(&self) -> &[String] {
        &self.identifiers
    }

    /// Whether `identifier` is kept.
    #[must_use]
    pub fn holds(&self, identifier: &str) -> bool {
        self.identifiers.iter().any(|kept| kept == identifier)
    }

    /// `identifier` kept, at the front; a place kept already moves there.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where the table holds no such place with a
    /// position, and
    /// [`Error::Full`] where [`LIMIT`] others are kept.
    pub fn add(&mut self, identifier: &str, table: &Table) -> Result<(), Error> {
        if !placed(table, identifier) {
            return Err(Error::Unknown {
                identifier: quoted(identifier),
            });
        }
        let before = self.identifiers.len();
        self.identifiers.retain(|kept| kept != identifier);
        if self.identifiers.len() == before && before == LIMIT {
            return Err(Error::Full);
        }
        self.identifiers.insert(0, identifier.to_owned());
        Ok(())
    }

    /// `identifier` no longer kept; whether it was.
    pub fn remove(&mut self, identifier: &str) -> bool {
        let before = self.identifiers.len();
        self.identifiers.retain(|kept| kept != identifier);
        self.identifiers.len() != before
    }

    /// `identifier` moved to `position` (the last where beyond it); whether
    /// it is kept.
    pub fn move_to(&mut self, identifier: &str, position: usize) -> bool {
        if !self.remove(identifier) {
            return false;
        }
        let position = position.min(self.identifiers.len());
        self.identifiers.insert(position, identifier.to_owned());
        true
    }

    /// The places' list: the current location first where
    /// `automatic_location` is on, then the kept places.
    #[must_use]
    pub fn rows(&self, automatic_location: bool) -> Vec<Row> {
        automatic_location
            .then_some(Row::Current)
            .into_iter()
            .chain(self.identifiers.iter().cloned().map(Row::Place))
            .collect()
    }
}
