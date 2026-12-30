// SPDX-License-Identifier: Apache-2.0

//! The project's `location` -- whom its desktops ask where they are -- and
//! the `position` a site or a room of one writes (decision 0201, amended
//! 2026-12-22; the owner's P-1 and P-3, 2026-12-20).
//!
//! ```yaml
//! location:
//!   lookup: beacondb   # beaconDB: free, no key; google: with key
//! sites:
//!   - name: office
//!     timezone: Europe/Berlin
//!     position: { latitude: 52.5200, longitude: 13.4050, radius: 100m }
//!     rooms:
//!       - name: ground-floor
//!         power_feeds: 2
//! ```
//!
//! **`location.lookup`** is a choice, written where a machine of the
//! project has a desktop session ([`crate::choices`]) and refused where none
//! has: who a desktop asks the position of the access points around it, and
//! of its public address. `beacondb` is recommended -- free, with no key,
//! the service Debian's own `GeoClue` asks; `google` takes the project's own
//! key from the vault, and its terms allow its answers on Google's maps
//! alone ([`crate::warnings::LOCATION_ON_GOOGLE_MAPS_ONLY`]). Access points
//! leave a machine only for an application a person granted its precise
//! position, while it asks, and never for one granted the approximate one
//! (P-2) -- the service's rule, not the project's.
//!
//! **No lookup at all is no choice** ([`NONE_REMOVED`]): on a machine with
//! persons the person in front alone allows an application the position,
//! and a project never sets or presupposes a person's privacy, a refusal
//! for everybody least of all (the owner, 2026-12-22 ~22:31,
//! D-20261222-2231; decision 0274 point 2). `none` took that choice from
//! every person of every desktop of the project, so it is refused at its
//! line, saying why.
//!
//! **A site's `position`** is the project's own data: where the site is,
//! and the radius its machines are within -- for managing them: the fleet,
//! the risk analysis, physical security (whether a place may weigh in the
//! risk analysis is the owner's open question Q8). It is never where an application is told the machine is (the owner,
//! 2026-12-22): it says where a machine was meant to stand, not where it is:
//! nothing of it reaches a machine's image, nor does the position of the
//! site's timezone -- the timezone itself still sets every machine's clock.
//! Optional.
//! **Rooms** are a site's parts -- a building, a floor, a room -- each a
//! failure domain and a name a machine's entry names (`room`), with a position
//! of its own where one is written, the project's data as its site's is. A
//! device's own position never leaves it: no machine reports one, and
//! nothing central collects one (the owner, 2026-12-20).
//!
//! **A place's `power_feeds`** -- a room's, or a site's for its machines
//! that name no room -- is a fact of the building ([`POWER_FEEDS`]), and a
//! machine's `power_supplies`, on its entry, a fact of the machine
//! ([`POWER_SUPPLIES`]): the two the risk analysis weighs a single feed by,
//! a single point of failure of every machine on it
//! ([`crate::single_points`], Q-613).

use std::fmt;

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::Distance;
use super::vault_ref::VaultRef;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// The widest radius a site's position may have: a site is a place, and a
/// region wider than this is no position worth saying.
pub const WIDEST_RADIUS: u64 = 1_000_000;

/// The project's `location` block.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    /// Whom positions are looked up with. A choice: unwritten, refused
    /// with the others where a machine has a desktop session.
    #[serde(default)]
    pub lookup: Option<Spanned<Lookup>>,
    /// The key a service that needs one is asked with: a vault entry.
    /// Required beside `google`, refused beside the others.
    #[serde(default)]
    pub key: Option<Spanned<VaultRef>>,
}

impl Described for Location {
    const BLOCK: &'static Block = {
        let (lookup, key) = match None::<&Self> {
            Some(Self { lookup, key }) => (Some(lookup), Some(key)),
            None => (None, None),
        };
        &Block {
            name: "Location",
            help: "The project's `location` block.",
            closed: true,
            fields: &[
                Field::of(
                    lookup,
                    "lookup",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where a machine of the project has a desktop session, \
                            whom it asks the position of the access points around it and of its \
                            public address; `beacondb` is recommended, `google` is \
                            `location-on-google-maps-only`",
                    ),
                    "Whom positions are looked up with. A choice: unwritten, refused with the \
                        others where a machine has a desktop session.",
                )
                .recommending(crate::choices::recommended_lookup),
                Field::of(
                    key,
                    "key",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, beside `beacondb`, where it is refused; refused where not written \
                            beside `google`, which is asked with the project's own key",
                    ),
                    "The key a service that needs one is asked with: a vault entry. Required \
                        beside `google`, refused beside the others.",
                ),
            ],
        }
    };
}

/// Whom positions are looked up with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// beaconDB: free, with no key; one operator's service. Recommended.
    Beacondb,
    /// Google's Geolocation API, with the project's own key.
    Google,
}

/// What `lookup: none`, the project's refusal of every person's position
/// until D-20261222-2231, is refused with: no project sets or presupposes
/// a person's privacy, and the person in front alone allows an application
/// the position.
pub const NONE_REMOVED: &str = "none is no lookup any more: a project never sets or \
     presupposes a person's privacy, and on a machine with persons the person in front alone \
     allows an application the position (decision 0274, D-20261222-2231). Write `beacondb`, \
     which asks with no key, or `google` with the project's key";

impl<'de> Deserialize<'de> for Lookup {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        match word.as_str() {
            "beacondb" => Ok(Self::Beacondb),
            "google" => Ok(Self::Google),
            "none" => Err(serde::de::Error::custom(NONE_REMOVED)),
            _ => Err(serde::de::Error::unknown_variant(
                &word,
                &["beacondb", "google"],
            )),
        }
    }
}

impl Shaped for Lookup {
    const SHAPE: Shape = {
        let (Some(Self::Beacondb | Self::Google) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Beacondb.word(),
                help: "beaconDB: free, with no key; one operator's service. Recommended.",
            },
            Word {
                word: Self::Google.word(),
                help: "Google's Geolocation API, with the project's own key.",
            },
        ]))
    };
}

impl Lookup {
    /// The recommendation `init` writes and a refusal proposes.
    pub const RECOMMENDED: Self = Self::Beacondb;

    /// The word a file writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Beacondb => "beacondb",
            Self::Google => "google",
        }
    }

    /// Where the service answers the Geolocation API.
    #[must_use]
    pub fn url(self) -> &'static str {
        match self {
            Self::Beacondb => "https://api.beacondb.net/v1/geolocate",
            Self::Google => "https://www.googleapis.com/geolocation/v1/geolocate",
        }
    }

    /// The host its URL names, read from [`Lookup::url`] once for every
    /// check that asks.
    #[must_use]
    pub fn host(self) -> Option<&'static str> {
        static BEACONDB: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
            super::url_host(&atomos_uri::Written::read(Lookup::Beacondb.url()))
        });
        static GOOGLE: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
            super::url_host(&atomos_uri::Written::read(Lookup::Google.url()))
        });
        match self {
            Self::Beacondb => BEACONDB.as_deref(),
            Self::Google => GOOGLE.as_deref(),
        }
    }

    /// Whether it is asked with a key.
    #[must_use]
    pub fn keyed(self) -> bool {
        matches!(self, Self::Google)
    }
}

impl fmt::Display for Lookup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Where a site or a room is: a latitude and a longitude in degrees on WGS
/// 84, as a map shows them, and the radius its machines are within -- the
/// project's data for managing its machines, never a source of the
/// position an application is given (decision 0201, amended 2026-12-22).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// Degrees north, -90 to 90.
    pub latitude: Spanned<f64>,
    /// Degrees east, -180 to 180.
    pub longitude: Spanned<f64>,
    /// How far from that point its machines may be.
    pub radius: Spanned<Distance>,
}

impl Described for Position {
    const BLOCK: &'static Block = {
        let (latitude, longitude, radius) = match None::<&Self> {
            Some(Self {
                latitude,
                longitude,
                radius,
            }) => (Some(latitude), Some(longitude), Some(radius)),
            None => (None, None, None),
        };
        &Block {
            name: "Position",
            help: "Where a site or a room is: a latitude and a longitude in degrees on WGS 84, as \
                a map shows them, and the radius its machines are within -- the project's data for \
                managing its machines, never a source of the position an application is given \
                (decision 0201, amended 2026-12-22).",
            closed: true,
            fields: &[
                Field::of(
                    latitude,
                    "latitude",
                    Kind::Fact,
                    Absence::Refused(
                        "where the site or the room is, degrees north on WGS 84; atomos cannot \
                            know it",
                    ),
                    "Degrees north, -90 to 90.",
                ),
                Field::of(
                    longitude,
                    "longitude",
                    Kind::Fact,
                    Absence::Refused(
                        "where the site or the room is, degrees east on WGS 84; atomos cannot know \
                            it",
                    ),
                    "Degrees east, -180 to 180.",
                ),
                Field::of(
                    radius,
                    "radius",
                    Kind::Fact,
                    Absence::Refused(
                        "how far from the point the site's or the room's machines are; a position \
                            without it would claim a certainty nobody has",
                    ),
                    "How far from that point its machines may be.",
                ),
            ],
        }
    };
}

/// A part of a site: a building, a floor, a room -- a failure domain.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Room {
    /// Its name, unique within its site.
    pub name: Spanned<String>,
    /// Where it is, where the project writes it.
    #[serde(default)]
    pub position: Option<Spanned<Position>>,
    /// How many independent power feeds supply its machines: a fact of the
    /// building atomos cannot know ([`POWER_FEEDS`]).
    #[serde(default)]
    pub power_feeds: Option<Spanned<u8>>,
}

/// What a place's `power_feeds` states (Q-613, roadmap M4.95): how many
/// independent power feeds supply the machines there -- a room's, or a
/// site's for its machines that name no room -- as a data centre's A and B
/// feeds do; a machine draws from as many of them as it has supplies
/// ([`POWER_SUPPLIES`]). A fact of the building, which atomos cannot know
/// (rules.md, the classes): absent, one is assumed, the assumption that
/// makes the risk analysis stricter (D5), and a single feed that machines
/// others depend on share is a finding of the analysis
/// ([`crate::warnings::SINGLE_POWER_FEED`]).
pub const POWER_FEEDS: &str = "how many independent power feeds supply the machines there";

/// What a machine's `power_supplies` states, on its entry in the project's
/// file (Q-613; decision 0282, one home per key): how many power supplies
/// of its own the machine draws through, each on another of its place's
/// feeds -- a fact of the machine, which atomos cannot know. Absent, one is
/// assumed (D5): a machine of one supply, or of two on one feed, draws from
/// one feed ([`crate::warnings::SINGLE_POWER_FEED`]).
pub const POWER_SUPPLIES: &str = "how many power supplies of its own the machine draws through";

/// Check a place's `power_feeds`, written in `field`: one feed at least,
/// as a place no power reaches runs nothing.
///
/// # Errors
///
/// [`Error::Invalid`] at a count of none.
pub fn validate_power_feeds(path: &str, field: &str, feeds: &Spanned<u8>) -> Result<(), Error> {
    at_least_one(
        path,
        field,
        feeds,
        ("no power feed at all", POWER_FEEDS),
        "count the feeds that reach the place -- a data centre's A and B feeds are two -- or \
         take `power_feeds` out: one is then assumed",
    )
}

/// Check a machine's `power_supplies`: one supply at least, as a machine
/// with none runs nothing.
///
/// # Errors
///
/// [`Error::Invalid`] at a count of none.
pub fn validate_power_supplies(path: &str, supplies: &Spanned<u8>) -> Result<(), Error> {
    at_least_one(
        path,
        "machines.power_supplies",
        supplies,
        ("no power supply at all", POWER_SUPPLIES),
        "count the machine's power supplies -- a server with a supply on each of a room's A and \
         B feeds has two -- or take `power_supplies` out: one is then assumed",
    )
}

/// Check a count of what power reaches by, written in `field`: one at
/// least -- a place's feeds and a machine's supplies alike, as nothing runs
/// on none.
fn at_least_one(
    path: &str,
    field: &str,
    count: &Spanned<u8>,
    (problem, states): (&str, &str),
    remedy: &str,
) -> Result<(), Error> {
    if count.value > 0 {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(count),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: format!("{states}: one at least, two where each machine draws from two feeds"),
        found: "0".to_owned(),
        remedy: remedy.to_owned(),
    }
    .at())
}

impl Described for Room {
    const BLOCK: &'static Block = {
        let (name, position, power_feeds) = match None::<&Self> {
            Some(Self {
                name,
                position,
                power_feeds,
            }) => (Some(name), Some(position), Some(power_feeds)),
            None => (None, None, None),
        };
        &Block {
            name: "Room",
            help: "A part of a site: a server room, a floor, a building.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the room's name, which a machine's `room` names"),
                    "Its name, unique within its site.",
                ),
                Field::of(
                    position,
                    "position",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: the project keeps no position of the room; an application's \
                            position never comes from it either way (decision 0201, amended \
                            2026-12-22)",
                    ),
                    "Where it is, where the project writes it.",
                ),
                Field::of(
                    power_feeds,
                    "power_feeds",
                    Kind::Fact,
                    Absence::Assumed(
                        "one (D5): how many independent power feeds supply the room's machines \
                            is a fact of the building atomos cannot know, and where machines \
                            others depend on draw from one the risk analysis raises \
                            `single-power-feed` in proportion (Q-613); refused at none",
                    ),
                    "How many independent power feeds supply its machines: a fact of the \
                        building atomos cannot know (Q-613).",
                ),
            ],
        }
    };
}

/// The key `config`'s desktop asks its service with: where the machine has a
/// desktop session and the project names one.
#[must_use]
pub fn key(config: &super::Config) -> Option<&Spanned<VaultRef>> {
    if !config.has_a_desktop() {
        return None;
    }
    config.location.as_ref()?.value.key.as_ref()
}

/// Check the block on its own terms: a key beside the service that takes
/// one, and beside no other.
///
/// # Errors
///
/// [`Error::Invalid`] at `google` without a key, or at a key beside a
/// service that takes none.
pub fn validate(path: &str, location: &Spanned<Location>) -> Result<(), Error> {
    // Unwritten, the choice is refused with every other one not written.
    let Some(written) = &location.value.lookup else {
        return Ok(());
    };
    let lookup = written.value;
    match (&location.value.key, lookup.keyed()) {
        (Some(_), true) | (None, false) => Ok(()),
        (None, true) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(written),
            field: "location.key".to_owned(),
            problem: format!("{lookup} is asked with the project's own key, and none is named"),
            expected: "key: vault:<entry>, the entry the project's Google API key is kept in"
                .to_owned(),
            found: "google without a key".to_owned(),
            remedy: "Google answers its Geolocation API for a key of a Google Cloud project \
                     alone, billed to it: put the project's key in the vault and name its \
                     entry, or take beacondb, which asks for none"
                .to_owned(),
        }
        .at()),
        (Some(key), false) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(key),
            field: "location.key".to_owned(),
            problem: format!("a key for {lookup}, which is asked with none"),
            expected: "no key beside beacondb".to_owned(),
            found: "a key".to_owned(),
            remedy: "take the key out: it would be sent nowhere".to_owned(),
        }
        .at()),
    }
}

/// Check a position: a place on the Earth, within a radius of a site's
/// size; `field` is where the file writes it, `sites.position` or
/// `sites.rooms.position`.
///
/// # Errors
///
/// [`Error::Invalid`] at the first value out of its range.
pub fn validate_position(
    path: &str,
    field: &str,
    position: &Spanned<Position>,
) -> Result<(), Error> {
    let refuse = |location, part: &str, expected: &str, found: String, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: format!("{field}.{part}"),
            problem: format!("no {part} on the Earth"),
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let Position {
        latitude,
        longitude,
        radius,
    } = &position.value;
    if !(-90.0..=90.0).contains(&latitude.value) {
        return refuse(
            at(latitude),
            "latitude",
            "degrees north from -90 to 90, as a map shows them: 52.5200",
            latitude.value.to_string(),
            "write the latitude in decimal degrees, south negative; a latitude and a \
             longitude swapped are the commonest slip",
        );
    }
    if !(-180.0..=180.0).contains(&longitude.value) {
        return refuse(
            at(longitude),
            "longitude",
            "degrees east from -180 to 180, as a map shows them: 13.4050",
            longitude.value.to_string(),
            "write the longitude in decimal degrees, west negative",
        );
    }
    if radius.value.metres() > WIDEST_RADIUS {
        return refuse(
            at(radius),
            "radius",
            "how far from the point the site's machines are, at most 1000km",
            radius.value.to_string(),
            "a site is a place: give the radius its machines are within; a region wider than \
             1000 km is no position worth saying, and the site writes none",
        );
    }
    Ok(())
}

/// Check a site's rooms: each named as every name is, and once.
///
/// # Errors
///
/// [`Error::Invalid`] at a name that is no name, or at one written twice,
/// and at a room's position out of its range.
pub fn validate_rooms(path: &str, rooms: &[Room]) -> Result<(), Error> {
    let names: Vec<Spanned<String>> = rooms.iter().map(|room| room.name.clone()).collect();
    super::once(path, &names, "sites.rooms.name", "room")?;
    for room in rooms {
        super::units::named(
            path,
            "sites.rooms.name",
            &room.name,
            atomos_brake::kept::NAME,
            "names a part of a site",
        )?;
        if let Some(position) = &room.position {
            validate_position(path, "sites.rooms.position", position)?;
        }
        if let Some(feeds) = &room.power_feeds {
            validate_power_feeds(path, "sites.rooms.power_feeds", feeds)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Lookup;

    #[test]
    fn each_lookup_is_its_word_and_says_where_it_answers() {
        for (lookup, word, keyed, host) in [
            (
                Lookup::Beacondb,
                "beacondb",
                false,
                "https://api.beacondb.net/",
            ),
            (
                Lookup::Google,
                "google",
                true,
                "https://www.googleapis.com/",
            ),
        ] {
            assert_eq!(lookup.word(), word);
            assert_eq!(lookup.to_string(), word);
            assert_eq!(lookup.keyed(), keyed);
            assert!(lookup.url().starts_with(host), "{}", lookup.url());
        }
        assert_eq!(Lookup::RECOMMENDED, Lookup::Beacondb);
    }
}
