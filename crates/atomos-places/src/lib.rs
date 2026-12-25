// SPDX-License-Identifier: GPL-3.0-or-later

//! The places of the atomos Desktop, which the Clocks and the Weather read
//! alike (decision 0206): libgweather 4.4.4's cities and named time zones,
//! as `data/locations.tsv` holds them (decision 0108; the Clocks' porting
//! specification, section 2.6), the search for one (GNOME Clocks'
//! `World.LocationDialog`, `src/world-location-dialog.vala:106-185`), and
//! the sun at a place ([`sun`]).
//!
//! Upstream asked libgweather's `GWeather.Location` tree for its places and
//! kept each world clock as `GWeather`'s serialised location, which it matched
//! loosely when read back: London could be added twice, and a place came
//! back as another after a restart (issues 329, 288). Here a place is a row
//! of a table compiled in, named by an identifier --
//! `<ISO country>/<state>/<name>` or `<ISO country>/<name>`, or
//! libgweather's code for a named zone (`@UTC`) -- which the settings store
//! (F11). The table is made from Debian's `Locations.xml` by a test of the
//! crate's (`tests/oracle.rs`), which holds the committed file to it.
//!
//! A place's names are libgweather's `msgid` and `msgctxt`, untranslated:
//! a program shows them in the reader's language through libgweather's
//! own catalogue, [`DOMAIN`], by the same context and identifier libgweather
//! looks them up with. Its zone is a name of the system's tz database,
//! where jiff reads its rules ([`Place::time_zone`], decision 0107).

#![forbid(unsafe_code)]

mod lookup;
mod search;
pub mod sun;

use std::sync::OnceLock;

use atomos_matching::Candidate;
use jiff::tz::TimeZone;

/// The catalogue domain a place's names are translated in: libgweather's.
pub const DOMAIN: &str = "libgweather-4.0-locations";

/// The places a search shows at most, as upstream's `RESULT_COUNT_LIMIT`.
pub const SEARCH_LIMIT: usize = 12;

/// The characters of a query that are searched for; a longer query is cut
/// (a bound on the work of a search, rules R4.6).
pub const QUERY_LIMIT: usize = 256;

/// The table compiled in.
const EMBEDDED: &str = include_str!("../data/locations.tsv");

/// The columns of the table, in order, as its header names them.
pub const COLUMNS: [&str; 12] = [
    "identifier",
    "kind",
    "name",
    "name-context",
    "state",
    "state-context",
    "country",
    "country-context",
    "country-code",
    "zone",
    "latitude",
    "longitude",
];

/// The characters of a field an error repeats at most.
const QUOTED: usize = 64;

/// A place on the Earth, in degrees: north and east positive.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coordinates {
    /// Degrees north of the equator, -90 to 90.
    pub latitude: f64,
    /// Degrees east of Greenwich, -180 to 180.
    pub longitude: f64,
}

/// What a place is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A city, with its coordinates.
    City,
    /// A zone that is no place, such as UTC: libgweather's
    /// `named-timezone`.
    NamedZone,
}

impl Kind {
    /// The word the table writes the kind with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::City => "city",
            Self::NamedZone => "named-zone",
        }
    }

    /// The kind a word of the table names.
    fn of_word(word: &str) -> Option<Self> {
        [Self::City, Self::NamedZone]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// A name as libgweather's catalogue knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name {
    /// The English name, the `msgid`.
    pub english: &'static str,
    /// The `msgctxt` that tells two places of one name apart (`City in
    /// Beijing, China`), where it has one.
    pub context: Option<&'static str>,
}

/// A place of the table.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    /// Its identifier, unique in the table.
    pub identifier: &'static str,
    /// What it is.
    pub kind: Kind,
    /// Its name.
    pub name: Name,
    /// The state, province or territory it is in, where libgweather names
    /// one.
    pub state: Option<Name>,
    /// The country it is in; none for a named zone.
    pub country: Option<Name>,
    /// The country's ISO 3166 code.
    pub country_code: Option<&'static str>,
    /// Its zone's name in the tz database.
    pub zone: &'static str,
    /// Where it is; none for a named zone.
    pub coordinates: Option<Coordinates>,
}

/// A place's zone that the system's tz database does not hold.
#[derive(Debug, Clone, thiserror::Error)]
#[error("the time zone {zone} is not in the system's tz database")]
pub struct UnknownZone {
    /// The zone's name.
    pub zone: &'static str,
    /// Why jiff could not read it.
    #[source]
    pub source: jiff::Error,
}

impl Place {
    /// The place's zone, read from the system's tz database.
    ///
    /// # Errors
    ///
    /// [`UnknownZone`] where the database does not hold it.
    pub fn time_zone(&self) -> Result<TimeZone, UnknownZone> {
        TimeZone::get(self.zone).map_err(|source| UnknownZone {
            zone: self.zone,
            source,
        })
    }
}

/// A table that does not read, the line it fails on named.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No line but comments.
    #[error("the table of places has no header")]
    NoHeader,
    /// The header names other columns.
    #[error("line {line}: the header does not name the table's twelve columns")]
    Header {
        /// The line, from 1.
        line: usize,
    },
    /// A row of another number of fields.
    #[error("line {line}: {found} fields where a place has twelve")]
    Fields {
        /// The line, from 1.
        line: usize,
        /// The fields the row has.
        found: usize,
    },
    /// A kind the table does not know.
    #[error("line {line}: no place is of the kind {kind:?}")]
    Kind {
        /// The line, from 1.
        line: usize,
        /// The kind, its first characters.
        kind: String,
    },
    /// A field a place needs, empty.
    #[error("line {line}: the {column} is missing")]
    Missing {
        /// The line, from 1.
        line: usize,
        /// The column.
        column: &'static str,
    },
    /// A context, or a country's code, without the name it belongs to.
    #[error("line {line}: the {column} belongs to no name")]
    Orphan {
        /// The line, from 1.
        line: usize,
        /// The column.
        column: &'static str,
    },
    /// A latitude or longitude that is no number of degrees in its range,
    /// or one without the other.
    #[error("line {line}: the {column} {value:?} is no number of degrees in its range")]
    Coordinate {
        /// The line, from 1.
        line: usize,
        /// The column.
        column: &'static str,
        /// The field, its first characters.
        value: String,
    },
    /// An identifier a line before holds.
    #[error("line {line}: the identifier {identifier:?} is line {first}'s")]
    Duplicate {
        /// The line, from 1.
        line: usize,
        /// The identifier, its first characters.
        identifier: String,
        /// The line that holds it first.
        first: usize,
    },
}

/// The places, and an index of them by identifier.
#[derive(Debug)]
pub struct Table {
    /// The places, in the table's order.
    places: Vec<Place>,
    /// The places' positions, in the order of their identifiers.
    index: Vec<usize>,
    /// The places' English names as the search matches them, made at the
    /// first search.
    english: OnceLock<Vec<Candidate>>,
}

impl Table {
    /// The table compiled in, read once.
    ///
    /// # Errors
    ///
    /// The [`Error`] the compiled table fails with, which its tests rule
    /// out.
    pub fn embedded() -> Result<&'static Table, Error> {
        static TABLE: OnceLock<Result<Table, Error>> = OnceLock::new();
        TABLE
            .get_or_init(|| Table::read(EMBEDDED))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Reads a table: lines starting with `#` are comments; the first other
    /// line is the header, [`COLUMNS`] separated by tabs; every line after
    /// it is a place, its fields in the header's order, an empty field
    /// absent. The places borrow their text from `text`.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the line, for a header or a row that does not read
    /// and for an identifier given twice.
    pub fn read(text: &'static str) -> Result<Table, Error> {
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line))
            .filter(|(_, line)| !line.starts_with('#'));
        let (line, header) = lines.next().ok_or(Error::NoHeader)?;
        if !header.split('\t').eq(COLUMNS) {
            return Err(Error::Header { line });
        }
        let mut places = Vec::new();
        let mut numbers = Vec::new();
        for (line, row) in lines {
            places.push(place(line, row)?);
            numbers.push(line);
        }
        let mut index: Vec<usize> = (0..places.len()).collect();
        index.sort_by_key(|position| places[*position].identifier);
        for pair in index.windows(2) {
            let (first, second) = (pair[0].min(pair[1]), pair[0].max(pair[1]));
            if places[first].identifier == places[second].identifier {
                return Err(Error::Duplicate {
                    line: numbers[second],
                    identifier: quoted(places[second].identifier),
                    first: numbers[first],
                });
            }
        }
        Ok(Table {
            places,
            index,
            english: OnceLock::new(),
        })
    }

    /// The places, in the table's order.
    #[must_use]
    pub fn places(&self) -> &[Place] {
        &self.places
    }

    /// The place of an identifier.
    #[must_use]
    pub fn find(&self, identifier: &str) -> Option<&Place> {
        self.index
            .binary_search_by(|position| self.places[*position].identifier.cmp(identifier))
            .ok()
            .map(|found| &self.places[self.index[found]])
    }
}

/// A row read as a place.
fn place(line: usize, row: &'static str) -> Result<Place, Error> {
    let fields: Vec<&'static str> = row.split('\t').collect();
    let [
        identifier,
        kind,
        name,
        name_context,
        state,
        state_context,
        country,
        country_context,
        country_code,
        zone,
        latitude,
        longitude,
    ] = fields[..]
    else {
        return Err(Error::Fields {
            line,
            found: fields.len(),
        });
    };
    let required = |value: &'static str, column: &'static str| {
        present(value).ok_or(Error::Missing { line, column })
    };
    let identifier = required(identifier, "identifier")?;
    let kind = Kind::of_word(kind).ok_or_else(|| Error::Kind {
        line,
        kind: quoted(kind),
    })?;
    let name = Name {
        english: required(name, "name")?,
        context: present(name_context),
    };
    let state = optional_name(line, state, state_context, "state-context")?;
    let country = optional_name(line, country, country_context, "country-context")?;
    let country_code = present(country_code);
    if country.is_none() && country_code.is_some() {
        return Err(Error::Orphan {
            line,
            column: "country-code",
        });
    }
    let zone = required(zone, "zone")?;
    let coordinates = match (present(latitude), present(longitude)) {
        (None, None) => None,
        (latitude, longitude) => Some(Coordinates {
            latitude: degrees(line, latitude, "latitude", 90.0)?,
            longitude: degrees(line, longitude, "longitude", 180.0)?,
        }),
    };
    Ok(Place {
        identifier,
        kind,
        name,
        state,
        country,
        country_code,
        zone,
        coordinates,
    })
}

/// A field, or `None` where it is empty.
fn present(field: &'static str) -> Option<&'static str> {
    (!field.is_empty()).then_some(field)
}

/// A name and its context, both absent or the name present.
fn optional_name(
    line: usize,
    name: &'static str,
    context: &'static str,
    column: &'static str,
) -> Result<Option<Name>, Error> {
    match (present(name), present(context)) {
        (Some(english), context) => Ok(Some(Name { english, context })),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(Error::Orphan { line, column }),
    }
}

/// A coordinate's degrees, a finite number within `limit` of zero.
fn degrees(
    line: usize,
    field: Option<&'static str>,
    column: &'static str,
    limit: f64,
) -> Result<f64, Error> {
    field
        .and_then(|text| text.parse::<f64>().ok())
        .filter(|value| value.is_finite() && value.abs() <= limit)
        .ok_or_else(|| Error::Coordinate {
            line,
            column,
            value: quoted(field.unwrap_or_default()),
        })
}

/// A field as an error repeats it: its first characters.
fn quoted(field: &str) -> String {
    field.chars().take(QUOTED).collect()
}

#[cfg(test)]
mod tests {
    use super::{COLUMNS, Error, Kind, Name, Table, quoted};

    /// A table of the header and the rows given.
    fn table(rows: &str) -> &'static str {
        Box::leak(format!("# a test\n{}\n{rows}", COLUMNS.join("\t")).into_boxed_str())
    }

    #[test]
    fn a_table_reads_its_places() {
        let read = Table::read(table(
            "DE/Berlin\tcity\tBerlin\t\tBerlin\tState in Germany\tGermany\t\tDE\tEurope/Berlin\t52.5\t13.4\n\
             @UTC\tnamed-zone\tCoordinated Universal Time (UTC)\t\t\t\t\t\t\tUTC\t\t",
        ));
        let places = read.as_ref().map_or_default(Table::places);
        assert_eq!(places.len(), 2);
        assert_eq!(places[0].kind, Kind::City);
        assert_eq!(
            places[0].state,
            Some(Name {
                english: "Berlin",
                context: Some("State in Germany")
            })
        );
        assert_eq!(places[1].kind.word(), "named-zone");
        assert_eq!(places[1].coordinates, None);
        let found = read.as_ref().ok().and_then(|table| table.find("@UTC"));
        assert_eq!(found.map(|place| place.zone), Some("UTC"));
        assert!(
            read.as_ref()
                .ok()
                .and_then(|table| table.find("@AoE"))
                .is_none()
        );
    }

    #[test]
    fn every_fault_names_its_line() {
        let fails = |text: &'static str| Table::read(text).err();
        assert_eq!(fails("# only a comment"), Some(Error::NoHeader));
        assert_eq!(fails("identifier\tkind"), Some(Error::Header { line: 1 }));
        assert_eq!(
            fails(table("DE/Berlin\tcity")),
            Some(Error::Fields { line: 3, found: 2 })
        );
        assert_eq!(
            fails(table("\tcity\tBerlin\t\t\t\t\t\t\tEurope/Berlin\t\t")),
            Some(Error::Missing {
                line: 3,
                column: "identifier"
            })
        );
        assert_eq!(
            fails(table("X\ttown\tBerlin\t\t\t\t\t\t\tEurope/Berlin\t\t")),
            Some(Error::Kind {
                line: 3,
                kind: "town".to_owned()
            })
        );
        assert_eq!(
            fails(table("X\tcity\t\t\t\t\t\t\t\tEurope/Berlin\t\t")),
            Some(Error::Missing {
                line: 3,
                column: "name"
            })
        );
        assert_eq!(
            fails(table("X\tcity\tBerlin\t\t\tState\t\t\t\tEurope/Berlin\t\t")),
            Some(Error::Orphan {
                line: 3,
                column: "state-context"
            })
        );
        assert_eq!(
            fails(table("X\tcity\tBerlin\t\t\t\t\t\tDE\tEurope/Berlin\t\t")),
            Some(Error::Orphan {
                line: 3,
                column: "country-code"
            })
        );
        assert_eq!(
            fails(table("X\tcity\tBerlin\t\t\t\t\t\t\t\t\t")),
            Some(Error::Missing {
                line: 3,
                column: "zone"
            })
        );
        assert_eq!(
            fails(table("X\tcity\tBerlin\t\t\t\t\t\t\tUTC\t91\t0")),
            Some(Error::Coordinate {
                line: 3,
                column: "latitude",
                value: "91".to_owned()
            })
        );
        assert_eq!(
            fails(table("X\tcity\tBerlin\t\t\t\t\t\t\tUTC\t1\t")),
            Some(Error::Coordinate {
                line: 3,
                column: "longitude",
                value: String::new()
            })
        );
        assert_eq!(
            fails(table(
                "X\tcity\tA\t\t\t\t\t\t\tUTC\t\t\nY\tcity\tB\t\t\t\t\t\t\tUTC\t\t\nX\tcity\tC\t\t\t\t\t\t\tUTC\t\t"
            )),
            Some(Error::Duplicate {
                line: 5,
                identifier: "X".to_owned(),
                first: 3
            })
        );
    }

    #[test]
    fn an_error_repeats_a_field_s_first_characters() {
        assert_eq!(quoted(&"x".repeat(100)).len(), 64);
    }

    /// Verifies: R3.6. Technique: partition. Oracle: specification (decision
    /// 0108's counts).
    ///
    /// The table compiled in is libgweather's whole: decision 0108 counts
    /// 4,348 cities and 2 named zones in `Locations.xml`, of which two
    /// cities are given twice and kept once (`tests/oracle.rs`); and it is
    /// read once, every later call answered with the same table.
    #[test]
    fn the_embedded_table_holds_every_place_and_is_read_once() {
        let first = Table::embedded().map(Table::places);
        let of_kind = |kind: Kind| {
            first
                .as_ref()
                .map(|places| places.iter().filter(|place| place.kind == kind).count())
        };
        assert_eq!(
            of_kind(Kind::City),
            Ok(4348 - 2),
            "the two given twice kept once"
        );
        assert_eq!(of_kind(Kind::NamedZone), Ok(2));
        let again = Table::embedded().map(Table::places);
        assert!(
            matches!((first, again), (Ok(first), Ok(again)) if std::ptr::eq(first, again)),
            "the second call answers with the table the first read"
        );
    }
}
