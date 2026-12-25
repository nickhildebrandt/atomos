// SPDX-License-Identifier: Apache-2.0

//! Which country an address of the internet's is in, as DB-IP's IP to
//! Country Lite database says it (CC BY 4.0): the one database atomos
//! fetches that refuses nothing by itself, and narrows what a public
//! service is reached from to the countries its configuration names.
//!
//! [`read`] reads the database as DB-IP publishes it, unpacked -- a range a
//! line, `first,last,country`, its IPv4 ranges first and its IPv6 ranges
//! after them, in order -- and the table the fetcher keeps of it, which it
//! writes in the same form, IPv4 alone ([`written`]): IPv6 is off as a
//! stack on every atomos machine. A range out of order, one that overlaps
//! the one before, a country that is no two capital letters, or a range of
//! a country wider than [`WIDEST`] refuses the version: a database cut or
//! garbled on its way is not guessed at.

use std::fmt::{self, Write as _};
use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::networks::{self, Network};

/// A country, by its ISO 3166-1 alpha-2 code, in capitals -- `ZZ` where
/// DB-IP knows none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Country([u8; 2]);

/// Where DB-IP knows no country: `ZZ`, a code ISO 3166 assigns to no
/// country, which no service is narrowed to.
const UNKNOWN: Country = Country(*b"ZZ");

/// The most addresses one range of a country may hold, its neighbours of
/// the same country joined to it: 2^26, four `/8`s. The widest of DB-IP's
/// database of December 2026, 28.0.0.0 to 30.255.255.255 in the United
/// States, holds three -- the Department of Defense's adjacent `/8`s, a
/// `/7` and a `/8` -- and no other holds more than two; a range wider is no
/// country's, and a version that locates one is garbled or poisoned. A
/// range where DB-IP knows no country (`ZZ`) may be any width -- its last
/// is 224.0.0.0/3, multicast and reserved -- as no set holds it.
pub const WIDEST: u64 = 1 << 26;

impl Country {
    /// Its code, `DE`.
    #[must_use]
    pub fn code(&self) -> &str {
        // Two ASCII capitals, as `from_str` made it.
        std::str::from_utf8(&self.0).unwrap_or("ZZ")
    }
}

impl fmt::Display for Country {
    /// Its code.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

/// A word that is no country's code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{word:?} is no country: two capital letters, as ISO 3166 writes them")]
pub struct NoCountry {
    /// The word, cut to 20 characters.
    pub word: String,
}

impl FromStr for Country {
    type Err = NoCountry;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        match word.as_bytes() {
            [first, second] if first.is_ascii_uppercase() && second.is_ascii_uppercase() => {
                Ok(Self([*first, *second]))
            }
            _ => Err(NoCountry {
                word: word.chars().take(20).collect(),
            }),
        }
    }
}

/// A range of the internet's IPv4 addresses, and the country it is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Located {
    /// Its first address.
    pub first: Ipv4Addr,
    /// Its last address.
    pub last: Ipv4Addr,
    /// Its country.
    pub country: Country,
}

/// Why a version is no database of countries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}, {text:?}, is no range of a country: {why}")]
pub struct Error {
    /// Its number, from one.
    pub line: usize,
    /// What it says, cut to 80 characters.
    pub text: String,
    /// What about it.
    pub why: &'static str,
}

/// The IPv4 ranges `text` locates, in order, a range that follows one of
/// its country's directly made one with it; its IPv6 lines read past, and
/// `#` before a comment line.
///
/// # Errors
///
/// [`Error`] at the first line that is not `first,last,country`, whose
/// range ends before it begins, begins at or before the end of the one
/// before, names no country, or makes a range of a country wider than
/// [`WIDEST`].
pub fn read(text: &str) -> Result<Vec<Located>, Error> {
    let mut table: Vec<Located> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why| Error {
            line: index + 1,
            text: line.chars().take(80).collect(),
            why,
        };
        let mut fields = line.split(',');
        let (Some(first), Some(last), Some(country), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(refused("not three fields, `first,last,country`"));
        };
        if first.contains(':') && last.contains(':') {
            // IPv6, which no atomos machine speaks.
            country
                .parse::<Country>()
                .map_err(|_| refused("no country"))?;
            continue;
        }
        let (Ok(first), Ok(last)) = (first.parse::<Ipv4Addr>(), last.parse::<Ipv4Addr>()) else {
            return Err(refused("not two IPv4 addresses"));
        };
        let country: Country = country.parse().map_err(|_| refused("no country"))?;
        if first > last {
            return Err(refused("it ends before it begins"));
        }
        let made = match table.last_mut() {
            Some(before) if first <= before.last => {
                return Err(refused("it begins before the range before it ends"));
            }
            Some(before)
                if before.country == country
                    && u32::from(before.last).checked_add(1) == Some(u32::from(first)) =>
            {
                before.last = last;
                *before
            }
            _ => {
                let located = Located {
                    first,
                    last,
                    country,
                };
                table.push(located);
                located
            }
        };
        let width = u64::from(u32::from(made.last)) - u64::from(u32::from(made.first)) + 1;
        if made.country != UNKNOWN && width > WIDEST {
            return Err(refused(
                "it makes a range of a country wider than four /8s, which none is",
            ));
        }
    }
    Ok(table)
}

/// `table` written as [`read`] reads it, after `about`'s lines as comments.
#[must_use]
pub fn written(about: &[String], table: &[Located]) -> String {
    let mut out = String::new();
    for line in about {
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
    for located in table {
        let _ = writeln!(
            out,
            "{},{},{}",
            located.first, located.last, located.country
        );
    }
    out
}

/// The networks `table` locates in one of `countries`: the fewest prefixes
/// that hold exactly their addresses.
#[must_use]
pub fn of(table: &[Located], countries: &[Country]) -> Vec<Network> {
    networks::cover(
        table
            .iter()
            .filter(|located| countries.contains(&located.country))
            .map(|located| (located.first, located.last)),
    )
}

/// The first of `countries` that `table` locates no range in: what a
/// version that lost a country looks like.
#[must_use]
pub fn missing(table: &[Located], countries: &[Country]) -> Option<Country> {
    countries
        .iter()
        .copied()
        .find(|country| !table.iter().any(|located| located.country == *country))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::{any, proptest};

    use super::{Country, Error, Located, NoCountry, missing, of, read, written};

    /// `code` as a country the tests know to be one.
    fn country(code: &str) -> Country {
        code.parse().expect("a country")
    }

    /// DB-IP's database as published, cut to a few lines of each kind.
    const PUBLISHED: &str = "0.0.0.0,0.255.255.255,ZZ\n\
                             1.0.0.0,1.0.0.255,AU\n\
                             1.0.1.0,1.0.3.255,CN\n\
                             2.16.0.0,2.16.0.255,DE\n\
                             2.16.1.0,2.16.1.255,DE\n\
                             2.16.2.0,2.16.2.255,AT\n\
                             2.16.4.0,2.16.4.255,DE\n\
                             2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n";

    #[test]
    fn the_database_s_ranges_of_ipv4_are_read_in_order_one_of_a_country_merged() {
        let table = read(PUBLISHED).expect("a database");
        let said: Vec<String> = table
            .iter()
            .map(|located| format!("{}-{} {}", located.first, located.last, located.country))
            .collect();
        assert_eq!(
            said,
            [
                "0.0.0.0-0.255.255.255 ZZ",
                "1.0.0.0-1.0.0.255 AU",
                "1.0.1.0-1.0.3.255 CN",
                "2.16.0.0-2.16.1.255 DE",
                "2.16.2.0-2.16.2.255 AT",
                "2.16.4.0-2.16.4.255 DE",
            ]
        );
        let kept = written(&["DB-IP.".to_owned()], &table);
        assert!(
            kept.starts_with("# DB-IP.\n0.0.0.0,0.255.255.255,ZZ\n"),
            "{kept}"
        );
        assert_eq!(read(&kept), Ok(table));
    }

    /// Verifies: REQ-FIREWALL-118. Technique: partition. Oracle: specification.
    #[test]
    fn a_country_s_networks_are_the_fewest_prefixes_of_its_ranges() {
        let table = read(PUBLISHED).expect("a database");
        let said = |countries: &[&str]| -> Vec<String> {
            let countries: Vec<Country> = countries.iter().map(|code| country(code)).collect();
            of(&table, &countries)
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(said(&["DE"]), ["2.16.0.0/23", "2.16.4.0/24"]);
        assert_eq!(
            said(&["DE", "AT"]),
            ["2.16.0.0/23", "2.16.2.0/24", "2.16.4.0/24"]
        );
        assert_eq!(said(&["JP"]), Vec::<String>::new());
        assert_eq!(
            missing(&table, &[country("DE"), country("JP")]),
            Some(country("JP"))
        );
        assert_eq!(missing(&table, &[country("AT")]), None);
    }

    #[test]
    fn a_line_out_of_its_place_or_form_refuses_the_version() {
        let refused = |text: &str| read(text).expect_err("refused").why;
        assert_eq!(
            refused("1.0.0.0,1.0.0.255"),
            "not three fields, `first,last,country`"
        );
        assert_eq!(
            refused("1.0.0.0,1.0.0.255,AU,x"),
            "not three fields, `first,last,country`"
        );
        assert_eq!(refused("1.0.0.0,1.0.0.x,AU"), "not two IPv4 addresses");
        assert_eq!(refused("1.0.0.0,::1,AU"), "not two IPv4 addresses");
        assert_eq!(refused("1.0.0.0,1.0.0.255,au"), "no country");
        assert_eq!(refused("::,::1,Japan"), "no country");
        assert_eq!(refused("1.0.0.9,1.0.0.1,AU"), "it ends before it begins");
        assert_eq!(
            refused("1.0.0.0,1.0.0.255,AU\n1.0.0.255,1.0.1.0,AU"),
            "it begins before the range before it ends"
        );
        assert_eq!(
            read("1.0.0.0,1.0.0.255,AU\n\n# c\nx").expect_err("refused"),
            Error {
                line: 4,
                text: "x".to_owned(),
                why: "not three fields, `first,last,country`",
            }
        );
        assert!(
            read("x")
                .expect_err("refused")
                .to_string()
                .starts_with("line 1, \"x\", is no range of a country")
        );
    }

    /// Verifies: REQ-FIREWALL-118. Technique: boundary, partition.
    /// Oracle: specification (the widest range of 2^26 addresses, `ZZ` exempt).
    #[test]
    fn a_range_of_a_country_wider_than_four_slash_eights_refuses_the_version() {
        // DB-IP's widest of a country, the Department of Defense's three
        // /8s, and its reserved space beyond the unicast, are read.
        let table = read(
            "28.0.0.0,30.255.255.255,US\n\
             224.0.0.0,255.255.255.255,ZZ\n",
        )
        .expect("a database");
        assert_eq!(table.len(), 2);
        // Four /8s are the most; a fifth makes it no country's.
        assert!(read("16.0.0.0,19.255.255.255,US\n").is_ok());
        assert_eq!(
            read("16.0.0.0,20.0.0.0,US\n").expect_err("refused"),
            Error {
                line: 1,
                text: "16.0.0.0,20.0.0.0,US".to_owned(),
                why: "it makes a range of a country wider than four /8s, which none is",
            }
        );
        // Neighbours of one country, each narrow, are joined and measured
        // together: the line that makes it too wide is named.
        assert_eq!(
            read(
                "1.0.0.0,1.255.255.255,DE\n\
                 2.0.0.0,4.255.255.255,DE\n\
                 5.0.0.0,5.0.0.0,DE\n"
            )
            .expect_err("refused")
            .line,
            3
        );
        // The whole internet in one country, as a poisoned table writes it.
        assert!(read("1.0.0.0,223.255.255.255,DE\n").is_err());
        assert!(read("0.0.0.0,255.255.255.255,ZZ\n").is_ok());
        assert_eq!(super::WIDEST, 4 << 24);
    }

    #[test]
    fn a_country_is_two_capitals() {
        assert_eq!(country("DE").to_string(), "DE");
        assert_eq!(country("ZZ").code(), "ZZ");
        for word in ["", "D", "De", "DEU", "1E", "\u{c4}\u{d6}"] {
            assert_eq!(
                word.parse::<Country>(),
                Err(NoCountry {
                    word: word.to_owned()
                }),
                "{word}"
            );
        }
        assert_eq!(
            NoCountry {
                word: "de".to_owned()
            }
            .to_string(),
            "\"de\" is no country: two capital letters, as ISO 3166 writes them"
        );
        let located = Located {
            first: Ipv4Addr::new(1, 0, 0, 0),
            last: Ipv4Addr::new(1, 0, 0, 0),
            country: country("AU"),
        };
        assert_eq!(read(&written(&[], &[located])), Ok(vec![located]));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_ends_the_reader(text in any::<String>()) {
            if let Ok(table) = read(&text) {
                assert!(table.windows(2).all(|pair| pair[0].last < pair[1].first));
                assert_eq!(read(&written(&[], &table)), Ok(table));
            }
        }
    }
}
