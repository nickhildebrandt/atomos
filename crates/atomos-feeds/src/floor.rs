// SPDX-License-Identifier: Apache-2.0

//! The image's floor of DB-IP's countries (decision 0092): the month of
//! DB-IP's IP to Country Lite a build downloads, pinned by its SHA-256 in
//! the project's lock list, which the image carries as published -- so that
//! a service narrowed to countries is never reached from the whole internet
//! for want of data, at a start, at a reload or before anything is fetched.
//!
//! The build reads it once ([`read`]) and writes from it the sets of
//! countries as it fills them ([`sets()`]): the transaction the loader would
//! write from the floor, which the ruleset includes after its table, so that
//! `nft -f` of the ruleset -- at every start and every reload -- declares
//! each set and fills it from the floor in one transaction. The loader then
//! fills them again from a version believed, or from the floor it reads
//! again where none is.
//!
//! What is known of it is what [`crate::kept`] knows of any version kept:
//! fetched and since the first second of its month in UTC, the moment DB-IP
//! published it -- not the build's, which says nothing of how old the
//! database is, and moves with the archive rather than the file -- and how
//! many ranges it locates. And the image credits whom it carries the lists
//! of ([`credits`]), as their terms ask.

use std::fmt::Write as _;

use crate::countries::{self, Country, Located};
use crate::feed::{Feed, Terms};
use crate::fetch::Unpacking;
use crate::kept::Kept;
use crate::loading::Untabled;
use crate::sets::{self, Filled};

/// The name the build pins the month under in the lock list.
pub const NAME: &str = "dbip-country-lite";

/// Where DB-IP publishes each month, `{month}` its `YYYY-MM` -- an old
/// month's file is taken away within weeks, so the lock list keeps its
/// bytes by their SHA-256 rather than its address.
pub const TEMPLATE: &str = "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz";

/// The most bytes the month may be: 4.3 MiB packed in December 2026
/// (4,507,360 bytes), room for it to grow more than threefold. It is the
/// bound a build's fetch of it is given its time by -- the phase that pins
/// it allows a file this large at the slowest rate the fetcher waits out
/// -- so it is no larger than the file argues for.
pub const MOST: u64 = 16 << 20;

/// Where the image carries the floor: the month as published
/// ([`crate::kept::packed_file`]), what is known of it
/// ([`crate::kept::kept_file`]), [`SETS`] and [`CREDITS`].
pub const DIRECTORY: &str = "/usr/share/atomos-feeds";

/// The file of the image that fills the sets of countries from the floor,
/// [`sets()`], which the ruleset includes.
pub const SETS: &str = "/usr/share/atomos-feeds/countries.nft";

/// The file of the image that credits the lists' publishers.
pub const CREDITS: &str = "/usr/share/atomos-feeds/ATTRIBUTION";

/// Why a month downloaded is no floor.
#[derive(Debug, thiserror::Error)]
pub enum Unusable {
    /// The address it was pinned at names no month.
    #[error("{url:?} names no month, `dbip-country-lite-YYYY-MM.csv.gz`")]
    NoMonth {
        /// The address.
        url: String,
    },
    /// It does not unpack.
    #[error(transparent)]
    Unpacked(#[from] Unpacking),
    /// It is no table of countries the loader would load.
    #[error("its table")]
    Untabled(#[from] Untabled),
    /// It locates nothing.
    #[error("it locates no range of IPv4")]
    Empty,
    /// It locates no range in a country a service is narrowed to: the
    /// service would be reached from nowhere there.
    #[error("it locates no range in {country}, which {set} is narrowed to")]
    Lost {
        /// The set.
        set: String,
        /// The country.
        country: Country,
    },
    /// A set of countries would hold more prefixes than the loader loads a
    /// set with.
    #[error(
        "it locates {prefixes} prefixes in {set}, more than the {most} a set is loaded with",
        most = crate::loading::MOST
    )]
    Wide {
        /// The set.
        set: String,
        /// The prefixes it would hold.
        prefixes: usize,
    },
}

/// The floor as the build reads it: what is known of it, and its table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Floor {
    /// What is known of it, as [`crate::kept`] writes it.
    pub kept: Kept,
    /// Its ranges, read and bounded as the loader reads them.
    pub table: Vec<Located>,
}

/// The month `packed`, pinned at `url`: fetched and since the first second
/// of the month the address names, and the ranges it locates, read and
/// bounded as the loader reads the floor ([`crate::loading`]).
///
/// # Errors
///
/// [`Unusable`]: an address that names no month, a file that does not
/// unpack, or unpacks to no table of countries within its feed's bound, or
/// an empty one.
pub fn read(url: &str, packed: &[u8]) -> Result<Floor, Unusable> {
    let published = month(url).ok_or_else(|| Unusable::NoMonth {
        url: url.to_owned(),
    })?;
    let table = crate::loading::read_table(&crate::fetch::unpacked(packed)?)?;
    if table.is_empty() {
        return Err(Unusable::Empty);
    }
    Ok(Floor {
        kept: Kept {
            fetched: published,
            since: published,
            entries: table.len(),
            tag: None,
            modified: None,
            until: None,
            ends: Vec::new(),
        },
        table,
    })
}

/// The transaction that fills each set of `narrowings` from `table`, the
/// floor's, as the loader fills a set from it ([`countries::of`],
/// [`sets::transaction`]): what [`SETS`] holds.
///
/// # Errors
///
/// [`Unusable::Lost`] where the floor locates nothing in a country a set
/// names -- a version that did so the fetcher refuses too -- and
/// [`Unusable::Wide`] where a set would hold more than
/// [`crate::loading::MOST`] prefixes, which the loader would not load.
pub fn sets(table: &[Located], narrowings: &[Vec<Country>]) -> Result<String, Unusable> {
    let mut filled = Vec::new();
    for countries in narrowings {
        let set = sets::countries(countries);
        if let Some(country) = countries::missing(table, countries) {
            return Err(Unusable::Lost { set, country });
        }
        let networks = countries::of(table, countries);
        if networks.len() > crate::loading::MOST {
            return Err(Unusable::Wide {
                set,
                prefixes: networks.len(),
            });
        }
        filled.push(Filled { set, networks });
    }
    Ok(sets::transaction(
        &[
            "The sets of countries as the image's floor of DB-IP's database fills".to_owned(),
            "them (decision 0092), written by the build: included by the ruleset".to_owned(),
            "after its table, and so loaded in the transaction that declares them,".to_owned(),
            "until atomos-feeds load fills them again.".to_owned(),
        ],
        &filled,
    ))
}

/// The first second of the month `url` names, in seconds since 1970:
/// `...-YYYY-MM.csv.gz`.
fn month(url: &str) -> Option<u64> {
    let stem = url.strip_suffix(".csv.gz")?;
    let (rest, month) = stem.rsplit_once('-')?;
    let (_, year) = rest.rsplit_once('-')?;
    let digits = |text: &str, length: usize| {
        (text.len() == length && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let first = jiff::civil::Date::new(
        i16::try_from(digits(year, 4)?).ok()?,
        i8::try_from(digits(month, 2)?).ok()?,
        1,
    )
    .ok()?;
    // Days counted by jiff's calendar (decision 0107); none before 1970.
    let days = u64::try_from((first - jiff::civil::date(1970, 1, 1)).get_days()).ok()?;
    Some(days * crate::feed::DAY)
}

/// What the image says of whom it carries the lists of, for `feeds`, the
/// month of DB-IP's it carries named where it carries one: each list, its
/// publisher, its terms and where they are published -- the credit DB-IP's
/// licence and Spamhaus's policy ask of a product that uses their lists.
#[must_use]
pub fn credits(feeds: &[Feed], carried: Option<&str>) -> String {
    let mut out = String::from(
        "The lists this machine's firewall and resolver are filled from, and\n\
         whom they are owed to (decisions 0089 and 0092).\n",
    );
    for &feed in feeds {
        let terms = feed.terms();
        out.push('\n');
        out.push_str(match terms {
            Terms::CcBy => "IP Geolocation by DB-IP (https://db-ip.com): IP to Country Lite",
            Terms::Spamhaus => "Spamhaus DROP, (c) The Spamhaus Project (https://www.spamhaus.org)",
            Terms::Cc0 | Terms::NotForProfit | Terms::Organisation => feed.provider(),
        });
        let _ = write!(out, "\n  {terms}\n  {}\n", terms.published());
        if terms == Terms::CcBy
            && let Some(carried) = carried
        {
            let _ = writeln!(
                out,
                "  The image carries the month it was built with, as published:\n  {carried}"
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{Unusable, credits, month, read, sets};
    use crate::countries::{Country, Located};
    use crate::feed::{DAY, Feed};
    use crate::loading::{MOST, Untabled};

    /// `text` packed as DB-IP packs its months.
    fn packed(text: &str) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        encoder.write_all(text.as_bytes()).expect("written");
        encoder.finish().expect("packed")
    }

    /// One range of Australia's and two adjacent ones of France's.
    const TABLE: &str = "1.0.0.0,1.0.0.255,AU\n2.0.0.0,2.0.0.255,FR\n2.0.1.0,2.0.1.255,FR\n";

    /// `code` as a country the tests know to be one.
    fn country(code: &str) -> Country {
        code.parse().expect("a country")
    }

    #[test]
    fn a_month_is_known_from_its_address_and_its_ranges() {
        let floor = read(
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
            &packed(TABLE),
        )
        .expect("a floor");
        // 2026-12-01T00:00:00Z.
        assert_eq!(floor.kept.fetched, 1_796_083_200);
        assert_eq!(floor.kept.since, floor.kept.fetched);
        assert_eq!(
            floor.kept.entries, 2,
            "adjacent ranges of a country are one"
        );
        assert_eq!(floor.kept.tag, None);
        assert_eq!(floor.kept.modified, None);
        assert_eq!(floor.table.len(), 2);
        assert_eq!(floor.table[1].country, country("FR"));
        assert_eq!(floor.table[1].last, Ipv4Addr::new(2, 0, 1, 255));
        assert_eq!(
            month("https://x/dbip-country-lite-2024-02.csv.gz").map(|seconds| seconds / DAY),
            Some(19_754)
        );
        assert_eq!(month("https://x/dbip-country-lite-1970-01.csv.gz"), Some(0));
        assert_eq!(
            month("https://x/dbip-country-lite-2000-03.csv.gz").map(|seconds| seconds / DAY),
            Some(11_017)
        );
        assert_eq!(month("https://x/dbip-country-lite-1969-12.csv.gz"), None);
    }

    /// Verifies: REQ-FIREWALL-116. Technique: partition. Oracle: specification.
    #[test]
    fn a_month_that_cannot_be_a_floor_is_refused_with_its_reason() {
        for url in [
            "https://x/dbip-country-lite-2026-13.csv.gz",
            "https://x/dbip-country-lite-26-12.csv.gz",
            "https://x/dbip-country-lite-2026-1.csv.gz",
            "https://x/dbip-country-lite-2026-1a.csv.gz",
            "https://x/dbip-country-lite-2026-12.csv",
            "https://x/countries.csv.gz",
            "https://x/202612.csv.gz",
        ] {
            assert!(
                matches!(read(url, &packed(TABLE)), Err(Unusable::NoMonth { url: named }) if named == url),
                "{url}"
            );
        }
        let url = "https://x/dbip-country-lite-2026-12.csv.gz";
        assert!(matches!(read(url, b"no gzip"), Err(Unusable::Unpacked(_))));
        let unread = read(url, &packed("1.0.0.0,AU\n")).expect_err("refused");
        assert!(
            matches!(unread, Unusable::Untabled(Untabled::Unread(_))),
            "{unread:?}"
        );
        assert_eq!(
            atomos_error::said(&unread),
            "its table: does not read: line 1, \"1.0.0.0,AU\", is no range of a country: not three \
             fields, `first,last,country`"
        );
        assert!(matches!(read(url, &packed("")), Err(Unusable::Empty)));
        assert_eq!(Unusable::Empty.to_string(), "it locates no range of IPv4");
    }

    /// Verifies: REQ-FIREWALL-115. Technique: partition. Oracle: specification.
    #[test]
    fn the_floor_fills_each_set_of_countries_as_the_loader_would() {
        let table = read("https://x/dbip-country-lite-2026-12.csv.gz", &packed(TABLE))
            .expect("a floor")
            .table;
        let written = sets(
            &table,
            &[vec![country("FR")], vec![country("AU"), country("FR")]],
        )
        .expect("filled");
        // The loader's own transaction, after the build's comment: each set
        // flushed -- the ruleset declared it empty just before -- and given
        // the fewest prefixes that hold its countries.
        let lines: Vec<&str> = written
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            lines,
            [
                "flush set inet atomos countries.fr",
                "add element inet atomos countries.fr { 2.0.0.0/23 }",
                "flush set inet atomos countries.au.fr",
                "add element inet atomos countries.au.fr { 1.0.0.0/24, 2.0.0.0/23 }",
            ]
        );
        assert!(
            written.starts_with(
                "# The sets of countries as the image's floor of DB-IP's database fills\n"
            ),
            "{written}"
        );
        // Never the whole internet: what the ruleset declared before
        // decision 0092's floor was loaded with it.
        assert!(!written.contains("0.0.0.0/0"), "{written}");
        // Nothing narrowed: nothing filled.
        assert_eq!(
            sets(&table, &[])
                .expect("nothing")
                .lines()
                .filter(|line| !line.starts_with('#'))
                .count(),
            0
        );
    }

    /// Verifies: REQ-FIREWALL-116. Technique: partition, boundary.
    /// Oracle: specification (a set of at most 2^18 prefixes).
    #[test]
    fn a_floor_that_loses_a_country_or_floods_a_set_is_no_floor() {
        let table = read("https://x/dbip-country-lite-2026-12.csv.gz", &packed(TABLE))
            .expect("a floor")
            .table;
        // A country it locates nothing in: the service would be reached
        // from nowhere there, as the fetcher refuses a version that lost it.
        let lost = sets(&table, &[vec![country("DE"), country("FR")]]).expect_err("lost");
        assert!(
            matches!(&lost, Unusable::Lost { set, country: named } if set == "countries.de.fr" && *named == country("DE")),
            "{lost:?}"
        );
        assert_eq!(
            lost.to_string(),
            "it locates no range in DE, which countries.de.fr is narrowed to"
        );
        // One more prefix than the loader loads a set with: a range of one
        // address every other address.
        let flooded: Vec<Located> = (0..=u32::try_from(MOST).expect("small"))
            .map(|n| {
                let address = Ipv4Addr::from(0x0100_0000 + 2 * n);
                Located {
                    first: address,
                    last: address,
                    country: country("FR"),
                }
            })
            .collect();
        let wide = sets(&flooded, &[vec![country("FR")]]).expect_err("wide");
        assert!(
            matches!(&wide, Unusable::Wide { set, prefixes } if set == "countries.fr" && *prefixes == MOST + 1),
            "{wide:?}"
        );
        assert_eq!(
            wide.to_string(),
            format!(
                "it locates {} prefixes in countries.fr, more than the {MOST} a set is loaded with",
                MOST + 1
            )
        );
        // At the most, filled.
        assert!(sets(&flooded[..MOST], &[vec![country("FR")]]).is_ok());
    }

    #[test]
    fn the_credits_name_each_list_its_terms_and_the_month_carried() {
        let said = credits(
            &[Feed::Feodo, Feed::Drop, Feed::Countries],
            Some("https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz"),
        );
        assert_eq!(
            said,
            "The lists this machine's firewall and resolver are filled from, and\n\
             whom they are owed to (decisions 0089 and 0092).\n\
             \n\
             abuse.ch Feodo Tracker\n  CC0 1.0, for any use\n  https://abuse.ch/terms-of-use/\n\
             \n\
             Spamhaus DROP, (c) The Spamhaus Project (https://www.spamhaus.org)\n  \
             Spamhaus's DROP Fair Use Policy, free of charge and revocable, credit to The \
             Spamhaus Project\n  https://www.spamhaus.org/blocklists/drop-fair-use-policy/\n\
             \n\
             IP Geolocation by DB-IP (https://db-ip.com): IP to Country Lite\n  CC BY 4.0, for \
             any use, IP Geolocation by DB-IP (https://db-ip.com)\n  \
             https://creativecommons.org/licenses/by/4.0/\n  The image carries the month it \
             was built with, as published:\n  \
             https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz\n"
        );
        // No month carried: none named.
        assert!(!credits(&[Feed::Countries], None).contains("carries"));
    }
}
