// SPDX-License-Identifier: Apache-2.0

//! What the build tells the fetcher and the firewall's loader, in the file
//! it writes beside them: a line `feed <word>` for each feed the machine
//! fetches, those the resolver refuses by in the order it asks them; a line
//! `blocked <word>` for each feed whose list the firewall drops by
//! (decision 0092); a line `countries <code> …` for each set of countries a
//! public service is narrowed to; a line `needed <address> <what>` for each
//! address of the internet's the machine reaches by its address -- a
//! resolver it asks, a server its clock is kept from, the other end of a
//! site link, a backup hub -- with what it is; and a line `passed <name>`
//! for each name it never refuses; and a line `collection <url>` for the
//! project's own TAXII 2.1 collection where it fetches one
//! ([`crate::collection`]). What a feed lists is never dropped where
//! it is a needed address, or one a name never refused resolves to: the
//! fetcher takes it out of a feed of addresses, and the loader out of every
//! set ([`crate::networks::excluding`]).
//! Lines beginning with `#` are the header every file atomos writes
//! carries. The key a keyed feed is fetched with is no setting, nor the
//! collection's credentials: the keyring gives each the unit as its
//! credential, [`CREDENTIAL`] and [`crate::collection::CREDENTIAL`].

use std::fmt::{self, Write as _};
use std::net::IpAddr;

use crate::collection::{self, Collection};
use crate::countries::{Country, NoCountry};
use crate::feed::{self, Feed};
use crate::name::{self, Name};

/// Where the build writes it.
pub const FILE: &str = "/etc/atomos/feeds";

/// The credential abuse.ch's key reaches the fetcher as, in the directory
/// systemd names in `$CREDENTIALS_DIRECTORY`.
pub const CREDENTIAL: &str = "feeds_key";

/// The most addresses a name never refused is kept as resolving to, IPv4
/// and IPv6 together: a pool of time servers answers four, a mirror behind
/// a content delivery network a handful -- 32 is several times what any
/// name a machine needs resolves to. The fetcher keeps the first 32 a name
/// resolves to, and the firewall's
/// loader refuses a file that holds more than 32 for each name never
/// refused ([`resolved_most`]): a fetcher subverted cannot make the loader
/// cut a hole for every address of the internet.
pub const ADDRESSES_PER_NAME: usize = 32;

/// The most bytes a line of the file of addresses resolved is reckoned
/// at: an IPv6 address and what it is, a name of 253 characters among it,
/// with room to spare.
const LONGEST_LINE: u64 = 512;

/// What the settings say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The feeds, in the order their zones are asked.
    pub feeds: Vec<Feed>,
    /// The feeds whose lists the firewall drops by.
    pub blocked: Vec<Feed>,
    /// The sets of countries public services are narrowed to, each in the
    /// order it was written.
    pub countries: Vec<Vec<Country>>,
    /// The addresses the machine reaches by their address, each with what
    /// it is.
    pub needed: Vec<Needed>,
    /// The names it never refuses.
    pub passed: Vec<Name>,
    /// The project's own collection, where it fetches one.
    pub collection: Option<Collection>,
}

/// An address the machine reaches by its address, which no feed's list
/// may drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needed {
    /// The address.
    pub address: IpAddr,
    /// What it is to the machine, a phrase: `a resolver the machine asks
    /// upstream`.
    pub what: String,
}

impl Settings {
    /// Whether a feed of them is fetched with abuse.ch's key.
    #[must_use]
    pub fn keyed(&self) -> bool {
        self.feeds.iter().any(|feed| feed.keyed())
    }
}

impl fmt::Display for Settings {
    /// The file the build writes, without its header.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for feed in &self.feeds {
            writeln!(formatter, "feed {}", feed.word())?;
        }
        for feed in &self.blocked {
            writeln!(formatter, "blocked {}", feed.word())?;
        }
        for countries in &self.countries {
            let codes: Vec<&str> = countries.iter().map(Country::code).collect();
            writeln!(formatter, "countries {}", codes.join(" "))?;
        }
        for needed in &self.needed {
            writeln!(formatter, "needed {} {}", needed.address, needed.what)?;
        }
        for passed in &self.passed {
            writeln!(formatter, "passed {passed}")?;
        }
        if let Some(collection) = &self.collection {
            writeln!(formatter, "collection {}", collection.url())?;
        }
        Ok(())
    }
}

/// Why the settings do not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no setting this file has.
    #[error("line {line} of the feeds' settings, {text:?}, is {why}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What it says.
        text: String,
        /// What about it.
        why: &'static str,
    },
    /// A word that names no feed.
    #[error("line {line} of the feeds' settings")]
    Feed {
        /// Its number, from one.
        line: usize,
        /// Which word.
        #[source]
        source: feed::Unknown,
    },
    /// A code that names no country.
    #[error("line {line} of the feeds' settings")]
    Country {
        /// Its number, from one.
        line: usize,
        /// Which word.
        #[source]
        source: NoCountry,
    },
    /// A name that no feed could list.
    #[error("line {line} of the feeds' settings")]
    Name {
        /// Its number, from one.
        line: usize,
        /// Why.
        #[source]
        source: name::Error,
    },
    /// A URL that is no collection's.
    #[error("line {line} of the feeds' settings")]
    Collection {
        /// Its number, from one.
        line: usize,
        /// Why.
        #[source]
        source: collection::Error,
    },
    /// The collection fetched with no URL, or a URL with no collection
    /// fetched.
    #[error(
        "the feeds' settings fetch the collection only with its URL, and name its URL only to fetch it"
    )]
    Unlocated,
    /// No feed at all.
    #[error("the feeds' settings name no feed")]
    Empty,
    /// A feed the firewall is to drop or narrow by that is not fetched, or
    /// whose list holds no networks.
    #[error(
        "the feeds' settings load the firewall with {feed}, which they do not fetch as networks"
    )]
    Unfetched {
        /// The feed's word.
        feed: &'static str,
    },
}

/// The words a line may begin with, as a refusal names them.
const SETTINGS: &str =
    "no setting: `feed`, `blocked`, `countries`, `needed`, `passed` or `collection`, and its value";

/// The countries a `countries` line at `line` says, `value`, in order;
/// None where one is said twice.
fn countries_in(value: &str, line: usize) -> Result<Option<Vec<Country>>, Error> {
    let mut countries: Vec<Country> = value
        .split(' ')
        .map(|code| {
            code.parse()
                .map_err(|source| Error::Country { line, source })
        })
        .collect::<Result<_, _>>()?;
    let written = countries.len();
    countries.sort_unstable();
    countries.dedup();
    Ok((countries.len() == written).then_some(countries))
}

/// The settings `text` says.
///
/// # Errors
///
/// [`Error`] for a line that is no setting, a feed, an address or a name
/// said twice, or no feed.
pub fn read(text: &str) -> Result<Settings, Error> {
    let mut settings = Settings {
        feeds: Vec::new(),
        blocked: Vec::new(),
        countries: Vec::new(),
        needed: Vec::new(),
        passed: Vec::new(),
        collection: None,
    };
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why| Error::Line {
            line: index + 1,
            text: line.to_owned(),
            why,
        };
        let (setting, value) = line.split_once(' ').ok_or_else(|| refused(SETTINGS))?;
        let feed = |value: &str| {
            value.parse::<Feed>().map_err(|source| Error::Feed {
                line: index + 1,
                source,
            })
        };
        let twice = match setting {
            "feed" => {
                let feed = feed(value)?;
                let twice = settings.feeds.contains(&feed);
                settings.feeds.push(feed);
                twice
            }
            "blocked" => {
                let feed = feed(value)?;
                let twice = settings.blocked.contains(&feed);
                settings.blocked.push(feed);
                twice
            }
            "countries" => {
                let countries = countries_in(value, index + 1)?
                    .ok_or_else(|| refused("a country said twice"))?;
                let twice = settings.countries.contains(&countries);
                settings.countries.push(countries);
                twice
            }
            "needed" => {
                let needed = needed_in(value).ok_or_else(|| refused(NEEDED))?;
                let twice = settings
                    .needed
                    .iter()
                    .any(|known| known.address == needed.address);
                settings.needed.push(needed);
                twice
            }
            "passed" => {
                let passed = name::read(value).map_err(|source| Error::Name {
                    line: index + 1,
                    source,
                })?;
                let twice = settings.passed.contains(&passed);
                settings.passed.push(passed);
                twice
            }
            "collection" => {
                let read = collection::read(value).map_err(|source| Error::Collection {
                    line: index + 1,
                    source,
                })?;
                settings.collection.replace(read).is_some()
            }
            _ => return Err(refused(SETTINGS)),
        };
        if twice {
            return Err(refused("said before"));
        }
    }
    if settings.feeds.is_empty() {
        return Err(Error::Empty);
    }
    if let Some(feed) = settings
        .blocked
        .iter()
        .find(|feed| !feed.dropped() || !settings.feeds.contains(feed))
    {
        return Err(Error::Unfetched { feed: feed.word() });
    }
    if settings.collection.is_some() != settings.feeds.contains(&Feed::Collection) {
        return Err(Error::Unlocated);
    }
    if !settings.countries.is_empty() && !settings.feeds.contains(&Feed::Countries) {
        return Err(Error::Unfetched {
            feed: Feed::Countries.word(),
        });
    }
    Ok(settings)
}

/// What a `needed` line holds where it is not an address and a phrase.
const NEEDED: &str = "no address, then what it is";

/// An address, a space and what it is, printable: a `needed` line's value.
fn needed_in(value: &str) -> Option<Needed> {
    let (address, what) = value.split_once(' ')?;
    let address = address.parse().ok()?;
    (!what.is_empty() && what.bytes().all(|byte| (b' '..=b'~').contains(&byte))).then(|| Needed {
        address,
        what: what.to_owned(),
    })
}

/// The most `needed` lines, and the most bytes, the file of what `names`
/// names never refused resolve to may hold ([`ADDRESSES_PER_NAME`]), its
/// header's two lines beside them.
#[must_use]
pub fn resolved_most(names: usize) -> (usize, u64) {
    let lines = ADDRESSES_PER_NAME.saturating_mul(names);
    let bytes = u64::try_from(lines)
        .unwrap_or(u64::MAX)
        .saturating_add(2)
        .saturating_mul(LONGEST_LINE);
    (lines, bytes)
}

/// The addresses the file the fetcher keeps of what the names never refused
/// resolve to says, [`crate::kept::RESOLVED`]: `needed` lines alone, as the
/// settings write them, at most `most` of them, and the header's comments.
///
/// # Errors
///
/// [`Error::Line`] at the first other line, or the first past `most`.
pub fn needed(text: &str, most: usize) -> Result<Vec<Needed>, Error> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why| Error::Line {
            line: index + 1,
            text: line.chars().take(80).collect(),
            why,
        };
        if out.len() == most {
            return Err(refused(
                "more addresses than the names never refused may resolve to",
            ));
        }
        let value = line
            .strip_prefix("needed ")
            .ok_or_else(|| refused(NEEDED))?;
        out.push(needed_in(value).ok_or_else(|| refused(NEEDED))?);
    }
    Ok(out)
}

/// `needed` as [`needed`] reads it back, after `about`'s lines as comments.
#[must_use]
pub fn written_needed(about: &[String], needed: &[Needed]) -> String {
    let mut out = String::new();
    for line in about {
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
    for one in needed {
        let _ = writeln!(out, "needed {} {}", one.address, one.what);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Error, Needed, Settings, needed, read, resolved_most, written_needed};
    use crate::feed::Feed;

    #[test]
    fn the_settings_the_build_writes_read_back() {
        let settings = Settings {
            feeds: vec![Feed::Feodo, Feed::Urlhaus, Feed::Drop, Feed::Countries],
            blocked: vec![Feed::Feodo, Feed::Drop],
            countries: vec![vec![
                "AT".parse().expect("a country"),
                "DE".parse().expect("a country"),
            ]],
            needed: vec![Needed {
                address: "9.9.9.9".parse().expect("an address"),
                what: "a resolver the machine asks upstream".to_owned(),
            }],
            passed: vec![crate::name::read("deb.debian.org").expect("a name")],
            collection: None,
        };
        assert_eq!(
            settings.to_string(),
            "feed feodo\nfeed urlhaus\nfeed drop\nfeed countries\nblocked feodo\nblocked \
             drop\ncountries AT DE\nneeded 9.9.9.9 a resolver the machine asks upstream\npassed \
             deb.debian.org\n"
        );
        // A set's countries are in order, whatever order they were written.
        assert_eq!(
            read("feed countries\ncountries DE AT\n").map(|read| read.countries),
            Ok(settings.countries.clone())
        );
        assert_eq!(
            read(&format!("# Written by atomos.\n\n{settings}")),
            Ok(settings.clone())
        );
        assert!(settings.keyed());
        assert!(
            !Settings {
                feeds: vec![Feed::Feodo],
                blocked: Vec::new(),
                countries: Vec::new(),
                needed: Vec::new(),
                passed: Vec::new(),
                collection: None,
            }
            .keyed()
        );
    }

    #[test]
    fn the_collection_is_fetched_with_its_url_and_read_back() {
        let url = "https://cti.example/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
        let text = format!("feed collection\nblocked collection\ncollection {url}\n");
        let settings = read(&text).expect("settings");
        assert_eq!(
            settings
                .collection
                .as_ref()
                .map(crate::collection::Collection::url),
            Some(url)
        );
        assert_eq!(settings.to_string(), text);
        assert_eq!(read("feed collection\n"), Err(Error::Unlocated));
        assert_eq!(
            read(&format!("feed feodo\ncollection {url}\n")),
            Err(Error::Unlocated)
        );
        assert!(
            read(&format!("{text}collection {url}\n"))
                .expect_err("refused")
                .to_string()
                .contains("said before")
        );
        let error = read("feed collection\ncollection http://cti.example/\n").expect_err("refused");
        assert_eq!(error.to_string(), "line 2 of the feeds' settings");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some(crate::collection::Error::Scheme.to_string())
        );
        assert!(Error::Unlocated.to_string().contains("only with its URL"));
    }

    /// Verifies: REQ-FIREWALL-105. Technique: boundary, partition.
    /// Oracle: specification (at most 32 addresses for each name never refused).
    #[test]
    fn the_addresses_names_resolve_to_read_back_as_written() {
        let resolved = vec![
            Needed {
                address: "45.33.32.156".parse().expect("an address"),
                what: "an address of deb.debian.org".to_owned(),
            },
            Needed {
                address: "2001:db8::1".parse().expect("an address"),
                what: "an address of time.example".to_owned(),
            },
        ];
        let text = written_needed(&["Written by atomos-feeds.".to_owned()], &resolved);
        assert_eq!(
            text,
            "# Written by atomos-feeds.\nneeded 45.33.32.156 an address of deb.debian.org\n\
             needed 2001:db8::1 an address of time.example\n"
        );
        assert_eq!(needed(&format!("\n{text}"), 2), Ok(resolved));
        // One more than the names may resolve to refuses the file, at the
        // line past the most.
        assert_eq!(
            needed(&text, 1),
            Err(Error::Line {
                line: 3,
                text: "needed 2001:db8::1 an address of time.example".to_owned(),
                why: "more addresses than the names never refused may resolve to"
            })
        );
        assert_eq!(resolved_most(3), (96, 98 * 512));
        assert_eq!(resolved_most(usize::MAX).1, u64::MAX);
        for (text, line) in [
            ("feed feodo\n", 1),
            ("# x\nneeded 1.1.1.1\n", 2),
            ("needed x a resolver\n", 1),
        ] {
            assert_eq!(
                needed(text, 1),
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    why: "no address, then what it is"
                }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_line_that_is_no_setting_is_refused_where_it_is() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("feed feodo\ncolour blue\n"),
            "line 2 of the feeds' settings, \"colour blue\", is no setting: `feed`, \
             `blocked`, `countries`, `needed`, `passed` or `collection`, and its value"
        );
        assert!(refused("feed drop\nblocked drop\nblocked drop\n").contains("said before"));
        assert!(refused("feed countries\ncountries DE\ncountries DE\n").contains("said before"));
        assert!(refused("feed countries\ncountries DE AT DE\n").contains("a country said twice"));
        assert_eq!(
            refused("feed feodo\nblocked drop\n"),
            "the feeds' settings load the firewall with drop, which they do not fetch as \
             networks"
        );
        assert!(refused("feed urlhaus\nblocked urlhaus\n").contains("with urlhaus"));
        assert!(refused("feed feodo\ncountries DE\n").contains("with countries"));
        assert!(refused("feed\n").contains("no setting"));
        assert!(refused("feed feodo\nfeed feodo\n").contains("said before"));
        assert!(
            refused("feed feodo\nneeded 1.1.1.1 a resolver\nneeded 1.1.1.1 a clock\n")
                .contains("said before")
        );
        assert!(
            refused("feed feodo\npassed a.example\npassed A.example\n").contains("said before")
        );
        for text in [
            "feed feodo\nneeded one a resolver\n",
            "feed feodo\nneeded 1.1.1.1\n",
            "feed feodo\nneeded 1.1.1.1 \n",
            "feed feodo\nneeded 1.1.1.1 caf\u{e9}\n",
        ] {
            assert!(
                refused(text).contains("no address, then what it is"),
                "{text:?}"
            );
        }
        assert_eq!(read("# nothing\n"), Err(Error::Empty));
        assert_eq!(read("needed 1.1.1.1 a resolver\n"), Err(Error::Empty));
        for (text, cause) in [
            ("feed adblock\n", "adblock"),
            ("feed feodo\npassed com\n", "com"),
            ("feed countries\ncountries DE de\n", "de"),
            ("feed feodo\nblocked adblock\n", "adblock"),
        ] {
            let error = read(text).expect_err("refused");
            assert!(
                error.to_string().starts_with("line "),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                std::error::Error::source(&error)
                    .is_some_and(|source| source.to_string().contains(cause)),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
