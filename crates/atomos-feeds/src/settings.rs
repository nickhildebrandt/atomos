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
//! Each a line of [`atomos_setting_lines`]' form (decision 0367): a line
//! beginning with `#` is the header every file atomos writes carries. The
//! key a keyed feed is fetched with is no setting, nor the
//! collection's credentials: the keyring gives each the unit as its
//! credential, [`CREDENTIAL`] and [`crate::collection::CREDENTIAL`].

use std::net::IpAddr;

use atomos_setting_lines::{Setting, Writer};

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

atomos_error::error! {
    /// What the writers refuse: settings [`read`] or [`needed`] would refuse,
    /// or read as other settings.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// A value or a comment no line holds.
        #[error(transparent)]
        Line(#[from] atomos_setting_lines::Unwritable),
        /// Settings the fetcher would refuse as it reads them.
        #[error("the feeds' settings would be refused as they are read")]
        Refused(#[source] Error),
        /// A set of countries out of the order the fetcher reads it in.
        #[error("a set of countries is written in the order of their codes")]
        Unordered,
    }
}

impl Settings {
    /// The file the build writes, without its header, which [`read`] reads
    /// back as these settings: written by the one writer of the form and
    /// held to the fetcher's own reader, so that nothing it refuses or
    /// reads otherwise is written.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Line`] for a value no line holds,
    /// [`Unwritable::Refused`] for settings the fetcher refuses -- a value
    /// said twice, a needed address's phrase that is not printable ASCII,
    /// no feed, a feed loaded but not fetched, the collection without its
    /// URL -- and [`Unwritable::Unordered`] for a set of countries out of
    /// the order it reads them in.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = Writer::default();
        for feed in &self.feeds {
            writer.setting("feed", feed.word())?;
        }
        for feed in &self.blocked {
            writer.setting("blocked", feed.word())?;
        }
        for countries in &self.countries {
            let codes: Vec<&str> = countries.iter().map(Country::code).collect();
            writer.setting("countries", &codes.join(" "))?;
        }
        for needed in &self.needed {
            writer.setting("needed", &needed.value())?;
        }
        for passed in &self.passed {
            writer.setting("passed", &passed.to_string())?;
        }
        if let Some(collection) = &self.collection {
            writer.setting("collection", collection.url())?;
        }
        let text = writer.finish();
        if read(text.as_bytes()).map_err(Unwritable::Refused)? != *self {
            return Err(Unwritable::Unordered);
        }
        Ok(text)
    }
}

impl Needed {
    /// The value of its line: the address, a space and what it is.
    fn value(&self) -> String {
        format!("{} {}", self.address, self.what)
    }
}

atomos_error::error! {
    /// Why the settings do not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A file that is no file of settings, or a line of a setting it does
        /// not have.
        #[error(transparent)]
        Lines(#[from] atomos_setting_lines::Error),
        /// A setting whose value is not one of its own.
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
}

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

/// The settings `input` says.
///
/// # Errors
///
/// [`Error`] for a file that is no file of settings, a value that is none
/// of its setting's, a feed, a set of countries, an address or a name said
/// twice, or no feed.
pub fn read(input: &[u8]) -> Result<Settings, Error> {
    let mut lines = atomos_setting_lines::read(input)?;
    let feed = |setting: &Setting<'_>| {
        setting.value.parse::<Feed>().map_err(|source| Error::Feed {
            line: setting.line,
            source,
        })
    };
    let mut settings = Settings {
        feeds: Vec::new(),
        blocked: Vec::new(),
        countries: Vec::new(),
        needed: Vec::new(),
        passed: Vec::new(),
        collection: None,
    };
    for setting in lines.each("feed") {
        let read = feed(&setting)?;
        once(&settings.feeds, &read, &setting)?;
        settings.feeds.push(read);
    }
    for setting in lines.each("blocked") {
        let read = feed(&setting)?;
        once(&settings.blocked, &read, &setting)?;
        settings.blocked.push(read);
    }
    for setting in lines.each("countries") {
        let read = countries_in(setting.value, setting.line)?
            .ok_or_else(|| refused(&setting, "a country said twice"))?;
        once(&settings.countries, &read, &setting)?;
        settings.countries.push(read);
    }
    for setting in lines.each("needed") {
        let read = needed_in(setting.value).ok_or_else(|| refused(&setting, NEEDED))?;
        if settings
            .needed
            .iter()
            .any(|known| known.address == read.address)
        {
            return Err(refused(&setting, SAID_BEFORE));
        }
        settings.needed.push(read);
    }
    for setting in lines.each("passed") {
        let read = name::read(setting.value).map_err(|source| Error::Name {
            line: setting.line,
            source,
        })?;
        once(&settings.passed, &read, &setting)?;
        settings.passed.push(read);
    }
    if let Some(setting) = lines.optional("collection")? {
        let read = collection::read(setting.value).map_err(|source| Error::Collection {
            line: setting.line,
            source,
        })?;
        settings.collection = Some(read);
    }
    lines.end()?;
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

/// What a value said again is refused as.
const SAID_BEFORE: &str = "said before";

/// The refusal of `setting`'s line, `why`: the line said up to its 80th
/// character, as long as a person reads it in the journal.
fn refused(setting: &Setting<'_>, why: &'static str) -> Error {
    Error::Line {
        line: setting.line,
        text: format!("{} {}", setting.name, setting.value)
            .chars()
            .take(80)
            .collect(),
        why,
    }
}

/// `read` of `setting`, refused where `known` holds it already: a feed,
/// a set of countries or a name is said once.
fn once<T: PartialEq>(known: &[T], read: &T, setting: &Setting<'_>) -> Result<(), Error> {
    if known.contains(read) {
        return Err(refused(setting, SAID_BEFORE));
    }
    Ok(())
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
/// [`Error::Lines`] for a file that is no file of settings or a line that
/// is no `needed`; [`Error::Line`] at the first line past `most`, or the
/// first that is no address and what it is.
pub fn needed(input: &[u8], most: usize) -> Result<Vec<Needed>, Error> {
    let mut lines = atomos_setting_lines::read(input)?;
    let said = lines.each("needed");
    lines.end()?;
    if let Some(past) = said.get(most) {
        return Err(refused(
            past,
            "more addresses than the names never refused may resolve to",
        ));
    }
    said.iter()
        .map(|setting| needed_in(setting.value).ok_or_else(|| refused(setting, NEEDED)))
        .collect()
}

/// `needed` as [`needed`] reads it back, after `about`'s lines as comments:
/// held to that reader, so that nothing it refuses is written.
///
/// # Errors
///
/// [`Unwritable::Line`] for a comment or a phrase no line holds,
/// [`Unwritable::Refused`] for a phrase the loader refuses, one that is
/// not printable ASCII.
pub fn written_needed(about: &[String], needed: &[Needed]) -> Result<String, Unwritable> {
    let mut writer = Writer::default();
    for line in about {
        writer.comment(line)?;
    }
    for one in needed {
        writer.setting("needed", &one.value())?;
    }
    let text = writer.finish();
    self::needed(text.as_bytes(), needed.len()).map_err(Unwritable::Refused)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::{Error, Needed, Settings, Unwritable, needed, read, resolved_most, written_needed};
    use crate::countries::Country;
    use crate::feed::Feed;

    fn read_text(text: &str) -> Result<Settings, Error> {
        read(text.as_bytes())
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- the settings the build writes, every kind of line
    /// among them, are the file the fetcher reads back as the same
    /// settings, a set of countries in order whatever order it was written
    /// in.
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
        let written = settings.written().expect("written");
        assert_eq!(
            written,
            "feed feodo\nfeed urlhaus\nfeed drop\nfeed countries\nblocked feodo\nblocked \
             drop\ncountries AT DE\nneeded 9.9.9.9 a resolver the machine asks upstream\npassed \
             deb.debian.org\n"
        );
        // A set's countries are in order, whatever order they were written.
        assert_eq!(
            read_text("feed countries\ncountries DE AT\n").map(|read| read.countries),
            Ok(settings.countries.clone())
        );
        assert_eq!(
            read_text(&format!("# Written by atomos.\n\n{written}")),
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
        let mut unwritable = settings;
        unwritable.needed[0].what = "a resolver\n".to_owned();
        assert!(matches!(unwritable.written(), Err(Unwritable::Line(_))));
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- settings the fetcher refuses as it reads them -- a
    /// needed address's phrase that is not printable ASCII, a feed said
    /// twice, no feed -- are refused by the writer with the fetcher's own
    /// refusal, and a set of countries out of the order the fetcher reads
    /// it in is refused too.
    #[test]
    fn the_writer_refuses_what_the_fetcher_refuses_or_reads_otherwise() {
        let settings = |feeds: Vec<Feed>| Settings {
            feeds,
            blocked: Vec::new(),
            countries: Vec::new(),
            needed: Vec::new(),
            passed: Vec::new(),
            collection: None,
        };
        let mut phrase = settings(vec![Feed::Feodo]);
        phrase.needed.push(Needed {
            address: "9.9.9.9".parse().expect("an address"),
            what: "a r\u{e9}solveur".to_owned(),
        });
        assert_eq!(
            phrase.written(),
            Err(Unwritable::Refused(Error::Line {
                line: 2,
                text: "needed 9.9.9.9 a r\u{e9}solveur".to_owned(),
                why: "no address, then what it is"
            }))
        );
        assert_eq!(
            atomos_error::said(&phrase.written().expect_err("refused")),
            "the feeds' settings would be refused as they are read: line 2 of the feeds' \
             settings, \"needed 9.9.9.9 a r\u{e9}solveur\", is no address, then what it is"
        );
        assert!(matches!(
            settings(vec![Feed::Feodo, Feed::Feodo]).written(),
            Err(Unwritable::Refused(Error::Line { line: 2, .. }))
        ));
        assert_eq!(
            settings(Vec::new()).written(),
            Err(Unwritable::Refused(Error::Empty))
        );
        let mut unordered = settings(vec![Feed::Countries]);
        unordered.countries = vec![vec![
            "DE".parse().expect("a country"),
            "AT".parse().expect("a country"),
        ]];
        assert_eq!(unordered.written(), Err(Unwritable::Unordered));
        assert_eq!(
            Unwritable::Unordered.to_string(),
            "a set of countries is written in the order of their codes"
        );
    }

    /// Verifies: REQ-SETTINGLINES-7, REQ-SETTINGLINES-3. Technique:
    /// partition. Oracle: specification -- the collection's URL is written
    /// and read back where it is fetched, refused where it is not or is
    /// missing, and said once.
    #[test]
    fn the_collection_is_fetched_with_its_url_and_read_back() {
        let url = "https://cti.example/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
        let text = format!("feed collection\nblocked collection\ncollection {url}\n");
        let settings = read_text(&text).expect("settings");
        assert_eq!(
            settings
                .collection
                .as_ref()
                .map(crate::collection::Collection::url),
            Some(url)
        );
        assert_eq!(settings.written(), Ok(text.clone()));
        assert_eq!(read_text("feed collection\n"), Err(Error::Unlocated));
        assert_eq!(
            read_text(&format!("feed feodo\ncollection {url}\n")),
            Err(Error::Unlocated)
        );
        assert_eq!(
            read_text(&format!("{text}collection {url}\n")),
            Err(Error::Lines(atomos_setting_lines::Error::Repeated {
                line: 4,
                name: "collection"
            }))
        );
        let error =
            read_text("feed collection\ncollection http://cti.example/\n").expect_err("refused");
        assert_eq!(error.to_string(), "line 2 of the feeds' settings");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some(crate::collection::Error::Scheme.to_string())
        );
        assert!(Error::Unlocated.to_string().contains("only with its URL"));
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition, boundary.
    /// Oracle: specification -- what the names never refused resolve to,
    /// written by the fetcher, reads back as written, and no more lines than
    /// the names may resolve to, nor a line that is no address and what it
    /// is, nor a line of another setting.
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
        let text =
            written_needed(&["Written by atomos-feeds.".to_owned()], &resolved).expect("written");
        assert_eq!(
            text,
            "# Written by atomos-feeds.\nneeded 45.33.32.156 an address of deb.debian.org\n\
             needed 2001:db8::1 an address of time.example\n"
        );
        assert_eq!(
            needed(format!("\n{text}").as_bytes(), 2),
            Ok(resolved.clone())
        );
        // One more than the names may resolve to refuses the file, at the
        // line past the most.
        assert_eq!(
            needed(text.as_bytes(), 1),
            Err(Error::Line {
                line: 3,
                text: "needed 2001:db8::1 an address of time.example".to_owned(),
                why: "more addresses than the names never refused may resolve to"
            })
        );
        assert_eq!(resolved_most(3), (96, 98 * 512));
        assert_eq!(resolved_most(usize::MAX).1, u64::MAX);
        for (text, line) in [("# x\nneeded 1.1.1.1\n", 2), ("needed x a resolver\n", 1)] {
            assert_eq!(
                needed(text.as_bytes(), 1),
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    why: "no address, then what it is"
                }),
                "{text:?}"
            );
        }
        assert_eq!(
            needed(b"feed feodo\n", 1),
            Err(Error::Lines(atomos_setting_lines::Error::Unknown {
                line: 1,
                name: "feed".to_owned()
            }))
        );
        // What the journal is told of a line is its first 80 characters.
        let long = format!("needed {}\n", "x".repeat(100));
        let refused = needed(long.as_bytes(), 1);
        let shown = format!("needed {}", "x".repeat(73));
        assert!(
            matches!(&refused, Err(Error::Line { text, .. }) if *text == shown),
            "{refused:?}"
        );
        assert!(matches!(
            written_needed(&["a\n".to_owned()], &[]),
            Err(Unwritable::Line(_))
        ));
        let mut unwritable = resolved;
        unwritable[0].what = "an address\r".to_owned();
        assert!(matches!(
            written_needed(&[], &unwritable),
            Err(Unwritable::Line(_))
        ));
        // A phrase the loader refuses is never written.
        unwritable[0].what = "an address of b\u{fc}cher.example".to_owned();
        assert!(matches!(
            written_needed(&[], &unwritable),
            Err(Unwritable::Refused(Error::Line { line: 1, .. }))
        ));
    }

    /// Verifies: REQ-SETTINGLINES-5, REQ-SETTINGLINES-7. Technique:
    /// partition. Oracle: specification -- a line of no setting the file
    /// has, a value said twice, a value that is none of its setting's and a
    /// file that loads the firewall with what it does not fetch are each
    /// refused where they are.
    #[test]
    fn a_line_that_is_no_setting_is_refused_where_it_is() {
        let refused = |text: &str| atomos_error::said(&read_text(text).expect_err("refused"));
        assert_eq!(
            refused("feed feodo\ncolour blue\n"),
            "line 2 says \"colour\", which is no setting read here"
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
        assert!(refused("feed\n").contains("is not a name of lower-case letters"));
        assert_eq!(
            refused("feed feodo\nfeed feodo\n"),
            "line 2 of the feeds' settings, \"feed feodo\", is said before"
        );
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
            "feed feodo\nneeded 1.1.1.1 caf\u{e9}\n",
        ] {
            assert!(
                refused(text).contains("no address, then what it is"),
                "{text:?}"
            );
        }
        assert_eq!(read_text("# nothing\n"), Err(Error::Empty));
        assert_eq!(read_text("needed 1.1.1.1 a resolver\n"), Err(Error::Empty));
        for (text, cause) in [
            ("feed adblock\n", "adblock"),
            ("feed feodo\npassed com\n", "com"),
            ("feed countries\ncountries DE de\n", "de"),
            ("feed feodo\nblocked adblock\n", "adblock"),
        ] {
            let error = read_text(text).expect_err("refused");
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

    /// A collection's URL, as a project names one.
    const COLLECTION: &str =
        "https://cti.example/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";

    /// The countries of a set the property tests draw by its bits.
    const CODES: [&str; 5] = ["AT", "DE", "FR", "JP", "US"];

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle:
        /// relation -- any feeds in any order, the firewall's among them,
        /// sets of countries, needed addresses with what they are, names
        /// never refused and the collection where it is fetched, written by
        /// the build's writer, read back as themselves.
        #[test]
        fn any_settings_written_read_back_as_themselves(
            feeds in proptest::strategy::Strategy::prop_shuffle(
                proptest::sample::subsequence(Feed::ALL.to_vec(), 1..=Feed::ALL.len())),
            blocked in proptest::num::u8::ANY,
            sets in proptest::collection::vec(1_u8..32, 0..4),
            needed in proptest::collection::vec(
                (proptest::num::u32::ANY, "[!-~]([ -~]{0,18}[!-~])?"), 0..4),
            passed in proptest::collection::btree_set("[a-z]{1,10}\\.example", 0..4),
        ) {
            let mut countries: Vec<Vec<Country>> = Vec::new();
            if feeds.contains(&Feed::Countries) {
                for mask in sets {
                    let mut set: Vec<Country> = CODES
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| mask & (1 << index) != 0)
                        .map(|(_, code)| code.parse().expect("a country"))
                        .collect();
                    set.sort_unstable();
                    if !countries.contains(&set) {
                        countries.push(set);
                    }
                }
            }
            let mut seen = std::collections::BTreeSet::new();
            let settings = Settings {
                blocked: feeds
                    .iter()
                    .enumerate()
                    .filter(|(index, feed)| feed.dropped() && blocked & (1 << index) != 0)
                    .map(|(_, feed)| *feed)
                    .collect(),
                countries,
                needed: needed
                    .into_iter()
                    .filter(|(address, _)| seen.insert(*address))
                    .map(|(address, what)| Needed {
                        address: std::net::Ipv4Addr::from(address).into(),
                        what,
                    })
                    .collect(),
                passed: passed
                    .iter()
                    .map(|name| crate::name::read(name).expect("a name"))
                    .collect(),
                collection: feeds
                    .contains(&Feed::Collection)
                    .then(|| crate::collection::read(COLLECTION).expect("a collection")),
                feeds,
            };
            let written = settings.written().expect("written");
            proptest::prop_assert_eq!(read(written.as_bytes()), Ok(settings));
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle:
        /// relation -- any addresses with what they are, under any header,
        /// written by the fetcher, read back as themselves.
        #[test]
        fn any_addresses_written_read_back_as_themselves(
            about in proptest::collection::vec("[^\\p{Cc}]{0,20}", 0..3),
            resolved in proptest::collection::vec(
                (proptest::num::u128::ANY, "[!-~]([ -~]{0,18}[!-~])?"), 0..6),
        ) {
            let resolved: Vec<Needed> = resolved
                .into_iter()
                .map(|(address, what)| Needed {
                    address: std::net::Ipv6Addr::from(address).into(),
                    what,
                })
                .collect();
            let text = written_needed(&about, &resolved).expect("written");
            proptest::prop_assert_eq!(needed(text.as_bytes(), resolved.len()), Ok(resolved));
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique:
        /// property. Oracle: relation -- for any settings, of the fetcher's
        /// kinds or not -- feeds said twice or none, loaded but not
        /// fetched, sets of countries in any order, empty or with a country
        /// twice, addresses twice, phrases of any characters, names twice,
        /// the collection with or without its feed --, what the writer
        /// writes the fetcher reads back as the same settings, and what it
        /// refuses is a file the fetcher refuses, or reads as other
        /// settings, where the values are laid out by hand as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_fetcher_reads_back(
            feeds in proptest::collection::vec(proptest::sample::select(Feed::ALL.to_vec()), 0..4),
            blocked in proptest::collection::vec(proptest::sample::select(Feed::ALL.to_vec()), 0..3),
            sets in proptest::collection::vec(
                proptest::collection::vec(proptest::sample::select(CODES.to_vec()), 0..3), 0..3),
            needed in proptest::collection::vec((0_u32..3, "[a-z \\r\\u{e9}]{0,4}"), 0..3),
            passed in proptest::collection::vec(proptest::sample::select(vec!["a.example", "b.example"]), 0..3),
            collection in proptest::bool::ANY,
        ) {
            let settings = Settings {
                feeds,
                blocked,
                countries: sets
                    .iter()
                    .map(|set| set.iter().map(|code| code.parse().expect("a country")).collect())
                    .collect(),
                needed: needed
                    .into_iter()
                    .map(|(address, what)| Needed { address: std::net::Ipv4Addr::from(address).into(), what })
                    .collect(),
                passed: passed.iter().map(|name| crate::name::read(name).expect("a name")).collect(),
                collection: collection
                    .then(|| crate::collection::read(COLLECTION).expect("a collection")),
            };
            let mut by_hand: Vec<String> = Vec::new();
            by_hand.extend(settings.feeds.iter().map(|feed| format!("feed {}\n", feed.word())));
            by_hand.extend(settings.blocked.iter().map(|feed| format!("blocked {}\n", feed.word())));
            by_hand.extend(sets.iter().map(|set| format!("countries {}\n", set.join(" "))));
            by_hand.extend(
                settings.needed.iter().map(|one| format!("needed {} {}\n", one.address, one.what)),
            );
            by_hand.extend(passed.iter().map(|name| format!("passed {name}\n")));
            if collection {
                by_hand.push(format!("collection {COLLECTION}\n"));
            }
            let by_hand = by_hand.concat();
            if let Ok(written) = settings.written() {
                proptest::prop_assert_eq!(read(written.as_bytes()), Ok(settings));
            } else {
                proptest::prop_assert_ne!(read(by_hand.as_bytes()), Ok(settings));
            }
        }
    }
}
