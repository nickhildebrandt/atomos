// SPDX-License-Identifier: Apache-2.0

//! The lists a program reads between its versions, each a row of the one
//! feed catalogue beside the threat feeds' ([`crate::feed`], decision
//! 0089's form): who publishes it and where, how often it may be asked
//! where it says nothing itself, how many entries it usually lists, and
//! the licence it is published under -- its name, where its publisher
//! states it, the words that grant or withhold, the day atomos read them,
//! and the two marks they give: whether the list may be passed on, and
//! whether it may be derived from.
//!
//! **What atomos takes.** A row is [`Taken::Default`] -- fetched, passed on
//! by a project's router to its machines, and compiled on each machine,
//! which derives from it -- only where its licence allows both, as read;
//! a licence that says neither, or leaves either unclear, is read the
//! conservative way (decision 0089: "the conservative reading of a licence
//! is the one atomos takes"), and its row is [`Taken::Withheld`] with the
//! reason. A constant of this module holds every row to it ([`lawful`]) as
//! the crate is compiled: a row that would be passed on or derived from without its
//! licence's leave does not build.
//!
//! **The browser's lists** (browserdesign §3.4, §4.1), read at their
//! publishers' pages on 2026-12-28:
//!
//! - its filter lists: uBlock Origin's own -- ads, badware, privacy,
//!   unbreak, quick fixes, cookie notices -- EasyList and EasyPrivacy,
//!   EasyList's cookie list, AdGuard's URL tracking filter, and EasyList
//!   Germany for a person who reads German; uBlock Origin's own fork of
//!   AdGuard's parameter filter is withheld until the filter's block
//!   measures which of the two it keeps;
//! - its lists of dangerous sites: none yet. A list built from other
//!   sources is taken only where every source's terms are read and allow
//!   passing on and deriving (the coordinator, 2026-12-28).
//!
//! **The revocation list's collections** (decision 0415): Mozilla's
//! OneCRL and CRLite's filters, two rows of the program `revocation` of
//! the kind [`Kind::Changeset`], taken by their signature
//! ([`crate::data::signed`]). Both are withheld: Mozilla states no terms
//! for their data (the coordinator's search, 2026-12-29), and a project's
//! router passes them on; whether it may, and under which terms, is asked
//! of Mozilla in writing (the owner's question cr-2).
//!
//! Withheld: Peter Lowe's list, which states no licence, until its author
//! permits it in writing; Phishing Army's, whose page names no licence for
//! the feed and whose entries of URLAbuse are not for commercial use from
//! 2027; HaGeZi's threat intelligence feed and Phishing.Database's active
//! domains, whose sources' terms are not all known; and URLhaus, which
//! abuse.ch's terms let no one pass on or derive from (clauses 3.4, 4.1 and
//! 7.3; decision 0089 as amended by Q-496).

use std::fmt;
use std::str::FromStr;

use crate::feed::FIRST;
use crate::kept::Bounds;

/// A program whose data atomos-feeds fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Program {
    /// The browser.
    Web,
    /// Every program's check of a certificate of the public web: the
    /// machine's revocation list (decision 0415), written of Mozilla's
    /// signed collections.
    Revocation,
}

impl Program {
    /// Every program.
    pub const ALL: [Self; 2] = [Self::Web, Self::Revocation];

    /// The word its unit and its directory name it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Revocation => "revocation",
        }
    }
}

impl fmt::Display for Program {
    /// Its word.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

atomos_error::error! {
    /// A word that names no program whose data atomos-feeds fetches.
    #[error("{word:?} is no program atomos-feeds fetches data for: web, revocation")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown {
        /// The word.
        pub word: String,
    }
}

impl FromStr for Program {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|program| program.word() == word)
            .ok_or_else(|| Unknown {
                word: word.to_owned(),
            })
    }
}

/// What a list is to its program, and so which steps compile it
/// ([`crate::data::step::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A filter list of advertising, tracking and annoyances, in Adblock
    /// Plus's syntax as uBlock Origin extends it.
    Filter,
    /// A list of the names of dangerous sites -- phishing, malware -- one a
    /// line.
    DangerousSites,
    /// A collection of Remote Settings, signed: its changeset of records,
    /// taken only where its content signature holds to the root its
    /// program names, and the attachments its signed records name, each
    /// held to its signed SHA-256 ([`crate::data::signed`]).
    Changeset,
}

impl Kind {
    /// The form its lists are published in, as a person reads it.
    #[must_use]
    pub fn form(self) -> &'static str {
        match self {
            Self::Filter => "filter list in Adblock Plus's syntax",
            Self::DangerousSites => "list of names, one a line",
            Self::Changeset => "changeset of Remote Settings, signed, with its attachments",
        }
    }

    /// The word its compiled files' names begin with, before a dot.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::DangerousSites => "sites",
            Self::Changeset => "changeset",
        }
    }

    /// Its lists, as a person names them.
    #[must_use]
    pub fn plural(self) -> &'static str {
        match self {
            Self::Filter => "filter lists",
            Self::DangerousSites => "lists of dangerous sites",
            Self::Changeset => "signed changesets",
        }
    }
}

/// A licence a list is published under, as atomos read it at its
/// publisher's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Licence {
    /// Its name: an SPDX expression where it has one.
    pub name: &'static str,
    /// Where its publisher states it.
    pub address: &'static str,
    /// The words that grant or withhold, quoted.
    pub clause: &'static str,
    /// What it asks of whoever passes the list on.
    pub conditions: &'static str,
    /// The day atomos read it.
    pub read: &'static str,
    /// Whether the list may be passed on, unchanged.
    pub passing_on: bool,
    /// Whether it may be derived from: compiled into another form.
    pub deriving: bool,
}

/// Whether atomos takes a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// Fetched, passed on by a project's router, compiled on the machine.
    Default,
    /// Not fetched, for the reason held.
    Withheld(&'static str),
}

/// A list of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    /// The word its files, its log lines and its router's address name it
    /// by: unique in its program.
    pub word: &'static str,
    /// The program that reads it.
    pub program: Program,
    /// What it is to the program.
    pub kind: Kind,
    /// Who publishes it.
    pub publisher: &'static str,
    /// Its title, as its header says it.
    pub title: &'static str,
    /// Where it is fetched from: its publisher's own address, over HTTPS.
    pub source: &'static str,
    /// How many seconds it is asked again after where it says no `Expires`
    /// itself ([`crate::data::expires::interval`]).
    pub every: u64,
    /// How many entries it usually lists, rounded up: what its bounds are
    /// reckoned from ([`Row::bounds`]) -- counted on 2026-12-28.
    pub usual: usize,
    /// The language of the people it is for, where it is a regional list:
    /// a machine fetches it where a person of it reads that language.
    pub language: Option<&'static str>,
    /// Its licence.
    pub licence: &'static Licence,
    /// Whether atomos takes it.
    pub taken: Taken,
}

impl Row {
    /// Whether atomos takes it: fetched, passed on and compiled.
    #[must_use]
    pub fn in_default_set(&self) -> bool {
        self.taken == Taken::Default
    }

    /// Whether a project's router passes it on to its machines.
    #[must_use]
    pub fn passed_on(&self) -> bool {
        self.in_default_set()
    }

    /// Whether a machine derives from it: compiles it by its kind's steps.
    #[must_use]
    pub fn derived(&self) -> bool {
        self.in_default_set()
    }

    /// The host it is fetched from, as the one reader of web addresses
    /// reads its source (`atomos_uri::Reference`, decision 0366); none where
    /// the source is no address with a host, which no row is
    /// (`every_row_names_its_host_by_the_one_reader_of_web_addresses`).
    #[must_use]
    pub fn host(&self) -> Option<String> {
        let source = atomos_uri::Reference::read(self.source).ok()?;
        source.authority()?.host().map(ToString::to_string)
    }

    /// What a version of it is held to: its usual count, and [`FIRST`]
    /// times it at the most.
    #[must_use]
    pub fn bounds(&self) -> Bounds {
        Bounds {
            usual: self.usual,
            most: FIRST.saturating_mul(self.usual),
        }
    }
}

/// Whether every row of `rows` takes only what its licence allows: a row
/// passed on, a licence that allows passing on; a row derived from, one
/// that allows deriving; and an address of HTTPS for its source.
#[must_use]
pub const fn lawful(rows: &[Row]) -> bool {
    let mut at = 0;
    while at < rows.len() {
        let row = &rows[at];
        let taken = matches!(row.taken, Taken::Default);
        if taken && !(row.licence.passing_on && row.licence.deriving) {
            return false;
        }
        if !matches!(
            row.source.as_bytes(),
            [b'h', b't', b't', b'p', b's', b':', b'/', b'/', ..]
        ) {
            return false;
        }
        at += 1;
    }
    true
}

// [`ROWS`] held to their licences as the crate is compiled.
const _: () = assert!(
    lawful(ROWS),
    "a row of the catalogue is passed on or derived from without its licence's leave"
);

/// The day the licences below were read.
const READ: &str = "2026-12-28";

/// uBlock Origin's lists: the GPL's third version, as uAssets' licence
/// file is, its "or any later version" not stated.
pub const UASSETS: Licence = Licence {
    name: "GPL-3.0-only",
    address: "https://github.com/uBlockOrigin/uAssets/blob/master/LICENSE",
    clause: "\"You may convey verbatim copies of the Program's source code as you receive it, in \
             any medium\" (section 4); modified versions and object code under the same terms, \
             the source offered (sections 5 and 6)",
    conditions: "the list's `! License:` line and notices kept, the GPL's text given with it, its \
                 text offered beside what is compiled from it",
    read: READ,
    passing_on: true,
    deriving: true,
};

/// EasyList's, EasyPrivacy's and EasyList Germany's licence page.
pub const EASYLIST: Licence = Licence {
    name: "GPL-3.0-or-later OR CC-BY-SA-3.0",
    address: "https://easylist.to/pages/licence.html",
    clause: "\"dual licensed under the GNU General Public License version 3 of the License, or (at \
             your option) any later version, and Creative Commons Attribution-ShareAlike 3.0 \
             Unported, or (at your option) any later version. You may use and/or modify the \
             files as permitted by either licence\"",
    conditions: "\"The EasyList authors ( https://easylist.to/ )\" attributed as the source",
    read: READ,
    passing_on: true,
    deriving: true,
};

/// EasyList's cookie list, as its own header states its licence: the
/// repository's templates name EasyList's dual licence instead, which
/// allows the same.
pub const EASYLIST_COOKIES: Licence = Licence {
    name: "CC-BY-3.0",
    address: "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
    clause: "the list's header, \"! License: http://creativecommons.org/licenses/by/3.0/\": to \
             share and to adapt, for any purpose, with attribution; its repository's templates \
             name EasyList's dual licence, which grants the same",
    conditions: "attribution to the EasyList authors",
    read: READ,
    passing_on: true,
    deriving: true,
};

/// AdGuard's filters.
pub const ADGUARD: Licence = Licence {
    name: "GPL-3.0-only",
    address: "https://github.com/AdguardTeam/AdguardFilters/blob/master/LICENSE",
    clause: "the GPL's third version, its \"or any later version\" not stated: verbatim copies \
             (section 4), modified versions and object code under the same terms (sections 5 and \
             6)",
    conditions: "the list's `! License:` line kept, the GPL's text given with it, its text \
                 offered beside what is compiled from it",
    read: READ,
    passing_on: true,
    deriving: true,
};

/// Phishing.Database's.
pub const PHISHING_DATABASE: Licence = Licence {
    name: "MIT",
    address: "https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE",
    clause: "\"to deal in the Software without restriction, including without limitation the \
             rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell \
             copies\"; its README adds that entries may also be listed by others under terms of \
             their own, which it does not record",
    conditions: "its copyright and permission notice given with it",
    read: READ,
    passing_on: true,
    deriving: true,
};

/// HaGeZi's lists.
pub const HAGEZI: Licence = Licence {
    name: "GPL-3.0-only",
    address: "https://github.com/hagezi/dns-blocklists/blob/main/README.md#disclaimer",
    clause: "\"The Lists are published under the GNU General Public License v3.0 (GPL-3.0). A copy \
             of the license is included in this repository and has to accompany any \
             redistribution. You may redistribute, modify, and adapt the Lists only under the \
             terms of that license\"; \"The GPL-3.0 allows commercial use\" (its FAQ); the rights \
             in its sources' own data are not granted",
    conditions: "the GPL's text given with it, its source named, what was changed said",
    read: READ,
    passing_on: true,
    deriving: true,
};

/// Phishing Army's page of terms, which names no licence for the feed.
pub const PHISHING_ARMY: Licence = Licence {
    name: "none named",
    address: "https://phishing.army/license/",
    clause: "\"Phishing Army does not impose an additional restriction on access to or use of its \
             generated feeds ... It does not grant, transfer or sublicense any rights belonging to \
             the independent upstream data providers\"; the list's header: \"URLAbuse data \
             published from 1 January 2027: CC BY-NC 4.0. Commercial use of those entries \
             requires NetSSR membership\"",
    conditions: "its sources attributed",
    read: READ,
    passing_on: false,
    deriving: false,
};

/// Peter Lowe's list, which states no licence.
pub const PETER_LOWE: Licence = Licence {
    name: "none stated",
    address: "https://pgl.yoyo.org/adservers/",
    clause: "no licence; the page says \"Feel free to combine this list with yours or lists from \
             other sites and put it up on the web\", which grants nothing for a product",
    conditions: "its credits line kept",
    read: READ,
    passing_on: false,
    deriving: false,
};

/// abuse.ch's terms of use, which bind URLhaus and every list made of it.
pub const ABUSE_CH: Licence = Licence {
    name: "abuse.ch's terms of use of 21 October 2026",
    address: crate::feed::TERMS,
    clause: "3.1: for \"not-for-profit purposes\"; 3.4: CC0 only for Feodo Tracker, SSL Blacklist \
             and YARAify; 4.1: URLhaus \"may require a paid subscription\" for a commercial use; \
             7.3: nobody may \"copy, adapt, alter, translate, modify or make derivative works\" \
             without consent",
    conditions: "an authenticated user, for not-for-profit purposes",
    read: READ,
    passing_on: false,
    deriving: false,
};

/// Mozilla's terms for its collections of Remote Settings that every
/// certificate check reads -- OneCRL and CRLite's filters -- which atomos
/// found nowhere: neither the collections, Remote Settings' documentation
/// nor Firefox's terms state any for the data (the coordinator's search,
/// 2026-12-29).
pub const MOZILLA_REVOCATIONS: Licence = Licence {
    name: "none stated",
    address: "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections",
    clause: "no terms found for the collections' data; whether a project's router may pass the \
             signed files on, unchanged, to its machines, and under which terms, is asked of \
             Mozilla in writing (the owner's question cr-2)",
    conditions: "unknown until Mozilla answers",
    read: "2026-12-29",
    passing_on: false,
    deriving: false,
};

/// An hour, in seconds.
const HOUR: u64 = 3600;

/// A day, in seconds.
const DAY: u64 = 24 * HOUR;

/// A filter list of uBlock Origin's, at `source`.
const fn ublock(
    word: &'static str,
    title: &'static str,
    source: &'static str,
    usual: usize,
) -> Row {
    Row {
        word,
        program: Program::Web,
        kind: Kind::Filter,
        publisher: "uBlock Origin",
        title,
        source,
        every: 5 * DAY,
        usual,
        language: None,
        licence: &UASSETS,
        taken: Taken::Default,
    }
}

/// A filter list of EasyList's, at `source`.
const fn easylist(
    word: &'static str,
    title: &'static str,
    source: &'static str,
    usual: usize,
    language: Option<&'static str>,
) -> Row {
    Row {
        word,
        program: Program::Web,
        kind: Kind::Filter,
        publisher: "The EasyList authors",
        title,
        source,
        every: 4 * DAY,
        usual,
        language,
        licence: &EASYLIST,
        taken: Taken::Default,
    }
}

/// Every list of the catalogue. uBlock Origin's lists that include others
/// (`!#include`) are fetched as its own build publishes them with what they
/// include, `uAssetsCDN`; the rest as uAssets publishes them.
pub const ROWS: &[Row] = &[
    ublock(
        "ublock-filters",
        "uBlock filters",
        "https://ublockorigin.github.io/uAssetsCDN/filters/filters.min.txt",
        30_000,
    ),
    ublock(
        "ublock-badware",
        "uBlock filters -- Badware risks",
        "https://ublockorigin.github.io/uAssets/filters/badware.txt",
        6_000,
    ),
    ublock(
        "ublock-privacy",
        "uBlock filters -- Privacy",
        "https://ublockorigin.github.io/uAssetsCDN/filters/privacy.min.txt",
        2_500,
    ),
    ublock(
        "ublock-unbreak",
        "uBlock filters -- Unbreak",
        "https://ublockorigin.github.io/uAssets/filters/unbreak.txt",
        3_000,
    ),
    ublock(
        "ublock-quick-fixes",
        "uBlock filters -- Quick fixes",
        "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
        1_000,
    ),
    ublock(
        "ublock-cookies",
        "uBlock filters -- Cookie Notices",
        "https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt",
        3_000,
    ),
    Row {
        taken: Taken::Withheld(
            "uBlock Origin's fork of AdGuard's URL tracking filter: the filter's block measures \
             both and keeps the one that removes more parameters without breakage \
             (browserdesign 3.4)",
        ),
        ..ublock(
            "ublock-removeparam",
            "AdGuard/uBO -- URL Tracking Protection",
            "https://ublockorigin.github.io/uAssets/filters/privacy-removeparam.txt",
            3_000,
        )
    },
    easylist(
        "easylist",
        "EasyList",
        "https://easylist.to/easylist/easylist.txt",
        100_000,
        None,
    ),
    easylist(
        "easyprivacy",
        "EasyPrivacy",
        "https://easylist.to/easylist/easyprivacy.txt",
        60_000,
        None,
    ),
    easylist(
        "easylist-germany",
        "EasyList Germany",
        "https://easylist.to/easylistgermany/easylistgermany.txt",
        8_000,
        Some("de"),
    ),
    Row {
        word: "easylist-cookies",
        program: Program::Web,
        kind: Kind::Filter,
        publisher: "The EasyList authors",
        title: "Easylist Cookie List",
        source: "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
        every: 4 * DAY,
        usual: 30_000,
        language: None,
        licence: &EASYLIST_COOKIES,
        taken: Taken::Default,
    },
    Row {
        word: "adguard-url-tracking",
        program: Program::Web,
        kind: Kind::Filter,
        publisher: "AdGuard",
        title: "AdGuard URL Tracking filter",
        source: "https://filters.adtidy.org/extension/chromium/filters/17.txt",
        every: 4 * DAY,
        usual: 3_000,
        language: None,
        licence: &ADGUARD,
        taken: Taken::Default,
    },
    Row {
        word: "peter-lowe",
        program: Program::Web,
        kind: Kind::Filter,
        publisher: "Peter Lowe",
        title: "Peter Lowe's Ad and tracking server list",
        source: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext",
        every: 13 * DAY,
        usual: 4_000,
        language: None,
        licence: &PETER_LOWE,
        taken: Taken::Withheld(
            "it states no licence for a product: taken once its author permits it in writing \
             (browserdesign 3.4)",
        ),
    },
    Row {
        word: "phishing-database",
        program: Program::Web,
        kind: Kind::DangerousSites,
        publisher: "Phishing.Database",
        title: "Phishing.Database, active phishing domains",
        source: "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
        every: 6 * HOUR,
        usual: 500_000,
        language: None,
        licence: &PHISHING_DATABASE,
        taken: Taken::Withheld(
            "its README leaves open whether its entries are listed by others under terms of \
             their own, which it does not record: withheld, as Phishing Army is, until every \
             source's terms are known to allow passing on and deriving (the coordinator, \
             2026-12-28)",
        ),
    },
    Row {
        word: "hagezi-threats",
        program: Program::Web,
        kind: Kind::DangerousSites,
        publisher: "HaGeZi",
        title: "HaGeZi's Threat Intelligence Feeds, domains",
        source: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
        every: 8 * HOUR,
        usual: 1_000_000,
        language: None,
        licence: &HAGEZI,
        taken: Taken::Withheld(
            "it is built from some hundred sources, read on 2026-12-28, among them terms of \
             their own (CERT Polska's data usage policy, Czech open data, \"use permitted\") \
             and data of HaGeZi's own, and the rights in its sources' data are not granted: \
             withheld, as Phishing Army is, until every source is read and allows passing on \
             and deriving (the coordinator, 2026-12-28)",
        ),
    },
    Row {
        word: "phishing-army",
        program: Program::Web,
        kind: Kind::DangerousSites,
        publisher: "Phishing Army",
        title: "Phishing Army, community phishing domain blocklist",
        source: "https://phishing.army/download/phishing-army-domains.txt",
        every: 4 * HOUR,
        usual: 150_000,
        language: None,
        licence: &PHISHING_ARMY,
        taken: Taken::Withheld(
            "its page names no licence for the feed, grants nothing of its sources' data, and \
             its entries of URLAbuse are for no commercial use from 2027: read the conservative \
             way (decision 0089), it may be neither passed on nor derived from",
        ),
    },
    Row {
        word: "urlhaus",
        program: Program::Web,
        kind: Kind::Filter,
        publisher: "abuse.ch URLhaus",
        title: "URLhaus, as uBlock Origin's Online Malicious URL Blocklist makes a filter list of it",
        source: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt",
        every: 12 * HOUR,
        usual: 2_000,
        language: None,
        licence: &ABUSE_CH,
        taken: Taken::Withheld(
            "abuse.ch's terms let no one pass URLhaus on or derive from it (clauses 3.4, 4.1 and \
             7.3; decision 0089 as amended by Q-496): a project with its own key may name it for \
             its router's resolver, which this catalogue does not reach",
        ),
    },
    Row {
        word: "onecrl",
        program: Program::Revocation,
        kind: Kind::Changeset,
        publisher: "Mozilla",
        title: "OneCRL, the intermediate certificates Mozilla revokes",
        source: "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/changeset?_expected=0",
        every: 12 * HOUR,
        usual: 1_000,
        language: None,
        licence: &MOZILLA_REVOCATIONS,
        taken: Taken::Withheld(WITHHELD_BY_MOZILLA),
    },
    Row {
        word: "cert-revocations",
        program: Program::Revocation,
        kind: Kind::Changeset,
        publisher: "Mozilla",
        title: "CRLite's filters, every revocation of the public web's certificates",
        source: "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/cert-revocations/changeset?_expected=0",
        every: 12 * HOUR,
        usual: 120,
        language: None,
        licence: &MOZILLA_REVOCATIONS,
        taken: Taken::Withheld(WITHHELD_BY_MOZILLA),
    },
];

/// Why Mozilla's collections are withheld: no terms are stated for their
/// data, and a project's router passes them on (record 0428 point 2).
const WITHHELD_BY_MOZILLA: &str = "Mozilla states no terms for the collections' data: read the \
     conservative way (decision 0089), they may be neither passed on nor derived from until \
     Mozilla says in writing that a project's router may pass the signed files on, unchanged, \
     to its machines (record 0428 point 2; the owner's question cr-2)";

/// The row of `program`'s list `word`: none where it has no such list.
#[must_use]
pub fn row(program: Program, word: &str) -> Option<&'static Row> {
    ROWS.iter()
        .find(|row| row.program == program && row.word == word)
}

/// Where a run finds the rows it asks: [`taken`] on a machine; in a test,
/// the rows of a kind no list is taken of yet as well, so that the kind's
/// path is tested before a list of it is allowed.
pub type Taking = fn(Program, Option<&[String]>) -> Vec<&'static Row>;

/// The rows of `program`'s lists atomos takes for a machine whose people
/// read `languages` -- every one of them where `languages` is none, as a
/// router serves every language of its machines.
#[must_use]
pub fn taken(program: Program, languages: Option<&[String]>) -> Vec<&'static Row> {
    ROWS.iter()
        .filter(|row| row.program == program && row.in_default_set())
        .filter(|row| {
            row.language.is_none_or(|language| {
                languages.is_none_or(|languages| languages.iter().any(|read| read == language))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Kind, Program, ROWS, Row, Taken, Unknown, easylist, lawful, row, taken, ublock};

    /// Verifies: REQ-PROGDATA-6. Technique: exhaustive. Oracle: specification.
    /// The publishers' policy names the hosts of the lists taken, in the
    /// catalogue's order, and no other: a row on a new host fails here, not at
    /// every fetch. Inputs: every row taken. Judged by:
    /// `atomos_http_agent::policy::PROGRAM_DATA`'s hosts.
    #[test]
    fn every_list_taken_is_asked_of_a_host_its_policy_names() {
        let mut hosts: Vec<String> = Vec::new();
        for row in taken(Program::Web, None) {
            let host = row.host().expect("a host");
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        let named: Vec<&'static str> = hosts
            .into_iter()
            .map(|host| -> &'static str { host.leak() })
            .collect();
        assert_eq!(
            atomos_http_agent::policy::PROGRAM_DATA.reach(),
            atomos_http_agent::policy::Reach::Named(named.leak())
        );
    }

    /// Verifies: REQ-PROGDATA-3, REQ-PROGDATA-5. Technique: partition. Oracle: specification.
    /// Each kind names its form and its lists apart. Inputs: every kind. Judged
    /// by: the words the log and the refusals use.
    #[test]
    fn each_kind_names_its_form_and_its_lists() {
        assert_eq!(Kind::Filter.plural(), "filter lists");
        assert_eq!(Kind::DangerousSites.plural(), "lists of dangerous sites");
        assert_eq!(Kind::Filter.word(), "filter");
        assert_eq!(Kind::DangerousSites.word(), "sites");
        assert_ne!(Kind::Filter.form(), Kind::DangerousSites.form());
        assert_eq!(Kind::Changeset.word(), "changeset");
        assert_eq!(Kind::Changeset.plural(), "signed changesets");
    }

    /// Verifies: REQ-PROGDATA-1. Technique: partition. Oracle: specification.
    /// A publisher's rows are built alike: each of uBlock Origin's and of
    /// EasyList's from its words, its source and its count, with its
    /// publisher's licence and period. Inputs: one row of each, built again as
    /// the crate runs. Judged by: the catalogue's own rows.
    #[test]
    fn a_publisher_s_rows_are_built_alike() {
        let filters = row(Program::Web, "ublock-filters").expect("a row");
        assert_eq!(
            ublock(filters.word, filters.title, filters.source, filters.usual),
            *filters
        );
        let germany = row(Program::Web, "easylist-germany").expect("a row");
        assert_eq!(
            easylist(
                germany.word,
                germany.title,
                germany.source,
                germany.usual,
                germany.language
            ),
            *germany
        );
    }

    /// Verifies: REQ-PROGDATA-1. Technique: exhaustive. Oracle: specification.
    /// Every row that is passed on names a licence that allows passing on, and
    /// every member of the derived set one that allows deriving -- by
    /// construction ([`lawful`], as the crate is compiled) and here over the
    /// whole catalogue. Inputs: the whole of the table. Judged by: each
    /// licence's marks as read on 2026-12-28 -- Mozilla's terms, found
    /// nowhere, on 2026-12-29.
    #[test]
    fn every_list_passed_on_or_derived_from_names_a_licence_that_allows_it() {
        assert!(lawful(ROWS));
        for row in ROWS {
            if row.passed_on() {
                assert!(row.licence.passing_on, "{}", row.word);
            }
            if row.derived() {
                assert!(row.licence.deriving, "{}", row.word);
            }
            assert!(row.source.starts_with("https://"), "{}", row.word);
            assert!(!row.licence.clause.is_empty() && !row.licence.conditions.is_empty());
            assert!(
                ["2026-12-28", "2026-12-29"].contains(&row.licence.read),
                "{}",
                row.word
            );
        }
    }

    /// Verifies: REQ-PROGDATA-1. Technique: decision-table. Oracle: specification.
    /// A row whose licence withholds what it would do, or whose source is no
    /// HTTPS address, is no lawful catalogue. Inputs: the classes of a breach
    /// (one breaker a mark). Judged by: [`lawful`]'s statement.
    #[test]
    fn a_row_taken_against_its_licence_is_no_lawful_catalogue() {
        const DERIVING_ONLY: super::Licence = super::Licence {
            passing_on: false,
            ..super::UASSETS
        };
        let withheld = row(Program::Web, "urlhaus").expect("a row");
        let taken_against = Row {
            taken: Taken::Default,
            ..*withheld
        };
        assert!(!lawful(&[taken_against]));
        let passed_without_leave = Row {
            licence: &DERIVING_ONLY,
            ..*row(Program::Web, "easylist").expect("a row")
        };
        assert!(!lawful(&[passed_without_leave]));
        let plain = Row {
            source: "http://easylist.to/easylist/easylist.txt",
            ..*row(Program::Web, "easylist").expect("a row")
        };
        assert!(!lawful(&[plain]));
        assert!(lawful(&[*withheld]));
    }

    /// Verifies: REQ-PROGDATA-1. Technique: partition. Oracle: specification.
    /// URLhaus is in no set atomos takes, and never passed on or derived from;
    /// Peter Lowe's and Phishing Army's wait for a licence that allows them,
    /// Phishing.Database's and HaGeZi's for their sources' terms. Judged by:
    /// abuse.ch's terms 3.4, 4.1, 7.3 (0089 as amended by Q-496), the
    /// publishers' pages and the coordinator's ruling of 2026-12-28.
    #[test]
    fn urlhaus_is_never_passed_on_or_derived_from() {
        for word in [
            "urlhaus",
            "peter-lowe",
            "phishing-army",
            "phishing-database",
            "hagezi-threats",
        ] {
            let row = row(Program::Web, word).expect("a row");
            assert!(
                matches!(row.taken, Taken::Withheld(why) if why.len() > 40),
                "{word}"
            );
            assert!(!row.passed_on() && !row.derived(), "{word}");
            assert!(!taken(Program::Web, None).contains(&row), "{word}");
        }
        assert!(super::ABUSE_CH.clause.contains("7.3"));
    }

    /// Every row's host is read from its source by the one reader of web
    /// addresses, and the source is an HTTPS address on that host; the
    /// table's hosts are the publishers'. Inputs: the whole of the table.
    /// Judged by: each publisher's address, as the row names it.
    #[test]
    fn every_row_names_its_host_by_the_one_reader_of_web_addresses() {
        let hosts: BTreeSet<String> = ROWS
            .iter()
            .map(|row| {
                let host = row
                    .host()
                    .unwrap_or_else(|| panic!("{}: no host in {}", row.word, row.source));
                assert!(
                    row.source.starts_with(&format!("https://{host}/")),
                    "{}: {}",
                    row.word,
                    row.source
                );
                host
            })
            .collect();
        assert_eq!(
            hosts,
            BTreeSet::from(
                [
                    "easylist.to",
                    "filters.adtidy.org",
                    "firefox.settings.services.mozilla.com",
                    "malware-filter.gitlab.io",
                    "pgl.yoyo.org",
                    "phish.co.za",
                    "phishing.army",
                    "raw.githubusercontent.com",
                    "secure.fanboy.co.nz",
                    "ublockorigin.github.io",
                ]
                .map(str::to_owned)
            )
        );
    }

    /// Verifies: REQ-PROGDATA-1, REQ-PROGDATA-6. Technique: exhaustive. Oracle: specification.
    /// Each program's words are unique, each row's host is its source's, and
    /// the lists the browser takes are the design's filter lists -- no list
    /// of dangerous sites until one's sources allow it -- the regional list
    /// for its language alone. Inputs: the whole of the table. Judged by:
    /// browserdesign 3.4 and 4.1.
    #[test]
    fn the_browser_takes_its_filter_lists_and_its_lists_of_dangerous_sites() {
        let words: BTreeSet<&str> = ROWS.iter().map(|row| row.word).collect();
        assert_eq!(words.len(), ROWS.len());
        for row in ROWS {
            let host = row.host().expect("a host");
            assert!(row.source.starts_with(&format!("https://{host}/")));
            assert!(row.usual > 0 && row.bounds().most == 5 * row.usual);
            assert!(row.every >= 3600);
        }
        let words = |languages: Option<&[String]>| -> Vec<&str> {
            taken(Program::Web, languages)
                .into_iter()
                .map(|row| row.word)
                .collect()
        };
        let everyone = words(Some(&[]));
        assert!(everyone.contains(&"easylist"));
        assert!(!everyone.contains(&"easylist-germany"));
        assert!(words(Some(&["de".to_owned()])).contains(&"easylist-germany"));
        assert!(words(None).contains(&"easylist-germany"));
        assert_eq!(words(None).len(), everyone.len() + 1);
        let kinds: BTreeSet<Kind> = taken(Program::Web, None)
            .into_iter()
            .map(|row| row.kind)
            .collect();
        // No list of dangerous sites yet: each one's sources leave terms
        // open (the coordinator, 2026-12-28).
        assert_eq!(kinds, BTreeSet::from([Kind::Filter]));
        assert_eq!(
            row(Program::Web, "ublock-quick-fixes").and_then(Row::host),
            Some("ublockorigin.github.io".to_owned())
        );
        assert_eq!(row(Program::Web, "absent"), None);
    }

    /// Verifies: REQ-PROGDATA-9. Technique: partition. Oracle: specification.
    /// A program is read back from its word, and an unknown word is refused
    /// with it. Inputs: round trip over every program, and one word of none.
    /// Judged by: [`Program::word`].
    #[test]
    fn a_program_is_read_back_from_its_word() {
        for program in Program::ALL {
            assert_eq!(program.word().parse::<Program>(), Ok(program));
            assert_eq!(program.to_string(), program.word());
        }
        assert_eq!(
            "mail".parse::<Program>(),
            Err(Unknown {
                word: "mail".to_owned()
            })
        );
        assert!(
            Unknown {
                word: "mail".to_owned()
            }
            .to_string()
            .contains("web")
        );
        assert_eq!(Kind::Filter.form(), "filter list in Adblock Plus's syntax");
        assert_eq!(Kind::DangerousSites.form(), "list of names, one a line");
    }
}
