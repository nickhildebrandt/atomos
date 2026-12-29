// SPDX-License-Identifier: Apache-2.0

//! The conditions the watch keeps beside the upstreams (roadmap M24.85):
//! work of a roadmap row that waits for what a browser ships -- the
//! internal CA moves to ML-DSA once browsers verify its certificates
//! (M4.31; Q-413) -- each declared in [`LIST`] by the sources that say it,
//! and read daily as every source of the watch is: one not read is said,
//! stale past its lifetime, and fails the run (decision 0147).
//!
//! A row's source is one of three ([`Source`]); a row may instead record an
//! entry judged not to be the feature, by its id and the name it had then
//! (`chromestatus judged <id> <name>`), read from nothing:
//!
//! - **a chromestatus entry** of Chrome's feature: once Chrome enables it
//!   by default, and the first milestone the entry names for any platform
//!   has reached the stable channel by chromestatus's schedule, Chrome
//!   ships it;
//! - **a chromestatus search**, while no entry is known to be the feature:
//!   each entry it lists that no row judges is an item to judge -- record it
//!   as the condition's entry, or as judged not to be it under the name it
//!   is listed by -- closed once judged, or once the search lists it no
//!   more; an entry judged under one name and listed under another is
//!   judged again, as chromestatus edits its entries in place;
//! - **a Bugzilla bug** of Firefox's: once it is resolved fixed in a
//!   release, and Mozilla's product details list that release, Firefox
//!   ships it.
//!
//! A browser that ships it is a routine work item of the row, due by the
//! intake's rule a week after the release came out; while none ships,
//! nothing is said but the sources' reading and the entries to judge. The
//! item is withdrawn where the browser takes it back, and closed where the
//! list declares the browser's condition no more -- the row's work done,
//! its block deletes its lines. A source that no longer says it, or says
//! what the watch cannot judge -- an entry gone, deleted or answered under
//! another id, enabled with no milestone; a bug resolved a duplicate or
//! otherwise than fixed, or fixed in no release it names -- is said unread
//! with what to record instead: detected and said, never followed by
//! itself.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use atomos_intake::rule::Cadence;
use atomos_intake::version;
use jiff::civil::Date;

use super::browsers::{bug, feature, releases, schedule, search};
use super::items::{Found, Key, Urgency};
use super::upstreams::{Unread, Upstreams, unread_by};

/// The list of the conditions watched, from the checkout's root.
pub const LIST: &str = "ci/watched-conditions.tsv";

/// chromestatus.com, Chrome's register of its features.
pub const CHROMESTATUS: &str = "https://chromestatus.com";

/// Mozilla's Bugzilla.
pub const BUGZILLA: &str = "https://bugzilla.mozilla.org";

/// The day each major release of Firefox came out, by Mozilla's product
/// details.
pub const FIREFOX_RELEASES: &str =
    "https://product-details.mozilla.org/1.0/firefox_history_major_releases.json";

/// The source [`FIREFOX_RELEASES`] is named by among the days read.
pub const FIREFOX_RELEASES_SOURCE: &str = "product-details Firefox's major releases";

/// How a source names chromestatus's entry, before its id.
pub const ENTRY: &str = "chromestatus entry ";

/// The upstream an item to judge a search's entry is of: apart from the
/// browser's own releases, so that neither is carried into the other.
pub const JUDGED: &str = "chromestatus";

/// How an item to judge names its entry, before the entry's id.
pub const JUDGED_ENTRY: &str = "entry ";

/// The columns of [`LIST`], as its header declares them.
const FORM: atomos_tsv::Form<4> = atomos_tsv::Form::new(["row", "source", "work", "why"]);

/// Where a condition is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// chromestatus's entry of Chrome's feature, by its id.
    Entry(u64),
    /// chromestatus's search for a term: letters, digits and `-`.
    Search(String),
    /// chromestatus's entry a person judged not to be the feature, by its
    /// id and the name it was listed by when judged: read from no source,
    /// it judges the entry while chromestatus lists it by that name.
    Judged {
        /// The entry's id.
        id: u64,
        /// Its name when judged, as [`listed`] says it.
        name: String,
    },
    /// A bug of Bugzilla's, by its id, of Firefox's.
    Bug(u64),
}

/// A source column out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "is no source: `chromestatus entry <id>`, `chromestatus search <term>`, \
     `chromestatus judged <id> <name>` or `bugzilla bug <id>`"
)]
pub struct Unsourced;

impl FromStr for Source {
    type Err = Unsourced;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let id = |word: &str| -> Result<u64, Unsourced> {
            if word.bytes().all(|byte| byte.is_ascii_digit()) {
                word.parse().map_err(|_| Unsourced)
            } else {
                Err(Unsourced)
            }
        };
        // The name a judged entry was listed by is the rest of the column,
        // as `listed` says it: never empty, nothing about it trimmed.
        if let Some(rest) = text.strip_prefix("chromestatus judged ") {
            let (entry, name) = rest.split_once(' ').ok_or(Unsourced)?;
            return if !name.is_empty() && listed(name) == name {
                Ok(Self::Judged {
                    id: id(entry)?,
                    name: name.to_owned(),
                })
            } else {
                Err(Unsourced)
            };
        }
        match text.split(' ').collect::<Vec<_>>().as_slice() {
            ["chromestatus", "entry", entry] => Ok(Self::Entry(id(entry)?)),
            ["chromestatus", "search", term]
                if !term.is_empty()
                    && term
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') =>
            {
                Ok(Self::Search((*term).to_owned()))
            }
            ["bugzilla", "bug", bug] => Ok(Self::Bug(id(bug)?)),
            _ => Err(Unsourced),
        }
    }
}

impl Source {
    /// The browser it speaks for.
    #[must_use]
    pub const fn browser(&self) -> &'static str {
        match self {
            Self::Entry(_) | Self::Search(_) | Self::Judged { .. } => "Chrome",
            Self::Bug(_) => "Firefox",
        }
    }

    /// What the items it finds are of, beside their roadmap row: its
    /// browser for a release shipped, [`JUDGED`] for an entry to judge.
    #[must_use]
    pub const fn upstream(&self) -> &'static str {
        match self {
            Self::Search(_) | Self::Judged { .. } => JUDGED,
            Self::Entry(_) | Self::Bug(_) => self.browser(),
        }
    }

    /// Its name among the days the watch read its sources.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Entry(id) => format!("{ENTRY}{id}"),
            Self::Search(term) => format!("chromestatus search {term}"),
            Self::Judged { id, name } => format!("chromestatus judged {id} {name}"),
            Self::Bug(id) => format!("bugzilla bug {id}"),
        }
    }

    /// Whether it judges chromestatus's entry `id`, listed as `name`: it
    /// is that entry, by whatever name, or it judged the entry under that
    /// name.
    #[must_use]
    pub fn judges(&self, id: u64, name: &str) -> bool {
        match self {
            Self::Entry(entry) => *entry == id,
            Self::Judged {
                id: judged,
                name: was,
            } => *judged == id && was == name,
            Self::Search(_) | Self::Bug(_) => false,
        }
    }

    /// The name chromestatus's entry `id` was judged under, where it
    /// judged that entry.
    #[must_use]
    pub fn judged_as(&self, id: u64) -> Option<&str> {
        match self {
            Self::Judged { id: judged, name } if *judged == id => Some(name),
            _ => None,
        }
    }
}

/// An entry's name as a search lists it and a judged row records it: on one
/// line, every control character a space, without the spaces around it --
/// a word of the row's column, which is no quoted value.
#[must_use]
pub fn listed(name: &str) -> String {
    let spaced: String = name
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    spaced.trim().to_owned()
}

/// A condition: the roadmap row whose work waits for it, a source that
/// says it, and the work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// The roadmap row: `M4.31`.
    pub row: String,
    /// Where it is read.
    pub source: Source,
    /// The work it asks once met.
    pub work: String,
}

/// Why [`LIST`] could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misdeclared {
    /// Its header declares no columns, or others.
    #[error("its header does not declare the list's columns")]
    Header(#[source] atomos_tsv::Undeclared),
    /// A line is no row of its columns.
    #[error(transparent)]
    Row(#[from] atomos_tsv::Refused),
    /// A row names no roadmap row.
    #[error("line {0} names no roadmap row, `M<milestone>.<row>`")]
    Roadmap(usize),
    /// A row's source is out of its form.
    #[error("line {line}'s source is out of its form")]
    Source {
        /// The line, from one.
        line: usize,
        /// Why.
        #[source]
        error: Unsourced,
    },
}

/// Whether `text` names a roadmap row: `M`, a number, `.`, a number.
fn is_row(text: &str) -> bool {
    let numbered = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    text.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, row)| numbered(milestone) && numbered(row))
}

/// The conditions the list `text` declares, in its order.
///
/// # Errors
///
/// [`Misdeclared`]: its header declares other columns, or a line is no
/// row, names no roadmap row or no source.
pub fn read(text: &str) -> Result<Vec<Condition>, Misdeclared> {
    FORM.declared(text).map_err(Misdeclared::Header)?;
    let mut conditions = Vec::new();
    for fields in FORM.rows(text) {
        let fields = fields?;
        let [row, source, work, _] = fields.values;
        if !is_row(row) {
            return Err(Misdeclared::Roadmap(fields.line));
        }
        conditions.push(Condition {
            row: row.to_owned(),
            source: source.parse().map_err(|error| Misdeclared::Source {
                line: fields.line,
                error,
            })?,
            work: work.to_owned(),
        });
    }
    Ok(conditions)
}

/// What the survey of a condition found: the items, the sources read and
/// those not read, each by its name, with why.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Surveyed {
    /// What it asks.
    pub found: Vec<Found>,
    /// The sources read.
    pub read: Vec<String>,
    /// The source not read, and why.
    pub unread: Option<(String, Unread)>,
}

/// The day a browser's release `release`, out on `published`, is due: the
/// intake's rule for a project that ships only in its newest release.
fn due(release: u32, published: Date, today: Date) -> Date {
    version::read("0")
        .ok()
        .zip(version::read(&release.to_string()).ok())
        .and_then(|(none, release)| {
            super::survey::due_of(Cadence::Major, &none, &release, published, false, today)
        })
        .unwrap_or(published)
}

/// The document at `url`, read through `upstreams`; where the server holds
/// none, why, in `none`'s words.
fn document(upstreams: &dyn Upstreams, url: &str, none: &str) -> Result<Vec<u8>, Unread> {
    upstreams
        .document(url)?
        .ok_or_else(|| Unread::new(url, none))
}

/// A survey under way: what it found, and the sources it read.
struct Survey<'a> {
    condition: &'a Condition,
    upstreams: &'a dyn Upstreams,
    today: Date,
    read: Vec<String>,
}

impl Survey<'_> {
    /// A source named `name` read, what `read` made of its document at
    /// `url`; where the server holds none, why, in `none`'s words.
    fn source<T, E: std::error::Error + 'static>(
        &mut self,
        name: String,
        url: &str,
        none: &str,
        read: impl FnOnce(&[u8]) -> Result<T, E>,
    ) -> Result<T, (String, Unread)> {
        let answered = document(self.upstreams, url, none)
            .and_then(|bytes| read(&bytes).map_err(unread_by(url)));
        match answered {
            Ok(answer) => {
                self.read.push(name);
                Ok(answer)
            }
            Err(unread) => Err((name, unread)),
        }
    }

    /// The item of `browser`'s release `release`, out on `published`, with
    /// `what` said of it.
    fn shipped(&self, release: u32, published: Date, what: &str) -> Found {
        let condition = self.condition;
        Found {
            key: Key::new(
                &condition.row,
                condition.source.browser(),
                &release.to_string(),
            ),
            urgency: Urgency::Routine,
            due: due(release, published, self.today),
            what: format!("{what}: {}", condition.work),
        }
    }

    /// What chromestatus's entry `id` says.
    fn entry(&mut self, id: u64) -> Result<Vec<Found>, (String, Unread)> {
        let url = format!("{CHROMESTATUS}/api/v0/features/{id}");
        let name = self.condition.source.name();
        let anew = "find the feature anew by its search, and record its entry";
        let feature = self.source(
            name.clone(),
            &url,
            &format!("chromestatus holds no entry {id}: {anew}"),
            feature::read,
        )?;
        let moved = if feature.id != id {
            Some(format!("it answers entry {}: {anew}", feature.id))
        } else if feature.deleted {
            Some(format!("chromestatus holds entry {id} deleted: {anew}"))
        } else {
            None
        };
        if let Some(why) = moved {
            return Err((name, Unread::new(&url, why)));
        }
        if !feature.enabled {
            return Ok(Vec::new());
        }
        let Some(milestone) = feature.first_milestone() else {
            return Err((
                name,
                Unread::new(
                    &url,
                    format!(
                        "entry {id} is {} and names no milestone: record the entry that does",
                        feature.status
                    ),
                ),
            ));
        };
        let url = format!("{CHROMESTATUS}/api/v0/channels?start={milestone}&end={milestone}");
        let days = self.source(
            format!("chromestatus schedule {milestone}"),
            &url,
            "chromestatus holds no schedule there",
            schedule::read,
        )?;
        let stable = days.get(&milestone).copied().ok_or_else(|| {
            (
                format!("chromestatus schedule {milestone}"),
                Unread::new(&url, format!("its schedule names no milestone {milestone}")),
            )
        })?;
        if stable > self.today {
            return Ok(Vec::new());
        }
        Ok(vec![self.shipped(
            milestone,
            stable,
            &format!(
                "Chrome {milestone} reached the stable channel on {stable} with chromestatus's \
                 entry {id}, \"{}\", {} ({})",
                feature.name,
                feature.status,
                feature.platforms()
            ),
        )])
    }

    /// The entries chromestatus's search for `term` lists that no row of
    /// `conditions` judges under the name the search lists them by.
    fn search(
        &mut self,
        term: &str,
        conditions: &[Condition],
    ) -> Result<Vec<Found>, (String, Unread)> {
        let url = format!(
            "{CHROMESTATUS}/api/v0/features?q={term}&num={}",
            search::LISTED
        );
        let entries = self.source(
            self.condition.source.name(),
            &url,
            "chromestatus holds no search there",
            search::read,
        )?;
        let row = &self.condition.row;
        let rows = || conditions.iter().filter(|condition| condition.row == *row);
        Ok(entries
            .into_iter()
            .filter_map(|entry| {
                let (id, name) = (entry.id, listed(&entry.name));
                if rows().any(|condition| condition.source.judges(id, &name)) {
                    return None;
                }
                let judged: Vec<String> = rows()
                    .filter_map(|condition| condition.source.judged_as(id))
                    .map(|was| format!("\"{was}\""))
                    .collect();
                let lists = if judged.is_empty() {
                    format!("entry {id}, \"{name}\", which no row of {LIST} judges")
                } else {
                    format!(
                        "entry {id} as \"{name}\", judged under {}: judge it again",
                        judged.join(", ")
                    )
                };
                Some(Found {
                    key: Key::new(row, JUDGED, &format!("{JUDGED_ENTRY}{id}")),
                    urgency: Urgency::Routine,
                    due: self.today,
                    what: format!(
                        "chromestatus's search for {term} lists {lists}: if it is {row}'s \
                         condition, record it as `{ENTRY}{id}`; if not, as `chromestatus judged \
                         {id} {name}`"
                    ),
                })
            })
            .collect())
    }

    /// What Bugzilla's bug `id` says.
    fn bug(&mut self, id: u64) -> Result<Vec<Found>, (String, Unread)> {
        let url = format!("{BUGZILLA}/rest/bug/{id}?include_fields={}", bug::FIELDS);
        let name = self.condition.source.name();
        let bug = self.source(
            name.clone(),
            &url,
            &format!("Bugzilla holds no bug {id}"),
            bug::read,
        )?;
        if bug.id != id {
            return Err((
                name,
                Unread::new(&url, format!("it answers bug {}", bug.id)),
            ));
        }
        if let Some(duplicated) = bug.dupe_of.filter(|_| bug.resolution == "DUPLICATE") {
            return Err((
                name,
                Unread::new(
                    &url,
                    format!("bug {id} is a duplicate of bug {duplicated}: record that bug"),
                ),
            ));
        }
        if bug.resolved() && !bug.fixed() {
            return Err((
                name,
                Unread::new(
                    &url,
                    format!(
                        "bug {id} is resolved {}: it ships nothing; record the bug that tracks the \
                         condition now",
                        bug.resolution
                    ),
                ),
            ));
        }
        if !bug.fixed() {
            return Ok(Vec::new());
        }
        let Some(release) = bug.release() else {
            return Err((
                name,
                Unread::new(
                    &url,
                    format!(
                        "bug {id} is fixed in {}, no release: record the bug that names its release",
                        bug.target_milestone
                    ),
                ),
            ));
        };
        let releases = self.source(
            FIREFOX_RELEASES_SOURCE.to_owned(),
            FIREFOX_RELEASES,
            "Mozilla holds no list of Firefox's releases there",
            releases::read,
        )?;
        let Some(published) = releases.day(release).filter(|day| *day <= self.today) else {
            return Ok(Vec::new());
        };
        Ok(vec![self.shipped(
            release,
            published,
            &format!(
                "Firefox {release} came out on {published} with Bugzilla's bug {id}, \"{}\", {} {} \
                 in {}",
                bug.summary, bug.status, bug.resolution, bug.target_milestone
            ),
        )])
    }
}

/// What `condition`, one of `conditions`, asks on `today`, read through
/// `upstreams`.
#[must_use]
pub fn survey(
    condition: &Condition,
    conditions: &[Condition],
    upstreams: &dyn Upstreams,
    today: Date,
) -> Surveyed {
    let mut survey = Survey {
        condition,
        upstreams,
        today,
        read: Vec::new(),
    };
    let found = match &condition.source {
        Source::Entry(id) => survey.entry(*id),
        Source::Search(term) => survey.search(term, conditions),
        Source::Judged { .. } => Ok(Vec::new()),
        Source::Bug(id) => survey.bug(*id),
    };
    let (found, unread) = match found {
        Ok(found) => (found, None),
        Err(unread) => (Vec::new(), Some(unread)),
    };
    Surveyed {
        found,
        read: survey.read,
        unread,
    }
}

/// What every condition of a list asked of a run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// The items found.
    pub found: Vec<Found>,
    /// The sources read, none of them unread.
    pub read: BTreeSet<String>,
    /// What the items kept as they were are of -- a roadmap row and a
    /// browser, or [`JUDGED`] -- where a source of theirs was not read.
    pub kept: BTreeSet<(String, String)>,
    /// The sources not read, each with why, said whole.
    pub unread: BTreeMap<String, String>,
}

/// What every condition of `conditions` asks on `today`, read through
/// `upstreams`.
#[must_use]
pub fn ask(conditions: &[Condition], upstreams: &dyn Upstreams, today: Date) -> Asked {
    let mut asked = Asked::default();
    for condition in conditions {
        let surveyed = survey(condition, conditions, upstreams, today);
        asked.found.extend(surveyed.found);
        asked.read.extend(surveyed.read);
        if let Some((source, unread)) = surveyed.unread {
            asked.kept.insert((
                condition.row.clone(),
                condition.source.upstream().to_owned(),
            ));
            asked.unread.insert(source, atomos_error::said(&unread));
        }
    }
    // A source read for one condition and not for another is unread.
    asked
        .read
        .retain(|source| !asked.unread.contains_key(source));
    asked
}

/// Whether `conditions` still ask what the item `key`, found no more, is
/// of -- `None` where it is no condition's, or of one the list declares no
/// more: a release shipped is asked while the row declares its browser's
/// condition, and withdrawn where none finds it; an entry to judge is asked
/// no more once no search lists it unjudged.
#[must_use]
pub fn asks(conditions: &[Condition], key: &Key) -> Option<bool> {
    if key.upstream == JUDGED && is_row(&key.directory) {
        return Some(false);
    }
    conditions
        .iter()
        .any(|condition| {
            condition.row == key.directory && condition.source.upstream() == key.upstream
        })
        .then_some(true)
}

#[cfg(test)]
mod tests {
    //! The conditions' list and each source's reading, against the answers
    //! the sources gave on 2026-12-29 (`tests/fixtures/watch/`, each
    //! reader's tests say how recorded) served by a stand-in of the
    //! network; the oracle is roadmap M24.85's words and the intake's rule.

    use std::collections::BTreeMap;

    use jiff::civil::{Date, date};

    use super::{
        BUGZILLA, CHROMESTATUS, Condition, FIREFOX_RELEASES, FIREFOX_RELEASES_SOURCE, JUDGED,
        Misdeclared, Source, Surveyed, Unsourced, asks, due, listed, read, survey,
    };
    use crate::watch::feeds::{Commit, Entry, Tag};
    use crate::watch::items::{Key, Urgency};
    use crate::watch::upstreams::{Files, Unread, Upstreams};

    /// The day the answers were recorded.
    const TODAY: Date = date(2026, 12, 29);

    const WORK: &str = "move the internal CA to ML-DSA (M4.31; Q-413)";

    const KYBER: &str =
        include_str!("../../tests/fixtures/watch/chromestatus-entry-5257822742249472.json");
    const WEBCRYPTO: &str =
        include_str!("../../tests/fixtures/watch/chromestatus-entry-5198951632470016.json");
    const SEARCH: &str = include_str!("../../tests/fixtures/watch/chromestatus-search-ML-DSA.json");
    const SCHEDULE_124: &str =
        include_str!("../../tests/fixtures/watch/chromestatus-channels-124-125.json");
    const SCHEDULE_170: &str =
        include_str!("../../tests/fixtures/watch/chromestatus-channels-170.json");
    const TRAINS: &str = include_str!("../../tests/fixtures/watch/bugzilla-bug-2100583.json");
    const CERTIFICATES: &str = include_str!("../../tests/fixtures/watch/bugzilla-bug-2092696.json");
    const DUPLICATE: &str = include_str!("../../tests/fixtures/watch/bugzilla-bug-2090536.json");
    const OPEN: &str = include_str!("../../tests/fixtures/watch/bugzilla-bug-2105915.json");
    const RELEASES: &str =
        include_str!("../../tests/fixtures/watch/product-details-firefox-major-releases.json");

    /// The network as the sources answered: each document by its URL, none
    /// where the server held none; any other question unread.
    struct Answers(BTreeMap<String, Option<String>>);

    fn unread(what: &str) -> Unread {
        Unread::new(what, "not served")
    }

    impl Upstreams for Answers {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            Err(unread(name))
        }

        fn release(&self, name: &str, _version: &str, _checksum: &str) -> Result<Files, Unread> {
            Err(unread(name))
        }

        fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
            Err(unread(url))
        }

        fn commits(&self, url: &str, _since: &str) -> Result<Vec<Commit>, Unread> {
            Err(unread(url))
        }

        fn tree(&self, url: &str, _revision: &str, _units: &[String]) -> Result<Files, Unread> {
            Err(unread(url))
        }

        fn answers_at(&self, url: &str) -> Result<String, Unread> {
            Err(unread(url))
        }

        fn document(&self, url: &str) -> Result<Option<Vec<u8>>, Unread> {
            self.0
                .get(url)
                .map(|answer| answer.as_ref().map(|text| text.as_bytes().to_vec()))
                .ok_or_else(|| unread(url))
        }
    }

    fn entry_url(id: u64) -> String {
        format!("{CHROMESTATUS}/api/v0/features/{id}")
    }

    fn schedule_url(milestone: u32) -> String {
        format!("{CHROMESTATUS}/api/v0/channels?start={milestone}&end={milestone}")
    }

    fn search_url(term: &str) -> String {
        format!("{CHROMESTATUS}/api/v0/features?q={term}&num=500")
    }

    fn bug_url(id: u64) -> String {
        format!(
            "{BUGZILLA}/rest/bug/{id}?include_fields=id,summary,status,resolution,dupe_of,target_milestone"
        )
    }

    /// The answers as the sources gave them, with `changes` over them.
    fn answers(changes: &[(String, Option<String>)]) -> Answers {
        let mut answers: BTreeMap<String, Option<String>> = [
            (entry_url(5_257_822_742_249_472), Some(KYBER.to_owned())),
            (entry_url(5_198_951_632_470_016), Some(WEBCRYPTO.to_owned())),
            (entry_url(1), None),
            (schedule_url(124), Some(SCHEDULE_124.to_owned())),
            (schedule_url(170), Some(SCHEDULE_170.to_owned())),
            (search_url("ML-DSA"), Some(SEARCH.to_owned())),
            (bug_url(2_100_583), Some(TRAINS.to_owned())),
            (bug_url(2_092_696), Some(CERTIFICATES.to_owned())),
            (bug_url(2_090_536), Some(DUPLICATE.to_owned())),
            (bug_url(2_105_915), Some(OPEN.to_owned())),
            (bug_url(1), None),
            (FIREFOX_RELEASES.to_owned(), Some(RELEASES.to_owned())),
        ]
        .into();
        answers.extend(changes.iter().cloned());
        Answers(answers)
    }

    fn condition(source: &str) -> Condition {
        Condition {
            row: "M4.31".to_owned(),
            source: source.parse().expect("a source"),
            work: WORK.to_owned(),
        }
    }

    fn surveyed(source: &str, answers: &Answers) -> Surveyed {
        let condition = condition(source);
        survey(&condition, std::slice::from_ref(&condition), answers, TODAY)
    }

    /// Why a survey of `source` could not read it, said whole.
    fn why(source: &str, answers: &Answers) -> String {
        let surveyed = surveyed(source, answers);
        assert_eq!(surveyed.found, []);
        let (_, unread) = surveyed.unread.expect("unread");
        atomos_error::said(&unread)
    }

    const LIST: &str = "# The conditions.\n# kind: data\n# columns:\trow\tsource\twork\twhy\n";

    /// Verifies: REQ-DEP-281, REQ-DEP-283.
    /// Technique: syntax -- the list read by its columns, a row each
    /// source's form, a judged entry's name the rest of its column; each
    /// refusal: another header, a row of too few columns, no roadmap row,
    /// each source out of its form, a judged entry without a name or with
    /// one not as a search lists it.
    #[test]
    fn the_list_declares_each_condition_by_its_row_and_its_source() {
        let text = format!(
            "{LIST}M4.31\tchromestatus search ML-DSA\t{WORK}\tChrome's\n\
             M4.31\tchromestatus entry 5257822742249472\t{WORK}\tChrome's entry\n\
             M12.7\tbugzilla bug 2100583\tdo it\tFirefox's\n\
             M4.31\tchromestatus judged 1 \"Algorithm\"  Updates, in: WebCrypto\t{WORK}\tnot it\n"
        );
        let conditions = read(&text).expect("read");
        assert_eq!(
            conditions
                .iter()
                .map(|condition| (
                    condition.row.as_str(),
                    condition.source.browser(),
                    condition.source.name()
                ))
                .collect::<Vec<_>>(),
            [
                ("M4.31", "Chrome", "chromestatus search ML-DSA".to_owned()),
                (
                    "M4.31",
                    "Chrome",
                    "chromestatus entry 5257822742249472".to_owned()
                ),
                ("M12.7", "Firefox", "bugzilla bug 2100583".to_owned()),
                (
                    "M4.31",
                    "Chrome",
                    "chromestatus judged 1 \"Algorithm\"  Updates, in: WebCrypto".to_owned()
                ),
            ]
        );
        assert_eq!(conditions[0].source, Source::Search("ML-DSA".to_owned()));
        assert_eq!(
            conditions[3].source,
            Source::Judged {
                id: 1,
                name: "\"Algorithm\"  Updates, in: WebCrypto".to_owned(),
            }
        );
        assert_eq!(conditions[2].work, "do it");
        assert_eq!(read(LIST), Ok(Vec::new()));
        assert!(matches!(
            read("# kind: data\n# columns:\trow\twhy\n"),
            Err(Misdeclared::Header(_))
        ));
        assert!(matches!(
            read(&format!("{LIST}M4.31\tbugzilla bug 1\n")),
            Err(Misdeclared::Row(_))
        ));
        for row in ["4.31", "M4", "M.31", "M4.", "Mx.31", "M4.3a"] {
            assert_eq!(
                read(&format!("{LIST}{row}\tbugzilla bug 1\tw\twhy\n")),
                Err(Misdeclared::Roadmap(4)),
                "{row}"
            );
        }
        assert_eq!(
            read(&format!("{LIST}M4.31\tbugzilla 1\tw\twhy\n"))
                .map_err(|error| atomos_error::said(&error)),
            Err(format!("line 4's source is out of its form: {Unsourced}"))
        );
        for source in [
            "bugzilla bug x1",
            "bugzilla bug +1",
            "bugzilla bug 99999999999999999999",
            "chromestatus entry",
            "chromestatus search ML DSA",
            "chromestatus search ML/DSA",
            "chromestatus search ML-DSA judged 1",
            "chromestatus search ML-DSA more",
            "chromestatus  entry 1",
            "chromestatus search ",
            "chromestatus judged",
            "chromestatus judged 1",
            "chromestatus judged 1 ",
            "chromestatus judged x WebCrypto",
            "chromestatus judged  WebCrypto",
            "chromestatus judged 1  WebCrypto",
            "chromestatus judged 1 WebCrypto ",
            "chromestatus judged 1 Web\u{7}Crypto",
            "webkit bug 1",
        ] {
            assert_eq!(source.parse::<Source>(), Err(Unsourced), "{source}");
        }
    }

    /// Verifies: REQ-DEP-282.
    /// Technique: partition over recorded answers -- Firefox's bug of ML-DSA in
    /// TLS on every channel, fixed in 164, which Mozilla lists not yet: nothing
    /// said, both sources read; its bug of ML-DSA certificates, fixed in 162,
    /// out on 2026-12-08: a routine item of M4.31, due a week later.
    #[test]
    fn a_bug_fixed_in_a_release_out_is_an_item_and_one_not_yet_out_nothing() {
        let answers = answers(&[]);
        assert_eq!(
            surveyed("bugzilla bug 2100583", &answers),
            Surveyed {
                found: Vec::new(),
                read: vec![
                    "bugzilla bug 2100583".to_owned(),
                    FIREFOX_RELEASES_SOURCE.to_owned()
                ],
                unread: None,
            }
        );
        let shipped = surveyed("bugzilla bug 2092696", &answers);
        assert_eq!(shipped.unread, None);
        assert_eq!(shipped.found.len(), 1, "{:?}", shipped.found);
        let found = shipped.found.first().expect("an item");
        assert_eq!(found.key, Key::new("M4.31", "Firefox", "162"));
        assert_eq!(
            (found.urgency, found.due),
            (Urgency::Routine, date(2026, 12, 15))
        );
        assert_eq!(
            found.what,
            format!(
                "Firefox 162 came out on 2026-12-08 with Bugzilla's bug 2092696, \"Support ML-DSA \
                 certificates\", RESOLVED FIXED in 162 Branch: {WORK}"
            )
        );
        // An open bug ships nothing, and no list of releases is read for it.
        assert_eq!(
            surveyed("bugzilla bug 2105915", &answers),
            Surveyed {
                found: Vec::new(),
                read: vec!["bugzilla bug 2105915".to_owned()],
                unread: None,
            }
        );
    }

    /// Verifies: REQ-DEP-282.
    /// Technique: partition over recorded answers -- `X25519Kyber768`'s entry,
    /// enabled by default from desktop 124, stable since 2024-04-16: Chrome
    /// ships it; the `WebCrypto` algorithms' entry, proposed, milestones named
    /// all the same: nothing; an entry enabled from a milestone not yet stable
    /// (170, planned for 2027-05-25): nothing.
    #[test]
    fn an_entry_enabled_in_a_stable_milestone_is_an_item_and_one_not_yet_nothing() {
        let answers = answers(&[]);
        let shipped = surveyed("chromestatus entry 5257822742249472", &answers);
        assert_eq!(
            shipped.read,
            [
                "chromestatus entry 5257822742249472",
                "chromestatus schedule 124"
            ]
        );
        assert_eq!(shipped.found.len(), 1, "{:?}", shipped.found);
        let found = shipped.found.first().expect("an item");
        assert_eq!(found.key, Key::new("M4.31", "Chrome", "124"));
        assert_eq!(found.due, date(2024, 4, 23));
        assert_eq!(
            found.what,
            format!(
                "Chrome 124 reached the stable channel on 2024-04-16 with chromestatus's entry \
                 5257822742249472, \"X25519Kyber768 key encapsulation for TLS\", Enabled by \
                 default (desktop 124, Android none, WebView none, iOS none): {WORK}"
            )
        );
        let proposed = surveyed("chromestatus entry 5198951632470016", &answers);
        assert_eq!(
            (proposed.found, proposed.read, proposed.unread),
            (
                Vec::new(),
                vec!["chromestatus entry 5198951632470016".to_owned()],
                None
            )
        );
        let coming = self::answers(&[(
            entry_url(5_257_822_742_249_472),
            Some(KYBER.replace("\"desktop\": 124", "\"desktop\": 170")),
        )]);
        let planned = surveyed("chromestatus entry 5257822742249472", &coming);
        assert_eq!((planned.found, planned.unread), (Vec::new(), None));
        assert_eq!(planned.read[1], "chromestatus schedule 170");
        // An entry renamed is the same entry: its item the same, said with
        // the name the entry has now.
        let renamed = self::answers(&[(
            entry_url(5_257_822_742_249_472),
            Some(KYBER.replace(
                "X25519Kyber768 key encapsulation for TLS",
                "X25519MLKEM768 in TLS",
            )),
        )]);
        let found = surveyed("chromestatus entry 5257822742249472", &renamed).found;
        assert_eq!(
            found.iter().map(|found| &found.key).collect::<Vec<_>>(),
            [&Key::new("M4.31", "Chrome", "124")]
        );
        assert!(
            found[0]
                .what
                .contains("5257822742249472, \"X25519MLKEM768 in TLS\"")
        );
    }

    /// Verifies: REQ-DEP-283.
    /// Technique: partition over a recorded answer -- chromestatus's search for
    /// ML-DSA lists the `WebCrypto` algorithms' entry: judged by no row, an
    /// item to judge, due the day found; judged by a row of the search's
    /// roadmap row under the name listed, or recorded as its entry,
    /// nothing; judged by another roadmap row's, or under another name --
    /// the entry renamed since -- an item to judge, again; a judged row
    /// reads nothing.
    #[test]
    fn an_entry_a_search_lists_that_no_row_judges_is_an_item_to_judge() {
        let answers = answers(&[]);
        let found = surveyed("chromestatus search ML-DSA", &answers).found;
        assert_eq!(
            found
                .iter()
                .map(|found| (&found.key, found.urgency, found.due))
                .collect::<Vec<_>>(),
            [(
                &Key::new("M4.31", JUDGED, "entry 5198951632470016"),
                Urgency::Routine,
                TODAY
            )]
        );
        assert_eq!(
            found[0].what,
            "chromestatus's search for ML-DSA lists entry 5198951632470016, \"Algorithm Updates in \
             WebCrypto\", which no row of ci/watched-conditions.tsv judges: if it is M4.31's \
             condition, record it as `chromestatus entry 5198951632470016`; if not, as \
             `chromestatus judged 5198951632470016 Algorithm Updates in WebCrypto`"
        );
        let search = condition("chromestatus search ML-DSA");
        let judged =
            condition("chromestatus judged 5198951632470016 Algorithm Updates in WebCrypto");
        let recorded = condition("chromestatus entry 5198951632470016");
        let found = |conditions: &[Condition], answers: &Answers| {
            survey(&search, conditions, answers, TODAY).found
        };
        assert_eq!(found(&[search.clone(), judged.clone()], &answers), []);
        assert_eq!(found(&[search.clone(), recorded.clone()], &answers), []);
        // A row of another roadmap row judges nothing of this one.
        for other in [&judged, &recorded] {
            let elsewhere = Condition {
                row: "M9.1".to_owned(),
                ..other.clone()
            };
            assert_eq!(found(&[search.clone(), elsewhere], &answers).len(), 1);
        }
        // The entry renamed in place, its scope widened: judged under its
        // old name, it is judged again; the entry recorded as the
        // condition's is it by any name.
        let widened = self::answers(&[(
            search_url("ML-DSA"),
            Some(SEARCH.replace(
                "Algorithm Updates in WebCrypto",
                " ML-DSA in\\tTLS certificates ",
            )),
        )]);
        let again = found(&[search.clone(), judged.clone()], &widened);
        assert_eq!(
            again
                .iter()
                .map(|found| (&found.key, found.due))
                .collect::<Vec<_>>(),
            [(&Key::new("M4.31", JUDGED, "entry 5198951632470016"), TODAY)]
        );
        assert_eq!(
            again[0].what,
            "chromestatus's search for ML-DSA lists entry 5198951632470016 as \"ML-DSA in TLS \
             certificates\", judged under \"Algorithm Updates in WebCrypto\": judge it again: if \
             it is M4.31's condition, record it as `chromestatus entry 5198951632470016`; if not, \
             as `chromestatus judged 5198951632470016 ML-DSA in TLS certificates`"
        );
        assert_eq!(found(&[search.clone(), recorded], &widened), []);
        let rejudged = condition("chromestatus judged 5198951632470016 ML-DSA in TLS certificates");
        assert_eq!(
            found(&[search.clone(), judged.clone(), rejudged], &widened),
            []
        );
        assert_eq!(
            surveyed(
                "chromestatus judged 5198951632470016 Algorithm Updates in WebCrypto",
                &answers
            ),
            Surveyed::default()
        );
        assert_eq!(listed(" a\tb\n"), "a b");
        assert_eq!(
            judged.source.judged_as(5_198_951_632_470_016),
            Some("Algorithm Updates in WebCrypto")
        );
        assert_eq!(judged.source.judged_as(1), None);
        assert_eq!(search.source.judged_as(5_198_951_632_470_016), None);
    }

    /// Verifies: REQ-DEP-281, REQ-DEP-283.
    /// Technique: fault injection -- each source that no longer says the
    /// condition, or says what the watch cannot judge, said unread with
    /// what to record: an entry chromestatus holds no more, holds deleted,
    /// answers under another id, or enables with no milestone; a schedule
    /// without its milestone; a search cut short; a bug Bugzilla holds
    /// not, a duplicate, one resolved otherwise than fixed, one fixed in no
    /// release, an answer of another bug; Firefox's releases not held; and
    /// a source that does not answer.
    #[test]
    fn a_source_that_no_longer_says_the_condition_is_said_unread() {
        let answers = answers(&[]);
        assert!(why("chromestatus entry 1", &answers).ends_with(
            "could not be read: chromestatus holds no entry 1: find the feature anew by its \
                 search, and record its entry"
        ));
        let deleted = self::answers(&[(
            entry_url(5_257_822_742_249_472),
            Some(KYBER.replace("\"deleted\": false", "\"deleted\": true")),
        )]);
        assert!(
            why("chromestatus entry 5257822742249472", &deleted).ends_with(
                "chromestatus holds entry 5257822742249472 deleted: find the feature anew by its \
             search, and record its entry"
            )
        );
        let merged =
            self::answers(&[(entry_url(5_257_822_742_249_472), Some(WEBCRYPTO.to_owned()))]);
        assert!(
            why("chromestatus entry 5257822742249472", &merged)
                .ends_with("it answers entry 5198951632470016: find the feature anew by its search, and record its entry")
        );
        let unnamed = self::answers(&[(
            entry_url(5_257_822_742_249_472),
            Some(KYBER.replace("\"desktop\": 124", "\"desktop\": null")),
        )]);
        assert!(
            why("chromestatus entry 5257822742249472", &unnamed).ends_with(
                "entry 5257822742249472 is Enabled by default and names no milestone: record the \
             entry that does"
            )
        );
        let elsewhere = self::answers(&[(schedule_url(124), Some(SCHEDULE_170.to_owned()))]);
        assert!(
            why("chromestatus entry 5257822742249472", &elsewhere)
                .ends_with("its schedule names no milestone 124")
        );
        let unscheduled = self::answers(&[(schedule_url(124), None)]);
        assert!(
            why("chromestatus entry 5257822742249472", &unscheduled)
                .ends_with("chromestatus holds no schedule there")
        );
        let cut = self::answers(&[(
            search_url("ML-DSA"),
            Some(SEARCH.replace("\"total_count\": 1", "\"total_count\": 9")),
        )]);
        assert!(
            why("chromestatus search ML-DSA", &cut)
                .ends_with("it lists 1 of the 9 entries it counts")
        );
        let unsearched = self::answers(&[(search_url("ML-DSA"), None)]);
        assert!(why("chromestatus search ML-DSA", &unsearched).ends_with("holds no search there"));
        assert!(why("bugzilla bug 1", &answers).ends_with("Bugzilla holds no bug 1"));
        assert!(
            why("bugzilla bug 2090536", &answers)
                .ends_with("bug 2090536 is a duplicate of bug 2086058: record that bug")
        );
        let refused = self::answers(&[(
            bug_url(2_090_536),
            Some(DUPLICATE.replace("DUPLICATE", "WONTFIX")),
        )]);
        assert!(why("bugzilla bug 2090536", &refused).ends_with(
            "bug 2090536 is resolved WONTFIX: it ships nothing; record the bug that tracks the \
             condition now"
        ));
        let another = self::answers(&[(bug_url(2_090_536), Some(TRAINS.to_owned()))]);
        assert!(why("bugzilla bug 2090536", &another).ends_with("it answers bug 2100583"));
        let unreleased = self::answers(&[(
            bug_url(2_100_583),
            Some(TRAINS.replace("164 Branch", "---")),
        )]);
        assert!(why("bugzilla bug 2100583", &unreleased).ends_with(
            "bug 2100583 is fixed in ---, no release: record the bug that names its release"
        ));
        let unlisted = self::answers(&[(FIREFOX_RELEASES.to_owned(), None)]);
        let surveyed = surveyed("bugzilla bug 2092696", &unlisted);
        assert_eq!(surveyed.read, ["bugzilla bug 2092696"]);
        assert_eq!(
            surveyed.unread.map(|(source, _)| source),
            Some(FIREFOX_RELEASES_SOURCE.to_owned())
        );
        let unparsed = self::answers(&[(bug_url(2_092_696), Some("[".to_owned()))]);
        assert!(why("bugzilla bug 2092696", &unparsed).contains("is not of its form"));
        let silent = Answers(BTreeMap::new());
        assert!(why("bugzilla bug 2092696", &silent).ends_with("not served"));
    }

    /// Verifies: REQ-DEP-283.
    /// Technique: partition -- of an item found no more: a release while
    /// its row declares the browser's condition, asked; one of a row or a
    /// browser declared no more, none; an entry to judge, asked no more,
    /// but where it is of no roadmap row, none; what each source's items
    /// are of.
    #[test]
    fn a_condition_s_item_is_asked_while_the_list_declares_it() {
        let conditions = [
            condition("bugzilla bug 2100583"),
            condition("chromestatus search ML-DSA"),
            condition("chromestatus judged 7 Not it"),
        ];
        assert_eq!(
            asks(&conditions, &Key::new("M4.31", "Firefox", "164")),
            Some(true)
        );
        assert_eq!(
            asks(&conditions, &Key::new("M4.32", "Firefox", "164")),
            None
        );
        assert_eq!(asks(&conditions, &Key::new("M4.31", "Chrome", "124")), None);
        let entry = [condition("chromestatus entry 7")];
        assert_eq!(
            asks(&entry, &Key::new("M4.31", "Chrome", "124")),
            Some(true)
        );
        assert_eq!(
            asks(&conditions, &Key::new("M4.31", JUDGED, "entry 8")),
            Some(false)
        );
        assert_eq!(
            asks(&[], &Key::new("M4.31", JUDGED, "entry 8")),
            Some(false)
        );
        assert_eq!(
            asks(&conditions, &Key::new("crates/atomos-a", JUDGED, "1.0")),
            None
        );
        assert_eq!(
            conditions
                .iter()
                .chain(&entry)
                .map(|condition| condition.source.upstream())
                .collect::<Vec<_>>(),
            ["Firefox", JUDGED, JUDGED, "Chrome"]
        );
        assert!(!condition("bugzilla bug 7").source.judges(7, "Not it"));
        assert!(!conditions[1].source.judges(7, "Not it"));
    }

    /// Verifies: REQ-DEP-282.
    /// Technique: boundary -- the intake's rule for a browser's release:
    /// out a week or more ago, due a week after it came out; out within
    /// the week, due when the week ends.
    #[test]
    fn a_release_is_due_a_week_after_it_came_out() {
        assert_eq!(due(162, date(2026, 12, 8), TODAY), date(2026, 12, 15));
        assert_eq!(due(164, date(2026, 12, 22), TODAY), date(2026, 12, 29));
        assert_eq!(due(164, date(2026, 12, 25), TODAY), date(2027, 1, 1));
    }
}
