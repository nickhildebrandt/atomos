// SPDX-License-Identifier: Apache-2.0

//! Which mirror a build machine takes Debian's archive from: its own word,
//! or the fastest honest one it found ([decision 0357], Q-635 Q2).
//!
//! - **The build machine's word stands.** An archive it names a mirror of in
//!   [`VARIABLE`] -- `debian=http://mirror.example/debian` -- is taken from
//!   it alone, and nothing is raced for it ([`Setting`]).
//! - **Otherwise the candidates are raced on a file the build needs
//!   anyway.** The release's own signed release file,
//!   `debian/dists/trixie/InRelease`, is asked of every candidate at once:
//!   Debian's content delivery network, and the official mirror of the
//!   country of the build machine's time zone (`ftp.<country>.debian.org`,
//!   Debian's own name for a country's mirror). **The first answer that
//!   holds wins**: signed by the keys the module carries, of the suite its
//!   path names, inside its own dates, no older than the newest this build
//!   machine verified -- and no older than Debian's network's own answer
//!   in the same race, so that a mirror that froze or withholds never wins
//!   by being near ([`race`]). Every other candidate is let go: nobody waits
//!   for its answer.
//! - **The winner is remembered per build machine**, in its store, and
//!   raced again after [`EXPIRY`] -- a week, the most the owner accepts a
//!   stuck mirror to hold back what is not a security update
//!   (2026-12-21 07:50) -- or at the next build after one to which it
//!   gave no answer the build took, or answered its release file more
//!   than [`SLOWER`] times as slowly as when it won ([`Chosen::judged`]).
//!
//! Integrity is the same whichever wins: every byte is held to what Debian
//! signed by whoever asked, and Debian's network stands behind every raced
//! mirror; a named one stands alone ([`super::Mirrors::places`]).
//!
//! [decision 0357]: ../../../../docs/decisions/0357-the-archive-mirror-is-the-build-machine-s.md

use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime};

use atomos_uri::Reference;
use serde::{Deserialize, Serialize};

use super::{ADDRESS, ARCHIVES, Mirrors, NETWORK, RACED, WHY};
use crate::store::Cache;
use crate::upstream::Unfetched;

/// How long a winner stands before it is raced again: a week, the most a
/// stuck mirror may hold back an update that is not a security update (the
/// owner, 2026-12-21 07:50); the security archive is never raced.
pub const EXPIRY: Duration = Duration::from_hours(7 * 24);

/// How long a winner no answer of Debian's network held stands: this build
/// and an hour, so that a machine whose network answers nothing races
/// again soon, but not at every build.
pub const UNCOMPARED: Duration = Duration::from_hours(1);

/// How long a race waits for an answer that holds: a release file of a few
/// hundred kilobytes arrives in a second or two on the slowest line a build
/// runs on, and a race nobody won leaves the build with Debian's network,
/// which is a candidate itself.
pub const RACE: Duration = Duration::from_secs(20);

/// How many times as slowly as when it won the remembered mirror may answer
/// its release file before it is raced again: the same file each build, so
/// that the time it takes is its line's, measured without a byte more.
pub const SLOWER: u32 = 3;

/// Below this, how long a release file took says nothing of a mirror's
/// line: round trips and the scheduler's own turns.
pub const MEASURED_FROM: Duration = Duration::from_millis(250);

/// The environment variable a build machine names its mirrors in, as
/// [`read`] reads them: every command of atomos that fetches from Debian's
/// archives takes it, as it takes the proxy variables.
pub const VARIABLE: &str = "ATOMOS_MIRROR";

/// The debug line of a mirror a cache would not forget, raced again only
/// in a week: the mirror ([`ADDRESS`]) and why ([`WHY`]).
const MIRROR_NOT_FORGOTTEN: &str = "a mirror not forgotten";

/// The debug line of a race's winner a cache would not keep, raced anew by
/// the next build: the winner ([`ADDRESS`]) and why ([`WHY`]).
const MIRROR_WINNER_NOT_KEPT: &str = "the race's winner not kept";

/// The debug line of a candidate that lost a race by its answer: the file
/// it was asked for ([`ADDRESS`]) and why ([`WHY`]).
const MIRROR_RACE_LOST: &str = "a mirror lost the race";

/// What a build machine says of where it reaches Debian's archives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Setting {
    /// Each archive it names a mirror of itself, by name, with the address
    /// its `dists` and `pool` are under.
    pub named: BTreeMap<String, String>,
    /// The country whose official mirror is raced for the archive
    /// [`RACED`] where it is not named, beside Debian's network: the one
    /// of the machine's time zone's reference location, which tzdata's
    /// `zone1970.tab` lists first. None for a zone no country keeps
    /// (`Etc/UTC`), which races nothing: Debian's network alone.
    pub country: Option<String>,
}

impl Setting {
    /// The mirrors it names, each the only place its archive is asked;
    /// every other archive from Debian's network.
    #[must_use]
    pub fn mirrors(&self) -> Mirrors {
        self.named
            .iter()
            .fold(Mirrors::network(), |mirrors, (archive, base)| {
                mirrors.named(archive, base)
            })
    }

    /// What this machine says: [`VARIABLE`]'s mirrors, as `variable` gives
    /// it, and the country of its time zone, as `zone` gives it (the
    /// zone `TZ` names, else the one `/etc/localtime` links to).
    ///
    /// # Errors
    ///
    /// [`Error`], for a variable that does not read, naming it.
    pub fn of(variable: Option<&str>, zone: Option<&str>) -> Result<Self, Error> {
        Ok(Self {
            named: variable.map(read).transpose()?.unwrap_or_default(),
            country: zone.and_then(zone_of).and_then(|zone| {
                atomos_config::country::of_zone(&zone)
                    .first()
                    .map(|code| (*code).to_owned())
            }),
        })
    }
}

atomos_error::error! {
    /// Why a build machine's word on its mirrors does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A word that is not `<archive>=<address>`.
        #[error(
            "{VARIABLE}: `{word}` is no `<archive>=<address>`: `debian=http://mirror.example/debian`"
        )]
        Unpaired {
            /// The word, as it may be shown.
            word: String,
        },
        /// An archive atomos does not install from.
        #[error("{VARIABLE}: `{archive}` is none of Debian's archives atomos installs from: {}", ARCHIVES.join(", "))]
        Archive {
            /// The archive named, as it may be shown.
            archive: String,
        },
        /// An address that is not one a mirror is reached at.
        #[error(
            "{VARIABLE}: `{address}` is no mirror's address: `http://` or `https://`, a host, and \
             the path the archive is under, with no credentials, query or fragment"
        )]
        Address {
            /// The address named, as it may be shown.
            address: String,
        },
        /// The security archive, which comes from Debian directly.
        #[error(
            "{VARIABLE}: `{SECURITY}` is taken from Debian directly, never from a mirror: security \
             updates wait on nobody's copy (D-20261221-0750); a build machine behind a firewall \
             reaches Debian through its proxy (`http_proxy`)"
        )]
        Security,
        /// One archive named twice.
        #[error("{VARIABLE}: the archive `{archive}` is named twice")]
        Twice {
            /// The archive.
            archive: String,
        },
    }
}

/// The archive a build machine may not name a mirror of: its security
/// updates come from Debian itself.
pub const SECURITY: &str = "debian-security";

/// The mirrors a build machine names: words of `<archive>=<address>`
/// between white space, as [`VARIABLE`] holds them -- a mirror of
/// Debian's main archive alone.
///
/// # Errors
///
/// [`Error`] for the first word that does not read. A refusal reaches the
/// build's log, so it shows nothing of a text that holds credentials, a
/// query or a fragment: of such a text, a word's scheme alone.
pub fn read(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let shown = |part: &str| withheld(text, part);
    let mut named = BTreeMap::new();
    for word in text.split_whitespace() {
        let (archive, address) = word
            .split_once('=')
            .ok_or_else(|| Error::Unpaired { word: shown(word) })?;
        if archive == SECURITY {
            return Err(Error::Security);
        }
        if !ARCHIVES.contains(&archive) {
            return Err(Error::Archive {
                archive: shown(archive),
            });
        }
        if !is_mirror_address(address) {
            return Err(Error::Address {
                address: shown(address),
            });
        }
        let address = address.trim_end_matches('/').to_owned();
        if named.insert(archive.to_owned(), address).is_some() {
            return Err(Error::Twice {
                archive: archive.to_owned(),
            });
        }
    }
    Ok(named)
}

/// `part` of `text` as a refusal may show it: as it is, unless `text` has
/// an `@`, a `?` or a `#` anywhere -- what credentials, a query or a
/// fragment are written with, none of which a mirror's address has -- in
/// which case `part`'s scheme alone, where atomos-uri's one reader of URI
/// references reads `part` as a URI, the rest withheld as `***`. The whole
/// text decides what is shown, and nothing but the scheme is taken from a
/// reading: a password may hold an `=`, a space or a `/`, each of which
/// splits it elsewhere than a reading would expect.
fn withheld(text: &str, part: &str) -> String {
    if !text.contains(['@', '?', '#']) {
        return part.to_owned();
    }
    Reference::read(part)
        .ok()
        .and_then(|reference| Some(format!("{}://***", reference.scheme()?)))
        .unwrap_or_else(|| "***".to_owned())
}

/// Whether `address` is one a mirror is reached at, read by atomos-uri's
/// one reader of URI references: HTTP or HTTPS, a host, no credentials --
/// which a build's log would carry -- and no query or fragment, under
/// which no archive's paths can follow.
fn is_mirror_address(address: &str) -> bool {
    Reference::read(address).is_ok_and(|reference| {
        matches!(reference.scheme(), Some("http" | "https"))
            && reference.query().is_none()
            && reference.fragment().is_none()
            && reference.authority().is_some_and(|authority| {
                authority.userinfo().is_none() && authority.host().is_some()
            })
    })
}

/// The zone `said` names, as `TZ` or `/etc/localtime`'s link says it:
/// `Europe/Berlin` of `:Europe/Berlin`, of
/// `/usr/share/zoneinfo/Europe/Berlin` and of its `posix/` and `right/`
/// forms. None for an empty one, or a rule written out (`CET-1CEST`).
#[must_use]
pub fn zone_of(said: &str) -> Option<String> {
    let said = said.strip_prefix(':').unwrap_or(said);
    let zone = said.rsplit_once("zoneinfo/").map_or(said, |(_, zone)| zone);
    let zone = zone
        .strip_prefix("posix/")
        .or_else(|| zone.strip_prefix("right/"))
        .unwrap_or(zone);
    (!zone.is_empty() && atomos_config::country::is_a_known_zone(zone)).then(|| zone.to_owned())
}

/// The candidates raced: Debian's network first, then the official mirror
/// of `country`, by the name Debian gives a country's mirror: its ISO 3166
/// code in lower case, but `uk` for the United Kingdom's `GB`.
#[must_use]
pub fn candidates(country: Option<&str>) -> Vec<String> {
    std::iter::once(format!("{NETWORK}/{RACED}"))
        .chain(country.map(|country| {
            let name = match country.to_ascii_lowercase().as_str() {
                "gb" => "uk".to_owned(),
                other => other.to_owned(),
            };
            format!("http://ftp.{name}.debian.org/{RACED}")
        }))
        .collect()
}

/// How a build reached Debian's archives, and why: what its summary says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// Where each archive is taken from.
    pub mirrors: Mirrors,
    /// How the raced archive's mirror was chosen.
    pub how: How,
    /// The release file the raced mirror was raced on, by its path below
    /// the archive: the one a build times it by, the same file each build.
    pub on: Option<String>,
    /// That release file as the race verified it, where a race ran now:
    /// the build takes it, and asks no one for it again.
    pub answer: Option<Vec<u8>>,
}

/// How the raced archive's mirror was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    /// As the build machine named it.
    Named,
    /// As this machine's last race chose it, at that moment.
    Remembered {
        /// When it was raced.
        raced: SystemTime,
        /// How long its answer took then.
        took: Duration,
    },
    /// Raced now, among so many candidates, and won in so long.
    Raced {
        /// How many candidates there were.
        candidates: usize,
        /// How long the winner's answer took.
        took: Duration,
        /// Whether Debian's network's answer held it: kept for a week if
        /// so, and for an hour ([`UNCOMPARED`]) if not.
        compared: bool,
    },
    /// Raced now, and no candidate's answer held in time: Debian's network.
    Unwon {
        /// How many candidates there were.
        candidates: usize,
    },
}

impl Chosen {
    /// Every archive from Debian's network: a build that asks no archive,
    /// or a test's.
    #[must_use]
    pub fn network() -> Self {
        unraced(&Setting::default())
    }

    /// The raced archive's mirror where a race chose one other than Debian's
    /// network -- the one [`judged`](Self::judged) judges.
    #[must_use]
    pub fn raced(&self) -> Option<String> {
        matches!(self.how, How::Raced { .. } | How::Remembered { .. })
            .then(|| self.mirrors.mirrored())
            .into_iter()
            .flatten()
            .find(|(archive, _, backed)| *archive == RACED && *backed)
            .map(|(_, base, _)| base.to_owned())
    }

    /// What a build that took its archive as chosen says of the raced
    /// mirror, kept in `cache`: raced again at the next build where it gave
    /// this build no answer it took -- `passed_over`, an answer older than
    /// this machine or the lock list hold it to, or none -- or where its
    /// release file took `took` and that is more than [`SLOWER`] times as
    /// long as when it won. Answers why, where it is to be raced again;
    /// nothing for a mirror that was not raced.
    #[must_use]
    pub fn judged(
        &self,
        cache: &Cache,
        passed_over: bool,
        took: Option<Duration>,
    ) -> Option<String> {
        let (How::Remembered { took: won, .. } | How::Raced { took: won, .. }) = self.how else {
            return None;
        };
        let base = self.raced()?;
        let why = if passed_over {
            format!("{base} gave this build no answer it took")
        } else {
            let took = took?;
            let bound = won.max(MEASURED_FROM) * SLOWER;
            if took <= bound {
                return None;
            }
            format!(
                "{base} answered its release file in {:.2} s, more than {SLOWER} times the {:.2} \
                 s it won in",
                took.as_secs_f64(),
                won.as_secs_f64()
            )
        };
        // Raced at the epoch's first second: past every expiry.
        let forgotten = Kept {
            base: base.clone(),
            raced: 0,
            took: u64::try_from(won.as_millis()).unwrap_or(u64::MAX),
            compared: false,
        };
        if let Err(error) = cache.remember_mirror(RACED, &forgotten) {
            atomos_journal::event!(
                Debug,
                fields = &[
                    (ADDRESS, base.as_str()),
                    (WHY, atomos_error::said(&error).as_str()),
                ],
                MIRROR_NOT_FORGOTTEN
            );
        }
        Some(format!("{why}: the next build races again"))
    }
}

impl std::fmt::Display for Chosen {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = match &self.how {
            How::Named => ", as the build machine names it".to_owned(),
            How::Remembered { raced, .. } => format!(
                ", the winner of this build machine's race at {}",
                crate::moment::readable(*raced)
            ),
            How::Raced {
                candidates,
                took,
                compared,
            } => format!(
                ", the first of {candidates} candidates whose answer held, in {:.2} s{}",
                took.as_secs_f64(),
                if *compared {
                    ""
                } else {
                    ", kept for an hour: Debian's network gave no answer to hold it to"
                }
            ),
            How::Unwon { candidates: 1 } => String::new(),
            How::Unwon { candidates } => format!(
                ": no other of {candidates} candidates answered as new within {} s",
                RACE.as_secs()
            ),
        };
        write!(formatter, "{}{how}", self.mirrors.base(RACED))
    }
}

/// A winner, as a build machine's store keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// The mirror's address.
    pub base: String,
    /// When it won, in seconds since the epoch.
    pub raced: u64,
    /// How long its answer took then, in milliseconds.
    pub took: u64,
    /// Whether Debian's network's answer held it: a week it stands if so,
    /// an hour if not.
    pub compared: bool,
}

/// A fetch the race's threads own: each candidate is asked on a thread of
/// its own, and a race ends with its first winner, not with its slowest
/// candidate.
pub type Owned = Arc<dyn Fn(&str) -> Result<Vec<u8>, Unfetched> + Send + Sync>;

/// What a race takes of a candidate's answer: the date it verified as, in
/// seconds since the epoch -- or why it is refused. The race's threads own
/// it.
pub type Accept = Arc<dyn Fn(&[u8]) -> Result<u64, String> + Send + Sync>;

/// Where this build machine reaches Debian's archives, as `setting` says:
/// the archives it names, from where it names them; the raced one from the
/// winner `cache` remembers, where it still stands at `now`, else from the
/// winner of a race run now on `rest` -- the release file's path below the
/// archive -- each answer held by `accept`, and remembered.
#[must_use]
pub fn chosen(
    setting: &Setting,
    cache: &Cache,
    (rest, accept): (&str, &Accept),
    fetch: &Owned,
    now: SystemTime,
) -> Chosen {
    let candidates = candidates(setting.country.as_deref());
    // Named, or Debian's network alone: nothing to race, nor to remember.
    if setting.named.contains_key(RACED) || candidates.len() == 1 {
        return unraced(setting);
    }
    let mirrors = setting.mirrors();
    // Kept only while it is one of this machine's candidates still: a
    // machine moved to another zone races that zone's.
    if let Some(kept) = cache.mirror(RACED)
        && candidates.contains(&kept.base)
        && let Some(raced) = standing(&kept, now)
    {
        return Chosen {
            mirrors: mirrors.raced(RACED, &kept.base),
            how: How::Remembered {
                raced,
                took: Duration::from_millis(kept.took),
            },
            on: Some(rest.to_owned()),
            answer: None,
        };
    }
    let Some(won) = race(&candidates, rest, accept, fetch, RACE) else {
        return Chosen {
            mirrors,
            how: How::Unwon {
                candidates: candidates.len(),
            },
            on: None,
            answer: None,
        };
    };
    // Kept for a week where Debian's network's answer held it; a winner
    // nothing was compared with may be a frozen mirror, and stands an hour.
    let kept = Kept {
        base: won.base.clone(),
        raced: now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
        took: u64::try_from(won.took.as_millis()).unwrap_or(u64::MAX),
        compared: won.compared,
    };
    if let Err(error) = cache.remember_mirror(RACED, &kept) {
        atomos_journal::event!(
            Debug,
            fields = &[
                (ADDRESS, won.base.as_str()),
                (WHY, atomos_error::said(&error).as_str()),
            ],
            MIRROR_WINNER_NOT_KEPT
        );
    }
    Chosen {
        mirrors: mirrors.raced(RACED, &won.base),
        how: How::Raced {
            candidates: candidates.len(),
            took: won.took,
            compared: won.compared,
        },
        on: Some(rest.to_owned()),
        answer: Some(won.bytes),
    }
}

/// How a build reaches Debian's archives where nothing is raced: as the
/// build machine names its mirrors, and otherwise from Debian's network.
#[must_use]
pub fn unraced(setting: &Setting) -> Chosen {
    Chosen {
        mirrors: setting.mirrors(),
        how: if setting.named.contains_key(RACED) {
            How::Named
        } else {
            How::Unwon { candidates: 1 }
        },
        on: None,
        answer: None,
    }
}

/// When `kept` was raced, where it stands still at `now`: younger than
/// [`EXPIRY`] where Debian's network held it, than [`UNCOMPARED`] where not.
fn standing(kept: &Kept, now: SystemTime) -> Option<SystemTime> {
    let raced = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(kept.raced))?;
    let age = now.duration_since(raced).ok()?;
    let stands = if kept.compared { EXPIRY } else { UNCOMPARED };
    (age < stands).then_some(raced)
}

/// A race's winner: its base, how long its answer took, and whether
/// Debian's network's answer was there to hold it to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Won {
    /// The winner's address.
    pub base: String,
    /// How long its answer took.
    pub took: Duration,
    /// Whether it was held to Debian's network's answer.
    pub compared: bool,
    /// Its answer, as `accept` held it.
    pub bytes: Vec<u8>,
}

/// The first of `candidates` whose answer for `rest` below it `accept`
/// holds and is no older than the first candidate's -- Debian's network,
/// which every mirror follows -- each asked by `fetch` on a thread of its
/// own at once: none where none holds within `within`. The rule is
/// [`Judge`]'s; what the losers answer is heard by nobody, and the caller
/// stops what they still fetch once the race returns (`fetch`'s own
/// fetcher, [`atomos_oci::fetch::Fetcher::stop`]). How long an answer
/// took is its fetch's alone, not its check's: what a build's own fetch of
/// the same file is held to.
#[must_use]
pub fn race(
    candidates: &[String],
    rest: &str,
    accept: &Accept,
    fetch: &Owned,
    within: Duration,
) -> Option<Won> {
    let (answered, heard) = mpsc::channel();
    let started = Instant::now();
    for (place, base) in candidates.iter().enumerate() {
        let (answered, accept, fetch) = (answered.clone(), Arc::clone(accept), Arc::clone(fetch));
        let address = format!("{base}/{rest}");
        std::thread::spawn(move || {
            let fetched = fetch(&address);
            let took = started.elapsed();
            let held = fetched
                .map_err(|error| atomos_error::said(&error))
                .and_then(|bytes| accept(&bytes).map(|date| (date, bytes)));
            if let Err(why) = &held {
                atomos_journal::event!(
                    Debug,
                    fields = &[(ADDRESS, address.as_str()), (WHY, why.as_str())],
                    MIRROR_RACE_LOST
                );
            }
            let (date, bytes) = held.ok().unzip();
            // A race that ended has nobody listening: nothing to tell.
            let _ = answered.send((Answer { place, date, took }, bytes));
        });
    }
    drop(answered);
    let deadline = started + within;
    let mut judge = Judge::default();
    let mut answers = BTreeMap::new();
    let decided = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        // The time ran out, or every candidate answered: the race ends.
        let Ok((answer, bytes)) = heard.recv_timeout(left) else {
            break judge.ended();
        };
        if let Some(bytes) = bytes {
            answers.insert(answer.place, bytes);
        }
        if let Some(decided) = judge.heard(answer) {
            break Some(decided);
        }
    };
    let (place, took, compared) = decided?;
    Some(Won {
        base: candidates.get(place)?.clone(),
        took,
        compared,
        bytes: answers.remove(&place)?,
    })
}

/// One candidate's answer: its place among the candidates -- Debian's
/// network the first -- the date it verified as, where it held, and how
/// long it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// The candidate's place.
    pub place: usize,
    /// The date its answer verified as; none where it was refused or none came.
    pub date: Option<u64>,
    /// How long it took.
    pub took: Duration,
}

/// The race's rule, apart from its threads: answers heard in the order they
/// came decide the winner -- its place, how long it took, and whether
/// Debian's network's answer held it.
///
/// An answer that comes before the network's waits for it: a mirror days
/// behind answers as fast as one that is not, and only the network's date
/// tells them apart. The first that is as new wins; the network itself
/// where none is. Where the network's answer is refused, or the race ends
/// before it came, the first held answer wins, held to what the answers
/// themselves are held to alone.
#[derive(Debug, Default)]
pub struct Judge {
    /// Held before the network answered, in the order they came.
    waiting: Vec<Answer>,
    /// Whether the network's answer was refused.
    network_refused: bool,
}

impl Judge {
    /// `answer` heard: the winner, where it decides the race.
    pub fn heard(&mut self, answer: Answer) -> Option<(usize, Duration, bool)> {
        let first = |waiting: &[Answer]| waiting.first().map(|held| (held.place, held.took, false));
        match (answer.place, answer.date) {
            (0, None) => {
                self.network_refused = true;
                first(&self.waiting)
            }
            (0, Some(newest)) => Some(
                self.waiting
                    .iter()
                    .find(|held| held.date >= Some(newest))
                    .map_or((0, answer.took, true), |held| (held.place, held.took, true)),
            ),
            (_, None) => None,
            (_, Some(_)) if self.network_refused => Some((answer.place, answer.took, false)),
            (_, Some(_)) => {
                self.waiting.push(answer);
                None
            }
        }
    }

    /// The race ended with no more answers to come: the first held answer,
    /// the network's never having come.
    #[must_use]
    pub fn ended(&self) -> Option<(usize, Duration, bool)> {
        self.waiting
            .first()
            .map(|held| (held.place, held.took, false))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{
        Accept, Answer, Chosen, Error, How, Judge, Owned, Setting, candidates, race, read,
        withheld, zone_of,
    };
    use crate::mirror::Mirrors;
    use crate::upstream::Unfetched;

    /// What a candidate answers in a test of the threaded race.
    #[derive(Clone, Copy)]
    enum Says {
        /// A release file dated so; nought is one the race refuses.
        Dated(u64),
        /// Nothing, until the test lets it go: a candidate that hangs.
        Hangs,
        /// No answer at all: a candidate that cannot be reached.
        Fails,
    }

    /// Candidates' answers, each by its base: a hanging one waits on
    /// `release` until the test drops its sender.
    fn answering(
        given: Vec<(&'static str, Says)>,
        release: std::sync::mpsc::Receiver<()>,
    ) -> Owned {
        let release = std::sync::Mutex::new(release);
        Arc::new(move |url: &str| {
            let says = given
                .iter()
                .find(|(base, _)| url.starts_with(base))
                .map_or(Says::Dated(0), |(_, says)| *says);
            let date = match says {
                Says::Dated(date) => date,
                Says::Fails => {
                    return Err(Unfetched::Unrecorded {
                        path: url.to_owned(),
                    });
                }
                Says::Hangs => {
                    // Let go when the test ends: the race heard nothing.
                    let _ = release
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .recv();
                    0
                }
            };
            Ok(date.to_string().into_bytes())
        })
    }

    /// The date an answer says, refused where it is nought.
    fn dated() -> Accept {
        Arc::new(|bytes: &[u8]| {
            let date: u64 = std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| text.parse().ok())
                .unwrap_or(0);
            if date == 0 {
                Err("unsigned".to_owned())
            } else {
                Ok(date)
            }
        })
    }

    fn bases() -> Vec<String> {
        ["http://net", "http://near", "http://far"]
            .map(str::to_owned)
            .to_vec()
    }

    /// The winner a judge picks of `heard`, answers in the order they came
    /// -- each its place and date, `None` one refused -- and the place,
    /// whether it was held to the network's, of the winner.
    fn judged(heard: &[(usize, Option<u64>)]) -> Option<(usize, bool)> {
        let mut judge = Judge::default();
        for (took, &(place, date)) in (0u64..).zip(heard) {
            let answer = Answer {
                place,
                date,
                took: Duration::from_millis(took),
            };
            if let Some((place, _, compared)) = judge.heard(answer) {
                return Some((place, compared));
            }
        }
        judge.ended().map(|(place, _, compared)| (place, compared))
    }

    // Requirement Q-635 Q2 and the brief: the first answer that holds and
    // is as new as Debian's network's wins; a frozen or withholding mirror
    // never wins by being near. Technique: decision table over the order
    // the answers come in and each one's date; oracle: decision 0357's
    // rule. Places: 0 the network, 1 the near mirror, 2 the far one.
    #[test]
    fn the_first_answer_as_new_as_the_network_s_wins_and_a_frozen_one_never() {
        // The near mirror, as new and first: it wins, held to the network.
        assert_eq!(
            judged(&[(1, Some(5)), (2, Some(5)), (0, Some(5))]),
            Some((1, true))
        );
        // Newer than the network's edge: as new is enough.
        assert_eq!(judged(&[(1, Some(6)), (0, Some(5))]), Some((1, true)));
        // The near mirror froze: an older answer loses to the far one.
        assert_eq!(
            judged(&[(1, Some(4)), (2, Some(5)), (0, Some(5))]),
            Some((2, true))
        );
        // Every mirror behind or silent: the network itself.
        assert_eq!(
            judged(&[(1, Some(4)), (2, None), (0, Some(5))]),
            Some((0, true))
        );
        // The network first: no mirror's answer was held yet, so it wins.
        assert_eq!(judged(&[(0, Some(5)), (1, Some(5))]), Some((0, true)));
        // A forged or unsigned answer is refused before it is judged: none.
        assert_eq!(
            judged(&[(1, None), (2, Some(5)), (0, Some(5))]),
            Some((2, true))
        );
        // The network refused, after a mirror's answer held: that one,
        // held to nothing but its own checks.
        assert_eq!(
            judged(&[(2, Some(3)), (0, None), (1, Some(3))]),
            Some((2, false))
        );
        // The network refused first: the next answer that holds.
        assert_eq!(judged(&[(0, None), (1, Some(3))]), Some((1, false)));
        // The race ended with the network silent: the first held answer.
        assert_eq!(judged(&[(1, Some(5)), (2, Some(5))]), Some((1, false)));
        // Nobody answers anything that holds.
        assert_eq!(judged(&[(0, None), (1, None), (2, None)]), None);
    }

    // Requirement: the losers are let go -- a candidate that never answers
    // costs the race nothing past its winner -- and where the network
    // refuses, what held is taken, held to nothing but its own checks.
    // Technique: boundary (candidates that hang until the test ends); oracle:
    // the race returns while they still hang, which the test lets go only
    // after. A race whose time runs out is judged by `Judge::ended`, above.
    #[test]
    fn a_race_ends_with_its_winner_and_waits_for_no_loser() {
        let (hold, release) = std::sync::mpsc::channel();
        let won = race(
            &bases(),
            "dists/trixie-updates/InRelease",
            &dated(),
            &answering(
                vec![
                    ("http://net", Says::Dated(5)),
                    ("http://near", Says::Hangs),
                    ("http://far", Says::Hangs),
                ],
                release,
            ),
            Timeout::Answer.duration(),
        )
        .expect("a winner");
        assert_eq!(
            (won.base.as_str(), won.compared),
            ("http://net", true),
            "decided by the network's answer, two candidates still hanging"
        );
        drop(hold);
        // The network refuses: the mirror that held, the other still hanging.
        let (hold, release) = std::sync::mpsc::channel();
        let won = race(
            &bases(),
            "dists/trixie-updates/InRelease",
            &dated(),
            &answering(
                vec![
                    ("http://net", Says::Dated(0)),
                    ("http://near", Says::Dated(5)),
                    ("http://far", Says::Hangs),
                ],
                release,
            ),
            Timeout::Answer.duration(),
        )
        .expect("a winner");
        assert_eq!((won.base.as_str(), won.compared), ("http://near", false));
        drop(hold);
    }

    // Requirement: a build machine names its mirror of Debian's archive,
    // with no credentials in what the log shows, and never one of the
    // security archive (D-20261221-0750). Technique: equivalence classes of
    // each refusal, boundary of the address's grammar; oracle: decision
    // 0357's grammar. Breaker: a security mirror named beside a good one.
    #[test]
    fn a_machine_s_mirrors_read_and_each_refusal_says_why_without_credentials() {
        let named = read(" debian=http://mirror.test/debian/\t").expect("it reads");
        assert_eq!(named["debian"], "http://mirror.test/debian");
        assert_eq!(named.len(), 1);
        let security = read("debian=http://mirror.test/debian debian-security=http://m.test/s")
            .expect_err("the security archive is Debian's own");
        assert_eq!(security, Error::Security);
        let said = security.to_string();
        assert!(said.contains("D-20261221-0750"), "{said}");
        assert!(said.contains("http_proxy"), "{said}");
        assert!(read("").expect("nothing named").is_empty());
        assert_eq!(
            read("debian"),
            Err(Error::Unpaired {
                word: "debian".to_owned()
            })
        );
        assert_eq!(
            read("ubuntu=http://a/ubuntu"),
            Err(Error::Archive {
                archive: "ubuntu".to_owned()
            })
        );
        // An IPv6 literal, read as one, is a host.
        assert_eq!(
            read("debian=HTTP://[2001:db8::1]:8080/debian/").expect("it reads")["debian"],
            "HTTP://[2001:db8::1]:8080/debian"
        );
        for address in [
            "ftp://a/debian",
            "http://",
            "http:///debian",
            "http:a/debian",
            "mirror.test/debian",
            "http://[2001:db8::1/debian",
        ] {
            assert_eq!(
                read(&format!("debian={address}")),
                Err(Error::Address {
                    address: address.to_owned()
                }),
                "{address}"
            );
        }
        assert_eq!(
            read("debian=http://a/debian debian=http://b/debian"),
            Err(Error::Twice {
                archive: "debian".to_owned()
            })
        );
        // Credentials, a query or a fragment: refused, and never shown.
        for text in [
            "debian=http://user:secret@a/debian",
            "debian=http://a/debian?token=secret",
            "debian=http://a/debian#secret",
        ] {
            let said = read(text).expect_err("refused").to_string();
            assert!(!said.contains("secret"), "{said}");
            assert!(said.contains("http://***"), "{said}");
        }
        assert_eq!(withheld("a@b", "secret"), "***");
        assert_eq!(withheld("a@b", "1x://secret"), "***");
        assert_eq!(withheld("a@b", "http://[::1/secret"), "***");
        assert_eq!(withheld("a@b", "HTTPS://u:secret@[::1]/"), "https://***");
        assert_eq!(withheld("plain", "plain"), "plain");
    }

    // Requirement: the candidates are Debian's network and the official
    // mirrors of the country the machine's zone is kept by. Technique:
    // partition of zone spellings; oracle: tzdata's zone1970.tab and
    // Debian's naming of country mirrors (`uk` for GB).
    #[test]
    fn the_candidates_are_the_network_and_the_mirror_of_the_zone_s_country() {
        assert_eq!(zone_of(":Europe/Berlin").as_deref(), Some("Europe/Berlin"));
        assert_eq!(
            zone_of("/usr/share/zoneinfo/posix/Europe/London").as_deref(),
            Some("Europe/London")
        );
        assert_eq!(
            zone_of("../zoneinfo/right/America/New_York").as_deref(),
            Some("America/New_York")
        );
        assert_eq!(zone_of("CET-1CEST"), None);
        assert_eq!(zone_of(""), None);
        assert_eq!(zone_of(":"), None);
        let london = Setting::of(None, Some("Europe/London")).expect("it reads");
        assert_eq!(london.country.as_deref(), Some("GB"));
        assert_eq!(
            candidates(london.country.as_deref()),
            [
                "http://deb.debian.org/debian",
                "http://ftp.uk.debian.org/debian"
            ]
        );
        let berlin = Setting::of(None, Some(":Europe/Berlin")).expect("it reads");
        assert_eq!(
            candidates(berlin.country.as_deref())[1],
            "http://ftp.de.debian.org/debian"
        );
        let utc = Setting::of(None, Some("Etc/UTC")).expect("it reads");
        assert_eq!(utc.country, None);
        assert_eq!(candidates(None), ["http://deb.debian.org/debian"]);
        assert!(Setting::of(Some("debian"), None).is_err());
        let named = Setting::of(Some("debian=http://m.test/debian"), None).expect("reads");
        assert_eq!(
            named.mirrors(),
            Mirrors::network().named("debian", "http://m.test/debian")
        );
        // Where nothing is raced, the network is said as what it is.
        assert_eq!(super::unraced(&named).how, How::Named);
        assert_eq!(
            super::unraced(&berlin).how,
            How::Unwon { candidates: 1 },
            "Debian's network, never \"named\" where nothing is"
        );
    }

    /// A moment of the tests, in seconds since the epoch: 2027-01-15, 08:00
    /// UTC.
    const NOW: u64 = 1_800_000_000;

    fn now() -> std::time::SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(NOW)
    }

    /// A fetch a test holds no race to: any question fails it.
    fn unasked() -> Owned {
        Arc::new(|url: &str| panic!("{url} asked"))
    }

    /// A machine in `country` that names no mirror.
    fn in_country(country: &str) -> Setting {
        Setting {
            named: std::collections::BTreeMap::new(),
            country: Some(country.to_owned()),
        }
    }

    /// The release file a race is run on.
    const REST: &str = "dists/trixie-updates/InRelease";

    /// The French mirror, as a race keeps it.
    const FRENCH: &str = "http://ftp.fr.debian.org/debian";

    /// The French mirror kept as the winner of a race `ago` seconds before
    /// [`NOW`], its answer having taken 100 ms.
    fn french(ago: u64) -> super::Kept {
        super::Kept {
            base: FRENCH.to_owned(),
            raced: NOW - ago,
            took: 100,
            compared: true,
        }
    }

    /// A race's choice for a machine `setting` describes, on `cache`, its
    /// candidates answering as `given` says.
    fn raced(
        setting: &Setting,
        cache: &crate::store::Cache,
        given: Vec<(&'static str, Says)>,
    ) -> Chosen {
        let (hold, release) = std::sync::mpsc::channel();
        let chosen = super::chosen(
            setting,
            cache,
            (REST, &dated()),
            &answering(given, release),
            now(),
        );
        drop(hold);
        chosen
    }

    // Requirement Q-635 Q2: a race's winner is kept for a week where
    // Debian's network's answer held it and for an hour where not, only
    // while it is one of the machine's candidates; a machine that names
    // its mirror, or has no country, races nothing; a winner's verified
    // answer is handed to the build with the file it was raced on. Technique: state transitions of the kept
    // winner across builds; oracle: decision 0357 section 3.
    #[test]
    fn a_winner_held_to_the_network_is_kept_while_it_is_a_candidate() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = crate::store::Cache::at(directory.path()).expect("a cache");
        // France: the network answers, the French mirror hangs -- the
        // network wins, held to itself, and is kept.
        let chosen = raced(
            &in_country("FR"),
            &cache,
            vec![
                ("http://deb.debian.org", Says::Dated(5)),
                ("http://ftp.fr.debian.org", Says::Hangs),
            ],
        );
        assert!(
            matches!(chosen.how, How::Raced { compared: true, .. }),
            "{chosen:?}"
        );
        assert_eq!(chosen.mirrors, Mirrors::network());
        assert_eq!(chosen.raced(), None, "the network is no mirror to judge");
        assert_eq!(chosen.on.as_deref(), Some(REST));
        assert_eq!(
            chosen.answer.as_deref(),
            Some(&b"5"[..]),
            "its answer, fetched once"
        );
        assert_eq!(
            cache.mirror(super::RACED).map(|kept| kept.base),
            Some("http://deb.debian.org/debian".to_owned())
        );
        // The machine moved to Germany: a French winner of a day ago is no
        // candidate of it. The network refuses, the German mirror's answer
        // holds: it wins, held to nothing, and stands an hour.
        cache
            .remember_mirror(super::RACED, &french(86_400))
            .expect("remembered");
        let moved = raced(
            &in_country("DE"),
            &cache,
            vec![
                ("http://deb.debian.org", Says::Dated(0)),
                ("http://ftp.de.debian.org", Says::Dated(5)),
            ],
        );
        assert!(
            matches!(
                moved.how,
                How::Raced {
                    compared: false,
                    ..
                }
            ),
            "{moved:?}"
        );
        assert_eq!(
            moved.raced().as_deref(),
            Some("http://ftp.de.debian.org/debian")
        );
        assert_eq!(
            cache.mirror(super::RACED).map(|kept| kept.compared),
            Some(false),
            "kept, held to nothing"
        );
        // A winner a week old races again.
        cache
            .remember_mirror(super::RACED, &french(7 * 86_400))
            .expect("remembered");
        let again = raced(
            &in_country("FR"),
            &cache,
            vec![
                ("http://deb.debian.org", Says::Dated(5)),
                ("http://ftp.fr.debian.org", Says::Hangs),
            ],
        );
        assert!(matches!(again.how, How::Raced { .. }), "{again:?}");
        let named = Setting {
            named: [("debian".to_owned(), "http://m.test/debian".to_owned())].into(),
            country: Some("FR".to_owned()),
        };
        let accept = dated();
        assert_eq!(
            super::chosen(&named, &cache, (REST, &accept), &unasked(), now()).how,
            How::Named
        );
        let nowhere = Setting {
            named: std::collections::BTreeMap::new(),
            country: None,
        };
        assert_eq!(
            super::chosen(&nowhere, &cache, (REST, &accept), &unasked(), now()).how,
            How::Unwon { candidates: 1 }
        );
    }

    // Requirement Q-635 Q2 (measuring costs no build time): a winner no
    // answer of Debian's network held stands for this build and an hour,
    // so that a machine whose network answers nothing waits for it at no
    // build within the hour. Technique: boundary values of the winner's age
    // around the hour; oracle: decision 0357 section 3.
    #[test]
    fn a_winner_the_network_did_not_hold_stands_an_hour() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = crate::store::Cache::at(directory.path()).expect("a cache");
        let won = raced(
            &in_country("DE"),
            &cache,
            vec![
                ("http://deb.debian.org", Says::Fails),
                ("http://ftp.de.debian.org", Says::Dated(5)),
            ],
        );
        assert!(
            matches!(
                won.how,
                How::Raced {
                    compared: false,
                    ..
                }
            ),
            "{won:?}"
        );
        let german = cache.mirror(super::RACED).expect("kept");
        assert_eq!(
            (german.base.as_str(), german.compared),
            ("http://ftp.de.debian.org/debian", false)
        );
        let after = |minutes: u64| {
            let (hold, release) = std::sync::mpsc::channel();
            let chosen = super::chosen(
                &in_country("DE"),
                &cache,
                (REST, &dated()),
                &answering(vec![("http://deb.debian.org", Says::Dated(5))], release),
                now() + Duration::from_mins(minutes),
            );
            drop(hold);
            chosen.how
        };
        assert!(
            matches!(after(59), How::Remembered { .. }),
            "within the hour: no race"
        );
        assert!(
            matches!(after(61), How::Raced { compared: true, .. }),
            "past the hour: raced again"
        );
    }

    // Requirement Q-635 Q2: a kept winner stands for a week, and is raced
    // again where it was passed over or slowed past three times what it
    // won in. Technique: boundary values of the time its release file
    // took; oracle: decision 0357 section 3.
    #[test]
    fn a_kept_winner_is_raced_again_when_it_fails_or_slows() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = crate::store::Cache::at(directory.path()).expect("a cache");
        let kept = french(86_400);
        cache
            .remember_mirror(super::RACED, &kept)
            .expect("remembered");
        let remembered = super::chosen(
            &in_country("FR"),
            &cache,
            (REST, &dated()),
            &unasked(),
            now(),
        );
        assert!(
            matches!(remembered.how, How::Remembered { .. }),
            "{remembered:?}"
        );
        assert_eq!(remembered.raced().as_deref(), Some(FRENCH));
        // Its release file within three times what it won in -- 250 ms at
        // the least: kept.
        assert_eq!(
            remembered.judged(&cache, false, Some(Duration::from_millis(700))),
            None
        );
        assert_eq!(remembered.judged(&cache, false, None), None);
        assert_eq!(cache.mirror(super::RACED), Some(kept.clone()));
        // Slower than that: forgotten, and the next build races again.
        assert_eq!(
            remembered.judged(&cache, false, Some(Duration::from_secs(1))),
            Some(format!(
                "{FRENCH} answered its release file in 1.00 s, more than 3 times the 0.10 s it \
                 won in: the next build races again"
            ))
        );
        assert_eq!(cache.mirror(super::RACED).map(|kept| kept.raced), Some(0));
        // Passed over: forgotten as well.
        cache
            .remember_mirror(super::RACED, &kept)
            .expect("remembered");
        assert_eq!(
            remembered.judged(&cache, true, None),
            Some(format!(
                "{FRENCH} gave this build no answer it took: the next build races again"
            ))
        );
        assert_eq!(cache.mirror(super::RACED).map(|kept| kept.raced), Some(0));
    }

    // Requirement Q-635 Q2: a race nobody wins leaves the build with
    // Debian's network, and a store that keeps nothing costs the build
    // nothing but the next race, said at debug with why. Technique: error
    // guessing (every candidate refused or unreachable; a build with no
    // cache; a store that refuses writes); oracle: decision 0357 section 3.
    #[test]
    fn a_race_nobody_wins_or_a_store_that_keeps_nothing_leaves_the_build_its_mirror() {
        let unwon = raced(
            &in_country("FR"),
            &crate::store::Cache::none(),
            vec![
                ("http://deb.debian.org", Says::Fails),
                ("http://ftp.fr.debian.org", Says::Dated(0)),
            ],
        );
        assert_eq!(unwon.how, How::Unwon { candidates: 2 });
        assert_eq!(unwon.mirrors, Mirrors::network());
        assert_eq!(unwon.raced(), None);
        assert_eq!(
            unwon.judged(&crate::store::Cache::none(), true, None),
            None,
            "nothing raced, nothing to forget"
        );
        // No cache: the winner serves this build, and nothing is kept.
        let uncached = crate::store::Cache::none();
        let won = raced(
            &in_country("FR"),
            &uncached,
            vec![
                ("http://deb.debian.org", Says::Dated(5)),
                ("http://ftp.fr.debian.org", Says::Dated(5)),
            ],
        );
        assert!(
            matches!(won.how, How::Raced { compared: true, .. }),
            "{won:?}"
        );
        assert_eq!(uncached.mirror(super::RACED), None);
        // A store that refuses to keep: the choice stands all the same,
        // and so does what the build says of it.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cache = crate::store::Cache::at(directory.path()).expect("a cache");
        let steps = directory.path().join(atomos_cache::places::STEPS);
        std::fs::create_dir_all(&steps).expect("its place");
        {
            let read_only =
                atomos_testkit::read_only::ReadOnly::every_directory_of(&steps).expect("read-only");
            let log = atomos_testkit::heard::listen();
            let won = raced(
                &in_country("FR"),
                &cache,
                vec![
                    ("http://deb.debian.org", Says::Dated(5)),
                    ("http://ftp.fr.debian.org", Says::Dated(5)),
                ],
            );
            assert!(
                matches!(won.how, How::Raced { compared: true, .. }),
                "{won:?}"
            );
            assert_eq!(cache.mirror(super::RACED), None, "not kept");
            // Said, with why, at debug: nothing the build need heed.
            let said = |text: &str, address: &str| {
                let heard = log.debug(text);
                assert!(
                    heard.iter().any(|fields| {
                        fields
                            .iter()
                            .any(|(name, value)| name == super::ADDRESS.word() && value == address)
                            && fields.iter().any(|(name, value)| {
                                name == super::WHY.word() && value.contains("Permission denied")
                            })
                    }),
                    "{text}: {address}: {heard:?}"
                );
            };
            said(
                super::MIRROR_WINNER_NOT_KEPT,
                won.mirrors.base(super::RACED).as_str(),
            );
            let french = Chosen {
                mirrors: Mirrors::network().raced(super::RACED, FRENCH),
                how: How::Raced {
                    candidates: 2,
                    took: Duration::ZERO,
                    compared: true,
                },
                on: Some(REST.to_owned()),
                answer: None,
            };
            assert_eq!(
                french.judged(&cache, true, None),
                Some(format!(
                    "{FRENCH} gave this build no answer it took: the next build races again"
                ))
            );
            said(super::MIRROR_NOT_FORGOTTEN, FRENCH);
            // Its own again, to be removed.
            drop(read_only);
        }
    }

    // Requirement: what the build says of its mirror names how it was
    // chosen. Technique: one case per `How`; oracle: decision 0357's words.
    #[test]
    fn a_choice_is_said_with_how_it_was_made() {
        let mirrors = Mirrors::network().raced("debian", "http://ftp.de.debian.org/debian");
        let said = |how| {
            Chosen {
                mirrors: mirrors.clone(),
                how,
                on: None,
                answer: None,
            }
            .to_string()
        };
        assert_eq!(
            said(How::Raced {
                candidates: 3,
                took: Duration::from_millis(250),
                compared: true,
            }),
            "http://ftp.de.debian.org/debian, the first of 3 candidates whose answer held, in \
             0.25 s"
        );
        assert!(
            said(How::Raced {
                candidates: 2,
                took: Duration::ZERO,
                compared: false,
            })
            .contains(", kept for an hour: Debian's network gave no answer to hold it to"),
        );
        assert!(
            said(How::Remembered {
                raced: std::time::UNIX_EPOCH,
                took: Duration::ZERO
            })
            .contains("the winner of this build machine's race at 1970-01-01"),
        );
        assert!(said(How::Named).contains(", as the build machine names it"));
        assert!(said(How::Unwon { candidates: 2 }).contains("no other of 2 candidates"));
        assert_eq!(
            Chosen::network().to_string(),
            "http://deb.debian.org/debian"
        );
    }
}
