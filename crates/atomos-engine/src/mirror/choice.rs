// SPDX-License-Identifier: Apache-2.0

//! Which mirror a build machine takes Debian's archive from: its own word,
//! or the fastest it found ([decision 0155], R-106 Q2).
//!
//! - **The builder's word stands.** An archive the build machine names a
//!   mirror of -- `--mirror debian=<address>`, `ATOMOS_MIRROR` -- is taken
//!   from it alone, and nothing is raced for it ([`Setting`]).
//! - **Otherwise the candidates are raced on a file the build needs
//!   anyway.** The release's own signed release file,
//!   `debian/dists/trixie/InRelease`, is asked of every candidate at once --
//!   Debian's content delivery network, and the official mirror of each
//!   country the build machine's time zone names (`ftp.<country>.debian.org`,
//!   Debian's own name for a country's mirror) -- and **the first complete,
//!   verified answer as new as Debian's network's wins**: signed by the
//!   keys the module carries, inside its own dates, of the suite its path
//!   names, **not older than the newest this builder has verified** of it
//!   (a rollback, as TUF names it, refused), and not older than the
//!   network's own answer in the same race, so that a mirror behind the
//!   release's last point release never wins by being near -- an answer
//!   before the network's waits for it ([`race`]). The release's file
//!   changes only at a point release; how far behind a mirror's
//!   `trixie-updates` may be is bounded by that file's own `Valid-Until`,
//!   a week, race or not.
//! - **The winner is remembered per build machine**, in its cache, and
//!   raced again after [`EXPIRY`], or at the next build after one in which
//!   it carried at least [`JUDGED_FROM`] at less than half the throughput
//!   it was first measured at ([`judged`]).
//!
//! Integrity is the same whichever wins: every byte is held to the signed
//! index's hash by whoever asked, and Debian's network stands behind every
//! raced mirror; a named one stands alone ([`super::Mirrors::places`]).
//!
//! [decision 0155]: ../../../../docs/decisions/0155-the-archive-mirror-is-the-builder-s.md

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use atomos_modulekit::registry::Registry;
use atomos_modulekit::upstream::Release;
use serde::{Deserialize, Serialize};

use super::{ARCHIVES, Mirrors, NETWORK};
use crate::openpgp::Keyring;
use crate::store::Cache;
use crate::upstream::Unfetched;

/// The archive raced: the release's, which every mirror carries. Debian's
/// security archive is mirrored by Debian's network alone, and taken from it
/// unless the builder names a mirror of its own.
pub const RACED: &str = "debian";

/// How long a winner stands before it is raced again: a mirror's
/// neighbourhood changes over weeks, and a race costs a release file from
/// each candidate.
pub const EXPIRY: Duration = Duration::from_hours(7 * 24);

/// How long a race waits for a complete, verified answer: a release file
/// of a few hundred kilobytes arrives in a second or two on the slowest
/// line a build runs on, and a race nobody won leaves the build with
/// Debian's network, which is a candidate itself.
pub const RACE: Duration = Duration::from_secs(20);

/// The least a mirror must carry in one build for its throughput to be
/// judged: below it, round trips weigh more than the line, and the number
/// says nothing of the mirror ([`crate`]'s fetcher fetches files this size
/// and larger in ranges, `atomos_oci::fetch::range::RANGED`).
pub const JUDGED_FROM: u64 = 16 << 20;

/// The environment variable a build machine names its mirrors in, as
/// [`read`] reads them: every program of atomos that fetches from Debian's
/// archives takes it.
pub const VARIABLE: &str = "ATOMOS_MIRROR";

/// What a build machine says of where it reaches Debian's archives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Setting {
    /// Each archive the builder names a mirror of itself, by name, with
    /// the address its `dists` and `pool` are under.
    pub named: BTreeMap<String, String>,
    /// Whether the archive [`RACED`] is raced where it is not named, and
    /// the countries whose official mirrors are candidates, the builder's
    /// own first: none for a builder whose time zone is no country's. `None`
    /// takes Debian's network without a race -- a build that names no
    /// builder's setting at all, a test's.
    pub raced: Option<Vec<String>>,
}

impl Setting {
    /// The mirrors it names, each the only place its archive is asked;
    /// every other archive from Debian's network.
    #[must_use]
    pub fn named(&self) -> Mirrors {
        self.named
            .iter()
            .fold(Mirrors::network(), |mirrors, (archive, base)| {
                mirrors.only(archive, base)
            })
    }
}

/// Why a builder's word on its mirrors does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A word that is not `<archive>=<address>`.
    #[error("`{word}` is no `<archive>=<address>`: `debian=http://mirror.example/debian`")]
    Unpaired {
        /// The word.
        word: String,
    },
    /// An archive atomos does not install from.
    #[error("`{archive}` is none of Debian's archives atomos installs from: {}", ARCHIVES.join(", "))]
    Archive {
        /// The archive named.
        archive: String,
    },
    /// An address that is not one a mirror is reached at.
    #[error(
        "`{address}` is no mirror's address: `http://` or `https://`, a host, and the path the \
         archive is under, with no credentials, query or fragment"
    )]
    Address {
        /// The address named.
        address: String,
    },
    /// One archive named twice.
    #[error("the archive `{archive}` is named twice")]
    Twice {
        /// The archive.
        archive: String,
    },
}

/// The mirrors a builder names: words of `<archive>=<address>`, between
/// white space -- what `ATOMOS_MIRROR` holds, and what each `--mirror`
/// gives.
///
/// # Errors
///
/// [`Error`] for the first word that does not read.
pub fn read(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let shown = |part: &str| withheld(text, part);
    let mut named = BTreeMap::new();
    for word in text.split_whitespace() {
        let (archive, address) = word
            .split_once('=')
            .ok_or_else(|| Error::Unpaired { word: shown(word) })?;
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

/// `part` of `text` as a refusal may show it, since a refusal reaches the
/// build's log: as it is, unless `text` has an `@`, a `?` or a `#` anywhere
/// -- what credentials, a query or a fragment are written with, none of
/// which a mirror's address has ([`is_mirror_address`]) -- in which case
/// `part`'s scheme alone, the rest withheld as `***`. The whole text
/// decides, and nothing is parsed out of it: a password may hold an `=`, a
/// space, a raw `?` or `/`, each of which splits it elsewhere than a
/// reading would expect.
fn withheld(text: &str, part: &str) -> String {
    if !text.contains(['@', '?', '#']) {
        return part.to_owned();
    }
    let scheme = part
        .split_once("://")
        .filter(|(scheme, _)| {
            !scheme.is_empty() && scheme.bytes().all(|byte| byte.is_ascii_alphabetic())
        })
        .map_or("", |(scheme, _)| scheme);
    if scheme.is_empty() {
        "***".to_owned()
    } else {
        format!("{scheme}://***")
    }
}

/// Whether `address` is one a mirror is reached at: HTTP or HTTPS, a host,
/// no credentials -- which a build's log would carry -- and no query or
/// fragment, under which no archive's paths can follow. No `@` anywhere:
/// a password with a raw `/` in it puts the one that marks it past where a
/// host ends, and no archive's path has one.
fn is_mirror_address(address: &str) -> bool {
    let Some(rest) = address
        .strip_prefix("http://")
        .or_else(|| address.strip_prefix("https://"))
    else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    !host.is_empty()
        && !rest.contains(['@', '?', '#'])
        && rest.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The countries whose official mirrors this build machine races: the one
/// its time zone stands for, as tzdata's `zone.tab` names it
/// ([`countries`]) -- none for a zone no country owns, `Etc/UTC` among
/// them, which races Debian's network alone.
/// The zone is `TZ`'s where it names one, else the one `/etc/localtime`
/// links to, as the C library takes it.
#[must_use]
pub fn countries_of_host() -> Vec<String> {
    countries_of(std::env::var("TZ").ok(), linked_zone)
}

/// The countries of the zone `named` (`TZ`'s value) names, else of the one
/// `linked` gives (`/etc/localtime`'s link): `TZ` unset, empty or a bare
/// `:` names none, as the C library takes it.
#[must_use]
pub fn countries_of(named: Option<String>, linked: impl FnOnce() -> Option<String>) -> Vec<String> {
    named
        .filter(|zone| !zone.trim_start_matches(':').is_empty())
        .or_else(linked)
        .and_then(|zone| zone_of(&zone))
        .map_or_else(Vec::new, |zone| countries(&zone))
}

/// Where `/etc/localtime` links to, if it is a link.
fn linked_zone() -> Option<String> {
    std::fs::read_link("/etc/localtime")
        .ok()
        .map(|link| link.to_string_lossy().into_owned())
}

/// The zone `said` names, as `TZ` or `/etc/localtime`'s link says it:
/// `Europe/Berlin` of `:Europe/Berlin`, of
/// `/usr/share/zoneinfo/Europe/Berlin` and of its `posix/` and `right/`
/// forms. None for a rule written out (`CET-1CEST`), which names no zone.
#[must_use]
pub fn zone_of(said: &str) -> Option<String> {
    let said = said.strip_prefix(':').unwrap_or(said);
    let zone = said.rsplit_once("zoneinfo/").map_or(said, |(_, zone)| zone);
    let zone = zone
        .strip_prefix("posix/")
        .or_else(|| zone.strip_prefix("right/"))
        .unwrap_or(zone);
    (!zone.is_empty() && !zone.starts_with('/') && atomos_config::country::is_a_known_zone(zone))
        .then(|| zone.to_owned())
}

/// The country `zone` stands for, as `zone.tab` names it -- a link such as
/// `Europe/Copenhagen` its own country's, though it keeps Berlin's clocks
/// ([`atomos_config::country::of_zone_alone`]).
#[must_use]
pub fn countries(zone: &str) -> Vec<String> {
    atomos_config::country::of_zone_alone(zone)
        .map_or_else(Vec::new, |country| vec![country.to_owned()])
}

/// The candidates raced: Debian's network, then the official mirror of each
/// of `countries`, by the name Debian gives a country's mirror: its ISO
/// 3166 code in lower case, but `uk` for the United Kingdom's `GB`.
#[must_use]
pub fn candidates(countries: &[String]) -> Vec<String> {
    std::iter::once(format!("{NETWORK}/{RACED}"))
        .chain(
            countries
                .iter()
                .map(|country| format!("http://ftp.{}.debian.org/{RACED}", mirror_of(country))),
        )
        .collect()
}

/// The name Debian gives the official mirror of `country`: its ISO 3166
/// code in lower case, but `uk` for the United Kingdom's `GB`.
fn mirror_of(country: &str) -> String {
    match country.to_ascii_lowercase().as_str() {
        "gb" => "uk".to_owned(),
        other => other.to_owned(),
    }
}

/// How a build reached Debian's archives, and why: what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// Where each archive is taken from.
    pub mirrors: Mirrors,
    /// How the raced archive's mirror was chosen.
    pub how: How,
}

/// How the raced archive's mirror was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    /// Not at all: Debian's network, as a build that names no builder's
    /// setting takes it, or one that asks no archive.
    Network,
    /// As the builder named it.
    Named,
    /// As this builder's last race chose it, at that moment.
    Remembered {
        /// When it was raced.
        raced: SystemTime,
    },
    /// Raced now, among so many candidates, and won in so long.
    Raced {
        /// How many candidates there were.
        candidates: usize,
        /// How long the winner's answer took.
        took: Duration,
    },
    /// Raced now, and no candidate answered in time: Debian's network.
    Unwon {
        /// How many candidates there were.
        candidates: usize,
    },
    /// The race's winner gave this build no answer it can take -- a release
    /// file of its archive refused: another suite's, older than this build
    /// machine verified before, expired, unsigned -- and was given up for
    /// Debian's network, to be raced again at the next build.
    GivenUp {
        /// The winner given up.
        mirror: String,
    },
}

impl Chosen {
    /// Whether the raced archive is taken from a race's winner other than
    /// Debian's network: one there is a network to fall back on behind.
    #[must_use]
    pub fn is_raced(&self) -> bool {
        matches!(self.how, How::Raced { .. } | How::Remembered { .. })
            && self.mirrors.chosen().any(|(archive, _)| archive == RACED)
    }

    /// The same, the race's winner given up for Debian's network: marked in
    /// `cache` to be raced again at the next build, as a winner that fell
    /// below half its throughput is ([`judged`]).
    #[must_use]
    pub fn given_up(self, cache: &Cache) -> Self {
        let mirror = self.mirrors.base(RACED);
        if let Some(mut kept) = cache.mirror(RACED)
            && kept.base == mirror
        {
            kept.raced = 0;
            if let Err(error) = cache.remember_mirror(RACED, &kept) {
                let said = atomos_journal::said(&error);
                tracing::debug!("{mirror}, given up: not kept so, raced again in a week: {said}");
            }
        }
        Self {
            mirrors: self.mirrors.without(RACED),
            how: How::GivenUp { mirror },
        }
    }
}

impl std::fmt::Display for Chosen {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let base = self.mirrors.base(RACED);
        let how = match &self.how {
            How::Network => String::new(),
            How::Named => ", as the build machine names it".to_owned(),
            How::Remembered { raced } => format!(
                ", the winner of this build machine's race at {}",
                crate::moment::readable(*raced)
            ),
            How::Raced { candidates, took } => format!(
                ", the first of {candidates} candidates to answer as new as Debian's network, in \
                 {:.2} s",
                took.as_secs_f64()
            ),
            How::Unwon { candidates } => format!(
                ": no answer of {candidates} candidates was taken within {} s",
                RACE.as_secs()
            ),
            How::GivenUp { mirror } => format!(
                ": {mirror} gave no answer this build machine can take, and is raced again at \
                 the next build"
            ),
        };
        let others: Vec<String> = self
            .mirrors
            .chosen()
            .filter(|(archive, _)| *archive != RACED)
            .map(|(archive, base)| format!("; {archive} from {base}"))
            .collect();
        write!(formatter, "{base}{how}{}", others.concat())
    }
}

/// A winner, as a build machine's cache keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// The mirror's address.
    pub base: String,
    /// When it won, in seconds since the epoch; nought for one to race
    /// again at the next build.
    pub raced: u64,
    /// The throughput it was first judged at, in bytes a second; nought
    /// until a build carried enough of it to judge.
    pub throughput: u64,
}

/// A fetch the race's threads own: each candidate is asked on a thread of
/// its own, and a race ends with its first winner, not with its slowest
/// candidate.
pub type Owned = Arc<dyn Fn(&str) -> Result<Vec<u8>, Unfetched> + Send + Sync>;

/// What a race takes of a candidate's answer: the date it verified as, in
/// seconds since the epoch -- none for one it refuses. The race's threads
/// own it.
pub type Accept = Arc<dyn Fn(&[u8]) -> Option<u64> + Send + Sync>;

/// Where this build machine reaches Debian's archives, as `setting` says:
/// the archives it names from where it names them; the raced one, where it
/// is to be raced, from the winner this machine's `cache` remembers, or
/// from the winner of a race run now and remembered -- each candidate asked
/// by `fetch` for the release file of the module in `registry` that
/// installs from it, and held to its keys as of `now`. Nothing is raced for
/// a build that asks no archive, which is the caller's to know.
#[must_use]
pub fn chosen(
    setting: &Setting,
    (registry, cache): (&Registry, &Cache),
    fetch: &Owned,
    now: SystemTime,
) -> Chosen {
    let mirrors = setting.named();
    let named = |how| Chosen {
        mirrors: mirrors.clone(),
        how,
    };
    if setting.named.contains_key(RACED) {
        return named(How::Named);
    }
    let Some(countries) = &setting.raced else {
        return named(How::Network);
    };
    if let Some(kept) = cache.mirror(RACED)
        && let Some(raced) = standing(&kept, now)
    {
        return Chosen {
            mirrors: mirrors.with(RACED, &kept.base),
            how: How::Remembered { raced },
        };
    }
    let Some((release, keyring)) = raced_release(registry) else {
        return named(How::Network);
    };
    let floor = crate::upstream::floor(registry, cache);
    let candidates = candidates(countries);
    let accept: Accept = Arc::new(move |bytes: &[u8]| {
        crate::upstream::verified(&release, &keyring, bytes, now)
            .and_then(|said| crate::upstream::held_to(said, &floor))
            .ok()
            .and_then(|said| said.releases.first().map(|release| release.date))
    });
    let rest = format!("dists/{}/InRelease", atomos_config::debian::RELEASE);
    match race(&candidates, &rest, &accept, fetch, RACE) {
        Some((winner, took)) => {
            let kept = Kept {
                base: winner.clone(),
                raced: seconds(now),
                throughput: 0,
            };
            if let Err(error) = cache.remember_mirror(RACED, &kept) {
                let said = atomos_journal::said(&error);
                tracing::debug!("the race's winner, {winner}: not kept, raced anew: {said}");
            }
            Chosen {
                mirrors: mirrors.with(RACED, &winner),
                how: How::Raced {
                    candidates: candidates.len(),
                    took,
                },
            }
        }
        None => named(How::Unwon {
            candidates: candidates.len(),
        }),
    }
}

/// When `kept` was raced, where it stands still at `now`: younger than
/// [`EXPIRY`], and not marked to be raced again.
fn standing(kept: &Kept, now: SystemTime) -> Option<SystemTime> {
    let raced = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(kept.raced))?;
    let age = now.duration_since(raced).ok()?;
    (kept.raced != 0 && age < EXPIRY).then_some(raced)
}

/// The release file the archive [`RACED`] is raced on -- the release's own
/// suite's -- and the keys it is held to, as the module that installs from
/// it describes them.
fn raced_release(registry: &Registry) -> Option<(Release, Keyring)> {
    let path = format!("{RACED}/dists/{}/InRelease", atomos_config::debian::RELEASE);
    registry
        .ordered()
        .filter_map(atomos_modulekit::module::Module::upstream)
        .filter_map(|upstream| upstream.asking.ok())
        .find_map(|archive| {
            let release = archive
                .releases
                .iter()
                .find(|release| release.path == path)?
                .clone();
            let mut keyring = Keyring::default();
            keyring.read(&archive.keyring).ok()?;
            Some((release, keyring))
        })
}

/// The first of `candidates` whose answer for `rest` below it `accept`s
/// and is no older than the first candidate's -- Debian's network, which
/// every mirror follows -- each asked by `fetch` on a thread of its own at
/// once, and how long its answer took: none where no candidate's is
/// accepted within `within`.
///
/// An answer that comes before the network's waits for it: a mirror days
/// behind answers as fast as one that is not, and only the network's date
/// tells the two apart. The first that is as new wins; the network itself
/// where none is. Where the network's answer is refused or never comes,
/// the first accepted answer wins, held to no more than `accept` holds it
/// to. The losers' threads are left to end by their own fetch's bounds;
/// what they answer is no longer heard.
#[must_use]
pub fn race(
    candidates: &[String],
    rest: &str,
    accept: &Accept,
    fetch: &Owned,
    within: Duration,
) -> Option<(String, Duration)> {
    let (answered, heard) = mpsc::channel();
    let started = Instant::now();
    for (place, base) in candidates.iter().enumerate() {
        let (answered, accept, fetch) = (answered.clone(), Arc::clone(accept), Arc::clone(fetch));
        let address = format!("{base}/{rest}");
        std::thread::spawn(move || {
            let date = match fetch(&address) {
                Ok(bytes) => accept(&bytes),
                Err(error) => {
                    tracing::debug!("the race: {address}: {}", atomos_journal::said(&error));
                    None
                }
            };
            if date.is_none() {
                tracing::debug!("the race: {address} gave no verified answer");
            }
            // A race that ended has nobody listening: nothing to tell.
            let _ = answered.send((place, date, started.elapsed()));
        });
    }
    drop(answered);
    let deadline = started + within;
    let won = |place: usize, took| candidates.get(place).map(|base| (base.clone(), took));
    // Accepted before the network answered, in the order they came.
    let mut waiting: Vec<(usize, u64, Duration)> = Vec::new();
    let mut network_refused = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok((place, date, took)) = heard.recv_timeout(left) else {
            // The time ran out, or every candidate answered: the first
            // accepted answer, if the network's never came.
            return waiting
                .first()
                .and_then(|&(place, _, took)| won(place, took));
        };
        if place == 0 {
            let Some(newest) = date else {
                network_refused = true;
                if let Some(&(place, _, took)) = waiting.first() {
                    return won(place, took);
                }
                continue;
            };
            return match waiting.iter().find(|(_, date, _)| *date >= newest) {
                Some(&(place, _, took)) => won(place, took),
                None => won(0, took),
            };
        }
        let Some(date) = date else {
            continue;
        };
        if network_refused {
            return won(place, took);
        }
        waiting.push((place, date, took));
    }
}

/// What a build says of the raced archive's mirror `chosen` -- kept in
/// `cache` -- by what the invocation's fetch scheduler `carried` from its
/// host so far, this build's transfers among them, in the time some
/// transfer of it was in flight: its first throughput
/// judged where none was, and the mirror marked to be raced again at the
/// next build where it fell below half of that. Nothing for a host that
/// carried less than [`JUDGED_FROM`], nor for a mirror that was not raced.
pub fn judged(
    cache: &Cache,
    chosen: &Chosen,
    carried: &BTreeMap<String, atomos_oci::fetch::Carried>,
) {
    if !matches!(chosen.how, How::Raced { .. } | How::Remembered { .. }) {
        return;
    }
    let base = chosen.mirrors.base(RACED);
    let Some(carried) = carried.get(&atomos_oci::fetch::host_of(&base)) else {
        return;
    };
    if carried.bytes < JUDGED_FROM || carried.busy.is_zero() {
        return;
    }
    let Some(mut kept) = cache.mirror(RACED) else {
        return;
    };
    if kept.base != base {
        return;
    }
    let throughput = throughput(carried.bytes, carried.busy);
    let before = kept.clone();
    if kept.throughput == 0 {
        kept.throughput = throughput;
    } else if throughput < kept.throughput / 2 {
        let (base, now, first) = (&kept.base, throughput >> 10, kept.throughput >> 10);
        tracing::info!("{base}: {now} KiB/s, under half its first {first} KiB/s: raced anew");
        kept.raced = 0;
    }
    if kept != before
        && let Err(error) = cache.remember_mirror(RACED, &kept)
    {
        let said = atomos_journal::said(&error);
        tracing::debug!("the mirror's throughput: not kept: {said}");
    }
}

/// `bytes` over `busy`, in bytes a second.
fn throughput(bytes: u64, busy: Duration) -> u64 {
    let rate = u128::from(bytes) * 1_000_000 / busy.as_micros().max(1);
    u64::try_from(rate).unwrap_or(u64::MAX)
}

/// `at` in seconds since the epoch; nought before it.
fn seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use super::{
        Accept, Chosen, EXPIRY, Error, How, Kept, Owned, RACE, Setting, candidates, countries,
        countries_of, countries_of_host, race, read, standing, throughput, zone_of,
    };
    use crate::mirror::{Mirrors, NETWORK};
    use crate::upstream::Unfetched;

    #[test]
    fn a_builder_names_each_archive_s_mirror_by_archive_and_address() {
        assert_eq!(read("").expect("nothing named"), BTreeMap::new());
        assert_eq!(
            read(
                "  debian=http://ftp.de.debian.org/debian/\n\
                 debian-security=https://mirror.example/debian-security "
            )
            .expect("both read"),
            BTreeMap::from([
                (
                    "debian".to_owned(),
                    "http://ftp.de.debian.org/debian".to_owned()
                ),
                (
                    "debian-security".to_owned(),
                    "https://mirror.example/debian-security".to_owned()
                ),
            ])
        );
    }

    #[test]
    fn a_word_that_names_no_archive_and_mirror_is_refused_naming_it() {
        let refused = |text: &str| read(text).expect_err("refused");
        assert_eq!(
            refused("debian"),
            Error::Unpaired {
                word: "debian".to_owned()
            }
        );
        assert_eq!(
            refused("ubuntu=http://archive.ubuntu.example/ubuntu"),
            Error::Archive {
                archive: "ubuntu".to_owned()
            }
        );
        for address in [
            "ftp://ftp.de.debian.org/debian",
            "http://",
            "http:///debian",
            "http://mirror.example/d\u{e9}bian",
            "mirror.example/debian",
        ] {
            assert_eq!(
                refused(&format!("debian={address}")),
                Error::Address {
                    address: address.to_owned()
                },
                "{address}"
            );
        }
        assert_eq!(
            refused("debian=http://one.example/debian debian=http://two.example/debian"),
            Error::Twice {
                archive: "debian".to_owned()
            }
        );
        // What it says names the word, and how one is written.
        assert_eq!(
            refused("debian").to_string(),
            "`debian` is no `<archive>=<address>`: `debian=http://mirror.example/debian`"
        );
        assert!(
            refused("debian=ftp://x")
                .to_string()
                .starts_with("`ftp://x` is no mirror's address: "),
        );
        assert_eq!(
            refused("ubuntu=http://x").to_string(),
            "`ubuntu` is none of Debian's archives atomos installs from: debian, debian-security"
        );
        assert_eq!(
            refused("debian=http://x debian=http://y").to_string(),
            "the archive `debian` is named twice"
        );
    }

    #[test]
    fn credentials_a_refusal_names_are_withheld() {
        let refused = |text: &str| read(text).expect_err("refused");
        // Refused for them, and shown without them -- a refusal reaches the
        // build's log -- as an address, an archive's name or a bare word.
        let cases = [
            (
                "debian=http://user:secret@mirror.example/debian",
                Error::Address {
                    address: "http://***".to_owned(),
                },
            ),
            // A raw `?` or `/` in a password bends no reading: none is made.
            (
                "debian=https://user:se?cret@mirror.example/debian",
                Error::Address {
                    address: "https://***".to_owned(),
                },
            ),
            (
                "debian=https://user:se/cret@mirror.example/debian",
                Error::Address {
                    address: "https://***".to_owned(),
                },
            ),
            (
                "debian=https://mirror.example/debian?token=secret",
                Error::Address {
                    address: "https://***".to_owned(),
                },
            ),
            (
                "debian=https://mirror.example/debian#secret",
                Error::Address {
                    address: "https://***".to_owned(),
                },
            ),
            (
                "https://user:secret@mirror.example/debian",
                Error::Unpaired {
                    word: "https://***".to_owned(),
                },
            ),
            (
                "user:secret@mirror.example",
                Error::Unpaired {
                    word: "***".to_owned(),
                },
            ),
            // Split at its first `=`: what comes before it is no archive.
            (
                "https://user:secret@mirror.example/debian?pass=secret",
                Error::Archive {
                    archive: "https://***".to_owned(),
                },
            ),
            // A password with an `=` in it splits the word there: the
            // whole text decides, not the part.
            (
                "https://user:dG9rZW4=@mirror.example/debian",
                Error::Archive {
                    archive: "https://***".to_owned(),
                },
            ),
            // One with a space splits the text into words: none is shown.
            (
                "debian=https://u:pa secret wo@mirror.example/debian",
                Error::Unpaired {
                    word: "***".to_owned(),
                },
            ),
            // A scheme of anything but letters is no scheme, and not shown.
            (
                "user:secret@x://mirror.example",
                Error::Unpaired {
                    word: "***".to_owned(),
                },
            ),
        ];
        for (text, error) in cases {
            let said = refused(text);
            assert_eq!(said, error, "{text}");
            let said = said.to_string();
            assert!(
                !["secret", "user", "dG9rZW4"]
                    .iter()
                    .any(|word| said.contains(word)),
                "{said}"
            );
        }
        // A word with none of them is named as it is: which one was wrong.
        assert_eq!(
            refused("debian=ftp://mirror.example/debian"),
            Error::Address {
                address: "ftp://mirror.example/debian".to_owned()
            }
        );
    }

    #[test]
    fn a_named_setting_takes_each_archive_it_names_from_its_mirror_alone() {
        let setting = Setting {
            named: read("debian-security=http://mirror.example/debian-security").expect("read"),
            raced: None,
        };
        assert_eq!(
            setting.named(),
            Mirrors::network().only("debian-security", "http://mirror.example/debian-security")
        );
        assert_eq!(Setting::default().named(), Mirrors::network());
    }

    #[test]
    fn the_zone_is_read_as_the_c_library_reads_tz_and_the_localtime_link() {
        for said in [
            "Europe/Berlin",
            ":Europe/Berlin",
            "/usr/share/zoneinfo/Europe/Berlin",
            "../usr/share/zoneinfo/Europe/Berlin",
            "/usr/share/zoneinfo/posix/Europe/Berlin",
            "/usr/share/zoneinfo/right/Europe/Berlin",
        ] {
            assert_eq!(zone_of(said).as_deref(), Some("Europe/Berlin"), "{said}");
        }
        assert_eq!(zone_of("Etc/UTC").as_deref(), Some("Etc/UTC"));
        for said in ["CET-1CEST", "", ":", "/etc/localtime", "Mars/Olympus_Mons"] {
            assert_eq!(zone_of(said), None, "{said}");
        }
    }

    #[test]
    fn a_zone_names_the_country_it_is_the_own_zone_of_and_utc_none() {
        assert_eq!(countries("Europe/Berlin"), ["DE"]);
        assert_eq!(countries("America/New_York"), ["US"]);
        // A link to another country's clocks stands for its own country.
        assert_eq!(countries("Europe/Copenhagen"), ["DK"]);
        assert_eq!(countries("Etc/UTC"), Vec::<String>::new());
    }

    #[test]
    fn the_build_machine_s_countries_are_at_most_one_known_country() {
        // Whatever this machine is set to: none, or one ISO 3166 country
        // tzdata knows -- what the candidates are named by.
        let countries = countries_of_host();
        assert!(countries.len() <= 1, "{countries:?}");
        for country in &countries {
            assert!(atomos_config::country::is_known(country), "{country}");
        }
    }

    #[test]
    fn tz_names_the_zone_unless_empty_and_the_link_answers_otherwise() {
        let linked = || Some("/usr/share/zoneinfo/America/New_York".to_owned());
        let named = |zone: &str| Some(zone.to_owned());
        assert_eq!(countries_of(named(":Europe/Berlin"), linked), ["DE"]);
        assert_eq!(countries_of(named("Europe/Berlin"), || None), ["DE"]);
        assert_eq!(countries_of(named(":"), linked), ["US"]);
        assert_eq!(countries_of(named(""), linked), ["US"]);
        assert_eq!(countries_of(None, linked), ["US"]);
        assert_eq!(countries_of(None, || None), Vec::<String>::new());
        assert_eq!(
            countries_of(named("CET-1CEST"), linked),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_candidates_are_debian_s_network_and_each_country_s_official_mirror() {
        assert_eq!(
            candidates(&["DE".to_owned(), "at".to_owned()]),
            [
                "http://deb.debian.org/debian",
                "http://ftp.de.debian.org/debian",
                "http://ftp.at.debian.org/debian",
            ]
        );
        assert_eq!(candidates(&[]), [format!("{NETWORK}/debian")]);
        // Debian names the United Kingdom's mirror `uk`, not ISO's `gb`.
        assert_eq!(
            candidates(&["GB".to_owned()]),
            [
                "http://deb.debian.org/debian",
                "http://ftp.uk.debian.org/debian"
            ]
        );
    }

    /// A fetch that answers each address after its delay, with its bytes or
    /// that it has none, and notes what was asked.
    fn served(
        answers: &[(&str, Duration, Option<&'static [u8]>)],
    ) -> (Owned, Arc<Mutex<Vec<String>>>) {
        let answers: BTreeMap<String, (Duration, Option<&'static [u8]>)> = answers
            .iter()
            .map(|(address, delay, bytes)| ((*address).to_owned(), (*delay, *bytes)))
            .collect();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&asked);
        let fetch: Owned = Arc::new(move |address: &str| {
            noted
                .lock()
                .expect("held by nobody")
                .push(address.to_owned());
            let (delay, bytes) = answers.get(address).copied().unwrap_or_default();
            std::thread::sleep(delay);
            bytes
                .map(<[u8]>::to_vec)
                .ok_or_else(|| Unfetched::Unrecorded {
                    path: address.to_owned(),
                })
        });
        (fetch, asked)
    }

    /// Takes an answer `dated <seconds>` as verified at that date, and
    /// refuses every other.
    fn accepting() -> Accept {
        Arc::new(|bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .ok()?
                .strip_prefix("dated ")?
                .parse()
                .ok()
        })
    }

    #[test]
    fn the_first_accepted_answer_wins_and_a_faster_wrong_one_does_not() {
        let (fetch, asked) = served(&[
            ("http://a.example/debian/f", Duration::ZERO, Some(b"forged")),
            (
                "http://b.example/debian/f",
                Duration::from_millis(50),
                Some(b"dated 2"),
            ),
            (
                "http://c.example/debian/f",
                Duration::from_secs(5),
                Some(b"dated 2"),
            ),
        ]);
        let candidates = ["a", "b", "c"].map(|one| format!("http://{one}.example/debian"));
        let (winner, took) = race(&candidates, "f", &accepting(), &fetch, RACE).expect("a winner");
        assert_eq!(winner, "http://b.example/debian");
        assert!(
            took >= Duration::from_millis(50) && took < Duration::from_secs(5),
            "{took:?}"
        );
        // Every candidate was asked at once.
        let mut asked = asked.lock().expect("held by nobody").clone();
        asked.sort();
        assert_eq!(asked.len(), 3, "{asked:?}");
    }

    #[test]
    fn a_mirror_behind_the_network_never_wins_and_the_first_as_new_does() {
        // The network answers last; one mirror answers at once from a
        // state behind it, the other later from the network's own.
        let candidates = ["a", "b", "c"].map(|one| format!("http://{one}.example/debian"));
        let (fetch, _) = served(&[
            (
                "http://a.example/debian/f",
                Duration::from_millis(300),
                Some(b"dated 2"),
            ),
            (
                "http://b.example/debian/f",
                Duration::ZERO,
                Some(b"dated 1"),
            ),
            (
                "http://c.example/debian/f",
                Duration::from_millis(50),
                Some(b"dated 2"),
            ),
        ]);
        let (winner, took) = race(&candidates, "f", &accepting(), &fetch, RACE).expect("a winner");
        assert_eq!(winner, "http://c.example/debian");
        assert!(took < Duration::from_millis(300), "its own time: {took:?}");
        // Where every mirror is behind it, the network wins.
        let (fetch, _) = served(&[
            (
                "http://a.example/debian/f",
                Duration::from_millis(50),
                Some(b"dated 2"),
            ),
            (
                "http://b.example/debian/f",
                Duration::ZERO,
                Some(b"dated 1"),
            ),
        ]);
        let (winner, _) =
            race(&candidates[..2], "f", &accepting(), &fetch, RACE).expect("a winner");
        assert_eq!(winner, "http://a.example/debian");
        // And a mirror ahead of the network wins as one as new does.
        let (fetch, _) = served(&[
            (
                "http://a.example/debian/f",
                Duration::from_millis(50),
                Some(b"dated 2"),
            ),
            (
                "http://b.example/debian/f",
                Duration::ZERO,
                Some(b"dated 3"),
            ),
        ]);
        let (winner, _) =
            race(&candidates[..2], "f", &accepting(), &fetch, RACE).expect("a winner");
        assert_eq!(winner, "http://b.example/debian");
    }

    #[test]
    fn without_the_network_s_answer_the_first_accepted_one_wins() {
        let candidates = ["a", "b", "c"].map(|one| format!("http://{one}.example/debian"));
        // The network refused, after a mirror answered, or before.
        for delay in [Duration::from_millis(50), Duration::ZERO] {
            let (fetch, _) = served(&[
                ("http://a.example/debian/f", delay, Some(b"forged")),
                (
                    "http://b.example/debian/f",
                    Duration::from_millis(20),
                    Some(b"dated 1"),
                ),
            ]);
            let (winner, _) =
                race(&candidates[..2], "f", &accepting(), &fetch, RACE).expect("a winner");
            assert_eq!(winner, "http://b.example/debian", "{delay:?}");
        }
        // The network slower than the race: the first accepted answer, when
        // the time runs out.
        let (fetch, _) = served(&[
            (
                "http://a.example/debian/f",
                Duration::from_secs(2),
                Some(b"dated 2"),
            ),
            ("http://b.example/debian/f", Duration::ZERO, Some(b"forged")),
            (
                "http://c.example/debian/f",
                Duration::from_millis(20),
                Some(b"dated 1"),
            ),
        ]);
        let started = std::time::Instant::now();
        let (winner, _) = race(
            &candidates,
            "f",
            &accepting(),
            &fetch,
            Duration::from_millis(200),
        )
        .expect("a winner");
        assert_eq!(winner, "http://c.example/debian");
        assert!(started.elapsed() >= Duration::from_millis(200), "waited");
    }

    #[test]
    fn a_race_nobody_wins_ends_when_every_candidate_answered_or_its_time_ran_out() {
        let (fetch, _) = served(&[("http://a.example/debian/f", Duration::ZERO, Some(b"forged"))]);
        let candidates = ["a", "b"].map(|one| format!("http://{one}.example/debian"));
        let started = std::time::Instant::now();
        assert_eq!(race(&candidates, "f", &accepting(), &fetch, RACE), None);
        assert!(
            started.elapsed() < RACE,
            "every answer heard, nothing waited out"
        );
        // A candidate slower than the race loses by the clock.
        let (slow, _) = served(&[(
            "http://a.example/debian/f",
            Duration::from_secs(2),
            Some(b"dated 2"),
        )]);
        assert_eq!(
            race(
                &candidates[..1],
                "f",
                &accepting(),
                &slow,
                Duration::from_millis(20)
            ),
            None
        );
    }

    #[test]
    fn a_winner_stands_for_its_week_and_not_when_marked_to_race_again() {
        let raced = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        let kept = Kept {
            base: "http://ftp.de.debian.org/debian".to_owned(),
            raced: 500_000 * 3600,
            throughput: 0,
        };
        assert_eq!(standing(&kept, raced), Some(raced));
        assert_eq!(
            standing(&kept, raced + EXPIRY - Duration::from_secs(1)),
            Some(raced)
        );
        assert_eq!(standing(&kept, raced + EXPIRY), None, "a week on");
        assert_eq!(
            standing(&kept, raced - Duration::from_secs(1)),
            None,
            "a clock set back is no reason to trust it"
        );
        let marked = Kept { raced: 0, ..kept };
        assert_eq!(standing(&marked, raced), None);
    }

    #[test]
    fn what_the_choice_says_names_the_mirror_and_why() {
        let raced = Mirrors::network().with("debian", "http://ftp.de.debian.org/debian");
        let said = |mirrors: &Mirrors, how: How| {
            Chosen {
                mirrors: mirrors.clone(),
                how,
            }
            .to_string()
        };
        assert_eq!(
            said(&Mirrors::network(), How::Network),
            "http://deb.debian.org/debian"
        );
        assert_eq!(
            said(&raced, How::Named),
            "http://ftp.de.debian.org/debian, as the build machine names it"
        );
        assert_eq!(
            said(
                &raced,
                How::Remembered {
                    raced: SystemTime::UNIX_EPOCH + Duration::from_hours(490_620)
                }
            ),
            "http://ftp.de.debian.org/debian, the winner of this build machine's race at \
             2025-12-20 12:00 UTC"
        );
        assert_eq!(
            said(
                &raced,
                How::Raced {
                    candidates: 2,
                    took: Duration::from_millis(130)
                }
            ),
            "http://ftp.de.debian.org/debian, the first of 2 candidates to answer as new as \
             Debian's network, in 0.13 s"
        );
        assert_eq!(
            said(&Mirrors::network(), How::Unwon { candidates: 3 }),
            "http://deb.debian.org/debian: no answer of 3 candidates was taken within 20 s"
        );
        // An archive taken from a mirror besides the raced one is said too.
        let security = raced.only("debian-security", "http://mirror.example/debian-security");
        assert_eq!(
            said(&security, How::Named),
            "http://ftp.de.debian.org/debian, as the build machine names it; debian-security \
             from http://mirror.example/debian-security"
        );
    }

    #[test]
    fn throughput_is_bytes_over_the_busy_time_and_never_divides_by_nought() {
        assert_eq!(throughput(32 << 20, Duration::from_secs(2)), 16 << 20);
        assert_eq!(throughput(1, Duration::ZERO), 1_000_000);
        assert_eq!(throughput(u64::MAX, Duration::from_micros(1)), u64::MAX);
    }
}
