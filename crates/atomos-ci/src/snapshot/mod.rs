// SPDX-License-Identifier: Apache-2.0

//! The local snapshots stages 1 and 2 judge against, never the network
//! (decision 0200, the owner's answer Q3; Q-625): the `RustSec` advisory
//! database, and the current stable release of Rust.
//!
//! A snapshot is a copy this machine keeps, and the moment its last
//! refresh finished, which the refresh writes beside it (`atomos-refreshed`,
//! RFC 3339). It is current for 24 hours from that moment. An older one,
//! one with no such moment, one whose moment lies more than an hour past
//! this machine's clock, or a place that holds no copy or two, is refused,
//! and what judges against it says to refresh it. A scheduled job
//! refreshes each every six hours ([`crate::schedule`]); stage 3 and every
//! release refresh first. What is published within the day is caught at
//! the next refresh, not at the commit: the trade the owner chose for a
//! commit judged with the network down and never failed by it.
//!
//! - **The advisories** are the copy `cargo deny fetch db` keeps under
//!   `$CARGO_HOME/advisory-dbs`, which `cargo deny --offline` and `cargo
//!   audit --no-fetch --db` read: the place is cargo-deny's own, so that
//!   both tools read the one copy.
//! - **The toolchain**'s copy is every stable release of Rust and the day
//!   it came out, as the list of Rust's published manifests says them
//!   (`manifests.txt`: `dist/<day>/channel-rust-<version>.toml`), against
//!   which the release tier and the landing check hold the pin of
//!   `rust-toolchain.toml` to the oldest release after it once the
//!   intake's hold of that one has passed (§2, [`crate::toolchain`]) --
//!   every release, not the newest alone, so that a release the newest
//!   followed is judged by its own day. Before the list is taken, the
//!   stable channel's manifest (`channel-rust-stable.toml`) is believed
//!   only through the Rust project's signature over it (Q-283), and beside
//!   the releases the signed candidate of the next release is recorded as
//!   `next` ([`toolchain`]). It is kept beside the toolchains it
//!   judges, under `$RUSTUP_HOME/atomos-toolchain-snapshot`: every user
//!   that builds with the machine's toolchain reads its `RUSTUP_HOME` --
//!   a gate host's run accounts each have a home of their own and share
//!   root's toolchain, read-only, whose snapshot the keeper account
//!   `releases` keeps -- so the one refresh serves them all, where a state
//!   directory of each user's would leave every account's empty.
//!
//! Beside the advisories, their refresh keeps crates.io's index entries of
//! the crates adopted code follows, which the yanked check reads
//! ([`adopted`]); what they keep is judged once, by the entries themselves
//! ([`index`]).
//!
//! **A snapshot of atomos's own form says its form** ([`FORM`]). The
//! program that refreshes a snapshot is a copy installed once per machine
//! ([`crate::schedule`]), and the program that reads it is every tree's own:
//! the two meet at the snapshot's files, and where one writes a form the
//! other does not read, the reader would judge what it cannot read -- the
//! toolchain's undated list of an older program read as no release at all
//! (2026-12-28, foldtraini). So the refresh writes the number of its form
//! beside its files, and a reader that meets another names the program
//! that wrote it, older or newer, and the step that renews it, before it
//! reads anything else. The toolchain's files are all atomos's own form;
//! the advisories' are cargo-deny's copy and cargo's layout, whose readers
//! are those tools, and say none ([`Kind::form`]).

pub mod adopted;
pub mod index;
pub mod toolchain;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_intake::version::Version;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_syscall_process::supervision;
use jiff::{SignedDuration, Timestamp};

use self::adopted::Given;
use crate::model::Stage;
use crate::process::Program;

/// How long a refreshed copy is current.
pub const LIFETIME: SignedDuration = SignedDuration::from_hours(24);

/// How far past this machine's clock a stamp may lie and still be
/// credible: a stamp written by a clock that kept time is never ahead by
/// this much.
pub const SKEW: SignedDuration = SignedDuration::from_hours(1);

/// The file a finished refresh writes, in the snapshot's place.
pub const STAMP: &str = "atomos-refreshed";

/// The name `cargo deny` gives a database's copy: the URL's last part and
/// a hash of it.
pub const COPY: &str = "advisory-db-";

/// The file a refresh of a snapshot of atomos's own form writes in its
/// place, after its files and before its stamp: the number of the form
/// they are written in and the moment of the stamp it writes next, a space
/// between, a line -- `2 2026-12-28T15:23:42Z` ([`Kind::form`]). The moment
/// ties the form to the refresh that said it: a program older than forms
/// leaves the file as it is and writes a stamp of its own, which is then
/// not the one the form was said with.
pub const FORM: &str = "atomos-form";

/// The form of the toolchain snapshot's files this program writes and
/// reads: [`STABLE`] a release and its day a line, [`toolchain::NEXT`] and
/// [`toolchain::BELIEVED`] as their writers say them, and
/// [`toolchain::GATED`], which the candidate stage writes in a place of its
/// own beside the snapshot. Form 1 was the list of versions alone, a line each, which every
/// program before 2026-12-26 (8d12fed4e1e, committed then) wrote and said no form of; a
/// change to what any of these files holds raises it.
pub const TOOLCHAIN_FORM: u32 = 2;

/// The file the toolchain's copy is, in its place: every stable release,
/// a line each in the order of their versions, its version and the day it
/// came out, `1.101.0 2026-12-24`.
pub const STABLE: &str = "stable";

/// Where Rust lists every manifest it published below its distribution
/// server ([`toolchain::Sources::releases`]), each under the day it came
/// out: a stable release's as `dist/<day>/channel-rust-<version>.toml`.
pub const MANIFESTS: &str = "manifests.txt";

/// How long a refresh's program may take: a clone of the advisory
/// database, a few tens of megabytes; the verifier's word on a manifest.
pub const REFRESHING: Duration = Duration::from_secs(600);

/// How long one fetch of the toolchain's snapshot may take, its body
/// included: a release's manifest, under a mebibyte, its signature, or the
/// list of Rust's manifests, a few megabytes -- two minutes each.
pub const FETCHING: Duration = Duration::from_secs(120);

/// The largest list of Rust's manifests taken: a few megabytes in
/// December 2026, one line a manifest Rust ever published, and room for
/// years of a release every six weeks and a nightly every day.
const LARGEST_LIST: u64 = 64 << 20;

/// A snapshot of the CI's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The `RustSec` advisory database.
    Advisories,
    /// The current stable release of Rust.
    Toolchain,
}

impl Kind {
    /// Both, in order.
    pub const ALL: [Self; 2] = [Self::Advisories, Self::Toolchain];

    /// The stage that judges against it: the deps stage the advisories,
    /// the contract stage the toolchain's pin (§2).
    #[must_use]
    pub fn judged_by(self) -> Stage {
        match self {
            Self::Advisories => Stage::Deps,
            Self::Toolchain => Stage::Contract,
        }
    }

    /// The snapshot, as a sentence names it.
    #[must_use]
    pub fn named(self) -> &'static str {
        match self {
            Self::Advisories => "the advisory snapshot",
            Self::Toolchain => "the toolchain snapshot",
        }
    }

    /// The scheduled job that refreshes it.
    #[must_use]
    pub fn job(self) -> &'static str {
        crate::schedule::of(self).name
    }

    /// What one copy is, as a sentence counts them.
    #[must_use]
    pub fn copies(self) -> &'static str {
        match self {
            Self::Advisories => "copies of the database",
            Self::Toolchain => "versions of the stable release",
        }
    }

    /// The form of its files this program writes and reads ([`FORM`]):
    /// the toolchain's, all of whose files are atomos's own; none for the
    /// advisories, whose copy is cargo-deny's and whose index entries are
    /// in cargo's layout, read by those tools and by no reader of a tree's
    /// that an older program's form could mislead.
    #[must_use]
    pub fn form(self) -> Option<u32> {
        match self {
            Self::Advisories => None,
            Self::Toolchain => Some(TOOLCHAIN_FORM),
        }
    }
}

/// Why the form a place says could not be read.
#[derive(Debug, thiserror::Error)]
pub enum FormUnread {
    /// Its file could not be read.
    #[error("{FORM} could not be read")]
    Unread(#[source] std::io::Error),
    /// Its file holds no number and moment.
    #[error("{FORM} holds {0:?}, no form and moment")]
    Unsaid(String),
}

/// The form a place says it is in, as [`FORM`] says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormSaid {
    /// The form's number.
    pub form: u32,
    /// The moment of the stamp it was said with, as written: compared with
    /// the stamp's text, never read as a moment.
    pub moment: String,
}

/// `text`, what a [`FORM`] file holds, read: a form's number, a space and
/// the moment of the stamp it was said with -- never empty, as the line is
/// read without the white space around it -- that white space and the
/// moment's own aside.
///
/// # Errors
///
/// [`FormUnread::Unsaid`]: it holds no number, or nothing after it.
pub fn form_read(text: &str) -> Result<FormSaid, FormUnread> {
    text.trim()
        .split_once(' ')
        .and_then(|(form, moment)| {
            Some(FormSaid {
                form: form.parse().ok()?,
                moment: moment.trim().to_owned(),
            })
        })
        .ok_or_else(|| FormUnread::Unsaid(text.trim().to_owned()))
}

/// The form `place` says its files are in ([`FORM`]): none where it says
/// none, the place refreshed before forms were said.
///
/// # Errors
///
/// [`FormUnread`]: its file cannot be read, or holds no number and moment.
fn form_in(place: &Path) -> Result<Option<FormSaid>, FormUnread> {
    match std::fs::read_to_string(place.join(FORM)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(FormUnread::Unread(error)),
        Ok(text) => form_read(&text).map(Some),
    }
}

/// What a reader found of a place's form that is not its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The place says no form: refreshed before forms were said.
    Unsaid,
    /// An older form, by its number.
    Older(u32),
    /// This program's form, by its number, and a stamp a refresh wrote
    /// after it: one that says no form.
    Restamped(u32),
}

impl std::fmt::Display for Found {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsaid => write!(formatter, "which says no form"),
            Self::Older(form) => write!(formatter, "form {form}"),
            Self::Restamped(form) => {
                write!(formatter, "which stamped it after form {form} was said")
            }
        }
    }
}

/// The environment a snapshot's place is found from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Places {
    /// `CARGO_HOME`.
    pub cargo_home: Option<PathBuf>,
    /// `RUSTUP_HOME`: the toolchains', shared by every user that builds
    /// with them.
    pub rustup_home: Option<PathBuf>,
    /// `HOME`.
    pub home: Option<PathBuf>,
}

impl Places {
    /// The process's own.
    #[must_use]
    pub fn from_environment() -> Self {
        let named = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            cargo_home: named("CARGO_HOME"),
            rustup_home: named("RUSTUP_HOME"),
            home: named("HOME"),
        }
    }

    /// Where `kind`'s copy and stamp are kept, or None where neither its
    /// variable nor `HOME` is set.
    #[must_use]
    pub fn of(&self, kind: Kind) -> Option<PathBuf> {
        match kind {
            Kind::Advisories => self
                .cargo_home
                .clone()
                .or_else(|| self.home.as_ref().map(|home| home.join(".cargo")))
                .map(|home| home.join("advisory-dbs")),
            Kind::Toolchain => self
                .rustup()
                .map(|rustup| rustup.join("atomos-toolchain-snapshot")),
        }
    }

    /// rustup's home, which holds the toolchain snapshot and every
    /// toolchain rustup installed: `RUSTUP_HOME`, or `.rustup` in `HOME`,
    /// as rustup finds it; None where neither is set.
    #[must_use]
    pub fn rustup(&self) -> Option<PathBuf> {
        self.rustup_home
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".rustup")))
    }
}

/// A snapshot found current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    /// What it is: the advisories' copy, or the stable releases, each with
    /// the day it came out ([`releases_of`]).
    pub held: String,
    /// How old it is, as a sentence.
    pub said: String,
}

/// A snapshot's age, said: `1 hour`, `3 hours`.
fn hours(age: SignedDuration) -> String {
    match age.as_hours() {
        1 => "1 hour".to_owned(),
        hours => format!("{} hours", hours.max(0)),
    }
}

/// Why a snapshot is not current, judged by its stamp and its copies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Stale {
    /// Its place holds no copy, or more than one.
    #[error("{} holds {count} {}, not one", .kind.named(), .kind.copies())]
    Copies {
        /// The snapshot.
        kind: Kind,
        /// How many it holds.
        count: usize,
    },
    /// No refresh ever finished.
    #[error("{} was never refreshed here", .kind.named())]
    Never {
        /// The snapshot.
        kind: Kind,
    },
    /// Its stamp says no moment.
    #[error("{}'s stamp says no moment: {stamp:?}", .kind.named())]
    NoMoment {
        /// The snapshot.
        kind: Kind,
        /// What the stamp says.
        stamp: String,
    },
    /// Its stamp is more than [`SKEW`] ahead of the clock.
    #[error("{} says it was refreshed at {stamp}, ahead of this machine's clock", .kind.named())]
    Ahead {
        /// The snapshot.
        kind: Kind,
        /// What the stamp says.
        stamp: String,
    },
    /// It is older than [`LIFETIME`].
    #[error("{} was refreshed {age} ago, past the {} hours it is current for", .kind.named(), LIFETIME.as_hours())]
    Old {
        /// The snapshot.
        kind: Kind,
        /// How old it is, said.
        age: String,
    },
}

/// A snapshot a run cannot judge by: where it is, why, and the command
/// that refreshes it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotCurrent {
    /// Its place cannot be found.
    #[error("{}: neither its variable nor HOME is set; refresh it with cargo xtask schedule run {}", .0.named(), .0.job())]
    Placeless(Kind),
    /// Its place was written by an older program than this one, in a form
    /// this one does not read ([`FORM`]): nothing else of it is judged.
    #[error(
        "{} in {place} was written by an older program, {found}, and this one reads form {ours}: run cargo xtask schedule install from a checkout of the live head -- develop, or the newest line QA has pinned -- never a lane's, then cargo xtask schedule run {}",
        .kind.named(),
        .kind.job()
    )]
    Older {
        /// The snapshot.
        kind: Kind,
        /// Its place.
        place: String,
        /// What its place says of its form.
        found: Found,
        /// The form this program reads.
        ours: u32,
    },
    /// Its place was written by a newer program than this one, in a form
    /// this one does not read.
    #[error(
        "{} in {place} was written by a newer program, form {found}, and this one reads form {ours}: judge it with a program built from a tree as new as the one its timer runs",
        .kind.named()
    )]
    Newer {
        /// The snapshot.
        kind: Kind,
        /// Its place.
        place: String,
        /// The form its place says.
        found: u32,
        /// The form this program reads.
        ours: u32,
    },
    /// Its place says no form it was written in, though a refresh stamped
    /// it. Its cause is said whole into `why`, as [`NotCurrent::Unlisted`]'s
    /// is.
    #[error(
        "{} in {place} says no form it was written in ({why}); refresh it with cargo xtask schedule run {}",
        .kind.named(),
        .kind.job()
    )]
    Unformed {
        /// The snapshot.
        kind: Kind,
        /// Its place.
        place: String,
        /// Why, said.
        why: String,
    },
    /// Its place holds no current copy.
    #[error(
        "{} in {place} is not current; refresh it with cargo xtask schedule run {}, and ask cargo xtask validate schedule {} whether its timer runs this program's schedule",
        .kind.named(),
        .kind.job(),
        .kind.job()
    )]
    Stale {
        /// The snapshot.
        kind: Kind,
        /// Its place.
        place: String,
        /// Why.
        #[source]
        stale: Stale,
    },
    /// The checkout it is judged for declares no register of adopted code
    /// it can derive: what that checkout adopts cannot be known kept. Its cause is
    /// said whole into `why`, since a verdict on the snapshots is compared
    /// and cloned ([`Snapshots`]) and the reader's error is neither.
    #[error(
        "the advisory snapshot cannot be judged for {checkout}: its adopted code could not be read ({why})"
    )]
    Unlisted {
        /// The checkout.
        checkout: String,
        /// Why, said whole.
        why: String,
    },
    /// A version the checkout adopts has no index entry: the deps stage of
    /// a run of it could not judge whether upstream yanked it.
    #[error(
        "the advisory snapshot in {place} keeps no index entry of {unkept}, which {checkout} adopts; refresh it with cargo xtask schedule run --checkout {checkout} advisory-snapshot"
    )]
    Unkept {
        /// Its place.
        place: String,
        /// The checkout.
        checkout: String,
        /// Each crate and version without its entry, said.
        unkept: String,
    },
}

/// Whether `kind`'s snapshot, whose stamp says `stamp` (none: no stamp)
/// and whose place holds `copies` copies, is current at `now`: how old it
/// is, or why it is refused.
///
/// # Errors
///
/// It is not current: why.
pub fn judged(
    kind: Kind,
    stamp: Option<&str>,
    copies: usize,
    now: Timestamp,
) -> Result<String, Stale> {
    if copies != 1 {
        return Err(Stale::Copies {
            kind,
            count: copies,
        });
    }
    let Some(stamp) = stamp else {
        return Err(Stale::Never { kind });
    };
    let stamp = stamp.trim().to_owned();
    let Ok(refreshed) = stamp.parse::<Timestamp>() else {
        return Err(Stale::NoMoment { kind, stamp });
    };
    if refreshed > now.saturating_add(SKEW).unwrap_or(now) {
        return Err(Stale::Ahead { kind, stamp });
    }
    let age = now.duration_since(refreshed);
    if age > LIFETIME {
        return Err(Stale::Old {
            kind,
            age: hours(age),
        });
    }
    Ok(format!("{} was refreshed {} ago", kind.named(), hours(age)))
}

/// What `kind`'s place holds: its copies -- the advisories' directories,
/// or the stable releases, one copy if its file holds them -- and its
/// stamp.
fn held(kind: Kind, place: &Path) -> (Vec<String>, Option<String>) {
    let stamp = std::fs::read_to_string(place.join(STAMP)).ok();
    let copies = match kind {
        Kind::Advisories => {
            let mut copies: Vec<String> = std::fs::read_dir(place)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| entry.path().join("crates").is_dir())
                .map(|entry| entry.path().to_string_lossy().into_owned())
                .filter(|path| {
                    Path::new(path)
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(COPY))
                })
                .collect();
            copies.sort();
            copies
        }
        Kind::Toolchain => std::fs::read_to_string(place.join(STABLE))
            .ok()
            .and_then(|text| releases_of(&text))
            .map(|releases| said(&releases))
            .into_iter()
            .collect(),
    };
    (copies, stamp)
}

/// A stable release's version, `1.92.0`, as the toolchain's copy holds it:
/// a release by its whole version, as the one reader of the pin takes one
/// (`atomos_toolchain_file::is_release`), white space around it aside.
fn version_of(text: &str) -> Option<String> {
    let version = text.trim();
    atomos_toolchain_file::is_release(version).then(|| version.to_owned())
}

/// Rust's stable release, as its channel's manifest says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stable {
    /// Its version, a release by its whole version: `1.101.0`.
    pub version: Version,
    /// The day it came out.
    pub released: jiff::civil::Date,
}

impl std::fmt::Display for Stable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.version, self.released)
    }
}

/// The stable releases the toolchain's copy holds, a line each in the
/// order of their versions, `1.101.0 2026-12-24`: a version, a space, the
/// day it came out, white space around the line aside; none where it holds
/// no release, or anything else.
#[must_use]
pub fn releases_of(text: &str) -> Option<Vec<Stable>> {
    let releases = text
        .lines()
        .map(|line| {
            let (version, released) = line.trim().split_once(' ')?;
            Some(Stable {
                version: atomos_intake::version::read(&version_of(version)?).ok()?,
                released: released.parse().ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let ordered = releases
        .windows(2)
        .all(|pair| pair[0].version < pair[1].version);
    (!releases.is_empty() && ordered).then_some(releases)
}

/// `releases` as the toolchain's copy holds them ([`releases_of`]).
#[must_use]
pub fn said(releases: &[Stable]) -> String {
    releases
        .iter()
        .map(|release| release.to_string() + "\n")
        .collect()
}

/// Whether `kind`'s place, `place`, is in the form this program reads
/// ([`FORM`]), said with the stamp the place holds: judged where a refresh
/// stamped it -- a place never refreshed is said so by its stamp -- and for
/// a kind of atomos's own form alone.
///
/// # Errors
///
/// It says another form, or none, or was stamped since its form was said:
/// which program wrote it, and how to renew that one.
pub(crate) fn formed(kind: Kind, place: &Path) -> Result<(), NotCurrent> {
    let stamp = std::fs::read_to_string(place.join(STAMP)).ok();
    let (Some(ours), Some(stamp)) = (kind.form(), stamp) else {
        return Ok(());
    };
    let older = |found| NotCurrent::Older {
        kind,
        place: place.display().to_string(),
        found,
        ours,
    };
    match form_in(place) {
        Ok(Some(said)) if said.form > ours => Err(NotCurrent::Newer {
            kind,
            place: place.display().to_string(),
            found: said.form,
            ours,
        }),
        Ok(Some(said)) if said.form < ours => Err(older(Found::Older(said.form))),
        Ok(Some(said)) if said.moment != stamp.trim() => Err(older(Found::Restamped(said.form))),
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(older(Found::Unsaid)),
        Err(why) => Err(NotCurrent::Unformed {
            kind,
            place: place.display().to_string(),
            why: atomos_error::said(&why),
        }),
    }
}

/// `kind`'s snapshot in `place`, judged at `now`: first whether it is in
/// the form this program reads, then by its copies and its stamp.
///
/// # Errors
///
/// It is not current, or is in another form: why, with the command that
/// refreshes it or renews the program that wrote it.
pub fn check(kind: Kind, place: Option<&Path>, now: Timestamp) -> Result<Current, NotCurrent> {
    let place = place.ok_or(NotCurrent::Placeless(kind))?;
    formed(kind, place)?;
    let (copies, stamp) = held(kind, place);
    match judged(kind, stamp.as_deref(), copies.len(), now) {
        Ok(said) => Ok(Current {
            held: copies.into_iter().next().unwrap_or_default(),
            said: format!("{said} ({})", place.display()),
        }),
        Err(stale) => Err(NotCurrent::Stale {
            kind,
            place: place.display().to_string(),
            stale,
        }),
    }
}

/// The advisory snapshot in `place`, judged at `now` for the checkout at
/// `checkout` -- or a directory holding its members' manifests alone, read
/// as data: current ([`check`]), and holding an index entry of each release
/// the checkout's adopted code follows ([`crate::adopted::yank_judged`] of
/// its register, judged by [`index::unkept`]: the judgement the deps
/// stage's skip makes). What it said names each crate
/// and version it keeps for the checkout.
///
/// # Errors
///
/// It is not current; the checkout's register of adopted code cannot be
/// derived;
/// or a version it follows has no entry: why, each such crate and version
/// named, with the command that refreshes it.
pub fn check_adopted(
    place: Option<&Path>,
    checkout: &Path,
    now: Timestamp,
) -> Result<Current, NotCurrent> {
    let place = place.ok_or(NotCurrent::Placeless(Kind::Advisories))?;
    let current = check(Kind::Advisories, Some(place), now)?;
    let rows = crate::adopted::register(checkout).map_err(|why| NotCurrent::Unlisted {
        checkout: checkout.display().to_string(),
        why: atomos_error::said(&why),
    })?;
    let index = place.join(adopted::INDEX).join("registry");
    let unkept = index::unkept(crate::adopted::yank_judged(&rows), &index);
    if !unkept.is_empty() {
        return Err(NotCurrent::Unkept {
            place: place.display().to_string(),
            checkout: checkout.display().to_string(),
            unkept: index::said(&unkept),
        });
    }
    let kept: std::collections::BTreeSet<String> = crate::adopted::yank_judged(&rows)
        .map(|(upstream, follows)| format!("{upstream} {follows}"))
        .collect();
    Ok(Current {
        said: format!(
            "{}; it keeps the index entries of every version {} adopts: {}",
            current.said,
            checkout.display(),
            if kept.is_empty() {
                "none is adopted".to_owned()
            } else {
                kept.into_iter().collect::<Vec<_>>().join(", ")
            }
        ),
        held: current.held,
    })
}

/// The snapshots a run judges against, as found before its first job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshots {
    /// The advisories: their copy, or why it is not current.
    pub advisories: Result<Current, NotCurrent>,
    /// The toolchain: the stable release, or why it is not current.
    pub toolchain: Result<Current, NotCurrent>,
    /// The candidate of the next release, where the toolchain's snapshot
    /// is current and records one: what the candidate stage runs the tree
    /// under, and nothing else judges by.
    pub candidate: Option<toolchain::Release>,
}

impl Snapshots {
    /// Both, as `places` hold them at `now`.
    #[must_use]
    pub fn found(places: &Places, now: Timestamp) -> Self {
        let judged = |kind| check(kind, places.of(kind).as_deref(), now);
        let toolchain = judged(Kind::Toolchain);
        Self {
            advisories: judged(Kind::Advisories),
            candidate: toolchain
                .as_ref()
                .ok()
                .and_then(|_| places.of(Kind::Toolchain))
                .and_then(|place| toolchain::candidate(&place)),
            toolchain,
        }
    }

    /// What the stages of the shell script are told of them: the
    /// advisories' copy where it is current (`ATOMOS_CI_ADVISORY_DB`). The
    /// toolchain's is the driver's own job's alone ([`crate::toolchain`]).
    #[must_use]
    pub fn environment(&self) -> Vec<(String, String)> {
        self.advisories
            .iter()
            .map(|current| ("ATOMOS_CI_ADVISORY_DB".to_owned(), current.held.clone()))
            .collect()
    }
}

/// Why a snapshot could not be refreshed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its place could not be found.
    #[error("{0}: neither its variable nor HOME is set")]
    Placeless(&'static str),
    /// A file of it could not be written.
    #[error("{path} could not be written")]
    Written {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The program that fetches it could not be run.
    #[error("{what} could not be fetched")]
    Fetched {
        /// What was to be fetched.
        what: &'static str,
        /// Why.
        #[source]
        source: supervision::Error,
    },
    /// The program that fetches it failed, or the server refused it.
    #[error("{what} could not be fetched: {said}")]
    Refused {
        /// What was to be fetched.
        what: &'static str,
        /// What the program said last, or the server's answer.
        said: String,
    },
    /// A file of it was not fetched: the one fetch's failure
    /// ([`crate::fetch`]).
    #[error("{what} could not be fetched from {address}")]
    Unfetched {
        /// What was to be fetched.
        what: &'static str,
        /// Where from.
        address: String,
        /// Why.
        #[source]
        source: crate::fetch::Unfetched,
    },
    /// What was fetched is not what it must be.
    #[error("{0}")]
    Unfit(String),
    /// The list of Rust's manifests named no stable release.
    #[error("the list of Rust's manifests could not be read")]
    Channel(#[from] Unchannelled),
    /// A checkout given whose adopted crates or Rust release cannot be
    /// read: refreshed without them, a run of it would find its crates
    /// unkept in its deps stage alone.
    #[error("{} gives no adopted crates or no Rust release", checkout.display())]
    Unpinned {
        /// The checkout.
        checkout: PathBuf,
        /// Why.
        #[source]
        why: adopted::Unpinned,
    },
    /// A release's manifest is not believed: the verifier's words, the
    /// files it was handed named by the addresses they came from.
    #[error("{0}")]
    Unbelieved(String),
    /// The verifier, a checkout's own, could not be built.
    #[error("the verifier, {}, could not be built", toolchain::VERIFIER)]
    Unbuilt(#[source] toolchain::Unbuilt),
    /// The place was written by a newer program than this one, which
    /// would write over it in an older form.
    #[error(
        "{} was written by a newer program, form {found}, and this one writes form {ours}: it is refreshed by that program, never by an older one",
        place.display()
    )]
    Newer {
        /// The place.
        place: PathBuf,
        /// The form it says.
        found: u32,
        /// The form this program writes.
        ours: u32,
    },
    /// The refresh's lock was not taken: another refresh held it past the
    /// wait, or the kernel refused it.
    #[error("{} was not taken within {} s", path.display(), wait.as_secs())]
    Untaken {
        /// The lock.
        path: PathBuf,
        /// How long this one waited.
        wait: Duration,
        /// Why.
        #[source]
        untaken: atomos_syscall_process::locked::Untaken,
    },
    /// The machine's revocation source, which the refresh's fetches judge
    /// a server's chain by, could not be made ([`crate::fetch::checked`]).
    #[error(
        "the machine's revocation source, which every fetch judges a server's chain by, could \
         not be made"
    )]
    Unsourced(#[source] atomos_revocation_reader::machine::Unopened),
}

/// `path` written whole with `text`, or not at all: replaced the one way
/// (CONTRIBUTING §5d rule 52), as a file made by `open(2)` is moded.
fn written(path: &Path, text: &str) -> Result<(), Error> {
    replace(
        path,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|source| Error::Written {
        path: path.to_owned(),
        source,
    })
}

/// The last lines of what a program said on its error output.
fn last(said: &[u8]) -> String {
    let text = String::from_utf8_lossy(said);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(3)..].join(" / ")
}

/// A list of Rust's manifests that names no stable release.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unchannelled {
    /// It names none.
    #[error("the list of Rust's manifests names no stable release")]
    Unlisted,
    /// A stable release's manifest is listed under a day that is none.
    #[error("the list of Rust's manifests lists {0:?} under no day")]
    NoDay(String),
}

/// Every stable release `manifests.txt` lists, in the order of their
/// versions, each with the day it came out: the lines
/// `static.rust-lang.org/dist/<day>/channel-rust-<version>.toml` whose
/// version is a release by its whole version. A release listed twice, as
/// a manifest published again is, came out the first day. Every other
/// line -- a nightly's, a beta's, a channel's, a series' -- is no release.
///
/// # Errors
///
/// The list names no stable release, or one under a day that is none.
pub fn published_of(list: &str) -> Result<Vec<Stable>, Unchannelled> {
    let mut listed: Vec<Stable> = Vec::new();
    for line in list.lines() {
        let Some((day, file)) = line
            .trim()
            .strip_prefix("static.rust-lang.org/dist/")
            .and_then(|rest| rest.split_once('/'))
        else {
            continue;
        };
        let Some(version) = file
            .strip_prefix("channel-rust-")
            .and_then(|rest| rest.strip_suffix(".toml"))
            .and_then(version_of)
            .and_then(|version| atomos_intake::version::read(&version).ok())
        else {
            continue;
        };
        let released = day
            .parse()
            .map_err(|_| Unchannelled::NoDay(line.trim().to_owned()))?;
        listed.push(Stable { version, released });
    }
    listed.sort_by(|a, b| a.version.cmp(&b.version).then(a.released.cmp(&b.released)));
    listed.dedup_by(|later, first| later.version == first.version);
    if listed.is_empty() {
        return Err(Unchannelled::Unlisted);
    }
    Ok(listed)
}

/// Every stable release the list of Rust's manifests at `sources` names,
/// with its day ([`published_of`]), the list fetched within
/// [`LARGEST_LIST`].
///
/// # Errors
///
/// The list is not fetched, is answered otherwise than `200`, or names no
/// stable release.
fn stable_releases(sources: &toolchain::Sources) -> Result<Vec<Stable>, Error> {
    let what = "the list of Rust's manifests";
    let address = format!("{}/{MANIFESTS}", sources.releases);
    let listed = crate::fetch::fetched(
        &sources.client,
        &crate::fetch::Fetch::new(&address, FETCHING, LARGEST_LIST),
        crate::fetch::Body::Memory,
    )
    .map_err(|source| Error::Unfetched {
        what,
        address: address.clone(),
        source,
    })?;
    if !listed.held() {
        return Err(Error::Refused {
            what,
            said: format!("{address} was answered with HTTP status {}", listed.status),
        });
    }
    Ok(published_of(&String::from_utf8_lossy(&listed.body))?)
}

/// `kind`'s snapshot fetched anew into `place`, then stamped at the moment
/// it finished -- for the advisories, one refresh at a time, then the
/// index entries of the crates adopted code follows, as `given` names them
/// ([`adopted`]); for the toolchain, the stable channel's manifest believed
/// and the next release's candidate taken from `sources` ([`toolchain`]),
/// then every stable release from the list of Rust's manifests: what a
/// person is told, a line each.
///
/// # Errors
///
/// It could not be fetched or believed, or its files not written; another
/// refresh held the advisories' place too long; the index entries could
/// not be fetched -- after the stamp, which stands.
pub fn refresh(
    kind: Kind,
    place: Option<&Path>,
    given: &Given,
    sources: &toolchain::Sources,
) -> Result<Vec<String>, Error> {
    let place = place.ok_or(Error::Placeless(kind.named()))?;
    std::fs::create_dir_all(place).map_err(|source| Error::Written {
        path: place.to_owned(),
        source,
    })?;
    match kind {
        Kind::Advisories => {
            // What a checkout gives is read before the lock is waited for:
            // it reads the checkout, not the place. One it cannot read
            // fails the refresh before anything is fetched.
            let handed = match given {
                Given::Recorded => None,
                Given::Checkout(checkout) => {
                    Some(adopted::pinned(checkout).map_err(|why| Error::Unpinned {
                        checkout: checkout.clone(),
                        why,
                    })?)
                }
            };
            let _alone = adopted::alone(place, adopted::REFRESH_WAIT)?;
            let copy = fetch_advisories(place)?;
            let mut said = vec![stamped(kind, place, &copy, moment())?];
            said.extend(adopted::refresh(
                place,
                Path::new(&copy),
                handed
                    .as_ref()
                    .map(|(lock, release)| (lock.as_str(), release.as_str())),
                &Program::new("cargo-audit"),
            )?);
            Ok(said)
        }
        Kind::Toolchain => {
            // Never over a newer program's form: the two would write the
            // place in turn, and each tree's reader meet the other's.
            if let Ok(Some(said)) = form_in(place)
                && said.form > TOOLCHAIN_FORM
            {
                return Err(Error::Newer {
                    place: place.to_owned(),
                    found: said.form,
                    ours: TOOLCHAIN_FORM,
                });
            }
            // The stable channel's manifest believed by its signature, and
            // the next release's candidate looked for, first: a refresh
            // that cannot believe the stable release takes no list and
            // stamps nothing ([`toolchain::refresh`]).
            let mut told = toolchain::refresh(place, sources)?;
            let releases = stable_releases(sources)?;
            told.push(listed(place, &releases)?);
            Ok(told)
        }
    }
}

/// `releases` kept in the toolchain's `place` ([`STABLE`]), its form said
/// once every file of it is written in it, with the moment of the stamp
/// written after it ([`FORM`]), and the place stamped: what is said of it.
/// Three files, each replaced whole: a reader between two of them meets
/// the list in the form it is to be in and the form or stamp of the
/// refresh before -- said as another program's for those few moments, and
/// across a change of form, the list read by the form before once.
///
/// # Errors
///
/// [`Error::Written`]: a file could not be written.
fn listed(place: &Path, releases: &[Stable]) -> Result<String, Error> {
    written(&place.join(STABLE), &said(releases))?;
    let moment = moment();
    written(&place.join(FORM), &format!("{TOOLCHAIN_FORM} {moment}\n"))?;
    let newest = releases
        .last()
        .map_or_else(String::new, ToString::to_string);
    stamped(
        Kind::Toolchain,
        place,
        &format!("{} stable releases, the newest {newest}", releases.len()),
        moment,
    )
}

/// This moment, to the second, as a stamp says it.
fn moment() -> Timestamp {
    let now = Timestamp::now();
    now.round(jiff::Unit::Second).unwrap_or(now)
}

/// `place` stamped at `moment`, the one the refresh of `kind` that
/// fetched `held` finished -- not the one it began: the snapshot is
/// current for its lifetime from what it holds. What is said of it.
fn stamped(kind: Kind, place: &Path, held: &str, moment: Timestamp) -> Result<String, Error> {
    written(&place.join(STAMP), &format!("{moment}\n"))?;
    Ok(format!("{} refreshed at {moment}: {held}", kind.named()))
}

/// The advisory database fetched by `cargo-deny fetch db` into `place`,
/// from a crate of its own -- the fetch needs a manifest, and the job no
/// checkout: the copy's path. cargo-deny's own program, not `cargo deny`:
/// the fetch reads no metadata, and a machine whose rustup names no
/// default toolchain has no `cargo` outside a checkout.
fn fetch_advisories(place: &Path) -> Result<String, Error> {
    let scratch = place.join(format!(".fetching-{}", std::process::id()));
    let made = std::fs::create_dir_all(scratch.join("src"))
        .and_then(|()| std::fs::write(scratch.join("src/lib.rs"), ""))
        .and_then(|()| {
            std::fs::write(
                scratch.join("Cargo.toml"),
                "[package]\nname = \"advisory-snapshot\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
            )
        })
        .and_then(|()| {
            std::fs::write(
                scratch.join("deny.toml"),
                format!(
                    "[advisories]\ndb-path = {}\n",
                    toml::Value::String(place.to_string_lossy().into_owned())
                ),
            )
        });
    let fetched = made
        .map_err(|source| Error::Written {
            path: scratch.clone(),
            source,
        })
        .and_then(|()| {
            Program::new("cargo-deny")
                .arg("--manifest-path")
                .arg(scratch.join("Cargo.toml"))
                .arg("--config")
                .arg(scratch.join("deny.toml"))
                .args(["fetch", "db"])
                .output(REFRESHING)
                .map_err(|source| Error::Fetched {
                    what: "the advisory database",
                    source,
                })
        });
    let _ = std::fs::remove_dir_all(&scratch);
    let said = fetched?;
    if !said.exit.success() {
        return Err(Error::Refused {
            what: "the advisory database",
            said: last(&said.errors),
        });
    }
    let (copies, _) = held(Kind::Advisories, place);
    match copies.as_slice() {
        [copy] => Ok(copy.clone()),
        _ => Err(Error::Unfit(format!(
            "{} holds {} copies of the database, not one",
            place.display(),
            copies.len()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use jiff::Timestamp;
    use proptest::prelude::*;

    use super::{
        FORM, Found, Given, Kind, NotCurrent, Places, STABLE, STAMP, Stable, Stale, TOOLCHAIN_FORM,
        Unchannelled, check, judged, published_of, refresh, releases_of, said, toolchain,
        version_of,
    };

    /// The moment the cases are judged at.
    fn now() -> Timestamp {
        "2026-12-21T12:00:00Z".parse().expect("a moment")
    }

    /// The fixed cases of the shell's job (`ci/advisory-snapshot.py`, gone
    /// since), answered as the script answered them: the edges of the 24
    /// hours, a stamp ahead of the clock and one an hour ahead, a stamp of
    /// no moment and one of no offset, no stamp, no copy and two.
    #[test]
    fn the_age_rule_is_answered_at_its_edges() {
        let cases: &[(Option<&str>, usize, bool, &str)] = &[
            (
                Some("2026-12-21T11:00:00Z"),
                1,
                true,
                "the advisory snapshot was refreshed 1 hour ago",
            ),
            (
                Some("2026-12-20T12:00:00Z"),
                1,
                true,
                "the advisory snapshot was refreshed 24 hours ago",
            ),
            (
                Some("2026-12-20T11:59:59Z"),
                1,
                false,
                "the advisory snapshot was refreshed 24 hours ago, past",
            ),
            (
                Some("2026-12-21T13:00:00+01:00"),
                1,
                true,
                "the advisory snapshot was refreshed 0 hours",
            ),
            (
                Some("2026-12-21T13:00:00Z"),
                1,
                true,
                "the advisory snapshot was refreshed 0 hours",
            ),
            (
                Some("2026-12-21T13:00:01Z"),
                1,
                false,
                "the advisory snapshot says it was refreshed at",
            ),
            (
                Some("2026-12-21T11:00:00"),
                1,
                false,
                "the advisory snapshot's stamp says no moment",
            ),
            (
                Some("yesterday"),
                1,
                false,
                "the advisory snapshot's stamp says no moment",
            ),
            (
                None,
                1,
                false,
                "the advisory snapshot was never refreshed here",
            ),
            (
                Some("2026-12-21T11:00:00Z"),
                0,
                false,
                "the advisory snapshot holds 0 copies",
            ),
            (
                Some("2026-12-21T11:00:00Z"),
                2,
                false,
                "the advisory snapshot holds 2",
            ),
        ];
        for (stamp, copies, current, said) in cases {
            let got = judged(Kind::Advisories, *stamp, *copies, now());
            let text = got
                .clone()
                .unwrap_or_else(|stale| atomos_error::said(&stale));
            assert_eq!(got.is_ok(), *current, "{stamp:?}: {text}");
            assert!(text.starts_with(said), "{stamp:?}: {text}");
        }
        assert_eq!(
            judged(Kind::Toolchain, None, 0, now()),
            Err(Stale::Copies {
                kind: Kind::Toolchain,
                count: 0
            })
        );
        assert_eq!(
            atomos_error::said(&Stale::Copies {
                kind: Kind::Toolchain,
                count: 0
            }),
            "the toolchain snapshot holds 0 versions of the stable release, not one"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_snapshot_is_current_exactly_within_its_day(seconds in -7_200i64..200_000) {
            // Boundary and partition over the age: ahead of the clock by
            // more than the skew, within the day, past it.
            let stamp = now().checked_sub(jiff::SignedDuration::from_secs(seconds)).expect("in range");
            let got = judged(Kind::Advisories, Some(&stamp.to_string()), 1, now());
            prop_assert_eq!(got.is_ok(), (-3_600..=86_400).contains(&seconds));
        }
    }

    /// Verifies: REQ-CI-20. Technique: equivalence partitioning over the
    /// variables set. Oracle: specification -- each place as the
    /// environment names it.
    #[test]
    fn a_place_is_found_from_the_environment() {
        let places = Places {
            cargo_home: None,
            rustup_home: None,
            home: Some(PathBuf::from("/h")),
        };
        assert_eq!(
            places.of(Kind::Advisories),
            Some(PathBuf::from("/h/.cargo/advisory-dbs"))
        );
        assert_eq!(
            places.of(Kind::Toolchain),
            Some(PathBuf::from("/h/.rustup/atomos-toolchain-snapshot"))
        );
        let named = Places {
            cargo_home: Some(PathBuf::from("/c")),
            rustup_home: Some(PathBuf::from("/r")),
            home: None,
        };
        assert_eq!(
            named.of(Kind::Advisories),
            Some(PathBuf::from("/c/advisory-dbs"))
        );
        assert_eq!(
            named.of(Kind::Toolchain),
            Some(PathBuf::from("/r/atomos-toolchain-snapshot"))
        );
        assert_eq!(Places::default().of(Kind::Toolchain), None);
        // A gate host's run account: a home and a cargo home of its own,
        // root's toolchain, named by /etc/atomos/build.env (CONTRIBUTING
        // §2). It reads the toolchain snapshot in root's rustup home, which
        // the keeper `releases` writes, its `.rustup` a link to that home
        // -- not a place of its own that nothing fills.
        let run = Places {
            cargo_home: Some(PathBuf::from("/home/lane03/.cargo")),
            rustup_home: Some(PathBuf::from("/opt/atomos/rustup")),
            home: Some(PathBuf::from("/home/lane03")),
        };
        let keeper = Places {
            cargo_home: None,
            rustup_home: None,
            home: Some(PathBuf::from("/var/lib/atomos/releases")),
        };
        assert_eq!(
            run.of(Kind::Toolchain),
            Some(PathBuf::from(
                "/opt/atomos/rustup/atomos-toolchain-snapshot"
            ))
        );
        assert_eq!(
            keeper.of(Kind::Toolchain),
            Some(PathBuf::from(
                "/var/lib/atomos/releases/.rustup/atomos-toolchain-snapshot"
            ))
        );
        // The same directory, laid out as host-setup lays it: the keeper's
        // `.rustup` a link to root's rustup home.
        let machine = tempfile::tempdir().expect("a directory of the test's own");
        let rustup = machine.path().join("opt/atomos/rustup");
        std::fs::create_dir_all(rustup.join("atomos-toolchain-snapshot")).expect("made");
        let home = machine.path().join("var/lib/atomos/releases");
        std::fs::create_dir_all(&home).expect("made");
        std::os::unix::fs::symlink(&rustup, home.join(".rustup")).expect("linked");
        let place = |places: Places| {
            places
                .of(Kind::Toolchain)
                .and_then(|place| std::fs::canonicalize(place).ok())
        };
        let run = place(Places {
            rustup_home: Some(rustup.clone()),
            ..run
        });
        assert!(run.is_some());
        assert_eq!(
            run,
            place(Places {
                home: Some(home),
                ..keeper
            })
        );
    }

    fn written(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    #[test]
    fn a_place_s_copies_and_stamp_are_read() {
        // State transitions of a place: empty, a copy without a stamp, a
        // copy stamped, a second copy.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path();
        let why =
            atomos_error::said(&check(Kind::Advisories, Some(place), now()).expect_err("empty"));
        assert_eq!(
            why,
            format!(
                "the advisory snapshot in {} is not current; refresh it with cargo xtask schedule run advisory-snapshot, and ask cargo xtask validate schedule advisory-snapshot whether its timer runs this program's schedule: the advisory snapshot holds 0 copies of the database, not one",
                place.display()
            )
        );
        std::fs::create_dir_all(place.join("advisory-db-3157b0e258782691/crates")).expect("made");
        std::fs::create_dir_all(place.join("other/crates")).expect("made");
        let why =
            atomos_error::said(&check(Kind::Advisories, Some(place), now()).expect_err("no stamp"));
        assert!(
            why.ends_with(": the advisory snapshot was never refreshed here"),
            "{why}"
        );
        written(&place.join(STAMP), "2026-12-21T10:30:00Z\n");
        let current = check(Kind::Advisories, Some(place), now()).expect("current");
        assert!(
            current.held.ends_with("/advisory-db-3157b0e258782691"),
            "{current:?}"
        );
        assert!(
            current
                .said
                .starts_with("the advisory snapshot was refreshed 1 hour ago (")
        );
        std::fs::create_dir_all(place.join("advisory-db-0/crates")).expect("made");
        assert!(check(Kind::Advisories, Some(place), now()).is_err());
        assert_eq!(
            atomos_error::said(&check(Kind::Advisories, None, now()).expect_err("no place")),
            "the advisory snapshot: neither its variable nor HOME is set; refresh it with cargo xtask schedule run advisory-snapshot"
        );
        // The toolchain's copy, in the form this program reads: a version
        // and its day, or nothing that counts.
        written(&place.join("toolchain").join(STAMP), "2026-12-21T11:00:00Z");
        written(
            &place.join("toolchain").join(FORM),
            "2 2026-12-21T11:00:00Z\n",
        );
        written(
            &place.join("toolchain").join(STABLE),
            "1.99.0 (abc 2026-12-11)\n",
        );
        assert!(check(Kind::Toolchain, Some(&place.join("toolchain")), now()).is_err());
        written(&place.join("toolchain").join(STABLE), "1.99.0\n");
        assert!(check(Kind::Toolchain, Some(&place.join("toolchain")), now()).is_err());
        written(
            &place.join("toolchain").join(STABLE),
            "1.98.0 2026-08-20\n1.99.0 2026-10-01\n",
        );
        let current =
            check(Kind::Toolchain, Some(&place.join("toolchain")), now()).expect("current");
        assert_eq!(current.held, "1.98.0 2026-08-20\n1.99.0 2026-10-01\n");
    }

    #[test]
    fn a_run_is_told_what_is_current_and_why_not() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let home = directory.path();
        let places = Places {
            cargo_home: None,
            rustup_home: None,
            home: Some(home.to_owned()),
        };
        let none = super::Snapshots::found(&places, now());
        assert!(none.advisories.is_err());
        assert_eq!(none.environment(), Vec::<(String, String)>::new());
        assert!(
            none.toolchain
                .as_ref()
                .map_err(|refused| atomos_error::said(refused))
                .expect_err("not current")
                .ends_with(
                    ": the toolchain snapshot holds 0 versions of the stable release, not one"
                ),
        );
        let advisories = home.join(".cargo/advisory-dbs");
        std::fs::create_dir_all(advisories.join("advisory-db-1/crates")).expect("made");
        written(&advisories.join(STAMP), "2026-12-21T11:00:00Z");
        let toolchain = home.join(".rustup/atomos-toolchain-snapshot");
        written(&toolchain.join(STAMP), "2026-12-21T11:00:00Z");
        written(&toolchain.join(FORM), "2 2026-12-21T11:00:00Z\n");
        written(&toolchain.join(STABLE), "1.99.0 2026-12-11");
        let found = super::Snapshots::found(&places, now());
        assert_eq!(
            found.environment(),
            [(
                "ATOMOS_CI_ADVISORY_DB".to_owned(),
                advisories.join("advisory-db-1").display().to_string()
            )]
        );
        assert_eq!(
            found.toolchain.map(|current| current.held),
            Ok("1.99.0 2026-12-11\n".to_owned())
        );
        assert_eq!(Kind::Advisories.judged_by(), crate::model::Stage::Deps);
        assert_eq!(Kind::Toolchain.judged_by(), crate::model::Stage::Contract);
    }

    /// Verifies: REQ-CI-6146. Technique: state transition testing over the
    /// form a stamped toolchain place says -- none, as every build VM's
    /// program wrote it until 2026-12-28 (its list undated), an older
    /// number, this program's with its stamp, the same restamped by an
    /// older program since, a newer number, a line that is no form, a file
    /// that cannot be read -- and over a place never stamped. Oracle:
    /// specification -- the brief schedulerenewed (2026-12-28, found by
    /// foldtraini): a reader that meets another form names the program that
    /// wrote it and the step that renews it, and reads nothing else of it;
    /// the breakers are the place the build VMs held, which this program's
    /// reader counted as no release, and that place written again by such a
    /// program after this one said its form (the review of the block,
    /// finding 1).
    #[test]
    fn a_toolchain_snapshot_in_another_form_names_the_program_that_wrote_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("atomos-toolchain-snapshot");
        let judged = || check(Kind::Toolchain, Some(&place), now());
        let said = || atomos_error::said(&judged().expect_err("not judged"));
        let stamp = "2026-12-21T11:00:00Z";
        // Never stamped: judged by its copies and stamp, whatever its form.
        written(&place.join(FORM), &format!("1 {stamp}\n"));
        written(&place.join(STABLE), "1.101.0 2026-12-11\n");
        assert!(
            said().ends_with(": the toolchain snapshot was never refreshed here"),
            "{}",
            said()
        );
        // What an older program left: its list undated, and no form said.
        std::fs::remove_file(place.join(FORM)).expect("removed");
        written(&place.join(STAMP), &format!("{stamp}\n"));
        written(&place.join(STABLE), "1.100.1\n1.101.0\n");
        let older = |found: &str| {
            format!(
                "the toolchain snapshot in {} was written by an older program, {found}, and \
                 this one reads form {TOOLCHAIN_FORM}: run cargo xtask schedule install from a \
                 checkout of the live head -- develop, or the newest line QA has pinned -- never \
                 a lane's, then cargo xtask schedule run toolchain-snapshot",
                place.display()
            )
        };
        assert_eq!(
            judged(),
            Err(NotCurrent::Older {
                kind: Kind::Toolchain,
                place: place.display().to_string(),
                found: Found::Unsaid,
                ours: TOOLCHAIN_FORM,
            })
        );
        assert_eq!(said(), older("which says no form"));
        written(&place.join(FORM), &format!("1 {stamp}\n"));
        assert_eq!(said(), older("form 1"));
        // This program's form, said with the stamp, and the list in it:
        // current.
        written(
            &place.join(STABLE),
            "1.100.1 2026-11-27\n1.101.0 2026-12-11\n",
        );
        written(&place.join(FORM), &format!(" {TOOLCHAIN_FORM} {stamp}\n"));
        assert_eq!(
            judged().expect("current").held,
            "1.100.1 2026-11-27\n1.101.0 2026-12-11\n"
        );
        // An older program refreshed it since: its list undated again, and
        // a stamp of its own, the form file left as it was.
        written(&place.join(STABLE), "1.100.1\n1.101.0\n");
        written(&place.join(STAMP), "2026-12-21T11:30:00Z\n");
        assert_eq!(
            said(),
            older(&format!(
                "which stamped it after form {TOOLCHAIN_FORM} was said"
            ))
        );
        // A newer program's: judged by a newer tree's.
        written(
            &place.join(FORM),
            &format!("{} 2026-12-21T11:30:00Z\n", TOOLCHAIN_FORM + 1),
        );
        assert_eq!(
            said(),
            format!(
                "the toolchain snapshot in {} was written by a newer program, form {}, and this \
                 one reads form {TOOLCHAIN_FORM}: judge it with a program built from a tree as new \
                 as the one its timer runs",
                place.display(),
                TOOLCHAIN_FORM + 1
            )
        );
        for line in ["two 2026-12-21T11:30:00Z", "2"] {
            written(&place.join(FORM), &format!("{line}\n"));
            assert_eq!(
                said(),
                format!(
                    "the toolchain snapshot in {} says no form it was written in (atomos-form \
                     holds {line:?}, no form and moment); refresh it with cargo xtask schedule \
                     run toolchain-snapshot",
                    place.display()
                )
            );
        }
        std::fs::remove_file(place.join(FORM)).expect("removed");
        std::fs::create_dir_all(place.join(FORM).join("inside")).expect("made");
        assert!(
            said().contains(
                " says no form it was written in (atomos-form could not be read: Is a directory "
            ),
            "{}",
            said()
        );
        // The advisories say no form of their own: judged as before.
        assert_eq!(Kind::Advisories.form(), None);
        assert_eq!(Kind::Toolchain.form(), Some(TOOLCHAIN_FORM));
    }

    /// Verifies: REQ-CI-6146. Technique: scenario -- the list kept as the
    /// refresh keeps it. Oracle: specification -- the form said with the
    /// moment of the stamp written after it, and the place current by it.
    #[test]
    fn the_list_is_kept_with_its_form_said_with_its_stamp() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path();
        let releases = releases_of("1.100.1 2026-11-27\n").expect("a release");
        let said = super::listed(place, &releases).expect("kept");
        let stamp = std::fs::read_to_string(place.join(STAMP)).expect("stamped");
        assert_eq!(
            said,
            format!(
                "the toolchain snapshot refreshed at {}: 1 stable releases, the newest 1.100.1 \
                 2026-11-27",
                stamp.trim()
            )
        );
        assert_eq!(
            std::fs::read_to_string(place.join(FORM)).expect("its form"),
            format!("{TOOLCHAIN_FORM} {stamp}")
        );
        super::formed(Kind::Toolchain, place).expect("in this program's form");
    }

    /// Verifies: REQ-CI-6146. Technique: error guessing -- a refresh of a
    /// place a newer program wrote. Oracle: specification -- never written
    /// over in an older form, and refused before anything is fetched: the
    /// verifier, which does not exist, is never asked.
    #[test]
    fn a_refresh_never_writes_over_a_newer_program_s_form() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("atomos-toolchain-snapshot");
        written(
            &place.join(FORM),
            &format!("{} 2026-12-21T11:00:00Z\n", TOOLCHAIN_FORM + 1),
        );
        written(&place.join(STABLE), "a newer form\n");
        let refused = refresh(
            Kind::Toolchain,
            Some(&place),
            &Given::Recorded,
            &toolchain::Sources::rust(
                toolchain::Verifier::Built(crate::process::Program::new("/nonexistent/verifier")),
                Checked::Not(Unchecked::TestAuthority),
            ),
        )
        .expect_err("a newer program's");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} was written by a newer program, form {}, and this one writes form \
                 {TOOLCHAIN_FORM}: it is refreshed by that program, never by an older one",
                place.display(),
                TOOLCHAIN_FORM + 1
            )
        );
        assert_eq!(
            std::fs::read_to_string(place.join(STABLE)).expect("kept"),
            "a newer form\n"
        );
    }

    #[test]
    fn a_place_that_cannot_be_written_is_refused_before_anything_is_fetched() {
        // Error guessing: the place under a file; a stamp whose path is a
        // directory, which no rename replaces.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("a-file");
        written(&file, "x");
        let refused = refresh(
            Kind::Toolchain,
            Some(&file.join("place")),
            &Given::Recorded,
            &toolchain::Sources::rust(
                toolchain::Verifier::Built(crate::process::Program::new("/nonexistent/verifier")),
                Checked::Not(Unchecked::TestAuthority),
            ),
        )
        .expect_err("under a file");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{} could not be written: ",
                file.join("place").display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        let stamp = directory.path().join("stamp");
        std::fs::create_dir_all(stamp.join("inside")).expect("made");
        let refused = super::written(&stamp, "now").expect_err("a directory");
        assert!(
            atomos_error::said(&refused)
                .starts_with(&format!("{} could not be written: ", stamp.display())),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// An index entry as cargo caches it, holding `versions`.
    fn entry(versions: &[&str]) -> String {
        let mut entry = String::from("\u{3}\u{2}\0\0\0etag: \"0\"\0");
        for version in versions {
            entry.extend([version, "\0{}\0"]);
        }
        entry
    }

    /// The members of the checkout at `checkout`: one adopted crate
    /// following each release of `rows`, and smithay at a commit, its
    /// nearest release 0.7.0 -- whose yank is not judged, so its entry is
    /// never asked for. None where `rows` is empty.
    fn declared(checkout: &Path, rows: &[(&str, &str)]) {
        let members = checkout.join("crates");
        let _ = std::fs::remove_dir_all(&members);
        std::fs::create_dir_all(&members).expect("made");
        if rows.is_empty() {
            return;
        }
        let upstreams = rows
            .iter()
            .map(|(upstream, follows)| {
                format!(
                    "\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"{}\"\n\
                         follows = \"{follows}\"\nlicence = \"MIT\"\nname = \"{upstream}\"\n\
                         source = \"crates.io\"\nversion = \"{follows}\"\n",
                    "0".repeat(64)
                )
            })
            .collect::<Vec<_>>()
            .concat();
        written(
            &members.join("atomos-x/Cargo.toml"),
            &format!(
                "[package]\nname = \"atomos-x\"\n\n[package.metadata.atomos.origin]\n\
                     kind = \"adopted\"\n{upstreams}\n[[package.metadata.atomos.origin.upstream]]\n\
                     checksum = \"{}\"\nfollows = \"c1328901\"\nlicence = \"MIT\"\n\
                     name = \"smithay\"\npublished = \"0.7.0\"\n\
                     source = \"git+https://github.com/Smithay/smithay\"\nversion = \"c1328901\"\n",
                "1".repeat(64)
            ),
        );
    }

    /// Verifies: REQ-CI-649. Technique: state transitions of the snapshot
    /// for a checkout -- current with every version kept; a checkout that
    /// adopts a crate whose entry is missing (line G's red on 2026-12-24:
    /// openssl, foreign-types and foreign-types-shared, adopted by the
    /// line, unkept by the host); a version newer than the entry; a release
    /// only nearest below a commit followed, whose entry is never asked; a
    /// declaration the program cannot read; a stale database; no place. Oracle:
    /// specification -- current only where the database is and each
    /// version followed has its entry, each other case said.
    #[test]
    fn the_snapshot_is_current_for_a_checkout_only_where_it_keeps_what_it_adopts() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        let checkout = directory.path().join("checkout");
        std::fs::create_dir_all(place.join("advisory-db-1/crates")).expect("made");
        written(&place.join(STAMP), "2026-12-21T11:00:00Z\n");
        let cache =
            place.join("atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache");
        written(&cache.join("3/r/rug"), &entry(&["1.29.0", "1.30.0"]));
        written(&cache.join("ca/ll/calloop"), &entry(&["0.14.5"]));
        let list = |rows: &[(&str, &str)]| declared(&checkout, rows);
        list(&[("rug", "1.30.0"), ("calloop", "0.14.5")]);
        let current = super::check_adopted(Some(&place), &checkout, now()).expect("current");
        assert_eq!(
            current.said,
            format!(
                "the advisory snapshot was refreshed 1 hour ago ({}); it keeps the index entries \
                 of every version {} adopts: calloop 0.14.5, rug 1.30.0",
                place.display(),
                checkout.display()
            )
        );
        assert!(current.held.ends_with("/advisory-db-1"), "{current:?}");
        // The line that adopts what the host keeps no entry of.
        list(&[
            ("rug", "1.30.0"),
            ("openssl", "0.10.83"),
            ("foreign-types", "0.5.0"),
            ("foreign-types-shared", "0.3.1"),
        ]);
        let refused = super::check_adopted(Some(&place), &checkout, now()).expect_err("unkept");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the advisory snapshot in {} keeps no index entry of foreign-types 0.5.0, \
                 foreign-types-shared 0.3.1, openssl 0.10.83, which {} adopts; refresh it with \
                 cargo xtask schedule run --checkout {} advisory-snapshot",
                place.display(),
                checkout.display(),
                checkout.display()
            )
        );
        // A version newer than the entry fetched.
        list(&[("rug", "1.31.0")]);
        let refused = super::check_adopted(Some(&place), &checkout, now()).expect_err("older");
        assert!(
            atomos_error::said(&refused).contains("keeps no index entry of rug 1.31.0, which"),
            "{}",
            atomos_error::said(&refused)
        );
        // Nothing adopted: current, and said.
        list(&[]);
        assert!(!checkout.join("crates/atomos-x").exists());
        let current = super::check_adopted(Some(&place), &checkout, now()).expect("none");
        assert!(
            current.said.ends_with(" adopts: none is adopted"),
            "{current:?}"
        );
        // A declaration the program cannot read is never current.
        written(
            &checkout.join("crates/atomos-x/Cargo.toml"),
            "[package]\nname = \"atomos-x\"\n",
        );
        let unread = atomos_error::said(
            &super::check_adopted(Some(&place), &checkout, now()).expect_err("unread"),
        );
        assert!(
            unread.starts_with(&format!(
                "the advisory snapshot cannot be judged for {}: its adopted code could not be read \
                 (the register of adopted code could not be derived: ",
                checkout.display()
            )) && unread.contains("crates/atomos-x/Cargo.toml"),
            "{unread}"
        );
        // A stale database, or no place: the snapshot's own verdict.
        let later: Timestamp = "2026-12-23T12:00:00Z".parse().expect("a moment");
        assert!(
            atomos_error::said(
                &super::check_adopted(Some(&place), &checkout, later).expect_err("stale")
            )
            .ends_with("past the 24 hours it is current for")
        );
        assert_eq!(
            super::check_adopted(None, &checkout, now()),
            Err(super::NotCurrent::Placeless(Kind::Advisories))
        );
    }

    /// Verifies: REQ-CI-4. Technique: fault injection -- a checkout given
    /// whose declarations or pin cannot be read (line G's red on 2026-12-24: the
    /// installed program could not read the line's list, said so as a
    /// note, and ended 0). Oracle: specification -- the refresh fails,
    /// naming the checkout and why, before anything is fetched or stamped.
    #[test]
    fn a_checkout_that_cannot_be_read_fails_the_refresh_before_anything_is_fetched() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        let checkout = directory.path().join("checkout");
        written(
            &checkout.join("crates/atomos-x/Cargo.toml"),
            "[package]\nname = \"atomos-x\"\n",
        );
        let refused = refresh(
            Kind::Advisories,
            Some(&place),
            &Given::Checkout(checkout.clone()),
            &toolchain::Sources::rust(
                toolchain::Verifier::Built(crate::process::Program::new("/nonexistent/verifier")),
                Checked::Not(Unchecked::TestAuthority),
            ),
        )
        .expect_err("unread");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "{} gives no adopted crates or no Rust release: the checkout's adopted code could \
                 not be read: the register of adopted code could not be derived: ",
                checkout.display()
            )) && said.contains("crates/atomos-x/Cargo.toml"),
            "{said}"
        );
        assert!(!place.join(STAMP).exists(), "nothing fetched or stamped");
        assert!(
            !place.join(".atomos-refresh.lock").exists(),
            "no lock waited for"
        );
    }

    /// Verifies: REQ-CI-590. Technique: equivalence partitioning of the
    /// list's lines -- a stable release's manifest, one published again, a
    /// series', a channel's, a nightly's -- and one breaker per cause.
    /// Oracle: the list as Rust's server writes it (manifests.txt,
    /// 2026-12-24) and the copy's form.
    #[test]
    fn every_stable_release_is_read_from_the_list_of_manifests() {
        let list = "static.rust-lang.org/dist/2026-10-01/channel-rust-1.99.0.toml\n\
                    static.rust-lang.org/dist/2026-10-01/channel-rust-1.99.toml\n\
                    static.rust-lang.org/dist/2026-10-01/channel-rust-stable.toml\n\
                    static.rust-lang.org/dist/2026-10-02/channel-rust-nightly.toml\n\
                    static.rust-lang.org/dist/2026-11-12/channel-rust-1.100.0.toml\n\
                    static.rust-lang.org/dist/2026-10-15/channel-rust-1.99.1.toml\n\
                    static.rust-lang.org/dist/2026-10-20/channel-rust-1.99.1.toml\n\
                    static.rust-lang.org/dist/channel-rust-stable.toml\n\
                    elsewhere/2026-10-01/channel-rust-1.98.0.toml\n";
        let releases = published_of(list).expect("releases");
        let day = |text: &str| text.parse::<jiff::civil::Date>().expect(text);
        assert_eq!(
            releases,
            [
                ("1.99.0", "2026-10-01"),
                ("1.99.1", "2026-10-15"),
                ("1.100.0", "2026-11-12")
            ]
            .map(|(version, released)| Stable {
                version: atomos_intake::version::read(version).expect(version),
                released: day(released),
            })
        );
        let copy = said(&releases);
        assert_eq!(
            copy,
            "1.99.0 2026-10-01\n1.99.1 2026-10-15\n1.100.0 2026-11-12\n"
        );
        assert_eq!(releases_of(&copy), Some(releases));
        assert_eq!(
            published_of("static.rust-lang.org/dist/2026-10-01/channel-rust-nightly.toml\n"),
            Err(Unchannelled::Unlisted)
        );
        assert_eq!(
            published_of("static.rust-lang.org/dist/2026-13-01/channel-rust-1.99.0.toml"),
            Err(Unchannelled::NoDay(
                "static.rust-lang.org/dist/2026-13-01/channel-rust-1.99.0.toml".to_owned()
            ))
        );
        assert_eq!(
            releases_of(" 1.92.0 2025-12-11\n").map(|releases| said(&releases)),
            Some("1.92.0 2025-12-11\n".to_owned())
        );
        for refused in [
            "",
            "1.92.0",
            "1.92 2025-12-11",
            "1.92.0 2025-12-32",
            "1.92.0  2025-12-11",
            "1.93.0 2026-01-22\n1.92.0 2025-12-11\n",
            "1.92.0 2025-12-11\n1.92.0 2025-12-11\n",
        ] {
            assert_eq!(releases_of(refused), None, "{refused:?}");
        }
        assert_eq!(version_of(" 1.2.3\n"), Some("1.2.3".to_owned()));
        assert_eq!(version_of("1.2"), None);
        assert_eq!(version_of("1..2"), None);
        assert_eq!(version_of("1.2.x"), None);
    }
}
