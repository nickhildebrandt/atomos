// SPDX-License-Identifier: Apache-2.0

//! Each feed's last good version, as the fetcher keeps it in its state
//! directory: the zone the resolver reads, `<feed>.rpz`, of a feed it
//! refuses by; where the provider publishes a zone itself, that zone as it
//! was published, `<feed>.published`, which atomos's includes; the list
//! the firewall's sets are loaded from, `<feed>.list`, of a feed the
//! firewall drops by or narrows by (decision 0092); and what the fetcher knows of
//! it, `<feed>.kept` -- when it was last confirmed, since when it lists what
//! it lists, how many entries, and what the publisher said to ask whether it
//! changed. A publisher that asked to be left alone until a moment is
//! remembered in `<feed>.waiting`; one that could not be reached, in how
//! many runs in a row, in `<feed>.unreached`.
//!
//! A new version replaces the kept one only where it passes the checks a
//! feed's version is held to beside its reader's, each of them a reason to
//! refuse rather than to block too much (the owner's line: never overblock):
//!
//! - no more entries than the feed ever lists ([`Feed::most`]) -- the bound
//!   of a first version, and of one after a version withdrawn;
//! - no more than [`GROWTH`] times the version kept, or the feed's usual
//!   count where that is more ([`Refusal::Grown`]);
//! - not half of a large list vanished at once ([`Refusal::Vanished`]) --
//!   what a server that sends an empty or a cut file looks like;
//! - for a feed of networks, no more addresses than it ever holds
//!   ([`Feed::most_reach`], [`Refusal::Overreaching`]), and no more than
//!   [`WIDENING`] times those of the version kept, or the feed's usual reach
//!   where that is more or none is kept ([`Refusal::Widened`]): a list of the
//!   same count whose networks grew from `/24`s to `/8`s is no list of
//!   hijacked netblocks, whether a version came before it or not;
//! - for DB-IP's countries, no set a service is narrowed to losing more
//!   than [`SHRINKING`] per cent of its addresses at once
//!   ([`Refusal::Shrunk`]) -- a garbled month that moves a country's largest
//!   provider elsewhere would shut out its customers -- nor holding more
//!   than [`WIDENING`] times them ([`Refusal::Opened`]): a month that
//!   locates the internet in a country opens what is narrowed to it.
//!
//! The firewall's loader holds every list to these bounds again where it
//! can measure them by what it trusts ([`crate::loading`]): the count and
//! the addresses a feed ever lists, and each set of countries against the
//! image's floor. The rest are measured against a version the fetcher kept,
//! which the loader cannot take as a measure.
//!
//! An address the machine needs that a version lists -- a resolver it asks,
//! a server its clock is kept from, an address a name it never refuses
//! resolves to -- refuses nothing: it is said, and taken out of what the
//! resolver and the firewall are loaded with, the rest of the version kept.
//!
//! Beside the state directory, the image may carry a floor of a feed
//! ([`packed_file`]): DB-IP's database as the build fetched it and the
//! project's lock list pins it, with what is known of it, fetched as of the
//! month it was published ([`crate::floor`]). Where no version fresher is
//! believed, it is the one
//! the firewall is loaded with -- never the whole internet for want of data.
//!
//! A version is believed for [`Feed::oldest`] after it was last confirmed.
//! Past it, it is withdrawn: the zone refuses the canary alone
//! ([`withdrawn`]). Every file is written beside its place and renamed over
//! it, so that the resolver reads the old version or the new one, never half
//! of either, and readable by every user, the resolver's among them: what a
//! feed lists is public.

use std::fmt;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::feed::Feed;

/// The file of the versions' zone ([`crate::zone::VERSIONS`]).
pub const VERSIONS: &str = "versions.rpz";

/// The file the fetcher writes the addresses the names it never refuses
/// resolve to in, as `needed` lines of the settings
/// ([`crate::settings::needed`]), which the firewall's loader takes out of
/// every set beside the settings' own.
pub const RESOLVED: &str = "resolved";

/// How many entries a kept version needs before half of them vanishing at
/// once refuses the next: a small list, as Feodo's is today, changes by
/// half in an hour.
pub const LARGE: usize = 1000;

/// How many times the version kept, or the feed's usual count where that is
/// more, the next may list.
pub const GROWTH: usize = 2;

/// How many times the addresses the version kept holds, or the feed's usual
/// reach where that is more, the next version of networks may hold.
pub const WIDENING: u64 = 2;

/// The share of its addresses, in per cent, a set of countries may lose to
/// a new database at once.
pub const SHRINKING: u64 = 25;

/// The fewest addresses a set of countries' growth is measured from: a
/// `/16`, so that a small country that gains one provider's block is
/// followed, while a set that opens to the internet is not.
pub const LEAST: u64 = 1 << 16;

/// The most what is kept of a version, [`kept_file`], may weigh: twice the
/// lines [`Kept`] writes at their longest, [`ENDS`] moments among them.
const KNOWN_MOST: u64 = 4096;

/// How many moments [`Kept::ends`] says at the most: enough that the entries
/// still valid are known to within a thirty-second of the version, few
/// enough that what is kept stays a few lines.
pub const ENDS: usize = 32;

/// The longest text kept of what a publisher said: an entity tag, a date.
const LONGEST: usize = 200;

/// What the fetcher knows of a kept version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// When it was last fetched and found good, or said unchanged, in
    /// seconds since 1970.
    pub fetched: u64,
    /// Since when it lists what it lists, in seconds since 1970.
    pub since: u64,
    /// How many entries it holds: none where it was withdrawn.
    pub entries: usize,
    /// The entity tag its publisher gave it, which the next fetch asks with
    /// (`If-None-Match`).
    pub tag: Option<String>,
    /// The date its publisher gave it, which the next fetch asks with where
    /// there is no tag (`If-Modified-Since`).
    pub modified: Option<String>,
    /// The moment its last entry ends, in seconds since 1970, where every
    /// entry says how long it is valid -- an indicator of the project's
    /// collection its `valid_until` (STIX 2.1, section 4.7): it is believed
    /// no longer, as nothing of it is valid past that moment.
    pub until: Option<u64>,
    /// When its entries that say how long they are valid end: moments in
    /// order, each with how many entries end from it -- [`ENDS`] at the
    /// most, an entry counted at the earliest end of its group
    /// ([`grouped`]). What [`checked`] measures the next version by is the
    /// entries still valid ([`Kept::valid_at`]): indicators that end on
    /// schedule are no version that vanished.
    pub ends: Vec<(u64, usize)>,
}

impl Kept {
    /// Whether it is still believed at `now`: confirmed no longer than
    /// [`Feed::oldest`] before, and not every entry of it ended
    /// ([`Kept::until`]).
    #[must_use]
    pub fn fresh(&self, feed: Feed, now: u64) -> bool {
        now.saturating_sub(self.fetched) <= feed.oldest()
            && self.until.is_none_or(|until| now < until)
    }

    /// How many of its entries are still valid at `now`: those whose end
    /// [`Kept::ends`] says has come not counted.
    #[must_use]
    pub fn valid_at(&self, now: u64) -> usize {
        let ended: usize = self
            .ends
            .iter()
            .filter(|(moment, _)| *moment <= now)
            .map(|(_, entries)| entries)
            .sum();
        self.entries.saturating_sub(ended)
    }

    /// What the versions' zone says of it: since when, and how many.
    #[must_use]
    pub fn stated(&self) -> String {
        format!("since={} entries={}", self.since, self.entries)
    }
}

impl fmt::Display for Kept {
    /// The file it is kept as.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "fetched {}", self.fetched)?;
        writeln!(formatter, "since {}", self.since)?;
        writeln!(formatter, "entries {}", self.entries)?;
        if let Some(tag) = &self.tag {
            writeln!(formatter, "tag {tag}")?;
        }
        if let Some(modified) = &self.modified {
            writeln!(formatter, "modified {modified}")?;
        }
        if let Some(until) = self.until {
            writeln!(formatter, "until {until}")?;
        }
        if !self.ends.is_empty() {
            formatter.write_str("ends")?;
            for (moment, entries) in &self.ends {
                write!(formatter, " {moment}:{entries}")?;
            }
            writeln!(formatter)?;
        }
        Ok(())
    }
}

/// Why what was kept of a feed does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "what is kept of a feed, {text:?}, is not `fetched <seconds>`, `since <seconds>`, `entries \
     <count>`, and an optional `tag`, `modified`, `until <seconds>` and `ends <seconds>:<count> \
     ...`"
)]
pub struct Error {
    /// What it says, cut to 80 characters.
    pub text: String,
}

/// What `text` says of a kept version.
///
/// # Errors
///
/// [`Error`] where it is not the lines [`Kept`] writes.
pub fn read(text: &str) -> Result<Kept, Error> {
    let refused = || Error {
        text: text.chars().take(80).collect(),
    };
    let mut lines = text.lines().peekable();
    let mut number = |name: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|value| value.strip_prefix(' '))
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u64>().ok())
    };
    let fetched = number("fetched").ok_or_else(refused)?;
    let since = number("since").ok_or_else(refused)?;
    let entries = number("entries")
        .and_then(|entries| usize::try_from(entries).ok())
        .ok_or_else(refused)?;
    let mut said = |name: &str| -> Result<Option<String>, Error> {
        let Some(value) = lines
            .peek()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|value| value.strip_prefix(' '))
        else {
            return Ok(None);
        };
        if value.is_empty()
            || value.len() > LONGEST
            || !value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        {
            return Err(refused());
        }
        let value = value.to_owned();
        lines.next();
        Ok(Some(value))
    };
    let tag = said("tag")?;
    let modified = said("modified")?;
    let until = match lines.next_if(|line| line.starts_with("until ")) {
        None => None,
        Some(line) => Some(seconds(&line["until ".len()..]).ok_or_else(refused)?),
    };
    let ends = match lines.next() {
        None => Vec::new(),
        Some(line) => line
            .strip_prefix("ends ")
            .and_then(ends_in)
            .ok_or_else(refused)?,
    };
    if lines.next().is_some() {
        return Err(refused());
    }
    Ok(Kept {
        fetched,
        since,
        entries,
        tag,
        modified,
        until,
        ends,
    })
}

/// `text`, a number of seconds: digits alone.
fn seconds(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// The moments an `ends` line says, `<seconds>:<count>` apart by a space:
/// [`ENDS`] at the most, in order, each with an entry or more.
fn ends_in(text: &str) -> Option<Vec<(u64, usize)>> {
    let ends = text
        .split(' ')
        .map(|pair| {
            let (moment, entries) = pair.split_once(':')?;
            let entries = usize::try_from(seconds(entries)?).ok()?;
            let moment = seconds(moment)?;
            (entries > 0).then_some((moment, entries))
        })
        .collect::<Option<Vec<_>>>()?;
    (ends.len() <= ENDS && ends.is_sorted_by(|before, after| before.0 < after.0)).then_some(ends)
}

/// The ends of entries, `ends`, one a moment each, as [`Kept::ends`] keeps
/// them: in order, cut into [`ENDS`] groups of as many entries each as can
/// be, each group said at its earliest end. Never later than an entry's
/// own end: an entry counted as ended a little early makes the next version
/// measured against fewer, never refused for one that ended on schedule.
#[must_use]
pub fn grouped(mut ends: Vec<u64>) -> Vec<(u64, usize)> {
    ends.sort_unstable();
    let size = ends.len().div_ceil(ENDS).max(1);
    let mut out: Vec<(u64, usize)> = Vec::new();
    for group in ends.chunks(size) {
        match out.last_mut() {
            // Two groups that start at one moment are one.
            Some((moment, entries)) if *moment == group[0] => *entries += group.len(),
            _ => out.push((group[0], group.len())),
        }
    }
    out
}

/// What a publisher said of a version, to be kept where it is printable
/// and short: anything else is not asked with again.
#[must_use]
pub fn validator(said: Option<&str>) -> Option<String> {
    said.filter(|value| {
        !value.is_empty()
            && value.len() <= LONGEST
            && value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
    })
    .map(str::to_owned)
}

/// Why a version that read is not kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// More entries than the feed ever lists.
    #[error("{entries} entries, more than the {most} it ever lists")]
    Flooded {
        /// How many it lists.
        entries: usize,
        /// The most it may.
        most: usize,
    },
    /// More than twice the version kept, and than the feed usually lists.
    #[error(
        "{entries} entries where the version kept has {before}: more than the {bound} it may \
         grow to at once"
    )]
    Grown {
        /// How many it lists.
        entries: usize,
        /// How many of the kept version's are still valid.
        before: usize,
        /// The most it may list after it.
        bound: usize,
    },
    /// Half or more of a large kept version gone at once.
    #[error("{entries} entries where the version kept has {before}: half or more vanished at once")]
    Vanished {
        /// How many it lists.
        entries: usize,
        /// How many of the kept version's are still valid.
        before: usize,
    },
    /// Networks that hold more addresses than the feed ever holds.
    #[error("{addresses} addresses, more than the {most} it ever holds")]
    Overreaching {
        /// How many addresses it holds.
        addresses: u64,
        /// The most it may.
        most: u64,
    },
    /// Networks that hold more than [`WIDENING`] times the addresses of the
    /// version kept, or of the feed's usual reach where that is more or no
    /// version is kept.
    #[error(
        "{addresses} addresses where the version kept, or the feed's usual reach, holds \
         {measure}: more than the {bound} it may widen to at once"
    )]
    Widened {
        /// How many addresses it holds.
        addresses: u64,
        /// How many it is measured from: the version kept's, or the feed's
        /// usual reach where that is more.
        measure: u64,
        /// The most it may hold after it.
        bound: u64,
    },
    /// A set of countries a service is narrowed to that loses more than
    /// [`SHRINKING`] per cent of its addresses.
    #[error(
        "the networks of {set} would hold {addresses} addresses where they hold {before}: more \
         than a quarter gone at once"
    )]
    Shrunk {
        /// The set's name, `countries.at.de`.
        set: String,
        /// How many addresses the new version locates in it.
        addresses: u64,
        /// How many the version before locates in it.
        before: u64,
    },
    /// A set of countries a service is narrowed to that holds more than
    /// [`WIDENING`] times its addresses, or [`LEAST`]'s where that is more.
    #[error(
        "the networks of {set} would hold {addresses} addresses where they hold {before}: more \
         than the {bound} they may open to at once"
    )]
    Opened {
        /// The set's name, `countries.at.de`.
        set: String,
        /// How many addresses the new version locates in it.
        addresses: u64,
        /// How many the version before locates in it.
        before: u64,
        /// The most it may locate in it.
        bound: u64,
    },
}

/// Whether a version of `feed` listing `entries` may replace `before` at
/// `now`.
///
/// # Errors
///
/// [`Refusal`], where it may not.
pub fn checked(feed: Feed, before: Option<&Kept>, now: u64, entries: usize) -> Result<(), Refusal> {
    if entries > feed.most() {
        return Err(Refusal::Flooded {
            entries,
            most: feed.most(),
        });
    }
    // A version withdrawn, or past belief, is no measure of the next; nor
    // are its entries that ended, as their publisher said they would.
    let Some(valid) = before
        .filter(|before| before.fresh(feed, now))
        .map(|before| before.valid_at(now))
        .filter(|valid| *valid > 0)
    else {
        return Ok(());
    };
    let bound = GROWTH
        .saturating_mul(valid.max(feed.usual()))
        .min(feed.most());
    if entries > bound {
        return Err(Refusal::Grown {
            entries,
            before: valid,
            bound,
        });
    }
    if valid >= LARGE && entries.saturating_mul(2) <= valid {
        return Err(Refusal::Vanished {
            entries,
            before: valid,
        });
    }
    Ok(())
}

/// Whether networks of `feed` that hold `addresses` stay within the most
/// it ever holds, [`Feed::most_reach`]: the bound of every version, which
/// the firewall's loader holds every list to again.
///
/// # Errors
///
/// [`Refusal::Overreaching`], where they do not.
pub fn overreaching(feed: Feed, addresses: u64) -> Result<(), Refusal> {
    let most = feed.most_reach();
    if addresses > most {
        return Err(Refusal::Overreaching { addresses, most });
    }
    Ok(())
}

/// Whether networks of `feed` that hold `addresses` may replace a version
/// that holds `before`, where one is believed: within the most it ever
/// holds ([`overreaching`]), and no more than [`WIDENING`] times `before`,
/// or the feed's usual reach where that is more -- or where none is
/// believed, so that a first version made of `/8`s is no more taken than a
/// version that widened to them.
///
/// # Errors
///
/// [`Refusal::Overreaching`] or [`Refusal::Widened`], where they may not.
pub fn widened(feed: Feed, before: Option<u64>, addresses: u64) -> Result<(), Refusal> {
    overreaching(feed, addresses)?;
    let measure = before.unwrap_or(0).max(feed.usual_reach());
    let bound = WIDENING.saturating_mul(measure);
    if addresses > bound {
        return Err(Refusal::Widened {
            addresses,
            measure,
            bound,
        });
    }
    Ok(())
}

/// Whether the set of countries `set`, which holds `before` addresses, may
/// hold `addresses` after a new database: no more than [`SHRINKING`] per
/// cent of them gone, and no more than [`WIDENING`] times them, or
/// [`LEAST`] where that is more.
///
/// # Errors
///
/// [`Refusal::Shrunk`] or [`Refusal::Opened`], where it may not.
pub fn resized(set: &str, before: u64, addresses: u64) -> Result<(), Refusal> {
    if u128::from(addresses) * 100 < u128::from(before) * u128::from(100 - SHRINKING) {
        return Err(Refusal::Shrunk {
            set: set.to_owned(),
            addresses,
            before,
        });
    }
    let bound = WIDENING.saturating_mul(before.max(LEAST));
    if addresses > bound {
        return Err(Refusal::Opened {
            set: set.to_owned(),
            addresses,
            before,
            bound,
        });
    }
    Ok(())
}

/// What `place` holds, as text, where it weighs no more than `most` bytes:
/// what the firewall's loader reads of what the fetcher kept, so that a
/// file grown without end is refused before the unit's memory is spent.
///
/// # Errors
///
/// What the system says, or one of the kind `InvalidData` where it is
/// heavier or no UTF-8.
pub fn read_within(place: &Path, most: u64) -> Result<String, std::io::Error> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open(place)?
        .take(most.saturating_add(1))
        .read_to_string(&mut text)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > most {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("it weighs more than {most} bytes"),
        ));
    }
    Ok(text)
}

/// Where `feed`'s zone is kept under `directory`.
#[must_use]
pub fn zone_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.rpz", feed.word()))
}

/// Where the zone its provider publishes is kept, as it was published.
#[must_use]
pub fn published_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.published", feed.word()))
}

/// Where what is known of it is kept.
#[must_use]
pub fn kept_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.kept", feed.word()))
}

/// Where the list the firewall's sets are loaded from is kept.
#[must_use]
pub fn list_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.list", feed.word()))
}

/// Where a feed's floor is under `directory`, the image's: its version as
/// its publisher packed it, `<feed>.gz` -- what is known of it beside it in
/// [`kept_file`].
#[must_use]
pub fn packed_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.gz", feed.word()))
}

/// Where the moment its publisher asked to be left alone until is kept.
#[must_use]
pub fn waiting_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.waiting", feed.word()))
}

/// What is kept of `feed` under `directory`: none where nothing was.
///
/// # Errors
///
/// What the system says where the file cannot be read, and [`Error`] where
/// it says something else than [`Kept`] writes, as an [`std::io::Error`] of
/// the kind `InvalidData`.
pub fn known(directory: &Path, feed: Feed) -> Result<Option<Kept>, std::io::Error> {
    match read_within(&kept_file(directory, feed), KNOWN_MOST) {
        Ok(text) => read(&text)
            .map(Some)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Until when `feed`'s publisher asked to be left alone, in seconds since
/// 1970: none where it did not, or what is kept of it does not read -- a
/// fetch then asks.
#[must_use]
pub fn waiting(directory: &Path, feed: Feed) -> Option<u64> {
    std::fs::read_to_string(waiting_file(directory, feed))
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

/// Remember that `feed`'s publisher asked to be left alone `until`.
///
/// # Errors
///
/// What the system says.
pub fn wait(directory: &Path, feed: Feed, until: u64) -> Result<(), std::io::Error> {
    replaced(
        &waiting_file(directory, feed),
        format!("{until}\n").as_bytes(),
    )
}

/// Where how many runs in a row could not reach `feed`'s publisher is kept.
#[must_use]
pub fn unreached_file(directory: &Path, feed: Feed) -> PathBuf {
    directory.join(format!("{}.unreached", feed.word()))
}

/// In how many runs in a row `feed`'s publisher could not be reached: none
/// where it was reached last, or what is kept of it does not read -- the
/// count then begins again.
#[must_use]
pub fn unreached(directory: &Path, feed: Feed) -> u32 {
    std::fs::read_to_string(unreached_file(directory, feed))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

/// Remember that `feed`'s publisher could not be reached in `runs` runs in a
/// row.
///
/// # Errors
///
/// What the system says.
pub fn unreachable(directory: &Path, feed: Feed, runs: u32) -> Result<(), std::io::Error> {
    replaced(
        &unreached_file(directory, feed),
        format!("{runs}\n").as_bytes(),
    )
}

/// Forget that `feed`'s publisher could not be reached: it answered.
///
/// # Errors
///
/// What the system says, where the count was kept and cannot be taken away.
pub fn reached(directory: &Path, feed: Feed) -> Result<(), std::io::Error> {
    match std::fs::remove_file(unreached_file(directory, feed)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// A version to keep: the zone the resolver reads, the provider's own where
/// it includes one, the list the firewall reads, and what is known of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The zone, `<feed>.rpz`: none for a feed the resolver does not
    /// refuse by.
    pub zone: Option<String>,
    /// The provider's zone as it was published, `<feed>.published`, which
    /// the zone includes: none where atomos wrote the zone whole.
    pub published: Option<String>,
    /// The list, `<feed>.list`: none for a feed the firewall does not read,
    /// or one withdrawn.
    pub list: Option<String>,
    /// What is known of it.
    pub kept: Kept,
}

/// What keeping a version changed: whether the resolver is to read its
/// zones again, and the firewall its sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Changes {
    /// A zone, or the provider's zone it includes.
    pub zone: bool,
    /// A list.
    pub list: bool,
}

impl Changes {
    /// Whether anything did.
    #[must_use]
    pub fn any(self) -> bool {
        self.zone || self.list
    }
}

/// Keep `version` as `feed`'s, which replaces `before`: each file only where
/// it differs from the one kept, which is then what changed -- and where
/// nothing did, it lists what it lists since `before` did. A publisher's
/// wait is over.
///
/// # Errors
///
/// What the system says where a file cannot be written, renamed or removed.
pub fn keep(
    directory: &Path,
    feed: Feed,
    version: &Version,
    before: Option<&Kept>,
) -> Result<Changes, std::io::Error> {
    let mut changes = Changes {
        zone: written(
            &published_file(directory, feed),
            version.published.as_deref(),
        )?,
        list: written(&list_file(directory, feed), version.list.as_deref())?,
    };
    changes.zone |= written(&zone_file(directory, feed), version.zone.as_deref())?;
    let mut kept = version.kept.clone();
    if let Some(before) = before.filter(|_| !changes.any()) {
        kept.since = before.since;
    }
    confirm(directory, feed, &kept)?;
    Ok(changes)
}

/// `text` kept at `place` where it differs from what is there, and `place`
/// removed where there is no text: whether it changed.
fn written(place: &Path, text: Option<&str>) -> Result<bool, std::io::Error> {
    match text {
        Some(text) if std::fs::read(place).map_or(true, |was| was != text.as_bytes()) => {
            replaced(place, text.as_bytes())?;
            Ok(true)
        }
        Some(_) => Ok(false),
        None => removed(place),
    }
}

/// Keep `kept` as what is known of `feed`'s version, its zone as it is: a
/// version its publisher said is unchanged. A publisher's wait is over.
///
/// # Errors
///
/// What the system says where a file cannot be written, renamed or removed.
pub fn confirm(directory: &Path, feed: Feed, kept: &Kept) -> Result<(), std::io::Error> {
    replaced(&kept_file(directory, feed), kept.to_string().as_bytes())?;
    removed(&waiting_file(directory, feed))?;
    Ok(())
}

/// `before`, withdrawn at `now`: the zone `zone` -- the canary alone, for
/// a feed the resolver refuses by -- in its place, no list, nothing to ask
/// its publisher with, and no entries since now. Withdrawn already, it is
/// as it was.
#[must_use]
pub fn withdrawn(before: &Kept, zone: Option<String>, now: u64) -> Version {
    Version {
        zone,
        published: None,
        list: None,
        kept: Kept {
            fetched: before.fetched,
            since: if before.entries == 0 {
                before.since
            } else {
                now
            },
            entries: 0,
            tag: None,
            modified: None,
            until: None,
            ends: Vec::new(),
        },
    }
}

/// Remove `place` where it is there: whether it was.
fn removed(place: &Path) -> Result<bool, std::io::Error> {
    match std::fs::remove_file(place) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Write `bytes` beside `place`, readable by everyone, and rename it over
/// `place`.
///
/// The file beside is made afresh, never opened as it is found: a stale
/// one is unlinked first, and the new one is created exclusively, which
/// fails on a symbolic link rather than following it. A directory shared
/// with other accounts -- the loaders' requests -- can therefore never
/// make the fetcher write through a link one of them planted.
///
/// # Errors
///
/// What the system says, and `AlreadyExists` when something is planted
/// beside `place` between the unlink and the creation.
#[expect(
    clippy::disallowed_methods,
    reason = "a feed kept is readable by every loader at 0644: data, never a program"
)]
pub fn replaced(place: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut beside = place.as_os_str().to_owned();
    beside.push(".new");
    let beside = PathBuf::from(beside);
    match std::fs::remove_file(&beside) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&beside)?;
    file.write_all(bytes)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    std::fs::rename(&beside, place)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{
        Changes, ENDS, Error, Kept, Refusal, Version, checked, grouped, keep, kept_file, known,
        list_file, overreaching, packed_file, published_file, reached, read, read_within, resized,
        unreachable, unreached, unreached_file, validator, wait, waiting, waiting_file, widened,
        withdrawn, zone_file,
    };
    use crate::feed::Feed;

    #[test]
    fn entries_that_end_on_schedule_are_no_version_that_vanished() {
        // The review of 2026-12-23: a collection whose 1,200 of 1,800
        // indicators end at one moment sends the 600 still valid then --
        // which is no half of the version vanished at once, and kept.
        let at = 1_798_000_000;
        let before = Kept {
            fetched: at - 3600,
            ends: vec![(at, 1_200)],
            until: None,
            ..kept(1_800)
        };
        assert_eq!(before.valid_at(at - 1), 1_800);
        assert_eq!(before.valid_at(at), 600);
        assert_eq!(checked(Feed::Collection, Some(&before), at, 600), Ok(()));
        // A moment before they end, the same 600 are half of it vanished.
        assert_eq!(
            checked(Feed::Collection, Some(&before), at - 1, 600),
            Err(Refusal::Vanished {
                entries: 600,
                before: 1_800
            })
        );
        // Growth is measured from the entries still valid too.
        assert_eq!(
            checked(Feed::Collection, Some(&before), at, 20_001),
            Err(Refusal::Grown {
                entries: 20_001,
                before: 600,
                bound: 20_000
            })
        );
        // Every entry ended: no measure at all.
        let ended = Kept {
            fetched: at - 3600,
            ends: vec![(at, 1_800)],
            ..kept(1_800)
        };
        assert_eq!(checked(Feed::Collection, Some(&ended), at, 1), Ok(()));
    }

    #[test]
    fn the_ends_of_entries_are_kept_in_groups_each_at_its_earliest_end() {
        assert_eq!(grouped(Vec::new()), []);
        assert_eq!(grouped(vec![30, 10, 20, 10]), [(10, 2), (20, 1), (30, 1)]);
        // More moments than are kept: groups of equal size, each said at its
        // first end -- never later than any entry of it ends.
        let ends: Vec<u64> = (0..100).rev().collect();
        let kept = grouped(ends.clone());
        assert!(kept.len() <= ENDS, "{kept:?}");
        assert_eq!(kept.iter().map(|(_, entries)| entries).sum::<usize>(), 100);
        assert!(kept.is_sorted_by(|before, after| before.0 < after.0));
        let at = |end: u64| {
            kept.iter()
                .rev()
                .find(|(moment, _)| *moment <= end)
                .map(|(moment, _)| *moment)
        };
        assert!(
            ends.iter()
                .all(|end| at(*end).is_some_and(|moment| moment <= *end))
        );
        // Groups that would begin at one moment are one.
        assert_eq!(grouped(vec![5; 100]), [(5, 100)]);
    }

    fn kept(entries: usize) -> Kept {
        Kept {
            fetched: 0,
            since: 0,
            entries,
            tag: None,
            modified: None,
            until: None,
            ends: Vec::new(),
        }
    }

    #[test]
    fn what_is_known_of_a_version_reads_back() {
        let known = Kept {
            fetched: 1_797_000_000,
            since: 1_796_000_000,
            entries: 12,
            tag: Some("\"1f7-6557159bdf54d\"".to_owned()),
            modified: Some("Tue, 30 Jun 2026 04:53:05 GMT".to_owned()),
            until: None,
            ends: Vec::new(),
        };
        assert_eq!(
            known.to_string(),
            "fetched 1797000000\nsince 1796000000\nentries 12\ntag \"1f7-6557159bdf54d\"\n\
             modified Tue, 30 Jun 2026 04:53:05 GMT\n"
        );
        assert_eq!(read(&known.to_string()), Ok(known.clone()));
        let bare = Kept {
            tag: None,
            ..known.clone()
        };
        assert_eq!(read(&bare.to_string()), Ok(bare));
        let ending = Kept {
            until: Some(1_798_000_000),
            ends: Vec::new(),
            ..known.clone()
        };
        assert!(ending.to_string().ends_with("GMT\nuntil 1798000000\n"));
        assert_eq!(read(&ending.to_string()), Ok(ending.clone()));
        let grouped_ends = Kept {
            ends: vec![(1_797_990_000, 2), (1_798_000_000, 10)],
            ..ending
        };
        assert!(
            grouped_ends
                .to_string()
                .ends_with("GMT\nuntil 1798000000\nends 1797990000:2 1798000000:10\n")
        );
        assert_eq!(read(&grouped_ends.to_string()), Ok(grouped_ends));
        // The most moments, each at its longest, still read (boundary
        // value): what is kept stays within what is read of it.
        let most = Kept {
            ends: (0..ENDS)
                .map(|index| (u64::MAX - 100 + index as u64, usize::MAX))
                .collect(),
            tag: Some("t".repeat(200)),
            modified: Some("m".repeat(200)),
            until: Some(u64::MAX),
            ..known.clone()
        };
        assert_eq!(read(&most.to_string()), Ok(most));
        assert_eq!(known.stated(), "since=1796000000 entries=12");
        for text in [
            "",
            "fetched 1\nsince 1\n",
            "fetched x\nsince 1\nentries 1\n",
            "fetched 1\nsince 1\nentries -1\n",
            "fetched 1\nsince 1\nentries 1\nmore\n",
            "fetched 1\nsince 1\nentries 1\ntag \n",
            "fetched 1\nsince 1\nentries 1\ntag \u{e9}\n",
            "fetched 1\nsince 1\nentries 1\nmodified x\ntag y\n",
            "entries 1\nfetched 1\nsince 1\n",
            "fetched  1\nsince 1\nentries 1\n",
            "fetched 99999999999999999999999\nsince 1\nentries 1\n",
            "fetched 1\nsince 1\nentries 1\nuntil \n",
            "fetched 1\nsince 1\nentries 1\nuntil -1\n",
            "fetched 1\nsince 1\nentries 1\nuntil 99999999999999999999999\n",
            "fetched 1\nsince 1\nentries 1\nuntil 1\nuntil 2\n",
            "fetched 1\nsince 1\nentries 1\nends \n",
            "fetched 1\nsince 1\nentries 1\nends 5\n",
            "fetched 1\nsince 1\nentries 1\nends 5:0\n",
            "fetched 1\nsince 1\nentries 1\nends 5:1 4:1\n",
            "fetched 1\nsince 1\nentries 1\nends 5:1 5:1\n",
            "fetched 1\nsince 1\nentries 1\nends 5:1  6:1\n",
            "fetched 1\nsince 1\nentries 1\nends 5:1\nuntil 6\n",
            "fetched 1\nsince 1\nentries 1\nends 5:1\nends 6:1\n",
        ] {
            assert_eq!(
                read(text),
                Err(Error {
                    text: text.to_owned()
                }),
                "{text:?}"
            );
        }
        assert_eq!(
            read(&format!(
                "fetched 1\nsince 1\nentries 1\ntag {}\n",
                "x".repeat(201)
            )),
            Err(Error {
                text: format!("fetched 1\nsince 1\nentries 1\ntag {}", "x".repeat(48))
            })
        );
        assert!(
            Error {
                text: "x".to_owned()
            }
            .to_string()
            .contains("is not `fetched <seconds>`")
        );
    }

    #[test]
    fn what_a_publisher_says_is_kept_where_it_is_printable_and_short() {
        assert_eq!(validator(Some("\"a\"")), Some("\"a\"".to_owned()));
        assert_eq!(validator(Some("")), None);
        assert_eq!(validator(Some("a\nb")), None);
        assert_eq!(validator(Some(&"a".repeat(201))), None);
        assert_eq!(validator(None), None);
    }

    #[test]
    fn a_version_that_floods_grows_or_halves_at_once_is_refused() {
        let now = 1_000;
        assert_eq!(checked(Feed::Feodo, None, now, 0), Ok(()));
        assert_eq!(checked(Feed::Feodo, None, now, 5_000), Ok(()));
        assert_eq!(
            checked(Feed::Feodo, None, now, 5_001),
            Err(Refusal::Flooded {
                entries: 5_001,
                most: 5_000
            })
        );
        // Twice the usual count, from a small list.
        assert_eq!(checked(Feed::Feodo, Some(&kept(1)), now, 2_000), Ok(()));
        assert_eq!(
            checked(Feed::Feodo, Some(&kept(1)), now, 2_001),
            Err(Refusal::Grown {
                entries: 2_001,
                before: 1,
                bound: 2_000
            })
        );
        // Twice the kept count, from a large one, and never past the most.
        assert_eq!(
            checked(Feed::Urlhaus, Some(&kept(12_000)), now, 24_001),
            Err(Refusal::Grown {
                entries: 24_001,
                before: 12_000,
                bound: 24_000
            })
        );
        assert_eq!(checked(Feed::Feodo, Some(&kept(4_000)), now, 5_000), Ok(()));
        assert_eq!(
            checked(Feed::Urlhaus, Some(&kept(4000)), now, 2000),
            Err(Refusal::Vanished {
                entries: 2000,
                before: 4000
            })
        );
        assert_eq!(checked(Feed::Urlhaus, Some(&kept(4000)), now, 2001), Ok(()));
        // A small list changes by half in an hour, and is followed.
        assert_eq!(checked(Feed::Feodo, Some(&kept(999)), now, 0), Ok(()));
        // A version withdrawn or past belief is no measure: the next is a
        // first one.
        assert_eq!(checked(Feed::Feodo, Some(&kept(0)), now, 5_000), Ok(()));
        let old = Kept {
            fetched: 0,
            ..kept(1)
        };
        assert_eq!(
            checked(Feed::Feodo, Some(&old), Feed::Feodo.oldest() + 1, 5_000),
            Ok(())
        );
        assert!(
            Refusal::Vanished {
                entries: 1,
                before: 4000
            }
            .to_string()
            .contains("half or more vanished at once")
        );
        assert_eq!(
            Refusal::Flooded {
                entries: 2,
                most: 1
            }
            .to_string(),
            "2 entries, more than the 1 it ever lists"
        );
        assert_eq!(
            Refusal::Grown {
                entries: 3,
                before: 1,
                bound: 2
            }
            .to_string(),
            "3 entries where the version kept has 1: more than the 2 it may grow to at once"
        );
    }

    #[test]
    fn networks_that_widen_past_twice_their_addresses_are_refused() {
        // Twice the usual reach, from a small list.
        assert_eq!(widened(Feed::Drop, Some(1), 2 << 24), Ok(()));
        assert_eq!(
            widened(Feed::Drop, Some(1), (2 << 24) + 1),
            Err(Refusal::Widened {
                addresses: (2 << 24) + 1,
                measure: 1 << 24,
                bound: 2 << 24
            })
        );
        // Twice the kept reach, from a large one.
        assert_eq!(widened(Feed::Drop, Some(1 << 25), 2 << 25), Ok(()));
        assert_eq!(
            widened(Feed::Drop, Some(1 << 25), (2 << 25) + 1)
                .expect_err("refused")
                .to_string(),
            format!(
                "{} addresses where the version kept, or the feed's usual reach, holds {}: more \
                 than the {} it may widen to at once",
                (2_u64 << 25) + 1,
                1_u64 << 25,
                2_u64 << 25
            )
        );
    }

    #[test]
    fn a_first_version_of_networks_is_bounded_by_the_feed_s_usual_reach() {
        // Nothing believed before: measured from the usual reach, as a
        // version after a small one -- two /8s are taken, three are not.
        assert_eq!(widened(Feed::Drop, None, 2 << 24), Ok(()));
        assert_eq!(
            widened(Feed::Drop, None, 3 << 24),
            Err(Refusal::Widened {
                addresses: 3 << 24,
                measure: 1 << 24,
                bound: 2 << 24
            })
        );
        // Ten thousand /8s, the most networks a version may list: past the
        // most it ever holds, whatever came before.
        let flood = 10_000_u64 << 24;
        let most = Feed::Drop.most_reach();
        assert_eq!(
            widened(Feed::Drop, None, flood),
            Err(Refusal::Overreaching {
                addresses: flood,
                most
            })
        );
        assert_eq!(
            widened(Feed::Drop, Some(most), most + 1),
            Err(Refusal::Overreaching {
                addresses: most + 1,
                most
            })
        );
        // A history widened at every fetch stops at the most.
        assert_eq!(widened(Feed::Drop, Some(1 << 26), most), Ok(()));
        assert_eq!(overreaching(Feed::Drop, most), Ok(()));
        assert!(overreaching(Feed::Feodo, 5_001).is_err());
        assert_eq!(
            overreaching(Feed::Drop, most + 1)
                .expect_err("refused")
                .to_string(),
            "83886081 addresses, more than the 83886080 it ever holds"
        );
    }

    #[test]
    fn a_set_of_countries_that_loses_more_than_a_quarter_or_opens_at_once_is_refused() {
        assert_eq!(resized("countries.de", 400, 300), Ok(()));
        assert_eq!(resized("countries.de", 0, 0), Ok(()));
        assert_eq!(
            resized("countries.de", 400, 299),
            Err(Refusal::Shrunk {
                set: "countries.de".to_owned(),
                addresses: 299,
                before: 400
            })
        );
        // A small set may grow to twice a /16; a large one to twice itself.
        assert_eq!(resized("countries.li", 400, 2 << 16), Ok(()));
        assert_eq!(
            resized("countries.li", 400, (2 << 16) + 1),
            Err(Refusal::Opened {
                set: "countries.li".to_owned(),
                addresses: (2 << 16) + 1,
                before: 400,
                bound: 2 << 16
            })
        );
        assert_eq!(resized("countries.de", 1 << 26, 2 << 26), Ok(()));
        // The internet located in Germany.
        assert_eq!(
            resized("countries.de", 1 << 26, 3_702_258_432)
                .expect_err("refused")
                .to_string(),
            "the networks of countries.de would hold 3702258432 addresses where they hold \
             67108864: more than the 134217728 they may open to at once"
        );
        assert_eq!(
            resized("countries.at.de", u64::MAX, 0)
                .expect_err("refused")
                .to_string(),
            format!(
                "the networks of countries.at.de would hold 0 addresses where they hold {}: more \
                 than a quarter gone at once",
                u64::MAX
            )
        );
        assert_eq!(
            packed_file(
                std::path::Path::new("/usr/share/atomos-feeds"),
                Feed::Countries
            ),
            std::path::Path::new("/usr/share/atomos-feeds/countries.gz")
        );
    }

    #[test]
    fn a_version_is_believed_for_the_feed_s_oldest_and_withdrawn_past_it() {
        let known = Kept {
            fetched: 100,
            since: 50,
            entries: 3,
            tag: Some("t".to_owned()),
            modified: None,
            until: None,
            ends: Vec::new(),
        };
        assert!(known.fresh(Feed::Feodo, 100 + Feed::Feodo.oldest()));
        assert!(!known.fresh(Feed::Feodo, 101 + Feed::Feodo.oldest()));
        let gone = withdrawn(&known, Some("canary\n".to_owned()), 9_000);
        assert_eq!(
            gone,
            Version {
                zone: Some("canary\n".to_owned()),
                published: None,
                list: None,
                kept: Kept {
                    fetched: 100,
                    since: 9_000,
                    entries: 0,
                    tag: None,
                    modified: None,
                    until: None,
                    ends: Vec::new(),
                }
            }
        );
        // An entry that ends ends the version's belief with it.
        let ending = Kept {
            until: Some(500),
            ends: Vec::new(),
            ..known.clone()
        };
        assert!(ending.fresh(Feed::Collection, 499));
        assert!(!ending.fresh(Feed::Collection, 500));
        // Withdrawn again, it is withdrawn since it first was.
        assert_eq!(
            withdrawn(&gone.kept, Some("canary\n".to_owned()), 9_900)
                .kept
                .since,
            9_000
        );
    }

    #[test]
    fn a_zone_is_written_only_where_it_changed_and_readable_by_everyone() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        assert_eq!(known(at, Feed::Feodo).expect("nothing"), None);
        let version = |zone: &str, published: Option<&str>, fetched| Version {
            zone: Some(zone.to_owned()),
            published: published.map(str::to_owned),
            list: None,
            kept: Kept { fetched, ..kept(1) },
        };
        let changed = |changes: std::io::Result<Changes>| changes.expect("kept").zone;
        assert!(changed(keep(
            at,
            Feed::Feodo,
            &version("zone\n", None, 5),
            None
        )));
        // Unchanged, it lists what it lists since the version before did.
        let before = Kept {
            since: 2,
            ..kept(1)
        };
        assert!(!changed(keep(
            at,
            Feed::Feodo,
            &version("zone\n", None, 6),
            Some(&before)
        )));
        assert_eq!(
            known(at, Feed::Feodo)
                .expect("known")
                .map(|kept| (kept.fetched, kept.since)),
            Some((6, 2))
        );
        let mode = std::fs::metadata(zone_file(at, Feed::Feodo))
            .expect("the zone")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
        assert!(changed(keep(
            at,
            Feed::Feodo,
            &version("other\n", None, 7),
            Some(&before)
        )));
        assert_eq!(
            std::fs::read_to_string(zone_file(at, Feed::Feodo)).expect("the zone"),
            "other\n"
        );
        // A provider's zone, kept as published: a change of it alone is a
        // change, and so is its going.
        let urlhaus = |published| version("include\n", published, 8);
        assert!(changed(keep(
            at,
            Feed::Urlhaus,
            &urlhaus(Some("a\n")),
            None
        )));
        assert!(!changed(keep(
            at,
            Feed::Urlhaus,
            &urlhaus(Some("a\n")),
            None
        )));
        assert!(changed(keep(
            at,
            Feed::Urlhaus,
            &urlhaus(Some("b\n")),
            None
        )));
        assert_eq!(
            std::fs::read_to_string(published_file(at, Feed::Urlhaus)).expect("published"),
            "b\n"
        );
        assert!(changed(keep(at, Feed::Urlhaus, &urlhaus(None), None)));
        assert!(!published_file(at, Feed::Urlhaus).exists());
    }

    #[test]
    fn a_list_is_written_only_where_it_changed_and_removed_with_its_version() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let version = |list: Option<&str>| Version {
            zone: None,
            published: None,
            list: list.map(str::to_owned),
            kept: kept(1),
        };
        let kept_now = |list| keep(at, Feed::Drop, &version(list), None).expect("kept");
        assert_eq!(
            kept_now(Some("1.10.16.0/20\n")),
            Changes {
                zone: false,
                list: true
            }
        );
        assert_eq!(kept_now(Some("1.10.16.0/20\n")), Changes::default());
        assert!(!Changes::default().any());
        assert!(!zone_file(at, Feed::Drop).exists());
        assert_eq!(
            std::fs::read_to_string(list_file(at, Feed::Drop)).expect("the list"),
            "1.10.16.0/20\n"
        );
        assert_eq!(
            kept_now(None),
            Changes {
                zone: false,
                list: true
            }
        );
        assert!(!list_file(at, Feed::Drop).exists());
        assert_eq!(kept_now(None), Changes::default());
    }

    #[test]
    fn a_publisher_s_wait_is_remembered_until_a_version_is_kept() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        assert_eq!(waiting(at, Feed::Threatfox), None);
        wait(at, Feed::Threatfox, 86_400).expect("remembered");
        assert_eq!(waiting(at, Feed::Threatfox), Some(86_400));
        std::fs::write(waiting_file(at, Feed::Threatfox), "soon").expect("written");
        assert_eq!(waiting(at, Feed::Threatfox), None);
        wait(at, Feed::Threatfox, 1).expect("remembered");
        let version = Version {
            zone: Some("zone\n".to_owned()),
            published: None,
            list: None,
            kept: kept(1),
        };
        keep(at, Feed::Threatfox, &version, None).expect("kept");
        assert!(!waiting_file(at, Feed::Threatfox).exists());
    }

    #[test]
    fn the_runs_a_publisher_was_not_reached_in_are_counted_until_it_answers() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        assert_eq!(unreached(at, Feed::Feodo), 0);
        // Nothing to forget is forgotten.
        reached(at, Feed::Feodo).expect("nothing kept");
        unreachable(at, Feed::Feodo, 3).expect("remembered");
        assert_eq!(unreached(at, Feed::Feodo), 3);
        assert_eq!(
            std::fs::read_to_string(unreached_file(at, Feed::Feodo)).expect("kept"),
            "3\n"
        );
        // Another feed's count is its own.
        assert_eq!(unreached(at, Feed::Urlhaus), 0);
        reached(at, Feed::Feodo).expect("forgotten");
        assert!(!unreached_file(at, Feed::Feodo).exists());
        // A count that does not read begins again.
        std::fs::write(unreached_file(at, Feed::Feodo), "often").expect("written");
        assert_eq!(unreached(at, Feed::Feodo), 0);
        // One that cannot be taken away is said.
        std::fs::remove_file(unreached_file(at, Feed::Feodo)).expect("removed");
        std::fs::create_dir(unreached_file(at, Feed::Feodo)).expect("in the way");
        assert!(reached(at, Feed::Feodo).is_err());
        assert!(unreachable(at, Feed::Feodo, 1).is_err());
    }

    #[test]
    fn what_weighs_more_than_its_bound_is_never_read_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().join("list");
        std::fs::write(&place, "12345").expect("written");
        assert_eq!(read_within(&place, 5).expect("within"), "12345");
        let heavier = read_within(&place, 4).expect_err("refused");
        assert_eq!(heavier.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(heavier.to_string(), "it weighs more than 4 bytes");
        std::fs::write(&place, [0xff, 0xfe]).expect("written");
        assert_eq!(
            read_within(&place, 5).expect_err("no text").kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_within(&directory.path().join("absent"), 5)
                .expect_err("absent")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        // What is kept of a version, grown past any it writes, is refused.
        let known_place = kept_file(directory.path(), Feed::Drop);
        std::fs::write(
            &known_place,
            format!("fetched 1\nsince 1\nentries 1\n{}", "#".repeat(1024)),
        )
        .expect("written");
        assert_eq!(
            known(directory.path(), Feed::Drop)
                .expect_err("refused")
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn what_is_kept_wrongly_or_cannot_be_read_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::write(kept_file(at, Feed::Urlhaus), "nonsense").expect("written");
        let error = known(at, Feed::Urlhaus).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::create_dir(kept_file(at, Feed::Threatfox)).expect("a directory in its place");
        assert!(known(at, Feed::Threatfox).is_err());
        let version = Version {
            zone: Some("zone\n".to_owned()),
            published: Some("published\n".to_owned()),
            list: None,
            kept: kept(0),
        };
        assert!(keep(&at.join("absent"), Feed::Feodo, &version, None).is_err());
        // A directory where the provider's zone, or the zone, goes.
        std::fs::create_dir(published_file(at, Feed::Feodo)).expect("a directory");
        assert!(
            keep(
                at,
                Feed::Feodo,
                &Version {
                    published: None,
                    ..version.clone()
                },
                None
            )
            .is_err()
        );
        std::fs::create_dir(zone_file(at, Feed::Urlhaus)).expect("a directory");
        assert!(keep(at, Feed::Urlhaus, &version, None).is_err());
        std::fs::create_dir(list_file(at, Feed::Drop)).expect("a directory");
        assert!(
            keep(
                at,
                Feed::Drop,
                &Version {
                    zone: None,
                    published: None,
                    list: Some("1.10.16.0/20\n".to_owned()),
                    kept: kept(1),
                },
                None
            )
            .is_err()
        );
        assert!(wait(&at.join("absent"), Feed::Feodo, 1).is_err());
    }

    #[test]
    fn a_link_planted_beside_is_never_written_through() {
        let directory = tempfile::tempdir().expect("a directory");
        let target = directory.path().join("target");
        std::fs::write(&target, "untouched").expect("the target");
        let place = directory.path().join("listed");
        std::os::unix::fs::symlink(&target, directory.path().join("listed.new"))
            .expect("the planted link");
        super::replaced(&place, b"42\n").expect("replaced");
        assert_eq!(
            std::fs::read_to_string(&target).expect("the target"),
            "untouched"
        );
        assert_eq!(std::fs::read_to_string(&place).expect("the place"), "42\n");
        assert!(!directory.path().join("listed.new").exists());
    }

    #[test]
    fn a_stale_file_beside_is_replaced() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = directory.path().join("changed");
        std::fs::write(directory.path().join("changed.new"), "stale").expect("the stale file");
        super::replaced(&place, b"7\n").expect("replaced");
        assert_eq!(std::fs::read_to_string(&place).expect("the place"), "7\n");
    }

    #[test]
    fn a_directory_beside_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(directory.path().join("kept.new")).expect("the directory");
        assert!(super::replaced(&directory.path().join("kept"), b"x").is_err());
    }
}
