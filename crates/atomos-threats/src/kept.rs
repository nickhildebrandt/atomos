// SPDX-License-Identifier: Apache-2.0

//! Each feed's last good version, as the fetcher keeps it in its state
//! directory: the zone the resolver reads, `<feed>.rpz`; where the provider
//! publishes a zone itself, that zone as it was published,
//! `<feed>.published`, which atomos's includes; and what the fetcher knows of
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
//! - for a feed of addresses, none the machine needs: an upstream resolver
//!   of its own, or an address a name it never refuses resolves to
//!   ([`Refusal::Covers`]) -- what a poisoned version looks like.
//!
//! A version is believed for [`Feed::oldest`] after it was last confirmed.
//! Past it, it is withdrawn: the zone refuses the canary alone
//! ([`withdrawn`]). Every file is written beside its place and renamed over
//! it, so that the resolver reads the old version or the new one, never half
//! of either, and readable by every user, the resolver's among them: what a
//! feed lists is public.

use std::fmt;
use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::feed::Feed;

/// The file the fetcher writes once a run changed a zone, which the
/// resolver's loader is started by.
pub const CHANGED: &str = "changed";

/// The file of the versions' zone ([`crate::zone::VERSIONS`]).
pub const VERSIONS: &str = "versions.rpz";

/// How many entries a kept version needs before half of them vanishing at
/// once refuses the next: a small list, as Feodo's is today, changes by
/// half in an hour.
pub const LARGE: usize = 1000;

/// How many times the version kept, or the feed's usual count where that is
/// more, the next may list.
pub const GROWTH: usize = 2;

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
}

impl Kept {
    /// Whether it is still believed at `now`: confirmed no longer than
    /// [`Feed::oldest`] before.
    #[must_use]
    pub fn fresh(&self, feed: Feed, now: u64) -> bool {
        now.saturating_sub(self.fetched) <= feed.oldest()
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
        Ok(())
    }
}

/// Why what was kept of a feed does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "what is kept of a feed, {text:?}, is not `fetched <seconds>`, `since <seconds>`, `entries \
     <count>`, and an optional `tag` and `modified`"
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
    if lines.next().is_some() {
        return Err(refused());
    }
    Ok(Kept {
        fetched,
        since,
        entries,
        tag,
        modified,
    })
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
        /// How many the kept version lists.
        before: usize,
        /// The most it may list after it.
        bound: usize,
    },
    /// Half or more of a large kept version gone at once.
    #[error("{entries} entries where the version kept has {before}: half or more vanished at once")]
    Vanished {
        /// How many it lists.
        entries: usize,
        /// How many the kept version lists.
        before: usize,
    },
    /// An address the machine needs.
    #[error("it lists {address}, {what}")]
    Covers {
        /// The address.
        address: IpAddr,
        /// What it is to the machine: `an upstream resolver of the
        /// machine's`.
        what: String,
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
    // A version withdrawn, or past belief, is no measure of the next.
    let Some(before) = before.filter(|before| before.entries > 0 && before.fresh(feed, now)) else {
        return Ok(());
    };
    let bound = GROWTH
        .saturating_mul(before.entries.max(feed.usual()))
        .min(feed.most());
    if entries > bound {
        return Err(Refusal::Grown {
            entries,
            before: before.entries,
            bound,
        });
    }
    if before.entries >= LARGE && entries.saturating_mul(2) <= before.entries {
        return Err(Refusal::Vanished {
            entries,
            before: before.entries,
        });
    }
    Ok(())
}

/// Whether `listed`, in order as [`crate::addresses::read`] gives it, names
/// none of `needed`, each address with what it is to the machine.
///
/// # Errors
///
/// [`Refusal::Covers`], for the first it names.
pub fn covering(listed: &[IpAddr], needed: &[(IpAddr, String)]) -> Result<(), Refusal> {
    match needed
        .iter()
        .find(|(address, _)| listed.binary_search(address).is_ok())
    {
        Some((address, what)) => Err(Refusal::Covers {
            address: *address,
            what: what.clone(),
        }),
        None => Ok(()),
    }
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
pub fn known(directory: &Path, feed: Feed) -> std::io::Result<Option<Kept>> {
    match std::fs::read_to_string(kept_file(directory, feed)) {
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
pub fn wait(directory: &Path, feed: Feed, until: u64) -> std::io::Result<()> {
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
pub fn unreachable(directory: &Path, feed: Feed, runs: u32) -> std::io::Result<()> {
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
pub fn reached(directory: &Path, feed: Feed) -> std::io::Result<()> {
    match std::fs::remove_file(unreached_file(directory, feed)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// A version to keep: the zone the resolver reads, the provider's own where
/// it includes one, and what is known of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The zone, `<feed>.rpz`.
    pub zone: String,
    /// The provider's zone as it was published, `<feed>.published`, which
    /// the zone includes: none where atomos wrote the zone whole.
    pub published: Option<String>,
    /// What is known of it.
    pub kept: Kept,
}

/// Keep `version` as `feed`'s, which replaces `before`: each file only where
/// it differs from the one kept, which is then whether it changed -- and
/// where nothing did, it lists what it lists since `before` did. A
/// publisher's wait is over.
///
/// # Errors
///
/// What the system says where a file cannot be written, renamed or removed.
pub fn keep(
    directory: &Path,
    feed: Feed,
    version: &Version,
    before: Option<&Kept>,
) -> std::io::Result<bool> {
    let differs =
        |place: &Path, text: &str| std::fs::read(place).map_or(true, |was| was != text.as_bytes());
    let mut changed = false;
    let published = published_file(directory, feed);
    match &version.published {
        Some(text) if differs(&published, text) => {
            replaced(&published, text.as_bytes())?;
            changed = true;
        }
        Some(_) => {}
        None => changed |= removed(&published)?,
    }
    let zone = zone_file(directory, feed);
    if differs(&zone, &version.zone) {
        replaced(&zone, version.zone.as_bytes())?;
        changed = true;
    }
    let mut kept = version.kept.clone();
    if let Some(before) = before.filter(|_| !changed) {
        kept.since = before.since;
    }
    confirm(directory, feed, &kept)?;
    Ok(changed)
}

/// Keep `kept` as what is known of `feed`'s version, its zone as it is: a
/// version its publisher said is unchanged. A publisher's wait is over.
///
/// # Errors
///
/// What the system says where a file cannot be written, renamed or removed.
pub fn confirm(directory: &Path, feed: Feed, kept: &Kept) -> std::io::Result<()> {
    replaced(&kept_file(directory, feed), kept.to_string().as_bytes())?;
    removed(&waiting_file(directory, feed))?;
    Ok(())
}

/// `before`, withdrawn at `now`: the zone `zone` -- the canary alone --
/// in its place, nothing to ask its publisher with, and no entries since
/// now. Withdrawn already, it is as it was.
#[must_use]
pub fn withdrawn(before: &Kept, zone: String, now: u64) -> Version {
    Version {
        zone,
        published: None,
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
        },
    }
}

/// Remove `place` where it is there: whether it was.
fn removed(place: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(place) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Write `bytes` beside `place`, readable by everyone, and rename it over
/// `place`.
///
/// # Errors
///
/// What the system says.
pub fn replaced(place: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut beside = place.as_os_str().to_owned();
    beside.push(".new");
    let beside = PathBuf::from(beside);
    let mut file = std::fs::File::create(&beside)?;
    file.write_all(bytes)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    std::fs::rename(&beside, place)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{
        Error, Kept, Refusal, Version, checked, covering, keep, kept_file, known, published_file,
        reached, read, unreachable, unreached, unreached_file, validator, wait, waiting,
        waiting_file, withdrawn, zone_file,
    };
    use crate::feed::Feed;

    fn kept(entries: usize) -> Kept {
        Kept {
            fetched: 0,
            since: 0,
            entries,
            tag: None,
            modified: None,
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
    fn a_version_that_lists_an_address_the_machine_needs_is_refused() {
        let address = |text: &str| text.parse::<IpAddr>().expect("an address");
        let listed = [address("9.9.9.9"), address("45.33.32.156")];
        let needed = [
            (address("1.1.1.1"), "an upstream resolver".to_owned()),
            (address("9.9.9.9"), "an upstream resolver".to_owned()),
        ];
        assert_eq!(
            covering(&listed, &needed),
            Err(Refusal::Covers {
                address: address("9.9.9.9"),
                what: "an upstream resolver".to_owned()
            })
        );
        assert_eq!(covering(&listed, &needed[..1]), Ok(()));
        assert_eq!(
            covering(&listed, &needed).expect_err("refused").to_string(),
            "it lists 9.9.9.9, an upstream resolver"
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
        };
        assert!(known.fresh(Feed::Feodo, 100 + Feed::Feodo.oldest()));
        assert!(!known.fresh(Feed::Feodo, 101 + Feed::Feodo.oldest()));
        let gone = withdrawn(&known, "canary\n".to_owned(), 9_000);
        assert_eq!(
            gone,
            Version {
                zone: "canary\n".to_owned(),
                published: None,
                kept: Kept {
                    fetched: 100,
                    since: 9_000,
                    entries: 0,
                    tag: None,
                    modified: None
                }
            }
        );
        // Withdrawn again, it is withdrawn since it first was.
        assert_eq!(
            withdrawn(&gone.kept, "canary\n".to_owned(), 9_900)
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
            zone: zone.to_owned(),
            published: published.map(str::to_owned),
            kept: Kept { fetched, ..kept(1) },
        };
        assert!(keep(at, Feed::Feodo, &version("zone\n", None, 5), None).expect("kept"));
        // Unchanged, it lists what it lists since the version before did.
        let before = Kept {
            since: 2,
            ..kept(1)
        };
        assert!(!keep(at, Feed::Feodo, &version("zone\n", None, 6), Some(&before)).expect("kept"));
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
        assert!(keep(at, Feed::Feodo, &version("other\n", None, 7), Some(&before)).expect("kept"));
        assert_eq!(
            std::fs::read_to_string(zone_file(at, Feed::Feodo)).expect("the zone"),
            "other\n"
        );
        // A provider's zone, kept as published: a change of it alone is a
        // change, and so is its going.
        let urlhaus = |published| version("include\n", published, 8);
        assert!(keep(at, Feed::Urlhaus, &urlhaus(Some("a\n")), None).expect("kept"));
        assert!(!keep(at, Feed::Urlhaus, &urlhaus(Some("a\n")), None).expect("kept"));
        assert!(keep(at, Feed::Urlhaus, &urlhaus(Some("b\n")), None).expect("kept"));
        assert_eq!(
            std::fs::read_to_string(published_file(at, Feed::Urlhaus)).expect("published"),
            "b\n"
        );
        assert!(keep(at, Feed::Urlhaus, &urlhaus(None), None).expect("kept"));
        assert!(!published_file(at, Feed::Urlhaus).exists());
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
            zone: "zone\n".to_owned(),
            published: None,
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
    fn what_is_kept_wrongly_or_cannot_be_read_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::write(kept_file(at, Feed::Urlhaus), "nonsense").expect("written");
        let error = known(at, Feed::Urlhaus).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::create_dir(kept_file(at, Feed::Threatfox)).expect("a directory in its place");
        assert!(known(at, Feed::Threatfox).is_err());
        let version = Version {
            zone: "zone\n".to_owned(),
            published: Some("published\n".to_owned()),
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
        assert!(wait(&at.join("absent"), Feed::Feodo, 1).is_err());
    }
}
