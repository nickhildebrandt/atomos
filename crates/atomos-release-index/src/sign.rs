// SPDX-License-Identifier: Apache-2.0

//! The release signer's two typed requests over the release index, with
//! every check of the index's own (decision 0300 point 8: the signer signs
//! only a typed request whose every condition it checks itself).
//!
//! A request says only what the signer cannot know: a line's recipes
//! ([`SignIndex`]), or that the line's newest index is to be stamped
//! ([`SignTimestamp`]). Everything else the signer sets from what it
//! [`Kept`] of the line -- the last index and the last timestamp it signed
//! for it, its own state, never a requester's -- and from its own clock:
//! each version one above the last of its kind, so that a version neither
//! repeats nor leaps; each expiry its own lifetime from now
//! ([`INDEX_LIFETIME`], [`TIMESTAMP_LIFETIME`]); and the index a timestamp
//! names, always the newest it signed, so that no request has it vouch for
//! an index held back. It refuses a recipe released after the moment it
//! signs, an index whose date would fall behind the last one's, and a
//! timestamp where it signed no index of the line or its newest has
//! expired.
//!
//! The release's own conditions -- the build's sums and statement, the
//! test host's verdict, the rate limit, the revocation list, the log leaf
//! before the signature leaves (M24.11) -- are the signer's deployment's
//! (roadmap M2.14), which hands a request here only once they hold, and
//! keeps the [`Kept`] state of each line in its own store. The release key
//! is the signer's alone, never a key of the index's own.

use std::collections::BTreeMap;
use std::time::SystemTime;

use atomos_cryptography::signature::Namespace;
use atomos_ledger::key::{self, Refused, Signer, Verifier};

use crate::index::{Entry, Index};
use crate::timestamp::{Named, Timestamp};
use crate::verify::{self, Unverified};
use crate::{Word, seconds};

/// How long an index lasts from its signing: thirty days, TUF's month for
/// the snapshot role and the study's (hostupdate §4.2). A line is signed
/// again within it whether it changed or not.
pub const INDEX_LIFETIME: u64 = 30 * 24 * 60 * 60;

/// How long a timestamp lasts from its signing: two days, so that a reader
/// without kept state sees a held-back line within two days (hostupdate
/// §4.2, §4.3 "indefinite freeze"); it is signed again every twelve hours.
pub const TIMESTAMP_LIFETIME: u64 = 48 * 60 * 60;

/// What the signer keeps of a line between two signings: the last index
/// and the last timestamp it signed for it, each as its note. Made anew
/// only for a line the signer never signed ([`Kept::new`]); else restored
/// from the signer's own store ([`Kept::restored`]), each note held to the
/// signer's own key and to the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    line: Word,
    index: Option<(String, Index)>,
    timestamp: Option<(String, Timestamp)>,
}

impl Kept {
    /// What the signer keeps of `line`, which it never signed.
    #[must_use]
    pub fn new(line: Word) -> Self {
        Self {
            line,
            index: None,
            timestamp: None,
        }
    }

    /// What the signer kept of `line`: the last `index` and `timestamp`
    /// notes it signed for it, each held to a key of `own` -- the signer's
    /// own -- and to the line, the timestamp naming no index newer than the
    /// index kept.
    ///
    /// # Errors
    ///
    /// [`Declined::Unverified`] where a note is not one of the signer's,
    /// [`Declined::Line`] where it is of another line, and
    /// [`Declined::Inconsistent`] where a timestamp is kept beside no index,
    /// or names a newer one than is kept.
    pub fn restored(
        line: Word,
        index: Option<&str>,
        timestamp: Option<&str>,
        own: &[Verifier],
    ) -> Result<Self, Declined> {
        let index = index
            .map(|note| {
                let read = verify::index(note, own).map_err(|cause| Declined::Unverified {
                    what: "kept index",
                    cause,
                })?;
                same(read.line(), &line)?;
                Ok((note.to_owned(), read))
            })
            .transpose()?;
        let timestamp = timestamp
            .map(|note| {
                let read = verify::timestamp(note, own).map_err(|cause| Declined::Unverified {
                    what: "kept timestamp",
                    cause,
                })?;
                same(&read.line, &line)?;
                let kept = index.as_ref().map(|(_, index)| index.version());
                if kept.is_none_or(|kept| read.index.version > kept) {
                    return Err(Declined::Inconsistent);
                }
                Ok((note.to_owned(), read))
            })
            .transpose()?;
        Ok(Self {
            line,
            index,
            timestamp,
        })
    }

    /// The line.
    #[must_use]
    pub fn line(&self) -> &Word {
        &self.line
    }

    /// The last index note signed for the line, for the store.
    #[must_use]
    pub fn index(&self) -> Option<&str> {
        self.index.as_ref().map(|(note, _)| note.as_str())
    }

    /// The last timestamp note signed for the line, for the store.
    #[must_use]
    pub fn timestamp(&self) -> Option<&str> {
        self.timestamp.as_ref().map(|(note, _)| note.as_str())
    }
}

/// A request to sign the index of the line kept: its recipes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIndex {
    /// The line's recipes, by name.
    pub recipes: BTreeMap<Word, Entry>,
}

/// A request to stamp the newest index of the line kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignTimestamp;

atomos_error::error! {
    /// Why the signer declined a request, or a kept state.
    #[derive(Debug)]
    pub enum Declined {
        /// The index would hold no recipe.
        #[error("an index names a recipe at least, and the request names none")]
        Empty,
        /// A recipe released after the moment of signing.
        #[error(
            "the recipe {name} was released at {released}, after the signer's clock's {now}: no \
             index holds a release from its future"
        )]
        Future {
            /// The recipe.
            name: String,
            /// When it says it was released.
            released: u64,
            /// The signer's clock.
            now: u64,
        },
        /// The index's date would fall behind the last index's.
        #[error(
            "the index's date would be {date}, behind the {last} of the line's last index: a base's \
             SOURCE_DATE_EPOCH never goes back. To return to an older release, pin it in its recipe \
             and commit that to atomos, so that atomos's own programs, built from that commit, date \
             the index forward (decision 0300, the amendment of 2026-12-24: a base goes forward only)"
        )]
        Earlier {
            /// Its date.
            date: u64,
            /// The last index's.
            last: u64,
        },
        /// The signer signed no index of the line to stamp.
        #[error("the signer signed no index of the line {line} to stamp")]
        Unindexed {
            /// The line.
            line: String,
        },
        /// The newest index has expired.
        #[error("the line's newest index expired at {expires}, and the signer's clock says {now}")]
        Expired {
            /// When it expired.
            expires: u64,
            /// The signer's clock.
            now: u64,
        },
        /// A kept note is not one the signer's key verifies.
        #[error("the {what} is not one the signer's key takes")]
        Unverified {
            /// Which note.
            what: &'static str,
            /// Why.
            #[source]
            cause: Unverified,
        },
        /// A kept note is of another line.
        #[error("a kept note is of the line {kept}, and the state of {line}")]
        Line {
            /// The note's line.
            kept: String,
            /// The state's.
            line: String,
        },
        /// A timestamp kept beside no index, or naming a newer one.
        #[error("the kept timestamp names an index newer than the one kept, or none is kept")]
        Inconsistent,
        /// The version would pass the largest number.
        #[error("the last note's version is the largest, and none follows it")]
        Exhausted,
        /// The key did not sign.
        #[error("the release key did not sign")]
        Unsigned(#[source] Refused),
    }
}

impl SignIndex {
    /// The index's note of the line `kept`, signed by `signer` at `now`,
    /// its version one above the last kept; `kept` holds it from then on.
    ///
    /// # Errors
    ///
    /// [`Declined`], naming the condition that does not hold.
    pub fn signed(
        self,
        kept: &mut Kept,
        signer: &mut impl Signer,
        now: SystemTime,
    ) -> Result<String, Declined> {
        let now = seconds(now);
        if let Some((name, entry)) = self.recipes.iter().find(|(_, entry)| entry.released > now) {
            return Err(Declined::Future {
                name: name.to_string(),
                released: entry.released,
                now,
            });
        }
        let last = kept.index.as_ref().map(|(_, index)| index);
        let version = next(last.map(Index::version))?;
        let index = Index::new(
            kept.line.clone(),
            version,
            now.saturating_add(INDEX_LIFETIME),
            self.recipes,
        )
        .ok_or(Declined::Empty)?;
        if let Some(last) = last
            && index.date() < last.date()
        {
            return Err(Declined::Earlier {
                date: index.date(),
                last: last.date(),
            });
        }
        let note = key::signed(index.text(), Namespace::ReleaseIndex, signer)
            .map_err(Declined::Unsigned)?;
        kept.index = Some((note.clone(), index));
        Ok(note)
    }
}

impl SignTimestamp {
    /// The timestamp's note naming the newest index of the line `kept`,
    /// signed by `signer` at `now`, its version one above the last kept;
    /// `kept` holds it from then on.
    ///
    /// # Errors
    ///
    /// [`Declined`], naming the condition that does not hold.
    pub fn signed(
        self,
        kept: &mut Kept,
        signer: &mut impl Signer,
        now: SystemTime,
    ) -> Result<String, Declined> {
        let now = seconds(now);
        let Some((note, index)) = &kept.index else {
            return Err(Declined::Unindexed {
                line: kept.line.to_string(),
            });
        };
        if now >= index.expires() {
            return Err(Declined::Expired {
                expires: index.expires(),
                now,
            });
        }
        let timestamp = Timestamp {
            line: kept.line.clone(),
            version: next(kept.timestamp.as_ref().map(|(_, last)| last.version))?,
            expires: now.saturating_add(TIMESTAMP_LIFETIME),
            index: Named::of(index.version(), note),
        };
        let stamped = key::signed(timestamp.text(), Namespace::ReleaseTimestamp, signer)
            .map_err(Declined::Unsigned)?;
        kept.timestamp = Some((stamped.clone(), timestamp));
        Ok(stamped)
    }
}

/// The version after `last`, 1 for the first.
fn next(last: Option<u64>) -> Result<u64, Declined> {
    last.map_or(Ok(1), |last| last.checked_add(1).ok_or(Declined::Exhausted))
}

/// `found`, where it is the `line` kept.
fn same(found: &Word, line: &Word) -> Result<(), Declined> {
    if found == line {
        Ok(())
    } else {
        Err(Declined::Line {
            kept: found.to_string(),
            line: line.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Declined, next, same};
    use crate::Word;

    /// Requirement: a version neither repeats nor leaps, and a kept note is
    /// of its line. Technique: boundary value analysis at the first and the
    /// largest version. Oracle: the rules of [`next`] and [`same`].
    #[test]
    fn the_next_version_is_one_above_the_last_and_a_note_of_its_line() {
        assert_eq!(next(None).expect("first"), 1);
        assert_eq!(next(Some(6)).expect("next"), 7);
        assert!(matches!(next(Some(u64::MAX)), Err(Declined::Exhausted)));
        let base = Word::new("base").expect("a word");
        let other = Word::new("other").expect("a word");
        assert!(same(&base, &base).is_ok());
        assert!(matches!(
            same(&other, &base),
            Err(Declined::Line { kept, line }) if kept == "other" && line == "base"
        ));
    }
}
