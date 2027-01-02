// SPDX-License-Identifier: Apache-2.0

//! The backup's list, as an endpoint answers `list` ([`List`]): a line
//! each ([`Listed`]) -- a dataset's snapshot or bookmark, a replicated
//! volume's, or a deposit of the machine's key ([`crate::deposits`]).

use atomos_backup_moment::Moment;
use atomos_backup_moment::keeping::NAMESPACE;
use atomos_replication::copies::{self, Refusal};
use atomos_replication::generation::{self, Generation};
use atomos_vault::deposit::{self, Deposit, Place};

use crate::deposits::Opens;
use crate::names::{Dataset, Guid, Machine, Named, Signature, Volume};
use crate::words::is_spaced;

/// The first word of the text a replicated volume's snapshot is signed by
/// ([`Listed::signed`]), where a dataset's begins with [`NAMESPACE`]: the
/// two texts kept apart by construction, not by today's grammar of names.
pub const REPLICATED: &str = "atomos-replication";

/// A line of the backup's list: a snapshot, a deposit of the machine's key,
/// or, from a machine, a bookmark; in a copy's scope a replicated volume's
/// snapshot, with the generation it was taken in, or its bookmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    /// `<pool>/<dataset>@<snapshot> <guid> <size> <signature|->`.
    Snapshot {
        /// The dataset, as the machine names it.
        dataset: Dataset,
        /// The moment it was taken at.
        moment: Moment,
        /// Its GUID.
        guid: Guid,
        /// The bytes it refers to as its sender holds it (`referenced`):
        /// near what its whole raw stream carries, by which a fetch judges
        /// the room it needs before it receives (speed-r9) -- an estimate,
        /// as the receive's own out-of-space stays the last word.
        size: u64,
        /// Its signature: none where the snapshot keeps none, `-`.
        signature: Option<Signature>,
    },
    /// `<pool>/<dataset>#<snapshot> <guid>`.
    Bookmark {
        /// The dataset, as the machine names it.
        dataset: Dataset,
        /// The moment of the snapshot it marks.
        moment: Moment,
        /// The GUID of the snapshot it marks.
        guid: Guid,
    },
    /// `<volume>@<snapshot> <guid> <generation> <signature>`: a replicated
    /// volume's snapshot, the generation its home took it in, and that
    /// home's signature over both ([`Listed::signed`]) -- never without
    /// either, so that no generation is listed but the one signed.
    VolumeSnapshot {
        /// The volume.
        volume: Volume,
        /// The moment it was taken at.
        moment: Moment,
        /// Its GUID.
        guid: Guid,
        /// The generation it was taken in.
        generation: Generation,
        /// The signature of the machine that took it.
        signature: Signature,
    },
    /// `<volume>#<snapshot> <guid>`: a replicated volume's bookmark.
    VolumeBookmark {
        /// The volume.
        volume: Volume,
        /// The moment of the snapshot it marks.
        moment: Moment,
        /// The GUID of the snapshot it marks.
        guid: Guid,
    },
    /// `deposit <pool>[/<dataset>] SHA256:<fingerprint> <share> <key>
    /// <signature>`: a key of the machine's wrapped to the project's backup
    /// key, and the machine's signature over it ([`Listed::signed`]) --
    /// never without it, so that no deposit but one the machine's backup
    /// signer signed is listed.
    Deposit {
        /// What the key opens on the machine.
        opens: Opens,
        /// The key, wrapped.
        deposit: Deposit,
        /// The signature of the machine whose key it is.
        signature: Signature,
    },
}

/// Why a line is none of the backup's list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    /// None of the shapes a line has.
    #[error(
        "not `<pool>/<dataset>@atomos-<moment> <guid> <size> <signature|->`, \
         `<pool>/<dataset>#atomos-<moment> <guid>`, \
         `<volume>@atomos-<moment> <guid> <generation> <signature>`, \
         `<volume>#atomos-<moment> <guid>` or \
         `deposit <pool>[/<dataset>] SHA256:<fingerprint> <share> <key> <signature>`"
    )]
    Unshaped,
    /// Words not one space apart, or a space before the first or after the
    /// last.
    #[error("its words are not one space apart, with none before or after")]
    Spaced,
    /// A dataset that is none.
    #[error("{0:?} is not a dataset as the machine names it, <pool>/<dataset>")]
    NoDataset(String),
    /// A volume that is none.
    #[error("{0:?} is not a volume, a name")]
    NoVolume(String),
    /// A snapshot's or bookmark's name that is none of the backup's.
    #[error("{0:?} is not a name of the backup's, atomos-YYYYMMDDTHHMMSSZ")]
    NoSnapshot(String),
    /// A GUID that is none.
    #[error("{0:?} is not a GUID, a whole number from 1 without a leading zero")]
    NoGuid(String),
    /// A size that is none.
    #[error("{0:?} is not a size, a whole number of bytes without a leading zero")]
    NoSize(String),
    /// A generation that is none.
    #[error("{word:?} is not a generation")]
    NoGeneration {
        /// The word.
        word: String,
        /// Why.
        #[source]
        why: generation::Error,
    },
    /// A volume's snapshot listed without its signature, `-`.
    #[error("a volume's snapshot is listed with its signature, never `-`")]
    Unsigned,
    /// A deposit listed without the machine's signature, `-`.
    #[error("a deposit is listed with the signature of the machine whose key it is, never `-`")]
    UnsignedDeposit,
    /// A signature that is none: not quoted, as it may be long.
    #[error("its signature is neither `-` nor standard base64 of fewer than 8192 bytes")]
    NoSignature,
    /// What a deposit opens that is neither a pool nor a dataset.
    #[error(
        "{0:?} is neither a pool's name nor a dataset as the machine names it, <pool>/<dataset>"
    )]
    NoOpens(String),
    /// A deposit's last three words that are none: not quoted, as they are
    /// long.
    #[error(
        "its deposit is not a key's fingerprint, `SHA256:` and 43 characters of base64, then the \
         base64 of a share of 32 bytes and of a key wrapped in 48"
    )]
    NoDeposit,
}

impl Listed {
    /// What `line` lists, or why it lists nothing.
    ///
    /// # Errors
    ///
    /// What about the line is none of the list's: its spacing, its shape,
    /// then its fields in their order.
    pub fn read(line: &str) -> Result<Self, Unlisted> {
        if is_spaced(line) {
            return Err(Unlisted::Spaced);
        }
        let words: Vec<&str> = line.split(' ').collect();
        // A deposit's line has six words, the first `deposit`; a
        // snapshot's line, four words long, names it after `@` -- a
        // dataset's its size and a volume's its generation third; a
        // bookmark's, two words long, after `#`.
        let (named, guid, fields) = match words[..] {
            [deposit::WORD, opens, recipient, share, key, signed] => {
                return Self::deposit(opens, &[recipient, share, key].join(" "), signed);
            }
            [deposit::WORD, ..] => return Err(Unlisted::Unshaped),
            [named, guid, third, signed] => (named, guid, Some((third, signed))),
            [named, guid] => (named, guid, None),
            _ => return Err(Unlisted::Unshaped),
        };
        let separator = if fields.is_some() { '@' } else { '#' };
        let (named, name) = named.split_once(separator).ok_or(Unlisted::Unshaped)?;
        let named = Named::read(named).map_err(|refused| match refused {
            Named::Dataset(word) => Unlisted::NoDataset(word),
            Named::Volume(word) => Unlisted::NoVolume(word),
        })?;
        let moment =
            Moment::of_snapshot(name).ok_or_else(|| Unlisted::NoSnapshot(name.to_owned()))?;
        let guid: Guid = guid
            .parse()
            .map_err(|_| Unlisted::NoGuid(guid.to_owned()))?;
        match (named, fields) {
            (Named::Dataset(dataset), None) => Ok(Self::Bookmark {
                dataset,
                moment,
                guid,
            }),
            (Named::Volume(volume), None) => Ok(Self::VolumeBookmark {
                volume,
                moment,
                guid,
            }),
            (Named::Dataset(dataset), Some((size, signed))) => Ok(Self::Snapshot {
                dataset,
                moment,
                guid,
                size: size_of(size).ok_or_else(|| Unlisted::NoSize(size.to_owned()))?,
                signature: match signed {
                    "-" => None,
                    signed => Some(signed.parse().map_err(|_| Unlisted::NoSignature)?),
                },
            }),
            (Named::Volume(volume), Some((generation, signed))) => Ok(Self::VolumeSnapshot {
                volume,
                moment,
                guid,
                generation: generation::read(generation).map_err(|why| Unlisted::NoGeneration {
                    word: generation.to_owned(),
                    why,
                })?,
                signature: match signed {
                    "-" => return Err(Unlisted::Unsigned),
                    signed => signed.parse().map_err(|_| Unlisted::NoSignature)?,
                },
            }),
        }
    }

    /// The line, as [`Listed::read`] reads it back.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Snapshot {
                dataset,
                moment,
                guid,
                size,
                signature,
            } => format!(
                "{dataset}@{} {guid} {size} {}",
                moment.snapshot(),
                signature
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), ToString::to_string)
            ),
            Self::Bookmark {
                dataset,
                moment,
                guid,
            } => format!("{dataset}#{} {guid}", moment.snapshot()),
            Self::VolumeSnapshot {
                volume,
                moment,
                guid,
                generation,
                signature,
            } => format!(
                "{volume}@{} {guid} {generation} {signature}",
                moment.snapshot()
            ),
            Self::VolumeBookmark {
                volume,
                moment,
                guid,
            } => format!("{volume}#{} {guid}", moment.snapshot()),
            Self::Deposit {
                opens,
                deposit,
                signature,
            } => format!("{} {signature}", deposit.line(&opens.to_string())),
        }
    }

    /// The text a listed snapshot's signature is over, as `machine`, which
    /// took it, signs it in [`NAMESPACE`] (SSHSIG): a dataset's snapshot's
    /// begins with the namespace, a volume's with [`REPLICATED`], so that
    /// neither is ever the other's; then the machine, the snapshot's name
    /// and its GUID, and a volume's snapshot's generation after them, one
    /// space apart and ended by a line feed -- so that a signature binds the
    /// generation a home took a snapshot in, and one made over a snapshot
    /// without it verifies no listed generation. A size is the sender's
    /// word of the moment and no part of it. None for a bookmark, which is
    /// not signed.
    #[must_use]
    pub fn signed(&self, machine: &Machine) -> Option<String> {
        match self {
            Self::Snapshot {
                dataset,
                moment,
                guid,
                ..
            } => Some(format!(
                "{NAMESPACE} {machine} {dataset}@{} {guid}\n",
                moment.snapshot()
            )),
            Self::VolumeSnapshot {
                volume,
                moment,
                guid,
                generation,
                ..
            } => Some(format!(
                "{REPLICATED} {machine} {volume}@{} {guid} {generation}\n",
                moment.snapshot()
            )),
            Self::Deposit { opens, deposit, .. } => Some(deposit.message(&Place {
                machine: &machine.to_string(),
                opens: &opens.to_string(),
            })),
            Self::Bookmark { .. } | Self::VolumeBookmark { .. } => None,
        }
    }
}

/// `word` as a size: a whole number of bytes, written one way -- `0`, or
/// digits without a leading zero -- that a `u64` holds.
fn size_of(word: &str) -> Option<u64> {
    let digits = !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit());
    let one_way = word == "0" || !word.starts_with('0');
    if digits && one_way {
        word.parse().ok()
    } else {
        None
    }
}

/// Whose endpoint answered a list: what it may hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sender {
    /// A machine's, scope `own`: its snapshots, its bookmarks and its
    /// deposits.
    Machine,
    /// The hub's, scope `returned <machine>`: what it received of that
    /// machine, its snapshots and the deposits it keeps beside them -- a hub
    /// keeps no bookmark of the backup's.
    Hub,
    /// A replicated volume's home's, scope `copy <volume>`: the volume's
    /// snapshots, each with its generation, and its bookmarks.
    Home(Volume),
}

/// The backup's list, as an endpoint answers `list`: a line each
/// ([`Listed`]), each ended by a line feed, the snapshots and bookmarks
/// oldest first by dataset; none where nothing is listed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// Its lines, in the order the endpoint gave them.
    pub entries: Vec<Listed>,
}

/// Why an answer to `list` is none of the backup's lists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mislisted {
    /// Its last line is not ended: an answer cut short.
    #[error("its last line has no end, as an answer cut short has none")]
    Unended,
    /// A line that is none of the list's.
    #[error("its line {number} is no line of a backup's list")]
    Line {
        /// The line, from one.
        number: usize,
        /// What about it.
        #[source]
        why: Unlisted,
    },
    /// A bookmark in the hub's list.
    #[error("its line {number} is a bookmark, which only a machine lists")]
    Bookmark {
        /// The line, from one.
        number: usize,
    },
    /// A line naming what the sender's scope does not reach: a volume in a
    /// machine's or the hub's list, a dataset, another volume or a deposit
    /// in a home's.
    #[error("its line {number} names what the scope does not reach")]
    Foreign {
        /// The line, from one.
        number: usize,
    },
    /// A second deposit of what an earlier line's deposit opens: a list
    /// holds one deposit of each pool and of each dataset with a key of its
    /// own.
    #[error("its line {number} deposits the key of {opens} again, where a list holds one of each")]
    Deposited {
        /// The line, from one.
        number: usize,
        /// What both deposits open.
        opens: String,
    },
}

impl List {
    /// The list `text` is, as `sender`'s endpoint answers it, or why it is
    /// none.
    ///
    /// # Errors
    ///
    /// Its first line that is none of the list's, one its sender's scope
    /// does not reach, a second deposit of what one deposit opens, or an
    /// answer cut short.
    pub fn read(text: &str, sender: &Sender) -> Result<Self, Mislisted> {
        let Some(lines) = text.strip_suffix('\n') else {
            return if text.is_empty() {
                Ok(Self {
                    entries: Vec::new(),
                })
            } else {
                Err(Mislisted::Unended)
            };
        };
        let mut entries: Vec<Listed> = Vec::new();
        for (index, line) in lines.split('\n').enumerate() {
            let number = index + 1;
            let listed = Listed::read(line).map_err(|why| Mislisted::Line { number, why })?;
            match (sender, &listed) {
                (
                    Sender::Machine,
                    Listed::Snapshot { .. } | Listed::Bookmark { .. } | Listed::Deposit { .. },
                )
                | (Sender::Hub, Listed::Snapshot { .. } | Listed::Deposit { .. }) => {}
                (Sender::Hub, Listed::Bookmark { .. }) => {
                    return Err(Mislisted::Bookmark { number });
                }
                (
                    Sender::Home(scope),
                    Listed::VolumeSnapshot { volume, .. } | Listed::VolumeBookmark { volume, .. },
                ) if volume == scope => {}
                _ => return Err(Mislisted::Foreign { number }),
            }
            listed.once_among(&entries, number)?;
            entries.push(listed);
        }
        Ok(Self { entries })
    }

    /// The list's text, as [`List::read`] reads it back.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        for listed in &self.entries {
            text.push_str(&listed.line());
            text.push('\n');
        }
        text
    }

    /// A home's list as a chain ([`atomos_replication::copies::chain`]):
    /// its volume's snapshots in the order listed, oldest first, each with
    /// the generation it was taken in and its place in this list -- which
    /// the list carries no home's count beside, so that it meets another
    /// list by GUID alone.
    ///
    /// # Errors
    ///
    /// [`Refusal::Inconsistent`] where a snapshot is of an earlier
    /// generation than one listed before it; [`Refusal::Unreadable`] where
    /// a GUID is nought.
    pub fn chain(&self) -> Result<Vec<copies::Listed>, Refusal> {
        copies::chain(self.entries.iter().filter_map(|listed| match listed {
            Listed::VolumeSnapshot {
                guid, generation, ..
            } => Some((*generation, guid.number())),
            _ => None,
        }))
    }

    /// The GUIDs of the bookmarks of the volume a home's list names, in
    /// its order: what a pull may go on from besides its snapshots. A
    /// dataset's bookmarks are none of a volume's.
    #[must_use]
    pub fn bookmarks(&self) -> Vec<u64> {
        self.entries
            .iter()
            .filter_map(|listed| match listed {
                Listed::VolumeBookmark { guid, .. } => Some(guid.number()),
                _ => None,
            })
            .collect()
    }

    /// The snapshots of the volume a home's list names, each by its name
    /// and GUID, in its order: what a resumed send's target is held to
    /// ([`atomos_replication::resumption::Served`]). A dataset's snapshots
    /// are none of a volume's.
    #[must_use]
    pub fn snapshots(&self) -> Vec<(String, u64)> {
        self.entries
            .iter()
            .filter_map(|listed| match listed {
                Listed::VolumeSnapshot { moment, guid, .. } => {
                    Some((moment.snapshot(), guid.number()))
                }
                _ => None,
            })
            .collect()
    }
}
