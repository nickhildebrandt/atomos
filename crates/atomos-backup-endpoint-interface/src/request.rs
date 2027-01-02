// SPDX-License-Identifier: Apache-2.0

//! What a client asks the backup's endpoint ([`Request`]), and why a line
//! asks nothing it answers ([`Unrequested`]).

use atomos_backup_moment::Moment;
use atomos_zfs_model::resume::{Remainder, Unasked};

use crate::names::{Dataset, Guid, Named, Volume};
use crate::words::{asked_word, is_spaced, printable};

/// What a client asks the backup's endpoint, the first line it writes once
/// the handshake is made: words one space apart, ended by a line feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `list`: each backup snapshot of the scope's datasets with its GUID,
    /// its size and its signature, on a machine each bookmark with its
    /// GUID, and the machine's deposits of its keys ([`crate::List`]).
    List,
    /// `send <pool>/<dataset> <snapshot> [<guid>]`: the snapshot as a raw
    /// stream, whole, or from the bookmark or snapshot whose GUID is given.
    Send {
        /// The dataset, as the machine names it.
        dataset: Dataset,
        /// The moment of the snapshot, whose name is
        /// [`Moment::snapshot`]'s.
        moment: Moment,
        /// The GUID the stream goes on from: none for a stream whole.
        from: Option<Guid>,
    },
    /// `send <volume> <snapshot> [<guid>]`: a replicated volume's
    /// snapshot as a raw stream, whole or from the bookmark or snapshot
    /// whose GUID is given -- asked in the scope `copy <volume>` or `hub
    /// <volume>`.
    SendVolume {
        /// The volume.
        volume: Volume,
        /// The moment of the snapshot, whose name is
        /// [`Moment::snapshot`]'s.
        moment: Moment,
        /// The GUID the stream goes on from: none for a stream whole.
        from: Option<Guid>,
    },
    /// `resume <snapshot> <guid> <guid|-> <object> <offset>`: the rest of
    /// a send a copy's receive was cut short in, by the fields its own
    /// kernel's token says ([`Remainder`]), never the token
    /// (D-20261231-0818-4) -- asked in the scope `copy <volume>
    /// other-site` alone.
    Resume(Remainder),
}

/// Why a line is no request the endpoint answers: in the words the endpoint
/// refuses it with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unrequested {
    /// Words not one space apart, or a space before the first or after the
    /// last: a line of no one writing, whatever its words.
    #[error("its words are not one space apart, with none before or after")]
    Spaced,
    /// A first word that is no request's, or none.
    #[error("{} is no request it answers", asked_word(.0))]
    Unanswered(String),
    /// `list` with words after it.
    #[error("list takes nothing")]
    ListArity,
    /// `send` with fewer than two words after it, or more than three.
    #[error("send takes a dataset, a snapshot and a GUID")]
    SendArity,
    /// A dataset that is none.
    #[error("{} is no dataset of the scope", printable(.0))]
    NoDataset(String),
    /// A snapshot that is none of the backup's.
    #[error("{} is no snapshot of the backup's", printable(.0))]
    NoSnapshot(String),
    /// A GUID that is none.
    #[error("{} is no GUID", printable(.0))]
    NoGuid(String),
    /// A volume that is none, or not the scope's.
    #[error("{} is no volume of the scope", printable(.0))]
    NoVolume(String),
    /// `resume` with other than five words after it.
    #[error(
        "resume takes a snapshot, its GUID, the GUID it goes on from or -, an object and an offset"
    )]
    ResumeArity,
    /// A snapshot a resumption names that is no snapshot's name of one
    /// word.
    #[error("{} is no snapshot's name of one word", printable(.0))]
    NoSnapshotName(String),
    /// A start a resumption goes on from that is neither a GUID nor `-`.
    #[error("{} is neither a GUID nor -", printable(.0))]
    NoStart(String),
    /// An object's number a resumption names that is none.
    #[error("{} is no object's number", printable(.0))]
    NoObject(String),
    /// An offset a resumption names that is none.
    #[error("{} is no offset", printable(.0))]
    NoOffset(String),
    /// `resume` in a scope that is no copy's at another site.
    #[error("a send is resumed only for a copy at another site")]
    InSite,
}

/// The endpoint's refusal of a remainder whose field `refused` names is out
/// of its form: the client's word said by [`printable`], as every refusal
/// of the endpoint says it, and five words that are no remainder said as
/// `resume`'s arity.
pub(crate) fn unresumed(refused: Unasked) -> Unrequested {
    match refused {
        Unasked::Shape => Unrequested::ResumeArity,
        Unasked::Snapshot(word) => Unrequested::NoSnapshotName(word),
        Unasked::Guid(word) => Unrequested::NoGuid(word),
        Unasked::Start(word) => Unrequested::NoStart(word),
        Unasked::Object(word) => Unrequested::NoObject(word),
        Unasked::Offset(word) => Unrequested::NoOffset(word),
    }
}

impl Request {
    /// The request `line` asks, or why it asks none.
    ///
    /// # Errors
    ///
    /// What about the line is no request, in the order its words come.
    pub fn read(line: &str) -> Result<Self, Unrequested> {
        if is_spaced(line) {
            return Err(Unrequested::Spaced);
        }
        let mut words = line.split(' ');
        let asked = words.next().unwrap_or_default();
        let given: Vec<&str> = words.collect();
        match (asked, &given[..]) {
            ("list", []) => Ok(Self::List),
            ("list", _) => Err(Unrequested::ListArity),
            ("send", [named, snapshot]) => Self::send(named, snapshot, None),
            ("send", [named, snapshot, from]) => Self::send(named, snapshot, Some(from)),
            ("send", _) => Err(Unrequested::SendArity),
            ("resume", [_, _, _, _, _]) => {
                given.join(" ").parse().map(Self::Resume).map_err(unresumed)
            }
            ("resume", _) => Err(Unrequested::ResumeArity),
            (word, _) => Err(Unrequested::Unanswered(word.to_owned())),
        }
    }

    /// A send of `named`'s `snapshot`, from `from`.
    fn send(named: &str, snapshot: &str, from: Option<&str>) -> Result<Self, Unrequested> {
        let named = Named::read(named).map_err(|refused| match refused {
            Named::Dataset(word) => Unrequested::NoDataset(word),
            Named::Volume(word) => Unrequested::NoVolume(word),
        })?;
        let moment = Moment::of_snapshot(snapshot)
            .ok_or_else(|| Unrequested::NoSnapshot(snapshot.to_owned()))?;
        let from = from
            .map(|from| {
                from.parse()
                    .map_err(|_| Unrequested::NoGuid(from.to_owned()))
            })
            .transpose()?;
        Ok(match named {
            Named::Dataset(dataset) => Self::Send {
                dataset,
                moment,
                from,
            },
            Named::Volume(volume) => Self::SendVolume {
                volume,
                moment,
                from,
            },
        })
    }

    /// The request's line, as [`Request::read`] reads it back.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::List => "list".to_owned(),
            Self::Send {
                dataset,
                moment,
                from: None,
            } => format!("send {dataset} {}", moment.snapshot()),
            Self::Send {
                dataset,
                moment,
                from: Some(from),
            } => format!("send {dataset} {} {from}", moment.snapshot()),
            Self::SendVolume {
                volume,
                moment,
                from: None,
            } => format!("send {volume} {}", moment.snapshot()),
            Self::SendVolume {
                volume,
                moment,
                from: Some(from),
            } => format!("send {volume} {} {from}", moment.snapshot()),
            Self::Resume(remainder) => format!("resume {remainder}"),
        }
    }
}
