// SPDX-License-Identifier: Apache-2.0

//! What the endpoint asks of ZFS ([`Store`]): a dataset's snapshots and
//! bookmarks, the filesystems below one, and a snapshot sent raw, held
//! while it is sent -- through `atomos-zfs`'s checked wrapper over
//! OpenZFS's own libraries alone ([`atomos_zfs::Zfs`]), never `zfs`.

use std::io::{Read, Write};

use atomos_backup_moment::keeping::SIGNED;
use atomos_zfs::transfer::Stream;
use atomos_zfs_model::names::{Bookmark, Dataset, HoldTag, Snapshot};

/// A snapshot of a dataset, as the endpoint lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The dataset it is of, its whole name.
    pub dataset: String,
    /// Its name after the `@`.
    pub short: String,
    /// Its GUID.
    pub guid: u64,
    /// The transaction group it was taken in: its place in the pool's
    /// history.
    pub createtxg: u64,
    /// The bytes it refers to, `referenced`: the size the list says of it.
    pub referenced: u64,
    /// Its signature, [`SIGNED`], where it keeps one.
    pub signed: Option<String>,
}

/// A bookmark of a dataset, as the endpoint lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marked {
    /// Its name after the `#`.
    pub short: String,
    /// The GUID of the snapshot it marks.
    pub guid: u64,
    /// The transaction group that snapshot was taken in.
    pub createtxg: u64,
}

/// What a send writes: a snapshot whole, or from a bookmark of its
/// dataset's history, or from a snapshot of it where no bookmark is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// The snapshot, its whole name, whole.
    Whole(String),
    /// The snapshot `to` from the bookmark or snapshot `from`, both by
    /// their whole names.
    From {
        /// The bookmark, or the snapshot.
        from: String,
        /// The snapshot.
        to: String,
    },
}

impl Sent {
    /// The snapshot it ends at.
    #[must_use]
    pub fn snapshot(&self) -> &str {
        match self {
            Self::Whole(snapshot) | Self::From { to: snapshot, .. } => snapshot,
        }
    }
}

/// Why ZFS did not answer: its words.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unanswered(pub String);

impl From<atomos_zfs::Error> for Unanswered {
    fn from(refused: atomos_zfs::Error) -> Self {
        Self(atomos_error::said(&refused))
    }
}

impl From<atomos_zfs_model::names::Refused> for Unanswered {
    fn from(refused: atomos_zfs_model::names::Refused) -> Self {
        Self(atomos_error::said(&refused))
    }
}

impl From<std::io::Error> for Unanswered {
    fn from(error: std::io::Error) -> Self {
        Self(atomos_error::said(&error))
    }
}

/// What the endpoint asks of ZFS.
pub trait Store {
    /// The snapshots of `dataset`, oldest first.
    ///
    /// # Errors
    ///
    /// [`Unanswered`].
    fn snapshots(&self, dataset: &str) -> Result<Vec<Taken>, Unanswered>;

    /// The bookmarks of `dataset`, in any order.
    ///
    /// # Errors
    ///
    /// [`Unanswered`].
    fn bookmarks(&self, dataset: &str) -> Result<Vec<Marked>, Unanswered>;

    /// The filesystems right below `dataset`, by their whole names: none
    /// where it is not there.
    ///
    /// # Errors
    ///
    /// [`Unanswered`].
    fn children(&self, dataset: &str) -> Result<Vec<String>, Unanswered>;

    /// Whether `dataset` is sealed as a machine's raw stream leaves it
    /// ([`atomos_zfs::dataset::Dataset::sealed`]): what a hub sends back of
    /// alone.
    ///
    /// # Errors
    ///
    /// [`Unanswered`].
    fn sealed(&self, dataset: &str) -> Result<bool, Unanswered>;

    /// `sent`, held for as long as it is sent and let go however the send
    /// ends, written raw into `to` -- nothing of it before the snapshot is
    /// held, so that `to` can write what begins an answer at its first
    /// byte ([`atomos_backup_endpoint_interface::frame::Giving`]).
    ///
    /// # Errors
    ///
    /// [`Unsent`]: nothing written, ZFS refusing the hold; the send cut
    /// short once it began by `to`, which stopped taking it; or ZFS failing
    /// once it began.
    fn send(&self, sent: &Sent, to: &mut (dyn Write + Send)) -> Result<(), Unsent>;
}

/// A store borrowed is the store: what a caller that keeps it asks
/// through.
impl<T: Store + ?Sized> Store for &T {
    fn snapshots(&self, dataset: &str) -> Result<Vec<Taken>, Unanswered> {
        (**self).snapshots(dataset)
    }

    fn bookmarks(&self, dataset: &str) -> Result<Vec<Marked>, Unanswered> {
        (**self).bookmarks(dataset)
    }

    fn children(&self, dataset: &str) -> Result<Vec<String>, Unanswered> {
        (**self).children(dataset)
    }

    fn sealed(&self, dataset: &str) -> Result<bool, Unanswered> {
        (**self).sealed(dataset)
    }

    fn send(&self, sent: &Sent, to: &mut (dyn Write + Send)) -> Result<(), Unsent> {
        (**self).send(sent, to)
    }
}

/// Why a send is not whole.
#[derive(Debug, thiserror::Error)]
pub enum Unsent {
    /// Nothing was written: ZFS did not hold the snapshot, or the pipe its
    /// stream is read through could not be made -- a fault of the
    /// machine's own, which the client is told of.
    #[error(transparent)]
    Unbegun(#[from] Unanswered),
    /// It began, and the client stopped taking it before it was whole: the
    /// client's loss, in these words, and no fault of the machine's.
    #[error("{0}")]
    Cut(String),
    /// It began, and ZFS failed before it was whole -- an I/O error or a
    /// checksum of the pool's, never a reader gone: a fault of the
    /// machine's own, in these words, which fails its run.
    #[error("{0}")]
    Failed(String),
}

/// How a send that began ended: from ZFS's send -- its words where it
/// failed, and whether it met the reading end closed (`EPIPE`) -- and from
/// the copy to the client. ZFS failing of its own accord is the machine's
/// fault whatever the client did; a copy that stopped is the client's
/// loss, the send having met the pipe the copy closed.
///
/// # Errors
///
/// [`Unsent::Failed`] and [`Unsent::Cut`], as above.
pub fn ended(
    sent: Result<(), (String, bool)>,
    copied: Result<(), Unanswered>,
) -> Result<(), Unsent> {
    match (sent, copied) {
        (Ok(()), Ok(())) => Ok(()),
        (Err((why, false)), _) => Err(Unsent::Failed(why)),
        (_, Err(copy)) => Err(Unsent::Cut(copy.0)),
        (Err((why, true)), Ok(())) => Err(Unsent::Cut(why)),
    }
}

/// Whether a send that failed met the reading end the copy closed: the
/// kernel's `EPIPE` (`broken`), or its `EINTR` (`interrupted`) where the
/// copy stopped -- the `SIGPIPE` the closed pipe raises interrupts the
/// send before its write fails (the pooled machine, 2027-01-01: a client
/// gone at the first byte of a whole stream). An interruption with the
/// copy still taking is ZFS's own.
#[must_use]
pub fn met_the_closed_pipe(broken: bool, interrupted: bool, copy_stopped: bool) -> bool {
    broken || (interrupted && copy_stopped)
}

/// ZFS, through `atomos-zfs`.
pub(crate) struct Zfs(pub(crate) atomos_zfs::Zfs);

impl Store for Zfs {
    fn snapshots(&self, dataset: &str) -> Result<Vec<Taken>, Unanswered> {
        let dataset = Dataset::new(dataset)?;
        Ok(self
            .0
            .snapshots(&dataset)?
            .into_iter()
            .map(|listed| Taken {
                dataset: dataset.as_str().to_owned(),
                short: listed.snapshot.short().to_owned(),
                guid: listed.guid,
                createtxg: listed.createtxg,
                referenced: listed.referenced,
                signed: listed
                    .properties
                    .into_iter()
                    .find_map(|(name, value)| (name == SIGNED).then_some(value)),
            })
            .collect())
    }

    fn bookmarks(&self, dataset: &str) -> Result<Vec<Marked>, Unanswered> {
        let dataset = Dataset::new(dataset)?;
        Ok(self
            .0
            .bookmarks(&dataset)?
            .into_iter()
            .map(|marked| Marked {
                short: marked.short,
                guid: marked.guid,
                createtxg: marked.createtxg,
            })
            .collect())
    }

    fn children(&self, dataset: &str) -> Result<Vec<String>, Unanswered> {
        if !self.0.exists(dataset)? {
            return Ok(Vec::new());
        }
        let dataset = Dataset::new(dataset)?;
        Ok(self
            .0
            .children(&dataset)?
            .into_iter()
            .map(|child| child.as_str().to_owned())
            .collect())
    }

    fn sealed(&self, dataset: &str) -> Result<bool, Unanswered> {
        Ok(self.0.dataset(dataset)?.sealed()?)
    }

    fn send(&self, sent: &Sent, to: &mut (dyn Write + Send)) -> Result<(), Unsent> {
        let snapshot = Snapshot::new(sent.snapshot()).map_err(Unanswered::from)?;
        let stream = match sent {
            Sent::Whole(_) => Stream::Whole(snapshot.clone()),
            Sent::From { from, .. } if from.contains('@') => Stream::FromSnapshot {
                from: Snapshot::new(from).map_err(Unanswered::from)?,
                to: snapshot.clone(),
            },
            Sent::From { from, .. } => Stream::Incremental {
                from: Bookmark::new(from).map_err(Unanswered::from)?,
                to: snapshot.clone(),
            },
        };
        // Held by a descriptor of /dev/zfs the kernel lets go of the moment
        // it is closed: when `_held` is dropped, or when the process ends,
        // however -- a client gone, a signal, a stop. Each instance is the
        // first process of a namespace of its own: its tag is the moment it
        // took the hold, as no two sends of a snapshot hold it under one.
        let tag = HoldTag::new(&format!("atomos-send-{}", held_at())).map_err(Unanswered::from)?;
        let _held = self
            .0
            .hold_while(&snapshot, &tag)
            .map_err(Unanswered::from)?;
        // A snapshot a send starts from is held as long: the thinning
        // destroys a snapshot no bookmark keeps the place of, and one gone
        // under the send would cut the stream after its first byte, where
        // the hold, failing before it, refuses the send.
        let _base_held = match &stream {
            Stream::FromSnapshot { from, .. } => {
                Some(self.0.hold_while(from, &tag).map_err(Unanswered::from)?)
            }
            Stream::Whole(_) | Stream::Incremental { .. } => None,
        };
        let (mut reader, writer) = std::io::pipe().map_err(Unanswered::from)?;
        std::thread::scope(|scope| {
            let copying = scope.spawn(move || {
                let copied = copy(&mut reader, to);
                // A copy that stopped -- the client gone -- closes the
                // reading end, so that the send meets a closed pipe and
                // ends.
                drop(reader);
                copied
            });
            let sent = {
                use std::os::fd::AsFd as _;
                self.0.send(&stream, writer.as_fd()).map_err(|error| {
                    (
                        atomos_error::said(&error),
                        error.is_broken_pipe(),
                        error.is_interrupted(),
                    )
                })
            };
            // The writing end closed, which ends the copy once it has
            // carried everything.
            drop(writer);
            let copied = copying.join().map_err(panicked)?;
            let sent = sent.map_err(|(why, broken, interrupted)| {
                (
                    why,
                    met_the_closed_pipe(broken, interrupted, copied.is_err()),
                )
            });
            ended(sent, copied)
        })
    }
}

/// A send whose copy to the client ended in a panic: a fault of the
/// machine's own.
pub(crate) fn panicked(_: Box<dyn std::any::Any + Send>) -> Unsent {
    Unsent::Failed("the copy's thread ended in a panic".to_owned())
}

/// The nanoseconds since 1970 now, by the machine's clock: what tells one
/// send's hold from another's.
pub(crate) fn held_at() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos())
}

/// Everything `from` holds copied into `to`.
pub(crate) fn copy(from: &mut dyn Read, to: &mut (dyn Write + Send)) -> Result<(), Unanswered> {
    std::io::copy(from, to)
        .and_then(|_| to.flush())
        .map_err(Unanswered::from)
}

#[cfg(test)]
mod tests;
