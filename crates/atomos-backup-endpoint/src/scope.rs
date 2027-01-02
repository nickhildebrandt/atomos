// SPDX-License-Identifier: Apache-2.0

//! What a key the endpoint admits reaches ([`Reach`]), and what it answers
//! each request with there: the list ([`listed`]), or the snapshot a send
//! asks for, from the bookmark or snapshot it goes on from ([`sent`]) -- or why it
//! sends nothing. Datasets are named as the machine names them,
//! `<pool>/<dataset>`, in either scope.

use atomos_backup_endpoint_interface::{Dataset, Guid, List, Listed, Signature};
use atomos_backup_moment::{Moment, SNAPSHOT_PREFIX};

use crate::store::{Sent, Store, Taken, Unanswered};

/// What a key the endpoint admits reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach<'a> {
    /// `own`: the machine's own datasets, each a snapshot of its own a
    /// level below it, and its bookmarks.
    Own(&'a [Dataset]),
    /// `returned`: what a hub received of one machine, below `below` --
    /// `<holding>/atomos-backups/<machine>` -- each of its datasets at
    /// `<pool>/<dataset>` there, in its generations below it, snapshots
    /// alone, and of a generation sealed as the machine's raw stream left it
    /// alone ([`Store::sealed`]).
    Returned {
        /// Where what the hub received of the machine is.
        below: String,
    },
}

/// What an admitted key asks that the endpoint answers: the list, or a
/// dataset's snapshot sent -- a request of the grammar's, in a scope this
/// endpoint serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked<'a> {
    /// `list`.
    List,
    /// `send <pool>/<dataset> <snapshot> [<guid>]`.
    Send(&'a Dataset, &'a Moment, Option<Guid>),
}

/// Why a send sends nothing: the words the client is refused in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// A dataset the key does not reach.
    #[error("{0} is no dataset of the scope")]
    Unreached(Dataset),
    /// A moment of which no snapshot is held.
    #[error("no backup of {dataset} is {name}")]
    Unbacked {
        /// The dataset asked.
        dataset: Dataset,
        /// The snapshot's name asked.
        name: String,
    },
    /// A GUID neither a bookmark nor a snapshot of the backup's of the
    /// dataset taken before the snapshot asked has.
    #[error("no bookmark or snapshot of {dataset} is {from}: send it whole")]
    Unmarked {
        /// The dataset asked.
        dataset: Dataset,
        /// The GUID asked to go on from.
        from: Guid,
    },
    /// A send from a GUID, of what a hub keeps.
    #[error("a backup is sent back whole")]
    Whole,
}

impl Refused {
    /// What kind of request it refuses, in words that name no dataset and
    /// no snapshot: what an entry's text says of it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unreached(_) => "a dataset outside its scope",
            Self::Unbacked { .. } => "a snapshot it does not hold",
            Self::Unmarked { .. } => "an increment from a base it does not hold",
            Self::Whole => "an increment of what is sent back whole",
        }
    }
}

/// What `taken` lists as, of `dataset`: a snapshot of the backup's, its
/// moment, GUID and signature -- `-` where it keeps none, or one the
/// grammar does not take, which the list cannot carry and the check of a
/// restore holds to the machine's key besides -- and nothing for a snapshot
/// of another name.
fn snapshot_of(dataset: &Dataset, taken: &Taken) -> Option<Listed> {
    Some(Listed::Snapshot {
        dataset: dataset.clone(),
        moment: Moment::of_snapshot(&taken.short)?,
        guid: Guid::new(taken.guid)?,
        size: taken.referenced,
        signature: taken
            .signed
            .as_deref()
            .and_then(|signed| signed.parse::<Signature>().ok()),
    })
}

/// The datasets `reach` reaches, each as the machine names it and where it
/// is on this one.
fn datasets(reach: &Reach<'_>, store: &dyn Store) -> Result<Vec<(Dataset, String)>, Unanswered> {
    match reach {
        Reach::Own(datasets) => Ok(datasets
            .iter()
            .map(|dataset| (dataset.clone(), dataset.to_string()))
            .collect()),
        Reach::Returned { below } => {
            let mut found = Vec::new();
            for pool in store.children(below)? {
                for here in store.children(&pool)? {
                    // Named below the machine's part as the machine names
                    // it: anything else there is none of the backup's.
                    let named = here
                        .strip_prefix(below.as_str())
                        .and_then(|named| named.strip_prefix('/'));
                    if let Some(dataset) = named.and_then(|named| named.parse::<Dataset>().ok()) {
                        found.push((dataset, here));
                    }
                }
            }
            Ok(found)
        }
    }
}

/// Every snapshot of the backup's a hub holds of `here`, in each of its
/// generations below it that is sealed -- encrypted under the machine's
/// own raw key, holding nothing an account of the hub's set on it: a
/// generation that is not was never the machine's, and is neither listed
/// nor sent back -- by the transaction group each was received in, oldest
/// first.
fn received(here: &str, store: &dyn Store) -> Result<Vec<Taken>, Unanswered> {
    let mut taken = Vec::new();
    for generation in store.children(here)? {
        if store.sealed(&generation)? {
            taken.extend(store.snapshots(&generation)?);
        }
    }
    taken.sort_by_key(|one| one.createtxg);
    Ok(taken
        .into_iter()
        .filter(|one| one.short.starts_with(SNAPSHOT_PREFIX))
        .collect())
}

/// The list `reach` answers `list` with: of each dataset, each snapshot of
/// the backup's with its GUID and its signature, oldest first; and on a
/// machine, then, each bookmark of the backup's with its GUID, oldest
/// first.
///
/// # Errors
///
/// [`Unanswered`] where ZFS did not answer.
pub fn listed(reach: &Reach<'_>, store: &dyn Store) -> Result<List, Unanswered> {
    let mut entries = Vec::new();
    for (dataset, here) in datasets(reach, store)? {
        match reach {
            Reach::Own(_) => {
                entries.extend(
                    store
                        .snapshots(&here)?
                        .iter()
                        .filter_map(|taken| snapshot_of(&dataset, taken)),
                );
                let mut marks = store.bookmarks(&here)?;
                marks.sort_by_key(|marked| marked.createtxg);
                entries.extend(marks.iter().filter_map(|marked| {
                    Some(Listed::Bookmark {
                        dataset: dataset.clone(),
                        moment: Moment::of_snapshot(&marked.short)?,
                        guid: Guid::new(marked.guid)?,
                    })
                }));
            }
            Reach::Returned { .. } => entries.extend(
                received(&here, store)?
                    .iter()
                    .filter_map(|taken| snapshot_of(&dataset, taken)),
            ),
        }
    }
    Ok(List { entries })
}

/// What `reach` sends for `send <dataset> <moment> [<from>]`: on a machine
/// its own snapshot of that moment, from its bookmark of the GUID `from`
/// where one is given, else from its snapshot of the backup's of it -- a
/// base taken before that moment; on a hub the copy of that moment it
/// received last -- whole, as a backup is sent back. `Err` with why ([`Refused`]) where it
/// sends nothing.
///
/// # Errors
///
/// [`Unanswered`] where ZFS did not answer.
pub fn sent(
    reach: &Reach<'_>,
    store: &dyn Store,
    (dataset, moment, from): (&Dataset, &Moment, Option<Guid>),
) -> Result<Result<Sent, Refused>, Unanswered> {
    let Some((_, here)) = datasets(reach, store)?
        .into_iter()
        .find(|(known, _)| known == dataset)
    else {
        return Ok(Err(Refused::Unreached(dataset.clone())));
    };
    let name = moment.snapshot();
    let unbacked = || Refused::Unbacked {
        dataset: dataset.clone(),
        name: name.clone(),
    };
    match reach {
        Reach::Own(_) => {
            let taken = store.snapshots(&here)?;
            let Some(asked) = taken.iter().find(|taken| taken.short == name) else {
                return Ok(Err(unbacked()));
            };
            let to = format!("{here}@{name}");
            let Some(from) = from else {
                return Ok(Ok(Sent::Whole(to)));
            };
            // A base of the backup's, taken before the snapshot asked, of
            // the GUID asked. The bookmark first: there as long as a hub
            // keeps a backup, where the snapshot is thinned after two weeks.
            // Then a snapshot: a machine restored holds the snapshots it
            // received, and the snapshots' program bookmarks only those it
            // takes itself.
            let before = |guid: u64, short: &str, createtxg: u64| {
                guid == from.number()
                    && short.starts_with(SNAPSHOT_PREFIX)
                    && createtxg < asked.createtxg
            };
            let marked = store
                .bookmarks(&here)?
                .into_iter()
                .find(|marked| before(marked.guid, &marked.short, marked.createtxg))
                .map(|marked| format!("{here}#{}", marked.short));
            let base = marked.or_else(|| {
                taken
                    .iter()
                    .find(|taken| before(taken.guid, &taken.short, taken.createtxg))
                    .map(|taken| format!("{here}@{}", taken.short))
            });
            Ok(base
                .map(|from| Sent::From { from, to })
                .ok_or_else(|| Refused::Unmarked {
                    dataset: dataset.clone(),
                    from,
                }))
        }
        Reach::Returned { .. } => {
            if from.is_some() {
                return Ok(Err(Refused::Whole));
            }
            // The newest copy of the name: a name the hub holds in two
            // generations is the one received last (backupmoments, M10.58).
            Ok(received(&here, store)?
                .iter()
                .rev()
                .find(|taken| taken.short == name)
                .map(|taken| Sent::Whole(format!("{}@{}", taken.dataset, taken.short)))
                .ok_or_else(unbacked))
        }
    }
}
