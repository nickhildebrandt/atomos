// SPDX-License-Identifier: Apache-2.0

//! A person's names index kept current: walked from their home, then
//! followed by the change feed, and walked again only where the feed says
//! it cannot be followed (decision 0205).
//!
//! One way, with no reconciliation of its own: at a session's start the
//! feed is asked for first, so that every change from then on waits in the
//! kernel's queue; the home is walked; and the changes that waited are
//! applied after it. A change is applied as what it is ([`crate::changes`]),
//! so one the walk already saw changes nothing; every name a change
//! touched is then settled by what the file system has there, in a
//! directory proven by its identity to be the one the index knows. A
//! directory made or moved is walked where it is met; events lost (the
//! queue full) are said ([`Followed::lost`]) and the whole home is walked
//! again by its follower, never leaving an index silently stale. A
//! directory whose cache tag was not yet written when it was walked is
//! asked again at each following, and closed once it is.
//!
//! The changes come from one of two places ([`Changes`]): the feed the
//! privileged service relays for a home dataset, or a group of the
//! person's own that marks each directory of any other home
//! ([`OwnGroup`], [`Home::with_own_marks`]); they are the same events.
//!
//! A walk of the whole home is made beside the index it replaces
//! ([`Index::walked_afresh`], then [`Index::replace`]), so that the index
//! held is searched while the walk goes on.
//!
//! **Held.** The index holds the home once it was walked whole, or read
//! from the file kept at the last session ([`Index::kept`]); before that it
//! holds nothing it could vouch for. A folder is held where the index holds
//! the home and the folder is a directory of it whose contents are held --
//! not one left out, or held closed ([`Index::find`]): there it is
//! searched, and elsewhere its searcher walks it. Beneath a folder held,
//! the directories held closed are named with what was found, for the
//! searcher to walk: the index has not reached into them.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use atomos_matching::Pattern;
use atomos_search_feed_interface::BATCH;
use atomos_search_feed_interface::client::Feed;
use atomos_syscall::fs::fanotify;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall_process::Errno;

use crate::changes::{After, Walk, applied_all, settled};
use crate::home::Home;
use crate::names::{Hit, Identity, Kind, Names, Node, ROOT, Within};
use crate::walk::{Tag, Walked, directory, present, tag, walk};

/// What following the feed did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Followed {
    /// The events read and applied.
    pub events: usize,
    /// The directories walked for them.
    pub walked: usize,
    /// Whether events were lost: the whole home is to be walked again,
    /// and nothing else was applied.
    pub lost: bool,
}

/// Where the changes of a home come from: batches of fanotify(7)'s
/// events, as the kernel writes them.
pub trait Changes: AsFd {
    /// Every batch that waits; none where none does. The descriptor is
    /// readable where one waits.
    ///
    /// # Errors
    ///
    /// [`atomos_search_feed_interface::Error`] where the changes cannot be read.
    fn waiting(&mut self) -> Result<Vec<Vec<u8>>, atomos_search_feed_interface::Error>;
}

impl Changes for Feed {
    fn waiting(&mut self) -> Result<Vec<Vec<u8>>, atomos_search_feed_interface::Error> {
        Self::waiting(self)
    }
}

/// A group of the person's own, made without privilege, whose marks the
/// home marks each directory with as it opens it
/// ([`Home::with_own_marks`]): the changes of a home that is no home
/// dataset, which the feed's service grants nothing.
#[derive(Debug, Clone)]
pub struct OwnGroup {
    group: Arc<OwnedFd>,
}

impl OwnGroup {
    /// A new group, reporting as the feed's service's does
    /// ([`atomos_search_feed_interface::REPORTS`]), read without waiting.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn new() -> Result<Self, Errno> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the index's own group, reporting as the feed's service does, which tells what inotify cannot (decision 0205, ci/owners.tsv)"
        )]
        let group =
            fanotify::init(fanotify::InitFlags::NONBLOCK | atomos_search_feed_interface::REPORTS)?;
        Ok(Self {
            group: Arc::new(group),
        })
    }

    /// The group, for the home to mark its directories with.
    #[must_use]
    pub fn group(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.group)
    }
}

impl AsFd for OwnGroup {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.group.as_fd()
    }
}

impl Changes for OwnGroup {
    /// Every read of the group until it has nothing more, each read a
    /// batch -- [`atomos_search_feed_interface::READS`] reads at most, as the feed's
    /// service answers, so that the index's lock is let go however fast
    /// the home changes: what waits beyond is read the next time, the
    /// group still readable.
    fn waiting(&mut self) -> Result<Vec<Vec<u8>>, atomos_search_feed_interface::Error> {
        batches(|buffer| retry_on_intr(|| atomos_syscall::io::read(&*self.group, buffer)))
    }
}

/// What `read` gives until it has nothing more (`EAGAIN` or nothing read),
/// each read a batch, [`atomos_search_feed_interface::READS`] reads at most.
fn batches(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
) -> Result<Vec<Vec<u8>>, atomos_search_feed_interface::Error> {
    let mut batches = Vec::new();
    let mut buffer = vec![0_u8; BATCH];
    while batches.len() < atomos_search_feed_interface::READS {
        let length = match read(&mut buffer) {
            Err(Errno::AGAIN) => 0,
            read => read.map_err(atomos_search_feed_interface::Error::Exchange)?,
        };
        if length == 0 {
            break;
        }
        batches.push(buffer[..length].to_vec());
    }
    Ok(batches)
}

atomos_error::error! {
    /// Why the feed could not be followed.
    #[derive(Debug)]
    pub enum Error {
        /// The feed could not be read.
        #[error("the change feed could not be read")]
        Feed(#[source] atomos_search_feed_interface::Error),
        /// What was read is no events as the kernel writes them.
        #[error("the change feed passed on what is no events")]
        Malformed(#[source] atomos_syscall::malformed::Malformed),
    }
}

/// A person's names index, and the home it is of.
#[derive(Debug)]
pub struct Index {
    home: Home,
    names: Names,
    threads: usize,
    /// Directories holding a cache tag without its signature.
    unsigned: Vec<Node>,
    /// Whether the home was walked whole, or read from the file kept.
    held: bool,
}

/// What a search beneath a folder found ([`Index::find`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The index holds the folder: the names beneath it that match, best
    /// first, and the directories beneath it held closed, which no search
    /// of the index reaches into, by their paths beneath the home.
    Held {
        /// The names that match.
        hits: Vec<Hit>,
        /// The directories held closed.
        closed: Vec<Vec<u8>>,
    },
    /// The index does not hold the folder whole.
    Unheld,
}

impl Index {
    /// The index `names` of `home` and the datasets beneath it, walked
    /// with `threads` threads where it is walked: the home not held until
    /// it is walked whole.
    #[must_use]
    pub fn new(home: Home, names: Names, threads: usize) -> Self {
        Self {
            home,
            names,
            threads: threads.max(1),
            unsigned: Vec::new(),
            held: false,
        }
    }

    /// The index `names` of `home`, read from the file kept at the last
    /// session: the home held as it was then, until it is walked again with
    /// `threads` threads.
    #[must_use]
    pub fn kept(home: Home, names: Names, threads: usize) -> Self {
        Self {
            held: true,
            ..Self::new(home, names, threads)
        }
    }

    /// The names held now.
    #[must_use]
    pub fn names(&self) -> &Names {
        &self.names
    }

    /// The home the index is of.
    #[must_use]
    pub const fn home(&self) -> &Home {
        &self.home
    }

    /// The whole home walked again into a new index, which then replaces
    /// the one held.
    pub fn rescan(&mut self) -> Walked {
        let (fresh, walked) = self.walked_afresh();
        self.replace(fresh, walked.clone());
        walked
    }

    /// The whole home walked into a new index beside the one held, which
    /// is searched meanwhile; the directories refused a mark before
    /// counted afresh.
    #[must_use]
    pub fn walked_afresh(&self) -> (Names, Walked) {
        self.home.unmarked_forgotten();
        let mut fresh = Names::new();
        let walked = walk(&self.home, &mut fresh, ROOT, None, self.threads);
        (fresh, walked)
    }

    /// `names`, which `walked` made of the whole home, held in place of
    /// the index's names.
    pub fn replace(&mut self, names: Names, walked: Walked) {
        self.names = names;
        self.unsigned = walked.unsigned;
        self.held = true;
    }

    /// Every event that waits on `changes` applied, the names they touched
    /// settled, the directories they made or moved walked, and the
    /// unsigned cache tags asked again -- or, where events were lost,
    /// nothing applied and that said ([`Followed::lost`]): the whole home
    /// is then to be walked again.
    ///
    /// # Errors
    ///
    /// [`Error`] where the changes cannot be read or are no events; the
    /// index is then as the events before made it.
    pub fn follow(&mut self, changes: &mut impl Changes) -> Result<Followed, Error> {
        let mut followed = Followed::default();
        let mut events = Vec::new();
        for batch in changes.waiting().map_err(Error::Feed)? {
            events.extend(fanotify::read(&batch).map_err(Error::Malformed)?);
        }
        followed.events = events.len();
        let After {
            mut walks,
            mut touched,
            rescan,
        } = applied_all(&mut self.names, &events);
        // Lost events make every other one moot: the home is to be walked
        // whole, which replaces what was applied.
        if rescan {
            followed.lost = true;
            return Ok(followed);
        }
        touched.sort_unstable();
        touched.dedup();
        for (parent, name) in touched {
            walks.extend(self.settled(parent, &name));
        }
        // Each directory walked once, with the latest identity it is to have.
        let mut latest: BTreeMap<Node, Option<Identity>> = BTreeMap::new();
        for (node, expected) in walks {
            let kept = latest.entry(node).or_default();
            if expected.is_some() {
                *kept = expected;
            }
        }
        for (node, expected) in latest {
            // A directory closed by its cache tag is opened to be walked;
            // the walk closes it again where the tag is there. One closed
            // as a name left out stays closed, and is not walked.
            if self.names.kind(node) == Some(Kind::Closed) && !self.names.is_left_out(node) {
                self.names.set_kind(node, Kind::Directory);
            }
            let walked = walk(
                &self.home,
                &mut self.names,
                node,
                expected.as_ref(),
                self.threads,
            );
            self.unsigned.extend(walked.unsigned);
            followed.walked += 1;
        }
        self.sign();
        Ok(followed)
    }

    /// The name `name` of the directory `parent` settled as the file
    /// system has it now; the walks that asks for. A directory whose path
    /// leads elsewhere now -- moved by a change still to come -- is walked
    /// expected to be itself, which keeps it as it is until that change.
    fn settled(&mut self, parent: Node, name: &[u8]) -> Vec<Walk> {
        if self.names.kind(parent) != Some(Kind::Directory) {
            return Vec::new();
        }
        let known = self.names.handle_of(parent).cloned();
        match directory(&self.home, &self.names.path(parent)) {
            Some((opened, handle)) if known.as_ref() == Some(&handle) => {
                settled(&mut self.names, parent, name, present(&opened, name)).walks
            }
            _ => vec![(parent, known)],
        }
    }

    /// The directories whose cache tag was not signed asked again: closed
    /// where it is now, forgotten where it or the directory is gone.
    fn sign(&mut self) {
        for node in std::mem::take(&mut self.unsigned) {
            let current = (self.names.kind(node) == Some(Kind::Directory))
                .then(|| directory(&self.home, &self.names.path(node)))
                .flatten()
                .filter(|(_, handle)| self.names.handle_of(node) == Some(handle));
            let Some((opened, _)) = current else {
                continue;
            };
            match tag(&opened) {
                Tag::Signed => self.names.set_kind(node, Kind::Closed),
                Tag::Unsigned => self.unsigned.push(node),
                Tag::None => {}
            }
        }
    }

    /// The names whose foldings contain every word of `typed`, best first,
    /// at most `limit` of them; none for a text without a word.
    #[must_use]
    pub fn search(&self, typed: &str, limit: usize) -> Vec<Hit> {
        self.search_until(typed, limit, &|| false)
            .unwrap_or_default()
    }

    /// [`Index::search`], given up as soon as `stale` says so: none then
    /// ([`Names::search_until`]).
    #[must_use]
    pub fn search_until(
        &self,
        typed: &str,
        limit: usize,
        stale: &(dyn Fn() -> bool + Sync),
    ) -> Option<Vec<Hit>> {
        match Pattern::new(typed) {
            Some(pattern) => self.names.search_until(&pattern, limit, stale),
            None => Some(Vec::new()),
        }
    }

    /// The names beneath the folder at `folder` -- its path beneath the
    /// home, empty for the home -- whose foldings contain every word of
    /// `typed`, best first, at most `limit` of them, the hidden among them
    /// where `hidden` says so, with the directories held closed beneath it
    /// that `hidden` wants: where the index holds the folder, and no names
    /// for a text without a word. Given up as soon as `stale` says so: none
    /// then.
    #[must_use]
    pub fn find(
        &self,
        folder: &[u8],
        typed: &str,
        hidden: bool,
        limit: usize,
        stale: &(dyn Fn() -> bool + Sync),
    ) -> Option<Finding> {
        let directory = self
            .names
            .at_path(folder)
            .filter(|&node| self.held && self.names.kind(node) == Some(Kind::Directory));
        let Some(directory) = directory else {
            return Some(Finding::Unheld);
        };
        let within = Within::Beneath { directory, hidden };
        let hits = match Pattern::new(typed) {
            Some(pattern) => self.names.search_within(&pattern, within, limit, stale)?,
            None => Vec::new(),
        };
        let closed = self.names.closed_within(within);
        Some(Finding::Held { hits, closed })
    }
}

#[cfg(test)]
mod tests {
    //! The bound of one reading of a group of the person's own.

    use atomos_syscall_process::Errno;

    use super::batches;

    /// Requirement: one reading of the person's own group ends however
    /// fast the home changes, so that the index's lock, held meanwhile, is
    /// let go -- after as many reads as the feed's service answers with
    /// (decision 0205 point 6). Technique: boundary values -- a group that
    /// never runs dry, one dry after one read fewer than the bound, and
    /// one whose read fails. Oracle: the feed's own bound,
    /// `atomos_search_feed_interface::READS`.
    #[test]
    fn a_reading_of_a_group_that_never_runs_dry_ends_at_the_feed_s_bound() {
        let mut reads = 0_usize;
        let read = batches(|buffer| {
            reads += 1;
            assert!(
                reads <= atomos_search_feed_interface::READS,
                "read past the bound"
            );
            buffer[0] = 7;
            Ok(1)
        })
        .expect("every read gave a byte");
        assert_eq!(read.len(), atomos_search_feed_interface::READS);
        assert!(read.iter().all(|batch| batch == &[7]));

        let mut left = atomos_search_feed_interface::READS - 1;
        let read = batches(|buffer| {
            if left == 0 {
                return Err(Errno::AGAIN);
            }
            left -= 1;
            buffer[..2].copy_from_slice(&[1, 2]);
            Ok(2)
        })
        .expect("dry, then nothing more");
        assert_eq!(read.len(), atomos_search_feed_interface::READS - 1);

        assert_eq!(batches(|_| Ok(0)).expect("nothing"), Vec::<Vec<u8>>::new());
        assert!(matches!(
            batches(|_| Err(Errno::IO)),
            Err(atomos_search_feed_interface::Error::Exchange(Errno::IO))
        ));
    }
}
