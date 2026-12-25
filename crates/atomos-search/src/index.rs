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
//! queue full) walk the whole home again, never leaving an index silently
//! stale. A directory whose cache tag was not yet written when it was
//! walked is asked again at each following, and closed once it is.

use std::collections::BTreeMap;

use atomos_matching::Pattern;
use atomos_search_feed_interface::client::Feed;
use atomos_syscall::fs::fanotify;

use crate::changes::{Walk, applied, settled};
use crate::home::Home;
use crate::names::{Hit, Identity, Kind, Names, Node, ROOT};
use crate::walk::{Tag, Walked, directory, present, tag, walk};

/// What following the feed did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Followed {
    /// The events read and applied.
    pub events: usize,
    /// The directories walked for them.
    pub walked: usize,
    /// Whether events were lost, and the whole home walked again.
    pub rescanned: bool,
}

/// Why the feed could not be followed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The feed could not be read.
    #[error("the change feed could not be read")]
    Feed(#[source] atomos_search_feed_interface::Error),
    /// What was read is no events as the kernel writes them.
    #[error("the change feed passed on what is no events")]
    Malformed(#[source] fanotify::Malformed),
}

/// A person's names index, and the home it is of.
#[derive(Debug)]
pub struct Index {
    home: Home,
    names: Names,
    threads: usize,
    /// Directories holding a cache tag without its signature.
    unsigned: Vec<Node>,
}

impl Index {
    /// The index `names` of `home` and the datasets beneath it, walked
    /// with `threads` threads where it is walked.
    #[must_use]
    pub fn new(home: Home, names: Names, threads: usize) -> Self {
        Self {
            home,
            names,
            threads: threads.max(1),
            unsigned: Vec::new(),
        }
    }

    /// The names held now.
    #[must_use]
    pub fn names(&self) -> &Names {
        &self.names
    }

    /// The whole home walked again into a new index, which then replaces
    /// the one held.
    pub fn rescan(&mut self) -> Walked {
        let mut fresh = Names::new();
        let walked = walk(&self.home, &mut fresh, ROOT, None, self.threads);
        self.names = fresh;
        self.unsigned.clone_from(&walked.unsigned);
        walked
    }

    /// Every event that waits on `feed` applied, the names they touched
    /// settled, the directories they made or moved walked -- the whole home
    /// where events were lost -- and the unsigned cache tags asked again.
    ///
    /// # Errors
    ///
    /// [`Error`] where the feed cannot be read or passes on what is no
    /// events; the index is then as the events before made it.
    pub fn follow(&mut self, feed: &mut Feed) -> Result<Followed, Error> {
        let mut followed = Followed::default();
        let mut walks = Vec::new();
        let mut touched = Vec::new();
        let mut rescan = false;
        for batch in feed.waiting().map_err(Error::Feed)? {
            let events = fanotify::read(&batch).map_err(Error::Malformed)?;
            followed.events += events.len();
            for event in &events {
                let after = applied(&mut self.names, event);
                rescan |= after.rescan;
                walks.extend(after.walks);
                touched.extend(after.touched);
            }
        }
        if rescan {
            self.rescan();
            followed.rescanned = true;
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
            // the walk closes it again where the tag is there.
            if self.names.kind(node) == Some(Kind::Closed) {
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
        Pattern::new(typed).map_or_else(Vec::new, |pattern| self.names.search(&pattern, limit))
    }
}
