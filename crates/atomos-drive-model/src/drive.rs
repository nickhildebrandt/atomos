// SPDX-License-Identifier: Apache-2.0

//! The drive as the server holds it: every space with its state and its
//! tree, and every person's standing in Identity -- active, deactivated or
//! deleted (D-20261229-2343-4) -- with what each standing does to the
//! spaces she is a member of.
//!
//! - **Deactivated** (away and coming back) changes nothing in a space: no
//!   new generation, nothing erased, her entries and her membership as they
//!   were; reactivated, she reads on. That her devices are refused
//!   meanwhile is the server's door (40-driveaccess), not the fold's.
//! - **Deleted** excludes her at once from every shared and project space
//!   she is a member of (D-20261229-2306-2: the automatic exclusion of a
//!   verified leaver): the space takes no entry but a rotation that
//!   excludes her or another person it owes the exclusion of -- a new
//!   generation, appended by the first member device online, any member's
//!   but hers ([`crate::tree`]), with the parts it announces -- so that
//!   nothing is sealed under a key she held; a rotation may exclude fewer
//!   than all it owes, so that each fits a ledger's entry. From her deletion
//!   on, no space takes an entry of hers or one that gives her a role; her
//!   earlier entries stay valid by their position (records others depend
//!   on, D-20261229-2343-4) and name her by her account's number. The
//!   rotation that excludes her names Identity's statement of her deletion,
//!   which Identity is told with her deletion ([`Drive::delete`]), and the
//!   server takes no exclusion of hers without it: so the deletion is in
//!   the log, and a device folding it asks Identity, not the server
//!   ([`Statements`]), counts what the server counted, and refuses her
//!   later entries by the log alone.
//! - **Her personal space, and a space whose members are all deleted** --
//!   a member merely deactivated keeps it alive (D-20261229-2343-6) -- enter
//!   [`State::Erasing`] from the deletion that left nobody, and take no
//!   entry: nobody is left who may sign one. Its end is the server's, not an
//!   entry: when the one deletion clock says that deletion's period is over,
//!   the server destroys its wraps and deletes its objects as an act of the
//!   erasure register (41-driveleave); the model takes that act as given
//!   ([`Drive::erased`]) and reads no clock. Erased, the space has no
//!   generation, no wrap and no node, and nothing opens it again
//!   (D-20261229-2343-7). The administrators are told from the event the
//!   deletion gives ([`Event::SpaceErasing`], 41-driveprojectkey).
//!
//! No path of the model wraps a space to anything but its members: a member
//! is a person's account and nothing else (40-drivecrypt wraps to her
//! devices), so no space ever gains a project's or a recovery key.

use std::collections::{BTreeMap, BTreeSet};

use crate::entry::{Body, Entry, Role};
use crate::identifier::{Account, Space, Version};
use crate::sealed::Testimony;
use crate::tree::{self, Class, Identity, Tree};

/// A moment, in seconds since 1970-01-01 UTC, as Identity's statement of a
/// deletion names it: the model reads no clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment(pub u64);

/// A person's standing in Identity, as its verified statements say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    /// Signs in and works.
    Active,
    /// Away and coming back: nothing of hers changes.
    Deactivated,
    /// Deleted, at the moment Identity says.
    Deleted {
        /// When.
        since: Moment,
    },
}

/// A space's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// It takes entries.
    Live,
    /// Nobody is left in it: it takes no entry, and waits for its erasure.
    Erasing {
        /// The deletion that left nobody.
        since: Moment,
    },
    /// Erased: no generation, no wrap, no node.
    Erased,
}

/// What a person's deletion does to a space, for whoever acts on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    /// The space is erasing: the administrators are told, and the erasure
    /// register keeps its end.
    SpaceErasing {
        /// The space.
        space: Space,
        /// The deletion that left nobody.
        since: Moment,
    },
    /// The person is to be excluded from the space by a rotation, which the
    /// first member device online appends.
    ExclusionOwed {
        /// The space.
        space: Space,
        /// The person.
        account: Account,
    },
}

atomos_error::error! {
    /// Why the drive refuses an act.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// No space of that name was opened.
        #[error("space {space} is not in the drive")]
        Unknown {
            /// The space.
            space: Space,
        },
        /// The space was opened before: a space's name is never given again.
        #[error("space {space} was opened before")]
        Opened {
            /// The space.
            space: Space,
        },
        /// A shared or project space opened with nobody in it.
        #[error("space {space} is opened with no member")]
        Unfounded {
            /// The space.
            space: Space,
        },
        /// The person is deleted: no standing changes, and she founds nothing.
        #[error("account {account} is deleted")]
        Gone {
            /// The person.
            account: Account,
        },
        /// The space is erasing, or erased: it takes no entry.
        #[error("space {space} takes no entry: nobody is left in it")]
        Closed {
            /// The space.
            space: Space,
        },
        /// The space is not erasing: only an erasing space is erased.
        #[error("space {space} is not erasing")]
        Live {
            /// The space.
            space: Space,
        },
        /// The space owes the exclusion of deleted persons, and takes nothing
        /// but a rotation that excludes one of them at least, and its parts.
        #[error("the space owes the exclusion of {} deleted persons first", accounts.len())]
        Owed {
            /// The persons.
            accounts: Vec<Account>,
        },
        /// The mount's target is no live shared or project space its author is
        /// a member of.
        #[error("space {target} is no live shared or project space the entry's author is a member of")]
        Target {
            /// The space the mount shows.
            target: Space,
        },
        /// A rotation excludes a deleted person without the name of Identity's
        /// statement of her deletion, by which the log records her departure.
        #[error("the rotation excludes deleted account {account} without Identity's statement")]
        Bare {
            /// The person.
            account: Account,
        },
        /// The space's fold refuses the entry.
        #[error("the space's tree refuses the entry")]
        Fold(#[source] tree::Refused),
    }
}

/// A space as the drive keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    state: State,
    tree: Option<Tree>,
    owed: BTreeSet<Account>,
}

/// The drive.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Drive {
    standings: BTreeMap<Account, Standing>,
    deleted: BTreeMap<Account, Testimony>,
    spaces: BTreeMap<Space, Kept>,
}

/// Identity's statements of deletion as the drive was told them: the
/// [`Identity`] the server folds by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statements<'a>(&'a BTreeMap<Account, Testimony>);

impl Identity for Statements<'_> {
    fn deleted(&self, account: Account, testimony: &Testimony) -> bool {
        self.0.get(&account) == Some(testimony)
    }
}

impl Drive {
    /// The drive with no space, every person active.
    #[must_use]
    pub fn new() -> Drive {
        Drive::default()
    }

    /// `space` opened, of `class`, with its first members -- `founders`,
    /// or for a personal space its person alone ([`Tree::new`]).
    ///
    /// # Errors
    ///
    /// [`Refused::Opened`] for a space opened before, erased or not,
    /// [`Refused::Unfounded`] for a shared or project space with no first
    /// member, and [`Refused::Gone`] for a deleted person among them.
    pub fn open(
        &mut self,
        space: Space,
        class: Class,
        founders: BTreeMap<Account, Role>,
    ) -> Result<(), Refused> {
        if self.spaces.contains_key(&space) {
            return Err(Refused::Opened { space });
        }
        let tree = Tree::new(space, class, founders);
        if tree.members().is_empty() {
            return Err(Refused::Unfounded { space });
        }
        if let Some(account) = tree
            .members()
            .keys()
            .find(|account| self.deleted.contains_key(account))
        {
            return Err(Refused::Gone { account: *account });
        }
        self.spaces.insert(
            space,
            Kept {
                state: State::Live,
                tree: Some(tree),
                owed: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// The server's append of `entry` to its space's log.
    ///
    /// # Errors
    ///
    /// [`Refused::Target`] for a mount of a space that is no live shared or
    /// project space of its author's, [`Refused::Unknown`] and
    /// [`Refused::Closed`] for a space unknown or nobody is left in,
    /// [`Refused::Gone`] for an entry of a deleted person's, or one that
    /// gives her a role, [`Refused::Owed`] for anything but a rotation that excludes a deleted
    /// person the space owes and its parts, [`Refused::Bare`] for a
    /// rotation that excludes a deleted person without Identity's statement,
    /// and [`Refused::Fold`] for what the space's tree refuses.
    pub fn append(&mut self, entry: &Entry) -> Result<Version, Refused> {
        if let Body::Mount { target, .. } = entry.body {
            let shown = self.spaces.get(&target).and_then(|kept| kept.tree.as_ref());
            let member = shown.is_some_and(|tree| {
                !matches!(tree.class(), Class::Personal(_))
                    && tree.members().contains_key(&entry.account)
            });
            let live = self
                .spaces
                .get(&target)
                .is_some_and(|kept| kept.state == State::Live);
            if !(member && live) {
                return Err(Refused::Target { target });
            }
        }
        let space = entry.space;
        let kept = self
            .spaces
            .get_mut(&space)
            .ok_or(Refused::Unknown { space })?;
        let Some(tree) = kept.tree.as_mut().filter(|_| kept.state == State::Live) else {
            return Err(Refused::Closed { space });
        };
        let given = match entry.body {
            Body::Member { account, .. } => Some(account),
            _ => None,
        };
        if let Some(account) = [Some(entry.account), given]
            .into_iter()
            .flatten()
            .find(|account| self.deleted.contains_key(account))
        {
            return Err(Refused::Gone { account });
        }
        let excluding = match &entry.body {
            Body::Rotate { excluded, .. } => {
                kept.owed.is_empty() || excluded.keys().any(|account| kept.owed.contains(account))
            }
            Body::Redigest { .. } => true,
            _ => kept.owed.is_empty(),
        };
        if !excluding {
            return Err(Refused::Owed {
                accounts: kept.owed.iter().copied().collect(),
            });
        }
        if let Body::Rotate { excluded, .. } = &entry.body
            && let Some(account) = excluded.iter().find_map(|(account, testimony)| {
                (testimony.is_none() && self.deleted.contains_key(account)).then_some(*account)
            })
        {
            return Err(Refused::Bare { account });
        }
        let version = tree
            .append(entry, &Statements(&self.deleted))
            .map_err(Refused::Fold)?;
        if let Body::Rotate { excluded, .. } = &entry.body {
            kept.owed.retain(|owed| !excluded.contains_key(owed));
        }
        Ok(version)
    }

    /// `account` deactivated: nothing of hers changes in any space.
    ///
    /// # Errors
    ///
    /// [`Refused::Gone`] where she is deleted.
    pub fn deactivate(&mut self, account: Account) -> Result<(), Refused> {
        self.stand(account, Standing::Deactivated)
    }

    /// `account` active again: she reads on as before.
    ///
    /// # Errors
    ///
    /// [`Refused::Gone`] where she is deleted.
    pub fn reactivate(&mut self, account: Account) -> Result<(), Refused> {
        self.stand(account, Standing::Active)
    }

    /// `account`'s standing set to `standing`, where she is not deleted.
    fn stand(&mut self, account: Account, standing: Standing) -> Result<(), Refused> {
        if self.deleted.contains_key(&account) {
            return Err(Refused::Gone { account });
        }
        self.standings.insert(account, standing);
        Ok(())
    }

    /// `account` deleted at `since`, as Identity's statement `testimony`
    /// names it: what it does to each live space she is a member of, in the
    /// order of the spaces' names.
    ///
    /// # Errors
    ///
    /// [`Refused::Gone`] where she was deleted before.
    pub fn delete(
        &mut self,
        account: Account,
        since: Moment,
        testimony: Testimony,
    ) -> Result<Vec<Event>, Refused> {
        if self.deleted.contains_key(&account) {
            return Err(Refused::Gone { account });
        }
        self.standings.insert(account, Standing::Deleted { since });
        self.deleted.insert(account, testimony);
        let mut events = Vec::new();
        for (space, kept) in &mut self.spaces {
            let Some(tree) = kept.tree.as_ref().filter(|_| kept.state == State::Live) else {
                continue;
            };
            if !tree.members().contains_key(&account) {
                continue;
            }
            let nobody = tree
                .members()
                .keys()
                .all(|member| self.deleted.contains_key(member));
            if nobody {
                kept.state = State::Erasing { since };
                kept.owed.clear();
                events.push(Event::SpaceErasing {
                    space: *space,
                    since,
                });
            } else {
                kept.owed.insert(account);
                events.push(Event::ExclusionOwed {
                    space: *space,
                    account,
                });
            }
        }
        Ok(events)
    }

    /// The server's erasure of `space`, as the erasure register's act says
    /// it, once its deletion's period is over: no generation, no wrap, no
    /// node.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a space unknown, and [`Refused::Live`] for
    /// one that is not erasing.
    pub fn erased(&mut self, space: Space) -> Result<(), Refused> {
        let kept = self
            .spaces
            .get_mut(&space)
            .ok_or(Refused::Unknown { space })?;
        if !matches!(kept.state, State::Erasing { .. }) {
            return Err(Refused::Live { space });
        }
        kept.state = State::Erased;
        kept.tree = None;
        Ok(())
    }

    /// `account`'s standing.
    #[must_use]
    pub fn standing(&self, account: Account) -> Standing {
        self.standings
            .get(&account)
            .copied()
            .unwrap_or(Standing::Active)
    }

    /// The persons Identity deleted, each with the name of its statement.
    #[must_use]
    pub fn deleted(&self) -> &BTreeMap<Account, Testimony> {
        &self.deleted
    }

    /// Identity's statements of deletion as the drive was told them: what a
    /// fold of a space's log by the server's word vouches by.
    #[must_use]
    pub fn statements(&self) -> Statements<'_> {
        Statements(&self.deleted)
    }

    /// `space`'s state, where it was opened.
    #[must_use]
    pub fn state(&self, space: Space) -> Option<State> {
        self.spaces.get(&space).map(|kept| kept.state)
    }

    /// `space`'s tree, where it was opened and is not erased.
    #[must_use]
    pub fn tree(&self, space: Space) -> Option<&Tree> {
        self.spaces.get(&space).and_then(|kept| kept.tree.as_ref())
    }

    /// The deleted persons `space` owes the exclusion of.
    #[must_use]
    pub fn owed(&self, space: Space) -> BTreeSet<Account> {
        self.spaces
            .get(&space)
            .map_or_else(BTreeSet::new, |kept| kept.owed.clone())
    }

    /// Every space's name, in order.
    pub fn spaces(&self) -> impl Iterator<Item = Space> {
        self.spaces.keys().copied()
    }
}
