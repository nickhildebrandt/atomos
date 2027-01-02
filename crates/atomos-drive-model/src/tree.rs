// SPDX-License-Identifier: Apache-2.0

//! The server's tree of one space, folded from its log in the log's order:
//! its nodes, their names, its members and their roles, and its key's
//! generation (drivestudy-report.md §4.3, §4.6; D-20261225-0432 and 0376:
//! the server is the one writer, and merges nothing).
//!
//! **An entry is judged at its position**, in this order, and the first
//! rule it breaks refuses it ([`Refused`]):
//!
//! 1. its space: the entry names the space whose log it is, and while a
//!    rotation awaits its parts ([`Body::Redigest`]), the space takes
//!    nothing but the next part or a rotation, which supersedes the one
//!    awaited -- its digests dropped, the next generation taken -- so that
//!    no part, short or missing, wedges the space; and a part only then
//!    ([`Refused::Redigesting`], [`Refused::Unrotated`]);
//! 2. its author: no earlier rotation of the log excluded her as a person
//!    Identity deleted, and her role at this position -- membership, roles
//!    and departures are entries of the same log -- is the one its kind
//!    asks: a writing role for a node's entry and a mount, a manager's for a
//!    member's entry, the root's deletion or restoration and a rotation; a
//!    rotation that only excludes persons Identity deleted, each with the
//!    name of Identity's statement that says so ([`Identity`]), any member
//!    but those it excludes may append (the automatic exclusion of a
//!    verified leaver, D-20261229-2306-2); a rotation's further part only a
//!    member who may append the rotation it completes -- a manager, or for
//!    the exclusion of the deleted any member left -- so that the digests
//!    are set by whom the rotation's own rule lets; and while the exclusion
//!    of the deleted, or a rotation no manager appended that superseded one,
//!    awaits its parts, any member left may also append a rotation that
//!    excludes nobody, which supersedes it and whose parts and supersession
//!    are any member's in turn, so that a space with no manager left is
//!    never wedged by a short part, while a manager's supersession closes it
//!    to all but managers, so that no reader wedges a space a manager
//!    rotates. An entry that breaks it is not counted: **validity by log
//!    position**, so that a removed or deleted member's earlier entries stay
//!    valid and a later grant makes no earlier entry hold;
//! 3. its generation: the space key's current one, or for a rotation the
//!    next, so that nothing is sealed under a key a removed person held;
//! 4. its checkpoint: the last one its author saw lies within the log;
//! 5. each node it names, the node it changes first and the folder after it:
//!    the node is there, its base lies neither above the node's version nor
//!    beyond the checkpoint its author saw ([`Refused::Ahead`] otherwise: no
//!    conflict, an entry that cannot be), and **it has not moved on beyond
//!    that base** -- otherwise [`Refused::Stale`] with its current version,
//!    so that the first of two changes to one node stands and the second's
//!    author keeps both (first wins). A node moves on only by an entry that
//!    changes the node itself: a child made, changed or moved is no change
//!    of its folder, so that **appends on other nodes never refuse each
//!    other**;
//! 6. its kind's rules: one name per folder, by the name's digest; no move
//!    makes a cycle; a deleted node is acted on only to restore it; a folder
//!    is named as a folder and a file changed as a file; a role goes to
//!    nobody the log says Identity deleted; a person excluded is a member;
//!    no member's entry or rotation leaves the space without a manager, but
//!    the exclusion of the deleted and a rotation that excludes nobody,
//!    which changes no member; a rotation and its parts give every node but
//!    the root its name's digest under the new generation, once, two names
//!    of one folder never one, each further part one digest at least, and
//!    name no more parts than nodes are left to give one; a mount lies in a
//!    personal space.
//!
//! A node's version is the position of the entry that last changed it
//! ([`Version`]), so the same log folds to the same tree, a log's prefix
//! folded and then the rest to the tree of the whole, and two entries on
//! disjoint nodes to one tree in either order. A delete puts the node in
//! the trash with what lies below it, and changes nothing below it: what
//! is moved out lives on where it is moved, and a change below it is kept
//! in the trash with it, never lost; the device decides whether the folder
//! comes back (40-drivemodel2).
//!
//! A member is taken out only by a rotation, so that the key she held is
//! renewed in the same act (drivestudy-report.md §4.3); a member's entry
//! sets a role. A name's digest is taken under the digest key of the
//! space's generation, so a rotation carries every name's new digest and
//! the fold builds its table of names again from them: one name per folder
//! holds across generations, and a removed member keeps no name oracle.
//! The digests come in parts, the `rotate` and the `redigest` entries it
//! announces, each statement within a ledger's entry
//! ([`crate::entry::Entry::parted`]): the rotation takes the new generation
//! and excludes whom it names at once, and the table of names switches to
//! the new digests at its last part.
//!
//! **The work of an append** is in the nodes it names and their path: two
//! look-ups by a node or a name in tables of the space, and for a move the
//! walk from the new folder up to the root; never in the space's size
//! (drivestudy-report.md §4.15). A rotation alone works through every node,
//! by design: its parts give each a new digest, and its last builds the
//! table of names again.
//!
//! The server appends an entry only where it holds ([`Tree::append`]); a
//! reader of a log takes each entry at its position and counts those that
//! hold ([`Tree::take`], [`Tree::fold`]), so that an entry a server should
//! have refused is never counted by a device.

use std::collections::{BTreeMap, BTreeSet};

use atomos_lookup::Lookup;

use crate::entry::{Based, Body, Content, Entry, Form, Name, Role};
use crate::identifier::{Account, Generation, Node, Space, Version};
use crate::sealed::{NameDigest, Testimony};

/// Whose a space is (drivestudy-report.md §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A person's own drive: she is its one member, its manager.
    Personal(Account),
    /// A folder a person shares.
    Shared,
    /// A project folder, declared in the project's configuration.
    Project,
}

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shape {
    /// A file, and its current version's content.
    File(Content),
    /// A folder.
    Folder,
    /// Another space, shown here.
    Mount(Space),
}

/// A node as the tree holds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Placed {
    /// Its folder: the root's is the root.
    pub parent: Node,
    /// Its name there: the root has none.
    pub name: Option<Name>,
    /// What it is.
    pub shape: Shape,
    /// The position of the entry that last changed it.
    pub version: Version,
    /// Whether it is itself in the trash.
    pub deleted: bool,
}

/// Identity's word on a person's deletion (D-20261229-2306-2): whoever
/// folds a log -- the server, or a device -- checks the statement a
/// rotation names against Identity's register and its signatures, which
/// the model does not read. A deletion is in the log through the rotation
/// that carries it, so that every fold of one log, wherever it runs, counts
/// the same entries.
pub trait Identity {
    /// Whether `testimony` names Identity's verified statement that
    /// `account` was deleted.
    fn deleted(&self, account: Account, testimony: &Testimony) -> bool;
}

/// An Identity that has deleted nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoneDeleted;

impl Identity for NoneDeleted {
    fn deleted(&self, _account: Account, _testimony: &Testimony) -> bool {
        false
    }
}

atomos_error::error! {
    /// Why an entry does not hold at its position.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// The entry is another space's.
        #[error("the entry is of another space")]
        Space,
        /// The space awaits the further parts of a rotation, and takes nothing
        /// else first but a rotation that supersedes it.
        #[error("the space awaits {parts} further parts of its rotation first")]
        Redigesting {
            /// How many.
            parts: u64,
        },
        /// A rotation's further part where no rotation awaits one.
        #[error("no rotation of the space awaits a further part")]
        Unrotated,
        /// A rotation's further part that gives no node its digest.
        #[error("the rotation's further part gives no node its digest")]
        Empty,
        /// Its author has not the role its kind asks at its position: not
        /// counted.
        #[error("account {account} has not the role at this position that the entry's kind asks")]
        Unauthorised {
            /// The author.
            account: Account,
        },
        /// Its author, or the person it gives a role, is one an earlier
        /// rotation excluded as deleted from Identity, or one the rotation she
        /// authors excludes so.
        #[error("account {account} is deleted from Identity, by the log")]
        Gone {
            /// The person.
            account: Account,
        },
        /// A member who writes but does not manage the space deleted or
        /// restored its root: for her that is leaving the space, which her
        /// device does (40-drivemodel2), never deleting it for the others.
        #[error("account {account} does not manage the space, whose root only a manager deletes")]
        Unmanaged {
            /// The author.
            account: Account,
        },
        /// A member's entry in a personal space, which has one member.
        #[error("a personal space has one member, its person")]
        Personal,
        /// Sealed under another generation than the one the space is at, or
        /// for a rotation the next.
        #[error("the entry is sealed under generation {named}, where the space takes {wanted}")]
        Generation {
            /// The one it names.
            named: Generation,
            /// The one the space takes.
            wanted: Generation,
        },
        /// It names a checkpoint beyond the log: one its author cannot have
        /// seen.
        #[error("the entry names a checkpoint of {after} entries, beyond the log's {size}")]
        Unseen {
            /// The checkpoint's size.
            after: u64,
            /// The log's size at its position.
            size: u64,
        },
        /// A node it names is not in the space.
        #[error("node {node} is not in the space")]
        Missing {
            /// The node.
            node: Node,
        },
        /// A node it names at a base above the node's version, or beyond the
        /// checkpoint its author saw: no conflict, an entry that cannot be.
        #[error(
            "the base {base} of node {node} lies above its version or beyond what the entry's author saw"
        )]
        Ahead {
            /// The node.
            node: Node,
            /// The base the entry names.
            base: Version,
        },
        /// A node it names moved on beyond the base its author saw.
        #[error("node {node} is at version {current}, beyond the base the entry names")]
        Stale {
            /// The node.
            node: Node,
            /// Its version now.
            current: Version,
        },
        /// The node it makes is there already.
        #[error("node {node} is in the space already")]
        Exists {
            /// The node.
            node: Node,
        },
        /// It moves or renames the root, which has no folder and no name.
        #[error("the root has no folder and no name")]
        Root,
        /// It acts on a node in the trash otherwise than to restore it, or
        /// makes or moves something into one.
        #[error("node {node} is in the trash")]
        Deleted {
            /// The node.
            node: Node,
        },
        /// It restores a node that is not in the trash.
        #[error("node {node} is not in the trash")]
        Live {
            /// The node.
            node: Node,
        },
        /// It names as a folder a node that is none.
        #[error("node {node} is no folder")]
        Folder {
            /// The node.
            node: Node,
        },
        /// It changes the content of a node that is no file.
        #[error("node {node} is no file")]
        File {
            /// The node.
            node: Node,
        },
        /// It renames a node in another folder than its own.
        #[error("node {node} lies in another folder than the one the entry names")]
        Elsewhere {
            /// The node.
            node: Node,
        },
        /// The move would make a cycle: the folder lies below the node.
        #[error("moving node {node} into a folder below it would make a cycle")]
        Cycle {
            /// The node moved.
            node: Node,
        },
        /// Another node has the name in the folder.
        #[error("node {holder} has the name in folder {parent} already")]
        Taken {
            /// The folder.
            parent: Node,
            /// The node that has it.
            holder: Node,
        },
        /// A rotation names, for a person it excludes, a statement Identity
        /// does not vouch for as her deletion.
        #[error("no statement of Identity's that the rotation names deletes account {account}")]
        Unattested {
            /// The person.
            account: Account,
        },
        /// A member's entry or a rotation that leaves the space without a
        /// manager among its members, or without a member, where it is no
        /// exclusion of persons Identity deleted.
        #[error("the entry leaves the space without a manager")]
        Headless,
        /// A rotation's part that gives a node a digest an earlier part gave.
        #[error("node {node} has its digest under the new generation already")]
        Twice {
            /// The node.
            node: Node,
        },
        /// A rotation's part that leaves fewer nodes to give a digest than
        /// parts to come, each of which gives one at least.
        #[error("the rotation names {parts} further parts, where {left} nodes are left to digest")]
        Parts {
            /// The parts to come.
            parts: u64,
            /// The nodes left.
            left: u64,
        },
        /// A rotation that gives a node of the space no digest under the new
        /// generation by its last part.
        #[error("the rotation gives node {node} no digest under the new generation")]
        Undigested {
            /// The node.
            node: Node,
        },
        /// A person excluded who is no member.
        #[error("account {account} is no member of the space")]
        Outsider {
            /// The person.
            account: Account,
        },
        /// A mount outside a personal space, or of the space itself.
        #[error("a space is mounted only in a personal space, and never in itself")]
        Mount,
    }
}

/// The server's tree of one space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    space: Space,
    class: Class,
    generation: Generation,
    size: u64,
    members: BTreeMap<Account, Role>,
    nodes: BTreeMap<Node, Placed>,
    names: Lookup<(Node, NameDigest), Node>,
    departed: BTreeSet<Account>,
    pending: Pending,
}

/// A rotation's parts as far as they came: what its parts to come add to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Pending {
    /// How many parts are still to come: nought where none is awaited.
    parts: u64,
    /// The new digests given so far.
    digests: BTreeMap<Node, NameDigest>,
    /// The names, by their new digests, of the nodes outside the trash
    /// given one so far.
    names: Lookup<(Node, NameDigest), Node>,
    /// Whether its parts, and a rotation that excludes nobody and
    /// supersedes it, are any member's: the exclusion of persons Identity
    /// deleted alone, or a rotation no manager appended that superseded one
    /// while it awaited its parts.
    open: bool,
}

/// A log folded: its tree, and each entry not counted, by its position from
/// nought, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folded {
    /// The tree.
    pub tree: Tree,
    /// The entries not counted.
    pub uncounted: Vec<(u64, Refused)>,
}

impl Tree {
    /// The tree of `space` before its first entry: its root, its first
    /// members -- `founders`, or for a personal space its person alone, a
    /// manager -- and the generation nought.
    #[must_use]
    pub fn new(space: Space, class: Class, founders: BTreeMap<Account, Role>) -> Tree {
        let members = match class {
            Class::Personal(person) => BTreeMap::from([(person, Role::Manage)]),
            Class::Shared | Class::Project => founders,
        };
        let root = Placed {
            parent: Node::ROOT,
            name: None,
            shape: Shape::Folder,
            version: Version(0),
            deleted: false,
        };
        Tree {
            space,
            class,
            generation: Generation(0),
            size: 0,
            members,
            nodes: BTreeMap::from([(Node::ROOT, root)]),
            names: Lookup::new(),
            departed: BTreeSet::new(),
            pending: Pending::default(),
        }
    }

    /// The tree `entries` fold to from [`Tree::new`]'s, each taken at its
    /// position ([`Tree::take`]), `identity` vouching for the deletions
    /// its rotations name.
    #[must_use]
    pub fn fold<'a>(
        space: Space,
        class: Class,
        founders: BTreeMap<Account, Role>,
        identity: &impl Identity,
        entries: impl IntoIterator<Item = &'a Entry>,
    ) -> Folded {
        let mut tree = Tree::new(space, class, founders);
        let mut uncounted = Vec::new();
        for entry in entries {
            let position = tree.size;
            if let Err(refused) = tree.take(entry, identity) {
                uncounted.push((position, refused));
            }
        }
        Folded { tree, uncounted }
    }

    /// The server's append: `entry` judged at the log's next position, and
    /// where it holds, counted -- the log one longer and the version it
    /// gave the nodes it changed answered; where it does not, nothing
    /// changes. `identity` vouches for the deletions a rotation names.
    ///
    /// # Errors
    ///
    /// The first rule the entry breaks, in the order of this module's
    /// documentation.
    pub fn append(&mut self, entry: &Entry, identity: &impl Identity) -> Result<Version, Refused> {
        self.judge(entry, identity)?;
        Ok(self.count(entry))
    }

    /// A reader's step: `entry` at the log's next position, counted where
    /// it holds; the log is one longer either way.
    ///
    /// # Errors
    ///
    /// The first rule the entry breaks: it is not counted.
    pub fn take(&mut self, entry: &Entry, identity: &impl Identity) -> Result<Version, Refused> {
        match self.judge(entry, identity) {
            Ok(()) => Ok(self.count(entry)),
            Err(refused) => {
                self.size += 1;
                Err(refused)
            }
        }
    }

    /// Its space.
    #[must_use]
    pub fn space(&self) -> Space {
        self.space
    }

    /// Whose it is.
    #[must_use]
    pub fn class(&self) -> Class {
        self.class
    }

    /// Its key's generation.
    #[must_use]
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// How many entries its log holds.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// How many further parts of a rotation it awaits: nought where none.
    #[must_use]
    pub fn awaited(&self) -> u64 {
        self.pending.parts
    }

    /// Its members and their roles.
    #[must_use]
    pub fn members(&self) -> &BTreeMap<Account, Role> {
        &self.members
    }

    /// `node`, where it is in the space.
    #[must_use]
    pub fn node(&self, node: Node) -> Option<&Placed> {
        self.nodes.get(&node)
    }

    /// Every node, the root among them, in the order of the nodes.
    pub fn nodes(&self) -> impl Iterator<Item = (Node, &Placed)> {
        self.nodes.iter().map(|(node, placed)| (*node, placed))
    }

    /// How many nodes it holds, the root among them.
    #[must_use]
    pub fn count_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// The node outside the trash that has the name of `digest` in
    /// `parent`, where one has.
    #[must_use]
    pub fn holder(&self, parent: Node, digest: NameDigest) -> Option<Node> {
        self.names.get(&(parent, digest)).copied()
    }

    /// The node a based node names, with its base checked: there, a base
    /// the node had within `seen` entries, and not moved on beyond it.
    fn based(&self, based: Based, seen: u64) -> Result<&Placed, Refused> {
        let placed = self
            .nodes
            .get(&based.node)
            .ok_or(Refused::Missing { node: based.node })?;
        if based.base > placed.version || based.base.0 > seen {
            return Err(Refused::Ahead {
                node: based.node,
                base: based.base,
            });
        }
        if placed.version == based.base {
            Ok(placed)
        } else {
            Err(Refused::Stale {
                node: based.node,
                current: placed.version,
            })
        }
    }

    /// Whether `account`'s role at this position lets her write `entry`,
    /// `identity` vouching for the deletions a rotation names.
    fn authorised(&self, entry: &Entry, identity: &impl Identity) -> Result<(), Refused> {
        let account = entry.account;
        if self.departed.contains(&account) {
            return Err(Refused::Gone { account });
        }
        let role = self.members.get(&account).copied();
        let refused = Refused::Unauthorised { account };
        match &entry.body {
            Body::Member { .. } => {
                if matches!(self.class, Class::Personal(_)) {
                    return Err(Refused::Personal);
                }
                (role == Some(Role::Manage)).then_some(()).ok_or(refused)
            }
            Body::Rotate { excluded, .. } => {
                for (leaver, testimony) in excluded {
                    let Some(testimony) = testimony else {
                        continue;
                    };
                    if !identity.deleted(*leaver, testimony) {
                        return Err(Refused::Unattested { account: *leaver });
                    }
                    // She makes no key she is excluded from.
                    if *leaver == account {
                        return Err(Refused::Gone { account });
                    }
                }
                // An open rotation awaited: any member restarts it.
                let restarts = self.pending.parts > 0 && self.pending.open && excluded.is_empty();
                let allowed = role == Some(Role::Manage)
                    || (role.is_some() && (leaving(excluded) || restarts));
                allowed.then_some(()).ok_or(refused)
            }
            Body::Redigest { .. } => {
                let allowed = role == Some(Role::Manage) || (role.is_some() && self.pending.open);
                allowed.then_some(()).ok_or(refused)
            }
            Body::Delete { node } | Body::Restore { node } if node.node == Node::ROOT => match role
            {
                Some(Role::Manage) => Ok(()),
                Some(Role::Write) => Err(Refused::Unmanaged { account }),
                Some(Role::Read) | None => Err(refused),
            },
            _ => role.is_some_and(Role::writes).then_some(()).ok_or(refused),
        }
    }

    /// The first rule `entry` breaks at the log's next position, in the
    /// order of this module's documentation.
    fn judge(&self, entry: &Entry, identity: &impl Identity) -> Result<(), Refused> {
        if entry.space != self.space {
            return Err(Refused::Space);
        }
        match (&entry.body, self.pending.parts) {
            (Body::Redigest { .. }, 0) => return Err(Refused::Unrotated),
            (Body::Redigest { .. } | Body::Rotate { .. }, _) | (_, 0) => {}
            (_, parts) => return Err(Refused::Redigesting { parts }),
        }
        self.authorised(entry, identity)?;
        let wanted = match entry.body {
            Body::Rotate { .. } => self.generation.next(),
            _ => Some(self.generation),
        };
        if wanted != Some(entry.generation) {
            return Err(Refused::Generation {
                named: entry.generation,
                wanted: wanted.unwrap_or(self.generation),
            });
        }
        if entry.after.size > self.size {
            return Err(Refused::Unseen {
                after: entry.after.size,
                size: self.size,
            });
        }
        for based in entry.body.named() {
            self.based(based, entry.after.size)?;
        }
        self.ruled(&entry.body)
    }

    /// Whether `parent`, already found there and at its base, takes a new
    /// child named `digest` in place of `child`: a folder outside the trash
    /// where the name is free.
    fn takes(&self, parent: Node, digest: NameDigest, child: Node) -> Result<(), Refused> {
        let placed = &self.nodes[&parent];
        if placed.shape != Shape::Folder {
            return Err(Refused::Folder { node: parent });
        }
        if placed.deleted {
            return Err(Refused::Deleted { node: parent });
        }
        self.free(parent, digest, child)
    }

    /// Whether the name of `digest` in `parent` is free for `child`: no
    /// other node outside the trash has it there.
    fn free(&self, parent: Node, digest: NameDigest, child: Node) -> Result<(), Refused> {
        match self.holder(parent, digest) {
            Some(holder) if holder != child => Err(Refused::Taken { parent, holder }),
            _ => Ok(()),
        }
    }

    /// `node`, already found there and at its base, as one an entry moves,
    /// renames or changes: not the root, and not in the trash.
    fn movable(&self, node: Node) -> Result<&Placed, Refused> {
        if node == Node::ROOT {
            return Err(Refused::Root);
        }
        let placed = &self.nodes[&node];
        if placed.deleted {
            return Err(Refused::Deleted { node });
        }
        Ok(placed)
    }

    /// The rules of `body`'s kind, its named nodes already found there and
    /// at their bases.
    fn ruled(&self, body: &Body) -> Result<(), Refused> {
        match body {
            Body::Create {
                node, parent, name, ..
            } => {
                if self.nodes.contains_key(node) {
                    return Err(Refused::Exists { node: *node });
                }
                self.takes(parent.node, name.digest, *node)
            }
            Body::Mount {
                node,
                parent,
                name,
                target,
            } => {
                if !matches!(self.class, Class::Personal(_)) || *target == self.space {
                    return Err(Refused::Mount);
                }
                if self.nodes.contains_key(node) {
                    return Err(Refused::Exists { node: *node });
                }
                self.takes(parent.node, name.digest, *node)
            }
            Body::Change { node, .. } => {
                let placed = &self.nodes[&node.node];
                if !matches!(placed.shape, Shape::File(_)) {
                    return Err(Refused::File { node: node.node });
                }
                if placed.deleted {
                    return Err(Refused::Deleted { node: node.node });
                }
                Ok(())
            }
            Body::Move { node, parent } => {
                let placed = self.movable(node.node)?;
                // The walk from the folder up to the root: the move's one
                // cost beyond its two nodes, the folder's depth.
                let mut above = parent.node;
                loop {
                    if above == node.node {
                        return Err(Refused::Cycle { node: node.node });
                    }
                    if above == Node::ROOT {
                        break;
                    }
                    above = self.nodes[&above].parent;
                }
                // Every node but the root, which never moves, has a name.
                let name = placed.name.as_ref();
                name.map_or(Ok(()), |name| {
                    self.takes(parent.node, name.digest, node.node)
                })
            }
            Body::Rename { node, parent, name } => {
                let placed = self.movable(node.node)?;
                if placed.parent != parent.node {
                    return Err(Refused::Elsewhere { node: node.node });
                }
                // The node stays in its folder, which is one, and may lie in
                // the trash: a node below a deleted folder is acted on as
                // any other, so only the name is judged.
                self.free(parent.node, name.digest, node.node)
            }
            Body::Delete { node } => {
                if self.nodes[&node.node].deleted {
                    return Err(Refused::Deleted { node: node.node });
                }
                Ok(())
            }
            Body::Restore { node } => {
                let placed = &self.nodes[&node.node];
                if !placed.deleted {
                    return Err(Refused::Live { node: node.node });
                }
                // Back to its folder, in the trash or not, as it was.
                placed.name.as_ref().map_or(Ok(()), |name| {
                    self.free(placed.parent, name.digest, node.node)
                })
            }
            Body::Member { account, role } => {
                if self.departed.contains(account) {
                    return Err(Refused::Gone { account: *account });
                }
                let mut members = self.members.clone();
                members.insert(*account, *role);
                headed(&members)
            }
            Body::Rotate {
                excluded,
                parts,
                digests,
            } => self.rotated(excluded, *parts, digests),
            Body::Redigest { digests } => {
                if digests.is_empty() {
                    return Err(Refused::Empty);
                }
                let after = self.pending.parts.saturating_sub(1);
                self.redigested(&self.pending, digests, after)
            }
        }
    }

    /// The rules of a rotation that excludes `excluded` and gives the first
    /// part of the digests, `digests`, with `parts` further parts to come:
    /// whom it excludes a member, a manager left but where it excludes the
    /// deleted alone, and its part's digests.
    fn rotated(
        &self,
        excluded: &BTreeMap<Account, Option<Testimony>>,
        parts: u64,
        digests: &BTreeMap<Node, NameDigest>,
    ) -> Result<(), Refused> {
        if let Some(account) = excluded
            .keys()
            .find(|account| !self.members.contains_key(account))
        {
            return Err(Refused::Outsider { account: *account });
        }
        // The exclusion of the deleted may leave the space headless, and a
        // rotation that excludes nobody leaves its members as they were.
        if !leaving(excluded) && !excluded.is_empty() {
            let mut members = self.members.clone();
            members.retain(|account, _| !excluded.contains_key(account));
            headed(&members)?;
        }
        self.redigested(&Pending::default(), digests, parts)
    }

    /// Whether `digests`, a rotation's part after the parts `before` with
    /// `after` parts to come, give their nodes the new generation's
    /// digests: each a node of the space but the root that no part before
    /// gave one, no two outside the trash one name in one folder -- the
    /// first node, in ascending order, that breaks it refused -- and as
    /// many nodes left as parts to come, none at the last.
    fn redigested(
        &self,
        before: &Pending,
        digests: &BTreeMap<Node, NameDigest>,
        after: u64,
    ) -> Result<(), Refused> {
        let mut names = Lookup::new();
        for (node, digest) in digests {
            if *node == Node::ROOT {
                return Err(Refused::Root);
            }
            let placed = self
                .nodes
                .get(node)
                .ok_or(Refused::Missing { node: *node })?;
            if before.digests.contains_key(node) {
                return Err(Refused::Twice { node: *node });
            }
            if placed.deleted {
                continue;
            }
            let slot = (placed.parent, *digest);
            let holder = match before.names.get(&slot) {
                Some(holder) => Some(*holder),
                None => names.insert(slot, *node),
            };
            if let Some(holder) = holder {
                return Err(Refused::Taken {
                    parent: placed.parent,
                    holder,
                });
            }
        }
        // Every node given one is the space's, but the root, and given one
        // once: the count of those left is the nodes' less theirs.
        let given = before.digests.len() + digests.len();
        let left = self.nodes.len().saturating_sub(1 + given);
        let left = u64::try_from(left).unwrap_or(u64::MAX);
        if after > left {
            return Err(Refused::Parts { parts: after, left });
        }
        if after == 0 && left > 0 {
            return self
                .nodes
                .keys()
                .filter(|node| {
                    **node != Node::ROOT
                        && !before.digests.contains_key(node)
                        && !digests.contains_key(node)
                })
                .min()
                .map_or(Ok(()), |node| Err(Refused::Undigested { node: *node }));
        }
        Ok(())
    }

    /// `entry`, judged to hold, counted at the log's next position: the
    /// version it gives the nodes it changes.
    fn count(&mut self, entry: &Entry) -> Version {
        self.size += 1;
        let version = Version(self.size);
        match &entry.body {
            Body::Create {
                node,
                parent,
                name,
                form,
            } => {
                let shape = match form {
                    Form::File(content) => Shape::File(*content),
                    Form::Folder => Shape::Folder,
                };
                self.made(*node, parent.node, name, shape, version);
            }
            Body::Mount {
                node,
                parent,
                name,
                target,
            } => self.made(*node, parent.node, name, Shape::Mount(*target), version),
            Body::Change { node, content } => {
                self.changed(node.node, version, |placed| {
                    placed.shape = Shape::File(*content);
                });
            }
            Body::Move { node, parent } => {
                self.unnamed(node.node);
                self.changed(node.node, version, |placed| placed.parent = parent.node);
                self.named(node.node);
            }
            Body::Rename { node, name, .. } => {
                self.unnamed(node.node);
                self.changed(node.node, version, |placed| {
                    placed.name = Some(name.clone());
                });
                self.named(node.node);
            }
            Body::Delete { node } => {
                self.unnamed(node.node);
                self.changed(node.node, version, |placed| placed.deleted = true);
            }
            Body::Restore { node } => {
                self.changed(node.node, version, |placed| placed.deleted = false);
                self.named(node.node);
            }
            Body::Member { account, role } => {
                self.members.insert(*account, *role);
            }
            Body::Rotate {
                excluded,
                parts,
                digests,
            } => {
                self.generation = entry.generation;
                let manages = self.members.get(&entry.account) == Some(&Role::Manage);
                for (account, testimony) in excluded {
                    self.members.remove(account);
                    if testimony.is_some() {
                        self.departed.insert(*account);
                    }
                }
                // A rotation awaited before is superseded: its digests
                // dropped. A manager's supersession closes it, so that no
                // reader supersedes a manager's in turn.
                self.pending = Pending {
                    parts: *parts,
                    open: leaving(excluded)
                        || (!manages && self.pending.parts > 0 && self.pending.open),
                    ..Pending::default()
                };
                self.took(digests);
            }
            Body::Redigest { digests } => {
                self.pending.parts = self.pending.parts.saturating_sub(1);
                self.took(digests);
            }
        }
        version
    }

    /// A rotation's part counted: its digests added to the parts' before
    /// it, and at its last part every name's digest set and the table of
    /// names the new generation's.
    fn took(&mut self, digests: &BTreeMap<Node, NameDigest>) {
        for (node, digest) in digests {
            self.pending.digests.insert(*node, *digest);
            let placed = &self.nodes[node];
            if !placed.deleted {
                self.pending.names.insert((placed.parent, *digest), *node);
            }
        }
        if self.pending.parts == 0 {
            let pending = std::mem::take(&mut self.pending);
            // The root has no name; every other node a digest.
            for (node, placed) in &mut self.nodes {
                if let (Some(name), Some(digest)) =
                    (placed.name.as_mut(), pending.digests.get(node))
                {
                    name.digest = *digest;
                }
            }
            self.names = pending.names;
        }
    }

    /// A node made in `parent` with `name`.
    fn made(&mut self, node: Node, parent: Node, name: &Name, shape: Shape, version: Version) {
        self.nodes.insert(
            node,
            Placed {
                parent,
                name: Some(name.clone()),
                shape,
                version,
                deleted: false,
            },
        );
        self.names.insert((parent, name.digest), node);
    }

    /// `node` changed by `change`, at `version`.
    fn changed(&mut self, node: Node, version: Version, change: impl FnOnce(&mut Placed)) {
        self.nodes.entry(node).and_modify(|placed| {
            change(placed);
            placed.version = version;
        });
    }

    /// `node`'s name taken out of its folder's names.
    fn unnamed(&mut self, node: Node) {
        if let Some(Placed {
            parent,
            name: Some(name),
            ..
        }) = self.nodes.get(&node)
        {
            self.names.remove(&(*parent, name.digest));
        }
    }

    /// `node`'s name put into its folder's names.
    fn named(&mut self, node: Node) {
        if let Some(Placed {
            parent,
            name: Some(name),
            ..
        }) = self.nodes.get(&node)
        {
            self.names.insert((*parent, name.digest), node);
        }
    }
}

/// Whether a rotation's `excluded` are persons Identity deleted alone, each
/// with the statement that says so: the automatic exclusion any member may
/// append.
fn leaving(excluded: &BTreeMap<Account, Option<Testimony>>) -> bool {
    !excluded.is_empty() && excluded.values().all(Option::is_some)
}

/// Whether `members` keep a manager.
fn headed(members: &BTreeMap<Account, Role>) -> Result<(), Refused> {
    if members.values().any(|role| *role == Role::Manage) {
        Ok(())
    } else {
        Err(Refused::Headless)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_statement::LONGEST;

    use super::{Class, Identity, NoneDeleted, Refused, Shape, Tree};
    use crate::entry::{Based, Body, Content, Entry, Form, Name, Role};
    use crate::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
    use crate::sealed::{NameDigest, Object, SealedName, Testimony};

    /// The space every test's tree is of.
    const SPACE: Space = Space(1);

    /// Its manager, a writer and a reader.
    const MANAGER: Account = Account(1);
    const WRITER: Account = Account(2);
    const READER: Account = Account(3);

    /// A shared space's tree with a manager, a writer and a reader.
    fn shared() -> Tree {
        Tree::new(
            SPACE,
            Class::Shared,
            BTreeMap::from([
                (MANAGER, Role::Manage),
                (WRITER, Role::Write),
                (READER, Role::Read),
            ]),
        )
    }

    /// A name of the digest `byte`.
    fn called(byte: u8) -> Name {
        Name {
            sealed: SealedName::new(vec![byte]).expect("a sealed name"),
            digest: NameDigest([byte; 32]),
        }
    }

    /// `node` at `base`.
    fn at(node: u128, base: u64) -> Based {
        Based {
            node: Node(node),
            base: Version(base),
        }
    }

    /// `body` by `account` under the tree's generation.
    fn by(tree: &Tree, account: Account, body: Body) -> Entry {
        Entry {
            space: SPACE,
            generation: tree.generation(),
            account,
            device: Device(9),
            after: Seen {
                size: tree.size(),
                ..Seen::empty()
            },
            body,
        }
    }

    /// The name of Identity's statement that `account` was deleted.
    fn testimony(account: Account) -> Testimony {
        Testimony([u8::try_from(account.0).expect("a small account"); 64])
    }

    /// An Identity that deleted `accounts`, each by its [`testimony`].
    struct Deleted(Vec<Account>);

    impl Identity for Deleted {
        fn deleted(&self, account: Account, said: &Testimony) -> bool {
            self.0.contains(&account) && *said == testimony(account)
        }
    }

    /// Every node of `tree` but the root, its name's digest moved to the
    /// next generation's key.
    fn redigested(tree: &Tree) -> BTreeMap<Node, NameDigest> {
        let generation = tree.generation().next().expect("a next generation");
        tree.nodes()
            .filter_map(|(node, placed)| {
                let mut digest = placed.name.as_ref()?.digest;
                digest.0[0] = 0xf0 ^ u8::try_from(generation.0).expect("a small generation");
                Some((node, digest))
            })
            .collect()
    }

    /// A rotation by `account` that excludes `excluded`, the deleted with
    /// their testimony, every node re-digested under the next generation.
    fn rotation(tree: &Tree, account: Account, excluded: &[(Account, bool)]) -> Entry {
        rotation_with(tree, account, excluded, redigested(tree))
    }

    /// A rotation by `account` that excludes `excluded`, the deleted with
    /// their testimony, giving the nodes `digests`.
    fn rotation_with(
        tree: &Tree,
        account: Account,
        excluded: &[(Account, bool)],
        digests: BTreeMap<Node, NameDigest>,
    ) -> Entry {
        rotation_in(tree, account, excluded, 0, digests)
    }

    /// A rotation by `account` that excludes `excluded`, the deleted with
    /// their testimony, giving the nodes `digests`, with `parts` further
    /// parts to come.
    fn rotation_in(
        tree: &Tree,
        account: Account,
        excluded: &[(Account, bool)],
        parts: u64,
        digests: BTreeMap<Node, NameDigest>,
    ) -> Entry {
        let generation = tree.generation().next().expect("a next generation");
        let excluded = excluded
            .iter()
            .map(|(person, deleted)| (*person, deleted.then(|| testimony(*person))))
            .collect();
        let mut entry = by(
            tree,
            account,
            Body::Rotate {
                excluded,
                parts,
                digests,
            },
        );
        entry.generation = generation;
        entry
    }

    /// The manager's rotation of `tree` that excludes nobody and gives
    /// `nodes` their digests, with `parts` further parts to come.
    fn first_part(tree: &Tree, nodes: &[u128], parts: u64) -> Entry {
        let digests = redigested(tree);
        let mut entry = by(
            tree,
            MANAGER,
            Body::Rotate {
                excluded: BTreeMap::new(),
                parts,
                digests: nodes
                    .iter()
                    .map(|node| (Node(*node), digests[&Node(*node)]))
                    .collect(),
            },
        );
        entry.generation = tree.generation().next().expect("a next generation");
        entry
    }

    /// A file made in `parent` at `base`, named `byte`.
    fn file(node: u128, parent: Based, byte: u8) -> Body {
        Body::Create {
            node: Node(node),
            parent,
            name: called(byte),
            form: Form::File(Content {
                object: Object([byte; 32]),
                size: 4096,
            }),
        }
    }

    /// A folder made in `parent` at `base`, named `byte`.
    fn folder(node: u128, parent: Based, byte: u8) -> Body {
        Body::Create {
            node: Node(node),
            parent,
            name: called(byte),
            form: Form::Folder,
        }
    }

    /// `body`, appended by the writer, holding.
    fn appended(tree: &mut Tree, body: Body) -> Version {
        let entry = by(tree, WRITER, body);
        tree.append(&entry, &NoneDeleted).expect("it holds")
    }

    /// `body`, appended by `account`: refused, and the tree unchanged.
    fn refused(tree: &mut Tree, account: Account, body: Body) -> Refused {
        let before = tree.clone();
        let entry = by(tree, account, body);
        let refused = tree.append(&entry, &NoneDeleted).expect_err("refused");
        assert_eq!(*tree, before);
        refused
    }

    /// A tree with folders 10 and 11 in the root and file 20 in 10, at
    /// versions 1, 2 and 3.
    fn three() -> Tree {
        let mut tree = shared();
        appended(&mut tree, folder(10, at(0, 0), 1));
        appended(&mut tree, folder(11, at(0, 0), 2));
        appended(&mut tree, file(20, at(10, 1), 3));
        tree
    }

    /// Verifies: REQ-DRIVE-2, REQ-DRIVE-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn each_kind_changes_its_node_and_gives_it_the_entry_s_position() {
        // Technique: state transition, one per kind; oracle: the node's
        // version is the position of the entry that last changed it.
        let mut tree = three();
        assert_eq!(tree.size(), 3);
        assert_eq!(
            tree.node(Node(20)).map(|placed| placed.version),
            Some(Version(3))
        );
        let content = Content {
            object: Object([7; 32]),
            size: 8192,
        };
        assert_eq!(
            appended(
                &mut tree,
                Body::Change {
                    node: at(20, 3),
                    content
                }
            ),
            Version(4)
        );
        assert_eq!(
            tree.node(Node(20)).map(|placed| placed.shape),
            Some(Shape::File(content))
        );
        appended(
            &mut tree,
            Body::Move {
                node: at(20, 4),
                parent: at(11, 2),
            },
        );
        assert_eq!(
            tree.node(Node(20)).map(|placed| placed.parent),
            Some(Node(11))
        );
        assert_eq!(tree.holder(Node(11), NameDigest([3; 32])), Some(Node(20)));
        assert_eq!(tree.holder(Node(10), NameDigest([3; 32])), None);
        appended(
            &mut tree,
            Body::Rename {
                node: at(20, 5),
                parent: at(11, 2),
                name: called(4),
            },
        );
        assert_eq!(tree.holder(Node(11), NameDigest([4; 32])), Some(Node(20)));
        assert_eq!(tree.holder(Node(11), NameDigest([3; 32])), None);
        appended(&mut tree, Body::Delete { node: at(20, 6) });
        assert_eq!(tree.holder(Node(11), NameDigest([4; 32])), None);
        assert_eq!(tree.node(Node(20)).map(|placed| placed.deleted), Some(true));
        assert_eq!(
            appended(&mut tree, Body::Restore { node: at(20, 7) }),
            Version(8)
        );
        assert_eq!(tree.holder(Node(11), NameDigest([4; 32])), Some(Node(20)));
        // The folders' versions never moved: a child is no change of its
        // folder.
        assert_eq!(
            tree.node(Node(10)).map(|placed| placed.version),
            Some(Version(1))
        );
        assert_eq!(
            tree.node(Node(11)).map(|placed| placed.version),
            Some(Version(2))
        );
        assert_eq!((tree.count_nodes(), tree.nodes().count()), (4, 4));
        assert_eq!((tree.space(), tree.class()), (SPACE, Class::Shared));
    }

    /// Verifies: REQ-DRIVE-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_second_of_two_changes_to_one_node_is_stale_with_the_current_version() {
        // Technique: decision table over each kind that names a node;
        // oracle: first wins (drivestudy-report.md §4.6).
        let mut tree = three();
        appended(
            &mut tree,
            Body::Move {
                node: at(20, 3),
                parent: at(11, 2),
            },
        );
        let stale = Refused::Stale {
            node: Node(20),
            current: Version(4),
        };
        let content = Content {
            object: Object([1; 32]),
            size: 1,
        };
        for body in [
            Body::Move {
                node: at(20, 3),
                parent: at(0, 0),
            },
            Body::Rename {
                node: at(20, 3),
                parent: at(11, 2),
                name: called(9),
            },
            Body::Change {
                node: at(20, 3),
                content,
            },
            Body::Delete { node: at(20, 3) },
            Body::Restore { node: at(20, 3) },
        ] {
            assert_eq!(refused(&mut tree, WRITER, body), stale);
        }
        assert_eq!(
            refused(&mut tree, WRITER, file(30, at(11, 1), 5)),
            Refused::Stale {
                node: Node(11),
                current: Version(2)
            }
        );
        assert_eq!(
            refused(&mut tree, WRITER, Body::Delete { node: at(99, 0) }),
            Refused::Missing { node: Node(99) }
        );
    }

    /// Verifies: REQ-DRIVE-8. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_writer_s_entries_count_and_a_reader_s_or_an_outsider_s_do_not() {
        // Technique: decision table of role against kind; oracle:
        // validity by log position (drivestudy-report.md §4.3).
        let mut tree = three();
        for account in [READER, Account(77)] {
            assert_eq!(
                refused(&mut tree, account, file(30, at(0, 0), 5)),
                Refused::Unauthorised { account }
            );
        }
        let grant = Body::Member {
            account: READER,
            role: Role::Write,
        };
        assert_eq!(
            refused(&mut tree, WRITER, grant.clone()),
            Refused::Unauthorised { account: WRITER }
        );
        let entry = by(&tree, MANAGER, grant);
        tree.append(&entry, &NoneDeleted).expect("a manager grants");
        let entry = by(&tree, READER, file(30, at(0, 0), 5));
        tree.append(&entry, &NoneDeleted).expect("now she writes");
        // Taken out by the manager's rotation, the key renewed with it.
        let removal = rotation(&tree, MANAGER, &[(READER, false)]);
        tree.append(&removal, &NoneDeleted).expect("removed");
        assert_eq!(tree.members().get(&READER), None);
        assert!(tree.node(Node(30)).is_some(), "her earlier entry stays");
        let again = rotation(&tree, MANAGER, &[(READER, false)]);
        assert_eq!(
            tree.append(&again, &NoneDeleted),
            Err(Refused::Outsider { account: READER })
        );
    }

    /// Verifies: REQ-DRIVE-2, REQ-DRIVE-8, REQ-DRIVE-15. Technique: decision-table, scenario. Oracle: specification.
    #[test]
    fn a_person_the_log_excludes_as_deleted_neither_writes_nor_is_given_a_role() {
        // Technique: decision table of who appends the exclusion of a
        // deleted person and with what statement, then the log folded
        // again; oracle: the automatic exclusion (D-20261229-2306-2) and
        // validity by log position: the deletion is in the log, by the
        // rotation that names Identity's statement of it.
        let mut tree = three();
        let identity = Deleted(vec![WRITER]);
        // Her own exclusion she does not append: she makes no key she is
        // excluded from.
        let her_own = rotation(&tree, WRITER, &[(WRITER, true)]);
        assert_eq!(
            tree.append(&her_own, &identity),
            Err(Refused::Gone { account: WRITER })
        );
        // A statement Identity does not vouch for excludes nobody.
        let unattested = rotation(&tree, READER, &[(WRITER, true)]);
        assert_eq!(
            tree.append(&unattested, &NoneDeleted),
            Err(Refused::Unattested { account: WRITER })
        );
        // Without the statement, a reader rotates nothing.
        let bare = rotation(&tree, READER, &[(WRITER, false)]);
        assert_eq!(
            tree.append(&bare, &identity),
            Err(Refused::Unauthorised { account: READER })
        );
        let exclusion = rotation(&tree, READER, &[(WRITER, true)]);
        assert_eq!(tree.append(&exclusion, &identity), Ok(Version(4)));
        let versions = [10, 11, 20].map(|node| tree.node(Node(node)).map(|placed| placed.version));
        assert_eq!(versions, [1, 2, 3].map(|version| Some(Version(version))));
        let mut entry = by(&tree, WRITER, file(30, at(0, 0), 5));
        assert_eq!(
            tree.append(&entry, &identity),
            Err(Refused::Gone { account: WRITER })
        );
        let grant = by(
            &tree,
            MANAGER,
            Body::Member {
                account: WRITER,
                role: Role::Manage,
            },
        );
        assert_eq!(
            tree.append(&grant, &identity),
            Err(Refused::Gone { account: WRITER })
        );
        // Folded again, by an Identity that vouches the same, the log
        // counts her earlier entries and not her later one.
        entry.generation = Generation(1);
        let founders = shared().members().clone();
        let mut log = Vec::new();
        let mut again = shared();
        for body in [
            folder(10, at(0, 0), 1),
            folder(11, at(0, 0), 2),
            file(20, at(10, 1), 3),
        ] {
            let made = by(&again, WRITER, body);
            again.append(&made, &NoneDeleted).expect("it holds");
            log.push(made);
        }
        log.extend([exclusion, entry]);
        let folded = Tree::fold(SPACE, Class::Shared, founders, &identity, &log);
        assert_eq!(folded.uncounted, [(4, Refused::Gone { account: WRITER })]);
        let parts = |tree: &Tree| {
            (
                tree.members().clone(),
                tree.generation(),
                tree.count_nodes(),
            )
        };
        assert_eq!(parts(&folded.tree), parts(&tree));
        assert_eq!(folded.tree.size(), 5);
    }

    /// Verifies: REQ-DRIVE-10, REQ-DRIVE-15. Technique: decision-table. Oracle: specification.
    #[test]
    fn no_entry_leaves_a_space_without_a_manager_but_the_exclusion_of_the_deleted() {
        // Technique: decision table of the last manager's demotion, her
        // self-exclusion and the exclusion of every member, against the
        // automatic exclusion; oracle: the coordinator's ruling on
        // drivemodel-review.md finding 3, (a).
        let mut tree = three();
        let demotion = Body::Member {
            account: MANAGER,
            role: Role::Write,
        };
        assert_eq!(refused(&mut tree, MANAGER, demotion), Refused::Headless);
        for excluded in [
            &[(MANAGER, false)][..],
            &[(MANAGER, false), (WRITER, false), (READER, false)],
        ] {
            let entry = rotation(&tree, MANAGER, excluded);
            assert_eq!(tree.append(&entry, &NoneDeleted), Err(Refused::Headless));
        }
        let mut alone = Tree::new(SPACE, Class::Personal(MANAGER), BTreeMap::new());
        let entry = rotation(&alone, MANAGER, &[(MANAGER, false)]);
        assert_eq!(alone.append(&entry, &NoneDeleted), Err(Refused::Headless));
        // A second manager, and the first may step down.
        let entry = by(
            &tree,
            MANAGER,
            Body::Member {
                account: WRITER,
                role: Role::Manage,
            },
        );
        assert_eq!(tree.append(&entry, &NoneDeleted), Ok(Version(4)));
        let entry = rotation(&tree, WRITER, &[(MANAGER, false)]);
        assert_eq!(tree.append(&entry, &NoneDeleted), Ok(Version(5)));
        // The deleted manager is excluded though nobody manages after her.
        let identity = Deleted(vec![WRITER]);
        let entry = rotation(&tree, READER, &[(WRITER, true)]);
        assert_eq!(tree.append(&entry, &identity), Ok(Version(6)));
        assert_eq!(tree.members(), &BTreeMap::from([(READER, Role::Read)]));
    }

    /// Verifies: REQ-DRIVE-5, REQ-DRIVE-10, REQ-DRIVE-11. Technique: decision-table, scenario. Oracle: specification.
    #[test]
    fn a_rotation_gives_every_node_its_digest_under_the_next_generation() {
        // Technique: decision table of the digests a rotation names --
        // all, one missing, one of no node, the root's, two alike in a
        // folder -- then a name made again under the new key; oracle:
        // drivestudy-report.md §4.3, a rotation re-digests the space's
        // names in the same act.
        let mut tree = three();
        appended(&mut tree, Body::Delete { node: at(20, 3) });
        let digests = redigested(&tree);
        let whole = rotation(&tree, MANAGER, &[]);
        let with = |change: &dyn Fn(&mut BTreeMap<Node, NameDigest>)| {
            let mut changed = digests.clone();
            change(&mut changed);
            rotation_with(&tree, MANAGER, &[], changed)
        };
        let short = with(&|digests| {
            digests.remove(&Node(20));
        });
        let stray = with(&|digests| {
            digests.insert(Node(99), NameDigest([9; 32]));
        });
        let root = with(&|digests| {
            digests.insert(Node::ROOT, NameDigest([9; 32]));
        });
        let alike = with(&|digests| {
            let first = digests[&Node(10)];
            digests.insert(Node(11), first);
        });
        // The file in the trash holds no name: its digest may be any.
        let trashed = with(&|digests| {
            let first = digests[&Node(10)];
            digests.insert(Node(20), first);
        });
        for (entry, wanted) in [
            (short, Refused::Undigested { node: Node(20) }),
            (stray, Refused::Missing { node: Node(99) }),
            (root, Refused::Root),
            (
                alike,
                Refused::Taken {
                    parent: Node::ROOT,
                    holder: Node(10),
                },
            ),
        ] {
            assert_eq!(tree.clone().append(&entry, &NoneDeleted), Err(wanted));
        }
        assert_eq!(tree.clone().append(&trashed, &NoneDeleted), Ok(Version(5)));
        let new_digest = digests[&Node(10)];
        assert_eq!(tree.append(&whole, &NoneDeleted), Ok(Version(5)));
        assert_eq!(tree.holder(Node::ROOT, new_digest), Some(Node(10)));
        assert_eq!(tree.holder(Node::ROOT, called(1).digest), None);
        // The name of folder 10, under the new key, is taken in the root;
        // under the old one it is no name of this generation's.
        let mut again = called(1);
        again.digest = new_digest;
        let entry = by(
            &tree,
            WRITER,
            Body::Create {
                node: Node(30),
                parent: at(0, 0),
                name: again,
                form: Form::Folder,
            },
        );
        assert_eq!(
            tree.append(&entry, &NoneDeleted),
            Err(Refused::Taken {
                parent: Node::ROOT,
                holder: Node(10)
            })
        );
        let restored = by(&tree, WRITER, Body::Restore { node: at(20, 4) });
        assert_eq!(tree.append(&restored, &NoneDeleted), Ok(Version(6)));
        let digest = tree
            .node(Node(20))
            .and_then(|placed| placed.name.as_ref())
            .map(|name| name.digest);
        assert_eq!(digest, Some(digests[&Node(20)]));
    }

    /// Verifies: REQ-DRIVE-5, REQ-DRIVE-8, REQ-DRIVE-20. Technique: state-transition, decision-table. Oracle: specification.
    #[test]
    fn a_rotation_s_parts_give_each_node_one_digest_and_nothing_but_a_rotation_comes_between() {
        // Technique: state transition through a rotation of two parts, and
        // a decision table of the second: a node given twice, a name taken
        // across the parts, a node left out, none given, an outsider's and a
        // reader's part of a manager's rotation; oracle: the coordinator's
        // rulings on drivemodel-interdiff1.md finding 1 and
        // drivemodel-interdiff2.md findings 1 and 2, (a).
        let mut tree = three();
        let digests = redigested(&tree);
        let too_many = first_part(&tree, &[10], 3);
        assert_eq!(
            tree.clone().append(&too_many, &NoneDeleted),
            Err(Refused::Parts { parts: 3, left: 2 })
        );
        let first = first_part(&tree, &[10], 1);
        assert_eq!(tree.append(&first, &NoneDeleted), Ok(Version(4)));
        assert_eq!((tree.awaited(), tree.generation()), (1, Generation(1)));
        // Until its last part, the names are the old generation's.
        assert_eq!(tree.holder(Node::ROOT, called(1).digest), Some(Node(10)));
        let part = |account, nodes: &[(u128, u128)]| {
            let body = Body::Redigest {
                digests: nodes
                    .iter()
                    .map(|(node, digest)| (Node(*node), digests[&Node(*digest)]))
                    .collect(),
            };
            by(&tree, account, body)
        };
        for (entry, wanted) in [
            (
                part(MANAGER, &[(10, 10), (11, 11), (20, 20)]),
                Refused::Twice { node: Node(10) },
            ),
            (
                part(MANAGER, &[(11, 10), (20, 20)]),
                Refused::Taken {
                    parent: Node::ROOT,
                    holder: Node(10),
                },
            ),
            (
                part(MANAGER, &[(11, 11)]),
                Refused::Undigested { node: Node(20) },
            ),
            (part(MANAGER, &[]), Refused::Empty),
            (
                part(Account(77), &[(11, 11), (20, 20)]),
                Refused::Unauthorised {
                    account: Account(77),
                },
            ),
            (
                part(READER, &[(11, 11), (20, 20)]),
                Refused::Unauthorised { account: READER },
            ),
            (
                part(WRITER, &[(11, 11), (20, 20)]),
                Refused::Unauthorised { account: WRITER },
            ),
            (
                by(&tree, WRITER, file(30, at(0, 0), 5)),
                Refused::Redigesting { parts: 1 },
            ),
        ] {
            assert_eq!(tree.clone().append(&entry, &NoneDeleted), Err(wanted));
        }
        // A manager completes it.
        let last = part(MANAGER, &[(11, 11), (20, 20)]);
        assert_eq!(tree.append(&last, &NoneDeleted), Ok(Version(5)));
        assert_eq!(tree.awaited(), 0);
        assert_eq!(tree.holder(Node::ROOT, digests[&Node(10)]), Some(Node(10)));
        assert_eq!(tree.holder(Node::ROOT, called(1).digest), None);
        assert_eq!(tree.append(&last, &NoneDeleted), Err(Refused::Unrotated));
        // A deleted node's digest counts once too, and holds no name.
        appended(&mut tree, Body::Delete { node: at(20, 3) });
        let digests = redigested(&tree);
        let first = first_part(&tree, &[10, 20], 1);
        assert_eq!(tree.append(&first, &NoneDeleted), Ok(Version(7)));
        let last = by(
            &tree,
            MANAGER,
            Body::Redigest {
                digests: BTreeMap::from([(Node(11), digests[&Node(11)])]),
            },
        );
        assert_eq!(tree.append(&last, &NoneDeleted), Ok(Version(8)));
        assert_eq!(tree.holder(Node(10), digests[&Node(20)]), None);
        let digest = tree
            .node(Node(20))
            .and_then(|placed| placed.name.as_ref())
            .map(|name| name.digest);
        assert_eq!(digest, Some(digests[&Node(20)]));
    }

    /// Verifies: REQ-DRIVE-5, REQ-DRIVE-8, REQ-DRIVE-15, REQ-DRIVE-20. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_rotation_supersedes_one_a_short_part_would_wedge() {
        // Technique: a wedge attempt -- a rotation of three parts, a short
        // second part that leaves its last too much -- then a superseding
        // rotation, and the leavers' exclusion superseding a manager's
        // rotation, its parts a reader's; oracle: the coordinator's ruling
        // on drivemodel-interdiff2.md finding 1, (a).
        let mut tree = three();
        appended(&mut tree, folder(12, at(0, 0), 4));
        let digests = redigested(&tree);
        let first = first_part(&tree, &[10], 2);
        assert_eq!(tree.append(&first, &NoneDeleted), Ok(Version(5)));
        let short = by(
            &tree,
            MANAGER,
            Body::Redigest {
                digests: BTreeMap::from([(Node(11), digests[&Node(11)])]),
            },
        );
        assert_eq!(tree.append(&short, &NoneDeleted), Ok(Version(6)));
        assert_eq!((tree.awaited(), tree.generation()), (1, Generation(1)));
        // Whatever its last part should hold, a rotation supersedes it: the
        // next generation, every digest judged anew, none given twice.
        let anew = first_part(&tree, &[10, 11, 12, 20], 0);
        let mut superseded = tree.clone();
        assert_eq!(superseded.append(&anew, &NoneDeleted), Ok(Version(7)));
        assert_eq!(
            (superseded.awaited(), superseded.generation()),
            (0, Generation(2))
        );
        let digests = redigested(&tree);
        assert_eq!(
            superseded.holder(Node::ROOT, digests[&Node(12)]),
            Some(Node(12))
        );
        // A reader supersedes nothing by herself, but the exclusion of the
        // deleted any member left appends, and then its parts.
        let identity = Deleted(vec![WRITER]);
        let by_reader = rotation_with(&tree, READER, &[], BTreeMap::new());
        assert_eq!(
            tree.clone().append(&by_reader, &identity),
            Err(Refused::Unauthorised { account: READER })
        );
        let mut exclusion = rotation_with(&tree, READER, &[], BTreeMap::new());
        exclusion.body = Body::Rotate {
            excluded: BTreeMap::from([(WRITER, Some(testimony(WRITER)))]),
            parts: 1,
            digests: BTreeMap::from([(Node(10), digests[&Node(10)])]),
        };
        assert_eq!(tree.append(&exclusion, &identity), Ok(Version(7)));
        let rest = by(
            &tree,
            READER,
            Body::Redigest {
                digests: [11, 12, 20]
                    .into_iter()
                    .map(|node| (Node(node), digests[&Node(node)]))
                    .collect(),
            },
        );
        assert_eq!(tree.append(&rest, &identity), Ok(Version(8)));
        assert_eq!(
            (tree.awaited(), tree.generation(), tree.members().len()),
            (0, Generation(2), 2)
        );
    }

    /// `nodes` with their `digests`.
    fn some(digests: &BTreeMap<Node, NameDigest>, nodes: &[u128]) -> BTreeMap<Node, NameDigest> {
        nodes
            .iter()
            .map(|node| (Node(*node), digests[&Node(*node)]))
            .collect()
    }

    /// Verifies: REQ-DRIVE-5, REQ-DRIVE-8, REQ-DRIVE-10, REQ-DRIVE-15. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_space_with_no_manager_restarts_an_exclusion_a_short_part_would_wedge() {
        // Technique: a wedge attempt in a headless space -- the deleted last
        // manager's exclusion of three parts, a reader's short part -- then
        // that reader's rotation that excludes nobody superseding it, its
        // parts and its own supersession any member's; oracle: the
        // coordinator's ruling on drivemodel-interdiff3.md finding 1, (a).
        let mut tree = three();
        appended(&mut tree, folder(12, at(0, 0), 4));
        let identity = Deleted(vec![MANAGER]);
        let first = redigested(&tree);
        let exclusion = rotation_in(&tree, READER, &[(MANAGER, true)], 2, some(&first, &[10]));
        assert_eq!(tree.append(&exclusion, &identity), Ok(Version(5)));
        assert!(tree.members().values().all(|role| *role != Role::Manage));
        let short = by(
            &tree,
            READER,
            Body::Redigest {
                digests: some(&first, &[11]),
            },
        );
        assert_eq!(tree.append(&short, &identity), Ok(Version(6)));
        assert_eq!(tree.awaited(), 1);
        // The reader restarts it, by a rotation that excludes nobody; one
        // that excludes a member who is not deleted is no member's but a
        // manager's.
        let second = redigested(&tree);
        let bare = rotation_in(&tree, READER, &[(WRITER, false)], 0, second.clone());
        assert_eq!(
            tree.clone().append(&bare, &identity),
            Err(Refused::Unauthorised { account: READER })
        );
        let restart = rotation_in(&tree, READER, &[], 1, some(&second, &[10, 11]));
        assert_eq!(tree.append(&restart, &identity), Ok(Version(7)));
        assert_eq!((tree.awaited(), tree.generation()), (1, Generation(2)));
        // Its supersession is any member's in turn, and so is its part.
        let third = redigested(&tree);
        let again = rotation_in(&tree, WRITER, &[], 0, third);
        assert_eq!(tree.clone().append(&again, &identity), Ok(Version(8)));
        let last = by(
            &tree,
            WRITER,
            Body::Redigest {
                digests: some(&second, &[12, 20]),
            },
        );
        assert_eq!(tree.append(&last, &identity), Ok(Version(8)));
        assert_eq!((tree.awaited(), tree.generation()), (0, Generation(2)));
        assert_eq!(tree.holder(Node::ROOT, second[&Node(12)]), Some(Node(12)));
        // Nothing awaited, a rotation is a manager's again.
        let after = rotation_in(&tree, READER, &[], 0, redigested(&tree));
        assert_eq!(
            tree.append(&after, &identity),
            Err(Refused::Unauthorised { account: READER })
        );
    }

    /// Verifies: REQ-DRIVE-5, REQ-DRIVE-8. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_manager_s_supersession_closes_a_rotation_to_readers() {
        // Technique: a wedge attempt by a reader -- the writer's exclusion
        // as deleted, the reader's restart of it, the manager's
        // supersession, then the reader superseding and writing a part
        // again; oracle: drivemodel-review2.md finding 1.
        let mut tree = three();
        appended(&mut tree, folder(12, at(0, 0), 4));
        let identity = Deleted(vec![WRITER]);
        let first = redigested(&tree);
        let exclusion = rotation_in(&tree, READER, &[(WRITER, true)], 2, some(&first, &[10]));
        assert_eq!(tree.append(&exclusion, &identity), Ok(Version(5)));
        let second = redigested(&tree);
        let restart = rotation_in(&tree, READER, &[], 3, some(&second, &[10]));
        assert_eq!(tree.append(&restart, &identity), Ok(Version(6)));
        let third = redigested(&tree);
        let closing = rotation_in(&tree, MANAGER, &[], 1, some(&third, &[10, 11]));
        assert_eq!(tree.append(&closing, &identity), Ok(Version(7)));
        assert_eq!((tree.awaited(), tree.generation()), (1, Generation(3)));
        // Neither the reader's supersession nor her part counts now.
        let again = rotation_in(&tree, READER, &[], 0, redigested(&tree));
        assert_eq!(
            tree.clone().append(&again, &identity),
            Err(Refused::Unauthorised { account: READER })
        );
        let last = |account| {
            by(
                &tree,
                account,
                Body::Redigest {
                    digests: some(&third, &[12, 20]),
                },
            )
        };
        assert_eq!(
            tree.clone().append(&last(READER), &identity),
            Err(Refused::Unauthorised { account: READER })
        );
        let manager_s = last(MANAGER);
        assert_eq!(tree.append(&manager_s, &identity), Ok(Version(8)));
        assert_eq!((tree.awaited(), tree.generation()), (0, Generation(3)));
        assert_eq!(tree.holder(Node::ROOT, third[&Node(12)]), Some(Node(12)));
    }

    /// Verifies: REQ-DRIVE-10. Technique: state-transition, partition. Oracle: specification.
    #[test]
    fn a_space_whose_managers_are_all_deleted_keeps_its_writers_without_one() {
        // Technique: the only manager deleted and excluded by the writer,
        // then every act of the space's members tried; oracle: the
        // coordinator's ruling 2 on drivemodel-review2.md decision 5, (a).
        let mut tree = three();
        let identity = Deleted(vec![MANAGER]);
        let exclusion = rotation_with(&tree, WRITER, &[(MANAGER, true)], redigested(&tree));
        assert_eq!(tree.append(&exclusion, &identity), Ok(Version(4)));
        assert_eq!(
            tree.members(),
            &BTreeMap::from([(WRITER, Role::Write), (READER, Role::Read)])
        );
        // The writer writes every node but the root.
        assert_eq!(appended(&mut tree, file(30, at(10, 1), 9)), Version(5));
        assert_eq!(
            appended(&mut tree, Body::Delete { node: at(30, 5) }),
            Version(6)
        );
        assert_eq!(
            appended(&mut tree, Body::Restore { node: at(30, 6) }),
            Version(7)
        );
        // Nobody gives a role, rotates or takes a member out, or deletes
        // the root.
        let grant = Body::Member {
            account: Account(4),
            role: Role::Manage,
        };
        assert_eq!(
            refused(&mut tree, WRITER, grant),
            Refused::Unauthorised { account: WRITER }
        );
        for excluded in [&[][..], &[(READER, false)][..]] {
            let rotation = rotation_with(&tree, WRITER, excluded, redigested(&tree));
            assert_eq!(
                tree.clone().append(&rotation, &identity),
                Err(Refused::Unauthorised { account: WRITER })
            );
        }
        assert_eq!(
            refused(&mut tree, WRITER, Body::Delete { node: at(0, 0) }),
            Refused::Unmanaged { account: WRITER }
        );
        // A further person deleted is still excluded, by any member left.
        let identity = Deleted(vec![MANAGER, READER]);
        let further = rotation_with(&tree, WRITER, &[(READER, true)], redigested(&tree));
        assert_eq!(tree.append(&further, &identity), Ok(Version(8)));
        assert_eq!(tree.members(), &BTreeMap::from([(WRITER, Role::Write)]));
    }

    /// A name of its own for `node` under the digest key of `generation`.
    fn numbered(node: u128, generation: u8) -> Name {
        let bytes = node.to_le_bytes();
        let mut digest = [generation; 32];
        digest[..16].copy_from_slice(&bytes);
        Name {
            sealed: SealedName::new(bytes.to_vec()).expect("sixteen bytes"),
            digest: NameDigest(digest),
        }
    }

    /// Verifies: REQ-DRIVE-2, REQ-DRIVE-5, REQ-DRIVE-18. Technique: boundary, scenario. Oracle: specification, relation.
    #[test]
    fn a_rotation_whose_digests_pass_a_ledger_s_entry_is_taken_in_its_parts() {
        // Technique: a space of a thousand nodes, whose rotation's digests
        // pass LONGEST, rotated in the parts its writer makes, and the log
        // folded again; oracle: atomos-ledger's bundle (0307) and the
        // coordinator's ruling on drivemodel-interdiff1.md finding 1, (a).
        let mut tree = shared();
        let mut log = Vec::new();
        for node in 1..=1_000 {
            let entry = by(
                &tree,
                WRITER,
                Body::Create {
                    node: Node(node),
                    parent: at(0, 0),
                    name: numbered(node, 0),
                    form: Form::Folder,
                },
            );
            tree.append(&entry, &NoneDeleted).expect("the space grows");
            log.push(entry);
        }
        let digests: BTreeMap<Node, NameDigest> = (1..=1_000)
            .map(|node| (Node(node), numbered(node, 1).digest))
            .collect();
        let whole = rotation_with(&tree, MANAGER, &[], digests);
        let length = whole.statement().expect("a statement").bytes().len();
        assert!(length > LONGEST, "{length}");
        let parts = whole.parted(LONGEST - 8 * 1024).expect("in parts");
        assert!(parts.len() > 1);
        for (taken, part) in parts.iter().enumerate() {
            assert_eq!(
                tree.awaited(),
                u64::try_from((parts.len() - taken) % parts.len()).expect("few")
            );
            let length = part.statement().expect("a statement").bytes().len();
            assert!(length <= LONGEST, "{length}");
            tree.append(part, &NoneDeleted).expect("a part holds");
            log.push(part.clone());
        }
        assert_eq!((tree.awaited(), tree.generation()), (0, Generation(1)));
        assert_eq!(
            tree.holder(Node::ROOT, numbered(7, 1).digest),
            Some(Node(7))
        );
        assert_eq!(tree.holder(Node::ROOT, numbered(7, 0).digest), None);
        let founders = shared().members().clone();
        let folded = Tree::fold(SPACE, Class::Shared, founders, &NoneDeleted, &log);
        assert_eq!((folded.uncounted, folded.tree), (Vec::new(), tree));
    }

    /// Verifies: REQ-DRIVE-3, REQ-DRIVE-20. Technique: boundary. Oracle: specification.
    #[test]
    fn a_base_the_node_never_had_or_its_author_never_saw_is_refused_as_ahead() {
        // Technique: boundary values of the base against the node's
        // version and the checkpoint seen; oracle: the review's finding 5,
        // a base ahead is no conflict but an entry that cannot be.
        let mut tree = three();
        let content = Content {
            object: Object([1; 32]),
            size: 1,
        };
        let change = |base| Body::Change {
            node: at(20, base),
            content,
        };
        assert_eq!(
            refused(&mut tree, WRITER, change(4)),
            Refused::Ahead {
                node: Node(20),
                base: Version(4)
            }
        );
        let mut unseen = by(&tree, WRITER, change(3));
        unseen.after.size = 2;
        assert_eq!(
            tree.append(&unseen, &NoneDeleted),
            Err(Refused::Ahead {
                node: Node(20),
                base: Version(3)
            })
        );
        assert_eq!(
            refused(&mut tree, WRITER, change(2)),
            Refused::Stale {
                node: Node(20),
                current: Version(3)
            }
        );
        assert_eq!(appended(&mut tree, change(3)), Version(4));
    }

    /// Verifies: REQ-DRIVE-9. Technique: decision-table. Oracle: specification.
    #[test]
    fn only_a_manager_deletes_or_restores_a_space_s_root() {
        // Technique: decision table of role against the root's deletion;
        // oracle: drivestudy-report.md §4.6, a non-manager's delete of a
        // shared root is her leaving it.
        let mut tree = three();
        let delete = Body::Delete { node: at(0, 0) };
        assert_eq!(
            refused(&mut tree, WRITER, delete.clone()),
            Refused::Unmanaged { account: WRITER }
        );
        assert_eq!(
            refused(&mut tree, READER, delete.clone()),
            Refused::Unauthorised { account: READER }
        );
        let entry = by(&tree, MANAGER, delete);
        assert_eq!(tree.append(&entry, &NoneDeleted), Ok(Version(4)));
        assert_eq!(
            refused(&mut tree, WRITER, file(30, at(0, 4), 5)),
            Refused::Deleted { node: Node::ROOT }
        );
        let restore = Body::Restore { node: at(0, 4) };
        assert_eq!(
            refused(&mut tree, WRITER, restore.clone()),
            Refused::Unmanaged { account: WRITER }
        );
        let entry = by(&tree, MANAGER, restore);
        assert_eq!(tree.append(&entry, &NoneDeleted), Ok(Version(5)));
        for body in [
            Body::Move {
                node: at(0, 5),
                parent: at(10, 1),
            },
            Body::Rename {
                node: at(0, 5),
                parent: at(0, 5),
                name: called(8),
            },
        ] {
            assert_eq!(refused(&mut tree, WRITER, body), Refused::Root);
        }
    }

    /// Verifies: REQ-DRIVE-5. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_second_node_of_a_taken_name_is_refused_by_its_digest() {
        // Technique: decision table, one case per kind that names a node;
        // oracle: one name per folder (drivestudy-report.md §4.4).
        let mut tree = three();
        let taken = Refused::Taken {
            parent: Node::ROOT,
            holder: Node(10),
        };
        assert_eq!(refused(&mut tree, WRITER, file(30, at(0, 0), 1)), taken);
        assert_eq!(
            refused(
                &mut tree,
                WRITER,
                Body::Rename {
                    node: at(11, 2),
                    parent: at(0, 0),
                    name: called(1)
                }
            ),
            taken
        );
        appended(&mut tree, file(21, at(11, 2), 3));
        assert_eq!(
            refused(
                &mut tree,
                WRITER,
                Body::Move {
                    node: at(21, 4),
                    parent: at(10, 1)
                }
            ),
            Refused::Taken {
                parent: Node(10),
                holder: Node(20)
            }
        );
        appended(&mut tree, Body::Delete { node: at(20, 3) });
        appended(
            &mut tree,
            Body::Move {
                node: at(21, 4),
                parent: at(10, 1),
            },
        );
        assert_eq!(
            refused(&mut tree, WRITER, Body::Restore { node: at(20, 5) }),
            Refused::Taken {
                parent: Node(10),
                holder: Node(21)
            }
        );
        // The same name again in the same folder, and the same folder
        // again, are no conflict with itself.
        appended(
            &mut tree,
            Body::Rename {
                node: at(21, 6),
                parent: at(10, 1),
                name: called(3),
            },
        );
        appended(
            &mut tree,
            Body::Move {
                node: at(21, 7),
                parent: at(10, 1),
            },
        );
    }

    /// Verifies: REQ-DRIVE-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_move_into_its_own_subtree_is_refused_as_a_cycle() {
        // Technique: boundary values of the cycle's length (itself, its
        // child, its grandchild); oracle: no cycle (drivestudy-report.md
        // §4.6).
        let mut tree = three();
        appended(&mut tree, folder(12, at(10, 1), 4));
        appended(&mut tree, folder(13, at(12, 4), 5));
        for parent in [at(10, 1), at(12, 4), at(13, 5)] {
            assert_eq!(
                refused(
                    &mut tree,
                    WRITER,
                    Body::Move {
                        node: at(10, 1),
                        parent
                    }
                ),
                Refused::Cycle { node: Node(10) }
            );
        }
        appended(
            &mut tree,
            Body::Move {
                node: at(13, 5),
                parent: at(11, 2),
            },
        );
        appended(
            &mut tree,
            Body::Move {
                node: at(10, 1),
                parent: at(13, 6),
            },
        );
        assert_eq!(
            tree.node(Node(12)).map(|placed| placed.parent),
            Some(Node(10))
        );
    }

    /// Verifies: REQ-DRIVE-20. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_deleted_node_is_only_restored_and_nothing_is_made_or_moved_into_it() {
        // Technique: decision table of each kind against a node in the
        // trash; oracle: this module's rules.
        let mut tree = three();
        appended(&mut tree, Body::Delete { node: at(10, 1) });
        let content = Content {
            object: Object([1; 32]),
            size: 1,
        };
        let deleted = Refused::Deleted { node: Node(10) };
        for body in [
            file(30, at(10, 4), 5),
            Body::Move {
                node: at(11, 2),
                parent: at(10, 4),
            },
            Body::Move {
                node: at(10, 4),
                parent: at(11, 2),
            },
            Body::Rename {
                node: at(10, 4),
                parent: at(0, 0),
                name: called(9),
            },
            Body::Delete { node: at(10, 4) },
        ] {
            assert_eq!(refused(&mut tree, WRITER, body), deleted);
        }
        // Below the deleted folder, the file is acted on as any node: a
        // rename where it lies, a change kept in the trash, and a move out
        // of it that lives on.
        appended(
            &mut tree,
            Body::Rename {
                node: at(20, 3),
                parent: at(10, 4),
                name: called(7),
            },
        );
        appended(
            &mut tree,
            Body::Change {
                node: at(20, 5),
                content,
            },
        );
        appended(
            &mut tree,
            Body::Move {
                node: at(20, 6),
                parent: at(11, 2),
            },
        );
        appended(&mut tree, Body::Delete { node: at(20, 7) });
        assert_eq!(
            refused(
                &mut tree,
                WRITER,
                Body::Change {
                    node: at(20, 8),
                    content
                }
            ),
            Refused::Deleted { node: Node(20) }
        );
        assert_eq!(
            refused(&mut tree, WRITER, Body::Restore { node: at(11, 2) }),
            Refused::Live { node: Node(11) }
        );
    }

    /// Verifies: REQ-DRIVE-20. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_node_is_named_and_changed_only_as_what_it_is() {
        // Technique: decision table of each shape against the kinds that
        // name one; oracle: this module's rules.
        let mut tree = three();
        let content = Content {
            object: Object([1; 32]),
            size: 1,
        };
        assert_eq!(
            refused(&mut tree, WRITER, file(30, at(20, 3), 5)),
            Refused::Folder { node: Node(20) }
        );
        assert_eq!(
            refused(
                &mut tree,
                WRITER,
                Body::Change {
                    node: at(10, 1),
                    content
                }
            ),
            Refused::File { node: Node(10) }
        );
        assert_eq!(
            refused(
                &mut tree,
                WRITER,
                Body::Rename {
                    node: at(20, 3),
                    parent: at(11, 2),
                    name: called(9)
                }
            ),
            Refused::Elsewhere { node: Node(20) }
        );
        assert_eq!(
            refused(&mut tree, WRITER, folder(20, at(0, 0), 9)),
            Refused::Exists { node: Node(20) }
        );
        assert_eq!(
            refused(&mut tree, WRITER, folder(0, at(0, 0), 9)),
            Refused::Exists { node: Node::ROOT }
        );
    }

    /// Verifies: REQ-DRIVE-10, REQ-DRIVE-20. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_of_another_space_generation_or_unseen_checkpoint_is_refused() {
        // Technique: equivalence partitioning of the envelope; oracle: this
        // module's order of rules.
        let mut tree = three();
        let mut entry = by(&tree, WRITER, file(30, at(0, 0), 5));
        entry.space = Space(2);
        assert_eq!(tree.append(&entry, &NoneDeleted), Err(Refused::Space));
        entry.space = SPACE;
        entry.generation = Generation(1);
        assert_eq!(
            tree.append(&entry, &NoneDeleted),
            Err(Refused::Generation {
                named: Generation(1),
                wanted: Generation(0)
            })
        );
        entry.generation = Generation(0);
        entry.after = Seen {
            size: 4,
            root: [0; 32],
        };
        assert_eq!(
            tree.append(&entry, &NoneDeleted),
            Err(Refused::Unseen { after: 4, size: 3 })
        );
        entry.after.size = 3;
        assert_eq!(tree.append(&entry, &NoneDeleted), Ok(Version(4)));
    }

    /// Verifies: REQ-DRIVE-10, REQ-DRIVE-15. Technique: state-transition, decision-table. Oracle: specification.
    #[test]
    fn a_rotation_takes_the_next_generation_and_excludes_whom_it_names() {
        // Technique: state transition and decision table of who rotates;
        // oracle: the automatic exclusion of a verified leaver
        // (D-20261229-2306-2) and the manager's rotation.
        let mut tree = three();
        let leaver = Deleted(vec![READER]);
        let mut by_writer = rotation(&tree, WRITER, &[(READER, true)]);
        by_writer.generation = Generation(0);
        assert_eq!(
            tree.append(&by_writer, &leaver),
            Err(Refused::Generation {
                named: Generation(0),
                wanted: Generation(1)
            })
        );
        let bare = rotation(&tree, WRITER, &[(READER, false)]);
        assert_eq!(
            tree.append(&bare, &leaver),
            Err(Refused::Unauthorised { account: WRITER })
        );
        let plain = rotation(&tree, WRITER, &[]);
        assert_eq!(
            tree.append(&plain, &leaver),
            Err(Refused::Unauthorised { account: WRITER })
        );
        let exclusion = rotation(&tree, WRITER, &[(READER, true)]);
        assert_eq!(tree.append(&exclusion, &leaver), Ok(Version(4)));
        assert_eq!(
            (tree.generation(), tree.members().get(&READER)),
            (Generation(1), None)
        );
        let again = rotation(&tree, MANAGER, &[(READER, false)]);
        assert_eq!(
            tree.append(&again, &leaver),
            Err(Refused::Outsider { account: READER })
        );
        let renewal = rotation(&tree, MANAGER, &[]);
        assert_eq!(tree.append(&renewal, &NoneDeleted), Ok(Version(5)));
        let mut written = by(&tree, WRITER, file(30, at(0, 0), 5));
        written.generation = Generation(1);
        assert_eq!(
            tree.append(&written, &NoneDeleted),
            Err(Refused::Generation {
                named: Generation(1),
                wanted: Generation(2)
            })
        );
        let mut last = Tree::new(SPACE, Class::Personal(MANAGER), BTreeMap::new());
        last.generation = Generation(u32::MAX);
        let mut beyond = by(
            &last,
            MANAGER,
            Body::Rotate {
                excluded: BTreeMap::new(),
                parts: 0,
                digests: BTreeMap::new(),
            },
        );
        beyond.generation = Generation(0);
        assert_eq!(
            last.append(&beyond, &NoneDeleted),
            Err(Refused::Generation {
                named: Generation(0),
                wanted: Generation(u32::MAX)
            })
        );
    }

    /// Verifies: REQ-DRIVE-17. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_personal_space_has_its_person_alone_and_takes_the_mounts() {
        // Technique: decision table of the space's class against a
        // member's entry and a mount; oracle: drivestudy-report.md §4.3,
        // a shared folder is a space of its own mounted in a person's tree.
        let mut own = Tree::new(
            SPACE,
            Class::Personal(MANAGER),
            BTreeMap::from([(WRITER, Role::Write)]),
        );
        assert_eq!(own.members(), &BTreeMap::from([(MANAGER, Role::Manage)]));
        let member = by(
            &own,
            MANAGER,
            Body::Member {
                account: WRITER,
                role: Role::Read,
            },
        );
        assert_eq!(own.append(&member, &NoneDeleted), Err(Refused::Personal));
        let mount = |target| Body::Mount {
            node: Node(40),
            parent: at(0, 0),
            name: called(6),
            target,
        };
        let entry = by(&own, MANAGER, mount(SPACE));
        assert_eq!(own.append(&entry, &NoneDeleted), Err(Refused::Mount));
        let entry = by(&own, MANAGER, mount(Space(2)));
        assert_eq!(own.append(&entry, &NoneDeleted), Ok(Version(1)));
        assert_eq!(
            own.node(Node(40)).map(|placed| placed.shape),
            Some(Shape::Mount(Space(2)))
        );
        assert_eq!(
            own.append(&entry, &NoneDeleted),
            Err(Refused::Exists { node: Node(40) })
        );
        let mut tree = three();
        assert_eq!(refused(&mut tree, WRITER, mount(Space(2))), Refused::Mount);
    }

    /// Verifies: REQ-DRIVE-2, REQ-DRIVE-8. Technique: scenario. Oracle: specification.
    #[test]
    fn a_reader_counts_what_holds_and_keeps_the_position_of_what_does_not() {
        // Technique: a log with entries a server should have refused;
        // oracle: validity by log position (drivestudy-report.md §4.3).
        let tree = shared();
        let mut entries = [
            by(&tree, WRITER, folder(10, at(0, 0), 1)),
            by(&tree, READER, folder(11, at(0, 0), 2)),
            by(&tree, WRITER, file(20, at(10, 1), 3)),
        ];
        entries[2].after.size = 2;
        let founders = tree.members().clone();
        let folded = Tree::fold(SPACE, Class::Shared, founders, &NoneDeleted, &entries);
        assert_eq!(
            folded.uncounted,
            [(1, Refused::Unauthorised { account: READER })]
        );
        assert_eq!(folded.tree.size(), 3);
        assert_eq!(
            folded.tree.node(Node(20)).map(|placed| placed.version),
            Some(Version(3))
        );
        assert_eq!(folded.tree.node(Node(11)), None);
    }
}
