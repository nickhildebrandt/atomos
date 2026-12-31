// SPDX-License-Identifier: Apache-2.0

//! What the drive model's test targets share: the small world the
//! exhaustive histories start from, the entries a device makes from what it
//! saw, and the oracle every append is held to -- a reference computed by
//! scanning the accepted log, never by the tree under test.

#![allow(
    dead_code,
    reason = "each test target uses a part of the shared helpers, and dead_code fires in the targets that do not"
)]

use std::collections::{BTreeMap, BTreeSet};

use atomos_drive_model::drive::{self, Drive};
use atomos_drive_model::entry::{Based, Body, Content, Entry, Form, Name, Role};
use atomos_drive_model::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
use atomos_drive_model::sealed::{NameDigest, Object, SealedName};
use atomos_drive_model::tree::{Class, Placed, Refused, Shape, Tree};

/// Anna, who manages the shared space.
pub(crate) const ANNA: Account = Account(1);
/// Ben, who writes in it.
pub(crate) const BEN: Account = Account(2);

/// The three devices: Anna's two and Ben's one.
pub(crate) const DEVICES: [Device; 3] = [Device(1), Device(2), Device(3)];

/// Anna's personal space.
pub(crate) const ANNAS: Space = Space(1);
/// The space Anna shares with Ben.
pub(crate) const SHARED: Space = Space(2);
/// Ben's personal space.
pub(crate) const BENS: Space = Space(3);

/// Folder A of the shared space, in its root.
pub(crate) const A: Node = Node(10);
/// Folder B, in the root.
pub(crate) const B: Node = Node(11);
/// File X, in A.
pub(crate) const X: Node = Node(20);
/// File Y, in A, in the trash.
pub(crate) const Y: Node = Node(21);

/// Whose a device is.
#[must_use]
pub(crate) fn owner(device: Device) -> Account {
    if device == DEVICES[2] { BEN } else { ANNA }
}

/// The personal space of `account`.
#[must_use]
pub(crate) fn own_space(account: Account) -> Space {
    if account == BEN { BENS } else { ANNAS }
}

/// A name whose sealed bytes and digest are `byte`, under the digest key
/// of generation nought.
#[must_use]
pub(crate) fn name(byte: u8) -> Name {
    named_in(byte, Generation(0))
}

/// The digest of the name `byte` under the digest key of `generation`:
/// one name, one digest in a generation, another in the next.
#[must_use]
pub(crate) fn keyed(byte: u8, generation: Generation) -> NameDigest {
    let mut digest = [byte; 32];
    digest[0] ^= u8::try_from(generation.0 * 0x10).expect("a few generations");
    NameDigest(digest)
}

/// The name `byte` sealed and digested under `generation`.
#[must_use]
pub(crate) fn named_in(byte: u8, generation: Generation) -> Name {
    Name {
        sealed: SealedName::new(vec![byte]).expect("one byte is a sealed name"),
        digest: keyed(byte, generation),
    }
}

/// Every node of `tree` but the root, with its name's digest under
/// `generation`: what a rotation to it carries.
#[must_use]
pub(crate) fn digests_under(tree: &Tree, generation: Generation) -> BTreeMap<Node, NameDigest> {
    tree.nodes()
        .filter_map(|(node, placed)| {
            let byte = *placed.name.as_ref()?.sealed.bytes().first()?;
            Some((node, keyed(byte, generation)))
        })
        .collect()
}

/// A file's content, told apart by `byte`.
#[must_use]
pub(crate) fn content(byte: u8) -> Content {
    Content {
        object: Object([byte; 32]),
        size: 4096,
    }
}

/// The shared space's first members.
#[must_use]
pub(crate) fn founders() -> BTreeMap<Account, Role> {
    BTreeMap::from([(ANNA, Role::Manage), (BEN, Role::Write)])
}

/// The class and first members of `space`.
#[must_use]
pub(crate) fn founding(space: Space) -> (Class, BTreeMap<Account, Role>) {
    match space {
        ANNAS => (Class::Personal(ANNA), BTreeMap::new()),
        BENS => (Class::Personal(BEN), BTreeMap::new()),
        _ => (Class::Shared, founders()),
    }
}

/// `body` in `space` by `device`, from what `view` holds of the space: its
/// generation -- the next for a rotation -- and its size as the checkpoint
/// seen.
#[must_use]
pub(crate) fn made(view: &Drive, space: Space, device: Device, body: Body) -> Entry {
    let tree = view.tree(space).expect("a space of the world");
    let generation = match body {
        Body::Rotate { .. } => tree.generation().next().expect("a next generation"),
        _ => tree.generation(),
    };
    Entry {
        space,
        generation,
        account: owner(device),
        device,
        after: Seen {
            size: tree.size(),
            root: [0; 32],
        },
        body,
    }
}

/// `node` of `space` with its version as `view` holds it: nought where it
/// is not there.
#[must_use]
pub(crate) fn seen_at(view: &Drive, space: Space, node: Node) -> Based {
    let base = view
        .tree(space)
        .and_then(|tree| tree.node(node))
        .map_or(Version(0), |placed| placed.version);
    Based { node, base }
}

/// What a device means to do, which it writes as an entry from what it saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Intent {
    /// A new version of X.
    ChangeX,
    /// A new version of Y, which is in the trash.
    ChangeY,
    /// X into B.
    MoveXToB,
    /// A into B.
    MoveAToB,
    /// B into A.
    MoveBToA,
    /// X named anew in its folder, by a name of the device's own.
    RenameX,
    /// B named as A is, in the root.
    RenameBAsA,
    /// A new file in A, of one name whoever makes it.
    CreateFile,
    /// A new folder in B, of the device's own name.
    CreateFolder,
    /// X into the trash.
    DeleteX,
    /// A, with X below it, into the trash.
    DeleteA,
    /// Y out of the trash.
    RestoreY,
    /// The shared space's root into the trash.
    DeleteRoot,
    /// Ben a reader.
    GrantBenRead,
    /// Ben no member: a rotation that excludes him.
    RemoveBen,
    /// The space's key renewed.
    Rotate,
    /// The shared space shown in the author's personal space.
    Mount,
}

impl Intent {
    /// Every intent.
    pub(crate) const ALL: [Intent; 17] = [
        Intent::ChangeX,
        Intent::ChangeY,
        Intent::MoveXToB,
        Intent::MoveAToB,
        Intent::MoveBToA,
        Intent::RenameX,
        Intent::RenameBAsA,
        Intent::CreateFile,
        Intent::CreateFolder,
        Intent::DeleteX,
        Intent::DeleteA,
        Intent::RestoreY,
        Intent::DeleteRoot,
        Intent::GrantBenRead,
        Intent::RemoveBen,
        Intent::Rotate,
        Intent::Mount,
    ];
}

/// The entry `device` writes for `intent` from what `view` holds.
#[must_use]
pub(crate) fn written(view: &Drive, device: Device, intent: Intent) -> Entry {
    let at = |node| seen_at(view, SHARED, node);
    let shared = view.tree(SHARED).expect("the shared space");
    let generation = shared.generation();
    let name = |byte| named_in(byte, generation);
    let next = generation.next().expect("a next generation");
    // A number of the device's own, for what it makes and names.
    let own = u8::try_from(device.0).expect("a small device");
    let body = match intent {
        Intent::ChangeX => Body::Change {
            node: at(X),
            content: content(own),
        },
        Intent::ChangeY => Body::Change {
            node: at(Y),
            content: content(own),
        },
        Intent::MoveXToB => Body::Move {
            node: at(X),
            parent: at(B),
        },
        Intent::MoveAToB => Body::Move {
            node: at(A),
            parent: at(B),
        },
        Intent::MoveBToA => Body::Move {
            node: at(B),
            parent: at(A),
        },
        Intent::RenameX => {
            let parent = view
                .tree(SHARED)
                .and_then(|tree| tree.node(X))
                .map_or(A, |placed| placed.parent);
            Body::Rename {
                node: at(X),
                parent: at(parent),
                name: name(50 + own),
            }
        }
        Intent::RenameBAsA => Body::Rename {
            node: at(B),
            parent: at(Node::ROOT),
            name: name(1),
        },
        Intent::CreateFile => Body::Create {
            node: Node(100 + u128::from(own)),
            parent: at(A),
            name: name(6),
            form: Form::File(content(own)),
        },
        Intent::CreateFolder => Body::Create {
            node: Node(200 + u128::from(own)),
            parent: at(B),
            name: name(60 + own),
            form: Form::Folder,
        },
        Intent::DeleteX => Body::Delete { node: at(X) },
        Intent::DeleteA => Body::Delete { node: at(A) },
        Intent::RestoreY => Body::Restore { node: at(Y) },
        Intent::DeleteRoot => Body::Delete {
            node: at(Node::ROOT),
        },
        Intent::GrantBenRead => Body::Member {
            account: BEN,
            role: Role::Read,
        },
        Intent::RemoveBen => Body::Rotate {
            excluded: BTreeMap::from([(BEN, None)]),
            parts: 0,
            digests: digests_under(shared, next),
        },
        Intent::Rotate => Body::Rotate {
            excluded: BTreeMap::new(),
            parts: 0,
            digests: digests_under(shared, next),
        },
        Intent::Mount => {
            let space = own_space(owner(device));
            let own_generation = view.tree(space).expect("a personal space").generation();
            let body = Body::Mount {
                node: Node(300 + u128::from(own)),
                parent: seen_at(view, space, Node::ROOT),
                name: named_in(70, own_generation),
                target: SHARED,
            };
            return made(view, space, device, body);
        }
    };
    made(view, SHARED, device, body)
}

/// The world every history starts from: the three spaces opened, and the
/// shared space's five nodes made by Anna's first device -- Y deleted -- and
/// the log of each space's accepted entries.
#[must_use]
pub(crate) fn world() -> (Drive, BTreeMap<Space, Vec<Entry>>) {
    let mut drive = Drive::new();
    let mut logs = BTreeMap::new();
    for space in [ANNAS, SHARED, BENS] {
        let (class, founders) = founding(space);
        drive
            .open(space, class, founders)
            .expect("a new space opens");
        logs.insert(space, Vec::new());
    }
    let device = DEVICES[0];
    let steps: [fn(&Drive) -> Body; 5] = [
        |_| Body::Create {
            node: A,
            parent: Based {
                node: Node::ROOT,
                base: Version(0),
            },
            name: name(1),
            form: Form::Folder,
        },
        |_| Body::Create {
            node: B,
            parent: Based {
                node: Node::ROOT,
                base: Version(0),
            },
            name: name(2),
            form: Form::Folder,
        },
        |view| Body::Create {
            node: X,
            parent: seen_at(view, SHARED, A),
            name: name(3),
            form: Form::File(content(3)),
        },
        |view| Body::Create {
            node: Y,
            parent: seen_at(view, SHARED, A),
            name: name(4),
            form: Form::File(content(4)),
        },
        |view| Body::Delete {
            node: seen_at(view, SHARED, Y),
        },
    ];
    for step in steps {
        let entry = made(&drive, SHARED, device, step(&drive));
        drive.append(&entry).expect("the world's entries hold");
        logs.entry(SHARED).or_insert_with(Vec::new).push(entry);
    }
    (drive, logs)
}

/// The reference's view of a space's log: every answer computed by
/// scanning the accepted entries from the first, never by the tree under
/// test, and every verdict judged by the rules as the specification orders
/// them (REQ-DRIVE-20) -- a second model, written apart from the first.
pub(crate) struct Reference<'a> {
    space: Space,
    founders: BTreeMap<Account, Role>,
    class: Class,
    log: &'a [Entry],
}

impl<'a> Reference<'a> {
    /// The reference of `space`'s accepted `log`.
    #[must_use]
    pub(crate) fn of(space: Space, log: &'a [Entry]) -> Reference<'a> {
        let (class, founders) = founding(space);
        Reference {
            space,
            founders,
            class,
            log,
        }
    }

    /// The log's entries with their positions, from one.
    fn positions(&self) -> impl Iterator<Item = (u64, &'a Entry)> {
        (1..).zip(self.log)
    }

    /// `node` as the log leaves it: each of its parts set by the last entry
    /// that set it, its version the position of the last that changed it.
    #[must_use]
    pub(crate) fn placed(&self, node: Node) -> Option<Placed> {
        let mut placed = (node == Node::ROOT).then_some(Placed {
            parent: Node::ROOT,
            name: None,
            shape: Shape::Folder,
            version: Version(0),
            deleted: false,
        });
        for (position, entry) in self.positions() {
            let version = Version(position);
            match &entry.body {
                Body::Create {
                    node: made,
                    parent,
                    name,
                    form,
                } if *made == node => {
                    let shape = match form {
                        Form::File(content) => Shape::File(*content),
                        Form::Folder => Shape::Folder,
                    };
                    placed = Some(Placed {
                        parent: parent.node,
                        name: Some(name.clone()),
                        shape,
                        version,
                        deleted: false,
                    });
                }
                Body::Mount {
                    node: made,
                    parent,
                    name,
                    target,
                } if *made == node => {
                    placed = Some(Placed {
                        parent: parent.node,
                        name: Some(name.clone()),
                        shape: Shape::Mount(*target),
                        version,
                        deleted: false,
                    });
                }
                Body::Change {
                    node: changed,
                    content,
                } if changed.node == node => {
                    placed = placed.map(|kept| Placed {
                        shape: Shape::File(*content),
                        version,
                        ..kept
                    });
                }
                Body::Move {
                    node: moved,
                    parent,
                } if moved.node == node => {
                    placed = placed.map(|kept| Placed {
                        parent: parent.node,
                        version,
                        ..kept
                    });
                }
                Body::Rename {
                    node: renamed,
                    name,
                    ..
                } if renamed.node == node => {
                    placed = placed.map(|kept| Placed {
                        name: Some(name.clone()),
                        version,
                        ..kept
                    });
                }
                Body::Delete { node: put } | Body::Restore { node: put } if put.node == node => {
                    let deleted = matches!(entry.body, Body::Delete { .. });
                    placed = placed.map(|kept| Placed {
                        deleted,
                        version,
                        ..kept
                    });
                }
                // A rotation gives the name a new digest, and leaves the
                // node's version as it was.
                Body::Rotate { digests, .. } => {
                    if let (
                        Some(Placed {
                            name: Some(name), ..
                        }),
                        Some(digest),
                    ) = (placed.as_mut(), digests.get(&node))
                    {
                        name.digest = *digest;
                    }
                }
                _ => {}
            }
        }
        placed
    }

    /// Every node the log made, the root among them.
    fn nodes(&self) -> BTreeSet<Node> {
        let mut nodes = BTreeSet::from([Node::ROOT]);
        for entry in self.log {
            if let Body::Create { node, .. } | Body::Mount { node, .. } = entry.body {
                nodes.insert(node);
            }
        }
        nodes
    }

    /// The node outside the trash named `digest` in `parent`.
    fn holder(&self, parent: Node, digest: NameDigest) -> Option<Node> {
        self.nodes().into_iter().find(|node| {
            self.placed(*node).is_some_and(|placed| {
                !placed.deleted
                    && placed.parent == parent
                    && *node != Node::ROOT
                    && placed.name.is_some_and(|name| name.digest == digest)
            })
        })
    }

    /// Whether `folder` is `node` or lies below it.
    fn within(&self, folder: Node, node: Node) -> bool {
        let mut above = folder;
        for _ in 0..=self.log.len() {
            if above == node {
                return true;
            }
            if above == Node::ROOT {
                return false;
            }
            above = self
                .placed(above)
                .map_or(Node::ROOT, |placed| placed.parent);
        }
        false
    }

    /// The members and their roles after the log.
    #[must_use]
    pub(crate) fn members(&self) -> BTreeMap<Account, Role> {
        let mut members = match self.class {
            Class::Personal(person) => BTreeMap::from([(person, Role::Manage)]),
            Class::Shared | Class::Project => self.founders.clone(),
        };
        for entry in self.log {
            match &entry.body {
                Body::Member { account, role } => {
                    members.insert(*account, *role);
                }
                Body::Rotate { excluded, .. } => {
                    for account in excluded.keys() {
                        members.remove(account);
                    }
                }
                _ => {}
            }
        }
        members
    }

    /// The generation after the log: one a rotation.
    #[must_use]
    pub(crate) fn generation(&self) -> Generation {
        let rotations = self
            .log
            .iter()
            .filter(|entry| matches!(entry.body, Body::Rotate { .. }))
            .count();
        Generation(u32::try_from(rotations).expect("few rotations"))
    }

    /// Where a folder takes `child` named `digest`: a folder outside the
    /// trash where the name is free.
    fn takes(&self, parent: Node, digest: NameDigest, child: Node) -> Result<(), Refused> {
        let placed = self
            .placed(parent)
            .ok_or(Refused::Missing { node: parent })?;
        if placed.shape != Shape::Folder {
            return Err(Refused::Folder { node: parent });
        }
        if placed.deleted {
            return Err(Refused::Deleted { node: parent });
        }
        self.free(parent, digest, child)
    }

    /// Where no other node outside the trash is named `digest` in `parent`.
    fn free(&self, parent: Node, digest: NameDigest, child: Node) -> Result<(), Refused> {
        match self.holder(parent, digest) {
            Some(holder) if holder != child => Err(Refused::Taken { parent, holder }),
            _ => Ok(()),
        }
    }

    /// The tree's verdict on `entry` at the log's next position, in a
    /// space where nobody is deleted and every rotation comes whole, so
    /// that none awaits a further part.
    fn folded(&self, entry: &Entry) -> Result<Version, Refused> {
        if entry.space != self.space {
            return Err(Refused::Space);
        }
        if let Body::Redigest { .. } = entry.body {
            return Err(Refused::Unrotated);
        }
        let account = entry.account;
        let role = self.members().get(&account).copied();
        let unauthorised = Refused::Unauthorised { account };
        // Nobody is deleted: a statement of a deletion is vouched for by
        // nobody.
        if let Body::Rotate { excluded, .. } = &entry.body
            && let Some((leaver, _)) = excluded.iter().find(|(_, testimony)| testimony.is_some())
        {
            return Err(Refused::Unattested { account: *leaver });
        }
        match &entry.body {
            Body::Member { .. } if matches!(self.class, Class::Personal(_)) => {
                return Err(Refused::Personal);
            }
            Body::Member { .. } | Body::Rotate { .. } if role != Some(Role::Manage) => {
                return Err(unauthorised);
            }
            Body::Member { .. } | Body::Rotate { .. } => {}
            Body::Delete { node } | Body::Restore { node } if node.node == Node::ROOT => match role
            {
                Some(Role::Manage) => {}
                Some(Role::Write) => return Err(Refused::Unmanaged { account }),
                Some(Role::Read) | None => return Err(unauthorised),
            },
            _ if !role.is_some_and(Role::writes) => return Err(unauthorised),
            _ => {}
        }
        let generation = self.generation();
        let wanted = match entry.body {
            Body::Rotate { .. } => Generation(generation.0 + 1),
            _ => generation,
        };
        if entry.generation != wanted {
            return Err(Refused::Generation {
                named: entry.generation,
                wanted,
            });
        }
        let size = u64::try_from(self.log.len()).expect("a short log");
        if entry.after.size > size {
            return Err(Refused::Unseen {
                after: entry.after.size,
                size,
            });
        }
        for based in entry.body.named() {
            match self.placed(based.node) {
                None => return Err(Refused::Missing { node: based.node }),
                Some(placed) if based.base > placed.version || based.base.0 > entry.after.size => {
                    return Err(Refused::Ahead {
                        node: based.node,
                        base: based.base,
                    });
                }
                Some(placed) if placed.version != based.base => {
                    return Err(Refused::Stale {
                        node: based.node,
                        current: placed.version,
                    });
                }
                Some(_) => {}
            }
        }
        self.kind_rules(&entry.body)?;
        Ok(Version(size + 1))
    }

    /// The rules of `body`'s kind, its named nodes there and at their bases.
    fn kind_rules(&self, body: &Body) -> Result<(), Refused> {
        let placed = |node: Node| self.placed(node).ok_or(Refused::Missing { node });
        let live = |node: Node| {
            let placed = placed(node)?;
            if node == Node::ROOT {
                Err(Refused::Root)
            } else if placed.deleted {
                Err(Refused::Deleted { node })
            } else {
                Ok(placed)
            }
        };
        match body {
            Body::Create {
                node, parent, name, ..
            } => {
                if self.placed(*node).is_some() {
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
                if self.placed(*node).is_some() {
                    return Err(Refused::Exists { node: *node });
                }
                self.takes(parent.node, name.digest, *node)
            }
            Body::Change { node, .. } => {
                let changed = placed(node.node)?;
                if !matches!(changed.shape, Shape::File(_)) {
                    return Err(Refused::File { node: node.node });
                }
                if changed.deleted {
                    return Err(Refused::Deleted { node: node.node });
                }
                Ok(())
            }
            Body::Move { node, parent } => {
                let moved = live(node.node)?;
                if self.within(parent.node, node.node) {
                    return Err(Refused::Cycle { node: node.node });
                }
                let name = moved.name.ok_or(Refused::Root)?;
                self.takes(parent.node, name.digest, node.node)
            }
            Body::Rename { node, parent, name } => {
                let renamed = live(node.node)?;
                if renamed.parent != parent.node {
                    return Err(Refused::Elsewhere { node: node.node });
                }
                self.free(parent.node, name.digest, node.node)
            }
            Body::Delete { node } => {
                if placed(node.node)?.deleted {
                    return Err(Refused::Deleted { node: node.node });
                }
                Ok(())
            }
            Body::Restore { node } => {
                let restored = placed(node.node)?;
                if !restored.deleted {
                    return Err(Refused::Live { node: node.node });
                }
                match restored.name {
                    Some(name) => self.free(restored.parent, name.digest, node.node),
                    None => Ok(()),
                }
            }
            Body::Member { account, role } => {
                let mut members = self.members();
                members.insert(*account, *role);
                Self::managed(&members)
            }
            Body::Redigest { .. } => Err(Refused::Unrotated),
            Body::Rotate {
                excluded,
                parts,
                digests,
            } => {
                let mut members = self.members();
                if let Some(account) = excluded
                    .keys()
                    .find(|account| !members.contains_key(account))
                {
                    return Err(Refused::Outsider { account: *account });
                }
                members.retain(|account, _| !excluded.contains_key(account));
                // A rotation that excludes nobody leaves the members as
                // they were.
                if !excluded.is_empty() {
                    Self::managed(&members)?;
                }
                self.digested(digests, *parts)
            }
        }
    }

    /// Whether `members` keep a manager.
    fn managed(members: &BTreeMap<Account, Role>) -> Result<(), Refused> {
        if members.values().any(|role| *role == Role::Manage) {
            Ok(())
        } else {
            Err(Refused::Headless)
        }
    }

    /// Whether a rotation's `digests`, with `parts` further parts to come,
    /// name nodes but the root, each there, no two live nodes of one folder
    /// alike -- scanned node by node in ascending order -- and leave as many
    /// nodes as parts to come, none where none comes.
    fn digested(&self, digests: &BTreeMap<Node, NameDigest>, parts: u64) -> Result<(), Refused> {
        let mut seen: Vec<(Node, NameDigest, Node)> = Vec::new();
        for (node, digest) in digests {
            if *node == Node::ROOT {
                return Err(Refused::Root);
            }
            let placed = self.placed(*node).ok_or(Refused::Missing { node: *node })?;
            if placed.deleted {
                continue;
            }
            if let Some((_, _, holder)) = seen
                .iter()
                .find(|(parent, alike, _)| *parent == placed.parent && alike == digest)
            {
                return Err(Refused::Taken {
                    parent: placed.parent,
                    holder: *holder,
                });
            }
            seen.push((placed.parent, *digest, *node));
        }
        let left = self.nodes().len() - 1 - digests.len();
        let left = u64::try_from(left).expect("a few nodes");
        if parts > left {
            return Err(Refused::Parts { parts, left });
        }
        if parts > 0 {
            return Ok(());
        }
        match self
            .nodes()
            .into_iter()
            .find(|node| *node != Node::ROOT && !digests.contains_key(node))
        {
            Some(node) => Err(Refused::Undigested { node }),
            None => Ok(()),
        }
    }

    /// Whether `tree` is the one the log leaves: every node, the members,
    /// the generation and the size.
    ///
    /// # Errors
    ///
    /// The first part that differs.
    pub(crate) fn holds(&self, tree: &Tree) -> Result<(), String> {
        let nodes = self.nodes();
        if tree.count_nodes() != nodes.len() {
            return Err("the tree holds other nodes than the log made".to_owned());
        }
        for node in nodes {
            if tree.node(node) != self.placed(node).as_ref() {
                return Err(format!("node {node} is not as the log leaves it"));
            }
        }
        if *tree.members() != self.members() || tree.generation() != self.generation() {
            return Err("the members or the generation are not as the log leaves them".to_owned());
        }
        if tree.size() != u64::try_from(self.log.len()).expect("a short log") {
            return Err("the tree's size is not the log's".to_owned());
        }
        Ok(())
    }
}

/// The drive's verdict on `entry`, by the reference of each space's
/// accepted log in `logs`, in a drive where nobody is deleted: every space
/// live and owing nothing.
pub(crate) fn expected(
    logs: &BTreeMap<Space, Vec<Entry>>,
    entry: &Entry,
) -> Result<Version, drive::Refused> {
    if let Body::Mount { target, .. } = entry.body {
        let shown = logs.get(&target).map(|log| Reference::of(target, log));
        let member = shown.is_some_and(|shown| {
            !matches!(shown.class, Class::Personal(_))
                && shown.members().contains_key(&entry.account)
        });
        if !member {
            return Err(drive::Refused::Target { target });
        }
    }
    let space = entry.space;
    let log = logs.get(&space).ok_or(drive::Refused::Unknown { space })?;
    Reference::of(space, log)
        .folded(entry)
        .map_err(drive::Refused::Fold)
}

/// The invariants of a tree: one name per folder, each held in the name
/// table; every node's walk up reaches the root, so no cycle and every node
/// reachable; the root its own folder, named by nothing.
///
/// # Errors
///
/// What does not hold.
pub(crate) fn invariants(tree: &Tree) -> Result<(), String> {
    let mut names: BTreeSet<(Node, NameDigest)> = BTreeSet::new();
    for (node, placed) in tree.nodes() {
        if node == Node::ROOT {
            if placed.parent != Node::ROOT || placed.name.is_some() {
                return Err("the root has a folder or a name".to_owned());
            }
            continue;
        }
        let Some(name) = &placed.name else {
            return Err(format!("node {node} has no name"));
        };
        if !placed.deleted {
            if !names.insert((placed.parent, name.digest)) {
                return Err(format!(
                    "a second node of one name in folder {}",
                    placed.parent
                ));
            }
            if tree.holder(placed.parent, name.digest) != Some(node) {
                return Err(format!("node {node}'s name is not in its folder's names"));
            }
        }
        let parent_shape = tree.node(placed.parent).map(|parent| parent.shape);
        if parent_shape != Some(Shape::Folder) {
            return Err(format!("node {node}'s folder is no folder"));
        }
        let mut above = node;
        let mut steps = 0;
        while above != Node::ROOT {
            above = tree.node(above).map_or(Node::ROOT, |placed| placed.parent);
            steps += 1;
            if steps > tree.count_nodes() {
                return Err(format!("node {node} lies on a cycle"));
            }
        }
    }
    Ok(())
}

/// The oracle of one append: `entry` appended to `before`, each space's
/// accepted log in `logs` before it, gave `verdict` and left `after`. The
/// verdict is the reference's, refusal for refusal; a refused entry
/// changes nothing; a counted one leaves the tree the reference's of the
/// log one longer; and the tree keeps its invariants.
///
/// # Errors
///
/// The rule the verdict or the tree after it breaks.
pub(crate) fn judged(
    before: &Drive,
    logs: &BTreeMap<Space, Vec<Entry>>,
    entry: &Entry,
    verdict: &Result<Version, drive::Refused>,
    after: &Drive,
) -> Result<(), String> {
    let space = entry.space;
    let wanted = expected(logs, entry);
    let said = |why: &str| {
        format!("{why}: {entry:?} gave {verdict:?} where the reference gives {wanted:?}")
    };
    let tree = after
        .tree(space)
        .ok_or_else(|| said("the space has no tree"))?;
    invariants(tree).map_err(|why| said(&why))?;
    if verdict.is_err() && after != before {
        return Err(said("a refused entry changed the drive"));
    }
    if *verdict != wanted {
        let stale = |verdict: &Result<Version, drive::Refused>| {
            matches!(
                verdict,
                Err(drive::Refused::Fold(
                    Refused::Stale { .. } | Refused::Missing { .. }
                ))
            )
        };
        let why = match (&wanted, verdict) {
            (Ok(_), refused) if stale(refused) => {
                "refused as stale though no node it names moved on"
            }
            (wanted, _) if stale(wanted) => {
                "a node it names moved on, and it is not refused for it"
            }
            (Err(drive::Refused::Fold(Refused::Cycle { .. })), Ok(_)) => {
                "a move into its own subtree was taken"
            }
            _ => "the verdict is not the reference's",
        };
        return Err(said(why));
    }
    if verdict.is_ok() {
        let mut longer = logs.get(&space).cloned().unwrap_or_default();
        longer.push(entry.clone());
        Reference::of(space, &longer)
            .holds(tree)
            .map_err(|why| said(&why))?;
    }
    Ok(())
}

/// Each space's tree folded from its accepted log equals the server's, and
/// counts every entry.
///
/// # Errors
///
/// The first space whose fold differs.
pub(crate) fn refolded(drive: &Drive, logs: &BTreeMap<Space, Vec<Entry>>) -> Result<(), String> {
    for (space, log) in logs {
        let (class, founders) = founding(*space);
        let folded = Tree::fold(*space, class, founders, &drive.statements(), log);
        if !folded.uncounted.is_empty() {
            return Err(format!(
                "space {space}'s fold leaves {:?} uncounted",
                folded.uncounted
            ));
        }
        if Some(&folded.tree) != drive.tree(*space) {
            return Err(format!(
                "space {space}'s log folds to another tree than the server's"
            ));
        }
    }
    Ok(())
}
