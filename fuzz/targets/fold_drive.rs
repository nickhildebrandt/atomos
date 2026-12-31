// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DRIVE-11, REQ-DRIVE-19. Technique: fuzz. Oracle: invariant.
//!
//! The drive's server over any sequence of appends and standings
//! (drivestudy-report.md §4.14): each four bytes of the input an act -- an
//! entry of any kind in Anna's personal space or the space she shares with
//! Ben, on nodes of a few, on their current bases or older ones, by either
//! of them; or Ben deactivated or reactivated, either deleted, or a space
//! erased.
//! Whatever the acts are, the drive never panics, every tree keeps its
//! invariants -- one name per folder, every node's walk up reaching the
//! root -- and each space's accepted log folds again to the server's tree;
//! and a reader's fold of every entry offered in a space, those refused
//! among them each taking its position, never panics, keeps the invariants
//! after each entry and is the log's length.
//!
//! Checksums: none.

use std::collections::{BTreeMap, BTreeSet};

use atomos_drive_model::drive::{Drive, Moment};
use atomos_drive_model::entry::{Based, Body, Content, Entry, Form, Name, Role};
use atomos_drive_model::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
use atomos_drive_model::sealed::{NameDigest, Object, SealedName, Testimony};
use atomos_drive_model::tree::{Class, Tree};

/// Anna and Ben.
const PERSONS: [Account; 2] = [Account(1), Account(2)];

/// Anna's personal space, and the space she shares with Ben.
const SPACES: [Space; 2] = [Space(1), Space(2)];

/// The digest of the name `byte` under the digest key of `generation`.
fn keyed(byte: u8, generation: Generation) -> NameDigest {
    let mut digest = [byte; 32];
    digest[0] ^= generation.0.to_le_bytes()[0].wrapping_mul(0x10);
    NameDigest(digest)
}

/// The name `byte`, digested under `generation`.
fn name(byte: u8, generation: Generation) -> Option<Name> {
    Some(Name {
        sealed: SealedName::new(vec![byte])?,
        digest: keyed(byte, generation),
    })
}

/// The name of Identity's statement that `person` was deleted.
fn testimony(person: Account) -> Testimony {
    Testimony([person.0.to_le_bytes()[0]; 64])
}

/// The class and first members of `space`.
fn founding(space: Space) -> (Class, BTreeMap<Account, Role>) {
    if space == SPACES[0] {
        (Class::Personal(PERSONS[0]), BTreeMap::new())
    } else {
        (
            Class::Shared,
            BTreeMap::from([(PERSONS[0], Role::Manage), (PERSONS[1], Role::Write)]),
        )
    }
}

/// Whether `tree` keeps its invariants.
fn whole(tree: &Tree) -> bool {
    let mut names = BTreeSet::new();
    tree.nodes().all(|(node, placed)| {
        let held_once = placed.deleted
            || placed.name.as_ref().is_none_or(|name| {
                names.insert((placed.parent, name.digest))
                    && tree.holder(placed.parent, name.digest) == Some(node)
            });
        let mut above = node;
        let mut steps = 0;
        while above != Node::ROOT && steps <= tree.count_nodes() {
            above = tree.node(above).map_or(Node::ROOT, |placed| placed.parent);
            steps += 1;
        }
        held_once && above == Node::ROOT
    })
}

/// Every node of `tree` but the root, with its name's digest under
/// `generation`.
fn digests_under(tree: &Tree, generation: Generation) -> BTreeMap<Node, NameDigest> {
    tree.nodes()
        .filter_map(|(node, placed)| {
            let byte = *placed.name.as_ref()?.sealed.bytes().first()?;
            Some((node, keyed(byte, generation)))
        })
        .collect()
}

/// A rotation of `tree`'s space: Anna, Ben, both or nobody excluded, by
/// `first`'s low bits, with the statement of a deletion by its next two;
/// every node's digest under the next generation, one left out by
/// `second`'s lowest bit, and by its next the rotation in two parts, the
/// first half of the digests in it.
fn rotation(tree: &Tree, first: u8, second: u8) -> Option<Body> {
    let next = tree.generation().next()?;
    let mut digests = digests_under(tree, next);
    if second & 1 != 0 {
        digests.pop_first();
    }
    let parts = u64::from(second >> 1 & 1);
    if parts == 1 {
        let half = digests.len() / 2;
        digests = digests.into_iter().take(half).collect();
    }
    Some(Body::Rotate {
        excluded: PERSONS
            .into_iter()
            .zip([1_u8, 2])
            .filter(|(_, bit)| first & bit != 0)
            .map(|(person, bit)| (person, (first & (bit << 2) != 0).then(|| testimony(person))))
            .collect(),
        parts,
        digests,
    })
}

/// The entry four bytes make, on `drive`'s view of its space.
fn entry(drive: &Drive, act: [u8; 4]) -> Option<Entry> {
    let [kind, first, second, flags] = act;
    let space = SPACES[usize::from(flags & 1)];
    let tree = drive.tree(space)?;
    let behind = u64::from(flags >> 5);
    let generation = tree.generation();
    let named = |byte| name(byte, generation);
    let at = |number: u8| {
        let node = Node(u128::from(number % 8));
        let version = tree.node(node).map_or(0, |placed| placed.version.0);
        Based {
            node,
            base: Version(version.saturating_sub(behind)),
        }
    };
    let content = Content {
        object: Object([second; 32]),
        size: u64::from(first),
    };
    let body = match kind % 11 {
        0 => Body::Create {
            node: Node(u128::from(first % 8)),
            parent: at(second),
            name: named(flags >> 2)?,
            form: Form::Folder,
        },
        1 => Body::Create {
            node: Node(u128::from(first % 8)),
            parent: at(second),
            name: named(flags >> 2)?,
            form: Form::File(content),
        },
        2 => Body::Change {
            node: at(first),
            content,
        },
        3 => Body::Move {
            node: at(first),
            parent: at(second),
        },
        4 => {
            let parent = tree
                .node(Node(u128::from(first % 8)))
                .map_or(Node::ROOT, |placed| placed.parent);
            Body::Rename {
                node: at(first),
                parent: Based {
                    node: parent,
                    base: at(u8::try_from(parent.0).unwrap_or(0)).base,
                },
                name: named(second)?,
            }
        }
        5 => Body::Delete { node: at(first) },
        6 => Body::Restore { node: at(first) },
        7 => Body::Member {
            account: PERSONS[usize::from(first & 1)],
            role: Role::ALL[usize::from(second % 3)],
        },
        8 => rotation(tree, first, second)?,
        // The second half of a rotation's digests, one left out by
        // `first`'s lowest bit.
        9 => {
            let mut digests = digests_under(tree, generation);
            let half = digests.len() / 2;
            digests = digests.into_iter().skip(half).collect();
            if first & 1 != 0 {
                digests.pop_last();
            }
            Body::Redigest { digests }
        }
        _ => Body::Mount {
            node: Node(u128::from(first % 8)),
            parent: at(0),
            name: named(second)?,
            target: SPACES[1],
        },
    };
    let generation = match body {
        Body::Rotate { .. } => generation.next()?,
        _ => generation,
    };
    Some(Entry {
        space,
        generation,
        account: PERSONS[usize::from(flags >> 1 & 1)],
        device: Device(u128::from(flags >> 1 & 1)),
        after: Seen {
            size: tree.size(),
            root: [0; 32],
        },
        body,
    })
}

/// One run: the input's acts on a drive of two spaces, each tree whole
/// after each, and each log folding to its tree at the end.
fn exercise(data: &[u8]) {
    let mut drive = Drive::new();
    for space in SPACES {
        let (class, founders) = founding(space);
        assert!(
            drive.open(space, class, founders).is_ok(),
            "a new space opens"
        );
    }
    let mut logs: BTreeMap<Space, Vec<Entry>> = BTreeMap::new();
    let mut offered: BTreeMap<Space, Vec<Entry>> = BTreeMap::new();
    let (acts, _) = data.as_chunks::<4>();
    for (step, act) in acts.iter().copied().enumerate() {
        let since = Moment(u64::try_from(step).unwrap_or(u64::MAX));
        match act[0] {
            // A standing or an erasure refused leaves the drive as it was,
            // which the invariants below hold either way.
            250 => {
                let _ = drive.deactivate(PERSONS[1]);
            }
            251 => {
                let _ = drive.reactivate(PERSONS[1]);
            }
            252 => {
                let person = PERSONS[usize::from(act[1] & 1)];
                let _ = drive.delete(person, since, testimony(person));
            }
            253 => {
                let _ = drive.erased(SPACES[usize::from(act[1] & 1)]);
            }
            _ => {
                if let Some(entry) = entry(&drive, act) {
                    if drive.append(&entry).is_ok() {
                        logs.entry(entry.space).or_default().push(entry.clone());
                    }
                    offered.entry(entry.space).or_default().push(entry);
                }
            }
        }
        for space in SPACES {
            assert!(
                drive.tree(space).is_none_or(whole),
                "every tree keeps its invariants"
            );
        }
    }
    for space in SPACES {
        let (class, founders) = founding(space);
        let offered = offered.get(&space).map_or(&[][..], Vec::as_slice);
        let mut read = Tree::new(space, class, founders.clone());
        for entry in offered {
            // Counted or not, the entry takes its position.
            let _ = read.take(entry, &drive.statements());
            assert!(whole(&read), "a reader's tree keeps its invariants");
        }
        let reader = Tree::fold(space, class, founders.clone(), &drive.statements(), offered);
        assert_eq!(reader.tree, read, "a reader's fold is its steps");
        assert_eq!(
            u64::try_from(offered.len()).ok(),
            Some(read.size()),
            "every entry offered takes a position"
        );
        let Some(tree) = drive.tree(space) else {
            continue;
        };
        let log = logs.get(&space).map_or(&[][..], Vec::as_slice);
        let folded = Tree::fold(space, class, founders, &drive.statements(), log);
        assert!(
            folded.uncounted.is_empty(),
            "every accepted entry counts again"
        );
        assert_eq!(&folded.tree, tree, "the log folds to the server's tree");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
