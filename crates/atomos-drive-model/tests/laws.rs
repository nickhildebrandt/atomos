// SPDX-License-Identifier: Apache-2.0

//! The fold's laws over long logs (drivestudy-report.md §4.14): the same
//! log folds to the same tree, a prefix folded and then the rest to the tree
//! of the whole, two appends on disjoint nodes to one tree in either order,
//! and the tree's invariants after every append; and every entry reads back
//! from its statement as it was written.
//!
//! A log is drawn as steps, each a kind, its nodes among a few, a name and
//! whether its author saw the nodes' current versions or older ones, made
//! into an entry against the server's tree and appended there; what the
//! server takes is the log.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_drive_model::entry::{Based, Body, Content, Entry, Form, Role};
use atomos_drive_model::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
use atomos_drive_model::sealed::{NameDigest, Object, SealedName, Testimony};
use atomos_drive_model::tree::{Class, NoneDeleted, Placed, Shape, Tree};
use proptest::collection::vec;
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::{ANNA, BEN, content, digests_under, founders, invariants, named_in};

/// The space every law's log is of.
const LAWFUL: Space = Space(2);

/// One step of a drawn log.
#[derive(Debug, Clone, Copy)]
struct Step {
    /// Which kind, of twelve.
    kind: u8,
    /// The node it changes or makes, of six.
    node: u8,
    /// The folder it names, the root or one of the six.
    parent: u8,
    /// The name it gives, of four.
    name: u8,
    /// How far behind the current version its author's bases are.
    behind: u8,
    /// Whether Ben writes it, else Anna.
    ben: bool,
}

/// The steps of a log.
fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = (
        0..12_u8,
        0..6_u8,
        0..7_u8,
        0..4_u8,
        prop_oneof![Just(0_u8), 1..3_u8],
        any::<bool>(),
    )
        .prop_map(|(kind, node, parent, name, behind, ben)| Step {
            kind,
            node,
            parent,
            name,
            behind,
            ben,
        });
    vec(step, 1..64)
}

/// The node a step's number names: the root for nought among folders.
fn node_of(number: u8) -> Node {
    Node(u128::from(number))
}

/// `step` as an entry against `tree`.
fn entry_of(tree: &Tree, step: Step) -> Entry {
    let at = |number: u8| {
        let node = node_of(number);
        let current = tree.node(node).map_or(0, |placed| placed.version.0);
        Based {
            node,
            base: Version(current.saturating_sub(u64::from(step.behind))),
        }
    };
    let made = node_of(step.node + 1);
    let name = |byte| named_in(byte, tree.generation());
    let next = tree.generation().next().unwrap_or(Generation(0));
    let body = match step.kind {
        0 => Body::Create {
            node: made,
            parent: at(step.parent),
            name: name(step.name),
            form: Form::Folder,
        },
        1 => Body::Create {
            node: made,
            parent: at(step.parent),
            name: name(step.name),
            form: Form::File(content(step.name)),
        },
        2 => Body::Change {
            node: at(step.node + 1),
            content: content(step.parent),
        },
        3 => Body::Move {
            node: at(step.node + 1),
            parent: at(step.parent),
        },
        4 => {
            let parent = tree
                .node(made)
                .map_or(0, |placed| u8::try_from(placed.parent.0).unwrap_or(0));
            Body::Rename {
                node: at(step.node + 1),
                parent: at(parent),
                name: name(step.name),
            }
        }
        5 => Body::Delete {
            node: at(step.node + 1),
        },
        6 => Body::Restore {
            node: at(step.node + 1),
        },
        7 => Body::Member {
            account: BEN,
            role: Role::ALL[usize::from(step.name % 3)],
        },
        8 => Body::Delete { node: at(0) },
        9 => Body::Restore { node: at(0) },
        // The persons of the name's three low bits: nobody, a member, or
        // one who is none; by the folder's lowest bit, in two parts, the
        // first half of the digests in the rotation.
        10 => {
            let digests = digests_under(tree, next);
            let parts = u64::from(step.parent % 2);
            let given = if parts == 0 {
                digests.len()
            } else {
                digests.len() / 2
            };
            Body::Rotate {
                excluded: (0..3_u8)
                    .filter(|bit| step.name & (1 << bit) != 0)
                    .map(|bit| (Account(u64::from(bit) + 1), None))
                    .collect(),
                parts,
                digests: digests.into_iter().take(given).collect(),
            }
        }
        // The second half of a rotation's digests, under the generation it
        // took.
        _ => {
            let digests = digests_under(tree, tree.generation());
            let half = digests.len() / 2;
            Body::Redigest {
                digests: digests.into_iter().skip(half).collect(),
            }
        }
    };
    let generation = match body {
        Body::Rotate { .. } => next,
        _ => tree.generation(),
    };
    Entry {
        space: LAWFUL,
        generation,
        account: if step.ben { BEN } else { ANNA },
        device: Device(u128::from(step.ben)),
        after: Seen {
            size: tree.size(),
            root: [0; 32],
        },
        body,
    }
}

/// The empty tree of the laws' space.
fn empty() -> Tree {
    Tree::new(LAWFUL, Class::Shared, founders())
}

/// The log `steps` make on a server, and the server's tree after it, each
/// append's tree held to the invariants.
fn logged(steps: &[Step]) -> Result<(Vec<Entry>, Tree), String> {
    let mut tree = empty();
    let mut log = Vec::new();
    for step in steps {
        let entry = entry_of(&tree, *step);
        if tree.append(&entry, &NoneDeleted).is_ok() {
            log.push(entry);
        }
        invariants(&tree)?;
    }
    Ok((log, tree))
}

/// What a tree holds but the versions: each node's folder, name, shape and
/// whether it is in the trash, its members and its generation.
fn without_versions(
    tree: &Tree,
) -> (
    BTreeMap<Node, Unversioned>,
    BTreeMap<Account, Role>,
    Generation,
) {
    let nodes = tree
        .nodes()
        .map(|(node, placed): (Node, &Placed)| {
            let digest = placed.name.as_ref().map(|name| name.digest);
            (node, (placed.parent, digest, placed.shape, placed.deleted))
        })
        .collect();
    (nodes, tree.members().clone(), tree.generation())
}

/// A node as [`without_versions`] keeps it: its folder, its name's digest,
/// its shape and whether it is in the trash.
type Unversioned = (Node, Option<NameDigest>, Shape, bool);

/// The nodes an entry changes, and the names it takes or frees, in `tree`.
fn footprint(tree: &Tree, entry: &Entry) -> (BTreeSet<Node>, BTreeSet<(Node, NameDigest)>) {
    let mut nodes = BTreeSet::new();
    let mut slots = BTreeSet::new();
    let slot_of = |node: Node| {
        tree.node(node).and_then(|placed| {
            placed
                .name
                .as_ref()
                .map(|name| (placed.parent, name.digest))
        })
    };
    match &entry.body {
        Body::Create {
            node, parent, name, ..
        }
        | Body::Mount {
            node, parent, name, ..
        } => {
            nodes.insert(*node);
            slots.insert((parent.node, name.digest));
        }
        Body::Move { node, parent } => {
            nodes.insert(node.node);
            slots.extend(slot_of(node.node));
            if let Some((_, digest)) = slot_of(node.node) {
                slots.insert((parent.node, digest));
            }
        }
        Body::Rename { node, parent, name } => {
            nodes.insert(node.node);
            slots.extend(slot_of(node.node));
            slots.insert((parent.node, name.digest));
        }
        Body::Change { node, .. } | Body::Delete { node } | Body::Restore { node } => {
            nodes.insert(node.node);
            slots.extend(slot_of(node.node));
        }
        Body::Member { .. } => {
            nodes.insert(Node::ROOT);
        }
        // A rotation and its parts give every node a new digest.
        Body::Rotate { .. } | Body::Redigest { .. } => {
            nodes.extend(tree.nodes().map(|(node, _)| node));
        }
    }
    (nodes, slots)
}

/// Whether two entries are on disjoint nodes in `tree`: neither changes a
/// node the other changes or names, both name no folder above what the
/// other moves, and they take or free no name in common.
fn disjoint(tree: &Tree, first: &Entry, second: &Entry) -> bool {
    let (first_nodes, first_slots) = footprint(tree, first);
    let (second_nodes, second_slots) = footprint(tree, second);
    let named = |entry: &Entry| -> BTreeSet<Node> {
        let mut named: BTreeSet<Node> = entry.body.named().iter().map(|based| based.node).collect();
        // A folder named is named with every folder above it, which a
        // move of the other could put below the first's node.
        for based in entry.body.named() {
            let mut above = based.node;
            for _ in 0..tree.count_nodes() {
                above = tree.node(above).map_or(Node::ROOT, |placed| placed.parent);
                named.insert(above);
            }
        }
        named
    };
    let touches = |nodes: &BTreeSet<Node>, entry: &Entry| {
        !nodes.is_disjoint(&footprint(tree, entry).0) || !nodes.is_disjoint(&named(entry))
    };
    !touches(&first_nodes, second)
        && !touches(&second_nodes, first)
        && first_slots.is_disjoint(&second_slots)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DRIVE-2, REQ-DRIVE-11. Technique: property. Oracle: relation, invariant.
    #[test]
    fn a_log_folds_to_the_server_s_tree_and_a_prefix_then_its_rest_to_the_whole(
        steps in steps(),
        cut in any::<usize>(),
    ) {
        let (log, server) = logged(&steps).map_err(proptest::test_runner::TestCaseError::fail)?;
        let deleted = NoneDeleted;
        let whole = Tree::fold(LAWFUL, Class::Shared, founders(), &deleted, &log);
        prop_assert_eq!(&whole.uncounted, &Vec::new());
        prop_assert_eq!(&whole.tree, &server);
        let again = Tree::fold(LAWFUL, Class::Shared, founders(), &deleted, &log);
        prop_assert_eq!(&again, &whole);
        let cut = cut % (log.len() + 1);
        let mut prefix = Tree::fold(LAWFUL, Class::Shared, founders(), &deleted, &log[..cut]).tree;
        for entry in &log[cut..] {
            prop_assert!(prefix.take(entry, &deleted).is_ok());
        }
        prop_assert_eq!(&prefix, &whole.tree);
    }

    /// Verifies: REQ-DRIVE-4. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn two_appends_on_disjoint_nodes_fold_to_one_tree_in_either_order(
        steps in steps(),
        first in (0..12_u8, 0..6_u8, 0..7_u8, 0..4_u8, any::<bool>()),
        second in (0..12_u8, 0..6_u8, 0..7_u8, 0..4_u8, any::<bool>()),
    ) {
        let (_, tree) = logged(&steps).map_err(proptest::test_runner::TestCaseError::fail)?;
        let step = |(kind, node, parent, name, ben): (u8, u8, u8, u8, bool)| Step {
            kind,
            node,
            parent,
            name,
            behind: 0,
            ben,
        };
        let (first, second) = (entry_of(&tree, step(first)), entry_of(&tree, step(second)));
        if disjoint(&tree, &first, &second) {
            let deleted = NoneDeleted;
            let alone = |entry: &Entry| tree.clone().append(entry, &deleted).is_ok();
            let mut forth = tree.clone();
            let forth_first = forth.append(&first, &deleted).is_ok();
            let forth_second = forth.append(&second, &deleted).is_ok();
            let mut back = tree.clone();
            let back_second = back.append(&second, &deleted).is_ok();
            let back_first = back.append(&first, &deleted).is_ok();
            prop_assert_eq!((forth_first, forth_second), (alone(&first), alone(&second)));
            prop_assert_eq!((back_first, back_second), (alone(&first), alone(&second)));
            prop_assert_eq!(without_versions(&forth), without_versions(&back));
        }
    }

    /// Verifies: REQ-DRIVE-1. Technique: property. Oracle: relation.
    #[test]
    fn every_entry_reads_back_from_its_statement(
        steps in steps(),
        bits in any::<u128>(),
        account in any::<u64>(),
        sealed in vec(any::<u8>(), 1..512),
        digest in any::<[u8; 32]>(),
        size in any::<u64>(),
    ) {
        let (log, _) = logged(&steps).map_err(proptest::test_runner::TestCaseError::fail)?;
        let mut entries = log;
        let renamed = atomos_drive_model::entry::Name {
            sealed: SealedName::new(sealed).expect("one byte to the most"),
            digest: NameDigest(digest),
        };
        entries.push(Entry {
            space: Space(bits),
            generation: Generation(7),
            account: Account(account),
            device: Device(bits),
            after: Seen { size, root: digest },
            body: Body::Mount {
                node: Node(bits),
                parent: Based { node: Node(bits), base: Version(size) },
                name: renamed,
                target: Space(bits),
            },
        });
        entries.push(Entry {
            space: Space(bits),
            generation: Generation(7),
            account: Account(account),
            device: Device(bits),
            after: Seen { size, root: digest },
            body: Body::Change {
                node: Based { node: Node(bits), base: Version(size) },
                content: Content { object: Object(digest), size },
            },
        });
        entries.push(Entry {
            space: Space(bits),
            generation: Generation(7),
            account: Account(account),
            device: Device(bits),
            after: Seen { size, root: digest },
            body: Body::Rotate {
                excluded: BTreeMap::from([
                    (Account(account), Some(Testimony([digest[0]; 64]))),
                    (Account(account ^ 1), None),
                ]),
                parts: size,
                digests: BTreeMap::from([(Node(bits), NameDigest(digest))]),
            },
        });
        entries.push(Entry {
            space: Space(bits),
            generation: Generation(7),
            account: Account(account),
            device: Device(bits),
            after: Seen { size, root: digest },
            body: Body::Redigest {
                digests: BTreeMap::from([
                    (Node(bits / 2), NameDigest(digest)),
                    (Node(bits / 2 + 1), NameDigest([digest[1]; 32])),
                ]),
            },
        });
        for entry in entries {
            let statement = entry.statement().map_err(|error| {
                proptest::test_runner::TestCaseError::fail(atomos_error::said(&error))
            })?;
            prop_assert_eq!(Entry::read(&statement), Ok(entry));
        }
    }
}
