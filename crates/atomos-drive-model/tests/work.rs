// SPDX-License-Identifier: Apache-2.0

//! What an append costs as the space grows (drivestudy-report.md, section 4.15): a
//! measurement, run on a quiet machine, never a gate (§5d rule 45). Spaces
//! of ten, a thousand and a hundred thousand nodes, two levels deep, take a
//! thousand appends each -- a new file in a folder and a file moved between
//! folders, by turns, each on its current bases -- and the processor time
//! each append took is said, so that an append's work is seen to lie in
//! the nodes it names and their path, never in the space's size.

mod common;

use atomos_drive_model::entry::{Based, Body, Entry, Form};
use atomos_drive_model::identifier::{Device, Generation, Node, Seen, Space};
use atomos_drive_model::tree::{Class, NoneDeleted, Tree};
use atomos_testkit::own_time::own_time;

use common::{ANNA, content};

/// The space measured.
const MEASURED: Space = Space(8);

/// The folders below the root.
const FOLDERS: u128 = 100;

/// A name of its own for `node`: its digest is the node's number.
fn named(node: u128) -> atomos_drive_model::entry::Name {
    let bytes = node.to_le_bytes();
    let mut digest = [0; 32];
    digest[..16].copy_from_slice(&bytes);
    atomos_drive_model::entry::Name {
        sealed: atomos_drive_model::sealed::SealedName::new(bytes.to_vec()).expect("sixteen bytes"),
        digest: atomos_drive_model::sealed::NameDigest(digest),
    }
}

/// `body` by Anna, on `tree`'s generation and size.
fn by_anna(tree: &Tree, body: Body) -> Entry {
    Entry {
        space: MEASURED,
        generation: Generation(0),
        account: ANNA,
        device: Device(1),
        after: Seen {
            size: tree.size(),
            root: [0; 32],
        },
        body,
    }
}

/// `node`, at its current version in `tree`.
fn current(tree: &Tree, node: Node) -> Based {
    Based {
        node,
        base: tree.node(node).expect("a node of the space").version,
    }
}

/// A space of `count` nodes: [`FOLDERS`] folders in the root, the rest
/// files spread over them.
fn grown(count: u128) -> Tree {
    let mut tree = Tree::new(
        MEASURED,
        Class::Personal(ANNA),
        std::collections::BTreeMap::new(),
    );
    let nobody = NoneDeleted;
    for node in 1..count {
        let (parent, form) = if node <= FOLDERS {
            (Node::ROOT, Form::Folder)
        } else {
            (
                Node(1 + node % FOLDERS.min(count - 1)),
                Form::File(content(1)),
            )
        };
        let body = Body::Create {
            node: Node(node),
            parent: current(&tree, parent),
            name: named(node),
            form,
        };
        tree.append(&by_anna(&tree, body), &nobody)
            .expect("the space grows");
    }
    tree
}

/// Verifies: REQ-DRIVE-18. Technique: boundary. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when the fold's tables change, on a quiet machine (drivestudy-report.md, section 4.15)"]
fn an_append_costs_alike_in_a_space_of_ten_nodes_and_of_a_hundred_thousand() {
    let nobody = NoneDeleted;
    for count in [11_u128, 1_000, 100_000] {
        let mut tree = grown(count);
        let folders = FOLDERS.min(count - 1);
        let first = count + 1;
        let ((), spent) = own_time(|| {
            for step in 0..1_000_u128 {
                let folder = Node(1 + step % folders);
                let body = if step % 2 == 0 {
                    Body::Create {
                        node: Node(first + step),
                        parent: current(&tree, folder),
                        name: named(first + step),
                        form: Form::File(content(2)),
                    }
                } else {
                    let moved = Node(first + step - 1);
                    Body::Move {
                        node: current(&tree, moved),
                        parent: current(&tree, Node(1 + (step + 1) % folders)),
                    }
                };
                let entry = by_anna(&tree, body);
                tree.append(&entry, &nobody).expect("each append holds");
            }
        });
        println!(
            "a space of {count} nodes: {} ns of the processor an append, over a thousand",
            spent.as_nanos() / 1_000
        );
    }
}
