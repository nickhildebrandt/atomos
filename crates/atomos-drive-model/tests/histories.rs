// SPDX-License-Identifier: Apache-2.0

//! Every small history of appends, exhaustively (drivestudy-report.md
//! §4.14; decision 0259): three devices of two persons, two personal spaces
//! and a shared one of five nodes, each device writing one entry -- a
//! create, change, move, rename, delete, restore, member, rotate or mount
//! -- from what it saw: the world before any of them, as a device that
//! was offline, or the server's tree when it appends, as one online. The
//! three entries are appended in every order ([`atomos_testkit_simulation::orders`]), and
//! every append is held to the oracle (`common::judged`): a second model
//! that scans the accepted log and judges the entry by the rules in their
//! order gives the same verdict, refusal for refusal -- an append refused
//! as stale exactly where a node it names moved on beyond its base and
//! never for another, an entry counted by its author's role at its
//! position -- a counted entry leaves the tree that model's of the longer
//! log, every node and member, so that a move carries its whole subtree;
//! the tree keeps its invariants; and at the end each space's log folds to
//! the server's tree.
//!
//! Three breakers hold that the oracle sees what it is for: a server that
//! refuses an append because another node of its folder changed, one that
//! takes the second of two moves of one node, and one that takes a move
//! into its own subtree each fail it.

mod common;

use std::collections::BTreeMap;

use atomos_drive_model::drive::{self, Drive};
use atomos_drive_model::entry::{Body, Entry};
use atomos_drive_model::identifier::{Node, Seen, Space, Version};
use atomos_drive_model::tree::{Refused, Tree};

use common::{DEVICES, Intent, judged, refolded, seen_at, world, written};

/// One history: each device's intent, the order they append in, and
/// whether each writes from the server's tree as it appends.
#[derive(Debug, Clone)]
struct History {
    intents: [Intent; 3],
    order: Vec<usize>,
    online: [bool; 3],
}

/// The server a history appends to: the model's, or a broken one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Server {
    /// The drive as the model has it.
    Sound,
    /// One that refuses an append whose folder had another child changed
    /// since its author's checkpoint: a precondition on the folder.
    FolderWide,
    /// One that takes the second of two moves of one node, its base
    /// brought up to date: last writer wins.
    LastWins,
    /// One that answers a move into its own subtree as counted.
    CycleTaken,
}

impl Server {
    /// `entry` appended to `drive`, `log` its space's accepted entries.
    fn append(
        self,
        drive: &mut Drive,
        log: &[Entry],
        entry: &Entry,
    ) -> Result<Version, drive::Refused> {
        match self {
            Server::Sound => drive.append(entry),
            Server::FolderWide => {
                let tree = drive.tree(entry.space).expect("a space of the world");
                let since = usize::try_from(entry.after.size).expect("a short log");
                let touched = log
                    .iter()
                    .skip(since)
                    .filter_map(|other| folder_of(tree, &other.body))
                    .collect::<Vec<_>>();
                match folder_of(tree, &entry.body) {
                    Some(folder) if touched.contains(&folder) => {
                        // A folder an accepted entry touched stays in the tree.
                        let current = tree.node(folder).expect("a folder once named").version;
                        Err(drive::Refused::Fold(Refused::Stale {
                            node: folder,
                            current,
                        }))
                    }
                    _ => drive.append(entry),
                }
            }
            Server::LastWins => match (drive.append(entry), &entry.body) {
                (Err(drive::Refused::Fold(Refused::Stale { .. })), Body::Move { node, parent }) => {
                    let size = drive.tree(entry.space).map_or(0, Tree::size);
                    let rebased = Entry {
                        body: Body::Move {
                            node: seen_at(drive, entry.space, node.node),
                            parent: seen_at(drive, entry.space, parent.node),
                        },
                        after: Seen {
                            size,
                            ..entry.after
                        },
                        ..entry.clone()
                    };
                    drive.append(&rebased)
                }
                (verdict, _) => verdict,
            },
            Server::CycleTaken => match drive.append(entry) {
                Err(drive::Refused::Fold(Refused::Cycle { .. })) => {
                    Ok(Version(u64::try_from(log.len()).expect("a short log") + 1))
                }
                verdict => verdict,
            },
        }
    }
}

/// `history` run on `server` from `start`, every append held to the
/// oracle: how many entries were appended, or the first rule broken.
fn run(
    history: &History,
    start: &(Drive, BTreeMap<Space, Vec<Entry>>),
    server: Server,
) -> Result<usize, String> {
    let (initial, logs) = start;
    let (mut drive, mut logs) = (initial.clone(), logs.clone());
    for &index in &history.order {
        let device = DEVICES[index];
        let view = if history.online[index] {
            &drive
        } else {
            initial
        };
        let entry = written(view, device, history.intents[index]);
        let before = drive.clone();
        let log = logs.get(&entry.space).cloned().unwrap_or_default();
        let verdict = server.append(&mut drive, &log, &entry);
        judged(&before, &logs, &entry, &verdict, &drive)?;
        if verdict.is_ok() {
            logs.entry(entry.space).or_default().push(entry);
        }
    }
    refolded(&drive, &logs)?;
    Ok(history.order.len())
}

/// Every history: each device's intent of every one, every order, and
/// every device offline or online.
fn histories() -> Vec<History> {
    let mut histories = Vec::new();
    for first in Intent::ALL {
        for second in Intent::ALL {
            for third in Intent::ALL {
                for order in atomos_testkit_simulation::orders(3) {
                    for online in 0..8_u8 {
                        histories.push(History {
                            intents: [first, second, third],
                            order: order.clone(),
                            online: [online & 1 != 0, online & 2 != 0, online & 4 != 0],
                        });
                    }
                }
            }
        }
    }
    histories
}

/// Verifies: REQ-DRIVE-3, REQ-DRIVE-4, REQ-DRIVE-5, REQ-DRIVE-6, REQ-DRIVE-7, REQ-DRIVE-8, REQ-DRIVE-9, REQ-DRIVE-10, REQ-DRIVE-11, REQ-DRIVE-17, REQ-DRIVE-20. Technique: exhaustive, differential. Oracle: reference, invariant.
#[test]
fn every_small_history_keeps_the_tree_whole_and_refuses_only_by_its_rules() {
    // Technique: exhaustive (every intent of every device, every order,
    // offline or online); oracle: the reference of `common` -- a second
    // model scanning the accepted log -- and the tree's invariants.
    let start = world();
    let histories = histories();
    assert_eq!(histories.len(), 17 * 17 * 17 * 6 * 8);
    let explored = atomos_testkit_simulation::explore(&histories, &[], |history| {
        run(history, &start, Server::Sound)
    });
    match explored {
        Ok(explored) => {
            assert_eq!(
                explored.ran,
                atomos_testkit_simulation::explored(histories.len(), &[]).len()
            );
            println!("{explored}");
        }
        Err((index, why)) => panic!("history {index}, {:?}: {why}", histories[index]),
    }
}

/// The folder `body` puts something into or changes something in, as
/// `tree` holds it: what a precondition on the folder would guard.
fn folder_of(tree: &Tree, body: &Body) -> Option<Node> {
    match body {
        Body::Create { parent, .. }
        | Body::Mount { parent, .. }
        | Body::Move { parent, .. }
        | Body::Rename { parent, .. } => Some(parent.node),
        Body::Change { node, .. } | Body::Delete { node } | Body::Restore { node } => {
            tree.node(node.node).map(|placed| placed.parent)
        }
        Body::Member { .. } | Body::Rotate { .. } | Body::Redigest { .. } => None,
    }
}

/// The first rule `server` breaks in `history`.
fn broken(history: History, server: Server) -> String {
    let start = world();
    let cases = [history];
    let failed =
        atomos_testkit_simulation::first_failure(&cases, |history| run(history, &start, server));
    match failed {
        Err((_, why)) => why,
        Ok(_) => panic!("{server:?} broke no rule"),
    }
}

/// Verifies: REQ-DRIVE-4. Technique: fault-injection. Oracle: reference.
#[test]
fn a_server_that_refuses_an_unrelated_append_fails_the_oracle() {
    // Technique: a breaker (the precondition on a folder, drivestudy's
    // rejected alternative); oracle: the histories' own.
    let history = History {
        intents: [Intent::CreateFile, Intent::ChangeX, Intent::ChangeX],
        order: vec![2, 0],
        online: [false; 3],
    };
    let why = broken(history.clone(), Server::FolderWide);
    assert!(
        why.starts_with("refused as stale though no node it names moved on"),
        "{why}"
    );
    let start = world();
    assert_eq!(run(&history, &start, Server::Sound), Ok(2));
}

/// Verifies: REQ-DRIVE-3. Technique: fault-injection. Oracle: reference.
#[test]
fn a_server_that_takes_the_second_of_two_moves_fails_the_oracle() {
    // Technique: a breaker (last writer wins); oracle: the histories' own.
    let history = History {
        intents: [Intent::MoveXToB, Intent::ChangeX, Intent::MoveXToB],
        order: vec![0, 2],
        online: [false; 3],
    };
    let why = broken(history, Server::LastWins);
    assert!(
        why.starts_with("a node it names moved on, and it is not refused for it"),
        "{why}"
    );
}

/// Verifies: REQ-DRIVE-6. Technique: fault-injection. Oracle: reference.
#[test]
fn a_server_that_takes_a_cycle_fails_the_oracle() {
    // Technique: a breaker (a move into its own subtree answered as
    // counted); oracle: the histories' own.
    let history = History {
        intents: [Intent::MoveAToB, Intent::ChangeX, Intent::MoveBToA],
        order: vec![0, 2],
        online: [false, false, true],
    };
    let why = broken(history, Server::CycleTaken);
    assert!(
        why.starts_with("a move into its own subtree was taken"),
        "{why}"
    );
}
