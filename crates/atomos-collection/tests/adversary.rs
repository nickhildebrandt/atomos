// SPDX-License-Identifier: Apache-2.0

//! The server as an adversary (passwordmanagerdesign §4.4): it keeps the
//! collection's log and may drop, reorder, replay, truncate, fork, withhold
//! or forge what it keeps. It signs no checkpoint and no batch, so every
//! device either reads what the person's devices wrote, in their order, or
//! refuses the log; and a device that holds a checkpoint refuses a log put
//! back or forked after it.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_collection::batch::{Body, Entry, Reach, Seen, Signed};
use atomos_collection::id::{CollectionId, Head, RecordId};
use atomos_collection::{Change, Collection, Refused, Synchronised, Unopened, Unwritten};
use atomos_cryptography::signature::SigningKey;
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::Log;
use atomos_ledger::store::HEAD;
use proptest::prelude::*;

use common::{Fixed, Kept, Note, Party, Server, notes, opened, record, recovery, synchronised};

/// The person's two devices, and one that is not theirs.
const ONE: Party = Party(1);
const TWO: Party = Party(2);
const STRANGER: Party = Party(9);

/// What a device does to the collection.
#[derive(Debug, Clone)]
enum Act {
    /// It writes `content` under the record of `record`.
    Put {
        two: bool,
        record: u8,
        content: Vec<u8>,
    },
    /// It removes that record.
    Remove { two: bool, record: u8 },
    /// It seals every record anew under a new generation.
    Reseal { two: bool },
    /// It writes `content` under the record of `record` on the head it
    /// opened, which the other device moves first: refused as moved, and
    /// written again, sealed anew.
    Raced {
        two: bool,
        record: u8,
        content: Vec<u8>,
    },
}

fn acts() -> impl Strategy<Value = Vec<Act>> {
    let act = prop_oneof![
        4 => (any::<bool>(), 0..4_u8, proptest::collection::vec(any::<u8>(), 0..700))
            .prop_map(|(two, record, content)| Act::Put { two, record, content }),
        2 => (any::<bool>(), 0..4_u8).prop_map(|(two, record)| Act::Remove { two, record }),
        1 => any::<bool>().prop_map(|two| Act::Reseal { two }),
        2 => (any::<bool>(), 0..4_u8, proptest::collection::vec(any::<u8>(), 0..700))
            .prop_map(|(two, record, content)| Act::Raced { two, record, content }),
    ];
    proptest::collection::vec(act, 1..8)
}

/// The device of `two`.
fn party(two: bool) -> Party {
    if two { TWO } else { ONE }
}

/// An honest history: `acts` done in turn by the person's devices, each
/// opening the collection afresh; what the records must hold after it, and
/// what the server kept after each act, the first after the collection was
/// begun.
fn history(server: &Server, roster: &Fixed, acts: &[Act]) -> (BTreeMap<RecordId, Note>, Vec<Kept>) {
    synchronised(server, ONE, roster)
        .begin(roster)
        .expect("begun");
    let mut model = BTreeMap::new();
    let mut kept = vec![server.kept()];
    for act in acts {
        match act {
            Act::Put {
                two,
                record: byte,
                content,
            } => {
                let note = Note(content.clone());
                synchronised(server, party(*two), roster)
                    .write(
                        roster,
                        &[Change::Put {
                            record: record(*byte),
                            content: &note,
                        }],
                    )
                    .expect("written");
                model.insert(record(*byte), note);
            }
            Act::Remove { two, record: byte } => {
                synchronised(server, party(*two), roster)
                    .write(roster, &[Change::Remove(record(*byte))])
                    .expect("written");
                model.remove(&record(*byte));
            }
            Act::Reseal { two } => {
                synchronised(server, party(*two), roster)
                    .reseal(roster)
                    .expect("sealed anew");
            }
            Act::Raced {
                two,
                record: byte,
                content,
            } => {
                let note = Note(content.clone());
                let changes = [Change::Put {
                    record: record(*byte),
                    content: &note,
                }];
                let mut late = synchronised(server, party(*two), roster);
                let first = Note(b"first".to_vec());
                synchronised(server, party(!*two), roster)
                    .write(
                        roster,
                        &[Change::Put {
                            record: record(4),
                            content: &first,
                        }],
                    )
                    .expect("written");
                model.insert(record(4), first);
                assert!(matches!(
                    late.write(roster, &changes),
                    Err(Unwritten::Moved)
                ));
                synchronised(server, party(*two), roster)
                    .write(roster, &changes)
                    .expect("written again");
                model.insert(record(*byte), note);
            }
        }
        kept.push(server.kept());
    }
    (model, kept)
}

/// The salt of every record sealed in the log, in its order.
fn salts(server: &Server, roster: &Fixed) -> Vec<Vec<u8>> {
    let offered = synchronised(server, ONE, roster)
        .offered(0)
        .expect("offered");
    offered
        .batches
        .iter()
        .flat_map(|bytes| {
            Signed::read(bytes)
                .expect("a batch")
                .entries()
                .expect("entries")
        })
        .filter_map(|entry| match entry {
            Entry::Record(sealed) => Some(sealed.salt.bytes().to_vec()),
            _ => None,
        })
        .collect()
}

/// What the collection's records hold, as `party` reads them.
fn read(
    server: &Server,
    party: Party,
    roster: &Fixed,
    pinned: Option<&str>,
) -> Result<BTreeMap<RecordId, Note>, Unopened> {
    let collection = opened::<Synchronised>(server, party, roster, pinned)?;
    Ok(collection
        .state()
        .records()
        .map(|(id, _)| (*id, collection.read(*id).expect("read")))
        .collect())
}

/// A batch of `body`'s, signed by `by`, appended to the log by
/// `appender`, whose checkpoint the log then holds.
fn appended(server: &Server, appender: Party, by: Party, body: &Body) {
    let others = [ONE, TWO].map(|party| {
        Verifier::composite(&party.id().name(), &party.device().signing).expect("a verifier")
    });
    let composite = Composite::new(&appender.id().name(), &appender.seed()).expect("a key");
    let mut log =
        Log::among(server.clone(), composite, &notes().origin(), &others).expect("opened");
    let signed =
        Signed::new(body, &SigningKey::from_seed(&by.seed()).expect("a key")).expect("signed");
    log.append(&[signed.bytes().as_slice()], None)
        .expect("appended");
}

/// A body of a batch at the log's head as it stands, by `author`, removing
/// a record no device wrote.
fn at_head(server: &Server, author: Party) -> Body {
    let others =
        [Verifier::composite(&ONE.id().name(), &ONE.device().signing).expect("a verifier")];
    let composite = Composite::new(&TWO.id().name(), &TWO.seed()).expect("a key");
    let log = Log::among(server.clone(), composite, &notes().origin(), &others).expect("opened");
    let head = log.reader().checkpoint();
    Body {
        collection: notes(),
        reach: Reach::Synchronised,
        index: head.size,
        author: author.id(),
        seen: Seen {
            collection: Head {
                size: head.size,
                root: head.root,
            },
            roster: Head::EMPTY,
            others: Vec::new(),
        },
        entries: vec![Entry::Removal(record(0xee))],
    }
}

/// The collection begun among both devices, with one record written.
fn with_a_record() -> (Server, Fixed) {
    let server = Server::default();
    let roster = Fixed::of(&[ONE, TWO], recovery());
    history(
        &server,
        &roster,
        &[Act::Put {
            two: false,
            record: 1,
            content: b"kept".to_vec(),
        }],
    );
    (server, roster)
}

/// What `ONE` refuses the log for.
fn refused(server: &Server, roster: &Fixed) -> Refused {
    match opened::<Synchronised>(server, ONE, roster, None) {
        Err(Unopened::Refused(refused)) => refused,
        Err(other) => panic!("refused, and was {}", atomos_error::said(&other)),
        Ok(_) => panic!("refused, and was opened"),
    }
}

#[test]
fn a_batch_the_roster_s_device_wrote_at_the_head_stands() {
    let (server, roster) = with_a_record();
    let body = at_head(&server, TWO);
    appended(&server, TWO, TWO, &body);
    let collection = synchronised(&server, ONE, &roster);
    assert_eq!(collection.state().records().count(), 1);
    // One whose author saw an earlier head of the same log -- the empty
    // one -- stands too: what it saw is the log's beginning.
    let mut body = at_head(&server, TWO);
    body.seen.collection = Head::EMPTY;
    appended(&server, TWO, TWO, &body);
    let collection = synchronised(&server, ONE, &roster);
    assert_eq!(collection.state().records().count(), 1);
}

/// Verifies: REQ-SECRETS-87. Technique: decision-table (an author the
/// roster does not know). Oracle: specification.
#[test]
fn a_batch_by_an_author_the_roster_does_not_admit_is_refused() {
    let (server, roster) = with_a_record();
    let body = at_head(&server, STRANGER);
    appended(&server, TWO, STRANGER, &body);
    let index = body.index;
    assert!(matches!(
        refused(&server, &roster),
        Refused::Unknown { index: at, author } if at == index && author == STRANGER.id()
    ));
}

/// Verifies: REQ-SECRETS-87. Technique: decision-table (a signature by
/// another device). Oracle: specification.
#[test]
fn a_batch_its_author_did_not_sign_is_refused() {
    let (server, roster) = with_a_record();
    let body = at_head(&server, TWO);
    appended(&server, TWO, ONE, &body);
    assert!(matches!(
        refused(&server, &roster),
        Refused::Forged { index } if index == body.index
    ));
}

/// Verifies: REQ-SECRETS-87. Technique: decision-table (a batch at another
/// place). Oracle: specification.
#[test]
fn a_batch_replayed_or_reordered_to_another_place_is_refused() {
    let (server, roster) = with_a_record();
    // The batch that stands at the head's place, appended again one later.
    let mut body = at_head(&server, TWO);
    appended(&server, TWO, TWO, &body);
    body.seen.collection.size += 1;
    let index = body.index;
    appended(&server, TWO, TWO, &body);
    assert!(matches!(
        refused(&server, &roster),
        Refused::Misplaced { index: at } if at == index + 1
    ));
}

/// Verifies: REQ-SECRETS-87, REQ-SECRETS-93. Technique: decision-table
/// (another collection, another reach). Oracle: specification.
#[test]
fn a_batch_of_another_collection_or_reach_is_refused() {
    for change in [
        (|body: &mut Body| body.collection = CollectionId::of([0xc1; 16])) as fn(&mut Body),
        |body: &mut Body| body.reach = Reach::Local,
    ] {
        let (server, roster) = with_a_record();
        let mut body = at_head(&server, TWO);
        change(&mut body);
        appended(&server, TWO, TWO, &body);
        assert!(matches!(
            refused(&server, &roster),
            Refused::Misplaced { index } if index == body.index
        ));
    }
}

/// Verifies: REQ-SECRETS-87. Technique: decision-table (another root, a
/// size beyond, the empty root). Oracle: specification.
#[test]
fn a_batch_whose_author_saw_another_log_is_refused() {
    for change in [
        (|body: &mut Body| body.seen.collection.root = [7; 32]) as fn(&mut Body),
        |body: &mut Body| body.seen.collection.size += 1,
        |body: &mut Body| body.seen.collection.root = Head::EMPTY.root,
    ] {
        let (server, roster) = with_a_record();
        let mut body = at_head(&server, TWO);
        change(&mut body);
        appended(&server, TWO, TWO, &body);
        assert!(matches!(
            refused(&server, &roster),
            Refused::Moved { index } if index == body.index
        ));
    }
}

/// The collection begun by `ONE` and its store then, and a record written
/// after it by `ONE`, whose checkpoint `ONE` holds: of size 2.
fn pinned_past_its_beginning() -> (Server, Fixed, Kept, String) {
    let server = Server::default();
    let roster = Fixed::of(&[ONE, TWO], recovery());
    let mut one = synchronised(&server, ONE, &roster);
    one.begin(&roster).expect("begun");
    let begun = server.kept();
    let note = Note(b"held".to_vec());
    one.write(
        &roster,
        &[Change::Put {
            record: record(1),
            content: &note,
        }],
    )
    .expect("written");
    let pinned = one.pinned().to_owned();
    (server, roster, begun, pinned)
}

/// The record of `byte` written by `party` on what `server` shows.
fn written(server: &Server, roster: &Fixed, party: Party, byte: u8) {
    let note = Note(vec![byte]);
    synchronised(server, party, roster)
        .write(
            roster,
            &[Change::Put {
                record: record(byte),
                content: &note,
            }],
        )
        .expect("written");
}

#[test]
fn a_log_forked_below_a_device_s_checkpoint_and_grown_past_it_is_refused() {
    let (server, roster, begun, pinned) = pinned_past_its_beginning();
    // Put back to its beginning, and written on by `TWO` past the size
    // `ONE` holds: a history of its own.
    server.restore(begun);
    for byte in [2, 3] {
        written(&server, &roster, TWO, byte);
    }
    let refused = opened::<Synchronised>(&server, ONE, &roster, Some(&pinned)).expect_err("forked");
    assert!(
        matches!(refused, Unopened::Refused(Refused::Fork { held: 2, .. })),
        "{}",
        atomos_error::said(&refused)
    );
    // A device that holds no checkpoint reads the fork as the history.
    assert!(opened::<Synchronised>(&server, TWO, &roster, None).is_ok());
}

#[test]
fn a_log_grown_past_a_device_s_checkpoint_whose_proof_is_withheld_is_refused() {
    let (server, roster, _, pinned) = pinned_past_its_beginning();
    written(&server, &roster, TWO, 2);
    // Every hash tile withheld: no proof shows the log grew from what `ONE`
    // holds.
    let mut withheld = server.kept();
    withheld.retain(|key, _| !key.starts_with("tile/0/"));
    server.restore(withheld);
    let refused =
        opened::<Synchronised>(&server, ONE, &roster, Some(&pinned)).expect_err("withheld");
    assert!(
        matches!(refused, Unopened::Refused(Refused::Fork { held: 2, .. })),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_checkpoint_signed_by_a_key_outside_the_roster_is_refused() {
    let (server, roster) = with_a_record();
    let body = at_head(&server, TWO);
    appended(&server, STRANGER, TWO, &body);
    assert!(matches!(refused(&server, &roster), Refused::Log(_)));
}

#[test]
fn the_bundle_the_head_covers_changed_by_a_byte_is_refused() {
    let (server, roster) = with_a_record();
    let before = server.kept();
    let body = at_head(&server, TWO);
    appended(&server, TWO, TWO, &body);
    let mut kept = server.kept();
    let bundle = kept
        .keys()
        .find(|key| key.starts_with("tile/entries/") && !before.contains_key(*key))
        .expect("a new bundle")
        .clone();
    let bytes = kept.get_mut(&bundle).expect("kept");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    server.restore(kept);
    assert!(matches!(refused(&server, &roster), Refused::Log(_)));
}

/// The person's other collection, on `server`, opened on `party`.
fn other(server: &Server, party: Party, roster: &Fixed) -> Collection<Server, Note, Synchronised> {
    Collection::open(server.clone(), elsewhere(), party.author(), roster, None).expect("opened")
}

/// The other collection's identifier.
fn elsewhere() -> CollectionId {
    CollectionId::of([0xc1; 16])
}

/// Verifies: REQ-SECRETS-86. Technique: scenario (the person's other
/// collection forked and withheld for one device). Oracle: specification
/// (review H4: the own collection names the others' heads).
#[test]
fn another_collection_forked_or_withheld_for_one_device_is_caught_by_the_own_collection() {
    let (own, roster) = with_a_record();
    let elsewhere_server = Server::default();
    let mut x = other(&elsewhere_server, ONE, &roster);
    x.begin(&roster).expect("begun");
    let earlier = elsewhere_server.kept();
    let note = Note(b"seen by one".to_vec());
    x.write(
        &roster,
        &[Change::Put {
            record: record(1),
            content: &note,
        }],
    )
    .expect("written");
    // ONE names the head it holds of the other collection in the own.
    let mut mine = synchronised(&own, ONE, &roster);
    mine.see(vec![(elsewhere(), x.head())]);
    mine.write(&roster, &[Change::Remove(record(7))])
        .expect("written");
    // In a later session ONE writes again before it names any other
    // collection: its earlier head of the other one still stands.
    synchronised(&own, ONE, &roster)
        .write(&roster, &[Change::Remove(record(8))])
        .expect("written");
    let own_on_two = synchronised(&own, TWO, &roster);
    assert!(
        own_on_two
            .agrees(&other(&elsewhere_server, TWO, &roster))
            .is_ok()
    );
    // Withheld: TWO is shown the other collection as it was before.
    let kept = elsewhere_server.kept();
    elsewhere_server.restore(earlier.clone());
    assert!(matches!(
        own_on_two.agrees(&other(&elsewhere_server, TWO, &roster)),
        Err(Refused::Behind { collection, author, seen: 2, shown: 1 })
            if collection == elsewhere() && author == ONE.id()
    ));
    // Forked: TWO writes on what it was shown, a history of its own.
    let theirs = Note(b"written by two".to_vec());
    other(&elsewhere_server, TWO, &roster)
        .write(
            &roster,
            &[Change::Put {
                record: record(2),
                content: &theirs,
            }],
        )
        .expect("written");
    assert!(matches!(
        own_on_two.agrees(&other(&elsewhere_server, TWO, &roster)),
        Err(Refused::Forked { collection, author, size: 2 })
            if collection == elsewhere() && author == ONE.id()
    ));
    // A collection no batch names a head of is held to nothing.
    elsewhere_server.restore(kept);
    let unnamed = Server::default();
    let mut third: Collection<Server, Note, Synchronised> = Collection::open(
        unnamed,
        CollectionId::of([0xc2; 16]),
        TWO.author(),
        &roster,
        None,
    )
    .expect("opened");
    third.begin(&roster).expect("begun");
    assert!(own_on_two.agrees(&third).is_ok());
}

/// What the server does.
#[derive(Debug, Clone)]
enum Move {
    /// It shows the log as it was after the act `at`.
    Truncate { at: prop::sample::Index },
    /// It shows the log as it was after `at` to a device, which writes.
    Fork { at: prop::sample::Index, two: bool },
    /// It drops one key it keeps.
    Drop { key: prop::sample::Index },
    /// It changes a byte of one key it keeps.
    Change {
        key: prop::sample::Index,
        at: prop::sample::Index,
        by: u8,
    },
    /// It swaps the bytes of two keys it keeps.
    Swap {
        one: prop::sample::Index,
        other: prop::sample::Index,
    },
}

fn moves() -> impl Strategy<Value = Move> {
    prop_oneof![
        any::<prop::sample::Index>().prop_map(|at| Move::Truncate { at }),
        (any::<prop::sample::Index>(), any::<bool>()).prop_map(|(at, two)| Move::Fork { at, two }),
        any::<prop::sample::Index>().prop_map(|key| Move::Drop { key }),
        (
            any::<prop::sample::Index>(),
            any::<prop::sample::Index>(),
            1..=255_u8
        )
            .prop_map(|(key, at, by)| Move::Change { key, at, by }),
        (any::<prop::sample::Index>(), any::<prop::sample::Index>())
            .prop_map(|(one, other)| Move::Swap { one, other }),
    ]
}

proptest! {
    // Each case signs and opens a log of up to nine appends, several times
    // over: a second or so, which the tier's count would make minutes.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    /// Every device reads what the history wrote, the same on each, sealed
    /// and opened at their places; and no key seals twice: every record the
    /// log holds -- written, written again after another device moved the
    /// head, or sealed anew by a reseal -- carries a salt of its own.
    #[test]
    fn every_device_reads_what_an_honest_history_wrote(acts in acts()) {
        let server = Server::default();
        let roster = Fixed::of(&[ONE, TWO], recovery());
        let (model, _) = history(&server, &roster, &acts);
        for party in [ONE, TWO] {
            prop_assert_eq!(&read(&server, party, &roster, None).expect("opened"), &model);
        }
        let salts = salts(&server, &roster);
        let distinct: BTreeSet<&Vec<u8>> = salts.iter().collect();
        prop_assert_eq!(distinct.len(), salts.len());
    }

    /// Verifies: REQ-SECRETS-86. Technique: property (a server's moves
    /// over honest histories). Oracle: the honest history's records.
    ///
    /// Whatever the server does, a device that holds the newest checkpoint
    /// either reads what the history wrote or refuses the log: a log put
    /// back or forked after its checkpoint is refused, and what the server
    /// changed is refused or changed nothing.
    #[test]
    fn a_server_s_moves_are_refused_or_change_nothing(acts in acts(), mv in moves()) {
        let server = Server::default();
        let roster = Fixed::of(&[ONE, TWO], recovery());
        let (model, kept) = history(&server, &roster, &acts);
        let pinned = synchronised(&server, ONE, &roster).pinned().to_owned();
        match &mv {
            Move::Truncate { at } => {
                server.restore(kept[at.index(kept.len() - 1)].clone());
                let refused = read(&server, ONE, &roster, Some(&pinned)).expect_err("put back");
                prop_assert!(matches!(refused, Unopened::Refused(Refused::Rollback { .. })), "{}", atomos_error::said(&refused));
                // A device that holds no checkpoint reads what was withheld
                // from it as a history that was.
                prop_assert!(read(&server, TWO, &roster, None).is_ok());
            }
            Move::Fork { at, two } => {
                server.restore(kept[at.index(kept.len() - 1)].clone());
                let note = Note(b"after the fork".to_vec());
                synchronised(&server, party(*two), &roster)
                    .write(&roster, &[Change::Put { record: record(9), content: &note }])
                    .expect("written");
                let refused = read(&server, ONE, &roster, Some(&pinned)).expect_err("forked");
                prop_assert!(
                    matches!(
                        refused,
                        Unopened::Refused(Refused::Rollback { .. } | Refused::Fork { .. })
                    ),
                    "{}",
                    atomos_error::said(&refused)
                );
            }
            Move::Drop { key } => {
                let mut changed = server.kept();
                let name = changed.keys().nth(key.index(changed.len())).expect("a key").clone();
                changed.remove(&name);
                server.restore(changed);
                unchanged_or_refused(&server, &roster, &pinned, &model, name == HEAD)?;
            }
            Move::Change { key, at, by } => {
                let mut changed = server.kept();
                let name = changed.keys().nth(key.index(changed.len())).expect("a key").clone();
                let bytes = changed.get_mut(&name).expect("kept");
                if !bytes.is_empty() {
                    let at = at.index(bytes.len());
                    bytes[at] ^= by;
                }
                server.restore(changed);
                unchanged_or_refused(&server, &roster, &pinned, &model, false)?;
            }
            Move::Swap { one, other } => {
                let mut changed = server.kept();
                let names: Vec<String> = changed.keys().cloned().collect();
                let one = &names[one.index(names.len())];
                let other = &names[other.index(names.len())];
                let first = changed[one].clone();
                let second = changed[other].clone();
                changed.insert(one.clone(), second);
                changed.insert(other.clone(), first);
                server.restore(changed);
                unchanged_or_refused(&server, &roster, &pinned, &model, false)?;
            }
        }
    }
}

/// That `ONE`, holding `pinned`, either reads `model` or refuses the log --
/// refuses it where `refuse` says it must.
fn unchanged_or_refused(
    server: &Server,
    roster: &Fixed,
    pinned: &str,
    model: &BTreeMap<RecordId, Note>,
    refuse: bool,
) -> Result<(), TestCaseError> {
    match read(server, ONE, roster, Some(pinned)) {
        Ok(read) => {
            prop_assert!(!refuse);
            prop_assert_eq!(&read, model);
        }
        Err(Unopened::Refused(_)) => {}
        Err(other) => prop_assert!(false, "{}", atomos_error::said(&other)),
    }
    Ok(())
}
