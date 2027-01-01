// SPDX-License-Identifier: Apache-2.0

//! A collection as the person's devices use it: begun, written by each,
//! read back the same on each, sealed anew under a new generation and
//! pruned, opened again against the checkpoint a device holds, recovered
//! with the recovery code, and kept apart by its reach.

mod common;

use std::hash::{BuildHasher, RandomState};
use std::io;

use atomos_cbor::{Admission, Form, Value};
use atomos_collection::batch::{
    Body, Entry, LONGEST, Malformed, NAMESPACE, Reach, RecordKind, Seen, Signed,
};
use atomos_collection::id::{CollectionId, DeviceId, Generation, Head, RecordId};
use atomos_collection::key::CollectionKey;
use atomos_collection::record::{self, Place};
use atomos_collection::roster::Act;
use atomos_collection::{
    Change, Collection, Content, Local, Passed, Refused, Synchronised, Unopened, Unread, Unwritten,
};
use atomos_cryptography::signature::SigningKey;
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::Log;
use atomos_ledger::store::{Created, Store, Swapped};

use common::{
    Fixed, Note, Party, Server, another_code, code, notes, opened, record, recovery, scope,
    synchronised,
};

/// The person's two devices.
const ONE: Party = Party(1);
const TWO: Party = Party(2);
/// A device the roster knows that is no recipient of the collection's key.
const THREE: Party = Party(3);

/// A collection begun on `ONE` among both devices, on a new server.
fn begun() -> (Server, Fixed) {
    let server = Server::default();
    let roster = Fixed::of(&[ONE, TWO], recovery());
    synchronised(&server, ONE, &roster)
        .begin(&roster)
        .expect("begun");
    (server, roster)
}

/// The entry `entry` makes at the place it is given, appended by `TWO` by
/// hand at the log's head.
fn appended_by_hand(server: &Server, entry: impl FnOnce(u64) -> Entry) {
    appended_bytes_by_hand(server, |mut body| {
        body.entries = vec![entry(body.index)];
        Signed::new(&body, &SigningKey::from_seed(&TWO.seed()).expect("a key"))
            .expect("signed")
            .bytes()
    });
}

/// The batch `batch` makes of a body of no entries by `TWO` at the log's
/// head, appended by hand.
fn appended_bytes_by_hand(server: &Server, batch: impl FnOnce(Body) -> Vec<u8>) {
    let composite = Composite::new(&TWO.id().name(), &TWO.seed()).expect("a key");
    let others =
        [Verifier::composite(&ONE.id().name(), &ONE.device().signing).expect("a verifier")];
    let mut log =
        Log::among(server.clone(), composite, &notes().origin(), &others).expect("opened");
    let head = log.reader().checkpoint().clone();
    let body = Body {
        collection: notes(),
        reach: Reach::Synchronised,
        index: head.size,
        author: TWO.id(),
        seen: Seen {
            collection: Head {
                size: head.size,
                root: head.root,
            },
            roster: Head::EMPTY,
            others: Vec::new(),
        },
        entries: Vec::new(),
    };
    log.append(&[batch(body).as_slice()], None)
        .expect("appended");
}

/// `record(1)` sealed by `TWO` under `key` at `index`.
fn sealed_under(key: &CollectionKey, index: u64) -> Entry {
    let place = Place {
        collection: notes(),
        record: record(1),
        kind: RecordKind(7),
        author: TWO.id(),
        index,
    };
    Entry::Record(record::seal(key, &place, b"by hand").expect("sealed"))
}

#[test]
fn what_one_device_writes_every_device_reads_the_same() {
    let (server, roster) = begun();
    let note = Note(b"the door code is 4711".to_vec());
    synchronised(&server, ONE, &roster)
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect("written");
    let other = Note(b"the bank's number".to_vec());
    synchronised(&server, TWO, &roster)
        .write(
            &roster,
            &[
                Change::Put {
                    record: record(2),
                    content: &other,
                },
                Change::Remove(record(1)),
            ],
        )
        .expect("written");
    for party in [ONE, TWO] {
        let collection = synchronised(&server, party, &roster);
        let records: Vec<RecordId> = collection.state().records().map(|(id, _)| *id).collect();
        assert_eq!(records, [record(2)]);
        assert_eq!(collection.read(record(2)).expect("read"), other);
        assert!(matches!(
            collection.read(record(1)),
            Err(Unread::Absent { record: absent }) if absent == record(1)
        ));
        assert_eq!(collection.state().generation(), Some(Generation::FIRST));
        assert_eq!(collection.state().skipped().len(), 0);
    }
}

#[test]
fn a_write_that_loses_the_head_is_written_again_sealed_anew_at_its_new_place() {
    let (server, roster) = begun();
    let mut late = synchronised(&server, ONE, &roster);
    let note = Note(b"written first".to_vec());
    synchronised(&server, TWO, &roster)
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect("written");
    let mine = Note(b"written late".to_vec());
    let changes = [Change::Put {
        record: record(2),
        content: &mine,
    }];
    assert!(matches!(
        late.write(&roster, &changes),
        Err(Unwritten::Moved)
    ));
    let mut again = synchronised(&server, ONE, &roster);
    again
        .write(&roster, &changes)
        .expect("written at its new place");
    let read = synchronised(&server, TWO, &roster);
    let (_, live) = read
        .state()
        .records()
        .find(|(id, _)| **id == record(2))
        .expect("stands");
    assert_eq!(live.index, 2);
    assert_eq!(read.read(record(2)).expect("read"), mine);
}

/// Verifies: REQ-SECRETS-92. Technique: metamorphic (the records before and
/// after a reseal). Oracle: the records read before it.
#[test]
fn a_reseal_seals_every_record_anew_and_the_old_generation_s_key_opens_none() {
    // Metamorphic: the same records before and after; every one under the
    // new generation; the old generation's key, which a revoked device
    // holds, opens none of them.
    let (server, roster) = begun();
    let written: Vec<Note> = (0..40_u8).map(|byte| Note(vec![byte; 1500])).collect();
    let changes: Vec<Change<'_, Note>> = written
        .iter()
        .enumerate()
        .map(|(at, note)| Change::Put {
            record: record(u8::try_from(at).expect("small")),
            content: note,
        })
        .collect();
    synchronised(&server, ONE, &roster)
        .write(&roster, &changes)
        .expect("written");
    let before = synchronised(&server, TWO, &roster);
    let old: Vec<(RecordId, Note)> = before
        .state()
        .records()
        .map(|(id, _)| (*id, before.read(*id).expect("read")))
        .collect();
    let mut resealing = synchronised(&server, ONE, &roster);
    resealing.reseal(&roster).expect("sealed anew");
    let after = synchronised(&server, TWO, &roster);
    let second = Generation::FIRST.next().expect("a second");
    assert_eq!(after.state().generation(), Some(second));
    let new: Vec<(RecordId, Note)> = after
        .state()
        .records()
        .map(|(id, live)| {
            assert_eq!(live.sealed.generation, second);
            (*id, after.read(*id).expect("read"))
        })
        .collect();
    assert_eq!(new, old);
    // The forty records of 1500 bytes do not fit one batch: the reseal took
    // several, its statement in the last, naming the place of the first.
    let statement = after.state().statement().expect("a statement");
    let offered = after.offered(0).expect("offered");
    assert!(offered.batches.len() > 4, "{}", offered.batches.len());
    assert!(
        after
            .state()
            .records()
            .all(|(_, live)| live.index >= statement)
    );
    // The first generation's key, as a device that left holds it: it opens
    // no record that stands, at its place or with its generation's name.
    let first = Signed::read(&offered.batches[0]).expect("a batch");
    let Some(Entry::Keys(keys)) = first.entries().expect("entries").into_iter().next() else {
        panic!("the first batch begins with a key entry");
    };
    let old_key = CollectionKey::opened(notes(), &keys, ONE.id(), &ONE.holder()).expect("opened");
    assert_eq!(old_key.generation(), Generation::FIRST);
    for (_, live) in after.state().records() {
        assert!(
            record::open(&old_key, notes(), live.author, live.index, &live.sealed)
                .expect("its key derived")
                .is_err()
        );
        let mut named = live.sealed.clone();
        named.generation = Generation::FIRST;
        assert!(
            record::open(&old_key, notes(), live.author, live.index, &named)
                .expect("its key derived")
                .is_err()
        );
    }
}

#[test]
fn a_collection_pruned_to_its_statement_reads_the_same_and_holds_nothing_below() {
    let (server, roster) = begun();
    for round in 0..3_u8 {
        let note = Note(vec![round; 600]);
        synchronised(&server, ONE, &roster)
            .write(
                &roster,
                &[Change::Put {
                    record: record(round),
                    content: &note,
                }],
            )
            .expect("written");
    }
    synchronised(&server, TWO, &roster)
        .write(&roster, &[Change::Remove(record(1))])
        .expect("written");
    let mut collection = synchronised(&server, ONE, &roster);
    assert_eq!(collection.prune().expect("nothing to prune"), None);
    collection.reseal(&roster).expect("sealed anew");
    let minimum = collection.state().statement().expect("a statement");
    assert_eq!(collection.prune().expect("pruned"), Some(minimum));
    let pinned = collection.pinned().to_owned();
    let reopened = opened::<Synchronised>(&server, TWO, &roster, Some(&pinned)).expect("opened");
    let records: Vec<RecordId> = reopened.state().records().map(|(id, _)| *id).collect();
    assert_eq!(records, [record(0), record(2)]);
    assert_eq!(reopened.read(record(2)).expect("read"), Note(vec![2; 600]));
    // A collection opened afresh begins at the minimum and offers what is
    // from it on.
    let offered = reopened.offered(minimum).expect("offered");
    assert_ne!(offered.batches.len(), 0);
}

/// Verifies: REQ-SECRETS-94. Technique: scenario (a device prunes by the
/// engine alone). Oracle: specification.
#[test]
fn a_log_pruned_to_a_minimum_no_statement_names_is_refused() {
    let (server, roster) = begun();
    let note = Note(b"kept".to_vec());
    let mut collection = synchronised(&server, ONE, &roster);
    collection
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect("written");
    drop(collection);
    // A device of the roster -- one that went astray, or whose key was
    // taken -- prunes the log by the engine alone, with no statement.
    let signer = Composite::new(&ONE.id().name(), &ONE.seed()).expect("a key");
    let mut log = Log::among(server.clone(), signer, &notes().origin(), &[]).expect("opened");
    log.prune(1).expect("pruned");
    let refused = opened::<Synchronised>(&server, TWO, &roster, None).expect_err("unstated");
    assert!(
        matches!(refused, Unopened::Refused(Refused::Unstated { minimum: 1 })),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn the_recovery_code_opens_every_generation_of_the_collection_s_key() {
    let typed = code();
    let scope = scope();
    let mut roster = Fixed::of(&[ONE], typed.code().recipient(&scope).expect("derived"));
    let server = Server::default();
    let mut collection = synchronised(&server, ONE, &roster);
    collection.begin(&roster).expect("begun");
    let note = Note(b"recovered".to_vec());
    collection
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect("written");
    collection.reseal(&roster).expect("sealed anew");
    // A new device that is no recipient of any generation: it holds no key
    // until the code is typed on it.
    roster.devices.push(TWO.device());
    let mut recovering = synchronised(&server, TWO, &roster);
    assert!(matches!(
        recovering.read(record(1)),
        Err(Unread::Unheld { .. })
    ));
    assert_eq!(recovering.recovered(typed.code(), &scope), 2);
    assert_eq!(recovering.recovered(typed.code(), &scope), 0);
    assert_eq!(recovering.read(record(1)).expect("read"), note);
    // Another scope's, or another code, opens nothing.
    let other = another_code();
    let mut stranger = synchronised(&server, TWO, &roster);
    assert_eq!(stranger.recovered(other.code(), &scope), 0);
    let elsewhere = atomos_recovery::Scope::named("grace").expect("a scope");
    assert_eq!(stranger.recovered(typed.code(), &elsewhere), 0);
}

/// Verifies: REQ-SECRETS-93. Technique: decision-table (each reach opened
/// as the other). Oracle: specification.
#[test]
fn a_local_collection_s_batches_are_refused_by_a_synchronised_one_and_the_other_way() {
    let server = Server::default();
    let roster = Fixed::of(&[ONE], recovery());
    let mut local = opened::<Local>(&server, ONE, &roster, None).expect("opened");
    local.begin(&roster).expect("begun");
    let refused = opened::<Synchronised>(&server, ONE, &roster, None).expect_err("local");
    assert!(
        matches!(refused, Unopened::Refused(Refused::Misplaced { index: 0 })),
        "{}",
        atomos_error::said(&refused)
    );
    let elsewhere = Server::default();
    synchronised(&elsewhere, ONE, &roster)
        .begin(&roster)
        .expect("begun");
    let refused = opened::<Local>(&elsewhere, ONE, &roster, None).expect_err("synchronised");
    assert!(matches!(
        refused,
        Unopened::Refused(Refused::Misplaced { index: 0 })
    ));
}

#[test]
fn what_the_roster_does_not_let_a_device_do_is_passed_over_and_kept() {
    let (server, mut roster) = begun();
    roster.denied.push((TWO.id(), Act::Record));
    let note = Note(b"not allowed".to_vec());
    let mut two = synchronised(&server, TWO, &roster);
    two.write(
        &roster,
        &[Change::Put {
            record: record(1),
            content: &note,
        }],
    )
    .expect("appended");
    let read = synchronised(&server, ONE, &roster);
    assert_eq!(read.state().records().count(), 0);
    assert_eq!(read.state().skipped().len(), 1);
    let skipped = &read.state().skipped()[0];
    assert_eq!((skipped.index, skipped.author), (1, TWO.id()));
    assert_eq!(skipped.why, Passed::Role { act: Act::Record });
}

#[test]
fn a_record_under_a_generation_that_is_not_the_newest_is_passed_over() {
    // A device that kept the old generation's key -- one revoked, which the
    // roster still lets write here -- writes under it after a reseal.
    let (server, roster) = begun();
    let mut stale = synchronised(&server, TWO, &roster);
    synchronised(&server, ONE, &roster)
        .reseal(&roster)
        .expect("sealed anew");
    let note = Note(b"under the old key".to_vec());
    assert!(matches!(
        stale.write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note
            }]
        ),
        Err(Unwritten::Moved)
    ));
    // Written by hand at the head, under a key of the first generation.
    drop(stale);
    let key = CollectionKey::drawn(Generation::FIRST).expect("drawn");
    appended_by_hand(&server, |index| sealed_under(&key, index));
    let read = synchronised(&server, ONE, &roster);
    assert_eq!(read.state().records().count(), 0);
    assert_eq!(
        read.state().skipped().last().map(|skipped| &skipped.why),
        Some(&Passed::Stale { record: record(1) })
    );
}

#[test]
fn the_longest_record_is_written_and_sealed_anew_beside_a_hundred_other_heads() {
    let (server, roster) = begun();
    let longest = Note(vec![0x5a; atomos_collection::record::LONGEST]);
    let others: Vec<(CollectionId, Head)> = (0..100_u8)
        .map(|byte| (CollectionId::of([byte; 16]), Head::EMPTY))
        .collect();
    let mut collection = synchronised(&server, ONE, &roster);
    collection.see(others);
    collection
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &longest,
            }],
        )
        .expect("written");
    collection.reseal(&roster).expect("sealed anew");
    let read = synchronised(&server, TWO, &roster);
    assert_eq!(read.read(record(1)).expect("read"), longest);
}

#[test]
fn a_device_that_verified_a_log_refuses_a_store_with_none_and_begins_none_in_it() {
    let (server, roster) = begun();
    let pinned = synchronised(&server, ONE, &roster).pinned().to_owned();
    server.restore(common::Kept::new());
    let refused = opened::<Synchronised>(&server, ONE, &roster, Some(&pinned)).expect_err("empty");
    assert!(
        matches!(
            refused,
            Unopened::Refused(Refused::Rollback { held: 1, shown: 0 })
        ),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(server.kept().len(), 0, "nothing was written");
}

#[test]
fn a_record_that_opens_nowhere_stands_alike_on_every_device_and_a_reseal_removes_it() {
    // An admitted device seals a record under a key of the newest
    // generation's number that is not the generation's key: every device
    // takes it alike, whether it holds the key or not, and it opens on none.
    let server = Server::default();
    let mut roster = Fixed::of(&[ONE, TWO], recovery());
    roster.devices.push(THREE.device());
    synchronised(&server, ONE, &roster)
        .begin(&roster)
        .expect("begun");
    let key = CollectionKey::drawn(Generation::FIRST).expect("drawn");
    appended_by_hand(&server, |index| sealed_under(&key, index));
    let holding = synchronised(&server, ONE, &roster);
    assert!(matches!(holding.read(record(1)), Err(Unread::Unopened(_))));
    let without = synchronised(&server, THREE, &roster);
    assert!(matches!(
        without.read(record(1)),
        Err(Unread::Unheld { .. })
    ));
    let records = |collection: &atomos_collection::Collection<Server, Note, Synchronised>| {
        collection
            .state()
            .records()
            .map(|(id, live)| (*id, live.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(records(&holding), records(&without));
    // The device that cannot open it cannot seal it anew; the one that
    // holds the key removes it.
    let mut stuck = synchronised(&server, THREE, &roster);
    assert!(matches!(
        stuck.reseal(&roster),
        Err(Unwritten::Unreadable { record: at }) if at == record(1)
    ));
    synchronised(&server, ONE, &roster)
        .reseal(&roster)
        .expect("sealed anew");
    assert_eq!(
        synchronised(&server, TWO, &roster)
            .state()
            .records()
            .count(),
        0
    );
}

#[test]
fn a_later_entry_of_a_generation_that_wraps_another_key_gives_no_device_a_key() {
    // A device joins: a later entry of the first generation wraps its key to
    // it -- here another key, which the first entry does not commit to.
    let server = Server::default();
    let mut roster = Fixed::of(&[ONE, TWO], recovery());
    synchronised(&server, ONE, &roster)
        .begin(&roster)
        .expect("begun");
    roster.devices.push(THREE.device());
    roster.recipients.push(THREE.id());
    let other = CollectionKey::drawn(Generation::FIRST).expect("drawn");
    let entry = other.entry(notes(), &roster).expect("wrapped");
    appended_by_hand(&server, |_| Entry::Keys(entry));
    let joined = synchronised(&server, THREE, &roster);
    assert!(!joined.state().holds(Generation::FIRST));
    assert!(matches!(
        joined.state().skipped().last().map(|skipped| &skipped.why),
        Some(Passed::Key {
            why: atomos_collection::key::Unopened::Uncommitted,
            ..
        })
    ));
    // The devices that held the first key keep it, and the generation is
    // every device's alike.
    let one = synchronised(&server, ONE, &roster);
    assert!(one.state().holds(Generation::FIRST));
    assert_eq!(one.state().generation(), joined.state().generation());
}

#[test]
fn an_identifier_prints_the_kind_it_names() {
    assert_eq!(
        format!("{:?}", DeviceId::of([1; 16])),
        "DeviceId(01010101010101010101010101010101)"
    );
    assert_eq!(
        format!("{:?}", RecordId::of([2; 16])),
        "RecordId(02020202020202020202020202020202)"
    );
    assert_eq!(
        format!("{:?}", CollectionId::of([3; 16])),
        "CollectionId(03030303030303030303030303030303)"
    );
}

#[test]
fn identifiers_order_and_hash_as_their_bytes_and_generations_count_from_one() {
    let drawn = [
        RecordId::drawn().expect("drawn"),
        RecordId::drawn().expect("drawn"),
    ];
    assert_ne!(drawn[0], drawn[1]);
    assert!(record(1) < record(2));
    let state = RandomState::new();
    assert_eq!(state.hash_one(record(1)), state.hash_one([1_u8; 16]));
    assert_eq!(Generation::of(0), None);
    assert_eq!(Generation::of(2), Generation::FIRST.next());
    assert_eq!(Generation::of(u32::MAX).expect("a generation").next(), None);
    assert_eq!(Generation::FIRST.to_string(), "1");
}

#[test]
fn an_author_and_a_collection_show_their_identifiers_and_nothing_of_a_key() {
    let author = ONE.author();
    assert_eq!(author.id(), ONE.id());
    assert_eq!(
        format!("{author:?}"),
        format!("Author {{ id: {:?}, .. }}", ONE.id())
    );
    let (server, roster) = begun();
    let collection = synchronised(&server, ONE, &roster);
    assert_eq!(collection.id(), notes());
    assert_eq!(
        format!("{collection:?}"),
        format!(
            "Collection {{ id: {:?}, reach: Synchronised, size: 1, .. }}",
            notes()
        )
    );
}

#[test]
fn a_collection_begins_once_and_a_reseal_of_one_not_begun_makes_its_first_generation() {
    let (server, roster) = begun();
    assert!(matches!(
        synchronised(&server, ONE, &roster).begin(&roster),
        Err(Unwritten::Moved)
    ));
    let fresh = Server::default();
    let mut collection = synchronised(&fresh, ONE, &roster);
    collection.reseal(&roster).expect("sealed");
    assert_eq!(collection.state().generation(), Some(Generation::FIRST));
    assert!(collection.state().holds(Generation::FIRST));
    assert_eq!(collection.state().statement(), Some(0));
}

/// A content that reads no record: what a collection's content is where
/// the bytes are not its own.
#[derive(Debug)]
struct Refusing;

atomos_error::error! {
    /// Why a record is no [`Refusing`] content: none is.
    #[error("no record is this content")]
    #[derive(Debug)]
    struct NotContent;
}

impl Content for Refusing {
    type Malformed = NotContent;

    fn kind(&self) -> RecordKind {
        RecordKind(8)
    }

    fn write(&self, _: &mut atomos_secret::Buffer) {}

    fn read(_: RecordKind, _: &[u8]) -> Result<Self, NotContent> {
        Err(NotContent)
    }
}

#[test]
fn a_record_whose_bytes_are_no_content_is_not_read_and_its_identifier_said() {
    let (server, roster) = begun();
    let note = Note(b"a note".to_vec());
    synchronised(&server, ONE, &roster)
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect("written");
    let refusing: Collection<Server, Refusing, Synchronised> =
        Collection::open(server.clone(), notes(), ONE.author(), &roster, None).expect("opened");
    assert!(matches!(
        refusing.read(record(1)),
        Err(Unread::Content { record: unread, .. }) if unread == record(1)
    ));
}

#[test]
fn a_batch_whose_entries_do_not_read_is_passed_over_and_the_log_still_reads() {
    let (server, roster) = begun();
    // A batch of one entry of a kind the form does not name, signed by its
    // author over its body.
    appended_bytes_by_hand(&server, |body| {
        let signed = Signed::new(&body, &SigningKey::from_seed(&TWO.seed()).expect("a key"))
            .expect("signed");
        let admission = Admission {
            depth: 8,
            length: LONGEST,
            tags: &[],
            floats: false,
            form: None,
        };
        let outer = atomos_cbor::read(&signed.bytes(), &admission)
            .expect("CBOR")
            .value;
        let written = outer.as_array().expect("a batch")[0]
            .as_bytes()
            .expect("a body");
        let Value::Array(mut fields) = atomos_cbor::read(written, &admission).expect("CBOR").value
        else {
            panic!("a body");
        };
        fields[6] = Value::Array(vec![Value::Array(vec![Value::from(9_u64)])]);
        let changed = atomos_cbor::write(&Value::Array(fields), Form::Deterministic).expect("CBOR");
        let signature = SigningKey::from_seed(&TWO.seed())
            .expect("a key")
            .sign(NAMESPACE, &changed)
            .expect("signed")
            .into_bytes();
        atomos_cbor::write(
            &Value::Array(vec![Value::Bytes(changed), Value::Bytes(signature)]),
            Form::Deterministic,
        )
        .expect("CBOR")
    });
    let read = synchronised(&server, ONE, &roster);
    assert_eq!(
        read.state().skipped().last().map(|skipped| &skipped.why),
        Some(&Passed::Malformed(Malformed::Part { part: "entry" }))
    );
    assert!(read.state().holds(Generation::FIRST));
}

#[test]
fn a_statement_that_would_take_away_what_stands_is_passed_over() {
    let (server, roster) = begun();
    // A minimum beyond the batch that states it.
    appended_by_hand(&server, |index| Entry::Pruning { minimum: index + 1 });
    let read = synchronised(&server, ONE, &roster);
    assert_eq!(
        read.state().skipped().last().map(|skipped| &skipped.why),
        Some(&Passed::Pruning { minimum: 2 })
    );
    assert_eq!(read.state().statement(), None);
}

#[test]
fn a_generation_that_does_not_follow_the_newest_is_passed_over() {
    let (server, roster) = begun();
    let third = Generation::of(3).expect("a generation");
    let entry = CollectionKey::drawn(third)
        .expect("drawn")
        .entry(notes(), &roster)
        .expect("wrapped");
    appended_by_hand(&server, |_| Entry::Keys(entry));
    let read = synchronised(&server, ONE, &roster);
    assert_eq!(
        read.state().skipped().last().map(|skipped| &skipped.why),
        Some(&Passed::Generation { generation: third })
    );
    assert_eq!(read.state().generation(), Some(Generation::FIRST));
    assert!(!read.state().holds(third));
}

#[test]
fn a_later_entry_wrapped_to_other_devices_alone_is_held_to_the_key_a_device_holds() {
    // Another key of the first generation, wrapped to `THREE` alone: the
    // devices that hold the first key find it does not commit to it.
    let (server, roster) = begun();
    let elsewhere = Fixed::of(&[THREE], recovery());
    let entry = CollectionKey::drawn(Generation::FIRST)
        .expect("drawn")
        .entry(notes(), &elsewhere)
        .expect("wrapped");
    appended_by_hand(&server, |_| Entry::Keys(entry));
    for party in [ONE, TWO] {
        let read = synchronised(&server, party, &roster);
        assert!(read.state().holds(Generation::FIRST));
        assert!(matches!(
            read.state().skipped().last().map(|skipped| &skipped.why),
            Some(Passed::Key {
                why: atomos_collection::key::Unopened::Uncommitted,
                ..
            })
        ));
    }
}

#[test]
fn a_wrap_to_a_device_that_does_not_open_for_it_is_said_and_its_key_kept() {
    // A later entry of the first generation whose wraps to `ONE` and `TWO`
    // are swapped: neither opens for the device it names.
    let (server, roster) = begun();
    let mut entry = CollectionKey::drawn(Generation::FIRST)
        .expect("drawn")
        .entry(notes(), &roster)
        .expect("wrapped");
    let first = entry.wraps[0].wrapped.clone();
    entry.wraps[0].wrapped = entry.wraps[1].wrapped.clone();
    entry.wraps[1].wrapped = first;
    appended_by_hand(&server, |_| Entry::Keys(entry));
    let read = synchronised(&server, ONE, &roster);
    assert!(read.state().holds(Generation::FIRST));
    assert!(matches!(
        read.state().skipped().last().map(|skipped| &skipped.why),
        Some(Passed::Key {
            why: atomos_collection::key::Unopened::Shut,
            ..
        })
    ));
}

/// The server's store as a server that refuses every write -- and, where
/// `head` is false, its head too -- answers.
#[derive(Debug, Clone)]
struct Unwritable {
    server: Server,
    head: bool,
}

/// What the store says where it refuses.
fn refused_by_the_store() -> io::Error {
    io::Error::other("the store refused")
}

impl Store for Unwritable {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, io::Error> {
        self.server.read(key)
    }

    fn create(&self, _: &str, _: &[u8]) -> Result<Created, io::Error> {
        Err(refused_by_the_store())
    }

    fn remove(&self, _: &str) -> Result<(), io::Error> {
        Err(refused_by_the_store())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, io::Error> {
        self.server.list(prefix)
    }

    fn head(&self) -> Result<Option<Vec<u8>>, io::Error> {
        if self.head {
            self.server.head()
        } else {
            Err(refused_by_the_store())
        }
    }

    fn swap(&self, _: Option<&[u8]>, _: &[u8]) -> Result<Swapped, io::Error> {
        Err(refused_by_the_store())
    }
}

#[test]
fn a_store_that_refuses_is_said_as_the_store_s_refusal_and_not_as_a_move() {
    let (server, roster) = begun();
    let pinned = synchronised(&server, ONE, &roster).pinned().to_owned();
    let open = |head: bool, held: Option<&str>| {
        Collection::<Unwritable, Note, Synchronised>::open(
            Unwritable {
                server: server.clone(),
                head,
            },
            notes(),
            ONE.author(),
            &roster,
            held,
        )
    };
    let refused = open(false, Some(&pinned)).expect_err("no head");
    assert!(
        matches!(
            refused,
            Unopened::Refused(Refused::Log(atomos_ledger::log::Error::Store(_)))
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let mut collection = open(true, Some(&pinned)).expect("opened");
    let note = Note(b"not kept".to_vec());
    let unwritten = collection
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect_err("refused");
    assert!(
        matches!(unwritten, Unwritten::Log(_)),
        "{}",
        atomos_error::said(&unwritten)
    );
}

#[test]
fn a_checkpoint_held_that_does_not_read_is_refused_whatever_the_store_holds() {
    let (server, roster) = begun();
    for store in [server, Server::default()] {
        let refused =
            opened::<Synchronised>(&store, ONE, &roster, Some("no checkpoint")).expect_err("held");
        assert!(
            matches!(
                refused,
                Unopened::Refused(Refused::Log(atomos_ledger::log::Error::Head(_)))
            ),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

#[test]
fn a_log_that_grew_from_the_checkpoint_a_device_holds_opens_against_it() {
    let server = Server::default();
    let roster = Fixed::of(&[ONE, TWO], recovery());
    let mut one = synchronised(&server, ONE, &roster);
    // The checkpoint of the log begun with nothing in it, and of its first
    // batch: each extended by what was written after it.
    let empty = one.pinned().to_owned();
    one.begin(&roster).expect("begun");
    let first = one.pinned().to_owned();
    let note = Note(b"written later".to_vec());
    synchronised(&server, TWO, &roster)
        .write(
            &roster,
            &[Change::Put {
                record: record(1),
                content: &note,
            }],
        )
        .expect("written");
    for pinned in [empty, first] {
        let read = opened::<Synchronised>(&server, ONE, &roster, Some(&pinned)).expect("extends");
        assert_eq!(read.read(record(1)).expect("read"), note);
    }
}
