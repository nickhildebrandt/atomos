// SPDX-License-Identifier: Apache-2.0

//! The register's standing: its table read and written, each fault of its
//! form refused at its byte, and the standing followed from table to table
//! as decision 0379 item 6 and the coordinator's ruling of 2026-12-28
//! (D-20261228-0255) give it -- what a carried table takes away applied at
//! once, what it adds waiting for a connected table -- its locked keys
//! among it.

use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation::Unread;
use atomos_revocation::standing::{
    Change, Kind, LONGEST, Locked, MOST, Public, Role, Row, Standing, Table,
};
use proptest::prelude::*;

/// Subjects by a byte: `[byte; 32]` each.
fn subjects(bytes: &[u8]) -> Vec<[u8; 32]> {
    bytes.iter().map(|byte| [*byte; 32]).collect()
}

/// A device's row of the subject `byte`.
fn row(byte: u8) -> Row {
    Row {
        subject: [byte; 32],
        kind: Kind::Device,
        role: Role::Endpoint,
        public: Public::Unnamed,
    }
}

/// The key `byte` locked by the act `byte`.
fn lock(byte: u8) -> Locked {
    Locked {
        digest: [byte; 32],
        act: [byte; 32],
    }
}

/// The table of `bytes`' subjects at `moment`.
fn table(moment: u64, bytes: &[u8]) -> Table {
    locking(moment, bytes, &[])
}

/// The table of `bytes`' subjects and `locked` keys at `moment`.
fn locking(moment: u64, bytes: &[u8], locked: &[u8]) -> Table {
    let rows: Vec<Row> = bytes.iter().copied().map(row).collect();
    let locked: Vec<Locked> = locked.iter().copied().map(lock).collect();
    Table::new(Moment(moment), &rows, &locked).unwrap()
}

/// Which of the subjects 1 to 9 stand.
fn standing(standing: &Standing) -> Vec<u8> {
    (1..=9)
        .filter(|byte| standing.holds(&[*byte; 32]))
        .collect()
}

/// Which of the keys 1 to 9 are locked.
fn locked(standing: &Standing) -> Vec<u8> {
    (1..=9)
        .filter(|byte| standing.locked(&[*byte; 32]).is_some())
        .collect()
}

/// Verifies: REQ-REVOCATION-13. Technique: state-transition. Oracle:
/// specification (0379 item 6 as the coordinator read it on 2026-12-28: a
/// carried table that removes a subject restricts at once; one that adds
/// one does not grant until a connected table holds it; and, as the
/// coordinator ruled at 13:05 on the block's review, the restriction holds
/// until a connected table made after the carried moment leaves the
/// subject out or lets it in). Breaker: a reader that takes every table
/// whole lets the removed subject back in from a table no later than the
/// carried one.
/// A carried table's removal acts at once and holds against a table no
/// later than it; its addition waits; a connected table made after it
/// decides both.
#[test]
fn a_carried_removal_acts_at_once_and_its_grant_waits_for_a_connected_table() {
    let mut held = Standing::new(table(100, &[1, 2]));
    assert_eq!(standing(&held), [1, 2]);
    // Carried: compiled from an entry carried in by hand, the moment of the
    // last register state received unchanged. It removes 2 and adds 3.
    assert_eq!(
        held.follow(table(100, &[1, 3])),
        Change {
            connected: false,
            withdrawn: subjects(&[2]),
            waiting: subjects(&[3]),
        }
    );
    assert_eq!(standing(&held), [1]);
    assert_eq!(held.moment(), Moment(100));
    // The connected table of the moment the carried one keeps, met again:
    // it still holds 2, but it is no later than the carried moment, so the
    // removal holds and 2 waits with 3.
    assert_eq!(
        held.follow(table(100, &[1, 2, 3])),
        Change {
            connected: false,
            withdrawn: Vec::new(),
            waiting: subjects(&[2, 3]),
        }
    );
    assert_eq!(standing(&held), [1]);
    assert_eq!(held.moment(), Moment(100));
    // A connected table made after the carried moment decides: one that
    // still holds 2 lets it in, with the 3 the carried table added.
    let mut admitted = held.clone();
    assert_eq!(
        admitted.follow(table(130, &[1, 2, 3])),
        Change {
            connected: true,
            withdrawn: Vec::new(),
            waiting: Vec::new(),
        }
    );
    assert_eq!(standing(&admitted), [1, 2, 3]);
    assert_eq!(admitted.moment(), Moment(130));
    // One that leaves 2 out keeps it out, and grants 3.
    assert_eq!(
        held.follow(table(130, &[1, 3])),
        Change {
            connected: true,
            withdrawn: Vec::new(),
            waiting: Vec::new(),
        }
    );
    assert_eq!(standing(&held), [1, 3]);
    assert_eq!(held.moment(), Moment(130));
}

/// Verifies: REQ-REVOCATION-13. Technique: state-transition. Oracle:
/// specification (0379 item 7: a carried checkpoint brings news, never
/// freshness; the coordinator's answer 5 of 2026-12-28: freshness by the
/// moment alone, the table's moment the last register state's, never the
/// compile's). Breaker: a reader that took a table's compile time for its
/// freshness would take the 140 table below whole.
/// A table compiled from a carried entry keeps an older or equal moment and
/// grants nothing; only a later moment is connected, and it is taken whole,
/// removals and grants alike.
#[test]
fn only_a_later_moment_is_connected_and_a_carried_table_grants_nothing() {
    let mut held = Standing::new(table(120, &[1, 2, 3]));
    // An older moment: carried. Its removal of 3 acts; its grant of 4 waits.
    let change = held.follow(table(90, &[1, 2, 4]));
    assert!(!change.connected);
    assert_eq!(standing(&held), [1, 2]);
    // The same moment again: carried; it cannot give 3 back.
    let change = held.follow(table(120, &[1, 2, 3]));
    assert_eq!((change.connected, change.waiting), (false, subjects(&[3])));
    assert_eq!(standing(&held), [1, 2]);
    // A later moment: connected, taken whole -- 1 removed, 3 and 4 granted.
    let change = held.follow(table(140, &[2, 3, 4]));
    assert_eq!(
        change,
        Change {
            connected: true,
            withdrawn: subjects(&[1]),
            waiting: Vec::new(),
        }
    );
    assert_eq!(standing(&held), [2, 3, 4]);
    // Two carried tables in a row: each removal acts; nothing returns.
    held.follow(table(140, &[2, 3]));
    held.follow(table(140, &[3, 4]));
    assert_eq!(standing(&held), [3]);
}

/// Verifies: REQ-REVOCATION-13, REQ-REVOCATION-33. Technique:
/// state-transition. Oracle: specification (D-20261230-0015-4: a lock
/// acts at once wherever it arrives; D-20261230-0015-8: its lifting waits
/// for the majority, as a carried grant waits for a connected table).
/// Breaker: a reader that took a carried table's locked keys whole would
/// lift the lock on 5 from a table no later than the one that set it.
/// A carried table's lock acts at once; its lifting of a lock waits for a
/// connected table, which lifts it or keeps it.
#[test]
fn a_carried_lock_acts_at_once_and_its_lifting_waits_for_a_connected_table() {
    let mut held = Standing::new(locking(100, &[1, 2], &[5]));
    assert_eq!((standing(&held), locked(&held)), (vec![1, 2], vec![5]));
    // Carried: it locks 2, a row too, and 6, and lifts the lock on 5.
    assert_eq!(
        held.follow(locking(100, &[1, 2], &[2, 6])),
        Change {
            connected: false,
            withdrawn: subjects(&[2, 6]),
            waiting: subjects(&[5]),
        }
    );
    assert_eq!((standing(&held), locked(&held)), (vec![1], vec![2, 5, 6]));
    assert_eq!(held.locked(&[6; 32]), Some(&lock(6)));
    assert_eq!(held.row(&[2; 32]), Some(&row(2)), "a row locked is a row");
    // Connected, later: taken whole, the lock on 5 lifted, on 2 kept.
    assert_eq!(
        held.follow(locking(110, &[1, 2], &[2])),
        Change {
            connected: true,
            withdrawn: Vec::new(),
            waiting: Vec::new(),
        }
    );
    assert_eq!((standing(&held), locked(&held)), (vec![1], vec![2]));
    // Connected again, and the row 2 gone with its lock: withdrawn once.
    assert_eq!(
        held.follow(locking(120, &[1], &[7])),
        Change {
            connected: true,
            withdrawn: subjects(&[7]),
            waiting: Vec::new(),
        }
    );
}

/// Verifies: REQ-REVOCATION-13, REQ-REVOCATION-33. Technique: partition.
/// Oracle: relation (a table written reads back as the table).
/// A table written reads back, its rows and locked keys sorted and each
/// digest once, a `WireGuard` key with its row; a table of no row and no
/// locked key is never made, and one of locked keys alone is.
#[test]
fn a_table_written_reads_back_and_one_of_nothing_is_never_made() {
    let foreign = Row {
        subject: [9; 32],
        kind: Kind::Foreign,
        role: Role::Endpoint,
        public: Public::WireGuard([0xab; 32]),
    };
    let rows = [row(4), row(2), foreign, row(4), row(3)];
    let table = Table::new(Moment(55), &rows, &[lock(8), lock(7), lock(8)]).unwrap();
    assert_eq!(table.rows(), [row(2), row(3), row(4), foreign]);
    assert_eq!(table.locked(), [lock(7), lock(8)]);
    let read = Table::read(&table.write()).unwrap();
    assert_eq!(read, table);
    assert_eq!(read.moment(), Moment(55));
    assert_eq!(Standing::new(read).moment(), Moment(55));
    assert_eq!(
        Table::new(Moment(1), &[], &[]).unwrap_err(),
        Unread::Nothing { at: 26 + 8 }
    );
    let locks = Table::new(Moment(1), &[], &[lock(1)]).unwrap();
    assert_eq!(Table::read(&locks.write()).unwrap(), locks);
}

/// Verifies: REQ-REVOCATION-33. Technique: boundary. Oracle:
/// specification (decision 0415 item 6: the table's reader reads no more
/// than its bound, so no table is made that it would refuse). Breaker: a
/// `new` without the bound makes a table its own reader refuses as long.
/// `MOST` rows or locked keys make a table; one more of either is refused
/// as longer than the reader reads, at the format's bound.
#[test]
fn a_table_of_more_than_its_reader_reads_is_never_made() {
    let long = |rows: &[Row], locked: &[Locked]| {
        matches!(
            Table::new(Moment(1), rows, locked),
            Err(Unread::Long {
                at: LONGEST,
                bound: LONGEST,
                format: "atomos-revocation-project",
                ..
            })
        )
    };
    let most = vec![lock(1); MOST];
    assert_eq!(
        Table::new(Moment(1), &[], &most).unwrap().locked(),
        [lock(1)]
    );
    let more = vec![lock(1); MOST + 1];
    assert!(long(&[], &more), "one locked key more");
    drop((most, more));
    let rows = vec![row(1); MOST];
    assert_eq!(Table::new(Moment(1), &rows, &[]).unwrap().rows(), [row(1)]);
    let more = vec![row(1); MOST + 1];
    assert!(long(&more, &[]), "one row more");
}

/// The bytes of a table at moment 5 of `count` rows written as `rows`,
/// then `locked`, the whole section.
fn table_bytes(count: u32, rows: &[u8], locked: &[u8]) -> Vec<u8> {
    let mut bytes = b"atomos-revocation-project\n".to_vec();
    bytes.extend_from_slice(&5_u64.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(rows);
    bytes.extend_from_slice(locked);
    bytes
}

/// A row's bytes: the digest `byte`, a device, an endpoint, no key.
fn row_bytes(byte: u8) -> Vec<u8> {
    [vec![byte; 32], vec![1, 2, 0]].concat()
}

/// A section of locked keys, each digest and act its byte.
fn locked_bytes(bytes: &[u8]) -> Vec<u8> {
    let count = u32::try_from(bytes.len()).unwrap();
    let mut section = count.to_le_bytes().to_vec();
    for byte in bytes {
        section.extend_from_slice(&[*byte; 64]);
    }
    section
}

/// Verifies: REQ-REVOCATION-12, REQ-REVOCATION-33. Technique: partition.
/// Oracle: specification (the table's form, its module's documentation;
/// 0379 item 9: never shortened to nothing).
/// Each fault of a table's form is refused at its byte.
#[test]
fn each_fault_of_a_table_is_refused_at_its_byte() {
    let start = 26 + 8 + 4;
    let one = [row_bytes(1), locked_bytes(&[])].concat();
    let cases = [
        (
            b"atomos-revocation-projekt\n".to_vec(),
            Unread::Name {
                format: "atomos-revocation-project",
            },
        ),
        (
            table_bytes(0, &[], &locked_bytes(&[])),
            Unread::Nothing { at: 34 },
        ),
        (
            table_bytes(
                2,
                &[row_bytes(2), row_bytes(1)].concat(),
                &locked_bytes(&[]),
            ),
            Unread::Order {
                at: start + 35,
                field: "a row",
            },
        ),
        (
            table_bytes(
                2,
                &[row_bytes(1), row_bytes(1)].concat(),
                &locked_bytes(&[]),
            ),
            Unread::Order {
                at: start + 35,
                field: "a row",
            },
        ),
        (
            table_bytes(0, &[], &locked_bytes(&[3, 3])),
            Unread::Order {
                at: start + 4 + 64,
                field: "a locked key",
            },
        ),
        (
            table_bytes(2, &row_bytes(1), &[]),
            Unread::Counted {
                at: 34,
                field: "the rows",
                count: 2,
            },
        ),
        (
            table_bytes(1, &row_bytes(1), &[]),
            Unread::Short {
                at: start + 35,
                field: "the locked keys",
            },
        ),
        (
            [table_bytes(1, &one, &[]), vec![0]].concat(),
            Unread::Trailing { at: start + 39 },
        ),
        (
            table_bytes(1, &[], &[])[..30].to_vec(),
            Unread::Short {
                at: 26,
                field: "the table's moment",
            },
        ),
    ];
    for (bytes, refused) in cases {
        assert_eq!(Table::read(&bytes).unwrap_err(), refused);
    }
    let long = vec![0; LONGEST + 1];
    assert!(matches!(Table::read(&long).unwrap_err(), Unread::Long { at, .. } if at == LONGEST));
}

/// Verifies: REQ-REVOCATION-21, REQ-REVOCATION-23. Technique: boundary, partition. Oracle: specification.
///
/// A standing is stale past fifteen minutes, and keys stand only together:
/// by 0379 item 8, stale after fifteen minutes without a connected table,
/// said and never enforced; by 0415 item 6, keys asked together, the
/// leaf's first, stand where each issuer stands and the leaf stands by
/// its own row or its issuer's, as of the last connected table, and no
/// key at all holds none.
#[test]
fn a_standing_is_stale_past_fifteen_minutes_and_keys_stand_only_together() {
    use atomos_cryptography::tls::revocation::{Source, Verdict};
    use atomos_revocation::standing::{DIRECTORY, PATH, STALE};
    assert_eq!(STALE, 15 * 60 * 1_000);
    // A directory of its own, apart from the list's, whose fetcher cannot
    // write it.
    assert_eq!(DIRECTORY, "/var/lib/atomos/standing");
    assert_eq!(PATH, "/var/lib/atomos/standing/project");
    assert_ne!(DIRECTORY, atomos_revocation::list::DIRECTORY);
    let standing = Standing::new(table(1_000, &[1, 2]));
    assert!(!standing.stale(Moment(1_000 + STALE)));
    assert!(standing.stale(Moment(1_000 + STALE + 1)));
    assert!(!standing.stale(Moment(0)));
    let (held, other) = ([1; 32], [3; 32]);
    let as_of = Moment(1_000);
    assert_eq!(
        standing.judge([&held, &[2; 32]]),
        Verdict::NotRevoked {
            source: Source::Register,
            as_of
        }
    );
    for keys in [vec![&held, &other], vec![&other], Vec::new()] {
        assert_eq!(
            standing.judge(keys),
            Verdict::Revoked {
                source: Source::Register,
                as_of
            }
        );
    }
}

/// Verifies: REQ-REVOCATION-12, REQ-REVOCATION-33. Technique: partition.
/// Oracle: specification (the row's form, its module's documentation).
/// Each fault of a row's fields is refused at its byte.
#[test]
fn each_fault_of_a_row_is_refused_at_its_byte() {
    let start = 26 + 8 + 4;
    let cases = [
        (
            table_bytes(1, &[vec![1; 32], vec![7, 2, 0]].concat(), &[]),
            Unread::Unnamed {
                at: start + 32,
                field: "a row's kind",
                found: 7,
            },
        ),
        (
            table_bytes(1, &[vec![1; 32], vec![1, 0, 0]].concat(), &[]),
            Unread::Unnamed {
                at: start + 33,
                field: "a row's role",
                found: 0,
            },
        ),
        (
            table_bytes(1, &[vec![1; 32], vec![1, 2, 2]].concat(), &[]),
            Unread::Unnamed {
                at: start + 34,
                field: "a row's key's form",
                found: 2,
            },
        ),
        (
            table_bytes(1, &[vec![1; 32], vec![3, 2, 1], vec![0; 31]].concat(), &[]),
            Unread::Short {
                at: start + 35,
                field: "a row's WireGuard key",
            },
        ),
    ];
    for (bytes, refused) in cases {
        assert_eq!(Table::read(&bytes).unwrap_err(), refused);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-REVOCATION-33. Technique: property. Oracle: invariant
    /// (the coordinator's r29 L4 (b): "one list of locked keys, which
    /// grants nothing"). Breaker: `holds` asking the rows alone takes the
    /// keys both locked and rows.
    /// Over generated tables, no locked key stands, whatever rows it is
    /// among, and every row that is not locked stands.
    #[test]
    fn no_locked_key_ever_stands(
        rows in proptest::collection::btree_set(1_u8..=40, 0..12),
        locks in proptest::collection::btree_set(1_u8..=40, 1..12),
    ) {
        let rows: Vec<u8> = rows.into_iter().collect();
        let locks: Vec<u8> = locks.into_iter().collect();
        let held = Standing::new(locking(7, &rows, &locks));
        for byte in 1..=40_u8 {
            let stands = held.holds(&[byte; 32]);
            prop_assert_eq!(stands, rows.contains(&byte) && !locks.contains(&byte));
        }
    }
}
