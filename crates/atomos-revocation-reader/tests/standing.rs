// SPDX-License-Identifier: Apache-2.0

//! The register's standing: its table read and written, each fault of its
//! form refused at its byte, and the standing followed from table to table
//! as decision 0379 item 6 and the coordinator's ruling of 2026-12-28
//! (D-20261228-0255) give it -- what a carried table takes away applied at
//! once, what it adds waiting for a connected table.

use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation_reader::Unread;
use atomos_revocation_reader::standing::{Change, LONGEST, Standing, Table};

/// Subjects by a byte: `[byte; 32]` each.
fn subjects(bytes: &[u8]) -> Vec<[u8; 32]> {
    bytes.iter().map(|byte| [*byte; 32]).collect()
}

/// The table of `bytes`' subjects at `moment`.
fn table(moment: u64, bytes: &[u8]) -> Table {
    Table::new(Moment(moment), &subjects(bytes)).unwrap()
}

/// Which of the subjects 1 to 9 stand.
fn standing(standing: &Standing) -> Vec<u8> {
    (1..=9)
        .filter(|byte| standing.holds(&[*byte; 32]))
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

/// Verifies: REQ-REVOCATION-13. Technique: partition. Oracle: relation (a
/// table written reads back as the table).
/// A table written reads back, its subjects sorted and each once; a table
/// of no subject is never made.
#[test]
fn a_table_written_reads_back_and_one_of_no_subject_is_never_made() {
    let table = table(55, &[4, 2, 4, 3]);
    let read = Table::read(&table.write()).unwrap();
    assert_eq!(read, table);
    assert_eq!(read.moment(), Moment(55));
    assert_eq!(Standing::new(read).moment(), Moment(55));
    assert_eq!(
        Table::new(Moment(1), &[]).unwrap_err(),
        Unread::Nothing { at: 26 + 8 }
    );
}

/// The bytes of a table at moment 5 of `count` and `subjects`.
fn table_bytes(count: u32, subjects: &[[u8; 32]]) -> Vec<u8> {
    let mut bytes = b"atomos-revocation-project\n".to_vec();
    bytes.extend_from_slice(&5_u64.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    for subject in subjects {
        bytes.extend_from_slice(subject);
    }
    bytes
}

/// Verifies: REQ-REVOCATION-12, REQ-REVOCATION-13. Technique: partition.
/// Oracle: specification (the table's form, its module's documentation;
/// 0379 item 9: never shortened to nothing).
/// Each fault of a table's form is refused at its byte.
#[test]
fn each_fault_of_a_table_is_refused_at_its_byte() {
    let start = 26 + 8 + 4;
    let cases = [
        (
            b"atomos-revocation-projekt\n".to_vec(),
            Unread::Name {
                format: "atomos-revocation-project",
            },
        ),
        (table_bytes(0, &[]), Unread::Nothing { at: 34 }),
        (
            table_bytes(2, &subjects(&[2, 1])),
            Unread::Order {
                at: start + 32,
                field: "a subject",
            },
        ),
        (
            table_bytes(2, &subjects(&[1, 1])),
            Unread::Order {
                at: start + 32,
                field: "a subject",
            },
        ),
        (
            table_bytes(2, &subjects(&[1])),
            Unread::Counted {
                at: 34,
                field: "the subjects",
                count: 2,
            },
        ),
        (
            [table_bytes(1, &subjects(&[1])), vec![0]].concat(),
            Unread::Trailing { at: start + 32 },
        ),
        (
            table_bytes(1, &[])[..30].to_vec(),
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
/// said and never enforced; by 0415 item 6, subjects asked by their keys
/// stand where the standing holds every one, as of the last connected
/// table, and no key at all holds none.
#[test]
fn a_standing_is_stale_past_fifteen_minutes_and_keys_stand_only_together() {
    use atomos_cryptography::tls::revocation::{Source, Verdict};
    use atomos_revocation_reader::standing::{DIRECTORY, PATH, STALE};
    assert_eq!(STALE, 15 * 60 * 1_000);
    // A directory of its own, apart from the list's, whose fetcher cannot
    // write it.
    assert_eq!(DIRECTORY, "/var/lib/atomos/standing");
    assert_eq!(PATH, "/var/lib/atomos/standing/project");
    assert_ne!(DIRECTORY, atomos_revocation_reader::list::DIRECTORY);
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
