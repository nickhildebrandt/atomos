// SPDX-License-Identifier: Apache-2.0

//! The machine's list: written and read back, OneCRL's tables searched,
//! the filters' answers combined, its lateness judged, and each fault of
//! its form refused at its byte.

mod common;

use atomos_clubcard::Status;
use atomos_cryptography::tls::revocation::{Certificate, Moment};
use atomos_revocation_reader::Unread;
use atomos_revocation_reader::list::{self, Contents, LATE, LONGEST, List};

use common::{Draws, Item, Set, build, items};

/// The log the tests' certificates were logged in.
const LOG: [u8; 32] = [0x4c; 32];

/// A certificate of the hashes given, its key's of no matter here.
fn onecrl_entry(issuer_serial: [u8; 32], subject_and_key: [u8; 32]) -> Certificate {
    Certificate {
        subject_key: [0; 32],
        issuer_serial,
        subject_and_key,
    }
}

/// Contents of no table and no filter at moments 7 and 8.
fn empty() -> Contents<'static> {
    Contents {
        crlite_moment: Moment(7),
        onecrl_moment: Moment(8),
        issuer_serial: Vec::new(),
        subject_and_key: Vec::new(),
        filters: Vec::new(),
    }
}

/// Verifies: REQ-REVOCATION-11. Technique: partition. Oracle: relation (a
/// list written reads back with what was written).
/// A list written reads back with its moments, and OneCRL's entries are
/// found by issuer and serial and by subject and key, in either table
/// alone, given in any order and twice.
#[test]
fn a_list_written_reads_back_and_finds_onecrl_s_entries_in_either_table() {
    let written = list::write(&Contents {
        issuer_serial: vec![[3; 32], [1; 32], [3; 32]],
        subject_and_key: vec![[9; 32], [2; 32]],
        ..empty()
    })
    .unwrap();
    let list = List::read(written.as_slice()).unwrap();
    assert_eq!(
        (list.crlite_moment(), list.onecrl_moment()),
        (Moment(7), Moment(8))
    );
    for (asked, listed) in [
        (onecrl_entry([1; 32], [0; 32]), true),
        (onecrl_entry([3; 32], [0; 32]), true),
        (onecrl_entry([0; 32], [2; 32]), true),
        (onecrl_entry([0; 32], [9; 32]), true),
        (onecrl_entry([2; 32], [1; 32]), false),
        (onecrl_entry([0; 32], [3; 32]), false),
    ] {
        assert_eq!(list.onecrl(&asked), listed, "{asked:?}");
    }
    let item = &items([1; 32], 1, &mut Draws::new(1))[0];
    assert_eq!(
        list.crlite(&item.leaf(&[(LOG, 1)])).unwrap(),
        None,
        "no filter, no answer"
    );
}

/// Verifies: REQ-REVOCATION-14. Technique: boundary. Oracle: specification
/// (decision 0415 item 7: late when the newest signed moment is more than
/// 36 hours old).
/// A list is late a millisecond after 36 hours past its filters' moment,
/// not at 36 hours, and not before its moment.
#[test]
fn a_list_is_late_past_thirty_six_hours_after_its_filters_moment() {
    let list = List::read(list::write(&empty()).unwrap()).unwrap();
    assert_eq!(LATE, 129_600_000);
    for (now, late) in [
        (0, false),
        (7 + LATE - 1, false),
        (7 + LATE, false),
        (7 + LATE + 1, true),
    ] {
        assert_eq!(list.late(Moment(now)), late, "{now}");
    }
}

/// The filter of a set built for `issuer`: `revoked` and `good`, covering
/// [`LOG`] from 0 to 10.
fn filter(issuer: [u8; 32], revoked: &[Item], good: &[Item]) -> Vec<u8> {
    let set = Set {
        issuer,
        revoked: revoked.to_vec(),
        good: good.to_vec(),
        rank: 1,
        inverted: false,
    };
    build(vec![(LOG, 0, 10)], &[set], &mut Draws::new(2)).encoding_3()
}

/// Verifies: REQ-REVOCATION-11. Technique: decision-table. Oracle:
/// specification (Firefox's certificate storage: revoked where any filter
/// says so, else good where any does, else not enrolled where any covers,
/// else not covered).
/// The filters' answers are combined in the order revoked, good, not
/// enrolled, not covered, in either order of the filters.
#[test]
fn the_filters_answers_combine_revoked_first_then_good_then_not_enrolled() {
    let key = &items([1; 32], 1, &mut Draws::new(3))[0];
    let revoking = filter([1; 32], std::slice::from_ref(key), &[]);
    let clearing = filter([1; 32], &[], std::slice::from_ref(key));
    let other = filter([2; 32], &[], &[]);
    let elsewhere = {
        let set = Set {
            issuer: [1; 32],
            revoked: vec![key.clone()],
            good: Vec::new(),
            rank: 0,
            inverted: false,
        };
        build(vec![([0x4d; 32], 0, 10)], &[set], &mut Draws::new(4)).encoding_3()
    };
    let rows: [(&[u8], &[u8], Status); 7] = [
        (&revoking, &clearing, Status::Revoked),
        (&revoking, &other, Status::Revoked),
        (&elsewhere, &revoking, Status::Revoked),
        (&clearing, &other, Status::Good),
        (&elsewhere, &clearing, Status::Good),
        (&other, &elsewhere, Status::NotEnrolled),
        (&elsewhere, &elsewhere, Status::NotCovered),
    ];
    for (row, (first, second, combined)) in rows.into_iter().enumerate() {
        for filters in [vec![first, second], vec![second, first]] {
            let list = List::read(list::write(&Contents { filters, ..empty() }).unwrap()).unwrap();
            assert_eq!(
                list.crlite(&key.leaf(&[(LOG, 5)])).unwrap(),
                Some(combined),
                "row {row}"
            );
        }
    }
}

/// The bytes of a list of `tables`' counts and digests and `tail` after
/// them.
fn list_bytes(tables: [&[[u8; 32]]; 2], tail: &[u8]) -> Vec<u8> {
    let mut bytes = b"atomos-revocation-list\n".to_vec();
    bytes.extend_from_slice(&7_u64.to_le_bytes());
    bytes.extend_from_slice(&8_u64.to_le_bytes());
    for table in tables {
        bytes.extend_from_slice(&u32::try_from(table.len()).unwrap().to_le_bytes());
        for digest in table {
            bytes.extend_from_slice(digest);
        }
    }
    bytes.extend_from_slice(tail);
    bytes
}

/// Verifies: REQ-REVOCATION-12. Technique: partition. Oracle: specification
/// (the list's form, its module's documentation).
/// Each fault of a list's form is refused at its byte, a filter's own
/// fault with the filter's place.
#[test]
fn each_fault_of_a_list_is_refused_at_its_byte() {
    let header = 23 + 16;
    let cases: Vec<(Vec<u8>, Unread)> = vec![
        (
            b"atomos-revocation-lisp\n".to_vec(),
            Unread::Name {
                format: "atomos-revocation-list",
            },
        ),
        (
            list_bytes([&[[2; 32], [1; 32]], &[]], &0_u32.to_le_bytes()),
            Unread::Order {
                at: header + 4 + 32,
                field: "OneCRL's entries by issuer and serial",
            },
        ),
        (
            list_bytes([&[], &[[2; 32], [2; 32]]], &0_u32.to_le_bytes()),
            Unread::Order {
                at: header + 4 + 4 + 32,
                field: "OneCRL's entries by subject and key",
            },
        ),
        (
            list_bytes([&[], &[]], &[1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4]),
            Unread::Filter {
                index: 0,
                at: header + 8 + 4 + 8,
                unread: Box::new(Unread::Encoding { at: 0, found: 4 }),
            },
        ),
        (
            list_bytes([&[], &[]], &[0, 0, 0, 0, 9]),
            Unread::Trailing { at: header + 8 + 4 },
        ),
        (
            list_bytes([&[], &[]], &[]),
            Unread::Short {
                at: header + 8,
                field: "the filters",
            },
        ),
    ];
    for (bytes, refused) in cases {
        assert_eq!(List::read(bytes.as_slice()).unwrap_err(), refused);
    }
    let empty = build(Vec::new(), &[], &mut Draws::new(9)).encoding_3();
    for (count, refused) in [
        (1_024, None),
        (
            1_025,
            Some(Unread::Filters {
                at: header + 8,
                count: 1_025,
            }),
        ),
    ] {
        let mut many = list_bytes([&[], &[]], &u32::try_from(count).unwrap().to_le_bytes());
        for _ in 0..count {
            many.extend_from_slice(&(empty.len() as u64).to_le_bytes());
            many.extend_from_slice(&empty);
        }
        assert_eq!(List::read(many.as_slice()).err(), refused, "{count}");
    }
}

/// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle: specification
/// (a list is read to 256 MiB).
/// A list one byte past its bound is refused before anything of it is
/// read.
#[test]
fn a_list_past_its_bound_is_refused_unread() {
    let long = vec![0_u8; LONGEST + 1];
    assert_eq!(
        List::read(long.as_slice()).unwrap_err(),
        Unread::Long {
            at: LONGEST,
            length: LONGEST + 1,
            bound: LONGEST,
            format: "atomos-revocation-list",
        }
    );
}

/// Verifies: REQ-REVOCATION-11. Technique: partition. Oracle: specification
/// (a list written is a list read).
/// A list whose filter does not read is never written.
#[test]
fn a_list_whose_filter_does_not_read_is_never_written() {
    let refused = list::write(&Contents {
        filters: vec![&[3, 1]],
        ..empty()
    })
    .unwrap_err();
    assert!(
        matches!(refused, Unread::Filter { index: 0, .. }),
        "{refused:?}"
    );
}

/// Verifies: REQ-REVOCATION-22. Technique: partition. Oracle: specification.
///
/// The list lies where its writer writes it and its readers watch: by
/// decision 0415 item 4, as the fetcher and the check agreed on
/// 2026-12-29, the machine's list in its directory, the image's floor
/// under `/usr/share`.
#[test]
fn the_list_lies_in_the_directory_its_readers_watch_and_the_floor_in_the_image() {
    use atomos_revocation_reader::list::{DIRECTORY, FLOOR, PATH};
    assert_eq!(DIRECTORY, "/var/lib/atomos/revocation");
    assert_eq!(PATH, "/var/lib/atomos/revocation/list");
    assert_eq!(FLOOR, "/usr/share/atomos/revocation/list");
}
