// SPDX-License-Identifier: Apache-2.0

//! The reader of Mozilla's encoding 3 against what it refuses: each fault
//! of a filter refused at its byte, every prefix of a filter refused, and
//! no input read past its bounds.

mod common;

use atomos_revocation_reader::Unread;
use atomos_revocation_reader::crlite::{Filter, WINDOW};
use proptest::prelude::*;

use common::{Block, Model};

/// A filter of one log, one block with one exception, one approximate
/// column and the exact column, two words each. Its encoding 3 lays out
/// as: the version at 0, the reserved byte at 1, the log's count at 2 and
/// the log at 10, the block's count at 58, its key's length at 66 and its
/// key at 74, its widths, rank and offsets from 106, its inversion at 146,
/// its exceptions' count at 147, the exception's length at 155 and octets
/// at 163, the columns' count at 165, the column's words' count at 173 and
/// words at 181, the exact column's count at 197 and words at 205, 221
/// bytes in all.
fn model() -> Model {
    Model {
        coverage: vec![([1; 32], 10, 20)],
        blocks: vec![block([5; 32])],
        approximate: vec![vec![0, 0]],
        exact: vec![0, 0],
    }
}

/// A block of `issuer`, 64 bits wide in each filter, of rank one.
fn block(issuer: [u8; 32]) -> Block {
    Block {
        issuer,
        approximate_width: 64,
        exact_width: 64,
        rank: 1,
        approximate_offset: 0,
        exact_offset: 0,
        inverted: false,
        exceptions: vec![vec![1, 2]],
    }
}

/// The model's encoding 3 with `bytes` written from `at`.
fn written(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut filter = model().encoding_3();
    filter[at..at + bytes.len()].copy_from_slice(bytes);
    filter
}

/// Verifies: REQ-REVOCATION-8. Technique: partition. Oracle: specification
/// (the layout the model's comment gives, clubcard-crlite 0.6.2's encoding
/// 3).
/// The model's filter reads, as laid out.
#[test]
fn a_filter_of_mozilla_s_encoding_reads() {
    let bytes = model().encoding_3();
    assert_eq!(bytes.len(), 221);
    Filter::read(&bytes).unwrap();
}

/// Verifies: REQ-REVOCATION-12. Technique: partition. Oracle: specification
/// (each refusal the reader names, at the byte of its field).
/// Each fault of a filter is refused at its byte, naming it.
#[test]
fn each_fault_of_a_filter_is_refused_at_its_byte() {
    let cases: Vec<(Vec<u8>, Unread)> = vec![
        (
            Vec::new(),
            Unread::Short {
                at: 0,
                field: "the encoding",
            },
        ),
        (written(0, &[4]), Unread::Encoding { at: 0, found: 4 }),
        (written(1, &[1]), Unread::Reserved { at: 1, found: 1 }),
        (
            written(2, &u64::MAX.to_le_bytes()),
            Unread::Counted {
                at: 2,
                field: "the coverage's logs",
                count: u64::MAX,
            },
        ),
        (
            written(66, &31_u64.to_le_bytes()),
            Unread::IssuerKey { at: 66, length: 31 },
        ),
        (written(146, &[2]), Unread::Inversion { at: 146, found: 2 }),
        (
            written(155, &256_u64.to_le_bytes()),
            Unread::Serial {
                at: 155,
                length: 256,
            },
        ),
        (
            written(122, &2_u64.to_le_bytes()),
            Unread::Rank {
                at: 74,
                rank: 2,
                columns: 1,
            },
        ),
        (
            written(106, &385_u64.to_le_bytes()),
            Unread::Reach { at: 74 },
        ),
        (
            written(138, &321_u64.to_le_bytes()),
            Unread::Reach { at: 74 },
        ),
        (
            written(173, &3_u64.to_le_bytes()),
            Unread::Trailing { at: 213 },
        ),
        (
            [model().encoding_3(), vec![0]].concat(),
            Unread::Trailing { at: 221 },
        ),
    ];
    for (bytes, refused) in cases {
        assert_eq!(Filter::read(&bytes).unwrap_err(), refused);
    }
}

/// Verifies: REQ-REVOCATION-12. Technique: partition. Oracle: specification
/// (a log of the coverage and a block of the index each once, the blocks
/// in the order of their keys, as clubcard's maps hold them).
/// A log given twice, and blocks out of order or twice, are refused at the
/// second.
#[test]
fn a_log_twice_and_blocks_out_of_order_are_refused_at_the_second() {
    let mut twice = model();
    twice.coverage.push(([1; 32], 0, 1));
    assert_eq!(
        Filter::read(&twice.encoding_3()).unwrap_err(),
        Unread::Twice {
            at: 58,
            field: "a log of the coverage",
        }
    );
    for issuers in [[[6; 32], [5; 32]], [[5; 32], [5; 32]]] {
        let mut disordered = model();
        disordered.blocks = issuers.iter().map(|issuer| block(*issuer)).collect();
        assert_eq!(
            Filter::read(&disordered.encoding_3()).unwrap_err(),
            Unread::Order {
                at: 74 + 99,
                field: "an issuer's block",
            }
        );
    }
}

/// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle: specification
/// (at most 255 approximate columns, as clubcard-crlite's encoding 4
/// bounds them; an exception at most 255 octets).
/// A filter of 255 columns and an exception of 255 octets read; one more
/// of either is refused.
#[test]
fn the_columns_and_an_exception_are_bounded_at_two_hundred_and_fifty_five() {
    for (columns, refused) in [
        (255, None),
        (
            256,
            Some(Unread::Columns {
                at: 165,
                columns: 256,
            }),
        ),
    ] {
        let mut wide = model();
        wide.approximate = vec![vec![0, 0]; columns];
        assert_eq!(Filter::read(&wide.encoding_3()).err(), refused);
    }
    for (length, refused) in [
        (255, None),
        (
            256,
            Some(Unread::Serial {
                at: 155,
                length: 256,
            }),
        ),
    ] {
        let mut long = model();
        long.blocks[0].exceptions = vec![vec![7; length]];
        assert_eq!(Filter::read(&long.encoding_3()).err(), refused);
    }
}

/// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle: specification
/// (a block ends at most one equation's window past its column, as
/// clubcard's builder drops a column's last words where they are nought:
/// Mozilla's published filters reach one or two bits past theirs).
/// A block may reach one window past its column, beginning within it or
/// past it, and not one bit further.
#[test]
fn a_block_may_reach_one_window_past_its_column_and_not_beyond() {
    let bits = 128;
    for (offset, width, reads) in [
        (64, 64, true),
        (0, bits, true),
        (0, bits + 2, true),
        (0, bits + WINDOW, true),
        (0, bits + WINDOW + 1, false),
        (bits + 1, WINDOW - 1, true),
        (bits + WINDOW, 0, true),
        (bits + WINDOW + 1, 0, false),
        (bits + 1, WINDOW, false),
    ] {
        let mut model = model();
        model.blocks[0].exact_offset = offset;
        model.blocks[0].exact_width = width;
        model.blocks[0].approximate_offset = offset;
        model.blocks[0].approximate_width = width;
        let bytes = model.encoding_3();
        let read = Filter::read(&bytes);
        assert_eq!(read.is_ok(), reads, "{offset} + {width}: {read:?}");
    }
    let mut overflowing = model();
    overflowing.blocks[0].exact_offset = u64::MAX;
    overflowing.blocks[0].exact_width = 1;
    assert_eq!(
        Filter::read(&overflowing.encoding_3()).unwrap_err(),
        Unread::Reach { at: 74 }
    );
}

/// Verifies: REQ-REVOCATION-12. Technique: partition. Oracle: specification
/// (every field taken from what remains).
/// Every prefix of a filter is refused as cut short, never read past.
#[test]
fn every_prefix_of_a_filter_is_refused_as_cut_short() {
    let bytes = model().encoding_3();
    for length in 0..bytes.len() {
        let refused = Filter::read(&bytes[..length]).unwrap_err();
        assert!(
            matches!(refused, Unread::Short { .. } | Unread::Counted { .. }),
            "{length}: {refused:?}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-REVOCATION-12. Technique: property. Oracle: invariant
    /// (a reader of untrusted bytes ends in a filter or a refusal, and a
    /// refusal names a byte within the input or at its end).
    /// Any bytes, and any change of a filter's bytes, read as a filter or
    /// are refused at a byte within them.
    #[test]
    fn any_bytes_read_or_are_refused_within_them(
        change in proptest::collection::vec((0_usize..221, any::<u8>()), 0..4),
        noise in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut bytes = model().encoding_3();
        for (at, byte) in change {
            bytes[at] = byte;
        }
        for input in [bytes, noise] {
            if let Err(refused) = Filter::read(&input) {
                let said = refused.to_string();
                let at: usize = said
                    .strip_prefix("at byte ")
                    .and_then(|rest| rest.split(':').next())
                    .and_then(|place| place.parse().ok())
                    .unwrap();
                prop_assert!(at <= input.len(), "{}", said);
            }
        }
    }
}
