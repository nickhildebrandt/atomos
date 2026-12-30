// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `tests/cancel.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); its cancellation is atomos_budget's ticket here, and
// the bytes, the fuel and the packed rows are atomos's own.

//! The decode held to its budget: the change lists and the packed rows
//! reserved before they are made, exactly at their size and one byte
//! below it; the fuel spent per row and per code, exactly and one unit
//! below; endless rows and rows that never end stopped by it; a stale
//! request stopped at once or between rows; and the packed rows
//! themselves, against upstream's reference picture.

mod common;

use atomos_budget::{Budget, Cancellation, Cancelled, Exhausted, Limits, Resource, Stop};
use atomos_ccitt::{Coding, Error, Extent, PackedRows, RowSink, decode};

use common::{Bitmap, Collector, bits, parameters, reference, stream, unlimited};

/// The base picture's size: 211 columns, 96 rows.
const COLUMNS: u32 = 211;
const ROWS: u32 = 96;

/// The bytes of a packed row of the base picture: 211 bits in 27 bytes.
const STRIDE: u64 = 27;

/// The bytes of the two change lists of the base picture: 211 positions
/// of 4 bytes each.
const LISTS: u64 = 211 * 4 * 2;

/// The rows packed rows hold after 96: doubled from 1 to 64, then one
/// strip of 64 more.
const HELD_ROWS: u64 = 128;

/// A budget of `bytes` and `work`.
fn budget(bytes: u64, work: u64) -> Budget {
    Budget::new(Limits { bytes, work })
}

/// The base picture's Group 4 stream decoded into packed rows with black
/// as `black`.
fn packed(budget: &Budget, black: bool) -> (Result<Extent, Error>, PackedRows) {
    let mut rows = PackedRows::new(COLUMNS, black, budget);
    let result = decode(&stream("g4"), &parameters(COLUMNS, ROWS), &mut rows, budget);
    (result, rows)
}

/// Packed rows read back as pixels, true for white, given black's bit.
fn unpacked(data: &[u8], columns: u32, black: bool) -> Bitmap {
    let stride = usize::try_from(columns.div_ceil(8)).expect("a stride fits");
    data.chunks(stride)
        .map(|row| {
            (0..usize::try_from(columns).expect("columns fit"))
                .map(|x| (row[x / 8] >> (7 - x % 8) & 1 == 1) != black)
                .collect()
        })
        .collect()
}

/// Verifies: REQ-PDF-24. Technique: partition. Oracle: reference.
/// (Black as 1 and as 0: the packed rows are upstream's base picture,
/// one bit a pixel, most significant first, each row padded with zero
/// bits to 27 bytes.)
#[test]
fn packed_rows_are_the_reference_one_bit_a_pixel() {
    for black in [true, false] {
        let budget = unlimited();
        let (result, rows) = packed(&budget, black);
        assert_eq!(
            result,
            Ok(Extent {
                consumed: 1083,
                rows: ROWS,
                truncated: false,
            })
        );
        assert_eq!(rows.rows(), ROWS);
        let (data, reservation) = rows.into_parts();
        assert_eq!(data.len(), 96 * 27);
        assert_eq!(unpacked(&data, COLUMNS, black), reference("base"));
        // 211 = 26 * 8 + 3: the last byte's five low bits are padding.
        assert!(data.chunks(27).all(|row| row[26].trailing_zeros() >= 5));
        assert_eq!(reservation.bytes(), 96 * 27);
        drop(reservation);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (The change lists and the packed rows' strips together, exactly: 1,688
/// bytes of lists and 128 rows of 27 bytes; one byte fewer refuses the
/// last strip of 64 rows, after 64 rows, and gives every byte back.)
#[test]
fn the_decode_holds_exactly_its_lists_and_strips_and_one_byte_fewer_stops_it() {
    let exact = LISTS + HELD_ROWS * STRIDE;
    let budget = budget(exact, u64::MAX);
    let (result, rows) = packed(&budget, true);
    assert_eq!(result.map(|decoded| decoded.rows), Ok(ROWS));
    drop(rows);
    assert_eq!(budget.drawn(Resource::Bytes), 0);

    let budget = self::budget(exact - 1, u64::MAX);
    let (result, rows) = packed(&budget, true);
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: 64 * STRIDE,
            available: 64 * STRIDE - 1,
        })))
    );
    assert_eq!(rows.rows(), 64);
    drop(rows);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (The change lists alone, under a sink that holds nothing: 1,688 bytes
/// decode, 1,687 are refused before any row.)
#[test]
fn the_change_lists_are_reserved_before_they_are_made() {
    let budget = budget(LISTS, u64::MAX);
    let mut collector = Collector::new(COLUMNS);
    let result = decode(
        &stream("g4"),
        &parameters(COLUMNS, ROWS),
        &mut collector,
        &budget,
    );
    assert_eq!(result.map(|decoded| decoded.rows), Ok(ROWS));
    assert_eq!(budget.drawn(Resource::Bytes), 0);

    let budget = self::budget(LISTS - 1, u64::MAX);
    let mut collector = Collector::new(COLUMNS);
    let result = decode(
        &stream("g4"),
        &parameters(COLUMNS, ROWS),
        &mut collector,
        &budget,
    );
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: LISTS,
            available: LISTS - 1,
        })))
    );
    assert_eq!(collector.rows, Bitmap::new());
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: invariant. (The
/// work the base picture spends -- a unit for each of its 96 rows of 211
/// pixels and one per 1,024 codes -- granted exactly decodes it; one unit
/// fewer stops it with the fuel spent.)
#[test]
fn the_fuel_spent_exactly_decodes_and_one_unit_fewer_stops() {
    let budget = unlimited();
    let mut collector = Collector::new(COLUMNS);
    decode(
        &stream("g4"),
        &parameters(COLUMNS, ROWS),
        &mut collector,
        &budget,
    )
    .expect("it decodes");
    let spent = budget.drawn(Resource::Work);
    // At least a unit a row; the codes, fewer than 1,024 a row, add less
    // than a unit a row.
    assert!(
        (u64::from(ROWS)..2 * u64::from(ROWS)).contains(&spent),
        "{spent}"
    );

    let budget = self::budget(u64::MAX, spent);
    let mut collector = Collector::new(COLUMNS);
    let result = decode(
        &stream("g4"),
        &parameters(COLUMNS, ROWS),
        &mut collector,
        &budget,
    );
    assert_eq!(result.map(|decoded| decoded.rows), Ok(ROWS));

    let budget = self::budget(u64::MAX, spent - 1);
    let mut collector = Collector::new(COLUMNS);
    let result = decode(
        &stream("g4"),
        &parameters(COLUMNS, ROWS),
        &mut collector,
        &budget,
    );
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1,
            available: 0,
        })))
    );
    assert!(collector.rows.len() < 96);
}

/// Verifies: REQ-PDF-18, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (8,000 rows of one V0 each, `/Rows` absent, under 100
/// units: a unit a row, the fuel ends the rows after the 100th.)
#[test]
fn endless_rows_without_a_row_count_stop_when_the_fuel_ends() {
    let budget = budget(u64::MAX, 100);
    let mut parameters = parameters(8, 0);
    parameters.rows = None;
    let mut collector = Collector::new(8);
    let result = decode(
        &bits(&"1".repeat(8_000)),
        &parameters,
        &mut collector,
        &budget,
    );
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1,
            available: 0,
        })))
    );
    assert_eq!(collector.rows.len(), 100);
}

/// Verifies: REQ-PDF-18, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (A row of 51,200 pixels, 50 units, coded as 200,000
/// runs of 0 that never fill it, under 100 units: the codes' fuel ends
/// the row after 51,200 codes.)
#[test]
fn a_row_that_never_ends_stops_when_the_fuel_ends() {
    let budget = budget(u64::MAX, 100);
    let mut parameters = parameters(51_200, 1);
    parameters.coding = Coding::Group3OneDimensional;
    let mut collector = Collector::new(51_200);
    let data = bits(&"00110101 0000110111".repeat(100_000));
    let result = decode(&data, &parameters, &mut collector, &budget);
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1,
            available: 0,
        })))
    );
    assert_eq!(collector.rows, Bitmap::new());
    assert_eq!(budget.drawn(Resource::Work), 100);
}

/// Verifies: REQ-PDF-18, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (A Group 4 row of 8 pixels, 1 unit, coded as 1,000
/// horizontal modes of two runs of 0, T.4 table 4 and table 2, under 1
/// unit: the 1,024th code finds the fuel spent, inside the row, which is
/// not given.)
#[test]
fn a_group_4_row_that_never_ends_stops_inside_it_when_the_fuel_ends() {
    let budget = budget(u64::MAX, 1);
    let mut collector = Collector::new(8);
    let data = bits(&"001 00110101 0000110111".repeat(1_000));
    let result = decode(&data, &parameters(8, 1), &mut collector, &budget);
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1,
            available: 0,
        })))
    );
    assert_eq!(collector.rows, Bitmap::new());
}

/// Verifies: REQ-PDF-18. Technique: state-transition. Oracle:
/// specification. (A ticket stale before the decode: no row is decoded;
/// upstream's cancelled test.)
#[test]
fn a_stale_request_stops_the_decode_before_its_first_row() {
    let cancellation = Cancellation::new();
    let budget = unlimited().with_ticket(cancellation.ticket());
    let _ = cancellation.advance();
    let mut collector = Collector::new(COLUMNS);
    let result = decode(
        &stream("g4"),
        &parameters(COLUMNS, ROWS),
        &mut collector,
        &budget,
    );
    assert_eq!(
        result,
        Err(Error::Stopped(Stop::Cancelled(Cancelled {
            generation: 0,
            current: 1,
        })))
    );
    assert_eq!(collector.rows, Bitmap::new());
}

/// A sink that moves its document past the request after `rows` rows.
struct Moving {
    cancellation: Cancellation,
    rows: u32,
    given: u32,
}

impl RowSink for Moving {
    fn row(&mut self, _changes: &[u32]) -> Result<(), Stop> {
        self.given += 1;
        if self.given == self.rows {
            let _ = self.cancellation.advance();
        }
        Ok(())
    }
}

/// Verifies: REQ-PDF-18. Technique: state-transition. Oracle:
/// specification. (The request goes stale after row 10, in each coding:
/// the next row's spend stops the decode, the 10 rows given.)
#[test]
fn a_request_gone_stale_between_rows_stops_at_the_next_row() {
    for (name, coding) in [
        ("g4", Coding::Group4),
        ("g3_1d", Coding::Group3OneDimensional),
        ("g3_2d", Coding::Group3TwoDimensional),
    ] {
        let cancellation = Cancellation::new();
        let budget = unlimited().with_ticket(cancellation.ticket());
        let mut sink = Moving {
            cancellation,
            rows: 10,
            given: 0,
        };
        let mut parameters = parameters(COLUMNS, ROWS);
        parameters.coding = coding;
        let result = decode(&stream(name), &parameters, &mut sink, &budget);
        assert!(
            matches!(result, Err(Error::Stopped(Stop::Cancelled(_)))),
            "{name}: {result:?}"
        );
        assert_eq!(sink.given, 10, "{name}");
    }
}

/// Verifies: REQ-PDF-17, REQ-PDF-24. Technique: boundary. Oracle:
/// specification. (`fill_to` the rows held, fewer, one more, and more
/// than the budget holds: nothing, nothing, one white row, and a refusal
/// that leaves the sink as it was; and a fill within the strip the rows
/// already reserved, which reserves nothing more.)
#[test]
fn filling_to_a_height_adds_white_rows_reserved_at_once() {
    let tight = budget(4 * 27, u64::MAX);
    let mut rows = PackedRows::new(COLUMNS, true, &tight);
    rows.row(&[0]).expect("one black row");
    rows.row(&[0]).expect("two black rows");
    let drawn = tight.drawn(Resource::Bytes);
    assert_eq!(drawn, 2 * 27);

    rows.fill_to(2).expect("full already");
    rows.fill_to(1).expect("fuller already");
    assert_eq!(rows.rows(), 2);
    assert_eq!(tight.drawn(Resource::Bytes), drawn);

    rows.fill_to(3).expect("one row short");
    assert_eq!(rows.rows(), 3);
    assert_eq!(tight.drawn(Resource::Bytes), 3 * 27);

    assert_eq!(
        rows.fill_to(5),
        Err(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: 2 * 27,
            available: 27,
        }))
    );
    assert_eq!(
        rows.fill_to(1 << 31),
        Err(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked: ((1 << 31) - 3) * 27,
            available: 27,
        }))
    );
    assert_eq!(rows.rows(), 3);
    let (data, reservation) = rows.into_parts();
    assert_eq!(
        unpacked(&data, COLUMNS, true),
        [vec![false; 211], vec![false; 211], vec![true; 211]]
    );
    assert_eq!(reservation.bytes(), 3 * 27);

    // Three rows hold a strip of four (one, one, then two): the fourth
    // row is filled into it.
    let strip = budget(4 * 27, u64::MAX);
    let mut rows = PackedRows::new(COLUMNS, true, &strip);
    for _ in 0..3 {
        rows.row(&[0]).expect("a black row");
    }
    assert_eq!(strip.drawn(Resource::Bytes), 4 * 27);
    rows.fill_to(4).expect("held already");
    assert_eq!(rows.rows(), 4);
    assert_eq!(strip.drawn(Resource::Bytes), 4 * 27);
    let (data, _) = rows.into_parts();
    assert_eq!(
        unpacked(&data, COLUMNS, true),
        [
            vec![false; 211],
            vec![false; 211],
            vec![false; 211],
            vec![true; 211]
        ]
    );
}

/// Verifies: REQ-PDF-18, REQ-PDF-24. Technique: boundary. Oracle:
/// specification. (The white rows `fill_to` adds cost a decoded row's
/// work, one unit per 1,024 pixels and at least one a row, spent before a
/// row is made: 3 rows of 2,049 pixels spend 9 units; a budget a unit
/// short of a stated height -- a billion rows of 8 pixels, which a few
/// bytes of data may state -- refuses it with no byte reserved and no row
/// made; and rows filled white as ones keep their padding bits zero.)
#[test]
fn filling_to_a_height_spends_the_work_of_its_rows_first() {
    let wide = budget(u64::MAX, u64::MAX);
    let mut rows = PackedRows::new(2049, true, &wide);
    rows.fill_to(3).expect("unlimited");
    assert_eq!(wide.drawn(Resource::Work), 3 * 3);
    rows.fill_to(3).expect("full already");
    assert_eq!(wide.drawn(Resource::Work), 3 * 3);

    let short = budget(1 << 20, 999_999_999);
    let mut rows = PackedRows::new(8, true, &short);
    assert_eq!(
        rows.fill_to(1_000_000_000),
        Err(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            asked: 1_000_000_000,
            available: 999_999_999,
        }))
    );
    assert_eq!(rows.rows(), 0);
    assert_eq!(short.drawn(Resource::Bytes), 0);
    assert_eq!(short.drawn(Resource::Work), 0);

    let white_as_ones = budget(u64::MAX, u64::MAX);
    let mut rows = PackedRows::new(COLUMNS, false, &white_as_ones);
    rows.row(&[0, 3]).expect("a row of three black pixels");
    rows.fill_to(3).expect("unlimited");
    assert_eq!(white_as_ones.drawn(Resource::Work), 2);
    let (data, _) = rows.into_parts();
    let stride = usize::try_from(STRIDE).expect("a stride fits");
    let padded = [0xFF; 26].into_iter().chain([0xE0]);
    assert!(
        data.get(stride..)
            .expect("three rows")
            .chunks(stride)
            .all(|row| row.iter().copied().eq(padded.clone()))
    );
    assert_eq!(
        unpacked(&data, COLUMNS, false),
        [
            [vec![false; 3], vec![true; 208]].concat(),
            vec![true; 211],
            vec![true; 211]
        ]
    );
}

/// Verifies: REQ-PDF-24, REQ-PDF-25. Technique: partition. Oracle:
/// invariant. (Changes another caller gives out of contract -- past the
/// row, descending, repeated, in a row of no columns -- paint no pixel
/// outside the row and panic nowhere; a last change without its pair runs
/// to the row's end.)
#[test]
fn packed_rows_take_changes_out_of_contract_without_a_panic() {
    let budget = unlimited();
    let mut rows = PackedRows::new(12, false, &budget);
    rows.row(&[3, 3, 20, 25]).expect("a row");
    rows.row(&[9, 2]).expect("a row");
    rows.row(&[10]).expect("a row");
    let (data, _reservation) = rows.into_parts();
    // Black as 0, white as 1, the padding 0: row 0 all white (an empty
    // span, then a span past the row); row 1 all white (a reversed span);
    // row 2 black from column 10.
    assert_eq!(data, [0xFF, 0xF0, 0xFF, 0xF0, 0xFF, 0xC0]);

    // No columns: a row of no bytes, counted.
    let mut rows = PackedRows::new(0, true, &budget);
    rows.row(&[0]).expect("a row of nothing");
    assert_eq!(rows.rows(), 1);
    assert_eq!(rows.into_parts().0, Vec::<u8>::new());
}
