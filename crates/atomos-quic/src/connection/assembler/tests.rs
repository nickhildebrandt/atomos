// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/assembler.rs`; the tests of
//! defragmentation and of the count of chunks hold the same reads of the
//! storage written anew, and atomos's own properties of any arrangement and of
//! the memory bound join them.
//!
//! The tests of the reassembly of a stream's data: reads in order and as the
//! data comes, over gaps, overlaps and duplicates, any arrangement within the
//! window read back whole, and the memory held within its bound whatever the
//! arrangement.

use bytes::Bytes;

use super::{Assembler, BLOCK, Chunk};

/// The window the properties grant: three blocks and a part of a fourth, so
/// that runs meet the ends of blocks.
const WINDOW: usize = 3 * BLOCK + 1000;

/// The window of the worst arrangement's measurement: quinn-proto's default
/// stream window, 1.25 MB (`TransportConfig::stream_receive_window`).
const STREAM_WINDOW: usize = 1_250_000;

/// The bytes of the next ordered read of at most `size` bytes.
fn next(assembler: &mut Assembler, size: usize) -> Option<Bytes> {
    assembler.read(size, true).map(|chunk| chunk.bytes)
}

/// The next unordered read, of any size, which is to hand out a run.
fn next_unordered(assembler: &mut Assembler) -> Chunk {
    assembler
        .read(usize::MAX, false)
        .expect("a run of arrived bytes not read yet")
}

/// A chunk of `bytes` at `offset`.
fn chunk(offset: u64, bytes: &'static [u8]) -> Chunk {
    Chunk::new(offset, Bytes::from_static(bytes))
}

/// An assembler whose reads are unordered.
fn unordered() -> Assembler {
    let mut assembler = Assembler::new();
    assembler
        .ensure_ordering(false)
        .expect("a new assembler may be read unordered");
    assembler
}

mod ordered_reads {
    use bytes::Bytes;

    use super::{Assembler, chunk, next};

    /// Verifies: REQ-QUIC-4. Technique: scenario. Oracle: specification.
    #[test]
    fn ordered_reads_return_contiguous_data_in_offset_order() {
        let mut assembler = Assembler::new();
        assert_eq!(next(&mut assembler, 32), None);
        assembler.insert(0, b"123");
        assert_eq!(next(&mut assembler, 1), Some(Bytes::from_static(b"1")));
        assert_eq!(next(&mut assembler, 3), Some(Bytes::from_static(b"23")));
        assembler.insert(3, b"456");
        assert_eq!(next(&mut assembler, 32), Some(Bytes::from_static(b"456")));
        assembler.insert(6, b"789");
        assembler.insert(9, b"10");
        assert_eq!(
            next(&mut assembler, 32),
            Some(Bytes::from_static(b"78910")),
            "contiguous frames are read as one run"
        );
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn later_data_is_held_until_the_gap_before_it_is_filled() {
        let mut assembler = Assembler::new();
        assembler.insert(3, b"456");
        assert_eq!(next(&mut assembler, 32), None);
        assembler.insert(0, b"123");
        assert_eq!(
            next(&mut assembler, 32),
            Some(Bytes::from_static(b"123456"))
        );
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn duplicate_data_is_returned_only_once() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"123");
        assembler.insert(0, b"123");
        assert_eq!(next(&mut assembler, 32), Some(Bytes::from_static(b"123")));
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn data_inside_earlier_data_is_not_returned_again() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"12345");
        assembler.insert(1, b"234");
        assert_eq!(next(&mut assembler, 32), Some(Bytes::from_static(b"12345")));
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn data_covering_earlier_smaller_data_is_returned_whole() {
        let mut assembler = Assembler::new();
        assembler.insert(1, b"234");
        assembler.insert(0, b"12345");
        assert_eq!(next(&mut assembler, 32), Some(Bytes::from_static(b"12345")));
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn overlapping_data_is_returned_once() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"123");
        assembler.insert(1, b"234");
        assert_eq!(next(&mut assembler, 32), Some(Bytes::from_static(b"1234")));
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn scattered_bytes_covered_by_a_later_range_are_returned_as_one_range() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"1");
        assembler.insert(2, b"3");
        assembler.insert(4, b"5");
        assembler.insert(0, b"123456");
        assert_eq!(
            next(&mut assembler, 32),
            Some(Bytes::from_static(b"123456"))
        );
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn data_already_read_is_not_returned_again() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"1234");
        assert_eq!(next(&mut assembler, 32), Some(Bytes::from_static(b"1234")));
        assembler.insert(0, b"1234");
        assert_eq!(next(&mut assembler, 32), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: scenario. Oracle: specification.
    #[test]
    fn reads_after_overlapping_inserts_return_only_unread_bytes() {
        let mut assembler = Assembler::new();
        assembler.insert(3, b"def");
        assembler.insert(0, b"abc");
        assembler.insert(7, b"hij");
        assembler.insert(11, b"lmn");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(0, b"abcdef")));
        assembler.insert(5, b"fghijklmn");
        assert_eq!(
            assembler.read(usize::MAX, true),
            Some(chunk(6, b"ghijklmn"))
        );
        assembler.insert(13, b"nopq");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(14, b"opq")));
        assembler.insert(15, b"pqrs");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(17, b"rs")));
        assert_eq!(assembler.read(usize::MAX, true), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: scenario. Oracle: specification.
    #[test]
    fn ordered_reads_return_only_bytes_not_yet_returned() {
        let mut assembler = Assembler::new();
        assembler.insert(3, b"def");
        assert_eq!(assembler.read(usize::MAX, true), None);
        assembler.insert(0, b"a");
        assembler.insert(1, b"bcdefghi");
        assembler.insert(0, b"abcd");
        assert_eq!(
            assembler.read(usize::MAX, true),
            Some(chunk(0, b"abcdefghi"))
        );
        assert_eq!(assembler.read(usize::MAX, true), None);
        assembler.insert(8, b"ijkl");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(9, b"jkl")));
        assert_eq!(assembler.read(usize::MAX, true), None);
        assembler.insert(12, b"mno");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(12, b"mno")));
        assert_eq!(assembler.read(usize::MAX, true), None);
        assembler.insert(2, b"cde");
        assert_eq!(assembler.read(usize::MAX, true), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn ordered_reads_drop_bytes_already_read_on_insert() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"abc");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(0, b"abc")));
        assembler.insert(0, b"ab");
        assert_eq!(assembler.read(usize::MAX, true), None);
        assembler.insert(2, b"cd");
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(3, b"d")));
        assert_eq!(assembler.bytes_read(), 4);
        assert_eq!(assembler.consumed_prefix(), 4);
    }

    /// Verifies: REQ-QUIC-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_read_of_no_bytes_hands_out_an_empty_run_where_data_waits() {
        let mut assembler = Assembler::new();
        assert_eq!(assembler.read(0, true), None);
        assembler.insert(0, b"abc");
        assert_eq!(assembler.read(0, true), Some(chunk(0, b"")));
        assert_eq!(assembler.read(usize::MAX, true), Some(chunk(0, b"abc")));
    }
}

mod unordered_reads {
    use super::{Assembler, BLOCK, chunk, next_unordered, unordered};

    /// Verifies: REQ-QUIC-4. Technique: scenario. Oracle: specification.
    #[test]
    fn unordered_reads_return_each_chunk_once_at_its_offset() {
        let mut assembler = unordered();
        assembler.insert(0, b"abc");
        assert_eq!(next_unordered(&mut assembler), chunk(0, b"abc"));
        assert_eq!(assembler.read(usize::MAX, false), None);
        assembler.insert(3, b"def");
        assert_eq!(next_unordered(&mut assembler), chunk(3, b"def"));
        assert_eq!(assembler.read(usize::MAX, false), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: scenario. Oracle: specification.
    #[test]
    fn unordered_reads_return_only_bytes_not_yet_returned() {
        let mut assembler = unordered();
        assembler.insert(3, b"def");
        assert_eq!(next_unordered(&mut assembler), chunk(3, b"def"));
        assert_eq!(assembler.read(usize::MAX, false), None);
        assembler.insert(0, b"a");
        assembler.insert(0, b"abcdefghi");
        assembler.insert(0, b"abcd");
        assert_eq!(next_unordered(&mut assembler), chunk(0, b"abc"));
        assert_eq!(next_unordered(&mut assembler), chunk(6, b"ghi"));
        assert_eq!(assembler.read(usize::MAX, false), None);
        assembler.insert(8, b"ijkl");
        assert_eq!(next_unordered(&mut assembler), chunk(9, b"jkl"));
        assert_eq!(assembler.read(usize::MAX, false), None);
        assembler.insert(12, b"mno");
        assert_eq!(next_unordered(&mut assembler), chunk(12, b"mno"));
        assert_eq!(assembler.read(usize::MAX, false), None);
        assembler.insert(2, b"cde");
        assert_eq!(assembler.read(usize::MAX, false), None);
        assert_eq!(assembler.bytes_read(), 15);
        assert_eq!(assembler.consumed_prefix(), 15);
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn an_unordered_read_hands_out_data_whose_prefix_is_missing() {
        let mut assembler = unordered();
        assembler.insert(3, b"def");
        assert_eq!(next_unordered(&mut assembler), chunk(3, b"def"));
        assert_eq!(assembler.bytes_read(), 3);
        assert_eq!(
            assembler.consumed_prefix(),
            0,
            "the window is granted from the prefix read whole"
        );
    }

    /// Verifies: REQ-QUIC-4. Technique: partition. Oracle: specification.
    #[test]
    fn adjacent_runs_are_handed_out_as_one_and_gaps_are_kept() {
        let mut assembler = unordered();
        assembler.insert(0, b"abc");
        assembler.insert(3, b"def");
        assembler.insert(9, b"jkl");
        assembler.insert(12, b"mno");
        assert_eq!(next_unordered(&mut assembler), chunk(0, b"abcdef"));
        assert_eq!(next_unordered(&mut assembler), chunk(9, b"jklmno"));
        assert_eq!(assembler.read(usize::MAX, false), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn switching_to_unordered_reads_returns_buffered_data_once() {
        let mut assembler = Assembler::new();
        assembler.insert(0, b"abc");
        assembler.insert(0, b"abc");
        assembler
            .ensure_ordering(false)
            .expect("an assembler read in order may turn to unordered reads");
        assert_eq!(assembler.read(3, false), Some(chunk(0, b"abc")));
        assert_eq!(assembler.read(3, false), None);
    }

    /// Verifies: REQ-QUIC-4. Technique: boundary. Oracle: specification.
    ///
    /// Where an unordered read took the rest of a block past a one-byte gap,
    /// the byte that fills the gap moves the prefix read past the whole
    /// block, which is then dropped, and reads go on in the next.
    #[test]
    fn filling_the_gap_before_a_block_read_past_it_moves_the_prefix_beyond_the_block() {
        let rest = vec![7; BLOCK - 1];
        let mut assembler = unordered();
        assembler.insert(1, &rest);
        let past_the_gap = next_unordered(&mut assembler);
        assert_eq!(
            (past_the_gap.offset, past_the_gap.bytes.len()),
            (1, BLOCK - 1)
        );
        assert_eq!(assembler.consumed_prefix(), 0);

        assembler.insert(0, b"a");
        assert_eq!(next_unordered(&mut assembler), chunk(0, b"a"));
        assert_eq!(assembler.consumed_prefix(), BLOCK as u64);
        assert_eq!(assembler.bytes_read(), BLOCK as u64);
        assert!(
            assembler.blocks.is_empty(),
            "the block read whole is dropped"
        );

        assembler.insert(BLOCK as u64, b"b");
        assert_eq!(next_unordered(&mut assembler), chunk(BLOCK as u64, b"b"));
    }

    /// Verifies: REQ-QUIC-4. Technique: boundary. Oracle: specification.
    /// Regression: RUSTSEC-2026-0338.
    ///
    /// Frames of no bytes -- before the data held, inside it, at its end,
    /// far past it, and below the prefix read -- change no state of the
    /// assembler: no block made, the prefix read where it was, and the
    /// place an unordered read looks from where it was; so they change
    /// nothing an unordered read hands out. quinn-proto before 0.11.19
    /// panicked on a STREAM frame of no bytes in a stream read unordered.
    #[test]
    fn frames_of_no_bytes_anywhere_change_nothing_an_unordered_read_hands_out() {
        /// What a frame of no bytes may not change.
        fn state(assembler: &Assembler) -> (usize, u64, u64) {
            (assembler.held(), assembler.consumed, assembler.unread_from)
        }
        let mut assembler = unordered();
        assembler.insert(4, b"efgh");
        let before = state(&assembler);
        for offset in [0, 2, 4, 6, 8, 3 * BLOCK as u64, 1 << 62] {
            assembler.insert(offset, b"");
            assert_eq!(state(&assembler), before, "a frame of no bytes at {offset}");
        }
        assert_eq!(next_unordered(&mut assembler), chunk(4, b"efgh"));
        let before = state(&assembler);
        for offset in [0, 2, 4, 6, 8] {
            assembler.insert(offset, b"");
            assert_eq!(state(&assembler), before, "a frame of no bytes at {offset}");
        }
        assert_eq!(assembler.read(usize::MAX, false), None);

        assembler.insert(0, b"abcd");
        assert_eq!(next_unordered(&mut assembler), chunk(0, b"abcd"));
        assert_eq!(assembler.consumed_prefix(), 8);
        let before = state(&assembler);
        for offset in [0, 7, 8, 9] {
            assembler.insert(offset, b"");
            assert_eq!(state(&assembler), before, "a frame of no bytes at {offset}");
        }
        assert_eq!(assembler.read(usize::MAX, false), None);
        assembler.insert(8, b"i");
        assert_eq!(next_unordered(&mut assembler), chunk(8, b"i"));
        assert_eq!(assembler.bytes_read(), 9);
    }

    /// Verifies: REQ-QUIC-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_ordered_read_after_unordered_reads_is_refused() {
        let mut assembler = unordered();
        assert!(
            assembler.ensure_ordering(true).is_err(),
            "unordered reads may have handed out bytes past a gap"
        );
        assert!(assembler.ensure_ordering(false).is_ok());
    }
}

mod arrangements {
    use std::ops::Range;

    use atomos_syscall_process::random::Seeded;
    use proptest::prelude::{Strategy, any, prop_assert, prop_assert_eq, proptest};
    use proptest::test_runner::TestCaseError;

    use super::{Assembler, BLOCK, STREAM_WINDOW, WINDOW, unordered};
    use crate::connection::assembler::bound;

    /// A stream and frames that carry it: a cover of the stream in frames of
    /// at most `longest` bytes and `extra` frames more anywhere in it, all in
    /// an order the seed draws; the seed also draws the reads between them.
    #[derive(Debug, Clone)]
    struct Arrangement {
        data: Vec<u8>,
        frames: Vec<Range<usize>>,
        seed: u64,
    }

    /// A draw of `0..=most`.
    fn up_to(draws: &mut Seeded, most: usize) -> usize {
        usize::try_from(draws.up_to(most as u64)).expect("a draw up to a usize is one")
    }

    /// Streams of one byte to the whole window, carried by frames of one byte
    /// to more than a datagram holds, repeated and overlapping up to 64 times,
    /// and up to 8 frames of no bytes at any offset from the stream's start to
    /// its end -- before, inside and after the data held (RUSTSEC-2026-0338).
    fn arrangement() -> impl Strategy<Value = Arrangement> {
        (
            1..=WINDOW,
            1..=1500usize,
            0..64usize,
            0..=8usize,
            any::<u64>(),
        )
            .prop_map(|(length, longest, extra, empty, seed)| {
                let mut draws = Seeded::new(seed);
                let data = (0..length).map(|_| draws.draw().to_le_bytes()[0]).collect();
                let mut frames = Vec::new();
                let mut start = 0;
                while start < length {
                    let end = (start + 1 + up_to(&mut draws, longest - 1)).min(length);
                    frames.push(start..end);
                    start = end;
                }
                for _ in 0..extra {
                    let start = up_to(&mut draws, length - 1);
                    let end = (start + 1 + up_to(&mut draws, longest - 1)).min(length);
                    frames.push(start..end);
                }
                for _ in 0..empty {
                    let at = up_to(&mut draws, length);
                    frames.push(at..at);
                }
                for index in (1..frames.len()).rev() {
                    frames.swap(index, up_to(&mut draws, index));
                }
                Arrangement {
                    data,
                    frames,
                    seed: draws.draw(),
                }
            })
    }

    /// What a reader has received of a stream: each byte where it came, and
    /// the end of the run an ordered read handed out last.
    struct Received {
        bytes: Vec<Option<u8>>,
        next: usize,
    }

    /// Reads `assembler` until it hands out nothing, each read of a size
    /// `draws` draws, placing each byte in `received` and requiring it never
    /// to come twice, and in order each run to follow the last.
    fn drain(
        assembler: &mut Assembler,
        ordered: bool,
        received: &mut Received,
        draws: &mut Seeded,
    ) -> Result<(), TestCaseError> {
        while let Some(chunk) = assembler.read(1 + up_to(draws, 2 * BLOCK), ordered) {
            let offset = usize::try_from(chunk.offset).expect("an offset of the window");
            if ordered {
                prop_assert_eq!(offset, received.next, "an ordered run that skips bytes");
                received.next += chunk.bytes.len();
            }
            for (index, byte) in chunk.bytes.iter().enumerate() {
                let slot = &mut received.bytes[offset + index];
                prop_assert!(
                    slot.is_none(),
                    "the byte at {} handed out twice",
                    offset + index
                );
                *slot = Some(*byte);
            }
        }
        Ok(())
    }

    /// Inserts the arrangement's frames in their order with reads drawn
    /// between them, and requires the stream read back exactly and the
    /// memory held within its bound after every frame.
    fn read_back(arrangement: &Arrangement, ordered: bool) -> Result<(), TestCaseError> {
        let mut assembler = if ordered {
            Assembler::new()
        } else {
            unordered()
        };
        let mut draws = Seeded::new(arrangement.seed);
        let mut received = Received {
            bytes: vec![None; arrangement.data.len()],
            next: 0,
        };
        for frame in &arrangement.frames {
            assembler.insert(frame.start as u64, &arrangement.data[frame.clone()]);
            prop_assert!(
                assembler.held() <= bound(WINDOW, ordered),
                "{} bytes held past the bound {}",
                assembler.held(),
                bound(WINDOW, ordered)
            );
            if draws.draw() % 2 == 0 {
                drain(&mut assembler, ordered, &mut received, &mut draws)?;
            }
        }
        drain(&mut assembler, ordered, &mut received, &mut draws)?;
        let sent: Vec<Option<u8>> = arrangement.data.iter().copied().map(Some).collect();
        prop_assert!(received.bytes == sent, "the stream read back differs");
        let length = arrangement.data.len() as u64;
        prop_assert_eq!(assembler.bytes_read(), length);
        prop_assert_eq!(assembler.consumed_prefix(), length);
        // Only the block the prefix read ends inside is left.
        prop_assert!(
            assembler.blocks.len() <= 1,
            "{} blocks outlived the stream read whole",
            assembler.blocks.len()
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-QUIC-4, REQ-QUIC-2. Technique: property. Oracle: relation.
        /// Regression: RUSTSEC-2026-0185.
        ///
        /// Any arrangement of a stream within the window -- shuffled,
        /// duplicated, overlapping, gapped, with frames of no bytes -- reads
        /// back exactly in order.
        #[test]
        fn any_arrangement_within_the_window_reads_back_exactly_in_order(
            arrangement in arrangement()
        ) {
            read_back(&arrangement, true)?;
        }

        /// Verifies: REQ-QUIC-4, REQ-QUIC-2. Technique: property. Oracle: relation.
        /// Regression: RUSTSEC-2026-0341.
        ///
        /// The same, read as the data comes: every byte handed out once, at
        /// its offset.
        #[test]
        fn any_arrangement_within_the_window_reads_back_exactly_as_it_comes(
            arrangement in arrangement()
        ) {
            read_back(&arrangement, false)?;
        }
    }

    /// Inserts frames of one byte with a gap of one byte between each across
    /// the whole `window`, its first byte withheld so that nothing can be read
    /// in order; each byte the low byte of its offset.
    fn gapped(assembler: &mut Assembler, window: usize) {
        for offset in (1..window).step_by(2) {
            assembler.insert(offset as u64, &[offset.to_le_bytes()[0]]);
        }
    }

    /// Inserts the bytes whose gaps `gapped` left.
    fn fill(assembler: &mut Assembler, window: usize) {
        for offset in (0..window).step_by(2) {
            assembler.insert(offset as u64, &[offset.to_le_bytes()[0]]);
        }
    }

    /// Verifies: REQ-QUIC-4. Technique: boundary. Oracle: specification.
    /// Regression: RUSTSEC-2026-0185.
    ///
    /// quinn-proto closed the connection with `INTERNAL_ERROR` ("too many gaps
    /// in stream buffer") once more than 1024 fragments stayed apart; this
    /// arrangement holds over six hundred thousand, and reads back whole.
    #[test]
    fn more_gaps_than_quinn_held_within_the_window_read_back_whole() {
        let mut assembler = Assembler::new();
        gapped(&mut assembler, STREAM_WINDOW);
        assert_eq!(assembler.read(usize::MAX, true), None);
        fill(&mut assembler, STREAM_WINDOW);
        let mut read = Vec::with_capacity(STREAM_WINDOW);
        while let Some(chunk) = assembler.read(usize::MAX, true) {
            assert_eq!(chunk.offset, read.len() as u64);
            read.extend_from_slice(&chunk.bytes);
        }
        let sent: Vec<u8> = (0..STREAM_WINDOW)
            .map(|offset| offset.to_le_bytes()[0])
            .collect();
        assert!(read == sent, "the stream read back differs");
    }

    /// Verifies: REQ-QUIC-4. Technique: boundary. Oracle: invariant.
    /// Regression: RUSTSEC-2026-0185, RUSTSEC-2026-0341.
    ///
    /// The worst arrangement for memory -- frames of one byte, a gap of one
    /// byte between each, across the whole window -- holds no more than the
    /// window, an eighth of it for the bitmaps and two blocks; read as it
    /// comes, the read bitmaps add another eighth.
    #[test]
    fn the_worst_arrangement_holds_no_more_than_the_window_and_its_bitmaps() {
        let mut assembler = Assembler::new();
        gapped(&mut assembler, STREAM_WINDOW);
        let in_order = assembler.held();
        assert!(
            in_order <= bound(STREAM_WINDOW, true),
            "{in_order} bytes held past the bound {}",
            bound(STREAM_WINDOW, true)
        );

        let mut assembler = unordered();
        gapped(&mut assembler, STREAM_WINDOW);
        let mut handed_out = 0;
        while let Some(chunk) = assembler.read(usize::MAX, false) {
            handed_out += chunk.bytes.len();
        }
        assert_eq!(handed_out, STREAM_WINDOW / 2);
        let as_it_comes = assembler.held();
        assert!(
            as_it_comes <= bound(STREAM_WINDOW, false),
            "{as_it_comes} bytes held past the bound {}",
            bound(STREAM_WINDOW, false)
        );
    }
}
