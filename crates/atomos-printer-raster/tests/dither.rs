// SPDX-License-Identifier: Apache-2.0

//! The ordered dither's threshold array: generated here by Ulichney's
//! void-and-cluster method ("The void-and-cluster method for dither array
//! generation", SPIE 1913, 1993) and held to the crate's source of it
//! (`src/thresholds.rs`) byte for byte, `cargo xtask build
//! golden --package atomos-printer-raster --test dither` writing it; the share of paper it leaves
//! of every grey over each period of it; and the same bits on any number
//! of threads.
//!
//! The method, on a torus of 64 by 64 cells, the energy of a cell the sum
//! of a Gaussian of deviation 1.5 over the distances to the set cells:
//! a pattern of a tenth of the cells set at random (a fixed seed) is
//! relaxed -- the tightest cluster cleared and the largest void set, until
//! they are one cell; from it, the clusters are cleared one by one, the
//! last ranked first, and the voids filled one by one up to every cell,
//! each the next rank. (Ulichney's third phase, filling the tightest
//! clusters of the unset cells, picks the very cells the largest voids
//! are, so it is the second continued.) The Gaussian is computed in
//! integers from a series of basic operations alone, and ties go to the
//! lowest cell, so the array is the same on every machine.

mod common;

use atomos_printer_raster::{Encoding, Format, Halftone, PERIOD, inked};
use atomos_syscall_process::random::Seeded;

/// The cells of the array.
const CELLS: usize = PERIOD * PERIOD;

/// The array's source file.
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/thresholds.rs");

/// `exp(-x)` for `x` of 0 or more, from additions, multiplications and
/// divisions alone, which IEEE 754 rounds alike everywhere: a series for
/// `x / 1024`, squared ten times.
fn falling(x: f64) -> f64 {
    let small = x / 1024.0;
    let mut term = 1.0;
    let mut sum = 1.0;
    for order in 1..=16 {
        term *= -small / f64::from(order);
        sum += term;
    }
    (0..10).fold(sum, |value, _| value * value)
}

/// The Gaussian's weight of each offset on the torus, in units of 2^-40.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a weight is between 0 and 2^40, a whole number once rounded"
)]
fn weights() -> Vec<u64> {
    let side = i64::try_from(PERIOD).expect("a side");
    (0..CELLS)
        .map(|offset| {
            let along = |delta: usize| {
                let delta = i64::try_from(delta).expect("an offset");
                delta.min(side - delta)
            };
            let (across, down) = (along(offset % PERIOD), along(offset / PERIOD));
            let distance =
                f64::from(u32::try_from(across * across + down * down).expect("a square"));
            // Deviation 1.5: twice its square is 4.5.
            (falling(distance / 4.5) * 1_099_511_627_776.0).round() as u64
        })
        .collect()
}

/// A pattern of set cells and the energy of each cell.
struct Pattern {
    set: Vec<bool>,
    energy: Vec<u64>,
    weights: Vec<u64>,
}

impl Pattern {
    /// No cell set.
    fn empty() -> Self {
        Self {
            set: vec![false; CELLS],
            energy: vec![0; CELLS],
            weights: weights(),
        }
    }

    /// `cell` set or cleared, every cell's energy moved by its weight.
    fn flipped(&mut self, cell: usize, set: bool) {
        self.set[cell] = set;
        let (column, line) = (cell % PERIOD, cell / PERIOD);
        for other in 0..CELLS {
            let offset = ((other / PERIOD + PERIOD - line) % PERIOD) * PERIOD
                + (other % PERIOD + PERIOD - column) % PERIOD;
            if set {
                self.energy[other] += self.weights[offset];
            } else {
                self.energy[other] -= self.weights[offset];
            }
        }
    }

    /// The set cell of the most energy: the tightest cluster.
    fn tightest(&self) -> usize {
        (0..CELLS)
            .filter(|&cell| self.set[cell])
            .max_by_key(|&cell| (self.energy[cell], std::cmp::Reverse(cell)))
            .expect("a set cell")
    }

    /// The unset cell of the least energy: the largest void.
    fn largest_void(&self) -> usize {
        (0..CELLS)
            .filter(|&cell| !self.set[cell])
            .min_by_key(|&cell| (self.energy[cell], cell))
            .expect("an unset cell")
    }

    /// A copy.
    fn copied(&self) -> Self {
        Self {
            set: self.set.clone(),
            energy: self.energy.clone(),
            weights: self.weights.clone(),
        }
    }
}

/// The rank of each cell, 0 to 4095, by the void-and-cluster method.
fn ranks() -> Vec<u16> {
    let mut prototype = Pattern::empty();
    // A fixed seed: the first cells the workspace's one seeded stream
    // draws, a tenth of them, set. Seed 7 is the first of 1 to 10 whose
    // array is no worse than the xorshift's it replaced by the method's
    // own energy (the Gaussian-filtered pattern's spread) and by its share
    // of low frequencies, at every grey (measured 2026-12-30).
    let mut stream = Seeded::new(7);
    let last = u64::try_from(CELLS - 1).expect("a count of cells");
    let mut ones = 0;
    while ones < CELLS / 10 {
        let cell = usize::try_from(stream.up_to(last)).expect("a cell");
        if !prototype.set[cell] {
            prototype.flipped(cell, true);
            ones += 1;
        }
    }
    loop {
        let cluster = prototype.tightest();
        prototype.flipped(cluster, false);
        let void = prototype.largest_void();
        prototype.flipped(void, true);
        if void == cluster {
            break;
        }
    }
    let mut ranks = vec![0; CELLS];
    let mut clearing = prototype.copied();
    for rank in (0..ones).rev() {
        let cluster = clearing.tightest();
        clearing.flipped(cluster, false);
        ranks[cluster] = u16::try_from(rank).expect("a rank");
    }
    for rank in ones..CELLS {
        let void = prototype.largest_void();
        prototype.flipped(void, true);
        ranks[void] = u16::try_from(rank).expect("a rank");
    }
    ranks
}

#[test]
fn the_threshold_array_is_the_one_void_and_cluster_makes() {
    let ranks = ranks();
    let mut seen = vec![false; CELLS];
    for &rank in &ranks {
        seen[usize::from(rank)] = true;
    }
    assert!(seen.iter().all(|&seen| seen), "every rank once");
    let thresholds: Vec<u8> = ranks
        .iter()
        .map(|&rank| u8::try_from(u32::from(rank) * 255 / 4096 + 1).expect("a threshold"))
        .collect();
    atomos_testkit::golden::held(DATA, source(&thresholds));
}

/// The thresholds as the crate's source holds them: a static of hex
/// bytes, 16 to a row, `@generated` by this test.
fn source(thresholds: &[u8]) -> String {
    let mut text = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\
         //\n\
         // @generated by `cargo xtask build golden --package atomos-printer-raster\n\
         // --test dither`, from the void-and-cluster generator of `tests/dither.rs`,\n\
         // which holds it byte for byte.\n\
         // Never edited by hand: ci/generated.tsv names the command that writes it.\n\
         \n\
         //! The ordered dither's thresholds (roadmap M12.119).\n\
         \n\
         /// The threshold of each cell of the 64-by-64 array, line by line, 16 to\n\
         /// a row of this file.\n\
         pub(crate) static THRESHOLDS: [u8; 4096] = [\n",
    );
    for row in thresholds.chunks(16) {
        let cells: Vec<String> = row.iter().map(|cell| format!("{cell:#04x},")).collect();
        text.push_str("    ");
        text.push_str(&cells.join(" "));
        text.push('\n');
    }
    text.push_str("];\n");
    text
}

#[test]
fn every_grey_leaves_its_share_of_paper_within_one_in_four_thousand_and_ninety_six_over_each_period()
 {
    for grey in 0..=255_u8 {
        let expected = (u32::from(grey) * 4096).div_ceil(255);
        for (left, top) in [(0, 0), (17, 40), (64, 64), (1000, 3)] {
            let paper = (top..top + PERIOD)
                .flat_map(|y| (left..left + PERIOD).map(move |x| (x, y)))
                .filter(|&(x, y)| !inked(x, y, grey))
                .count();
            assert_eq!(
                paper,
                usize::try_from(expected).expect("a count"),
                "grey {grey} at {left}, {top}"
            );
        }
    }
}

#[test]
fn a_page_is_dithered_alike_on_any_number_of_threads_and_written_as_dithered() {
    let (columns, lines) = (301, 157);
    let grey = |x: usize, y: usize| u8::try_from((x * 7 + y * 3) % 256).expect("a grey");
    let dithered = |threads: usize| {
        let mut page = vec![false; columns * lines];
        std::thread::scope(|scope| {
            for (band, rows) in page
                .chunks_mut(columns * lines.div_ceil(threads))
                .enumerate()
            {
                scope.spawn(move || {
                    let first = band * lines.div_ceil(threads);
                    for (index, pixel) in rows.iter_mut().enumerate() {
                        let (x, y) = (index % columns, first + index / columns);
                        *pixel = inked(x, y, grey(x, y));
                    }
                });
            }
        });
        page
    };
    let alone = dithered(1);
    for threads in [2, 3, 8, 16] {
        assert!(dithered(threads) == alone, "{threads} threads");
    }
    // The writer's black_1, cut into bands of uneven lines, is those bits,
    // a set bit black.
    let page = common::page(
        u32::try_from(columns).expect("columns"),
        u32::try_from(lines).expect("lines"),
        Encoding::Black(Halftone::Dither),
    );
    let band: Vec<u8> = (0..columns * lines)
        .map(|index| grey(index % columns, index / columns))
        .collect();
    let stream = common::written(Format::Pwg, &[(page, band)]);
    let written = common::read(&stream).pages.remove(0).pixels;
    let bytes = columns.div_ceil(8);
    for (index, &black) in alone.iter().enumerate() {
        let (x, y) = (index % columns, index / columns);
        let bit = written[y * bytes + x / 8] & (0x80 >> (x % 8)) != 0;
        assert_eq!(bit, black, "the pixel at {x}, {y}");
    }
}
