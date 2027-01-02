// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18, REQ-PDF-24.
//!
//! A JBIG2 page embedded in a PDF stream, with its `/JBIG2Globals`, as
//! atomos-jbig2 decodes it (decision 0254, roadmap M22.188): the first
//! byte chooses whether there are globals and whether the page is decoded
//! at its own size or at the size a PDF image dictionary states; the next
//! two bytes the globals' length, the next two that size, a side each (1
//! to 256); then the globals, then the page's segments. The decode ends in
//! a page or an error, never in a panic or a loop -- the refinements of a
//! symbol dictionary included, the class of CVE-2021-30860; the page is
//! packed, a whole number of bytes a row and its bits past the width 0,
//! all reserved; nothing is allocated beyond the budget of 16 MiB but 64
//! MiB of slack, the process's address space limited so; and every byte
//! drawn from the budget comes back once everything is dropped.
//!
//! Its seeds include the streams archreview r82's AFL run found: text
//! regions refining a billion instances, each with its first adaptive pixel
//! where no pixel is decoded yet, one such region off its page, and a
//! halftone grid of 21 million cells. Its work is 2^13 units, at most about
//! 8 us each shipped and some 15 us in the fuzz build, so that a run stays
//! within the 250 ms a seed is given.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource};
use atomos_jbig2::{Globals, Page, PageBitmap};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};

/// The budget's bytes of one run.
const BYTES: u64 = 16 << 20;

/// The budget's work units of one run: a unit is at most about 8 us of the
/// shipped build (atomos-jbig2's `fuel` module) and some 15 us of the fuzz
/// build, so a run stays near a tenth of a second, within the 250 ms of
/// the processor the fuzz stage gives a seed (§7): at 2^16 units the
/// halftone grid of 21 million cells ran past a second there, and at 2^20
/// a stream of a few hundred bytes ran for seconds, which AFL kept as
/// hangs.
const WORK: u64 = 1 << 13;

/// Whether `bitmap` is packed as it says: its rows a whole number of
/// bytes, every bit past the width 0.
fn packed(bitmap: &PageBitmap) -> bool {
    let tail = bitmap.width() % 8;
    let padding = if tail == 0 { 0 } else { 0xFF_u8 >> tail };
    let rows = usize::try_from(bitmap.height()).unwrap_or(usize::MAX);
    bitmap.bytes().len() == bitmap.row_bytes().saturating_mul(rows)
        && bitmap
            .rows()
            .all(|row| row.last().is_none_or(|last| last & padding == 0))
}

/// One run: the bytes as the choice, the globals and the page.
fn exercise(data: &[u8]) {
    let Some(([choice, length_high, length_low, width, height], rest)) =
        data.split_first_chunk::<5>()
    else {
        return;
    };
    let length = usize::from(u16::from_be_bytes([*length_high, *length_low]));
    let (globals, page) = if choice & 0x01 != 0 {
        rest.split_at_checked(length).unwrap_or((rest, &[]))
    } else {
        (&[][..], rest)
    };
    let stated = (choice & 0x02 != 0).then_some((u32::from(*width) + 1, u32::from(*height) + 1));
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: WORK,
    });
    {
        let globals = (choice & 0x01 != 0)
            .then(|| Globals::read(globals, &budget).ok())
            .flatten();
        if let Ok(page) = Page::embedded(page, globals.as_ref(), &budget) {
            let decoded = match stated {
                Some((width, height)) => page.decode_at_size(width, height, &budget),
                None => page.decode(&budget),
            };
            if let Ok(bitmap) = decoded {
                if let Some((width, height)) = stated {
                    assert_eq!((bitmap.width(), bitmap.height()), (width, height));
                }
                assert!(packed(&bitmap), "packed rows, the padding 0");
                let (bytes, reservation) = bitmap.into_parts();
                assert!(u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= reservation.bytes());
            }
        }
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// What a run may allocate beyond the budget's bytes and what the process
/// holds at its first input, which counts AFL's maps and that input
/// already: the fixed small amounts REQ-PDF-17 leaves unreserved, and a
/// later input's buffer grown past the first's, at most AFL's 1 MB.
const SLACK_BYTES: u64 = 64 << 20;

/// Limits the process's address space to what it holds now, the budget's
/// bytes and [`SLACK_BYTES`]: a plane, a bitmap or a list allocated beyond
/// its reservation then fails to allocate, and the run ends as a crash
/// AFL keeps, where the budget's own count, which only a reservation
/// moves, would never see it.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn limit_address_space() {
    let held = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("VmSize:"))
                .and_then(|value| value.trim().strip_suffix("kB"))
                .and_then(|value| value.trim().parse::<u64>().ok())
        });
    let limited =
        held.zip(getrlimit(Limited::AddressSpace).ok())
            .and_then(|(kilobytes, before)| {
                let current = kilobytes
                    .saturating_mul(1024)
                    .saturating_add(BYTES)
                    .saturating_add(SLACK_BYTES);
                setrlimit(
                    Limited::AddressSpace,
                    Rlimit {
                        current: Some(current),
                        maximum: before.maximum,
                    },
                )
                .ok()
            });
    if limited.is_none() {
        eprintln!("decode_jbig2: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
