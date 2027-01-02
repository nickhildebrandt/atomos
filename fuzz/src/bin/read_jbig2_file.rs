// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18, REQ-PDF-24.
//!
//! The whole input as a standalone JBIG2 file (T.88 Annex D.1 or D.2), as
//! `atomos_jbig2::File::read` reads it (decision 0254, roadmap M22.188),
//! the outermost reader of the crate, with no byte taken for parameters:
//! the file's header, its segments in either organisation, its global
//! segments decoded, then every page decoded; and the same bytes as the
//! segments of a page embedded in a PDF stream, without globals. Each ends
//! in pages or an error, never in a panic or a loop; each page is packed, a
//! whole number of bytes a row and its bits past the width 0, all reserved;
//! nothing is allocated beyond the budget of 16 MiB but 64 MiB of slack,
//! the process's address space limited so; and every byte drawn from the
//! budget comes back once everything is dropped.
//!
//! Its work is 2^11 units, at most about 8 us each shipped and up to some
//! 60 us in the fuzz build, so that a run stays within the 250 ms a seed is
//! given. Its seeds are upstream hayro's test files, sequential and random-
//! access, and the streams review rounds found: a generic region a million
//! pixels wide and a text region off its page. The input is a scanned
//! page's segments in a PDF from anywhere, or a JBIG2 file opened alone
//! (decision 0254, M22.188; archreview-r103).
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource};
use atomos_jbig2::{File, Page, PageBitmap};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};

/// The budget's bytes of one run.
const BYTES: u64 = 16 << 20;

/// The budget's work units of one run, the file's and the embedded page's
/// together: a unit is at most about 8 us of the shipped build
/// (atomos-jbig2's `fuel` module) and up to some 60 us of the fuzz build,
/// pixel by pixel, so a run stays near a tenth of a second, within the
/// 250 ms of the processor the fuzz stage gives a seed (§7); the generic
/// region a million pixels wide ran past a second there at 2^16 units and
/// for half a second at 2^13.
const WORK: u64 = 1 << 11;

/// Whether `bitmap` is packed as it says: its rows a whole number of
/// bytes, every bit past the width 0, its bytes within its reservation.
fn packed(bitmap: PageBitmap) -> bool {
    let tail = bitmap.width() % 8;
    let padding = if tail == 0 { 0 } else { 0xFF_u8 >> tail };
    let rows = usize::try_from(bitmap.height()).unwrap_or(usize::MAX);
    let whole = bitmap.bytes().len() == bitmap.row_bytes().saturating_mul(rows)
        && bitmap
            .rows()
            .all(|row| row.last().is_none_or(|last| last & padding == 0));
    let (bytes, reservation) = bitmap.into_parts();
    whole && u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= reservation.bytes()
}

/// One run: the bytes as a file, every page decoded, then as an embedded
/// page.
fn exercise(data: &[u8]) {
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: WORK,
    });
    {
        if let Ok(file) = File::read(data, &budget) {
            for page in file.pages() {
                if let Ok(bitmap) = page.decode(&budget) {
                    assert!(packed(bitmap), "packed rows, the padding 0");
                }
            }
        }
        if let Ok(page) = Page::embedded(data, None, &budget)
            && let Ok(bitmap) = page.decode(&budget)
        {
            assert!(packed(bitmap), "packed rows, the padding 0");
        }
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// What a run may allocate beyond the budget's bytes: the fixed small
/// amounts REQ-PDF-17 leaves unreserved, the input itself, and AFL's maps.
const SLACK_BYTES: u64 = 64 << 20;

/// Limits the process's address space to what it holds now, the budget's
/// bytes and [`SLACK_BYTES`]: a bitmap or a list allocated beyond its
/// reservation then fails to allocate, and the run ends as a crash AFL
/// keeps, where the budget's own count, which only a reservation moves,
/// would never see it.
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
        eprintln!("read_jbig2_file: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
