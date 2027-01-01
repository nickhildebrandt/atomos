// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18.
//!
//! A JPEG 2000 image as atomos-jpeg2000's outermost reader takes it: the
//! input's bytes, from the first, handed whole to `Image::read` -- a JP2
//! file, a raw codestream, or neither -- with the default settings, then
//! decoded (archreview-r92's fourth rule: a parser's targets include one
//! that feeds raw bytes to its outermost reader; `decode_jpeg2000` puts
//! three bytes of settings before the image). The read and the decode end
//! in an image or an error, never in a panic or a loop, under a fixed
//! budget of 16 MiB and 2^20 work units; the samples are the decoded size
//! times the channels, all reserved; nothing is allocated beyond the
//! budget but 64 MiB of slack, the process's address space limited so;
//! and every byte drawn from the budget comes back once everything is
//! dropped.
//!
//! Its seeds are `decode_jpeg2000`'s six without their three bytes of
//! settings, a codestream cut to two thirds, a code-block of 32 bit-planes,
//! refused, and four of tall, narrow precincts whose tag trees were built
//! down to their empty quarters unpaid (attack-r30, pdf.md D5):
//! archreview-r184's probes, one sample wide and 65,552 or 1,048,832 high
//! in code-blocks of 4 by 4 (Q2-2), and the two hangs archreview-r159 found
//! here, of 32 by 8,984 and 32 by 16,408 samples (Q2-8). The input is a
//! `JPXDecode` image in a PDF from anywhere (decision 0254, M22.188).
//!
//! Checksums: none: the segmentation symbol a code-block's style may ask for
//! after each cleanup pass (T.800 D.5) is read and, as PDF readers do, not
//! held to its value.

use atomos_budget::{Budget, Limits, Resource};
use atomos_jpeg2000::{Image, Settings};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};

/// The budget's bytes of one run.
const BYTES: u64 = 16 << 20;

/// The budget's work units of one run.
const WORK: u64 = 1 << 20;

/// One run: the bytes as the image.
fn exercise(data: &[u8]) {
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: WORK,
    });
    if let Ok(image) = Image::read(data, &Settings::default(), &budget)
        && let Ok(decoded) = image.decode(&budget)
    {
        let expected = u64::from(decoded.width())
            * u64::from(decoded.height())
            * u64::try_from(decoded.channels()).unwrap_or(u64::MAX);
        assert_eq!(
            (decoded.width(), decoded.height()),
            image.decoded_size(),
            "the decoded size is the image's"
        );
        let (samples, reservation) = decoded.into_parts();
        let length = u64::try_from(samples.len()).unwrap_or(u64::MAX);
        assert_eq!(length, expected, "the decoded size times the channels");
        assert!(length <= reservation.bytes(), "every sample reserved");
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// What a run may allocate beyond the budget's bytes: the fixed small
/// amounts REQ-PDF-17 leaves unreserved, the input itself, and AFL's maps.
const SLACK_BYTES: u64 = 64 << 20;

/// Limits the process's address space to what it holds now, the budget's
/// bytes and [`SLACK_BYTES`]: a plane or a list allocated beyond its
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
        eprintln!("decode_jpeg2000_raw: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
