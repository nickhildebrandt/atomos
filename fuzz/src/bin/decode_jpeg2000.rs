// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18, REQ-PDF-23.
//!
//! A JPEG 2000 image as atomos-jpeg2000 reads and decodes it (decision
//! 0254, roadmap M22.188): the first byte chooses whether a palette is
//! resolved, whether the data is read as a raw codestream of the colour
//! channels a PDF image's colour space states (none, 1, 3 or 4) and
//! whether the image is wanted at a reduced size; the next two bytes that
//! size, a side each; the rest is the JP2 file or codestream. The read and
//! the decode end in an image or an error, never in a panic or a loop; the
//! samples are the decoded size times the channels, all reserved; the
//! decoded size is never larger than the full one; nothing is allocated
//! beyond the budget of 16 MiB but 64 MiB of slack, the process's address
//! space limited so; and every byte drawn from the budget comes back once
//! everything is dropped.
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

/// One run: the bytes as the settings and the image.
fn exercise(data: &[u8]) {
    let Some(([choice, width, height], image)) = data.split_first_chunk::<3>() else {
        return;
    };
    let settings = Settings {
        resolve_palette_indices: choice & 0x01 != 0,
        target_size: (choice & 0x02 != 0).then_some((u32::from(*width), u32::from(*height))),
    };
    let channels = [None, Some(1), Some(3), Some(4)][usize::from((choice >> 2) & 0x03)];
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: WORK,
    });
    {
        let read = match channels {
            Some(channels) => Image::read_codestream(image, channels, &settings, &budget),
            None => Image::read(image, &settings, &budget),
        };
        if let Ok(read) = read {
            let (decoded_width, decoded_height) = read.decoded_size();
            assert!(decoded_width <= read.width() && decoded_height <= read.height());
            if let Ok(decoded) = read.decode(&budget) {
                assert_eq!(
                    (decoded.width(), decoded.height()),
                    (decoded_width, decoded_height)
                );
                let expected = u64::from(decoded_width)
                    * u64::from(decoded_height)
                    * u64::try_from(decoded.channels()).unwrap_or(u64::MAX);
                let (samples, reservation) = decoded.into_parts();
                let length = u64::try_from(samples.len()).unwrap_or(u64::MAX);
                assert_eq!(length, expected, "the decoded size times the channels");
                assert!(length <= reservation.bytes(), "every sample reserved");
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
        eprintln!("decode_jpeg2000: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
