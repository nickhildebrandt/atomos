// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18, REQ-FORMAT-258.
//!
//! A JPEG read and decoded by atomos's one JPEG decoder, `atomos-jpeg`
//! (C-TECHNOLOGIES-1; decisions 0247 and 0254), as its callers decode one
//! -- the decode helper for a screen with damage refused, the PDF engine as
//! its components with damage concealed: the first byte chooses the damage
//! allowed, the output and whether a size is asked for, the next four bytes
//! that size's width and height; the rest is the JPEG. The decode ends in
//! samples or a refusal, never in a panic or a loop; the samples are the
//! size the header said a decode at that size gives, times their
//! components, and held by their reservation; nothing is allocated beyond
//! the budget of 8 MiB but 64 MiB of slack, the process's address space
//! limited so; and every byte drawn from the budget comes back once
//! everything is dropped. The decode helper's (`decode_picture_jpeg`) and
//! the PDF engine's (`decode_image_in_pdf`) targets reach the same decoder
//! through their callers.
//!
//! Among its seeds are images both transformed and asked small, and
//! untransformed.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits, Resource};
use atomos_jpeg::{Damage, Jpeg, Output, Size};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};

/// The budget's bytes of one run.
const BYTES: u64 = 8 << 20;

/// The budget's work units of one run.
const WORK: u64 = 1 << 20;

/// The outputs a run may ask for.
const OUTPUTS: [Output; 3] = [
    Output::Screen,
    Output::Components { transformed: false },
    Output::Components { transformed: true },
];

/// One run: the bytes as the damage, the output and the size, then the
/// JPEG.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Some(([width_high, width_low, height_high, height_low], jpeg)) =
        rest.split_first_chunk::<4>()
    else {
        return;
    };
    let damage = if choice & 0x01 == 0 {
        Damage::Refused
    } else {
        Damage::Concealed
    };
    let output = OUTPUTS[usize::from(choice >> 1 & 0x03) % OUTPUTS.len()];
    let size = if choice & 0x80 == 0 {
        Size::Whole
    } else {
        Size::AtLeast {
            width: u32::from(u16::from_be_bytes([*width_high, *width_low])),
            height: u32::from(u16::from_be_bytes([*height_high, *height_low])),
        }
    };
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: WORK,
    });
    if let Ok(read) = Jpeg::read(jpeg, damage, &budget) {
        let said = read.size_at(size);
        if let Ok(decoded) = read.decode(output, size, &budget) {
            assert_eq!(
                Some((decoded.width, decoded.height)),
                said,
                "the size the header said"
            );
            let length = u64::from(decoded.width)
                * u64::from(decoded.height)
                * u64::from(decoded.components);
            assert_eq!(
                u64::try_from(decoded.samples.len()).unwrap_or(u64::MAX),
                length,
                "the samples are the size's"
            );
            assert_eq!(
                decoded.reservation.bytes(),
                length,
                "the samples are reserved"
            );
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
/// bytes and [`SLACK_BYTES`]: a buffer allocated beyond its reservation
/// then fails to allocate, and the run ends as a crash AFL keeps, where
/// the budget's own count, which only a reservation moves, would never
/// see it.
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
        eprintln!("decode_jpeg: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
