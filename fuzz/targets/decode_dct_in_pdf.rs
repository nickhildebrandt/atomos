// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18.
//!
//! A JPEG as a PDF's `DCTDecode` stream, decoded through the syntax by
//! atomos-pdf-image's codec, as the interpreter decodes an image: the first
//! byte chooses the stream's `/ColorTransform` (none, 0 or 1), the number of
//! components the image's colour space states (none, 1, 2, 3 or 4) and
//! whether the image is drawn small; the next four bytes the image
//! dictionary's `/Width` and `/Height`, the drawn size from them; the rest
//! is the JPEG. The decode ends in an image or none, never in a panic or a
//! loop; the image's samples are its layout's and held by its reservation;
//! nothing is allocated beyond the document's budget of 8 MiB but 64 MiB of
//! slack, the process's address space limited so; and every byte drawn
//! from the budget comes back once everything is dropped.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_image::{Decoder, ImageAttributes};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::object::{Dictionary, Stream};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};

/// The document's budget of one run.
const BYTES: u64 = 8 << 20;

/// The document's work units of one run.
const WORK: u64 = 1 << 20;

/// One run: the bytes as the stream's parameters, the image's attributes
/// and the JPEG.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Some(([width_high, width_low, height_high, height_low], jpeg)) =
        rest.split_first_chunk::<4>()
    else {
        return;
    };
    let transform = [
        "",
        "/DP << /ColorTransform 0 >>",
        "/DP << /ColorTransform 1 >>",
    ][usize::from(choice & 0x03) % 3];
    let entries = format!("/F /DCT {transform} ID ");
    let width = u32::from(u16::from_be_bytes([*width_high, *width_low]));
    let height = u32::from(u16::from_be_bytes([*height_high, *height_low]));
    let attributes = ImageAttributes {
        width,
        height,
        bits_per_component: Some(8),
        components: [None, Some(1), Some(2), Some(3), Some(4)][usize::from(choice >> 2 & 0x07) % 5],
        ..ImageAttributes::default()
    };
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: WORK,
    });
    {
        let context = Context::new(budget.clone(), Limits::DEFAULT);
        let Some((dictionary, _)) = Dictionary::read_inline(entries.as_bytes(), &context) else {
            return;
        };
        let decoder = Decoder::new(&context, attributes);
        let decoder = if choice & 0x80 == 0 {
            decoder
        } else {
            decoder.drawn_at(width / 3 + 1, height / 5 + 1)
        };
        let outcome = Stream::new(jpeg, dictionary).decode(&context, Some(&decoder));
        if let Ok(image) = outcome.into_image() {
            let layout = image.description.layout;
            let row = u64::from(layout.width)
                * u64::from(layout.components)
                * u64::from(layout.bits_per_component);
            let length = row.div_ceil(8) * u64::from(layout.height);
            assert_eq!(
                u64::try_from(image.samples.len()).unwrap_or(u64::MAX),
                length,
                "the samples are the layout's"
            );
            assert!(
                length <= image.reservation.bytes(),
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
        eprintln!("decode_dct_in_pdf: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
