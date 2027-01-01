// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18.
//!
//! An image stream of a PDF decoded through the syntax by atomos-pdf-image's
//! codec, as the interpreter decodes an image: the first byte chooses the
//! filter -- `DCTDecode`, `JPXDecode`, `CCITTFaxDecode` or `JBIG2Decode`
//! (its page alone, no `/JBIG2Globals`, which only an indirect stream
//! carries) -- by its two low bits, and the components the image's colour
//! space states by the rest; the second the filter's parameters -- for a
//! JPEG `/ColorTransform` (none, 0 or 1), for a fax `/K` (negative, 0 or
//! positive), `/EndOfLine`, `/EncodedByteAlign`, `/EndOfBlock` and
//! `/BlackIs1`, and for every filter whether the image is drawn small --;
//! the next
//! four bytes the image dictionary's `/Width` and `/Height`, which a fax
//! states as its `/Columns` and `/Rows` too; the rest is the stream's
//! data. The decode ends in an image or none, never in a panic or a loop;
//! the image's samples are its layout's and held by its reservation;
//! nothing is allocated beyond the document's budget of 8 MiB but 64 MiB
//! of slack, the process's address space limited so; and every byte drawn
//! from the budget comes back once everything is dropped.
//!
//! Its seeds are the PDF engine's JPEG seeds, a JPEG 2000 codestream, a
//! Group 4 and a Group 3 fax picture, a JBIG2 page of symbols and one of a
//! dictionary of 2^20 symbols of no pixels, each held to the budget at its
//! allocation (attack-r30, pdf.md F7). The input is a PDF from anywhere:
//! every image it holds (decision 0254, M22.188).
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

/// The stream's entries the two choosing bytes make: its filter and the
/// filter's parameters.
fn entries(filter: u8, choice: u8, width: u32, height: u32) -> String {
    let bit = |mask: u8| if choice & mask == 0 { "false" } else { "true" };
    match filter % 4 {
        0 => {
            let transform = [
                "",
                "/DP << /ColorTransform 0 >>",
                "/DP << /ColorTransform 1 >>",
            ][usize::from(choice & 0x03) % 3];
            format!("/F /DCT {transform} ID ")
        }
        1 => "/F /JPXDecode ID ".to_owned(),
        2 => format!(
            "/F /CCF /DP << /K {} /EndOfLine {} /EncodedByteAlign {} /EndOfBlock {} \
             /BlackIs1 {} /Columns {width} /Rows {height} >> ID ",
            [-1, 0, 1][usize::from(choice & 0x03) % 3],
            bit(0x04),
            bit(0x08),
            bit(0x10),
            bit(0x20),
        ),
        _ => "/F /JBIG2Decode ID ".to_owned(),
    }
}

/// One run: the bytes as the filter, its parameters, the image's
/// attributes and the stream's data.
fn exercise(data: &[u8]) {
    let Some((&[filter, choice, size @ ..], stream)) = data.split_first_chunk::<6>() else {
        return;
    };
    let [width_high, width_low, height_high, height_low] = size;
    let width = u32::from(u16::from_be_bytes([width_high, width_low]));
    let height = u32::from(u16::from_be_bytes([height_high, height_low]));
    let entries = entries(filter, choice, width, height);
    let bilevel = matches!(filter % 4, 2 | 3);
    let attributes = ImageAttributes {
        width,
        height,
        bits_per_component: Some(if bilevel { 1 } else { 8 }),
        components: [None, Some(1), Some(2), Some(3), Some(4)][usize::from(filter >> 2) % 5],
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
        let outcome = Stream::new(stream, dictionary).decode(&context, Some(&decoder));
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
        eprintln!("decode_image_in_pdf: the address space could not be limited");
        std::process::exit(3);
    }
}

/// Each input on the harness's one fixed stack (C-FUZZ-1), in the address
/// space limited once before the first.
fn main() {
    atomos_fuzz::run_with(limit_address_space, |&(), data| exercise(data));
}
