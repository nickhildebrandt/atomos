// SPDX-License-Identifier: Apache-2.0

//! The memory a decode takes, held to what it reserved: each codec decodes
//! a large picture once to learn the most its budget held at once
//! (`Budget::most_held`), then again with the process's address space
//! limited to what it had before, that peak, and a slack of
//! [`SLACK_BYTES`] for what a decode may allocate unreserved -- its tables,
//! a row of blocks, the parse of its dictionary. A plane, a bitmap or a
//! working set allocated beyond its reservation then fails to allocate and
//! ends the test, where a budget's own count, which a reservation alone
//! moves, would never see it (REQ-PDF-17).
//!
//! Each picture holds 32 MiB or more at its peak. A buffer of more than
//! 32 MiB, the C library's largest threshold for mapping an allocation of
//! its own, is mapped anew by the second decode and so always seen; a
//! smaller one is seen where the allocator has no memory of its size that
//! the first decode gave back to it rather than to the system.
//!
//! The target runs without libtest's harness, its trials one after the
//! other on the main thread: the address space measured is then the
//! decode's alone, no other test's and no thread's arena.

mod common;

use atomos_pdf_image::ImageAttributes;
use atomos_syscall::process::{Resource as Limited, Rlimit, getrlimit, setrlimit};
use libtest_mimic::{Arguments, Failed, Trial};

use common::{context, decode_inline, fixture};

/// What a decode may allocate beyond its reservations: the fixed small
/// amounts REQ-PDF-17 leaves unreserved.
const SLACK_BYTES: u64 = 8 << 20;

/// The side of the pictures, in pixels: 2,048 for the JPEG and the JPEG
/// 2000 pictures' three components, 16,384 for the bilevel ones.
const SIDE: u32 = 2048;

/// The side of the bilevel pictures: 32 MiB packed.
const BILEVEL_SIDE: u32 = 16_384;

/// The process's address space now, in bytes: `VmSize` of
/// `/proc/self/status`.
fn address_space() -> Result<u64, Failed> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("the process's status: {}", atomos_error::said(&error)))?;
    let kilobytes = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or("no VmSize in the process's status")?;
    Ok(kilobytes * 1024)
}

/// Decodes the inline image of `entries` and `data` for `attributes`
/// twice: once to learn its peak, once under an address space of that
/// peak and the slack beyond what the process had.
fn held_to_its_reservations(
    entries: &str,
    data: &[u8],
    attributes: &ImageAttributes,
) -> Result<(), Failed> {
    let measured = context();
    let (decoded, codes) = decode_inline(&measured, entries, data, *attributes, None);
    if !codes.is_empty() || decoded.into_image().is_err() {
        return Err(format!("{entries}: no image ({codes:?})").into());
    }
    let peak = measured.budget().most_held();

    let before = getrlimit(Limited::AddressSpace)
        .map_err(|error| format!("the address space's limit: {}", atomos_error::said(&error)))?;
    let limit = address_space()?
        .saturating_add(peak)
        .saturating_add(SLACK_BYTES);
    setrlimit(
        Limited::AddressSpace,
        Rlimit {
            current: Some(limit),
            maximum: before.maximum,
        },
    )
    .map_err(|error| format!("the address space limited: {}", atomos_error::said(&error)))?;
    let limited = context();
    let (decoded, codes) = decode_inline(&limited, entries, data, *attributes, None);
    let decoded_whole = codes.is_empty() && decoded.into_image().is_ok();
    setrlimit(Limited::AddressSpace, before).map_err(|error| {
        format!(
            "the address space's limit restored: {}",
            atomos_error::said(&error)
        )
    })?;
    if !decoded_whole {
        return Err(format!("{entries}: no image the second time ({codes:?})").into());
    }
    if peak < 32 << 20 {
        return Err(format!("{entries}: a peak of {peak} bytes is too small to tell").into());
    }
    Ok(())
}

/// An image dictionary of `width` by `height`, `components` of
/// `bits` bits each.
fn picture(width: u32, height: u32, components: u8, bits: u8) -> ImageAttributes {
    ImageAttributes {
        width,
        height,
        bits_per_component: Some(bits),
        components: Some(components),
        ..ImageAttributes::default()
    }
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A progressive JPEG of 2,048 by 2,048 pixels of three components,
/// sampled alike: its output and its coefficients, two bytes a sample,
/// are what it reserved.)
fn a_jpeg_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        "/F /DCT",
        &fixture("heap/flat-2048-progressive.jpg"),
        &picture(SIDE, SIDE, 3, 8),
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A JPEG 2000 codestream of 2,048 by 2,048 pixels of three components:
/// its planes and its output are what it reserved.)
fn a_jpeg_2000_image_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        "/F /JPXDecode",
        &fixture("heap/flat-2048.j2k"),
        &ImageAttributes {
            width: SIDE,
            height: SIDE,
            ..ImageAttributes::default()
        },
    )
}

/// The segment of `number` and type `kind` on page 1 holding `data`,
/// referring to none (ITU-T T.88 7.2).
fn segment(number: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, number, kind, 0, 1];
    bytes.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// Verifies: REQ-PDF-17, REQ-PDF-24. Technique: fault-injection. Oracle:
/// invariant. (A JBIG2 page of 16,384 by 16,384 pixels and no region: the
/// page's bitmap and its packed rows are what it reserved.)
fn a_jbig2_page_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    let mut information = Vec::new();
    information.extend_from_slice(&BILEVEL_SIDE.to_be_bytes());
    information.extend_from_slice(&BILEVEL_SIDE.to_be_bytes());
    information.extend_from_slice(&[0; 11]);
    // The page's information (type 48), then its end (type 49).
    let mut data = segment(0, 48, &information);
    data.extend(segment(1, 49, &[]));
    held_to_its_reservations(
        "/F /JBIG2Decode",
        &data,
        &picture(BILEVEL_SIDE, BILEVEL_SIDE, 1, 1),
    )
}

/// Verifies: REQ-PDF-17, REQ-PDF-24. Technique: fault-injection. Oracle:
/// invariant. (A Group 4 fax picture of 16,384 by 16,384 white pixels,
/// each row the one bit of a vertical code of nought (ITU-T T.6 2.2.4):
/// its packed rows are what it reserved.)
fn a_fax_picture_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    let rows = usize::try_from(BILEVEL_SIDE).unwrap_or(usize::MAX);
    held_to_its_reservations(
        &format!("/F /CCF /DP << /K -1 /Columns {BILEVEL_SIDE} /Rows {BILEVEL_SIDE} >>"),
        &vec![0xFF; rows / 8],
        &picture(BILEVEL_SIDE, BILEVEL_SIDE, 1, 1),
    )
}

fn main() {
    let mut arguments = Arguments::from_args();
    // The main thread alone: the address space is the decode's.
    arguments.test_threads = Some(1);
    let trials = vec![
        Trial::test(
            "a_jpeg_takes_no_memory_beyond_its_reservations",
            a_jpeg_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_jpeg_2000_image_takes_no_memory_beyond_its_reservations",
            a_jpeg_2000_image_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_jbig2_page_takes_no_memory_beyond_its_reservations",
            a_jbig2_page_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_fax_picture_takes_no_memory_beyond_its_reservations",
            a_fax_picture_takes_no_memory_beyond_its_reservations,
        ),
    ];
    libtest_mimic::run(&arguments, trials).exit();
}
