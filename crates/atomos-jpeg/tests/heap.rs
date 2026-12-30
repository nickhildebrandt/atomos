// SPDX-License-Identifier: Apache-2.0

//! The memory a decode takes, held to what it reserved: a large JPEG
//! decoded once to learn the most its budget held at
//! once (`Budget::most_held`), then again with the process's address space
//! limited to what it had before, that peak, and a slack of
//! [`SLACK_BYTES`] for what a decode may allocate unreserved -- its
//! tables and the one segment's body it reads at a time. A buffer allocated
//! beyond its reservation then fails to allocate and ends the test, where
//! a budget's own count, which a reservation alone moves, would never see
//! it (REQ-PDF-17).
//!
//! Each decode holds 32 MiB or more at its peak. A buffer of more than 32
//! MiB, the C library's largest threshold for mapping an allocation of
//! its own, is mapped anew by the second decode and so always seen; a
//! smaller one is seen where the allocator has no memory of its size that
//! the first decode gave back to it rather than to the system.
//!
//! The target runs without libtest's harness, its trials one after the
//! other on the main thread: the address space measured is then the
//! decode's alone, no other test's and no thread's arena.

mod common;

use std::process::ExitCode;

use atomos_jpeg::{Damage, Jpeg, Output, Size};
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};
use atomos_test_harness::{Failed, Threads, Trial};

use common::{fixture, unlimited};

/// What a decode may allocate beyond its reservations: the fixed small
/// amounts REQ-PDF-17 leaves unreserved.
const SLACK_BYTES: u64 = 8 << 20;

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

/// Whether `data` decodes in `output` at `size` on a budget without
/// limits, its damage taken as `damage` says, returning the most it held.
fn decoded(data: &[u8], damage: Damage, output: Output, size: Size) -> Result<u64, Failed> {
    let budget = unlimited();
    Jpeg::read(data, damage, &budget)
        .and_then(|jpeg| jpeg.decode(output, size, &budget))
        .map_err(|refusal| format!("no samples: {}", atomos_error::said(&refusal)))?;
    Ok(budget.most_held())
}

/// Decodes `data` whole, damage refused, twice in `output` at `size`:
/// once to learn its peak, once under an address space of that peak and
/// the slack beyond what the process had.
fn held_to_its_reservations(data: &[u8], output: Output, size: Size) -> Result<(), Failed> {
    held_as_taken(data, Damage::Refused, output, size)
}

/// Decodes `data`, its damage taken as `damage` says, twice in `output`
/// at `size`: once to learn its peak, once under an address space of that
/// peak and the slack beyond what the process had.
fn held_as_taken(data: &[u8], damage: Damage, output: Output, size: Size) -> Result<(), Failed> {
    let peak = decoded(data, damage, output, size)?;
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
    let limited = decoded(data, damage, output, size);
    setrlimit(Limited::AddressSpace, before).map_err(|error| {
        format!(
            "the address space's limit restored: {}",
            atomos_error::said(&error)
        )
    })?;
    limited?;
    if peak < 32 << 20 {
        return Err(format!("a peak of {peak} bytes is too small to tell").into());
    }
    Ok(())
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A progressive JPEG of 2,048 by 2,048 pixels of three components,
/// sampled alike, decoded whole as its components: its output and its
/// coefficients, two bytes a sample, are what it reserved.)
fn a_whole_decode_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        &fixture("flat-2048-progressive.jpg"),
        Output::Components { transformed: true },
        Size::Whole,
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (The same JPEG decoded for a screen at a half: its reduced planes,
/// beside the whole frame's coefficients, and its output are what it
/// reserved.)
fn a_reduced_decode_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        &fixture("flat-2048-progressive.jpg"),
        Output::Screen,
        Size::AtLeast {
            width: 1024,
            height: 1024,
        },
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A progressive JPEG of 4,096 by 4,096 pixels whose chroma is sampled
/// at half of each side, decoded whole as its components: its output and
/// the coefficients of its MCUs of six blocks are what it reserved.)
fn a_subsampled_decode_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        &fixture("flat-4096-progressive-420.jpg"),
        Output::Components { transformed: true },
        Size::Whole,
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (The same JPEG decoded for a screen at a half: planes of the padded
/// frame at that scale for each component, its luma's and its chroma's
/// alike, beside the whole frame's coefficients and the output, are what
/// it reserved.)
fn a_reduced_subsampled_decode_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        &fixture("flat-4096-progressive-420.jpg"),
        Output::Screen,
        Size::AtLeast {
            width: 2048,
            height: 2048,
        },
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (The same JPEG cut inside its scans, as a PDF stream cut short holds
/// it, its damage concealed: decoded incrementally, each scan into a copy
/// of the frame's coefficients, to learn where its data end, and then
/// again to conceal the rest; what the two decodes hold is what they
/// reserved.)
fn a_cut_subsampled_decode_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    let data = fixture("flat-4096-progressive-420.jpg");
    let first_scan = data
        .windows(2)
        .position(|window| window == [0xFF, 0xDA])
        .ok_or("no scan")?;
    let cut = &data[..data.len() * 2 / 3];
    if cut.len() <= first_scan {
        return Err("the cut falls before the first scan".into());
    }
    held_as_taken(
        cut,
        Damage::Concealed,
        Output::Components { transformed: true },
        Size::Whole,
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A progressive JPEG of 65,500 by 64 pixels sampled 4:2:0, decoded
/// whole: most of what it holds is its rows -- the rows of samples each
/// component is decoded and upsampled through, as wide as the frame --
/// and those are what it reserved, beside its output and coefficients.)
fn a_wide_decode_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        &fixture("wide-65500-progressive-420.jpg"),
        Output::Screen,
        Size::Whole,
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A sequential JPEG of 2,048 by 2,048 pixels whose three components
/// come in a scan each: the decoder keeps every coefficient of the frame,
/// four bytes each, until the last scan, and those are what it reserved.)
fn a_decode_of_a_scan_a_component_takes_no_memory_beyond_its_reservations() -> Result<(), Failed> {
    held_to_its_reservations(
        &fixture("flat-2048-scans.jpg"),
        Output::Components { transformed: true },
        Size::Whole,
    )
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A small JPEG carrying 640 `APP2` segments of an ICC profile's chunks,
/// 40 MiB together, decoded whole: the decoder keeps a copy of each
/// chunk, and those are what its header reserved.)
fn a_header_s_segments_take_no_memory_beyond_their_reservation() -> Result<(), Failed> {
    let data = fixture("rgb.jpg");
    let mut carrying = data[..2].to_vec();
    carrying.extend(chunks(640)?);
    carrying.extend_from_slice(&data[2..]);
    held_to_its_reservations(&carrying, Output::Screen, Size::Whole)
}

/// `count` `APP2` segments of an ICC profile's chunks of 65,000 bytes
/// each, numbered past 255 by wrapping, so that the profile is never
/// joined.
fn chunks(count: u32) -> Result<Vec<u8>, Failed> {
    let chunk = vec![0x5A; 65_000];
    let mut segments = Vec::new();
    for index in 0..count {
        segments.extend([0xFF, 0xE2]);
        segments.extend(u16::try_from(14 + chunk.len() + 2)?.to_be_bytes());
        segments.extend(b"ICC_PROFILE\0");
        segments.extend([u8::try_from(index % 255 + 1)?, 255]);
        segments.extend_from_slice(&chunk);
    }
    Ok(segments)
}

/// Verifies: REQ-PDF-17. Technique: fault-injection. Oracle: invariant.
/// (A small progressive JPEG carrying 640 `APP2` segments of an ICC
/// profile's chunks, 40 MiB together, between its first and second scans,
/// decoded whole: the decoder keeps a copy of each
/// chunk it reads between the scans, and those are what its header
/// reserved.)
fn segments_between_scans_take_no_memory_beyond_their_reservation() -> Result<(), Failed> {
    let data = fixture("progressive.jpg");
    let second_scan = data
        .windows(2)
        .enumerate()
        .filter(|(_, window)| *window == [0xFF, 0xDA])
        .nth(1)
        .map(|(at, _)| at)
        .ok_or("no second scan")?;
    let mut carrying = data[..second_scan].to_vec();
    carrying.extend(chunks(640)?);
    carrying.extend_from_slice(&data[second_scan..]);
    held_to_its_reservations(&carrying, Output::Screen, Size::Whole)
}

fn main() -> ExitCode {
    let trials = vec![
        Trial::test(
            "a_whole_decode_takes_no_memory_beyond_its_reservations",
            a_whole_decode_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_reduced_decode_takes_no_memory_beyond_its_reservations",
            a_reduced_decode_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_subsampled_decode_takes_no_memory_beyond_its_reservations",
            a_subsampled_decode_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_reduced_subsampled_decode_takes_no_memory_beyond_its_reservations",
            a_reduced_subsampled_decode_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_cut_subsampled_decode_takes_no_memory_beyond_its_reservations",
            a_cut_subsampled_decode_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_wide_decode_takes_no_memory_beyond_its_reservations",
            a_wide_decode_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_decode_of_a_scan_a_component_takes_no_memory_beyond_its_reservations",
            a_decode_of_a_scan_a_component_takes_no_memory_beyond_its_reservations,
        ),
        Trial::test(
            "a_header_s_segments_take_no_memory_beyond_their_reservation",
            a_header_s_segments_take_no_memory_beyond_their_reservation,
        ),
        Trial::test(
            "segments_between_scans_take_no_memory_beyond_their_reservation",
            segments_between_scans_take_no_memory_beyond_their_reservation,
        ),
    ];
    // The main thread alone: the address space is the decode's.
    atomos_test_harness::main(Threads::Main, |_| trials)
}
