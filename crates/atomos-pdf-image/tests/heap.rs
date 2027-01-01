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
//! Hostile streams are held to their budget in the same way, decoded once
//! in an address space of what the process holds, the document's budget
//! and the slack: a JBIG2 dictionary of 2^20 symbols of no pixels, whose
//! symbols held their pointers' 8 bytes each for some 100 bytes live
//! (attack-r30, pdf.md F7), and JPEG 2000 codestreams of tall, narrow
//! precincts, whose tag trees were built down to their empty quarters
//! unpaid (pdf.md D5; archreview-r159's Q2-8, archreview-r184's Q2-2):
//! each ends -- in an image or the budget's refusal -- within
//! [`Timeout::Answer`] of its thread's own time, and its peak within the
//! budget and the slack.
//!
//! The target runs without libtest's harness, its trials one after the
//! other on the main thread: the address space measured is then the
//! decode's alone, no other test's and no thread's arena.

mod common;

use std::process::ExitCode;

use atomos_budget::Limits;
use atomos_pdf_image::ImageAttributes;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_syscall_process::limit::{Resource as Limited, Rlimit, getrlimit, setrlimit};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::own_time::own_time;
use atomos_testkit::timeout::Timeout;

use common::{context, context_with, decode_inline, fixture, picture, segment};

/// What a decode may allocate beyond its reservations: the fixed small
/// amounts REQ-PDF-17 leaves unreserved.
const SLACK_BYTES: u64 = 8 << 20;

/// The side of the pictures, in pixels: 2,048 for the JPEG 2000
/// picture's three components, 16,384 for the bilevel ones. (A JPEG's
/// decode is held to its reservations by the one JPEG decoder's own
/// `heap` target.)
const SIDE: u32 = 2048;

/// The side of the bilevel pictures: 32 MiB packed.
const BILEVEL_SIDE: u32 = 16_384;

/// The document's budget a hostile stream is decoded on: the bytes of the
/// codecs' fuzz targets, and work enough that the bytes, or the stream's
/// end, stop the decode first.
const HOSTILE: Limits = Limits {
    bytes: 16 << 20,
    work: 1 << 24,
};

/// The document's budget the tallest of the hostile codestreams is decoded on:
/// bytes enough that its precincts and trees, some 143 MiB, are held, so that
/// its work alone bounds it -- at the fuzz targets' 16 MiB its bytes stopped it
/// after some 4 s of unpaid trees (archreview-r184 Q2-2). AFL's two hangs are
/// decoded on it too, where their data, not their bytes, end them.
const TALL: Limits = Limits {
    bytes: 256 << 20,
    work: 1 << 24,
};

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

/// What `decode` returns, run with the process's address space limited
/// to what it holds now and `bytes` beyond it, the limit put back after.
fn in_address_space<T>(bytes: u64, decode: impl FnOnce() -> T) -> Result<T, Failed> {
    let before = getrlimit(Limited::AddressSpace)
        .map_err(|error| format!("the address space's limit: {}", atomos_error::said(&error)))?;
    let limit = address_space()?.saturating_add(bytes);
    setrlimit(
        Limited::AddressSpace,
        Rlimit {
            current: Some(limit),
            maximum: before.maximum,
        },
    )
    .map_err(|error| format!("the address space limited: {}", atomos_error::said(&error)))?;
    let value = decode();
    setrlimit(Limited::AddressSpace, before).map_err(|error| {
        format!(
            "the address space's limit restored: {}",
            atomos_error::said(&error)
        )
    })?;
    Ok(value)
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
    let limited = context();
    let (decoded_whole, codes) = in_address_space(peak.saturating_add(SLACK_BYTES), || {
        let (decoded, codes) = decode_inline(&limited, entries, data, *attributes, None);
        (codes.is_empty() && decoded.into_image().is_ok(), codes)
    })?;
    if !decoded_whole {
        return Err(format!("{entries}: no image the second time ({codes:?})").into());
    }
    if peak < 32 << 20 {
        return Err(format!("{entries}: a peak of {peak} bytes is too small to tell").into());
    }
    Ok(())
}

/// Decodes the hostile inline image of `entries` and the fixture `name`
/// for `attributes` once, on a document's budget of `limits`, in an
/// address space of what the process holds, that budget's bytes and
/// [`SLACK_BYTES`]: whether it gave an image, and the codes it recorded,
/// once it ended within [`Timeout::Answer`] of the thread's own time.
fn held_to_its_budget(
    entries: &str,
    name: &str,
    attributes: &ImageAttributes,
    limits: Limits,
) -> Result<(bool, Vec<Code>), Failed> {
    let data = fixture(name);
    let limited = context_with(limits);
    let ((image, codes), took) =
        in_address_space(limits.bytes.saturating_add(SLACK_BYTES), || {
            own_time(|| {
                let (decoded, codes) = decode_inline(&limited, entries, &data, *attributes, None);
                (decoded.into_image().is_ok(), codes)
            })
        })?;
    if took >= Timeout::Answer.duration() {
        return Err(format!("{name}: {took:?} of the thread's own time").into());
    }
    Ok((image, codes))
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

/// Verifies: REQ-PDF-17, REQ-PDF-18. Technique: fault-injection
/// (attack-r30's symbol dictionary of 2^20 symbols of no pixels, pdf.md
/// F7, on a page of 1 by 1 pixel: 131,141 bytes). Oracle: invariant
/// (each symbol holds its allocation, some 80 bytes, where it held its
/// pointer's 8: the budget's 16 MiB refuse the dictionary before the
/// process holds more than those and the slack -- it held some 100 MiB
/// before).
/// Escape: ESC-112.
fn a_dictionary_of_symbols_of_no_pixels_is_held_to_its_budget() -> Result<(), Failed> {
    let outcome = held_to_its_budget(
        "/F /JBIG2Decode",
        "heap/symbols-of-no-width.page",
        &picture(1, 1, 1, 1),
        HOSTILE,
    )?;
    if outcome != (false, vec![Code::BudgetExhausted]) {
        return Err(format!("symbols of no pixels: {outcome:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PDF-18. Technique: fault-injection (attack-r30's tall, narrow
/// codestream, pdf.md D5, as archreview-r184's probes j2k-tall-4 and
/// j2k-tall-64 wrote it: one sample wide and 65,552 or 1,048,832 high in one
/// tile, of code-blocks of 4 by 4 and no decomposition level, so that each
/// precinct is 1 by 8,192 code-blocks and its tag trees 13 levels deep: 145
/// bytes each). Oracle: invariant (the trees' nodes with leaves alone are made,
/// each paid for, and the fuel is the work the image asks for: each decodes
/// whole within the half minute of its own time and its peak within the budget
/// and the slack -- 19 and 282 ms of the test build's own time on the build
/// VMs, where the code before spent 311 s on the taller, the fuel granting 128
/// units a row).
/// Escape: ESC-112.
fn codestreams_of_tall_narrow_precincts_are_held_to_their_budget() -> Result<(), Failed> {
    let mut outcomes = Vec::new();
    for (name, height, limits) in [
        ("heap/tall-1-by-65552.j2k", 65_552, HOSTILE),
        ("heap/tall-1-by-1048832.j2k", 1_048_832, TALL),
    ] {
        outcomes.push(held_to_its_budget(
            "/F /JPXDecode",
            name,
            &ImageAttributes {
                width: 1,
                height,
                ..ImageAttributes::default()
            },
            limits,
        )?);
    }
    if outcomes != [(true, vec![]), (true, vec![])] {
        return Err(format!("{outcomes:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PDF-18. Technique: fault-injection (archreview-r159's two
/// AFL hangs of `decode_jpeg2000_raw`, Q2-8: 307 bytes each, of 32 by 8,984
/// and 32 by 16,408 samples of three components, one decomposition level
/// and code-blocks of 4 by 4, which spent 1.2 to 1.3 s of a core in the
/// shipped profile for 330 to 542 units, 75 % of it building tag trees).
/// Oracle: invariant (each ends within the half minute of its own time and
/// its peak within the budget and the slack: at the fuzz target's 16 MiB
/// refused for its bytes as before, in 12 to 16 ms of the test build's own
/// time on the build VMs where the code before spent 5.8 to 7.0 s, under
/// the half minute; on [`TALL`] decoded as far as their data go, in 105 and
/// 204 ms where the code before spent 7.8 and 31.3 s, the taller past it).
/// Their stated time is the fuzz gate's, not this trial's: as seeds of
/// `decode_jpeg2000_raw` each is held to 250 ms of the processor in the
/// fuzz gate's build, of optimisation level 1, which the code before
/// breaks: it spent some five times that, 1.2 to 1.3 s, in the shipped
/// profile, which is the faster of the two; a bound below the half minute
/// here would be a literal duration, which a test may not hold as a bound
/// (C-TEST-35).
/// Escape: ESC-112.
fn two_tall_codestreams_afl_found_are_held_to_their_budget() -> Result<(), Failed> {
    let mut outcomes = Vec::new();
    for limits in [HOSTILE, TALL] {
        for (name, height) in [
            ("heap/tall-32-by-8984.j2k", 8_984),
            ("heap/tall-32-by-16408.j2k", 16_408),
        ] {
            outcomes.push(held_to_its_budget(
                "/F /JPXDecode",
                name,
                &ImageAttributes {
                    width: 32,
                    height,
                    ..ImageAttributes::default()
                },
                limits,
            )?);
        }
    }
    let refused = (false, vec![Code::BudgetExhausted]);
    let incomplete = (true, vec![Code::ImageIncomplete]);
    if outcomes != [refused.clone(), refused, incomplete.clone(), incomplete] {
        return Err(format!("{outcomes:?}").into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let trials = vec![
        Trial::test(
            "a_dictionary_of_symbols_of_no_pixels_is_held_to_its_budget",
            a_dictionary_of_symbols_of_no_pixels_is_held_to_its_budget,
        ),
        Trial::test(
            "codestreams_of_tall_narrow_precincts_are_held_to_their_budget",
            codestreams_of_tall_narrow_precincts_are_held_to_their_budget,
        ),
        Trial::test(
            "two_tall_codestreams_afl_found_are_held_to_their_budget",
            two_tall_codestreams_afl_found_are_held_to_their_budget,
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
    // The main thread alone: the address space is the decode's.
    atomos_test_harness::main(Threads::Main, |_| trials)
}
