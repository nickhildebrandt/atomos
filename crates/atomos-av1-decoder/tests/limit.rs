// SPDX-License-Identifier: Apache-2.0

//! A file of a few kilobytes whose one picture is 16,384 by 16,384 --
//! level 6's largest width, and nearly twice its largest height of 8704;
//! a quarter of a gibibyte of luma samples -- through atomos's element:
//! refused by dav1d's bound of AV1's largest level
//! (`picture::FRAME_SIZE_LIMIT`) before the picture's memory is taken,
//! the element's error naming it, and the process's memory never near one
//! such picture. Without the bound dav1d decodes it, and a stream of such
//! pictures took 1.3 GB (measurement 0422). A test target of its own, so
//! that its process's peak is this test's alone.
//!
//! The file, `tests/fixtures/atomos/black-16384x16384.mkv`, is atomos's
//! own: one black frame of `videotestsrc`, encoded by libaom's `av1enc`
//! (realtime, `cpu-used` 9) into Matroska (`ATTRIBUTION.md`).

mod common;

use std::path::PathBuf;

use atomos_testkit::timeout::Timeout;
use gstreamer::prelude::*;

use common::{Ended, atomos, decoded};

/// The most memory the process may have held, in kibibytes: about a
/// quarter of the 384 MiB one 8-bit 4:2:0 picture of 16,384 by 16,384
/// takes, and far more than `GStreamer`, the element and
/// dav1d's threads hold without it.
const PEAK: u64 = 100 * 1024;

/// The process's peak resident memory, in kibibytes, as its status says
/// it (`VmHWM`, proc(5)).
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_else(|error| panic!("/proc/self/status: {}", atomos_error::said(&error)));
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| panic!("no peak in /proc/self/status"))
}

/// Verifies: R22.18. Technique: boundary. Oracle: observation.
#[test]
fn a_picture_past_av1_s_largest_level_is_refused_before_its_memory_is_taken() {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/atomos/black-16384x16384.mkv");
    // dav1d refuses the frame, which is said as a warning of the
    // element's, `max-errors` left as `GStreamer` sets it; at the end of
    // the stream, no picture handed on, the element ends it with its
    // error.
    let decoder = atomos();
    let (frames, ended) = decoded(&file, false, true, &decoder, Timeout::Answer.duration());
    assert_eq!(frames.len(), 0, "a picture handed on");
    let named = format!("{}: ", decoder.name());
    assert!(
        matches!(&ended, Ended::Refused(said) if said.starts_with(&named)),
        "{ended:?}"
    );
    let peak = peak();
    assert!(peak < PEAK, "a peak of {peak} KiB");
}
