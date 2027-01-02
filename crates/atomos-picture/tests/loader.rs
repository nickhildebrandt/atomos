// SPDX-License-Identifier: GPL-3.0-or-later

//! The client's [`Loader`] end to end, against a stand-in for the decode
//! helper: this test binary, started again by the loader itself under the
//! name [`STAND_IN`], through a link to it -- the loader starts a helper
//! with no arguments, so the stand-in is told by its name alone. The
//! stand-in, unconfined, answers each request with one frame of 36 bytes:
//! the client's side of whole exchanges, the bound on a frame's bytes the
//! program names with each request among them (REQ-PAINT-9). The real
//! helper's exchanges are `atomos-picture-loader`'s `tests/confined.rs`.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_confinement::channel::Serving as _;
use atomos_confinement::helper;
use atomos_picture::client::{Error, Loader};
use atomos_picture::protocol::{Colour, Format, Header, Message, Pixels, Request, Requests};
use atomos_raster::{Alpha, Channels, CodePoints, Layout, Region, Sample};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// The name this binary is started under, by a link to it, to be the
/// stand-in ([`stand_in`]).
const STAND_IN: &str = "stand-in";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    let name = arguments
        .first()
        .and_then(|program| Path::new(program).file_name());
    if name == Some(OsStr::new(STAND_IN)) {
        stand_in();
    }
    atomos_test_harness::main(Threads::Asked, |_| {
        vec![Trial::test(
            "a_frame_past_the_most_the_program_takes_is_refused_and_the_helper_answers_the_next",
            a_frame_past_the_most_the_program_takes_is_refused_and_the_helper_answers_the_next,
        )]
    })
}

/// The header of the stand-in's frame: 4 by 3 RGB pixels of sRGB, a
/// picture of 8 by 6 decoded at a half -- 36 bytes.
fn answered_header() -> Header {
    Header {
        format: Format::Png,
        stored_width: 8,
        stored_height: 6,
        region: Region::whole(8, 6),
        reduction: 2,
        width: 4,
        height: 3,
        layout: Layout::Interleaved(Channels::Rgb),
        sample: Sample::U8,
        alpha: Alpha::None,
        colour: CodePoints::SRGB,
        more_images: false,
        dropped: None,
    }
}

/// The pixels of the stand-in's frame: its 36 bytes, each its own offset.
fn answered_pixels() -> Vec<u8> {
    (0..36).collect()
}

/// The stand-in: each request answered as the decode helper answers one
/// -- [`answered_pixels`] written into the memory the request brought,
/// then the metadata of a picture shown upright and [`answered_header`] --
/// until the program closes the channel.
fn stand_in() -> ! {
    helper::main(
        "the decode helper's stand-in",
        &[],
        |_| {},
        |given, ()| {
            let channel = &given.channel;
            helper::serve::<Requests>(channel, |received| {
                let memory = received.descriptors.into_iter().next().map(File::from);
                let memory = memory.ok_or(io::ErrorKind::InvalidInput)?;
                memory.write_all_at(&answered_pixels(), 0)?;
                channel.answer(&Message::Metadata(Vec::new()).bytes(), &[])?;
                channel.answer(&Message::Frame(answered_header()).bytes(), &[])?;
                Ok(())
            })
        },
    )
}

/// The process a pidfd names, as `/proc/self/fdinfo` says it.
fn process_id(pidfd: BorrowedFd<'_>) -> Result<u32, Failed> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .map_err(|error| format!("the pidfd's information: {}", atomos_error::said(&error)))?;
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse().ok())
        .ok_or_else(|| format!("no process ID in {info:?}").into())
}

/// Verifies: REQ-PAINT-9. Technique: boundary value analysis -- the same
/// frame of 36 bytes asked for with a bound a byte short of it, then with
/// a bound of exactly it, of one helper. Oracle: decision 0247 as amended
/// 2026-12-31 -- a frame past the bound the program names is refused as
/// [`Error::Larger`] with its length and the bound, before its memory is
/// read, and the helper kept: the same process answers the next request,
/// whose frame of exactly the bound is taken whole.
fn a_frame_past_the_most_the_program_takes_is_refused_and_the_helper_answers_the_next()
-> Result<(), Failed> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| format!("a directory: {}", atomos_error::said(&error)))?;
    let stand_in = directory.path().join(STAND_IN);
    let this = std::env::current_exe()
        .map_err(|error| format!("this test's binary: {}", atomos_error::said(&error)))?;
    std::os::unix::fs::symlink(this, &stand_in)
        .map_err(|error| format!("the stand-in's link: {}", atomos_error::said(&error)))?;
    let mut loader = Loader::start_copied(&stand_in, b"a picture")
        .map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(4, 4, Pixels::Finished(Colour::Native))
        .map_err(|error| format!("a box: {error:?}"))?;
    let within = Timeout::Answer.duration();
    match loader.frame(request, within, 35) {
        Err(Error::Larger {
            length: 36,
            most: 35,
        }) => {}
        other => return Err(format!("a frame a byte past the bound: {other:?}").into()),
    }
    let helper = process_id(loader.pidfd().ok_or("no helper kept")?)?;
    let frame = loader
        .frame(request, within, 36)
        .map_err(|error| atomos_error::said(&error))?;
    let taken = frame
        .pixels()
        .map_err(|error| format!("the frame's pixels: {}", atomos_error::said(&error)))?;
    if taken != answered_pixels() {
        return Err(format!("the frame of the most bytes taken: {taken:?}").into());
    }
    let answering = process_id(loader.pidfd().ok_or("no helper kept")?)?;
    if answering != helper {
        return Err(format!(
            "the frame past the bound ended the helper {helper}: {answering} answered"
        )
        .into());
    }
    Ok(())
}
