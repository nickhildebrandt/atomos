// SPDX-License-Identifier: GPL-3.0-or-later

//! Thumbnails made as Files makes them: the thumbnailer started, confined
//! by its own list, asked and ended by Files's model
//! (`atomos_files_model::thumbnail::make`), end to end -- what it makes of
//! each format and size, what it refuses and that the parent goes on; the
//! client's deadline and its reading of a helper that ends early or
//! answers what does not read, with programs of the test's in the helper's
//! place; and the work itself in the test's process, where an image can be
//! made endless or unreadable.

mod common;

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::system_calls::AllowList;
use atomos_files_model::thumbnail::{
    self, Answer, Error, MAXIMUM_IMAGE_BYTES, Malformed, Refusal, Request, Stop, Thumbnail, make,
};
use atomos_files_thumbnailer::{SYSTEM_CALLS, decode, fitted, orientation, serve, system_calls};
use atomos_metadata::Orientation;
use atomos_picture::protocol::{self, Colour, Request as PictureRequest};
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::process::Signal;
use atomos_testkit::timeout::Timeout;
use tempfile::TempDir;

use common::images::{self, QUARTERS, Tagged};

/// The thumbnailer, as Cargo built it for the tests.
const HELPER: &str = env!("CARGO_BIN_EXE_atomos-files-thumbnailer");

/// A test's directory.
fn directory() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// `bytes` written as a file named `name` in `directory`.
fn written(directory: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.path().join(name);
    std::fs::write(&path, bytes).expect("the image written");
    path
}

/// The thumbnail the thumbnailer makes of `bytes` at `size`.
fn made_of(bytes: &[u8], size: u32) -> Result<Thumbnail, Error> {
    let directory = directory();
    let image = written(&directory, "image", bytes);
    make(
        Path::new(HELPER),
        &image,
        size,
        Timeout::Answer.duration(),
        &Stop::default(),
    )
}

/// The pixel of `thumbnail` at `x`, `y`.
fn pixel(thumbnail: &Thumbnail, x: u32, y: u32) -> [u8; 4] {
    let at = usize::try_from(y * thumbnail.stride + x * 4).expect("an offset");
    thumbnail.pixels[at..at + 4].try_into().expect("four bytes")
}

/// Whether `pixel` is `expected` within `tolerance` in each channel.
fn near(pixel: [u8; 4], expected: [u8; 4], tolerance: u8) -> bool {
    pixel
        .iter()
        .zip(expected)
        .all(|(&channel, expected)| channel.abs_diff(expected) <= tolerance)
}

/// The refusal `made` is, if it is one.
fn refusal(made: &Result<Thumbnail, Error>) -> Option<Refusal> {
    match made {
        Err(Error::Refused { refusal }) => Some(*refusal),
        _ => None,
    }
}

/// What `made` was, for a failure's message: not its pixels.
fn summary(made: &Result<Thumbnail, Error>) -> String {
    match made {
        Ok(thumbnail) => format!(
            "a thumbnail of {} by {}, stride {}, {} bytes",
            thumbnail.width,
            thumbnail.height,
            thumbnail.stride,
            thumbnail.pixels.len()
        ),
        Err(error) => atomos_error::said(error),
    }
}

#[test]
fn a_png_and_a_jpeg_are_made_into_thumbnails_of_every_size_files_asks_for() {
    for (format, bytes, tolerance) in [
        ("PNG", images::png(1600, 1200), 0),
        ("JPEG", images::jpeg(1600, 1200), 24),
    ] {
        for size in [128, 256, 512, 1024] {
            let made = made_of(&bytes, size);
            let Ok(thumbnail) = &made else {
                panic!("the {format} at {size}: {}", summary(&made))
            };
            assert_eq!(
                (thumbnail.width, thumbnail.height, thumbnail.stride),
                (size, size * 3 / 4, size * 4),
                "the {format} at {size}"
            );
            assert_eq!(
                thumbnail.pixels.len(),
                usize::try_from(size * 4 * size * 3 / 4).expect("a length")
            );
            // Each quarter at its middle; a JPEG has no alpha, and is opaque.
            for (quarter, &expected) in QUARTERS.iter().enumerate() {
                let x = size / 4 + size / 2 * u32::from(quarter % 2 == 1);
                let y = size * 3 / 16 + size * 3 / 8 * u32::from(quarter >= 2);
                let expected = if format == "JPEG" {
                    [expected[0], expected[1], expected[2], 255]
                } else {
                    expected
                };
                let found = pixel(thumbnail, x, y);
                assert!(
                    near(found, expected, tolerance),
                    "the {format} at {size}: {found:?} at {x}, {y}, not {expected:?}"
                );
            }
        }
    }
}

/// Verifies: M22.23. Technique: fault injection (descriptors in flight).
/// Oracle: specification (`unix(7)`, `ETOOMANYREFS`: the kernel refuses a
/// descriptor's send while the sending user holds more in flight than the
/// sender's `RLIMIT_NOFILE`, the thumbnailer's eight).
///
/// The test's user holds 64 descriptors in flight on a channel nobody
/// reads -- more than the thumbnailer may hold, as a busy desktop does --
/// and the thumbnail is still made: the thumbnailer answers in bytes and
/// sends no descriptor, so the kernel's bound on descriptors in flight
/// never meets it.
#[test]
fn a_thumbnail_is_made_while_the_user_holds_many_descriptors_in_flight() {
    let directory = directory();
    let image = written(&directory, "image", &images::png(64, 48));
    let held = std::fs::File::open(&image).expect("opened");
    let (unread, sender) = std::os::unix::net::UnixDatagram::pair().expect("a channel");
    let descriptors = vec![held.as_fd(); 64];
    atomos_syscall::net::sendmsg(
        &sender,
        b"held",
        &descriptors,
        atomos_syscall::net::SendFlags::NOSIGNAL,
    )
    .expect("64 descriptors in flight");
    let made = make(
        Path::new(HELPER),
        &image,
        32,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    drop(unread);
    let Ok(thumbnail) = &made else {
        panic!("the thumbnail: {}", summary(&made))
    };
    assert_eq!((thumbnail.width, thumbnail.height), (32, 24));
}

#[test]
fn an_image_no_larger_than_the_size_keeps_its_own_and_a_line_keeps_a_pixel() {
    let made = made_of(&images::png(40, 30), 256);
    let Ok(thumbnail) = &made else {
        panic!("a small PNG: {}", summary(&made))
    };
    assert_eq!((thumbnail.width, thumbnail.height), (40, 30));
    // Waited for without a deadline: as long as it takes.
    let directory = directory();
    let image = written(&directory, "line", &images::png(3000, 2));
    let line = make(
        Path::new(HELPER),
        &image,
        256,
        Duration::MAX,
        &Stop::default(),
    );
    let Ok(line) = &line else {
        panic!("a line: {}", summary(&line))
    };
    assert_eq!((line.width, line.height), (256, 1));
}

#[test]
fn transparency_is_kept_straight_and_never_premultiplied() {
    let colour = [200, 100, 50, 128];
    let made = made_of(&images::uniform_png(8, 8, colour), 256);
    let Ok(thumbnail) = &made else {
        panic!("a translucent PNG: {}", summary(&made))
    };
    assert!(
        thumbnail
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == colour),
        "{:?}",
        &thumbnail.pixels[..8]
    );
}

#[test]
fn a_corrupt_image_or_another_format_is_refused_and_the_parent_goes_on() {
    let png = images::png(64, 48);
    let broken = made_of(&images::broken(&png), 256);
    assert_eq!(
        refusal(&broken),
        Some(Refusal::Corrupt),
        "{}",
        summary(&broken)
    );
    let gif = made_of(b"GIF89a\x01\x00\x01\x00", 256);
    assert_eq!(
        refusal(&gif),
        Some(Refusal::Unsupported),
        "{}",
        summary(&gif)
    );
    let empty = made_of(b"", 256);
    assert_eq!(
        refusal(&empty),
        Some(Refusal::Unsupported),
        "{}",
        summary(&empty)
    );
    // A PNG or a JPEG cut short is refused, never shown in part.
    let cut = made_of(&images::cut(&png, png.len() / 2), 256);
    assert_eq!(refusal(&cut), Some(Refusal::Corrupt), "{}", summary(&cut));
    let jpeg = images::jpeg(64, 48);
    let cut = made_of(&images::cut(&jpeg, jpeg.len() / 2), 256);
    assert_eq!(refusal(&cut), Some(Refusal::Corrupt), "{}", summary(&cut));
    // And the next image is made, by the next helper.
    let made = made_of(&png, 32);
    assert!(made.is_ok(), "{}", summary(&made));
}

#[test]
fn a_huge_declared_size_is_refused_before_its_pixels_are_allocated_and_one_at_the_limit_is_made() {
    // One column beyond the limit, and a JPEG of 3.6 gigapixels: refused
    // where the size is declared. Decoded, the JPEG would be 10.8 GB, beyond
    // the helper's address space, which refuses it with another answer.
    let beyond = made_of(&images::grey_png(16385, 8192), 1024);
    assert_eq!(
        refusal(&beyond),
        Some(Refusal::TooManyPixels),
        "{}",
        summary(&beyond)
    );
    let jpeg = images::declaring(&images::jpeg(64, 48), 60000, 60000);
    let huge = made_of(&jpeg, 1024);
    assert_eq!(
        refusal(&huge),
        Some(Refusal::TooManyPixels),
        "{}",
        summary(&huge)
    );
    // The control: at the limit, 512 MiB decoded, the image is made.
    let at = made_of(&images::grey_png(16384, 8192), 1024);
    let Ok(thumbnail) = &at else {
        panic!("a PNG at the limit: {}", summary(&at))
    };
    assert_eq!((thumbnail.width, thumbnail.height), (1024, 512));
    assert_eq!(pixel(thumbnail, 512, 256), [0, 0, 0, 255]);
}

/// A program of the test's in the helper's place: a shell script of
/// `body`, written by a process of its own (§5d rule 36).
fn script(directory: &TempDir, body: &str) -> PathBuf {
    let path = directory.path().join("helper");
    atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}

/// Whether a child of this process runs `/bin/sleep` for `seconds`.
fn sleeping(seconds: &str) -> bool {
    let tasks = std::fs::read_dir("/proc/self/task").expect("the threads");
    tasks
        .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter_map(|child| std::fs::read(format!("/proc/{child}/cmdline")).ok())
        .any(|line| line == format!("/bin/sleep\0{seconds}\0").as_bytes())
}

#[test]
fn a_helper_that_has_not_answered_by_the_deadline_is_ended() {
    let directory = directory();
    let helper = script(&directory, "exec /bin/sleep 3601");
    let image = written(&directory, "image", &images::png(8, 8));
    let made = make(&helper, &image, 256, Duration::ZERO, &Stop::default());
    assert!(
        matches!(
            made,
            Err(Error::Deadline {
                within: Duration::ZERO
            })
        ),
        "{}",
        summary(&made)
    );
    assert!(!sleeping("3601"), "the helper outlived its deadline");
    assert_eq!(
        made.expect_err("refused").to_string(),
        "the thumbnailer had not answered within 0ns, and was ended"
    );
}

/// A helper running as its asker goes -- a window closed -- is ended at
/// once, before its deadline, and its call waits for it: the call ends with
/// the helper's end by `SIGKILL`, which only its reaping tells, never with
/// the deadline's.
#[test]
fn a_helper_running_as_its_asker_goes_is_ended_and_waited_for() {
    let directory = directory();
    let started = directory.path().join("started");
    atomos_testkit::told::pipe(&started);
    let helper = script(
        &directory,
        &format!(
            "echo started > '{}'\nexec /bin/sleep 3604",
            started.display()
        ),
    );
    let image = written(&directory, "image", &images::png(8, 8));
    let stop = Stop::default();
    let asker = stop.clone();
    // A deadline of its own, an answer's: a stop that ended nothing fails
    // the test as the deadline's end, never as a wait without one.
    let call =
        std::thread::spawn(move || make(&helper, &image, 256, Timeout::Answer.duration(), &asker));
    assert_eq!(
        atomos_testkit::told::told("the helper's start", &started, Timeout::Answer),
        "started\n"
    );
    stop.stop();
    let made = call.join().expect("the call ended");
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Killed(Signal::KILL)
            })
        ),
        "{}",
        summary(&made)
    );
}

#[test]
fn a_helper_that_ends_before_it_answers_is_said_with_how_it_ended() {
    let directory = directory();
    let image = written(&directory, "image", &images::png(8, 8));
    let made = make(
        Path::new("/bin/true"),
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Exited(0)
            })
        ),
        "{}",
        summary(&made)
    );
    // One that ends with half the request unread, which the kernel says as
    // a reset of the channel.
    let helper = script(&directory, "/usr/bin/head -c 4 <&1 >/dev/null");
    let made = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Exited(0)
            })
        ),
        "{}",
        summary(&made)
    );
    // One that reads the request, closes its channel and lives on is
    // ended, and said so.
    let helper = script(
        &directory,
        "/usr/bin/head -c 8 <&1 >/dev/null\nexec 1>&-\nexec /bin/sleep 3602",
    );
    let made = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Killed(Signal::KILL)
            })
        ),
        "{}",
        summary(&made)
    );
    assert!(!sleeping("3602"), "the helper outlived its channel");
}

#[test]
fn an_answer_that_does_not_read_or_is_larger_than_asked_for_is_refused() {
    let directory = directory();
    let image = written(&directory, "image", &images::png(8, 8));
    // A thumbnail of two by one, its eight bytes of pixels.
    let two_by_one = "printf 'ATMT\\000\\002\\000\\000\\000\\001\\000\\000\\000\\010\\000\\000\\000\
                      \\001\\002\\003\\004\\005\\006\\007\\010'\nexec /bin/sleep 3603";
    let helper = script(&directory, two_by_one);
    let made = make(
        &helper,
        &image,
        2,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert_eq!(
        made.as_ref().ok(),
        Some(&Thumbnail {
            width: 2,
            height: 1,
            stride: 8,
            pixels: vec![1, 2, 3, 4, 5, 6, 7, 8],
        }),
        "{}",
        summary(&made)
    );
    let larger = make(
        &helper,
        &image,
        1,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            larger,
            Err(Error::Answer(Malformed::Larger {
                width: 2,
                height: 1,
                size: 1
            }))
        ),
        "{}",
        summary(&larger)
    );
    let helper = script(&directory, "printf 'ATMX'\nexec /bin/sleep 3603");
    let magic = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(magic, Err(Error::Answer(Malformed::Magic))),
        "{}",
        summary(&magic)
    );
    // A refusal and a byte after it.
    let helper = script(&directory, "printf 'ATMT\\006!'\nexec /bin/sleep 3603");
    let trailing = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            trailing,
            Err(Error::Answer(Malformed::Length {
                expected: 5,
                length: 6
            }))
        ),
        "{}",
        summary(&trailing)
    );
    assert!(!sleeping("3603"), "a helper outlived its answer");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn a_helper_whose_parent_closes_its_channel_without_ending_it_ends() {
    let directory = directory();
    let path = written(&directory, "image", &images::png(64, 48));
    let image = std::fs::File::open(&path).expect("opened");
    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let environment: Vec<OsString> = std::env::var_os("LLVM_PROFILE_FILE")
        .map(|file| {
            let mut variable = OsString::from("LLVM_PROFILE_FILE=");
            variable.push(file);
            variable
        })
        .into_iter()
        .collect();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let mut helper = Helper::start(&Program {
        path: Path::new(HELPER),
        arguments: &[],
        descriptors: &[
            (image.as_fd(), 0),
            (theirs.as_fd(), 1),
            (standard_error.as_fd(), 2),
        ],
        environment: &environment,
    })
    .unwrap_or_else(|error| panic!("the thumbnailer: {}", atomos_error::said(&error)));
    drop(theirs);
    drop(standard_error);
    channel
        .write_all(&Request::new(32).expect("a size").bytes())
        .expect("the request");
    let mut answer = Vec::new();
    let mut byte = [0; 1];
    while thumbnail::answer_length(&answer)
        .expect("an answer")
        .is_none_or(|length| length > answer.len())
    {
        channel.read_exact(&mut byte).expect("its answer");
        answer.push(byte[0]);
    }
    assert!(matches!(thumbnail::read(&answer), Ok(Answer::Made(_))));
    drop(channel);
    // It leaves its wait, says why on its standard error -- a pipe of the
    // test's -- and its end is a call off its list.
    let ended = helper
        .wait_within(Timeout::Answer.duration())
        .expect("waited");
    assert_eq!(ended, Some(ChildStatus::Killed(Signal::SYS)));
    let mut line = String::new();
    said.read_to_string(&mut line).expect("its standard error");
    assert_eq!(
        line,
        format!(
            "<3>[helper-work-ended] the thumbnailer's work ended: {}\n",
            std::io::Error::from(std::io::ErrorKind::UnexpectedEof)
        )
    );
}

/// A JPEG's start, then comments of 65,533 bytes for ever: an image that
/// never ends, every byte of which a decoder skips.
struct Endless {
    read: u64,
}

impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        const SEGMENT: u64 = 65_537;
        let mut count = 0;
        for byte in buffer.iter_mut() {
            let at = self.read + count;
            *byte = if at < 2 {
                [0xff, 0xd8][usize::try_from(at).expect("small")]
            } else {
                match (at - 2) % SEGMENT {
                    1 => 0xfe,
                    0 | 2 | 3 => 0xff,
                    _ => b' ',
                }
            };
            count += 1;
        }
        self.read += count;
        Ok(usize::try_from(count).expect("a count"))
    }
}

#[test]
fn an_image_longer_than_the_thumbnailer_reads_is_refused_at_the_bytes_beyond() {
    let mut endless = Endless { read: 0 };
    let answer = atomos_files_thumbnailer::thumbnail(&mut endless, 256);
    assert_eq!(answer, Answer::Refused(Refusal::TooLarge));
    assert!(
        endless.read > MAXIMUM_IMAGE_BYTES && endless.read <= MAXIMUM_IMAGE_BYTES + (64 << 10),
        "{} bytes read",
        endless.read
    );
}

/// An image whose reading fails after `good` bytes.
struct Failing<'a> {
    good: &'a [u8],
}

impl Read for Failing<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.good.is_empty() {
            return Err(std::io::ErrorKind::Other.into());
        }
        self.good.read(buffer)
    }
}

#[test]
fn an_image_read_whole_is_made_into_its_thumbnail_in_the_tests_process() {
    let png = images::png(64, 48);
    let answer = atomos_files_thumbnailer::thumbnail(&mut png.as_slice(), 32);
    let Answer::Made(made) = answer else {
        panic!("refused: {answer:?}")
    };
    assert_eq!((made.width, made.height), (32, 24));
}

#[test]
fn an_image_that_cannot_be_read_is_refused() {
    let png = images::png(64, 48);
    for good in [&png[..0], &png[..100]] {
        let answer = atomos_files_thumbnailer::thumbnail(&mut Failing { good }, 256);
        assert_eq!(
            answer,
            Answer::Refused(Refusal::Unreadable),
            "after {}",
            good.len()
        );
    }
}

#[test]
fn a_request_that_is_none_is_refused_and_the_helper_waits_for_its_end() {
    for request in [
        &b"ATMT\x00\x00\x00\x00"[..],
        b"XXXX\x01\x00\x00\x00",
        b"ATM",
    ] {
        let (mut ours, mut theirs) = UnixStream::pair().expect("a channel");
        let serving = std::thread::spawn(move || serve(&mut std::io::empty(), &mut theirs));
        ours.write_all(request).expect("the request");
        ours.shutdown(std::net::Shutdown::Write).expect("its end");
        let mut answer = Vec::new();
        ours.read_to_end(&mut answer).expect("the answer");
        assert_eq!(
            thumbnail::read(&answer),
            Ok(Answer::Refused(Refusal::Request))
        );
        // Its channel closed, not its end: the work ends, and says why.
        let ended = serving.join().expect("the work ended");
        assert_eq!(ended.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}

#[test]
fn a_helper_waits_past_whatever_its_parent_sends_after_the_answer_until_the_channel_ends() {
    let (mut ours, mut theirs) = UnixStream::pair().expect("a channel");
    let serving = std::thread::spawn(move || serve(&mut std::io::empty(), &mut theirs));
    // A request that is none, and more after it, which the helper reads
    // as it waits and leaves unanswered.
    ours.write_all(b"XXXX\x01\x00\x00\x00more")
        .expect("the request");
    ours.shutdown(std::net::Shutdown::Write).expect("its end");
    let mut answer = Vec::new();
    ours.read_to_end(&mut answer).expect("the answer");
    assert_eq!(
        thumbnail::read(&answer),
        Ok(Answer::Refused(Refusal::Request))
    );
    let ended = serving.join().expect("the work ended");
    assert_eq!(ended.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// A channel that holds `request`, takes every answer, and then fails
/// every read with `ECONNRESET`, as a socket its peer reset does.
struct Reset {
    request: std::io::Cursor<Vec<u8>>,
    answered: Vec<u8>,
}

impl Read for Reset {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.request.read(buffer)? {
            0 => Err(std::io::ErrorKind::ConnectionReset.into()),
            read => Ok(read),
        }
    }
}

impl std::io::Write for Reset {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.answered.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_helper_whose_channel_fails_as_it_waits_ends_its_work_with_the_failure() {
    let mut channel = Reset {
        request: std::io::Cursor::new(b"XXXX\x01\x00\x00\x00".to_vec()),
        answered: Vec::new(),
    };
    let ended = serve(&mut std::io::empty(), &mut channel);
    assert_eq!(ended.kind(), std::io::ErrorKind::ConnectionReset);
    assert_eq!(
        thumbnail::read(&channel.answered),
        Ok(Answer::Refused(Refusal::Request))
    );
}

#[test]
fn a_helper_handed_no_descriptors_has_nothing_to_answer_on_and_returns() {
    let mut given = Err(std::io::ErrorKind::Other.into());
    atomos_files_thumbnailer::work(&mut given);
    assert!(given.is_err());
}

#[test]
fn an_image_is_decoded_at_the_size_asked_for_and_none_of_no_pixels_or_too_many() {
    assert_eq!(fitted(1600, 1200, 256), Some((256, 192)));
    assert_eq!(fitted(1200, 1600, 256), Some((192, 256)));
    assert_eq!(fitted(40, 30, 256), Some((40, 30)));
    assert_eq!(fitted(256, 256, 256), Some((256, 256)));
    assert_eq!(fitted(3000, 2, 256), Some((256, 1)));
    // Rounded to the nearest pixel.
    assert_eq!(fitted(1000, 333, 100), Some((100, 33)));
    assert_eq!(fitted(1000, 335, 100), Some((100, 34)));
    assert_eq!(fitted(16384, 8192, 1024), Some((1024, 512)));
    assert_eq!(fitted(16385, 8192, 1024), None);
    assert_eq!(fitted(u32::MAX, u32::MAX, 1024), None);
    assert_eq!(fitted(0, 10, 256), None);
    assert_eq!(fitted(10, 0, 256), None);
}

#[test]
fn the_list_reads_and_holds_no_call_a_helper_may_never_make() {
    let list = AllowList::read(SYSTEM_CALLS).expect("the list reads");
    assert_eq!(list, system_calls());
    assert!(list.refused().is_none());
    assert_ne!(list.entries(), []);
}

#[test]
fn a_png_and_a_jpeg_decode_to_their_size_and_pixels_in_the_tests_process() {
    let png = decode(&images::png(16, 8), 256).expect("the PNG decoded");
    assert_eq!((png.width, png.height, png.stride), (16, 8, 64));
    let jpeg = decode(&images::jpeg(16, 16), 256).expect("the JPEG decoded");
    assert_eq!((jpeg.width, jpeg.height, jpeg.stride), (16, 16, 64));
    for (quarter, &expected) in QUARTERS.iter().enumerate() {
        let x = 4 + 8 * u32::from(quarter % 2 == 1);
        let y = 2 + 4 * u32::from(quarter >= 2);
        assert_eq!(pixel(&png, x, y), expected, "the PNG's quarter {quarter}");
        let y = 4 + 8 * u32::from(quarter >= 2);
        let opaque = [expected[0], expected[1], expected[2], 255];
        let found = pixel(&jpeg, x, y);
        assert!(
            near(found, opaque, 2),
            "the JPEG's quarter {quarter}: {found:?}"
        );
    }
}

#[test]
fn grey_with_alpha_is_spread_to_the_colours_and_a_box_is_the_mean_weighted_by_alpha() {
    // Two pixels of grey and alpha: 200 opaque, and 0 fully transparent,
    // which lends the mean no colour.
    let image = images::encoded(2, 1, images::GREY_ALPHA, &[200, 255, 0, 0]);
    let own = decode(&image, 256).expect("decoded");
    assert_eq!(own.pixels, [200, 200, 200, 255, 0, 0, 0, 0]);
    let one = decode(&image, 1).expect("decoded");
    assert_eq!(one.pixels, [200, 200, 200, 128]);
    // Every pixel transparent: no colour, no division by nought.
    let clear = images::encoded(2, 1, images::GREY_ALPHA, &[9, 0, 9, 0]);
    assert_eq!(decode(&clear, 1).expect("decoded").pixels, [0, 0, 0, 0]);
    // Grey alone is opaque.
    let grey = decode(&images::grey_png(16, 8), 256).expect("decoded");
    assert!(
        grey.pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| *pixel == [0, 0, 0, 255])
    );
    // RGB without alpha is opaque.
    let rgb = images::encoded(1, 1, images::RGB, &[1, 2, 3]);
    assert_eq!(decode(&rgb, 256).expect("decoded").pixels, [1, 2, 3, 255]);
}

#[test]
fn an_image_above_the_pixel_cap_is_refused_from_its_header_before_decoding() {
    // The header and the start of the data, of one column beyond the
    // limit: the data is cut short, so that a decoder that went on would
    // answer it corrupt.
    let beyond = images::grey_png(16385, 8192);
    let header = &beyond[..64];
    assert_eq!(decode(header, 256), Err(Refusal::TooManyPixels));
    // A JPEG of the largest frame, its data that of 16 by 16: decoded, it
    // would be corrupt.
    let jpeg = images::declaring(&images::jpeg(16, 16), 65535, 65535);
    assert_eq!(decode(&jpeg, 256), Err(Refusal::TooManyPixels));
    // A frame of no lines declares no pixels.
    let none = images::declaring(&images::jpeg(16, 16), 16, 0);
    assert_eq!(decode(&none, 256), Err(Refusal::TooManyPixels));
}

#[test]
fn truncated_or_corrupt_data_is_refused_as_corrupt() {
    let png = images::png(64, 48);
    let jpeg = images::jpeg(64, 48);
    for (what, bytes) in [
        ("a PNG's signature alone", png[..8].to_vec()),
        ("a PNG without its end", images::cut(&png, png.len() - 12)),
        ("a PNG with a broken header", images::broken(&png)),
        ("a JPEG's start alone", jpeg[..3].to_vec()),
        (
            "a JPEG without its last bytes",
            images::cut(&jpeg, jpeg.len() - 8),
        ),
    ] {
        assert_eq!(decode(&bytes, 256), Err(Refusal::Corrupt), "{what}");
    }
    assert_eq!(decode(b"GIF89a", 256), Err(Refusal::Unsupported));
}

/// The quarters' colours of a thumbnail, top left, top right, bottom left,
/// bottom right: the pixel a quarter of each side in from each corner.
fn corners(thumbnail: &Thumbnail) -> [[u8; 4]; 4] {
    let (width, height) = (thumbnail.width, thumbnail.height);
    let (left, right) = (width / 4, width - 1 - width / 4);
    let (top, bottom) = (height / 4, height - 1 - height / 4);
    [
        pixel(thumbnail, left, top),
        pixel(thumbnail, right, top),
        pixel(thumbnail, left, bottom),
        pixel(thumbnail, right, bottom),
    ]
}

/// The quarters' colours at the corners -- top left, top right, bottom
/// left, bottom right -- of a picture whose stored quarters are red, green,
/// blue and white, as EXIF's orientation `turned` shows it (CIPA
/// DC-008-2023, tag 0x0112); upright for any value but 1 to 8. A JPEG's are
/// `opaque`, a PNG's keep their alpha.
fn shown_corners(turned: u16, opaque: bool) -> [[u8; 4]; 4] {
    let [red, green, blue, white] =
        QUARTERS.map(|[r, g, b, a]| [r, g, b, if opaque { 255 } else { a }]);
    match turned {
        2 => [green, red, white, blue],
        3 => [white, blue, green, red],
        4 => [blue, white, red, green],
        5 => [red, blue, green, white],
        6 => [blue, red, white, green],
        7 => [white, green, blue, red],
        8 => [green, white, red, blue],
        _ => [red, green, blue, white],
    }
}

/// `made`, a thumbnail of a 32-by-16 picture fitted into 16, opaque or not,
/// is the picture as `turned` shows it: its sides traded where the
/// orientation transposes, its corners where it puts them.
fn assert_shown(made: &Thumbnail, turned: u16, opaque: bool, what: &str) {
    let sides = if (5..=8).contains(&turned) {
        (8, 16)
    } else {
        (16, 8)
    };
    assert_eq!((made.width, made.height), sides, "{what}");
    assert_eq!(made.stride, made.width * 4);
    for (found, wanted) in corners(made).into_iter().zip(shown_corners(turned, opaque)) {
        assert!(near(found, wanted, 2), "{what}: {found:?}, not {wanted:?}");
    }
}

#[test]
fn a_jpeg_is_turned_as_its_exif_orientation_says_in_either_byte_order() {
    let jpeg = images::jpeg(32, 16);
    for turned in 1..=8 {
        for little in [true, false] {
            let image = images::with_exif(&jpeg, &images::exif(little, turned));
            let made = decode(&image, 16).expect("decoded");
            assert_shown(&made, turned, true, &format!("orientation {turned}"));
        }
    }
}

/// The orientation decision 0233 names for a photo whose first directory
/// holds `entries` and which has no XMP (`Record::orientation`): the first
/// that is one SHORT of 1 to 8, upright where none is -- the
/// specification, written apart from the reader it judges.
fn named(entries: &[Tagged]) -> u16 {
    entries
        .iter()
        .find(|entry| entry.kind == 3 && entry.count == 1 && (1..=8).contains(&entry.value))
        .map_or(1, |entry| entry.value)
}

/// The orientation the Image Viewer is to show `image` in (M22.27): the
/// decode helper's answer (decision 0247), its metadata block read as
/// `atomos_picture::client` reads it (`protocol::orientation`).
fn viewer_orientation(image: &[u8]) -> u16 {
    let answer = atomos_picture_loader::answer(image, PictureRequest::whole(Colour::Native))
        .expect("the decode helper's answer");
    protocol::orientation(&answer.metadata())
        .expect("the block reads as the client reads it")
        .exif()
}

#[test]
fn a_thumbnail_turns_a_photo_as_the_image_viewer_shows_it() {
    // Combinatorial: one or two orientation tags in the first directory,
    // each a SHORT or a LONG, of one value or two, invalid below, valid
    // upright-sided, valid transposing, invalid above -- in either byte
    // order, in a JPEG's APP1 and a PNG's eXIf. The oracle is the
    // engine's rule (`named`); the thumbnail and the viewer both hold to
    // it, so neither shows a photo turned otherwise than the other.
    let tags: Vec<Tagged> = [3_u16, 4]
        .into_iter()
        .flat_map(|kind| {
            [1_u32, 2].into_iter().flat_map(move |count| {
                [0_u16, 2, 6, 9]
                    .into_iter()
                    .map(move |value| Tagged { kind, count, value })
            })
        })
        .collect();
    let mut cases: Vec<Vec<Tagged>> = tags.iter().map(|&tag| vec![tag]).collect();
    for &first in &tags {
        for &second in &tags {
            cases.push(vec![first, second]);
        }
    }
    let (jpeg, png) = (images::jpeg(32, 16), images::png(32, 16));
    for entries in &cases {
        let turned = named(entries);
        for little in [true, false] {
            let exif = images::exif_entries(little, entries);
            for (image, opaque) in [
                (images::with_exif(&jpeg, &exif), true),
                (images::with_exif_chunk(&png, &exif), false),
            ] {
                let what = format!("{entries:?}, little-endian {little}");
                assert_eq!(viewer_orientation(&image), turned, "the viewer: {what}");
                assert_shown(
                    &decode(&image, 16).expect("decoded"),
                    turned,
                    opaque,
                    &format!("the thumbnail: {what}"),
                );
            }
        }
    }
}

#[test]
fn a_palette_of_broken_or_too_many_entries_is_refused_as_corrupt() {
    // Boundary values of PNG's palette (W3C PNG third edition, 11.2.3): a
    // length a multiple of three of 1 to 256 entries is a palette, and its
    // picture is made; 11 bytes, 4 bytes and 257 entries are none, and are
    // refused, never a panic -- the first two by the helper's guard, on
    // which png 0.18.1 panics (the decode helper's fuzzing found it), the
    // third by png's own bound on the chunk's length.
    for entries in [1, 256] {
        let made = decode(&images::indexed(&vec![200; entries * 3]), 16).expect("a palette");
        assert_eq!((made.width, made.height), (4, 4));
        assert_eq!(made.pixels, [200, 200, 200, 255].repeat(16));
    }
    for palette in [vec![255_u8; 11], vec![255_u8; 4], vec![255_u8; 257 * 3]] {
        assert_eq!(
            decode(&images::indexed(&palette), 16),
            Err(Refusal::Corrupt),
            "a palette of {} bytes",
            palette.len()
        );
    }
}

#[test]
fn a_png_is_turned_as_its_exif_chunk_says() {
    let png = images::with_exif_chunk(&images::png(32, 16), &images::exif(true, 6));
    let made = decode(&png, 256).expect("decoded");
    assert_eq!((made.width, made.height), (16, 32));
    let [red, _, blue, white] = QUARTERS;
    assert_eq!(corners(&made)[..3], [blue, red, white]);
}

/// Technique: partition -- an orientation in XMP alone, each of EXIF's
/// eight values, in a JPEG's APP1 and a PNG's `iTXt`; and XMP's beside
/// EXIF's. Oracle: MWG 2.0's order, EXIF's form read before XMP's
/// (`Record::orientation`), and EXIF's eight turns of the quarters.
#[test]
fn a_photo_is_turned_as_its_xmp_orientation_says_where_exif_names_none() {
    let (jpeg, png) = (images::jpeg(32, 16), images::png(32, 16));
    for turned in 1..=8 {
        let packet = images::xmp(turned);
        for (image, opaque) in [
            (images::with_xmp(&jpeg, &packet), true),
            (images::with_xmp_chunk(&png, &packet), false),
        ] {
            let what = format!("XMP's {turned}, opaque {opaque}");
            assert_eq!(orientation(&image).exif(), turned, "{what}");
            assert_eq!(viewer_orientation(&image), turned, "the viewer: {what}");
            assert_shown(&decode(&image, 16).expect("decoded"), turned, opaque, &what);
        }
    }
    // EXIF's form is read first: XMP's turn beside an upright EXIF is not.
    let both = images::with_xmp(
        &images::with_exif(&jpeg, &images::exif(true, 1)),
        &images::xmp(6),
    );
    assert_eq!(orientation(&both), Orientation::UPRIGHT);
    assert_eq!(viewer_orientation(&both), 1);
}

#[test]
fn a_photo_whose_exif_does_not_read_is_shown_as_stored() {
    // A wrong byte-order mark, a wrong magic, the first directory beyond
    // the data: metadata that does not read names no orientation, for the
    // thumbnail as for the viewer.
    let good = images::exif(true, 6);
    let mut mark = good.clone();
    mark[..2].copy_from_slice(b"IX");
    let mut magic = good.clone();
    magic[2] = 43;
    let mut offset = good.clone();
    offset[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    for broken in [mark, magic, offset, good[..6].to_vec()] {
        let jpeg = images::with_exif(&images::jpeg(32, 16), &broken);
        assert_eq!(orientation(&jpeg), Orientation::UPRIGHT);
        assert_eq!(viewer_orientation(&jpeg), 1);
        assert_shown(&decode(&jpeg, 16).expect("decoded"), 1, true, "broken EXIF");
    }
    // A photo without metadata at all.
    assert_eq!(orientation(&images::jpeg(32, 16)), Orientation::UPRIGHT);
}
