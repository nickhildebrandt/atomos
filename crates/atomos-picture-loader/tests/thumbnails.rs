// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's thumbnails made by the decode helper end to end: Files's own
//! call (`atomos_files_model::thumbnail::make`) against the helper's
//! program as Cargo built it -- a consumer's call held by the program's own
//! tests (§5d rule 4). A thumbnail is the helper's frame of the picture,
//! turned as its metadata says the picture is shown; a picture the helper
//! refuses is said with the kind of its refusal, and the caller goes on.

mod common;

use std::io::Read as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use atomos_colour::{Embedded, MOST_PROFILE_BYTES};
use atomos_files_model::thumbnail::{self, Error, Stop, make};
use atomos_picture::client::{self, Loader};
use atomos_picture::protocol::{Dropped, Header, Refusal, Sides};
use atomos_picture_loader::decode::Wanted;
use atomos_raster::{Channels, CodePoints, Colour as RasterColour, Sample};
use atomos_syscall_process::process::{Pid, ProcessorTime, Reaped, wait4};
use atomos_testkit::timeout::Timeout;

use common::directories::directory;
use common::images;

/// The helper, as Cargo built it for the tests.
const HELPER: &str = env!("CARGO_BIN_EXE_atomos-picture-loader");

/// `bytes` saved into `directory` as `name`: a picture Files is shown.
fn saved(directory: &tempfile::TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.path().join(name);
    std::fs::write(&path, bytes).expect("written");
    path
}

/// The thumbnail of the picture at `path` in a square of `size`, as Files
/// asks for it, within a helper's answer's time, its asker staying.
fn thumbnail_of(path: &Path, size: u32) -> Result<thumbnail::Thumbnail, Error> {
    make(
        Path::new(HELPER),
        path,
        size,
        Timeout::Answer.duration(),
        &Stop::default(),
    )
}

/// The colours of the four quarters of the test's picture: top left, top
/// right, bottom left, bottom right.
const QUARTERS: [[u8; 3]; 4] = [[230, 30, 30], [30, 200, 30], [30, 30, 220], [240, 240, 240]];

/// A PNG of 128 by 64, each quarter of one colour of [`QUARTERS`], its
/// EXIF naming the orientation `exif`.
fn quartered(exif: u16) -> Vec<u8> {
    let (width, height) = (128, 64);
    let mut pixels = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let quarter = usize::from(x >= width / 2) + 2 * usize::from(y >= height / 2);
            pixels.extend(QUARTERS[quarter]);
        }
    }
    let width = u32::try_from(width).expect("a width");
    let height = u32::try_from(height).expect("a height");
    images::png(
        width,
        height,
        images::RGB,
        8,
        &pixels,
        &[(*b"eXIf", images::exif(exif, "test"))],
    )
}

/// The colour of the pixel at `(x, y)` of `made`, eight-bit RGB.
fn colour_at(made: &thumbnail::Thumbnail, x: u32, y: u32) -> [u8; 3] {
    assert_eq!(
        (made.channels, made.sample),
        (Channels::Rgb, Sample::U8),
        "an RGB thumbnail"
    );
    let at = usize::try_from(y * made.stride + x * 3).expect("an offset");
    let mut colour = [0; 3];
    colour.copy_from_slice(&made.pixels[at..at + 3]);
    colour
}

/// Whether `found` is `expected` within two steps a sample: the resize's
/// rounding of a flat colour through linear light.
fn near(found: [u8; 3], expected: [u8; 3]) -> bool {
    found
        .iter()
        .zip(expected)
        .all(|(found, expected)| found.abs_diff(expected) <= 2)
}

/// Verifies: decision 0233 (a thumbnail shows a photo as the Image Viewer
/// does) and decision 0247 §5 (the helper never turns pixels; the program
/// does). Technique: one case of each of the eight EXIF orientations, the
/// picture's four quarters told apart by their colours. Oracle: CIPA
/// DC-008-2023's table of the stored corner each orientation shows at the
/// top left and the top right, written here, and the box turned with the
/// picture: 32 by 16 as stored, 16 by 32 for 5 to 8.
#[test]
fn a_thumbnail_shows_each_exif_orientation_as_its_picture_is_shown() {
    let directory = directory();
    // The stored quarter shown at the top left and at the top right.
    let corners: [(u16, usize, usize); 8] = [
        (1, 0, 1),
        (2, 1, 0),
        (3, 3, 2),
        (4, 2, 3),
        (5, 0, 2),
        (6, 2, 0),
        (7, 3, 1),
        (8, 1, 3),
    ];
    for (exif, top_left, top_right) in corners {
        let path = saved(&directory, &format!("turned-{exif}.png"), &quartered(exif));
        let made = thumbnail_of(&path, 32).expect("a thumbnail");
        let sides = if exif >= 5 { (16, 32) } else { (32, 16) };
        assert_eq!((made.width, made.height), sides, "{exif}");
        assert!(
            near(colour_at(&made, 0, 0), QUARTERS[top_left]),
            "{exif}: {:?}",
            colour_at(&made, 0, 0)
        );
        let right = made.width - 1;
        assert!(
            near(colour_at(&made, right, 0), QUARTERS[top_right]),
            "{exif}: {:?}",
            colour_at(&made, right, 0)
        );
    }
}

/// The quarter of [`QUARTERS`] nearest to `found`: which a JPEG's
/// lossy colour is.
fn nearest(found: [u8; 3]) -> usize {
    let distance = |quarter: &[u8; 3]| {
        found
            .iter()
            .zip(quarter)
            .map(|(found, quarter)| u32::from(found.abs_diff(*quarter)))
            .sum::<u32>()
    };
    (0..QUARTERS.len())
        .min_by_key(|&index| distance(&QUARTERS[index]))
        .unwrap_or_default()
}

/// Verifies: decisions 0233 and 0315 (a thumbnail turns a photo by the
/// one metadata engine's orientation, EXIF's, else XMP's), as Files's
/// thumbnailer did before the helper made thumbnails. Technique:
/// partition -- an orientation in XMP alone, each of EXIF's eight values,
/// in a JPEG's `APP1`; and XMP's beside an upright EXIF. Oracle: MWG
/// 2.0's order, EXIF's form read before XMP's, and CIPA DC-008-2023's
/// table of the stored quarter each orientation shows at the top left
/// and the top right, written here.
#[test]
fn a_thumbnail_turns_a_photo_as_its_xmp_orientation_says_where_exif_names_none() {
    let directory = directory();
    let (width, height) = (128_u32, 64_u32);
    let mut pixels = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let quarter = usize::from(x >= width / 2) + 2 * usize::from(y >= height / 2);
            pixels.extend(QUARTERS[quarter]);
        }
    }
    let jpeg = images::jpeg(width, height, &pixels, false, 95);
    let corners: [(u16, usize, usize); 8] = [
        (1, 0, 1),
        (2, 1, 0),
        (3, 3, 2),
        (4, 2, 3),
        (5, 0, 2),
        (6, 2, 0),
        (7, 3, 1),
        (8, 1, 3),
    ];
    for (turned, top_left, top_right) in corners {
        let image = images::with_xmp(&jpeg, &images::xmp(turned));
        let path = saved(&directory, &format!("xmp-{turned}.jpg"), &image);
        let made = thumbnail_of(&path, 32).expect("a thumbnail");
        let sides = if turned >= 5 { (16, 32) } else { (32, 16) };
        assert_eq!((made.width, made.height), sides, "XMP's {turned}");
        let right = made.width - 1;
        assert_eq!(
            (
                nearest(colour_at(&made, 0, 0)),
                nearest(colour_at(&made, right, 0))
            ),
            (top_left, top_right),
            "XMP's {turned}"
        );
    }
    // EXIF's form is read first: XMP's turn beside an upright EXIF is not.
    let both = images::with_xmp(
        &images::with_exif(&jpeg, &images::exif(1, "test")),
        &images::xmp(6),
    );
    let path = saved(&directory, "both.jpg", &both);
    let made = thumbnail_of(&path, 32).expect("a thumbnail");
    assert_eq!((made.width, made.height), (32, 16));
    assert_eq!(nearest(colour_at(&made, 0, 0)), 0);
}

/// Verifies: the thumbnail is the decode helper's one answer -- the frame
/// asked for the same box, at the codec's reduced scale, fitted into it by
/// the one resampler and turned alike -- and no decoder of Files's own
/// (M22.112; decision 0247 as amended 2026-12-31). Technique:
/// differential, a photo-like JPEG turned by its EXIF and a PNG with
/// alpha. Oracle: the helper's frame asked directly through its client
/// and fitted by Files's own step (`thumbnail::fitted`) -- the plumbing
/// between them; whether a turn is right is the CIPA table's test above.
#[test]
fn a_thumbnail_is_the_frame_the_viewer_asks_for_in_its_box_turned_alike() {
    let directory = directory();
    let photo = images::with_exif(&images::photo_jpeg(300, 200), &images::exif(6, "test"));
    let alpha = images::png(
        40,
        30,
        images::RGBA,
        8,
        &(0..40 * 30 * 4)
            .map(|at| u8::try_from(at % 253).expect("a byte"))
            .collect::<Vec<_>>(),
        &[],
    );
    for (name, bytes, channels) in [
        ("photo.jpg", photo, Channels::Rgb),
        ("alpha.png", alpha, Channels::Rgba),
    ] {
        let path = saved(&directory, name, &bytes);
        let made = thumbnail_of(&path, 64).expect("a thumbnail");
        let request = thumbnail::request(64).expect("a size Files asks");
        let mut loader = Loader::start_copied(Path::new(HELPER), &bytes).expect("started");
        let frame = loader
            .frame(
                request,
                Timeout::Answer.duration(),
                thumbnail::MOST_FRAME_BYTES,
            )
            .expect("a frame");
        assert_eq!(
            (made.channels, made.sample),
            (channels, Sample::U8),
            "{name}"
        );
        assert_eq!(
            made,
            thumbnail::fitted(&frame, 64).expect("fitted"),
            "{name}"
        );
        loader.end().expect("ended");
    }
}

/// Verifies: the brief's "a broken picture is refused in the helper" and
/// decision 0247's amendment of 2026-12-30 (the refusal at a bound says
/// which, with the sides the picture declares). Technique: partition -- a
/// PNG that does not decode, one whose side is past 65,535 pixels, one of
/// more pixels than 2^28 with both sides within -- and then a picture that
/// decodes, asked by the same caller. Oracle: the protocol's kinds and the
/// sides each PNG's header declares.
#[test]
fn a_picture_the_helper_refuses_is_said_with_its_kind_and_the_caller_goes_on() {
    let directory = directory();
    let cases = [
        (
            "broken.png",
            b"\x89PNG\r\n\x1a\nnot a picture".to_vec(),
            Refusal::Corrupt,
        ),
        (
            "wide.png",
            images::declared_png(70_000, 10),
            Refusal::SideTooLong(Sides {
                width: 70_000,
                height: 10,
            }),
        ),
        (
            "large.png",
            images::declared_png(20_000, 20_000),
            Refusal::TooManyPixels(Some(Sides {
                width: 20_000,
                height: 20_000,
            })),
        ),
    ];
    for (name, bytes, refusal) in cases {
        let path = saved(&directory, name, &bytes);
        let refused = thumbnail_of(&path, thumbnail::size_for_scale(1));
        assert!(
            matches!(refused, Err(Error::Helper(client::Error::Refused { refusal: said })) if said == refusal),
            "{name}: {refused:?}"
        );
    }
    let fine = saved(&directory, "fine.jpg", &images::photo_jpeg(64, 48));
    let made = thumbnail_of(&fine, thumbnail::size_for_scale(1)).expect("a thumbnail");
    assert_eq!((made.width, made.height), (64, 48));
}

/// The variable that makes a copy of this test binary the asker of
/// [`a_picture_past_files_s_bound_is_refused_and_its_helper_holds_less_than_it`]
/// and of the tests after it: the path of the picture it asks Files's
/// thumbnail of.
const ASKER: &str = "ATOMOS_TEST_THUMBNAIL_ASKER";

/// The variable that makes a copy of this test binary, [`ASKER`] beside
/// it, the asker's parent rather than the asker: the path it writes the
/// kernel's account of the asker it reaped into ([`asked_alone`]).
const ACCOUNT: &str = "ATOMOS_TEST_THUMBNAIL_ACCOUNT";

/// What a copy of this test binary is, by [`ASKER`] and [`ACCOUNT`].
enum Role {
    /// The test itself: neither is set.
    Test,
    /// The asker of the picture at this path: [`ASKER`] alone is set.
    Asker(PathBuf),
    /// The asker's parent, its work done: the asker started, reaped and
    /// its account written.
    Parent,
}

/// What this copy of the test binary is, as `test`'s: where it is the
/// asker's parent, the asker of `test` is started from it, reaped, and its
/// account written where [`ACCOUNT`] says, before it is said.
fn role(test: &str) -> Role {
    let Some(path) = std::env::var_os(ASKER) else {
        return Role::Test;
    };
    let Some(account) = std::env::var_os(ACCOUNT) else {
        return Role::Asker(PathBuf::from(path));
    };
    let asker = copy_reaped(test, Path::new(&path), None, Timeout::Start.duration());
    std::fs::write(
        account,
        format!(
            "{} {} {} {}",
            asker.status,
            asker.peak,
            asker.processor.user.as_nanos(),
            asker.processor.system.as_nanos()
        ),
    )
    .expect("the account written");
    Role::Parent
}

/// This test binary run again as the asker of `test` alone, Files's own
/// call on the picture at `path` in it ([`ASKER`]), reaped: the kernel's
/// account of it holds it and the helper it waited for, and nothing of the
/// other tests. The asker is started from a copy of this binary of its own,
/// its parent ([`ACCOUNT`]), which reaps it and writes its account: the
/// kernel counts into a process's most memory held what the process it was
/// started from held until it ran its own program (execve(2) keeps the
/// larger), so that an asker started from this test process, the other
/// tests' pictures in it, was counted with them -- 46 to 82 MB beside a
/// picture of no profile from one run of them to the next. The parent
/// holds nothing of theirs, and as much for every asker. An asker past its
/// deadline is ended, and reaped, before the test says so, as is a parent
/// past twice it: none outlives it.
fn asked_alone(test: &str, path: &Path) -> Reaped {
    let directory = directory();
    let account = directory.path().join("account");
    copy_reaped(
        test,
        path,
        Some(&account),
        Timeout::Start.duration().saturating_mul(2),
    );
    let account = std::fs::read_to_string(&account).expect("the asker's account");
    let numbers: Vec<u64> = account
        .split(' ')
        .map(|number| number.parse().expect("a number"))
        .collect();
    let &[status, peak, user, system] = numbers.as_slice() else {
        panic!("an account of four numbers: {account}");
    };
    Reaped {
        status: i32::try_from(status).expect("a wait status"),
        processor: ProcessorTime {
            user: Duration::from_nanos(user),
            system: Duration::from_nanos(system),
        },
        peak,
    }
}

/// A copy of this test binary running `test` alone, the asker of the
/// picture at `path` -- its parent, which writes its account to `account`,
/// where one is named -- ended by `deadline` and reaped: what the kernel
/// accounts of it. One past its deadline is ended, and reaped, before the
/// test says so.
#[expect(
    clippy::zombie_processes,
    reason = "reaped by wait4, whose account of the asker and the helper it waited for is the test's oracle, rather than the standard library's wait"
)]
fn copy_reaped(test: &str, path: &Path, account: Option<&Path>, deadline: Duration) -> Reaped {
    let mut command =
        atomos_testkit::run::command(std::env::current_exe().expect("this test's binary"));
    command
        .args(["--exact", test, "--test-threads=1"])
        .env(ASKER, path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    match account {
        Some(account) => command.env(ACCOUNT, account),
        None => command.env_remove(ACCOUNT),
    };
    let mut copy = command.spawn().expect("started");
    let ended = atomos_testkit::processes::ended_within(copy.id(), deadline);
    if ended != Ok(true) {
        copy.kill().expect("the copy ended");
    }
    let reaped = wait4(Pid::from_child(copy.id()).expect("an ID")).expect("reaped");
    assert_eq!(
        ended,
        Ok(true),
        "the copy ended by its deadline: {reaped:?}"
    );
    let mut said = String::new();
    copy.stdout
        .take()
        .expect("its output")
        .read_to_string(&mut said)
        .expect("read");
    assert!(
        ExitStatus::from_raw(reaped.status).success()
            && said.contains("test result: ok. 1 passed;"),
        "{test}: {said}"
    );
    reaped
}

/// The PNG attack-r30-1 measured: 16,384 by 16,384 RGBA at sixteen bits,
/// BT.2020 with PQ's transfer, whose decode with its colours converted
/// held 4.07 GiB in a helper asked as Files asks; its sides.
const STATED: Sides = Sides {
    width: 16_384,
    height: 16_384,
};

/// Verifies: attack-r30-1 (decision 0247 as amended 2026-12-31): Files's
/// thumbnail of a picture past the most a thumbnail's decode may hold --
/// a file of megabytes stating 16,384 by 16,384 RGBA at sixteen bits whose
/// colours are converted before it is resized -- is refused by its count
/// with the sides it declares, from its header, and the helper's peak stays
/// under Files's bound, where without the bound it held 4.07 GiB. The
/// asker is Files's own call in a copy of this test binary, so that the
/// kernel's account of it, reaped, holds the helper it waited for and
/// nothing of the other tests. Technique: error guessing, the attack's
/// picture. Oracle: the PNG's IHDR sides; getrusage(2)'s `ru_maxrss` of the
/// reaped asker -- the larger of its own and its reaped helper's --
/// against [`thumbnail::MOST_MEBIBYTES`].
#[test]
fn a_picture_past_files_s_bound_is_refused_and_its_helper_holds_less_than_it() {
    const TEST: &str = "a_picture_past_files_s_bound_is_refused_and_its_helper_holds_less_than_it";
    match role(TEST) {
        Role::Asker(path) => {
            let refused = thumbnail_of(&path, 256);
            assert!(
                matches!(&refused, Err(Error::Helper(client::Error::Refused { refusal })) if *refusal == Refusal::TooManyPixels(Some(STATED))),
                "{refused:?}"
            );
            return;
        }
        Role::Parent => return,
        Role::Test => {}
    }
    let directory = directory();
    let path = saved(
        &directory,
        "stated.png",
        &images::noughts_png(STATED.width, 16, true),
    );
    let reaped = asked_alone(TEST, &path);
    let bound = u64::from(thumbnail::MOST_MEBIBYTES.get()) << 20;
    assert!(reaped.peak < bound, "{reaped:?}");
}

/// Verifies: attack-r30-1: Files's bound is the thumbnailer's, 512 MiB --
/// the helper counts a picture whose pixels and thumbnail together hold
/// just within it as one it answers, and one a few rows of pixels past it
/// as one it refuses, which Files's own call has refused by its count,
/// from its header. Technique: boundary value analysis at
/// [`thumbnail::MOST_MEBIBYTES`], as Files asks (`thumbnail::request`):
/// RGBA at eight bits in sRGB, nothing converted, the frame the decoded
/// pixels themselves (a PNG has no reduced scale, and the helper resizes
/// nothing): 11,580 a side (536,385,600 bytes, within 536,870,912) and
/// 11,590 (537,312,400). The pixels within are counted, not decoded: a
/// decode of half a gibibyte is no test's to make under the coverage's
/// instrumentation within the helper's thirty seconds. The refusal says
/// what a picture refused by a request's bound is: one that needs more
/// memory than the helper gives it, not one past the helper's own count.
/// Oracle: the arithmetic written here, the PNG's IHDR sides, and the
/// refusal's text as the person reads it.
#[test]
fn a_picture_within_files_s_bound_is_counted_within_it_and_one_past_it_is_refused() {
    let wanted = Wanted::of(thumbnail::request(256).expect("a size Files asks"));
    let counted = |side: u32| {
        wanted.bounded(
            Sides {
                width: side,
                height: side,
            },
            (side, side),
            (side, side),
            (Channels::Rgba, Sample::U8),
            &RasterColour::CodePoints(CodePoints::SRGB),
            None,
        )
    };
    assert_eq!(counted(11_580), Ok(()));
    let past = Refusal::TooManyPixels(Some(Sides {
        width: 11_590,
        height: 11_590,
    }));
    assert_eq!(counted(11_590), Err(past));
    let directory = directory();
    let path = saved(
        &directory,
        "past.png",
        &images::noughts_png(11_590, 8, false),
    );
    let refused = thumbnail_of(&path, 256);
    assert!(
        matches!(&refused, Err(Error::Helper(client::Error::Refused { refusal })) if *refusal == past),
        "{refused:?}"
    );
    assert_eq!(
        refused.err().map(|error| error.to_string()).as_deref(),
        Some(
            "the decode helper made no frame: the picture needs more memory to decode than the \
             helper gives it"
        )
    );
}

/// The thumbnail of the picture at `path` as Files makes it: through
/// [`make`], 256 a side. Its wait is a helper's answer's, not Files's
/// ([`thumbnail::WITHIN`]): no breaker's verdict waits on the clock (§5d
/// rule 45), each is judged by the helper's peak or by the processor it
/// spent, which tags96's holds to Files's wait.
fn files_thumbnail(path: &Path) -> Result<thumbnail::Thumbnail, Error> {
    make(
        Path::new(HELPER),
        path,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    )
}

/// A picture of 256 by 256 RGBA pixels of eight bits, every sample nought,
/// as attack-r74-1 made them: `iccp` its `iCCP` chunk's data where there is
/// one.
fn blank_png(iccp: Option<Vec<u8>>) -> Vec<u8> {
    let chunks: Vec<([u8; 4], Vec<u8>)> = iccp.map(|data| (*b"iCCP", data)).into_iter().collect();
    images::png(256, 256, images::RGBA, 8, &vec![0; 256 * 256 * 4], &chunks)
}

/// The header of the frame Files's request ([`thumbnail::request`]) of the
/// picture at `path` is answered with, asked through the helper's client:
/// what the helper dropped, and the colour it is in.
fn files_header(path: &Path) -> Header {
    let picture = std::fs::read(path).expect("read");
    let mut loader = Loader::start_copied(Path::new(HELPER), &picture).expect("started");
    let frame = loader
        .frame(
            thumbnail::request(256).expect("a size Files asks"),
            Timeout::Answer.duration(),
            thumbnail::MOST_FRAME_BYTES,
        )
        .expect("a frame");
    let header = *frame.header();
    loader.end().expect("ended");
    header
}

/// Verifies: attack-r74-1 and attack-r75-1 (decision 0247 with
/// 01-profilebounded): Files's thumbnail of a picture whose `iCCP` inflates
/// to 400 MiB -- attack-r74-1's `z400` -- is made, its profile dropped past
/// the bound of a profile's bytes and said, in sRGB, and Files's helper
/// holds at most twice that bound more than for the same picture without
/// the profile, where the decode helper asked as Files asks gave `png` the
/// request's 512 MiB to inflate it in. Technique: error guessing, the
/// attack's picture. Oracle: the frame's header as the helper says it;
/// getrusage(2)'s `ru_maxrss` of each reaped asker -- the larger of its own
/// and its reaped helper's -- against the other's and
/// [`MOST_PROFILE_BYTES`].
#[test]
fn a_profile_inflating_past_its_bound_costs_files_s_helper_at_most_twice_the_bound() {
    const TEST: &str =
        "a_profile_inflating_past_its_bound_costs_files_s_helper_at_most_twice_the_bound";
    match role(TEST) {
        Role::Asker(path) => {
            let made = files_thumbnail(&path).expect("a thumbnail");
            assert_eq!((made.width, made.height), (256, 256));
            return;
        }
        Role::Parent => return,
        Role::Test => {}
    }
    let directory = directory();
    let stream = images::zeros_zlib(400 << 20);
    let bomb = saved(
        &directory,
        "z400.png",
        &blank_png(Some([b"bomb\0\0".as_slice(), &stream].concat())),
    );
    let plain = saved(&directory, "none.png", &blank_png(None));
    let header = files_header(&bomb);
    assert_eq!(
        (header.dropped, header.colour),
        (Some(Dropped::ProfileBound), CodePoints::SRGB)
    );
    let at_rest = asked_alone(TEST, &plain).peak;
    let bombed = asked_alone(TEST, &bomb).peak;
    let bound = 2 * u64::try_from(MOST_PROFILE_BYTES).expect("a length");
    assert!(
        bombed <= at_rest + bound,
        "the asker held {bombed} bytes for z400, {at_rest} for the picture without its profile: \
         more than {bound} more"
    );
}

/// Verifies: attack-r74-1's count (attack-r75-1): an embedded profile's
/// bytes are a term of what a decode holds, counted from the gathered
/// profile's length before the profile is read, so that a picture whose
/// pixels and thumbnail fit Files's bound beside a profile of no bytes is
/// refused beside one of [`MOST_PROFILE_BYTES`] -- as Files asks, from its
/// header and its gathered profile, before a pixel is allocated. A profile
/// is counted as converting the pixels into the widest memory, RGBA at
/// sixteen bits, at the frame's size, which for a PNG is the decoded one
/// (the helper resizes nothing): 6,685 a side holds 44,689,225 pixels of
/// four bytes and of eight converted -- 536,270,700 bytes, 600,212 within
/// 536,870,912. Technique:
/// boundary value analysis at [`thumbnail::MOST_MEBIBYTES`]. Oracle: the
/// arithmetic written here; the PNG's IHDR sides.
#[test]
fn a_profile_s_bytes_are_counted_before_it_is_read_and_refuse_a_picture_at_files_s_bound() {
    let wanted = Wanted::of(thumbnail::request(256).expect("a size Files asks"));
    let sides = Sides {
        width: 6_685,
        height: 6_685,
    };
    let counted = |profile: &[u8]| {
        let embedded = Embedded::joined(&[profile]).expect("within the bound");
        wanted.bounded(
            sides,
            (sides.width, sides.height),
            (sides.width, sides.height),
            (Channels::Rgba, Sample::U8),
            &RasterColour::CodePoints(CodePoints::SRGB),
            Some(&embedded),
        )
    };
    assert_eq!(counted(&[]), Ok(()));
    assert_eq!(counted(&vec![0; 600_212]), Ok(()));
    let past = Refusal::TooManyPixels(Some(sides));
    assert_eq!(counted(&vec![0; 600_213]), Err(past));
    assert_eq!(counted(&vec![0; MOST_PROFILE_BYTES]), Err(past));
    let directory = directory();
    let profile = images::zeros_zlib(MOST_PROFILE_BYTES as u64);
    // attack-r30-1's picture of noughts at eight bits, its `iCCP` after its
    // header: the signature's eight bytes and the header's chunk of 25.
    let mut profiled = images::noughts_png(sides.width, 8, false);
    let mut iccp = Vec::new();
    images::chunk(
        &mut iccp,
        *b"iCCP",
        &[b"p\0\0".as_slice(), &profile].concat(),
    );
    profiled.splice(33..33, iccp);
    let path = saved(&directory, "profiled.png", &profiled);
    let refused = files_thumbnail(&path);
    assert!(
        matches!(&refused, Err(Error::Helper(client::Error::Refused { refusal })) if *refusal == past),
        "{refused:?}"
    );
}

/// Verifies: attack-r74-1's `tags96` (attack-r75-1): Files's thumbnail of a
/// 16 KB picture whose 10 MiB profile names one table 431,428 times is
/// made in sRGB, the profile dropped at the tag table's bound and said,
/// within Files's wait as work counts it: its asker, the helper within it,
/// spends no more of the processor than Files waits for a thumbnail
/// ([`thumbnail::WITHIN`]), where the engine read the table once an entry
/// until Files's wait ended the helper. Technique: error guessing, the
/// attack's picture. Oracle: the frame's header as the helper says it;
/// getrusage(2)'s processor time of the reaped asker, its helper's within
/// it -- work counted, not the clock.
#[test]
fn a_profile_naming_one_table_for_every_entry_is_dropped_within_files_s_wait() {
    const TEST: &str = "a_profile_naming_one_table_for_every_entry_is_dropped_within_files_s_wait";
    match role(TEST) {
        Role::Asker(path) => {
            let made = files_thumbnail(&path).expect("a thumbnail");
            assert_eq!((made.width, made.height), (256, 256));
            return;
        }
        Role::Parent => return,
        Role::Test => {}
    }
    let directory = directory();
    let named = saved(
        &directory,
        "tags96.png",
        &blank_png(Some(images::iccp(&images::one_table_for_every_entry()))),
    );
    let header = files_header(&named);
    assert_eq!(
        (header.dropped, header.colour),
        (Some(Dropped::ProfileTable), CodePoints::SRGB)
    );
    let spent = asked_alone(TEST, &named).processor.total();
    assert!(
        spent <= thumbnail::WITHIN,
        "the asker spent {spent:?} of the processor on tags96, past Files's wait of {:?}",
        thumbnail::WITHIN
    );
}
