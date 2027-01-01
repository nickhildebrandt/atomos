// SPDX-License-Identifier: GPL-3.0-or-later

//! Pictures and videos: written as new files in the pictures' and the
//! videos' folders, a picture turned by its camera's rotation and never
//! mirrored, a video in VP9 and Opus in `WebM` at the steps chosen, a
//! window closed while it records, and the captures that cannot be
//! written.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use adw::prelude::*;
use atomos_camera::devices::Devices;
use atomos_camera::messages::{self, translated};
use atomos_camera::pipeline::{Pipeline, roots};
use atomos_camera::window;
use atomos_camera_model::capture::{Mode, State};
use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::{announce, until_within};
use atomos_encoding::codec::SoundCodec;
use atomos_encoding::container::Container;
use atomos_encoding::encoder::{LIBVPX_VP9, SVT_AV1, VideoEncoder};
use atomos_encoding::picture::PictureFormat;
use atomos_encoding::recording::{self, Recording, Row};
use atomos_encoding::step::{Kind, Step};
use atomos_journal::Priority;
use atomos_journal::message::camera::{Counted, heard_frames};
use atomos_system_clock::SystemClock;
use atomos_testkit::timeout::Timeout;
use gstreamer_pbutils::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::{
    Answers, BACK, FRONT, TESTED, act, asked_turn, bounds, closed, drained, drawn_and_named, files,
    fresh_settings, opened, opened_by, opened_with, part, places, provider, recorded_for, running,
    said, scratch, streaming, toasted, tone, turn, until,
};

/// A JPEG at a picture's recommended step.
const JPEG: (PictureFormat, Step) = (PictureFormat::Jpeg, Step::recommended(Kind::Picture));

/// How far a picture's contrast may be from the frame's, as a share: what
/// JPEG keeps of it. A frame encoded in the camera's limited range and
/// decoded in JPEG's full range keeps 219 of 255, 0.86.
const CONTRAST_KEPT: std::ops::RangeInclusive<f64> = 0.95..=1.05;

/// VP9 by libvpx in `WebM`, the table's processor's row that every test
/// machine has.
pub(crate) const LIBVPX: Row = Row {
    encoder: LIBVPX_VP9,
    container: Container::WebM,
};

/// A recording by `row` with sound in `sound` of `pipeline`'s mode at the
/// recommended steps on `processors` processors.
pub(crate) fn recording_of(
    row: Row,
    sound: SoundCodec,
    pipeline: &atomos_camera::pipeline::Pipeline,
    processors: u32,
) -> Recording {
    Recording::new(
        row,
        sound,
        (
            Step::recommended(Kind::Video),
            Step::recommended(Kind::Sound),
        ),
        &pipeline.choice().frames(),
        processors,
    )
}

/// The extension of a video by `row`.
pub(crate) fn extension(row: Row) -> &'static str {
    row.format().extension()
}
/// The tests of this module.
pub(crate) fn capture_tests() -> Vec<Test> {
    let mut tests = vec![
        Test::new("a_picture_is_a_new_jpeg_in_the_pictures_folder", picture),
        Test::new(
            "a_capture_is_named_by_the_window_s_clock_in_the_machine_s_zone",
            named_by_the_clock,
        ),
        Test::new("a_back_camera_s_picture_is_turned_and_unmirrored", turned),
        Test::new("a_video_is_the_machine_s_best_format_with_sound", video),
        Test::new(
            "every_encoder_of_the_table_the_machine_has_records_a_video_a_player_reads",
            every_encoder,
        ),
        Test::new(
            "a_video_in_mp4_with_aac_records_whole_as_h264_s_container_and_sound",
            mp4_with_aac,
        ),
        Test::new(
            "a_recording_s_time_counts_no_frame_its_branch_dropped",
            dropped_frames,
        ),
        Test::new(
            "a_video_s_sound_and_picture_begin_together",
            sound_and_picture_together,
        ),
        Test::new(
            "a_video_stopped_before_its_encoder_took_a_frame_fails_shown_and_leaves_no_file",
            unframed,
        ),
        Test::new(
            "an_mp4_video_cut_off_while_it_records_plays_up_to_its_last_fragment",
            mp4_cut_off,
        ),
        Test::new(
            "a_recording_shows_its_time_and_a_stop_button",
            recording_shown,
        ),
        Test::new(
            "a_window_closed_while_recording_finishes_the_video",
            closed_recording,
        ),
        Test::new(
            "a_recording_that_never_ends_is_left_when_the_window_closes",
            stuck,
        ),
        Test::new(
            "a_window_destroyed_while_its_camera_plays_stops_the_camera",
            destroyed,
        ),
        Test::new(
            "a_window_destroyed_while_recording_finishes_the_video",
            destroyed_recording,
        ),
        Test::new(
            "a_window_destroyed_while_its_camera_starts_stops_it_after_the_start",
            destroyed_while_starting,
        ),
        Test::new(
            "a_pipeline_let_go_before_its_start_began_never_plays",
            let_go_before_its_start,
        ),
        Test::new(
            "a_raw_camera_s_lent_frames_enter_no_queue_but_the_viewfinder_s",
            lent_frames_queued,
        ),
    ];
    tests.extend(failure_tests());
    tests
}

/// The tests of this module whose capture fails, or whose camera does.
fn failure_tests() -> Vec<Test> {
    vec![
        Test::new(
            "an_encoder_handed_no_frame_gives_way_and_is_passed_over_while_the_window_is_open",
            untaken_passed_over,
        ),
        Test::new(
            "an_encoder_whose_microphone_failed_is_tried_again_by_the_next_video",
            unstarted_tried_again,
        ),
        Test::new(
            "a_picture_that_cannot_be_written_is_said",
            unwritable_picture,
        ),
        Test::new("a_video_that_cannot_be_written_is_said", unwritable_video),
        Test::new(
            "a_recording_branch_that_fails_is_said_and_the_camera_shows_on",
            failing_branch,
        ),
        Test::new(
            "a_recording_branch_that_fails_after_its_first_frame_keeps_what_it_wrote",
            failing_late_branch,
        ),
        Test::new(
            "a_recording_branch_that_cannot_be_built_records_nothing",
            unbuilt_branch,
        ),
        Test::new(
            "the_shutter_pressed_twice_at_once_leaves_the_camera_showing",
            pressed_twice,
        ),
        Test::new("the_shutter_follows_the_mode_and_the_state", shutter),
        Test::new(
            "a_camera_unplugged_while_recording_finishes_the_video",
            unplugged_recording,
        ),
        Test::new(
            "a_camera_that_stops_sending_frames_fails_after_its_bound_and_keeps_its_video",
            stalled_recording,
        ),
        Test::new(
            "a_camera_given_up_while_its_video_finishes_fails_no_more_when_its_frames_stop",
            retired_stall,
        ),
        Test::new(
            "a_video_without_a_microphone_is_said_and_leaves_no_file",
            no_microphone,
        ),
        Test::new(
            "a_video_whose_sound_server_does_not_answer_says_so",
            unanswered_microphone,
        ),
        Test::new(
            "the_pipeline_refuses_what_it_cannot_capture_and_says_what_failed",
            refusals,
        ),
        Test::new(
            "a_picture_cut_off_with_its_camera_leaves_no_file_and_is_said",
            cut_picture,
        ),
    ]
}

/// An image as GDK reads it: its width, its height and its pixels, four
/// bytes each, row by row.
pub(crate) struct Image {
    pub(crate) width: usize,
    pub(crate) height: usize,
    pixels: Vec<u8>,
}

impl Image {
    /// The image of the file at `path`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a picture the Camera wrote in the test, read back by GDK as its oracle"
    )]
    pub(crate) fn read(path: &Path) -> Self {
        let texture = gtk::gdk::Texture::from_filename(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
        Self::of(&texture)
    }

    /// The image of `texture`.
    pub(crate) fn of(texture: &gtk::gdk::Texture) -> Self {
        let width = usize::try_from(texture.width()).unwrap_or_default();
        let height = usize::try_from(texture.height()).unwrap_or_default();
        let mut pixels = vec![0; width * height * 4];
        texture.download(&mut pixels, width * 4);
        Self {
            width,
            height,
            pixels,
        }
    }

    /// The pixel at `x`, `y`.
    fn at(&self, x: usize, y: usize) -> &[u8] {
        let start = (y * self.width + x) * 4;
        &self.pixels[start..start + 4]
    }
}

/// The frame the tests' cameras send, `videotestsrc`'s `colors` at 640 by
/// 480, as a lossless file in `directory`.
pub(crate) fn sent(directory: &Path) -> Image {
    let path = directory.join("sent.png");
    let description = format!(
        "videotestsrc pattern=colors num-buffers=1 ! video/x-raw,format=I420,width=640,height=480 \
         ! videoconvert ! pngenc ! filesink location={}",
        path.display()
    );
    let pipeline =
        gstreamer::parse::launch(&description).unwrap_or_else(|error| panic!("{}", said(&error)));
    pipeline
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let ended = pipeline.bus().and_then(|bus| {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
    });
    let _ = pipeline.set_state(gstreamer::State::Null);
    assert!(
        ended.is_some_and(|message| message.type_() == gstreamer::MessageType::Eos),
        "the sent frame is written"
    );
    Image::read(&path)
}

/// How far `taken` is from the sent frame read through `place`, which
/// gives the frame's point a point of `taken` shows: the sum of every
/// channel's difference over a grid of points.
pub(crate) fn distance(
    taken: &Image,
    frame: &Image,
    place: impl Fn(usize, usize) -> (usize, usize),
) -> u64 {
    let mut sum = 0_u64;
    for y in (5..taken.height).step_by(23) {
        for x in (5..taken.width).step_by(23) {
            let (from_x, from_y) = place(x, y);
            sum += taken
                .at(x, y)
                .iter()
                .zip(frame.at(from_x, from_y))
                .map(|(first, second)| u64::from(first.abs_diff(*second)))
                .sum::<u64>();
        }
    }
    sum
}

/// The contrast of `image`: the standard deviation of its brightness, the
/// mean of its red, green and blue, over a grid of points.
fn contrast(image: &Image) -> f64 {
    let brightness: Vec<f64> = (5..image.height)
        .step_by(23)
        .flat_map(|y| (5..image.width).step_by(23).map(move |x| (x, y)))
        .map(|(x, y)| {
            image.at(x, y)[..3]
                .iter()
                .map(|channel| f64::from(*channel))
                .sum::<f64>()
                / 3.0
        })
        .collect();
    let count = f64::from(u32::try_from(brightness.len()).unwrap_or(u32::MAX));
    let mean = brightness.iter().sum::<f64>() / count;
    (brightness
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / count)
        .sqrt()
}

/// Takes a picture with `window` and waits until it is written: its file.
pub(crate) fn photographed(window: &window::Window, directory: &Path) -> std::path::PathBuf {
    // The picture may be written while the action settles: its state is
    // asked of the end, the file, not of the way.
    act(window, "win.shutter", None);
    until("the picture is written", || {
        window.state() == State::Viewing
    });
    let written = files(directory);
    assert_eq!(written.len(), 1, "{written:?}");
    written[0].clone()
}

/// A picture: a new file named as upstream names it, a JPEG of the
/// camera's mode.
fn picture() {
    let root = scratch("picture-");
    let places = places(root.path());
    let window = opened(places.clone(), &[FRONT]);
    assert_eq!(window.mode(), Mode::Picture);
    let path = photographed(&window, &root.path().join("Pictures"));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    assert!(name.starts_with("Photo from "), "{name}");
    assert_eq!(
        Path::new(&name)
            .extension()
            .and_then(|extension| extension.to_str()),
        Some("jpeg"),
        "{name}"
    );
    // The front camera is mirrored in the viewfinder alone: the picture is
    // the frame as sent, which mirrored would differ.
    let taken = Image::read(&path);
    assert_eq!((taken.width, taken.height), (640, 480));
    let frame = sent(root.path());
    let unmirrored = distance(&taken, &frame, |x, y| (x, y));
    let mirrored = distance(&taken, &frame, |x, y| (639 - x, y));
    assert!(
        unmirrored * 4 < mirrored,
        "{unmirrored} against {mirrored} mirrored"
    );
    // Its contrast is the frame's: the encoder is fed the frame in JPEG's
    // own full range, which a decoder reads it in; fed in the camera's
    // limited range, black would come out grey, white light grey and the
    // contrast a sixth less (measurement 0366).
    let kept = contrast(&taken) / contrast(&frame);
    assert!(CONTRAST_KEPT.contains(&kept), "{kept}");
    closed(&window);
}

/// Requirement: a capture's file is named by the window's clock, the
/// desktop's one system clock, in the machine's zone -- never by a reading
/// of GLib's own (decision 0331; clarity round 56, N56-1). Technique: a
/// window on a fixed clock in Berlin's zone, a picture taken. Oracle:
/// upstream's stamp, `%Y-%m-%d %H-%M-%S.%f`, of 09:30:05.012345 UTC on
/// 2026-12-21, 10:30 in Berlin.
fn named_by_the_clock() {
    let root = scratch("clocked-");
    let berlin = TimeZone::get("Europe/Berlin").unwrap_or_else(|error| panic!("{}", said(&error)));
    let at: Timestamp = "2026-12-21T09:30:05.012345Z"
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clock = SystemClock::fixed(at, std::time::Duration::ZERO, berlin, drop);
    let window = opened_by(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
        clock,
    );
    streaming(&window);
    let path = photographed(&window, &root.path().join("Pictures"));
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some("Photo from 2026-12-21 10-30-05.012345.jpeg")
    );
    closed(&window);
}

/// The back camera, mounted a quarter turn: its picture is turned upright,
/// and not mirrored.
fn turned() {
    let root = scratch("turned-");
    let window = opened(places(root.path()), &[BACK]);
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    // The viewfinder turns it as the picture is turned, unmirrored.
    assert_eq!(
        turn(&viewfinder),
        asked_turn(Orientation {
            rotation: Rotation::Quarter,
            mirrored: false
        })
    );
    let path = photographed(&window, &root.path().join("Pictures"));
    // libcamera's quarter turn is corrected a quarter counter-clockwise:
    // the sent frame's top right is the picture's top left.
    let taken = Image::read(&path);
    assert_eq!((taken.width, taken.height), (480, 640));
    let frame = sent(root.path());
    let counter_clockwise = distance(&taken, &frame, |x, y| (639 - y, x));
    let clockwise = distance(&taken, &frame, |x, y| (y, 479 - x));
    assert!(
        counter_clockwise * 4 < clockwise,
        "{counter_clockwise} against {clockwise} turned clockwise"
    );
    closed(&window);
}

/// The container and the codecs of the video at `path`, and its length,
/// as a player discovers them.
pub(crate) fn discovered(path: &Path) -> (String, Vec<String>, u64) {
    let discoverer = gstreamer_pbutils::Discoverer::new(gstreamer::ClockTime::from_seconds(
        Timeout::Answer.duration().as_secs(),
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let uri = glib::filename_to_uri(path, None).unwrap_or_else(|error| panic!("{}", said(&error)));
    let information = discoverer
        .discover_uri(&uri)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    let container = information
        .stream_info()
        .and_then(|stream| stream.caps())
        .and_then(|caps| {
            caps.structure(0)
                .map(|structure| structure.name().to_string())
        })
        .unwrap_or_default();
    let mut codecs: Vec<String> = information
        .stream_list()
        .iter()
        .filter_map(gstreamer_pbutils::prelude::DiscovererStreamInfoExt::caps)
        .filter_map(|caps| {
            caps.structure(0)
                .map(|structure| structure.name().to_string())
        })
        .collect();
    codecs.sort();
    let length = information
        .duration()
        .map_or(0, gstreamer::ClockTime::mseconds);
    (container, codecs, length)
}

/// Starts a video with `window`, in the video mode: the state the
/// shutter set, read before the main loop runs what the recording's start
/// set off -- a recording branch that fails at once ends the recording
/// there, sooner the slower the loop.
pub(crate) fn started(window: &window::Window) {
    act(window, "win.mode", Some(&"video".to_variant()));
    assert_eq!(window.mode(), Mode::Video);
    WidgetExt::activate_action(window, "win.shutter", None)
        .unwrap_or_else(|error| panic!("win.shutter: {}", said(&error)));
    assert_eq!(window.state(), State::Recording);
    drained();
}

/// A video: in the format the machine's table chooses -- VP9 and Opus in
/// `WebM` on a machine without a graphics processor's encoder -- about as
/// long as it ran.
fn video() {
    let root = scratch("video-");
    let window = opened(places(root.path()), &[FRONT]);
    started(&window);
    let label: gtk::Label = part(&window, "recording_label");
    assert_eq!(label.label(), "0\u{2236}00");
    recorded_for(&window, 2);
    assert!(!part::<adw::ToggleGroup>(&window, "mode_toggles").is_sensitive());
    // The mode does not change while a video records.
    act(&window, "win.mode", Some(&"picture".to_variant()));
    assert_eq!(window.mode(), Mode::Video);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    // The tee let the branch go and feeds the viewfinder on.
    draws_on(&window);
    // The recording's end did not end the camera's stream.
    assert_eq!(window.state(), State::Viewing);
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let name = written[0]
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .to_owned();
    assert!(name.starts_with("Recording from "), "{name}");
    let (container, codecs, length) = discovered(&written[0]);
    let (format, streams, chosen) = super::features::expected();
    assert_eq!((container, codecs), (format, streams));
    assert_eq!(
        written[0]
            .extension()
            .and_then(|extension| extension.to_str()),
        Some(extension(chosen.row))
    );
    assert!(length >= 1000, "{length} ms");
    closed(&window);
}

/// The viewfinder of `window` draws the camera's frames for a second
/// after a recording: the tee let the recording's branch go and feeds it
/// on.
pub(crate) fn draws_on(window: &window::Window) {
    let viewfinder: gtk::Picture = part(window, "viewfinder");
    let paintable = viewfinder
        .paintable()
        .unwrap_or_else(|| panic!("the viewfinder shows no camera"));
    let drawn = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let handler = paintable.connect_invalidate_contents({
        let drawn = drawn.clone();
        move |_| drawn.set(drawn.get() + 1)
    });
    until("the viewfinder draws on after the recording", || {
        drawn.get() > 0
    });
    paintable.disconnect(handler);
}

/// Records about two seconds of `video` with the test microphone's sound
/// to `path` through `window`'s pipeline: what a player reads of it, its
/// container and codecs.
fn recorded_as(window: &window::Window, path: &Path, video: &Recording) -> (String, Vec<String>) {
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let microphone = (TESTED.microphone)(None).unwrap_or_else(|error| panic!("{}", said(&error)));
    pipeline
        .record(path, Some(microphone), video)
        .unwrap_or_else(|error| panic!("{}: {}", video.row.encoder.element, said(&error)));
    recorded_for(window, 2);
    let counted = pipeline
        .recorded()
        .unwrap_or_else(|| panic!("{} records", video.row.encoder.element));
    pipeline.stop_recording();
    until("the video is finished", || !pipeline.is_recording());
    let (container, codecs, length) = discovered(path);
    // At least as long as its time said at its stop. How much longer is
    // the machine's: its sound begins as the recording does, its picture
    // with the first frame the encoder takes, and the stop comes as the
    // test's thread is given a processor -- a bound on it failed at 4.7 s
    // on a starved processor (row 7 of the flakes stage, 2026-12-25).
    // That its time begins at its first frame, not at the camera's
    // start, is read from the frames' times
    // (`a_recording_s_time_counts_no_frame_its_branch_dropped`,
    // `an_mp4_video_cut_off_while_it_records_plays_up_to_its_last_fragment`).
    assert!(
        length >= counted.mseconds(),
        "{}: {length} ms of a video whose time said {counted}, its streams {:?}",
        video.row.encoder.element,
        streams(path, video.container())
    );
    (container, codecs)
}

/// The caps a player reads a file of `container` as.
fn container_caps(container: Container) -> &'static str {
    match container {
        Container::Mp4 => "video/quicktime",
        Container::WebM => "video/webm",
        other => panic!("no row records in {other:?}"),
    }
}

/// The caps a player reads a sound of `sound` as.
fn sound_caps(sound: SoundCodec) -> &'static str {
    match sound {
        SoundCodec::Aac => "audio/mpeg",
        SoundCodec::Opus => "audio/x-opus",
        other => panic!("no row records sound in {other:?}"),
    }
}

/// Every encoder of the catalogue's table whose elements the machine has
/// records a whole video in its container and codec, with its container's
/// sound, at the settings the model gives it: libvpx's VP9 and SVT-AV1's
/// AV1 on the build machines, the graphics processor's too where a VA-API
/// driver is installed.
fn every_encoder() {
    let root = scratch("encoders-");
    let window = opened(places(root.path()), &[FRONT]);
    let present = |element: &str| gstreamer::ElementFactory::find(element).is_some();
    let mut recorded = Vec::new();
    for row in recording::ROWS {
        if !row.needs().into_iter().all(present) {
            continue;
        }
        let pipeline = window
            .pipeline()
            .unwrap_or_else(|| panic!("the camera shows"));
        let sound = row.sound(present(SoundCodec::Aac.encoder()));
        let video = recording_of(row, sound, &pipeline, 2);
        let path = root
            .path()
            .join(format!("{}.{}", row.encoder.element, extension(row)));
        let mut codecs = vec![
            sound_caps(sound).to_owned(),
            row.encoder.codec.caps().to_owned(),
        ];
        codecs.sort();
        assert_eq!(
            recorded_as(&window, &path, &video),
            (container_caps(row.container).to_owned(), codecs),
            "{}",
            row.encoder.element
        );
        recorded.push(row.encoder.element);
    }
    // libvpx, and SVT-AV1 of the bad set, which ci/tools.tsv installs.
    for element in ["vp9enc", "svtav1enc"] {
        assert!(recorded.contains(&element), "{element}: {recorded:?}");
    }
    closed(&window);
}

/// MP4 with AAC, the container and sound of H.264 on the graphics
/// processor, records whole and is read as such, with a picture codec MP4
/// holds that a build machine encodes without a graphics processor
/// (SVT-AV1's AV1, through its parser): the branch builds every container
/// with every sound alike.
fn mp4_with_aac() {
    let root = scratch("mp4-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let present = |element: &str| gstreamer::ElementFactory::find(element).is_some();
    let row = Row {
        encoder: SVT_AV1,
        container: Container::Mp4,
    };
    let sound = row.sound(present(SoundCodec::Aac.encoder()));
    assert_eq!(
        sound,
        SoundCodec::Aac,
        "FFmpeg's AAC encoder, which ci/tools.tsv installs"
    );
    let video = recording_of(row, sound, &pipeline, 2);
    assert_eq!(
        recorded_as(&window, &root.path().join("video.mp4"), &video),
        (
            "video/quicktime".to_owned(),
            vec!["audio/mpeg".to_owned(), "video/x-av1".to_owned()]
        )
    );
    closed(&window);
}

/// The frames a recording's branch passes on from its queue before the
/// first is dropped there, as the queue drops what a branch that cannot
/// keep up is fed: a second of the test camera's.
const DROPPED: u32 = 30;

/// Drops the first `dropped` frames that leave the queue of the next
/// recording's branch added to `graph`, as the queue drops what an
/// encoder still starting is fed, each frame that left it counted in
/// `left`: the handler that does so, which the test disconnects once the
/// recording began. The branch is added to the camera's pipeline before
/// the tee feeds it, on the thread that records: the probe is in place
/// before its first frame.
fn dropping(
    graph: &gstreamer::Pipeline,
    dropped: u32,
    left: &std::sync::Arc<std::sync::atomic::AtomicU32>,
) -> glib::SignalHandlerId {
    let left = std::sync::Arc::clone(left);
    graph.connect_element_added(move |_, branch| {
        let queue = branch
            .pads()
            .into_iter()
            .find_map(|pad| pad.downcast::<gstreamer::GhostPad>().ok())
            .and_then(|entry| entry.target())
            .and_then(|pad| pad.parent_element())
            .unwrap_or_else(|| panic!("the recording's branch begins with its queue"));
        let passed = std::sync::Arc::clone(&left);
        queue
            .static_pad("src")
            .unwrap_or_else(|| panic!("the queue's pad"))
            .add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
                if passed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < dropped {
                    gstreamer::PadProbeReturn::Drop
                } else {
                    gstreamer::PadProbeReturn::Ok
                }
            });
    })
}

/// A video's sound and picture begin together, within a frame of each
/// other, in `WebM` with Opus and in MP4 with AAC, whether or not the
/// branch dropped its first frames while its encoder started: the sound
/// begins with the first frame the encoder took, not as the recording
/// began (2026-12-25: SVT-AV1's start cost a video up to its first 0.9 s
/// of picture, which its sound kept).
fn sound_and_picture_together() {
    let root = scratch("together-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let graph = shown_graph(&window);
    let rate = pipeline.choice().rate;
    let frame = gstreamer::ClockTime::from_nseconds(
        gstreamer::ClockTime::SECOND.nseconds() * u64::from(rate.denominator)
            / u64::from(rate.numerator.max(1)),
    );
    let av1 = Row {
        encoder: SVT_AV1,
        container: Container::Mp4,
    };
    for (row, sound) in [(LIBVPX, SoundCodec::Opus), (av1, SoundCodec::Aac)] {
        for dropped in [0, DROPPED] {
            let path = root.path().join(format!(
                "{}-{dropped}.{}",
                row.encoder.element,
                extension(row)
            ));
            let video = recording_of(row, sound, &pipeline, 2);
            let microphone =
                (TESTED.microphone)(None).unwrap_or_else(|error| panic!("{}", said(&error)));
            let added = dropping(&graph, dropped, &std::sync::Arc::default());
            pipeline
                .record(&path, Some(microphone), &video)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            graph.disconnect(added);
            recorded_for(&window, 2);
            pipeline.stop_recording();
            until("the video is finished", || !pipeline.is_recording());
            let streams = streams(&path, row.container);
            let begins = |kind: &str| {
                streams
                    .iter()
                    .find(|(caps, _, _)| caps.starts_with(kind))
                    .map_or_else(
                        || panic!("{}: no {kind} in {streams:?}", path.display()),
                        |(_, begins, _)| *begins,
                    )
            };
            let (picture, sound) = (begins("video/"), begins("audio/"));
            assert!(
                picture.max(sound) - picture.min(sound) <= frame,
                "{}: the picture begins at {picture}, the sound at {sound} ({streams:?})",
                path.display()
            );
        }
    }
    closed(&window);
}

/// Each stream a player reads from the file of `container` at `path`: its
/// caps' name, when its first buffer begins and when its last ends.
fn streams(
    path: &Path,
    container: Container,
) -> Vec<(String, gstreamer::ClockTime, gstreamer::ClockTime)> {
    let demuxer = match container {
        Container::Mp4 => "qtdemux",
        Container::WebM | Container::Matroska => "matroskademux",
        other => panic!("the camera records no {other:?}"),
    };
    let graph = gstreamer::parse::launch(&format!(
        "filesrc location=\"{}\" ! {demuxer} name=demuxer",
        path.display()
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .downcast::<gstreamer::Pipeline>()
    .unwrap_or_else(|_| panic!("a pipeline"));
    let begun = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(
        String,
        gstreamer::ClockTime,
        gstreamer::ClockTime,
    )>::new()));
    let demuxer = graph
        .by_name("demuxer")
        .unwrap_or_else(|| panic!("the demuxer"));
    demuxer.connect_pad_added({
        let graph = graph.downgrade();
        let begun = std::sync::Arc::clone(&begun);
        move |_, pad| {
            let Some(graph) = graph.upgrade() else {
                return;
            };
            // A sink that does not hold the pipeline in its preroll: the
            // demuxer feeds every stream from one thread, and a sink
            // prerolled on one stream would wait for the others.
            let sink = gstreamer::ElementFactory::make("fakesink")
                .property("sync", false)
                .property("async", false)
                .build()
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            graph
                .add(&sink)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            let taken = sink
                .static_pad("sink")
                .unwrap_or_else(|| panic!("the fake sink's pad"));
            let begun = std::sync::Arc::clone(&begun);
            let index = std::sync::atomic::AtomicUsize::new(usize::MAX);
            taken.add_probe(gstreamer::PadProbeType::BUFFER, move |pad, info| {
                let Some(buffer) = info.buffer() else {
                    return gstreamer::PadProbeReturn::Ok;
                };
                let Some(at) = buffer.pts() else {
                    return gstreamer::PadProbeReturn::Ok;
                };
                let end = at + buffer.duration().unwrap_or(gstreamer::ClockTime::ZERO);
                let mut begun = begun
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(stream) = begun.get_mut(index.load(std::sync::atomic::Ordering::SeqCst))
                {
                    stream.2 = stream.2.max(end);
                    return gstreamer::PadProbeReturn::Ok;
                }
                let kind = pad
                    .current_caps()
                    .and_then(|caps| {
                        caps.structure(0)
                            .map(|structure| structure.name().to_string())
                    })
                    .unwrap_or_default();
                index.store(begun.len(), std::sync::atomic::Ordering::SeqCst);
                begun.push((kind, at, end));
                gstreamer::PadProbeReturn::Ok
            });
            pad.link(&taken)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            sink.sync_state_with_parent()
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    });
    let bus = graph.bus().unwrap_or_else(|| panic!("a pipeline's bus"));
    let ended = graph.set_state(gstreamer::State::Playing).map(|_| {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
    });
    let _ = graph.set_state(gstreamer::State::Null);
    match ended
        .as_ref()
        .map(|message| message.as_ref().map(|message| message.view()))
    {
        Ok(Some(gstreamer::MessageView::Eos(_))) => begun
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        Ok(Some(gstreamer::MessageView::Error(error))) => {
            panic!("{}: {}", path.display(), said(&error.error()))
        }
        Ok(_) => panic!("{}: not read to its end in time", path.display()),
        Err(error) => panic!("{}: {}", path.display(), said(error)),
    }
}

/// A recording's time is that of the frames its file holds: those its
/// branch drops behind its entry, before the encoder -- a machine that
/// cannot keep up, the branch's first second here -- count for nothing,
/// so that a video whose time says two seconds plays two seconds. A time
/// counted as the frames entered the branch said two seconds for a file
/// of 0.87 s on a starved processor (row 7 of the flakes stage,
/// 2026-12-25). The file's time begins at the first frame it holds, at
/// zero, not with the camera, which ran three seconds before.
fn dropped_frames() {
    let root = scratch("dropped-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    running(3);
    let graph = shown_graph(&window);
    let added = dropping(&graph, DROPPED, &std::sync::Arc::default());
    let path = root.path().join("dropped.webm");
    let video = recording_of(LIBVPX, SoundCodec::Opus, &pipeline, 2);
    pipeline
        .record(&path, None, &video)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    graph.disconnect(added);
    recorded_for(&window, 2);
    let counted = pipeline
        .recorded()
        .unwrap_or_else(|| panic!("the video records"));
    pipeline.stop_recording();
    until("the video is finished", || !pipeline.is_recording());
    let (_, codecs, length) = discovered(&path);
    assert_eq!(codecs, ["video/x-vp9"]);
    // A file runs from its first frame to the end of its last, a frame's
    // time beyond the frames counted.
    assert!(
        length >= counted.mseconds(),
        "{length} ms of a video whose time said {counted}"
    );
    let times = demuxed(&path, Container::WebM).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(times.first(), Some(&gstreamer::ClockTime::ZERO));
    closed(&window);
}

/// A video stopped once frames entered its branch, but before its encoder
/// took one -- each dropped on its way, as a frame held until the sound
/// begins is -- has no picture: its failure is shown, its time stood at
/// nought, and it leaves no file (2026-12-25: its end finished a file
/// without a frame, the microphone silent for its first seconds).
fn unframed() {
    let root = scratch("unframed-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let graph = shown_graph(&window);
    let left = std::sync::Arc::default();
    let added = dropping(&graph, u32::MAX, &left);
    started(&window);
    graph.disconnect(added);
    until("a frame entered the video's branch", || {
        left.load(std::sync::atomic::Ordering::SeqCst) > 0
    });
    assert_eq!(pipeline.recorded(), None);
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// The times of the picture's frames a player reads from the file of
/// `container` at `path`, in order, or why a player cannot read it.
fn demuxed(path: &Path, container: Container) -> Result<Vec<gstreamer::ClockTime>, String> {
    let demuxer = match container {
        Container::Mp4 => "qtdemux",
        Container::WebM | Container::Matroska => "matroskademux",
        other => panic!("the camera records no {other:?}"),
    };
    let graph = gstreamer::parse::launch(&format!(
        "filesrc location=\"{}\" ! {demuxer} ! queue ! fakesink name=end sync=false",
        path.display()
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .downcast::<gstreamer::Pipeline>()
    .unwrap_or_else(|_| panic!("a pipeline"));
    let times = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    graph
        .by_name("end")
        .and_then(|end| end.static_pad("sink"))
        .unwrap_or_else(|| panic!("the fake sink's pad"))
        .add_probe(gstreamer::PadProbeType::BUFFER, {
            let times = std::sync::Arc::clone(&times);
            move |_, info| {
                if let Some(time) = info.buffer().and_then(|buffer| buffer.pts()) {
                    times
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(time);
                }
                gstreamer::PadProbeReturn::Ok
            }
        });
    let bus = graph.bus().unwrap_or_else(|| panic!("a pipeline's bus"));
    let ended = graph.set_state(gstreamer::State::Playing).map(|_| {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
    });
    let _ = graph.set_state(gstreamer::State::Null);
    match ended
        .as_ref()
        .map(|message| message.as_ref().map(|message| message.view()))
    {
        Ok(Some(gstreamer::MessageView::Eos(_))) => Ok(times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()),
        Ok(Some(gstreamer::MessageView::Error(error))) => Err(said(&error.error())),
        Ok(_) => Err("not read to its end in time".to_owned()),
        Err(error) => Err(said(error)),
    }
}

/// An MP4 video cut off while it records -- the power gone, the
/// Camera killed -- plays up to its last whole fragment, from its first
/// frame at the time zero: its file is written in fragments of a second,
/// each readable alone, and its time begins with the recording, not with
/// the camera, which ran three seconds before. What is on the disk is
/// copied, as a cut leaves it, until a copy holds a whole fragment --
/// behind the encoder's delay, a few seconds in.
fn mp4_cut_off() {
    let root = scratch("mp4-cut-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    running(3);
    let row = Row {
        encoder: SVT_AV1,
        container: Container::Mp4,
    };
    let video = recording_of(row, SoundCodec::Aac, &pipeline, 2);
    let path = root.path().join("video.mp4");
    pipeline
        .record(&path, None, &video)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let cut = root.path().join("cut.mp4");
    // Bounded by the video recorded, a second more each time, never by
    // the clock (§5d rule 44 deadlines).
    let mut seconds = 0;
    let times = loop {
        seconds += 1;
        recorded_for(&window, seconds);
        std::fs::copy(&path, &cut).unwrap_or_else(|error| panic!("{}", said(&error)));
        // A fragment of a second: its last frame's time a frame short of
        // it.
        match demuxed(&cut, Container::Mp4) {
            Ok(times)
                if times
                    .first()
                    .zip(times.last())
                    .is_some_and(|(first, last)| last.mseconds() - first.mseconds() >= 900) =>
            {
                break times;
            }
            read => assert!(
                seconds < Timeout::Answer.duration().as_secs(),
                "no whole fragment on the disk after {seconds} s of video: {read:?}"
            ),
        }
    };
    assert!(
        pipeline.is_recording(),
        "the copies were made while it records"
    );
    pipeline.stop_recording();
    until("the video is finished", || !pipeline.is_recording());
    assert!(
        times.first().is_some_and(|first| first.mseconds() < 500),
        "the first frame at {:?}",
        times.first()
    );
    closed(&window);
}

/// Verifies: R4.3, R15.3. Technique: scenario. Oracle: specification.
///
/// A video as it starts: its time shown over the picture, 24 pixels above
/// the bottom bar and clear of the round stop button, the shutter a stop
/// button and the modes out of reach.
///
/// The time shown is how long the recorded frames run, not the clock's
/// seconds: the camera's frames are held from before the start, so every
/// tick of the window's clock shows 0:00 while the picture is drawn. The
/// hold stays below the stall's bound (`pipeline::STALL_FLOOR`, 5 s for the
/// test camera's 30 frames a second): a camera held past it fails, which
/// the state says before the hold ends.
fn recording_shown() {
    let root = scratch("recording-shown-");
    let window = opened(places(root.path()), &[FRONT]);
    act(&window, "win.mode", Some(&"video".to_variant()));
    let held = provider::held();
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Recording);
    assert!(part::<gtk::Revealer>(&window, "recording_revealer").reveals_child());
    let label: gtk::Label = part(&window, "recording_label");
    assert!(label.is_visible());
    let shutter: gtk::Button = part(&window, "shutter");
    assert_eq!(
        shutter.tooltip_text().as_deref(),
        Some(translated(messages::STOP_RECORDING).as_str())
    );
    assert!(shutter.has_css_class("recording"));
    assert!(!part::<adw::ToggleGroup>(&window, "mode_toggles").is_sensitive());
    // Laid out, the time's lower edge is 24 pixels above the bar's upper
    // one, which the toolbar view tells, and it lies above the stop
    // button.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let toolbar: adw::ToolbarView = part(&window, "toolbar");
    let content = bounds(&toolbar, &window);
    let bar_top =
        f64::from(content.y() + content.height()) - f64::from(toolbar.bottom_bar_height());
    let time = bounds(&label, &window);
    let time_bottom = f64::from(time.y() + time.height());
    #[expect(
        clippy::float_cmp,
        reason = "a laid-out edge is a whole number of pixels, which an f64 holds exactly"
    )]
    let above = time_bottom == bar_top - 24.0;
    assert!(
        above,
        "the time ends at {time_bottom}, the bar begins at {bar_top}"
    );
    assert!(time_bottom <= f64::from(bounds(&shutter, &window).y()));
    assert_eq!(label.label(), "0\u{2236}00");
    drawn_and_named(&window, "recording");
    let quiet = held.last_frame_left().elapsed();
    assert_eq!(
        window.state(),
        State::Recording,
        "the camera's frames were held {quiet:?}, past the stall's bound of {:?}",
        atomos_camera::pipeline::STALL_FLOOR
    );
    drop(held);
    recorded_for(&window, 0);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    assert!(!part::<gtk::Revealer>(&window, "recording_revealer").reveals_child());
    closed(&window);
}

/// A window closed while it records waits for the video's end of stream,
/// and the video plays.
fn closed_recording() {
    let root = scratch("closing-");
    let window = opened(places(root.path()), &[FRONT]);
    started(&window);
    recorded_for(&window, 1);
    window.close();
    assert!(window.is_visible());
    // Closed again while it finishes, it waits all the same.
    window.close();
    assert!(window.is_visible());
    until("the window closes", || !window.is_visible());
    window.destroy();
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs.len(), 2);
    assert!(length >= 500, "{length} ms");
}

/// The pipeline the camera's viewfinder `sink` is in.
pub(crate) fn graph_of(sink: gstreamer::Element) -> gstreamer::Pipeline {
    std::iter::successors(Some(sink.upcast::<gstreamer::Object>()), |object| {
        object.parent()
    })
    .last()
    .and_then(|top| top.downcast::<gstreamer::Pipeline>().ok())
    .unwrap_or_else(|| panic!("the viewfinder is in no pipeline"))
}

/// The pipeline of the camera `window` shows, held by the test so that it
/// outlives the window and its state can be read.
pub(crate) fn shown_graph(window: &window::Window) -> gstreamer::Pipeline {
    graph_of(window.pipeline().map_or_else(
        || panic!("the camera shows"),
        |pipeline| pipeline.viewfinder().clone(),
    ))
}

/// Whether `graph` is stopped, with no change of its state under way but
/// one to `NULL` again. The Camera stops a camera it gives up as it lets go
/// of it as well (`Pipeline`'s drop): that second change finds the
/// pipeline at `NULL` and posts nothing, its bus flushing, but names
/// `NULL` its pending state while it runs. A look in it that asked for no
/// pending state at all found the pipeline not stopped, and nothing told
/// of the change's end: the stop of a destroyed window's camera was found
/// late at its bound (row 7 of the flakes stage, 2026-12-25), and an
/// instrumented run saw that state in 5 of 240 stops.
fn stopped(graph: &gstreamer::Pipeline) -> bool {
    graph.current_state() == gstreamer::State::Null
        && matches!(
            graph.pending_state(),
            gstreamer::State::VoidPending | gstreamer::State::Null
        )
}

/// Runs the main loop until `graph` is stopped. The stop runs on
/// `GStreamer`'s thread, and once the window is gone nothing of it is
/// dispatched on the main context: a thread of the test's hears each
/// message the pipeline posts, blocks in the pipeline's own wait for a
/// change of its state under way to end -- its last, to `NULL`, posts
/// nothing, its bus flushing by then -- and announces the stop once the
/// pipeline is stopped ([`announce`]). An idle it asked for by
/// `MainContext::invoke` was no announcement: where no thread owns the
/// context -- the main thread between two of its wait's looks -- `invoke`
/// runs the function at once on the calling thread and attaches nothing,
/// and the wait's next poll was woken by its bound alone (the stop of a
/// destroyed window's camera found late at its bound under load,
/// 2026-12-25).
pub(crate) fn until_stopped(graph: &gstreamer::Pipeline) {
    let bus = graph
        .bus()
        .unwrap_or_else(|| panic!("a pipeline has its bus"));
    let (posted, heard) = std::sync::mpsc::channel();
    bus.set_sync_handler(move |_, _| {
        let _ = posted.send(());
        gstreamer::BusSyncReply::Pass
    });
    let watched = graph.clone();
    let told = std::thread::spawn(move || {
        let bound = atomos_testkit::timeout::Timeout::Answer.duration();
        loop {
            let _ = watched.state(gstreamer::ClockTime::from_seconds(bound.as_secs()));
            if stopped(&watched) || heard.recv_timeout(bound).is_err() {
                break;
            }
        }
        announce();
    });
    until("the camera stops", || stopped(graph));
    told.join()
        .unwrap_or_else(|_| panic!("the thread that watched the stop panicked"));
    bus.unset_sync_handler();
}

/// `window` destroyed rather than closed, and freed.
fn destroy(window: window::Window) {
    let gone = window.downgrade();
    window.destroy();
    drop(window);
    until("the window is freed", || gone.upgrade().is_none());
}

/// A window destroyed rather than closed while its camera plays: the
/// camera's pipeline is stopped as the window lets go of it, before its
/// elements are freed. One let go of while it plays is disposed under its
/// streaming threads, which `GStreamer` says as critical and which may end
/// the process. The stop is `GStreamer`'s thread's, so it is waited for.
fn destroyed() {
    let root = scratch("destroyed-");
    let window = opened(places(root.path()), &[FRONT]);
    let graph = shown_graph(&window);
    // The first frame is drawn before a live pipeline may have told its
    // state change complete: its playing is waited for.
    until("the camera plays", || {
        graph.current_state() == gstreamer::State::Playing
    });
    destroy(window);
    until_stopped(&graph);
}

/// A window destroyed rather than closed while it records gives its camera
/// up as a closed one does: the video is finished, and plays, and the
/// camera stops once it is.
fn destroyed_recording() {
    let root = scratch("destroyed-recording-");
    let window = opened(places(root.path()), &[FRONT]);
    let graph = shown_graph(&window);
    started(&window);
    recorded_for(&window, 1);
    destroy(window);
    until_stopped(&graph);
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs.len(), 2);
    assert!(length >= 500, "{length} ms");
}

/// A window destroyed while its camera's start still waits, as
/// `PipeWire`'s source waits for its link within its start: the camera is
/// stopped once that start is done -- the stop waits for it -- and the
/// start does not leave it playing.
fn destroyed_while_starting() {
    let root = scratch("destroyed-starting-");
    provider::hold_starts(true);
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until(
        "the camera's source waits in its start",
        provider::start_waits,
    );
    let graph = shown_graph(&window);
    destroy(window);
    assert!(provider::start_waits(), "the source still waits");
    provider::hold_starts(false);
    until_stopped(&graph);
    running(1);
    assert!(stopped(&graph), "{:?}", graph.current_state());
    assert_eq!(provider::source_state(), gstreamer::State::Null);
}

/// How many pipelines [`let_go_before_its_start`] lets go of.
const LET_GO: usize = 100;

/// A pipeline let go of at once after it was asked to play -- a camera
/// chosen and given up within one turn of the main loop -- never plays
/// after its stop, whichever of the two changes `GStreamer`'s threads take
/// first: a start not yet begun is not begun.
fn let_go_before_its_start() {
    // `GStreamer` started first in this target's main.
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", said(&error)));
    let choice = Choice {
        encoding: Encoding::Raw,
        format: Some("I420".to_owned()),
        width: 640,
        height: 480,
        rate: Rate {
            numerator: 30,
            denominator: 1,
        },
    };
    let graphs: Vec<gstreamer::Pipeline> = (0..LET_GO)
        .map(|_| {
            let source = gstreamer::parse::bin_from_description(
                "videotestsrc is-live=true pattern=colors",
                true,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            let pipeline = Pipeline::new(
                source.upcast_ref(),
                &choice,
                None,
                &[],
                Orientation::default(),
                |_| {},
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            let graph = graph_of(pipeline.viewfinder().clone());
            pipeline.play();
            drop(pipeline);
            graph
        })
        .collect();
    // Each stop is heard where it happens, on `GStreamer`'s thread: a wait
    // on their states alone was woken by its bound once the last stop
    // ended after the main context's last dispatch (row 7 of the flakes
    // stage, 2026-12-25).
    for graph in &graphs {
        until_stopped(graph);
    }
    // Long enough for a start still queued to have run.
    running(1);
    let playing: Vec<gstreamer::State> = graphs
        .iter()
        .filter(|graph| !stopped(graph))
        .map(gstreamer::prelude::ElementExtManual::current_state)
        .collect();
    assert_eq!(playing, Vec::new(), "of {LET_GO}");
}

/// A camera unplugged while it records: the video is finished all the
/// same, and plays.
fn unplugged_recording() {
    let root = scratch("unplugged-");
    let window = opened(places(root.path()), &[FRONT]);
    started(&window);
    recorded_for(&window, 1);
    provider::plug(&[]);
    until("no camera is left", || window.state() == State::Absent);
    // The camera given up finishes its video on its own, and the gallery
    // shows it once it is written.
    until("the video of the camera given up is finished", || {
        window.gallery().is_some()
    });
    let written = files(&root.path().join("Videos"));
    assert_eq!(
        window.gallery().map(|capture| capture.path),
        written.first().cloned()
    );
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs.len(), 2);
    assert!(length >= 500, "{length} ms");
    closed(&window);
}

/// A camera whose frames stop while it records -- held back at its source,
/// as a camera that hangs holds them -- fails once its bound passed since
/// its last frame (`pipeline::stall_bound`): the failure's page shows
/// instead of a viewfinder that stands still, and the video keeps the
/// frames it took. The held source neither errs nor ends: the bound is
/// what ends the wait, which no load makes shorter.
fn stalled_recording() {
    let root = scratch("stalled-");
    let window = opened(places(root.path()), &[FRONT]);
    let rate = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"))
        .choice()
        .rate;
    started(&window);
    // A second of frames taken: a video whose encoder took none ends at
    // once, with nothing to finish.
    recorded_for(&window, 1);
    // The last frame let pass left the source before it reached the tee,
    // where the camera's last frame is timed: the failure, a bound after
    // that, comes no sooner than a bound after it left -- whatever the
    // load, as the instant is the source's own.
    let held = provider::held();
    let stopped = held.last_frame_left();
    until("the camera that sends no frame fails", || {
        window.state() == State::Failed
    });
    let bound = atomos_camera::pipeline::stall_bound(rate);
    assert!(
        stopped.elapsed() >= bound,
        "failed {:?} after the frames stopped, before its bound of {bound:?}",
        stopped.elapsed()
    );
    assert_eq!(window.page(), "failed");
    assert!(window.pipeline().is_none());
    // The camera given up finishes its video with the frames it took: the
    // gallery's once it is.
    until("the video is finished", || window.gallery().is_some());
    let written = files(&root.path().join("Videos"));
    assert_eq!(
        window.gallery().map(|capture| capture.path),
        written.first().cloned()
    );
    let (container, codecs, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs.len(), 2);
    assert!(length >= 500, "{length} ms");
    drop(held);
    closed(&window);
}

/// A camera given up while it records -- unplugged, its video finishing
/// -- fails no more, though its frames stopped: its sound never ends, so
/// the video finishes only at `pipeline::FINISHING` after the camera was
/// given up, past the stall's bound since its last frame. The camera
/// plugged in again meanwhile streams on: a stall said of the camera given
/// up would fail the window, and stop the camera it shows now.
fn retired_stall() {
    let root = scratch("retired-stall-");
    let devices = Devices {
        microphone: endless,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    let rate = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"))
        .choice()
        .rate;
    // The check, were it left, comes due while the video finishes.
    assert!(atomos_camera::pipeline::stall_bound(rate) <= atomos_camera::pipeline::FINISHING);
    started(&window);
    // A video whose encoder took no frame yet ends at once, with nothing
    // to finish; without a sound, the picture begins after
    // `pipeline::STALL_FLOOR` of its frames.
    until("the video's first frame is taken", || {
        window
            .pipeline()
            .is_some_and(|pipeline| pipeline.recorded().is_some())
    });
    let held = provider::held();
    provider::plug(&[]);
    until("no camera is left", || window.state() == State::Absent);
    provider::plug(&[FRONT]);
    streaming(&window);
    let shown = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera plugged in again shows"));
    toasted(&window, &translated(messages::VIDEO_FAILED));
    assert!(held.last_frame_left().elapsed() >= atomos_camera::pipeline::FINISHING);
    assert_eq!(window.state(), State::Viewing);
    assert!(
        window
            .pipeline()
            .is_some_and(|now| Rc::ptr_eq(&now, &shown))
    );
    drop(held);
    closed(&window);
}

/// A microphone `GStreamer` cannot make.
fn missing(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("atomosnosuchsource").build()
}

/// A video whose microphone cannot be made is said, and the file reserved
/// for it given back.
fn no_microphone() {
    let root = scratch("microphone-");
    let devices = Devices {
        microphone: missing,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::VIDEO_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// A microphone whose sound server does not answer, as `pulsesrc` is in a
/// session without one: it refuses its first state.
fn unanswered(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("pulsesrc")
        .property("server", "unix:/nonexistent/atomos-test-sound-server")
        .build()
}

/// A video whose microphone reaches no sound server is said as that --
/// the pipeline names the microphone, not the file, in the journal as an
/// error -- and leaves no file.
fn unanswered_microphone() {
    let root = scratch("unanswered-");
    let devices = Devices {
        microphone: unanswered,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let video = recording_of(LIBVPX, SoundCodec::Opus, &pipeline, 1);
    let microphone = unanswered(None).unwrap_or_else(|error| {
        panic!(
            "pulsesrc, which ci/host-setup.sh installs: {}",
            said(&error)
        )
    });
    let path = root.path().join("unanswered.webm");
    let refused = pipeline.record(&path, Some(microphone), &video);
    assert!(
        matches!(refused, Err(atomos_camera::pipeline::Error::Microphone(_))),
        "{refused:?}"
    );
    assert!(!pipeline.is_recording());
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let unreached = format!(
        "{}: the microphone could not reach the sound server",
        messages::VIDEO_FAILED.identifier
    );
    let failure = journal::awaited(Sought::Failure(&unreached));
    assert_eq!(failure.priority, Priority::Error);
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// A picture still being written when its camera is given up -- the
/// window closed, the camera unplugged or failed -- is no whole picture:
/// its file is taken back, and the person is told.
fn cut_picture() {
    let root = scratch("cut-");
    let window = opened(places(root.path()), &[FRONT]);
    // The picture is started, and the window closed before the main
    // context hears that it is written.
    window.shutter();
    assert_eq!(files(&root.path().join("Pictures")).len(), 1);
    window.close();
    assert_eq!(
        files(&root.path().join("Pictures")),
        Vec::<std::path::PathBuf>::new()
    );
    toasted(&window, &translated(messages::PICTURE_FAILED));
    let cut = format!(
        "{}: the picture was cut off",
        messages::PICTURE_FAILED.identifier
    );
    let failure = journal::awaited(Sought::Failure(&cut));
    assert_eq!(failure.priority, Priority::Error);
    window.destroy();
    super::drained();
}

/// The pipeline asked directly: a branch whose file cannot be opened does
/// not start and is taken away, a second video while one records is
/// refused, and a picture whose file fails as it is written is said; that
/// picture and a video stopped before its first frame are said in a toast
/// and in the journal as an error.
fn refusals() {
    let root = scratch("refusals-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    assert!(format!("{pipeline:?}").starts_with("Pipeline"));
    let video = recording_of(LIBVPX, SoundCodec::Opus, &pipeline, 1);
    let microphone =
        || Some((TESTED.microphone)(None).unwrap_or_else(|error| panic!("{}", said(&error))));
    // A picture whose file cannot be opened is refused at once.
    let unwritten = pipeline.photograph(root.path(), JPEG.0, JPEG.1);
    assert!(
        matches!(unwritten, Err(atomos_camera::pipeline::Error::State(_))),
        "{unwritten:?}"
    );
    let unopened = pipeline.record(root.path(), microphone(), &video);
    assert!(
        matches!(unopened, Err(atomos_camera::pipeline::Error::Unopened(_))),
        "{unopened:?}"
    );
    assert!(!pipeline.is_recording());
    // A video stopped before its first frame has nothing to finish: it is
    // said at once, and leaves no file. Its frames are withheld at the
    // tee's pad it takes, while the camera streams on to the viewfinder:
    // the camera's own frames held instead fail the camera once they are
    // held for its stall's bound (`pipeline::stall_bound`, 5 s here),
    // which a loaded machine passed between the hold and the toast
    // (2026-12-25, the flakes stage's row 7). That failure is
    // `stalled_recording`'s; the states this video takes the window
    // through are judged by their order, whatever the time between them.
    let withheld = withheld_from_videos(&window);
    let states = shown_states(&window);
    started(&window);
    // While no frame comes, the video's counter stands at nought, however
    // long the recording runs: its time is its frames', never the
    // pipeline's clock, which runs on (2026-12-23). Two and a half seconds
    // pass at least one of the window's ticks, each a second apart.
    atomos_desktop_testkit::wait::ran_for(std::time::Duration::from_millis(2_500));
    assert_eq!(pipeline.recorded(), None);
    assert_eq!(
        part::<gtk::Label>(&window, "recording_label").label(),
        "0\u{2236}00"
    );
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let unbegun = format!(
        "{}: the video was stopped before its first frame",
        messages::VIDEO_FAILED.identifier
    );
    let failure = journal::awaited(Sought::Text(&unbegun));
    assert_eq!(failure.priority, Priority::Error);
    assert_eq!(
        states.taken(),
        [State::Viewing, State::Recording, State::Viewing]
    );
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    drop(withheld);
    started(&window);
    let again = pipeline.record(&root.path().join("again.webm"), microphone(), &video);
    assert!(
        matches!(again, Err(atomos_camera::pipeline::Error::Recording)),
        "{again:?}"
    );
    recorded_for(&window, 1);
    act(&window, "win.shutter", None);
    // Asked again while its end is on its way, the recording waits for it.
    pipeline.stop_recording();
    until("the video is finished", || window.state() == State::Viewing);
    assert_eq!(files(&root.path().join("Videos")).len(), 1);
    pipeline
        .photograph(Path::new("/dev/full"), JPEG.0, JPEG.1)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    toasted(&window, &translated(messages::PICTURE_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::PICTURE_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    assert!(Path::new("/dev/full").exists());
    // A picture still being written when the window closes is cut with the
    // camera.
    let cut = root.path().join("cut.jpeg");
    pipeline
        .photograph(&cut, JPEG.0, JPEG.1)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    closed(&window);
}

/// The camera's stream withheld from the videos begun while it lives: the
/// tee's pad each video takes passes nothing on, while the camera streams
/// on to its viewfinder.
struct Withheld {
    /// The camera's tee.
    tee: gstreamer::Element,
    /// The handler of the tee's pads made.
    made: Option<glib::SignalHandlerId>,
}

impl Drop for Withheld {
    fn drop(&mut self) {
        if let Some(made) = self.made.take() {
            self.tee.disconnect(made);
        }
    }
}

/// Withholds the stream of the camera `window` shows from the videos begun
/// from now on, as a camera that sends no frame does. The tee's pad a
/// video takes is made before it is linked (`Pipeline::record`), and
/// `pad-added` is said on the thread that makes it: the probe is in place
/// before anything can pass the pad, and the video's counter, its
/// entry's, never sees a frame. The stream's events are withheld with its
/// frames: a pad sends its sticky events -- the caps among them -- before
/// the next frame it is given, which a camera that sends none never
/// gives; a branch given the events alone left a file (2026-12-25).
fn withheld_from_videos(window: &window::Window) -> Withheld {
    let tee = shown_graph(window)
        .children()
        .into_iter()
        .find(|element| {
            element
                .factory()
                .is_some_and(|factory| factory.name() == "tee")
        })
        .unwrap_or_else(|| panic!("the camera's pipeline has a tee"));
    let made = tee.connect_pad_added(|_, pad| {
        let _ = pad.add_probe(gstreamer::PadProbeType::DATA_DOWNSTREAM, |_, _| {
            gstreamer::PadProbeReturn::Drop
        });
    });
    Withheld {
        tee,
        made: Some(made),
    }
}

/// The window's states, in the order its widgets show them: the state is
/// no property of the window's whose change could be watched, and each
/// change between the camera's own states and a failure turns its page,
/// and each into or out of a recording its recording's time
/// (`Window::shown`).
struct ShownStates {
    /// The widgets watched, each with its handler.
    watched: Vec<(gtk::Widget, glib::SignalHandlerId)>,
    /// The states shown, the window's at the start first, each change once.
    seen: Rc<RefCell<Vec<State>>>,
}

impl ShownStates {
    /// The states shown until now; the widgets are watched no more.
    fn taken(self) -> Vec<State> {
        for (widget, handler) in self.watched {
            widget.disconnect(handler);
        }
        self.seen.take()
    }
}

/// Watches the states `window` shows from now on ([`ShownStates`]).
fn shown_states(window: &window::Window) -> ShownStates {
    let seen = Rc::new(RefCell::new(vec![window.state()]));
    let widgets = [
        (
            part::<adw::ViewStack>(window, "stack").upcast::<gtk::Widget>(),
            "visible-child-name",
        ),
        (
            part::<gtk::Revealer>(window, "recording_revealer").upcast::<gtk::Widget>(),
            "reveal-child",
        ),
    ];
    let watched = widgets
        .into_iter()
        .map(|(widget, property)| {
            let handler = widget.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak]
                    window,
                    #[strong]
                    seen,
                    move |_, _| {
                        let state = window.state();
                        let mut seen = seen.borrow_mut();
                        if seen.last() != Some(&state) {
                            seen.push(state);
                        }
                    }
                ),
            );
            (widget, handler)
        })
        .collect();
    ShownStates { watched, seen }
}

/// The rows the journal said each video of the running test was begun
/// by, in order ([`recording::heard`]).
fn chosen_rows() -> Vec<Row> {
    journal::recorded()
        .entries
        .iter()
        .filter_map(|entry| recording::heard(&entry.text))
        .map(|chosen| chosen.row)
        .collect()
}

/// Drops, behind its queue, every frame the first recording's branch added
/// to `graph` hands on: its encoder is handed none. Its file is written to
/// as the first frame is dropped, as a muxer writes its header or the
/// sound's bytes, and its path told to `written`. The handler is to be
/// disconnected by the caller.
fn withholding_first(
    graph: &gstreamer::Pipeline,
    written: &std::sync::Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
) -> glib::SignalHandlerId {
    let branches = std::sync::atomic::AtomicU32::new(0);
    let written = std::sync::Arc::clone(written);
    graph.connect_element_added(move |_, branch| {
        if branches.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
            return;
        }
        let file = branch
            .downcast_ref::<gstreamer::Bin>()
            .and_then(|bin| {
                bin.iterate_recurse()
                    .into_iter()
                    .filter_map(Result::ok)
                    .find(|element| {
                        element
                            .factory()
                            .is_some_and(|factory| factory.name() == "filesink")
                    })
            })
            .map_or_else(
                || panic!("the recording's branch writes a file"),
                |sink| std::path::PathBuf::from(sink.property::<String>("location")),
            );
        written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(file.clone());
        let begun = std::sync::atomic::AtomicBool::new(false);
        branch
            .pads()
            .into_iter()
            .find_map(|pad| pad.downcast::<gstreamer::GhostPad>().ok())
            .and_then(|entry| entry.target())
            .and_then(|pad| pad.parent_element())
            .and_then(|queue| queue.static_pad("src"))
            .and_then(|pad| pad.peer())
            .unwrap_or_else(|| panic!("the recording's queue hands its frames on"))
            .add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
                if !begun.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    std::fs::write(&file, b"a muxer's header")
                        .unwrap_or_else(|error| panic!("{}", said(&error)));
                }
                gstreamer::PadProbeReturn::Drop
            });
    })
}

/// An encoder whose way hands it no frame while the branch is offered a
/// second of them gives way to the next of the machine's, said with why,
/// its file taken back whole though something was written to it, and the
/// window's next video passes it over (roadmap M22.753). A word that an
/// encoder took nothing which comes once it took a frame -- the frame on
/// its way as the bound was reached -- gives nothing up.
fn untaken_passed_over() {
    let root = scratch("untaken-");
    let window = opened(places(root.path()), &[FRONT]);
    let graph = shown_graph(&window);
    let first = std::sync::Arc::default();
    let added = withholding_first(&graph, &first);
    started(&window);
    until("the next encoder records", || chosen_rows().len() >= 2);
    graph.disconnect(added);
    recorded_for(&window, 1);
    // Said from within the recording's branch, as its watch says it.
    let sink = graph
        .iterate_recurse()
        .into_iter()
        .filter_map(Result::ok)
        .find(|element| {
            element
                .factory()
                .is_some_and(|factory| factory.name() == "filesink")
        })
        .unwrap_or_else(|| panic!("the video's branch writes its file"));
    let late = gstreamer::Structure::builder("atomos-camera-untaken")
        .field("offered", 30_u64)
        .build();
    assert!(
        sink.post_message(
            gstreamer::message::Application::builder(late)
                .src(&sink)
                .build()
        )
        .is_ok(),
        "the late word is posted"
    );
    recorded_for(&window, 2);
    assert_eq!(
        chosen_rows().len(),
        2,
        "the video recording is not given up"
    );
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    let rows = chosen_rows();
    let begins = format!(
        "a video by {} failed before its first frame (the encoder was handed none of ",
        rows[0].encoder.element
    );
    let warned = journal::recorded()
        .entries
        .into_iter()
        .find(|entry| entry.text.starts_with(&begins))
        .unwrap_or_else(|| panic!("the untaken encoder was not said: {begins}"));
    assert_eq!(warned.priority, Priority::Warning);
    let given_up = first
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| panic!("the first video's file was named"));
    assert!(!given_up.exists(), "{} is left", given_up.display());
    assert_eq!(files(&root.path().join("Videos")).len(), 1);
    // The frames are said: those the camera sent the viewfinder as the
    // mode changed, those the given-up video was sent and none of which
    // reached its encoder, and those of the next, which reached it.
    let counts: Vec<Counted> = journal::recorded()
        .entries
        .iter()
        .filter_map(|entry| heard_frames(&entry.text))
        .collect();
    assert!(
        counts
            .iter()
            .any(|counted| matches!(counted, Counted::Viewed { sent } if *sent > 0)),
        "{counts:?}"
    );
    assert!(
        counts.iter().any(|counted| matches!(
            counted,
            Counted::Recorded { sent, taken: 0 } if *sent > 0
        )),
        "{counts:?}"
    );
    assert!(
        counts.iter().any(|counted| matches!(
            counted,
            Counted::Recorded { sent, taken } if *taken > 0 && taken <= sent
        )),
        "{counts:?}"
    );
    started(&window);
    let rows = chosen_rows();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_ne!(rows[2], rows[0]);
    assert_eq!(rows[2], rows[1]);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    closed(&window);
}

/// Whether [`failing_once`] failed already.
static FAILED_ONCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A microphone that fails as its first sound comes, the first time it is
/// made; the tested one after.
fn failing_once(name: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    if FAILED_ONCE.swap(true, std::sync::atomic::Ordering::SeqCst) {
        tone(name)
    } else {
        super::common::bin("audiotestsrc is-live=true ! identity error-after=1")
    }
}

/// A video whose microphone failed as it began, before anything reached
/// its file, is recorded by the next encoder; the window's next video is
/// begun by the first again: a branch that failed for its sound says
/// nothing of its encoder's way (roadmap M22.753: a microphone failing
/// once emptied the table).
fn unstarted_tried_again() {
    let root = scratch("unstarted-again-");
    let devices = Devices {
        microphone: failing_once,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    started(&window);
    until("the next encoder records", || chosen_rows().len() >= 2);
    recorded_for(&window, 1);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    started(&window);
    let rows = chosen_rows();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[2], rows[0]);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    closed(&window);
}

/// A microphone whose sound never ends.
fn endless(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    super::common::bin("audiotestsrc is-live=true ! valve drop=true drop-mode=drop-all")
}

/// A recording whose end of stream never reaches its file: the window
/// closes after its bound all the same.
fn stuck() {
    let root = scratch("stuck-");
    let devices = Devices {
        microphone: endless,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    started(&window);
    recorded_for(&window, 1);
    window.close();
    assert_eq!(window.state(), State::Finishing);
    // A start's bound holds the finishing's own and an answer's after it.
    until_within(
        "the window closed after its finishing",
        Timeout::Start,
        || !window.is_visible(),
    );
    window.destroy();
}

/// The pictures' folder is a file: the picture is not taken, and the
/// person is told.
fn unwritable_picture() {
    let root = scratch("unwritable-");
    std::fs::write(root.path().join("Pictures"), b"a file")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened(places(root.path()), &[FRONT]);
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::PICTURE_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::PICTURE_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    assert_eq!(window.state(), State::Viewing);
    closed(&window);
}

/// The videos' folder is a file: no video starts, and the person is told.
fn unwritable_video() {
    let root = scratch("unwritable-");
    std::fs::write(root.path().join("Videos"), b"a file")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened(places(root.path()), &[FRONT]);
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::VIDEO_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    assert_eq!(window.state(), State::Viewing);
    closed(&window);
}

/// A microphone that fails once it records: three buffers, then an error.
fn broken(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    super::common::bin("audiotestsrc is-live=true ! identity error-after=3")
}

/// The recording's branch fails: the person is told, and the camera shows
/// on.
fn failing_branch() {
    let root = scratch("branch-");
    let devices = Devices {
        microphone: broken,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    // The branch fails after its microphone's third buffer: whether the
    // window still records as the shutter's action returns is the race of
    // the two, not this test's subject.
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::VIDEO_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    until("the camera shows on", || window.state() == State::Viewing);
    assert!(
        window
            .pipeline()
            .is_some_and(|pipeline| !pipeline.is_recording())
    );
    closed(&window);
}

/// The name of [`broken_late`]'s source, which says its failure.
const BREAKING: &str = "atomos-test-breaking";

/// A microphone that fails once the test has its source, [`BREAKING`],
/// say an error, as a source that fails says it on the bus.
fn broken_late(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    super::common::bin(&format!("audiotestsrc is-live=true name={BREAKING}"))
}

/// The recording's branch fails after its first frames reached the file:
/// the video is not recorded again by another encoder -- its failure is not
/// its encoder's way's --, the person is told, what was written is kept,
/// and the camera shows on. The microphone fails once the file holds
/// what was written: one that failed after a count of its buffers failed
/// before, once the picture began later, its sound held until then
/// (2026-12-25, the flakes stage's row 7).
fn failing_late_branch() {
    let root = scratch("late-branch-");
    let devices = Devices {
        microphone: broken_late,
        ..TESTED
    };
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    let videos = root.path().join("Videos");
    until("the video's first frames reached its file", || {
        files(&videos)
            .first()
            .is_some_and(|video| std::fs::metadata(video).is_ok_and(|metadata| metadata.len() > 0))
    });
    let breaking = shown_graph(&window)
        .by_name(BREAKING)
        .unwrap_or_else(|| panic!("the microphone records"));
    breaking
        .post_message(
            gstreamer::message::Error::builder(
                gstreamer::ResourceError::Read,
                "the microphone failed",
            )
            .src(&breaking)
            .build(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    toasted(&window, &translated(messages::VIDEO_FAILED));
    until("the camera shows on", || window.state() == State::Viewing);
    let written = files(&videos);
    assert_eq!(written.len(), 1, "{written:?}");
    let kept = std::fs::metadata(&written[0]).map_or(0, |metadata| metadata.len());
    assert!(kept > 0, "{}: {kept} bytes", written[0].display());
    closed(&window);
}

/// The shutter pressed twice at once in video mode, the camera's frames
/// flowing: the recording's branch is taken away while the pipeline still
/// waits for it to preroll (roadmap M22.362). The branch, held by the test,
/// ends stopped and out of the pipeline, the camera shows on, and the video
/// is either none -- stopped before its first frame, said, no file left --
/// or one that plays, where its first frame came between the presses.
///
/// A scenario test, not the fault's proof: the pipeline's return to
/// playing seldom lands between the branch's stop and its removal, and
/// without the branch's locked state this test passed 800 runs of 800
/// (measurement 0345). The proof is the unit test that forces that return,
/// `a_withdrawn_branch_stays_stopped_while_its_pipeline_plays_on`.
///
/// Technique: scenario test of a person's double press, the window's two
/// actions in one turn of its main loop. Oracle: `GStreamer`'s states of
/// the branch, the viewfinder's frames, and the file as a player discovers
/// it.
fn pressed_twice() {
    let root = scratch("twice-");
    let window = opened(places(root.path()), &[FRONT]);
    act(&window, "win.mode", Some(&"video".to_variant()));
    let press = || {
        WidgetExt::activate_action(&window, "win.shutter", None)
            .unwrap_or_else(|error| panic!("win.shutter: {}", said(&error)));
    };
    press();
    let branch = shown_graph(&window)
        .by_name("recording")
        .and_then(|branch| branch.downcast::<gstreamer::Bin>().ok())
        .unwrap_or_else(|| panic!("the shutter started no recording"));
    press();
    until("the recording is over", || window.state() == State::Viewing);
    let states: Vec<gstreamer::State> = std::iter::once(branch.clone().upcast())
        .chain(branch.children())
        .map(|element| element.current_state())
        .collect();
    assert!(
        states.iter().all(|state| *state == gstreamer::State::Null),
        "{states:?}"
    );
    assert!(branch.parent().is_none());
    let written = files(&root.path().join("Videos"));
    match written.as_slice() {
        [] => toasted(&window, &translated(messages::VIDEO_FAILED)),
        [video] => {
            let (container, codecs, _) = discovered(video);
            assert_eq!(container, "video/webm");
            assert!(codecs.contains(&"video/x-vp9".to_owned()), "{codecs:?}");
        }
        more => panic!("one press recorded {more:?}"),
    }
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    let paintable = viewfinder
        .paintable()
        .unwrap_or_else(|| panic!("the viewfinder shows no camera"));
    let drawn = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let handler = paintable.connect_invalidate_contents({
        let drawn = drawn.clone();
        move |_| drawn.set(drawn.get() + 1)
    });
    running(1);
    paintable.disconnect(handler);
    assert!(drawn.get() > 0, "the viewfinder draws on after the presses");
    closed(&window);
}

/// A recording's branch whose element `GStreamer` has not -- an encoder of
/// no installed plugin, or an encoder's parser not installed -- is refused
/// as built: nothing records, and the camera shows on.
fn unbuilt_branch() {
    let root = scratch("unbuilt-");
    let window = opened(places(root.path()), &[FRONT]);
    let camera = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let video = recording_of(
        Row {
            encoder: VideoEncoder {
                element: "atomosnosuchencoder",
                ..LIBVPX_VP9
            },
            ..LIBVPX
        },
        SoundCodec::Opus,
        &camera,
        1,
    );
    let refused = camera.record(&root.path().join("unbuilt.webm"), None, &video);
    assert!(
        matches!(refused, Err(atomos_camera::pipeline::Error::Built(_))),
        "{refused:?}"
    );
    // An encoder whose codec's parser is not installed: refused alike.
    let registry = gstreamer::Registry::get();
    let parser = registry
        .lookup_feature("av1parse")
        .unwrap_or_else(|| panic!("the bad set's av1parse, which ci/tools.tsv installs"));
    registry.remove_feature(&parser);
    let av1 = recording_of(
        Row {
            encoder: SVT_AV1,
            container: Container::WebM,
        },
        SoundCodec::Opus,
        &camera,
        1,
    );
    let unparsed = camera.record(&root.path().join("unparsed.webm"), None, &av1);
    let added = registry.add_feature(&parser).is_ok();
    assert!(added);
    assert!(
        matches!(unparsed, Err(atomos_camera::pipeline::Error::Built(_))),
        "{unparsed:?}"
    );
    assert!(!camera.is_recording());
    assert_eq!(window.state(), State::Viewing);
    closed(&window);
}

/// The shutter's look and words follow the mode and the state; it takes
/// nothing while no camera shows.
fn shutter() {
    let root = scratch("shutter-");
    let window = opened(places(root.path()), &[FRONT]);
    let shutter: gtk::Button = part(&window, "shutter");
    assert_eq!(
        shutter.icon_name().as_deref(),
        Some("camera-photo-symbolic")
    );
    assert_eq!(
        shutter.tooltip_text().as_deref(),
        Some(translated(messages::TAKE_PICTURE).as_str())
    );
    act(&window, "win.mode", Some(&"video".to_variant()));
    assert_eq!(
        shutter.icon_name().as_deref(),
        Some("media-record-symbolic")
    );
    act(&window, "win.shutter", None);
    assert_eq!(
        shutter.icon_name().as_deref(),
        Some("media-playback-stop-symbolic")
    );
    assert!(shutter.has_css_class("recording"));
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    assert!(!shutter.has_css_class("recording"));
    act(&window, "win.mode", Some(&"picture".to_variant()));
    closed(&window);
    // No camera: the shutter does nothing.
    let refused = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Refused(1),
        TESTED,
        &fresh_settings(),
    );
    refused.shutter();
    refused.switch_camera();
    assert_eq!(refused.state(), State::Refused);
    closed(&refused);
}

/// The name of `element`'s factory.
fn factory_of(element: &gstreamer::Element) -> String {
    element
        .factory()
        .map_or_else(String::new, |factory| factory.name().to_string())
}

/// The element `pad` is linked to.
fn linked_to(pad: Option<gstreamer::Pad>) -> gstreamer::Element {
    pad.and_then(|pad| pad.peer())
        .and_then(|peer| peer.parent_element())
        .unwrap_or_else(|| panic!("the pad is linked to an element"))
}

/// The camera's tee in `window`'s pipeline: the element of `tee`'s factory
/// the viewfinder's way begins at.
fn tee_of(window: &window::Window) -> gstreamer::Element {
    let mut at = window.pipeline().map_or_else(
        || panic!("the camera shows"),
        |pipeline| pipeline.viewfinder().clone(),
    );
    while factory_of(&at) != "tee" {
        at = linked_to(at.sink_pads().into_iter().next());
    }
    at
}

/// The first queue at `element` or behind it.
fn queue_from(mut element: gstreamer::Element) -> gstreamer::Element {
    while factory_of(&element) != "queue" {
        element = linked_to(element.static_pad("src"));
    }
    element
}

/// The places in memory ([`roots`]) of every frame that passes `pad` from
/// now on.
fn places_passing(pad: &gstreamer::Pad) -> Arc<Mutex<Vec<usize>>> {
    let places = Arc::new(Mutex::new(Vec::new()));
    let gathered = Arc::clone(&places);
    pad.add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
        if let Some(frame) = info.buffer() {
            let mut gathered = gathered.lock().unwrap_or_else(PoisonError::into_inner);
            for place in roots(frame) {
                if !gathered.contains(&place) {
                    gathered.push(place);
                }
            }
        }
        gstreamer::PadProbeReturn::Ok
    });
    places
}

/// The frames that enter `queue` from now on: how many, and how many of
/// them lie in memory a frame passing the tee lay in, among `lent`.
fn entering(
    queue: &gstreamer::Element,
    lent: &Arc<Mutex<Vec<usize>>>,
) -> Arc<Mutex<(usize, usize)>> {
    let counted = Arc::new(Mutex::new((0, 0)));
    let (counting, lent) = (Arc::clone(&counted), Arc::clone(lent));
    queue
        .static_pad("sink")
        .unwrap_or_else(|| panic!("a queue has its sink"))
        .add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
            if let Some(frame) = info.buffer() {
                let shared = {
                    let lent = lent.lock().unwrap_or_else(PoisonError::into_inner);
                    roots(frame).iter().any(|place| lent.contains(place))
                };
                let mut counted = counting.lock().unwrap_or_else(PoisonError::into_inner);
                counted.0 += 1;
                counted.1 += usize::from(shared);
            }
            gstreamer::PadProbeReturn::Ok
        });
    counted
}

/// How many frames entered a queue, and how many of them lent.
fn taken(counted: &Mutex<(usize, usize)>) -> (usize, usize) {
    *counted.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Verifies: M22.347. Technique: scenario. Oracle: specification -- a
/// frame is held past its passing only as a copy of its own. Escape: ESC-18.
///
/// A raw camera's frames are lent: no queue of the Camera's pipeline but
/// the viewfinder's takes one in the memory it passed the camera's tee
/// in. While codes are read, the codes' queue takes copies; while a video
/// records, the recording's queue takes copies too, its conversion behind
/// it. Without the copies either queue takes the tee's own frames.
fn lent_frames_queued() {
    let root = scratch("lent-");
    let window = opened(places(root.path()), &[FRONT]);
    act(&window, "win.mode", Some(&"qr-detection".to_variant()));
    let lent = places_passing(
        &tee_of(&window)
            .static_pad("sink")
            .unwrap_or_else(|| panic!("the tee has its sink")),
    );
    let graph = shown_graph(&window);
    let valve = graph
        .iterate_recurse()
        .into_iter()
        .filter_map(Result::ok)
        .find(|element| factory_of(element) == "valve")
        .unwrap_or_else(|| panic!("the codes' branch has its valve"));
    let codes = entering(&queue_from(linked_to(valve.static_pad("src"))), &lent);
    until("frames are read for codes", || taken(&codes).0 >= 5);
    assert_eq!(taken(&codes).1, 0, "{:?} frames, lent", taken(&codes));
    started(&window);
    let lent = places_passing(
        &tee_of(&window)
            .static_pad("sink")
            .unwrap_or_else(|| panic!("the tee has its sink")),
    );
    let branch = shown_graph(&window)
        .by_name("recording")
        .and_then(|branch| branch.downcast::<gstreamer::Bin>().ok())
        .unwrap_or_else(|| panic!("a video records"));
    let entry = branch
        .sink_pads()
        .into_iter()
        .next()
        .and_then(|ghost| ghost.downcast::<gstreamer::GhostPad>().ok())
        .and_then(|ghost| ghost.target())
        .and_then(|target| target.parent_element())
        .unwrap_or_else(|| panic!("the recording's branch has its entry"));
    let recording = entering(&queue_from(entry), &lent);
    until("frames are recorded", || taken(&recording).0 >= 10);
    assert_eq!(
        taken(&recording).1,
        0,
        "{:?} frames, lent",
        taken(&recording)
    );
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    closed(&window);
}
