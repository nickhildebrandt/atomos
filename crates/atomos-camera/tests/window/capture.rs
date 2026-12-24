// SPDX-License-Identifier: GPL-3.0-or-later

//! Pictures and videos: written as new files in the pictures' and the
//! videos' folders, a picture turned by its camera's rotation and never
//! mirrored, a video in VP9 and Opus in `WebM` with its name as its title, a
//! window closed while it records, and the captures that cannot be
//! written.

use std::path::Path;

use adw::prelude::*;
use atomos_camera::devices::Devices;
use atomos_camera::messages::{self, translated};
use atomos_camera::pipeline::Pipeline;
use atomos_camera::window;
use atomos_camera_model::capture::{Mode, State};
use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::profile::{self, PictureFormat, VideoFormat};
use atomos_desktop_testkit::harness::Test;
use atomos_testkit::timeout::Timeout;
use gstreamer_pbutils::prelude::*;

use super::{
    Answers, BACK, FRONT, TESTED, act, asked_turn, closed, files, fresh_settings, opened,
    opened_with, part, places, provider, running, said, scratch, settled, streaming, toasted, turn,
    until,
};

/// A picture as upstream encodes it.
const JPEG: profile::Picture = PictureFormat::Jpeg.profile();

/// The tests of this module.
pub(crate) fn capture_tests() -> Vec<Test> {
    vec![
        Test::new("a_picture_is_a_new_jpeg_in_the_pictures_folder", picture),
        Test::new("a_back_camera_s_picture_is_turned_and_unmirrored", turned),
        Test::new("a_video_is_vp9_and_opus_in_webm_titled_by_its_name", video),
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
            "a_picture_that_cannot_be_written_is_said",
            unwritable_picture,
        ),
        Test::new("a_video_that_cannot_be_written_is_said", unwritable_video),
        Test::new(
            "a_recording_branch_that_fails_is_said_and_the_camera_shows_on",
            failing_branch,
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

/// The container, the codecs and the title of the video at `path`, and
/// its length, as a player discovers them.
pub(crate) fn discovered(path: &Path) -> (String, Vec<String>, Option<String>, u64) {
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
    // The file's title is a tag of the container's, not of a stream's.
    let title = information
        .stream_info()
        .and_then(|stream| {
            stream
                .downcast::<gstreamer_pbutils::DiscovererContainerInfo>()
                .ok()
        })
        .and_then(|container| container.tags())
        .and_then(|tags| {
            tags.get::<gstreamer::tags::Title>()
                .map(|title| title.get().to_owned())
        });
    let length = information
        .duration()
        .map_or(0, gstreamer::ClockTime::mseconds);
    (container, codecs, title, length)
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
    settled();
}

/// A video: VP9 and Opus in `WebM`, about as long as it ran, titled by its
/// file's name.
fn video() {
    let root = scratch("video-");
    let window = opened(places(root.path()), &[FRONT]);
    started(&window);
    let label: gtk::Label = part(&window, "recording_label");
    assert_eq!(label.label(), "0\u{2236}00");
    running(2);
    assert!(!part::<adw::ToggleGroup>(&window, "mode_toggles").is_sensitive());
    // The mode does not change while a video records.
    act(&window, "win.mode", Some(&"picture".to_variant()));
    assert_eq!(window.mode(), Mode::Video);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    // The tee let the branch go and feeds the viewfinder on.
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
    assert!(
        drawn.get() > 0,
        "the viewfinder draws on after the recording"
    );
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
    let (container, codecs, title, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs, ["audio/x-opus", "video/x-vp9"]);
    assert_eq!(title.as_deref(), Some(name.as_str()));
    assert!(length >= 1000, "{length} ms");
    closed(&window);
}

/// A window closed while it records waits for the video's end of stream,
/// and the video plays.
fn closed_recording() {
    let root = scratch("closing-");
    let window = opened(places(root.path()), &[FRONT]);
    started(&window);
    running(1);
    window.close();
    assert!(window.is_visible());
    // Closed again while it finishes, it waits all the same.
    window.close();
    assert!(window.is_visible());
    until("the window closes", || !window.is_visible());
    window.destroy();
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, _, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs.len(), 2);
    assert!(length >= 500, "{length} ms");
}

/// The pipeline the camera's viewfinder `sink` is in.
fn graph_of(sink: gstreamer::Element) -> gstreamer::Pipeline {
    std::iter::successors(Some(sink.upcast::<gstreamer::Object>()), |object| {
        object.parent()
    })
    .last()
    .and_then(|top| top.downcast::<gstreamer::Pipeline>().ok())
    .unwrap_or_else(|| panic!("the viewfinder is in no pipeline"))
}

/// The pipeline of the camera `window` shows, held by the test so that it
/// outlives the window and its state can be read.
fn shown_graph(window: &window::Window) -> gstreamer::Pipeline {
    graph_of(window.pipeline().map_or_else(
        || panic!("the camera shows"),
        |pipeline| pipeline.viewfinder().clone(),
    ))
}

/// Whether `graph` is stopped, with no change of its state under way.
fn stopped(graph: &gstreamer::Pipeline) -> bool {
    graph.current_state() == gstreamer::State::Null
        && graph.pending_state() == gstreamer::State::VoidPending
}

/// Runs the main loop until `graph` is stopped. The stop runs on
/// `GStreamer`'s thread, and once the window is gone nothing of it is
/// dispatched on the main context: a thread of the test's hears each
/// message the pipeline posts, blocks in the pipeline's own wait for a
/// change of its state under way to end -- its last, to `NULL`, posts
/// nothing, its bus flushing by then -- and tells the main context once
/// the pipeline is stopped.
fn until_stopped(graph: &gstreamer::Pipeline) {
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
        glib::MainContext::default().invoke(|| ());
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
    running(1);
    destroy(window);
    until_stopped(&graph);
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, _, length) = discovered(&written[0]);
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
    // No window of this test starts `GStreamer`.
    gstreamer::init().unwrap_or_else(|error| panic!("{}", said(&error)));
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
    until("every pipeline is stopped", || graphs.iter().all(stopped));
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
    running(1);
    provider::plug(&[]);
    until("no camera is left", || window.state() == State::Absent);
    // The camera given up finishes its video on its own: a pause for it.
    running(2);
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, _, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs.len(), 2);
    assert!(length >= 500, "{length} ms");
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
/// the pipeline names the microphone, not the file -- and leaves no file.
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
    let video = profile::video(VideoFormat::Vp9, pipeline.choice(), 1);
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
    window.destroy();
    super::settled();
}

/// The pipeline asked directly: a branch whose file cannot be opened does
/// not start and is taken away, a second video while one records is
/// refused, and a picture whose file fails as it is written is said.
fn refusals() {
    let root = scratch("refusals-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    assert!(format!("{pipeline:?}").starts_with("Pipeline"));
    let video = profile::video(VideoFormat::Vp9, pipeline.choice(), 1);
    let microphone =
        || Some((TESTED.microphone)(None).unwrap_or_else(|error| panic!("{}", said(&error))));
    // A picture whose file cannot be opened is refused at once.
    let unwritten = pipeline.photograph(root.path(), JPEG);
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
    // said at once, and leaves no file.
    let held = provider::held();
    started(&window);
    act(&window, "win.shutter", None);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    drop(held);
    started(&window);
    let again = pipeline.record(&root.path().join("again.webm"), microphone(), &video);
    assert!(
        matches!(again, Err(atomos_camera::pipeline::Error::Recording)),
        "{again:?}"
    );
    running(1);
    act(&window, "win.shutter", None);
    // Asked again while its end is on its way, the recording waits for it.
    pipeline.stop_recording();
    until("the video is finished", || window.state() == State::Viewing);
    assert_eq!(files(&root.path().join("Videos")).len(), 1);
    pipeline
        .photograph(Path::new("/dev/full"), JPEG)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    toasted(&window, &translated(messages::PICTURE_FAILED));
    assert!(Path::new("/dev/full").exists());
    // A picture still being written when the window closes is cut with the
    // camera.
    let cut = root.path().join("cut.jpeg");
    pipeline
        .photograph(&cut, JPEG)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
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
    running(1);
    window.close();
    assert_eq!(window.state(), State::Finishing);
    let deadline =
        std::time::Instant::now() + atomos_camera::pipeline::FINISHING + Timeout::Answer.duration();
    while window.is_visible() {
        assert!(
            std::time::Instant::now() < deadline,
            "the window did not close"
        );
        glib::MainContext::default().iteration(true);
    }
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
    until("the camera shows on", || window.state() == State::Viewing);
    assert!(
        window
            .pipeline()
            .is_some_and(|pipeline| !pipeline.is_recording())
    );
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
            let (container, codecs, _, _) = discovered(video);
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

/// A recording's branch whose element `GStreamer` has not -- a muxer of no
/// installed plugin -- is refused as built: nothing records, and the camera
/// shows on.
fn unbuilt_branch() {
    let root = scratch("unbuilt-");
    let window = opened(places(root.path()), &[FRONT]);
    let camera = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    let video = profile::Video {
        format: VideoFormat::Vp9,
        audio_encoder: "opusenc",
        muxer: "atomosnosuchmuxer",
        bitrate: 1_000_000,
        threads: 1,
        keyframe_distance: 60,
    };
    let refused = camera.record(&root.path().join("unbuilt.webm"), None, &video);
    assert!(
        matches!(refused, Err(atomos_camera::pipeline::Error::Built(_))),
        "{refused:?}"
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
