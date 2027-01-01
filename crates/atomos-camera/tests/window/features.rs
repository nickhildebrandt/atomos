// SPDX-License-Identifier: GPL-3.0-or-later

//! The second slice (roadmap M22.91), each requirement a test: the
//! countdown before the shutter's command and its cancel; the picture
//! format; a video without sound, and a video by the encoder the machine
//! has and plays;
//! the shutter's sound; the composition guidelines and the viewfinder's
//! mirror; the gallery of the last capture; QR codes read in the code mode,
//! a link offered to open and a text only to copy; the screen held on while
//! the camera shows and the session held while a video records; the menu
//! of three cameras; and the preferences' resolution, frame rate,
//! microphone and picture format, as the camera and the machine offer
//! them.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_camera::codes::{Reasons, Unread};
use atomos_camera::devices::Devices;
use atomos_camera::gallery::Capture;
use atomos_camera::messages::{self, filled, translated};
use atomos_camera::preferences::{Preferences, rate_text};
use atomos_camera::settings::{self, keys};
use atomos_camera::window::Window;
use atomos_camera::{application, pipeline};
use atomos_camera_model::capture::{Mode, State};
use atomos_camera_model::code::Content;
use atomos_camera_model::countdown::Countdown;
use atomos_camera_model::mode::{Rate, Wanted};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::thumbnail::SIDE;
use atomos_desktop_kit::choice_row::ChoiceRow;
use atomos_desktop_kit::clipboard;
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::activation::{App, Apps};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::session::{self, Services};
use atomos_desktop_testkit::translations;
use atomos_encoding::codec::{SoundCodec, VideoCodec};
use atomos_encoding::container::Container;
use atomos_encoding::encoder::{POST_PROCESSOR, VideoEncoder};
use atomos_encoding::explanation;
use atomos_encoding::recording::{self, Chosen, Row};
use atomos_encoding::step::{Kind, Step};
use atomos_journal::Priority;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use gstreamer::prelude::{
    ElementExt as _, GstBinExt as _, GstBinExtManual as _, GstObjectExt as _,
    PluginFeatureExtManual as _,
};

use super::capture::{Image, LIBVPX, discovered, draws_on};
use super::{
    Answers, BACK, FRONT, Plugged, Sends, TESTED, USB, act, asked_turn, bounds, closed, drained,
    drawn_and_named, files, fresh_settings, opened, opened_with, part, pictured, places,
    pressed_at, provider, reached, recorded_for, running, said, scratch, streaming, toasted, turn,
    until,
};

/// The tests of the encoder the machine records a video with: the first
/// of the table it has and plays, none, and the next where one fails
/// before its first frame.
pub(crate) fn encoder_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_video_is_recorded_by_the_first_encoder_the_machine_has_and_plays",
            encoder_by_machine,
        ),
        Test::new(
            "a_machine_without_an_encoder_records_no_video_and_says_so",
            no_encoder,
        ),
        Test::new(
            "an_encoder_that_fails_before_its_first_frame_gives_way_to_the_next",
            next_encoder,
        ),
        Test::new(
            "an_encoder_that_fails_before_its_first_frame_with_none_left_is_said",
            no_next_encoder,
        ),
        Test::new(
            "an_encoder_that_fails_before_its_first_frame_and_a_next_not_built_is_said",
            unbuilt_next_encoder,
        ),
    ]
}

/// The tests of this module.
pub(crate) fn features_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_countdown_shows_its_seconds_and_then_takes_the_picture",
            countdown,
        ),
        Test::new(
            "the_shutter_pressed_during_a_countdown_cancels_it_and_takes_nothing",
            cancelled,
        ),
        Test::new("a_picture_is_written_in_the_format_chosen", png),
        Test::new(
            "a_video_records_no_sound_where_the_person_turned_it_off",
            silent_video,
        ),
        Test::new(
            "the_shutter_sounds_where_the_setting_is_on_and_not_where_it_is_off",
            shutter_sound,
        ),
        Test::new(
            "the_guidelines_and_the_mirror_follow_their_settings",
            guidelines_and_mirror,
        ),
        Test::new(
            "a_qr_code_of_a_link_is_offered_to_open_and_copied_as_it_is",
            link_code,
        ),
        Test::new(
            "a_qr_code_of_text_is_offered_only_to_copy_and_the_code_mode_takes_nothing",
            text_code,
        ),
        Test::new(
            "a_qr_code_read_shows_its_text_with_copy_and_open_link",
            code_shown,
        ),
        Test::new(
            "the_screen_is_held_on_while_the_camera_shows_and_the_session_while_it_records",
            inhibited,
        ),
        Test::new("three_cameras_are_chosen_by_name_from_a_menu", camera_menu),
        Test::new(
            "the_preferences_hold_a_camera_to_the_size_and_rate_chosen",
            preferred_mode,
        ),
        Test::new(
            "the_preferences_list_the_microphones_and_the_picture_formats",
            preferred_devices,
        ),
        Test::new(
            "the_microphones_are_listed_in_german_by_the_desktop_s_nouns",
            german_microphones,
        ),
        Test::new(
            "the_preferences_offer_the_machine_s_formats_and_every_step_each_explained",
            preferred_encoding,
        ),
        Test::new(
            "a_video_is_recorded_in_the_format_and_at_the_steps_the_person_chose",
            chosen_encoding,
        ),
        Test::new(
            "the_shutter_s_keys_are_the_shutter_s_unless_a_control_or_a_dialog_has_the_focus",
            shutter_keys,
        ),
        Test::new(
            "a_camera_stopped_off_the_main_thread_does_not_start_again",
            stopped_before_started,
        ),
        Test::new(
            "the_last_capture_and_a_link_open_in_their_apps_by_activation",
            opened_in_apps,
        ),
        Test::new(
            "a_code_message_without_a_text_shows_nothing_and_a_frame_unread_is_said_once",
            unread_codes,
        ),
        Test::new(
            "a_code_that_is_one_part_of_several_says_which_and_shows_no_hidden_character",
            parted_code,
        ),
        Test::new(
            "the_menu_presents_the_preferences_and_a_window_without_a_camera_has_no_camera_rows",
            preferences_presented,
        ),
        Test::new(
            "the_preferences_show_the_camera_s_rows_over_its_window",
            preferences_drawn,
        ),
        Test::new(
            "a_mode_chosen_while_a_video_records_waits_for_the_camera_s_next_opening",
            mode_while_recording,
        ),
        Test::new(
            "a_video_records_from_the_microphone_chosen_and_from_the_default_once_it_is_unplugged",
            microphone_fallback,
        ),
        Test::new(
            "a_shutter_key_held_down_is_one_press_until_it_is_released",
            held_keys,
        ),
    ]
}

/// The tests of the gallery: the last capture at the bottom left.
pub(crate) fn gallery_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_gallery_shows_the_last_capture_and_says_where_it_cannot_open_it",
            gallery,
        ),
        Test::new(
            "the_gallery_at_the_start_is_the_newest_capture_of_the_folders",
            gallery_at_start,
        ),
        Test::new(
            "a_picture_taken_shows_at_the_bottom_left_as_the_last_capture",
            last_capture_shown,
        ),
        Test::new(
            "a_last_capture_no_app_opens_is_said_in_a_toast",
            unopened_said,
        ),
        Test::new(
            "a_capture_begun_on_a_frame_of_no_size_shows_its_kind_s_icon",
            unsized_frame,
        ),
    ]
}

/// A window with `cameras` and `settings`, its camera shown.
fn shown_with(root: &Path, cameras: &[Plugged], settings: &gio::Settings) -> Window {
    let window = opened_with(places(root), cameras, Answers::Granted, TESTED, settings);
    streaming(&window);
    window
}

/// Writes `value` to the settings' `key`.
fn set(settings: &gio::Settings, key: &str, value: &str) {
    settings
        .set_string(key, value)
        .unwrap_or_else(|error| panic!("{key}: {}", said(&error)));
    drained();
}

/// Writes `value` to the settings' boolean `key`.
fn set_boolean(settings: &gio::Settings, key: &str, value: bool) {
    settings
        .set_boolean(key, value)
        .unwrap_or_else(|error| panic!("{key}: {}", said(&error)));
    drained();
}

/// Three seconds of countdown: its seconds shown over the viewfinder, the
/// shutter a cancel, the mode and the switch held; then the picture.
fn countdown() {
    let root = scratch("countdown-");
    let settings = fresh_settings();
    set(&settings, keys::COUNTDOWN, "three-seconds");
    let window = shown_with(root.path(), &[FRONT, BACK], &settings);
    let label: gtk::Label = part(&window, "countdown_label");
    // Every second the countdown shows, as it shows it.
    let shown = Rc::new(RefCell::new(Vec::new()));
    let showing = label.connect_label_notify(glib::clone!(
        #[strong]
        shown,
        move |label| shown.borrow_mut().push(label.label().to_string())
    ));
    let began = Instant::now();
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Counting);
    assert!(label.is_visible());
    assert_eq!(label.label(), "3");
    let shutter: gtk::Button = part(&window, "shutter");
    assert_eq!(
        shutter.tooltip_text().as_deref(),
        Some(translated(messages::CANCEL_COUNTDOWN).as_str())
    );
    assert!(!part::<adw::ToggleGroup>(&window, "mode_toggles").is_sensitive());
    // A camera switched under a countdown would take a picture not
    // framed: the switch is refused.
    let _ = WidgetExt::activate_action(&window, "win.switch-camera", None);
    drained();
    assert_eq!(window.state(), State::Counting);
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    assert_eq!(
        files(&root.path().join("Pictures")),
        Vec::<std::path::PathBuf>::new()
    );
    until("the picture is written", || {
        files(&root.path().join("Pictures")).len() == 1 && window.state() == State::Viewing
    });
    label.disconnect(showing);
    // The seconds left, from three down to nought, each shown as the clock
    // says it: a second the main loop did not turn in is passed over, as
    // the countdown is the clock's (a wait for "2" ran out where the flakes
    // stage starved the program past that second, row 7, 2026-12-25).
    let seconds: Vec<u64> = shown
        .take()
        .iter()
        .map(|shown| {
            shown
                .parse()
                .unwrap_or_else(|_| panic!("the countdown showed {shown:?}"))
        })
        .collect();
    assert_eq!(
        (seconds.first(), seconds.last()),
        (Some(&3), Some(&0)),
        "{seconds:?}"
    );
    assert!(
        seconds.is_sorted_by(|earlier, later| later < earlier),
        "{seconds:?}"
    );
    assert!(
        began.elapsed() >= Countdown::Three.duration(),
        "{:?}",
        began.elapsed()
    );
    assert!(!label.is_visible());
    closed(&window);
}

/// The shutter pressed again during a countdown cancels it: back to the
/// viewfinder, and nothing taken after the time.
fn cancelled() {
    let root = scratch("cancelled-");
    let settings = fresh_settings();
    set(&settings, keys::COUNTDOWN, "three-seconds");
    set(&settings, keys::CAPTURE_MODE, "video");
    let window = shown_with(root.path(), &[FRONT], &settings);
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Counting);
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Viewing);
    running(4);
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// A picture in PNG: a new `.png` of the camera's mode, the frame as sent.
fn png() {
    let root = scratch("png-");
    let settings = fresh_settings();
    set(&settings, keys::PICTURE_FORMAT, "png");
    let window = shown_with(root.path(), &[FRONT], &settings);
    let path = super::capture::photographed(&window, &root.path().join("Pictures"));
    assert_eq!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("png")
    );
    let taken = Image::read(&path);
    assert_eq!((taken.width, taken.height), (640, 480));
    closed(&window);
}

/// Records a video of about two seconds with `window`: its file.
fn recorded(window: &Window, directory: &Path) -> std::path::PathBuf {
    super::capture::started(window);
    finished(window, directory)
}

/// Records on until the video `window` records holds about two seconds,
/// and ends it: its file, the one in `directory`.
fn finished(window: &Window, directory: &Path) -> std::path::PathBuf {
    recorded_for(window, 2);
    act(window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    let written = files(directory);
    assert_eq!(written.len(), 1, "{written:?}");
    written[0].clone()
}

/// The sound turned off: a video of its picture alone.
fn silent_video() {
    let root = scratch("silent-");
    let settings = fresh_settings();
    set_boolean(&settings, keys::RECORD_SOUND, false);
    let window = shown_with(root.path(), &[FRONT], &settings);
    let (container, codecs, length) = discovered(&recorded(&window, &root.path().join("Videos")));
    assert_eq!(container, "video/webm");
    assert_eq!(codecs, ["video/x-vp9"]);
    assert!(length >= 1000, "{length} ms");
    closed(&window);
}

/// The video decoders of the registry that take `codec`, whatever their
/// rank.
fn decoders_of(codec: VideoCodec) -> Vec<gstreamer::ElementFactory> {
    let caps = gstreamer::Caps::new_empty_simple(codec.caps());
    gstreamer::ElementFactory::factories_with_type(
        gstreamer::ElementFactoryType::DECODER | gstreamer::ElementFactoryType::MEDIA_VIDEO,
        gstreamer::Rank::NONE,
    )
    .into_iter()
    .filter(|factory| factory.can_sink_any_caps(&caps))
    .collect()
}

/// The container and codecs a video of the encoder the table chooses on
/// this machine is discovered as, with sound.
pub(crate) fn expected() -> (String, Vec<String>, Chosen) {
    let present = |element: &str| gstreamer::ElementFactory::find(element).is_some();
    let chosen = recording::encoders(present, pipeline::plays, None)
        .first()
        .copied()
        .unwrap_or_else(|| panic!("the machine encodes video"));
    let sound = match chosen.row.sound(present(SoundCodec::Aac.encoder())) {
        SoundCodec::Aac => "audio/mpeg",
        other => {
            assert_eq!(other, SoundCodec::Opus);
            "audio/x-opus"
        }
    };
    let mut codecs = vec![sound.to_owned(), chosen.row.encoder.codec.caps().to_owned()];
    codecs.sort();
    let container = if chosen.row.container == Container::Mp4 {
        "video/quicktime"
    } else {
        "video/webm"
    };
    (container.to_owned(), codecs, chosen)
}

/// A video is recorded by the first encoder of the table the machine has
/// and plays: VP9 by libvpx on a machine without a graphics processor's
/// encoder, where a decoder of VP9 is ranked to play; AV1 by SVT-AV1 where
/// none is and one of AV1 is -- the machine plays what it records -- and
/// VP9 still, said as unplayed, where neither plays. The graphics
/// processor's rows are taken out with VA-API's post-processor, so that a
/// machine with a VA driver chooses as one without.
fn encoder_by_machine() {
    let root = scratch("encoder-");
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    // VA-API's post-processor out of the registry, which every graphics
    // processor's row needs: the processor's rows alone are chosen from,
    // on a machine with a VA driver as on one without.
    let registry = gstreamer::Registry::get();
    let post = registry.lookup_feature(POST_PROCESSOR);
    if let Some(post) = &post {
        registry.remove_feature(post);
    }
    let videos = root.path().join("Videos");
    let kept = root.path().join("kept");
    std::fs::create_dir(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    // Each video is moved aside as it is finished, and read once every
    // decoder plays again: a player reads a file only by its decoders.
    let record = |name: &str| -> (String, Vec<String>, Chosen, std::path::PathBuf) {
        let (container, codecs, chosen) = expected();
        let written = recorded(&window, &videos);
        let aside = kept.join(name);
        moved(Name::path(&written), Name::path(&aside), Existing::Replaced)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        (container, codecs, chosen, aside)
    };
    let ranks = |codec| -> Vec<(gstreamer::ElementFactory, gstreamer::Rank)> {
        decoders_of(codec)
            .into_iter()
            .map(|factory| {
                let rank = factory.rank();
                (factory, rank)
            })
            .collect()
    };
    let unranked = |held: &[(gstreamer::ElementFactory, gstreamer::Rank)]| {
        for (factory, _) in held {
            factory.set_rank(gstreamer::Rank::NONE);
        }
    };
    // What is seen with decoders ranked out is asserted once their ranks
    // are back, so that no later test of the process meets them lowered.
    let played = record("played");
    // Every decoder of VP9 ranked out of the players' choice, as the
    // images rank libvpx's: VP9 plays nowhere here.
    let vp9 = ranks(VideoCodec::Vp9);
    unranked(&vp9);
    let vp9_played = pipeline::plays(VideoCodec::Vp9);
    let without_vp9 = record("without-vp9");
    // Neither plays: the first the machine encodes records all the same.
    let av1 = ranks(VideoCodec::Av1);
    unranked(&av1);
    let unplayed = record("unplayed");
    for (factory, rank) in av1.iter().chain(&vp9) {
        factory.set_rank(*rank);
    }
    let readded = post.is_none_or(|post| registry.add_feature(&post).is_ok());
    assert!(readded);
    assert!(played.2.plays, "{:?}", played.2);
    assert!(!vp9_played);
    // The bad set's SVT-AV1 and libaom's decoder, which ci/tools.tsv
    // installs: AV1 is recorded where only AV1 plays.
    assert_eq!(
        (without_vp9.2.row.encoder.element, without_vp9.2.plays),
        ("svtav1enc", true)
    );
    assert_eq!(
        (unplayed.2.row.encoder.element, unplayed.2.plays),
        ("vp9enc", false)
    );
    for (container, codecs, chosen, path) in [played, without_vp9, unplayed] {
        assert_eq!(
            discovered_kind(&path),
            (container, codecs),
            "{}",
            chosen.row.encoder.element
        );
    }
    closed(&window);
}

/// The container and codecs of the video at `path`, as a player reads it.
fn discovered_kind(path: &Path) -> (String, Vec<String>) {
    let (container, codecs, length) = discovered(path);
    assert!(length >= 1000, "{length} ms");
    (container, codecs)
}

/// A machine without any encoder of the table records no video: the
/// person is told, the journal says it as an error, and no file is left.
fn no_encoder() {
    let root = scratch("no-encoder-");
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    let registry = gstreamer::Registry::get();
    let removed: Vec<gstreamer::PluginFeature> = recording::ROWS
        .iter()
        .filter_map(|row| registry.lookup_feature(row.encoder.element))
        .collect();
    for feature in &removed {
        registry.remove_feature(feature);
    }
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    drained();
    let state = window.state();
    let added: Vec<bool> = removed
        .iter()
        .map(|feature| registry.add_feature(feature).is_ok())
        .collect();
    assert_eq!(added, vec![true; removed.len()]);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::VIDEO_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    assert_eq!(
        failure.text,
        format!(
            "{}: no encoder of video is installed",
            messages::VIDEO_FAILED.identifier
        )
    );
    assert_eq!(state, State::Viewing);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// VP9 in MP4 without the parser MP4 takes VP9 through: the muxer refuses
/// the caps libvpx hands it, and the branch fails as its first frame comes,
/// before anything reached the file.
const UNNEGOTIATED: Row = Row {
    container: Container::Mp4,
    ..LIBVPX
};

/// `row`, as one the machine plays.
fn played(row: Row) -> Chosen {
    Chosen { row, plays: true }
}

/// A silent video started by `window` with `encoders`, in the video mode,
/// where only the camera's frames reach the muxer.
fn started_with(root: &Path, encoders: &[Row]) -> Window {
    let settings = fresh_settings();
    set_boolean(&settings, keys::RECORD_SOUND, false);
    let window = shown_with(root, &[FRONT], &settings);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    act(&window, "win.mode", Some(&"video".to_variant()));
    window.record_with(&pipeline, encoders.iter().copied().map(played).collect());
    window
}

/// An encoder that fails before its first frame reached the file gives way
/// to the next of the machine's: the video is recorded whole by it, in its
/// container, and the camera shows on.
fn next_encoder() {
    let root = scratch("next-encoder-");
    let window = started_with(root.path(), &[UNNEGOTIATED, LIBVPX]);
    assert_eq!(window.state(), State::Recording);
    // The next encoder's video begun -- its file made as the first gives
    // way -- and then its own frames, not the clock's seconds: three
    // seconds run recorded 733 to 900 ms where the flakes stage starved
    // the program (row 7, 2026-12-25), the first encoder's failure and the
    // next's start taking the rest; and the first encoder's frames, counted
    // before it failed, ended its video before it gave way.
    let videos = root.path().join("Videos");
    until("the next encoder records", || {
        files(&videos)
            .iter()
            .any(|file| file.extension().and_then(|extension| extension.to_str()) == Some("webm"))
    });
    recorded_for(&window, 2);
    assert_eq!(window.state(), State::Recording);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    draws_on(&window);
    // The first encoder's file, empty, is gone with it.
    let written = files(&videos);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(
        written[0]
            .extension()
            .and_then(|extension| extension.to_str()),
        Some("webm")
    );
    let (container, codecs, length) = discovered(&written[0]);
    assert_eq!(
        (container.as_str(), codecs.as_slice()),
        ("video/webm", ["video/x-vp9".to_owned()].as_slice())
    );
    assert!(length >= 1000, "{length} ms");
    closed(&window);
}

/// An encoder that fails before its first frame with none of the
/// machine's left: the person is told, no file is left, and the camera
/// shows on.
fn no_next_encoder() {
    let root = scratch("no-next-encoder-");
    let window = started_with(root.path(), &[UNNEGOTIATED]);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::VIDEO_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    until("the camera shows on", || window.state() == State::Viewing);
    assert!(
        window
            .pipeline()
            .is_some_and(|pipeline| !pipeline.is_recording())
    );
    draws_on(&window);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// An encoder that fails before its first frame, and a next one whose
/// branch cannot be built: the person is told, no file is left, and the
/// camera shows on.
fn unbuilt_next_encoder() {
    let root = scratch("unbuilt-next-encoder-");
    let unbuilt = Row {
        encoder: VideoEncoder {
            element: "atomosnosuchencoder",
            ..LIBVPX.encoder
        },
        ..LIBVPX
    };
    let window = started_with(root.path(), &[UNNEGOTIATED, unbuilt]);
    toasted(&window, &translated(messages::VIDEO_FAILED));
    let failure = journal::awaited(Sought::Failure(messages::VIDEO_FAILED.identifier));
    assert_eq!(failure.priority, Priority::Error);
    // The first encoder's failure, said before the next was tried, with
    // why it failed, which the pipeline words.
    let begins = format!(
        "a video by {} failed before its first frame (",
        UNNEGOTIATED.encoder.element
    );
    let ends = format!("): it is recorded by {} instead", unbuilt.encoder.element);
    let everything = journal::recorded().entries;
    let warned = everything
        .iter()
        .find(|entry| entry.text.starts_with(&begins) && entry.text.ends_with(&ends))
        .unwrap_or_else(|| {
            let said: Vec<String> = everything.iter().map(journal::said).collect();
            panic!("the encoder's failure was not said: {}", said.join("; "))
        });
    assert_eq!(warned.priority, Priority::Warning);
    until("the camera shows on", || window.state() == State::Viewing);
    draws_on(&window);
    assert_eq!(
        files(&root.path().join("Videos")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// The shutter's sound reaches the speaker where the setting is on, and
/// nothing does where it is off.
fn shutter_sound() {
    let root = scratch("sound-");
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    let before = provider::sounded();
    super::capture::photographed(&window, &root.path().join("Pictures"));
    until("the shutter sounds", || provider::sounded() > before);
    until("the sound ends", || !window.sounds());
    std::fs::remove_dir_all(root.path().join("Pictures"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    set_boolean(&settings, keys::SHUTTER_SOUND, false);
    let quiet = provider::sounded();
    super::capture::photographed(&window, &root.path().join("Pictures"));
    running(1);
    assert_eq!(provider::sounded(), quiet);
    closed(&window);
    // A speaker that cannot be made: the picture is taken all the same,
    // in silence.
    let root = scratch("speechless-");
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        Devices {
            speaker: speechless,
            ..TESTED
        },
        &fresh_settings(),
    );
    streaming(&window);
    super::capture::photographed(&window, &root.path().join("Pictures"));
    assert!(!window.sounds());
    assert_eq!(provider::sounded(), quiet);
    closed(&window);
}

/// A speaker that cannot be made: no element of its factory is there.
fn speechless() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("atomos-no-such-speaker").build()
}

/// The guidelines' key shows and hides them, as the setting does; the
/// mirror turned off shows a front camera as it sees, at once and for a
/// camera plugged in after it was turned off while none showed.
fn guidelines_and_mirror() {
    let root = scratch("view-");
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    let guidelines: gtk::DrawingArea = part(&window, "guidelines");
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    assert!(!guidelines.is_visible());
    act(&window, "win.show-composition-guidelines", None);
    assert!(settings.boolean(keys::GUIDELINES));
    assert!(guidelines.is_visible());
    thirds_drawn(&window, &guidelines, &viewfinder);
    let front = |mirrored| {
        asked_turn(Orientation {
            rotation: Rotation::Upright,
            mirrored,
        })
    };
    assert_eq!(turn(&viewfinder), front(true));
    set_boolean(&settings, keys::MIRROR, false);
    assert_eq!(turn(&viewfinder), front(false));
    set_boolean(&settings, keys::MIRROR, true);
    assert_eq!(turn(&viewfinder), front(true));
    act(&window, "win.show-composition-guidelines", None);
    assert!(!guidelines.is_visible());
    closed(&window);
    // Turned off while no camera shows, the mirror is off for the camera
    // plugged in after.
    let window = opened_with(
        places(root.path()),
        &[],
        Answers::Granted,
        TESTED,
        &settings,
    );
    until("no camera is shown", || window.state() == State::Absent);
    set_boolean(&settings, keys::MIRROR, false);
    provider::plug(&[FRONT]);
    streaming(&window);
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    assert_eq!(turn(&viewfinder), front(false));
    closed(&window);
}

/// The guidelines drawn part the picture the viewfinder shows into thirds:
/// across the middle of the area, the lines down cross at a third and two
/// thirds of the picture as it is fitted in -- and nowhere else.
fn thirds_drawn(window: &Window, guidelines: &gtk::DrawingArea, viewfinder: &gtk::Picture) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(guidelines).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (width, height) = (
        usize::try_from(drawn.width()).unwrap_or_default(),
        usize::try_from(drawn.height()).unwrap_or_default(),
    );
    let mut pixels = vec![0_u8; width * height * 4];
    drawn.download(&mut pixels, width * 4);
    // Each pixel's alpha, its fourth byte, across the middle row.
    let row = height / 2;
    let marked: Vec<usize> = (0..width)
        .filter(|column| pixels[(row * width + column) * 4 + 3] > 0)
        .collect();
    let ratio = viewfinder
        .paintable()
        .map_or(0.0, |paintable| paintable.intrinsic_aspect_ratio());
    #[expect(
        clippy::cast_precision_loss,
        reason = "a widget's size is far below the 2^52 an f64 holds exactly"
    )]
    let (area_width, area_height) = (width as f64, height as f64);
    let shown_width = (area_height * ratio).min(area_width);
    let left = (area_width - shown_width) / 2.0;
    let lines = [left + shown_width / 3.0, left + shown_width * 2.0 / 3.0];
    #[expect(
        clippy::cast_precision_loss,
        reason = "a column is far below the 2^52 an f64 holds exactly"
    )]
    let near = |column: usize, line: f64| (column as f64 + 0.5 - line).abs() <= 1.5;
    assert!(ratio > 0.0, "the viewfinder shows a picture");
    assert!(
        marked
            .iter()
            .all(|column| lines.iter().any(|line| near(*column, *line))),
        "{marked:?} against {lines:?}"
    );
    assert!(
        lines
            .iter()
            .all(|line| marked.iter().any(|column| near(*column, *line))),
        "{marked:?} against {lines:?}"
    );
}

/// A picture taken is the gallery's, its button named for the Image
/// Viewer; a video's for the Video Player; where no app opens it, the
/// person is told, and the journal says it as an error.
fn gallery() {
    let root = scratch("gallery-");
    let window = opened(places(root.path()), &[FRONT]);
    let button: gtk::Button = part(&window, "gallery_button");
    assert!(!button.is_visible());
    // Nothing to open yet: the action, turned on as a stale one would be,
    // opens nothing.
    window.action_set_enabled("win.gallery", true);
    act(&window, "win.gallery", None);
    assert_eq!(window.gallery(), None);
    let picture = super::capture::photographed(&window, &root.path().join("Pictures"));
    assert!(button.is_visible());
    assert_eq!(window.gallery().map(|capture| capture.path), Some(picture));
    assert!(
        part::<gtk::Image>(&window, "gallery_thumbnail")
            .paintable()
            .is_some()
    );
    let video = recorded(&window, &root.path().join("Videos"));
    assert_eq!(
        window
            .gallery()
            .map(|capture| (capture.path, capture.media_type)),
        Some((video, "video/webm"))
    );
    // The tests' session has no app that opens a video by activation.
    act(&window, "win.gallery", None);
    toasted(&window, &translated(messages::GALLERY_FAILED));
    let failure = journal::awaited(Sought::Failure("the last capture could not be opened"));
    assert_eq!(failure.priority, Priority::Error);
    closed(&window);
}

/// The newest capture of the person's folders, by its time, is the
/// gallery's from the window's start, shown by its kind's icon; a file of
/// another kind is none.
fn gallery_at_start() {
    let root = scratch("newest-");
    let write = |path: &Path, seconds: u64| {
        std::fs::create_dir_all(path.parent().unwrap_or(path))
            .and_then(|()| std::fs::write(path, b"capture"))
            .and_then(|()| {
                std::fs::File::options()
                    .write(true)
                    .open(path)?
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(seconds))
            })
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    };
    let older = root.path().join("Pictures/Photo from 2026.jpeg");
    let newer = root.path().join("Videos/Recording from 2026.webm");
    let other = root.path().join("Videos/notes.txt");
    write(&older, 1_000);
    write(&newer, 2_000);
    write(&other, 3_000);
    let window = Window::new(
        &super::registered(),
        &fresh_settings(),
        places(root.path()),
        TESTED,
        super::clock(),
    );
    assert_eq!(window.gallery().map(|capture| capture.path), Some(newer));
    assert!(part::<gtk::Button>(&window, "gallery_button").get_visible());
    // Each kind's icon, shown at the button's size.
    assert_eq!(
        window.gallery().map(|capture| capture.icon()),
        Some("video-x-generic-symbolic")
    );
    let shown: gtk::Image = part(&window, "gallery_thumbnail");
    assert_eq!(
        (shown.icon_name().as_deref(), shown.pixel_size()),
        (Some("video-x-generic-symbolic"), i32::from(SIDE))
    );
    assert_eq!(
        Capture::of(&older).map(|capture| capture.icon()),
        Some("image-x-generic-symbolic")
    );
    window.destroy();
    drained();
}

/// Verifies: R15.3. Technique: partition. Oracle: specification.
///
/// A picture taken: the small round picture at the bottom left shows the
/// middle of its frame as the last capture, at the button's size, and the
/// round button is ready for the next, the bottom bar as high as before --
/// the camera's frame of 640 by 480, far larger than the button.
fn last_capture_shown() {
    let root = scratch("taken-");
    let window = opened(places(root.path()), &[FRONT]);
    assert_eq!(window.mode(), Mode::Picture);
    let toolbar: adw::ToolbarView = part(&window, "toolbar");
    let shutter: gtk::Button = part(&window, "shutter");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let bar = toolbar.bottom_bar_height();
    let taken = super::capture::photographed(&window, &root.path().join("Pictures"));
    assert_eq!(window.gallery().map(|capture| capture.path), Some(taken));
    let button: gtk::Button = part(&window, "gallery_button");
    assert!(button.is_visible() && button.is_sensitive());
    // The thumbnail is the button's square in the window's pixels, never
    // the frame.
    let thumbnail = part::<gtk::Image>(&window, "gallery_thumbnail")
        .paintable()
        .and_downcast::<gtk::gdk::Texture>()
        .unwrap_or_else(|| panic!("the last capture shows no thumbnail"));
    let pixels = i32::from(SIDE) * window.scale_factor();
    assert_eq!((thumbnail.width(), thumbnail.height()), (pixels, pixels));
    // Laid out, the button is 48 by 48, the shutter its round 64 by 64,
    // and the bar keeps its height.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let side = f32::from(SIDE);
    let gallery = bounds(&button, &window);
    assert_eq!((gallery.width(), gallery.height()), (side, side));
    let round = bounds(&shutter, &window);
    assert_eq!((round.width(), round.height()), (64.0, 64.0));
    assert_eq!(toolbar.bottom_bar_height(), bar);
    assert_eq!(
        shutter.tooltip_text().as_deref(),
        Some(translated(messages::TAKE_PICTURE).as_str())
    );
    drawn_and_named(&window, "last-capture");
    closed(&window);
}

/// Verifies: R13.2. Technique: fault-injection. Oracle: observation.
///
/// Verifies: R13.2. Technique: fault-injection. Oracle: specification.
///
/// A picture taken while the viewfinder shows a frame of no size -- a
/// camera's stream before its first frame -- has no thumbnail to draw:
/// the last capture shows its kind's icon, at the button's size.
fn unsized_frame() {
    let root = scratch("unsized-");
    let window = opened(places(root.path()), &[FRONT]);
    part::<gtk::Picture>(&window, "viewfinder")
        .set_paintable(Some(&gtk::gdk::Paintable::new_empty(0, 0)));
    let taken = super::capture::photographed(&window, &root.path().join("Pictures"));
    assert_eq!(window.gallery().map(|capture| capture.path), Some(taken));
    let shown: gtk::Image = part(&window, "gallery_thumbnail");
    assert_eq!(
        (shown.icon_name().as_deref(), shown.pixel_size()),
        (Some("image-x-generic-symbolic"), i32::from(SIDE))
    );
    closed(&window);
}

/// The last capture pressed where no app opens a picture: a toast at the
/// bottom of the window says it could not be opened, and the journal has
/// why, an error.
fn unopened_said() {
    let root = scratch("unopened-");
    assert_eq!(default_app("image/jpeg"), None);
    let window = opened(places(root.path()), &[FRONT]);
    let taken = super::capture::photographed(&window, &root.path().join("Pictures"));
    assert_eq!(window.gallery().map(|capture| capture.path), Some(taken));
    act(&window, "win.gallery", None);
    toasted(&window, &translated(messages::GALLERY_FAILED));
    let failure = journal::awaited(Sought::Failure("the last capture could not be opened"));
    assert_eq!(failure.priority, Priority::Error);
    assert!(part::<gtk::Button>(&window, "gallery_button").is_visible());
    // The picture and the tree alone: the toast's close button is
    // libadwaita's own, which gives it no accessible name (the UI library's
    // toast names it; roadmap M22.412).
    pictured(&window, "last-capture-unopened");
    closed(&window);
}

/// The camera shows a QR code of a link: in the code mode it is read, its
/// sheet opened with Open Link, and Copy puts the link on the clipboard.
fn link_code() {
    let root = scratch("link-");
    let settings = fresh_settings();
    let camera = Plugged {
        sends: Sends::Link,
        ..USB
    };
    let window = shown_with(root.path(), &[camera], &settings);
    act(&window, "win.mode", Some(&"qr-detection".to_variant()));
    assert_eq!(window.mode(), Mode::Code);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    assert!(pipeline.is_reading_codes());
    until("the code is read", || window.code().is_some());
    assert_eq!(
        window.code(),
        Some(Content::Link("https://example.org/atomos".to_owned()))
    );
    assert!(part::<adw::BottomSheet>(&window, "code_sheet").is_open());
    assert!(part::<gtk::Button>(&window, "open_code_button").is_visible());
    assert_eq!(
        part::<adw::ActionRow>(&window, "code_row")
            .subtitle()
            .as_deref(),
        Some("https://example.org/atomos")
    );
    // Closed by the person, the sheet stays closed while the same code is
    // read again.
    let sheet: adw::BottomSheet = part(&window, "code_sheet");
    sheet.set_open(false);
    running(1);
    assert!(!sheet.is_open());
    act(&window, "win.copy-code", None);
    toasted(&window, &translated(messages::COPIED));
    let clipboard = gtk::prelude::WidgetExt::clipboard(&window);
    let copied = glib::MainContext::default()
        .block_on(clipboard.read_text_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(copied.as_deref(), Some("https://example.org/atomos"));
    // A link carries no secret: copied as any text, which the clipboard's
    // history may keep.
    let formats = clipboard.formats();
    assert!(
        formats.contain_mime_type("text/plain;charset=utf-8") && !clipboard::is_secret(&formats),
        "{:?}",
        formats.mime_types()
    );
    // Back to pictures: no code is read, and the sheet closes.
    act(&window, "win.mode", Some(&"picture".to_variant()));
    assert!(!pipeline.is_reading_codes());
    assert!(!part::<adw::BottomSheet>(&window, "code_sheet").is_open());
    closed(&window);
}

/// Verifies: R18.2, R22.37. Technique: scenario. Oracle: specification.
///
/// The camera shows a QR code of text -- a Wi-Fi network's, its password
/// in it --: offered to copy, never to open, and copied as a secret, its
/// text whole and the mark beside it (decision 0303, item 7); and the
/// shutter takes nothing in the code mode.
fn text_code() {
    let root = scratch("text-");
    let settings = fresh_settings();
    set(&settings, keys::CAPTURE_MODE, "qr-detection");
    let camera = Plugged {
        sends: Sends::Text,
        ..USB
    };
    let window = shown_with(root.path(), &[camera], &settings);
    until("the code is read", || window.code().is_some());
    assert_eq!(
        window.code(),
        Some(Content::Text("WIFI:T:WPA;S:atomos;P:camera;;".to_owned()))
    );
    assert!(!part::<gtk::Button>(&window, "open_code_button").is_visible());
    act(&window, "win.copy-code", None);
    toasted(&window, &translated(messages::COPIED));
    let copied = gtk::prelude::WidgetExt::clipboard(&window);
    assert_eq!(
        glib::MainContext::default()
            .block_on(copied.read_text_future())
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .as_deref(),
        Some("WIFI:T:WPA;S:atomos;P:camera;;")
    );
    assert!(
        clipboard::is_secret(&copied.formats()),
        "{:?}",
        copied.formats().mime_types()
    );
    assert!(!part::<gtk::Button>(&window, "shutter").is_visible());
    assert!(!part::<gtk::MenuButton>(&window, "countdown_button").is_visible());
    act(&window, "win.shutter", None);
    act(&window, "win.open-code", None);
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        files(&root.path().join("Pictures")),
        Vec::<std::path::PathBuf>::new()
    );
    closed(&window);
}

/// Verifies: R15.3. Technique: scenario. Oracle: approved.
///
/// A QR code of a link read in the code mode: the sheet at the bottom shows
/// its text, with the buttons that copy it and open the link, over the
/// bottom bar and its mode buttons, which a press there no longer reaches.
fn code_shown() {
    let root = scratch("code-drawn-");
    let settings = fresh_settings();
    set(&settings, keys::CAPTURE_MODE, "qr-detection");
    let camera = Plugged {
        sends: Sends::Link,
        ..USB
    };
    let window = shown_with(root.path(), &[camera], &settings);
    until("the code is read", || window.code().is_some());
    assert_eq!(
        window.code(),
        Some(Content::Link("https://example.org/atomos".to_owned()))
    );
    assert!(part::<adw::BottomSheet>(&window, "code_sheet").is_open());
    assert_eq!(
        part::<adw::ActionRow>(&window, "code_row")
            .subtitle()
            .as_deref(),
        Some("https://example.org/atomos")
    );
    assert!(part::<gtk::Button>(&window, "open_code_button").is_visible());
    assert!(!part::<gtk::Button>(&window, "shutter").is_visible());
    // The sheet lies over the bottom bar: its buttons take the press at
    // their middle, and the mode buttons' middle is one of the two parts
    // libadwaita lays over a modal bottom sheet's content, its CSS nodes
    // `sheet` and `dimming`.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let sheet: adw::BottomSheet = part(&window, "code_sheet");
    for button in ["copy_code_button", "open_code_button"] {
        assert!(
            reached(&part::<gtk::Button>(&window, button), &window),
            "{button}"
        );
    }
    let toggles: adw::ToggleGroup = part(&window, "mode_toggles");
    let over = sheet_part(&sheet, pressed_at(&toggles, &window));
    assert!(
        ["sheet", "dimming"].contains(&over.css_name().as_str()),
        "{}",
        over.css_name()
    );
    drawn_and_named(&window, "code");
    // Closed as a person closes it, by a press on the dimmed window outside
    // the sheet -- the `dimming`'s own click gesture, given the press and
    // its release -- the mode buttons take a press again.
    let dimming = sheet
        .first_child()
        .into_iter()
        .flat_map(|first| std::iter::successors(Some(first), gtk::Widget::next_sibling))
        .find(|widget| widget.css_name() == "dimming")
        .unwrap_or_else(|| panic!("the modal sheet lays no dimming over the window"));
    let click = dimming
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .find_map(|controller| controller.downcast::<gtk::GestureClick>().ok())
        .unwrap_or_else(|| panic!("the dimming takes no click"));
    for signal in ["pressed", "released"] {
        click.emit_by_name::<()>(signal, &[&1_i32, &1.0_f64, &1.0_f64]);
    }
    until("the sheet closes", || !sheet.is_open());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(reached(&toggles, &window));
    closed(&window);
}

/// The part of `sheet`, a child of it, that `pressed` lies in: what the
/// bottom sheet lays at the place pressed.
fn sheet_part(sheet: &adw::BottomSheet, pressed: gtk::Widget) -> gtk::Widget {
    std::iter::successors(Some(pressed), gtk::Widget::parent)
        .find(|widget| widget.parent().as_ref() == Some(sheet.upcast_ref()))
        .unwrap_or_else(|| panic!("the place pressed is not the sheet's"))
}

/// The session holds the screen on for the Camera while it shows a camera
/// -- the viewfinder's inhibition -- and also its end and sleep off while
/// a video records; each is let go as its reason ends.
fn inhibited() {
    let root = scratch("inhibited-");
    let services = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    services.forget();
    let inhibition = |reason: Reason, why| session::Inhibition {
        application: application::PROGRAM.identifier.word().to_owned(),
        why: translated(why),
        flags: reason.flags().bits(),
    };
    let showing = inhibition(Reason::Playing, messages::SHOWING);
    let recording = inhibition(Reason::Writing, messages::RECORDING);
    let window = opened(places(root.path()), &[FRONT]);
    assert!(window.holds_the_screen());
    until("the session holds the screen", || {
        services.held() == [showing.clone()]
    });
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    until("the session holds the recording", || {
        services.held() == [showing.clone(), recording.clone()]
    });
    recorded_for(&window, 1);
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    until("the recording's inhibition goes", || {
        services.held() == [showing.clone()]
    });
    closed(&window);
    until("the screen is let go", || services.held().is_empty());
}

/// Three cameras: the menu lists them by name, and one chosen from it is
/// shown; two cameras have the switch instead.
fn camera_menu() {
    let root = scratch("menu-");
    let window = opened(places(root.path()), &[FRONT, BACK, USB]);
    assert!(part::<gtk::MenuButton>(&window, "camera_button").is_visible());
    assert!(!part::<gtk::Button>(&window, "switch_button").is_visible());
    let menu = part::<gtk::MenuButton>(&window, "camera_button")
        .menu_model()
        .unwrap_or_else(|| panic!("the cameras' menu"));
    let names: Vec<String> = (0..menu.n_items())
        .filter_map(|item| {
            menu.item_attribute_value(item, gio::MENU_ATTRIBUTE_LABEL, None)
                .and_then(|label| label.get::<String>())
        })
        .collect();
    assert_eq!(names, ["Front Camera", "Back Camera", "USB Camera"]);
    act(&window, "win.camera", Some(&BACK.name.to_variant()));
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(BACK.name));
    // A camera not listed is not chosen.
    act(
        &window,
        "win.camera",
        Some(&"v4l2_input.unplugged".to_variant()),
    );
    assert_eq!(window.current().as_deref(), Some(BACK.name));
    assert_eq!(window.state(), State::Viewing);
    assert_eq!(
        window
            .action_state("camera")
            .and_then(|state| state.get::<String>())
            .as_deref(),
        Some(BACK.name)
    );
    closed(&window);
}

/// The preferences list the camera's sizes; one chosen holds the camera
/// to it at its fastest rate, the camera opening again; "Automatic" lets
/// it go.
fn preferred_mode() {
    let root = scratch("mode-");
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    let resolution: ChoiceRow = part(&preferences, "resolution");
    let rate: ChoiceRow = part(&preferences, "rate");
    let automatic = translated(explanation::AUTOMATIC);
    sizes_explained(&resolution);
    assert_eq!(
        choice_labels(&resolution),
        [
            automatic.clone(),
            "640 \u{00d7} 480".to_owned(),
            "320 \u{00d7} 240".to_owned()
        ]
    );
    assert_eq!(choice_labels(&rate), std::slice::from_ref(&automatic));
    assert!(!rate.is_sensitive());
    resolution.set_selected(2);
    drained();
    assert_eq!(choice_labels(&rate), ["30 fps"]);
    let thirty = Rate::new(30, 1).unwrap_or_else(|| panic!("a rate"));
    assert_eq!(
        window.wanted(FRONT.name),
        Some(Wanted {
            width: 320,
            height: 240,
            rate: thirty,
        })
    );
    until("the camera opens again in its new mode", || {
        window.state() == State::Viewing
            && window
                .pipeline()
                .is_some_and(|pipeline| pipeline.choice().width == 320)
    });
    // The larger size offers two rates, the fastest first; the slower one
    // chosen holds the camera to it.
    resolution.set_selected(1);
    drained();
    assert_eq!(choice_labels(&rate), ["30 fps", "15 fps"]);
    assert!(rate.is_sensitive());
    let fifteen = Rate::new(15, 1).unwrap_or_else(|| panic!("a rate"));
    rate.set_selected(1);
    drained();
    let slow = Wanted {
        width: 640,
        height: 480,
        rate: fifteen,
    };
    assert_eq!(window.wanted(FRONT.name), Some(slow));
    until("the camera opens again at the slower rate", || {
        window.state() == State::Viewing
            && window
                .pipeline()
                .is_some_and(|pipeline| pipeline.choice().rate == fifteen)
    });
    preferences.close();
    drained();
    // Opened again, the preferences select the size and rate chosen.
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    let resolution: ChoiceRow = part(&preferences, "resolution");
    let rate: ChoiceRow = part(&preferences, "rate");
    assert_eq!((resolution.selected(), rate.selected()), (1, 1));
    assert_eq!(
        sentences(&rate),
        [
            translated(messages::RATE_FASTEST),
            translated(messages::RATE_SLOWER)
        ]
    );
    resolution.set_selected(0);
    drained();
    assert_eq!(window.wanted(FRONT.name), None);
    until("the camera opens again in its automatic mode", || {
        window.state() == State::Viewing
            && window.pipeline().is_some_and(|pipeline| {
                (pipeline.choice().width, pipeline.choice().rate) == (640, thirty)
            })
    });
    assert_eq!(
        rate_text(Rate::new(30_000, 1001).unwrap_or(thirty), '.'),
        "29.97"
    );
    assert_eq!(rate_text(Rate::new(15, 2).unwrap_or(thirty), '.'), "7.50");
    // In the locale's radix: German's comma.
    assert_eq!(
        rate_text(Rate::new(30_000, 1001).unwrap_or(thirty), ','),
        "29,97"
    );
    assert_eq!(rate_text(thirty, ','), "30");
    preferences.close();
    closed(&window);
}

/// The preferences list the default microphone and those connected -- no
/// monitor of an output -- and keep the one chosen by its name; the video
/// formats are the machine's; the picture format is kept by its nick.
fn preferred_devices() {
    let root = scratch("devices-");
    provider::connect(&[
        ("mic.usb", "USB Microphone", false),
        ("speakers.monitor", "Monitor of Speakers", true),
        ("mic.internal", "Internal Microphone", false),
    ]);
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    let microphone: adw::ComboRow = part(&preferences, "microphone");
    assert_eq!(microphone.title(), "_Input Device", "the desktop's noun");
    let count = |row: &adw::ComboRow| row.model().map_or(0, |model| model.n_items());
    until("the microphones are listed", || count(&microphone) == 3);
    let words = |row: &adw::ComboRow, item| {
        row.model()
            .and_downcast::<gtk::StringList>()
            .and_then(|model| model.string(item))
            .map(String::from)
    };
    assert_eq!(
        (0..3)
            .map(|item| words(&microphone, item))
            .collect::<Vec<_>>(),
        [
            Some(translated(messages::DEFAULT_MICROPHONE)),
            Some("Internal Microphone".to_owned()),
            Some("USB Microphone".to_owned()),
        ]
    );
    microphone.set_selected(2);
    drained();
    assert_eq!(
        settings::microphone(&settings),
        ("mic.usb".to_owned(), "USB Microphone".to_owned())
    );
    // One plugged in while the preferences are open is listed.
    provider::connect(&[
        ("mic.usb", "USB Microphone", false),
        ("speakers.monitor", "Monitor of Speakers", true),
        ("mic.internal", "Internal Microphone", false),
        ("mic.headset", "Headset Microphone", false),
    ]);
    until("the microphone plugged in is listed", || {
        count(&microphone) == 4
    });
    assert_eq!(words(&microphone, 1).as_deref(), Some("Headset Microphone"));
    assert_eq!(microphone.selected(), 3);
    microphone.set_selected(0);
    drained();
    assert_eq!(
        settings::microphone(&settings),
        (String::new(), String::new())
    );
    // Sound turned off: no microphone to choose.
    part::<adw::SwitchRow>(&preferences, "record_sound").set_active(false);
    assert!(!settings.boolean(keys::RECORD_SOUND));
    assert!(!microphone.is_sensitive());
    // Sound turned off: no sound quality to choose either.
    assert!(!part::<ChoiceRow>(&preferences, "sound_quality").is_sensitive());
    let picture_format: ChoiceRow = part(&preferences, "picture_format");
    let picture_quality: ChoiceRow = part(&preferences, "picture_quality");
    assert!(picture_quality.is_sensitive());
    picture_format.set_selected(2);
    drained();
    assert_eq!(settings.string(keys::PICTURE_FORMAT), "png");
    // PNG is lossless: it has no quality to choose.
    assert!(!picture_quality.is_sensitive());
    picture_format.set_selected(0);
    drained();
    assert_eq!(settings.string(keys::PICTURE_FORMAT), "automatic");
    preferences.close();
    closed(&window);
    // A chosen microphone no longer connected is listed by the
    // description it was chosen by, and said not connected.
    provider::connect(&[]);
    settings
        .set(keys::MICROPHONE, ("mic.gone", "Gone Microphone"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = shown_with(root.path(), &[FRONT], &settings);
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    let microphone: adw::ComboRow = part(&preferences, "microphone");
    until("the microphones are listed", || count(&microphone) == 2);
    assert_eq!(
        words(&microphone, 1),
        Some(filled(messages::NOT_CONNECTED, &["Gone Microphone"]))
    );
    assert_eq!(microphone.selected(), 1);
    preferences.close();
    closed(&window);
}

/// In German the microphone row is the desktop's input device, the
/// default its default microphone, and a chosen one no longer connected
/// said not connected: the words Settings and the Sound Recorder show.
fn german_microphones() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let root = scratch("german-microphones-");
    provider::connect(&[("mic.internal", "Internal Microphone", false)]);
    let settings = fresh_settings();
    settings
        .set(keys::MICROPHONE, ("mic.gone", "Gone Microphone"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = shown_with(root.path(), &[FRONT], &settings);
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    let microphone: adw::ComboRow = part(&preferences, "microphone");
    let listed = |row: &adw::ComboRow| {
        row.model()
            .and_downcast::<gtk::StringList>()
            .map_or_else(Vec::new, |model| {
                (0..model.n_items())
                    .filter_map(|item| model.string(item))
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
    };
    until("the microphones are listed", || {
        listed(&microphone).len() == 3
    });
    let title = microphone.title();
    let words = listed(&microphone);
    preferences.close();
    closed(&window);
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    fresh_settings();
    assert_eq!(title, "_Eingabeger\u{e4}t");
    assert_eq!(
        words,
        [
            "Standardmikrofon",
            "Internal Microphone",
            "Gone Microphone (nicht verbunden)"
        ]
    );
}

/// Every size is explained: the automatic one by what it chooses, the
/// largest and the smaller ones by their effect, each with the size a
/// minute of video takes in it; the row shows the chosen one's.
fn sizes_explained(resolution: &ChoiceRow) {
    assert_eq!(
        sentences(resolution),
        [
            translated(messages::SIZE_AUTOMATIC),
            translated(messages::SIZE_LARGEST),
            translated(messages::SIZE_SMALLER),
        ]
    );
    for choice in resolution.choices() {
        let facts = choice.facts.unwrap_or_default();
        assert!(
            facts.starts_with("About ") && facts.contains(" a minute"),
            "{facts}"
        );
    }
    assert_eq!(
        resolution.subtitle().map(String::from),
        resolution.chosen().map(|choice| choice.explanation())
    );
}

/// The sentences of `row`'s choices.
fn sentences(row: &ChoiceRow) -> Vec<String> {
    row.choices()
        .into_iter()
        .map(|choice| choice.sentence)
        .collect()
}

/// The labels of `row`'s choices.
fn choice_labels(row: &ChoiceRow) -> Vec<String> {
    row.choices()
        .into_iter()
        .map(|choice| choice.label)
        .collect()
}

/// The preferences offer "Automatic (recommended)" first, then the video
/// formats the machine records and plays and every quality step, each
/// explained by its sentence and its size; a choice is written to the
/// settings by its word, and every size follows it.
fn preferred_encoding() {
    let root = scratch("encoding-");
    let settings = fresh_settings();
    let window = shown_with(root.path(), &[FRONT], &settings);
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    let automatic = translated(explanation::AUTOMATIC);
    let format: ChoiceRow = part(&preferences, "video_format");
    let present = |element: &str| gstreamer::ElementFactory::find(element).is_some();
    let codecs = recording::choices(present, pipeline::plays);
    let mut expected = vec![automatic.clone()];
    for codec in &codecs {
        let row = recording::encoders(present, pipeline::plays, Some(*codec))[0].row;
        expected.push(format!("{} ({})", row.container.named(), codec.named()));
    }
    assert_eq!(choice_labels(&format), expected);
    assert_eq!(format.selected(), 0);
    for (choice, codec) in format.choices().iter().skip(1).zip(&codecs) {
        assert_eq!(
            choice.sentence,
            translated(explanation::video_codec(*codec))
        );
        let facts = choice.facts.clone().unwrap_or_default();
        assert!(facts.contains(" a minute"), "{facts}");
    }
    // Every quality row: "Automatic", then the five steps.
    let steps: Vec<String> = std::iter::once(automatic.clone())
        .chain(Step::ALL.map(|step| translated(explanation::step_label(step))))
        .collect();
    let video: ChoiceRow = part(&preferences, "video_quality");
    let sound: ChoiceRow = part(&preferences, "sound_quality");
    let picture: ChoiceRow = part(&preferences, "picture_quality");
    for row in [&video, &sound, &picture] {
        assert_eq!(choice_labels(row), steps);
        assert_eq!(row.selected(), 0);
        assert!(
            row.choices()
                .iter()
                .all(|choice| !choice.sentence.is_empty())
        );
    }
    // "Automatic" is explained as the recommended step of its kind it
    // takes, sentence and size: a picture's Best (choice 5), a video's
    // and a sound's Standard (choice 3), none below upstream's quality.
    let size = |row: &ChoiceRow, place: usize| row.choices()[place].facts.clone();
    for (row, kind, place) in [
        (&video, Kind::Video, 3),
        (&sound, Kind::Sound, 3),
        (&picture, Kind::Picture, 5),
    ] {
        assert_eq!(row.choices()[0].sentence, row.choices()[place].sentence);
        assert_eq!(size(row, 0), size(row, place));
        assert_eq!(settings::step(&settings, kind).place() + 1, place);
    }
    let standard = size(&video, 3);
    video.set_selected(5);
    drained();
    assert_eq!(settings.string(keys::VIDEO_QUALITY), "best");
    // The format's size follows the quality chosen, and the format says
    // who does the work beside it.
    let best = size(&video, 5).unwrap_or_else(|| panic!("the best step's size"));
    assert!(
        size(&format, 0).is_some_and(|facts| facts.starts_with(&best) && facts.len() > best.len()),
        "{:?} after {best}",
        size(&format, 0)
    );
    assert!(standard.is_some());
    assert_eq!(size(&video, 3), standard);
    sound.set_selected(1);
    picture.set_selected(2);
    drained();
    assert_eq!(settings.string(keys::SOUND_QUALITY), "smallest");
    assert_eq!(settings.string(keys::PICTURE_QUALITY), "small");
    if let Some(last) = codecs.last() {
        format.set_selected(u32::try_from(codecs.len()).unwrap_or(0));
        drained();
        assert_eq!(settings.string(keys::VIDEO_FORMAT), last.word());
    }
    format.set_selected(0);
    drained();
    assert_eq!(settings.string(keys::VIDEO_FORMAT), "automatic");
    preferences.close();
    closed(&window);
}

/// A video in the codec the person chose, at the quality chosen: VP9 by
/// libvpx chosen on a build machine whose first row is another, its
/// encoder set at the smallest step to the smallest step's bit rate for
/// the camera's frames -- less than at the best step -- and the file VP9.
///
/// The step is read where it takes effect, in the encoder's setting, never
/// in the file's size: the recording's branch drops what its encoder
/// cannot keep up with (`pipeline`'s leaky queue), so a file's size says
/// how many frames the machine let the encoder take as well -- a best
/// step's file of 89,124 bytes against a smallest step's of 158,440, the
/// encoder starved (the flakes stage's row 7, 2026-12-30).
fn chosen_encoding() {
    let root = scratch("chosen-");
    let settings = fresh_settings();
    set_boolean(&settings, keys::RECORD_SOUND, false);
    set(&settings, keys::VIDEO_FORMAT, "vp9");
    let window = shown_with(root.path(), &[FRONT], &settings);
    let videos = root.path().join("Videos");
    let mut rates = Vec::new();
    for step in [Step::Smallest, Step::Best] {
        set(&settings, keys::VIDEO_QUALITY, step.word());
        super::capture::started(&window);
        let (set_to, frames) = encoding(&window);
        // libvpx keeps its rate in whole kilobits: the encoder's property
        // gives back the thousands of the bits it was set to (285,000 of
        // 285,696 at the smallest step of 640 by 480 at 30 frames).
        assert_eq!(
            set_to,
            recording::bitrate(VideoCodec::Vp9, step, &frames) / 1000 * 1000,
            "{step:?} for {frames:?}"
        );
        rates.push(set_to);
        let written = finished(&window, &videos);
        let (container, codecs, _) = discovered(&written);
        assert_eq!(
            (container.as_str(), codecs.as_slice()),
            ("video/webm", ["video/x-vp9".to_owned()].as_slice())
        );
        std::fs::remove_file(&written).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    assert!(
        rates[0] < rates[1],
        "smallest {} against best {} bits a second",
        rates[0],
        rates[1]
    );
    closed(&window);
}

/// The bit rate the encoder of the video `window` records is set to, in
/// bits a second, and the frames the camera's mode feeds it.
fn encoding(window: &Window) -> (u32, recording::Frames) {
    let element = LIBVPX.encoder.element;
    let encoder = super::capture::shown_graph(window)
        .by_name("recording")
        .and_then(|branch| branch.downcast::<gstreamer::Bin>().ok())
        .unwrap_or_else(|| panic!("no video is recorded"))
        .children()
        .into_iter()
        .find(|child| {
            child
                .factory()
                .is_some_and(|factory| factory.name() == element)
        })
        .unwrap_or_else(|| panic!("the video is recorded by no {element}"));
    let set_to = encoder.property::<i32>("target-bitrate");
    let frames = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"))
        .choice()
        .frames();
    (
        u32::try_from(set_to).unwrap_or_else(|_| panic!("a bit rate of {set_to}")),
        frames,
    )
}

/// Carries out the window's own shortcut for `key` as GTK does when the
/// key is pressed: whether the window took it, rather than passing it on
/// to the focused widget.
fn pressed(window: &Window, key: &str) -> bool {
    let shortcuts: Vec<gtk::Shortcut> = window
        .observe_controllers()
        .iter::<glib::Object>()
        .filter_map(|controller| controller.ok()?.downcast::<gtk::ShortcutController>().ok())
        .filter(|controller| controller.propagation_phase() == gtk::PropagationPhase::Capture)
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .filter_map(|shortcut| shortcut.ok()?.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .filter(|shortcut| {
            shortcut
                .trigger()
                .is_some_and(|trigger| trigger.to_str() == key)
        })
        .collect();
    let [shortcut] = shortcuts.as_slice() else {
        panic!("the window's own keys take {key} {} times", shortcuts.len());
    };
    let action = shortcut
        .action()
        .unwrap_or_else(|| panic!("{key} does nothing"));
    let taken = action.activate(gtk::ShortcutActionFlags::EXCLUSIVE, window, None);
    drained();
    taken
}

/// Presses `key` and lets it go, as a person strikes it: whether the
/// window took the press.
fn struck(window: &Window, key: &str) -> bool {
    let taken = pressed(window, key);
    let keyval = gtk::gdk::Key::from_name(key).unwrap_or_else(|| panic!("{key} is no key"));
    released(window, keyval);
    taken
}

/// T and Space take a picture; Space goes on to a control the person moved
/// to by the keyboard, and to a dialog; neither is taken where the shutter
/// takes nothing, as in the code mode.
fn shutter_keys() {
    let root = scratch("keys-");
    let pictures = root.path().join("Pictures");
    let window = opened(places(root.path()), &[FRONT]);
    assert!(struck(&window, "space"));
    until("the picture is written", || {
        window.state() == State::Viewing && files(&pictures).len() == 1
    });
    // The person moved to the gallery's button by the keyboard: Space is
    // the button's.
    let gallery: gtk::Button = part(&window, "gallery_button");
    assert!(gallery.grab_focus());
    window.set_focus_visible(true);
    assert!(!struck(&window, "space"));
    // T presses no button: still the shutter's where the focus is shown.
    assert!(struck(&window, "t"));
    until("the second picture is written", || {
        window.state() == State::Viewing && files(&pictures).len() == 2
    });
    window.set_focus_visible(false);
    let preferences = Preferences::new(&window);
    preferences.present(Some(&window));
    drained();
    part::<adw::SwitchRow>(&preferences, "shutter_sound").grab_focus();
    assert!(!struck(&window, "space"));
    preferences.close();
    drained();
    act(&window, "win.mode", Some(&"qr-detection".to_variant()));
    assert!(!struck(&window, "space"));
    assert_eq!(files(&pictures).len(), 2);
    closed(&window);
}

/// The camera starts and stops on `GStreamer`'s thread: a closed window's
/// camera stops there, and a start asked of it after its stop -- as one
/// queued before the stop and run after it would be -- leaves it stopped.
fn stopped_before_started() {
    let root = scratch("stopped-");
    let window = opened(places(root.path()), &[FRONT]);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    assert_eq!(provider::source_state(), gstreamer::State::Playing);
    closed(&window);
    until("the camera stops", || {
        provider::source_state() == gstreamer::State::Null
    });
    pipeline.play();
    running(1);
    assert_eq!(provider::source_state(), gstreamer::State::Null);
}

/// Installs an app reached by D-Bus activation for each `(name, media
/// type)` of `apps`, the default for its type, and waits until GIO knows
/// them.
fn install(apps: &[(&str, &str)]) {
    let (watch, ()) = Apps::changed(|| {
        let data = glib::user_data_dir().join("applications");
        std::fs::create_dir_all(&data).unwrap_or_else(|error| panic!("{}", said(&error)));
        let mut defaults = vec!["[Default Applications]".to_owned()];
        for (name, media_type) in apps {
            std::fs::write(
                data.join(format!("{name}.desktop")),
                format!(
                    "[Desktop Entry]\nType=Application\nName={name}\nDBusActivatable=true\n\
                     MimeType={media_type};\n"
                ),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            defaults.push(format!("{media_type}={name}.desktop"));
        }
        defaults.push(String::new());
        let config = glib::user_config_dir();
        std::fs::create_dir_all(&config).unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(config.join("mimeapps.list"), defaults.join("\n"))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    });
    watch.until("GIO knows the apps", || {
        apps.iter().all(|(name, media_type)| {
            default_app(media_type).is_some_and(|id| id == format!("{name}.desktop"))
        })
    });
}

/// Removes the apps `install` installed, and waits until GIO forgets them.
fn uninstall(apps: &[(&str, &str)]) {
    let (watch, ()) = Apps::changed(|| {
        let data = glib::user_data_dir().join("applications");
        for (name, _) in apps {
            std::fs::remove_file(data.join(format!("{name}.desktop")))
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        std::fs::remove_file(glib::user_config_dir().join("mimeapps.list"))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    });
    watch.until("GIO forgets the apps", || {
        apps.iter()
            .all(|(_, media_type)| default_app(media_type).is_none())
    });
}

/// The desktop identifier of the default app of `media_type`.
fn default_app(media_type: &str) -> Option<String> {
    gio::AppInfo::default_for_type(media_type, false)
        .and_then(|app| app.id())
        .map(String::from)
}

/// The picture taken opens in the Image Viewer by activation -- asked by
/// `Open` with the file's URI -- and is said where its app does not
/// answer; a link read opens in the browser the same way, and is said
/// where no app opens links.
fn opened_in_apps() {
    const VIEWER: &str = "de.ts13.atomos.Viewer";
    const BROWSER: &str = "de.ts13.atomos.Browser";
    let apps = [(VIEWER, "image/jpeg"), (BROWSER, "x-scheme-handler/https")];
    let root = scratch("apps-");
    let settings = fresh_settings();
    let camera = Plugged {
        sends: Sends::Link,
        ..USB
    };
    let window = shown_with(root.path(), &[camera], &settings);
    // No app opens links yet.
    act(&window, "win.mode", Some(&"qr-detection".to_variant()));
    until("the code is read", || window.code().is_some());
    act(&window, "win.open-code", None);
    toasted(&window, &translated(messages::LINK_FAILED));
    install(&apps);
    let browser = App::served(BROWSER).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.open-code", None);
    until("the browser is asked to open", || {
        !browser.opened().is_empty()
    });
    assert_eq!(
        browser.opened().remove(0).0,
        ["https://example.org/atomos".to_owned()]
    );
    act(&window, "win.mode", Some(&"picture".to_variant()));
    let picture = super::capture::photographed(&window, &root.path().join("Pictures"));
    // The viewer installed, but not on the bus: it does not answer.
    act(&window, "win.gallery", None);
    toasted(&window, &translated(messages::GALLERY_FAILED));
    let viewer = App::served(VIEWER).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.gallery", None);
    until("the viewer is asked to open", || {
        !viewer.opened().is_empty()
    });
    assert_eq!(
        viewer.opened().remove(0).0,
        [gio::File::for_path(&picture).uri().to_string()]
    );
    drop((viewer, browser));
    closed(&window);
    uninstall(&apps);
}

/// Verifies: REQ-QR-11. Technique: partition, state-transition. Oracle: specification.
///
/// A code's message without its text shows nothing, nor does one whose
/// text is no text; a frame the codes' sink hands without its parts is
/// passed over, and one without caps, or smaller than its caps say, is
/// said, once for each reason in a stream, the journal's line the reason
/// whole at its priority, and said again in a new stream; Copy without a
/// code copies nothing; a code read as another mode is chosen is not shown;
/// and the code mode chosen without a camera reads no code.
fn unread_codes() {
    use gstreamer::prelude::{ElementExt as _, GstBinExt as _, GstObjectExt, PadExt as _};
    let root = scratch("unread-");
    let settings = fresh_settings();
    set(&settings, keys::CAPTURE_MODE, "qr-detection");
    let window = shown_with(root.path(), &[FRONT], &settings);
    let source = provider::made_source();
    let post = |structure: gstreamer::Structure| {
        let _ = source.post_message(
            gstreamer::message::Application::builder(structure)
                .src(&source)
                .build(),
        );
        running(1);
    };
    post(gstreamer::Structure::new_empty(pipeline::CODE));
    assert_eq!(window.code(), None);
    post(
        gstreamer::Structure::builder(pipeline::CODE)
            .field(pipeline::TEXT, glib::Bytes::from_static(b"bytes"))
            .build(),
    );
    assert_eq!(window.code(), None);
    assert!(!part::<adw::BottomSheet>(&window, "code_sheet").is_open());
    // Frames passed over, by the sink of the codes' branch.
    let sink = GstObjectExt::parent(&source)
        .and_downcast::<gstreamer::Bin>()
        .and_then(|bin| bin.by_name(pipeline::CODES))
        .unwrap_or_else(|| panic!("the codes' sink"));
    let pad = sink
        .static_pad("sink")
        .unwrap_or_else(|| panic!("the codes' sink's pad"));
    until("the codes' sink has caps", || pad.current_caps().is_some());
    said_once_a_stream(&sink, &pad);
    running(1);
    assert_eq!(window.code(), None);
    let clipboard = gtk::prelude::WidgetExt::clipboard(&window);
    clipboard.set_text("kept");
    act(&window, "win.copy-code", None);
    let copied = glib::MainContext::default()
        .block_on(clipboard.read_text_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(copied.as_deref(), Some("kept"));
    // A code read as the mode changes, its message on the bus as the
    // picture mode is chosen, is not shown: codes are the code mode's.
    act(&window, "win.mode", Some(&"picture".to_variant()));
    let source = provider::made_source();
    let _ = source.post_message(
        gstreamer::message::Application::builder(
            gstreamer::Structure::builder(pipeline::CODE)
                .field(pipeline::TEXT, "late")
                .build(),
        )
        .src(&source)
        .build(),
    );
    running(1);
    assert_eq!(window.code(), None);
    assert!(!part::<adw::BottomSheet>(&window, "code_sheet").is_open());
    closed(&window);
    // Without a camera, nothing to read codes from.
    let window = opened(places(root.path()), &[]);
    act(&window, "win.mode", Some(&"qr-detection".to_variant()));
    assert_eq!(window.mode(), Mode::Code);
    assert!(window.pipeline().is_none());
    closed(&window);
}

/// Hands frames to the codes' `sink` as its `handoff` does -- without its
/// parts, at a pad without caps, smaller than the caps of its `pad` say --
/// in two streams: each reason is said once in a stream, the journal's
/// line the reason whole at its priority, and said again in the next.
fn said_once_a_stream(sink: &gstreamer::Element, pad: &gstreamer::Pad) {
    let tiny = gstreamer::Buffer::from_slice([0_u8; 4]);
    let unlinked = gstreamer::Pad::builder(gstreamer::PadDirection::Sink).build();
    let reasons = std::sync::Mutex::new(Reasons::default());
    let again = |unread: &Unread| {
        reasons
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .say(unread)
    };
    pipeline::handed(&[], &reasons);
    pipeline::handed(
        &[sink.to_value(), tiny.to_value(), unlinked.to_value()],
        &reasons,
    );
    pipeline::handed(
        &[sink.to_value(), tiny.to_value(), pad.to_value()],
        &reasons,
    );
    // Each said once: the same reason again is not said, and one not
    // said yet is said whole at its priority.
    assert_eq!(
        again(&Unread::Uncapped(glib::BoolError::new(
            "no caps",
            file!(),
            module_path!(),
            line!()
        ))),
        None
    );
    assert_eq!(
        again(&Unread::Unmapped(glib::BoolError::new(
            "too small",
            file!(),
            module_path!(),
            line!()
        ))),
        None
    );
    assert_eq!(
        again(&Unread::Code(atomos_qr::Error::Format)),
        Some((
            atomos_journal::Priority::Info,
            "a QR code was found and could not be read: neither copy of the format information is readable"
                .to_owned()
        ))
    );
    // Said in the journal, where a person's report finds it, at its
    // priority.
    let entry = journal::awaited(Sought::Text(
        "a QR code was found and could not be read: neither copy of the format information is readable",
    ));
    assert_eq!(entry.priority, Priority::Info);
    // A new stream, reasons of its own, says each again.
    let next = std::sync::Mutex::new(Reasons::default());
    pipeline::handed(&[sink.to_value(), tiny.to_value(), pad.to_value()], &next);
    let said_next = |unread: &Unread| {
        next.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .say(unread)
    };
    assert_eq!(
        said_next(&Unread::Unmapped(glib::BoolError::new(
            "too small",
            file!(),
            module_path!(),
            line!()
        ))),
        None
    );
    assert!(
        said_next(&Unread::Uncapped(glib::BoolError::new(
            "no caps",
            file!(),
            module_path!(),
            line!()
        )))
        .is_some()
    );
}

/// Verifies: REQ-QR-12. Technique: partition. Oracle: specification.
///
/// A code that is one part of a message cut into several says which in
/// its sheet, its number counted from one; its text is shown without the
/// characters that hide or reorder it, and copied as it is; the same text
/// read as a whole code is another code, shown again without a part, and
/// leaving the code mode forgets both.
fn parted_code() {
    use gstreamer::prelude::ElementExt as _;
    let root = scratch("parted-");
    let settings = fresh_settings();
    set(&settings, keys::CAPTURE_MODE, "qr-detection");
    let window = shown_with(root.path(), &[FRONT], &settings);
    let source = provider::made_source();
    let post = |read: &pipeline::Read| {
        let _ = source.post_message(
            gstreamer::message::Application::builder(read.structure())
                .src(&source)
                .build(),
        );
        running(1);
    };
    let text = "pay\u{202e}321\u{200b} to\nAlice\u{e000}".to_owned();
    let second = atomos_qr::Part {
        index: 1,
        total: 3,
        parity: 0x2a,
    };
    post(&pipeline::Read {
        text: text.clone(),
        part: Some(second),
    });
    assert_eq!(window.code(), Some(Content::Text(text.clone())));
    assert_eq!(window.code_part(), Some(second));
    assert_eq!(
        part::<adw::ActionRow>(&window, "code_row")
            .subtitle()
            .as_deref(),
        Some("pay\u{fffd}321\u{fffd} to\nAlice\u{fffd}")
    );
    let group: adw::PreferencesGroup = part(&window, "code_group");
    assert_eq!(
        group.description().as_deref(),
        Some(filled(messages::PART, &["2", "3"]).as_str())
    );
    act(&window, "win.copy-code", None);
    let clipboard = gtk::prelude::WidgetExt::clipboard(&window);
    let copied = glib::MainContext::default()
        .block_on(clipboard.read_text_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(copied.as_deref(), Some(text.as_str()));
    // The same text as a whole code: shown again, without a part.
    let sheet: adw::BottomSheet = part(&window, "code_sheet");
    sheet.set_open(false);
    post(&pipeline::Read {
        text: text.clone(),
        part: None,
    });
    assert!(sheet.is_open());
    assert_eq!(window.code_part(), None);
    assert_eq!(group.description().as_deref().unwrap_or_default(), "");
    act(&window, "win.mode", Some(&"picture".to_variant()));
    assert_eq!(window.code(), None);
    assert_eq!(window.code_part(), None);
    closed(&window);
}

/// The primary menu's Preferences present the dialog over the Camera's
/// window, and over no other; a window without a camera has no camera's
/// rows; a format row with nothing selected writes nothing.
fn preferences_presented() {
    let root = scratch("presented-");
    let settings = fresh_settings();
    let window = opened_with(
        places(root.path()),
        &[],
        Answers::Granted,
        TESTED,
        &settings,
    );
    act(&window, "app.preferences", None);
    let preferences = window
        .visible_dialog()
        .and_downcast::<Preferences>()
        .unwrap_or_else(|| panic!("the preferences are presented"));
    assert!(!part::<adw::PreferencesGroup>(&preferences, "camera_group").is_visible());
    part::<ChoiceRow>(&preferences, "picture_format").set_selected(gtk::INVALID_LIST_POSITION);
    drained();
    assert_eq!(settings.string(keys::PICTURE_FORMAT), "automatic");
    preferences.close();
    drained();
    // Over a window not the Camera's: nothing.
    let other = gtk::Window::new();
    let before = gtk::Window::list_toplevels().len();
    atomos_camera::preferences::present(&other);
    drained();
    assert_eq!(gtk::Window::list_toplevels().len(), before);
    other.destroy();
    closed(&window);
}

/// The preferences opened from the main menu over a window showing the
/// front camera: the general switches, then under the camera's name its
/// resolution and frame rate, each automatic and the rate out of reach
/// until a resolution is chosen, as a person sees them.
fn preferences_drawn() {
    let root = scratch("preferences-drawn-");
    // No microphone but the default, whichever test connected one before:
    // the process's one sound server outlives each test.
    provider::connect(&[]);
    let window = opened(places(root.path()), &[FRONT]);
    act(&window, "app.preferences", None);
    let preferences = window
        .visible_dialog()
        .and_downcast::<Preferences>()
        .unwrap_or_else(|| panic!("the preferences are presented"));
    picture::dialog_opened(&preferences).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(part::<adw::SwitchRow>(&preferences, "shutter_sound").is_active());
    assert!(!part::<adw::SwitchRow>(&preferences, "guidelines").is_active());
    assert!(part::<adw::SwitchRow>(&preferences, "mirror").is_active());
    let camera: adw::PreferencesGroup = part(&preferences, "camera_group");
    assert!(camera.is_visible());
    assert_eq!(camera.title().as_str(), FRONT.description);
    assert!(!part::<ChoiceRow>(&preferences, "rate").is_sensitive());
    let chosen = |identifier: &str| {
        part::<ChoiceRow>(&preferences, identifier)
            .chosen()
            .map(|choice| choice.label)
    };
    let automatic = Some(translated(explanation::AUTOMATIC));
    assert_eq!(chosen("resolution"), automatic);
    assert_eq!(chosen("rate"), automatic);
    drawn_and_named(&window, "preferences");
    preferences.close();
    drained();
    closed(&window);
}

/// A mode chosen while a video records leaves the camera in its mode until
/// it next opens: the recording is not cut.
fn mode_while_recording() {
    let root = scratch("recording-mode-");
    let settings = fresh_settings();
    set(&settings, keys::CAPTURE_MODE, "video");
    let window = shown_with(root.path(), &[FRONT], &settings);
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Recording);
    let small = Wanted {
        width: 320,
        height: 240,
        rate: Rate::new(30, 1).unwrap_or_else(|| panic!("a rate")),
    };
    window.want(FRONT.name, Some(small));
    // A second of frames taken while the mode waits: a video whose encoder
    // took none is no video, and ends with nothing to keep.
    recorded_for(&window, 1);
    assert_eq!(window.state(), State::Recording);
    assert!(
        window
            .pipeline()
            .is_some_and(|pipeline| pipeline.choice().width == 640)
    );
    act(&window, "win.shutter", None);
    until("the video is finished", || window.state() == State::Viewing);
    assert!(
        window
            .pipeline()
            .is_some_and(|pipeline| pipeline.choice().width == 640)
    );
    assert_eq!(files(&root.path().join("Videos")).len(), 1);
    closed(&window);
}

/// A video records from the microphone chosen, by its name, while it is
/// connected; unplugged, the next video records from the default and says
/// so in a toast, by the description it was chosen by -- not a failed
/// video.
fn microphone_fallback() {
    let root = scratch("fallback-");
    provider::connect(&[("mic.usb", "USB Microphone", false)]);
    let settings = fresh_settings();
    settings
        .set(keys::MICROPHONE, ("mic.usb", "USB Microphone"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = shown_with(root.path(), &[FRONT], &settings);
    let microphones = window.microphones();
    let listed = || microphones.items("", "", translated).0.len();
    until("the microphones are listed", || listed() == 2);
    let videos = root.path().join("Videos");
    let _ = provider::asked();
    recorded(&window, &videos);
    assert_eq!(provider::asked(), [Some("mic.usb".to_owned())]);
    provider::connect(&[]);
    until("the microphone is unplugged", || listed() == 1);
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Recording);
    toasted(
        &window,
        &filled(messages::MICROPHONE_MISSING, &["USB Microphone"]),
    );
    assert_eq!(provider::asked(), [None]);
    recorded_for(&window, 2);
    act(&window, "win.shutter", None);
    until("the second video is finished", || {
        window.state() == State::Viewing && files(&videos).len() == 2
    });
    for video in files(&videos) {
        let (_, codecs, _) = discovered(&video);
        assert_eq!(
            codecs,
            ["audio/x-opus", "video/x-vp9"],
            "{}",
            video.display()
        );
    }
    closed(&window);
}

/// Hands `window` the release of `key`, as GTK does when it is let go.
fn released(window: &Window, key: gtk::gdk::Key) {
    let releases: Vec<gtk::EventControllerKey> = window
        .observe_controllers()
        .iter::<glib::Object>()
        .filter_map(|controller| controller.ok()?.downcast::<gtk::EventControllerKey>().ok())
        .filter(|controller| controller.name().as_deref() == Some("shutter-releases"))
        .collect();
    let [releases] = releases.as_slice() else {
        panic!(
            "the window follows its keys' releases {} times",
            releases.len()
        );
    };
    releases.emit_by_name::<()>(
        "key-released",
        &[&key, &0_u32, &gtk::gdk::ModifierType::empty()],
    );
    drained();
}

/// Space held down repeats its press: a countdown it started is not
/// cancelled by the repetitions, nor a recording it started stopped; let
/// go and pressed again, it cancels and stops. A window no longer active
/// hears no release: its keys held are forgotten.
fn held_keys() {
    let root = scratch("held-");
    let settings = fresh_settings();
    set(&settings, keys::COUNTDOWN, "three-seconds");
    let window = shown_with(root.path(), &[FRONT], &settings);
    assert!(pressed(&window, "space"));
    assert_eq!(window.state(), State::Counting);
    for _ in 0..5 {
        assert!(pressed(&window, "space"));
    }
    assert_eq!(window.state(), State::Counting);
    released(&window, gtk::gdk::Key::space);
    assert!(pressed(&window, "space"));
    assert_eq!(window.state(), State::Viewing);
    released(&window, gtk::gdk::Key::space);
    // Recording, by T held down.
    set(&settings, keys::COUNTDOWN, "off");
    act(&window, "win.mode", Some(&"video".to_variant()));
    assert!(pressed(&window, "t"));
    assert_eq!(window.state(), State::Recording);
    assert!(pressed(&window, "t"));
    assert_eq!(window.state(), State::Recording);
    // Another key's release ends nothing held.
    released(&window, gtk::gdk::Key::space);
    assert!(pressed(&window, "t"));
    assert_eq!(window.state(), State::Recording);
    // The window's activity changed: T pressed again is a new press.
    recorded_for(&window, 2);
    window.notify("is-active");
    assert!(pressed(&window, "t"));
    until("the video is finished", || window.state() == State::Viewing);
    assert_eq!(files(&root.path().join("Videos")).len(), 1);
    released(&window, gtk::gdk::Key::t);
    // A key not taken repeats as not taken: Space on a control the person
    // moved to by the keyboard.
    let gallery: gtk::Button = part(&window, "gallery_button");
    assert!(gallery.grab_focus());
    window.set_focus_visible(true);
    assert!(!pressed(&window, "space"));
    assert!(!pressed(&window, "space"));
    released(&window, gtk::gdk::Key::space);
    window.set_focus_visible(false);
    closed(&window);
}
