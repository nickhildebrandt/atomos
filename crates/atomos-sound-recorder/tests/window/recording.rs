// SPDX-License-Identifier: GPL-3.0-or-later

//! Recording through the window: started from the microphone and in the
//! format the preferences choose, drawn as it runs, paused, resumed,
//! stopped and named, cancelled and undone, failed, and finished as the
//! window closes.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::sync::atomic::{AtomicBool, Ordering};

use adw::prelude::*;
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_kit::motion::Transition;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::session::{self, Services};
use atomos_desktop_testkit::{accessibility, motion, picture};
use atomos_journal::Priority;
use atomos_journal::message::microphones::MICROPHONES_UNREADABLE;
use atomos_microphones::choice::Unavailable;
use atomos_sound_recorder::application;
use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::messages::{self, translated};
use atomos_sound_recorder::recorder::Status;
use atomos_sound_recorder::recorder_page::RecorderPage;
use atomos_sound_recorder::settings::keys;
use atomos_sound_recorder::window::Window;

use super::{
    MICROPHONE, Plugged, act, asked, drained, drawn_and_named, fresh_settings, golden, names,
    no_source, part, places, provider, registered, said, scratch, silence, toasted, until, window,
    window_with,
};

/// The tests of this module.
pub(crate) fn recording_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_recording_is_paused_resumed_kept_and_named",
            paused_kept_named,
        ),
        Test::new(
            "the_first_recording_crossfades_from_the_empty_page",
            first_crossfaded,
        ),
        Test::new("a_cancelled_recording_is_deleted_unless_undone", cancelled),
        Test::new(
            "a_recording_cancelled_before_its_folder_is_read_stays_unlisted",
            cancelled_unread,
        ),
        Test::new("a_recording_is_made_as_the_preferences_choose", as_chosen),
        Test::new(
            "without_a_microphone_record_is_disabled_and_says_why",
            without_a_microphone,
        ),
        Test::new(
            "a_device_that_cannot_be_read_disables_record_only_without_a_microphone",
            an_unreadable_device,
        ),
        Test::new("a_failed_recording_is_said", failed),
        Test::new(
            "a_window_closed_while_recording_keeps_the_recording",
            closed_while_recording,
        ),
        Test::new("the_recorder_s_page_is_named", recorder_tree),
        Test::new(
            "a_running_recording_shows_its_waveform_and_time",
            recording_drawn,
        ),
        Test::new(
            "a_recording_holds_off_the_session_s_end_and_sleep",
            inhibited_while_recording,
        ),
    ]
}

/// The recorder's actions the window enables now, in their order: as
/// their buttons show them, sensitive or not.
fn enabled(window: &Window) -> Vec<&'static str> {
    let buttons: Vec<gtk::Button> = super::descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .collect();
    ["start", "pause", "resume", "stop", "cancel"]
        .into_iter()
        .filter(|command| {
            let action = format!("recorder.{command}");
            let button = buttons
                .iter()
                .find(|button| button.action_name().as_deref() == Some(action.as_str()))
                .unwrap_or_else(|| panic!("no button of {action}"));
            button.is_sensitive()
        })
        .collect()
}

/// Starts a recording and waits for its first peaks.
pub(crate) fn started(window: &Window) -> RecorderPage {
    act(window, "recorder.start", None);
    recording(window)
}

/// Waits for the recording started to record, and for its first peaks.
fn recording(window: &Window) -> RecorderPage {
    until("the recording starts", || {
        window.recorder().status() == Status::Recording
    });
    let page = part::<RecorderPage>(window, "recorder_page");
    until("the waveform moves", || {
        !page.waveform().live_peaks().is_empty()
    });
    page
}

/// Waits until the recording the recorder kept is the list's first, with
/// the recorder's own peaks: a listing that read the directory while the
/// file was being written may have listed it before, as it was then.
pub(crate) fn kept(window: &Window) {
    until("the kept recording is listed", || {
        window
            .recordings()
            .recordings()
            .first()
            .is_some_and(|recording| !recording.peaks().is_empty())
    });
}

/// Waits until the recorder is idle again.
pub(crate) fn finished(window: &Window) {
    until("the recording is finished", || {
        window.recorder().status() == Status::Idle
    });
}

/// Record, by its key R, starts; the header bar hides and the recorder's page shows; Space
/// pauses, and the clock blinks, but not while the page is hidden; resumed
/// and stopped, the recording is the list's first, its name being edited;
/// typed and confirmed, the file is renamed, its extension kept.
fn paused_kept_named() {
    let root = scratch("recorded-");
    let places = places(root.path());
    let window = window(&places);
    // The window's pages, found while no row has a stack of the name.
    let pages = part::<adw::ViewStack>(&window, "main_stack");
    assert_eq!(enabled(&window), ["start"]);
    assert!(window.record_pressed(), "R records");
    let page = recording(&window);
    assert_eq!(window.page(), "recorder");
    assert!(!window.header_shown());
    assert_eq!(enabled(&window), ["pause", "stop", "cancel"]);
    // The harness turns animations off, as "reduce motion" does: no blink.
    act(&window, "recorder.pause", None);
    assert_eq!(window.recorder().status(), Status::Paused);
    assert!(!page.blinking(), "no blink where animations are off");
    act(&window, "recorder.resume", None);
    // With animations on, as on a desktop, a pause blinks.
    let bin = motion::animated(|| {
        act(&window, "recorder.pause", None);
        let bin = part::<adw::Bin>(&page, "time_bin");
        assert!(bin.has_css_class("paused"));
        assert!(page.blinking());
        assert_eq!(enabled(&window), ["resume", "stop", "cancel"]);
        window.set_page("recordings");
        // The page fades out first, and is hidden when the crossfade ends.
        until("the crossfade ends", || !pages.is_transition_running());
        assert!(!page.blinking(), "a hidden page does not blink");
        page.blink();
        assert!(!page.blinking(), "asked while hidden, it does not blink");
        window.set_page("recorder");
        drained();
        assert!(page.blinking(), "and blinks on as it shows");
        page.blink();
        assert!(page.blinking(), "asked again, it blinks on");
        act(&window, "recorder.resume", None);
        bin
    });
    assert_eq!(window.recorder().status(), Status::Recording);
    assert!(!bin.has_css_class("paused"));
    assert!(!page.blinking());
    let time = part::<gtk::Label>(&page, "time");
    assert!(
        (time.opacity() - 1.0).abs() < f64::EPSILON,
        "held at full opacity"
    );
    act(&window, "recorder.stop", None);
    finished(&window);
    kept(&window);
    assert_eq!(names(&window), ["Recording 1"]);
    assert_eq!(window.page(), "recordings");
    assert!(window.header_shown());
    let row = super::row(&window, "Recording 1");
    until("its name is edited", || row.editing());
    assert!(row.expanded(), "the row opens to name it");
    assert!(
        !row.recording().peaks().is_empty(),
        "the recorder's own peaks"
    );
    let entry = part::<gtk::Entry>(&row, "entry");
    entry.set_text("Meeting");
    entry.emit_activate();
    until("the recording is renamed", || !row.editing());
    assert_eq!(names(&window), ["Meeting"]);
    assert!(places.recordings().join("Meeting.opus").exists());
    // Renamed with its cache, whose write -- asked as the recording was
    // kept -- the rename waited for, however late its thread was.
    let caches: Vec<String> = std::fs::read_dir(places.cache())
        .unwrap_or_else(|error| panic!("{}", super::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", super::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(caches, ["Meeting.opus.waveform"]);
    // Its duration, read again where it is now if the rename came while
    // its file was read.
    until("its duration is found", || row.recording().duration() > 0);
    // The next recording takes the next free number.
    started(&window);
    act(&window, "recorder.stop", None);
    finished(&window);
    until("the second is listed", || names(&window).len() == 2);
    assert_eq!(names(&window)[0], "Recording 1");
    window.destroy();
}

/// The window's pages are the kit's crossfade: the first recording leaves
/// the empty page for the recorder's, and, kept, for the list.
fn first_crossfaded() {
    let root = scratch("first-");
    let places = places(root.path());
    let window = window(&places);
    let stack = part::<adw::ViewStack>(&window, "main_stack");
    assert_eq!(
        Transition::of(stack.upcast_ref()),
        Some(Transition::Content)
    );
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    started(&window);
    assert_eq!(stack.visible_child_name().as_deref(), Some("recorder"));
    act(&window, "recorder.stop", None);
    finished(&window);
    kept(&window);
    assert_eq!(stack.visible_child_name().as_deref(), Some("recordings"));
    window.destroy();
}

/// Clicks the Undo of the toast saying `words`.
pub(crate) fn undo_clicked(window: &Window, words: &str) {
    super::toasted(window, words);
    super::descendants(window.toasts().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("Undo"))
        .unwrap_or_else(|| panic!("no Undo button"))
        .emit_clicked();
    drained();
}

/// Delete ends the recording without asking, the empty page shows again
/// and a toast's Undo lists it; deleted again, its file goes when the
/// toast does.
fn cancelled() {
    let root = scratch("cancelled-");
    let places = places(root.path());
    let window = window(&places);
    started(&window);
    act(&window, "recorder.cancel", None);
    assert!(window.visible_dialog().is_none(), "nothing is asked");
    finished(&window);
    until("the empty page shows again", || window.page() == "empty");
    assert_eq!(names(&window), Vec::<String>::new());
    let made = places.recordings().join("Recording 1.opus");
    assert!(made.exists(), "kept until its toast goes");
    undo_clicked(&window, "moved to trash");
    assert_eq!(names(&window), ["Recording 1"]);
    assert_eq!(window.page(), "recordings");
    started(&window);
    act(&window, "recorder.cancel", None);
    finished(&window);
    let second = places.recordings().join("Recording 2.opus");
    super::toasted(&window, "moved to trash");
    window.set_content(None::<&gtk::Widget>);
    until("the deletion is carried out", || !second.exists());
    assert!(made.exists(), "the undone one stays");
    window.destroy();
}

/// A recording cancelled before the window's folder is read stays off the
/// list while its deletion is pending: the listing reads its file and
/// leaves it. A listing still reading the folder of a window just opened
/// listed it again, after it was kept (measurement 0163).
fn cancelled_unread() {
    let root = scratch("unread-");
    let places = places(root.path());
    super::made(&places, "Older", 5, super::DAY);
    let window = Window::new(&registered(), &fresh_settings(), &places, super::TONE);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    started(&window);
    act(&window, "recorder.cancel", None);
    finished(&window);
    // Kept for its deletion, which its toast carries out once it goes.
    assert!(places.recordings().join("Recording 1.opus").exists());
    toasted(&window, "moved to trash");
    window.load();
    // One batch of the listing reads both files: once the older one is
    // listed, the cancelled one was read as well.
    until("the folder is read", || {
        names(&window).contains(&"Older".to_owned())
    });
    assert_eq!(names(&window), ["Older"]);
    window.destroy();
}

/// The microphone the preferences choose is recorded from; one not
/// connected gives way to the default, said; the format chosen names the
/// file.
fn as_chosen() {
    const HEADSET: Plugged = Plugged::microphone("alsa_input.usb.headset", "Headset", 2);
    let root = scratch("chosen-");
    let places = places(root.path());
    let window = window_with(&places, &[HEADSET, MICROPHONE]);
    until("the microphones are found", || {
        window.microphones().found().len() == 2
    });
    let settings = window.settings();
    settings
        .set(keys::MICROPHONE, (HEADSET.name, HEADSET.description))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_string(keys::AUDIO_PROFILE, "flac")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = asked();
    started(&window);
    act(&window, "recorder.stop", None);
    finished(&window);
    assert_eq!(asked(), [Some(HEADSET.name.to_owned())]);
    until("the recording is listed", || names(&window).len() == 1);
    assert!(places.recordings().join("Recording 1.flac").exists());
    provider::plug(&[MICROPHONE]);
    until("the headset is unplugged", || {
        window.microphones().found().len() == 1
    });
    started(&window);
    super::toasted(&window, "\"Headset\" is not connected");
    act(&window, "recorder.stop", None);
    finished(&window);
    assert_eq!(asked(), [None], "the default instead");
    window.destroy();
}

/// Without a microphone -- a sound card's monitor alone -- Record is
/// disabled, the reason said in the banner and in each Record button's
/// tooltip, and drawn; a microphone plugged in enables it, the reason
/// gone and the compact button's own tooltip back. Without a sound server
/// the reason is that one, and the journal says why the microphones
/// cannot be listed.
fn without_a_microphone() {
    const MONITOR: Plugged = Plugged {
        monitor: true,
        ..Plugged::microphone("alsa_output.speakers.monitor", "Monitor of Speakers", 2)
    };
    const NO_MICROPHONE: &str = "No microphone is connected";
    let root = scratch("unavailable-");
    let places = places(root.path());
    let window = window_with(&places, &[MONITOR]);
    until("the microphones are read", || window.microphones().listed());
    assert_eq!(window.unavailable(), Some(Unavailable::NoMicrophone));
    assert_eq!(enabled(&window), Vec::<&str>::new());
    assert!(!window.record_pressed(), "R records nothing either");
    let banner = part::<adw::Banner>(&window, "microphone_banner");
    let record = part::<gtk::Button>(&window, "record_button");
    let compact = part::<gtk::Button>(&window, "record_icon_button");
    assert!(banner.is_revealed());
    assert_eq!(banner.title(), NO_MICROPHONE);
    assert!(!record.is_sensitive() && !compact.is_sensitive());
    assert_eq!(record.tooltip_text().as_deref(), Some(NO_MICROPHONE));
    assert_eq!(compact.tooltip_text().as_deref(), Some(NO_MICROPHONE));
    drawn_and_named(&window, "no-microphone");
    provider::plug(&[MONITOR, MICROPHONE]);
    until("Record is enabled", || enabled(&window) == ["start"]);
    assert_eq!(window.unavailable(), None);
    assert!(!banner.is_revealed());
    assert_eq!(record.tooltip_text(), None);
    assert_eq!(compact.tooltip_text().as_deref(), Some("Record"));
    started(&window);
    act(&window, "recorder.cancel", None);
    finished(&window);
    window.destroy();

    provider::refuse(true);
    let window = window_with(&places, &[MICROPHONE]);
    until("the sound server's silence", || {
        window.unavailable().is_some()
    });
    provider::refuse(false);
    assert_eq!(window.unavailable(), Some(Unavailable::NoSoundServer));
    let unlisted = journal::awaited(Sought::Failure("the microphones cannot be listed"));
    assert_eq!(unlisted.priority, Priority::Notice);
    assert_eq!(enabled(&window), Vec::<&str>::new());
    let banner = part::<adw::Banner>(&window, "microphone_banner");
    assert!(banner.is_revealed());
    assert_eq!(
        banner.title(),
        "No sound service is running, so no microphone can be found"
    );
    window.destroy();
}

/// A device the sound server lists that cannot be read -- a source a
/// program described with a byte that is no UTF-8 -- leaves Record as the
/// microphones read before it have it, and is said in the journal; where
/// none was read before it, it disables Record with the device as the
/// reason, and once it goes, Record is enabled again, the window never
/// opened anew (the norms round 26, finding 1).
fn an_unreadable_device() {
    const UNREADABLE: &str = "A sound device cannot be read, so no microphone can be found";
    let root = scratch("unreadable-");
    let places = places(root.path());
    let window = window_with(&places, &[MICROPHONE]);
    // Record is enabled before the server listed the sources, none known
    // to be missing until then: the list is read first, so that the device
    // that cannot be read anew is read against it.
    until("the microphones are read", || window.microphones().listed());
    until("Record is enabled", || enabled(&window) == ["start"]);
    provider::undescribed(true);
    let said = journal::awaited(Sought::Message(&MICROPHONES_UNREADABLE));
    assert_eq!(said.priority, Priority::Warning);
    assert_eq!(window.unavailable(), None);
    assert_eq!(enabled(&window), ["start"]);
    window.destroy();

    let window = window_with(&places, &[MICROPHONE]);
    until("the device's reason", || window.unavailable().is_some());
    assert_eq!(window.unavailable(), Some(Unavailable::UnreadableDevice));
    assert_eq!(enabled(&window), Vec::<&str>::new());
    let banner = part::<adw::Banner>(&window, "microphone_banner");
    let record = part::<gtk::Button>(&window, "record_button");
    assert!(banner.is_revealed());
    assert_eq!(banner.title(), UNREADABLE);
    assert_eq!(record.tooltip_text().as_deref(), Some(UNREADABLE));
    provider::undescribed(false);
    until("Record is enabled", || enabled(&window) == ["start"]);
    assert_eq!(window.unavailable(), None);
    assert!(!banner.is_revealed());
    assert_eq!(record.tooltip_text(), None);
    window.destroy();
}

/// A recording that cannot start is said, and the recorder is idle.
fn failed() {
    let root = scratch("failed-");
    let places = places(root.path());
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        &places,
        Devices {
            source: no_source,
            sink: silence,
            server: provider::socket,
        },
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "recorder.start", None);
    toasted(&window, "The recording failed");
    let failure = journal::awaited(Sought::Failure("a recording failed"));
    assert_eq!(failure.priority, Priority::Error);
    finished(&window);
    // Its file made and removed again: as a cancelled one's, heard of by
    // the list's monitor.
    until("the empty page shows again", || window.page() == "empty");
    window.destroy();
}

/// A window closed while it records stops the recording, keeps it, and
/// closes once it is finished.
fn closed_while_recording() {
    let root = scratch("closing-");
    let places = places(root.path());
    let window = window(&places);
    started(&window);
    window.close();
    // Refused as it is asked, the recording stopping: whether its end is
    // heard before the main context next idles is the pipeline's timing,
    // not the window's.
    assert!(window.is_visible(), "the window waits for the recording");
    assert_ne!(window.recorder().status(), Status::Idle);
    let gone = window.downgrade();
    drop(window);
    until("the window closes", || {
        gone.upgrade().is_none_or(|window| !window.is_visible())
    });
    let kept = std::fs::read_dir(places.recordings()).map_or(0, Iterator::count);
    assert_eq!(kept, 1, "the recording is kept");
}

/// The recorder's page as a screen reader meets it: its tree, without the
/// clock, which moves, and no control unnamed.
fn recorder_tree() {
    let root = scratch("tree-");
    let places = places(root.path());
    let window = window(&places);
    started(&window);
    act(&window, "recorder.pause", None);
    let page = part::<RecorderPage>(&window, "recorder_page");
    assert_eq!(accessibility::unnamed(&page), Vec::<String>::new());
    let time = part::<gtk::Label>(&page, "time");
    time.set_label("");
    let tree = accessibility::tree(&page);
    accessibility::compare(&tree, &golden("recorder", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "recorder.stop", None);
    finished(&window);
    window.destroy();
}

/// The buffers of 4,410 samples a held tone sends: more than the
/// recorder's waveform keeps, so that it is full, whenever its page was
/// laid out.
const HELD_BUFFERS: i32 = 120;

/// Whether a held tone holds its end of stream back.
static HOLDING: AtomicBool = AtomicBool::new(false);

/// Whether a held tone has held its end of stream back: all it sends is
/// sent.
static HELD: AtomicBool = AtomicBool::new(false);

/// A live tone of [`HELD_BUFFERS`] buffers, as a microphone
/// sends, that then sends nothing more and holds its end of stream back
/// while [`HOLDING`] says so: a recording that runs on, standing still,
/// the same in every run.
fn held_tone(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    use gstreamer::prelude::{ElementExt, PadExtManual};
    let source = gstreamer::ElementFactory::make("audiotestsrc")
        .property("is-live", true)
        .property("samplesperbuffer", 4410)
        .property("num-buffers", HELD_BUFFERS)
        .build()?;
    let pad = source
        .static_pad("src")
        .expect("audiotestsrc has its source pad, always");
    let _ = pad.add_probe(gstreamer::PadProbeType::EVENT_DOWNSTREAM, |_, info| {
        let end = matches!(
            &info.data,
            Some(gstreamer::PadProbeData::Event(event))
                if event.type_() == gstreamer::EventType::Eos
        );
        if end && HOLDING.load(Ordering::SeqCst) {
            HELD.store(true, Ordering::SeqCst);
            gstreamer::PadProbeReturn::Drop
        } else {
            gstreamer::PadProbeReturn::Ok
        }
    });
    Ok(source)
}

/// A recording running from a held tone, all of it measured: its
/// waveform, its time and the buttons that pause, stop and delete it, as a
/// person sees them.
fn recording_drawn() {
    let root = scratch("recording-drawn-");
    let places = places(root.path());
    HOLDING.store(true, Ordering::SeqCst);
    HELD.store(false, Ordering::SeqCst);
    provider::plug(&[MICROPHONE]);
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        &places,
        Devices {
            source: held_tone,
            sink: silence,
            server: provider::socket,
        },
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.load();
    until("the microphones are read", || window.microphones().listed());
    let page = started(&window);
    until("the tone is all sent", || HELD.load(Ordering::SeqCst));
    drained();
    assert_eq!(window.recorder().status(), Status::Recording);
    let waveform = page.waveform();
    assert_eq!(
        waveform.live_peaks().len(),
        atomos_sound_recorder_model::waveform::capacity(f64::from(waveform.width())),
        "the waveform is full"
    );
    drawn_and_named(&window, "recording");
    HOLDING.store(false, Ordering::SeqCst);
    act(&window, "recorder.cancel", None);
    finished(&window);
    window.destroy();
}

/// While a recording runs, paused or not, the session holds its end
/// and the machine's sleep off for the Sound Recorder, through the kit's
/// inhibitor; it loses the inhibitor as the recording is kept.
fn inhibited_while_recording() {
    let root = scratch("inhibited-");
    let places = places(root.path());
    let window = window(&places);
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let held = session::Inhibition {
        application: application::PROGRAM.identifier.word().to_owned(),
        why: translated(messages::RECORDING_RUNS),
        flags: Reason::Writing.flags().bits(),
    };
    assert_eq!(services.held(), []);
    started(&window);
    until("the session holds the recording's inhibition", || {
        services.held() == [held.clone()]
    });
    act(&window, "recorder.pause", None);
    drained();
    assert_eq!(
        services.held(),
        std::slice::from_ref(&held),
        "let go while paused"
    );
    act(&window, "recorder.resume", None);
    act(&window, "recorder.stop", None);
    finished(&window);
    until("the session lets it go", || services.held().is_empty());
    assert_eq!(
        services.inhibited(),
        [held],
        "asked more than once a recording"
    );
    kept(&window);
    window.destroy();
}
