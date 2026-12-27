// SPDX-License-Identifier: Apache-2.0

//! The tests of `camera-path` and `camera-record`: the claims driven by a
//! keyboard, a manager and a journal the tests play, and the machine's side
//! read from files laid out as the kernel shows them.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_encoding::recording::{Chosen, ROWS};
use atomos_frametrace::marker::Marker;
use atomos_frametrace::scene::{PERIOD_US, Scene};
use atomos_journal::message::camera::{
    CAMERA_CAPTURE_FAILED, CAMERA_FAILED, CAMERA_FRAME_PATH, CAMERA_FRAMES_COUNTED,
    CAMERA_PORTAL_ABSENT, CAMERA_VIDEO_ENCODER_CHOSEN, CAMERA_VIDEO_ENCODER_FAILED,
    CAMERA_WINDOW_STATE, Counted, said_frames, said_window_state, state,
};
use atomos_node::journal::file::Entry;
use atomos_syscall::uinput::{KEY_ENTER, KEY_P, KEY_R, KEY_T};
use atomos_syscall_process::Errno;
use atomos_test_record::{Conclusion, Verdict};

use super::{
    Error, Machined, ON_THEIR_WAY, PROGRAM, RECORDING, STROKE, SWITCH, Said, Use, VIEWING, Watched,
    asked, beneath, capture, capture_folders, dropped, heard, measured, of_the_camera,
    rate_millihertz, removed, run, shown, switched_ns,
};
use crate::claims::resize::Person;
use crate::command::Settings;
use crate::injection::{self, Blanks, Drive, Recording, Timing, Typing};
use crate::journal_reader;
use crate::machine::Machine;
use crate::manager::{self, Starts, Units};
use crate::session::COMPOSITOR;

/// The Camera's unit, as the kit names it: held to the kit's own by
/// [`the_kit_s_camera_runs_as_the_unit_its_tests_drive`].
const UNIT: &str = "app-de.ts13.atomos.Camera.service";

/// The path of a video the claim's Camera makes.
const MADE: &str = "/home/p/Videos/Camera/Video from 2026-12-30.mp4";

/// The first blank of a scene, in nanoseconds.
const ORIGIN_NS: i64 = atomos_frametrace::scene::ORIGIN_US * 1_000;

/// A keyboard and a recorder that keep what they were asked, on a
/// clock that moves by the pauses alone.
#[derive(Debug, Default)]
struct Kept {
    now_ns: i64,
    keys: Vec<(u16, bool)>,
    traces: VecDeque<String>,
    recording: bool,
    recordings: u32,
    detached: bool,
    refusing: Refusing,
}

/// What the fake keyboard, recorder and clock refuse ([`Kept`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Refusing {
    /// Nothing: it attaches and presses.
    #[default]
    Nothing,
    /// To attach.
    Attaching,
    /// To attach, no device to attach being there.
    Absent,
    /// To press a key.
    Pressing,
    /// To press the key of this code.
    Key(u16),
    /// To press the key of this code down once a stroke of it was made
    /// before.
    Again(u16),
    /// To record the display's trace.
    Recording,
    /// To hand over the display's trace recorded.
    Ending,
    /// To tell the time.
    Clock,
    /// To tell the time from this time on, in nanoseconds.
    ClockFrom(i64),
    /// To take the keyboard away.
    Detaching,
}

impl Kept {
    /// From `now_ns`, handing over `traces` in turn.
    fn at(now_ns: i64, traces: Vec<String>) -> Self {
        Self {
            now_ns,
            traces: traces.into(),
            ..Self::default()
        }
    }

    /// The keys pressed, in order.
    fn pressed(&self) -> Vec<u16> {
        self.keys
            .iter()
            .filter(|(_, down)| *down)
            .map(|(code, _)| *code)
            .collect()
    }
}

impl Drive for Kept {
    fn detach(&mut self) -> Result<(), injection::Error> {
        if self.refusing == Refusing::Detaching {
            return Err(injection::Error::Detached);
        }
        self.detached = true;
        Ok(())
    }

    fn pause(&mut self, duration: Duration) {
        self.now_ns += i64::try_from(duration.as_nanos()).expect("short");
    }
}

impl Typing for Kept {
    fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
        match self.refusing {
            Refusing::Attaching => Err(injection::Error::Detached),
            Refusing::Absent => Err(injection::Error::Unread {
                node: "/dev/input/event9".to_owned(),
                bound: injection::ATTACHING,
            }),
            _ => Ok("/dev/input/event9".to_owned()),
        }
    }

    fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
        let again = pressed && self.keys.iter().any(|(key, down)| *key == code && *down);
        let refused = match self.refusing {
            Refusing::Pressing => true,
            Refusing::Key(refused) => refused == code,
            Refusing::Again(refused) => refused == code && again,
            _ => false,
        };
        if refused {
            return Err(injection::Error::Detached);
        }
        self.keys.push((code, pressed));
        Ok(())
    }
}

impl Recording for Kept {
    fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
        assert_eq!(blanks, Blanks::Every, "every blank is counted");
        assert!(!self.recording, "one recording at a time");
        if self.refusing == Refusing::Recording {
            return Err(injection::Error::Detached);
        }
        self.recording = true;
        self.recordings += 1;
        Ok(())
    }

    fn mark(&mut self, _marker: &Marker) -> Result<(), injection::Error> {
        Ok(())
    }

    fn recorded(&mut self) -> Result<String, injection::Error> {
        assert!(self.recording, "a recording ended was begun");
        self.recording = false;
        if self.refusing == Refusing::Ending {
            return Err(injection::Error::Detached);
        }
        Ok(self.traces.pop_front().unwrap_or_default())
    }
}

impl Timing for Kept {
    fn so_far(&mut self) -> Result<String, injection::Error> {
        Ok(String::new())
    }

    fn monotonic_ns(&mut self) -> Result<i64, injection::Error> {
        match self.refusing {
            Refusing::Clock => Err(injection::Error::Detached),
            Refusing::ClockFrom(from_ns) if self.now_ns >= from_ns => {
                Err(injection::Error::Detached)
            }
            _ => Ok(self.now_ns),
        }
    }

    fn wait_until(&mut self, at_ns: i64) -> Result<(), injection::Error> {
        self.now_ns = self.now_ns.max(at_ns);
        Ok(())
    }
}

/// A manager whose Camera runs as `running` says, failing as `failing`
/// says, kept what was asked.
#[derive(Debug, Default)]
struct Manager {
    running: bool,
    failing: Failing,
    asked: Vec<String>,
}

/// What the fake manager fails to do ([`Manager`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Failing {
    /// Nothing.
    #[default]
    Nothing,
    /// To say whether the Camera runs.
    Asking,
    /// To start the Camera.
    Starting,
    /// To stop the Camera.
    Stopping,
}

impl Units for Manager {
    fn running(&mut self, unit: &str) -> Result<bool, manager::Error> {
        self.asked.push(format!("running {unit}"));
        if self.failing == Failing::Asking {
            return Err(manager::Error::Unended {
                unit: unit.to_owned(),
            });
        }
        Ok(self.running)
    }

    fn stop(&mut self, unit: &str) -> Result<(), manager::Error> {
        self.asked.push(format!("stop {unit}"));
        if self.failing == Failing::Stopping {
            return Err(manager::Error::Unended {
                unit: unit.to_owned(),
            });
        }
        Ok(())
    }
}

impl Starts for Manager {
    fn start(&mut self, unit: &str) -> Result<u32, manager::Error> {
        self.asked.push(format!("start {unit}"));
        if self.failing == Failing::Starting {
            Err(manager::Error::Unended {
                unit: unit.to_owned(),
            })
        } else {
            Ok(4242)
        }
    }
}

/// The Camera's entries handed over a batch a wait, its processor time
/// and files as scripted.
#[derive(Debug, Default)]
struct Heard {
    batches: VecDeque<Vec<Said>>,
    spent: VecDeque<u64>,
    listings: VecDeque<Result<Vec<PathBuf>, Error>>,
    removed: Vec<PathBuf>,
    listened: bool,
    unremovable: bool,
}

impl Heard {
    fn of(batches: Vec<Vec<Said>>) -> Self {
        Self {
            batches: batches.into(),
            ..Self::default()
        }
    }
}

impl Watched for Heard {
    fn listen(&mut self) -> Result<(), Error> {
        self.listened = true;
        Ok(())
    }

    fn said(&mut self, _bound: Duration) -> Result<Vec<Said>, Error> {
        assert!(self.listened, "heard from the start on");
        match self.batches.pop_front() {
            Some(batch) if batch.first().is_some_and(|said| said.text == BROKEN) => {
                Err(broke_off())
            }
            batch => Ok(batch.unwrap_or_default()),
        }
    }

    fn unread(&mut self) -> Vec<String> {
        vec!["user-1000.journal: a field unread".to_owned()]
    }

    fn spent_us(&mut self, pid: u32) -> Option<u64> {
        assert_eq!(pid, 4242, "the Camera's own unit");
        self.spent.pop_front()
    }

    fn captures(&mut self) -> Result<Vec<PathBuf>, Error> {
        self.listings.pop_front().unwrap_or_else(|| Ok(Vec::new()))
    }

    fn removed(&mut self, path: &Path) -> Result<(), Error> {
        if self.unremovable {
            return Err(Error::Unremoved {
                path: path.to_owned(),
                source: Errno::ACCESS,
            });
        }
        self.removed.push(path.to_owned());
        Ok(())
    }
}

/// The text of an entry that stands for the journal breaking off.
const BROKEN: &str = "the journal broke off";

/// A batch that breaks the journal off.
fn broken() -> Vec<Said> {
    vec![said(&CAMERA_WINDOW_STATE, BROKEN, 0)]
}

/// The journal broken off: its wait interrupted.
fn broke_off() -> Error {
    Error::Unheard(journal_reader::Error::Waited(Errno::INTR))
}

/// Whether some line of `record`'s evidence holds the journal broken off,
/// said whole.
fn says_broken_off(record: &Conclusion) -> bool {
    says(record, &atomos_error::said(&broke_off()))
}

/// The Camera's folder `folder` not read: the kernel refused it.
fn unlisted(folder: &str) -> Error {
    Error::Unlisted {
        folder: PathBuf::from(folder),
        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    }
}

/// Asserts that `error`, said whole, holds `words`.
fn holds(error: &Error, words: &str) {
    let whole = atomos_error::said(error);
    assert!(whole.contains(words), "{whole}");
}

/// `message` said `text` at `at_us`.
fn said(message: &'static atomos_catalogue::Entry, text: &str, at_us: u64) -> Said {
    Said {
        message,
        text: text.to_owned(),
        at_us,
    }
}

/// The window come to `word` at `at_us`.
fn came(word: &str, at_us: u64) -> Said {
    said(&CAMERA_WINDOW_STATE, &said_window_state(word), at_us)
}

/// The scene's blank `index`, in microseconds.
fn blank_us(index: u32) -> u64 {
    u64::try_from(Scene::blank_us(index)).expect("positive")
}

/// The camera's opening and its first frame at the scene's first
/// blank.
fn opened_at_the_first_blank() -> Vec<Said> {
    vec![
        came(state::OPENING, blank_us(0) - 500_000),
        said(
            &CAMERA_FRAME_PATH,
            "YUYV from the camera, converted by the graphics processor",
            blank_us(0) - 1_000,
        ),
        came(state::VIEWING, blank_us(0)),
    ]
}

/// A trace of `blanks` blanks with a frame flipped at each the
/// camera's period, `every` blanks, shows, but those `shown` refuses.
fn camera_trace(blanks: u32, every: u32, shown: impl Fn(u32) -> bool) -> String {
    let mut scene = Scene::new();
    for index in 0..blanks {
        scene.blank(index, 30);
        if index % every == 0 && shown(index) {
            scene.frame(Scene::blank_us(index) - 4_000);
            scene.flip(index, 60);
        }
    }
    scene.text()
}

/// `seconds` in blanks of the scene.
fn blanks(seconds: i64) -> u32 {
    u32::try_from(seconds * 1_000_000 / PERIOD_US).expect("few")
}

/// The measure `name`'s value.
fn measure(record: &Conclusion, name: &str) -> i64 {
    record
        .measures
        .iter()
        .find(|measure| measure.name == name)
        .unwrap_or_else(|| panic!("no measure {name}: {record:?}"))
        .value
}

/// Whether some line of the evidence holds `words`.
fn says(record: &Conclusion, words: &str) -> bool {
    record.evidence.iter().any(|line| line.contains(words))
}

/// The blanks of a scene `camera-path` watches to its end: the viewfinder
/// for [`VIEWING`] and the switches after the picture mode chosen.
fn watched_blanks() -> u32 {
    blanks(i64::try_from((VIEWING + 3 * SWITCH).as_secs()).expect("short"))
}

/// When `camera-path` chooses the video mode, in microseconds: the Camera
/// started a second before the scene's first blank, the picture mode
/// chosen and waited for, then the viewfinder watched for [`VIEWING`].
fn video_key_us() -> u64 {
    let after = i64::try_from((2 * STROKE + SWITCH + VIEWING).as_nanos()).expect("short");
    u64::try_from((ORIGIN_NS - 1_000_000_000 + after) / 1_000).expect("positive")
}

/// When the Camera says its count as the video mode is chosen, in
/// microseconds: once the key's stroke is let go, a Return's stroke
/// before it counted too.
fn counted_us() -> u64 {
    video_key_us() + u64::try_from((4 * STROKE).as_micros()).expect("short")
}

/// The frames a camera that sends one at every second blank sent from the
/// scene's first blank to `at_us`.
fn sent_by(at_us: u64) -> u64 {
    let sent = (0..u32::MAX)
        .step_by(2)
        .take_while(|index| blank_us(*index) <= at_us)
        .count();
    u64::try_from(sent).expect("few")
}

/// The Camera's count of the frames the camera sent its viewfinder,
/// `sent`, said at `at_us`.
fn viewed_count(sent: u64, at_us: u64) -> Said {
    said(
        &CAMERA_FRAMES_COUNTED,
        &said_frames(Counted::Viewed { sent }),
        at_us,
    )
}

/// The Camera's count as the video mode is chosen, of a camera that sends
/// a frame at every second blank: a batch of its own.
fn counted_batch() -> Vec<Said> {
    vec![viewed_count(sent_by(counted_us()), counted_us())]
}

/// `camera-path` started a second before the scene, watched for
/// [`VIEWING`], its trace `trace`, its entries `batches`, then the
/// Camera's count as the video mode is chosen ([`counted_batch`]).
fn path(trace: String, batches: Vec<Vec<Said>>) -> (Conclusion, Kept, Manager, Heard) {
    path_counted(trace, batches, Some(counted_batch()))
}

/// `camera-path` as [`path`], the Camera's entries `count` heard after
/// `batches`, none where none.
fn path_counted(
    trace: String,
    mut batches: Vec<Vec<Said>>,
    count: Option<Vec<Said>>,
) -> (Conclusion, Kept, Manager, Heard) {
    batches.extend(count);
    let mut drive = Kept::at(ORIGIN_NS - 1_000_000_000, vec![trace]);
    let mut units = Manager::default();
    let mut heard = Heard::of(batches);
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut drive,
        &mut units,
        &mut heard,
    );
    (record, drive, units, heard)
}

/// Verifies: M22.33, M22.178. Technique: scenario. Oracle: specification.
///
/// The viewfinder at the camera's thirty frames a second, every frame
/// shown, the modes switched: held, its figures said, the Camera
/// started and stopped, nothing left held or recording.
#[test]
fn a_viewfinder_that_shows_every_frame_holds_and_says_its_figures() {
    let (record, drive, units, heard) = path(
        camera_trace(watched_blanks(), 2, |_| true),
        vec![opened_at_the_first_blank()],
    );
    assert_eq!(record.verdict, Verdict::Held, "{record:?}");
    assert_eq!(record.claim, "camera-path");
    assert_eq!(measure(&record, "first-picture"), 1_000);
    assert_eq!(measure(&record, "camera-start"), 500);
    assert_eq!(measure(&record, "dropped-frames"), 0);
    assert_eq!(measure(&record, "dropped-by-gaps"), 0);
    assert_eq!(
        measure(&record, "frames-sent"),
        i64::try_from(sent_by(counted_us())).expect("few")
    );
    // 30 frames a second, to a thousandth.
    assert!(
        (29_900..=30_100).contains(&measure(&record, "frame-rate")),
        "{record:?}"
    );
    // The viewfinder's ten seconds after the picture mode was chosen.
    assert!(
        (299..=301).contains(&measure(&record, "frames-shown")),
        "{record:?}"
    );
    assert!(measure(&record, "switch-to-video") <= 34);
    assert!(measure(&record, "switch-to-picture") <= 34);
    // The picture mode first, whatever mode the run before left.
    assert_eq!(drive.pressed(), [KEY_P, KEY_R, KEY_P]);
    assert!(drive.detached && !drive.recording && drive.recordings == 1);
    assert_eq!(
        units.asked,
        [
            format!("running {UNIT}"),
            format!("start {UNIT}"),
            format!("stop {UNIT}")
        ]
    );
    assert!(says(&record, "the consent was not asked"), "{record:?}");
    assert!(says(&record, "the consent is not withdrawn"));
    assert!(says(&record, "camera-frame-path: YUYV from the camera"));
    assert!(says(&record, "the journal not read: user-1000.journal"));
    assert!(says(&record, "figures only"));
    assert_eq!(heard.removed, Vec::<PathBuf>::new());
}

/// Verifies: M22.33, the brief's consent. Technique: state-transition.
/// Oracle: specification.
///
/// A portal that asks the person -- the window says `asking` and no
/// answer comes within [`super::ASKED`] of it -- is answered by Return,
/// once, and the record says that it was asked and what the time to
/// the first picture holds of it, and a picture the Return took, where it
/// landed on the shutter, is removed by its name; one that answers within
/// it from what it keeps is not answered.
#[test]
fn a_portal_that_asks_is_answered_by_return_and_said_asked() {
    let (record, drive, _, _) = path(
        camera_trace(watched_blanks(), 2, |_| true),
        vec![
            vec![came(state::ASKING, 1)],
            Vec::new(),
            opened_at_the_first_blank(),
        ],
    );
    assert_eq!(record.verdict, Verdict::Held, "{record:?}");
    assert_eq!(drive.pressed(), [KEY_ENTER, KEY_P, KEY_R, KEY_P]);
    assert!(says(
        &record,
        "the consent was asked, and answered once by the harness's Return"
    ));
    assert!(says(
        &record,
        "first-picture holds the harness's wait before its Return"
    ));
    let picture = "/home/p/Pictures/Camera/Photo from 2026-12-30.jpg";
    let mut drive = Kept::at(
        ORIGIN_NS - 1_000_000_000,
        vec![camera_trace(watched_blanks(), 2, |_| true)],
    );
    let mut heard = Heard {
        listings: made(&[picture]).into(),
        ..Heard::of(vec![
            vec![came(state::ASKING, 1)],
            Vec::new(),
            opened_at_the_first_blank(),
            counted_batch(),
        ])
    };
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut drive,
        &mut Manager::default(),
        &mut heard,
    );
    assert_eq!(record.verdict, Verdict::Held, "{record:?}");
    assert_eq!(heard.removed, [PathBuf::from(picture)]);
    let mut kept = vec![came(state::ASKING, 1)];
    kept.extend(opened_at_the_first_blank());
    let (record, drive, _, _) = path(camera_trace(watched_blanks(), 2, |_| true), vec![kept]);
    assert_eq!(record.verdict, Verdict::Held, "{record:?}");
    assert_eq!(drive.pressed(), [KEY_P, KEY_R, KEY_P]);
    assert!(says(&record, "the consent was not asked"));
}

/// Verifies: M22.33, the brief's consent. Technique: state-transition.
/// Oracle: specification.
///
/// A dialog Return does not answer leaves the measurement invalid; a
/// window that says no state at all fails, nothing pressed; a journal
/// that breaks off, or a keyboard that refuses the Return, makes the run
/// invalid.
#[test]
fn a_dialog_return_does_not_answer_is_invalid() {
    let (record, drive, units, _) = path(String::new(), vec![vec![came(state::ASKING, 1)]]);
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert_eq!(drive.pressed(), [KEY_ENTER]);
    assert!(says(
        &record,
        "the portal's dialog took no answer by the keyboard"
    ));
    assert!(!drive.recording && units.asked.contains(&format!("stop {UNIT}")));
    let (record, drive, _, _) = path(String::new(), Vec::new());
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(
        &record,
        "the window said no state within 10s of the Camera's start"
    ));
    assert_eq!(drive.pressed(), Vec::<u16>::new());
    let (record, _, _, _) = path(String::new(), vec![broken()]);
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says_broken_off(&record), "{record:?}");
    let mut unpressed = Kept {
        refusing: Refusing::Pressing,
        ..Kept::default()
    };
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut unpressed,
        &mut Manager::default(),
        &mut Heard::of(vec![vec![came(state::ASKING, 1)]]),
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, "no device is attached"), "{record:?}");
    assert!(!unpressed.recording);
}

/// Verifies: M22.33. Technique: partition. Oracle: specification.
///
/// A session without a Camera portal: the claim is unmet, naming the
/// row that builds it, and asks nothing.
#[test]
fn a_session_without_a_camera_portal_is_unmet_and_names_its_row() {
    let (record, drive, units, _) = path(
        String::new(),
        vec![vec![
            said(
                &CAMERA_PORTAL_ABSENT,
                "org.freedesktop.portal.Desktop is not served",
                1,
            ),
            came(state::UNSERVED, 2),
        ]],
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(
        &record,
        "the session has no Camera portal: org.freedesktop.portal.Desktop is not served"
    ));
    assert!(says(&record, "M22.44"));
    assert_eq!(drive.pressed(), Vec::<u16>::new());
    assert!(!drive.recording, "the recording begun is ended");
    assert!(units.asked.contains(&format!("stop {UNIT}")));
}

/// Verifies: M22.33. Technique: fault-injection. Oracle: specification.
///
/// The control: a camera held by another program fails the Camera's
/// stream, and the claim fails with the Camera's reason; one that
/// sends no frame fails it too. A refused or absent camera fails.
#[test]
fn a_camera_held_by_another_program_fails_the_claim() {
    let held = vec![vec![
        came(state::OPENING, 1),
        said(
            &CAMERA_FAILED,
            "the camera's stream failed: Device or resource busy",
            2,
        ),
        came(state::FAILED, 3),
    ]];
    let (record, _, _, _) = path(String::new(), held);
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(
        &record,
        "the camera failed: the camera's stream failed: Device or resource busy"
    ));
    let (silent, _, _, _) = path(String::new(), vec![vec![came(state::OPENING, 1)]]);
    assert_eq!(silent.verdict, Verdict::Failed, "{silent:?}");
    assert!(says(
        &silent,
        "the camera showed no frame within 10s of its opening"
    ));
    let (refused, _, _, _) = path(String::new(), vec![vec![came(state::REFUSED, 1)]]);
    assert_eq!(refused.verdict, Verdict::Failed);
    assert!(says(
        &refused,
        "the portal refused the camera (the consent was not asked"
    ));
    let (absent, _, _, _) = path(String::new(), vec![vec![came(state::ABSENT, 1)]]);
    assert_eq!(absent.verdict, Verdict::Failed);
    assert!(says(&absent, "the Camera found no camera"));
}

/// Verifies: M22.33, M22.178. Technique: boundary. Oracle: specification.
///
/// A frame the camera sent and the screen did not show, a gap among
/// those shown while the viewfinder is watched, fails the claim and is
/// counted; a first picture past a second of the camera's opening fails
/// it too.
#[test]
fn a_frame_not_shown_or_a_late_first_picture_fails() {
    let (record, _, _, _) = path(
        camera_trace(watched_blanks(), 2, |index| index != 400 && index != 402),
        vec![opened_at_the_first_blank()],
    );
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert_eq!(measure(&record, "dropped-by-gaps"), 2);
    assert!(says(
        &record,
        "2 of the camera's frames were missing from the gaps between the frames shown while the \
         viewfinder showed"
    ));
    let mut late = opened_at_the_first_blank();
    late[0].at_us = blank_us(0) - 1_500_000;
    let (slow, _, _, _) = path(camera_trace(watched_blanks(), 2, |_| true), vec![late]);
    assert_eq!(slow.verdict, Verdict::Failed, "{slow:?}");
    assert_eq!(measure(&slow, "camera-start"), 1_500);
    assert!(says(&slow, "past 1s"));
}

/// Verifies: M22.33, M22.178. Technique: boundary. Oracle: specification.
///
/// The frames the camera sent the viewfinder, as the Camera counts them
/// when the video mode is chosen, against the frames shown up to that
/// count: a viewfinder that shows every second frame evenly -- its gaps
/// as steady as a camera's halved rate -- fails by the count, which the
/// gaps alone pass; [`ON_THEIR_WAY`] frames sent and not shown yet hold,
/// one more fails; a count said before the key, a video's, or none at all
/// is no count of the viewfinder's, and fails the claim.
#[test]
fn a_viewfinder_short_of_the_frames_the_camera_sent_fails_by_their_count() {
    let sent = sent_by(counted_us());
    let reached = sent.div_ceil(2);
    let (half, _, _, _) = path(
        camera_trace(watched_blanks(), 4, |_| true),
        vec![opened_at_the_first_blank()],
    );
    assert_eq!(half.verdict, Verdict::Failed, "{half:?}");
    assert_eq!(measure(&half, "dropped-by-gaps"), 0);
    assert_eq!(
        measure(&half, "dropped-frames"),
        i64::try_from(sent - reached - ON_THEIR_WAY).expect("few")
    );
    assert!(
        says(
            &half,
            &format!("the camera sent the viewfinder {sent} frames and {reached} were shown: ")
        ),
        "{half:?}"
    );
    let at_us = counted_us();
    for (more, verdict, lost) in [
        (ON_THEIR_WAY, Verdict::Held, 0),
        (ON_THEIR_WAY + 1, Verdict::Failed, 1),
    ] {
        // A video's count and the viewfinder's together, heard by a wait
        // of their own.
        let (record, _, _, _) = path_counted(
            camera_trace(watched_blanks(), 2, |_| true),
            vec![opened_at_the_first_blank(), Vec::new()],
            Some(vec![
                said(
                    &CAMERA_FRAMES_COUNTED,
                    &said_frames(Counted::Recorded { sent: 1, taken: 1 }),
                    at_us,
                ),
                viewed_count(sent + more, at_us),
            ]),
        );
        assert_eq!(record.verdict, verdict, "{more}: {record:?}");
        assert_eq!(measure(&record, "dropped-frames"), lost, "{more}");
    }
    let unsaid = "the Camera said no count of its frames within 2s of the switch to the video \
                  mode (camera-frames-counted)";
    for count in [None, Some(vec![viewed_count(sent, blank_us(0))])] {
        let (record, _, _, _) = path_counted(
            camera_trace(watched_blanks(), 2, |_| true),
            vec![opened_at_the_first_blank()],
            count,
        );
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(says(&record, unsaid), "{record:?}");
        assert_eq!(measure(&record, "dropped-by-gaps"), 0);
    }
}

/// Verifies: M22.33, M22.178. Technique: fault-injection. Oracle:
/// specification.
///
/// A switch that holds the viewfinder still past [`SWITCH`] fails, its
/// stillness counted to the frame that ends it; a window that came to its
/// viewfinder without saying it opened the camera holds, with no
/// `camera-start`; a journal that breaks off while the viewfinder is
/// watched, or while its count is waited for, makes the run invalid.
#[test]
fn a_still_switch_fails_and_a_journal_broken_off_while_watched_is_invalid() {
    let period_us = u64::try_from(PERIOD_US).expect("positive");
    let key_blank = u32::try_from((video_key_us() - blank_us(0)) / period_us).expect("few");
    // The camera's frames stop a tenth of a second after the key and come
    // again almost three seconds later.
    let (still, _, _, _) = path(
        camera_trace(watched_blanks(), 2, |index| {
            index <= key_blank + 6 || index >= key_blank + 180
        }),
        vec![opened_at_the_first_blank()],
    );
    assert_eq!(still.verdict, Verdict::Failed, "{still:?}");
    assert!(
        (2_800..=2_950).contains(&measure(&still, "switch-to-video")),
        "{still:?}"
    );
    assert!(
        says(&still, "ms at the switch to the video mode"),
        "{still:?}"
    );
    let mut unopened = opened_at_the_first_blank();
    unopened.remove(0);
    let (held, _, _, _) = path(camera_trace(watched_blanks(), 2, |_| true), vec![unopened]);
    assert_eq!(held.verdict, Verdict::Held, "{held:?}");
    assert!(
        held.measures
            .iter()
            .all(|measure| measure.name != "camera-start"),
        "{held:?}"
    );
    for (batches, count) in [
        (vec![opened_at_the_first_blank(), broken()], None),
        (
            vec![opened_at_the_first_blank(), Vec::new()],
            Some(broken()),
        ),
    ] {
        let (record, drive, _, _) =
            path_counted(camera_trace(watched_blanks(), 2, |_| true), batches, count);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(says_broken_off(&record), "{record:?}");
        assert!(!drive.recording);
    }
}

/// Verifies: M22.33. Technique: fault-injection. Oracle: specification.
///
/// A camera that stops sending once a mode is switched: no frame after
/// the key fails the claim, and the window's failure while it was
/// watched is said.
#[test]
fn a_mode_switch_that_stops_the_frames_fails() {
    // The last frame two blanks before the video mode's key.
    let period_us = u64::try_from(PERIOD_US).expect("positive");
    let switch_blank = u32::try_from((video_key_us() - blank_us(0)) / period_us).expect("few") - 2;
    let (record, _, _, _) = path(
        camera_trace(watched_blanks(), 2, |index| index < switch_blank),
        vec![
            opened_at_the_first_blank(),
            vec![came(state::FAILED, blank_us(300))],
        ],
    );
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(
        &record,
        "no frame was shown within 2s of the switch to the video mode"
    ));
    assert!(says(
        &record,
        "the window came to failed while it was watched"
    ));
}

/// Verifies: M22.33. Technique: partition. Oracle: specification.
///
/// No word of the first frame, no frame after it, or a trace that
/// lost events: the first two fail, the last is invalid.
#[test]
fn a_first_frame_unsaid_unshown_or_an_untrusted_trace_is_judged_so() {
    let unsaid = vec![vec![came(state::OPENING, 1), came(state::VIEWING, 2)]];
    let (record, _, _, _) = path(camera_trace(watched_blanks(), 2, |_| true), unsaid);
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(&record, "the Camera said no first frame"));
    let mut after = opened_at_the_first_blank();
    after[1].at_us = blank_us(10_000);
    let (unshown, _, _, _) = path(camera_trace(watched_blanks(), 2, |_| true), vec![after]);
    assert_eq!(unshown.verdict, Verdict::Failed, "{unshown:?}");
    assert!(says(
        &unshown,
        "no frame was shown after the Camera said its first"
    ));
    let mut lossy = Scene::new();
    lossy.blank(0, 30).blank(1, 30).account(2, 3);
    let (lost, _, _, _) = path(lossy.text(), vec![opened_at_the_first_blank()]);
    assert_eq!(lost.verdict, Verdict::Invalid, "{lost:?}");
    assert!(says(&lost, "the trace lost events: 2 of 3 kept"));
}

/// Verifies: M22.33. Technique: partition. Oracle: specification.
///
/// The person's own Camera running, a manager that does not say whether
/// it runs, a keyboard not attached or none to attach, or a Camera that
/// does not start: nothing is measured, and only a keyboard that is not
/// there leaves the claim unmet rather than the run invalid.
#[test]
fn a_camera_the_person_runs_or_one_not_started_is_not_measured() {
    let mut drive = Kept::default();
    let mut units = Manager {
        running: true,
        ..Manager::default()
    };
    let mut heard = Heard::default();
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut drive,
        &mut units,
        &mut heard,
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(
        &record,
        "runs already, the person's: it is not stopped"
    ));
    assert_eq!(units.asked, [format!("running {UNIT}")]);
    let mut units = Manager {
        failing: Failing::Asking,
        ..Manager::default()
    };
    let record = measured(
        Use::Record,
        (UNIT, RECORDING),
        &mut drive,
        &mut units,
        &mut heard,
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert_eq!(
        record.evidence,
        [format!("{UNIT}'s job did not end within its time")]
    );
    assert_eq!(units.asked, [format!("running {UNIT}")]);
    assert!(drive.keys.is_empty() && drive.recordings == 0);
    let mut unattached = Kept {
        refusing: Refusing::Attaching,
        ..Kept::default()
    };
    let mut units = Manager::default();
    let record = measured(
        Use::Record,
        (UNIT, RECORDING),
        &mut unattached,
        &mut units,
        &mut heard,
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, "the virtual keyboard was not attached"));
    let mut absent = Kept {
        refusing: Refusing::Absent,
        ..Kept::default()
    };
    let mut units = Manager::default();
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut absent,
        &mut units,
        &mut heard,
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(
        says(
            &record,
            "the virtual keyboard was not attached: no compositor said it took \
             /dev/input/event9"
        ),
        "{record:?}"
    );
    assert_eq!(units.asked, [format!("running {UNIT}")]);
    let mut drive = Kept::default();
    let mut units = Manager {
        failing: Failing::Starting,
        ..Manager::default()
    };
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut drive,
        &mut units,
        &mut heard,
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, "did not start"));
    assert!(!drive.recording);
}

/// The card's row, said as the Camera says it.
fn on_the_card() -> String {
    let row = ROWS
        .into_iter()
        .find(|row| row.encoder.element == "vah264lpenc")
        .expect("a card's row");
    Chosen { row, plays: true }.said(None)
}

/// `camera-record` of [`RECORDING`]: its trace while it records, its
/// entries after the opening `batches`, the videos folder listed before
/// and after as `listings`, the Camera's processor time a quarter of the
/// recording's.
fn record_of(
    traces: Vec<String>,
    batches: Vec<Vec<Said>>,
    listings: Vec<Result<Vec<PathBuf>, Error>>,
) -> (Conclusion, Kept, Heard) {
    let mut drive = Kept::at(ORIGIN_NS, traces);
    let mut units = Manager::default();
    let mut opened = vec![opened_at_the_first_blank()];
    opened.extend(batches);
    let mut heard = Heard {
        spent: vec![1_000_000, 6_000_000].into(),
        listings: listings.into(),
        ..Heard::of(opened)
    };
    let record = measured(
        Use::Record,
        (UNIT, RECORDING),
        &mut drive,
        &mut units,
        &mut heard,
    );
    assert!(units.asked.contains(&format!("stop {UNIT}")), "{units:?}");
    (record, drive, heard)
}

/// The folder empty before, `made` in it after.
fn made(made: &[&str]) -> Vec<Result<Vec<PathBuf>, Error>> {
    vec![Ok(Vec::new()), Ok(made.iter().map(PathBuf::from).collect())]
}

/// The frames of a video of [`RECORDING`] from a camera that sends thirty
/// a second.
const VIDEO_FRAMES: u64 = 600;

/// The Camera's count of a video's frames: `sent` by the camera, `taken`
/// by its encoder.
fn video_count(sent: u64, taken: u64) -> Said {
    said(
        &CAMERA_FRAMES_COUNTED,
        &said_frames(Counted::Recorded { sent, taken }),
        12,
    )
}

/// The video's entries: the viewfinder's count as the video mode was
/// chosen, chosen, recording, nothing while it records, then finishing,
/// the video's count -- its every frame handed to its encoder -- and the
/// viewfinder again.
fn recording(chosen: &str) -> Vec<Vec<Said>> {
    vec![
        vec![
            viewed_count(60, 5),
            said(&CAMERA_VIDEO_ENCODER_CHOSEN, chosen, 10),
            came(state::RECORDING, blank_us(0)),
        ],
        Vec::new(),
        vec![
            came(state::FINISHING, 12),
            video_count(VIDEO_FRAMES, VIDEO_FRAMES),
            came(state::VIEWING, 13),
        ],
    ]
}

/// Verifies: M22.299. Technique: scenario. Oracle: specification.
///
/// A video recorded by the card: the encoder named, the processor's
/// share and the frames said, the video made removed by its name and
/// nothing the folder held before, and the claim unmet for want of a
/// player, naming its row.
#[test]
fn a_video_recorded_by_the_card_is_judged_removed_and_waits_for_a_player() {
    let (record, drive, heard) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        recording(&on_the_card()),
        vec![
            Ok(vec![PathBuf::from("/home/p/Videos/Camera/before.mp4")]),
            Ok(vec![
                PathBuf::from("/home/p/Videos/Camera/before.mp4"),
                PathBuf::from(MADE),
            ]),
        ],
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert_eq!(record.claim, "camera-record");
    assert!(says(
        &record,
        "no app of the machine plays a video (roadmap M22.28)"
    ));
    assert!(says(
        &record,
        "the video was encoded by vah264lpenc on the graphics processor"
    ));
    assert_eq!(measure(&record, "encoded-on-the-card"), 1);
    // A quarter of the processor over the recording.
    assert_eq!(measure(&record, "processor-use"), 250, "{record:?}");
    assert_eq!(measure(&record, "dropped-frames"), 0);
    assert_eq!(measure(&record, "dropped-by-gaps"), 0);
    assert_eq!(
        measure(&record, "frames-sent"),
        i64::try_from(VIDEO_FRAMES).expect("few")
    );
    assert!(
        (29_000..=30_100).contains(&measure(&record, "frame-rate")),
        "{record:?}"
    );
    assert_eq!(drive.pressed(), [KEY_R, KEY_T, KEY_T]);
    assert_eq!(heard.removed, [PathBuf::from(MADE)]);
    assert!(says(
        &record,
        &format!("a capture the claim made was removed by its name, {MADE}")
    ));
    assert!(says(
        &record,
        "the Camera's mode is left as the claim's keys set it, the video mode"
    ));
    assert!(!drive.recording && drive.recordings == 1);
}

/// Verifies: M22.299. Technique: fault-injection. Oracle: specification.
///
/// A video whose encoder was handed fewer frames than the camera sent it,
/// as the Camera counted them as it ended, fails by the frames missing
/// from it, which the gaps between the frames shown do not show; a gap
/// among the frames shown while it records fails by itself, and a video
/// whose count the Camera did not say fails too.
#[test]
fn a_video_short_of_the_frames_the_camera_sent_fails_by_their_count() {
    let mut short = recording(&on_the_card());
    short[2][1] = video_count(VIDEO_FRAMES, VIDEO_FRAMES - 10);
    let (record, _, heard) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        short,
        made(&[MADE]),
    );
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert_eq!(measure(&record, "dropped-by-gaps"), 0);
    assert_eq!(measure(&record, "dropped-frames"), 10);
    assert!(
        says(
            &record,
            "the camera sent the video 600 frames and its encoder was handed 590: 10 are \
             missing from it"
        ),
        "{record:?}"
    );
    assert_eq!(heard.removed, [PathBuf::from(MADE)]);
    let (gapped, _, _) = record_of(
        vec![camera_trace(blanks(2), 2, |index| index != 40)],
        recording(&on_the_card()),
        made(&[MADE]),
    );
    assert_eq!(gapped.verdict, Verdict::Failed, "{gapped:?}");
    assert_eq!(measure(&gapped, "dropped-by-gaps"), 1);
    assert_eq!(measure(&gapped, "dropped-frames"), 0);
    assert!(
        says(
            &gapped,
            "1 of the camera's frames were missing from the gaps between the frames shown while \
             the video recorded"
        ),
        "{gapped:?}"
    );
    let mut uncounted = recording(&on_the_card());
    uncounted[2].remove(1);
    let (record, _, _) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        uncounted,
        made(&[MADE]),
    );
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(
        says(
            &record,
            "the Camera said no count of the video's frames as it ended (camera-frames-counted)"
        ),
        "{record:?}"
    );
}

/// Verifies: M22.299, the brief's control. Technique: fault-injection.
/// Oracle: specification.
///
/// No encoder of video -- the Camera says it could not record, and the
/// window stays on the viewfinder -- fails the claim, with the Camera's
/// reason; nothing is left to remove.
#[test]
fn no_encoder_of_video_fails_the_claim() {
    let (record, drive, heard) = record_of(
        vec![String::new()],
        vec![vec![said(
            &CAMERA_CAPTURE_FAILED,
            "video-failed: no encoder of video is on the machine",
            10,
        )]],
        made(&[]),
    );
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(
        &record,
        "no video was recorded within 10s of the shutter: video-failed: no encoder of video is on the machine"
    ));
    assert_eq!(heard.removed, Vec::<PathBuf>::new());
    assert_eq!(drive.pressed(), [KEY_R, KEY_T]);
    assert!(!drive.recording);
}

/// Verifies: M22.299. Technique: fault-injection. Oracle:
/// specification.
///
/// The card's encoder gives way before its first frame and the
/// processor's records: the one that gave way is said, the processor's
/// is named, and both files the Camera made are removed.
#[test]
fn an_encoder_that_gave_way_is_said_and_both_its_files_are_removed() {
    let processor = ROWS
        .into_iter()
        .find(|row| row.encoder.element == "vp9enc")
        .map(|row| Chosen { row, plays: true }.said(None))
        .expect("the processor's row");
    let mut batches = recording(&on_the_card());
    batches[0].extend([
        said(
            &CAMERA_VIDEO_ENCODER_FAILED,
            "a video by vah264lpenc failed before its first frame (not negotiated): it is recorded by vp9enc instead",
            11,
        ),
        said(&CAMERA_VIDEO_ENCODER_CHOSEN, &processor, 12),
    ]);
    let given_way = "/home/p/Videos/Camera/Video from 2026-12-30.mp4";
    let recorded = "/home/p/Videos/Camera/Video from 2026-12-30.webm";
    let (record, _, heard) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        batches,
        made(&[given_way, recorded]),
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(
        &record,
        "an encoder gave way: a video by vah264lpenc failed"
    ));
    assert!(says(&record, "encoded by vp9enc on the processor"));
    assert_eq!(measure(&record, "encoded-on-the-card"), 0);
    assert_eq!(
        heard.removed,
        [PathBuf::from(given_way), PathBuf::from(recorded)]
    );
}

/// Verifies: M22.299. Technique: state-transition. Oracle:
/// specification.
///
/// A recording that ends by itself before its shutter -- the Camera
/// failed it on the way -- fails the claim, the shutter not pressed
/// again (in the viewfinder it would start another), and the file the
/// Camera kept is removed.
#[test]
fn a_recording_that_ends_before_its_shutter_fails_and_is_not_pressed_again() {
    let mut batches = recording(&on_the_card());
    batches[1] = vec![
        said(
            &CAMERA_CAPTURE_FAILED,
            "video-failed: the encoder stopped",
            20,
        ),
        came(state::VIEWING, 21),
    ];
    let (record, drive, heard) = record_of(vec![String::new()], batches, made(&[MADE]));
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(
        &record,
        "the recording ended before the shutter stopped it: the window came to viewing: video-failed: the encoder stopped"
    ));
    assert_eq!(drive.pressed(), [KEY_R, KEY_T]);
    assert_eq!(heard.removed, [PathBuf::from(MADE)]);
}

/// Verifies: M22.299. Technique: state-transition. Oracle:
/// specification.
///
/// A person's countdown before the recording is waited out and said;
/// a second press that does not finish the video -- the window back on
/// recording -- fails, as does a video finished in a failure, one
/// whose start or finish never comes, and a journal that breaks off.
#[test]
fn a_countdown_is_waited_out_and_a_shutter_that_does_not_finish_fails() {
    let mut counted = recording(&on_the_card());
    counted.insert(0, vec![came(state::COUNTING, 8), came(state::VIEWING, 9)]);
    let (record, _, _) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        counted,
        made(&[MADE]),
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(
        &record,
        "the person's countdown ran before the recording"
    ));
    let mut restarted = recording(&on_the_card());
    restarted[2] = vec![came(state::RECORDING, 30)];
    let (record, _, heard) = record_of(vec![String::new()], restarted, made(&[MADE]));
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(
        &record,
        "the shutter's second press brought the window to recording, not finishing"
    ));
    assert_eq!(heard.removed, [PathBuf::from(MADE)]);
    let mut failed = recording(&on_the_card());
    failed[2] = vec![came(state::FINISHING, 12), came(state::FAILED, 13)];
    let (record, _, _) = record_of(vec![String::new()], failed, made(&[MADE]));
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(&record, "the recording ended in failed"), "{record:?}");
    let mut unfinished = recording(&on_the_card());
    unfinished[2] = vec![came(state::FINISHING, 12)];
    let (record, _, _) = record_of(vec![String::new()], unfinished, made(&[MADE]));
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(
        says(&record, "the video's end was not written within 30s"),
        "{record:?}"
    );
    let mut unstopped = recording(&on_the_card());
    unstopped.pop();
    let (record, _, _) = record_of(vec![String::new()], unstopped, made(&[MADE]));
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(
        says(
            &record,
            "the shutter's second press did not finish the video within 10s"
        ),
        "{record:?}"
    );
    let (record, _, _) = record_of(
        vec![String::new()],
        vec![vec![came(state::COUNTING, 9)]],
        made(&[]),
    );
    assert!(
        says(&record, "no video was recorded within 20s of the countdown"),
        "{record:?}"
    );
    let (record, _, _) = record_of(
        vec![String::new()],
        vec![vec![came(state::FAILED, 9)]],
        made(&[]),
    );
    assert!(
        says(&record, "the window came to failed, not recording"),
        "{record:?}"
    );
    for at in 0..4 {
        let mut breaking = recording(&on_the_card());
        if at == 3 {
            breaking[2] = vec![came(state::FINISHING, 12)];
            breaking.push(broken());
        } else {
            breaking[at] = broken();
        }
        let (record, _, heard) = record_of(vec![String::new()], breaking, made(&[MADE]));
        assert_eq!(record.verdict, Verdict::Invalid, "{at}: {record:?}");
        assert!(says_broken_off(&record), "{at}: {record:?}");
        assert_eq!(heard.removed, [PathBuf::from(MADE)], "{at}");
    }
    // A video begun that came into neither folder is not taken back.
    let (record, _, _) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        recording(&on_the_card()),
        made(&[]),
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(
        says(
            &record,
            "a video was recorded, but none came into the Camera's folders: it is not taken back"
        ),
        "{record:?}"
    );
}

/// Verifies: M22.299. Technique: fault-injection. Oracle:
/// specification.
///
/// An encoder line that names no row fails, the processor's time
/// unread is said; a folder of videos not read before the start makes
/// the run invalid, nothing started, and one not read after it or a
/// video not removed are said and judged.
#[test]
fn a_recording_unnamed_or_its_videos_unread_or_unremoved_is_judged_so() {
    let mut drive = Kept::at(ORIGIN_NS, vec![camera_trace(blanks(2), 2, |_| true)]);
    let mut units = Manager::default();
    let mut batches = vec![opened_at_the_first_blank()];
    batches.extend(recording("a video by some encoder of no row"));
    let mut unnamed = Heard {
        listings: made(&[MADE]).into(),
        ..Heard::of(batches)
    };
    let record = measured(
        Use::Record,
        (UNIT, RECORDING),
        &mut drive,
        &mut units,
        &mut unnamed,
    );
    assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
    assert!(says(&record, "the Camera named no encoder of the table"));
    assert!(says(&record, "the Camera's processor time was not read"));
    let (record, drive, _) = record_of(
        Vec::new(),
        Vec::new(),
        vec![Err(unlisted("/home/p/Videos/Camera"))],
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(
        &record,
        "the Camera's folder /home/p/Videos/Camera is not read"
    ));
    assert_eq!(drive.pressed(), Vec::<u16>::new());
    let (record, _, _) = record_of(
        vec![camera_trace(blanks(2), 2, |_| true)],
        recording(&on_the_card()),
        vec![Ok(Vec::new()), Err(unlisted("/home/p/Pictures/Camera"))],
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(
        &record,
        "the captures the claim made are not found: the Camera's folder \
         /home/p/Pictures/Camera is not read"
    ));
    let mut drive = Kept::at(ORIGIN_NS, vec![camera_trace(blanks(2), 2, |_| true)]);
    let mut units = Manager::default();
    let mut batches = vec![opened_at_the_first_blank()];
    batches.extend(recording(&on_the_card()));
    let mut stuck = Heard {
        listings: made(&[MADE]).into(),
        unremovable: true,
        ..Heard::of(batches)
    };
    let record = measured(
        Use::Record,
        (UNIT, RECORDING),
        &mut drive,
        &mut units,
        &mut stuck,
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, &format!("{MADE} was not removed")));
}

/// Verifies: M22.33. Technique: boundary. Oracle: specification.
///
/// The frames dropped are the camera's period stretched past half a
/// refresh: a jitter of a refresh drops none, a frame missing one, two
/// missing two; fewer than three frames say nothing.
#[test]
fn a_frame_dropped_is_a_period_stretched_past_half_a_refresh() {
    let refresh = 16_667_000;
    let period = 2 * refresh;
    let even: Vec<i64> = (0..10).map(|index| index * period).collect();
    assert_eq!(dropped(&even, refresh), 0);
    let mut jitter = even.clone();
    jitter[4] -= refresh;
    assert_eq!(dropped(&jitter, refresh), 0);
    let mut one: Vec<i64> = even.clone();
    one.remove(4);
    assert_eq!(dropped(&one, refresh), 1);
    let mut two = one.clone();
    two.remove(4);
    assert_eq!(dropped(&two, refresh), 2);
    assert_eq!(dropped(&[0, period], refresh), 0);
    assert_eq!(dropped(&[], refresh), 0);
    assert_eq!(dropped(&[5, 5, 5], refresh), 0);
    // The camera's rate halved -- its exposure lengthened -- drops none;
    // a frame missing after it is still one.
    let slowed: Vec<i64> = (0..10)
        .map(|index| index * period)
        .chain((1..=10).map(|index| 9 * period + index * 2 * period))
        .collect();
    assert_eq!(dropped(&slowed, refresh), 0);
    let mut slowed_one = slowed.clone();
    slowed_one.remove(15);
    assert_eq!(dropped(&slowed_one, refresh), 1);
    assert_eq!(rate_millihertz(&even), 30_000 - 1);
    assert_eq!(rate_millihertz(&[7]), 0);
    assert_eq!(rate_millihertz(&[]), 0);
}

/// Verifies: M22.33. Technique: boundary. Oracle: specification.
///
/// A mode switch is the longest time the viewfinder stood still around
/// its key: a single late frame is that frame's gap, not the time to
/// it; a freeze past the window counts whole to the frame that ends it;
/// a trace that ends counts to the window's end; no frame after the key
/// is none.
#[test]
fn a_switch_is_the_longest_stillness_around_its_key() {
    let times = [0, 100, 200, 700, 800];
    assert_eq!(switched_ns(&times, 150, 1_000), Some(500));
    assert_eq!(switched_ns(&times, 850, 1_000), None);
    assert_eq!(switched_ns(&[300, 400], 0, 1_000), Some(600));
    let late: Vec<i64> = (0..58)
        .map(|index| index * 33)
        .chain([1_964, 1_997, 2_030])
        .collect();
    assert_eq!(switched_ns(&late, 10, 2_000), Some(83));
    assert_eq!(switched_ns(&[-23, 10, 2_500], 0, 2_000), Some(2_490));
}

/// Verifies: M22.299. Technique: partition. Oracle: specification.
///
/// Only a video in the person's home is the Camera's: by its format's
/// extension, beneath the home.
#[test]
fn a_video_is_a_camera_format_beneath_the_home() {
    let home = Path::new("/home/p");
    assert!(capture(Path::new("/home/p/Videos/Camera/a.mp4"), home));
    assert!(capture(Path::new("/home/p/Camera/a.webm"), home));
    assert!(capture(Path::new("/home/p/Pictures/Camera/a.jpeg"), home));
    assert!(capture(Path::new("/home/p/Pictures/Camera/a.png"), home));
    assert!(!capture(Path::new("/home/p/Pictures/Camera/a.txt"), home));
    assert!(!capture(Path::new("/home/q/a.mp4"), home));
    assert!(!capture(Path::new("home/p/a.mp4"), home));
    assert!(!capture(Path::new("/home/p/a"), home));
    assert!(!capture(Path::new("/home/p/../q/a.mp4"), home));
    assert!(beneath(Path::new("/home/p/Videos/Camera"), home));
    assert!(!beneath(Path::new("/home/pq"), home));
}

/// The person of a test: the test's own user, at `home`.
fn person(machine: &Machine, home: &str) -> Person {
    std::fs::create_dir_all(machine.path(home)).expect("made");
    let uid =
        std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(machine.path(home)).expect("stat"));
    Person {
        pid: 4242,
        uid,
        gid: uid,
        home: PathBuf::from(home),
    }
}

/// Verifies: M22.299. Technique: partition. Oracle: specification.
///
/// The video is removed by its exact name, beside it nothing, and once
/// gone its removal is no failure; a name outside the home, of no
/// video, or reached through a symbolic link is refused, one on a
/// machine whose root is not there is not reached, and a folder named as
/// a video is not removed.
#[test]
fn a_video_is_removed_by_its_name_and_nothing_else_is() {
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Machine::under(directory.path());
    let person = person(&machine, "/home/p");
    let folder = "/home/p/Videos/Camera";
    std::fs::create_dir_all(machine.path(folder)).expect("made");
    machine
        .write(&format!("{folder}/a.mp4"), "frames")
        .expect("written");
    machine
        .write(&format!("{folder}/b.mp4"), "frames")
        .expect("written");
    let path = PathBuf::from(format!("{folder}/a.mp4"));
    removed(&machine, &person, &path).expect("removed");
    assert!(!machine.path(&format!("{folder}/a.mp4")).exists());
    assert!(
        machine.path(&format!("{folder}/b.mp4")).exists(),
        "nothing else"
    );
    removed(&machine, &person, &path).expect("gone already");
    let refused = |person: &Person, path: &str| {
        removed(&machine, person, Path::new(path)).expect_err("refused")
    };
    holds(
        &refused(&person, "/home/q/a.mp4"),
        "/home/q/a.mp4 is no capture in the person's home",
    );
    holds(&refused(&person, "/"), "/ names no file in a folder");
    std::os::unix::fs::symlink(machine.path(folder), machine.path("/home/p/Linked"))
        .expect("linked");
    machine
        .write(&format!("{folder}/c.mp4"), "frames")
        .expect("written");
    holds(
        &refused(&person, "/home/p/Linked/c.mp4"),
        "its folder was not reached without a symbolic link",
    );
    assert!(machine.path(&format!("{folder}/c.mp4")).exists());
    let stranger = Person {
        uid: person.uid + 1,
        ..person.clone()
    };
    holds(
        &refused(&stranger, &format!("{folder}/c.mp4")),
        "not the person's",
    );
    holds(
        &refused(&person, "/home/p/None/c.mp4"),
        "its folder was not reached without a symbolic link",
    );
    holds(
        &removed(
            &Machine::under(directory.path().join("none")),
            &person,
            &path,
        )
        .expect_err("no machine there"),
        &format!("{folder}/a.mp4 was not removed: its folder was not reached: "),
    );
    std::fs::create_dir_all(machine.path(&format!("{folder}/d.mp4"))).expect("made");
    holds(
        &refused(&person, &format!("{folder}/d.mp4")),
        &format!("{folder}/d.mp4 was not removed: "),
    );
}

/// Verifies: M22.33. Technique: partition. Oracle: specification.
///
/// An entry of the journal is the Camera's by its unit and its
/// catalogue's message, and is heard as its message, text and time.
#[test]
fn the_camera_s_entries_are_told_by_unit_and_message() {
    let entry = |fields: &[(&str, &str)]| Entry {
        sequence: [0; 16],
        seqnum: 1,
        realtime: 2,
        monotonic: 3,
        boot_id: [0; 16],
        fields: fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
            .collect(),
        unread: Vec::new(),
    };
    let id = atomos_journal::message::id(&CAMERA_WINDOW_STATE);
    let its = entry(&[
        ("MESSAGE_ID", id.as_str()),
        ("MESSAGE", "the window's state: viewing"),
        ("_SYSTEMD_USER_UNIT", UNIT),
    ]);
    assert!(of_the_camera(&its, UNIT));
    let heard_it = heard(&its).expect("heard");
    assert_eq!(heard_it.state(), Some(state::VIEWING));
    assert_eq!(heard_it.at_us, 3);
    assert!(of_the_camera(
        &entry(&[("MESSAGE_ID", id.as_str()), ("_SYSTEMD_UNIT", UNIT)]),
        UNIT
    ));
    assert!(!of_the_camera(
        &entry(&[
            ("MESSAGE_ID", id.as_str()),
            ("_SYSTEMD_USER_UNIT", "app-other.service")
        ]),
        UNIT
    ));
    let foreign = entry(&[
        ("MESSAGE_ID", "0123456789abcdef0123456789abcdef"),
        ("_SYSTEMD_USER_UNIT", UNIT),
    ]);
    assert!(!of_the_camera(&foreign, UNIT));
    assert!(heard(&foreign).is_none());
    assert!(heard(&entry(&[])).is_none());
    let unsaid = heard(&entry(&[("MESSAGE_ID", id.as_str())])).expect("heard");
    assert_eq!(unsaid.text, "");
    assert_eq!(unsaid.state(), None);
}

/// Verifies: M22.299. Technique: partition. Oracle: specification.
///
/// The machine's side: the Camera's processor time from its unit's
/// group, the captures in its folders by the person's user directories,
/// and its journal waited for only once listened to.
#[test]
fn the_machine_s_camera_is_read_from_its_group_and_its_handles() {
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Machine::under(directory.path());
    let person = person(&machine, "/home/p");
    let group = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}");
    std::fs::create_dir_all(machine.path("/proc/4242")).expect("laid out");
    std::fs::create_dir_all(machine.path(&format!("/sys/fs/cgroup{group}"))).expect("laid out");
    machine
        .write("/proc/4242/cgroup", &format!("0::{group}\n"))
        .expect("written");
    machine
        .write(
            &format!("/sys/fs/cgroup{group}/cgroup.procs"),
            "4242\n4243\n",
        )
        .expect("written");
    machine
        .write(
            &format!("/sys/fs/cgroup{group}/cpu.stat"),
            "usage_usec 1234\nuser_usec 1000\nsystem_usec 234\n",
        )
        .expect("written");
    let mut machined = Machined::new(&machine, person.clone(), UNIT.to_owned());
    assert_eq!(machined.spent_us(4242), Some(1234));
    assert_eq!(machined.spent_us(9), None);
    // No user-dirs.dirs: the Camera's folders under the home, not there.
    assert_eq!(
        capture_folders(&machine, &person),
        [
            PathBuf::from("/home/p/Camera"),
            PathBuf::from("/home/p/Camera")
        ]
    );
    assert_eq!(machined.captures().expect("listed"), Vec::<PathBuf>::new());
    machine
        .write("/home/p/Camera", "a file where the folder would be")
        .expect("written");
    holds(
        &machined.captures().expect_err("not a folder"),
        "the Camera's folder /home/p/Camera is not read: ",
    );
    std::fs::create_dir_all(machine.path("/home/p/.config")).expect("made");
    machine
        .write(
            "/home/p/.config/user-dirs.dirs",
            "XDG_VIDEOS_DIR=\"$HOME/Filme\"\nXDG_PICTURES_DIR=\"$HOME/Bilder\"\n",
        )
        .expect("written");
    assert_eq!(
        capture_folders(&machine, &person),
        [
            PathBuf::from("/home/p/Bilder/Camera"),
            PathBuf::from("/home/p/Filme/Camera")
        ]
    );
    std::fs::create_dir_all(machine.path("/home/p/Bilder/Camera")).expect("made");
    machine
        .write("/home/p/Bilder/Camera/d.jpeg", "a picture")
        .expect("written");
    std::fs::create_dir_all(machine.path("/home/p/Filme/Camera/inner")).expect("made");
    for name in ["b.webm", "a.mp4", "c.jpg"] {
        machine
            .write(&format!("/home/p/Filme/Camera/{name}"), "frames")
            .expect("written");
    }
    assert_eq!(
        machined.captures().expect("listed"),
        [
            PathBuf::from("/home/p/Bilder/Camera/d.jpeg"),
            PathBuf::from("/home/p/Filme/Camera/a.mp4"),
            PathBuf::from("/home/p/Filme/Camera/b.webm"),
        ]
    );
    machine
        .write(
            "/home/p/.config/user-dirs.dirs",
            "XDG_PICTURES_DIR=\"$HOME/Bilder\"\nXDG_VIDEOS_DIR=\"/srv/videos\"\n",
        )
        .expect("written");
    holds(
        &machined.captures().expect_err("outside the home"),
        "is outside the person's home: no capture is taken back there",
    );
    holds(
        &machined.said(Duration::ZERO).expect_err("not listened to"),
        "the journal was not listened to",
    );
    let error = machined.listen().expect_err("no journal on the machine");
    assert!(
        matches!(error, Error::Unheard(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(machined.unread(), Vec::<String>::new());
    assert!(
        machined
            .removed(Path::new("/home/p/Videos/Camera/a.mp4"))
            .is_err(),
        "its folder is none"
    );
}

/// Verifies: M22.33. Technique: scenario. Oracle: specification.
///
/// The machine's journal, laid out with its machine's and its boot's
/// identity, is listened to from now on, and nothing of the Camera's is
/// heard in it before the Camera says something.
#[test]
fn the_machine_s_journal_is_heard_from_now_once_listened_to() {
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Machine::under(directory.path());
    let person = person(&machine, "/home/p");
    let mut machined = Machined::new(&machine, person, UNIT.to_owned());
    std::fs::create_dir_all(machine.path("/etc")).expect("made");
    std::fs::create_dir_all(machine.path("/proc/sys/kernel/random")).expect("made");
    let machine_id = "0fec05e2f2524efb82411d5b5587b4a5";
    machine
        .write(journal_reader::MACHINE_ID, &format!("{machine_id}\n"))
        .expect("written");
    machine
        .write(
            journal_reader::BOOT_ID,
            "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc\n",
        )
        .expect("written");
    std::fs::create_dir_all(machine.path(&format!("{}/{machine_id}", journal_reader::JOURNALS[1])))
        .expect("made");
    machined.listen().expect("listened");
    assert_eq!(
        machined.said(Duration::ZERO).expect("heard"),
        Vec::<Said>::new()
    );
    assert_eq!(machined.unread(), Vec::<String>::new());
}

/// Verifies: M22.33. Technique: exhaustive. Oracle: specification.
///
/// The unit the tests drive is the one the table of programs starts the
/// Camera by, whether or not an image carries it yet.
#[test]
fn the_kit_s_camera_runs_as_the_unit_its_tests_drive() {
    assert_eq!(the_camera().name, PROGRAM);
    assert_eq!(the_camera().unit, UNIT);
}

/// The Camera as the kit would hold it, from the table of programs: what
/// the claim is asked with once an image carries it.
fn the_camera() -> crate::starts::App {
    let camera = &atomos_programs::CAMERA;
    let id = camera.identifier.expect("an app's identifier").word();
    crate::starts::App {
        name: camera.name.to_owned(),
        id: id.to_owned(),
        unit: atomos_app_id::app_unit(id),
        program: camera.path.to_owned(),
        needs: camera
            .needs
            .iter()
            .filter_map(|need| need.activation())
            .collect(),
        helpers: Vec::new(),
    }
}

/// A machine whose compositor runs for the user `uid`, at home in
/// `/home/ada`.
fn session(uid: u32) -> (atomos_testkit::shallow::Directory, Machine) {
    // The kit's directory: the person's manager's socket is bound below it
    // (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("camera-session").expect("a directory");
    let machine = Machine::under(directory.path());
    std::fs::create_dir_all(machine.path("/proc/2999")).expect("laid out");
    std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/2999/exe")).expect("linked");
    machine
        .write(
            "/proc/2999/status",
            &format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .expect("written");
    machine
        .write("/proc/2999/environ", "LANG=C\0HOME=/home/ada\0")
        .expect("written");
    (directory, machine)
}

/// Verifies: M22.33. Technique: partition. Oracle: specification.
///
/// Asked of a machine: unmet while no image carries the Camera; then, the
/// Camera in the kit, unmet without a session or a person's, invalid where
/// the Camera is no app of the kit or the person's manager is not reached,
/// and the person's own Camera, running, never stopped.
#[test]
fn asked_of_a_machine_the_claim_needs_a_person_s_session_and_manager() {
    let kit = [the_camera()];
    let (_greeter_directory, greeter) = session(117);
    let record = run(Use::Path, &greeter, &Settings::default());
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(&record, "no image carries the Camera"));
    let record = asked(Use::Path, &greeter, &Settings::default(), &kit);
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(&record, "runs for no person"));
    let (_directory, machine) = session(1000);
    let record = asked(Use::Record, &machine, &Settings::default(), &[]);
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, "atomos-camera is no app of the kit's table"));
    let record = asked(Use::Record, &machine, &Settings::default(), &kit);
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, "the person's manager at unix:path="));
    let served = crate::manager::tests::played(&machine, crate::manager::tests::Played::Running);
    let record = asked(
        Use::Path,
        &machine,
        &Settings {
            seconds: Some(3),
            ..Settings::default()
        },
        &kit,
    );
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert!(says(
        &record,
        "runs already, the person's: it is not stopped"
    ));
    assert_eq!(record.requirements, super::PATH_REQUIREMENTS);
    assert_eq!(
        served.join().expect("served"),
        ["Subscribe", "GetUnit", "Get"]
    );
}

/// Verifies: M22.33. Technique: partition. Oracle: specification.
///
/// The trace's frames: each flip at its blank's time, its refresh the
/// blanks'; a trace of no two blanks, of commits unreturned, of two
/// outputs or unread is no measurement.
#[test]
fn a_trace_shows_its_flips_at_their_blanks() {
    let shown_frames = shown(&camera_trace(10, 2, |_| true)).expect("shown");
    assert_eq!(shown_frames.times_ns.len(), 5);
    assert_eq!(
        shown_frames.times_ns[1] - shown_frames.times_ns[0],
        2 * PERIOD_US * 1_000
    );
    assert_eq!(shown_frames.refresh_ns, PERIOD_US * 1_000);
    let mut apart = Scene::new();
    apart.blank(0, 30).blank(2, 30);
    holds(
        &shown(&apart.text()).expect_err("no refresh"),
        "the trace holds no two blanks one refresh apart",
    );
    let mut unreturned = Scene::new();
    unreturned
        .blank(0, 30)
        .blank(1, 30)
        .commit(Scene::blank_us(0) + 100, 0x201, &[], None)
        .commit(Scene::blank_us(0) + 300, 0x201, &[], None)
        .commit(Scene::blank_us(1) + 100, 0x201, &[], Some(0));
    holds(
        &shown(&unreturned.text()).expect_err("unreturned"),
        "the trace holds no return of",
    );
    let mut outputs = Scene::new();
    outputs.blank_on(0, 0, 30).blank_on(1, 1, 30);
    let error = shown(&outputs.text()).expect_err("two outputs");
    assert!(
        matches!(error, Error::Unframed(_)),
        "{}",
        atomos_error::said(&error)
    );
    let error = shown("not a trace").expect_err("no trace");
    assert!(
        matches!(error, Error::Unparsed(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: M22.33, M22.299. Technique: fault-injection. Oracle:
/// specification.
///
/// A key, the recorder, the clock or the keyboard's removal that fails
/// while a claim runs, or a Camera whose unit is not stopped, makes the
/// run invalid, said with why; a video the claim made is taken back all
/// the same.
#[test]
fn a_key_a_recorder_a_clock_or_a_stop_that_fails_makes_the_run_invalid() {
    for refusing in [
        Refusing::Key(KEY_P),
        Refusing::Key(KEY_R),
        Refusing::Recording,
        Refusing::Ending,
        Refusing::Clock,
        Refusing::Detaching,
    ] {
        let mut drive = Kept {
            refusing,
            ..Kept::at(
                ORIGIN_NS - 1_000_000_000,
                vec![camera_trace(watched_blanks(), 2, |_| true)],
            )
        };
        let record = measured(
            Use::Path,
            (UNIT, VIEWING),
            &mut drive,
            &mut Manager::default(),
            &mut Heard::of(vec![opened_at_the_first_blank()]),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{refusing:?}: {record:?}");
        assert!(
            says(&record, "no device is attached"),
            "{refusing:?}: {record:?}"
        );
        assert!(!drive.recording, "{refusing:?}");
    }
    // A trace not handed over where the Camera never came to its
    // viewfinder: the failure and the trace's both said.
    let mut unended = Kept {
        refusing: Refusing::Ending,
        ..Kept::default()
    };
    let record = measured(
        Use::Path,
        (UNIT, VIEWING),
        &mut unended,
        &mut Manager::default(),
        &mut Heard::default(),
    );
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    assert!(says(&record, "the window said no state within 10s"));
    assert!(says(&record, "no device is attached"), "{record:?}");
    // The clock refused once the recording ran its time, before the
    // shutter's second press.
    let stop_ns = ORIGIN_NS + i64::try_from(RECORDING.as_nanos()).expect("short");
    let refusals = [
        (Refusing::Key(KEY_R), Failing::Nothing),
        (Refusing::Key(KEY_T), Failing::Nothing),
        (Refusing::Again(KEY_T), Failing::Nothing),
        (Refusing::Recording, Failing::Nothing),
        (Refusing::Ending, Failing::Nothing),
        (Refusing::ClockFrom(stop_ns), Failing::Nothing),
        (Refusing::Nothing, Failing::Stopping),
    ];
    for (refusing, failing) in refusals {
        let mut drive = Kept {
            refusing,
            ..Kept::at(ORIGIN_NS, vec![camera_trace(blanks(2), 2, |_| true)])
        };
        let mut units = Manager {
            failing,
            ..Manager::default()
        };
        let mut opened = vec![opened_at_the_first_blank()];
        opened.extend(recording(&on_the_card()));
        let mut heard = Heard {
            spent: vec![1_000_000, 1_250_000].into(),
            listings: made(&[MADE]).into(),
            ..Heard::of(opened)
        };
        let record = measured(
            Use::Record,
            (UNIT, RECORDING),
            &mut drive,
            &mut units,
            &mut heard,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{refusing:?}: {record:?}");
        let why = if failing == Failing::Stopping {
            "was not stopped"
        } else {
            "no device is attached"
        };
        assert!(says(&record, why), "{refusing:?}: {record:?}");
        assert_eq!(heard.removed, [PathBuf::from(MADE)], "{refusing:?}");
    }
}
