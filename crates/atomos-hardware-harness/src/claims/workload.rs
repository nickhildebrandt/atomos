// SPDX-License-Identifier: Apache-2.0

//! The desktop's energy under a person's work (roadmap M22.33's battery
//! case, study energywhole of 2026-12-29; the rulebook's SP-20 and SP-11,
//! decision 0263): what the machine spends while a person types into the
//! text editor ([`super::typing`]) or scrolls Files with a touchpad's two
//! fingers ([`super::scrolling`]), measured the way the desktop at rest is
//! ([`super::idle`]) and with every power counter the machine keeps
//! ([`crate::power_counters`]). This module is the frame both claims share;
//! each claim's own module says what it plays.
//!
//! **The scene, laid out by the claim and never the person's own.** A
//! scratch file -- `typing`'s `inputprose.txt`, empty -- or folder --
//! `scrolling`'s `scrollfiles`, [`SCROLLED_FILES`] empty files -- made in
//! the home of the person whose session the compositor draws, the
//! person's own, as `files-resize` makes its folder
//! ([`super::resize::folder_laid_out`]); one there already is no run's to
//! touch, and the claim is unmet until it is taken away. It is taken away
//! on every way out, by the names the claim gave.
//!
//! **Opened as a person opens it**, as `files-resize` opens its folder:
//! Super opens the overview, the scratch's name -- letters every Latin
//! layout keeps in place -- typed into its search, whose Files section
//! finds it (decision 0262), and Return opens it: the file in the text
//! editor, the program the image opens text with, the folder in Files.
//! The claim waits until the program read it -- the file or the folder
//! opened and closed, heard by inotify -- and the program shows it; where
//! no program was heard, Escape closes the overview, the session in front.
//! `scrolling` then puts the pointer on the middle of the screen, over
//! Files' window, which opens there. The folder is shown in the view the
//! person last chose in Files, the grid by default: the claim changes no
//! setting of the person's, and the view is part of what is measured. The
//! text editor keeps the scratch file in its recent documents, as it keeps
//! every file opened in it.
//!
//! **The run.** The backlight set to [`super::idle::BACKLIGHT`] of its
//! range, as a lit rest's; [`super::idle::SETTLING`] for what the opening
//! did to settle; the display looked at, lit; the kernel's frame recorder
//! started with the blanks as the machine delivers them (a person's
//! frames, not the harness's), its buffer sized to the run
//! ([`injection::buffer_for`]); then the readings taken
//! ([`super::power::Start`], the processes' accounts), the workload played
//! for `seconds` ([`SECONDS`] by default), everything read again, and
//! only then the recorder stopped and its trace read: the recorder's start
//! and end, which copy megabytes, lie outside the span measured.
//!
//! **What is recorded**: the package's power and every RAPL zone, the
//! battery where it discharges, the interrupts, every power counter's
//! difference, the processes' processor time and wakeups an hour and
//! their memory by partition ([`crate::accounting`]), the frames the
//! display latched new ([`atomos_frametrace::frames`]), the backlight, and
//! the conditions the figures hold under, read at both ends
//! ([`conditions`]): the power profile atomos-power says in force, with
//! what it says degraded and every setting of its that did not take (its
//! `GetState`: atomos-power alone reads and writes the machine's power
//! settings, decision 0202), the kernel that runs, and whether each mains
//! supply is online.
//!
//! **Invalid** where the run says nothing of the workload: a person's own
//! hand on the machine ([`crate::seat`]) or no count of it, the display
//! not lit at the end or its backlight changed, the machine asleep in
//! between or no count of its suspends, a condition changed (the profile
//! chosen anew, the mains plugged or pulled) or the profile not said at
//! either end -- a figure is held to its profile's --, the person's session locked
//! or left mid-run, or the workload not played whole or not at all --
//! `typing`'s saved scratch holding another count of characters than the
//! keys typed ([`typing::typed`]). **Recorded** otherwise, with no bound: the claims run on any
//! machine of the lab as steps of the CI, their function tested in QEMU,
//! and an absolute figure of them counts only once kernel, base and
//! toolkit have landed (the coordinator's measuring order of 2026-12-30,
//! on the owner's words); a bound, from then on, is the trend store's
//! (decision 0343), held by `cargo xtask hardware`, never by this
//! program.
//!
//! The end: the program closes what it opened -- `typing` saves its
//! scratch file first (Ctrl+S), so that the editor asks nothing and keeps
//! no draft of it -- by Ctrl+W, only into a session in front and
//! unlocked; every key and button held is let go on every way out
//! ([`crate::injection`]); the scratch is taken away.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_frametrace::marker::{Edge, Marker};
use atomos_frametrace::{frames, trace};
use atomos_syscall::fs::{self, AtFlags, Mode, OFlags};
use atomos_syscall::uinput::{
    KEY_A, KEY_COMMA, KEY_DOT, KEY_ENTER, KEY_ESCAPE, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_Q, KEY_S,
    KEY_SPACE, KEY_W, KEY_Z,
};
use atomos_syscall_process::Errno;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

use super::idle;
use super::power::{Counted, Start, stated};
use super::resize::{self, Fault, Front, Person, Screen, given, in_front, unfilled};
use super::{scrolling, typing};
use crate::accounting::{self, Snapshot};
use crate::command::Settings;
use crate::injection::{self, Blanks, Hardware, Placing, Recording, Touching, Typing, Watching};
use crate::journal_reader::{BATCH, BATCHES};
use crate::machine::Machine;
use crate::overview::{Stroke, pressed, tapped};
use crate::pace::{Pace, Wall};
use crate::seat;
use crate::session;

/// What the claims trace to.
pub const REQUIREMENTS: [&str; 6] = ["SP-20", "SP-11", "M22.750", "M22.33", "0263", "0343"];

/// Seconds a workload is played where none are given: five minutes.
pub const SECONDS: u32 = 300;

/// The files in `scrolling`'s folder.
pub const SCROLLED_FILES: u32 = 5_000;

/// atomos-power's socket, where its state is asked.
pub const POWER: &str = atomos_namespace::varlink_socket!("atomos-power", "Power");

/// The method atomos-power says its state by.
pub const GET_STATE: &str = atomos_namespace::reverse_domain!("Power", "GetState");

/// How long atomos-power is given to answer.
pub const ANSWER: Duration = Duration::from_secs(2);

/// The longest answer of atomos-power's read, in bytes: its own longest
/// message.
pub const LONGEST: usize = 4_096;

/// The letters in the order of their keys' codes, a row each, by the
/// code of the row's first: the kernel numbers each row of a keyboard's
/// letters on (`input-event-codes.h`).
const ROWS: [(&str, u16); 3] = [
    ("qwertyuiop", KEY_Q),
    ("asdfghjkl", KEY_A),
    ("zxcvbnm", KEY_Z),
];

/// The key that types `character` with no modifier on a US layout: a
/// lower-case letter, the space, the comma, the full stop, or a line's end
/// (Return); none for any other.
#[must_use]
pub fn key_of(character: char) -> Option<u16> {
    match character {
        ' ' => Some(KEY_SPACE),
        ',' => Some(KEY_COMMA),
        '.' => Some(KEY_DOT),
        '\n' => Some(KEY_ENTER),
        _ => ROWS.iter().find_map(|(row, first)| {
            let at = row.find(character)?;
            Some(first + u16::try_from(at).ok()?)
        }),
    }
}

/// The workload a claim plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Workload {
    /// Prose typed into the text editor.
    Typing,
    /// Files' folder scrolled with two fingers.
    Scrolling,
}

impl Workload {
    /// The claim's word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Typing => typing::CLAIM,
            Self::Scrolling => scrolling::CLAIM,
        }
    }

    /// The scratch's name in the person's home.
    #[must_use]
    pub const fn scratch(self) -> &'static str {
        match self {
            Self::Typing => "inputprose.txt",
            Self::Scrolling => "scrollfiles",
        }
    }

    /// What is typed into the overview's search to find the scratch:
    /// none of A, Q, W, Z, Y or M, which QWERTY, QWERTZ and AZERTY put on
    /// other keys.
    #[must_use]
    pub const fn searched(self) -> &'static str {
        match self {
            Self::Typing => "inputprose",
            Self::Scrolling => "scrollfiles",
        }
    }

    /// What opens the scratch, said.
    const fn opener(self) -> &'static str {
        match self {
            Self::Typing => {
                "Super, the file's name and Return opened it in the text editor through the overview's search"
            }
            Self::Scrolling => {
                "Super, the folder's name and Return opened it in Files through the overview's search"
            }
        }
    }
}

/// The scene a run is played in.
#[derive(Debug, Clone, Copy)]
pub struct Scene<'a> {
    /// The workload.
    pub workload: Workload,
    /// The panel the session is shown on.
    pub screen: &'a Screen,
    /// The scratch, absolute on the machine.
    pub scratch: &'a Path,
    /// How long the workload is played, in seconds.
    pub seconds: u32,
}

/// What a workload drives the machine through.
pub trait Driving: Typing + Placing + Touching + Recording + Watching {}

impl<T: Typing + Placing + Touching + Recording + Watching> Driving for T {}

/// What a workload played: how many of its units -- keys, scrolls -- and
/// why it stopped short, where it did.
#[derive(Debug)]
pub struct Played {
    /// The units played.
    pub done: i64,
    /// Why it stopped before its time, where it did.
    pub short: Option<Fault>,
}

/// The claim for `workload` asked of the machine.
#[must_use]
pub fn run(workload: Workload, machine: &Machine, settings: &Settings) -> Conclusion {
    let failed = |verdict, why: String| Conclusion {
        verdict,
        evidence: vec![why],
        ..begun(workload)
    };
    let Some(person) = resize::person(machine) else {
        return failed(
            Verdict::Unmet,
            format!(
                "no process of a person's user runs {}: no session to play {} in",
                session::COMPOSITOR,
                workload.word()
            ),
        );
    };
    let lines = match super::renderer::read(machine, &[person.pid], (BATCH, BATCHES)) {
        Ok(read) => read
            .lines
            .into_iter()
            .map(|said| said.text)
            .collect::<Vec<_>>(),
        Err(why) => return failed(Verdict::Invalid, atomos_error::said(&why)),
    };
    let screen = match resize::screen(&lines) {
        Ok(screen) => screen,
        Err(fault) => return failed(Verdict::Unmet, atomos_error::said(&fault)),
    };
    let scratch = person.home.join(workload.scratch());
    match laid_out(machine, &person, workload) {
        Ok(()) => {}
        Err(fault @ Fault::There(_)) => return failed(Verdict::Unmet, atomos_error::said(&fault)),
        Err(fault) => return failed(Verdict::Invalid, atomos_error::said(&fault)),
    }
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    let record = measured(
        &Scene {
            workload,
            screen: &screen,
            scratch: &scratch,
            seconds: settings.seconds.unwrap_or(SECONDS),
        },
        machine,
        &mut drive,
        &mut Wall,
        &mut resize::standing_of(machine, person.pid),
        &mut || profile(machine).map_err(|unsaid| atomos_error::said(&unsaid)),
    );
    drop(drive);
    let record = match workload {
        Workload::Typing => saved_whole(machine, &person, record),
        Workload::Scrolling => record,
    };
    resize::taken_away(record, removed(machine, &person, workload))
}

/// The longest scratch read back, in bytes: more than five minutes of
/// typing at any pace a person keeps.
pub const SAVED_LONGEST: u64 = 1 << 20;

/// `typing`'s `record` held to the scratch the editor saved in `person`'s
/// home: invalid where it holds another count of characters than the keys
/// typed ([`typing::typed`]) or could not be read. A record that says
/// nothing of the typing already -- not recorded, nothing typed, the file
/// never saved -- is left as it is.
#[must_use]
pub fn saved_whole(machine: &Machine, person: &Person, mut record: Conclusion) -> Conclusion {
    let keys = record
        .measures
        .iter()
        .find(|measure| measure.name == Workload::Typing.unit())
        .map(|measure| measure.value);
    let Some(keys) = keys.filter(|_| record.verdict == Verdict::Recorded) else {
        return record;
    };
    let name = Workload::Typing.scratch();
    let file = person.home.join(name);
    let read = resize::home(machine, person).and_then(|home| {
        let opened = fs::openat(
            &home,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(Fault::folder(&file, "opened without a symbolic link"))?;
        let mut saved = Vec::new();
        std::fs::File::from(opened)
            .take(SAVED_LONGEST)
            .read_to_end(&mut saved)
            .map_err(|source| Fault::Folder {
                path: file.clone(),
                what: "read",
                source,
            })?;
        Ok(String::from_utf8_lossy(&saved).into_owned())
    });
    match read {
        Ok(saved) if typing::typed(&saved, keys) => record.evidence.push(format!(
            "the scratch saved holds the {keys} keys typed, a character each"
        )),
        Ok(saved) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "the scratch saved holds {} characters for the {keys} keys typed: the editor took keys for something else",
                saved.chars().count()
            ));
        }
        Err(fault) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "the scratch saved was not read, so whether it was typed whole is not known: {}",
                atomos_error::said(&fault)
            ));
        }
    }
    record
}

/// A record of `workload`'s claim with nothing measured yet.
fn begun(workload: Workload) -> Conclusion {
    Conclusion {
        claim: workload.word().to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Recorded,
        measures: Vec::new(),
        evidence: Vec::new(),
    }
}

/// Why atomos-power did not say its state.
#[derive(Debug, thiserror::Error)]
pub enum Unsaid {
    /// No service answers at its socket.
    #[error("atomos-power was not reached at {POWER}")]
    Unreached(#[source] atomos_varlink::connection::Error),
    /// The call was not answered.
    #[error("atomos-power did not answer {GET_STATE}")]
    Unanswered(#[source] atomos_varlink::connection::Error),
    /// The call was answered with an error, by its name.
    #[error("atomos-power answered {GET_STATE} with {0}")]
    Refused(String),
    /// The answer has no profile or no choice in its state.
    #[error("atomos-power's state says no profile and no choice: {0}")]
    Shapeless(String),
}

/// The power profile atomos-power on `machine` says in force, and the one
/// the person chose, from its `GetState`: `<profile> (chosen <chosen>)`,
/// then `, degraded: <each>` where it says a part degraded and `, unmet:
/// <place> wanted <value> read <value>` for each of its settings that did
/// not take -- the machine's power settings as their one writer says
/// them (decision 0202).
///
/// # Errors
///
/// [`Unsaid`]: no service, no answer, an error answered, or an answer of
/// another shape.
pub fn profile(machine: &Machine) -> Result<String, Unsaid> {
    let socket = machine.path(POWER);
    let mut client = Client::connect(&socket, LONGEST, ANSWER).map_err(Unsaid::Unreached)?;
    let answer = client
        .call(
            &Call::new(GET_STATE, atomos_json::Map::new()),
            Vec::new(),
            ANSWER,
        )
        .map_err(Unsaid::Unanswered)?;
    if let Some(error) = &answer.reply.error {
        return Err(Unsaid::Refused(error.clone()));
    }
    let state = answer.reply.parameters.get("state");
    let word = |field: &str| {
        state
            .and_then(|state| state.get(field))
            .and_then(atomos_json::Value::as_str)
            .map(str::to_owned)
    };
    let listed = |field: &str| {
        state
            .and_then(|state| state.get(field))
            .and_then(atomos_json::Value::as_array)
            .map_or(&[][..], Vec::as_slice)
    };
    let degraded: Vec<&str> = listed("degraded")
        .iter()
        .filter_map(atomos_json::Value::as_str)
        .collect();
    let unmet: Vec<String> = listed("unmet")
        .iter()
        .map(|setting| {
            let said = |field: &str| {
                setting
                    .get(field)
                    .and_then(atomos_json::Value::as_str)
                    .unwrap_or("?")
            };
            format!(
                "{} wanted {} read {}",
                said("place"),
                said("wanted"),
                said("read")
            )
        })
        .collect();
    match (word("profile"), word("chosen")) {
        (Some(profile), Some(chosen)) => {
            let mut said = format!("{profile} (chosen {chosen})");
            if !degraded.is_empty() {
                said = format!("{said}, degraded: {}", degraded.join(", "));
            }
            if !unmet.is_empty() {
                said = format!("{said}, unmet: {}", unmet.join(", "));
            }
            Ok(said)
        }
        _ => Err(Unsaid::Shapeless(format!("{:?}", answer.reply.parameters))),
    }
}

/// The scratch of `workload` laid out in `person`'s home: `typing`'s file,
/// empty, or `scrolling`'s folder of [`SCROLLED_FILES`].
///
/// # Errors
///
/// [`Fault::There`] where it is there already, as
/// [`resize::folder_laid_out`] says the others.
pub fn laid_out(machine: &Machine, person: &Person, workload: Workload) -> Result<(), Fault> {
    match workload {
        Workload::Scrolling => {
            resize::folder_laid_out(machine, person, workload.scratch(), SCROLLED_FILES)
        }
        Workload::Typing => file_laid_out(machine, person, workload.scratch()),
    }
}

/// The scratch of `workload` taken away from `person`'s home, as
/// [`laid_out`] made it.
///
/// # Errors
///
/// [`Fault::Folder`] where it could not be, as [`resize::folder_removed`]
/// says the folder's.
pub fn removed(machine: &Machine, person: &Person, workload: Workload) -> Result<(), Fault> {
    match workload {
        Workload::Scrolling => {
            resize::folder_removed(machine, person, workload.scratch(), SCROLLED_FILES)
        }
        Workload::Typing => {
            let file = person.home.join(workload.scratch());
            let home = resize::home(machine, person)?;
            fs::unlinkat(&home, workload.scratch(), AtFlags::empty())
                .map_err(Fault::folder(&file, "taken away"))
        }
    }
}

/// The empty file `name` made in `person`'s home, never through a link
/// and never over one there, and given to the person.
fn file_laid_out(machine: &Machine, person: &Person, name: &str) -> Result<(), Fault> {
    let path = person.home.join(name);
    let home = resize::home(machine, person)?;
    let file: OwnedFd = match fs::openat(
        &home,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        Mode::from_bits_truncate(0o644),
    ) {
        Ok(file) => file,
        Err(Errno::EXIST) => return Err(Fault::There(path)),
        Err(source) => return Err(Fault::folder(&path, "made")(source)),
    };
    given(&file, person, &path).map_err(|fault| {
        let removal =
            fs::unlinkat(&home, name, AtFlags::empty()).map_err(Fault::folder(&path, "taken away"));
        unfilled(fault, removal)
    })
}

/// The claim for `scene` measured on `machine` through `drive`, its
/// readings timed by `pace`, the person's session asked where it stands
/// by `front` before the opening, as the workload plays
/// ([`typing::played`], [`scrolling::played`]), after it, and before the
/// closing, and the power profile asked of `profile` at the run's start
/// and end.
pub fn measured(
    scene: &Scene<'_>,
    machine: &Machine,
    drive: &mut impl Driving,
    pace: &mut impl Pace,
    front: &mut impl FnMut() -> Front,
    profile: &mut impl FnMut() -> Result<String, String>,
) -> Conclusion {
    let mut record = begun(scene.workload);
    record.evidence.push(idle::desktop(machine));
    if let Err(error) = attached(scene, drive) {
        let detached = drive.detach();
        record.verdict = if error.absent() && detached.is_ok() {
            Verdict::Unmet
        } else {
            Verdict::Invalid
        };
        let left = detached.err().map_or_else(String::new, |left| {
            format!("; and not taken away: {}", atomos_error::said(&left))
        });
        record.evidence.push(format!(
            "the virtual devices were not attached: {}{left}",
            atomos_error::said(&error)
        ));
        return record;
    }
    let mut opened = false;
    let opening = shown(scene, drive, front, &mut opened);
    if let Err(fault) = &opening {
        record.verdict = match fault {
            Fault::Session(Front::Locked | Front::Behind) => Verdict::Unmet,
            _ => Verdict::Invalid,
        };
        record.evidence.push(atomos_error::said(fault));
    } else {
        ran(
            scene,
            machine,
            (&mut *drive, &mut *pace),
            (&mut *front, &mut *profile),
            &mut record,
        );
    }
    let closed = if opened && front() == Front::Open {
        closed(scene.workload, drive)
    } else {
        Ok(())
    };
    if let Err(error) = closed.and(drive.detach()) {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "what was opened was not closed whole: {}",
            atomos_error::said(&error)
        ));
    }
    record
}

/// The devices `scene`'s workload drives attached: the keyboard, and for
/// `scrolling` the placing pointer and the touchpad.
fn attached(scene: &Scene<'_>, drive: &mut impl Driving) -> Result<(), injection::Error> {
    drive.attach_keyboard()?;
    if scene.workload == Workload::Scrolling {
        drive.attach_placing(scene.screen.width, scene.screen.height)?;
        drive.attach_touchpad()?;
    }
    Ok(())
}

/// The scratch opened through the overview's search and shown, as the
/// module says; `opened` says whether its program was heard reading it.
/// Where it was not, Escape closes the overview, the session in front.
fn shown(
    scene: &Scene<'_>,
    drive: &mut impl Driving,
    front: &mut impl FnMut() -> Front,
    opened: &mut bool,
) -> Result<(), Fault> {
    in_front(front)?;
    let shown = searched(scene, drive, opened);
    if shown.is_err() && !*opened && front() == Front::Open {
        // The failure said is the opening's; an Escape refused too leaves
        // the overview to the devices' detaching.
        let _escaped = pressed(drive, &tapped(&[], KEY_ESCAPE));
    }
    shown
}

/// The overview opened, the scratch searched and opened, and shown.
fn searched(scene: &Scene<'_>, drive: &mut impl Driving, opened: &mut bool) -> Result<(), Fault> {
    pressed(drive, &tapped(&[], KEY_LEFT_META))?;
    drive.pause(crate::overview::OVERVIEW);
    let typed: Vec<Stroke> = scene
        .workload
        .searched()
        .chars()
        .filter_map(key_of)
        .flat_map(|code| [(code, true), (code, false)])
        .collect();
    pressed(drive, &typed)?;
    drive.pause(crate::overview::SEARCHED);
    drive.watch(scene.scratch)?;
    pressed(drive, &tapped(&[], KEY_ENTER))?;
    if !drive.listed(resize::OPENING)? {
        return Err(Fault::Unopened {
            folder: PathBuf::from(scene.scratch),
            within: resize::OPENING,
            why: scene.workload.opener(),
        });
    }
    *opened = true;
    drive.pause(resize::SHOWN);
    if scene.workload == Workload::Scrolling {
        let half = |pixels: u32| i32::try_from(pixels / 2).unwrap_or(i32::MAX);
        drive.place(half(scene.screen.width), half(scene.screen.height))?;
        drive.pause(resize::SETTLE);
    }
    Ok(())
}

/// What was opened closed: `typing`'s file saved first.
fn closed(workload: Workload, drive: &mut impl Driving) -> Result<(), injection::Error> {
    if workload == Workload::Typing {
        pressed(drive, &tapped(&[KEY_LEFT_CTRL], KEY_S))?;
        drive.pause(resize::SETTLE);
    }
    pressed(drive, &tapped(&[KEY_LEFT_CTRL], KEY_W))?;
    drive.pause(resize::SETTLE);
    Ok(())
}

/// What a run read at its start, to be held to its end.
struct Opening {
    slept: Option<i64>,
    input: Result<seat::Input, seat::Error>,
    profile: Result<String, String>,
    conditions: Vec<(String, String)>,
}

/// The run of `scene` once its scratch is shown: the backlight set, the
/// display looked at, the frames recorded around the readings, the
/// workload played between them, and all of it measured and judged into
/// `record`.
fn ran(
    scene: &Scene<'_>,
    machine: &Machine,
    (drive, pace): (&mut impl Driving, &mut impl Pace),
    (front, profile): (
        &mut impl FnMut() -> Front,
        &mut impl FnMut() -> Result<String, String>,
    ),
    record: &mut Conclusion,
) {
    let light = idle::backlight(machine);
    let written = idle::brightened(machine, light.as_deref(), record);
    // The counters read before the settling, which outlasts what their
    // reading woke ([`Counted`]).
    let counted = Counted::of(machine, pace);
    drive.pause(counted.settling(idle::SETTLING));
    if !idle::shown_lit(machine, record) {
        return;
    }
    let excluded = accounting::own_group(machine);
    let opening = Opening {
        slept: machine.integer(idle::SUSPENDS).ok(),
        input: seat::counted(machine),
        profile: profile(),
        conditions: conditions(machine),
    };
    let recording = drive.record_for(Blanks::Found, injection::buffer_for(scene.seconds));
    let read_from = pace.now();
    let before = Snapshot::of(machine, &excluded);
    let start = Start::of(machine, pace, counted);
    // The span's ends marked in the trace, so that only its frames count.
    let opened = drive.mark(&Marker::Span(Edge::Open));
    let played = scene.workload.played(drive, scene.seconds, front);
    let closed = drive.mark(&Marker::Span(Edge::Close));
    start.ended(machine, pace, record);
    let after = Snapshot::of(machine, &excluded);
    let accounted_over = (pace.now() - read_from) / 1_000_000;
    let trace = recording
        .and(opened)
        .and(closed)
        .and_then(|()| drive.recorded());
    stated(machine, record);
    let spent = accounting::spent(&before, &after);
    idle::accounted(record, (&before, &after, &spent), &excluded, accounted_over);
    framed(trace, record);
    judged(
        machine,
        (opening.slept, opening.input, opening.profile),
        profile(),
        record,
    );
    held(&opening.conditions, &conditions(machine), record);
    let standing = front();
    if standing != Front::Open {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "the person's session was locked or left during the run: {standing}"
        ));
    }
    if idle::lit(machine) != Some(true) {
        record.verdict = Verdict::Invalid;
        record
            .evidence
            .push("the display was not lit at the run's end".to_owned());
    }
    idle::held_to_its_backlight(machine, light.as_deref().zip(written), record);
    record.measures.push(Measure::new(
        scene.workload.unit(),
        played.done,
        Unit::Count,
    ));
    match played.short {
        None if played.done > 0 => record.evidence.push(format!(
            "{} played for {} s: {} {}",
            scene.workload.word(),
            scene.seconds,
            played.done,
            scene.workload.unit()
        )),
        None => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "{} played nothing in {} s: the run says nothing of it",
                scene.workload.word(),
                scene.seconds
            ));
        }
        Some(fault) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "{} stopped after {} {}: {}",
                scene.workload.word(),
                played.done,
                scene.workload.unit(),
                atomos_error::said(&fault)
            ));
        }
    }
}

impl Workload {
    /// The measure of what it played.
    const fn unit(self) -> &'static str {
        match self {
            Self::Typing => "keys-typed",
            Self::Scrolling => "scrolls-played",
        }
    }

    /// The workload played through `drive` for `seconds`, the session's
    /// standing asked of `front` as the workload says.
    fn played(
        self,
        drive: &mut impl Driving,
        seconds: u32,
        front: &mut impl FnMut() -> Front,
    ) -> Played {
        match self {
            Self::Typing => typing::played(drive, &typing::strokes(seconds), front),
            Self::Scrolling => scrolling::played(drive, scrolling::scrolls(seconds), front),
        }
    }
}

/// The frames the display latched new in `trace` between the span's
/// marks ([`Marker::Span`]), and that count a minute of the time between
/// them, measured into `record`; why not said.
fn framed(trace: Result<String, injection::Error>, record: &mut Conclusion) {
    let counted = trace
        .map_err(|error| atomos_error::said(&error))
        .and_then(|text| trace::read(&text).map_err(|error| atomos_error::said(&error)))
        .and_then(|trace| match trace.lost() {
            0 => spanned(&trace).map_err(|uncounted| atomos_error::said(&uncounted)),
            lost => Err(format!(
                "the trace lost {lost} events, so its frames are not all in it"
            )),
        });
    match counted {
        Ok((frames, nanoseconds)) => {
            record
                .measures
                .push(Measure::new("frames-presented", frames, Unit::Count));
            if nanoseconds > 0 {
                let per_minute = i128::from(frames) * 60_000_000_000 / i128::from(nanoseconds);
                record.measures.push(Measure::new(
                    "frames-per-minute",
                    i64::try_from(per_minute).unwrap_or(i64::MAX),
                    Unit::Count,
                ));
            }
        }
        Err(why) => record
            .evidence
            .push(format!("the frames presented were not counted: {why}")),
    }
}

/// Why a span's frames were not counted.
#[derive(Debug, thiserror::Error)]
enum Uncounted {
    /// The trace lacks a mark of the span: the edge's.
    #[error("the trace holds no mark of the span's {}", .0.word())]
    Unmarked(Edge),
    /// The trace's frames were not told apart.
    #[error(transparent)]
    Unframed(#[from] frames::Refused),
}

/// The new frames `trace` holds between its span's marks, and the
/// nanoseconds between them.
///
/// # Errors
///
/// [`Uncounted`] where a mark is missing or the frames were not told
/// apart.
fn spanned(trace: &trace::Trace) -> Result<(i64, i64), Uncounted> {
    let marked = |edge: Edge| {
        trace
            .events
            .iter()
            .find(|event| event.kind == trace::Kind::Marker(Marker::Span(edge)))
            .map(|event| event.time_ns)
            .ok_or(Uncounted::Unmarked(edge))
    };
    let (open, close) = (marked(Edge::Open)?, marked(Edge::Close)?);
    let output = frames::output(trace)?;
    let frames = output
        .new_frames()
        .filter(|flip| (open..=close).contains(&flip.delivered_ns))
        .count();
    Ok((
        i64::try_from(frames).unwrap_or(i64::MAX),
        close.saturating_sub(open),
    ))
}

/// The conditions `machine`'s figures hold under, each by its name and
/// value as read: the kernel's release and each mains supply's `online`;
/// a file that is not there is no condition. The power settings are
/// atomos-power's to read and say ([`profile`]).
#[must_use]
pub fn conditions(machine: &Machine) -> Vec<(String, String)> {
    let read = |path: &str| machine.text(path).ok().map(|text| text.trim().to_owned());
    let mut conditions = Vec::new();
    if let Some(release) = read("/proc/sys/kernel/osrelease") {
        conditions.push(("kernel".to_owned(), release));
    }
    for supply in machine.names(super::power::SUPPLIES) {
        let file = |name: &str| format!("{}/{supply}/{name}", super::power::SUPPLIES);
        if read(&file("type")).as_deref() == Some("Mains")
            && let Some(online) = read(&file("online"))
        {
            conditions.push((format!("{supply} online"), online));
        }
    }
    conditions
}

/// The conditions `before` the run held to those `after` it, into
/// `record`: said, and the run invalid where one changed or came or went.
fn held(before: &[(String, String)], after: &[(String, String)], record: &mut Conclusion) {
    if before == after {
        let said: Vec<String> = after
            .iter()
            .map(|(name, value)| format!("{name} {value}"))
            .collect();
        record.evidence.push(if said.is_empty() {
            "no condition of the run could be read".to_owned()
        } else {
            format!("the run's conditions: {}", said.join(", "))
        });
        return;
    }
    record.verdict = Verdict::Invalid;
    let said = |conditions: &[(String, String)]| {
        conditions
            .iter()
            .map(|(name, value)| format!("{name} {value}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    record.evidence.push(format!(
        "the run's conditions changed: {}, then {}",
        said(before),
        said(after)
    ));
}

/// The run judged by what it read at its start, `(slept, input, profile)`,
/// and the profile `ended` at its end, into `record`: invalid where the
/// machine slept or its suspends were not counted, a person's own input
/// came or was not counted, or the profile changed or was not said at
/// either end.
fn judged(
    machine: &Machine,
    (slept, input, profile): (
        Option<i64>,
        Result<seat::Input, seat::Error>,
        Result<String, String>,
    ),
    ended: Result<String, String>,
    record: &mut Conclusion,
) {
    idle::awake(machine, slept, record);
    match input.and_then(|before| Ok((seat::counted(machine)?, before))) {
        Ok((after, _)) if after.sources.is_empty() => record.evidence.push(
            "the machine has no keyboard, touchpad or mouse of a person's to count: a person's input is counted of none"
                .to_owned(),
        ),
        Ok((after, before)) => {
            let moved = before.moved(&after);
            if moved.is_empty() {
                record.evidence.push(format!(
                    "no person's input came during the run: {}",
                    after.said()
                ));
            } else {
                record.verdict = Verdict::Invalid;
                record.evidence.push(format!(
                    "a person's input came during the run: {}",
                    moved.join(", ")
                ));
            }
        }
        Err(error) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "a person's input was not counted, so whether one came is not known: {}",
                atomos_error::said(&error)
            ));
        }
    }
    match (profile, ended) {
        (Ok(before), Ok(after)) if before == after => record
            .evidence
            .push(format!("the power profile in force: {after}")),
        (Ok(before), Ok(after)) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "the power profile changed during the run: {before}, then {after}"
            ));
        }
        (Err(why), _) | (_, Err(why)) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "the power profile in force is not known, so the run's conditions are not: {why}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_frametrace::marker::Marker;
    use atomos_frametrace::scene::Scene as Recorded;
    use atomos_syscall::uinput::{
        Event, KEY_ENTER, KEY_ESCAPE, KEY_L, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_M, KEY_P, KEY_S,
        KEY_W,
    };
    use atomos_test_record::{Conclusion, Unit, Verdict};

    use super::{
        POWER, Scene, Workload, key_of, laid_out, measured, profile, removed, run, saved_whole,
    };
    use crate::claims::resize::tests::{journalled, ours};
    use crate::claims::resize::{Front, Screen};
    use crate::claims::{scrolling, typing};
    use crate::command::Settings;
    use crate::injection::{self, Blanks, Drive, Placing, Recording, Touching, Typing, Watching};
    use crate::machine::Machine;
    use crate::pace::Pace;

    /// Verifies: M22.750's keys. Technique: equivalence classes of
    /// characters. Oracle: `input-event-codes.h`'s letter rows.
    #[test]
    fn every_character_of_prose_has_its_key_and_no_other_has_one() {
        assert_eq!(key_of('q'), Some(atomos_syscall::uinput::KEY_Q));
        assert_eq!(key_of('p'), Some(KEY_P));
        assert_eq!(key_of('l'), Some(KEY_L));
        assert_eq!(key_of('m'), Some(KEY_M));
        assert_eq!(key_of('\n'), Some(KEY_ENTER));
        for other in ['A', '1', '\u{e4}', ';', '-'] {
            assert_eq!(key_of(other), None, "{other:?}");
        }
        // What the search is typed with stays on its key in every Latin
        // layout: none of A, Q, W, Z, Y or M.
        for workload in [Workload::Typing, Workload::Scrolling] {
            assert!(workload.scratch().starts_with(workload.searched()));
            assert!(
                workload
                    .searched()
                    .chars()
                    .all(|letter| key_of(letter).is_some() && !"aqwzym".contains(letter)),
                "{workload:?}"
            );
        }
        assert_eq!(Workload::Typing.word(), "typing");
        assert_eq!(Workload::Scrolling.word(), "scrolling");
    }

    /// The panel of the tests.
    fn panel() -> Screen {
        Screen {
            connector: "eDP-1".to_owned(),
            width: 1_920,
            height: 1_200,
            refresh_millihertz: 60_000,
            line: "eDP-1: ...".to_owned(),
        }
    }

    const LIT: &str = "crtc[51]: pipe A\n\tenable=1\n\tactive=1\n";
    const DARK: &str = "crtc[51]: pipe A\n\tenable=1\n\tactive=0\n";
    const STATE: &str = "/sys/kernel/debug/dri/1/state";
    const ENERGY: &str = "/sys/class/powercap/intel-rapl:0/energy_uj";
    const INTERRUPTS: &str = "/proc/interrupts";

    /// The machine of the tests: a lit display, a backlight at 500 of
    /// 1000, RAPL's package, the PS/2 controller's interrupts and the
    /// suspend count.
    fn laid(directory: &Path) -> Machine {
        let machine = Machine::under(directory);
        for path in [
            "/sys/kernel/debug/dri/1",
            "/sys/class/backlight/intel_backlight",
            "/sys/class/powercap/intel-rapl:0",
            "/sys/power/suspend_stats",
            "/proc/sys/kernel",
            "/sys/class/power_supply/AC",
            "/sys/class/power_supply/BAT0",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, contents) in [
            (STATE, LIT),
            (
                "/sys/class/backlight/intel_backlight/max_brightness",
                "1000\n",
            ),
            (
                "/sys/class/backlight/intel_backlight/actual_brightness",
                "500\n",
            ),
            ("/sys/class/powercap/intel-rapl:0/name", "package-0\n"),
            (ENERGY, "0\n"),
            (
                "/sys/class/powercap/intel-rapl:0/max_energy_range_uj",
                "262143328850\n",
            ),
            ("/sys/power/suspend_stats/success", "4\n"),
            ("/proc/sys/kernel/osrelease", "6.12.121+deb13-amd64\n"),
            ("/sys/class/power_supply/AC/type", "Mains\n"),
            ("/sys/class/power_supply/AC/online", "1\n"),
            ("/sys/class/power_supply/BAT0/type", "Battery\n"),
            (
                INTERRUPTS,
                "  CPU0 CPU1\n   1:  0  6  IR-IO-APIC 1-edge i8042\n LOC: 100 100 Local timer\n",
            ),
        ] {
            machine.write(path, contents).expect("written");
        }
        machine
    }

    /// A trace of `frames` new frames latched inside the span's marks,
    /// each on its own blank, and one more before the span opened and one
    /// after it closed, which are no run's.
    fn trace(frames: u32) -> String {
        lossy(frames, 0)
    }

    /// [`trace`], saying it lost `lost` events.
    fn lossy(frames: u32, lost: u64) -> String {
        marked(frames, lost, (true, true))
    }

    /// [`lossy`], its span's opening and closing marked as `(open, close)`
    /// say.
    fn marked(frames: u32, lost: u64, (open, close): (bool, bool)) -> String {
        let mut scene = Recorded::new();
        scene.mark(Recorded::blank_us(0) - 500, "frametrace start");
        for index in 0..frames + 6 {
            scene.blank(index, 50);
        }
        // Before the span: the opening's last frame.
        scene.frame(Recorded::blank_us(1) - 4_000);
        scene.flip(1, 60);
        if open {
            scene.mark(Recorded::blank_us(1) + 1_000, "frametrace span open");
        }
        for frame in 1..=frames {
            scene.frame(Recorded::blank_us(frame + 1) - 4_000);
            scene.flip(frame + 1, 60);
        }
        if close {
            scene.mark(
                Recorded::blank_us(frames + 1) + 1_000,
                "frametrace span close",
            );
        }
        // After it: the closing's first frame.
        scene.frame(Recorded::blank_us(frames + 3) - 4_000);
        scene.flip(frames + 3, 60);
        scene.mark(Recorded::blank_us(frames + 6), "frametrace stop");
        if lost > 0 {
            scene.account(1, 1 + lost);
        }
        scene.text()
    }

    /// How the scripted keyboard is attached.
    #[derive(Debug, Clone, Copy)]
    enum Attaching {
        /// Taken by the compositor.
        Taken,
        /// Never taken: the machine lacks what the claim needs.
        Absent,
        /// Refused by the kernel.
        Refused,
    }

    /// The energy the recorder's end costs, in microjoules: a copy of its
    /// buffers, which the span measured never holds.
    const RECORDER_END: i64 = 10_000_000;

    /// A drive that keeps what it was asked, moves the shared clock by its
    /// waits, draws 1.5 W of the package in each wait while it records,
    /// and at the recording's end draws [`RECORDER_END`] and moves the
    /// machine on by the files of `at_end`.
    struct Scripted {
        machine: Machine,
        clock: Rc<Cell<i64>>,
        done: Vec<String>,
        attaching: Attaching,
        undetachable: bool,
        listed: bool,
        recorded: Option<String>,
        recording: bool,
        buffer: Option<u32>,
        energy: i64,
        at_end: Vec<(&'static str, &'static str)>,
    }

    impl Scripted {
        fn new(machine: &Machine, clock: &Rc<Cell<i64>>) -> Self {
            Self {
                machine: machine.clone(),
                clock: Rc::clone(clock),
                done: Vec::new(),
                attaching: Attaching::Taken,
                undetachable: false,
                listed: true,
                recorded: Some(trace(3)),
                recording: false,
                buffer: None,
                energy: 0,
                at_end: Vec::new(),
            }
        }

        /// The package's counter moved on by `microjoules`.
        fn drawn(&mut self, microjoules: i64) {
            self.energy += microjoules;
            self.machine
                .write(ENERGY, &self.energy.to_string())
                .expect("written");
        }

        fn has(&self, done: &str) -> bool {
            self.done.iter().any(|said| said == done)
        }

        /// Whether Ctrl+S was pressed: the save.
        fn saved(&self) -> bool {
            let (control, save) = (
                format!("key {KEY_LEFT_CTRL} true"),
                format!("key {KEY_S} true"),
            );
            self.done
                .windows(2)
                .any(|pair| pair[0] == control && pair[1] == save)
        }
    }

    impl Drive for Scripted {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.done.push("detach".to_owned());
            if self.undetachable {
                return Err(injection::Error::Injector(
                    atomos_session_driver::input::Error::Sent(atomos_syscall_process::Errno::NODEV),
                ));
            }
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            let nanoseconds = i64::try_from(duration.as_nanos()).expect("short");
            self.clock.set(self.clock.get() + nanoseconds);
            if self.recording {
                // 1.5 W: 1,500 microjoules a millisecond.
                self.drawn(nanoseconds / 1_000_000 * 1_500);
            }
        }
    }

    impl Typing for Scripted {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            match self.attaching {
                Attaching::Taken => {}
                Attaching::Absent => {
                    return Err(injection::Error::Unread {
                        node: "/dev/input/event9".to_owned(),
                        bound: injection::ATTACHING,
                    });
                }
                Attaching::Refused => {
                    return Err(injection::Error::Injector(
                        atomos_session_driver::input::Error::Sent(
                            atomos_syscall_process::Errno::IO,
                        ),
                    ));
                }
            }
            self.done.push("keyboard".to_owned());
            Ok("/dev/input/event9".to_owned())
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
            self.done.push(format!("key {code} {pressed}"));
            Ok(())
        }
    }

    impl Placing for Scripted {
        fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, injection::Error> {
            self.done.push(format!("placing {width}x{height}"));
            Ok("/dev/input/event10".to_owned())
        }

        fn place(&mut self, x: i32, y: i32) -> Result<(), injection::Error> {
            self.done.push(format!("place {x} {y}"));
            Ok(())
        }

        fn hold(&mut self, _pressed: bool) -> Result<(), injection::Error> {
            unreachable!("no workload holds the button")
        }
    }

    impl Touching for Scripted {
        fn attach_touchpad(&mut self) -> Result<String, injection::Error> {
            self.done.push("touchpad".to_owned());
            Ok("/dev/input/event11".to_owned())
        }

        fn touch(&mut self, _events: &[Event]) -> Result<(), injection::Error> {
            self.done.push("touch".to_owned());
            Ok(())
        }
    }

    impl Recording for Scripted {
        fn record(&mut self, _blanks: Blanks) -> Result<(), injection::Error> {
            unreachable!("a workload's recording is sized to its run")
        }

        fn record_for(&mut self, blanks: Blanks, kib: u32) -> Result<(), injection::Error> {
            assert_eq!(blanks, Blanks::Found, "a person's frames, as delivered");
            self.recording = true;
            self.buffer = Some(kib);
            self.done.push("record".to_owned());
            Ok(())
        }

        fn mark(&mut self, marker: &Marker) -> Result<(), injection::Error> {
            assert!(self.recording, "marked while it records");
            self.done.push(format!("mark {}", marker.line()));
            Ok(())
        }

        fn recorded(&mut self) -> Result<String, injection::Error> {
            self.recording = false;
            self.drawn(RECORDER_END);
            for (path, contents) in &self.at_end {
                self.machine.write(path, contents).expect("written");
            }
            self.done.push("recorded".to_owned());
            self.recorded.clone().ok_or(injection::Error::Detached)
        }
    }

    impl Watching for Scripted {
        fn watch(&mut self, folder: &Path) -> Result<(), injection::Error> {
            self.done.push(format!("watch {}", folder.display()));
            Ok(())
        }

        fn listed(&mut self, _within: Duration) -> Result<bool, injection::Error> {
            Ok(self.listed)
        }
    }

    /// The wall clock of the tests, the drive's waits moving it.
    struct Clock(Rc<Cell<i64>>);

    impl Pace for Clock {
        fn now(&mut self) -> i64 {
            self.0.get()
        }

        fn pause(&mut self, duration: Duration) {
            self.0
                .set(self.0.get() + i64::try_from(duration.as_nanos()).expect("short"));
        }
    }

    /// `workload` measured for `seconds` on `machine` through `drive`,
    /// the session standing as `fronts` say in turn (then open), the
    /// profile as `profiles` say in turn (then balanced).
    fn asked(
        workload: Workload,
        seconds: u32,
        (machine, drive): (&Machine, &mut Scripted),
        fronts: &[Front],
        profiles: &[Result<String, String>],
    ) -> Conclusion {
        let clock = Rc::clone(&drive.clock);
        let mut fronts = fronts.iter().cloned();
        let mut profiles = profiles.iter().cloned();
        let screen = panel();
        let scratch = PathBuf::from(format!("/home/ada/{}", workload.scratch()));
        measured(
            &Scene {
                workload,
                screen: &screen,
                scratch: &scratch,
                seconds,
            },
            machine,
            drive,
            &mut Clock(clock),
            &mut || fronts.next().unwrap_or(Front::Open),
            &mut || {
                profiles
                    .next()
                    .unwrap_or_else(|| Ok("balanced (chosen balanced)".to_owned()))
            },
        )
    }

    fn value(record: &Conclusion, name: &str) -> Option<(i64, Unit)> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| (measure.value, measure.unit))
    }

    fn says(record: &Conclusion, line: &str) -> bool {
        record.evidence.iter().any(|said| said == line)
    }

    /// Verifies: M22.750's typing measured whole. Technique: the run as the
    /// module says it, through a drive that keeps what it was asked.
    /// Oracle: specification -- the scene opened by the overview's search,
    /// the readings at both ends, the frames counted, the file saved and
    /// closed.
    #[test]
    fn typing_opens_its_file_by_the_search_types_and_is_recorded_with_its_readings() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let clock = Rc::new(Cell::new(1_000_000_000));
        let mut drive = Scripted::new(&machine, &clock);
        // A status the recorder's stop leaves: said only where the
        // statuses, which keep the GPU awake, are read after it.
        drive.at_end = vec![("/sys/kernel/debug/dri/1/i915_fbc_status", "FBC enabled\n")];
        let record = asked(Workload::Typing, 20, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "typing");
        let keys = typing::strokes(20)
            .iter()
            .filter(|stroke| matches!(stroke, typing::Stroke::Key(_)))
            .count();
        let keys = i64::try_from(keys).expect("few");
        assert_eq!(value(&record, "keys-typed"), Some((keys, Unit::Count)));
        // The span holds the typing alone: not the recorder's end.
        assert_eq!(
            value(&record, "package-power"),
            Some((1_500, Unit::Milliwatts))
        );
        assert!(!drive.recording, "the recording stopped");
        assert_eq!(drive.buffer, Some(injection::BUFFER_KIB));
        // The frames between the span's marks alone, a minute of the time
        // between them.
        assert_eq!(value(&record, "frames-presented"), Some((3, Unit::Count)));
        assert_eq!(
            value(&record, "frames-per-minute"),
            Some((
                3 * 60_000_000 / (Recorded::blank_us(4) - Recorded::blank_us(1)),
                Unit::Count
            ))
        );
        assert_eq!(value(&record, "backlight"), Some((500, Unit::PerMille)));
        for line in [
            "the power profile in force: balanced (chosen balanced)",
            "no person's input came during the run: irq 1 i8042 6",
            "the run's conditions: kernel 6.12.121+deb13-amd64, AC online 1",
            &format!("typing played for 20 s: {keys} keys-typed"),
            "the backlight intel_backlight was set to 500, 500 per mille of its range",
            "/sys/kernel/debug/dri/1/i915_fbc_status: FBC enabled",
        ] {
            assert!(says(&record, line), "{line}: {record:?}");
        }
        // Opened as a person opens it, its program heard reading it.
        let opened: Vec<&str> = drive.done.iter().map(String::as_str).take(5).collect();
        assert_eq!(
            opened,
            [
                "keyboard",
                &format!("key {KEY_LEFT_META} true"),
                &format!("key {KEY_LEFT_META} false"),
                &format!("key {} true", key_of('i').expect("a key")),
                &format!("key {} false", key_of('i').expect("a key")),
            ]
        );
        assert!(drive.has("watch /home/ada/inputprose.txt"));
        assert!(!drive.has("touchpad"));
        assert!(!drive.done.iter().any(|done| done.starts_with("placing")));
        // The recorder started before the readings and stopped after them;
        // the span marked inside it, around the typing.
        let at = |done: &str| drive.done.iter().position(|said| said == done);
        let (opened, closed) = (
            at("mark frametrace span open"),
            at("mark frametrace span close"),
        );
        assert!(at("record") < opened && opened < closed && closed < at("recorded"));
        let typed_between = drive.done[opened.expect("opened")..closed.expect("closed")]
            .iter()
            .filter(|said| said.starts_with("key "))
            .count();
        assert_eq!(i64::try_from(typed_between).expect("few"), keys * 2);
        // Saved, then closed, then the devices taken away.
        let tail: Vec<&str> = drive
            .done
            .iter()
            .rev()
            .take(9)
            .rev()
            .map(String::as_str)
            .collect();
        assert_eq!(
            tail,
            [
                &format!("key {KEY_LEFT_CTRL} true"),
                &format!("key {KEY_S} true"),
                &format!("key {KEY_S} false"),
                &format!("key {KEY_LEFT_CTRL} false"),
                &format!("key {KEY_LEFT_CTRL} true"),
                &format!("key {KEY_W} true"),
                &format!("key {KEY_W} false"),
                &format!("key {KEY_LEFT_CTRL} false"),
                "detach",
            ]
        );
    }

    /// Verifies: M22.750's scrolling. Technique: specification -- the
    /// touchpad attached, the pointer on the middle of the screen, the
    /// person's view left as it is, the scrolls played, the window closed
    /// unsaved.
    #[test]
    fn scrolling_puts_the_pointer_on_the_window_and_scrolls_the_person_s_view() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let clock = Rc::new(Cell::new(0));
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(Workload::Scrolling, 9, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(value(&record, "scrolls-played"), Some((3, Unit::Count)));
        assert!(drive.has("touchpad"));
        assert!(drive.has("placing 1920x1200"));
        assert!(drive.has("place 960 600"));
        assert!(drive.has("watch /home/ada/scrollfiles"));
        assert!(!drive.recording, "the recording stopped");
        let frames = scrolling::scroll(true)
            .steps
            .iter()
            .filter(|step| matches!(step, crate::claims::gestures::Step::Frame(_)))
            .count();
        assert_eq!(
            drive.done.iter().filter(|done| *done == "touch").count(),
            frames * 3
        );
        // Only the shortcuts that open and close: Super, the name, Return,
        // Ctrl+W.
        let control = format!("key {KEY_LEFT_CTRL} true");
        assert_eq!(
            drive.done.iter().filter(|done| **done == control).count(),
            1
        );
        assert!(!drive.saved(), "nothing to save");
    }

    /// Verifies: M22.750's recording sized to the run. Technique:
    /// boundary -- a run of minutes. Oracle: [`injection::buffer_for`].
    #[test]
    fn a_run_of_minutes_is_recorded_into_a_buffer_its_size() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let clock = Rc::new(Cell::new(0));
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(Workload::Scrolling, 150, (&machine, &mut drive), &[], &[]);
        assert_eq!(value(&record, "scrolls-played"), Some((50, Unit::Count)));
        assert_eq!(drive.buffer, Some(3 * injection::BUFFER_KIB), "{record:?}");
    }

    /// Verifies: M22.750's invalid runs. Technique: error guessing -- each
    /// thing that makes a run say nothing of the workload. Oracle:
    /// decision 0263's verdicts.
    #[test]
    fn a_run_a_person_touched_slept_in_dimmed_darkened_or_changed_the_profile_in_is_invalid() {
        for (at_end, profiles, said) in [
            (
                vec![(
                    INTERRUPTS,
                    "  CPU0 CPU1\n   1:  0  9  IR-IO-APIC 1-edge i8042\n LOC: 100 100 Local timer\n",
                )],
                Vec::new(),
                "a person's input came during the run: irq 1 i8042 +3",
            ),
            (
                vec![("/sys/power/suspend_stats/success", "5\n")],
                Vec::new(),
                "the machine slept during the run: 1 suspend(s)",
            ),
            (
                vec![("/sys/power/suspend_stats/success", "five\n")],
                Vec::new(),
                "/sys/power/suspend_stats/success could not be read: whether the machine slept is not known",
            ),
            (
                vec![(STATE, DARK)],
                Vec::new(),
                "the display was not lit at the run's end",
            ),
            (
                vec![(
                    "/sys/class/backlight/intel_backlight/actual_brightness",
                    "120\n",
                )],
                Vec::new(),
                "the desktop changed the backlight during the run: 120 at its end, not the 500 written",
            ),
            (
                vec![("/sys/class/power_supply/AC/online", "0\n")],
                Vec::new(),
                "the run's conditions changed: kernel 6.12.121+deb13-amd64, AC online 1, then kernel 6.12.121+deb13-amd64, AC online 0",
            ),
            (
                Vec::new(),
                vec![
                    Ok("balanced (chosen balanced)".to_owned()),
                    Ok("power-saver (chosen balanced)".to_owned()),
                ],
                "the power profile changed during the run: balanced (chosen balanced), then power-saver (chosen balanced)",
            ),
            (
                Vec::new(),
                vec![
                    Ok("balanced (chosen balanced)".to_owned()),
                    Err("atomos-power was not reached".to_owned()),
                ],
                "the power profile in force is not known, so the run's conditions are not: atomos-power was not reached",
            ),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = laid(directory.path());
            let clock = Rc::new(Cell::new(0));
            let mut drive = Scripted::new(&machine, &clock);
            drive.at_end = at_end;
            let record = asked(
                Workload::Scrolling,
                3,
                (&machine, &mut drive),
                &[],
                &profiles,
            );
            assert_eq!(record.verdict, Verdict::Invalid, "{said}: {record:?}");
            assert!(says(&record, said), "{said}: {record:?}");
        }
    }

    /// Verifies: M22.750's runs that say why they did not measure.
    /// Technique: error guessing. Oracle: decision 0263's verdicts.
    #[test]
    fn what_was_not_read_is_said_and_a_run_that_could_not_be_had_is_unmet_or_invalid() {
        // Nothing that counts a person's input, no suspend count, no
        // profile, no trace: said, the first two making the run invalid
        // where a person's input cannot be ruled out.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        std::fs::remove_file(machine.path(INTERRUPTS)).expect("removed");
        std::fs::remove_dir_all(machine.path("/sys/power")).expect("removed");
        for gone in ["/proc/sys", "/sys/class/power_supply"] {
            std::fs::remove_dir_all(machine.path(gone)).expect("removed");
        }
        let clock = Rc::new(Cell::new(0));
        let mut drive = Scripted::new(&machine, &clock);
        drive.recorded = None;
        let record = asked(
            Workload::Scrolling,
            3,
            (&machine, &mut drive),
            &[],
            &[Err("atomos-power was not reached".to_owned())],
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        for line in [
            "a person's input was not counted, so whether one came is not known: /proc/interrupts could not be read: No such file or directory (os error 2)",
            "/sys/power/suspend_stats/success could not be read: whether the machine slept is not known",
            "the power profile in force is not known, so the run's conditions are not: atomos-power was not reached",
            "no condition of the run could be read",
            "the frames presented were not counted: no device is attached",
        ] {
            assert!(says(&record, line), "{line}: {record:?}");
        }
        // A trace without the span's close counts no frames.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let mut drive = Scripted::new(&machine, &clock);
        drive.recorded = Some(marked(3, 0, (true, false)));
        let record = asked(Workload::Scrolling, 3, (&machine, &mut drive), &[], &[]);
        assert!(
            says(
                &record,
                "the frames presented were not counted: the trace holds no mark of the span's close"
            ),
            "{record:?}"
        );
        // A trace that lost events counts no frames.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let mut drive = Scripted::new(&machine, &clock);
        drive.recorded = Some(lossy(3, 5));
        let record = asked(Workload::Scrolling, 3, (&machine, &mut drive), &[], &[]);
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("the frames presented were not counted: ")),
            "{record:?}"
        );
    }

    /// Verifies: M22.750's runs that could not be had. Technique: error
    /// guessing -- devices, the opening, the display, the session, the
    /// time. Oracle: decision 0263's verdicts.
    #[test]
    fn a_run_that_could_not_be_had_is_unmet_or_invalid_and_closes_nothing_into_a_lock() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let clock = Rc::new(Cell::new(0));
        // Devices the compositor never took: unmet, nothing typed.
        let mut drive = Scripted::new(&machine, &clock);
        drive.attaching = Attaching::Absent;
        let record = asked(Workload::Typing, 3, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(drive.done, ["detach"]);
        // A device the kernel refused, and one not taken away: invalid.
        let mut drive = Scripted::new(&machine, &clock);
        drive.attaching = Attaching::Refused;
        drive.undetachable = true;
        let record = asked(Workload::Typing, 3, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[1].starts_with(
                "the virtual devices were not attached: the injector failed: an event was not sent"
            ) && record.evidence[1].contains("; and not taken away: the injector failed: "),
            "{record:?}"
        );
        // A run whose devices were not taken away whole: invalid.
        let mut drive = Scripted::new(&machine, &clock);
        drive.undetachable = true;
        let record = asked(Workload::Scrolling, 3, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.iter().any(|said| said
                .starts_with("what was opened was not closed whole: the injector failed: ")),
            "{record:?}"
        );
        // A run too short for a scroll: invalid, it says nothing.
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(Workload::Scrolling, 2, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            says(
                &record,
                "scrolling played nothing in 2 s: the run says nothing of it"
            ),
            "{record:?}"
        );
        // A session locked as the run ends: invalid, nothing closed into it.
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(
            Workload::Scrolling,
            3,
            (&machine, &mut drive),
            &[Front::Open, Front::Open, Front::Locked, Front::Locked],
            &[],
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("the person's session was locked or left during the run: the person's session is locked")),
            "{record:?}"
        );
        assert!(!drive.has(&format!("key {KEY_LEFT_CTRL} true")));
        // A locked session is typed nothing, and is unmet.
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(
            Workload::Typing,
            3,
            (&machine, &mut drive),
            &[Front::Locked],
            &[],
        );
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(!drive.done.iter().any(|done| done.starts_with("key ")));
    }

    /// Verifies: M22.750's opening, the display it begins on, and typing
    /// into a session in front only. Technique: error guessing -- a
    /// scratch no program read, with the session open and locked, a dark
    /// display, a session locked mid-typing. Oracle: decision 0263's
    /// verdicts.
    #[test]
    fn a_scratch_nobody_opened_or_a_dark_display_measures_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid(directory.path());
        let clock = Rc::new(Cell::new(0));
        // A scratch nobody read: invalid, nothing measured, nothing closed.
        let mut drive = Scripted::new(&machine, &clock);
        drive.listed = false;
        let record = asked(Workload::Typing, 3, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.measures, Vec::<atomos_test_record::Measure>::new());
        assert!(
            record.evidence[1].starts_with("no program listed /home/ada/inputprose.txt within 10 s: Super, the file's name and Return opened it in the text editor"),
            "{record:?}"
        );
        assert!(!drive.has("record"));
        // The overview the search was typed into closed, nothing else.
        assert!(drive.has(&format!("key {KEY_ESCAPE} true")));
        assert!(!drive.has(&format!("key {KEY_LEFT_CTRL} true")));
        let mut drive = Scripted::new(&machine, &clock);
        drive.listed = false;
        let record = asked(Workload::Scrolling, 3, (&machine, &mut drive), &[], &[]);
        assert!(
            record.evidence[1].ends_with("Super, the folder's name and Return opened it in Files through the overview's search"),
            "{record:?}"
        );
        // Locked as the opening failed: nothing pressed into the lock.
        let mut drive = Scripted::new(&machine, &clock);
        drive.listed = false;
        let record = asked(
            Workload::Scrolling,
            3,
            (&machine, &mut drive),
            &[Front::Open, Front::Locked],
            &[],
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(!drive.has(&format!("key {KEY_ESCAPE} true")));
        // A display dark as the run begins: no readings.
        machine.write(STATE, DARK).expect("written");
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(Workload::Typing, 3, (&machine, &mut drive), &[], &[]);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(!drive.has("record"));
        // A session locked mid-typing: the typing stops, the run invalid,
        // and nothing is closed into the lock screen.
        machine.write(STATE, LIT).expect("written");
        let mut drive = Scripted::new(&machine, &clock);
        let record = asked(
            Workload::Typing,
            120,
            (&machine, &mut drive),
            &[
                Front::Open,
                Front::Open,
                Front::Locked,
                Front::Locked,
                Front::Locked,
            ],
            &[],
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("typing stopped after ")),
            "{record:?}"
        );
        assert!(!drive.saved());
        assert!(
            !drive.has(&format!("key {KEY_LEFT_CTRL} true")),
            "nothing closed"
        );
    }

    /// atomos-power answering `GetState` on its socket under `root`, as
    /// `answer` says, once.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381), granted by file under D-20261231-1857-2"
    )]
    fn served(machine: &Machine, answer: &'static str) -> std::thread::JoinHandle<String> {
        let socket = machine.path(POWER);
        std::fs::create_dir_all(socket.parent().expect("a directory")).expect("laid out");
        let listener = UnixListener::bind(&socket).expect("bound");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepted");
            let mut asked = Vec::new();
            let mut byte = [0_u8; 1];
            while stream.read(&mut byte).expect("read") == 1 && byte[0] != 0 {
                asked.push(byte[0]);
            }
            stream.write_all(answer.as_bytes()).expect("written");
            stream.write_all(&[0]).expect("written");
            String::from_utf8(asked).expect("text")
        })
    }

    /// Verifies: M22.750's record of the profile in force. Technique:
    /// equivalence classes of atomos-power's answers. Oracle: its
    /// interface (`de.ts13.atomos.Power`'s `GetState`).
    #[test]
    fn the_profile_in_force_is_asked_of_atomos_power() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let unreached = atomos_error::said(&profile(&machine).expect_err("no service"));
        assert!(
            unreached.starts_with(
                "atomos-power was not reached at /run/atomos-power/de.ts13.atomos.Power: "
            ),
            "{unreached}"
        );
        let server = served(
            &machine,
            r#"{"parameters":{"state":{"defaults":false,"profile":"balanced","chosen":"power-saver"}}}"#,
        );
        assert_eq!(
            profile(&machine).ok().as_deref(),
            Some("balanced (chosen power-saver)")
        );
        assert_eq!(
            server.join().expect("served"),
            r#"{"method":"de.ts13.atomos.Power.GetState","parameters":{}}"#
        );
        // What atomos-power says degraded and its settings that did not
        // take are part of what is in force.
        std::fs::remove_file(machine.path(POWER)).expect("removed");
        let server = served(
            &machine,
            r#"{"parameters":{"state":{"profile":"power-saver","chosen":"balanced","degraded":["lap-detected"],"unmet":[{"place":"/sys/example/setting","wanted":"power","read":"balance_power"},{"place":"/sys/module/x"}]}}}"#,
        );
        assert_eq!(
            profile(&machine).ok().as_deref(),
            Some(
                "power-saver (chosen balanced), degraded: lap-detected, unmet: /sys/example/setting wanted power read balance_power, /sys/module/x wanted ? read ?"
            )
        );
        server.join().expect("served");
        for (answer, said) in [
            (
                r#"{"error":"org.varlink.service.MethodNotFound","parameters":{}}"#,
                "atomos-power answered de.ts13.atomos.Power.GetState with org.varlink.service.MethodNotFound",
            ),
            (
                r#"{"parameters":{"state":{}}}"#,
                "atomos-power's state says no profile and no choice: ",
            ),
            (
                "[",
                "atomos-power did not answer de.ts13.atomos.Power.GetState: ",
            ),
        ] {
            std::fs::remove_file(machine.path(POWER)).expect("removed");
            let server = served(&machine, answer);
            let refused = atomos_error::said(&profile(&machine).expect_err("refused"));
            assert!(refused.starts_with(said), "{refused}");
            server.join().expect("served");
        }
    }

    /// Verifies: M22.750's scene, the person's own and taken away whole.
    /// Technique: state transition. Oracle: specification.
    #[test]
    fn the_scratch_file_is_the_person_s_never_one_there_and_taken_away() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(directory.path().join("home/ada")).expect("laid out");
        let machine = Machine::under(directory.path());
        let ada = ours(directory.path(), "/home/ada");
        laid_out(&machine, &ada, Workload::Typing).expect("laid out");
        let file = machine.path("/home/ada/inputprose.txt");
        assert_eq!(std::fs::read(&file).expect("read"), b"");
        assert!(matches!(
            laid_out(&machine, &ada, Workload::Typing),
            Err(super::Fault::There(_))
        ));
        removed(&machine, &ada, Workload::Typing).expect("taken away");
        assert!(!file.exists());
        assert!(removed(&machine, &ada, Workload::Typing).is_err());
        laid_out(&machine, &ada, Workload::Scrolling).expect("laid out");
        assert_eq!(
            std::fs::read_dir(machine.path("/home/ada/scrollfiles"))
                .expect("listed")
                .count(),
            usize::try_from(super::SCROLLED_FILES).expect("few")
        );
        removed(&machine, &ada, Workload::Scrolling).expect("taken away");
        assert!(!machine.path("/home/ada/scrollfiles").exists());
        // A home not there: nothing made.
        let nobody = ours(directory.path(), "/home/nobody");
        assert!(laid_out(&machine, &nobody, Workload::Typing).is_err());
        // A group the test's own user is in none of: the file is made, not
        // given, and taken away.
        let foreign = crate::claims::resize::Person {
            gid: u32::MAX - 1,
            ..ada
        };
        let ungiven = laid_out(&machine, &foreign, Workload::Typing);
        assert!(
            matches!(
                &ungiven,
                Err(super::Fault::Folder {
                    what: "given to the person",
                    ..
                })
            ),
            "{ungiven:?}"
        );
        assert!(!file.exists());
    }

    /// Verifies: M22.750's typing, typed whole. Technique: equivalence
    /// classes of the saved scratch -- whole, short, not there, a link --
    /// and of the record -- recorded, already invalid. Oracle:
    /// [`typing::typed`].
    #[test]
    fn the_scratch_saved_is_held_to_the_keys_typed() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(directory.path().join("home/ada")).expect("laid out");
        let machine = Machine::under(directory.path());
        let ada = ours(directory.path(), "/home/ada");
        let typed = |keys: i64, verdict: Verdict| Conclusion {
            verdict,
            measures: vec![atomos_test_record::Measure::new(
                "keys-typed",
                keys,
                Unit::Count,
            )],
            ..super::begun(Workload::Typing)
        };
        machine
            .write("/home/ada/inputprose.txt", "a laptop.\n")
            .expect("written");
        let whole = saved_whole(&machine, &ada, typed(9, Verdict::Recorded));
        assert_eq!(whole.verdict, Verdict::Recorded, "{whole:?}");
        assert_eq!(
            whole.evidence,
            ["the scratch saved holds the 9 keys typed, a character each"]
        );
        let short = saved_whole(&machine, &ada, typed(12, Verdict::Recorded));
        assert_eq!(short.verdict, Verdict::Invalid);
        assert_eq!(
            short.evidence,
            [
                "the scratch saved holds 10 characters for the 12 keys typed: the editor took keys for something else"
            ]
        );
        // A run invalid already, or one that typed nothing, is left alone.
        let left = saved_whole(&machine, &ada, typed(12, Verdict::Invalid));
        assert_eq!(left.evidence, Vec::<String>::new());
        let nothing = saved_whole(&machine, &ada, super::begun(Workload::Typing));
        assert_eq!(nothing.evidence, Vec::<String>::new());
        // No file, or a link in its place: not read, invalid.
        std::fs::remove_file(machine.path("/home/ada/inputprose.txt")).expect("removed");
        std::os::unix::fs::symlink("/etc/hostname", machine.path("/home/ada/inputprose.txt"))
            .expect("linked");
        let linked = saved_whole(&machine, &ada, typed(9, Verdict::Recorded));
        assert_eq!(linked.verdict, Verdict::Invalid);
        assert!(
            linked.evidence[0].starts_with("the scratch saved was not read, so whether it was typed whole is not known: /home/ada/inputprose.txt could not be opened without a symbolic link"),
            "{linked:?}"
        );
    }

    /// The claim run as the program runs it, on a session whose journal
    /// names its panel and a machine without uinput: its scratch laid out
    /// and taken away, the claim unmet; one there already is left as it
    /// is.
    ///
    /// Verifies: M22.750's scene. Technique: error guessing. Oracle:
    /// decision 0263's verdicts.
    #[test]
    fn a_machine_without_uinput_lays_out_the_scratch_and_takes_it_away() {
        for workload in [Workload::Typing, Workload::Scrolling] {
            let (_directory, machine) =
                journalled(atomos_testkit::journal_files::MONITOR, "Virtual-1: ");
            let record = run(workload, &machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert_eq!(record.claim, workload.word());
            assert!(
                record
                    .evidence
                    .iter()
                    .any(|said| said.starts_with("the virtual devices were not attached: ")),
                "{record:?}"
            );
            let scratch = machine.path(&format!("/home/ada/{}", workload.scratch()));
            assert!(!scratch.exists());
            std::fs::create_dir_all(&scratch).expect("laid out");
            let record = run(workload, &machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert!(record.evidence[0].ends_with("take it away and run the claim again"));
            assert!(scratch.is_dir(), "left as it is");
        }
        // No journal of the session: invalid; no panel said: unmet.
        let (_directory, machine) = crate::claims::resize::tests::session(1_000, "/home/ada");
        assert_eq!(
            run(Workload::Typing, &machine, &Settings::default()).verdict,
            Verdict::Invalid
        );
        let (_directory, machine) = journalled(atomos_testkit::journal_files::ARCHIVED, "");
        assert_eq!(
            run(Workload::Scrolling, &machine, &Settings::default()).verdict,
            Verdict::Unmet
        );
        // A home the scratch cannot be made in: invalid.
        let (_directory, machine) =
            journalled(atomos_testkit::journal_files::MONITOR, "Virtual-1: ");
        std::fs::remove_dir_all(machine.path("/home/ada")).expect("removed");
        assert_eq!(
            run(Workload::Typing, &machine, &Settings::default()).verdict,
            Verdict::Invalid
        );
    }
}
