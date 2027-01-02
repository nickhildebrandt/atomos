// SPDX-License-Identifier: Apache-2.0

//! `files-resize` and `files-resize-reference`: Files' grid over a folder of
//! 10,000 files keeps the panel's full rate while its window is resized a
//! logical pixel at every refresh -- no frame dropped, and each step shown
//! by the next refresh (the first step's frame within a refresh at the
//! 95th percentile), by the fluidity harness's judge (decision 0225) --
//! on the laptop's own panel and GPU
//! (roadmap M22.398, the coordinator's ruling on filesgrid's review of
//! 2026-12-24); GNOME Files over the same folder with the same steps is
//! its reference, recorded beside it. The window test
//! `the_grid_resized_pixel_by_pixel_...` (`atomos-files`, M22.394) holds
//! the same resize in software, its frame times said and never bound.
//!
//! **What the claim lays out.** The folder [`FOLDER`] in the home folder of
//! the person whose session the compositor draws -- the compositor's own
//! user, its `HOME` -- with [`FILES`] empty files, `file 00000.txt` to
//! `file 09999.txt`, the person's own; a folder there already is no run's
//! to touch, and the claim is unmet, saying so, until it is taken away. It is taken away on
//! every way out, file by file by the names the claim gave them, the
//! folder last: what someone else put there stays, said.
//!
//! **How it is driven: as a person drives it, by keys and a pointer**
//! (decision 0263's injector). Nothing outside the app can open a folder
//! in it, select or focus its items or move its window: the person's bus
//! takes no root, Files serves no `org.freedesktop.FileManager1` (its
//! porting record: R14.2's amendment), the compositor has no keyboard
//! resize (porting record D-23) and tells no one on the image this claim
//! runs on where a window is (M22.82): its observation (M22.709) is served
//! only on an image whose test layer lays the fitting `road`, and the
//! laptop's image has none. The claim moves into the test agent on the lab
//! image (block labagent), which opens the folder through it; until then
//! it is driven so:
//!
//! 1. **The folder opened.** `files-resize`: Super opens the overview, the
//!    folder's name typed goes into its search, whose Files section finds
//!    it (Files' search provider, decision 0262), and Return opens it in a
//!    window of Files. The name is typed by keys that write its letters
//!    on QWERTY, QWERTZ and AZERTY alike: none of A, Q, W, Z, Y or M.
//!    `files-resize-reference`: the reference's operator opens it, in
//!    GNOME Files started as a client of the session from a throwaway root
//!    file system, within [`OPERATOR`]. Either way the claim waits for the
//!    folder to be listed -- opened and closed, heard by inotify -- and
//!    the listing shown.
//! 2. **The window put where its left edge is known.** Super+Left tiles it
//!    to the left half of the work area; Super held with the button
//!    pressed on the window's first column and the pointer taken to the
//!    middle of the screen shakes it loose, and it floats again under the
//!    pointer at the same share of its width -- none: its left edge is the
//!    pointer's column -- with its own size (the compositor's drag, as
//!    Mutter's `meta-window-drag.c`). Its left edge is the middle of the
//!    screen, [`edge`].
//! 3. **The scene.** Ctrl+2 shows the folder as a grid, whichever view
//!    the person last chose (Files' and GNOME Files' key for it); Home
//!    focuses and selects the first item; Right, 4,999
//!    times, the 5,000th; Shift+Right, four times, selects the four after
//!    it; Ctrl+Left, four times, takes the focus back to the 5,000th
//!    without changing the selection: GTK's grid's own keys, as GNOME
//!    Files has them, counted in items, so that they reach the same item
//!    at any width.
//! 4. **A run.** The recorder started; the placing pointer pressed
//!    [`BORDER`] pixels left of the window's edge, in its client's resize
//!    border, so that the client asks the compositor to resize it from its
//!    left edge (`xdg_toplevel.resize`), the right edge standing still;
//!    [`GRANT`] for the request to reach the compositor; the latest blank
//!    read from the trace so far, and the steps timed from it: each a
//!    quarter of a refresh after its blank ([`step_times`]), the pointer a logical pixel
//!    further left, from the edge to the screen's left edge, and back
//!    ([`sweep`]) -- the window as wide as it opened at, and that much
//!    wider, at the end as wide as it began, so that the size Files keeps
//!    for its next window is its own. Each step is marked in the trace
//!    (`frametrace input motion`) before it is sent; the first is the
//!    trigger. The recording holds two refreshes past the last step, for
//!    its frame, and [`TAIL`]; then it stops, and the button is let go.
//! 5. **The end.** Ctrl+W closes the window; every key and button held is
//!    let go on every way out ([`crate::injection`]); the folder is taken
//!    away.
//!
//! **One step a refresh.** A client lays out at most one size a frame,
//! the latest it was asked: two steps between its frames would be one
//! frame, and a blank without one. The steps are timed by the display's
//! own blanks -- the trace's clock is the monotonic clock DRM stamps them
//! by -- a quarter of a refresh after each: early in the refresh the
//! client's frame begins at, with three quarters of it left for the
//! compositor to pass the size on and the client to lay it out and
//! commit before the next blank. A run whose step came outside an eighth
//! of a refresh of that moment says nothing of the client, and is
//! invalid ([`Invalidity::InputOffPhase`]). The refresh is the panel's,
//! as the compositor said it in the journal at its start (`<connector>:
//! ..., <width>x<height> at <hertz> Hz, scale <scale>`), and so is the
//! logical space the placing pointer spans: the mode at the scale,
//! exactly, as the compositor divides it.
//!
//! **Judged** as the shell's animations are ([`crate::claims::animation`]):
//! each run by `atomos_frametrace::run` over its steps and two refreshes
//! more, the runs together by `atomos_frametrace::batch`, dropped frames
//! gated for Files and said for the reference, whose record is
//! `recorded`: no bound is held to GNOME Files.
//!
//! **What it does not read back.** The selection, the focus and the scroll
//! position are set by the grid's own keys and not read after the resize:
//! the image serves no accessibility bus (M22.39) and Files no other
//! reading of its view, so that nothing outside the app can say them. The
//! window test holds them at every width; the record says they were not
//! read.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::value::Value as BusValue;
use atomos_frametrace::batch::{self, Judgement, Policy};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run::{self, Invalidity, Run};
use atomos_frametrace::trace::{self, Kind, Trace};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use atomos_syscall::uinput::{
    KEY_2, KEY_D, KEY_E, KEY_ENTER, KEY_F, KEY_G, KEY_HOME, KEY_I, KEY_L, KEY_LEFT, KEY_LEFT_CTRL,
    KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_R, KEY_RIGHT, KEY_S, KEY_W,
};
use atomos_syscall_process::Errno;

use super::renderer;
use crate::capture::identifiers;
use crate::command::Settings;
use crate::injection::{self, Blanks, Hardware, Placing, Timing, Typing, Watching};
use crate::journal_reader::{BATCH, BATCHES};
use crate::machine::Machine;
use crate::overview::{STROKE, pressed, searched, tapped};
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// What the claims trace to.
pub const REQUIREMENTS: [&str; 9] = [
    "M22.398", "M22.394", "R22.53", "FL-3", "FL-20", "FL-21", "FL-22", "0225", "0263",
];

/// The folder laid out in the person's home folder, and the name typed
/// into the overview's search: letters every Latin layout keeps in place.
pub const FOLDER: &str = "filesgrid";

/// The keys that type [`FOLDER`].
pub const FOLDER_KEYS: [u16; 9] = [
    KEY_F, KEY_I, KEY_L, KEY_E, KEY_S, KEY_G, KEY_R, KEY_I, KEY_D,
];

/// The files in it.
pub const FILES: u32 = 10_000;

/// The item focused, counted from one: the 5,000th.
pub const FOCUSED: u32 = 5_000;

/// The items selected, from the focused one on.
pub const SELECTED: u32 = 5;

/// The runs where the run names none: the shell's animations' ten.
pub const RUNS: u32 = 10;

/// How far left of the window's left edge the button is pressed: inside
/// the resize border GTK gives a window outside its edges (12 pixels,
/// `RESIZE_HANDLE_SIZE`), well clear of the edge itself.
pub const BORDER: i32 = 4;

/// How long a window of Files is given to list the folder once Return
/// opened it.
pub const OPENING: Duration = Duration::from_secs(10);

/// How long the reference's operator is given to open the folder in GNOME
/// Files once the claim laid it out.
pub const OPERATOR: Duration = Duration::from_secs(300);

/// How long a listing is given to be shown once it was read: the app makes
/// its 10,000 items into its view on its own loop after the read.
pub const SHOWN: Duration = Duration::from_secs(1);

/// How long a window is given to settle once it was tiled, let go or
/// closed: the compositor's configure, the client's answer, a frame.
pub const SETTLE: Duration = Duration::from_millis(500);

/// How long the client's resize request is given to reach the compositor
/// after the press it answers: until it has, a step moves the pointer and
/// not the edge.
pub const GRANT: Duration = Duration::from_millis(300);

/// How long the recording goes on after the last step's frame: six
/// refreshes at 60 Hz, so that it holds a blank after the end.
pub const TAIL: Duration = Duration::from_millis(100);

/// The refreshes the recording goes on after the duration judged, for the
/// last steps' frames: a step is sent a quarter of a refresh after a
/// blank, its client lays it out at its next frame, the compositor shows
/// it at the blank after or, late, the one after that.
pub const FRAME_REFRESHES: u32 = 2;

/// The wait after a run: the button let go, the window at rest again.
pub const REST: Duration = Duration::from_secs(1);

/// The least monotonic time between now and the first step: the clock is
/// read, the trigger marked and the first step sent in it.
pub const LEAD_NS: i64 = 2_000_000;

/// The resize asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resize {
    /// Files, the image's, opened by the overview's search: held to no
    /// dropped frame.
    Files,
    /// GNOME Files, opened by its operator: recorded beside it.
    Reference,
}

impl Resize {
    /// The claim's word, which is also its trigger's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Files => "files-resize",
            Self::Reference => "files-resize-reference",
        }
    }

    /// How dropped frames are judged.
    const fn policy(self) -> Policy {
        match self {
            Self::Files => Policy::Gated,
            Self::Reference => Policy::Recorded,
        }
    }

    /// Who opens the folder, and how long it is given.
    const fn opened_within(self) -> Duration {
        match self {
            Self::Files => OPENING,
            Self::Reference => OPERATOR,
        }
    }

    /// What opens the folder, said.
    const fn opener(self) -> &'static str {
        match self {
            Self::Files => {
                "Super, the folder's name and Return opened it in Files through the overview's search"
            }
            Self::Reference => {
                "its operator opened it in GNOME Files, a client of the session from a throwaway root file system"
            }
        }
    }
}

/// The person whose session the compositor draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The compositor's process.
    pub pid: u32,
    /// Its user.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its home folder, absolute on the machine.
    pub home: PathBuf,
}

/// The panel the compositor shows the session on, as it said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    /// The connector's name.
    pub connector: String,
    /// The logical space's width, in logical pixels.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// The mode's refresh, in millihertz.
    pub refresh_millihertz: u32,
    /// The compositor's line, as said.
    pub line: String,
}

impl Screen {
    /// The refresh's period, in nanoseconds.
    #[must_use]
    pub fn period_ns(&self) -> i64 {
        run::period_ns(self.refresh_millihertz)
    }

    /// The window's left edge once shaken loose: the middle of the screen.
    #[must_use]
    pub fn edge(&self) -> i32 {
        edge(self.width)
    }

    /// The row the window is pressed on: a quarter down the screen, below
    /// the top bar and the window's own header and corner, and above its
    /// least height's end (R23.7's 294).
    #[must_use]
    pub fn row(&self) -> i32 {
        i32::try_from(self.height / 4).unwrap_or(i32::MAX)
    }
}

atomos_error::error! {
    /// Why the claim says nothing of the machine.
    #[derive(Debug)]
    pub enum Fault {
        /// The machine was not driven.
        #[error(transparent)]
        Driven(#[from] injection::Error),
        /// No program listed the folder in time.
        #[error("no program listed {} within {} s: {}", folder.display(), within.as_secs(), why)]
        Unopened {
            /// The folder.
            folder: PathBuf,
            /// How long it was given.
            within: Duration,
            /// Who was to open it.
            why: &'static str,
        },
        /// A file of the folder could not be made, given or taken away.
        #[error("{} could not be {what}", path.display())]
        Folder {
            /// The file.
            path: PathBuf,
            /// What.
            what: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The home is not the person's: the claim makes nothing in it.
        #[error("{} is not the person's home: user {owner} owns it; nothing was made in it", home.display())]
        Home {
            /// The home the compositor's environment named.
            home: PathBuf,
            /// Its owner.
            owner: u32,
        },
        /// The compositor said no monitor it shows.
        #[error(
            "the compositor said no monitor it shows in this boot's journal: no panel to time the steps by"
        )]
        Unshown,
        /// The compositor shows several monitors, by their connectors.
        #[error("the compositor showed {} monitors in this boot ({}), and the frame recorder judges one output", .0.len(), .0.join(", "))]
        Panels(Vec<String>),
        /// The folder was not laid out whole, and what was made of it stays.
        #[error("{made}; and what was made of it stays: {left}")]
        Left {
            /// Why it was not laid out.
            made: Box<Fault>,
            /// Why what was made stays.
            left: Box<Fault>,
        },
        /// The person's session is not in front and unlocked, or logind did
        /// not say: no key is typed.
        #[error("{0}")]
        Session(Front),
        /// The folder is there already: no run's to touch.
        #[error("{} is there already: an earlier run's, or the person's own; nothing of it was touched; take it away and run the claim again", .0.display())]
        There(PathBuf),
    }
}

impl Fault {
    /// [`Fault::Folder`] for `path`, which could not be `what`, as the
    /// kernel answered.
    pub(super) fn folder<'a>(path: &'a Path, what: &'static str) -> impl Fn(Errno) -> Self + 'a {
        move |source| Self::Folder {
            path: path.to_path_buf(),
            what,
            source: source.into(),
        }
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(resize: Resize, machine: &Machine, settings: &Settings) -> Record {
    let failed = |verdict, why: String| record(resize, verdict, Vec::new(), vec![why]);
    let Some(person) = person(machine) else {
        return failed(
            Verdict::Unmet,
            format!(
                "no process of a person's user runs {}: no session to resize a window in",
                session::COMPOSITOR
            ),
        );
    };
    let lines = match renderer::read(machine, &[person.pid], (BATCH, BATCHES)) {
        Ok(read) => read
            .lines
            .into_iter()
            .map(|said| said.text)
            .collect::<Vec<_>>(),
        Err(why) => return failed(Verdict::Invalid, atomos_error::said(&why)),
    };
    let screen = match screen(&lines) {
        Ok(screen) => screen,
        Err(fault) => return failed(Verdict::Unmet, atomos_error::said(&fault)),
    };
    let folder = person.home.join(FOLDER);
    match laid_out(machine, &person) {
        Ok(()) => {}
        // A folder of the name the claim did not make -- a killed run's,
        // or the person's own -- is the machine's to clear: no run
        // again finds it gone.
        Err(fault @ Fault::There(_)) => return failed(Verdict::Unmet, atomos_error::said(&fault)),
        Err(fault) => return failed(Verdict::Invalid, atomos_error::said(&fault)),
    }
    let mut drive = Hardware::new(machine, machine.uinput(), Wall);
    let record = measured(
        resize,
        &Scene {
            screen: &screen,
            folder: &folder,
            runs: settings.samples.unwrap_or(RUNS),
        },
        &mut drive,
        &mut standing_of(machine, person.pid),
    );
    taken_away(record, removed(machine, &person))
}

/// The claim's `record`, once the `removal` of its folder ended: as it is
/// where the folder went, invalid and saying so where it stays.
pub(super) fn taken_away(record: Record, removal: Result<(), Fault>) -> Record {
    match removal {
        Ok(()) => record,
        Err(fault) => Record {
            verdict: Verdict::Invalid,
            evidence: [
                record.evidence,
                vec![format!(
                    "the folder was not taken away: {}",
                    atomos_error::said(&fault)
                )],
            ]
            .concat(),
            ..record
        },
    }
}

/// The person of the session: the first process of a person's user that
/// runs the compositor, its group and its home folder -- the `HOME` it was
/// told, and where it was told none, as the compositor of decision 0297's
/// trusted base is not (`COMPOSITOR_UNSET`), the home the password file
/// gives its user.
#[must_use]
pub fn person(machine: &Machine) -> Option<Person> {
    session::compositors(machine).into_iter().find_map(|pid| {
        let status = machine.text(&format!("/proc/{pid}/status")).ok()?;
        let id = |field: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(field))
                .and_then(|ids| ids.split_whitespace().next())
                .and_then(|id| id.parse::<u32>().ok())
        };
        let (uid, gid) = (id("Uid:")?, id("Gid:")?);
        // The compositor of a person's session runs as a person's account
        // by systemd's rule (decision 0122), a greeter's as a system user.
        if !atomos_accounts::person::Rule::Systemd.counts(uid) {
            return None;
        }
        let environment = crate::session::environment(machine, pid)?;
        let home = crate::session::variable(&environment, "HOME")
            .map(str::to_owned)
            .or_else(|| home_of(machine, uid))
            .filter(|home| home.starts_with('/'))?;
        Some(Person {
            pid,
            uid,
            gid,
            home: PathBuf::from(home),
        })
    })
}

/// The home folder the machine's password file gives the user `uid`.
fn home_of(machine: &Machine, uid: u32) -> Option<String> {
    let passwords = machine.text("/etc/passwd").ok()?;
    atomos_accounts::passwd::entries(&passwords)
        .find(|entry| entry.uid == uid)
        .map(|entry| entry.home.to_owned())
}

/// The panel the compositor said it shows, from its `lines`: the last line
/// of each connector, and of one connector alone -- the frame recorder
/// judges one output (decision 0225).
///
/// # Errors
///
/// [`Fault::Unshown`] for no such line, [`Fault::Panels`] for several
/// connectors.
pub fn screen(lines: &[String]) -> Result<Screen, Fault> {
    let mut shown: Vec<Screen> = Vec::new();
    for screen in lines.iter().filter_map(|line| introduced(line)) {
        shown.retain(|known| known.connector != screen.connector);
        shown.push(screen);
    }
    match &shown[..] {
        [screen] => Ok(screen.clone()),
        [] => Err(Fault::Unshown),
        several => Err(Fault::Panels(
            several
                .iter()
                .map(|screen| screen.connector.clone())
                .collect(),
        )),
    }
}

/// The compositor's line that introduces a monitor it shows,
/// `<connector>: [built-in display, ]<make> <model>, <width>x<height> at
/// <hertz>.<millihertz> Hz, scale <scale>` (`kms::plan::introduction`),
/// read; none for any other line.
#[must_use]
pub fn introduced(line: &str) -> Option<Screen> {
    let (connector, rest) = line.split_once(": ")?;
    if connector.is_empty() || connector.contains(char::is_whitespace) {
        return None;
    }
    let (rest, scale) = rest.rsplit_once(", scale ")?;
    let (_, mode) = rest.rsplit_once(", ")?;
    let (size, refresh) = mode.split_once(" at ")?;
    let (width, height) = size.split_once('x')?;
    let (width, height) = (width.parse::<u32>().ok()?, height.parse::<u32>().ok()?);
    let (whole, fraction) = refresh.strip_suffix(" Hz")?.split_once('.')?;
    if fraction.len() != 3 {
        return None;
    }
    let refresh_millihertz = whole
        .parse::<u32>()
        .ok()?
        .checked_mul(1_000)?
        .checked_add(fraction.parse::<u32>().ok()?)?;
    let scale = in_120ths(scale)?;
    let logical = |pixels: u32| {
        u32::try_from((u64::from(pixels) * 120 + u64::from(scale) / 2) / u64::from(scale)).ok()
    };
    Some(Screen {
        connector: connector.to_owned(),
        width: logical(width)?,
        height: logical(height)?,
        refresh_millihertz,
        line: line.to_owned(),
    })
    .filter(|screen| screen.width > 0 && screen.height > 0 && screen.refresh_millihertz > 0)
}

/// A scale as the compositor says it -- `1`, `1.25`, `1.333`, three
/// decimals at the most -- in the 120ths it is kept in, rounded to the
/// nearest; none for nought or what is no scale.
#[must_use]
pub fn in_120ths(text: &str) -> Option<u32> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        || whole.is_empty()
    {
        return None;
    }
    let thousandths = whole
        .parse::<u32>()
        .ok()?
        .checked_mul(1_000)?
        .checked_add(format!("{fraction:0<3}").parse::<u32>().ok()?)?;
    let scale = thousandths.checked_mul(120)?.checked_add(500)? / 1_000;
    (scale > 0).then_some(scale)
}

/// The window's left edge, once shaken loose, on a logical space `width`
/// wide: its middle.
#[must_use]
pub fn edge(width: u32) -> i32 {
    i32::try_from(width / 2).unwrap_or(i32::MAX)
}

/// The pointer's columns, step by step, from `pressed`, where the button
/// went down: a pixel further left each, to the screen's first column,
/// and back to `pressed` -- the window that much wider, and as wide as it
/// began at the end.
#[must_use]
pub fn sweep(pressed: i32) -> Vec<i32> {
    (0..pressed.max(0))
        .rev()
        .chain(1..=pressed.max(0))
        .collect()
}

/// When each of `steps` steps is sent, on the monotonic clock: a quarter
/// of a refresh of `period_ns` after a blank, from the first blank after the
/// latest one `blank_ns` that leaves `now_ns` and [`LEAD_NS`] behind it,
/// a refresh apart.
#[must_use]
pub fn step_times(blank_ns: i64, period_ns: i64, now_ns: i64, steps: usize) -> Vec<i64> {
    let period = period_ns.max(1);
    let quarter = period / 4;
    let earliest = now_ns.saturating_add(LEAD_NS);
    let behind = earliest.saturating_sub(blank_ns.saturating_add(quarter));
    let refreshes = if behind <= 0 {
        0
    } else {
        behind.saturating_add(period - 1) / period
    };
    let first = blank_ns
        .saturating_add(refreshes.saturating_mul(period))
        .saturating_add(quarter);
    (0_i64..)
        .take(steps)
        .map(|index| first.saturating_add(index.saturating_mul(period)))
        .collect()
}

/// The fewest refreshes between two blanks a period is measured over: at
/// the microsecond the driver stamps a blank to, eight refreshes measure
/// it to about ten parts in a million.
pub const MEASURED_REFRESHES: u32 = 8;

/// The panel's period as its blanks in `trace` keep it, on the monotonic
/// clock: from the first blank to the latest of the latest one's CRTC, by
/// their sequence numbers, a blank the trace lost counted. None where they
/// are fewer than [`MEASURED_REFRESHES`] refreshes apart.
///
/// The steps are timed by it and not by the mode's refresh: a panel's
/// clock departs from the monotonic clock by up to hundreds of parts in a
/// million (its crystal, eDP's spread spectrum), which over a run of 1,500
/// steps would carry them off the phase they are judged at.
#[must_use]
pub fn blank_period(trace: &Trace) -> Option<i64> {
    let blanks: Vec<(u32, u32, i64)> = trace
        .events
        .iter()
        .filter_map(|event| match event.kind {
            Kind::Vblank {
                crtc,
                sequence,
                time_ns,
                ..
            } => Some((crtc, sequence, time_ns)),
            _ => None,
        })
        .collect();
    let &(crtc, last_sequence, last_ns) = blanks.last()?;
    let &(_, first_sequence, first_ns) = blanks.iter().find(|blank| blank.0 == crtc)?;
    let refreshes = last_sequence.wrapping_sub(first_sequence);
    (MEASURED_REFRESHES..u32::MAX / 2)
        .contains(&refreshes)
        .then(|| last_ns.saturating_sub(first_ns) / i64::from(refreshes))
}

/// The latest blank's own time in `trace`, of the monotonic clock.
#[must_use]
pub fn latest_blank(trace: &Trace) -> Option<i64> {
    trace
        .events
        .iter()
        .rev()
        .find_map(|event| match event.kind {
            Kind::Vblank { time_ns, .. } => Some(time_ns),
            _ => None,
        })
}

/// The first step of `trace` that came more than an eighth of a refresh
/// of `period_ns` from a quarter of a refresh after the blank before it:
/// its number, from one, and how long after the blank it came. The steps
/// are its `input motion` marks, the blanks its blanks' own times.
#[must_use]
pub fn off_phase(trace: &Trace, period_ns: i64) -> Option<(u32, i64)> {
    let eighth = period_ns / 8;
    let mut blank = None;
    let mut step = 0_u32;
    for event in &trace.events {
        match &event.kind {
            Kind::Vblank { time_ns, .. } => blank = Some(*time_ns),
            Kind::Marker(Marker::Input(Input::Motion)) => {
                step = step.saturating_add(1);
                let Some(blank) = blank else {
                    return Some((step, 0));
                };
                let phase = event.time_ns.saturating_sub(blank);
                if phase < eighth || phase > eighth.saturating_mul(3) {
                    return Some((step, phase));
                }
            }
            _ => {}
        }
    }
    None
}

/// What a run is driven over: the panel, the folder and how many runs.
#[derive(Debug, Clone, Copy)]
pub struct Scene<'a> {
    /// The panel.
    pub screen: &'a Screen,
    /// The folder, absolute on the machine.
    pub folder: &'a Path,
    /// The runs.
    pub runs: u32,
}

/// What the claim drives the machine through.
pub trait Driving: Typing + Placing + Timing + Watching {}

impl<T: Typing + Placing + Timing + Watching> Driving for T {}

/// The claim for `resize` measured through `drive` over `scene`, where
/// the person's session stands asked of `front` before any key and again
/// before the keys that follow a wait.
pub fn measured(
    resize: Resize,
    scene: &Scene<'_>,
    drive: &mut impl Driving,
    front: &mut impl FnMut() -> Front,
) -> Record {
    let failed = |verdict, why: String| record(resize, verdict, Vec::new(), vec![why]);
    let attached = drive.attach_keyboard().and_then(|keyboard| {
        drive
            .attach_placing(scene.screen.width, scene.screen.height)
            .map(|pointer| (keyboard, pointer))
    });
    let nodes = match attached {
        Ok(nodes) => nodes,
        Err(error) => {
            // The keyboard may have come before the pointer failed.
            let detached = drive.detach();
            let verdict = if error.absent() && detached.is_ok() {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            let left = detached.err().map_or_else(String::new, |left| {
                format!("; and not taken away: {}", atomos_error::said(&left))
            });
            return failed(
                verdict,
                format!(
                    "the virtual devices were not attached: {}{left}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let mut opened = false;
    let driven = driven(resize, scene, drive, front, &mut opened);
    // The folder's window closed, whatever came after it opened: Ctrl+W
    // closes the window in front, which is the folder's only once it was
    // heard listed, and goes only to a session in front and unlocked.
    let closed = if opened && front() == Front::Open {
        let closed = pressed(drive, &tapped(&[KEY_LEFT_CTRL], KEY_W));
        drive.pause(SETTLE);
        closed
    } else {
        Ok(())
    };
    let detached = drive.detach().map_err(Fault::from);
    match driven.and_then(|texts| closed.map_err(Fault::from).and(detached).map(|()| texts)) {
        Ok(texts) => judged(resize, scene, &nodes, &texts),
        Err(fault @ Fault::Session(Front::Locked | Front::Behind)) => {
            failed(Verdict::Unmet, atomos_error::said(&fault))
        }
        Err(fault) => failed(Verdict::Invalid, atomos_error::said(&fault)),
    }
}

/// Where the person's session stands, as logind says it: the claim types
/// only into a session in front of its seat and unlocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Front {
    /// In front of its seat and unlocked: the keys reach it.
    Open,
    /// Locked: its lock screen would take a folder's name and Return for
    /// a password.
    Locked,
    /// Not in front of its seat: the keys would reach another session.
    Behind,
    /// logind did not say: why.
    Unknown(String),
}

impl std::fmt::Display for Front {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => formatter.write_str("the person's session is in front and unlocked"),
            Self::Locked => formatter.write_str(
                "the person's session is locked: its lock screen would take the keys the claim types for a password; unlock it and run the claim again",
            ),
            Self::Behind => formatter.write_str(
                "the person's session is not in front of its seat: the keys the claim types would reach another",
            ),
            Self::Unknown(why) => write!(
                formatter,
                "logind did not say whether the person's session is in front and unlocked, and no key is typed into a session that may be locked: {why}"
            ),
        }
    }
}

/// logind's name on the system bus.
const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager's object.
const LOGIND_PATH: &str = "/org/freedesktop/login1";

/// logind's manager's interface.
const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Manager");

/// A session's interface of logind's.
const SESSION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// How long the bus and logind are given to answer, on a machine.
pub const ANSWER: Duration = Duration::from_secs(2);

/// Where the session of the process `pid` stands, asked of logind on
/// `machine`'s system bus, each answer waited for `patience`: its session
/// (`GetSessionByPID`), whether it is in front of its seat (`Active`) and
/// locked (`LockedHint`, which the compositor sets as its lock shows and
/// goes).
#[must_use]
pub fn standing(machine: &Machine, pid: u32, patience: Duration) -> Front {
    let address = format!("unix:path={}", machine.path(identifiers::BUS).display());
    let asked = Connection::open(&address, patience).and_then(|mut bus| {
        let get = Message::method_call(LOGIND_PATH, "GetSessionByPID")
            .and_then(|get| get.with_interface(MANAGER))
            .and_then(|get| get.with_destination(LOGIND))
            .and_then(|get| get.with_body(vec![pid.into()]))?;
        let session = session_of(&bus.call(&get, patience)?)?;
        let mut truth = |property: &'static str| {
            bus.property(LOGIND, &session, SESSION, property, patience)
                .and_then(|value| {
                    value
                        .boolean()
                        .ok_or(connection::Error::Unexpected { method: property })
                })
        };
        Ok((truth("Active")?, truth("LockedHint")?))
    });
    match asked {
        Ok((true, false)) => Front::Open,
        Ok((_, true)) => Front::Locked,
        Ok((false, false)) => Front::Behind,
        Err(error) => Front::Unknown(atomos_error::said(&error)),
    }
}

/// The session's path logind answered `GetSessionByPID` with in `reply`.
///
/// # Errors
///
/// [`connection::Error::Message`] for a body that does not read as its
/// signature says, [`connection::Error::Unexpected`] for one that holds no
/// path.
fn session_of(reply: &Message) -> Result<String, connection::Error> {
    reply
        .body()?
        .first()
        .and_then(BusValue::string_or_path)
        .map(str::to_owned)
        .ok_or(connection::Error::Unexpected {
            method: "GetSessionByPID",
        })
}

/// Where the session of the process `pid` stands on `machine`, asked of
/// logind each time it is called, each answer waited for [`ANSWER`].
pub(super) fn standing_of(machine: &Machine, pid: u32) -> impl FnMut() -> Front + '_ {
    move || standing(machine, pid, ANSWER)
}

/// Nothing where `front` says the person's session is in front and
/// unlocked; [`Fault::Session`] saying where it stands otherwise.
pub(super) fn in_front(front: &mut impl FnMut() -> Front) -> Result<(), Fault> {
    match front() {
        Front::Open => Ok(()),
        other => Err(Fault::Session(other)),
    }
}

/// The folder opened, the window placed, the scene set, and the runs
/// driven: each one's trace. `opened` says whether the folder was heard
/// listed, a window of it in front.
///
/// The listing is heard from the moment the folder is watched. Files'
/// search provider walks the home folder for each query the overview's
/// search asks while the name is typed, and lists the folder in its walk;
/// each walk ends within its budget (`BUDGET`, 400 ms), under the shell's
/// deadline of a second, so the folder is watched once [`SEARCHED`](crate::overview::SEARCHED) has
/// passed after the last key, just before Return: the listing heard after
/// it is the window's. The activation itself only looks at the folder, as
/// a file, and lists nothing.
fn driven(
    resize: Resize,
    scene: &Scene<'_>,
    drive: &mut impl Driving,
    front: &mut impl FnMut() -> Front,
    opened: &mut bool,
) -> Result<Vec<String>, Fault> {
    in_front(front)?;
    if resize == Resize::Files {
        searched(drive, &FOLDER_KEYS)?;
        drive.watch(scene.folder)?;
        pressed(drive, &tapped(&[], KEY_ENTER))?;
    } else {
        drive.watch(scene.folder)?;
    }
    if !drive.listed(resize.opened_within())? {
        return Err(Fault::Unopened {
            folder: scene.folder.to_path_buf(),
            within: resize.opened_within(),
            why: resize.opener(),
        });
    }
    *opened = true;
    drive.pause(SHOWN);
    // The reference's operator may have taken minutes, which the idle
    // lock may have taken too.
    in_front(front)?;
    placed(scene.screen, drive)?;
    selected(drive)?;
    let mut texts = Vec::new();
    for _ in 0..scene.runs {
        texts.push(ran(resize, scene.screen, drive)?);
        drive.pause(REST);
    }
    Ok(texts)
}

/// The window in front tiled to the left half and shaken loose with its
/// left edge at the middle of the screen.
fn placed(screen: &Screen, drive: &mut impl Driving) -> Result<(), injection::Error> {
    pressed(drive, &tapped(&[KEY_LEFT_META], KEY_LEFT))?;
    drive.pause(SETTLE);
    let middle = i32::try_from(screen.height / 2).unwrap_or(i32::MAX);
    drive.place(0, middle)?;
    drive.press(KEY_LEFT_META, true)?;
    drive.hold(true)?;
    drive.pause(STROKE);
    drive.place(screen.edge(), middle)?;
    drive.pause(STROKE);
    drive.hold(false)?;
    drive.press(KEY_LEFT_META, false)?;
    drive.pause(SETTLE);
    Ok(())
}

/// The scene's view, selection and focus by keys: the grid, the first
/// item, then the 5,000th, the four after it selected, the focus back on
/// it.
fn selected(drive: &mut impl Driving) -> Result<(), injection::Error> {
    let moves = FOCUSED.saturating_sub(1);
    let more = SELECTED.saturating_sub(1);
    // The grid, whichever view the person last chose: Ctrl+2, Files' and
    // GNOME Files' key for it (`win.view::icon-view`).
    pressed(drive, &tapped(&[KEY_LEFT_CTRL], KEY_2))?;
    drive.pause(SETTLE);
    pressed(drive, &tapped(&[], KEY_HOME))?;
    for _ in 0..moves {
        pressed(drive, &tapped(&[], KEY_RIGHT))?;
    }
    for _ in 0..more {
        pressed(drive, &tapped(&[KEY_LEFT_SHIFT], KEY_RIGHT))?;
    }
    for _ in 0..more {
        pressed(drive, &tapped(&[KEY_LEFT_CTRL], KEY_LEFT))?;
    }
    drive.pause(SETTLE);
    Ok(())
}

/// How long a run of `steps` steps is judged over, from its first step:
/// a refresh of `period_ns` a step. The first step comes a quarter of a
/// refresh after a blank, so the duration ends a quarter of a refresh
/// after the blank a step later: past the last step's frame where each
/// step is shown at the blank after it, and before it where each is shown
/// a refresh later --
/// a frame past the end is no frame of the resize, and no blank after it
/// counts as dropped. Every blank from the first frame's to the end is
/// one a step's frame is due at.
#[must_use]
pub fn duration_ns(steps: usize, period_ns: i64) -> i64 {
    i64::try_from(steps)
        .unwrap_or(i64::MAX)
        .saturating_mul(period_ns)
}

/// One run: its trace. The recording is stopped and the button let go,
/// whatever failed.
fn ran(
    resize: Resize,
    screen: &Screen,
    drive: &mut impl Driving,
) -> Result<String, injection::Error> {
    drive.record(Blanks::Every)?;
    let pressed_at = screen.edge().saturating_sub(BORDER);
    let row = screen.row();
    let swept = drive
        .place(pressed_at, row)
        .and_then(|()| drive.hold(true))
        .and_then(|()| {
            drive.pause(GRANT);
            stepped(resize, screen, &sweep(pressed_at), drive)
        });
    let trace = drive.recorded();
    let let_go = drive.hold(false);
    swept.and(let_go).and(trace)
}

/// The steps to `columns` on `screen`'s row, each timed by the blanks
/// recorded so far, the first marked as the trigger; then the duration's
/// end and [`TAIL`] waited for.
fn stepped(
    resize: Resize,
    screen: &Screen,
    columns: &[i32],
    drive: &mut impl Driving,
) -> Result<(), injection::Error> {
    let so_far = drive.so_far()?;
    let now = drive.monotonic_ns()?;
    // A trace that does not read, or holds no blank yet, times the steps
    // from now at the mode's refresh: the run's phases then judge it.
    let read = trace::read(&so_far).ok();
    let blank = read.as_ref().and_then(latest_blank).unwrap_or(now);
    let period = read
        .as_ref()
        .and_then(blank_period)
        .unwrap_or_else(|| screen.period_ns());
    let times = step_times(blank, period, now, columns.len());
    let row = screen.row();
    for (index, (&column, &at)) in columns.iter().zip(&times).enumerate() {
        drive.wait_until(at)?;
        if index == 0 {
            // The first frame is counted from the first step, as the
            // shell's animations' from their key.
            drive.mark(&Marker::Trigger(resize.word().to_owned()))?;
        }
        drive.mark(&Marker::Input(Input::Motion))?;
        drive.place(column, row)?;
    }
    let first = times.first().copied().unwrap_or(now);
    drive.wait_until(
        first
            .saturating_add(duration_ns(columns.len(), period))
            .saturating_add(i64::from(FRAME_REFRESHES).saturating_mul(period))
            .saturating_add(i64::try_from(TAIL.as_nanos()).unwrap_or(i64::MAX)),
    )
}

/// A record of the claim for `resize` with `verdict`, `measures` and
/// `evidence`.
fn record(
    resize: Resize,
    verdict: Verdict,
    measures: Vec<Measure>,
    evidence: Vec<String>,
) -> Record {
    Record {
        claim: resize.word().to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The runs' traces, `texts`, judged one by one and together.
fn judged(resize: Resize, scene: &Scene<'_>, nodes: &(String, String), texts: &[String]) -> Record {
    let period = scene.screen.period_ns();
    let steps = sweep(scene.screen.edge().saturating_sub(BORDER)).len();
    let nominal = run::Settings {
        refresh_millihertz: Some(scene.screen.refresh_millihertz),
        ..run::Settings::lasting(duration_ns(steps, period))
    };
    let mut runs = Vec::new();
    for (index, text) in (1..).zip(texts) {
        match trace::read(text) {
            Ok(read) => {
                // Each run judged by its own blanks' period, as its steps
                // were timed.
                let kept = blank_period(&read).unwrap_or(period);
                let settings = run::Settings {
                    duration_ns: duration_ns(steps, kept),
                    ..nominal
                };
                runs.push(timed(run::judged(&read, &settings), &read, kept));
            }
            Err(error) => {
                return record(
                    resize,
                    Verdict::Invalid,
                    Vec::new(),
                    vec![format!(
                        "run {index}'s trace does not read: {}",
                        atomos_error::said(&error)
                    )],
                );
            }
        }
    }
    let judgement = batch::judged(&runs, resize.policy(), None);
    let mut evidence = vec![
        format!(
            "the virtual keyboard was read by the compositor as {}, the placing pointer as {}",
            nodes.0, nodes.1
        ),
        format!(
            "the panel: {}, {} by {} logical pixels; the folder {} of {FILES} files: {}",
            scene.screen.line,
            scene.screen.width,
            scene.screen.height,
            scene.folder.display(),
            resize.opener()
        ),
        format!(
            "each run: the window's left edge from column {} to the screen's first and back, a logical pixel at each refresh, {steps} steps, a quarter of a refresh after each blank",
            scene.screen.edge()
        ),
        format!(
            "the {FOCUSED}th item focused and it and the {} after it selected by the grid's keys; the selection, the focus and the scroll position were not read back: the image serves no accessibility bus (M22.39)",
            SELECTED.saturating_sub(1)
        ),
    ];
    evidence.extend((1..).zip(&runs).map(|(index, run)| said(index, run)));
    evidence.extend(judgement.findings.iter().map(ToString::to_string));
    let next = shown_by_the_next_refresh(&judgement);
    if !next {
        evidence.push(format!(
            "the first step's frame was not shown by the next refresh: p95 {} us after the step, the bound a refresh, {} us",
            judgement.first_frame_p95_ns.unwrap_or(0) / 1_000,
            period / 1_000
        ));
    }
    let verdict = match resize {
        _ if judgement.is_infrastructure_failure() => Verdict::Invalid,
        Resize::Files if judgement.passed() && next => Verdict::Held,
        Resize::Reference if judgement.failed == 0 => Verdict::Recorded,
        _ => Verdict::Failed,
    };
    record(
        resize,
        verdict,
        measures(steps, period, &judgement),
        evidence,
    )
}

/// Whether the batch's first steps were shown by the refresh after them:
/// the first frame's p95 within a refresh, tighter than the two the
/// shell's animations are given (FL-22), as M22.398 asks. A step that is
/// shown later than the first was shows itself as a blank without a new
/// frame, a dropped frame; with none dropped, every step was shown as
/// soon as the first. Where no first frame was seen, the batch's own
/// findings say why.
pub(super) fn shown_by_the_next_refresh(judgement: &Judgement) -> bool {
    match (judgement.first_frame_p95_ns, judgement.refresh_ns) {
        (Some(first), Some(refresh)) => first <= refresh,
        _ => true,
    }
}

/// `run`, made invalid where a step of `trace` left its phase.
pub(super) fn timed(run: Run, trace: &Trace, period_ns: i64) -> Run {
    match (off_phase(trace, period_ns), run.verdict) {
        (Some((step, phase_ns)), run::Verdict::Valid(_)) => Run {
            verdict: run::Verdict::Invalid(vec![Invalidity::InputOffPhase { step, phase_ns }]),
            ..run
        },
        (_, verdict) => Run { verdict, ..run },
    }
}

/// Run `index`, said.
fn said(index: u32, run: &Run) -> String {
    match &run.verdict {
        run::Verdict::Valid(animation) => format!(
            "run {index}: {} new frames over {} blanks, {} dropped, the first {} us after the first step",
            animation.frames,
            animation.blanks,
            animation.dropped,
            animation.first_frame_ns / 1_000,
        ),
        run::Verdict::Invalid(invalidities) => format!(
            "run {index} does not count: {}",
            invalidities
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ),
        run::Verdict::Failed(unmet) => format!(
            "run {index}'s scene failed: {}",
            unmet
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
}

/// The batch's numbers.
pub(super) fn measures(steps: usize, period_ns: i64, judgement: &Judgement) -> Vec<Measure> {
    let count = |value: usize| i64::try_from(value).unwrap_or(i64::MAX);
    let total = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    let mut measures = vec![
        Measure::new("dropped", total(judgement.dropped), Unit::Count),
        Measure::new("runs", count(judgement.runs), Unit::Count),
        Measure::new("valid-runs", count(judgement.valid), Unit::Count),
        Measure::new("invalid-runs", count(judgement.invalid), Unit::Count),
        Measure::new("failed-runs", count(judgement.failed), Unit::Count),
        Measure::new("steps", count(steps), Unit::Count),
        Measure::new("frames", total(judgement.frames), Unit::Count),
        Measure::new(
            "runs-with-drop",
            count(judgement.runs_with_drop),
            Unit::Count,
        ),
        Measure::new("marginal", total(judgement.marginal), Unit::Count),
        Measure::new("step-period", period_ns, Unit::Nanoseconds),
    ];
    measures.extend(
        [
            ("first-frame-p95", judgement.first_frame_p95_ns),
            ("first-frame-budget", judgement.refresh_ns),
            ("slack-median", judgement.slack_median_ns),
            ("refresh", judgement.refresh_ns),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            value.map(|value| Measure::new(name, value, Unit::Nanoseconds))
        }),
    );
    measures
}

/// The folder laid out in `person`'s home: made, its files made, each the
/// person's; where a step fails, what it made is taken away again.
///
/// The claim runs as root in a folder the person writes, so it works by
/// names in folders it holds open and never by a path: the home reached
/// beneath the machine's root without a symbolic link followed and owned
/// by the person ([`home`]), the folder made in it and opened without
/// following a link, each file made new in that (`O_EXCL`, `O_NOFOLLOW`)
/// and given to the person by its own descriptor. No link the person lays
/// leads a file it makes or gives anywhere else.
///
/// # Errors
///
/// [`Fault::There`] where the folder is there already, [`Fault::Home`]
/// where the home is not the person's, [`Fault::Folder`] for the home not
/// reached or the first file not made or given.
pub fn laid_out(machine: &Machine, person: &Person) -> Result<(), Fault> {
    folder_laid_out(machine, person, FOLDER, FILES)
}

/// The folder `folder_name` laid out in `person`'s home with `files` empty files,
/// [`name`]d `file 00000.txt` on, each the person's: what [`laid_out`]
/// does for this claim's folder, for any claim's.
///
/// # Errors
///
/// As [`laid_out`].
pub fn folder_laid_out(
    machine: &Machine,
    person: &Person,
    folder_name: &str,
    files: u32,
) -> Result<(), Fault> {
    let folder = person.home.join(folder_name);
    let home = home(machine, person)?;
    match fs::mkdirat(&home, folder_name, Mode::from_bits_truncate(0o755)) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(Fault::There(folder)),
        Err(source) => return Err(Fault::folder(&folder, "made")(source)),
    }
    let Err(fault) = filled(&home, person, (folder_name, &folder), files) else {
        return Ok(());
    };
    Err(unfilled(
        fault,
        folder_removed(machine, person, folder_name, files),
    ))
}

/// What a folder whose filling failed with `fault` says, once `removal`
/// of what was made of it ended: the fault, and what stays where the
/// removal failed too.
pub(super) fn unfilled(fault: Fault, removal: Result<(), Fault>) -> Fault {
    match removal {
        Ok(()) => fault,
        Err(left) => Fault::Left {
            made: Box::new(fault),
            left: Box::new(left),
        },
    }
}

/// The folder just made in `home` opened and given to `person`, and its
/// files made in it, each given too.
fn filled(
    home: &OwnedFd,
    person: &Person,
    (folder_name, folder): (&str, &Path),
    files: u32,
) -> Result<(), Fault> {
    let inside = fs::openat(home, folder_name, opened_folder(), Mode::empty())
        .map_err(Fault::folder(folder, "opened without a symbolic link"))?;
    given(&inside, person, folder)?;
    (0..files).try_for_each(|index| {
        let name = name(index);
        let path = folder.join(&name);
        let file = fs::openat(
            &inside,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(0o644),
        )
        .map_err(Fault::folder(&path, "made"))?;
        given(&file, person, &path)
    })
}

/// `file`, at `path`, given to `person`: its owner and group theirs.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the folder and the files just made in the home given to its person"
)]
pub(super) fn given(file: &OwnedFd, person: &Person, path: &Path) -> Result<(), Fault> {
    std::os::unix::fs::fchown(file, Some(person.uid), Some(person.gid)).map_err(|source| {
        Fault::Folder {
            path: path.to_path_buf(),
            what: "given to the person",
            source,
        }
    })
}

/// The flags a folder is opened by: for reading names in, and never
/// through a symbolic link.
pub(super) fn opened_folder() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW
}

/// `person`'s home, opened beneath `machine`'s root with no symbolic link
/// followed on the way (`RESOLVE_NO_SYMLINKS`), and the person's own: the
/// home is the compositor's environment's word, and the claim makes and
/// takes away only in a folder the person owns.
///
/// # Errors
///
/// [`Fault::Folder`] where it is not reached so, [`Fault::Home`] where
/// another user owns it.
pub fn home(machine: &Machine, person: &Person) -> Result<OwnedFd, Fault> {
    let reached = Fault::folder(&person.home, "reached without a symbolic link");
    let root =
        fs::open(machine.path("/").as_path(), opened_folder(), Mode::empty()).map_err(&reached)?;
    let beneath = person
        .home
        .strip_prefix("/")
        .unwrap_or(person.home.as_path());
    let home = fs::openat2(
        &root,
        beneath,
        opened_folder(),
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(&reached)?;
    let owner = fs::fstat(&home).map_err(&reached)?.st_uid;
    if owner == person.uid {
        Ok(home)
    } else {
        Err(Fault::Home {
            home: person.home.clone(),
            owner,
        })
    }
}

/// The name of the folder's file `index`, from nought.
#[must_use]
pub fn name(index: u32) -> String {
    format!("file {index:05}.txt")
}

/// The folder taken away from `person`'s home: each file the claim made by
/// its name in the folder held open, then the folder by its name in the
/// home ([`home`]); no name is followed through a link. A file already
/// gone is passed over.
///
/// # Errors
///
/// [`Fault::Home`] and [`Fault::Folder`] as [`home`] says them,
/// [`Fault::Folder`] for the folder not opened, the first file not taken
/// away, or the folder, which is left where something else is in it.
pub fn removed(machine: &Machine, person: &Person) -> Result<(), Fault> {
    folder_removed(machine, person, FOLDER, FILES)
}

/// The folder `folder_name` [`folder_laid_out`] made with `files` files taken
/// away from `person`'s home, as [`removed`] takes this claim's.
///
/// # Errors
///
/// As [`removed`].
pub fn folder_removed(
    machine: &Machine,
    person: &Person,
    folder_name: &str,
    files: u32,
) -> Result<(), Fault> {
    let folder = person.home.join(folder_name);
    let home = home(machine, person)?;
    let inside = fs::openat(&home, folder_name, opened_folder(), Mode::empty())
        .map_err(Fault::folder(&folder, "opened without a symbolic link"))?;
    for index in 0..files {
        let name = name(index);
        match fs::unlinkat(&inside, &name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(source) => {
                return Err(Fault::folder(&folder.join(&name), "taken away")(source));
            }
        }
    }
    drop(inside);
    fs::unlinkat(&home, folder_name, AtFlags::REMOVEDIR)
        .map_err(Fault::folder(&folder, "taken away"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_dbus::connection::{self, Connection};
    use atomos_dbus::message::{Kind as MessageKind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::value::Value as BusValue;
    use atomos_frametrace::marker::{Input, Marker};
    use atomos_frametrace::scene::{PERIOD_US, Scene as Recorded};
    use atomos_frametrace::trace;
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_node::journal::file::File;
    use atomos_syscall::uinput::{
        KEY_2, KEY_ENTER, KEY_HOME, KEY_LEFT, KEY_LEFT_CTRL, KEY_LEFT_META, KEY_LEFT_SHIFT,
        KEY_RIGHT, KEY_W,
    };
    use atomos_testkit::bus::Bus;
    use atomos_testkit::timeout::Timeout;

    use super::{
        BORDER, FILES, FOLDER, FOLDER_KEYS, Fault, Front, LEAD_NS, LOGIND_PATH, MANAGER, Person,
        REQUIREMENTS, Resize, Scene, Screen, blank_period, edge, in_120ths, introduced, laid_out,
        latest_blank, measured, name, off_phase, person, record, removed, run, said, screen,
        session_of, standing, standing_of, step_times, sweep, taken_away, unfilled,
    };
    use crate::capture::identifiers::BUS;
    use crate::command::Settings;
    use crate::injection::{self, Blanks, Drive, Placing, Recording, Timing, Typing, Watching};
    use crate::journal_reader::{BOOT_ID, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;
    use crate::record::{Record, Verdict};
    use crate::session::COMPOSITOR;

    /// The scene's refresh: its blanks' period, 16,667 us, to the
    /// millihertz.
    const REFRESH: u32 = 59_999;

    /// A panel 40 logical pixels wide: its edge at 20, the press at 16,
    /// 32 steps a run.
    fn panel() -> Screen {
        Screen {
            connector: "eDP-1".to_owned(),
            width: 40,
            height: 24,
            refresh_millihertz: REFRESH,
            line: "eDP-1: built-in display, BOE NE156FHM, 40x24 at 59.999 Hz, scale 1".to_owned(),
        }
    }

    /// The steps a run of [`panel`] makes.
    fn steps() -> u32 {
        u32::try_from(sweep(edge(40) - BORDER).len()).expect("few")
    }

    /// A run's trace: the start, two quiet blanks, a step `phase_us` after
    /// each blank from the third on, the first of them the trigger;
    /// the frame of the step after blank `n` latched at the blank after
    /// it where `shown` says so, `late` blanks later; the handlers 50 us
    /// after their blanks; idle blanks and the stop.
    fn recorded(shown: &[bool], late: u32, phase_us: i64) -> String {
        let mut scene = Recorded::new();
        let count = u32::try_from(shown.len()).expect("few");
        scene.mark(Recorded::blank_us(0) - 500, "frametrace start");
        for index in 0..count + late + 16 {
            scene.blank(index, 50);
        }
        for (step, frame) in (0..count).zip(shown) {
            let at = Recorded::blank_us(2 + step) + phase_us;
            if step == 0 {
                scene.mark(at, "frametrace trigger files-resize");
            }
            scene.mark(at + 1, "frametrace input motion");
            if *frame {
                let blank = 3 + step + late;
                scene.frame(Recorded::blank_us(blank) - 4_000);
                scene.flip(blank, 60);
            }
        }
        scene.mark(Recorded::blank_us(count + late + 16), "frametrace stop");
        scene.text()
    }

    /// A run shown at every refresh, its steps a quarter of a refresh
    /// after their blanks.
    fn smooth() -> String {
        recorded(&vec![true; steps() as usize], 0, PERIOD_US / 4)
    }

    /// The blanks recorded before a run's first step.
    fn before() -> String {
        let mut scene = Recorded::new();
        scene.mark(Recorded::blank_us(0) - 500, "frametrace start");
        scene.blank(0, 50).blank(1, 50);
        scene.text()
    }

    /// A machine the claim drives by script: each run's trace taken in
    /// turn, the folder listed or not, the devices attached or not, and
    /// every call noted.
    #[derive(Debug)]
    struct Scripted {
        traces: Vec<String>,
        listed: bool,
        attach: Option<injection::Error>,
        refuse_hold: Option<usize>,
        /// Whether taking the devices away fails.
        refuse_detach: bool,
        /// The trace recorded so far at a run's grant, where not
        /// [`before`]'s.
        so_far: Option<String>,
        holds: usize,
        held: Vec<u16>,
        asked: Vec<String>,
        clock: i64,
    }

    impl Scripted {
        fn new(traces: Vec<String>) -> Self {
            Self {
                traces,
                listed: true,
                attach: None,
                refuse_hold: None,
                refuse_detach: false,
                so_far: None,
                holds: 0,
                held: Vec::new(),
                asked: Vec::new(),
                clock: Recorded::blank_us(1) * 1_000 + 1_000_000,
            }
        }

        /// How many times `call` was asked.
        fn count(&self, call: &str) -> usize {
            self.asked.iter().filter(|asked| *asked == call).count()
        }
    }

    impl Drive for Scripted {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.asked.push(format!("detach, holding {:?}", self.held));
            if self.refuse_detach {
                return Err(injection::Error::Unwatched);
            }
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.asked.push(format!("pause {}", duration.as_millis()));
        }
    }

    impl Typing for Scripted {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            self.asked.push("attach keyboard".to_owned());
            Ok("/dev/input/event22".to_owned())
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
            self.asked.push(format!("key {code} {pressed}"));
            self.held.retain(|held| *held != code);
            if pressed {
                self.held.push(code);
            }
            Ok(())
        }
    }

    impl Placing for Scripted {
        fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, injection::Error> {
            self.asked.push(format!("attach placing {width}x{height}"));
            self.attach
                .take()
                .map_or_else(|| Ok("/dev/input/event23".to_owned()), Err)
        }

        fn place(&mut self, x: i32, y: i32) -> Result<(), injection::Error> {
            self.asked.push(format!("place {x} {y}"));
            Ok(())
        }

        fn hold(&mut self, pressed: bool) -> Result<(), injection::Error> {
            self.asked.push(format!("hold {pressed}"));
            if pressed {
                self.holds += 1;
                if self.refuse_hold == Some(self.holds) {
                    return Err(injection::Error::Detached);
                }
            }
            Ok(())
        }
    }

    impl Recording for Scripted {
        fn record(&mut self, _blanks: Blanks) -> Result<(), injection::Error> {
            self.asked.push("record".to_owned());
            Ok(())
        }

        fn mark(&mut self, marker: &Marker) -> Result<(), injection::Error> {
            self.asked.push(format!("mark {marker:?}"));
            Ok(())
        }

        fn recorded(&mut self) -> Result<String, injection::Error> {
            self.asked.push("recorded".to_owned());
            Ok(self.traces.remove(0))
        }
    }

    impl Timing for Scripted {
        fn so_far(&mut self) -> Result<String, injection::Error> {
            self.asked.push("so far".to_owned());
            Ok(self.so_far.clone().unwrap_or_else(before))
        }

        fn monotonic_ns(&mut self) -> Result<i64, injection::Error> {
            Ok(self.clock)
        }

        fn wait_until(&mut self, at_ns: i64) -> Result<(), injection::Error> {
            self.asked.push(format!("until {at_ns}"));
            self.clock = self.clock.max(at_ns);
            Ok(())
        }
    }

    impl Watching for Scripted {
        fn watch(&mut self, folder: &Path) -> Result<(), injection::Error> {
            self.asked.push(format!("watch {}", folder.display()));
            Ok(())
        }

        fn listed(&mut self, within: Duration) -> Result<bool, injection::Error> {
            self.asked
                .push(format!("listed within {}", within.as_secs()));
            Ok(self.listed)
        }
    }

    fn measure(record: &Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// The claim over [`panel`], `runs` runs.
    fn asked(resize: Resize, runs: u32, drive: &mut Scripted) -> Record {
        standing_as(resize, runs, drive, Vec::new())
    }

    /// The claim over [`panel`], `runs` runs, the person's session
    /// standing as `fronts` say each time it is asked, then in front and
    /// unlocked.
    fn standing_as(resize: Resize, runs: u32, drive: &mut Scripted, fronts: Vec<Front>) -> Record {
        let screen = panel();
        let mut fronts = fronts.into_iter();
        measured(
            resize,
            &Scene {
                screen: &screen,
                folder: Path::new("/home/ada/filesgrid"),
                runs,
            },
            drive,
            &mut || fronts.next().unwrap_or(Front::Open),
        )
    }

    /// `key` pressed and let go, as the script notes it.
    fn stroke(key: u16) -> [String; 2] {
        [format!("key {key} true"), format!("key {key} false")]
    }

    /// What the claim asks of the machine before its first run, over
    /// [`panel`]: the devices, the folder opened by the overview's search,
    /// and the window tiled and shaken loose with its left edge in the
    /// middle.
    fn opening() -> Vec<String> {
        let meta = stroke(KEY_LEFT_META);
        let enter = stroke(KEY_ENTER);
        let mut opening = vec![
            "attach keyboard".to_owned(),
            "attach placing 40x24".to_owned(),
            meta[0].clone(),
            "pause 2".to_owned(),
            meta[1].clone(),
            "pause 2".to_owned(),
            "pause 500".to_owned(),
        ];
        for key in FOLDER_KEYS {
            for stroke in stroke(key) {
                opening.extend([stroke, "pause 2".to_owned()]);
            }
        }
        opening.extend([
            "pause 1500".to_owned(),
            // Watched once the search's walks are over, before Return.
            "watch /home/ada/filesgrid".to_owned(),
            enter[0].clone(),
            "pause 2".to_owned(),
            enter[1].clone(),
            "pause 2".to_owned(),
            "listed within 10".to_owned(),
            "pause 1000".to_owned(),
            // Super+Left tiles; Super held with the button on the first
            // column shakes it loose to the middle.
            meta[0].clone(),
            "pause 2".to_owned(),
            format!("key {KEY_LEFT} true"),
            "pause 2".to_owned(),
            format!("key {KEY_LEFT} false"),
            "pause 2".to_owned(),
            meta[1].clone(),
            "pause 2".to_owned(),
            "pause 500".to_owned(),
            "place 0 12".to_owned(),
            meta[0].clone(),
            "hold true".to_owned(),
            "pause 2".to_owned(),
            "place 20 12".to_owned(),
            "pause 2".to_owned(),
            "hold false".to_owned(),
            meta[1].clone(),
            "pause 500".to_owned(),
        ]);
        opening
    }

    /// Positive: a window resized with a frame at every refresh holds, and
    /// the machine is driven as a person drives it -- the folder opened by
    /// the overview's search, the window tiled and shaken loose with its
    /// left edge in the middle, the 5,000th item focused and it and four
    /// after it selected by the grid's keys, each run pressed in the
    /// border left of the edge and stepped a pixel a refresh, a quarter
    /// of a refresh after each blank, the window closed and nothing left
    /// held.
    #[test]
    fn a_window_resized_with_a_frame_at_every_refresh_holds_and_is_driven_as_a_person_drives_it() {
        let mut drive = Scripted::new(vec![smooth(), smooth()]);
        let record = asked(Resize::Files, 2, &mut drive);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "files-resize");
        assert_eq!(record.requirements, REQUIREMENTS.map(str::to_owned));
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "valid-runs"), Some(2));
        assert_eq!(measure(&record, "steps"), Some(32));
        assert_eq!(measure(&record, "frames"), Some(64));
        assert_eq!(measure(&record, "step-period"), Some(16_666_944));
        assert_eq!(measure(&record, "first-frame-p95"), Some(12_501_000));
        assert_eq!(measure(&record, "first-frame-budget"), Some(16_667_000));
        let opening = opening();
        assert_eq!(drive.asked[..opening.len()], opening[..]);
        // The grid's keys: Ctrl+2, Home, Right to the 5,000th, Shift+Right
        // four times, Ctrl+Left four times.
        assert_eq!(drive.count(&format!("key {KEY_HOME} true")), 1);
        // The grid first, whichever view the person last chose: Ctrl+2.
        let grid = drive
            .asked
            .iter()
            .position(|asked| *asked == format!("key {KEY_2} true"))
            .expect("Ctrl+2");
        let home = drive
            .asked
            .iter()
            .position(|asked| *asked == format!("key {KEY_HOME} true"))
            .expect("Home");
        assert!(grid < home);
        assert_eq!(drive.asked[grid - 2], format!("key {KEY_LEFT_CTRL} true"));
        assert_eq!(drive.count(&format!("key {KEY_2} true")), 1);
        assert_eq!(drive.count(&format!("key {KEY_RIGHT} true")), 4_999 + 4);
        assert_eq!(drive.count(&format!("key {KEY_LEFT_SHIFT} true")), 4);
        assert_eq!(drive.count(&format!("key {KEY_LEFT} true")), 1 + 4);
        assert_eq!(drive.count(&format!("key {KEY_LEFT_CTRL} true")), 1 + 4 + 1);
        // Each run: the recorder, the press in the border at a quarter of
        // the height, the grant, the blanks so far, 32 steps.
        let run_starts: Vec<usize> = drive
            .asked
            .iter()
            .enumerate()
            .filter(|(_, asked)| *asked == "record")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(run_starts.len(), 2);
        let first = run_starts[0];
        assert_eq!(
            drive.asked[first..first + 5],
            ["record", "place 16 6", "hold true", "pause 300", "so far"]
        );
        let trigger = drive
            .asked
            .iter()
            .position(|asked| asked == "mark Trigger(\"files-resize\")")
            .expect("a trigger");
        // The first step a quarter of a refresh after the latest blank
        // recorded, the trigger at it, each step marked before it is sent.
        let blank_ns = Recorded::blank_us(1) * 1_000;
        let first_step = blank_ns + 16_666_944 / 4;
        assert_eq!(drive.asked[trigger - 1], format!("until {first_step}"));
        assert_eq!(
            drive.asked[trigger + 1..trigger + 4],
            [
                "mark Input(Motion)",
                "place 15 6",
                &format!("until {}", first_step + 16_666_944)
            ]
        );
        assert_eq!(drive.count("mark Input(Motion)"), 2 * 32);
        assert_eq!(drive.count("place 16 6"), 2 + 2);
        assert_eq!(drive.count("place 0 6"), 2);
        // The window closed, nothing held as the devices go.
        let end = drive.asked.len() - 1;
        assert_eq!(drive.asked[end], "detach, holding []");
        assert_eq!(
            drive.asked[end - 9..end],
            [
                format!("key {KEY_LEFT_CTRL} true"),
                "pause 2".to_owned(),
                format!("key {KEY_W} true"),
                "pause 2".to_owned(),
                format!("key {KEY_W} false"),
                "pause 2".to_owned(),
                format!("key {KEY_LEFT_CTRL} false"),
                "pause 2".to_owned(),
                "pause 500".to_owned(),
            ][..]
        );
        assert!(
            record.evidence[0].contains("/dev/input/event22"),
            "{record:?}"
        );
        assert!(record.evidence[1].contains("/home/ada/filesgrid of 10000 files"));
        assert!(record.evidence[2].contains("32 steps"));
        assert!(record.evidence[3].contains("not read back"));
        assert_eq!(
            record.evidence[4],
            "run 1: 32 new frames over 32 blanks, 0 dropped, the first 12501 us after the first step"
        );
    }

    /// A step whose frame was not shown -- its blank without a new frame --
    /// fails the claim, and the reference records it.
    #[test]
    fn a_dropped_frame_fails_files_and_is_recorded_for_the_reference() {
        let mut shown = vec![true; steps() as usize];
        shown[10] = false;
        let dropping = recorded(&shown, 0, PERIOD_US / 4);
        let record = asked(Resize::Files, 1, &mut Scripted::new(vec![dropping.clone()]));
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(1));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("1 frames were dropped in 1 runs")
        );
        let reference = asked(Resize::Reference, 1, &mut Scripted::new(vec![dropping]));
        assert_eq!(reference.verdict, Verdict::Recorded, "{reference:?}");
        assert_eq!(reference.claim, "files-resize-reference");
        assert_eq!(measure(&reference, "dropped"), Some(1));
    }

    /// Steps whose frames come a refresh late -- shown at every refresh,
    /// none dropped, but each at the blank after the next -- fail the
    /// claim by its own bound alone: a step shown by the next refresh;
    /// the reference records them.
    #[test]
    fn steps_shown_a_refresh_late_fail_by_the_next_refresh() {
        let late = recorded(&vec![true; steps() as usize], 1, PERIOD_US / 4);
        let record = asked(Resize::Files, 1, &mut Scripted::new(vec![late.clone()]));
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "valid-runs"), Some(1));
        assert_eq!(measure(&record, "first-frame-p95"), Some(29_168_000));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the first step's frame was not shown by the next refresh: p95 29168 us after the step, the bound a refresh, 16666 us"
            ),
            "{record:?}"
        );
        assert!(
            !record
                .evidence
                .iter()
                .any(|line| line.starts_with("the first frame came")),
            "{record:?}"
        );
        let reference = asked(Resize::Reference, 1, &mut Scripted::new(vec![late]));
        assert_eq!(reference.verdict, Verdict::Recorded, "{reference:?}");
    }

    /// Steps whose frames come two refreshes late fail by the shell's own
    /// first-frame budget, two refreshes, as well.
    #[test]
    fn steps_shown_late_fail_by_the_first_frame_s_budget() {
        let late = recorded(&vec![true; steps() as usize], 2, PERIOD_US / 4);
        let record = asked(Resize::Files, 1, &mut Scripted::new(vec![late]));
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(measure(&record, "dropped"), Some(0));
        assert_eq!(measure(&record, "first-frame-p95"), Some(45_835_000));
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("the first frame came 45835000 ns after the trigger")),
            "{record:?}"
        );
    }

    /// A run whose steps came on a blank says nothing of the client: it is
    /// invalid, and one of one makes the claim invalid.
    #[test]
    fn steps_sent_on_their_blanks_make_the_run_invalid() {
        let on_blanks = recorded(&vec![true; steps() as usize], 0, 200);
        let record = asked(Resize::Files, 1, &mut Scripted::new(vec![on_blanks]));
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(measure(&record, "invalid-runs"), Some(1));
        assert!(
            record.evidence[4].starts_with(
                "run 1 does not count: input 1 came 201000 ns after its blank, off the phase it was timed for"
            ),
            "{record:?}"
        );
    }

    /// A run whose trace does not read counts for nothing: the claim is
    /// invalid, and says which run.
    #[test]
    fn a_trace_that_does_not_read_makes_the_claim_invalid() {
        let record = asked(
            Resize::Files,
            1,
            &mut Scripted::new(vec!["not a trace\n".to_owned()]),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("run 1's trace does not read: ")),
            "{record:?}"
        );
    }

    /// A run whose scene failed is said with its number and each reason
    /// its judge gave.
    #[test]
    fn a_run_whose_scene_failed_is_said_with_why() {
        use atomos_frametrace::run::{Run, Unmet, Verdict as Judged};
        let failed = Run {
            handler: None,
            refresh_ns: None,
            verdict: Judged::Failed(vec![Unmet::Untriggered, Unmet::Triggers(2)]),
        };
        assert_eq!(
            said(3, &failed),
            "run 3's scene failed: no trigger is marked in the trace; 2 triggers are marked in \
             the trace, and a run has one"
        );
    }

    /// The folder never listed: the claim is invalid, saying who was to
    /// open it, and no run is made; the window's keys still close.
    #[test]
    fn a_folder_nobody_listed_makes_the_claim_invalid_and_runs_nothing() {
        let mut drive = Scripted::new(Vec::new());
        drive.listed = false;
        let record = asked(Resize::Reference, 3, &mut drive);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "no program listed /home/ada/filesgrid within 300 s: its operator opened it in GNOME Files, a client of the session from a throwaway root file system"
            ]
        );
        assert_eq!(drive.count("record"), 0);
        // The reference types nothing to open it, and no window of the
        // folder is closed where none was heard of: Ctrl+W would close
        // whatever the person has in front.
        assert!(
            drive.asked.iter().all(|asked| !asked.starts_with("key ")),
            "{:?}",
            drive.asked
        );
        assert_eq!(
            drive.asked,
            [
                "attach keyboard",
                "attach placing 40x24",
                "watch /home/ada/filesgrid",
                "listed within 300",
                "detach, holding []"
            ]
        );
    }

    /// A session locked or not in front is typed nothing -- its lock
    /// screen would take the folder's name and Return for a password --
    /// and leaves the claim unmet; where logind does not say, the claim is
    /// invalid and types nothing either.
    #[test]
    fn a_locked_or_hidden_session_is_typed_nothing() {
        for (front, verdict, said) in [
            (
                Front::Locked,
                Verdict::Unmet,
                "the person's session is locked: ",
            ),
            (
                Front::Behind,
                Verdict::Unmet,
                "the person's session is not in front of its seat: ",
            ),
            (
                Front::Unknown("no bus".to_owned()),
                Verdict::Invalid,
                "logind did not say whether the person's session is in front and unlocked, and no key is typed into a session that may be locked: no bus",
            ),
        ] {
            let mut drive = Scripted::new(Vec::new());
            let record = standing_as(Resize::Files, 1, &mut drive, vec![front]);
            assert_eq!(record.verdict, verdict, "{record:?}");
            assert!(record.evidence[0].starts_with(said), "{record:?}");
            assert_eq!(
                drive.asked,
                [
                    "attach keyboard",
                    "attach placing 40x24",
                    "detach, holding []"
                ]
            );
        }
        assert_eq!(
            Front::Open.to_string(),
            "the person's session is in front and unlocked"
        );
    }

    /// The reference's operator took so long that the session locked: the
    /// claim asks again once the folder was listed, and types nothing
    /// into the lock, not even the window's close.
    #[test]
    fn a_session_locked_while_the_operator_opened_the_folder_is_typed_nothing() {
        let mut drive = Scripted::new(Vec::new());
        let record = standing_as(
            Resize::Reference,
            1,
            &mut drive,
            vec![Front::Open, Front::Locked, Front::Locked],
        );
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            drive.asked,
            [
                "attach keyboard",
                "attach placing 40x24",
                "watch /home/ada/filesgrid",
                "listed within 300",
                "pause 1000",
                "detach, holding []"
            ]
        );
    }

    /// logind's word on the session of the compositor's process: in front
    /// and unlocked, locked, behind another; no bus is no word.
    #[test]
    fn logind_says_where_the_person_s_session_stands() {
        for (active, locked, front) in [
            (true, false, Front::Open),
            (true, true, Front::Locked),
            (false, true, Front::Locked),
            (false, false, Front::Behind),
        ] {
            let bus = Bus::start("resize");
            // The kit's directory (§5d rule 31), whose path is short wherever
            // it lies: logind's bus is reached by the link below it.
            let directory = atomos_testkit::shallow::directory("harness-resize")
                .expect("a directory of the test's own");
            let machine = Machine::under(directory.path());
            std::fs::create_dir_all(machine.path("/run/dbus")).expect("laid out");
            let socket = bus
                .address()
                .strip_prefix("unix:path=")
                .and_then(|address| address.split(',').next())
                .expect("a path address");
            std::os::unix::fs::symlink(socket, machine.path(BUS)).expect("linked");
            let answering = logind(&bus, active, locked);
            assert_eq!(standing(&machine, 2999, PATIENCE), front);
            assert_eq!(
                answering.join().expect("answered"),
                "/org/freedesktop/login1/session/_32"
            );
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert!(matches!(
            standing(&machine, 2999, PATIENCE),
            Front::Unknown(why) if why.contains("system_bus_socket")
        ));
        // Asked again each time, as the claim asks it between its steps.
        let mut front = standing_of(&machine, 2999);
        for _ in 0..2 {
            assert!(matches!(
                front(),
                Front::Unknown(why) if why.contains("system_bus_socket")
            ));
        }
    }

    /// logind's answer to `GetSessionByPID` read: the session's path; a
    /// body of another type holds none, and a string where the signature
    /// says a path does not read.
    #[test]
    fn the_session_is_read_from_logind_s_answer_and_another_body_refused() {
        let answer = |body| {
            Message::signal(LOGIND_PATH, MANAGER, "Answer")
                .and_then(|answer| answer.with_body(body))
                .expect("a message")
        };
        let path = "/org/freedesktop/login1/session/_32";
        assert_eq!(
            session_of(&answer(vec![BusValue::ObjectPath(
                ObjectPath::read(path).expect("a path")
            )]))
            .expect("read"),
            path
        );
        assert!(matches!(
            session_of(&answer(vec![7_u32.into()])),
            Err(connection::Error::Unexpected {
                method: "GetSessionByPID"
            })
        ));
        // The signature's field, `g` "s", made "o": the string is then read
        // as a path, which it is not.
        let mut bytes = answer(vec![BusValue::from("not a path")])
            .encode(std::num::NonZeroU32::MIN)
            .expect("encoded");
        let field = bytes
            .windows(7)
            .position(|window| window == b"\x08\x01g\0\x01s\0")
            .expect("its signature");
        bytes[field + 5] = b'o';
        let read = Message::read(&bytes).expect("a message");
        assert!(matches!(
            session_of(&read),
            Err(connection::Error::Message(_))
        ));
    }

    /// How long the test's logind waits for a question, and the claim for
    /// each of its answers.
    const PATIENCE: Duration = Timeout::Answer.duration();

    /// logind on `bus`, its session of process 2999 `active` and `locked`:
    /// it answers the session's path and the two properties, and comes
    /// back with the path the properties were asked of.
    fn logind(bus: &Bus, active: bool, locked: bool) -> std::thread::JoinHandle<String> {
        let mut connection = Connection::open(bus.address(), PATIENCE).expect("connected");
        connection
            .request_name(
                ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1"),
                2 | 4,
                PATIENCE,
            )
            .expect("the name");
        std::thread::spawn(move || {
            let mut asked = 0;
            let mut of = String::new();
            while asked < 3 {
                let call = connection
                    .receive(PATIENCE)
                    .expect("the bus")
                    .expect("a question within the patience");
                if call.kind() != MessageKind::MethodCall {
                    continue;
                }
                asked += 1;
                let member = call.member().map_or_default(ToString::to_string);
                let body = call.body().expect("a body");
                let reply = if member == "GetSessionByPID" {
                    assert_eq!(body, [BusValue::from(2999_u32)]);
                    Message::method_return(&call).and_then(|reply| {
                        reply.with_body(vec![BusValue::ObjectPath(
                            ObjectPath::read("/org/freedesktop/login1/session/_32")
                                .expect("a path"),
                        )])
                    })
                } else {
                    of = call.path().map_or_default(ToString::to_string);
                    let truth = match body.get(1).and_then(BusValue::string) {
                        Some("Active") => active,
                        Some("LockedHint") => locked,
                        other => panic!("asked {other:?}"),
                    };
                    Message::method_return(&call).and_then(|reply| {
                        reply.with_body(vec![BusValue::Variant(Box::new(truth.into()))])
                    })
                };
                connection
                    .send(&reply.expect("a reply"), PATIENCE)
                    .expect("answered");
            }
            of
        })
    }

    /// The button refused half-way -- a run's press, after the shake's --:
    /// the recording is still stopped and the button let go; the claim is
    /// invalid.
    #[test]
    fn a_run_that_fails_half_way_stops_its_recording_and_lets_the_button_go() {
        let mut drive = Scripted::new(vec![smooth()]);
        drive.refuse_hold = Some(2);
        let record = asked(Resize::Files, 1, &mut drive);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(record.evidence, ["no device is attached"]);
        let refused = drive
            .asked
            .iter()
            .rposition(|asked| asked == "hold true")
            .expect("refused");
        assert_eq!(
            drive.asked[refused + 1..refused + 3],
            ["recorded", "hold false"]
        );
    }

    /// No compositor reads the devices: unmet, and nothing is pressed.
    #[test]
    fn devices_no_compositor_reads_leave_the_claim_unmet() {
        let mut drive = Scripted::new(Vec::new());
        drive.attach = Some(injection::Error::Unread {
            node: "/dev/input/event23".to_owned(),
            bound: injection::ATTACHING,
        });
        let record = asked(Resize::Files, 1, &mut drive);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the virtual devices were not attached: no compositor said it took /dev/input/event23 within 10s"
            ]
        );
        assert_eq!(
            drive.asked,
            [
                "attach keyboard",
                "attach placing 40x24",
                "detach, holding []"
            ]
        );
        drive.attach = Some(injection::Error::NoNode("input9".to_owned()));
        drive.asked.clear();
        assert_eq!(
            asked(Resize::Files, 1, &mut drive).verdict,
            Verdict::Invalid
        );
        // The keyboard that came before the pointer failed, not taken
        // away: said, and nothing is a skip.
        drive.attach = Some(injection::Error::Unread {
            node: "/dev/input/event23".to_owned(),
            bound: injection::ATTACHING,
        });
        drive.refuse_detach = true;
        let record = asked(Resize::Files, 1, &mut drive);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].contains("within 10s; and not taken away: "),
            "{record:?}"
        );
    }

    #[test]
    fn the_compositor_s_line_of_a_monitor_is_read_as_its_logical_space_and_refresh() {
        let laptop = introduced(
            "eDP-1: built-in display, BOE NE156FHM-NX1, 1920x1080 at 60.038 Hz, scale 1.25",
        )
        .expect("read");
        assert_eq!(
            (laptop.connector.as_str(), laptop.width, laptop.height),
            ("eDP-1", 1_536, 864)
        );
        assert_eq!(laptop.refresh_millihertz, 60_038);
        assert_eq!(laptop.period_ns(), 16_656_118);
        assert_eq!((laptop.edge(), laptop.row()), (768, 216));
        let external =
            introduced("DP-2: DEL DELL U2720Q, 3840x2160 at 60.000 Hz, scale 1.5").expect("read");
        assert_eq!((external.width, external.height), (2_560, 1_440));
        let thirds = introduced("HDMI-A-1: Unknown, Monitor, 2560x1600 at 59.972 Hz, scale 1.333")
            .expect("read");
        assert_eq!((thirds.width, thirds.height), (1_920, 1_200));
        for other in [
            "draws with Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU",
            "eDP-1: built-in display, BOE, 1920x1080 at 60 Hz, scale 1",
            "eDP-1: built-in display, BOE, 1920x1080 at 60.04 Hz, scale 1",
            "eDP-1: built-in display, BOE, 1920x1080 at 60.038 Hz, scale 0",
            "eDP-1: built-in display, BOE, 0x1080 at 60.038 Hz, scale 1",
            "eDP-1: built-in display, BOE, 1920 at 60.038 Hz, scale 1",
            "a monitor: BOE, 1920x1080 at 60.038 Hz, scale 1",
            ": BOE, 1920x1080 at 60.038 Hz, scale 1",
        ] {
            assert_eq!(introduced(other), None, "{other}");
        }
        assert_eq!(in_120ths("1"), Some(120));
        assert_eq!(in_120ths("1.25"), Some(150));
        assert_eq!(in_120ths("1.333"), Some(160));
        assert_eq!(in_120ths("2.5"), Some(300));
        for wrong in ["", ".5", "1.2345", "1,25", "-1", "0", "0.001"] {
            assert_eq!(in_120ths(wrong), None, "{wrong}");
        }
    }

    /// The panel is the last line of one connector; none, or two, is no
    /// panel the frame recorder can judge.
    #[test]
    fn the_panel_is_one_connector_s_last_line() {
        let line = |connector: &str, scale: &str| {
            format!("{connector}: built-in display, BOE X, 1920x1080 at 60.038 Hz, scale {scale}")
        };
        let lines = vec![
            "draws with Mesa on /dev/dri/card0, on the GPU".to_owned(),
            line("eDP-1", "1"),
            line("eDP-1", "1.25"),
        ];
        assert_eq!(screen(&lines).map(|panel| panel.width).ok(), Some(1_536));
        assert_eq!(
            screen(&lines[..1]).map_err(|fault| atomos_error::said(&fault)),
            Err("the compositor said no monitor it shows in this boot's journal: no panel to time the steps by".to_owned())
        );
        let two = vec![line("eDP-1", "1"), line("DP-2", "1")];
        assert_eq!(
            screen(&two).map_err(|fault| atomos_error::said(&fault)),
            Err("the compositor showed 2 monitors in this boot (eDP-1, DP-2), and the frame recorder judges one output".to_owned())
        );
    }

    /// The sweep goes a pixel a step to the first column and back, ending
    /// where it began.
    #[test]
    fn the_sweep_goes_a_pixel_a_step_to_the_first_column_and_back() {
        let columns = sweep(764);
        assert_eq!(columns.len(), 1_528);
        assert_eq!(columns.first(), Some(&763));
        assert_eq!(columns[763], 0);
        assert_eq!(columns.last(), Some(&764));
        assert!(
            columns
                .windows(2)
                .all(|pair| (pair[0] - pair[1]).abs() == 1)
        );
        assert_eq!(sweep(0), Vec::<i32>::new());
        assert_eq!(sweep(-3), Vec::<i32>::new());
        assert_eq!(edge(1_536), 768);
        assert_eq!(edge(u32::MAX), i32::MAX);
    }

    /// A panel whose blanks run 0.5 % slower than its mode says: blanks
    /// 0 to 18 recorded, and the latest one's time.
    fn slow() -> (String, i64) {
        let mut scene = Recorded::new();
        scene.mark(Recorded::blank_us(0) - 500, "frametrace start");
        for index in 0..=18 {
            scene.blank_shifted(index, i64::from(index) * 83);
        }
        (scene.text(), (Recorded::blank_us(18) + 18 * 83) * 1_000)
    }

    /// The steps are timed by the period the panel's own blanks keep, not
    /// the mode's: a run of 1,500 steps at the mode's would leave its
    /// phase on a panel whose clock departs from the monotonic clock.
    #[test]
    fn the_steps_are_timed_by_the_panel_s_own_period_not_the_mode_s() {
        let (so_far, latest) = slow();
        let mut drive = Scripted::new(vec![smooth()]);
        drive.so_far = Some(so_far);
        drive.clock = latest + 1_000_000;
        asked(Resize::Files, 1, &mut drive);
        let measured = 16_750_000;
        let trigger = drive
            .asked
            .iter()
            .position(|asked| asked == "mark Trigger(\"files-resize\")")
            .expect("a trigger");
        let first = latest + measured / 4;
        assert_eq!(drive.asked[trigger - 1], format!("until {first}"));
        assert_eq!(
            drive.asked[trigger + 3],
            format!("until {}", first + measured)
        );
        let last = drive
            .asked
            .iter()
            .filter(|asked| asked.starts_with("until "))
            .nth(31)
            .expect("32 steps");
        assert_eq!(*last, format!("until {}", first + 31 * measured));
    }

    /// The period is measured over eight refreshes at the least, by the
    /// blanks' sequence numbers, a lost blank counted.
    #[test]
    fn a_period_is_measured_from_eight_refreshes_of_blanks_at_the_least() {
        let read = |text: &str| trace::read(text).expect("reads");
        assert_eq!(blank_period(&read(&slow().0)), Some(16_750_000));
        assert_eq!(blank_period(&read(&before())), None);
        assert_eq!(blank_period(&read(&Recorded::new().text())), None);
        let mut lost = Recorded::new();
        lost.mark(Recorded::blank_us(0) - 500, "frametrace start");
        lost.blank(0, 50).blank(9, 50);
        assert_eq!(blank_period(&read(&lost.text())), Some(16_667_000));
        let mut few = Recorded::new();
        few.mark(Recorded::blank_us(0) - 500, "frametrace start");
        few.blank(0, 50).blank(7, 50);
        assert_eq!(blank_period(&read(&few.text())), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Every step falls a quarter of a refresh after a blank of the
        /// panel's, a refresh after the one before it, and the first
        /// leaves now and the lead behind, and no refresh more.
        #[test]
        fn every_step_is_a_quarter_of_a_refresh_after_a_blank(
            blank in 1_000_000_i64..1_000_000_000_000,
            period in 4_000_000_i64..42_000_000,
            ahead in -1_000_000_000_i64..1_000_000_000,
            count in 1_usize..50,
        ) {
            let now = blank + ahead;
            let times = step_times(blank, period, now, count);
            proptest::prop_assert_eq!(times.len(), count);
            proptest::prop_assert!(times[0] >= now + LEAD_NS);
            proptest::prop_assert!(times[0] - period < now + LEAD_NS || times[0] == blank + period / 4);
            for time in &times {
                proptest::prop_assert_eq!((time - blank).rem_euclid(period), period / 4);
            }
            for pair in times.windows(2) {
                proptest::prop_assert_eq!(pair[1] - pair[0], period);
            }
        }
    }

    /// The latest blank and the steps' phases, read from a trace.
    #[test]
    fn a_step_on_its_blank_or_in_the_middle_is_off_phase_and_one_a_quarter_after_is_not() {
        let read = |text: &str| trace::read(text).expect("reads");
        assert_eq!(
            latest_blank(&read(&before())),
            Some(Recorded::blank_us(1) * 1_000)
        );
        assert_eq!(latest_blank(&read(&Recorded::new().text())), None);
        // What came after the latest blank is passed over.
        let mut after = Recorded::new();
        after
            .blank(1, 50)
            .mark(Recorded::blank_us(2), "frametrace input motion");
        assert_eq!(
            latest_blank(&read(&after.text())),
            Some(Recorded::blank_us(1) * 1_000)
        );
        let period = 16_666_944;
        assert_eq!(off_phase(&read(&smooth()), period), None);
        assert_eq!(
            off_phase(&read(&recorded(&[true; 4], 0, 200)), period),
            Some((1, 201_000))
        );
        assert_eq!(
            off_phase(&read(&recorded(&[true; 4], 0, PERIOD_US - 100)), period),
            Some((1, 16_568_000))
        );
        assert_eq!(
            off_phase(&read(&recorded(&[true; 4], 0, PERIOD_US / 2)), period),
            Some((1, 8_334_000))
        );
        // An eighth of a refresh either side of the quarter still counts.
        assert_eq!(
            off_phase(&read(&recorded(&[true; 4], 0, 2_084)), period),
            None
        );
        assert_eq!(
            off_phase(&read(&recorded(&[true; 4], 0, 6_249)), period),
            None
        );
        assert_eq!(
            off_phase(&read(&recorded(&[true; 4], 0, 2_082)), period),
            Some((1, 2_083_000))
        );
        // A step before any blank has no phase at all.
        let mut early = Recorded::new();
        early.mark(10, "frametrace input motion");
        assert_eq!(off_phase(&read(&early.text()), period), Some((1, 0)));
        assert!(matches!(
            Marker::Input(Input::Motion).line().parse::<Marker>(),
            Ok(Marker::Input(Input::Motion))
        ));
    }

    /// A machine whose compositor runs as `uid` with `home`, its process
    /// 2999, and a greeter's as a system user, 314.
    pub(crate) fn session(uid: u32, home: &str) -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for (pid, user, environment) in [
            ("314", 117, "HOME=/var/lib/greeter\0".to_owned()),
            ("2999", uid, format!("LANG=de_DE.UTF-8\0HOME={home}\0")),
        ] {
            std::fs::create_dir_all(machine.path(&format!("/proc/{pid}"))).expect("laid out");
            std::os::unix::fs::symlink(COMPOSITOR, machine.path(&format!("/proc/{pid}/exe")))
                .expect("linked");
            std::fs::write(
                machine.path(&format!("/proc/{pid}/status")),
                format!("Name:\tatomos-composi\nUid:\t{user}\t{user}\t{user}\t{user}\nGid:\t{user}\t{user}\t{user}\t{user}\n"),
            )
            .expect("written");
            std::fs::write(machine.path(&format!("/proc/{pid}/environ")), environment)
                .expect("written");
        }
        (directory, machine)
    }

    #[test]
    fn the_person_is_the_compositor_s_own_user_and_home_and_never_a_greeter_s() {
        let (_directory, machine) = session(40_907, "/home/ada");
        assert_eq!(
            person(&machine),
            Some(Person {
                pid: 2999,
                uid: 40_907,
                gid: 40_907,
                home: PathBuf::from("/home/ada"),
            })
        );
        let (_directory, homeless) = session(40_907, "ada");
        assert_eq!(person(&homeless), None);
        // Told no home, as the compositor of decision 0297's trusted base
        // is: the password file's, and none where it names no home for
        // the user.
        let (_directory, untold) = session(40_907, "/home/ada");
        std::fs::write(untold.path("/proc/2999/environ"), "LANG=de_DE.UTF-8\0").expect("written");
        assert_eq!(person(&untold), None);
        std::fs::create_dir_all(untold.path("/etc")).expect("laid out");
        std::fs::write(
            untold.path("/etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nada:x:40907:40907:Ada:/home/ada:/bin/bash\n",
        )
        .expect("written");
        assert_eq!(
            person(&untold).map(|person| person.home),
            Some(PathBuf::from("/home/ada"))
        );
        let (_directory, greeter) = session(117, "/home/ada");
        assert_eq!(person(&greeter), None);
        // A claim with no person's session is unmet, and lays out nothing.
        let record = run(Resize::Files, &greeter, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [format!(
                "no process of a person's user runs {COMPOSITOR}: no session to resize a window in"
            )]
        );
        // A session whose journal is not there says nothing of the panel.
        let record = run(Resize::Files, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(!machine.path("/home/ada/filesgrid").exists());
    }

    /// A machine whose compositor runs as process `pid` of the person ada,
    /// at home in `/home/ada`, its journal the file `written` journald
    /// wrote, which says `message`: the process and boot are that entry's.
    pub(crate) fn journalled(written: &[u8], message: &str) -> (tempfile::TempDir, Machine) {
        let mut file = File::open(written).expect("a journal file");
        let (pid, boot) = (0..file.entries())
            .map(|index| file.entry(index).expect("an entry"))
            .find_map(|entry| {
                if !entry.field("MESSAGE")?.starts_with(message.as_bytes()) {
                    return None;
                }
                let pid: u32 = std::str::from_utf8(entry.field("_PID")?)
                    .ok()?
                    .parse()
                    .ok()?;
                Some((pid, entry.boot_id))
            })
            .expect("a process's message");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let process = machine.path(&format!("/proc/{pid}"));
        std::fs::create_dir_all(&process).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, process.join("exe")).expect("linked");
        std::fs::create_dir_all(machine.path("/home/ada")).expect("laid out");
        let ada = ours(directory.path(), "/home/ada");
        std::fs::write(
            process.join("status"),
            format!(
                "Uid:\t{0}\t{0}\t{0}\t{0}\nGid:\t{1}\t{1}\t{1}\t{1}\n",
                ada.uid, ada.gid
            ),
        )
        .expect("written");
        std::fs::write(process.join("environ"), "HOME=/home/ada\0").expect("written");
        // The boot id as the kernel writes it, in groups.
        let hex = atomos_hexadecimal::encode(boot);
        let grouped = format!(
            "{}-{}-{}-{}-{}\n",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let random = machine.path(BOOT_ID);
        std::fs::create_dir_all(random.parent().expect("a directory")).expect("laid out");
        std::fs::write(random, grouped).expect("written");
        let identity = "0fec05e2f2524efb82411d5b5587b4a5";
        std::fs::create_dir_all(machine.path("/etc")).expect("laid out");
        std::fs::write(machine.path(MACHINE_ID), format!("{identity}\n")).expect("written");
        let journal = machine.path(&format!("{}/{identity}", JOURNALS[0]));
        std::fs::create_dir_all(&journal).expect("laid out");
        std::fs::write(journal.join("system.journal"), written).expect("written");
        (directory, machine)
    }

    /// A session whose journal holds no line of a monitor the compositor
    /// shows: the claim is unmet, and lays out nothing.
    #[test]
    fn a_session_whose_journal_names_no_monitor_leaves_the_claim_unmet() {
        let (_directory, machine) = journalled(atomos_testkit::journal_files::ARCHIVED, "");
        let record = run(Resize::Files, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(record.evidence, [atomos_error::said(&Fault::Unshown)]);
        assert!(!machine.path("/home/ada/filesgrid").exists());
    }

    /// A session whose journal names its monitor, on a machine without
    /// uinput: the folder is laid out, the devices are not attached, the
    /// claim is unmet, and the folder is taken away again.
    #[test]
    fn a_machine_without_uinput_lays_out_the_folder_and_takes_it_away() {
        let (_directory, machine) =
            journalled(atomos_testkit::journal_files::MONITOR, "Virtual-1: ");
        let record = run(Resize::Files, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("the virtual devices were not attached: ")),
            "{record:?}"
        );
        assert!(!machine.path("/home/ada/filesgrid").exists());
        assert!(machine.path("/home/ada").is_dir());
    }

    /// A folder that cannot be laid out runs nothing: one there already
    /// leaves the claim unmet, and is left as it is; a home that is not
    /// there makes it invalid.
    #[test]
    fn a_folder_not_laid_out_runs_nothing() {
        let (_directory, machine) =
            journalled(atomos_testkit::journal_files::MONITOR, "Virtual-1: ");
        let there = machine.path("/home/ada/filesgrid");
        std::fs::create_dir(&there).expect("made");
        let record = run(Resize::Files, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence,
            [atomos_error::said(&Fault::There(
                Path::new("/home/ada").join(FOLDER)
            ))]
        );
        assert!(there.is_dir());
        std::fs::remove_dir(&there).expect("removed");
        std::fs::remove_dir(machine.path("/home/ada")).expect("removed");
        let record = run(Resize::Files, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.evidence.len(), 1, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .all(|said| said
                    .starts_with("/home/ada could not be reached without a symbolic link")),
            "{record:?}"
        );
    }

    /// A record whose folder went is kept as it is; one whose folder
    /// stays is invalid, and says so after what it said.
    #[test]
    fn a_folder_left_behind_makes_the_record_invalid() {
        let measured = record(
            Resize::Files,
            Verdict::Held,
            Vec::new(),
            vec!["run 1: held".to_owned()],
        );
        assert_eq!(taken_away(measured.clone(), Ok(())), measured);
        let folder = Path::new("/home/ada").join(FOLDER);
        let left = taken_away(measured, Err(Fault::There(folder.clone())));
        assert_eq!(left.verdict, Verdict::Invalid);
        assert_eq!(
            left.evidence,
            [
                "run 1: held".to_owned(),
                format!(
                    "the folder was not taken away: {}",
                    atomos_error::said(&Fault::There(folder))
                )
            ]
        );
    }

    /// The folder is made of the person's own files, refused where it is
    /// there already, and taken away to nothing -- but what another put
    /// in it, which stays, said.
    #[test]
    fn the_folder_is_the_person_s_and_leaves_nothing_behind() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/home/ada")).expect("laid out");
        let ada = ours(directory.path(), "/home/ada");
        let folder = Path::new("/home/ada").join(FOLDER);
        laid_out(&machine, &ada).expect("laid out");
        let made = machine.path("/home/ada/filesgrid");
        let names: Vec<_> = std::fs::read_dir(&made)
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(names.len(), usize::try_from(FILES).expect("few"));
        assert_eq!(name(0), "file 00000.txt");
        assert_eq!(name(4_999), "file 04999.txt");
        let file = std::fs::metadata(made.join(name(9_999))).expect("there");
        assert_eq!(file.len(), 0);
        assert_eq!(std::os::unix::fs::MetadataExt::uid(&file), ada.uid);
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&file) & 0o777, 0o644);
        assert!(matches!(
            laid_out(&machine, &ada),
            Err(Fault::There(there)) if there == folder
        ));
        std::fs::write(made.join("a note.txt"), "mine").expect("written");
        std::fs::remove_file(made.join(name(17))).expect("removed");
        let refused = removed(&machine, &ada).expect_err("the note stays");
        assert!(
            atomos_error::said(&refused).starts_with("/home/ada/filesgrid could not be taken away"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            std::fs::read_dir(&made).expect("listed").count(),
            1,
            "the note alone"
        );
        std::fs::remove_file(made.join("a note.txt")).expect("removed");
        // A folder another made under a file's name is not taken away as
        // the file would be: said, and kept with what is in it.
        std::fs::create_dir_all(made.join(name(18)).join("inside")).expect("made");
        let refused = removed(&machine, &ada).expect_err("the folder stays");
        assert!(
            atomos_error::said(&refused)
                .starts_with("/home/ada/filesgrid/file 00018.txt could not be taken away"),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(made.join(name(18)).join("inside").is_dir());
        std::fs::remove_dir_all(made.join(name(18))).expect("removed");
        removed(&machine, &ada).expect("taken away");
        assert!(!made.exists());
        assert_eq!(
            std::fs::read_dir(machine.path("/home/ada"))
                .expect("listed")
                .count(),
            0
        );
        // A filling that failed is said alone where the removal after it
        // took everything away, and with what stays where it did not.
        assert!(matches!(
            unfilled(Fault::There(folder.clone()), Ok(())),
            Fault::There(there) if there == folder
        ));
        assert_eq!(
            unfilled(
                Fault::There(folder.clone()),
                Err(Fault::There(folder.clone()))
            )
            .to_string(),
            "/home/ada/filesgrid is there already: an earlier run's, or the person's own; nothing of it was touched; take it away and run the claim again; and what was made of it stays: /home/ada/filesgrid is there already: an earlier run's, or the person's own; nothing of it was touched; take it away and run the claim again"
        );
        // A home that is not there: nothing is made.
        assert!(matches!(
            laid_out(&machine, &ours(directory.path(), "/home/bob")),
            Err(Fault::Folder {
                what: "reached without a symbolic link",
                ..
            })
        ));
    }

    /// A folder that cannot be made, or made and not given to the person,
    /// is said, and nothing of it stays: a home the person may not write
    /// to; a group the person's files cannot be given to.
    #[test]
    fn a_folder_that_cannot_be_made_or_given_leaves_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let home = machine.path("/home/ada");
        std::fs::create_dir_all(&home).expect("laid out");
        let ada = ours(directory.path(), "/home/ada");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the home it laid out to provoke a refusal"
        )]
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o555)).expect("set");
        let unwritable = laid_out(&machine, &ada);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the home it laid out again"
        )]
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).expect("set");
        assert!(
            matches!(&unwritable, Err(Fault::Folder { what: "made", .. })),
            "{unwritable:?}"
        );
        // A group the test's own user is in none of: the folder is made,
        // not given, and taken away.
        let foreign = Person {
            gid: u32::MAX - 1,
            ..ada
        };
        let ungiven = laid_out(&machine, &foreign);
        assert!(
            matches!(
                &ungiven,
                Err(Fault::Folder {
                    what: "given to the person",
                    ..
                })
            ),
            "{ungiven:?}"
        );
        assert!(!machine.path("/home/ada/filesgrid").exists());
    }

    /// The person of `root`'s own user, with `home`.
    pub(crate) fn ours(root: &Path, home: &str) -> Person {
        let metadata = std::fs::metadata(root).expect("read");
        Person {
            pid: 2999,
            uid: std::os::unix::fs::MetadataExt::uid(&metadata),
            gid: std::os::unix::fs::MetadataExt::gid(&metadata),
            home: PathBuf::from(home),
        }
    }

    /// No symbolic link the person lays leads the claim out of their home:
    /// a home that is a link, or one on the way to it, is not reached; a
    /// folder that is a link is there already and left as it is; a link
    /// laid in the folder's place before it is taken away is not followed;
    /// a home another user owns is not the person's.
    #[test]
    fn no_link_leads_the_folder_out_of_the_person_s_home() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let elsewhere = machine.path("/etc");
        std::fs::create_dir_all(&elsewhere).expect("laid out");
        std::fs::create_dir_all(machine.path("/home/ada")).expect("laid out");
        std::fs::create_dir_all(machine.path("/var")).expect("laid out");
        std::os::unix::fs::symlink(&elsewhere, machine.path("/home/eve")).expect("linked");
        std::os::unix::fs::symlink(machine.path("/home"), machine.path("/var/home"))
            .expect("linked");
        for home in ["/home/eve", "/var/home/ada"] {
            assert!(
                matches!(
                    laid_out(&machine, &ours(directory.path(), home)),
                    Err(Fault::Folder {
                        what: "reached without a symbolic link",
                        ..
                    })
                ),
                "{home}"
            );
        }
        let ada = ours(directory.path(), "/home/ada");
        let folder = machine.path("/home/ada/filesgrid");
        std::os::unix::fs::symlink(&elsewhere, &folder).expect("linked");
        assert!(matches!(laid_out(&machine, &ada), Err(Fault::There(_))));
        assert!(matches!(
            removed(&machine, &ada),
            Err(Fault::Folder {
                what: "opened without a symbolic link",
                ..
            })
        ));
        assert_eq!(std::fs::read_dir(&elsewhere).expect("listed").count(), 0);
        assert!(folder.is_symlink());
        std::fs::remove_file(&folder).expect("removed");
        let theirs = Person {
            uid: ada.uid.wrapping_add(1),
            ..ada
        };
        let refused = laid_out(&machine, &theirs).expect_err("not theirs");
        assert!(
            matches!(&refused, Fault::Home { owner, .. } if *owner == theirs.uid.wrapping_sub(1)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(atomos_error::said(&refused).contains("is not the person's home"));
        assert!(matches!(
            removed(&machine, &theirs),
            Err(Fault::Home { .. })
        ));
        assert!(!folder.exists());
    }
}
