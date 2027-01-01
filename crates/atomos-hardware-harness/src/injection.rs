// SPDX-License-Identifier: Apache-2.0

//! The injector driven against the session (decision 0263): a virtual
//! device attached until the compositor took it, its steps -- a pointer's
//! motion, a finger's move on the touchpad ([`Pointing`]), a key pressed
//! and let go ([`Typing`]), the placing pointer put on a pixel and its
//! button held ([`Placing`]) -- and the kernel's frame recorder around
//! them ([`Recording`]), the steps timed by the display's own blanks
//! ([`Timing`]), and a folder's listing heard ([`Watching`]): the seams
//! the claims that inject ([`crate::claims::latency`],
//! [`crate::claims::gpu`], [`crate::claims::animation`],
//! [`crate::claims::resize`], [`crate::claims::gestures`]) are tested
//! through.
//!
//! **Every key and button held is let go on every way out.** The machine
//! keeps what its keyboard and placing pointer hold, and lets each go --
//! the touchpad's finger lifted -- before it takes the devices away: at
//! [`Drive::detach`], as a claim that failed drops the machine unasked,
//! and as a stopping signal ends the program ([`crate::teardown`]), so
//! that a claim that fails half-way, or is stopped in a chord, leaves
//! nothing held in the person's session -- whatever its own script let go
//! before. The devices are held behind one lock, which the signal's thread
//! takes too.
//!
//! A device is attached when a compositor of the session said it took it:
//! the catalogue's `input-device-taken`, naming the device and its event
//! node, which the compositor says as libinput adds the device -- after
//! logind opened its node for the compositor (`TakeDevice`) and libevdev
//! read the device's state through it. Only from then on is all the
//! device does heard: a touch begun between that open and that read is in
//! the state libevdev read, and its beginning, queued on the node as well,
//! is passed over as a second one, so that libinput never hears the touch
//! begin and the whole gesture is lost -- the compositor merely holding
//! the node open, which the harness waited for before, is not enough
//! (decision 0263, amendment of 2026-12-26). The harness reads the entry
//! from the machine's journal ([`crate::journal_reader`]), listened to from just
//! before the device was made -- every entry before passed unread, and
//! only what journald received from then on by the boot's clock taken --
//! for the device's name and its node, said by the compositor's program,
//! woken by journald's writes, for at most [`ATTACHING`] ([`Told`]). The
//! wait is the attaching's, made before any claim records or measures.
//!
//! Where another desktop's compositor runs the session -- GNOME's shell,
//! which the claims that compare the two desktops drive (measurement 0337)
//! and which says no such entry -- the harness's own wait of the amendment
//! of 2026-12-24 stays: the device is attached once that compositor holds
//! its node open, its descriptors looked at every [`POLL`], for at most
//! [`ATTACHING`]. One function waits ([`Session`]), its two sources named
//! ([`Source`]) and chosen by the compositor that runs the session, never by
//! a wait on one before the other; a session where neither says the device
//! taken within the bound is an error that says so (decision 0263,
//! amendment of 2026-12-27).
//!
//! A recording counts every blank only with the vblank interrupt kept on
//! (decision 0225: `drm.vblankoffdelay=0`). No image's command line sets
//! it -- kept on at rest, it would cost power on every machine --, and
//! with the kernel's default i915 turns the interrupt off as soon as
//! nothing waits for a blank: on the test laptop the trace held no blank
//! before the overview's first new frame in 71 to 85 of 100 openings
//! (2026-12-26, roadmap M22.614). So the harness keeps it on for the span
//! of each recording that counts blanks, the animation and resize claims'
//! ([`Blanks::Every`]: [`VBLANK_OFF_DELAY`] written 0, the value found
//! written back after), refuses to record, the claim unmet, where the
//! parameter cannot be read or written ([`Error::NotKeptOn`]), and fails
//! the run, loudly, where the value found cannot be written back
//! ([`Error::LeftOn`]). The latency claims record the blanks as the
//! machine delivers them ([`Blanks::Found`]): they count none, and what
//! they measure is what a person gets, the interrupt turned on again by
//! the first frame after a rest included.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of a device's node opened and closed, its mask named until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use atomos_frametrace::marker::Marker;
use atomos_frametrace::tracefs::{self, Tracefs};
use atomos_journal::message::compositor::says_input_device_taken;
use atomos_node::journal::file::Entry;
use atomos_session_driver::input::{self, Maker, TOUCHPAD_HEIGHT, TOUCHPAD_WIDTH};
use atomos_syscall::event::epoll::{self, EventFlags, Events};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::io;
use atomos_syscall::malformed::Unreadable;
use atomos_syscall::time::{
    self, ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall::uinput::{BUTTON_LEFT, Description, Emitter, Event};
use atomos_syscall_process::Errno;

use crate::journal_reader::{self, Journals, Waited};
use crate::machine::Machine;
use crate::pace::Pace;
use crate::session::{self, COMPOSITOR};
use crate::teardown::Undo;

/// How long a device is given to be taken by the compositor.
pub const ATTACHING: Duration = Duration::from_secs(10);

/// How often another desktop's compositor's descriptors are looked at
/// while a device waits to be taken ([`Source::Descriptors`]).
pub const POLL: Duration = Duration::from_millis(20);

/// The trace's buffer a CPU, in KiB: 8 MiB, room for a minute of the
/// display's events -- a run of the latency claims takes seconds.
pub const BUFFER_KIB: u32 = 8_192;

/// The most a recording's buffer is given a CPU, in KiB: 40 MiB, five
/// minutes of the display's events ([`BUFFER_KIB`] a minute). Every CPU
/// has its buffer, so that a longer recording would hold a laptop's
/// memory by the gigabyte; one longer than its buffer holds says so, by
/// the events its trace lost.
pub const LONGEST_BUFFER_KIB: u32 = 5 * BUFFER_KIB;

/// The buffer a CPU, in KiB, a recording of `seconds` is given:
/// [`BUFFER_KIB`] for each minute begun, at most [`LONGEST_BUFFER_KIB`].
#[must_use]
pub const fn buffer_for(seconds: u32) -> u32 {
    let minutes = seconds.div_ceil(60);
    let kib = BUFFER_KIB.saturating_mul(if minutes == 0 { 1 } else { minutes });
    if kib > LONGEST_BUFFER_KIB {
        LONGEST_BUFFER_KIB
    } else {
        kib
    }
}

/// DRM's delay before an unused vblank interrupt goes off, in ms: 0
/// keeps it on, a negative one takes it off at once.
pub const VBLANK_OFF_DELAY: &str = "/sys/module/drm/parameters/vblankoffdelay";

/// A pointer's step, in its units: four counts, as a slow hand moves.
pub const POINTER_STEP: i32 = 4;

/// A finger's step on the touchpad, in its units: 2 mm.
pub const TOUCHPAD_STEP: i32 = 24;

/// The finger's moves made before the measured ones, so that libinput's
/// touch is begun and its motion history filled.
pub const TOUCHPAD_WARMING: u32 = 5;

/// The device a claim injects with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// The virtual pointer.
    Pointer,
    /// The virtual touchpad.
    Touchpad,
}

impl Device {
    /// The word it is said with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pointer => "pointer",
            Self::Touchpad => "touchpad",
        }
    }
}

atomos_error::error! {
    /// Why the session was not driven.
    #[derive(Debug)]
    pub enum Error {
        /// The frame recorder failed.
        #[error("the kernel's frame recorder failed")]
        Recorder(#[from] tracefs::Error),
        /// The vblank interrupt could not be kept on for the recording: its
        /// delay could not be read or written.
        #[error("the vblank interrupt could not be kept on for the recording")]
        NotKeptOn(#[from] crate::machine::Error),
        /// The vblank interrupt's delay, kept 0 for a recording, could not be
        /// written back: the machine is left with the interrupt on until it is.
        #[error(
            "the vblank interrupt's delay could not be written back to {found} ({}): it stays on",
            VBLANK_OFF_DELAY
        )]
        LeftOn {
            /// The delay the recording found.
            found: i64,
            /// Why it could not be written.
            #[source]
            source: crate::machine::Error,
        },
        /// The injector failed.
        #[error("the injector failed")]
        Injector(#[from] input::Error),
        /// sysfs names no event node for the device.
        #[error("/sys/class/input/{0} names no event node")]
        NoNode(String),
        /// No compositor said it took the device in time.
        #[error("no compositor said it took {node} within {bound:?}")]
        Unread {
            /// The node.
            node: String,
            /// How long it was waited for: [`ATTACHING`] on a machine.
            bound: Duration,
        },
        /// The machine's journal, which says whether a compositor took the
        /// device, could not be read.
        #[error("whether a compositor took the device is not known")]
        Journal(#[from] journal_reader::Error),
        /// No compositor said it took the device in time, and some of the
        /// journal that would say so could not be read.
        #[error(
            "whether a compositor took {node} is not known: none said so within {bound:?}, and the journal could not be read whole: {}",
            unread.join("; ")
        )]
        Unreadable {
            /// The node.
            node: String,
            /// How long it was waited for.
            bound: Duration,
            /// What could not be read, a line each.
            unread: Vec<String>,
        },
        /// A step or a key was asked of no device.
        #[error("no device is attached")]
        Detached,
        /// The monotonic clock was not read, or its wait not made.
        #[error("the monotonic clock's {what} failed")]
        Clock {
            /// What of it.
            what: &'static str,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// A folder's listing could not be heard.
        #[error("{} could not be watched", path.display())]
        Watched {
            /// The folder.
            path: PathBuf,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// What the watched folder's watch told could not be read: the
        /// kernel's answer to the read, or events it told that are not whole.
        #[error("what the watched folder's watch told could not be read")]
        Unheard(#[source] Unreadable),
        /// A listing was waited for with nothing watched.
        #[error("no folder is watched")]
        Unwatched,
    }
}

impl Error {
    /// Whether what the claim needs is not there -- no `/dev/uinput` to make
    /// a device by, no compositor that takes one -- so that the claim is
    /// unmet rather than its run invalid (decision 0263).
    #[must_use]
    pub const fn absent(&self) -> bool {
        matches!(
            self,
            Self::Injector(input::Error::Opened { .. }) | Self::Unread { .. } | Self::NotKeptOn(_)
        )
    }
}

/// What every claim that injects does to the machine.
pub trait Drive {
    /// The attached devices taken away, each letting go first of every key
    /// and button it holds -- a finger on the touchpad lifted.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] where something held was not let go.
    fn detach(&mut self) -> Result<(), Error>;

    /// A wait of `duration`.
    fn pause(&mut self, duration: Duration);
}

/// What a claim that moves the pointer does to the machine.
pub trait Pointing: Drive {
    /// `device` made and taken by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`], [`Error::Unread`] or
    /// [`Error::Journal`].
    fn attach(&mut self, device: Device) -> Result<String, Error>;

    /// The attached device's step `index`: back and forth about where it
    /// began, each step to a place the one before it was not, so that every
    /// step is an event the kernel passes on.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn step(&mut self, index: u32) -> Result<(), Error>;
}

/// The virtual pointer attached through `drive`, moved `motions` times
/// `gap` apart and taken away, so that the compositor draws and shows it
/// ([`crate::claims::gpu`], [`crate::claims::cursor`]). Where that failed,
/// the claim's verdict and why: unmet where what it needs is not there
/// ([`Error::absent`]), the run invalid otherwise.
///
/// # Errors
///
/// The verdict and the reason, as above.
pub fn pointer_moved(
    drive: &mut impl Pointing,
    motions: u32,
    gap: Duration,
) -> Result<(), (crate::record::Verdict, String)> {
    use crate::record::Verdict;
    if let Err(error) = drive.attach(Device::Pointer) {
        let verdict = if error.absent() {
            Verdict::Unmet
        } else {
            Verdict::Invalid
        };
        return Err((
            verdict,
            format!(
                "the virtual pointer was not attached: {}",
                atomos_error::said(&error)
            ),
        ));
    }
    let stepped = (0..motions).try_for_each(|index| {
        drive.pause(gap);
        drive.step(index)
    });
    let detached = drive.detach();
    stepped.and(detached).map_err(|error| {
        (
            Verdict::Invalid,
            format!(
                "the pointer's motions were not injected: {}",
                atomos_error::said(&error)
            ),
        )
    })
}

/// What a claim that plays a touchpad's gestures does to the machine.
pub trait Touching: Drive {
    /// The touchpad made and taken by the compositor, no finger on it yet:
    /// its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`], [`Error::Unread`] or
    /// [`Error::Journal`].
    fn attach_touchpad(&mut self) -> Result<String, Error>;

    /// A frame of the touchpad's fingers, `events`, sent.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn touch(&mut self, events: &[Event]) -> Result<(), Error>;
}

/// What a claim that presses keys does to the machine.
pub trait Typing: Drive {
    /// The keyboard made and taken by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`], [`Error::Unread`] or
    /// [`Error::Journal`].
    fn attach_keyboard(&mut self) -> Result<String, Error>;

    /// The keyboard's key `code` pressed, or let go.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error>;
}

/// What a claim that places the pointer on a pixel and holds its button
/// does to the machine.
pub trait Placing: Drive {
    /// The placing pointer made over a logical space `width` by `height`
    /// and taken by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`], [`Error::Unread`] or
    /// [`Error::Journal`].
    fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, Error>;

    /// The placing pointer put at the logical pixel `x`, `y`.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn place(&mut self, x: i32, y: i32) -> Result<(), Error>;

    /// Its left button pressed, or let go.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn hold(&mut self, pressed: bool) -> Result<(), Error>;
}

/// Which of the devices on the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnScreen {
    /// The touch screen.
    Touch,
    /// The pen.
    Pen,
}

/// What a claim that touches the screen and draws on it with a pen does
/// to the machine.
pub trait Drawing: Drive {
    /// The touch screen and the pen made over a logical space `width` by
    /// `height` and taken by the compositor: their event nodes.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`], [`Error::Unread`] or
    /// [`Error::Journal`].
    fn attach_screen(&mut self, width: u32, height: u32) -> Result<(String, String), Error>;

    /// A frame of `device`, `events`, sent.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] or [`Error::Detached`].
    fn draw(&mut self, device: OnScreen, events: &[Event]) -> Result<(), Error>;
}

/// What a claim that times its steps by the display's blanks does: reads
/// the trace recorded so far, in which the blanks are, and the monotonic
/// clock they are stamped by (DRM's, the trace's `mono`), and waits for a
/// moment of that clock.
pub trait Timing: Recording {
    /// The trace as far as it is recorded, its stop not in it.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`].
    fn so_far(&mut self) -> Result<String, Error>;

    /// The monotonic clock now, in nanoseconds.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`].
    fn monotonic_ns(&mut self) -> Result<i64, Error>;

    /// A wait until the monotonic clock reads `at_ns`: at once where it
    /// has.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`].
    fn wait_until(&mut self, at_ns: i64) -> Result<(), Error>;
}

/// What a claim that waits for a program to list a folder does.
pub trait Watching {
    /// `folder` watched from now on: the listings it is opened and closed
    /// for, by any program, are heard.
    ///
    /// # Errors
    ///
    /// [`Error::Watched`].
    fn watch(&mut self, folder: &Path) -> Result<(), Error>;

    /// Whether a listing of the watched folder -- the folder opened, then
    /// closed -- was heard since it was watched or since the last listing
    /// this answered for, waiting at most `within` for one.
    ///
    /// # Errors
    ///
    /// [`Error::Unwatched`], or [`Error::Watched`] where the watch could
    /// not be read.
    fn listed(&mut self, within: Duration) -> Result<bool, Error>;
}

/// Which blanks a recording holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blanks {
    /// Those the machine's vblank interrupt delivers as it is set: what a
    /// person's machine does, for a measure of what they get.
    Found,
    /// Every one: the interrupt kept on for the recording's span, decision
    /// 0225's precondition for counting dropped frames.
    Every,
}

/// What a claim that injects and records the frames does to the machine.
pub trait Recording: Drive {
    /// The frame recorder started, holding `blanks`.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`]; for [`Blanks::Every`] [`Error::NotKeptOn`],
    /// or [`Error::LeftOn`] where the recorder failed and the delay
    /// could not be written back either.
    fn record(&mut self, blanks: Blanks) -> Result<(), Error>;

    /// The frame recorder started as [`Self::record`] starts it, its
    /// buffer `_kib` a CPU where the recorder has one to size: a recording
    /// of minutes outgrows [`BUFFER_KIB`] ([`buffer_for`]).
    ///
    /// # Errors
    ///
    /// As [`Self::record`].
    fn record_for(&mut self, blanks: Blanks, _kib: u32) -> Result<(), Error> {
        self.record(blanks)
    }

    /// `marker` written into the recording.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`].
    fn mark(&mut self, marker: &Marker) -> Result<(), Error>;

    /// The recording stopped and taken away, and its trace.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`] where the trace was not read, [`Error::LeftOn`]
    /// where the vblank interrupt's delay was not written back.
    fn recorded(&mut self) -> Result<String, Error>;
}

/// The touchpad's step `index`: its finger's offset from where it went
/// down, `step` out on an even index and back on an odd one -- never where
/// the step before it was, as long as the indices follow on: the kernel
/// passes on no absolute value that did not change, so a step to the same
/// place would be no event at all.
#[must_use]
pub const fn offset(index: u32, step: i32) -> i32 {
    if index.is_multiple_of(2) { step } else { 0 }
}

/// The pointer's step `index`: `step` one way on an even index, back on
/// an odd one, so that it stays where it was.
#[must_use]
pub const fn motion(index: u32, step: i32) -> i32 {
    if index.is_multiple_of(2) { step } else { -step }
}

/// The node `/dev/input/eventN` of the input device `system_name`
/// (`inputN`), as sysfs names it under `/sys/class/input/<system_name>`.
#[must_use]
pub fn event_node(machine: &Machine, system_name: &str) -> Option<String> {
    machine
        .names(&format!("/sys/class/input/{system_name}"))
        .into_iter()
        .find(|name| name.starts_with("event"))
        .map(|name| format!("/dev/input/{name}"))
}

/// Whether a compositor of `machine`'s session holds `node` open.
#[must_use]
pub fn compositor_reads(machine: &Machine, node: &str) -> bool {
    session::compositors(machine).into_iter().any(|pid| {
        let descriptors = format!("/proc/{pid}/fd");
        machine.names(&descriptors).into_iter().any(|descriptor| {
            std::fs::read_link(machine.path(&format!("{descriptors}/{descriptor}")))
                .is_ok_and(|target| target.as_os_str() == node)
        })
    })
}

/// Where the word that the session's compositor took a device is read
/// from (decision 0263, amendment of 2026-12-27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// atomos's compositor's entry `input-device-taken` in the machine's
    /// journal, said once libinput read the device (amendment of
    /// 2026-12-26).
    Journal,
    /// Another desktop's compositor holding the device's node open, its
    /// descriptors looked at every [`POLL`]: GNOME's shell, which says no
    /// such entry (amendment of 2026-12-24).
    Descriptors,
}

impl Source {
    /// The source that answers on `machine`'s session: another desktop's
    /// compositor's descriptors where one of them runs it and atomos's
    /// compositor does not, and the journal everywhere else -- where
    /// atomos's runs, and where none runs, so that a session with no
    /// compositor is said to have taken nothing.
    #[must_use]
    pub fn answering(machine: &Machine) -> Self {
        let another = session::COMPOSITORS
            .iter()
            .filter(|(program, _)| *program != COMPOSITOR)
            .any(|(program, _)| !session::running(machine, program).is_empty());
        if another && session::running(machine, COMPOSITOR).is_empty() {
            Self::Descriptors
        } else {
            Self::Journal
        }
    }
}

/// What the compositor says of the devices it takes: the seam the
/// attaching is tested through.
pub trait Told {
    /// Where what the compositor says is heard from: the moment listened
    /// from, or why it cannot be heard.
    type Listening;

    /// Listens from now on: what a compositor says after this is heard,
    /// and nothing it said before. Where it cannot be heard is said by
    /// [`Told::taken`], once the device is made -- so that a machine
    /// without `/dev/uinput` is still said to lack it.
    fn listen(&mut self) -> Self::Listening;

    /// Returns once a compositor of the session said, since `listening`,
    /// that it took the device `name` at `node`, or [`Error::Unread`] once
    /// [`ATTACHING`] passed without it.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`]; [`Error::Unreadable`] where some of the journal
    /// could not be read meanwhile; [`Error::Journal`] where it could not
    /// be listened to or waited for.
    fn taken(&mut self, listening: Self::Listening, name: &str, node: &str) -> Result<(), Error>;
}

/// The session of a machine, its compositor's word that it took a device
/// read from the [`Source`] that answers there, for at most `bound`
/// ([`ATTACHING`] on a machine): the machine's journal as journald writes
/// it, or another desktop's compositor's descriptors, looked at by `pace`.
#[derive(Debug, Clone, Copy)]
pub struct Session<'a, P: Pace> {
    machine: &'a Machine,
    bound: Duration,
    pace: P,
}

impl<'a, P: Pace> Session<'a, P> {
    /// The session of `machine`, waited for at most `bound`, its
    /// descriptors' looks paced by `pace`.
    #[must_use]
    pub const fn of(machine: &'a Machine, bound: Duration, pace: P) -> Self {
        Self {
            machine,
            bound,
            pace,
        }
    }

    /// Returns once the journal `listening` says the device `name` at
    /// `node` taken by atomos's compositor.
    fn journaled(
        &self,
        listening: Result<Journals, journal_reader::Error>,
        name: &str,
        node: &str,
    ) -> Result<(), Error> {
        let bound = self.bound;
        let Waited { entry, unread } =
            listening?.first(&|entry| says_taken(entry, name, node), bound)?;
        let node = node.to_owned();
        let unsaid = if unread.is_empty() {
            Error::Unread { node, bound }
        } else {
            Error::Unreadable {
                node,
                bound,
                unread,
            }
        };
        entry.map(drop).ok_or(unsaid)
    }

    /// Returns once another desktop's compositor holds `node` open.
    fn held(&mut self, node: &str) -> Result<(), Error> {
        let mut waited = Duration::ZERO;
        while !compositor_reads(self.machine, node) {
            if waited >= self.bound {
                return Err(Error::Unread {
                    node: node.to_owned(),
                    bound: self.bound,
                });
            }
            self.pace.pause(POLL);
            waited += POLL;
        }
        Ok(())
    }
}

impl<P: Pace> Told for Session<'_, P> {
    type Listening = Result<Journals, journal_reader::Error>;

    fn listen(&mut self) -> Self::Listening {
        Journals::from_now(self.machine)
    }

    fn taken(&mut self, listening: Self::Listening, name: &str, node: &str) -> Result<(), Error> {
        match Source::answering(self.machine) {
            Source::Journal => self.journaled(listening, name, node),
            Source::Descriptors => self.held(node),
        }
    }
}

/// Whether `entry` says the device `name` at `node` taken by a compositor:
/// the catalogue's `input-device-taken`, said by a process that runs the
/// compositor's program (journald's `_EXE`), its fields naming the device
/// and its node.
#[must_use]
pub fn says_taken(entry: &Entry, name: &str, node: &str) -> bool {
    entry.field("_EXE") == Some(COMPOSITOR.as_bytes())
        && says_input_device_taken(|field| entry.field(field), name, node)
}

/// The devices a machine is driven by, and what they hold.
#[derive(Debug)]
struct Devices<E> {
    attached: Option<(Device, E)>,
    keyboard: Option<E>,
    placing: Option<E>,
    /// The touch screen and the pen.
    screen: Option<(E, E)>,
    /// The keyboard's keys held, in the order they were pressed.
    keys_held: Vec<u16>,
    /// Whether the placing pointer's button is held.
    button_held: bool,
}

impl<E: Emitter> Devices<E> {
    /// Every device taken away, each letting go first of what it holds:
    /// every key, the newest first, and the button, each whatever the one
    /// before it answered, then the touch screen's finger and the pen
    /// lifted, then the touchpad's finger lifted; the first refusal is
    /// said.
    fn let_go(&mut self) -> Result<(), Error> {
        let mut let_go: Result<(), Error> = Ok(());
        if let Some(keyboard) = self.keyboard.take() {
            for code in std::mem::take(&mut self.keys_held).into_iter().rev() {
                let_go = let_go.and(
                    keyboard
                        .emit(&input::key(code, false))
                        .map_err(input::Error::Sent)
                        .map_err(Error::from),
                );
            }
        }
        if let Some(placing) = self.placing.take()
            && std::mem::take(&mut self.button_held)
        {
            let_go = let_go.and(
                placing
                    .emit(&input::key(BUTTON_LEFT, false))
                    .map_err(input::Error::Sent)
                    .map_err(Error::from),
            );
        }
        if let Some((touch, pen)) = self.screen.take() {
            let_go = let_go
                .and(
                    touch
                        .emit(&input::screen_touch_lifted())
                        .map_err(input::Error::Sent)
                        .map_err(Error::from),
                )
                .and(
                    pen.emit(&input::pen(false, false, (0, 0), 0))
                        .map_err(input::Error::Sent)
                        .map_err(Error::from),
                );
        }
        let lifted = match self.attached.take() {
            Some((Device::Touchpad, made)) => made
                .emit(&input::touch_ended())
                .map_err(input::Error::Sent)
                .map_err(Error::from),
            _ => Ok(()),
        };
        let_go.and(lifted)
    }
}

/// `devices`, locked; a holder that panicked left what they hold counted.
fn locked<E>(devices: &Mutex<Devices<E>>) -> MutexGuard<'_, Devices<E>> {
    devices.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The machine driven: its tracefs, its devices made by `maker`, its
/// waits by `pace`, and what its compositor said of them by `told`; the
/// keys and the button it holds, which it lets go on every way out, and
/// the folder it watches.
#[derive(Debug)]
pub struct Hardware<'a, M: Maker, P: Pace, T: Told = Session<'a, P>> {
    machine: &'a Machine,
    tracefs: Tracefs,
    maker: M,
    pace: P,
    told: T,
    /// The devices, shared with the undo that lets them go.
    devices: Arc<Mutex<Devices<M::Made>>>,
    /// Lets go of what the devices hold as the machine is dropped, and as
    /// a stopping signal ends the program.
    _undo: Undo,
    /// The inotify descriptor of the watched folder, and the epoll
    /// instance it is waited on through.
    watched: Option<Watch>,
    /// The vblank interrupt's delay found before a recording that set it
    /// to 0, to be written back after it.
    off_delay: Option<i64>,
}

/// A folder watched: its inotify descriptor, the epoll instance its
/// events are waited for through, what was heard of it and not yet
/// answered for, and where it is.
#[derive(Debug)]
struct Watch {
    inotify: OwnedFd,
    epoll: OwnedFd,
    heard: Heard,
    folder: PathBuf,
}

/// What a watched folder's events said of its listings: whether it is
/// open now, and how many listings ended unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Heard {
    /// The folder's openings not yet closed.
    pub open: u32,
    /// Its listings ended -- an opening closed -- not yet answered for.
    pub listings: u32,
}

impl Heard {
    /// What `told`, events read of a watched folder's inotify descriptor,
    /// add: an opening of the folder itself -- an event without a name --
    /// counted open, its closing a listing ended. Events of the files
    /// within it, which name them, are passed over.
    #[must_use]
    pub fn after(mut self, told: &[inotify::Event]) -> Self {
        for event in told.iter().filter(|event| event.name.is_none()) {
            if event.mask.contains(inotify::EventFlags::OPEN) {
                self.open = self.open.saturating_add(1);
            }
            if event.mask.contains(inotify::EventFlags::CLOSE_NOWRITE) && self.open > 0 {
                self.open -= 1;
                self.listings = self.listings.saturating_add(1);
            }
        }
        self
    }
}

/// `nanoseconds` of the monotonic clock as the kernel takes a moment.
const fn moment(nanoseconds: i64) -> Timespec {
    let nanoseconds = if nanoseconds < 1 { 1 } else { nanoseconds };
    Timespec {
        tv_sec: nanoseconds / 1_000_000_000,
        tv_nsec: nanoseconds % 1_000_000_000,
    }
}

impl<'a, M: Maker, P: Pace + Clone> Hardware<'a, M, P>
where
    M::Made: Send + 'static,
{
    /// `machine` driven by `maker` and `pace`, what its compositor said read
    /// from its session for at most [`ATTACHING`].
    pub fn new(machine: &'a Machine, maker: M, pace: P) -> Self {
        let session = Session::of(machine, ATTACHING, pace.clone());
        Self::told_by(machine, maker, pace, session)
    }
}

impl<'a, M: Maker, P: Pace, T: Told> Hardware<'a, M, P, T>
where
    M::Made: Send + 'static,
{
    /// `machine` driven by `maker` and `pace`, what its compositor said
    /// read by `told`.
    pub fn told_by(machine: &'a Machine, maker: M, pace: P, told: T) -> Self {
        let devices = Arc::new(Mutex::new(Devices {
            attached: None,
            keyboard: None,
            placing: None,
            screen: None,
            keys_held: Vec::new(),
            button_held: false,
        }));
        let shared = Arc::clone(&devices);
        Self {
            machine,
            tracefs: Tracefs::new(machine.path(tracefs::ROOT)),
            maker,
            pace,
            told,
            devices,
            // Nothing is said of a release refused on the way out: the
            // kernel lets go of the keys as it takes the device away.
            _undo: Undo::registered(move || drop(locked(&shared).let_go())),
            watched: None,
            off_delay: None,
        }
    }

    /// Where the machine's tracefs is.
    #[must_use]
    pub fn tracefs_root(&self) -> PathBuf {
        self.machine.path(tracefs::ROOT)
    }

    /// The devices, locked.
    fn devices(&self) -> MutexGuard<'_, Devices<M::Made>> {
        locked(&self.devices)
    }

    /// The keys and the button the devices hold pressed: the keyboard's,
    /// the newest last, then the placing pointer's.
    #[must_use]
    pub fn held(&self) -> Vec<u16> {
        let devices = self.devices();
        let mut held = devices.keys_held.clone();
        if devices.button_held {
            held.push(BUTTON_LEFT);
        }
        held
    }

    /// The device `description` describes, made and taken by the
    /// compositor -- as it said once listened to from just before the
    /// device was made -- and its event node.
    fn made(&mut self, description: &Description) -> Result<(M::Made, String), Error> {
        let listening = self.told.listen();
        let made = self.maker.make(description)?;
        let system_name = made.system_name().map_err(input::Error::Named)?;
        let node = event_node(self.machine, &system_name).ok_or(Error::NoNode(system_name))?;
        self.told.taken(listening, &description.name, &node)?;
        Ok((made, node))
    }
}

impl<M: Maker, P: Pace, T: Told> Hardware<'_, M, P, T> {
    /// The vblank interrupt kept on for a recording: its delay written 0
    /// where it is not, the value found kept to be written back.
    fn blanks_kept(&mut self) -> Result<(), Error> {
        let found = self.machine.integer(VBLANK_OFF_DELAY)?;
        if found != 0 {
            self.machine.write(VBLANK_OFF_DELAY, "0")?;
            self.off_delay = Some(found);
        }
        Ok(())
    }

    /// The vblank interrupt's delay written back as a recording found it.
    fn blanks_let_go(&mut self) -> Result<(), Error> {
        match self.off_delay.take() {
            Some(found) => self
                .machine
                .write(VBLANK_OFF_DELAY, &found.to_string())
                .map_err(|source| Error::LeftOn { found, source }),
            None => Ok(()),
        }
    }
}

impl<M: Maker, P: Pace, T: Told> Drive for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn detach(&mut self) -> Result<(), Error> {
        self.watched = None;
        self.devices().let_go()
    }

    fn pause(&mut self, duration: Duration) {
        self.pace.pause(duration);
    }
}

impl<M: Maker, P: Pace, T: Told> Pointing for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn attach(&mut self, device: Device) -> Result<String, Error> {
        let description = match device {
            Device::Pointer => input::pointer_description(),
            Device::Touchpad => input::touchpad_description(),
        };
        let (made, node) = self.made(&description)?;
        if device == Device::Touchpad {
            made.emit(&input::touch_begun(
                1,
                TOUCHPAD_WIDTH / 2,
                TOUCHPAD_HEIGHT / 2,
            ))
            .map_err(input::Error::Sent)?;
        }
        self.devices().attached = Some((device, made));
        Ok(node)
    }

    fn step(&mut self, index: u32) -> Result<(), Error> {
        let devices = self.devices();
        let (device, made) = devices.attached.as_ref().ok_or(Error::Detached)?;
        let events = match device {
            Device::Pointer => input::motion(motion(index, POINTER_STEP), 0),
            Device::Touchpad => input::touch_moved(
                TOUCHPAD_WIDTH / 2 + offset(index, TOUCHPAD_STEP),
                TOUCHPAD_HEIGHT / 2,
            ),
        };
        Ok(made.emit(&events).map_err(input::Error::Sent)?)
    }
}

impl<M: Maker, P: Pace, T: Told> Touching for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn attach_touchpad(&mut self) -> Result<String, Error> {
        let (made, node) = self.made(&input::touchpad_description())?;
        self.devices().attached = Some((Device::Touchpad, made));
        Ok(node)
    }

    fn touch(&mut self, events: &[Event]) -> Result<(), Error> {
        let devices = self.devices();
        let (_, made) = devices.attached.as_ref().ok_or(Error::Detached)?;
        Ok(made.emit(events).map_err(input::Error::Sent)?)
    }
}

impl<M: Maker, P: Pace, T: Told> Typing for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn attach_keyboard(&mut self) -> Result<String, Error> {
        let (made, node) = self.made(&input::keyboard_description())?;
        self.devices().keyboard = Some(made);
        Ok(node)
    }

    fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error> {
        let mut devices = self.devices();
        let keyboard = devices.keyboard.as_ref().ok_or(Error::Detached)?;
        keyboard
            .emit(&input::key(code, pressed))
            .map_err(input::Error::Sent)?;
        devices.keys_held.retain(|held| *held != code);
        if pressed {
            devices.keys_held.push(code);
        }
        Ok(())
    }
}

impl<M: Maker, P: Pace, T: Told> Placing for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn attach_placing(&mut self, width: u32, height: u32) -> Result<String, Error> {
        let (made, node) = self.made(&input::placing_description(width, height))?;
        self.devices().placing = Some(made);
        Ok(node)
    }

    fn place(&mut self, x: i32, y: i32) -> Result<(), Error> {
        let devices = self.devices();
        let placing = devices.placing.as_ref().ok_or(Error::Detached)?;
        Ok(placing
            .emit(&input::placed(x, y))
            .map_err(input::Error::Sent)?)
    }

    fn hold(&mut self, pressed: bool) -> Result<(), Error> {
        let mut devices = self.devices();
        let placing = devices.placing.as_ref().ok_or(Error::Detached)?;
        placing
            .emit(&input::key(BUTTON_LEFT, pressed))
            .map_err(input::Error::Sent)?;
        devices.button_held = pressed;
        Ok(())
    }
}

impl<M: Maker, P: Pace, T: Told> Drawing for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn attach_screen(&mut self, width: u32, height: u32) -> Result<(String, String), Error> {
        let (touch, touch_node) = self.made(&input::touchscreen_description(width, height))?;
        let (pen, pen_node) = self.made(&input::pen_description(width, height))?;
        self.devices().screen = Some((touch, pen));
        Ok((touch_node, pen_node))
    }

    fn draw(&mut self, device: OnScreen, events: &[Event]) -> Result<(), Error> {
        let devices = self.devices();
        let (touch, pen) = devices.screen.as_ref().ok_or(Error::Detached)?;
        let made = match device {
            OnScreen::Touch => touch,
            OnScreen::Pen => pen,
        };
        Ok(made.emit(events).map_err(input::Error::Sent)?)
    }
}

/// [`Error::Clock`] of `what`, as the kernel answered.
fn clock(what: &'static str) -> impl FnOnce(Errno) -> Error {
    move |source| Error::Clock { what, source }
}

/// [`Error::Watched`] of the folder at `path`, as the kernel answered.
fn watched(path: &Path) -> impl Fn(Errno) -> Error + '_ {
    move |source| Error::Watched {
        path: path.to_path_buf(),
        source,
    }
}

impl<M: Maker, P: Pace, T: Told> Timing for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn so_far(&mut self) -> Result<String, Error> {
        Ok(self.tracefs.so_far()?)
    }

    fn monotonic_ns(&mut self) -> Result<i64, Error> {
        let now = time::clock_gettime(ClockId::Monotonic).map_err(clock("reading"))?;
        Ok(now
            .tv_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(now.tv_nsec))
    }

    fn wait_until(&mut self, at_ns: i64) -> Result<(), Error> {
        // A timer of the clock's own, read once it expired: a sleep's
        // length would end by the timer slack of the thread, an absolute
        // expiry ends at the moment (measurement 0137).
        let timer = time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty())
            .map_err(clock("timer"))?;
        time::timerfd_settime(
            &timer,
            TimerfdTimerFlags::ABSTIME,
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: moment(at_ns),
            },
        )
        .map_err(clock("timer's setting"))?;
        // The count of expiries, eight bytes: a read of the timer gives
        // them whole or not at all (timerfd_create(2)).
        let mut expiries = [0_u8; 8];
        io::retry_on_intr(|| io::read(&timer, &mut expiries)).map_err(clock("wait"))?;
        Ok(())
    }
}

impl<M: Maker, P: Pace, T: Told> Watching for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn watch(&mut self, folder: &Path) -> Result<(), Error> {
        let path = self.machine.path(&folder.to_string_lossy());
        let failed = watched(&path);
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of a device's node opened and closed, granted until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let inotify = inotify::init(CreateFlags::NONBLOCK).map_err(&failed)?;
        inotify::add_watch(
            &inotify,
            path.as_path(),
            WatchFlags::OPEN | WatchFlags::CLOSE_NOWRITE,
        )
        .map_err(&failed)?;
        let epoll = epoll::create().map_err(&failed)?;
        epoll::add(
            &epoll,
            &inotify,
            epoll::Event {
                flags: EventFlags::IN,
                data: 0,
            },
        )
        .map_err(&failed)?;
        self.watched = Some(Watch {
            inotify,
            epoll,
            heard: Heard::default(),
            folder: path.clone(),
        });
        Ok(())
    }

    fn listed(&mut self, within: Duration) -> Result<bool, Error> {
        let watch = self.watched.as_mut().ok_or(Error::Unwatched)?;
        let folder = watch.folder.clone();
        let failed = watched(&folder);
        let mut events = Events::with_capacity(1);
        let mut left = within;
        loop {
            if watch.heard.listings > 0 {
                watch.heard.listings -= 1;
                return Ok(true);
            }
            let began = std::time::Instant::now();
            let ready = epoll::wait(&watch.epoll, &mut events, Some(&Timespec::from(left)))
                .map_err(&failed)?;
            if ready > 0 {
                let mut bytes = vec![0_u8; 4_096];
                let told =
                    inotify::read_events(&watch.inotify, &mut bytes).map_err(Error::Unheard)?;
                watch.heard = watch.heard.after(&told);
            }
            let spent = began.elapsed();
            if spent >= left && watch.heard.listings == 0 {
                return Ok(false);
            }
            left = left.saturating_sub(spent);
        }
    }
}

impl<M: Maker, P: Pace, T: Told> Recording for Hardware<'_, M, P, T>
where
    M::Made: Send + 'static,
{
    fn record(&mut self, blanks: Blanks) -> Result<(), Error> {
        self.record_for(blanks, BUFFER_KIB)
    }

    fn record_for(&mut self, blanks: Blanks, kib: u32) -> Result<(), Error> {
        let kept = match blanks {
            Blanks::Found => Ok(()),
            Blanks::Every => self.blanks_kept(),
        };
        let started = kept.and_then(|()| self.tracefs.start(kib).map_err(Error::from));
        // The failure answered is the first, unless the delay could not be
        // written back after it: a machine left changed is the graver.
        started.map_err(|failed| self.blanks_let_go().err().unwrap_or(failed))
    }

    fn mark(&mut self, marker: &Marker) -> Result<(), Error> {
        Ok(self.tracefs.mark(marker)?)
    }

    fn recorded(&mut self) -> Result<String, Error> {
        // A teardown that failed leaves the trace without its stop mark,
        // which makes it invalid where it is judged; the next start takes
        // away what it left. The vblank interrupt's delay is written back
        // whatever the trace, and a failure to is the run's.
        let trace = self.tracefs.stop().trace;
        self.blanks_let_go()?;
        Ok(trace?)
    }
}

impl<M: Maker, P: Pace, T: Told> Drop for Hardware<'_, M, P, T> {
    /// A recording left without its end -- a claim that panicked inside
    /// it -- writes the delay back all the same; there is no one left to
    /// answer a failure to.
    fn drop(&mut self) {
        let _ = self.blanks_let_go();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use atomos_frametrace::marker::{Input, Marker};
    use atomos_journal::message::compositor::{INPUT_DEVICE_TAKEN, INPUT_NAME, INPUT_NODE};
    use atomos_node::journal::file::Entry;
    use atomos_session_driver::input::{self, Maker};
    use atomos_syscall::fs::inotify;
    use atomos_syscall::malformed::Unreadable;
    use atomos_syscall::uinput::{
        BUTTON_LEFT, Description, Emitter, Event, KEY_LEFT_META, KEY_LEFT_SHIFT, KEY_TAB, Kind,
        MULTITOUCH_TRACKING_ID, RELATIVE_X,
    };
    use atomos_syscall_process::Errno;

    use super::{
        ATTACHING, BUFFER_KIB, Blanks, Device, Drawing, Drive, Error, Hardware, Heard,
        LONGEST_BUFFER_KIB, OnScreen, POINTER_STEP, Placing, Pointing, Recording, Session, Source,
        Timing, Told, Touching, Typing, VBLANK_OFF_DELAY, Watching, buffer_for, compositor_reads,
        event_node, motion, offset, says_taken,
    };
    use crate::journal_reader::{self, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::session::{COMPOSITOR, GNOME_SHELL};

    /// What the kept devices sent, frame by frame.
    type Sent = Arc<Mutex<Vec<Vec<Event>>>>;

    /// What `sent` holds now.
    fn sent_now(sent: &Sent) -> Vec<Vec<Event>> {
        sent.lock().expect("unpoisoned").clone()
    }

    /// A device that keeps what it sent, named `input9`.
    #[derive(Debug)]
    struct Kept(Sent, bool);

    impl Emitter for Kept {
        fn emit(&self, events: &[Event]) -> Result<(), Errno> {
            self.0.lock().expect("unpoisoned").push(events.to_vec());
            Ok(())
        }

        fn system_name(&self) -> Result<String, Errno> {
            if self.1 {
                Ok("input9".to_owned())
            } else {
                Err(Errno::NOTTY)
            }
        }
    }

    /// A maker of kept devices.
    #[derive(Debug, Default)]
    struct Keeping(Sent, bool, Log);

    impl Maker for Keeping {
        type Made = Kept;

        fn make(&self, description: &Description) -> Result<Kept, input::Error> {
            self.2
                .borrow_mut()
                .push(format!("make {}", description.name));
            Ok(Kept(Arc::clone(&self.0), !self.1))
        }
    }

    /// A clock that counts the pauses made of it.
    #[derive(Debug, Clone, Default)]
    struct Counting {
        pauses: u32,
    }

    impl Pace for Counting {
        fn now(&mut self) -> i64 {
            0
        }

        fn pause(&mut self, _duration: Duration) {
            self.pauses += 1;
        }
    }

    /// What was asked of the maker and of the compositor, in order.
    type Log = Rc<RefCell<Vec<String>>>;

    /// A compositor that said it took every device, or none: what it was
    /// asked goes into the log, with how many frames the devices had sent
    /// by then.
    #[derive(Debug)]
    struct Saying {
        takes: bool,
        sent: Sent,
        log: Log,
    }

    impl Told for Saying {
        type Listening = ();

        fn listen(&mut self) {
            self.log.borrow_mut().push("listen".to_owned());
        }

        fn taken(&mut self, (): (), name: &str, node: &str) -> Result<(), Error> {
            self.log.borrow_mut().push(format!(
                "taken {name} {node} after {} frames",
                self.sent.lock().expect("unpoisoned").len()
            ));
            if self.takes {
                Ok(())
            } else {
                Err(Error::Unread {
                    node: node.to_owned(),
                    bound: ATTACHING,
                })
            }
        }
    }

    /// The machine driven by kept devices that send into `sent`, and a
    /// compositor that takes them where `takes`: what was asked of them.
    fn driven<'a>(
        machine: &'a Machine,
        sent: &Sent,
        takes: bool,
    ) -> (Hardware<'a, Keeping, Counting, Saying>, Log) {
        let log = Log::default();
        let hardware = Hardware::told_by(
            machine,
            Keeping(Arc::clone(sent), false, Rc::clone(&log)),
            Counting::default(),
            Saying {
                takes,
                sent: Arc::clone(sent),
                log: Rc::clone(&log),
            },
        );
        (hardware, log)
    }

    /// What is asked to attach the device `name`, which gets the node
    /// event21: the compositor listened to before it is made, and asked
    /// for its word before any frame is sent.
    fn asked_once(name: &str) -> Vec<String> {
        vec![
            "listen".to_owned(),
            format!("make {name}"),
            format!("taken {name} /dev/input/event21 after 0 frames"),
        ]
    }

    /// A machine whose device input9 has the node event21.
    fn machine() -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/input/input9/event21")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/input/input9/capabilities"))
            .expect("laid out");
        (directory, machine)
    }

    #[test]
    fn a_device_s_node_is_the_event_directory_sysfs_names_beneath_it() {
        let (_directory, machine) = machine();
        assert_eq!(
            event_node(&machine, "input9").as_deref(),
            Some("/dev/input/event21")
        );
        assert_eq!(event_node(&machine, "input10"), None);
    }

    /// The pointer is made, and stepped only once the compositor said it
    /// took it, after it was made.
    ///
    /// Verifies: M22.425, decision 0263's amendment of 2026-12-26.
    /// Technique: state-transition. Oracle: what the compositor was asked,
    /// before any step.
    #[test]
    fn a_pointer_is_attached_once_the_compositor_said_it_took_it_and_steps_back_and_forth() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let (mut hardware, asked) = driven(&machine, &sent, true);
        assert!(matches!(hardware.step(0), Err(Error::Detached)));
        assert_eq!(
            hardware.attach(Device::Pointer).expect("attached"),
            "/dev/input/event21"
        );
        assert_eq!(*asked.borrow(), asked_once("atomos session driver pointer"));
        hardware.step(0).expect("stepped");
        hardware.step(1).expect("stepped");
        hardware.pause(Duration::from_millis(1));
        hardware.detach().expect("detached");
        let sent = sent_now(&sent);
        assert_eq!(
            sent.iter()
                .map(|events| events[0].value)
                .collect::<Vec<_>>(),
            [POINTER_STEP, -POINTER_STEP]
        );
        assert!(
            sent.iter()
                .all(|events| events[0].kind == Kind::Relative && events[0].code == RELATIVE_X)
        );
        // The one pause is the claim's: the attaching made none.
        assert_eq!(hardware.pace.pauses, 1);
        assert!(matches!(hardware.step(2), Err(Error::Detached)));
    }

    /// The touchpad's finger goes down only once the compositor said it
    /// took the touchpad: a touch begun before would be lost whole.
    ///
    /// Verifies: M22.425, decision 0263's amendment of 2026-12-26.
    /// Technique: state-transition. Oracle: the frames sent, and none
    /// before the compositor was asked.
    #[test]
    fn a_touchpad_s_finger_goes_down_moves_and_is_lifted() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let (mut hardware, asked) = driven(&machine, &sent, true);
        hardware.attach(Device::Touchpad).expect("attached");
        assert_eq!(
            *asked.borrow(),
            asked_once("atomos session driver touchpad")
        );
        hardware.step(0).expect("stepped");
        hardware.step(1).expect("stepped");
        hardware.detach().expect("detached");
        let sent = sent_now(&sent);
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[0], input::touch_begun(1, 600, 400));
        assert_eq!(sent[1], input::touch_moved(624, 400));
        assert_eq!(sent[2], input::touch_moved(600, 400));
        assert_eq!(sent[3], input::touch_ended());
        assert!(
            sent[3]
                .iter()
                .any(|event| event.code == MULTITOUCH_TRACKING_ID && event.value == -1)
        );
        assert_eq!((offset(0, 24), offset(1, 24)), (24, 0));
        assert_eq!((motion(0, 4), motion(1, 4)), (4, -4));
    }

    /// The touchpad attached with no finger on it, a frame of fingers sent
    /// as it is given, and the fingers lifted as it goes; asked of no
    /// touchpad, a frame is refused.
    ///
    /// Verifies: M22.425. Technique: state-transition. Oracle: the frames
    /// asked.
    #[test]
    fn a_touchpad_attached_untouched_sends_the_frames_it_is_given() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let (mut hardware, asked) = driven(&machine, &sent, true);
        let frame = input::fingers_down(1, &[(500, 400), (700, 400)]);
        assert!(matches!(hardware.touch(&frame), Err(Error::Detached)));
        hardware.attach_touchpad().expect("attached");
        assert_eq!(
            *asked.borrow(),
            asked_once("atomos session driver touchpad")
        );
        assert!(sent_now(&sent).is_empty(), "a finger went down unasked");
        hardware.touch(&frame).expect("sent");
        hardware.detach().expect("detached");
        let sent = sent_now(&sent);
        assert_eq!(sent.as_slice(), [frame, input::touch_ended()]);
    }

    /// The touch screen and the pen attached, a frame of each sent to its
    /// own device, the finger lifted and the pen taken away as they go;
    /// asked of no screen, a frame is refused.
    ///
    /// Verifies: M22.155. Technique: state-transition. Oracle: the frames
    /// asked.
    #[test]
    fn a_touch_screen_and_a_pen_send_their_own_frames_and_leave_lifted() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let (mut hardware, asked) = driven(&machine, &sent, true);
        let touched = input::screen_touched(1, 10, 20);
        assert!(matches!(
            hardware.draw(OnScreen::Touch, &touched),
            Err(Error::Detached)
        ));
        hardware.attach_screen(1_280, 800).expect("attached");
        let mut both = asked_once("atomos session driver touch screen");
        both.extend(asked_once("atomos session driver pen"));
        assert_eq!(*asked.borrow(), both);
        let drawn = input::pen(true, true, (10, 20), 100);
        hardware.draw(OnScreen::Touch, &touched).expect("sent");
        hardware.draw(OnScreen::Pen, &drawn).expect("sent");
        hardware.detach().expect("detached");
        assert_eq!(
            sent_now(&sent),
            [
                touched,
                drawn,
                input::screen_touch_lifted(),
                input::pen(false, false, (0, 0), 0)
            ]
        );
    }

    /// A key is pressed and let go on the keyboard alone, once the
    /// compositor said it took it: asked of no keyboard, it is refused,
    /// and the keyboard goes with the others.
    #[test]
    fn a_keyboard_is_attached_once_the_compositor_said_it_took_it_and_its_keys_are_pressed() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let (mut hardware, asked) = driven(&machine, &sent, true);
        assert!(matches!(
            hardware.press(KEY_TAB, true),
            Err(Error::Detached)
        ));
        assert_eq!(
            hardware.attach_keyboard().expect("attached"),
            "/dev/input/event21"
        );
        assert_eq!(
            *asked.borrow(),
            asked_once("atomos session driver keyboard")
        );
        hardware.press(KEY_TAB, true).expect("pressed");
        hardware.press(KEY_TAB, false).expect("let go");
        assert!(matches!(hardware.step(0), Err(Error::Detached)));
        hardware.detach().expect("detached");
        assert_eq!(
            sent_now(&sent),
            [input::key(KEY_TAB, true), input::key(KEY_TAB, false)]
        );
        assert!(matches!(
            hardware.press(KEY_TAB, false),
            Err(Error::Detached)
        ));
    }

    #[test]
    fn a_device_no_compositor_takes_is_given_up_after_its_deadline() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let (mut hardware, _asked) = driven(&machine, &sent, false);
        let unread = hardware.attach(Device::Touchpad).expect_err("unread");
        assert_eq!(
            unread.to_string(),
            "no compositor said it took /dev/input/event21 within 10s"
        );
        assert!(
            sent_now(&sent).is_empty(),
            "not even a finger's first touch is sent"
        );
        // A device sysfs names no node for, and one whose name is not read.
        std::fs::remove_dir(machine.path("/sys/class/input/input9/event21")).expect("removed");
        let nameless = hardware.attach(Device::Pointer).expect_err("no node");
        assert_eq!(
            nameless.to_string(),
            "/sys/class/input/input9 names no event node"
        );
        let mut unnamed = Hardware::new(
            &machine,
            Keeping(Sent::default(), true, Log::default()),
            Counting::default(),
        );
        assert!(matches!(
            unnamed.attach(Device::Touchpad),
            Err(Error::Injector(input::Error::Named(Errno::NOTTY)))
        ));
        assert_eq!(Device::Pointer.word(), "pointer");
        assert_eq!(Device::Touchpad.word(), "touchpad");
    }

    /// An entry of the catalogue's `input-device-taken`, said by the
    /// compositor's program, with `fields` of its own.
    fn entry(fields: &[(&str, &str)]) -> Entry {
        Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 1,
            monotonic: 1,
            boot_id: [0; 16],
            fields: [
                ("MESSAGE_ID", "1918cb869546f1472cfb23c0b4d873c7"),
                ("_EXE", "/usr/lib/atomos/atomos-compositor"),
            ]
            .iter()
            .chain(fields)
            .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
            .collect(),
            unread: Vec::new(),
        }
    }

    /// The compositor's entry counts for the device it names at the node
    /// it names -- and for nothing else: another device's, one at another
    /// node, one that names no node, another program's, or an entry of
    /// another message, naming the same.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// equivalence classes. Oracle: the catalogue's identifier and fields
    /// as the journal writes them.
    #[test]
    fn the_compositor_s_entry_counts_for_its_device_and_node_alone() {
        let (name, node) = ("ATOMOS_INPUT_NAME", "ATOMOS_INPUT_NODE");
        assert_eq!((INPUT_NAME.word(), INPUT_NODE.word()), (name, node));
        assert_eq!(
            atomos_journal::message::id(&INPUT_DEVICE_TAKEN),
            "1918cb869546f1472cfb23c0b4d873c7"
        );
        assert_eq!(COMPOSITOR, "/usr/lib/atomos/atomos-compositor");
        let touchpad = [
            (name, "atomos session driver touchpad"),
            (node, "/dev/input/event21"),
        ];
        let taken = |entry: &Entry| {
            says_taken(
                entry,
                "atomos session driver touchpad",
                "/dev/input/event21",
            )
        };
        assert!(taken(&entry(&touchpad)));
        assert!(!taken(&entry(&[
            (name, "atomos session driver pointer"),
            touchpad[1]
        ])));
        assert!(!taken(&entry(&[touchpad[0], (node, "/dev/input/event2")])));
        assert!(!taken(&entry(&[touchpad[0]])));
        let mut another = entry(&touchpad);
        another.fields[1].1 = b"/usr/bin/logger".to_vec();
        assert!(!taken(&another), "another program's");
        another = entry(&touchpad);
        another.fields[0].1 = b"7d7c86db3e4546c5a5ce95cbb7efa89f".to_vec();
        assert!(!taken(&another), "another message's");
    }

    /// The machine's journal read for the compositor's word: a machine that
    /// keeps none says so; what it held before it was listened to, or
    /// received before then, is never the word, and the device is given up
    /// once the bound passed -- said apart where some of the journal could
    /// not be read meanwhile.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// state-transition. Oracle: journald's own file, written before.
    #[test]
    fn a_journal_that_does_not_say_the_device_taken_gives_it_up() {
        let (_directory, machine) = machine();
        let mut hardware = Hardware::new(
            &machine,
            Keeping(Sent::default(), false, Log::default()),
            Counting::default(),
        );
        let unknown = hardware.attach(Device::Pointer).expect_err("no journal");
        assert!(matches!(
            unknown,
            Error::Journal(journal_reader::Error::Machine(_))
        ));
        assert!(!unknown.absent());
        assert_eq!(
            atomos_error::said(&unknown),
            "whether a compositor took the device is not known: /etc/machine-id could not be read: No such file or directory (os error 2)"
        );
        // A journal written before it is listened to, and again after,
        // its entries received before.
        std::fs::create_dir_all(machine.path("/etc")).expect("made");
        std::fs::write(
            machine.path(MACHINE_ID),
            "0fec05e2f2524efb82411d5b5587b4a5\n",
        )
        .expect("written");
        let random = machine.path(journal_reader::BOOT_ID);
        std::fs::create_dir_all(random.parent().expect("a directory")).expect("made");
        std::fs::write(random, "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc\n").expect("written");
        let journal = machine.path(&format!("{}/0fec05e2f2524efb82411d5b5587b4a5", JOURNALS[1]));
        std::fs::create_dir_all(&journal).expect("made");
        let written = atomos_testkit::journal_files::ARCHIVED;
        std::fs::write(journal.join("system.journal"), written).expect("written");
        // Nothing is waited for: the journal read once.
        let bound = Duration::ZERO;
        let mut told = Session::of(&machine, bound, Counting::default());
        let listening = told.listen();
        std::fs::write(journal.join("user-1000.journal"), written).expect("written");
        let unread = told
            .taken(
                listening,
                "atomos session driver pointer",
                "/dev/input/event21",
            )
            .expect_err("not said");
        assert!(unread.absent());
        assert_eq!(
            unread.to_string(),
            "no compositor said it took /dev/input/event21 within 0ns"
        );
        // A file of the journal that does not read.
        std::fs::write(journal.join("damaged.journal"), b"no journal").expect("written");
        let listening = told.listen();
        let unreadable = told
            .taken(
                listening,
                "atomos session driver pointer",
                "/dev/input/event21",
            )
            .expect_err("not known");
        assert!(!unreadable.absent());
        let said = unreadable.to_string();
        assert!(
            said.starts_with(
                "whether a compositor took /dev/input/event21 is not known: none said so within 0ns, and the journal could not be read whole: damaged.journal: "
            ),
            "{said}"
        );
    }

    /// A clock that counts the pauses made of it, and on the `open`th lays
    /// GNOME's shell's descriptor of the node event21.
    #[derive(Debug, Clone)]
    struct Laying {
        pauses: u32,
        open: u32,
        machine: Machine,
    }

    impl Pace for Laying {
        fn now(&mut self) -> i64 {
            0
        }

        fn pause(&mut self, _duration: Duration) {
            self.pauses += 1;
            if self.pauses == self.open {
                std::os::unix::fs::symlink(
                    "/dev/input/event21",
                    self.machine.path("/proc/2999/fd/14"),
                )
                .expect("linked");
            }
        }
    }

    /// `machine` with a process 2999 running `program`, which holds
    /// event3 open.
    fn running(machine: &Machine, program: &str) {
        std::fs::create_dir_all(machine.path("/proc/2999/fd")).expect("laid out");
        std::os::unix::fs::symlink(program, machine.path("/proc/2999/exe")).expect("linked");
        std::os::unix::fs::symlink("/dev/input/event3", machine.path("/proc/2999/fd/10"))
            .expect("linked");
    }

    /// The source a device's taking is read from is the one that answers
    /// on the session: atomos's compositor's journal where it runs or no
    /// compositor runs, another desktop's compositor's descriptors where
    /// that one runs alone.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-27. Technique:
    /// decision-table. Oracle: the amendment's text.
    #[test]
    fn the_source_is_the_one_that_answers_on_the_session() {
        let (_none, nobody) = machine();
        assert_eq!(Source::answering(&nobody), Source::Journal);
        let (_atomos, atomos) = machine();
        running(&atomos, COMPOSITOR);
        assert_eq!(Source::answering(&atomos), Source::Journal);
        assert!(compositor_reads(&atomos, "/dev/input/event3"));
        assert!(!compositor_reads(&atomos, "/dev/input/event21"));
        let (_gnome, gnome) = machine();
        running(&gnome, GNOME_SHELL);
        assert_eq!(Source::answering(&gnome), Source::Descriptors);
        // Both: atomos's own word is read.
        std::fs::create_dir_all(gnome.path("/proc/3000")).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, gnome.path("/proc/3000/exe")).expect("linked");
        assert_eq!(Source::answering(&gnome), Source::Journal);
    }

    /// On GNOME's session a device is attached once its shell holds the
    /// device's node open, looked at every [`super::POLL`] -- no journal
    /// asked, which says nothing there -- and given up after
    /// [`ATTACHING`], said so.
    ///
    /// Verifies: decision 0263's amendments of 2026-12-24 and 2026-12-27.
    /// Technique: state-transition, boundary. Oracle: the shell's
    /// descriptors as laid out.
    #[test]
    fn on_another_desktop_a_device_is_attached_once_its_compositor_holds_it() {
        let (_directory, machine) = machine();
        running(&machine, GNOME_SHELL);
        let laying = |open| Laying {
            pauses: 0,
            open,
            machine: machine.clone(),
        };
        let mut held = Session::of(&machine, ATTACHING, laying(3));
        let listening = held.listen();
        held.taken(
            listening,
            "atomos session driver pointer",
            "/dev/input/event21",
        )
        .expect("held on the third look");
        assert_eq!(held.pace.pauses, 3);
        std::fs::remove_file(machine.path("/proc/2999/fd/14")).expect("removed");
        let mut never = Session::of(&machine, ATTACHING, laying(0));
        let listening = never.listen();
        let unread = never
            .taken(
                listening,
                "atomos session driver pointer",
                "/dev/input/event21",
            )
            .expect_err("never held");
        assert!(unread.absent());
        assert_eq!(
            unread.to_string(),
            "no compositor said it took /dev/input/event21 within 10s"
        );
        let polls = u32::try_from(ATTACHING.as_millis() / super::POLL.as_millis()).expect("few");
        assert_eq!(never.pace.pauses, polls);
    }

    #[test]
    fn a_machine_without_uinput_or_a_compositor_that_takes_lacks_what_the_claim_needs() {
        let opened = Error::Injector(input::Error::Opened {
            path: "/dev/uinput".into(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
        assert!(opened.absent());
        assert!(
            Error::Unread {
                node: "/dev/input/event21".to_owned(),
                bound: ATTACHING,
            }
            .absent()
        );
        assert!(!Error::Injector(input::Error::Sent(Errno::IO)).absent());
        assert!(!Error::NoNode("input9".to_owned()).absent());
        assert!(!Error::Detached.absent());
    }

    /// Verifies: M22.750's recordings of minutes. Technique: boundary
    /// values of the seconds. Oracle: [`BUFFER_KIB`] a minute begun, at
    /// most [`LONGEST_BUFFER_KIB`].
    #[test]
    fn a_recording_is_given_a_buffer_for_each_minute_begun_up_to_five() {
        assert_eq!(buffer_for(0), BUFFER_KIB);
        assert_eq!(buffer_for(1), BUFFER_KIB);
        assert_eq!(buffer_for(60), BUFFER_KIB);
        assert_eq!(buffer_for(61), 2 * BUFFER_KIB);
        assert_eq!(buffer_for(300), LONGEST_BUFFER_KIB);
        assert_eq!(buffer_for(301), LONGEST_BUFFER_KIB);
        assert_eq!(buffer_for(u32::MAX), LONGEST_BUFFER_KIB);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_step_goes_where_the_step_before_it_went(index in 0_u32..1_000_000, step in 1_i32..100) {
            proptest::prop_assert_ne!(offset(index, step), offset(index + 1, step));
            proptest::prop_assert_ne!(motion(index, step), motion(index + 1, step));
        }
    }

    #[test]
    fn the_recorder_writes_into_the_machine_s_tracefs() {
        let (_directory, machine) = machine();
        let mut hardware = Hardware::new(&machine, Keeping::default(), Counting::default());
        let root = hardware.tracefs_root();
        // The kernel's default delay: the interrupt goes off.
        let delay = machine.path(VBLANK_OFF_DELAY);
        std::fs::create_dir_all(delay.parent().expect("a directory")).expect("laid out");
        std::fs::write(&delay, "5000\n").expect("written");
        // No tracefs: the first file is said, and the delay written back.
        let refused = hardware.record(Blanks::Every).expect_err("no tracefs");
        assert!(matches!(refused, Error::Recorder(_)));
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000");
        assert!(matches!(
            hardware.mark(&Marker::Input(Input::Motion)),
            Err(Error::Recorder(_))
        ));
        assert!(matches!(hardware.recorded(), Err(Error::Recorder(_))));
        // A tracefs laid out as the kernel's, its files plain: each is
        // written as the recorder writes it, and the trace read back.
        std::fs::create_dir_all(&root).expect("laid out");
        for event in atomos_frametrace::tracefs::EVENTS {
            std::fs::create_dir_all(root.join("events").join(event)).expect("laid out");
        }
        for file in [
            "tracing_on",
            "current_tracer",
            "trace_clock",
            "buffer_size_kb",
            "kprobe_events",
            "trace",
            "trace_marker",
            "free_buffer",
        ] {
            std::fs::write(root.join(file), "").expect("written");
        }
        for event in atomos_frametrace::tracefs::EVENTS {
            std::fs::write(root.join("events").join(event).join("enable"), "").expect("written");
        }
        hardware.record(Blanks::Every).expect("started");
        // The interrupt kept on while it records.
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0");
        hardware
            .mark(&Marker::Input(Input::Motion))
            .expect("marked");
        assert_eq!(
            std::fs::read_to_string(root.join("trace_marker")).expect("marked"),
            "frametrace input motion\n"
        );
        std::fs::write(root.join("trace"), "the trace").expect("written");
        assert_eq!(hardware.recorded().expect("read"), "the trace");
        // And as it was found once it is done.
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000");
        assert_eq!(
            std::fs::read_to_string(root.join("buffer_size_kb"))
                .expect("read")
                .trim(),
            BUFFER_KIB.to_string()
        );
        // A recording of the blanks as found leaves the delay alone; one
        // sized is given its buffer.
        std::fs::write(&delay, "5000\n").expect("written");
        hardware
            .record_for(Blanks::Found, LONGEST_BUFFER_KIB)
            .expect("started");
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000\n");
        assert_eq!(
            std::fs::read_to_string(root.join("buffer_size_kb"))
                .expect("read")
                .trim(),
            LONGEST_BUFFER_KIB.to_string()
        );
        std::fs::write(root.join("trace"), "the trace").expect("written");
        assert_eq!(hardware.recorded().expect("read"), "the trace");
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000\n");
        assert_eq!(
            Error::Recorder(
                atomos_frametrace::tracefs::Tracefs::new(root.join("none"))
                    .mark(&Marker::Start)
                    .expect_err("none")
            )
            .to_string(),
            "the kernel's frame recorder failed"
        );
        assert_eq!(Error::Detached.to_string(), "no device is attached");
        // The trace so far is read without stopping the recording.
        std::fs::write(root.join("trace"), "so far").expect("written");
        assert_eq!(hardware.so_far().expect("read"), "so far");
        std::fs::remove_file(root.join("trace")).expect("removed");
        assert!(matches!(hardware.so_far(), Err(Error::Recorder(_))));
    }

    /// A hardware of the laid-out machine whose devices keep what they
    /// sent in `sent`, and whose compositor says it took each.
    fn kept<'a>(machine: &'a Machine, sent: &Sent) -> Hardware<'a, Keeping, Counting, Saying> {
        driven(machine, sent, true).0
    }

    /// The placing pointer is put on its pixels and its button held; what
    /// the keyboard and the pointer still hold is let go as they are taken
    /// away -- the keys in the other order -- and nothing else.
    #[test]
    fn the_placing_pointer_places_and_every_key_and_button_held_is_let_go_at_the_end() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let mut hardware = kept(&machine, &sent);
        assert!(matches!(hardware.place(1, 2), Err(Error::Detached)));
        assert!(matches!(hardware.hold(true), Err(Error::Detached)));
        assert_eq!(
            hardware.attach_placing(1_536, 864).expect("attached"),
            "/dev/input/event21"
        );
        hardware.attach_keyboard().expect("attached");
        hardware.place(764, 216).expect("placed");
        hardware.hold(true).expect("held");
        hardware.press(KEY_LEFT_META, true).expect("pressed");
        hardware.press(KEY_LEFT_SHIFT, true).expect("pressed");
        hardware.press(KEY_TAB, true).expect("pressed");
        hardware.press(KEY_TAB, false).expect("let go");
        hardware.detach().expect("detached");
        assert_eq!(
            sent_now(&sent),
            [
                input::placed(764, 216),
                input::key(BUTTON_LEFT, true),
                input::key(KEY_LEFT_META, true),
                input::key(KEY_LEFT_SHIFT, true),
                input::key(KEY_TAB, true),
                input::key(KEY_TAB, false),
                input::key(KEY_LEFT_SHIFT, false),
                input::key(KEY_LEFT_META, false),
                input::key(BUTTON_LEFT, false),
            ]
        );
        // Let go by the claim, nothing is let go again.
        sent.lock().expect("unpoisoned").clear();
        hardware.attach_placing(1_536, 864).expect("attached");
        hardware.attach_keyboard().expect("attached");
        hardware.hold(true).expect("held");
        hardware.hold(false).expect("let go");
        hardware.press(KEY_LEFT_META, true).expect("pressed");
        hardware.press(KEY_LEFT_META, false).expect("let go");
        hardware.detach().expect("detached");
        assert_eq!(sent_now(&sent).len(), 4);
    }

    /// A claim that fails half-way drops the machine unasked, with a key and
    /// the button held: each is let go as it goes, the key in its own
    /// frame, after what was sent before; what the machine holds is said
    /// until then. A machine that holds nothing sends nothing as it goes.
    #[test]
    fn a_machine_dropped_with_a_key_and_the_button_held_lets_them_go() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        {
            let mut hardware = kept(&machine, &sent);
            hardware.attach_keyboard().expect("attached");
            hardware.attach_placing(1_536, 864).expect("attached");
            hardware.press(KEY_LEFT_META, true).expect("pressed");
            hardware.hold(true).expect("held");
            assert_eq!(hardware.held(), [KEY_LEFT_META, BUTTON_LEFT]);
        }
        assert_eq!(
            sent_now(&sent),
            [
                input::key(KEY_LEFT_META, true),
                input::key(BUTTON_LEFT, true),
                input::key(KEY_LEFT_META, false),
                input::key(BUTTON_LEFT, false),
            ]
        );
        let idle = Sent::default();
        {
            let mut hardware = kept(&machine, &idle);
            hardware.attach(Device::Pointer).expect("attached");
            assert_eq!(hardware.held(), Vec::<u16>::new());
        }
        assert_eq!(sent_now(&idle), Vec::<Vec<Event>>::new());
    }

    /// A device that takes its events until it is told to refuse them:
    /// what it holds then cannot be let go, and the way out says so.
    #[test]
    fn a_release_refused_on_the_way_out_is_said() {
        let (_directory, machine) = machine();
        let refusing = Arc::new(AtomicBool::new(false));
        let mut hardware = Hardware::told_by(
            &machine,
            Refusing(Arc::clone(&refusing)),
            Counting::default(),
            Saying {
                takes: true,
                sent: Sent::default(),
                log: Log::default(),
            },
        );
        hardware.attach_keyboard().expect("attached");
        hardware.press(KEY_LEFT_META, true).expect("pressed");
        refusing.store(true, Ordering::SeqCst);
        assert!(matches!(
            hardware.press(KEY_TAB, true),
            Err(Error::Injector(input::Error::Sent(Errno::NODEV)))
        ));
        assert!(matches!(
            hardware.detach(),
            Err(Error::Injector(input::Error::Sent(Errno::NODEV)))
        ));
        assert_eq!(hardware.held(), Vec::<u16>::new());
    }

    /// A device that refuses every event once its switch is on.
    #[derive(Debug)]
    struct Refuses(Arc<AtomicBool>);

    impl Emitter for Refuses {
        fn emit(&self, _events: &[Event]) -> Result<(), Errno> {
            if self.0.load(Ordering::SeqCst) {
                return Err(Errno::NODEV);
            }
            Ok(())
        }

        fn system_name(&self) -> Result<String, Errno> {
            Ok("input9".to_owned())
        }
    }

    /// A maker of devices that refuse once the switch is on.
    #[derive(Debug)]
    struct Refusing(Arc<AtomicBool>);

    impl Maker for Refusing {
        type Made = Refuses;

        fn make(&self, _description: &Description) -> Result<Refuses, input::Error> {
            Ok(Refuses(Arc::clone(&self.0)))
        }
    }

    /// The monotonic clock is read, and a wait ends once it reads the
    /// moment asked, at once for a moment past.
    #[test]
    fn a_wait_until_a_moment_ends_once_the_monotonic_clock_reads_it() {
        let (_directory, machine) = machine();
        let mut hardware = kept(&machine, &Sent::default());
        let now = hardware.monotonic_ns().expect("read");
        hardware.wait_until(now + 2_000_000).expect("waited");
        assert!(hardware.monotonic_ns().expect("read") >= now + 2_000_000);
        hardware.wait_until(now).expect("at once");
        hardware.wait_until(0).expect("at once");
        assert_eq!(
            super::clock("wait")(Errno::INTR).to_string(),
            "the monotonic clock's wait failed"
        );
    }

    /// A listing of the watched folder -- opened and closed by any
    /// program -- is heard once; none is waited out; a folder not there is
    /// not watched. The kernel queues an inotify event in the call that
    /// causes it, so what was not heard at once was never sent.
    #[test]
    fn a_folder_s_listing_is_heard_once_and_none_is_waited_out() {
        let (_directory, machine) = machine();
        std::fs::create_dir_all(machine.path("/home/ada/filesgrid")).expect("laid out");
        std::fs::write(machine.path("/home/ada/filesgrid/file 00000.txt"), "").expect("made");
        let mut hardware = kept(&machine, &Sent::default());
        assert!(matches!(
            hardware.listed(Duration::ZERO),
            Err(Error::Unwatched)
        ));
        hardware
            .watch(std::path::Path::new("/home/ada/filesgrid"))
            .expect("watched");
        assert!(!hardware.listed(Duration::ZERO).expect("nothing heard"));
        // A file of it opened is no listing of it.
        drop(
            std::fs::File::open(machine.path("/home/ada/filesgrid/file 00000.txt"))
                .expect("opened"),
        );
        assert!(!hardware.listed(Duration::ZERO).expect("nothing heard"));
        let listed = std::fs::read_dir(machine.path("/home/ada/filesgrid"))
            .expect("listed")
            .count();
        assert_eq!(listed, 1);
        assert!(
            hardware
                .listed(atomos_testkit::timeout::Timeout::Answer.duration())
                .expect("heard")
        );
        assert!(!hardware.listed(Duration::ZERO).expect("once"));
        let refused = hardware
            .watch(std::path::Path::new("/home/ada/none"))
            .expect_err("not there");
        assert!(
            refused
                .to_string()
                .ends_with("/home/ada/none could not be watched")
        );
        hardware.detach().expect("detached");
        assert!(matches!(
            hardware.listed(Duration::ZERO),
            Err(Error::Unwatched)
        ));
        // A watch whose events cannot be read says so, and the kernel's why.
        assert_eq!(
            atomos_error::said(&Error::Unheard(Unreadable::Kernel(Errno::BADF))),
            "what the watched folder's watch told could not be read: the kernel refused the \
             read: Bad file descriptor (os error 9)"
        );
    }

    /// An inotify event of the watch 1 with `mask` and `name`, none for
    /// the folder itself.
    fn event(mask: inotify::EventFlags, name: Option<&str>) -> inotify::Event {
        inotify::Event {
            watch: 1,
            mask,
            cookie: 0,
            name: name.map(std::ffi::OsString::from),
        }
    }

    /// The folder's own openings and closings are its listings; its files'
    /// are not.
    #[test]
    fn a_listing_is_the_folder_itself_opened_and_closed() {
        use inotify::EventFlags;
        let open = EventFlags::OPEN | EventFlags::ISDIR;
        let closed = EventFlags::CLOSE_NOWRITE | EventFlags::ISDIR;
        let told = [
            event(EventFlags::OPEN, Some("file 00000.txt")),
            event(open, None),
            event(open, None),
            event(EventFlags::CLOSE_NOWRITE, Some("file 00000.txt")),
            event(closed, None),
        ];
        assert_eq!(
            Heard::default().after(&told),
            Heard {
                open: 1,
                listings: 1
            }
        );
        // A closing heard without its opening -- the folder opened before
        // it was watched -- is no listing.
        assert_eq!(
            Heard::default().after(&[event(closed, None)]),
            Heard::default()
        );
    }

    /// Verifies: M22.614 (decision 0225's precondition). Technique:
    /// partition -- the vblank interrupt's delay absent, no number, 0, and
    /// not readable (the kernel's default is the recorder's own test).
    /// Oracle: the module documentation: kept on for the recording,
    /// written back after, a recording refused, the claim unmet, where it
    /// cannot be. Escape: ESC-6.
    #[test]
    fn a_recording_keeps_the_vblank_interrupt_on_and_lets_it_go_after() {
        let (_directory, machine) = machine();
        let mut hardware = Hardware::new(&machine, Keeping::default(), Counting::default());
        // No DRM: nothing to keep on, the claim unmet.
        let refused = hardware.record(Blanks::Every).expect_err("no delay");
        assert!(refused.absent(), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the vblank interrupt could not be kept on for the recording"
        );
        // A delay that holds no number.
        let delay = machine.path(VBLANK_OFF_DELAY);
        std::fs::create_dir_all(delay.parent().expect("a directory")).expect("laid out");
        std::fs::write(&delay, "off\n").expect("written");
        assert!(matches!(
            hardware.record(Blanks::Every),
            Err(Error::NotKeptOn(_))
        ));
        // Kept on already: left as it is, the recording's own failure
        // answered (no tracefs here).
        std::fs::write(&delay, "0\n").expect("written");
        assert!(matches!(
            hardware.record(Blanks::Every),
            Err(Error::Recorder(_))
        ));
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0\n");
        assert!(matches!(hardware.recorded(), Err(Error::Recorder(_))));
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0\n");
        // A delay that cannot be read: refused, nothing recorded.
        std::fs::remove_file(&delay).expect("removed");
        std::fs::create_dir(&delay).expect("laid out");
        assert!(matches!(
            hardware.record(Blanks::Every),
            Err(Error::NotKeptOn(_))
        ));
        // Recorded as found, the delay is not even read.
        assert!(matches!(
            hardware.record(Blanks::Found),
            Err(Error::Recorder(_))
        ));
    }

    /// Verifies: M22.614. Technique: error guessing -- the delay that
    /// cannot be written back after a recording, and a recording left
    /// without its end. Oracle: the module documentation: the run fails,
    /// not as the claim unmet, saying what is left; a drive dropped writes
    /// the delay back. Escape: ESC-6.
    #[test]
    fn a_delay_not_written_back_fails_the_run_and_a_drive_dropped_writes_it_back() {
        let (_directory, machine) = machine();
        let root = machine.path(atomos_frametrace::tracefs::ROOT);
        std::fs::create_dir_all(&root).expect("laid out");
        for event in atomos_frametrace::tracefs::EVENTS {
            std::fs::create_dir_all(root.join("events").join(event)).expect("laid out");
            std::fs::write(root.join("events").join(event).join("enable"), "").expect("written");
        }
        for file in [
            "tracing_on",
            "current_tracer",
            "trace_clock",
            "buffer_size_kb",
            "kprobe_events",
            "trace",
            "trace_marker",
            "free_buffer",
        ] {
            std::fs::write(root.join(file), "").expect("written");
        }
        let delay = machine.path(VBLANK_OFF_DELAY);
        std::fs::create_dir_all(delay.parent().expect("a directory")).expect("laid out");
        std::fs::write(&delay, "5000\n").expect("written");
        let mut hardware = Hardware::new(&machine, Keeping::default(), Counting::default());
        hardware.record(Blanks::Every).expect("started");
        // The delay taken away under the recording: it cannot be written
        // back, and the run says so.
        std::fs::remove_file(&delay).expect("removed");
        std::fs::create_dir(&delay).expect("laid out");
        let left = hardware.recorded().expect_err("not written back");
        assert!(
            matches!(left, Error::LeftOn { found: 5000, .. }),
            "{left:?}"
        );
        assert!(!left.absent());
        assert_eq!(
            left.to_string(),
            "the vblank interrupt's delay could not be written back to 5000 \
             (/sys/module/drm/parameters/vblankoffdelay): it stays on"
        );
        // Said once: the next end has nothing to write back.
        hardware.recorded().expect("read");
        std::fs::remove_dir(&delay).expect("removed");
        std::fs::write(&delay, "5000\n").expect("written");
        // A drive dropped inside a recording writes the delay back.
        hardware.record(Blanks::Every).expect("started");
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "0");
        drop(hardware);
        assert_eq!(std::fs::read_to_string(&delay).expect("read"), "5000");
    }
}
