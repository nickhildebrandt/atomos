// SPDX-License-Identifier: Apache-2.0

//! The injector driven against the session (decision 0263): a virtual
//! device attached until the compositor took it, its steps -- a pointer's
//! motion, a finger's move on the touchpad ([`Pointing`]), a key pressed
//! and let go ([`Typing`]) -- and the kernel's frame recorder around them
//! ([`Recording`]): the seams the claims that inject
//! ([`crate::claims::latency`], [`crate::claims::gpu`],
//! [`crate::claims::animation`], [`crate::claims::gestures`]) are tested
//! through.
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

use std::path::PathBuf;
use std::time::Duration;

use atomos_frametrace::marker::Marker;
use atomos_frametrace::tracefs::{self, Tracefs};
use atomos_journal::message::{INPUT_DEVICE_TAKEN, INPUT_NAME, INPUT_NODE};
use atomos_node::journal::file::Entry;
use atomos_syscall::uinput::{Description, Event};

use crate::input::{self, Emitter, Maker, TOUCHPAD_HEIGHT, TOUCHPAD_WIDTH};
use crate::journal_reader::{self, Journals, Waited};
use crate::machine::Machine;
use crate::pace::Pace;
use crate::session::COMPOSITOR;

/// How long a device is given to be taken by the compositor.
pub const ATTACHING: Duration = Duration::from_secs(10);

/// The trace's buffer a CPU, in KiB: 8 MiB, room for a minute of the
/// display's events -- a run of the latency claims takes seconds.
pub const BUFFER_KIB: u32 = 8_192;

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

/// Why the session was not driven.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The frame recorder failed.
    #[error("the kernel's frame recorder failed")]
    Recorder(#[from] tracefs::Error),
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
}

impl Error {
    /// Whether what the claim needs is not there -- no `/dev/uinput` to make
    /// a device by, no compositor that takes one -- so that the claim is
    /// unmet rather than its run invalid (decision 0263).
    #[must_use]
    pub const fn absent(&self) -> bool {
        matches!(
            self,
            Self::Injector(input::Error::Opened { .. }) | Self::Unread { .. }
        )
    }
}

/// What every claim that injects does to the machine.
pub trait Drive {
    /// The attached devices taken away; a finger on the touchpad lifted
    /// first.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`] where the finger was not lifted.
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

/// What a claim that injects and records the frames does to the machine.
pub trait Recording: Drive {
    /// The frame recorder started.
    ///
    /// # Errors
    ///
    /// [`Error::Recorder`].
    fn record(&mut self) -> Result<(), Error>;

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
    /// [`Error::Recorder`] where the trace was not read.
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

/// The machine's journal, read as journald writes it, for at most
/// `bound`: [`ATTACHING`] on a machine.
#[derive(Debug, Clone, Copy)]
pub struct Journaled<'a> {
    machine: &'a Machine,
    bound: Duration,
}

impl<'a> Journaled<'a> {
    /// The journal of `machine`, waited for at most `bound`.
    #[must_use]
    pub const fn of(machine: &'a Machine, bound: Duration) -> Self {
        Self { machine, bound }
    }
}

impl Told for Journaled<'_> {
    type Listening = Result<Journals, journal_reader::Error>;

    fn listen(&mut self) -> Self::Listening {
        Journals::from_now(self.machine)
    }

    fn taken(&mut self, listening: Self::Listening, name: &str, node: &str) -> Result<(), Error> {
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
}

/// Whether `entry` says the device `name` at `node` taken by a compositor:
/// the catalogue's `input-device-taken`, said by a process that runs the
/// compositor's program (journald's `_EXE`), its fields naming the device
/// and its node.
#[must_use]
pub fn says_taken(entry: &Entry, name: &str, node: &str) -> bool {
    entry.field("MESSAGE_ID") == Some(INPUT_DEVICE_TAKEN.id().as_bytes())
        && entry.field("_EXE") == Some(COMPOSITOR.as_bytes())
        && entry.field(INPUT_NAME.word()) == Some(name.as_bytes())
        && entry.field(INPUT_NODE.word()) == Some(node.as_bytes())
}

/// The machine driven: its tracefs, its devices made by `maker`, its
/// waits by `pace`, and what its compositor said of them by `told`.
#[derive(Debug)]
pub struct Hardware<'a, M: Maker, P: Pace, T: Told = Journaled<'a>> {
    machine: &'a Machine,
    tracefs: Tracefs,
    maker: M,
    pace: P,
    told: T,
    attached: Option<(Device, M::Made)>,
    keyboard: Option<M::Made>,
}

impl<'a, M: Maker, P: Pace> Hardware<'a, M, P> {
    /// `machine` driven by `maker` and `pace`, what its compositor said read
    /// from its journal for at most [`ATTACHING`].
    pub fn new(machine: &'a Machine, maker: M, pace: P) -> Self {
        Self::told_by(machine, maker, pace, Journaled::of(machine, ATTACHING))
    }
}

impl<'a, M: Maker, P: Pace, T: Told> Hardware<'a, M, P, T> {
    /// `machine` driven by `maker` and `pace`, what its compositor said
    /// read by `told`.
    pub fn told_by(machine: &'a Machine, maker: M, pace: P, told: T) -> Self {
        Self {
            machine,
            tracefs: Tracefs::new(machine.path(tracefs::ROOT)),
            maker,
            pace,
            told,
            attached: None,
            keyboard: None,
        }
    }

    /// Where the machine's tracefs is.
    #[must_use]
    pub fn tracefs_root(&self) -> PathBuf {
        self.machine.path(tracefs::ROOT)
    }

    /// The attached device, or [`Error::Detached`].
    fn device(&self) -> Result<&(Device, M::Made), Error> {
        self.attached.as_ref().ok_or(Error::Detached)
    }

    /// The device `description` describes, made and taken by the
    /// compositor -- as it said once listened to from just before the
    /// device was made -- and its event node.
    fn made(&mut self, description: &Description) -> Result<(M::Made, String), Error> {
        let listening = self.told.listen();
        let made = self.maker.make(description)?;
        let system_name = made.system_name()?;
        let node = event_node(self.machine, &system_name).ok_or(Error::NoNode(system_name))?;
        self.told.taken(listening, &description.name, &node)?;
        Ok((made, node))
    }
}

impl<M: Maker, P: Pace, T: Told> Drive for Hardware<'_, M, P, T> {
    fn detach(&mut self) -> Result<(), Error> {
        self.keyboard = None;
        match self.attached.take() {
            Some((Device::Touchpad, made)) => Ok(made.emit(&input::touch_ended())?),
            _ => Ok(()),
        }
    }

    fn pause(&mut self, duration: Duration) {
        self.pace.pause(duration);
    }
}

impl<M: Maker, P: Pace, T: Told> Pointing for Hardware<'_, M, P, T> {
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
            ))?;
        }
        self.attached = Some((device, made));
        Ok(node)
    }

    fn step(&mut self, index: u32) -> Result<(), Error> {
        let (device, made) = self.device()?;
        let events = match device {
            Device::Pointer => input::motion(motion(index, POINTER_STEP), 0),
            Device::Touchpad => input::touch_moved(
                TOUCHPAD_WIDTH / 2 + offset(index, TOUCHPAD_STEP),
                TOUCHPAD_HEIGHT / 2,
            ),
        };
        Ok(made.emit(&events)?)
    }
}

impl<M: Maker, P: Pace, T: Told> Touching for Hardware<'_, M, P, T> {
    fn attach_touchpad(&mut self) -> Result<String, Error> {
        let (made, node) = self.made(&input::touchpad_description())?;
        self.attached = Some((Device::Touchpad, made));
        Ok(node)
    }

    fn touch(&mut self, events: &[Event]) -> Result<(), Error> {
        let (_, made) = self.device()?;
        Ok(made.emit(events)?)
    }
}

impl<M: Maker, P: Pace, T: Told> Typing for Hardware<'_, M, P, T> {
    fn attach_keyboard(&mut self) -> Result<String, Error> {
        let (made, node) = self.made(&input::keyboard_description())?;
        self.keyboard = Some(made);
        Ok(node)
    }

    fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error> {
        let keyboard = self.keyboard.as_ref().ok_or(Error::Detached)?;
        Ok(keyboard.emit(&input::key(code, pressed))?)
    }
}

impl<M: Maker, P: Pace, T: Told> Recording for Hardware<'_, M, P, T> {
    fn record(&mut self) -> Result<(), Error> {
        Ok(self.tracefs.start(BUFFER_KIB)?)
    }

    fn mark(&mut self, marker: &Marker) -> Result<(), Error> {
        Ok(self.tracefs.mark(marker)?)
    }

    fn recorded(&mut self) -> Result<String, Error> {
        // A teardown that failed leaves the trace without its stop mark,
        // which makes it invalid where it is judged; the next start takes
        // away what it left.
        Ok(self.tracefs.stop().trace?)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_frametrace::marker::{Input, Marker};
    use atomos_journal::message::{INPUT_DEVICE_TAKEN, INPUT_NAME, INPUT_NODE};
    use atomos_node::journal::file::Entry;
    use atomos_syscall::uinput::{
        Description, Event, KEY_TAB, Kind, MULTITOUCH_TRACKING_ID, RELATIVE_X,
    };
    use atomos_syscall_process::Errno;

    use super::{
        ATTACHING, Device, Drive, Error, Hardware, Journaled, POINTER_STEP, Pointing, Recording,
        Told, Touching, Typing, event_node, motion, offset, says_taken,
    };
    use crate::input::{self, Emitter, Maker};
    use crate::journal_reader::{self, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::session::COMPOSITOR;

    /// What the kept devices sent, frame by frame.
    type Sent = Rc<RefCell<Vec<Vec<Event>>>>;

    /// A device that keeps what it sent, named `input9`.
    #[derive(Debug)]
    struct Kept(Sent, bool);

    impl Emitter for Kept {
        fn emit(&self, events: &[Event]) -> Result<(), input::Error> {
            self.0.borrow_mut().push(events.to_vec());
            Ok(())
        }

        fn system_name(&self) -> Result<String, input::Error> {
            if self.1 {
                Ok("input9".to_owned())
            } else {
                Err(input::Error::Named(Errno::NOTTY))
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
            Ok(Kept(Rc::clone(&self.0), !self.1))
        }
    }

    /// A clock that counts the pauses made of it.
    #[derive(Debug, Default)]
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
                self.sent.borrow().len()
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
            Keeping(Rc::clone(sent), false, Rc::clone(&log)),
            Counting::default(),
            Saying {
                takes,
                sent: Rc::clone(sent),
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
        assert_eq!(
            *asked.borrow(),
            asked_once("atomos hardware harness pointer")
        );
        hardware.step(0).expect("stepped");
        hardware.step(1).expect("stepped");
        hardware.pause(Duration::from_millis(1));
        hardware.detach().expect("detached");
        let sent = sent.borrow();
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
            asked_once("atomos hardware harness touchpad")
        );
        hardware.step(0).expect("stepped");
        hardware.step(1).expect("stepped");
        hardware.detach().expect("detached");
        let sent = sent.borrow();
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
            asked_once("atomos hardware harness touchpad")
        );
        assert!(sent.borrow().is_empty(), "a finger went down unasked");
        hardware.touch(&frame).expect("sent");
        hardware.detach().expect("detached");
        let sent = sent.borrow();
        assert_eq!(sent.as_slice(), [frame, input::touch_ended()]);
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
            asked_once("atomos hardware harness keyboard")
        );
        hardware.press(KEY_TAB, true).expect("pressed");
        hardware.press(KEY_TAB, false).expect("let go");
        assert!(matches!(hardware.step(0), Err(Error::Detached)));
        hardware.detach().expect("detached");
        assert_eq!(
            *sent.borrow(),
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
            sent.borrow().is_empty(),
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
        assert_eq!(INPUT_DEVICE_TAKEN.id(), "1918cb869546f1472cfb23c0b4d873c7");
        assert_eq!(COMPOSITOR, "/usr/lib/atomos/atomos-compositor");
        let touchpad = [
            (name, "atomos hardware harness touchpad"),
            (node, "/dev/input/event21"),
        ];
        let taken = |entry: &Entry| {
            says_taken(
                entry,
                "atomos hardware harness touchpad",
                "/dev/input/event21",
            )
        };
        assert!(taken(&entry(&touchpad)));
        assert!(!taken(&entry(&[
            (name, "atomos hardware harness pointer"),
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
        let mut told = Journaled::of(&machine, bound);
        let listening = told.listen();
        std::fs::write(journal.join("user-1000.journal"), written).expect("written");
        let unread = told
            .taken(
                listening,
                "atomos hardware harness pointer",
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
                "atomos hardware harness pointer",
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
        // No tracefs: the first file is said.
        let refused = hardware.record().expect_err("no tracefs");
        assert!(matches!(refused, Error::Recorder(_)));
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
        hardware.record().expect("started");
        hardware
            .mark(&Marker::Input(Input::Motion))
            .expect("marked");
        assert_eq!(
            std::fs::read_to_string(root.join("trace_marker")).expect("marked"),
            "frametrace input motion\n"
        );
        std::fs::write(root.join("trace"), "the trace").expect("written");
        assert_eq!(hardware.recorded().expect("read"), "the trace");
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
    }
}
