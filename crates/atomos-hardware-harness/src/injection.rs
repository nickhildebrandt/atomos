// SPDX-License-Identifier: Apache-2.0

//! The injector driven against the session (decision 0263): a virtual
//! device attached until the compositor reads it, its steps -- a pointer's
//! motion, a finger's move on the touchpad ([`Pointing`]), a key pressed
//! and let go ([`Typing`]) -- and the kernel's frame recorder around them
//! ([`Recording`]): the seams the claims that inject
//! ([`crate::claims::latency`], [`crate::claims::gpu`],
//! [`crate::claims::animation`]) are tested through.
//!
//! A device is attached when a compositor of the session holds its event
//! node open: logind opens it for the compositor (`TakeDevice`) once udev
//! announced it and libinput asked for it, and only then do its events
//! reach the screen. The harness looks for the node among the descriptors
//! of every process that runs the compositor (`/proc/<pid>/fd`), every
//! [`POLL`], for at most [`ATTACHING`].

use std::path::PathBuf;
use std::time::Duration;

use atomos_frametrace::marker::Marker;
use atomos_frametrace::tracefs::{self, Tracefs};
use atomos_syscall::uinput::{Description, Event};

use crate::input::{self, Emitter, Maker, TOUCHPAD_HEIGHT, TOUCHPAD_WIDTH};
use crate::machine::Machine;
use crate::pace::Pace;
use crate::session;

/// How long a device is given to be read by the compositor.
pub const ATTACHING: Duration = Duration::from_secs(10);

/// How often the compositor's descriptors are looked at while it is.
pub const POLL: Duration = Duration::from_millis(20);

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
    /// No compositor opened the device's node in time.
    #[error("no compositor opened {node} within {} s", ATTACHING.as_secs())]
    Unread {
        /// The node.
        node: String,
    },
    /// A step or a key was asked of no device.
    #[error("no device is attached")]
    Detached,
}

impl Error {
    /// Whether what the claim needs is not there -- no `/dev/uinput` to make
    /// a device by, no compositor that reads one -- so that the claim is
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
    /// `device` made and read by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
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
    /// The touchpad made and read by the compositor, no finger on it yet:
    /// its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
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
    /// The keyboard made and read by the compositor: its event node.
    ///
    /// # Errors
    ///
    /// [`Error::Injector`], [`Error::NoNode`] or [`Error::Unread`].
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

/// Whether a compositor of `machine` holds `node` open.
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

/// The machine driven: its tracefs, its devices made by `maker`, its
/// waits by `pace`.
#[derive(Debug)]
pub struct Hardware<'a, M: Maker, P: Pace> {
    machine: &'a Machine,
    tracefs: Tracefs,
    maker: M,
    pace: P,
    attached: Option<(Device, M::Made)>,
    keyboard: Option<M::Made>,
}

impl<'a, M: Maker, P: Pace> Hardware<'a, M, P> {
    /// `machine` driven by `maker` and `pace`.
    pub fn new(machine: &'a Machine, maker: M, pace: P) -> Self {
        Self {
            machine,
            tracefs: Tracefs::new(machine.path(tracefs::ROOT)),
            maker,
            pace,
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

    /// The device `description` describes, made and read by the
    /// compositor, and its event node.
    fn made(&mut self, description: &Description) -> Result<(M::Made, String), Error> {
        let made = self.maker.make(description)?;
        let system_name = made.system_name()?;
        let node = event_node(self.machine, &system_name).ok_or(Error::NoNode(system_name))?;
        let mut waited = Duration::ZERO;
        while !compositor_reads(self.machine, &node) {
            if waited >= ATTACHING {
                return Err(Error::Unread { node });
            }
            self.pace.pause(POLL);
            waited += POLL;
        }
        Ok((made, node))
    }
}

impl<M: Maker, P: Pace> Drive for Hardware<'_, M, P> {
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

impl<M: Maker, P: Pace> Pointing for Hardware<'_, M, P> {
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

impl<M: Maker, P: Pace> Touching for Hardware<'_, M, P> {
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

impl<M: Maker, P: Pace> Typing for Hardware<'_, M, P> {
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

impl<M: Maker, P: Pace> Recording for Hardware<'_, M, P> {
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
    use atomos_syscall::uinput::{
        Description, Event, KEY_TAB, Kind, MULTITOUCH_TRACKING_ID, RELATIVE_X,
    };
    use atomos_syscall_process::Errno;

    use super::{
        ATTACHING, Device, Drive, Error, Hardware, POINTER_STEP, Pointing, Recording, Touching,
        Typing, compositor_reads, event_node, motion, offset,
    };
    use crate::input::{self, Emitter, Maker};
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
    struct Keeping(Sent, bool);

    impl Maker for Keeping {
        type Made = Kept;

        fn make(&self, _description: &Description) -> Result<Kept, input::Error> {
            Ok(Kept(Rc::clone(&self.0), !self.1))
        }
    }

    /// A clock that counts the pauses made of it, and on the `open`th lays
    /// the compositor's descriptor of the node.
    #[derive(Debug)]
    struct Counting {
        pauses: u32,
        open: u32,
        machine: Machine,
    }

    impl Pace for Counting {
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

    /// A machine whose compositor runs as 2999, and whose device input9
    /// has the node event21.
    fn machine() -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/2999/fd")).expect("laid out");
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/2999/exe")).expect("linked");
        std::os::unix::fs::symlink("/dev/input/event3", machine.path("/proc/2999/fd/10"))
            .expect("linked");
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
        assert!(compositor_reads(&machine, "/dev/input/event3"));
        assert!(!compositor_reads(&machine, "/dev/input/event21"));
    }

    #[test]
    fn a_pointer_is_attached_once_the_compositor_reads_it_and_steps_back_and_forth() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 3,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        assert!(matches!(hardware.step(0), Err(Error::Detached)));
        assert_eq!(
            hardware.attach(Device::Pointer).expect("attached"),
            "/dev/input/event21"
        );
        assert_eq!(hardware.pace.pauses, 3);
        assert_eq!(hardware.pace.now(), 0);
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
        assert_eq!(hardware.pace.pauses, 4);
        assert!(matches!(hardware.step(2), Err(Error::Detached)));
    }

    #[test]
    fn a_touchpad_s_finger_goes_down_moves_and_is_lifted() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 1,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        hardware.attach(Device::Touchpad).expect("attached");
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
        let pace = Counting {
            pauses: 0,
            open: 1,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        let frame = input::fingers_down(1, &[(500, 400), (700, 400)]);
        assert!(matches!(hardware.touch(&frame), Err(Error::Detached)));
        hardware.attach_touchpad().expect("attached");
        assert!(sent.borrow().is_empty(), "a finger went down unasked");
        hardware.touch(&frame).expect("sent");
        hardware.detach().expect("detached");
        let sent = sent.borrow();
        assert_eq!(sent.as_slice(), [frame, input::touch_ended()]);
    }

    /// A key is pressed and let go on the keyboard alone: asked of no
    /// keyboard, it is refused, and the keyboard goes with the others.
    #[test]
    fn a_keyboard_is_attached_once_the_compositor_reads_it_and_its_keys_are_pressed() {
        let (_directory, machine) = machine();
        let sent = Sent::default();
        let pace = Counting {
            pauses: 0,
            open: 2,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping(Rc::clone(&sent), false), pace);
        assert!(matches!(
            hardware.press(KEY_TAB, true),
            Err(Error::Detached)
        ));
        assert_eq!(
            hardware.attach_keyboard().expect("attached"),
            "/dev/input/event21"
        );
        assert_eq!(hardware.pace.pauses, 2);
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
    fn a_device_no_compositor_reads_is_given_up_after_its_deadline() {
        let (_directory, machine) = machine();
        let pace = Counting {
            pauses: 0,
            open: 0,
            machine: machine.clone(),
        };
        let mut hardware = Hardware::new(&machine, Keeping::default(), pace);
        let unread = hardware.attach(Device::Pointer).expect_err("unread");
        assert_eq!(
            unread.to_string(),
            "no compositor opened /dev/input/event21 within 10 s"
        );
        let polls = u32::try_from(ATTACHING.as_millis() / super::POLL.as_millis()).expect("few");
        assert_eq!(hardware.pace.pauses, polls);
        // A device sysfs names no node for, and one whose name is not read.
        std::fs::remove_dir(machine.path("/sys/class/input/input9/event21")).expect("removed");
        let nameless = hardware.attach(Device::Pointer).expect_err("no node");
        assert_eq!(
            nameless.to_string(),
            "/sys/class/input/input9 names no event node"
        );
        let mut unnamed = Hardware::new(
            &machine,
            Keeping(Sent::default(), true),
            Counting {
                pauses: 0,
                open: 0,
                machine: machine.clone(),
            },
        );
        assert!(matches!(
            unnamed.attach(Device::Touchpad),
            Err(Error::Injector(input::Error::Named(Errno::NOTTY)))
        ));
        assert_eq!(Device::Pointer.word(), "pointer");
        assert_eq!(Device::Touchpad.word(), "touchpad");
    }

    #[test]
    fn a_machine_without_uinput_or_a_compositor_that_reads_lacks_what_the_claim_needs() {
        let opened = Error::Injector(input::Error::Opened {
            path: "/dev/uinput".into(),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        });
        assert!(opened.absent());
        assert!(
            Error::Unread {
                node: "/dev/input/event21".to_owned()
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
        let mut hardware = Hardware::new(
            &machine,
            Keeping::default(),
            Counting {
                pauses: 0,
                open: 0,
                machine: machine.clone(),
            },
        );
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
