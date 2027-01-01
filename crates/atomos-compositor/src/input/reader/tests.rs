// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The reader at its seam: a source of the test's own, whose buffer is
//! the kernel's as evdev keeps it for one reader, read on the thread while
//! the loop takes nothing; the open protocol from the start to the stop;
//! and every way the thread can fail the loop.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Instant;

use atomos_journal::message::compositor::{
    COMPOSITOR_INPUT_DEVICE_NOT_GIVEN_BACK, COMPOSITOR_INPUT_DEVICE_REFUSED,
    COMPOSITOR_INPUT_DROPPED, COMPOSITOR_INPUT_NOT_LET_GO, COMPOSITOR_INPUT_READER_FAILED_LATE,
    INPUT_DEVICE_TAKEN,
};
use atomos_journal::{Priority, Said};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::tablet::TabletInfo;
use atomos_wayland_protocols::WireString;

use super::super::keyboard::Leds;
use super::super::queue::QUEUED_MOST;
use super::super::tablet::{Plugged, ToolFrame};
use super::super::{Devices, Error, Event};
use super::{ANSWER_WAIT, Keeper, Opening, Reader, Source};
use crate::logind::{self, DeviceNumber};

/// The events evdev keeps for one reader of a keyboard
/// (`drivers/input/evdev.c`, `EVDEV_MIN_BUFFER_SIZE`).
const KERNEL_EVENTS: usize = 64;

/// The events evdev queues for one change of a key: `MSC_SCAN`, `EV_KEY`
/// and `SYN_REPORT`.
const EVENTS_A_CHANGE: usize = 3;

/// `mkdir shell` and Return: twelve keys, each pressed and let go.
const TYPED: usize = 24;

/// The kernel's buffer of one reader of a device: a change that finds no
/// room drops every change waiting and is kept itself, as evdev's
/// `__pass_event` keeps only `SYN_DROPPED` and the newest; readable by its
/// eventfd while anything waits.
struct Kernel {
    waiting: Mutex<(VecDeque<Event>, usize)>,
    /// The tablets plugged, described, not yet read.
    plugged: Mutex<Vec<Plugged>>,
    drained: Condvar,
    readable: File,
    capacity: usize,
}

impl Kernel {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            waiting: Mutex::new((VecDeque::new(), 0)),
            plugged: Mutex::new(Vec::new()),
            drained: Condvar::new(),
            readable: File::from(eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd")),
            capacity,
        })
    }

    /// `event` from the device.
    fn bring(&self, event: Event) {
        let mut waiting = self.waiting.lock().expect("the buffer");
        if (waiting.0.len() + 1) * EVENTS_A_CHANGE > self.capacity {
            waiting.1 += waiting.0.len();
            waiting.0.clear();
        }
        waiting.0.push_back(event);
        drop(waiting);
        (&self.readable)
            .write_all(&1_u64.to_ne_bytes())
            .expect("rung");
    }

    /// A tablet plugged, described, with `event` after it.
    fn plug(&self, plugged: Plugged, event: Event) {
        self.plugged.lock().expect("the plugged").push(plugged);
        self.bring(event);
    }

    /// What its reader takes: everything that waits.
    fn take(&self) -> Vec<Event> {
        let mut count = [0; 8];
        let _answered = (&self.readable).read(&mut count);
        let mut waiting = self.waiting.lock().expect("the buffer");
        let taken = waiting.0.drain(..).collect();
        self.drained.notify_all();
        taken
    }

    /// Waits until its reader took everything.
    fn wait_drained(&self) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut waiting = self.waiting.lock().expect("the buffer");
        while !waiting.0.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "the reader never took the kernel's events");
            waiting = self.drained.wait_timeout(waiting, left).expect("waited").0;
        }
    }

    /// The changes dropped for want of room.
    fn lost(&self) -> usize {
        self.waiting.lock().expect("the buffer").1
    }
}

/// What a device let go of as the source is suspended brings: a Shift's
/// release.
const LET_GO: Event = Event::Key {
    time_us: 900,
    code: 42,
    pressed: false,
};

/// A key's change, stamped with its order.
fn change(index: usize) -> Event {
    Event::Key {
        time_us: i64::try_from(index).expect("small"),
        code: 30 + u32::try_from(index / 2).expect("small"),
        pressed: index % 2 == 0,
    }
}

/// What the test's source was asked, and what it is to do.
#[derive(Default)]
struct Asked {
    leds: Mutex<Vec<Leds>>,
    lit: Condvar,
    /// Its next read fails.
    failing: AtomicBool,
    /// Its next read panics.
    panicking: AtomicBool,
    /// Whether the source was dropped, its thread at its end.
    gone: Mutex<bool>,
    dropped: Condvar,
}

impl Asked {
    /// Waits until the source was dropped.
    fn wait_gone(&self) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut gone = self.gone.lock().expect("the end");
        while !*gone {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "the source was never dropped");
            gone = self.dropped.wait_timeout(gone, left).expect("waited").0;
        }
    }
}

/// A source of the test's own: a device's kernel buffer, and the devices
/// it opens through the loop -- at its start, again as it resumes --,
/// giving them back as it is suspended or stops.
struct Typed {
    kernel: Arc<Kernel>,
    opening: Opening,
    paths: Vec<PathBuf>,
    opened: Vec<(OwnedFd, DeviceNumber)>,
    /// The nodes of the devices it opened, not yet said added: as libinput
    /// adds a device once it opened it, at its next read.
    added: Vec<String>,
    asked: Arc<Asked>,
    /// A device it opens as it stops, which the loop refuses then.
    opens_as_it_stops: bool,
    /// Holds its resume until the test lets it go.
    resume_held: Option<mpsc::Receiver<Result<(), Error>>>,
}

impl Typed {
    fn open(&mut self) {
        let opened: Vec<_> = self
            .paths
            .iter()
            .filter_map(|path| {
                let device = self.opening.open(path)?;
                let node = path.file_name().and_then(|name| name.to_str());
                self.added.extend(node.map(str::to_owned));
                Some(device)
            })
            .collect();
        self.opened = opened;
    }

    fn close(&mut self) {
        for (_, device) in self.opened.drain(..) {
            self.opening.close(device);
        }
    }
}

impl AsFd for Typed {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.kernel.readable.as_fd()
    }
}

impl Source for Typed {
    fn read(
        &mut self,
        events: &mut Vec<Event>,
        said: &mut Vec<Said>,
        added: &mut Vec<String>,
        plugged: &mut Vec<Plugged>,
    ) -> Result<(), Error> {
        assert!(
            !self.asked.panicking.load(Ordering::SeqCst),
            "the source failed in itself, as a test asked"
        );
        plugged.append(&mut self.kernel.plugged.lock().expect("the plugged"));
        events.extend(self.kernel.take());
        added.append(&mut self.added);
        if self.asked.failing.load(Ordering::SeqCst) {
            said.push((
                Priority::Info,
                &INPUT_DEVICE_TAKEN,
                String::from("the last line before the fault"),
            ));
            return Err(Error::Read(io::Error::other("the device went away")));
        }
        Ok(())
    }

    fn suspend(&mut self) {
        self.close();
        self.kernel.bring(LET_GO);
    }

    fn resume(&mut self) -> Result<(), Error> {
        let resumed = self
            .resume_held
            .as_ref()
            .map_or(Ok(()), |held| held.recv().expect("let go"));
        self.open();
        resumed
    }

    fn set_leds(&mut self, leds: Leds) {
        self.asked.leds.lock().expect("the lights").push(leds);
        self.asked.lit.notify_all();
    }
}

impl Drop for Typed {
    fn drop(&mut self) {
        if self.opens_as_it_stops {
            assert!(self.opening.open(Path::new("/dev/input/late")).is_none());
        }
        self.close();
        *self.asked.gone.lock().expect("the end") = true;
        self.asked.dropped.notify_all();
    }
}

/// The loop's keeper: logind as a test's, refusing one path, saying what
/// it was asked.
#[derive(Clone, Default)]
struct Desk {
    told: Rc<RefCell<Vec<String>>>,
    refused: Option<PathBuf>,
    refuses_back: bool,
}

impl Keeper for Desk {
    fn take(&mut self, path: &Path) -> Result<(OwnedFd, DeviceNumber), logind::Error> {
        self.told
            .borrow_mut()
            .push(format!("take {}", path.display()));
        if self.refused.as_deref() == Some(path) {
            return Err(logind::Error::NotADevice {
                path: path.display().to_string(),
            });
        }
        let minor = u32::try_from(self.told.borrow().len()).expect("small");
        let null = File::open("/dev/null").expect("/dev/null");
        Ok((OwnedFd::from(null), DeviceNumber { major: 13, minor }))
    }

    fn give_back(&mut self, device: DeviceNumber) -> Result<(), logind::Error> {
        self.told
            .borrow_mut()
            .push(format!("give back {}:{}", device.major, device.minor));
        if self.refuses_back {
            return Err(logind::Error::NotADevice {
                path: String::from("/dev/input/gone"),
            });
        }
        Ok(())
    }
}

/// How the test's source starts.
#[derive(Default)]
struct Start {
    paths: Vec<PathBuf>,
    /// The kernel's buffer, with what waits in it at the start.
    kernel: Option<Arc<Kernel>>,
    opens_as_it_stops: bool,
    resume_held: Option<mpsc::Receiver<Result<(), Error>>>,
}

/// A reader of the test's source, its kernel and what it was asked.
fn reading(desk: Desk, start: Start) -> (Reader<Desk>, Arc<Kernel>, Arc<Asked>) {
    let kernel = start.kernel.unwrap_or_else(|| Kernel::new(KERNEL_EVENTS));
    let asked = Arc::new(Asked::default());
    let (theirs, ours) = (Arc::clone(&kernel), Arc::clone(&asked));
    let reader = Reader::new(desk, move |opening| {
        let mut typed = Typed {
            kernel: theirs,
            opening,
            paths: start.paths,
            opened: Vec::new(),
            added: Vec::new(),
            asked: ours,
            opens_as_it_stops: start.opens_as_it_stops,
            resume_held: start.resume_held,
        };
        typed.open();
        Ok(typed)
    })
    .expect("the reader");
    (reader, kernel, asked)
}

/// Waits until the reader's descriptor says something came.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn ready(reader: &Reader<Desk>) {
    let descriptor = reader.descriptor().expect("the descriptor");
    let mut asked = [PollFd::new(&descriptor, PollFlags::IN)];
    let within = Timespec {
        tv_sec: i64::try_from(Timeout::Answer.duration().as_secs()).expect("small"),
        tv_nsec: 0,
    };
    assert_eq!(
        poll(&mut asked, Some(&within)).expect("polled"),
        1,
        "the reader said nothing"
    );
}

/// What the reader brought once it said something.
fn read_ready(reader: &mut Reader<Desk>) -> Result<Vec<Event>, Error> {
    ready(reader);
    reader.events(1280, 800)
}

/// The first events the reader brings. A read may bring nothing: the
/// doorbell also rings for the thread's answers.
fn read_some(reader: &mut Reader<Desk>) -> Vec<Event> {
    loop {
        let events = read_ready(reader).expect("the events");
        if !events.is_empty() {
            return events;
        }
    }
}

/// The fault the reader says, nothing read before it.
fn read_fault(reader: &mut Reader<Desk>) -> Error {
    loop {
        match read_ready(reader) {
            Ok(events) => assert_eq!(events, []),
            Err(error) => return error,
        }
    }
}

#[test]
fn keys_typed_while_the_loop_takes_nothing_wait_for_it_whole_and_in_order() {
    // Breaker, the order before the thread: the kernel's buffer read only
    // when the loop takes it, after the keys were typed, keeps the last of
    // them -- every change before the 22nd dropped, as the Console's keys
    // were.
    let kernel = Kernel::new(KERNEL_EVENTS);
    for index in 0..TYPED {
        kernel.bring(change(index));
    }
    assert_eq!(kernel.lost(), 21);
    assert_eq!(kernel.take(), (21..TYPED).map(change).collect::<Vec<_>>());
    // Read on the thread, the loop held for the whole typing: the thread
    // empties the kernel's buffer with the loop taking nothing -- each
    // change is typed once the one before was read, so what this pins is
    // the reading without the loop, not its pace; that the thread reads in
    // time at QEMU's pace was measured, not tested (roadmap M22.440) --,
    // and every change waits for the loop, in order, with the kernel's
    // stamps.
    let (mut reader, kernel, _asked) = reading(Desk::default(), Start::default());
    for index in 0..TYPED {
        kernel.bring(change(index));
        kernel.wait_drained();
    }
    // The last change may still be on its way into the queue as the loop
    // first takes it: taken until all have come.
    let mut taken = Vec::new();
    while taken.len() < TYPED {
        taken.extend(read_ready(&mut reader).expect("the events"));
    }
    assert_eq!(taken, (0..TYPED).map(change).collect::<Vec<_>>());
    assert_eq!(reader.take_said(), []);
}

#[test]
fn what_the_thread_read_is_said_brought_until_the_loop_took_it() {
    // The session asks before it reads its clients (roadmap M0.622): yes
    // while a change waits, no once it was taken and the doorbell answered.
    let (mut reader, kernel, _asked) = reading(Desk::default(), Start::default());
    kernel.bring(change(0));
    ready(&reader);
    let waiting = reader.brought();
    assert_eq!(read_some(&mut reader), [change(0)]);
    // The doorbell may have rung again for the change taken: answered.
    assert_eq!(reader.events(1280, 800).expect("the events"), []);
    assert_eq!([waiting, reader.brought()], [true, false]);
}

#[test]
fn every_device_is_opened_by_the_loop_from_the_start_through_a_resume_to_the_stop() {
    let desk = Desk {
        refused: Some(PathBuf::from("/dev/input/event1")),
        ..Desk::default()
    };
    let told = Rc::clone(&desk.told);
    let paths = [
        "/dev/input/event0",
        "/dev/input/event1",
        "/dev/input/event2",
    ]
    .map(PathBuf::from)
    .to_vec();
    let (mut reader, kernel, _asked) = reading(
        desk,
        Start {
            paths,
            ..Start::default()
        },
    );
    assert_eq!(
        *told.borrow(),
        [
            "take /dev/input/event0",
            "take /dev/input/event1",
            "take /dev/input/event2"
        ]
    );
    assert_eq!(
        reader.take_said(),
        [(
            Priority::Warning,
            &COMPOSITOR_INPUT_DEVICE_REFUSED,
            String::from(
                "the input device /dev/input/event1 is not the session's: /dev/input/event1 \
                 is no character device"
            )
        )]
    );
    // Logind's answer alone takes no device: the source empties what the
    // node held before it adds it, so that a key sent before is lost.
    // Each device the source added is taken by its node, once, as the
    // loop takes what was read; the one logind refused is none.
    assert_eq!(reader.take_taken(), Vec::<String>::new());
    kernel.bring(change(0));
    // The doorbell may have rung for the start's answer first: taken until
    // the change has come.
    let mut taken = Vec::new();
    while taken.is_empty() {
        taken.extend(read_ready(&mut reader).expect("the events"));
    }
    assert_eq!(taken, [change(0)]);
    assert_eq!(reader.take_taken(), ["event0", "event2"]);
    assert_eq!(reader.take_taken(), Vec::<String>::new());
    // Let go, every device is given back before the suspend returns, and
    // what it released is read with it.
    told.borrow_mut().clear();
    reader.suspend();
    assert_eq!(*told.borrow(), ["give back 13:1", "give back 13:3"]);
    assert_eq!(reader.events(1280, 800).expect("the events"), [LET_GO]);
    told.borrow_mut().clear();
    reader.resume().expect("resumed");
    assert_eq!(told.borrow().len(), 3);
    told.borrow_mut().clear();
    drop(reader);
    assert_eq!(*told.borrow(), ["give back 13:1", "give back 13:3"]);
}

#[test]
fn a_device_the_thread_opens_as_it_stops_is_refused_and_one_not_given_back_is_said() {
    let desk = Desk {
        refuses_back: true,
        ..Desk::default()
    };
    let told = Rc::clone(&desk.told);
    let (mut reader, _kernel, _asked) = reading(
        desk,
        Start {
            paths: vec![PathBuf::from("/dev/input/event0")],
            opens_as_it_stops: true,
            ..Start::default()
        },
    );
    reader.suspend();
    assert_eq!(
        reader.take_said(),
        [(
            Priority::Warning,
            &COMPOSITOR_INPUT_DEVICE_NOT_GIVEN_BACK,
            String::from(
                "the input device 13:1 could not be given back: /dev/input/gone is no \
                 character device"
            )
        )]
    );
    told.borrow_mut().clear();
    // Stopping, the loop opens nothing any more: the test's source asserts
    // the refusal, and nothing was taken.
    drop(reader);
    assert_eq!(*told.borrow(), Vec::<String>::new());
}

#[test]
fn the_lights_reach_the_source_and_a_position_is_counted_on_the_loop_s_output() {
    let (mut reader, kernel, asked) = reading(Desk::default(), Start::default());
    let lit = Leds {
        caps: true,
        ..Leds::default()
    };
    reader.set_leds(lit);
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut leds = asked.leds.lock().expect("the lights");
    while leds.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "the lights never reached the source");
        leds = asked.lit.wait_timeout(leds, left).expect("waited").0;
    }
    assert_eq!(*leds, [lit]);
    drop(leds);
    assert!(format!("{reader:?}").starts_with("Reader"));
    kernel.bring(Event::Position {
        time_us: 5,
        x: 0.5,
        y: 0.25,
    });
    assert_eq!(
        read_some(&mut reader),
        [Event::Position {
            time_us: 5,
            x: 640.0,
            y: 200.0
        }]
    );
    // A touch screen's points are counted on the same space; a lift has no
    // place to count.
    for event in [
        Event::TouchDown {
            time_us: 6,
            point: 2,
            x: 0.25,
            y: 0.5,
        },
        Event::TouchMotion {
            time_us: 7,
            point: 2,
            x: 1.0,
            y: 1.0,
        },
        Event::TouchUp {
            time_us: 8,
            point: 2,
        },
    ] {
        kernel.bring(event);
    }
    let mut read = Vec::new();
    while read.len() < 3 {
        read.extend(read_some(&mut reader));
    }
    assert_eq!(
        read,
        [
            Event::TouchDown {
                time_us: 6,
                point: 2,
                x: 320.0,
                y: 400.0,
            },
            Event::TouchMotion {
                time_us: 7,
                point: 2,
                x: 1280.0,
                y: 800.0,
            },
            Event::TouchUp {
                time_us: 8,
                point: 2,
            },
        ]
    );
}

/// Verifies: M22.155. Technique: state transition (a tablet plugged, its
/// tool's frame). Oracle: the reader's rule, a tablet described beside the
/// queue and before its events, and a tool's place counted on the loop's
/// output as a touch's is.
#[test]
fn a_tablet_plugged_is_described_before_its_tool_s_frame_is_read() {
    let (mut reader, kernel, _asked) = reading(Desk::default(), Start::default());
    // A tablet plugged is described before its tool's frame, which is
    // counted on the same space.
    let tablet = Plugged::Tablet {
        device: 1,
        info: TabletInfo {
            name: WireString::default(),
            vendor: 0x056a,
            product: 0x0357,
            path: WireString::default(),
            bus: None,
        },
    };
    let frame = ToolFrame {
        x: 0.5,
        y: 0.5,
        pressure: 9,
        ..ToolFrame::default()
    };
    kernel.plug(
        tablet.clone(),
        Event::Tool {
            time_us: 9,
            tool: 1,
            frame,
        },
    );
    assert_eq!(
        read_some(&mut reader),
        [Event::Tool {
            time_us: 9,
            tool: 1,
            frame: ToolFrame {
                x: 640.0,
                y: 400.0,
                ..frame
            },
        }]
    );
    assert_eq!(reader.take_plugged(), [tablet]);
    assert_eq!(reader.take_plugged(), []);
}

#[test]
fn past_the_queue_s_bound_what_was_dropped_is_said() {
    // Everything waits in the kernel as the thread starts: its first read,
    // before it answers the start, takes it all into the queue.
    let kernel = Kernel::new(usize::MAX);
    for index in 0..=QUEUED_MOST {
        kernel.bring(Event::Key {
            time_us: i64::try_from(index).expect("small"),
            code: 30,
            pressed: true,
        });
    }
    let (mut reader, _kernel, _asked) = reading(
        Desk::default(),
        Start {
            kernel: Some(kernel),
            ..Start::default()
        },
    );
    let events = reader.events(1280, 800).expect("the events");
    assert_eq!(events.len(), QUEUED_MOST);
    assert_eq!(
        reader.take_said(),
        [(
            Priority::Warning,
            &COMPOSITOR_INPUT_DROPPED,
            String::from(
                "the session took no input while 16384 events waited: 1 event(s) dropped and 0 \
                 pointer motion(s) merged"
            )
        )]
    );
}

#[test]
fn a_read_that_fails_ends_the_reading_with_its_error_and_what_came_before_it_is_said() {
    let (mut reader, kernel, asked) = reading(Desk::default(), Start::default());
    asked.failing.store(true, Ordering::SeqCst);
    kernel.bring(change(0));
    // The thread read the key and failed, and has ended, before the loop
    // reads: the key is handed on first, the fault at the next read.
    asked.wait_gone();
    assert_eq!(read_ready(&mut reader).expect("the key"), [change(0)]);
    let error = read_ready(&mut reader).expect_err("the fault");
    assert_eq!(
        atomos_error::said(&error),
        "libinput's events could not be read: the device went away"
    );
    assert!(reader.take_said().contains(&(
        Priority::Info,
        &INPUT_DEVICE_TAKEN,
        String::from("the last line before the fault")
    )));
    // The thread has ended: what the loop asks then finds it gone.
    assert_eq!(
        atomos_error::said(&reader.resume().expect_err("no thread")),
        "the thread that reads the input devices ended"
    );
    reader.suspend();
    assert_eq!(
        reader.take_said(),
        [(
            Priority::Warning,
            &COMPOSITOR_INPUT_NOT_LET_GO,
            String::from(
                "the input devices could not be let go: the thread that reads the input \
                 devices ended"
            )
        )]
    );
    assert_eq!(
        atomos_error::said(&reader.events(1, 1).expect_err("no thread")),
        "the thread that reads the input devices ended"
    );
}

#[test]
fn a_source_that_fails_its_first_read_or_its_making_fails_the_reading() {
    let failing = Arc::new(Asked::default());
    failing.failing.store(true, Ordering::SeqCst);
    let kernel = Kernel::new(KERNEL_EVENTS);
    let (theirs, ours) = (Arc::clone(&kernel), Arc::clone(&failing));
    let mut reader = Reader::new(Desk::default(), move |opening| {
        Ok(Typed {
            kernel: theirs,
            opening,
            paths: Vec::new(),
            opened: Vec::new(),
            added: Vec::new(),
            asked: ours,
            opens_as_it_stops: false,
            resume_held: None,
        })
    })
    .expect("started");
    assert_eq!(
        atomos_error::said(&read_fault(&mut reader)),
        "libinput's events could not be read: the device went away"
    );
    let refused = Reader::new(Desk::default(), |_opening| {
        Err::<Typed, _>(Error::Seat(String::from("seat9")))
    });
    assert_eq!(
        atomos_error::said(&refused.expect_err("refused")),
        "libinput could not take the seat seat9"
    );
}

#[test]
fn a_thread_that_failed_in_itself_is_said_ended() {
    let (mut reader, kernel, asked) = reading(Desk::default(), Start::default());
    asked.panicking.store(true, Ordering::SeqCst);
    kernel.bring(change(0));
    let error = read_fault(&mut reader);
    assert_eq!(
        atomos_error::said(&error),
        "the thread that reads the input devices ended"
    );
}

#[test]
fn a_thread_that_does_not_answer_within_its_bound_is_said_and_its_late_answer_let_go() {
    // Its resume held past the bound: the loop goes on, saying so; the
    // late answer is not taken for the next ask's.
    let (release, held) = mpsc::channel();
    let (mut reader, kernel, _asked) = reading(
        Desk::default(),
        Start {
            resume_held: Some(held),
            ..Start::default()
        },
    );
    let asked_at = Instant::now();
    assert_eq!(
        atomos_error::said(&reader.resume().expect_err("unanswered")),
        "the thread that reads the input devices did not answer within 5 s"
    );
    assert!(asked_at.elapsed() >= ANSWER_WAIT);
    release.send(Ok(())).expect("let go");
    // The suspend waits past the resume's late answer for its own, which
    // comes once the thread read what the suspend let go of: the breaker,
    // an answer taken by its order alone, returns before.
    reader.suspend();
    assert_eq!(reader.events(1280, 800).expect("the events"), [LET_GO]);
    assert_eq!(reader.take_said(), []);
    // A late answer read by the loop's read, a failure, is said.
    assert!(reader.resume().is_err());
    release
        .send(Err(Error::Seat(String::from("seat9"))))
        .expect("let go");
    let late = (
        Priority::Warning,
        &COMPOSITOR_INPUT_READER_FAILED_LATE,
        String::from(
            "the thread that reads the input devices failed in what it answered late: libinput \
             could not take the seat seat9",
        ),
    );
    let mut events = Vec::new();
    while !reader.take_said().contains(&late) {
        events.extend(read_ready(&mut reader).expect("the events"));
    }
    assert_eq!(events, []);
    kernel.bring(change(0));
    assert_eq!(read_some(&mut reader), [change(0)]);
    // Its making held past the bound: the start fails, and the stop gives
    // the thread up after the bound.
    let (release, held) = mpsc::channel::<Result<(), Error>>();
    let abandoned = Arc::new(Asked::default());
    let theirs = Arc::clone(&abandoned);
    let started = Instant::now();
    let unstarted = Reader::new(Desk::default(), move |opening| {
        held.recv().expect("let go")?;
        Ok(Typed {
            kernel: Kernel::new(KERNEL_EVENTS),
            opening,
            paths: Vec::new(),
            opened: Vec::new(),
            added: Vec::new(),
            asked: theirs,
            opens_as_it_stops: false,
            resume_held: None,
        })
    });
    assert_eq!(
        atomos_error::said(&unstarted.expect_err("unanswered")),
        "the thread that reads the input devices did not answer within 5 s"
    );
    assert!(started.elapsed() >= 2 * ANSWER_WAIT);
    // Let go, the thread answers a loop that is gone, finds the stop it was
    // asked, and drops its source last.
    release.send(Ok(())).expect("let go");
    abandoned.wait_gone();
}
