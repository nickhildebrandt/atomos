// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/native/meta-seat-impl.c`,
//! `src/backends/native/meta-device-pool.c`; read in behaviour, a device opened by the loop and
//! not by the reading thread.
//!
//! The seat's devices read on a thread of their own, so that nothing the
//! session's loop does -- a frame drawn, a mode set, a hot plug's probe, a
//! call of logind's -- keeps the kernel's buffer of a device unread: Mutter
//! main's input thread (`meta-seat-impl.c`, `input_thread`).
//!
//! The kernel keeps 64 events for each reader of a device
//! (`drivers/input/evdev.c`, `EVDEV_MIN_BUFFER_SIZE`); a reader that is
//! late drops them all but the newest, and libinput, finding the drop
//! (`SYN_DROPPED`), only catches up with the keys' state: the keys pressed
//! and let go between are gone. Read on the loop, a keyboard lost every key
//! after the first that was typed into a Console just opened, at a test's
//! pace, while the loop drew its window under the software rasteriser for
//! 189 to 298 ms (block lostkeys, 2026-12-26).
//!
//! The thread ([`Reader::new`]) owns the source -- libinput
//! ([`super::libinput::Context`]), or a test's own ([`Source`]) -- and
//! reads it whenever its descriptor says it brought something. What it
//! read waits for the loop in a bounded queue ([`super::queue`]), with the
//! kernel's time stamps; the reader's descriptor wakes the loop
//! ([`super::Devices::descriptor`]), which takes it at its next turn. A
//! loop held for a frame delays the keys by that frame, and loses none.
//! A tablet or a pad plugged is described beside the queue
//! ([`super::Devices::take_plugged`]), under the same lock and before its
//! events, so that the loop knows it before it reads any of them.
//! The loop's own asks -- let every device go, take them again, light the
//! keyboards -- go to the thread, and the loop waits for the first two to
//! be done, serving the thread meanwhile, so that what they release is
//! read before the session goes on ([`super::Devices`]).
//!
//! **Where it departs from Mutter:** Mutter's input thread opens a device
//! itself, calling logind's `TakeDevice` over GDBus, which any thread may
//! call (`meta-device-pool.c`). Here the connection to logind is the
//! loop's alone and holds no lock, and `TakeDevice` must come over the
//! connection that took control of the session; so the thread asks the
//! loop to open each device ([`Opening`]) and waits for its answer, which
//! the loop gives when it takes the next events or while it waits for the
//! thread ([`Keeper`]). The devices found again as the session comes back
//! to the front are opened while the loop waits for the thread; a device
//! plugged while the loop is held waits for it, and the thread with it,
//! which reads no other device meanwhile: a keyboard typed on then may
//! lose keys as on the loop. A device closed is given back without
//! waiting.
//!
//! **What the reader does not say:** that the kernel dropped a device's
//! events. libinput says so (`SYN_DROPPED event - some input events have
//! been lost`) only in its log at the priority `info`, and reading its log
//! is a call into C that the compositor makes nowhere (CONTRIBUTING §3;
//! the owner's question Q-707 in `docs/QUESTIONS.md`). With the thread, a
//! drop needs the thread itself held for the kernel's 64 events.
//!
//! What a loop held for minutes leaves is bounded ([`super::queue`]), and
//! what the bound dropped or merged is said. Every wait of the loop for
//! the thread is bounded by [`ANSWER_WAIT`] for the thread's next word.

use std::cell::RefCell;
use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use atomos_journal::message::compositor::{
    COMPOSITOR_INPUT_DEVICE_NOT_GIVEN_BACK, COMPOSITOR_INPUT_DROPPED, COMPOSITOR_INPUT_NOT_LET_GO,
    COMPOSITOR_INPUT_READER_FAILED_LATE,
};
use atomos_journal::{Priority, Said};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::time::Timespec;

use super::keyboard::Leds;
use super::queue::Queue;
use super::tablet::{Plugged, ToolFrame};
use super::{Devices, Error, Event};
use crate::logind::{self, DeviceNumber, Logind};

/// The longest the loop waits for the thread's next word -- its answer to
/// an ask, or a device it asks to open -- before it takes the thread for
/// gone: logind's own bound for one call ([`logind::ANSWER`]). The thread
/// waits on nothing but libinput's calls, which do not block, and on the
/// loop, which serves it within the same wait.
pub const ANSWER_WAIT: Duration = logind::ANSWER;

/// What the session's loop does for the thread: opens the devices it
/// reads and gives them back -- logind, which opens every device of the
/// session's.
pub trait Keeper {
    /// The device at `path`, opened, and its number.
    ///
    /// # Errors
    ///
    /// When it is not the session's to open.
    fn take(&mut self, path: &Path) -> Result<(OwnedFd, DeviceNumber), logind::Error>;

    /// The device `device` given back.
    ///
    /// # Errors
    ///
    /// When it cannot be.
    fn give_back(&mut self, device: DeviceNumber) -> Result<(), logind::Error>;
}

impl Keeper for Rc<RefCell<Logind>> {
    fn take(&mut self, path: &Path) -> Result<(OwnedFd, DeviceNumber), logind::Error> {
        self.borrow_mut().take_device(path)
    }

    fn give_back(&mut self, device: DeviceNumber) -> Result<(), logind::Error> {
        self.borrow_mut().release_device(device)
    }
}

/// What the thread reads: libinput, or a test's own. Made on the thread
/// and used there alone.
pub trait Source: AsFd {
    /// Every event that waits, appended to `events`, every line said of
    /// the devices since the last call, to `said`, the event node,
    /// `event<N>`, of each device added since the last call, to `added`
    /// ([`super::Devices::take_taken`]), and every tablet and pad plugged,
    /// described, to `plugged`. A pointer's position is a share of the
    /// output, from 0 to 1 on each axis: the loop counts it on the output
    /// it has then.
    ///
    /// # Errors
    ///
    /// When the devices' events cannot be read.
    fn read(
        &mut self,
        events: &mut Vec<Event>,
        said: &mut Vec<Said>,
        added: &mut Vec<String>,
        plugged: &mut Vec<Plugged>,
    ) -> Result<(), Error>;

    /// Lets every device go; what that releases waits to be read.
    fn suspend(&mut self);

    /// Takes the devices again.
    ///
    /// # Errors
    ///
    /// When the seat cannot be taken again.
    fn resume(&mut self) -> Result<(), Error>;

    /// Lights `leds` on every keyboard, and on those found later.
    fn set_leds(&mut self, leds: Leds);
}

/// The thread's way to the loop for a device: opened by the loop's
/// [`Keeper`], and given back.
#[derive(Debug)]
pub struct Opening {
    requests: mpsc::Sender<Request>,
    ready: Doorbell,
}

impl Opening {
    /// The device at `path`, opened by the loop, and its number; none
    /// where the loop refused it or is gone. Waits for the loop's answer.
    #[must_use]
    pub fn open(&self, path: &Path) -> Option<(OwnedFd, DeviceNumber)> {
        let (answer, answered) = mpsc::sync_channel(1);
        self.requests
            .send(Request::Open {
                path: path.to_owned(),
                answer,
            })
            .ok()?;
        self.ready.ring();
        answered.recv().ok().flatten()
    }

    /// The device `device` given back by the loop, without waiting.
    pub fn close(&self, device: DeviceNumber) {
        // A loop gone takes nothing back.
        let _sent = self
            .requests
            .send(Request::Release(device))
            .map(|()| self.ready.ring());
    }
}

/// What the thread asks of the loop.
enum Request {
    /// A device opened.
    Open {
        path: PathBuf,
        answer: mpsc::SyncSender<Option<(OwnedFd, DeviceNumber)>>,
    },
    /// A device given back.
    Release(DeviceNumber),
    /// The answer to the start or to an ask the loop waits for.
    Done(Result<(), Error>),
}

/// What the loop asks of the thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Suspend,
    Resume,
    Leds(Leds),
    Stop,
}

/// What the thread read and the loop did not take yet.
#[derive(Debug, Default)]
struct Shared {
    queue: Queue,
    said: Vec<Said>,
    /// The event nodes of the devices the source added, in its order.
    added: Vec<String>,
    /// The tablets and pads plugged, described: each before its events
    /// in the queue.
    plugged: Vec<Plugged>,
    /// Why the thread stopped reading, where it failed.
    failed: Option<Error>,
}

/// An `eventfd(2)` one side rings and the other answers: the loop's
/// descriptor for what the thread read, and the thread's for what the loop
/// asks.
#[derive(Debug, Clone)]
struct Doorbell(Arc<File>);

impl Doorbell {
    fn new() -> Result<Self, Error> {
        let counter = eventfd(0, EventfdFlags::NONBLOCK)
            .map_err(io::Error::from)
            .map_err(Error::Start)?;
        Ok(Self(Arc::new(File::from(counter))))
    }

    /// Rung: readable until answered.
    fn ring(&self) {
        // A write fails only where the counter is at its greatest: it is
        // rung already.
        let _rung = self.0.as_ref().write(&1_u64.to_ne_bytes());
    }

    /// Answered: not readable until rung again.
    fn answer(&self) {
        let mut count = [0; 8];
        // Nothing to read is an answer as good.
        let _read = self.0.as_ref().read(&mut count);
    }
}

/// What rings the loop as the thread ends, its own end or a panic's
/// unwinding: dropped last, after every end of the thread's channels, so
/// that the loop's next read finds the thread gone.
struct Ending(Doorbell);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.ring();
    }
}

/// The seat's devices, read on a thread of their own.
pub struct Reader<K: Keeper> {
    keeper: K,
    commands: mpsc::Sender<Command>,
    asked: Doorbell,
    requests: mpsc::Receiver<Request>,
    ready: Doorbell,
    shared: Arc<Mutex<Shared>>,
    said: Vec<Said>,
    /// The event nodes of the devices the source added since they were
    /// last taken, `event<N>` ([`Devices::take_taken`]).
    taken: Vec<String>,
    /// The tablets and pads plugged since they were last taken
    /// ([`Devices::take_plugged`]).
    plugged: Vec<Plugged>,
    /// The answers still to come to asks no wait took them for: the next
    /// as many answers are theirs, the thread answering in order.
    late: usize,
    thread: Option<thread::JoinHandle<()>>,
}

impl<K: Keeper> fmt::Debug for Reader<K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("said", &self.said)
            .field("taken", &self.taken)
            .finish_non_exhaustive()
    }
}

impl<K: Keeper> Reader<K> {
    /// The devices of the source `make` makes on a thread of its own, each
    /// opened by `keeper` as the thread asks; returns once the source is
    /// made and what it found is read.
    ///
    /// # Errors
    ///
    /// When the thread cannot start, the source cannot be made, or the
    /// thread does not answer within [`ANSWER_WAIT`].
    pub fn new<S: Source>(
        keeper: K,
        make: impl FnOnce(Opening) -> Result<S, Error> + Send + 'static,
    ) -> Result<Self, Error> {
        let (commands, asks) = mpsc::channel();
        let (requests, asked_by_thread) = mpsc::channel();
        let asked = Doorbell::new()?;
        let ready = Doorbell::new()?;
        let shared = Arc::new(Mutex::new(Shared::default()));
        let link = Link {
            commands: asks,
            asked: asked.clone(),
            requests,
            ready: ready.clone(),
            shared: Arc::clone(&shared),
        };
        let ending = Ending(ready.clone());
        let thread = thread::Builder::new()
            .name(String::from("input"))
            .spawn(move || {
                // Rings the loop however the thread ends, so that its end is
                // read.
                let _ending = ending;
                link.serve(make);
            })
            .map_err(Error::Start)?;
        let mut reader = Self {
            keeper,
            commands,
            asked,
            requests: asked_by_thread,
            ready,
            shared,
            said: Vec::new(),
            taken: Vec::new(),
            plugged: Vec::new(),
            late: 0,
            thread: Some(thread),
        };
        reader.wait()?;
        Ok(reader)
    }

    /// `command` asked of the thread.
    fn ask(&self, command: Command) {
        // A thread gone is found by the next wait or read.
        if self.commands.send(command).is_ok() {
            self.asked.ring();
        }
    }

    /// The thread's answer to what it was asked, waited for while every
    /// device it asks for is served.
    fn wait(&mut self) -> Result<(), Error> {
        loop {
            match self.requests.recv_timeout(ANSWER_WAIT) {
                Ok(Request::Done(answer)) if self.late == 0 => return answer,
                Ok(request) => self.serve(request),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.late += 1;
                    return Err(Error::Unanswered(ANSWER_WAIT));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(self.ended()),
            }
        }
    }

    /// `request` of the thread's done: a device opened or given back, or
    /// an answer no wait takes any more, said where it is a failure.
    fn serve(&mut self, request: Request) {
        match request {
            Request::Open { path, answer } => {
                let opened = self
                    .keeper
                    .take(&path)
                    .map_err(|error| {
                        self.said.push(super::libinput::refused(&path, &error));
                    })
                    .ok();
                // A thread that stopped waiting takes no answer.
                let _answered = answer.send(opened);
            }
            Request::Release(device) => {
                if let Err(error) = self.keeper.give_back(device) {
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_INPUT_DEVICE_NOT_GIVEN_BACK,
                        format!(
                            "the input device {}:{} could not be given back: {}",
                            device.major,
                            device.minor,
                            atomos_error::said(&error)
                        ),
                    ));
                }
            }
            Request::Done(answer) => {
                self.late = self.late.saturating_sub(1);
                if let Err(error) = answer {
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_INPUT_READER_FAILED_LATE,
                        format!(
                            "the thread that reads the input devices failed in what it \
                             answered late: {}",
                            atomos_error::said(&error)
                        ),
                    ));
                }
            }
        }
    }

    /// Why the thread is gone: what it failed in, or its end.
    fn ended(&self) -> Error {
        self.lock().failed.take().unwrap_or(Error::Ended)
    }

    /// The state shared with the thread. A thread that panicked holding it
    /// left it whole: it is a queue and lines.
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<K: Keeper> Devices for Reader<K> {
    fn events(&mut self, width: u32, height: u32) -> Result<Vec<Event>, Error> {
        self.ready.answer();
        let gone = loop {
            match self.requests.try_recv() {
                Ok(request) => self.serve(request),
                Err(mpsc::TryRecvError::Empty) => break false,
                Err(mpsc::TryRecvError::Disconnected) => break true,
            }
        };
        let (events, overflow, mut said, mut added, mut plugged, failed) = {
            let mut shared = self.lock();
            let (events, overflow) = shared.queue.take();
            // What the thread read before its fault or its end is handed
            // on first, the fault at the next read, which the doorbell
            // then asks for.
            let failed = if events.is_empty() {
                shared
                    .failed
                    .take()
                    .or_else(|| gone.then_some(Error::Ended))
            } else {
                if gone || shared.failed.is_some() {
                    self.ready.ring();
                }
                None
            };
            let added = std::mem::take(&mut shared.added);
            (
                events,
                overflow,
                std::mem::take(&mut shared.said),
                added,
                std::mem::take(&mut shared.plugged),
                failed,
            )
        };
        self.said.append(&mut said);
        self.taken.append(&mut added);
        self.plugged.append(&mut plugged);
        if let Some(line) = overflow.said() {
            self.said
                .push((Priority::Warning, &COMPOSITOR_INPUT_DROPPED, line));
        }
        if let Some(error) = failed {
            return Err(error);
        }
        let (width, height) = (f64::from(width), f64::from(height));
        Ok(events
            .into_iter()
            .map(|event| match event {
                Event::Position { time_us, x, y } => Event::Position {
                    time_us,
                    x: x * width,
                    y: y * height,
                },
                Event::TouchDown {
                    time_us,
                    point,
                    x,
                    y,
                } => Event::TouchDown {
                    time_us,
                    point,
                    x: x * width,
                    y: y * height,
                },
                Event::TouchMotion {
                    time_us,
                    point,
                    x,
                    y,
                } => Event::TouchMotion {
                    time_us,
                    point,
                    x: x * width,
                    y: y * height,
                },
                Event::Tool {
                    time_us,
                    tool,
                    frame,
                } => Event::Tool {
                    time_us,
                    tool,
                    frame: ToolFrame {
                        x: frame.x * width,
                        y: frame.y * height,
                        ..frame
                    },
                },
                other => other,
            })
            .collect())
    }

    fn suspend(&mut self) {
        self.ask(Command::Suspend);
        if let Err(error) = self.wait() {
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_INPUT_NOT_LET_GO,
                format!(
                    "the input devices could not be let go: {}",
                    atomos_error::said(&error)
                ),
            ));
        }
    }

    fn resume(&mut self) -> Result<(), Error> {
        self.ask(Command::Resume);
        self.wait()
    }

    fn set_leds(&mut self, leds: Leds) {
        self.ask(Command::Leds(leds));
    }

    fn descriptor(&self) -> Result<OwnedFd, io::Error> {
        self.ready.0.as_fd().try_clone_to_owned()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn brought(&self) -> bool {
        let mut doorbell = [PollFd::new(self.ready.0.as_ref(), PollFlags::IN)];
        let at_once = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut doorbell, Some(&at_once)).is_ok_and(|ready| ready > 0)
    }

    fn take_said(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.said)
    }

    fn take_taken(&mut self) -> Vec<String> {
        std::mem::take(&mut self.taken)
    }

    fn take_plugged(&mut self) -> Vec<Plugged> {
        std::mem::take(&mut self.plugged)
    }
}

impl<K: Keeper> Drop for Reader<K> {
    /// Stops the thread, giving back every device it closes on its way,
    /// and joins it, as long as it keeps talking within [`ANSWER_WAIT`].
    fn drop(&mut self) {
        self.ask(Command::Stop);
        loop {
            match self.requests.recv_timeout(ANSWER_WAIT) {
                Ok(Request::Open { answer, .. }) => {
                    let _refused = answer.send(None);
                }
                Ok(request) => self.serve(request),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => return,
            }
        }
        // A thread that panicked has said why on standard error.
        let _joined = self.thread.take().map(thread::JoinHandle::join);
    }
}

/// The thread's ends of what it shares with the loop.
struct Link {
    commands: mpsc::Receiver<Command>,
    asked: Doorbell,
    requests: mpsc::Sender<Request>,
    ready: Doorbell,
    shared: Arc<Mutex<Shared>>,
}

impl Link {
    /// The thread: makes the source, reads what it found, says it started,
    /// and then reads it whenever it brings something, and does what the
    /// loop asks, until it is told to stop or the loop is gone. What it
    /// failed in ends it, and the loop's next read says it.
    fn serve<S: Source>(self, make: impl FnOnce(Opening) -> Result<S, Error>) {
        let opening = Opening {
            requests: self.requests.clone(),
            ready: self.ready.clone(),
        };
        let mut source = match make(opening) {
            Ok(source) => source,
            Err(error) => {
                self.answer(Err(error));
                return;
            }
        };
        let found = self.read(&mut source);
        self.answer(Ok(()));
        if let Err(error) = found.and_then(|()| self.run(&mut source)) {
            self.fail(error);
        }
    }

    /// Reads `source` whenever it brings something, and does what the
    /// loop asks, until it is told to stop or the loop is gone.
    fn run(&self, source: &mut impl Source) -> Result<(), Error> {
        loop {
            let (brought, asked) = waited(source, &self.asked)?;
            if asked && !self.follow(source)? {
                return Ok(());
            }
            if brought {
                self.read(source)?;
            }
        }
    }

    /// Does what the loop asked; whether to go on.
    fn follow(&self, source: &mut impl Source) -> Result<bool, Error> {
        self.asked.answer();
        loop {
            match self.commands.try_recv() {
                Ok(Command::Suspend) => {
                    source.suspend();
                    let read = self.read(source);
                    self.answer(Ok(()));
                    read?;
                }
                Ok(Command::Resume) => {
                    let resumed = source.resume();
                    let read = self.read(source);
                    self.answer(resumed);
                    read?;
                }
                Ok(Command::Leds(leds)) => source.set_leds(leds),
                Ok(Command::Stop) | Err(mpsc::TryRecvError::Disconnected) => return Ok(false),
                Err(mpsc::TryRecvError::Empty) => return Ok(true),
            }
        }
    }

    /// Reads what waits into the queue, and wakes the loop where anything
    /// came.
    fn read(&self, source: &mut impl Source) -> Result<(), Error> {
        let (mut events, mut said, mut added) = (Vec::new(), Vec::new(), Vec::new());
        let mut plugged = Vec::new();
        let read = source.read(&mut events, &mut said, &mut added, &mut plugged);
        if !events.is_empty() || !said.is_empty() || !added.is_empty() || !plugged.is_empty() {
            let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            for event in events {
                shared.queue.push(event);
            }
            shared.said.append(&mut said);
            shared.added.append(&mut added);
            shared.plugged.append(&mut plugged);
            drop(shared);
            self.ready.ring();
        }
        read
    }

    /// Fails the reading with `error`, which the loop's next read finds.
    fn fail(&self, error: Error) {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .failed = Some(error);
        self.ready.ring();
    }

    /// Answers the loop's wait.
    fn answer(&self, answer: Result<(), Error>) {
        if self.requests.send(Request::Done(answer)).is_ok() {
            self.ready.ring();
        }
    }
}

/// Waits until `source` brought something or the loop asked something:
/// which of the two.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn waited(source: &impl Source, asked: &Doorbell) -> Result<(bool, bool), Error> {
    let mut descriptors = [
        PollFd::new(source, PollFlags::IN),
        PollFd::new(asked.0.as_ref(), PollFlags::IN),
    ];
    poll(&mut descriptors, None)
        .map_err(io::Error::from)
        .map_err(Error::Read)?;
    let woken = |descriptor: &PollFd<'_>| !descriptor.revents().is_empty();
    Ok((woken(&descriptors[0]), woken(&descriptors[1])))
}

#[cfg(test)]
mod tests;
