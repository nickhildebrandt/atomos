// SPDX-License-Identifier: GPL-3.0-or-later

//! One compositor session: the Wayland display, the desktop on it, one
//! output's frame clock and the screen it draws on, turned by an event
//! loop -- the part of Mutter's `MetaContext`, `ClutterStage` and
//! `MetaStageView` that runs a frame.
//!
//! A turn of the loop waits for a client, a page flip or the next
//! deadline; then frames whose presentation has come are presented (their
//! frame callbacks answered with that time, the clock told), and a frame is
//! dispatched where the clock asks for one. A frame with nothing new to
//! draw draws nothing -- nothing changed, or nothing the output shows
//! ([`Rendered::Unchanged`]): its frame callbacks are answered at the
//! vertical blank it was for, so that a client asking for frames is paced
//! by the display and the GPU stays idle (desktop-quality FL-5). Each
//! frame is counted ([`crate::statistics`]).
//!
//! Input reaches the session as [`Event`]s: from the seat's devices,
//! read through libinput on a session logind controls ([`Seat`]), or from
//! a test. The devices are read when their descriptor says so, and after
//! each call that queues events of the reader's own ([`Devices`]).
//!
//! While logind has another session in front, the screen draws nothing,
//! the devices are given back -- what was held is let go and handed on
//! first -- and the clients with the keyboard and the pointer are told they
//! left. A session started away from the front is away from its first
//! turn. A frame the screen refuses because logind took its device before
//! it said the session left is dropped, not an end: it is answered when
//! the session is in front again. Back, the devices are taken again, the
//! focus is given again where it belongs, and the whole screen is drawn
//! anew. A logind that left the bus ends the session: it can follow its
//! seat no more.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Debug;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::KeymapFile;
use atomos_wayland::socket::{Accepted, ListeningSocketSource};
use calloop::generic::Generic;
use calloop::signals::{Signal, Signals};
use calloop::{EventLoop, Interest, LoopHandle, PostAction};
use wayland_server::Display;
use wayland_server::backend::ClientData;
use wayland_server::protocol::wl_callback::WlCallback;

use crate::compose::Check;
use crate::desktop::Desktop;
use crate::frame_clock::{FrameClock, Presentation, Target};
use crate::input::keyboard::{Keyboard, Leds};
use crate::input::libinput::Context;
use crate::input::{self, Devices, Event, Input, Request, milliseconds};
use crate::kms;
use crate::logind::{self, Change, Logind, Pausing};
use crate::scene::Painted;
use crate::statistics::{Statistics, is_late};
use crate::time::{callback_time, now_us};

/// What a session draws on: the headless screen
/// ([`crate::headless::Headless`]) or a monitor ([`crate::kms::Kms`]).
pub trait Screen: Debug {
    /// The output's size.
    fn size(&self) -> atomos_graphics::Size;

    /// Its refresh rate, in millihertz.
    fn refresh_millihertz(&self) -> u32;

    /// How long its vertical blank lasts, in microseconds: the frame
    /// clock's deadlines end where it begins. 0 where there is none.
    fn vblank_duration_us(&self) -> i64 {
        0
    }

    /// Draws what of `desktop` changed since the frame its buffer holds,
    /// whose refresh lasts `interval_us`, and hands it to the display; a
    /// frame that changed nothing on the output is neither drawn nor handed
    /// on (rules R22.29).
    ///
    /// # Errors
    ///
    /// [`Error::Away`] when the device is another session's now, which
    /// drops the frame; any other when the renderer or the device fails.
    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Rendered, Error>;

    /// What the last frame drawn drew.
    fn painted(&self) -> Painted {
        Painted::default()
    }

    /// Whether the screen cannot take a frame now: one waits for its flip.
    fn is_busy(&self) -> bool {
        false
    }

    /// The times of the flips completed since the last call, in
    /// microseconds.
    ///
    /// # Errors
    ///
    /// When the device's events cannot be read.
    fn flips(&mut self) -> Result<Vec<i64>, Error> {
        Ok(Vec::new())
    }

    /// The session left the front (`false`) or came back to it: the screen
    /// draws nothing while it is away. A screen of no seat is always in
    /// front.
    fn set_active(&mut self, active: bool) {
        let _ = active;
    }

    /// Draws the whole output at the next frame: what its buffers hold is
    /// not what the last frames drew -- the session in front meanwhile
    /// drew there -- or is to be measured drawn whole.
    fn invalidate(&mut self) {}

    /// Switches the check of every frame drawn on or off
    /// ([`crate::compose`]).
    fn set_checking(&mut self, on: bool) {
        let _ = on;
    }

    /// What the check found of the last frame drawn.
    fn check(&self) -> Check {
        Check::Off
    }

    /// Adds the screen's own sources to the session's loop: the device
    /// whose readiness says a flip completed, where there is one.
    ///
    /// # Errors
    ///
    /// When a source cannot be added.
    fn register<T: Screen + 'static>(
        &self,
        handle: &LoopHandle<'static, Session<T>>,
    ) -> Result<(), Error> {
        let _ = handle;
        Ok(())
    }
}

/// What became of a frame a screen was asked to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rendered {
    /// Drawn, and shown at this time, in microseconds of `CLOCK_MONOTONIC`.
    Shown(i64),
    /// Drawn and handed to the display: a page flip will say when it is
    /// shown ([`Screen::flips`]).
    Flipping,
    /// Nothing on the output changed: nothing was drawn or handed on, and
    /// what is shown stays.
    Unchanged,
}

/// Why the session could not start or go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Wayland display could not be made.
    #[error("the Wayland display could not be made")]
    Display(#[from] wayland_server::backend::InitError),
    /// The renderer failed.
    #[error(transparent)]
    Graphics(#[from] atomos_graphics::Error),
    /// The DRM device failed.
    #[error(transparent)]
    Kms(#[from] kms::Error),
    /// The event loop failed.
    #[error("the event loop failed")]
    Loop(#[from] calloop::Error),
    /// A file descriptor could not be duplicated or read.
    #[error("the display's file descriptor failed")]
    Io(#[from] io::Error),
    /// The keymap's file could not be made.
    #[error("the keymap's file could not be made")]
    Keymap(#[source] io::Error),
    /// logind failed.
    #[error(transparent)]
    Logind(#[from] logind::Error),
    /// The seat's devices could not be read.
    #[error(transparent)]
    Devices(#[from] input::Error),
    /// The screen is another session's now: logind took its device before
    /// it said the session left the front.
    #[error("the screen is another session's now")]
    Away,
    /// The monotonic clock, which every frame is timed by, did not read.
    #[error("the monotonic clock could not be read")]
    Clock(#[from] atomos_syscall::Errno),
}

impl<T> From<calloop::InsertError<T>> for Error {
    /// A source the loop refused, its error kept and the source dropped.
    fn from(error: calloop::InsertError<T>) -> Self {
        Self::Loop(error.error)
    }
}

/// A frame on its way to the screen, or a frame that drew nothing waiting
/// for the vertical blank it was for: the frame callbacks it answers, and
/// when, once known.
#[derive(Debug)]
struct Waiting {
    callbacks: Vec<WlCallback>,
    at_us: Option<i64>,
    /// The vertical blank the frame clock aimed a drawn frame at, where it
    /// aimed at one.
    target_us: Option<i64>,
    ready_us: i64,
    drew: bool,
}

/// What the compositor knows of a client.
#[derive(Debug, Default)]
struct ClientState;

impl ClientData for ClientState {}

/// The seat a session on a screen has: its session in logind, and the
/// devices read through it.
#[derive(Debug)]
pub struct Seat {
    /// The session in logind, shared with the devices, which it opens.
    logind: Rc<RefCell<Logind>>,
    /// The devices.
    devices: Box<dyn Devices>,
}

impl Seat {
    /// The seat of the session `logind` controls, its input devices read
    /// through libinput.
    ///
    /// # Errors
    ///
    /// When libinput cannot take the seat.
    pub fn new(logind: Logind) -> Result<Self, Error> {
        let seat = logind.seat().to_owned();
        let logind = Rc::new(RefCell::new(logind));
        let devices = Context::new(Rc::clone(&logind), &seat)?;
        Ok(Self {
            logind,
            devices: Box::new(devices),
        })
    }

    /// The seat of the session `logind` controls, its input devices read
    /// by `devices`.
    #[must_use]
    pub fn with_devices(logind: Logind, devices: impl Devices + 'static) -> Self {
        Self {
            logind: Rc::new(RefCell::new(logind)),
            devices: Box::new(devices),
        }
    }

    /// The device at `path`, opened by logind for the session.
    ///
    /// # Errors
    ///
    /// When logind does not hand it over.
    pub fn take_device(&self, path: &Path) -> Result<OwnedFd, Error> {
        let (device, _) = self.logind.borrow_mut().take_device(path)?;
        Ok(device)
    }
}

/// One compositor session, drawing on a screen of type `S`.
#[derive(Debug)]
pub struct Session<S> {
    display: Display<Desktop>,
    desktop: Desktop,
    input: Input,
    seat: Option<Seat>,
    clock: FrameClock,
    screen: S,
    waiting: VecDeque<Waiting>,
    render_us: Option<i64>,
    statistics: Statistics,
    checking: bool,
    said: Vec<(Priority, String)>,
    stopping: bool,
    in_front: bool,
    leds: Leds,
}

impl<S: Screen> Session<S> {
    /// A session drawing on `screen`, its output named `name`, its keys
    /// read by `keyboard`, its input from `seat`'s devices where it has a
    /// seat: what they found when the seat was taken is read at once, and a
    /// session logind does not have in front starts away from it.
    ///
    /// # Errors
    ///
    /// When the Wayland display or the keymap's file cannot be made, or
    /// the seat's devices cannot be read.
    pub fn new(
        screen: S,
        name: &str,
        keyboard: Keyboard,
        seat: Option<Seat>,
    ) -> Result<Self, Error> {
        let display = Display::<Desktop>::new()?;
        let (size, refresh) = (screen.size(), screen.refresh_millihertz());
        let size = Size::new(
            i32::try_from(size.width).unwrap_or(i32::MAX),
            i32::try_from(size.height).unwrap_or(i32::MAX),
        );
        let output = Output::new(
            Identity {
                name: name.to_owned(),
                description: format!("{name}, {}x{}", size.width, size.height),
                make: String::from("atomos"),
                model: name.to_owned(),
                size_millimetres: Size::default(),
            },
            State {
                mode: Mode {
                    size,
                    refresh: i32::try_from(refresh).unwrap_or(i32::MAX),
                },
                transform: Transform::Normal,
                scale: 1,
                location: Point::default(),
            },
        );
        let pixels = u64::from(screen.size().width) * u64::from(screen.size().height);
        let keymap = KeymapFile::new(keyboard.keymap_text()).map_err(Error::Keymap)?;
        let desktop = Desktop::new(&display.handle(), output, keymap);
        let mut session = Self {
            display,
            desktop,
            input: Input::new(keyboard),
            seat,
            clock: FrameClock::new(refresh, screen.vblank_duration_us()),
            screen,
            waiting: VecDeque::new(),
            render_us: None,
            statistics: Statistics::new(pixels),
            checking: false,
            said: Vec::new(),
            stopping: false,
            in_front: true,
            leds: Leds::default(),
        };
        session.take_seat(now_us()?)?;
        Ok(session)
    }

    /// Reads the devices the seat found when it was taken, which wait in
    /// its reader's queue; where logind does not have the session in front,
    /// the session starts away from it: nothing is drawn, and the devices
    /// are let go until logind says it is in front.
    fn take_seat(&mut self, now_us: i64) -> Result<(), Error> {
        let Some(seat) = &self.seat else {
            return Ok(());
        };
        let in_front = seat.logind.borrow().is_active();
        self.read_devices(now_us)?;
        if !in_front {
            self.leave_front(now_us)?;
            self.said.push((
                Priority::Notice,
                String::from("the session starts away from the front"),
            ));
        }
        Ok(())
    }

    /// The desktop.
    #[must_use]
    pub const fn desktop(&self) -> &Desktop {
        &self.desktop
    }

    /// The desktop, to change: what the shell's components ask of it.
    pub const fn desktop_mut(&mut self) -> &mut Desktop {
        &mut self.desktop
    }

    /// Input's state.
    #[must_use]
    pub const fn input_state(&self) -> &Input {
        &self.input
    }

    /// The frame clock.
    #[must_use]
    pub const fn clock(&self) -> &FrameClock {
        &self.clock
    }

    /// The screen.
    pub const fn screen(&mut self) -> &mut S {
        &mut self.screen
    }

    /// How long the last frame drawn took to draw, GPU included, in
    /// microseconds.
    #[must_use]
    pub const fn render_us(&self) -> Option<i64> {
        self.render_us
    }

    /// The frame statistics since the session started.
    #[must_use]
    pub const fn statistics(&self) -> &Statistics {
        &self.statistics
    }

    /// Whether the session was asked to stop.
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        self.stopping
    }

    /// Whether the session is in front of its seat: always, without one.
    #[must_use]
    pub const fn is_in_front(&self) -> bool {
        self.in_front
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<(Priority, String)> {
        let mut said = std::mem::take(&mut self.said);
        said.append(&mut self.desktop.take_said());
        said
    }

    /// Serves a connected client.
    ///
    /// # Errors
    ///
    /// When the stream cannot be made non-blocking.
    pub fn insert_client(&mut self, stream: UnixStream) -> io::Result<()> {
        self.display
            .handle()
            .insert_client(stream, Arc::new(ClientState))?;
        Ok(())
    }

    /// Takes what the listening socket brought: a client to serve, or a
    /// line about accepting to say.
    pub fn accept(&mut self, accepted: Accepted) {
        match accepted {
            Accepted::Client(stream) => {
                if let Err(error) = self.insert_client(stream) {
                    self.said.push((
                        Priority::Warning,
                        format!(
                            "a client could not be served: {}",
                            atomos_journal::said(&error)
                        ),
                    ));
                }
            }
            Accepted::Resumed(said)
            | Accepted::Refused {
                said: Some(said), ..
            } => self.said.push(said),
            Accepted::Refused { said: None, .. } => {}
        }
    }

    /// Reads every client's requests and acts on them; schedules a frame
    /// where something changed or a client waits for one.
    ///
    /// # Errors
    ///
    /// When the display's own poll fails, which ends the session.
    pub fn dispatch_clients(&mut self, now_us: i64) -> Result<(), Error> {
        self.desktop.dispatched_us = now_us;
        self.display.dispatch_clients(&mut self.desktop)?;
        self.desktop.repick_if_stale(milliseconds(now_us));
        if self.desktop.wants_frame() {
            self.clock.schedule_update(now_us);
        }
        self.flush();
        Ok(())
    }

    /// Hands `event` of the devices to whom it is for, and does what a key
    /// asks of the session; lights the keyboards as the locks are, and
    /// schedules a frame where something changed.
    pub fn input(&mut self, event: Event, now_us: i64) {
        if let Some(request) = self.input.handle(event, &mut self.desktop) {
            self.request(request);
        }
        let leds = self.input.leds();
        if leds != self.leds {
            self.leds = leds;
            if let Some(seat) = &mut self.seat {
                seat.devices.set_leds(leds);
            }
        }
        if self.desktop.wants_frame() {
            self.clock.schedule_update(now_us);
        }
        self.flush();
    }

    /// Reads what the seat's devices brought, where the session has a
    /// seat, and hands it on; what their reader said of them since it was
    /// last read -- a device found, or refused -- is said in its turn.
    ///
    /// # Errors
    ///
    /// When the devices' events cannot be read.
    pub fn read_devices(&mut self, now_us: i64) -> Result<(), Error> {
        self.ask_devices(now_us, |_| Ok(()))
    }

    /// Asks the seat's devices `ask`, where the session has a seat, then
    /// reads what they brought -- what the asking queued among it -- and
    /// hands it on; what their reader said of them meanwhile is said in its
    /// turn.
    fn ask_devices(
        &mut self,
        now_us: i64,
        ask: impl FnOnce(&mut dyn Devices) -> Result<(), input::Error>,
    ) -> Result<(), Error> {
        let size = self.screen.size();
        let Some(seat) = &mut self.seat else {
            return Ok(());
        };
        let events =
            ask(seat.devices.as_mut()).and_then(|()| seat.devices.events(size.width, size.height));
        self.said.append(&mut seat.devices.take_said());
        for event in events? {
            self.input(event, now_us);
        }
        Ok(())
    }

    /// The session left the front: the devices are let go, and what that
    /// released is handed on; the clients with the keyboard and the pointer
    /// are told they left, every key is up, its locks kept, and the switch
    /// is cancelled; nothing is drawn.
    fn leave_front(&mut self, now_us: i64) -> Result<(), Error> {
        self.in_front = false;
        self.ask_devices(now_us, |devices| {
            devices.suspend();
            Ok(())
        })?;
        self.desktop.set_in_front(false, milliseconds(now_us));
        self.input.lose_keys(&mut self.desktop);
        self.screen.set_active(false);
        self.flush();
        Ok(())
    }

    /// The session is in front again: the devices are taken again and
    /// read, the keyboard and the pointer given where they belong, a frame
    /// that was never shown answered, and the whole screen drawn anew.
    fn come_to_front(&mut self, now_us: i64) -> Result<(), Error> {
        self.in_front = true;
        self.screen.set_active(true);
        self.screen.invalidate();
        self.ask_devices(now_us, |devices| devices.resume())?;
        self.desktop.set_in_front(true, milliseconds(now_us));
        for waiting in &mut self.waiting {
            waiting.at_us.get_or_insert(now_us);
        }
        self.desktop.redraw();
        self.clock.schedule_update(now_us);
        self.flush();
        Ok(())
    }

    /// Reads what logind said of the session, and follows it: away from
    /// the front, the devices go and nothing is drawn; back, they are taken
    /// again and the whole screen is drawn anew.
    ///
    /// # Errors
    ///
    /// When the bus failed, logind left it, or the devices cannot be read
    /// or taken again.
    pub fn read_logind(&mut self, now_us: i64) -> Result<(), Error> {
        let Some(seat) = &self.seat else {
            return Ok(());
        };
        let logind = Rc::clone(&seat.logind);
        // Signals that came while the compositor waited for an answer of
        // its own were read off the socket then, and wake no loop: they
        // are read here, until following them brought no more.
        loop {
            let changes = logind.borrow_mut().changes()?;
            if changes.is_empty() {
                return Ok(());
            }
            for change in changes {
                match change {
                    Change::Active(true) if !self.in_front => {
                        self.come_to_front(now_us)?;
                        self.said.push((
                            Priority::Notice,
                            String::from("the session is in front again"),
                        ));
                    }
                    Change::Active(false) if self.in_front => {
                        self.leave_front(now_us)?;
                        self.said
                            .push((Priority::Notice, String::from("the session left the front")));
                    }
                    Change::Paused {
                        device,
                        kind: Pausing::Asked,
                    } => {
                        // Asked on a seat without virtual terminals: nothing
                        // is drawn from now on, and logind may hand it on.
                        self.screen.set_active(false);
                        logind.borrow_mut().paused(device)?;
                    }
                    Change::Lost => return Err(logind::Error::Lost.into()),
                    // As the session is already; taken already, or gone:
                    // what follows is the session's leaving the front, or
                    // libinput's own removal of a device.
                    Change::Active(_) | Change::Paused { .. } | Change::Resumed { .. } => {}
                }
            }
        }
    }

    /// Does what a key asked of the session.
    fn request(&mut self, request: Request) {
        match request {
            Request::SwitchToTerminal(terminal) => {
                let switched = self
                    .seat
                    .as_ref()
                    .map(|seat| seat.logind.borrow_mut().switch_to(terminal));
                match switched {
                    Some(Ok(())) => {}
                    Some(Err(error)) => self.said.push((
                        Priority::Warning,
                        format!(
                            "no switch to virtual terminal {terminal}: {}",
                            atomos_journal::said(&error)
                        ),
                    )),
                    None => self.said.push((
                        Priority::Info,
                        format!(
                            "no switch to virtual terminal {terminal}: the session has no seat"
                        ),
                    )),
                }
            }
        }
    }

    /// Sends every client what was queued for it.
    pub fn flush(&mut self) {
        // A client whose socket is full or gone is disconnected by the
        // display; the others are not held up.
        let _flushed = self.display.flush_clients();
    }

    /// The time the session next has something to do without being woken
    /// by a client or the device, in microseconds.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        let presentation = self.waiting.front().and_then(|waiting| waiting.at_us);
        let frame = self.clock.ready_time().filter(|_| !self.screen.is_busy());
        match (presentation, frame) {
            (Some(one), Some(other)) => Some(one.min(other)),
            (one, other) => one.or(other),
        }
    }

    /// Does what is due at `now_us`: presents the frames whose time has
    /// come and dispatches the frame the clock asks for.
    ///
    /// # Errors
    ///
    /// When the screen fails to draw.
    pub fn advance(&mut self, now_us: i64) -> Result<(), Error> {
        loop {
            if self
                .waiting
                .front()
                .and_then(|waiting| waiting.at_us)
                .is_some_and(|at| at <= now_us)
                && let Some(waiting) = self.waiting.pop_front()
            {
                self.present(waiting, now_us);
                continue;
            }
            if !self.screen.is_busy()
                && let Some(target) = self.clock.due(now_us)
            {
                self.frame(target, now_us)?;
                // What the frame showed first is under the pointer now.
                self.desktop.repick_if_stale(milliseconds(now_us));
                continue;
            }
            break;
        }
        self.flush();
        Ok(())
    }

    /// Reads the page flips the device completed, and presents them.
    ///
    /// # Errors
    ///
    /// When the device's events cannot be read or a frame fails to draw.
    pub fn flipped(&mut self, now_us: i64) -> Result<(), Error> {
        for flip_us in self.screen.flips()? {
            if let Some(waiting) = self
                .waiting
                .iter_mut()
                .find(|waiting| waiting.drew && waiting.at_us.is_none())
            {
                waiting.at_us = Some(flip_us.min(now_us));
            }
        }
        self.advance(now_us)
    }

    fn frame(&mut self, target: Target, now_us: i64) -> Result<(), Error> {
        let callbacks = self.desktop.take_callbacks();
        let interval_us = self.clock.refresh_interval_us();
        // Animations are drawn at the time the frame is shown.
        self.desktop
            .set_frame_time(target.presentation_time_us.unwrap_or(now_us + interval_us));
        if !self.desktop.is_damaged() {
            self.unchanged(callbacks, target, now_us);
            return Ok(());
        }
        let started_us = crate::time::now_us()?;
        let at_us = match self.screen.render(&mut self.desktop, interval_us) {
            Ok(Rendered::Shown(at_us)) => Some(at_us),
            Ok(Rendered::Flipping) => None,
            Ok(Rendered::Unchanged) => {
                // What changed was nothing the output shows: answered as a
                // frame with nothing new.
                self.unchanged(callbacks, target, now_us);
                return Ok(());
            }
            Err(Error::Away) => {
                // logind took the device before it said the session left
                // the front: the frame is dropped, its callbacks answered
                // when the session is in front again, and nothing is drawn
                // until then.
                self.screen.set_active(false);
                self.clock.notify_discarded(now_us);
                self.waiting.push_back(Waiting {
                    callbacks,
                    at_us: None,
                    target_us: None,
                    ready_us: 0,
                    drew: false,
                });
                self.said.push((
                    Priority::Notice,
                    String::from("a frame was dropped: the screen is another session's now"),
                ));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let done_us = crate::time::now_us()?;
        self.clock.record_flip_time(done_us);
        self.render_us = Some(done_us - started_us);
        let painted = self.screen.painted();
        self.statistics
            .record_drawn(done_us - started_us, painted.damaged, painted.drawn);
        self.checked();
        self.waiting.push_back(Waiting {
            callbacks,
            at_us,
            target_us: target.presentation_time_us.filter(|_| target.is_target),
            ready_us: done_us,
            drew: true,
        });
        Ok(())
    }

    /// What the check found of the frame just drawn, where it is on:
    /// counted, and a difference said, with the next frame asked for, which
    /// the screen draws whole.
    fn checked(&mut self) {
        let differing = match self.screen.check() {
            Check::Off => return,
            Check::Same => false,
            Check::Differs { pixels, within } => {
                self.said.push((
                    Priority::Error,
                    format!(
                        "a frame drawn by its damage differs from it drawn whole in \
                         {pixels} pixel(s), within {within}: the next is drawn whole"
                    ),
                ));
                self.desktop.redraw();
                true
            }
        };
        self.statistics.record_checked(differing);
    }

    /// Switches the check of every frame drawn against it drawn whole on
    /// or off ([`crate::compose`]), and says so.
    pub fn set_checking(&mut self, on: bool) {
        self.checking = on;
        self.screen.set_checking(on);
        let now = if on { "on" } else { "off" };
        self.said.push((
            Priority::Notice,
            format!("the check of every frame against it drawn whole is {now}"),
        ));
    }

    /// Whether the check of every frame is on.
    #[must_use]
    pub const fn is_checking(&self) -> bool {
        self.checking
    }

    /// A frame with nothing new to draw: its callbacks are answered at the
    /// vertical blank it was for, and the clock is told it was not drawn.
    fn unchanged(&mut self, callbacks: Vec<WlCallback>, target: Target, now_us: i64) {
        self.clock.notify_discarded(now_us);
        self.statistics.record_unchanged();
        let at_us = target
            .presentation_time_us
            .unwrap_or(now_us + self.clock.refresh_interval_us());
        self.waiting.push_back(Waiting {
            callbacks,
            at_us: Some(at_us),
            target_us: None,
            ready_us: 0,
            drew: false,
        });
    }

    fn present(&mut self, waiting: Waiting, now_us: i64) {
        let at_us = waiting.at_us.unwrap_or(now_us);
        let time = callback_time(at_us);
        for callback in waiting.callbacks {
            callback.done(time);
        }
        if waiting.drew {
            let interval_us = self.clock.refresh_interval_us();
            let late = waiting
                .target_us
                .is_some_and(|target_us| is_late(target_us, at_us, interval_us));
            self.statistics.record_presented(late);
            self.clock.notify_presented(
                &Presentation {
                    time_us: at_us,
                    vsync: true,
                    kms_ready_time_us: waiting.ready_us,
                    ..Presentation::default()
                },
                now_us,
            );
        }
    }
}

/// The signal that switches the check of every frame drawn against it
/// drawn whole on, and off again ([`crate::compose`]): what the desktop's
/// QEMU tests send the compositor, as the person whose session it is.
pub const CHECK_SIGNAL: Signal = Signal::SIGUSR1;

/// SIGTERM and SIGINT, which stop the session, and [`CHECK_SIGNAL`],
/// blocked in the calling thread and read from a descriptor: made before
/// any other thread starts -- Mesa starts its own with the screen -- so
/// that every thread inherits the block, and no signal can end the process
/// by its default action.
///
/// # Errors
///
/// When the signals cannot be blocked or their descriptor made.
pub fn signals() -> Result<Signals, Error> {
    Ok(Signals::new(&[
        Signal::SIGTERM,
        Signal::SIGINT,
        CHECK_SIGNAL,
    ])?)
}

/// The event loop of `session`, with the display, `socket`, `signals`
/// ([`signals`]) and the DRM device as its sources.
///
/// # Errors
///
/// When a source cannot be registered.
pub fn event_loop<S: Screen + 'static>(
    session: &mut Session<S>,
    socket: ListeningSocketSource,
    signals: Signals,
) -> Result<EventLoop<'static, Session<S>>, Error> {
    let event_loop = EventLoop::<Session<S>>::try_new()?;
    let handle = event_loop.handle();
    let clients = session.display.backend().poll_fd().try_clone_to_owned()?;
    handle
        .insert_source(
            Generic::new(clients, Interest::READ, calloop::Mode::Level),
            |_, _, session: &mut Session<S>| {
                session
                    .dispatch_clients(now_us()?)
                    .map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )
        .map_err(Error::from)?;
    handle.insert_source(socket, |accepted, (), session: &mut Session<S>| {
        session.accept(accepted);
    })?;
    handle
        .insert_source(signals, |event, (), session: &mut Session<S>| {
            if event.signal() == CHECK_SIGNAL {
                session.set_checking(!session.checking);
                return;
            }
            session.stopping = true;
            session.said.push((
                Priority::Notice,
                format!("stopping, as {:?} asked", event.signal()),
            ));
        })
        .map_err(Error::from)?;
    session.screen.register(&handle)?;
    watch_seat(&handle, session)?;
    Ok(event_loop)
}

/// Adds the sources of `session`'s seat, where it has one, to the loop of
/// `handle`: its devices, read when their descriptor says they brought
/// something, and its bus, on which logind says when the session leaves
/// the front and comes back.
///
/// # Errors
///
/// When a descriptor cannot be duplicated, or the loop refuses it.
pub fn watch_seat<S: Screen + 'static>(
    handle: &LoopHandle<'static, Session<S>>,
    session: &Session<S>,
) -> Result<(), Error> {
    let Some(seat) = &session.seat else {
        return Ok(());
    };
    let devices = seat.devices.descriptor()?;
    handle
        .insert_source(
            Generic::new(devices, Interest::READ, calloop::Mode::Level),
            |_, _, session: &mut Session<S>| {
                session.read_devices(now_us()?).map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )
        .map_err(Error::from)?;
    let bus = seat.logind.borrow().watch()?;
    handle
        .insert_source(
            Generic::new(bus, Interest::READ, calloop::Mode::Level),
            |_, _, session: &mut Session<S>| {
                session.read_logind(now_us()?).map_err(io::Error::other)?;
                Ok(PostAction::Continue)
            },
        )
        .map_err(Error::from)?;
    Ok(())
}

/// One turn of the loop: waits for a source or the session's next
/// deadline, at most `longest`, then does what is due.
///
/// # Errors
///
/// When the loop or a frame fails.
pub fn turn<S: Screen>(
    event_loop: &mut EventLoop<'static, Session<S>>,
    session: &mut Session<S>,
    longest: Duration,
) -> Result<(), Error> {
    let now = now_us()?;
    let wait = session.deadline().map_or(longest, |deadline| {
        Duration::from_micros(u64::try_from(deadline.saturating_sub(now)).unwrap_or(0)).min(longest)
    });
    event_loop.dispatch(Some(wait), session)?;
    // Whatever was asked of logind in the turn may have read its signals
    // with the answer.
    session.read_logind(now_us()?)?;
    session.advance(now_us()?)
}

/// Serves Wayland on `event_loop` -- [`event_loop`]'s, whose sources
/// include SIGTERM and SIGINT from the moment it is made -- until either
/// asks the session to stop, saying each line with `say`, and last the
/// frame statistics. The socket is removed when the loop goes.
///
/// # Errors
///
/// When the loop cannot be turned, or a frame fails.
pub fn serve<S: Screen + 'static>(
    session: &mut Session<S>,
    event_loop: &mut EventLoop<'static, Session<S>>,
    mut say: impl FnMut(Priority, &str),
) -> Result<(), Error> {
    while !session.is_stopping() {
        turn(event_loop, session, LONGEST_WAIT)?;
        for (priority, line) in session.take_said() {
            say(priority, &line);
        }
    }
    say(Priority::Info, &session.statistics().said());
    Ok(())
}

/// The longest a turn of the loop sleeps without a reason to wake.
const LONGEST_WAIT: Duration = Duration::from_secs(60);
