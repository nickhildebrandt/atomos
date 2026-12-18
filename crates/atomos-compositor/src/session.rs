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
//! draw draws nothing: its frame callbacks are answered at the vertical
//! blank it was for, so that a client asking for frames is paced by the
//! display and the GPU stays idle (desktop-quality FL-5).

use std::collections::VecDeque;
use std::fmt::Debug;
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::socket::{Accepted, ListeningSocketSource};
use calloop::generic::Generic;
use calloop::signals::{Signal, Signals};
use calloop::{EventLoop, Interest, LoopHandle, PostAction};
use wayland_server::Display;
use wayland_server::backend::ClientData;
use wayland_server::protocol::wl_callback::WlCallback;

use crate::desktop::Desktop;
use crate::frame_clock::{FrameClock, Presentation, Target};
use crate::kms;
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

    /// Draws `desktop`, whose refresh lasts `interval_us`, and hands it to
    /// the display. Returns when it will be shown, where the screen knows;
    /// `None` where a page flip will say ([`Screen::flips`]).
    ///
    /// # Errors
    ///
    /// When the renderer or the device fails.
    fn render(&mut self, desktop: &mut Desktop, interval_us: i64) -> Result<Option<i64>, Error>;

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
    ready_us: i64,
    drew: bool,
}

/// What the compositor knows of a client.
#[derive(Debug, Default)]
struct ClientState;

impl ClientData for ClientState {}

/// One compositor session, drawing on a screen of type `S`.
#[derive(Debug)]
pub struct Session<S> {
    display: Display<Desktop>,
    desktop: Desktop,
    clock: FrameClock,
    screen: S,
    waiting: VecDeque<Waiting>,
    render_us: Option<i64>,
    said: Vec<(Priority, String)>,
    stopping: bool,
}

impl<S: Screen> Session<S> {
    /// A session drawing on `screen`, its output named `name`.
    ///
    /// # Errors
    ///
    /// When the Wayland display cannot be made.
    pub fn new(screen: S, name: &str) -> Result<Self, Error> {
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
        let desktop = Desktop::new(&display.handle(), output);
        Ok(Self {
            display,
            desktop,
            clock: FrameClock::new(refresh, screen.vblank_duration_us()),
            screen,
            waiting: VecDeque::new(),
            render_us: None,
            said: Vec::new(),
            stopping: false,
        })
    }

    /// The desktop.
    #[must_use]
    pub const fn desktop(&self) -> &Desktop {
        &self.desktop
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

    /// Whether the session was asked to stop.
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        self.stopping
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
        self.display.dispatch_clients(&mut self.desktop)?;
        if self.desktop.wants_frame() {
            self.clock.schedule_update(now_us);
        }
        self.flush();
        Ok(())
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
        if !self.desktop.is_damaged() {
            self.clock.notify_discarded(now_us);
            let at_us = target.presentation_time_us.unwrap_or(now_us + interval_us);
            self.waiting.push_back(Waiting {
                callbacks,
                at_us: Some(at_us),
                ready_us: 0,
                drew: false,
            });
            return Ok(());
        }
        let started_us = crate::time::now_us();
        let at_us = self.screen.render(&mut self.desktop, interval_us)?;
        let done_us = crate::time::now_us();
        self.clock.record_flip_time(done_us);
        self.render_us = Some(done_us - started_us);
        self.waiting.push_back(Waiting {
            callbacks,
            at_us,
            ready_us: done_us,
            drew: true,
        });
        Ok(())
    }

    fn present(&mut self, waiting: Waiting, now_us: i64) {
        let at_us = waiting.at_us.unwrap_or(now_us);
        let time = callback_time(at_us);
        for callback in waiting.callbacks {
            callback.done(time);
        }
        if waiting.drew {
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

/// SIGTERM and SIGINT, blocked in the calling thread and read from a
/// descriptor: made before any other thread starts -- Mesa starts its own
/// with the screen -- so that every thread inherits the block, and neither
/// signal can end the process by its default action.
///
/// # Errors
///
/// When the signals cannot be blocked or their descriptor made.
pub fn stop_signals() -> Result<Signals, Error> {
    Ok(Signals::new(&[Signal::SIGTERM, Signal::SIGINT])?)
}

/// The event loop of `session`, with the display, `socket`, `signals`
/// ([`stop_signals`]) and the DRM device as its sources.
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
                    .dispatch_clients(now_us())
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
            session.stopping = true;
            session.said.push((
                Priority::Notice,
                format!("stopping, as {:?} asked", event.signal()),
            ));
        })
        .map_err(Error::from)?;
    session.screen.register(&handle)?;
    Ok(event_loop)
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
    let now = now_us();
    let wait = session.deadline().map_or(longest, |deadline| {
        Duration::from_micros(u64::try_from(deadline.saturating_sub(now)).unwrap_or(0)).min(longest)
    });
    event_loop.dispatch(Some(wait), session)?;
    session.advance(now_us())
}

/// Serves Wayland on `event_loop` -- [`event_loop`]'s, whose sources
/// include SIGTERM and SIGINT from the moment it is made -- until either
/// asks the session to stop, saying each line with `say`. The socket is
/// removed when the loop goes.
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
    Ok(())
}

/// The longest a turn of the loop sleeps without a reason to wake.
const LONGEST_WAIT: Duration = Duration::from_secs(60);
