// SPDX-License-Identifier: GPL-3.0-or-later

//! A session served: the signals that stop it or switch what it does,
//! the loop that turns it and the sources it reads -- the clients'
//! sockets, the seat's devices and logind's bus, the sandboxes' listening
//! sockets -- and the turns, which tell systemd the session is alive.

use std::io;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, LoopHandle, PostAction, RegistrationToken, Signals};
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::process::Signal;
use atomos_wayland::security_context::ContextAccepted;
use atomos_wayland::socket::ListeningSocketSource;

use super::{Error, Screen, Session, watch_read_backs};
use crate::time::now_us;

/// The signal that switches the check of every frame drawn against it
/// drawn whole on, and off again ([`crate::compose`]): what the desktop's
/// QEMU tests send the compositor, as the person whose session it is.
pub const CHECK_SIGNAL: Signal = Signal::USR1;

/// SIGTERM, SIGINT and SIGHUP, which stop the session, and
/// [`CHECK_SIGNAL`] and the [`log_level_signals`], blocked in the calling
/// thread and read from a descriptor: made before any other thread starts
/// -- Mesa starts its own with the screen -- so that every thread inherits
/// the block, and no signal can end the process by its default action or
/// go unread. SIGHUP is how a session ends as much as SIGTERM: logind's
/// scope of a session sends it right after SIGTERM (`SendSIGHUP=yes`), and
/// its default action ended the compositor before it could give anything
/// back.
///
/// # Errors
///
/// When the signals cannot be blocked or their descriptor made.
pub fn signals() -> Result<Signals, Error> {
    let [debug, configured] = log_level_signals();
    Ok(Signals::new(&[
        Signal::TERM,
        Signal::INT,
        Signal::HUP,
        CHECK_SIGNAL,
        debug,
        configured,
    ])?)
}

/// The signals that set the compositor's log level as `systemd(1)` takes
/// them: `SIGRTMIN+22` to debug, which says each frame's record
/// ([`crate::frame_record`]), and `SIGRTMIN+23` back to the level
/// configured, info, which says none (decision 0256: a switch at run time,
/// as systemd's own services take one).
#[must_use]
pub fn log_level_signals() -> [Signal; 2] {
    [Signal::realtime(22), Signal::realtime(23)]
}

impl<S: Screen> Session<S> {
    /// Does what `signal`, one of [`signals`], asks: the check switched
    /// ([`CHECK_SIGNAL`]), the log level set ([`log_level_signals`]), or
    /// the session asked to stop.
    pub fn signalled(&mut self, signal: Signal) {
        if signal == CHECK_SIGNAL {
            self.set_checking(!self.checking);
        } else if let Some(level) = log_level_signals()
            .iter()
            .position(|level| *level == signal)
        {
            self.set_frame_records(level == 0);
        } else {
            self.ask_to_stop(&signal.to_string());
        }
    }
}

/// Adds the sources of `session`'s clients to the loop of `handle`, each
/// of which dispatches them ([`Session::dispatch_clients`]): their sockets,
/// ready when one has something to read, and the room of the connections
/// the shell's state waits on ([`Clients::room_waker`]), ready while one
/// has room -- the dispatch's flush tells it its next piece. A connection
/// awaited whose flush failed was ended ([`Clients::room`]) and stays
/// ready until a dispatch forgets it: `wayland-backend` 0.3.17 marks a
/// client ended (`rs/server_impl/client.rs:325-328`) and drops it only in
/// a dispatch of a client that sent something
/// (`rs/server_impl/common_poll.rs:81-106`), which none may do soon, and
/// [`Clients::dispatch`] forgets the ended before it reads any.
///
/// # Errors
///
/// When a descriptor cannot be duplicated or a source registered.
///
/// [`Clients::dispatch`]: atomos_wayland::clients::Clients::dispatch
/// [`Clients::room`]: atomos_wayland::clients::Clients::room
/// [`Clients::room_waker`]: atomos_wayland::clients::Clients::room_waker
pub fn serve_clients<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &mut Session<S>,
) -> Result<(), Error> {
    let sockets = session.display.backend().poll_fd().try_clone_to_owned()?;
    let room = session.clients.room_waker().try_clone_to_owned()?;
    for ready in [sockets, room] {
        handle.insert_source(Generic::new(ready), |(), session: &mut Session<S>| {
            session
                .dispatch_clients(session.now_us()?)
                .map_err(io::Error::other)?;
            Ok(PostAction::Continue)
        })?;
    }
    Ok(())
}

/// The event loop of `session`, with the display, `signals` ([`signals`])
/// and the DRM device as its sources -- and no listening socket: a client
/// comes only by one [`listen`] adds, or on a socket the compositor
/// connected itself.
///
/// # Errors
///
/// When a source cannot be registered.
pub fn event_loop<S: Screen + 'static>(
    session: &mut Session<S>,
    signals: Signals,
) -> Result<EventLoop<Session<S>>, Error> {
    let event_loop = EventLoop::<Session<S>>::new()?;
    let handle = event_loop.handle();
    serve_clients(&handle, session)?;
    handle.insert_source(signals, |signal, session: &mut Session<S>| {
        session.signalled(signal);
    })?;
    session.screen.register(&handle)?;
    watch_read_backs(&handle, session)?;
    watch_seat(&handle, session)?;
    Ok(event_loop)
}

/// Adds `socket` to the loop of `handle`: each client it accepts is served
/// ([`Session::accept`]). Its place in the loop, which the session's end
/// takes it out of ([`crate::ending`]).
///
/// # Errors
///
/// When the loop refuses it.
pub fn listen<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    socket: ListeningSocketSource,
) -> Result<RegistrationToken, Error> {
    Ok(
        handle.insert_source(socket, |accepted, session: &mut Session<S>| {
            session.accept(accepted);
        })?,
    )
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
    handle: &LoopHandle<Session<S>>,
    session: &Session<S>,
) -> Result<(), Error> {
    let Some(seat) = &session.seat else {
        return Ok(());
    };
    let devices = seat.devices.descriptor()?;
    handle.insert_source(Generic::new(devices), |(), session: &mut Session<S>| {
        session
            .read_devices(session.now_us()?)
            .map_err(io::Error::other)?;
        Ok(PostAction::Continue)
    })?;
    let bus = seat.logind.borrow().watch()?;
    handle.insert_source(Generic::new(bus), |(), session: &mut Session<S>| {
        session
            .read_logind(session.now_us()?)
            .map_err(io::Error::other)?;
        Ok(PostAction::Continue)
    })?;
    Ok(())
}

/// Adds a source to the loop of `handle` for each socket a sandbox made
/// since the last turn: each client it accepts is served sandboxed, with
/// the app's identity, until the sandbox hangs the socket up. A socket the
/// loop refuses is given up and said ([`Session::listen_on_sandboxes`]).
pub fn listen_on_sandboxes<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &mut Session<S>,
) {
    session.listen_on_sandboxes(|source| {
        handle
            .insert_source(
                source,
                |(accepted, identity): ContextAccepted, session: &mut Session<S>| {
                    session.accept_sandboxed(accepted, identity);
                },
            )
            .map(drop)
    });
}

/// One turn of the loop: waits for a source or the session's next
/// deadline, at most `longest`, then does what is due.
///
/// # Errors
///
/// When the loop or a frame fails.
pub fn turn<S: Screen + 'static>(
    event_loop: &mut EventLoop<Session<S>>,
    session: &mut Session<S>,
    longest: Duration,
) -> Result<(), Error> {
    // A greeter started in the last turn is watched before the loop waits:
    // its pidfd becomes readable when it ends, once -- it is reaped then,
    // and the session stops -- and its source goes then.
    if let Some(process) = session.greeter_unwatched.take() {
        event_loop
            .handle()
            .insert_source(Generic::new(process), |(), session: &mut Session<S>| {
                session.reap_greeter();
                Ok(PostAction::Remove)
            })
            .map_err(Error::from)?;
    }
    let wait = wait_of(session, session.now_us()?, longest);
    event_loop.dispatch(Some(wait), session)?;
    listen_on_sandboxes(&event_loop.handle(), session);
    // Whatever was asked of logind in the turn may have read its signals
    // with the answer.
    session.read_logind(session.now_us()?)?;
    session.say_refusals_overdue(Instant::now());
    session.advance(session.now_us()?)
}

/// How long a turn of the loop at `now_us` waits at most, `longest` at
/// the most: until the session's next deadline or its frame record's,
/// whichever comes first.
#[must_use]
pub fn wait_of<S: Screen>(session: &Session<S>, now_us: i64, longest: Duration) -> Duration {
    let due = session
        .deadline()
        .into_iter()
        .chain(session.record_deadline())
        .min();
    due.map_or(longest, |deadline| {
        Duration::from_micros(u64::try_from(deadline.saturating_sub(now_us)).unwrap_or(0))
            .min(longest)
    })
}

/// Serves Wayland on `event_loop` -- [`event_loop`]'s, whose sources
/// include SIGTERM, SIGINT and SIGHUP from the moment it is made -- until
/// one of them asks the session to stop, saying each line with `say`, and
/// saying last the frame statistics and each output's frame record
/// (`journal` takes the record's entries);
/// and telling `systemd` that it is alive (`WATCHDOG=1`) every half of the
/// time it watches for, where it watches: from the loop itself, so that a
/// loop that stands still -- the process stopped by a signal, or caught in
/// a turn -- falls silent, and systemd kills it and starts it again. The
/// session's end follows ([`crate::ending`]), which removes the socket.
///
/// # Errors
///
/// When the loop cannot be turned, the clock not read, or a frame fails.
pub fn serve<S: Screen + 'static>(
    session: &mut Session<S>,
    event_loop: &mut EventLoop<Session<S>>,
    mut say: impl FnMut(Priority, &str),
    journal: &mut dyn Journal,
    systemd: &mut impl atomos_journal::notify::Supervisor,
) -> Result<(), Error> {
    // Half the time watched, a millisecond at the least, so that a watchdog
    // of a microsecond is no loop that never waits.
    let every_us = systemd.watchdog().map(|watched| {
        i64::try_from(watched.as_micros() / 2)
            .unwrap_or(i64::MAX)
            .max(1_000)
    });
    let mut alive_at = now_us()?;
    // What was said before the first turn is said before the loop first
    // waits; what giving the screen up says, in the last turn, before the
    // loop ends.
    loop {
        let stopping = session.may_stop(session.now_us()?);
        if stopping {
            session.give_up_screen();
        }
        session.say_said(&mut say);
        session.say_records(journal);
        if stopping {
            break;
        }
        let longest = match every_us {
            Some(every) => {
                let now = now_us()?;
                if now - alive_at >= every {
                    systemd.tell("WATCHDOG=1");
                    alive_at = now;
                }
                let until = u64::try_from(alive_at.saturating_add(every) - now).unwrap_or(0);
                Duration::from_micros(until).min(LONGEST_WAIT)
            }
            None => LONGEST_WAIT,
        };
        turn(event_loop, session, longest)?;
    }
    session.stop_greeter();
    say(Priority::Info, &session.statistics().said());
    session.finish_record(session.now_us()?);
    session.say_records(journal);
    Ok(())
}

/// The longest a turn of the loop sleeps without a reason to wake.
const LONGEST_WAIT: Duration = Duration::from_secs(60);
