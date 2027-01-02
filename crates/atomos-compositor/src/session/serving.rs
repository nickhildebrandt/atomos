// SPDX-License-Identifier: GPL-3.0-or-later

//! A session served: the signals that stop it or switch what it does,
//! the loop that turns it and the sources it reads -- the clients'
//! sockets, the seat's devices and logind's bus, the sandboxes' listening
//! sockets -- and the turns, which keep systemd's watch of the session.

use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, LoopHandle, PostAction, RegistrationToken, Signals};
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::COMPOSITOR_FRAME_STATISTICS;
use atomos_journal::notify::Watch;
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_wayland::clients;
use atomos_wayland::security_context::ContextAccepted;
use atomos_wayland::socket::ListeningSocketSource;

use super::{Error, Screen, Session, watch_questions, watch_read_backs};

/// SIGTERM, SIGINT and SIGHUP, which stop the session, and the signals
/// that would switch something while it runs -- SIGUSR1, SIGUSR2 and every
/// real-time signal, `systemd(1)`'s log level's among them --, blocked in
/// the calling thread and read from a descriptor: made before any other
/// thread starts -- Mesa starts its own with the screen -- so that every
/// thread inherits the block, and no signal can end the process by its
/// default action or go unread. SIGHUP is how a session ends as much as
/// SIGTERM: logind's scope of a session sends it right after SIGTERM
/// (`SendSIGHUP=yes`), and its default action ended the compositor before
/// it could give anything back. No signal turns work on or off (the
/// coordinator's ruling of 2026-12-27, D-20261224-1421): what a test asks
/// of the compositor is asked by its command line at the start.
///
/// # Errors
///
/// When the signals cannot be blocked or their descriptor made.
pub fn signals() -> Result<Signals, Error> {
    let mut blocked = STOPPING.to_vec();
    blocked.extend([Signal::USR1, Signal::USR2]);
    blocked.extend(Signal::every_realtime());
    Ok(Signals::new(&blocked)?)
}

/// The signals the compositor acts on, each to stop the session: SIGTERM,
/// SIGINT and SIGHUP. Every other of [`signals`] is read and does nothing.
pub const STOPPING: [Signal; 3] = [Signal::TERM, Signal::INT, Signal::HUP];

impl<S: Screen> Session<S> {
    /// The clients the compositor ended since the last call, taken, each
    /// what [`Session::say_said`] would have recorded as its line: why a
    /// client was ended -- for its holder's processor time, the figures
    /// with it --, which a test reads where its client was ended.
    pub fn take_dropped(&mut self) -> Vec<clients::Dropped> {
        std::mem::take(&mut self.dropped)
    }

    /// Whether the loop named a client readable since the last dispatch
    /// of the clients -- something to read, hung up, or ended: its socket a
    /// source of the loop ([`serve_clients`]), level-triggered, so that a
    /// client one dispatch read once of a socket that holds more
    /// ([`atomos_wayland_server::bounds::READS`]) is named again at the
    /// loop's next turn. The way a test that turns the session's loop
    /// itself dispatches until none is.
    #[must_use]
    pub fn clients_ready(&self) -> bool {
        self.clients.ready()
    }

    /// Does what `signal`, one of [`signals`], asks: the session asked to
    /// stop where it is one of [`STOPPING`]; any other is read and does
    /// nothing.
    pub fn signalled(&mut self, signal: Signal) {
        if STOPPING.contains(&signal) {
            self.ask_to_stop(&signal.to_string());
        }
    }
}

/// Makes each of `session`'s clients' sockets a source of the loop of
/// `handle` ([`Clients::serve_on`]), from its insertion to its end: watched
/// for something to read always, and for room while the shell's state
/// waits on its connection ([`Clients::await_room`]) -- the dispatch's
/// flush tells it its next piece. The loop's one wait names the clients
/// ready, and a turn that woke for one dispatches them
/// ([`Session::dispatch_clients`], [`turn`]). A connection awaited whose
/// flush failed was ended ([`Clients::room`]) and wakes the loop until a
/// dispatch forgets it: [`Clients::dispatch`] forgets the ended before it
/// reads any, and takes its socket out of the loop. The clients of a
/// session served on a loop before are moved to this one.
///
/// # Errors
///
/// When the loop refuses a client's socket.
///
/// [`Clients::await_room`]: atomos_wayland::clients::Clients::await_room
/// [`Clients::dispatch`]: atomos_wayland::clients::Clients::dispatch
/// [`Clients::room`]: atomos_wayland::clients::Clients::room
/// [`Clients::serve_on`]: atomos_wayland::clients::Clients::serve_on
pub fn serve_clients<S: Screen, D: 'static>(
    handle: &LoopHandle<D>,
    session: &mut Session<S>,
) -> Result<(), Error> {
    Ok(session.clients.serve_on(handle)?)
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
    watch_questions(&handle, session)?;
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
    let devices = Generic::<_, Error>::new(devices);
    handle.insert_source(devices, |_, session: &mut Session<S>| {
        session.read_devices(session.now_us()?)?;
        Ok(PostAction::Continue)
    })?;
    let bus = seat.logind.borrow().watch()?;
    let bus = Generic::<_, Error>::new(bus);
    handle.insert_source(bus, |_, session: &mut Session<S>| {
        session.read_logind(session.now_us()?)?;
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

/// Adds a source to the loop of `handle` for each fence a client's commit
/// waits for since the last turn ([`crate::desktop::Desktop::take_fences`]):
/// as it turns readable, what waits for it is released, and the source
/// goes. A fence the loop refuses is left to the next release -- a frame's,
/// or another fence's -- which finds it done.
fn watch_fences<S: Screen + 'static>(handle: &LoopHandle<Session<S>>, session: &mut Session<S>) {
    for fence in session.desktop.take_fences() {
        let source = Generic::<_, Error>::new(fence);
        let _watched = handle.insert_source(source, |_, session: &mut Session<S>| {
            let now_us = session.now_us()?;
            let _applied = session.desktop.release_due(now_us);
            Ok(PostAction::Remove)
        });
    }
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
    turn_woken(event_loop, session, longest, |_, _| ())
}

/// [`turn`], with `woken` handed the session and whether a source has
/// events once the wait has ended, before anything is done: the loop's
/// first act on waking ([`serve`]'s, telling systemd it is watched). The
/// clients are dispatched once the loop's sources were, where a client's
/// socket woke it ([`serve_clients`]): each client it named ready, in the
/// order they connected, once for the wake.
///
/// # Errors
///
/// When the loop or a frame fails.
fn turn_woken<S: Screen + 'static>(
    event_loop: &mut EventLoop<Session<S>>,
    session: &mut Session<S>,
    longest: Duration,
    woken: impl FnOnce(&mut Session<S>, bool),
) -> Result<(), Error> {
    let wait = wait_of(session, session.now_us()?, longest);
    event_loop.dispatch_woken(Some(wait), session, woken)?;
    if session.clients.woken() {
        session.dispatch_clients(session.now_us()?)?;
    }
    listen_on_sandboxes(&event_loop.handle(), session);
    watch_fences(&event_loop.handle(), session);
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
    next_due(session, now_us).map_or(longest, |due| due.min(longest))
}

/// How long from `now_us` until the session's next deadline or its frame
/// record's, whichever comes first: none where neither is set, nought
/// where one has come.
fn next_due<S: Screen>(session: &Session<S>, now_us: i64) -> Option<Duration> {
    session
        .deadline()
        .into_iter()
        .chain(session.record_deadline())
        .min()
        .map(|deadline| {
            Duration::from_micros(u64::try_from(deadline.saturating_sub(now_us)).unwrap_or(0))
        })
}

/// When the loop at `now` is next due of its own: the session's next
/// deadline or its frame record's ([`next_due`]), or the time its apps'
/// refusals unsaid are to be said ([`Session::refusals_due`]), whichever
/// comes first; none where none is set.
///
/// # Errors
///
/// When the session's clock cannot be read.
fn own_wake<S: Screen>(session: &Session<S>, now: Instant) -> Result<Option<Instant>, Error> {
    let due = next_due(session, session.now_us()?).and_then(|due| now.checked_add(due));
    Ok(due.into_iter().chain(session.refusals_due()).min())
}

/// Whether anything is due of `session` as a wait ends ([`due`]).
fn due_on_waking<S: Screen>(session: &Session<S>, ready: bool) -> bool {
    let next = session.now_us().map(|now_us| next_due(session, now_us));
    due(ready, session.refusals_due(), Instant::now(), next)
}

/// Whether anything is due as a wait ends at `now`: a source with events
/// (`ready`), its apps' refusals unsaid to be said by `refusals`, or a
/// deadline of its own come by `next`, the time to the next -- the
/// session's clock's failure where it could not be read, which is taken
/// for one, so that a turn is never unwatched for want of it.
fn due(
    ready: bool,
    refusals: Option<Instant>,
    now: Instant,
    next: Result<Option<Duration>, Errno>,
) -> bool {
    ready
        || refusals.is_some_and(|due| due <= now)
        || next.map_or(true, |next| next.is_some_and(|due| due.is_zero()))
}

/// Serves Wayland on `event_loop` -- [`event_loop`]'s, whose sources
/// include SIGTERM, SIGINT and SIGHUP from the moment it is made -- until
/// one of them asks the session to stop, saying each entry through
/// `record`, and saying last the frame statistics and each output's frame
/// record (`journal` takes the record's entries and the diagnosis's lines,
/// at debug);
/// and keeping `systemd`'s watch where it watches ([`Watch`]): from the
/// loop itself, so that a loop that stands still while it works -- the
/// process stopped by a signal, or caught in a turn -- falls silent, and
/// systemd kills it and starts it again; a loop with nothing to do for half
/// the watchdog's time rests, and neither it nor systemd wakes for the
/// watchdog until something is due. The session's end follows
/// ([`crate::ending`]), which removes the socket.
///
/// # Errors
///
/// When the loop cannot be turned, the clock not read, or a frame fails.
pub fn serve<S: Screen + 'static>(
    session: &mut Session<S>,
    event_loop: &mut EventLoop<Session<S>>,
    mut record: impl FnMut(&Entry<'_>),
    journal: &mut dyn Journal,
    systemd: &mut impl atomos_journal::notify::Supervisor,
) -> Result<(), Error> {
    let mut watch = Watch::of(systemd, Instant::now());
    // What was said before the first turn is said before the loop first
    // waits; what giving the screen up says, in the last turn, before the
    // loop ends.
    loop {
        let stopping = session.may_stop(session.now_us()?);
        if stopping {
            // What was said before the stop -- the stop's own words first --
            // before what giving the screen up switches off and says.
            session.say_said(&mut record, journal);
            session.give_up_screen();
        }
        // A switch's summary before the line that says it was switched:
        // whoever reads that line finds the summary in the journal.
        session.record_attributed(journal);
        session.say_said(&mut record, journal);
        session.say_records(journal);
        if stopping {
            break;
        }
        let now = Instant::now();
        let own = own_wake(session, now)?;
        let longest = watch
            .until(systemd, now, own)
            .into_iter()
            .chain(own)
            .min()
            .map_or(LONGEST_WAIT, |until| {
                until.saturating_duration_since(now).min(LONGEST_WAIT)
            });
        turn_woken(event_loop, session, longest, |session, ready| {
            watch.woken(systemd, Instant::now(), due_on_waking(session, ready));
        })?;
    }
    record(&Entry::new(
        Priority::Info,
        &COMPOSITOR_FRAME_STATISTICS,
        &session.statistics().said(),
    ));
    session.finish_record(session.now_us()?);
    session.say_records(journal);
    Ok(())
}

/// The longest a turn of the loop sleeps without a reason to wake.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;

    use super::due;

    /// Verifies: REQ-OBSERVE-392. Technique: decision table. Oracle: the
    /// watch's rule that a wake with something due is watched before any
    /// work. Due by an event, by the apps' refusals whose time has come, by
    /// a deadline of its own come, or by a clock that cannot be read; not
    /// by refusals or a deadline still a second off, nor by nothing.
    #[test]
    fn a_wake_is_due_by_an_event_the_refusals_or_its_own_deadline_come() {
        let now = Instant::now();
        let second = Duration::from_secs(1);
        let later = now.checked_add(second).expect("a second on");
        assert!(due(true, None, now, Ok(None)));
        assert!(due(false, Some(now), now, Ok(None)));
        assert!(!due(false, Some(later), now, Ok(None)));
        assert!(due(false, None, now, Ok(Some(Duration::ZERO))));
        assert!(!due(false, None, now, Ok(Some(second))));
        assert!(due(false, None, now, Err(Errno::INVAL)));
        assert!(!due(false, None, now, Ok(None)));
    }
}
