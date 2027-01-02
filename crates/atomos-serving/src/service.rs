// SPDX-License-Identifier: Apache-2.0

//! A service's loop as it runs to its end: its stop signals heard through
//! the loop's one [`Signals`] source, the service manager told it is ready,
//! that it is alive while it watches, and that it stops.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{EventLoop, LoopHandle, Signals, Stop, TimeoutAction, Timer};
use atomos_journal::notify::{Supervisor, last_words};
use atomos_syscall_process::process::Signal;

/// Why a service's loop could not be made, or ended in a failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The loop, or a source of it, failed: its kernel's refusal or a
    /// source's own failure, as the loop says it.
    #[error("the service's loop failed")]
    Loop(#[from] atomos_event_loop::Error),
}

/// How a service's run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// A stop signal came: which one.
    Signalled(Signal),
    /// The service stopped itself ([`Stop`]).
    Stopped,
}

/// A service's loop: an [`EventLoop`] that a stop signal ends, ready for the
/// service's sources -- its listening sockets ([`crate::Serving`]), its
/// connections, its timers.
pub struct Service<Data> {
    event_loop: EventLoop<Data>,
    /// The stop signal that came, where one did.
    signalled: Rc<Cell<Option<Signal>>>,
}

impl<Data> std::fmt::Debug for Service<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("event_loop", &self.event_loop)
            .field("signalled", &self.signalled.get())
            .finish()
    }
}

impl<Data: 'static> Service<Data> {
    /// A loop that `stop_on`'s signals end -- `SIGTERM`, systemd's stop,
    /// and `SIGINT` where the service may run at a terminal --, made while
    /// the process runs its one thread, so that no thread takes one of them
    /// by its default action ([`Signals::new`]).
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the loop or its signals' source cannot be made:
    /// another thread runs, among the causes.
    pub fn new(stop_on: &[Signal]) -> Result<Self, Error> {
        Self::on(stop_on, EventLoop::new()?)
    }

    /// As [`new`](Self::new), on `event_loop`, a loop with no source yet:
    /// one on a test's clock ([`EventLoop::on`]), which the test moves past
    /// a timer of the service's to fire it in the next turn, with no time
    /// passing (§5d rule 28).
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the signals' source cannot be made: another
    /// thread runs, among the causes, where `stop_on` is not empty.
    pub fn on(stop_on: &[Signal], event_loop: EventLoop<Data>) -> Result<Self, Error> {
        let signals = Signals::new(stop_on)?;
        let signalled = Rc::new(Cell::new(None));
        let stop = event_loop.stop();
        let heard = Rc::clone(&signalled);
        event_loop
            .handle()
            .insert_source(signals, move |signal, _: &mut Data| {
                heard.set(Some(signal));
                stop.stop();
            })?;
        Ok(Self {
            event_loop,
            signalled,
        })
    }

    /// A handle of the loop, to insert the service's sources with.
    #[must_use]
    pub fn handle(&self) -> LoopHandle<Data> {
        self.event_loop.handle()
    }

    /// What ends the run, for a callback to hold.
    #[must_use]
    pub fn stop(&self) -> Stop {
        self.event_loop.stop()
    }

    /// Serves until a stop signal comes or the service stops itself: the
    /// supervisor told `READY=1` first -- every source the service serves
    /// is in the loop by then --, `WATCHDOG=1` at half its watchdog's time
    /// for as long as the loop turns, where it watches, and `STOPPING=1` at
    /// the end, however the run ended, by [`last_words`]: what the service
    /// says after goes by its stream (decision 0256 §1). `turn` is the
    /// service's work between two waits, as [`EventLoop::run`] hands it.
    /// The signals are read only by the run's dispatches, so none is heard
    /// before it.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`]: the first dispatch that failed.
    pub fn serve<F>(
        &mut self,
        data: &mut Data,
        supervisor: &mut dyn Supervisor,
        mut turn: F,
    ) -> Result<Ended, Error>
    where
        F: FnMut(&mut Data) -> Option<Duration>,
    {
        let alive = Rc::new(Cell::new(false));
        // A watchdog of no time is none: its timer would turn the loop
        // without a wait.
        let handle = self.event_loop.handle();
        let watching = supervisor
            .watchdog()
            .filter(|watchdog| !watchdog.is_zero())
            .map(|watchdog| {
                let every = watchdog_every(watchdog);
                let due = Rc::clone(&alive);
                handle.insert_source(Timer::from_duration(every), move |_, _: &mut Data| {
                    due.set(true);
                    TimeoutAction::ToDuration(every)
                })
            });
        let watching = watching.transpose()?;
        supervisor.tell("READY=1");
        let ran = self.event_loop.run(data, |data| {
            if alive.replace(false) {
                supervisor.tell("WATCHDOG=1");
            }
            turn(data)
        });
        // The stop told, by the one way a program tells it: what the
        // service says from now on -- its last words, said by its caller as
        // the run's end hands them -- goes by its stream, and keeps its
        // unit though it ends at once (decision 0256 §1). The run's own
        // timer leaves with it: a later run sets its own. A run that failed
        // ended the loop, and its failure is the one said.
        let removed = last_words(supervisor, || watching.map(|token| handle.remove(token)));
        ran?;
        removed.transpose()?;
        Ok(self
            .signalled
            .take()
            .map_or(Ended::Stopped, Ended::Signalled))
    }
}

/// How often a service tells the manager it is alive, of the `watchdog`
/// time it was given: half of it, as `sd_watchdog_enabled(3)` recommends --
/// one late turn is then no missed watchdog.
fn watchdog_every(watchdog: Duration) -> Duration {
    watchdog / 2
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
    use atomos_journal::notify::Told;

    use super::{Ended, Service, watchdog_every};

    /// Verifies: REQ-SERVING-7. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A service on a loop its holder made serves that loop's sources --
    /// a timer of it, due at once, stops the run in its first turn -- and
    /// the manager hears it ready and stopping, as it does of a service on
    /// a loop of its own.
    #[test]
    fn a_service_on_a_loop_it_was_given_serves_that_loop_s_sources() {
        let mut service =
            Service::<u32>::on(&[], EventLoop::new().expect("a loop")).expect("a service on it");
        let stop = service.stop();
        service
            .handle()
            .insert_source(Timer::from_duration(Duration::ZERO), move |_, fired| {
                *fired += 1;
                stop.stop();
                TimeoutAction::Drop
            })
            .expect("inserted");
        let mut told = Told::default();
        let mut fired = 0;
        let ended = service
            .serve(&mut fired, &mut told, |_| None)
            .expect("served");
        assert_eq!((ended, fired), (Ended::Stopped, 1));
        assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
    }

    /// Verifies: REQ-SERVING-7. Technique: boundary. Oracle: specification.
    ///
    /// `sd_watchdog_enabled(3)`: a keep-alive "every half of the time
    /// returned here".
    #[test]
    fn the_manager_is_told_alive_at_half_its_watchdog_time() {
        assert_eq!(
            watchdog_every(Duration::from_secs(20)),
            Duration::from_secs(10)
        );
        assert_eq!(
            watchdog_every(Duration::from_micros(1)),
            Duration::from_nanos(500)
        );
    }
}
