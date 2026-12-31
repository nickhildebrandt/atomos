// SPDX-License-Identifier: Apache-2.0

//! What a test holds before it acts on a machine's session: the claims the
//! machine runs at boot told, its daemon's summary said.
//!
//! One of those claims, `layers:lower_layers_serve` (decision 0152),
//! freezes, kills and stops the workload's slice and starts its units
//! again. A person's session and its apps are in that slice, so on a
//! desktop or a kiosk the session goes and starts anew while the claims
//! run. A test that acted on the session before -- started an app, read
//! the screen, drove input, logged its person out -- would race that
//! restart and fail as if the session or its program were at fault
//! (roadmap M0.455). So a test's session is a value that holds a
//! [`ClaimsTold`], which nothing but the wait for the summary makes
//! ([`Machine::claims_told`]); a test that watches a session's machine
//! from power-on holds it as [`PoweredOn`], which hands the session out
//! through that wait alone and its machine meanwhile as [`Watched`]: read,
//! never driven.

use std::time::{Duration, Instant};

use super::{Machine, Said, Unheard, Unstopped};
use crate::timeout::Timeout;

/// What a machine's daemon says once the claims it runs at boot are all
/// answered: its summary, read from its transcript.
const CLAIMS_TOLD: &str = "TESTD summary";

/// That the claims a machine runs at boot were all told: what it said by
/// the time its daemon's transcript held its summary, `TESTD summary`. Made by
/// [`Machine::claims_told`] alone, and never copied, so that a session that
/// holds one was handed out after the claim that restarts it.
///
/// ```compile_fail,E0451
/// // No test makes one but by the wait: its field is the kit's.
/// let _ = atomos_testkit::qemu::ClaimsTold { said: atomos_testkit::qemu::Said::default() };
/// ```
#[derive(Debug)]
pub struct ClaimsTold {
    said: Said,
}

impl ClaimsTold {
    /// What the machine said by its summary: its console as it was said,
    /// and its daemon's transcript, the claims' answers in it.
    #[must_use]
    pub const fn said(&self) -> &Said {
        &self.said
    }
}

impl Machine {
    /// Waits within a boot's time until the machine has told the claims it
    /// runs at boot, its daemon's summary said, and answers what it said by then:
    /// what a test holds before it acts on the machine's session.
    ///
    /// # Panics
    ///
    /// Where the summary is not said within a boot's time, or the wait ends
    /// before ([`Unheard`]), naming the claim that restarts the session: a
    /// test that went on would act on a session about to go, and fail as
    /// if the session or its program were at fault.
    #[must_use]
    #[track_caller]
    pub fn claims_told(&self) -> ClaimsTold {
        told_or_failed(self.try_waiting_for(Timeout::Boot.duration(), |said| {
            said.transcript().contains(CLAIMS_TOLD)
        }))
    }
}

/// [`Machine::claims_told`]'s verdict on its wait, `waited`: what the
/// machine said, or a failure that names the claim that restarts the
/// session.
#[track_caller]
fn told_or_failed(waited: Result<Said, Unheard>) -> ClaimsTold {
    match waited {
        Ok(said) => ClaimsTold { said },
        Err(unheard) => panic!(
            "{}",
            unheard.told(&format!(
                "{CLAIMS_TOLD:?}, the end of the claims it runs at boot -- among them \
                 layers:lower_layers_serve, which stops the person's session and starts it \
                 anew, so that a test acting on the session now would race it"
            ))
        ),
    }
}

/// A machine with a session, just started, watched from power-on: the
/// machine to read what it says and shows as it boots -- watched, nothing
/// of its session acted on -- and its session, of type `S`, handed out by
/// [`Self::session`] alone, once the claims it runs at boot are told.
///
/// ```compile_fail,E0616
/// // Nor is the machine taken out of it but with its session.
/// fn early(powered_on: atomos_testkit::qemu::PoweredOn<u16>) -> atomos_testkit::qemu::Machine {
///     powered_on.machine
/// }
/// ```
///
/// ```compile_fail,E0599
/// // What it shows from power-on is read, never driven: no key is pressed
/// // before the session is handed out.
/// fn early(powered_on: &atomos_testkit::qemu::PoweredOn<u16>) {
///     let _ = powered_on.watched().press(&["a"]);
/// }
/// ```
pub struct PoweredOn<S> {
    machine: Machine,
    started: Instant,
    made: Box<dyn FnOnce(Machine, ClaimsTold) -> S>,
}

impl<S> std::fmt::Debug for PoweredOn<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PoweredOn")
            .field("machine", &self.machine)
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

impl<S> PoweredOn<S> {
    /// `machine`, started this moment, its session to be made by `session`
    /// of the machine and its claims told.
    #[must_use]
    pub fn new(machine: Machine, session: impl FnOnce(Machine, ClaimsTold) -> S + 'static) -> Self {
        Self {
            machine,
            started: Instant::now(),
            made: Box::new(session),
        }
    }

    /// The machine as it is watched from power-on ([`Watched`]): what it
    /// says and shows, read, and nothing of its session acted on before
    /// [`Self::session`].
    #[must_use]
    pub fn watched(&self) -> Watched<'_> {
        self.machine.watched()
    }

    /// When the machine was powered on: when this value was made, as its
    /// machine had started.
    #[must_use]
    pub fn powered_on(&self) -> Instant {
        self.started
    }

    /// The machine shut down by its power button and waited for
    /// ([`Machine::power_off`]), its session never handed out: a start
    /// measured to a moment of its boot, nothing of it used after.
    ///
    /// # Errors
    ///
    /// As [`Machine::power_off`]'s: QEMU could not be asked, or the
    /// machine did not stop in time.
    pub fn power_off(mut self, patience: Duration) -> Result<Said, Unstopped> {
        self.machine.power_off(patience)
    }

    /// The session, once the machine has told the claims it runs at boot
    /// ([`Machine::claims_told`]).
    ///
    /// # Panics
    ///
    /// Where the claims are not told, as [`Machine::claims_told`] says.
    #[must_use]
    #[track_caller]
    pub fn session(self) -> S {
        let told = self.machine.claims_told();
        (self.made)(self.machine, told)
    }
}

/// A machine watched, not driven: what it says on its serial line, what its
/// screen shows, and QEMU's process -- what a test reads of a boot from
/// power-on ([`PoweredOn::watched`]), or of a running machine
/// ([`Machine::watched`]), and nothing that presses a key, moves the
/// pointer or reaches the guest.
#[derive(Debug, Clone, Copy)]
pub struct Watched<'machine> {
    machine: &'machine Machine,
}

impl Machine {
    /// The machine as it is watched ([`Watched`]): read, never driven.
    #[must_use]
    pub fn watched(&self) -> Watched<'_> {
        Watched { machine: self }
    }
}

impl Watched<'_> {
    /// Everything the machine has said so far ([`Machine::said`]).
    #[must_use]
    pub fn said(&self) -> Said {
        self.machine.said()
    }

    /// Everything the machine has said once it has said each of `markers`
    /// ([`Machine::until`]): a wait on what it says, nothing sent to it.
    ///
    /// # Panics
    ///
    /// As [`Machine::until`]: where the wait ends without all of them.
    #[must_use]
    #[track_caller]
    pub fn until(&self, markers: &[&str], patience: Duration) -> Said {
        self.machine.until(markers, patience)
    }

    /// Everything the machine has said once `enough` is true of its whole
    /// lines ([`Machine::try_waiting_for`]): a wait on what it says,
    /// nothing sent to it.
    ///
    /// # Errors
    ///
    /// As [`Machine::try_waiting_for`]: [`Unheard`] where the wait ends
    /// without it.
    pub fn try_waiting_for(
        &self,
        patience: Duration,
        enough: impl Fn(&Said) -> bool,
    ) -> Result<Said, Unheard> {
        self.machine.try_waiting_for(patience, enough)
    }

    /// What its screen shows now ([`Machine::screen`]).
    ///
    /// # Errors
    ///
    /// As [`Machine::screen`]'s: QEMU cannot be asked, or the machine has
    /// no screen.
    pub fn screen(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        self.machine.screen()
    }

    /// The next change of its screen, or none by `until`
    /// ([`Machine::screen_changed`]): a wait on what QEMU sends, nothing
    /// sent to the guest.
    ///
    /// # Errors
    ///
    /// As [`Machine::screen_changed`]'s.
    pub fn screen_changed(
        &self,
        until: std::time::Instant,
    ) -> Result<Option<crate::rfb::Changed>, crate::screen::Error> {
        self.machine.screen_changed(until)
    }

    /// The frame as the last change left it ([`Machine::shown`]).
    ///
    /// # Errors
    ///
    /// As [`Machine::shown`]'s.
    pub fn shown(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        self.machine.shown()
    }

    /// QEMU's process ([`Machine::pid`]).
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.machine.pid()
    }
}
