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
//!
//! The summary is read where every answer of the daemon's is, on its own
//! line ([`Machine::until_answered`]), never on the serial console, where
//! the kernel, systemd and the daemon's journal write into each other.

use std::time::{Duration, Instant};

use super::{Answered, Machine, Unstopped};
use crate::timeout::Timeout;

/// What a machine's daemon says once the claims it runs at boot are all
/// answered: its summary.
const CLAIMS_TOLD: &str = "TESTD summary";

/// That the claims a machine runs at boot were all told: what its daemon
/// said on its line up to its summary, `TESTD summary`. Made by
/// [`Machine::claims_told`] alone, and never copied, so that a session that
/// holds one was handed out after the claim that restarts it.
///
/// ```compile_fail,E0451
/// // No test makes one but by the wait: its field is the kit's.
/// let _ = atomos_testkit::qemu::ClaimsTold {
///     said: atomos_testkit::qemu::Answered::default(),
/// };
/// ```
#[derive(Debug)]
pub struct ClaimsTold {
    said: Answered,
}

impl ClaimsTold {
    /// What the daemon said on its line up to its summary: the claims'
    /// answers.
    #[must_use]
    pub fn said(&self) -> &Answered {
        &self.said
    }
}

impl Machine {
    /// Waits within a boot's time until the machine's daemon has told the
    /// claims it runs at boot, its summary said on its line, and answers
    /// what it said by then: what a test holds before it acts on the
    /// machine's session.
    ///
    /// # Panics
    ///
    /// Where the summary is not said within a boot's time, or the wait ends
    /// before -- QEMU ended, or the machine halted -- naming the claim that
    /// restarts the session: a test that went on would act on a session
    /// about to go, and fail as if the session or its program were at
    /// fault.
    #[must_use]
    #[track_caller]
    pub fn claims_told(&self) -> ClaimsTold {
        told_or_failed(self.until_answered(&[CLAIMS_TOLD], Timeout::Boot))
    }
}

/// [`Machine::claims_told`]'s verdict on its wait, `answered`: what the
/// daemon said, or a failure that names the claim that restarts the
/// session.
#[track_caller]
fn told_or_failed(answered: Answered) -> ClaimsTold {
    assert!(
        answered.contains(CLAIMS_TOLD),
        "the machine's daemon did not say {CLAIMS_TOLD:?}, the end of the claims it runs at \
         boot -- among them layers:lower_layers_serve, which stops the person's session and \
         starts it anew, so that a test acting on the session now would race it; its line \
         said:\n{answered}"
    );
    ClaimsTold { said: answered }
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
        self.machine.as_watched()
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
    pub fn power_off(mut self, patience: Timeout) -> Result<String, Unstopped> {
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
/// ([`Machine::as_watched`]), and nothing that presses a key, moves the
/// pointer or reaches the guest.
#[derive(Debug, Clone, Copy)]
pub struct Watched<'machine> {
    machine: &'machine Machine,
}

impl Machine {
    /// The machine as it is watched ([`Watched`]): read, never driven.
    /// Named apart from [`Machine::watched`], its serial line's log watched
    /// for a wait of a test's own.
    #[must_use]
    pub fn as_watched(&self) -> Watched<'_> {
        Watched { machine: self }
    }
}

impl Watched<'_> {
    /// Everything the machine has said so far ([`Machine::said`]).
    #[must_use]
    pub fn said(&self) -> String {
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
    pub fn until(&self, markers: &[&str], patience: Timeout) -> String {
        self.machine.until(markers, patience)
    }

    /// Everything the machine's test daemon has said on its own line once
    /// it has said each of `markers` ([`Machine::until_answered`]): a wait
    /// on what it says, nothing sent to it. What was said either way.
    #[must_use]
    pub fn until_answered(&self, markers: &[&str], patience: Timeout) -> Answered {
        self.machine.until_answered(markers, patience)
    }

    /// How long after power-on the machine said a line holding `marker`,
    /// by its own clock ([`crate::timed::reached`]): a wait on what it
    /// says, nothing sent to it.
    ///
    /// # Errors
    ///
    /// As [`crate::timed::reached`]'s: no such line said within
    /// `patience`, or before QEMU ended.
    pub fn reached(
        &self,
        marker: &str,
        patience: Timeout,
    ) -> Result<Duration, Box<crate::timed::Unreached>> {
        crate::timed::reached(self.machine, marker, patience)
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

    /// QEMU's process ([`Machine::pid`]).
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.machine.pid()
    }
}
