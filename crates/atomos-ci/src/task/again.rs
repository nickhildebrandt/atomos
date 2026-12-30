// SPDX-License-Identifier: Apache-2.0

//! The wait for a quiet machine before a whole commit tier runs once more,
//! where it spent more than stage 1's bound on a loaded machine
//! ([`quieted`], decision 0279).

use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use atomos_output::Output;

use crate::budgets::quiet;
use crate::inputs;
use crate::times;

/// How long the driver waits for a loaded machine to be quiet, to run a
/// whole commit tier over stage 1's bound again ([`times::again_quiet`]),
/// unless the caller says otherwise ([`inputs::QUIET_WITHIN`]): twenty
/// minutes, a run's six times over, long enough for the queue runs of a
/// build VM to move on.
pub(super) const QUIET_WITHIN: Duration = Duration::from_mins(20);

/// The most of the processors' time, in thousandths, that may run anything
/// while a machine is quiet enough to run a whole commit tier once more:
/// below 60 %, over a window as the budgets stage measures it (the
/// coordinator's ruling 4 of 2026-12-30).
const AGAIN_MOST_BUSY: u64 = 599;

/// Why the driver waits for no quiet machine: the caller named the wait in
/// no whole number of minutes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{variable}={0} names no whole number of minutes to wait for a quiet machine",
    variable = inputs::QUIET_WITHIN
)]
pub(super) struct Unwaitable(pub(super) String);

/// How long the driver waits for a loaded machine to be quiet: the whole
/// minutes `named` ([`inputs::QUIET_WITHIN`]) says, [`QUIET_WITHIN`] where
/// it is not set.
///
/// # Errors
///
/// [`Unwaitable`], with what it says, where it names no whole number of
/// minutes.
pub(super) fn quiet_within(named: Option<OsString>) -> Result<Duration, Unwaitable> {
    let Some(named) = named else {
        return Ok(QUIET_WITHIN);
    };
    named
        .to_str()
        .and_then(|minutes| minutes.trim().parse::<u64>().ok())
        .map(|minutes| Duration::from_secs(minutes.saturating_mul(60)))
        .ok_or_else(|| Unwaitable(named.to_string_lossy().into_owned()))
}

/// Whether the machine came to be quiet -- busy below 60 % of its
/// processors' time over a window ([`AGAIN_MOST_BUSY`]), measured by
/// `measure` as the budgets stage measures it ([`quiet::waited_below`]) --
/// within `within`, said to `output`; not where the run was interrupted,
/// the wait's minutes named none ([`quiet_within`]), or the machine's time
/// could not be read: no event says that a machine is quiet, and the
/// window is the measurement's own span.
pub(super) fn quieted(
    output: &Output,
    interrupted: &Arc<AtomicI32>,
    within: Result<Duration, Unwaitable>,
    measure: &mut dyn FnMut() -> Result<quiet::Window, quiet::Error>,
) -> bool {
    if interrupted.load(Ordering::SeqCst) != 0 {
        return false;
    }
    let within = match within {
        Ok(within) => within,
        Err(unwaitable) => {
            output.error(&format!(
                "{}: this run's verdict stands",
                atomos_error::said(&unwaitable)
            ));
            return false;
        }
    };
    if within.is_zero() {
        output.error(&format!(
            "the commit tier spent more than its bound on a machine loaded above {} a core, \
             and the driver is to wait for no quiet machine ({}=0): this run's verdict stands",
            times::LOADED,
            inputs::QUIET_WITHIN
        ));
        return false;
    }
    output.note(&format!(
        "the commit tier spent more than its bound on a machine loaded above {} a core: \
         run once more as the machine is quiet, before it counts (decision 0279)",
        times::LOADED
    ));
    let mut measured = || {
        if interrupted.load(Ordering::SeqCst) == 0 {
            measure()
        } else {
            Err(quiet::Error::Ended)
        }
    };
    let until = std::time::Instant::now() + within;
    match quiet::waited_below(
        until,
        AGAIN_MOST_BUSY,
        &mut |said| output.note(said),
        &mut measured,
    ) {
        Ok(_) => true,
        Err(error) => {
            output.error(&format!(
                "{}: this run's verdict stands",
                atomos_error::said(&error)
            ));
            false
        }
    }
}
