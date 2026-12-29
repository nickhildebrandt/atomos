// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Clocks say in the journal at more than one place, each message said
//! by its one function here, side by side (C-WARNINGS-2, CONTRIBUTING
//! §6a, after Kea's check of its messages): the one place its catalogue
//! entry is named, which every place that says it calls, the caller's line
//! kept as the entry's own (`#[track_caller]`). Each takes the journal it
//! says to -- [`atomos_journal::Process`] for the process's, or the one a
//! test hands through the code --, the priority and the text.

use std::fmt::Display;

use atomos_journal::message::clocks::{
    CLOCKS_ALARM_RECORD_LEFT_OUT, CLOCKS_ALARM_SERVICE_UNREACHED, CLOCKS_KERNEL_CLOCK_REFUSED,
    CLOCKS_LAPS_NOT_EXPORTED, CLOCKS_STOPWATCH_LEFT_OUT, CLOCKS_STOPWATCHES_NOT_KEPT,
    CLOCKS_STOPWATCHES_NOT_WRITTEN, CLOCKS_WORLD_CLOCK_LEFT_OUT,
};
use atomos_journal::{Journal, Priority};

/// Says to `journal`, at `priority`, that the kernel refused the Clocks a clock or a timer: `text`.
#[track_caller]
pub fn kernel_clock_refused(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_KERNEL_CLOCK_REFUSED, text);
}

/// Says [`kernel_clock_refused`] of the error of `outcome` to `journal`, at
/// `priority`, after `what` failed ([`atomos_journal::failure`]); a
/// success says nothing. For a clock whose making only fails where the
/// kernel refuses one, which no test can make it do on a working machine.
#[track_caller]
pub fn kernel_clock_refused_if<T, E: std::error::Error>(
    journal: &mut dyn Journal,
    outcome: &Result<T, E>,
    priority: Priority,
    what: impl Display,
) {
    if let Err(error) = outcome {
        kernel_clock_refused(journal, priority, atomos_journal::failure(what, error));
    }
}

/// Says to `journal`, at `priority`, that the Clocks could not reach their alarm service: `text`.
#[track_caller]
pub fn alarm_service_unreached(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_ALARM_SERVICE_UNREACHED, text);
}

/// Says to `journal`, at `priority`, that an alarm or a timer of the alarm service is not shown: `text`.
#[track_caller]
pub fn alarm_record_left_out(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_ALARM_RECORD_LEFT_OUT, text);
}

/// Says to `journal`, at `priority`, that a world clock is left out: `text`.
#[track_caller]
pub fn world_clock_left_out(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_WORLD_CLOCK_LEFT_OUT, text);
}

/// Says to `journal`, at `priority`, that the Clocks do not keep their stopwatches this time: `text`.
#[track_caller]
pub fn stopwatches_not_kept(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_STOPWATCHES_NOT_KEPT, text);
}

/// Says to `journal`, at `priority`, that stopwatches kept by the Clocks were left out: `text`.
#[track_caller]
pub fn stopwatch_left_out(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_STOPWATCH_LEFT_OUT, text);
}

/// Says to `journal`, at `priority`, that the Clocks could not write their stopwatches: `text`.
#[track_caller]
pub fn stopwatches_not_written(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_STOPWATCHES_NOT_WRITTEN, text);
}

/// Says to `journal`, at `priority`, that a stopwatch's laps could not be exported: `text`.
#[track_caller]
pub fn laps_not_exported(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &CLOCKS_LAPS_NOT_EXPORTED, text);
}

#[cfg(test)]
mod tests {
    use std::io;

    use atomos_journal::message::clocks::CLOCKS_KERNEL_CLOCK_REFUSED;
    use atomos_journal::{Priority, Recording};

    use super::kernel_clock_refused_if;

    /// Verifies: C-WARNINGS-2's one place of the message. Technique:
    /// partition (a failure, a success). Oracle: `atomos_journal::failure`'s
    /// form. A clock the kernel refused is said once, at the priority
    /// given, its text what failed and why; one made says nothing.
    #[test]
    fn a_refused_clock_is_said_once_and_a_clock_made_not_at_all() {
        let mut journal = Recording::default();
        let refused: Result<(), io::Error> = Err(io::Error::other("no timer"));
        kernel_clock_refused_if(&mut journal, &refused, Priority::Error, "the clock");
        kernel_clock_refused_if(
            &mut journal,
            &Ok::<(), io::Error>(()),
            Priority::Error,
            "the clock",
        );
        let said = journal.of(&CLOCKS_KERNEL_CLOCK_REFUSED);
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].priority, Priority::Error);
        assert_eq!(said[0].text, "the clock: no timer");
    }
}
