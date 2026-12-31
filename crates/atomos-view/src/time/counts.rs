// SPDX-License-Identifier: Apache-2.0

//! What a turn of the loop did, counted (frameworks §7 rule 16, R46): the
//! test world holds a window to these counts -- an untouched window wakes
//! nothing, fires no undeclared timer and asks for no frame over any number
//! of turns and a virtual minute -- and the counts are exact, so each is a
//! count gate of decision 0279 §4.

use crate::record::Flushed;

/// A step of a turn, in the one order a turn takes them (the library's
/// design §2.4): the input -- every handler, a timer's, a worker's value's
/// and a task's among them --, the flush, and a frame's layout, paint and
/// commit.
///
/// ```
/// use atomos_view::time::Step;
///
/// assert!(Step::Input < Step::Flush && Step::Flush < Step::Layout);
/// assert!(Step::Layout < Step::Paint && Step::Paint < Step::Commit);
/// assert_eq!(Step::Commit.word(), "commit");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// The handlers ran.
    Input,
    /// The views ran again for what they changed.
    Flush,
    /// A frame's layout.
    Layout,
    /// A frame's paint.
    Paint,
    /// A frame's commit.
    Commit,
}

impl Step {
    /// The word a record says it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Flush => "flush",
            Self::Layout => "layout",
            Self::Paint => "paint",
            Self::Commit => "commit",
        }
    }
}

/// What one turn did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Turned {
    /// Whether the wait ended by a source's event: a wakeup of the
    /// thread.
    pub woken: bool,
    /// Handlers run: input's, timers', workers' values' and tasks'
    /// updates.
    pub handlers: u32,
    /// Timers of the loop that fired: declared timers' and tasks' waits.
    pub timers_fired: u32,
    /// Declared timers whose handlers ran.
    pub declared_fired: u32,
    /// Works handed to the workers.
    pub works_started: u32,
    /// Works whose values were handed back.
    pub works_ended: u32,
    /// Tasks polled.
    pub tasks_polled: u32,
    /// Frame callbacks asked for: each commit's, and each asked alone.
    pub frames_requested: u32,
    /// Frames drawn.
    pub frames_drawn: u32,
    /// The steps taken, in their order.
    pub steps: Vec<Step>,
    /// What the flush did, where the turn flushed.
    pub flushed: Option<Flushed>,
    /// Whether the turn committed a frame after which nothing of the loop
    /// waits -- no input, task woken, change or frame due, and no work's
    /// value awaited --: the window commits no more until a change (R47);
    /// the frame callback its commit asked for draws nothing when
    /// answered.
    pub rested: bool,
}

/// What every turn of a loop did, summed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tally {
    /// Turns.
    pub turns: u64,
    /// Turns whose wait a source's event ended.
    pub wakeups: u64,
    /// Handlers run.
    pub handlers: u64,
    /// Timers of the loop that fired.
    pub timers_fired: u64,
    /// Declared timers whose handlers ran.
    pub declared_fired: u64,
    /// Works handed to the workers.
    pub works_started: u64,
    /// Works whose values were handed back.
    pub works_ended: u64,
    /// Tasks polled.
    pub tasks_polled: u64,
    /// Flushes.
    pub flushes: u64,
    /// Frame callbacks asked for.
    pub frames_requested: u64,
    /// Frames drawn.
    pub frames_drawn: u64,
}

impl Tally {
    /// `turned` counted in.
    pub(crate) fn add(&mut self, turned: &Turned) {
        self.turns += 1;
        self.wakeups += u64::from(turned.woken);
        self.handlers += u64::from(turned.handlers);
        self.timers_fired += u64::from(turned.timers_fired);
        self.declared_fired += u64::from(turned.declared_fired);
        self.works_started += u64::from(turned.works_started);
        self.works_ended += u64::from(turned.works_ended);
        self.tasks_polled += u64::from(turned.tasks_polled);
        self.flushes += u64::from(turned.flushed.is_some());
        self.frames_requested += u64::from(turned.frames_requested);
        self.frames_drawn += u64::from(turned.frames_drawn);
    }
}

#[cfg(test)]
mod tests {
    use super::{Step, Tally, Turned};
    use crate::record::Flushed;

    /// Verifies: R22.5. Technique: partition. Oracle: specification.
    ///
    /// A tally sums each count of its turns, a turn woken or flushed
    /// counting one.
    #[test]
    fn a_tally_sums_its_turns() {
        let mut tally = Tally::default();
        let turned = Turned {
            woken: true,
            handlers: 2,
            timers_fired: 3,
            declared_fired: 1,
            works_started: 4,
            works_ended: 5,
            tasks_polled: 6,
            frames_requested: 7,
            frames_drawn: 8,
            steps: vec![Step::Input],
            flushed: Some(Flushed::default()),
            rested: false,
        };
        tally.add(&turned);
        tally.add(&Turned::default());
        assert_eq!(
            tally,
            Tally {
                turns: 2,
                wakeups: 1,
                handlers: 2,
                timers_fired: 3,
                declared_fired: 1,
                works_started: 4,
                works_ended: 5,
                tasks_polled: 6,
                flushes: 1,
                frames_requested: 7,
                frames_drawn: 8,
            }
        );
        let words: Vec<&str> = [
            Step::Input,
            Step::Flush,
            Step::Layout,
            Step::Paint,
            Step::Commit,
        ]
        .into_iter()
        .map(Step::word)
        .collect();
        assert_eq!(words, ["input", "flush", "layout", "paint", "commit"]);
    }
}
