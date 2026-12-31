// SPDX-License-Identifier: Apache-2.0

//! The machine of the tests that need one taking the compositor's
//! processor time -- a thrashing one: the control group's stalls and the
//! dispatching thread's `stat`, files of the test's own, which the
//! handlers advance by what the machine took of their time.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall::thread;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_wayland::clients::machine::Machine;

use super::SAID_EVERY;

/// A machine that takes a part of the compositor's processor time, as a
/// thrashing one does: the kernel reclaiming memory on the compositor's
/// thread, its stall counted as it goes, and the thread's time in the
/// kernel with it.
pub(super) struct Stalling {
    /// The control group's `memory.pressure`, the test's own.
    pressure: PathBuf,
    /// The dispatching thread's `stat`, the test's own.
    task: PathBuf,
    /// The part of the dispatching thread's processor time that is the
    /// machine's, in hundredths.
    percent: u32,
    /// The thread's clock when the machine began to take its part.
    since: Option<Duration>,
    /// The thread's clock when the stall was last said.
    said: Duration,
    /// The stall in all, as it was last said.
    total: Duration,
    /// How often it was said: the thread is said to be on processor 0 and
    /// 1 in turn, as the scheduler moves a thread.
    pub(super) times: usize,
}

impl Stalling {
    /// A machine whose control group's stalls and dispatching thread --
    /// the calling one -- are in `directory`, taking `percent` of that
    /// thread's processor time from its first request on.
    pub(super) fn new(directory: &Path, percent: u32) -> (Machine, Self) {
        let tasks = directory.join("task");
        let task = tasks.join(thread::gettid().expect("own").as_raw_nonzero().to_string());
        std::fs::create_dir_all(&task).expect("made");
        let mut stalling = Self {
            pressure: directory.join("memory.pressure"),
            task: task.join("stat"),
            percent,
            since: None,
            said: Duration::ZERO,
            total: Duration::ZERO,
            times: 0,
        };
        stalling.say(Duration::ZERO);
        let machine = Machine::at(
            directory.join("no-stat"),
            tasks,
            Some(stalling.pressure.clone()),
        );
        (machine, stalling)
    }

    /// Says the machine's part of the thread's clock, `now`, at most once
    /// every [`SAID_EVERY`] of it, and only where it grew: saying it writes
    /// two files on the dispatching thread, inside the client's dispatch,
    /// whose processor time is the client's, and a machine that takes
    /// nothing has nothing new to say. Said each millisecond, a write of
    /// 0.4 ms -- a file system a loaded machine slows -- took two fifths of
    /// every millisecond, and a burst of 150 ms of requests used the 250 ms
    /// of one dispatch and was ended by the deadline; and a machine that
    /// takes all of it grows every millisecond, whose writes under the
    /// coverage stage's instrumentation, 0.19 ms each, were 62.6 ms of a
    /// thrashed dispatch's own time, past the last quarter of its budget.
    pub(super) fn took(&mut self, now: Duration) {
        let since = *self.since.get_or_insert(now);
        if now.saturating_sub(self.said) >= SAID_EVERY {
            self.said = now;
            let total = now.saturating_sub(since) * self.percent / 100;
            if total != self.total {
                self.say(total);
            }
        }
    }

    /// Says the control group stalled `total` in all, and the thread spent
    /// as long in the kernel, as the kernel writes them: each file replaced
    /// whole, so that no reader sees half of it.
    fn say(&mut self, total: Duration) {
        self.total = total;
        self.times += 1;
        let fields = |count: usize| vec!["0"; count].join(" ");
        for (path, text) in [
            (
                &self.task,
                format!(
                    "1 (compositor) R {} {} {} {} 0 0\n",
                    fields(11),
                    total.as_millis() / 10,
                    fields(23),
                    self.times % 2
                ),
            ),
            (
                &self.pressure,
                format!(
                    "some avg10=0.00 avg60=0.00 avg300=0.00 total={}\n\
                     full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                    total.as_micros()
                ),
            ),
        ] {
            let written = path.with_extension("new");
            std::fs::write(&written, text).expect("written");
            // Over what was said before.
            moved(Name::path(&written), Name::path(&path), Existing::Replaced).expect("replaced");
        }
    }
}
