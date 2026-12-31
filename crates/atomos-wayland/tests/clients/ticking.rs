// SPDX-License-Identifier: Apache-2.0

//! The processor clock of the tests that count a dispatch by the readings
//! of its clock: it moves a fixed tick at each one, whatever the machine.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_syscall::time::ClockId;
use atomos_syscall_process::Errno;
use atomos_wayland::clients::ProcessorClock;

/// A processor clock that moves a fixed tick at each reading, as a thread
/// runs on between two readings of its clock: what a dispatch is charged
/// is the ticks of the readings it makes, whatever the machine.
#[derive(Debug, Clone)]
pub(super) struct Ticking {
    now: Arc<Mutex<Duration>>,
    tick: Duration,
}

impl Ticking {
    /// A clock at zero that moves `tick` at each reading.
    pub(super) fn new(tick: Duration) -> Self {
        Self {
            now: Arc::default(),
            tick,
        }
    }
}

impl ProcessorClock for Ticking {
    fn used(&self, _: ClockId) -> Result<Duration, Errno> {
        let mut now = self.now.lock().expect("the clock");
        *now += self.tick;
        Ok(*now)
    }

    /// What the next reading would say, the clock not read: a bound from
    /// above that moves nothing.
    fn used_at_most(&self, _: ClockId, _: Instant, _: Duration) -> Result<Duration, Errno> {
        Ok(*self.now.lock().expect("the clock") + self.tick)
    }
}
