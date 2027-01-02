// SPDX-License-Identifier: GPL-3.0-or-later

//! The Resources page's graphs: the history of each processor's load, of
//! memory and swap in use, and of the bytes a second received, sent, read
//! and written, one point a sample recorded -- one [`is_due`], about a
//! graph's period after the last -- (upstream's `src/load-graph.cpp`), and
//! the two ways upstream draws them otherwise: memory on a
//! [`logarithmic`] scale, and the processors [`stacked`].
//!
//! What upstream computes otherwise, and why:
//!
//! - **Memory is said in parts that add up to all of it**
//!   ([`atomos_hardware::usage::breakdown::Breakdown`]): the memory installed and what
//!   the system can use of it, what the firmware, the graphics and the
//!   kernel keep at the start, in use -- the total less what is available
//!   (`MemAvailable`, the kernel's own estimate, as `free(1)` counts it),
//!   the ZFS cache's part above its least given back --, the cache the
//!   system gives back (`MemAvailable` less `MemFree`) and the free.
//!   Upstream's figures matched no other tool's (issues #222 and #231), and
//!   its cache -- buffers, the page cache and the reclaimable caches,
//!   `free(1)`'s buff/cache -- overlapped the memory in use: in use, cache
//!   and free summed to 0.97 % more than the total on a build machine
//!   (2026-12-27).
//! - **The memory's pressure is judged beside it**, by the runtime
//!   catalogue's `memory-pressure` over the time between two points: how
//!   long every task waited for memory, which says a shortage where the
//!   parts say only how the memory is used.
//! - **A rate is the bytes over the time the kernel says passed** between
//!   two samples ([`crate::proc::uptime`]), not over the interval a timer
//!   was set to, which a busy machine stretches (#225, #201).
//! - **Only physical interfaces and whole disks are counted**, which the
//!   reader chooses ([`crate::reader`]): a byte through a VPN's tunnel, a
//!   bridge or a container's pair passed upstream's count once a device
//!   (#270, #257, #220), and a partition's sectors are its disk's again.
//! - **The rate graphs' scale is a 1-2-5 step** at or above the highest
//!   point shown ([`ceiling`]), the same for the same points, rather than
//!   one recomputed by a rule that alternated between two scales (#380).
//! - **The history is kept while the page is not shown**, so that the
//!   graphs have no gap from the time another page was (#372).

use std::collections::VecDeque;
use std::time::Duration;

use atomos_catalogue::runtime::Judged;
use atomos_catalogue::runtime::evaluate::memory_pressure;
use atomos_hardware::usage::Memory;
use atomos_hardware::usage::breakdown::Breakdown;

use crate::proc::cpu::Ticks;
use crate::proc::diskstats::SECTOR;
use crate::ratio::{fraction, real};
use crate::sample::Sample;

/// One graph's line: at most a number of points, the oldest dropped as a
/// new one comes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Series {
    points: VecDeque<f64>,
    capacity: usize,
}

impl Series {
    /// A line of no points that keeps at most `capacity`.
    #[must_use]
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            points: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    /// Its points, the oldest first.
    #[must_use]
    pub fn values(&self) -> Vec<f64> {
        self.points.iter().copied().collect()
    }

    /// Its newest point.
    #[must_use]
    pub fn latest(&self) -> Option<f64> {
        self.points.back().copied()
    }

    /// It keeping at most `capacity` points, its newest kept.
    fn resize(&mut self, capacity: usize) {
        while self.points.len() > capacity {
            self.points.pop_front();
        }
        self.capacity = capacity;
    }

    /// `value` added as its newest point.
    fn push(&mut self, value: f64) {
        if self.capacity == 0 {
            return;
        }
        if self.points.len() == self.capacity {
            self.points.pop_front();
        }
        self.points.push_back(value);
    }
}

/// How much of the swap is in use, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// In use.
    pub used: u64,
    /// There is; nought for swap where the machine has none.
    pub total: u64,
}

/// The bytes since boot, of the sample last recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    /// Received by the physical interfaces.
    pub received: u64,
    /// Sent by them.
    pub sent: u64,
    /// Read from the whole disks.
    pub read: u64,
    /// Written to them.
    pub written: u64,
}

/// Whether `current` is far enough after `previous`, by the kernel's
/// uptime, for a graph of `period` centiseconds to record it, or a table
/// to be measured against it: half the period or more. A sample taken
/// sooner -- a refresh asked for, or the one after a signal -- shows the
/// lists anew but adds no point, so a burst over a few centiseconds does
/// not show as a rate a second, and the graphs' points stay about a period
/// apart.
#[must_use]
pub const fn is_due(previous: &Sample, current: &Sample, period: u64) -> bool {
    match current
        .uptime
        .centiseconds
        .checked_sub(previous.uptime.centiseconds)
    {
        Some(passed) => passed.saturating_mul(2) >= period,
        None => false,
    }
}

/// Where `fraction` of the memory lies on upstream's logarithmic scale
/// (`translate_to_log_partial_if_needed`), from nought to one: a hundredth
/// and below at the bottom, a tenth half way up, all at the top.
#[must_use]
pub fn logarithmic(fraction: f64) -> f64 {
    if fraction > 0.0 {
        ((fraction * 100.0).log10() / 2.0).clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// The processors' `loads` as upstream's stacked chart draws them: each a
/// share of the whole machine, laid on the ones before it, so that the last
/// is the machine's load.
#[must_use]
pub fn stacked(loads: &[f64]) -> Vec<f64> {
    let count = crate::ratio::real(u64::try_from(loads.len()).unwrap_or(u64::MAX));
    loads
        .iter()
        .scan(0.0, |below, load| {
            *below += load / count;
            Some(*below)
        })
        .collect()
}

/// The graphs' histories, and the figures beside them now.
#[derive(Debug, Clone, PartialEq)]
pub struct Resources {
    points: usize,
    cpus: Vec<Series>,
    memory: Series,
    swap: Series,
    received: Series,
    sent: Series,
    reading: Series,
    writing: Series,
    now: Option<Memory>,
    pressure: Option<Judged>,
    totals: Option<Totals>,
}

impl Resources {
    /// Histories of `points` points each, empty.
    #[must_use]
    pub fn new(points: usize) -> Self {
        Self {
            points,
            cpus: Vec::new(),
            memory: Series::new(points),
            swap: Series::new(points),
            received: Series::new(points),
            sent: Series::new(points),
            reading: Series::new(points),
            writing: Series::new(points),
            now: None,
            pressure: None,
            totals: None,
        }
    }

    /// Every graph keeping at most `points` points from now on, the newest
    /// of those it has kept.
    pub fn resize(&mut self, points: usize) {
        self.points = points;
        for series in self.cpus.iter_mut().chain([
            &mut self.memory,
            &mut self.swap,
            &mut self.received,
            &mut self.sent,
            &mut self.reading,
            &mut self.writing,
        ]) {
            series.resize(points);
        }
    }

    /// The point of each graph from `previous` to `current`. Where the
    /// processors' count changed between them -- one taken offline or
    /// brought online -- their lines begin anew.
    pub fn record(&mut self, previous: &Sample, current: &Sample) {
        if self.cpus.len() != current.cpus.each.len()
            || previous.cpus.each.len() != current.cpus.each.len()
        {
            self.cpus = vec![Series::new(self.points); current.cpus.each.len()];
        }
        if previous.cpus.each.len() == current.cpus.each.len() {
            for ((series, before), now) in self
                .cpus
                .iter_mut()
                .zip(&previous.cpus.each)
                .zip(&current.cpus.each)
            {
                series.push(load(*before, *now));
            }
        }
        let memory = current.memory;
        let breakdown = memory.breakdown();
        self.memory
            .push(fraction(breakdown.in_use(), breakdown.usable));
        let swap = memory.readings.account;
        self.swap.push(fraction(
            swap.swap_total.saturating_sub(swap.swap_free),
            swap.swap_total,
        ));
        let passed = current
            .uptime
            .centiseconds
            .saturating_sub(previous.uptime.centiseconds);
        let stalled = previous
            .memory
            .stalled
            .zip(memory.stalled)
            .map(|(before, now)| now.full.saturating_sub(before.full));
        self.pressure = (passed > 0)
            .then(|| memory_pressure(stalled, Duration::from_millis(passed.saturating_mul(10))));
        let seconds = real(passed) / 100.0;
        let totals = totals_of(current);
        let before = totals_of(previous);
        let rate = |now: u64, then: u64| {
            if seconds > 0.0 {
                real(now.saturating_sub(then)) / seconds
            } else {
                0.0
            }
        };
        self.received.push(rate(totals.received, before.received));
        self.sent.push(rate(totals.sent, before.sent));
        self.reading.push(rate(totals.read, before.read));
        self.writing.push(rate(totals.written, before.written));
        self.now = Some(memory);
        self.totals = Some(totals);
    }

    /// Each processor's load, a fraction from nought to one.
    #[must_use]
    pub fn cpus(&self) -> &[Series] {
        &self.cpus
    }

    /// The memory in use, a fraction of all.
    #[must_use]
    pub const fn memory(&self) -> &Series {
        &self.memory
    }

    /// The swap in use, a fraction of all; nought where there is none.
    #[must_use]
    pub const fn swap(&self) -> &Series {
        &self.swap
    }

    /// The bytes a second received.
    #[must_use]
    pub const fn received(&self) -> &Series {
        &self.received
    }

    /// The bytes a second sent.
    #[must_use]
    pub const fn sent(&self) -> &Series {
        &self.sent
    }

    /// The bytes a second read.
    #[must_use]
    pub const fn reading(&self) -> &Series {
        &self.reading
    }

    /// The bytes a second written.
    #[must_use]
    pub const fn writing(&self) -> &Series {
        &self.writing
    }

    /// The memory now, in its parts: installed and usable, in use by each,
    /// the cache given back and the free.
    #[must_use]
    pub fn memory_now(&self) -> Option<Breakdown> {
        self.now.map(|memory| memory.breakdown())
    }

    /// The swap in use now, and all there is.
    #[must_use]
    pub fn swap_now(&self) -> Option<Usage> {
        self.now.map(|memory| {
            let account = memory.readings.account;
            Usage {
                used: account.swap_total.saturating_sub(account.swap_free),
                total: account.swap_total,
            }
        })
    }

    /// The memory's pressure over the last graph's period, as the runtime
    /// catalogue judges it (`memory-pressure`): its verdict, and its
    /// sentence -- that the measure is of a shortage, not of how much is in
    /// use. None before a period passed.
    #[must_use]
    pub const fn pressure(&self) -> Option<&Judged> {
        self.pressure.as_ref()
    }

    /// The bytes since boot.
    #[must_use]
    pub const fn totals(&self) -> Option<Totals> {
        self.totals
    }
}

/// A processor's load between two readings: its busy time over its whole.
fn load(before: Ticks, now: Ticks) -> f64 {
    fraction(
        now.busy.saturating_sub(before.busy),
        now.total().saturating_sub(before.total()),
    )
}

/// A sample's bytes since boot, summed over its interfaces and disks.
fn totals_of(sample: &Sample) -> Totals {
    let sum = |values: &mut dyn Iterator<Item = u64>| values.fold(0_u64, u64::saturating_add);
    Totals {
        received: sum(&mut sample.interfaces.iter().map(|interface| interface.received)),
        sent: sum(&mut sample.interfaces.iter().map(|interface| interface.sent)),
        read: sum(&mut sample
            .disks
            .iter()
            .map(|disk| disk.sectors_read.saturating_mul(SECTOR))),
        written: sum(&mut sample
            .disks
            .iter()
            .map(|disk| disk.sectors_written.saturating_mul(SECTOR))),
    }
}

/// The scale of a rate graph whose highest point is `max` bytes a second:
/// the least of 1, 2 and 5 times a power of ten at or above it, and never
/// below 1,000, so that an idle line lies at the bottom of a graph rather
/// than filling one.
#[must_use]
pub fn ceiling(max: f64) -> f64 {
    let mut step = 1_000.0_f64;
    loop {
        for factor in [1.0, 2.0, 5.0] {
            if step * factor >= max || !(step * factor).is_finite() {
                return step * factor;
            }
        }
        step *= 10.0;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_catalogue::runtime::evaluate::memory_pressure;
    use atomos_hardware::usage::Stalled;
    use atomos_hardware::usage::account::Account;
    use atomos_hardware::usage::breakdown::Readings;

    use super::{Memory, Resources, Series, Totals, Usage, ceiling, is_due, logarithmic, stacked};
    use crate::proc::cpu::{Cpus, Ticks};
    use crate::proc::diskstats::Disk;
    use crate::proc::net_dev::Interface;
    use crate::proc::uptime::Uptime;
    use crate::sample::Sample;

    fn sample(centiseconds: u64, busy: [u64; 2], bytes: u64) -> Sample {
        Sample {
            uptime: Uptime { centiseconds },
            cpus: Cpus {
                total: Ticks::default(),
                each: busy
                    .iter()
                    .map(|busy| Ticks {
                        busy: *busy,
                        idle: centiseconds - busy,
                    })
                    .collect(),
                boot: 0,
            },
            // Every task waited for memory `bytes` microseconds since the
            // start.
            memory: Memory {
                readings: Readings {
                    account: Account {
                        total: 1000,
                        free: 100,
                        available: 250,
                        file_lists: 100,
                        kernel_reclaimable: 30,
                        kernel_own: 200,
                        swap_total: 200,
                        swap_free: 150,
                    },
                    ..Readings::default()
                },
                stalled: Some(Stalled {
                    some: Duration::from_micros(bytes * 2),
                    full: Duration::from_micros(bytes),
                }),
            },
            interfaces: vec![Interface {
                name: "eth0".to_owned(),
                received: bytes,
                sent: bytes * 2,
            }],
            disks: vec![Disk {
                major: 8,
                minor: 0,
                name: "sda".to_owned(),
                sectors_read: bytes / 512,
                sectors_written: bytes / 256,
            }],
            processes: Vec::new(),
            omitted: 0,
        }
    }

    #[test]
    fn a_sample_is_due_from_half_a_period_on() {
        let earlier = sample(1000, [0, 0], 0);
        assert!(!is_due(&earlier, &sample(1049, [0, 0], 0), 100));
        assert!(is_due(&earlier, &sample(1050, [0, 0], 0), 100));
        assert!(!is_due(&earlier, &sample(1249, [0, 0], 0), 500));
        assert!(is_due(&earlier, &sample(1250, [0, 0], 0), 500));
        assert!(!is_due(&earlier, &sample(900, [0, 0], 0), 100));
    }

    #[test]
    fn memory_on_the_logarithmic_scale_lies_where_upstream_draws_it() {
        assert_eq!(logarithmic(0.0), 0.0);
        assert_eq!(logarithmic(-1.0), 0.0);
        assert_eq!(logarithmic(0.001), 0.0);
        assert!((logarithmic(0.01)).abs() < 1e-12);
        assert!((logarithmic(0.1) - 0.5).abs() < 1e-12);
        assert!((logarithmic(1.0) - 1.0).abs() < 1e-12);
        assert_eq!(logarithmic(2.0), 1.0);
    }

    #[test]
    fn stacked_loads_are_shares_of_the_machine_laid_on_each_other() {
        assert_eq!(stacked(&[1.0, 0.5, 0.5, 0.0]), [0.25, 0.375, 0.5, 0.5]);
        assert_eq!(stacked(&[]), Vec::<f64>::new());
    }

    #[test]
    fn a_resize_keeps_the_newest_points_of_every_graph() {
        let mut resources = Resources::new(3);
        let samples: Vec<_> = (0..4)
            .map(|step| sample(1000 + step * 100, [step * 10, step * 20], step * 1024))
            .collect();
        for pair in samples.windows(2) {
            resources.record(&pair[0], &pair[1]);
        }
        let before = resources.received().values();
        resources.resize(2);
        assert_eq!(resources.received().values(), before[1..]);
        assert_eq!(resources.cpus()[0].values().len(), 2);
        assert_eq!(resources.memory().values().len(), 2);
        resources.resize(5);
        resources.record(&samples[2], &samples[3]);
        assert_eq!(resources.writing().values().len(), 3);
    }

    #[test]
    fn a_series_keeps_its_newest_points() {
        let mut series = Series::new(2);
        assert_eq!(series.latest(), None);
        for value in [1.0, 2.0, 3.0] {
            series.push(value);
        }
        assert_eq!(series.values(), [2.0, 3.0]);
        assert_eq!(series.latest(), Some(3.0));
        let mut none = Series::new(0);
        none.push(1.0);
        assert_eq!(none.values(), Vec::<f64>::new());
    }

    #[test]
    fn a_record_adds_a_point_to_every_graph() {
        let mut resources = Resources::new(60);
        assert_eq!(resources.memory_now(), None);
        assert_eq!(resources.pressure(), None);
        assert_eq!(resources.totals(), None);
        let first = sample(1000, [100, 500], 512_000);
        let second = sample(1200, [150, 700], 1_024_000);
        resources.record(&first, &second);
        let loads: Vec<Vec<f64>> = resources.cpus().iter().map(Series::values).collect();
        assert_eq!(loads, [vec![0.25], vec![1.0]]);
        assert_eq!(resources.memory().latest(), Some(0.75));
        assert_eq!(resources.swap().latest(), Some(0.25));
        assert_eq!(resources.received().latest(), Some(256_000.0));
        assert_eq!(resources.sent().latest(), Some(512_000.0));
        assert_eq!(resources.reading().latest(), Some(256_000.0));
        assert_eq!(resources.writing().latest(), Some(512_000.0));
        // In use, the cache given back and the free add up to the usable.
        let memory = resources.memory_now().expect("a reading");
        assert_eq!(
            (memory.in_use(), memory.cache, memory.free, memory.usable),
            (750, 150, 100, 1000)
        );
        // Every task waited 0.512 s of the 2 s between the two: the
        // samples' own stall and uptime apart.
        let full = |sample: &Sample| sample.memory.stalled.expect("stalls").full;
        let waited = full(&second).saturating_sub(full(&first));
        let between =
            Duration::from_millis((second.uptime.centiseconds - first.uptime.centiseconds) * 10);
        assert_eq!((waited.as_micros(), between.as_millis()), (512_000, 2_000));
        assert_eq!(
            resources.pressure(),
            Some(&memory_pressure(Some(waited), between))
        );
        assert_eq!(
            resources.swap_now(),
            Some(Usage {
                used: 50,
                total: 200
            })
        );
        assert_eq!(
            resources.totals(),
            Some(Totals {
                received: 1_024_000,
                sent: 2_048_000,
                read: 1_024_000,
                written: 2_048_000,
            })
        );
    }

    #[test]
    fn no_time_between_samples_gives_no_rate_and_a_new_processor_count_begins_anew() {
        let mut resources = Resources::new(60);
        let first = sample(1000, [100, 500], 512_000);
        resources.record(&first, &first);
        assert_eq!(resources.received().latest(), Some(0.0));
        assert_eq!(resources.cpus()[0].latest(), Some(0.0));
        // No time, no pressure judged.
        assert_eq!(resources.pressure(), None);
        let mut fewer = sample(1100, [120, 520], 512_000);
        fewer.cpus.each.pop();
        resources.record(&first, &fewer);
        assert_eq!(resources.cpus().len(), 1);
        assert_eq!(resources.cpus()[0].values(), Vec::<f64>::new());
        let mut again = sample(1200, [140, 540], 512_000);
        again.cpus.each.pop();
        resources.record(&fewer, &again);
        assert_eq!(resources.cpus()[0].values(), [0.2]);
        // A kernel that keeps no stalls: the pressure is not known, said so,
        // over the second between the two.
        again.memory.stalled = None;
        resources.record(&fewer, &again);
        let between =
            Duration::from_millis((again.uptime.centiseconds - fewer.uptime.centiseconds) * 10);
        assert_eq!(between.as_millis(), 1_000);
        assert_eq!(resources.pressure(), Some(&memory_pressure(None, between)));
    }

    #[test]
    fn a_rate_graph_s_scale_is_a_one_two_five_step() {
        assert_eq!(ceiling(0.0), 1_000.0);
        assert_eq!(ceiling(1_000.0), 1_000.0);
        assert_eq!(ceiling(1_001.0), 2_000.0);
        assert_eq!(ceiling(4_500.0), 5_000.0);
        assert_eq!(ceiling(6_000.0), 10_000.0);
        assert_eq!(ceiling(4.2e9), 5e9);
        assert_eq!(ceiling(f64::INFINITY), f64::INFINITY);
        assert_eq!(ceiling(f64::MAX), f64::INFINITY);
        assert_eq!(ceiling(f64::NAN), f64::INFINITY);
    }
}
