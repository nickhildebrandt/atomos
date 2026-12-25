// SPDX-License-Identifier: Apache-2.0

//! The machine a measurement ran on, and how loaded it was: what every
//! result of the bench names beside its times (decision 0059: "every
//! measurement names the load of the machine it ran on").
//!
//! Read from the kernel's own accounts, before and after each run:
//!
//! - **the run's own processor time** -- user and system, of the program
//!   the run started and of every program it waited for in turn -- from
//!   its own `/proc/<pid>/stat` (proc(5)), read as it ended and before it
//!   was reaped ([`crate::process::Started::account`]): `utime`, `stime`,
//!   `cutime` and `cstime`, the run's alone, whatever else the bench's
//!   process waits for meanwhile -- its archive's fetches
//!   ([`super::archive`]), or a test's other threads;
//! - **the machine's busy time**, every processor's, from the first line of
//!   `/proc/stat`: all but idle and waiting for input or output;
//! - and so **the others' load**: the machine's busy time over the run less
//!   the run's own, as threads kept busy on average -- the load a run
//!   shared the machine with, which a load average, counting the run's own
//!   threads too, does not say;
//! - the one-minute load average of `/proc/loadavg` at the run's start,
//!   the figure everybody knows -- and, the runs following one another, the
//!   bench's own run before in it as much as anybody's: the others' load is
//!   the figure that tells.
//!
//! The clock ticks of both files are `USER_HZ`, a hundredth of a second on
//! every architecture Linux exports them for (proc(5), times(2)).
//!
//! And before a run is laid out, the room the file system it writes into
//! has, as `df --output=avail --block-size=1` says it: the bench refuses a
//! directory that cannot hold its seeds rather than fill a machine's disk.

use std::time::Duration;

/// A hundredth of a second: the unit of `/proc/stat` and of
/// `/proc/self/stat`'s times (`USER_HZ`).
const TICK: f64 = 0.01;

/// The kernel's accounts at one moment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Moment {
    /// Every processor's busy time, in seconds.
    pub busy: f64,
    /// The one-minute load average.
    pub load: f64,
}

/// What a run took of the machine, and what the rest of it did meanwhile.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shared {
    /// The run's own processor time, in seconds.
    pub cpu: f64,
    /// The threads the machine's other work kept busy on average over the
    /// run.
    pub others: f64,
    /// The one-minute load average at the run's start.
    pub load: f64,
}

/// The processor time of a process and of the children it waited for --
/// `utime`, `stime`, `cutime` and `cstime` -- from its `/proc/<pid>/stat`'s
/// text, in seconds: fields 14 to 17, counted after the command's name,
/// which is in parentheses and may hold spaces.
#[must_use]
pub fn own_of(stat: &str) -> Option<f64> {
    let after = &stat[stat.rfind(')')? + 1..];
    // After the name: state is field 3, so utime (14) is the 12th word.
    let words: Vec<&str> = after.split_whitespace().collect();
    let ticks = words
        .get(11..15)?
        .iter()
        .map(|word| word.parse::<u64>().ok())
        .collect::<Option<Vec<u64>>>()?;
    Some(tick_seconds(
        ticks.into_iter().try_fold(0, u64::checked_add)?,
    ))
}

/// Every processor's busy time from `/proc/stat`'s text, in seconds: the
/// first line's user, nice, system, irq, softirq and steal -- all but idle
/// and iowait; guest time is in user already.
#[must_use]
pub fn busy_of(stat: &str) -> Option<f64> {
    let line = stat.lines().next()?;
    let mut words = line.split_whitespace();
    if words.next()? != "cpu" {
        return None;
    }
    let fields: Vec<u64> = words
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let [user, nice, system, _idle, _iowait, irq, softirq, steal] = fields[..] else {
        return None;
    };
    let busy = [nice, system, irq, softirq, steal]
        .into_iter()
        .try_fold(user, u64::checked_add)?;
    Some(tick_seconds(busy))
}

/// The one-minute load average from `/proc/loadavg`'s text: a count of
/// threads, finite and never below nought.
#[must_use]
pub fn load_of(loadavg: &str) -> Option<f64> {
    loadavg
        .split_whitespace()
        .next()?
        .parse()
        .ok()
        .filter(|load: &f64| load.is_finite() && *load >= 0.0)
}

/// The bytes free to an unprivileged writer from the text of `df
/// --output=avail --block-size=1 <path>`: its heading, then one count.
#[must_use]
pub fn room_of(df: &str) -> Option<u64> {
    let mut lines = df.lines();
    lines.next().filter(|heading| heading.trim() == "Avail")?;
    let room = lines.next()?.trim().parse().ok()?;
    lines.next().is_none().then_some(room)
}

/// `ticks` of `USER_HZ`, in seconds.
fn tick_seconds(ticks: u64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of hundredths of a second below 2^52, some 1.4 million years"
    )]
    let ticks = ticks as f64;
    ticks * TICK
}

/// The kernel's accounts now: none where a file cannot be read as proc(5)
/// writes it.
#[must_use]
pub fn now() -> Option<Moment> {
    let read = |path| std::fs::read_to_string(path).ok();
    Some(Moment {
        busy: busy_of(&read("/proc/stat")?)?,
        load: load_of(&read("/proc/loadavg")?)?,
    })
}

/// What a run between `before` and `after`, `took` long and of the
/// processor time `cpu` its own account says, took of the machine and
/// shared it with.
#[must_use]
pub fn shared(before: Moment, after: Moment, took: Duration, cpu: f64) -> Shared {
    let busy = (after.busy - before.busy).max(0.0);
    let seconds = took.as_secs_f64();
    Shared {
        cpu,
        others: if seconds > 0.0 {
            ((busy - cpu) / seconds).max(0.0)
        } else {
            0.0
        },
        load: before.load,
    }
}

/// The machine, as a result names it: its processor's model, how many
/// processors the kernel runs, and its memory.
///
/// # Errors
///
/// The kernel's account of the memory unread or not as the kernel writes
/// it (`crate::machine::total_memory`): a result names the machine it was
/// measured on, or it is not given.
pub fn machine() -> Result<String, crate::machine::Error> {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = cpuinfo
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|rest| rest.split_once(':'))
        .map_or("an unnamed processor", |(_, name)| name.trim());
    let processors = cpuinfo
        .lines()
        .filter(|line| line.starts_with("processor"))
        .count();
    let memory = crate::machine::total_memory(&crate::machine::Kernel::this().meminfo)?;
    Ok(format!(
        "{model}, {processors} processors, {} GiB",
        memory >> 30
    ))
}

#[cfg(test)]
mod tests {
    //! The kernel's accounts read as proc(5) writes them.

    use std::time::Duration;

    use super::{Moment, busy_of, load_of, own_of, room_of, shared};

    #[test]
    fn the_room_reads_as_df_writes_it_and_nothing_else_does() {
        // Technique: example, from coreutils' df, and equivalence classes
        // of what is not its answer. Oracle: df(1)'s `--output=avail`: a
        // heading, then the count of the one file system asked about.
        assert_eq!(room_of("    Avail\n640193232896\n"), Some(640_193_232_896));
        assert_eq!(room_of("Avail\n0\n"), Some(0));
        for not in [
            "",
            "Avail\n",
            "Used\n12\n",
            "Avail\n-1\n",
            "Avail\n12 GiB\n",
            "Avail\n12\n13\n",
        ] {
            assert_eq!(room_of(not), None, "{not:?}");
        }
    }

    #[test]
    fn the_accounts_read_as_proc_5_writes_them() {
        // Technique: example, from a real kernel's lines, and boundary
        // values -- a sum past u64, loads no kernel writes. Oracle: proc(5)'s
        // field numbers, and its loads: counts of threads.
        let stat = "4242 (cargo xtask (bench)) S 1 4242 4242 0 -1 4194560 100 200 0 0 \
                    7 3 1250 250 20 0 4 0 12345 1000 200 18446744073709551615";
        assert_eq!(own_of(stat), Some(15.1));
        assert_eq!(own_of("4242 (unended"), None);
        assert_eq!(own_of("1 (x) S 1"), None);
        assert_eq!(own_of("1 (x) Z 1 1 1 0 -1 0 0 0 0 0 7 x 1 1 0"), None);
        let all = "cpu  1000 50 400 90000 300 20 30 10 0 0\ncpu0 1 2 3 4 5 6 7 8 0 0\n";
        assert_eq!(busy_of(all), Some(15.1));
        assert_eq!(busy_of("cpu0 1 2 3\n"), None);
        assert_eq!(busy_of("cpu 1 2 3\n"), None);
        assert_eq!(busy_of(""), None);
        assert_eq!(load_of("20.76 28.80 38.07 17/2675 819897\n"), Some(20.76));
        assert_eq!(load_of(""), None);
        for unreal in ["nan", "inf", "-1.5"] {
            assert_eq!(load_of(unreal), None, "{unreal}");
        }
        let overflowing = "1 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 18446744073709551615 1 0 0";
        assert_eq!(own_of(overflowing), None);
        assert_eq!(busy_of("cpu 18446744073709551615 1 0 0 0 0 0 0\n"), None);
    }

    #[test]
    fn the_others_load_is_the_machine_s_busy_time_less_the_run_s_own() {
        // Technique: example with boundary values. Oracle: the definition
        // -- (busy - own) / wall, never below nought.
        let before = Moment {
            busy: 1000.0,
            load: 12.5,
        };
        let after = Moment {
            busy: 1330.0,
            load: 30.0,
        };
        let run = shared(before, after, Duration::from_secs(10), 30.0);
        assert!((run.cpu - 30.0).abs() < 1e-9);
        assert!((run.others - 30.0).abs() < 1e-9, "{run:?}");
        assert!((run.load - 12.5).abs() < 1e-9);
        let idle = shared(after, after, Duration::ZERO, 0.0);
        assert!(idle.cpu.abs() < 1e-9 && idle.others.abs() < 1e-9);
        assert!(super::now().is_some(), "this machine's proc(5)");
        assert!(
            super::machine()
                .expect("the kernel's account of the memory")
                .contains("processors")
        );
    }
}
