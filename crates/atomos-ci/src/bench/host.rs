// SPDX-License-Identifier: Apache-2.0

//! The machine a measurement ran on, and how loaded it was: what every
//! result of the bench names beside its times (decision 0059: "every
//! measurement names the load of the machine it ran on").
//!
//! Read from the kernel's own accounts, before and after each run:
//!
//! - **the run's own processor time** -- user and system, of the program
//!   the run started and of every program it waited for in turn -- as the
//!   kernel hands it to the bench when it reaps the run (`wait4(2)`'s
//!   resource usage,
//!   [`atomos_syscall_process::supervision::Started::processor`]), to the
//!   microsecond: the run's alone, whatever else the bench's process waits
//!   for meanwhile -- its archive's fetches ([`super::archive`]), or a
//!   test's other threads;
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
//! The clock ticks of `/proc/stat` are `USER_HZ`, a hundredth of a second
//! on every architecture Linux exports them for (proc(5), times(2)).
//!
//! And the machine itself, [`facts`]: what every record of the bench names
//! as the hardware it ran on (docs/measurements/README.md, "What every
//! document states") -- its processor, how many processors the kernel
//! runs, its memory and the kernel's release -- written to `host.tsv`.
//! Its processors' frequency governor and whether the mains power it are
//! not among them: atomos-power alone reads the power settings' files and
//! the power supplies, as the one way (decision 0202), and the bench
//! records both once a crate of the power service's interface lets a tool
//! ask it (roadmap M3.262); until then a measurement's document states
//! them by hand.
//!
//! And before a run is laid out, the room the file system it writes into
//! has, as `df --output=avail --block-size=1` says it: the bench refuses a
//! directory that cannot hold its seeds rather than fill a machine's disk.

use std::time::Duration;

use atomos_quantity_notation::{Memory, Notation, Rounding};

/// A hundredth of a second: the unit of `/proc/stat`'s times
/// (`USER_HZ`).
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

/// Every processor's busy time from `/proc/stat`'s text, in seconds: all
/// but idle and the wait for input and output, as the one reader of it
/// says them (`atomos_syscall_process::processor_ticks`).
#[must_use]
pub fn busy_of(stat: &str) -> Option<f64> {
    Some(tick_seconds(
        atomos_syscall_process::processor_ticks::read(stat)?.busy,
    ))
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

/// The machine a record was measured on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// Its processor's model, as `/proc/cpuinfo` names it.
    pub processor: Option<String>,
    /// How many processors the kernel runs.
    pub processors: usize,
    /// Its memory, in bytes, as `/proc/meminfo` says it: a record names
    /// the machine it was measured on, or it is not made.
    pub memory: u64,
    /// The kernel's release (`/proc/sys/kernel/osrelease`).
    pub kernel: Option<String>,
}

impl Facts {
    /// The machine, as a result's first line names it: its processor's
    /// model, how many processors the kernel runs, and its memory.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{}, {} processors, {}",
            self.processor.as_deref().unwrap_or("an unnamed processor"),
            self.processors,
            Memory(self.memory).written_rounded(Rounding::Down, &Notation::ENGLISH)
        )
    }

    /// Its rows of `host.tsv`, a fact and its value each, `-` for one the
    /// machine does not say.
    #[must_use]
    pub fn rows(&self) -> Vec<(&'static str, String)> {
        let said = |value: Option<String>| value.unwrap_or_else(|| "-".to_owned());
        vec![
            ("processor", said(self.processor.clone())),
            ("processors", self.processors.to_string()),
            ("memory_bytes", self.memory.to_string()),
            ("kernel", said(self.kernel.clone())),
        ]
    }
}

/// The processor's model from `/proc/cpuinfo`'s text, and how many
/// processors it lists.
#[must_use]
pub fn processors_of(cpuinfo: &str) -> (Option<String>, usize) {
    let model = cpuinfo
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|rest| rest.split_once(':'))
        .map(|(_, name)| name.trim().to_owned());
    let processors = cpuinfo
        .lines()
        .filter(|line| line.starts_with("processor"))
        .count();
    (model, processors)
}

/// The machine this process runs on, as the kernel says it.
///
/// # Errors
///
/// The kernel's account of the memory unread or not as the kernel writes
/// it (`crate::machine::total_memory`): a record names the machine it was
/// measured on, or it is not made.
pub fn facts() -> Result<Facts, crate::machine::Error> {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let line = |path: &str| {
        read(path)
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
    };
    let (processor, processors) = processors_of(&read("/proc/cpuinfo").unwrap_or_default());
    Ok(Facts {
        processor,
        processors,
        memory: crate::machine::total_memory(&crate::machine::Kernel::this().meminfo)?,
        kernel: line("/proc/sys/kernel/osrelease"),
    })
}

#[cfg(test)]
mod tests {
    //! The kernel's accounts read as proc(5) writes them.

    use std::time::Duration;

    use super::{Facts, Moment, busy_of, load_of, processors_of, room_of, shared};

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
            super::facts()
                .expect("the kernel's account of the memory")
                .processors
                > 0,
            "this machine's /proc/cpuinfo"
        );
    }

    #[test]
    fn the_machine_is_named_by_what_its_kernel_says_and_a_dash_for_what_it_does_not() {
        // Technique: example, from a real kernel's /proc/cpuinfo, and a
        // machine that names less. Oracle: proc(5)'s `model name` and
        // `processor` lines.
        let cpuinfo = "processor\t: 0\nmodel name\t: AMD EPYC 9V45 96-Core Processor\n\n\
                       processor\t: 1\nmodel name\t: AMD EPYC 9V45 96-Core Processor\n";
        assert_eq!(
            processors_of(cpuinfo),
            (Some("AMD EPYC 9V45 96-Core Processor".to_owned()), 2)
        );
        assert_eq!(processors_of(""), (None, 0));
        let laptop = Facts {
            processor: Some("13th Gen Intel(R) Core(TM) i5-1345U".to_owned()),
            processors: 12,
            memory: 32 << 30,
            kernel: Some("6.12.63+deb13-amd64".to_owned()),
        };
        assert_eq!(
            laptop.said(),
            "13th Gen Intel(R) Core(TM) i5-1345U, 12 processors, 32\u{a0}GiB"
        );
        assert_eq!(
            laptop.rows(),
            [
                (
                    "processor",
                    "13th Gen Intel(R) Core(TM) i5-1345U".to_owned()
                ),
                ("processors", "12".to_owned()),
                ("memory_bytes", "34359738368".to_owned()),
                ("kernel", "6.12.63+deb13-amd64".to_owned()),
            ]
        );
        let virtual_machine = Facts {
            processor: None,
            ..laptop
        };
        assert_eq!(
            virtual_machine.said(),
            "an unnamed processor, 12 processors, 32\u{a0}GiB"
        );
        assert_eq!(
            virtual_machine
                .rows()
                .iter()
                .filter(|(_, value)| value == "-")
                .count(),
            1,
            "{:?}",
            virtual_machine.rows()
        );
        assert_eq!(
            Facts {
                kernel: None,
                ..virtual_machine
            }
            .rows()[3],
            ("kernel", "-".to_owned())
        );
    }
}
