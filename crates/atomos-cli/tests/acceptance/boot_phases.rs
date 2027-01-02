// SPDX-License-Identifier: Apache-2.0

//! Where a boot's seconds go (measurement 0349): each boot of a desktop
//! machine split into its phases -- the firmware's and the boot loader's,
//! by the variables systemd-boot leaves (`LoaderTimeInitUSec`,
//! `LoaderTimeExecUSec`, from the processor's reset), the kernel's with
//! `atomos-init`'s and systemd's own up to the session's unit, by the
//! stamps systemd keeps, and the compositor's up to its serving -- with the
//! chain of units the session waited for and the time each unit took, read
//! as root over SSH once the boot is done, and said across every boot of a
//! run by the order statistics every measure of the desktop is said in.
//!
//! What lies between the loader's handing over and the kernel's clock --
//! the stub's work, the kernel's own EFI stub and its decompression -- is
//! in none of those phases. On a virtual machine, where systemd-boot leaves
//! no times, everything before the kernel's clock is one span, which the
//! kernel says itself ([`before_the_kernel`]).
//!
//! The chain and the times are worked out here from each unit's own
//! stamps: `systemd-analyze critical-chain` and `blame` answer only once
//! systemd has finished the boot, which a test image's never does --
//! `atomos-testd.service`'s start job runs for the machine's whole life
//! (`atomos-testd`'s `read_cost` says so too). The times are blame's own
//! rule; the chain departs from `critical-chain`'s where an unfinished boot
//! makes it: see [`chain_from`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_syscall_process::random::Seeded;

use super::pooled::as_root;

/// What systemd says of the stamps of the boot it runs in, in microseconds
/// of the kernel's monotonic clock: systemd's start, and the firmware's and
/// the loader's as systemd read them, said beside the loader's own.
const BOOT_STAMPS: &str = "systemctl show --property=FirmwareTimestampMonotonic \
     --property=LoaderTimestampMonotonic --property=UserspaceTimestampMonotonic";

/// What systemd-boot left of its times, each in microseconds from the
/// processor's reset, by the processor's time stamp counter: when it
/// started, and when it started the version's UKI. Each variable's four
/// bytes of attributes are passed over, its UTF-16 digits said as ASCII; a
/// variable not there is said empty.
const LOADER_TIMES: &str = "for name in LoaderTimeInitUSec LoaderTimeExecUSec; do \
     printf '%s=' $name; tail -c +5 /sys/firmware/efi/efivars/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f \
     2>/dev/null | tr -d '\\000'; echo; done";

/// Every unit systemd has loaded, with the units it is ordered after, when
/// it began to start and when it became active, by the kernel's monotonic
/// clock in microseconds, nought for what did not happen.
const UNITS: &str = "systemctl show --property=Id --property=After \
     --property=InactiveExitTimestampMonotonic --property=ActiveEnterTimestampMonotonic \
     --property=InactiveEnterTimestampMonotonic '*'";

/// The session's unit, where its chain begins.
const SESSION: &str = "atomos-desktop.service";

/// How many of the slowest units of a boot are said with it.
const BLAMED: usize = 15;

/// One boot's phases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Phases {
    /// From the processor's reset to the boot loader's start: the
    /// firmware's; none where the loader left no time.
    pub(crate) firmware: Option<Duration>,
    /// From the boot loader's start to its starting the version's UKI:
    /// systemd-boot's, the firmware's check of the UKI's signature among
    /// it; none where the loader left no time.
    pub(crate) loader: Option<Duration>,
    /// From the kernel's start to systemd's: the kernel's and
    /// `atomos-init`'s.
    pub(crate) kernel: Duration,
    /// From systemd's start to the session's unit's start
    /// (`InactiveExitTimestampMonotonic`): the units it waited for.
    pub(crate) units: Duration,
    /// The kernel's time of the session's unit's start
    /// (`InactiveExitTimestampMonotonic`): where the compositor's own phase
    /// begins.
    pub(crate) session_started: Duration,
}

/// A unit as systemd stamped it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Unit {
    /// The units it is ordered after.
    pub(crate) after: Vec<String>,
    /// When it began to start, where it did.
    pub(crate) starting: Option<Duration>,
    /// When it became active, where it did.
    pub(crate) active: Option<Duration>,
    /// When it became inactive last, where it did: a unit run once and
    /// left inactive, which never becomes active, ends there.
    pub(crate) inactive: Option<Duration>,
}

impl Unit {
    /// How long it took to start, as `systemd-analyze blame` counts it:
    /// from its start to its becoming active, or, where it became active
    /// before it started or never did, to its becoming inactive after its
    /// start -- a unit run once and left inactive; none where neither came
    /// after its start, or it took no time.
    fn took(&self) -> Option<Duration> {
        let starting = self.starting?;
        let ended = [self.active, self.inactive]
            .into_iter()
            .flatten()
            .find(|&ended| ended >= starting)?;
        let took = ended.checked_sub(starting)?;
        (!took.is_zero()).then_some(took)
    }
}

/// One unit of a critical chain: its name, when it became active, and how
/// long it took to start where it is started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Link {
    /// The unit.
    pub(crate) unit: String,
    /// When it became active, by the kernel's clock.
    pub(crate) at: Duration,
    /// How long it took to start; none for a unit with no start of its
    /// own, a target.
    pub(crate) took: Option<Duration>,
}

/// What one boot said of itself once it was done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Split {
    /// Its phases.
    pub(crate) phases: Phases,
    /// The chain of units the session waited for, the session first.
    pub(crate) chain: Vec<Link>,
    /// Every unit that took time to start, with that time, the slowest
    /// first.
    pub(crate) blame: Vec<(String, Duration)>,
}

/// The boot of the machine reached through `port` as root by `root`'s key,
/// split ([`Split`]), its chain and its slowest units said.
pub(crate) fn split_of(port: u16, root: &Path) -> Split {
    let stamps = as_root(port, root, BOOT_STAMPS);
    let loader = as_root(port, root, LOADER_TIMES);
    let said = as_root(port, root, UNITS);
    let units = units_of(&said);
    let chain = chain_from(&units, SESSION);
    let blame = blame_from(&units);
    let seconds = |span: Duration| format!("{:.3} s", span.as_secs_f64());
    let mut links = String::new();
    for link in &chain {
        let took = link
            .took
            .map_or_else(String::new, |took| format!(" +{}", seconds(took)));
        let _ = writeln!(links, "    {} @{}{took}", link.unit, seconds(link.at));
    }
    let mut slowest = String::new();
    for (unit, took) in blame.iter().take(BLAMED) {
        let _ = writeln!(slowest, "    {} {unit}", seconds(*took));
    }
    print!(
        "  systemd's stamps: {}\n  the loader's: {}\n  its critical chain, by the kernel's \
         clock:\n{links}  its {BLAMED} slowest units:\n{slowest}",
        stamps.split_whitespace().collect::<Vec<_>>().join(" "),
        loader.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    let session = units.get(SESSION).and_then(|unit| unit.starting);
    Split {
        phases: phases_of(&stamps, &loader, session).unwrap_or_else(|| {
            panic!("no phases in systemd's stamps:\n{stamps}\n{loader}\n{session:?}")
        }),
        chain,
        blame,
    }
}

/// Where the split's times come from, said once, of the machine reached
/// through `port` as root by `root`'s key: the firmware's own table of its
/// times, where it has one (ACPI's FPDT, which systemd prefers); the
/// variables the loader and the stub left; and why systemd's own split is
/// not asked for -- the jobs that keep it from finishing the boot.
pub(crate) fn the_firmware_s_records(port: u16, root: &Path) {
    let listed = |command: &str, kept: fn(&str) -> bool| {
        as_root(port, root, command)
            .split_whitespace()
            .filter(|name| kept(name))
            .collect::<Vec<_>>()
            .join(" ")
    };
    println!(
        "  the firmware's ACPI tables, where a firmware performance table would be: {}\n  the \
         loader's and the stub's variables: {}\n  the jobs systemd has left, which keep it from \
         finishing the boot:\n{}",
        listed("ls /sys/firmware/acpi/tables", |_| true),
        listed("ls /sys/firmware/efi/efivars", |name| {
            name.starts_with("Loader") || name.starts_with("Stub")
        }),
        as_root(port, root, "systemctl list-jobs --no-pager")
    );
}

/// What the kernel's line `kvm-clock: using sched offset of <n> cycles` in
/// `said` -- a machine's console -- says: how long before the kernel's
/// clock began KVM made the virtual machine. KVM's clock for the guest
/// counts from the machine's making, in nanoseconds, and the kernel takes
/// its reading when it starts that clock as its own clock's zero, and says
/// the reading: QEMU's making of the machine's devices, the firmware, the
/// loader, the stub and the kernel's decompression together. None where the
/// line is not said -- a machine not on KVM's clock.
pub(crate) fn before_the_kernel(said: &str) -> Option<Duration> {
    said.lines().find_map(|line| {
        let (_, rest) = line.split_once("kvm-clock: using sched offset of ")?;
        let nanoseconds = rest.strip_suffix(" cycles")?.trim().parse::<u64>().ok()?;
        Some(Duration::from_nanos(nanoseconds))
    })
}

/// The phases `stamps` -- `systemctl show`'s answer for the boot -- and
/// `loader` -- the loader's times ([`LOADER_TIMES`]) -- say, the session's
/// unit started at `session`: none where systemd's start or the session's
/// is missing or out of order; the firmware's and the loader's none where
/// the loader left no time or its two are out of order.
pub(crate) fn phases_of(stamps: &str, loader: &str, session: Option<Duration>) -> Option<Phases> {
    let stamp = |said: &str, name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .and_then(|micros| micros.trim().parse::<u64>().ok())
            .filter(|&micros| micros > 0)
            .map(Duration::from_micros)
    };
    let kernel = stamp(stamps, "UserspaceTimestampMonotonic")?;
    let session_started = session?;
    let started = stamp(loader, "LoaderTimeInitUSec");
    let handed_on = stamp(loader, "LoaderTimeExecUSec")
        .zip(started)
        .and_then(|(handed_on, started)| handed_on.checked_sub(started));
    Some(Phases {
        firmware: started.filter(|_| handed_on.is_some()),
        loader: handed_on,
        kernel,
        units: session_started.checked_sub(kernel)?,
        session_started,
    })
}

/// The units `said` holds -- `systemctl show`'s answer for many units, a
/// block of `Key=value` lines each, a blank line between -- by their names;
/// a block without a name is none, and a stamp of nought is no stamp.
pub(crate) fn units_of(said: &str) -> BTreeMap<String, Unit> {
    let stamp = |value: &str| {
        value
            .parse::<u64>()
            .ok()
            .filter(|&micros| micros > 0)
            .map(Duration::from_micros)
    };
    let mut units = BTreeMap::new();
    for block in said.split("\n\n") {
        let mut name = None;
        let mut unit = Unit::default();
        for (key, value) in block.lines().filter_map(|line| line.split_once('=')) {
            match key {
                "Id" => name = Some(value.to_owned()),
                "After" => unit.after = value.split_whitespace().map(str::to_owned).collect(),
                "InactiveExitTimestampMonotonic" => unit.starting = stamp(value),
                "ActiveEnterTimestampMonotonic" => unit.active = stamp(value),
                "InactiveEnterTimestampMonotonic" => unit.inactive = stamp(value),
                _ => {}
            }
        }
        if let Some(name) = name {
            units.insert(name, unit);
        }
    }
    units
}

/// `systemctl show`'s blocks as the lines of its stream in a journal said
/// them, a unit's `Id=` first in each: the blank line between two blocks,
/// which journald keeps of no stream, put back before each `Id=`, for
/// [`units_of`].
pub(crate) fn blocks<S: AsRef<str>>(lines: &[S]) -> String {
    let mut text = String::new();
    for line in lines.iter().map(AsRef::as_ref) {
        if line.starts_with("Id=") && !text.is_empty() {
            text.push('\n');
        }
        text.push_str(line);
        text.push('\n');
    }
    text
}

/// The critical chain of `head` among `units`: from `head`, each step to
/// the unit it is ordered after that became active the latest before it
/// began to start -- a unit with no start stamp, before it became active
/// --, the first by name of those that became active at once, until a unit
/// with no such unit; each unit once. Empty where `head` is not there or
/// neither started nor became active.
///
/// `systemd-analyze critical-chain` bounds the units it steps to by the
/// boot's end instead, and draws every unit as late as the latest as a
/// branch: a test image's boot has no end ([`self`]), and a unit that
/// became active after the one it is ordered before began to start was no
/// part of that start's wait.
pub(crate) fn chain_from(units: &BTreeMap<String, Unit>, head: &str) -> Vec<Link> {
    let mut chain = Vec::new();
    let mut seen = BTreeSet::new();
    let mut next = Some(head.to_owned());
    while let Some(name) = next.take() {
        let Some(unit) = units.get(&name) else { break };
        let Some(at) = unit.active.or(unit.starting) else {
            break;
        };
        seen.insert(name.clone());
        let bound = unit.starting.unwrap_or(at);
        next = unit
            .after
            .iter()
            .filter(|before| !seen.contains(*before))
            .filter_map(|before| {
                let active = units.get(before)?.active?;
                (active <= bound).then_some((active, before))
            })
            .max_by(|(one, one_name), (other, other_name)| {
                one.cmp(other).then_with(|| other_name.cmp(one_name))
            })
            .map(|(_, before)| before.clone());
        chain.push(Link {
            took: unit.took(),
            unit: name,
            at,
        });
    }
    chain
}

/// Every unit of `units` that took time to start, with that time, as
/// `systemd-analyze blame` says them: the slowest first, those as slow by
/// name.
pub(crate) fn blame_from(units: &BTreeMap<String, Unit>) -> Vec<(String, Duration)> {
    let mut blame: Vec<(String, Duration)> = units
        .iter()
        .filter_map(|(name, unit)| Some((name.clone(), unit.took()?)))
        .collect();
    blame.sort_by(|(one_name, one), (other_name, other)| {
        other.cmp(one).then_with(|| one_name.cmp(other_name))
    });
    blame
}

/// What the units of `splits` say across the boots: for each unit on a
/// critical chain, on how many boots' chains it was, the median of when it
/// became active and of how long it took, in the order of the first; and
/// the units the slowest by the median of the time they took over the boots
/// they ran in, [`BLAMED`] of them.
pub(crate) fn units_across(splits: &[&Split]) -> String {
    let mut chained: BTreeMap<&str, Chained> = BTreeMap::new();
    let mut blamed: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
    let micros = |span: Duration| i64::try_from(span.as_micros()).unwrap_or(i64::MAX);
    for split in splits {
        for link in &split.chain {
            let times = chained.entry(&link.unit).or_default();
            times.at.push(micros(link.at));
            times.took.extend(link.took.map(micros));
        }
        for (unit, took) in &split.blame {
            blamed.entry(unit).or_default().push(micros(*took));
        }
    }
    let median = |values: &[i64]| {
        median_of(values).map_or_else(
            || "-".to_owned(),
            |micros| {
                format!(
                    "{:.3} s",
                    Duration::from_micros(micros.unsigned_abs()).as_secs_f64()
                )
            },
        )
    };
    let mut on_the_chain: Vec<(&str, &Chained)> =
        chained.iter().map(|(unit, times)| (*unit, times)).collect();
    on_the_chain.sort_by_key(|(_, times)| median_of(&times.at));
    let mut chain = String::new();
    for (unit, times) in on_the_chain {
        let _ = writeln!(
            chain,
            "    {unit}: on {} chains, active at {} (median), took {} (median of {})",
            times.at.len(),
            median(&times.at),
            median(&times.took),
            times.took.len()
        );
    }
    let mut slowest: Vec<(&str, i64, usize)> = blamed
        .iter()
        .filter_map(|(unit, took)| median_of(took).map(|median| (*unit, median, took.len())))
        .collect();
    slowest.sort_by_key(|&(_, median, _)| std::cmp::Reverse(median));
    let mut by_median = String::new();
    for (unit, took, boots) in slowest.into_iter().take(BLAMED) {
        let _ = writeln!(
            by_median,
            "    {unit}: {:.3} s (median of {boots})",
            Duration::from_micros(took.unsigned_abs()).as_secs_f64()
        );
    }
    format!(
        "  on the critical chain, of {} boots:\n{chain}  the {BLAMED} slowest units by their \
         median:\n{by_median}",
        splits.len()
    )
}

/// A unit's times on the critical chains of many boots, in microseconds:
/// when it became active on each, and how long it took on each where it
/// started.
#[derive(Debug, Default)]
struct Chained {
    /// When it became active.
    at: Vec<i64>,
    /// How long it took to start.
    took: Vec<i64>,
}

/// How many times [`shift_of_medians`] draws both samples again.
pub(crate) const RESAMPLES: u32 = 4000;

/// What [`shift_of_medians`] seeds its draws with: the measurement's number,
/// so that the same samples always give the same interval.
pub(crate) const SEED: u64 = 349;

/// How far `other`'s median lies from `base`'s, with the interval around it
/// at 95 %, each in the samples' unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shift {
    /// `other`'s median less `base`'s.
    pub(crate) difference: i64,
    /// The interval's lower end.
    pub(crate) low: i64,
    /// The interval's upper end.
    pub(crate) high: i64,
}

/// The median of `values`, to the nearest whole unit, as every measure is
/// said ([`atomos_statistics::Sample`], decision 0343): none of none.
fn median_of(values: &[i64]) -> Option<i64> {
    atomos_statistics::Sample::of_integers(values)
        .ok()
        .map(|sample| sample.median_rounded())
}

/// The quantile of `values` at `level`, to the nearest whole unit, as
/// [`median_of`] says the median: none of none.
fn quantile_of(values: &[i64], level: f64) -> Option<i64> {
    let level = atomos_statistics::Level::new(level).ok()?;
    atomos_statistics::Sample::of_integers(values)
        .ok()
        .map(|sample| sample.quantile_rounded(level))
}

/// The difference of the medians of `base` and `other` -- each as
/// [`median_of`] says it, as every measure of a boot is said -- with its interval at 95 %
/// by the percentile bootstrap (Efron and Tibshirani, *An Introduction to
/// the Bootstrap*, section 13.3): both samples drawn again with
/// replacement, each its own size, `resamples` times by the workspace's one
/// seeded stream begun at `seed` (`base`'s draw first, then `other`'s),
/// the difference of each pair's medians taken, and the interval their
/// 2.5th and 97.5th percentiles ([`quantile_of`]). None where a sample is
/// empty.
pub(crate) fn shift_of_medians(
    base: &[i64],
    other: &[i64],
    resamples: u32,
    seed: u64,
) -> Option<Shift> {
    let difference = median_of(other)? - median_of(base)?;
    let mut stream = Seeded::new(seed);
    let mut drawn = |sample: &[i64]| -> Option<i64> {
        let last = u64::try_from(sample.len().checked_sub(1)?).ok()?;
        let again: Vec<i64> = (0..sample.len())
            .map(|_| {
                let at = usize::try_from(stream.up_to(last)).unwrap_or(0);
                sample[at]
            })
            .collect();
        median_of(&again)
    };
    let mut differences = Vec::new();
    for _ in 0..resamples {
        let from = drawn(base)?;
        differences.push(drawn(other)? - from);
    }
    Some(Shift {
        difference,
        low: quantile_of(&differences, 0.025).unwrap_or(difference),
        high: quantile_of(&differences, 0.975).unwrap_or(difference),
    })
}

/// One boot of a machine whose console is its screen, as
/// [`screen_boot_row`] writes it: how it was started, the processors'
/// pressure it met, and when systemd started and reached `sysinit.target`
/// and `multi-user.target`, by the kernel's monotonic clock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ScreenBoot {
    /// Started the first time, not again.
    pub(crate) first: bool,
    /// How much of the last 10 s the host's processors were wanted, in %.
    pub(crate) pressure: f64,
    /// systemd's start, `sysinit.target`'s and `multi-user.target`'s.
    pub(crate) points: [Duration; 3],
}

/// The points of a [`ScreenBoot`], as their rows and comparisons name them.
pub(crate) const SCREEN_POINTS: [&str; 3] = ["systemd", "sysinit.target", "multi-user.target"];

/// `boot` as one line of tab-separated words: `first` or `again`, the
/// pressure in %, and each point in microseconds -- what
/// [`screen_boots_of`] reads back.
pub(crate) fn screen_boot_row(boot: &ScreenBoot) -> String {
    let [systemd, sysinit, multi_user] = boot.points.map(|point| point.as_micros());
    format!(
        "{}\t{:.2}\t{systemd}\t{sysinit}\t{multi_user}",
        if boot.first { "first" } else { "again" },
        boot.pressure
    )
}

/// The boots of `rows`, each a line of [`screen_boot_row`]; a line that is
/// none is passed over.
pub(crate) fn screen_boots_of(rows: &str) -> Vec<ScreenBoot> {
    rows.lines()
        .filter_map(|line| {
            let mut words = line.split('\t');
            let first = match words.next()? {
                "first" => true,
                "again" => false,
                _ => return None,
            };
            let pressure = words.next()?.parse::<f64>().ok()?;
            let mut point = || words.next()?.parse::<u64>().ok().map(Duration::from_micros);
            let points = [point()?, point()?, point()?];
            Some(ScreenBoot {
                first,
                pressure,
                points,
            })
        })
        .collect()
}

/// `other`'s boots against `base`'s, a line for each point, start and host
/// -- any, and a quiet one, its processors wanted less than `quiet` % --:
/// each median with its count, and their [`shift_of_medians`] by
/// [`RESAMPLES`] draws seeded with [`SEED`], in seconds.
pub(crate) fn screens_compared(base: &[ScreenBoot], other: &[ScreenBoot], quiet: f64) -> String {
    let mut said = String::new();
    for (index, point) in SCREEN_POINTS.iter().enumerate() {
        for (started, first) in [("first", true), ("again", false)] {
            for (host, quietly) in [("any", false), ("quiet", true)] {
                let of = |boots: &[ScreenBoot]| -> Vec<i64> {
                    boots
                        .iter()
                        .filter(|boot| boot.first == first && (!quietly || boot.pressure < quiet))
                        .map(|boot| {
                            i64::try_from(boot.points[index].as_micros()).unwrap_or(i64::MAX)
                        })
                        .collect()
                };
                let (from, to) = (of(base), of(other));
                let line = match (
                    median_of(&from),
                    median_of(&to),
                    shift_of_medians(&from, &to, RESAMPLES, SEED),
                ) {
                    (Some(was), Some(is), Some(shift)) => format!(
                        "{} ({}) -> {} ({}): {} s, 95 % {} to {} s",
                        signed_seconds(was, ""),
                        from.len(),
                        signed_seconds(is, ""),
                        to.len(),
                        signed_seconds(shift.difference, "+"),
                        signed_seconds(shift.low, "+"),
                        signed_seconds(shift.high, "+")
                    ),
                    _ => format!("too few boots ({}, {})", from.len(), to.len()),
                };
                let _ = writeln!(said, "  {point}, started {started}, {host} host: {line}");
            }
        }
    }
    said
}

/// `micros` in seconds to the hundredth, `positive` before it where it is
/// not below nought, `-` where it is.
fn signed_seconds(micros: i64, positive: &str) -> String {
    let sign = if micros < 0 { "-" } else { positive };
    format!(
        "{sign}{:.2}",
        Duration::from_micros(micros.unsigned_abs()).as_secs_f64()
    )
}

/// What `systemctl show` says of the units of [`the_units`].
const SHOWN: &str = "Id=atomos-desktop.service\n\
                     After=multi-user.target systemd-user-sessions.service\n\
                     InactiveExitTimestampMonotonic=6550000\n\
                     ActiveEnterTimestampMonotonic=6551000\n\
                     InactiveEnterTimestampMonotonic=0\n\
                     \n\
                     Id=multi-user.target\n\
                     After=basic.target late.service\n\
                     InactiveExitTimestampMonotonic=6400000\n\
                     ActiveEnterTimestampMonotonic=6400000\n\
                     \n\
                     Id=systemd-user-sessions.service\n\
                     After=basic.target\n\
                     InactiveExitTimestampMonotonic=4000000\n\
                     ActiveEnterTimestampMonotonic=4100000\n\
                     \n\
                     Id=late.service\n\
                     After=\n\
                     InactiveExitTimestampMonotonic=6000000\n\
                     ActiveEnterTimestampMonotonic=7000000\n\
                     \n\
                     Id=basic.target\n\
                     After=ldconfig.service catalog.service\n\
                     InactiveExitTimestampMonotonic=3900000\n\
                     ActiveEnterTimestampMonotonic=3900000\n\
                     \n\
                     Id=ldconfig.service\n\
                     After=\n\
                     InactiveExitTimestampMonotonic=3300000\n\
                     ActiveEnterTimestampMonotonic=3800000\n\
                     \n\
                     Id=catalog.service\n\
                     After=\n\
                     InactiveExitTimestampMonotonic=3700000\n\
                     ActiveEnterTimestampMonotonic=3800000\n\
                     \n\
                     Id=seal.service\n\
                     After=\n\
                     InactiveExitTimestampMonotonic=2000000\n\
                     ActiveEnterTimestampMonotonic=0\n\
                     InactiveEnterTimestampMonotonic=4000000\n\
                     \n\
                     Id=never.service\n\
                     After=\n\
                     InactiveExitTimestampMonotonic=0\n\
                     ActiveEnterTimestampMonotonic=0\n";

/// The units of [`SHOWN`], read.
fn the_units() -> BTreeMap<String, Unit> {
    units_of(SHOWN)
}

/// A unit ordered after `after`, started at `starting` and active at
/// `active` milliseconds, where given.
fn shown_unit(after: &[&str], starting: Option<u64>, active: Option<u64>) -> Unit {
    Unit {
        after: after.iter().map(|&name| name.to_owned()).collect(),
        starting: starting.map(Duration::from_millis),
        active: active.map(Duration::from_millis),
        inactive: None,
    }
}

/// Technique: partition. Oracle: specification.
#[test]
fn units_are_read_block_by_block_and_a_nought_is_no_stamp() {
    // Each block of `systemctl show` is one unit, read by its keys in whatever
    // order systemd says them; a stamp of nought is none (measurement 0349).
    // The inputs: example, with a unit that never started, one run once and
    // left inactive, and a block without a name. Decided by: the blocks by
    // hand.
    let units = the_units();
    assert_eq!(units.len(), 9);
    assert_eq!(
        units.get("never.service"),
        Some(&shown_unit(&[], None, None))
    );
    assert_eq!(
        units.get("seal.service"),
        Some(&Unit {
            inactive: Some(Duration::from_secs(4)),
            ..shown_unit(&[], Some(2000), None)
        })
    );
    assert_eq!(
        units_of("ActiveEnterTimestampMonotonic=5\nId=a.service\n\nAfter=b.service\n"),
        BTreeMap::from([(
            "a.service".to_owned(),
            Unit {
                active: Some(Duration::from_micros(5)),
                ..shown_unit(&[], None, None)
            }
        )])
    );
}

/// Technique: partition. Oracle: specification.
#[test]
fn a_stream_s_lines_are_read_as_the_blocks_systemctl_said() {
    // A journal keeps no blank line of a stream, so the blocks of
    // `systemctl show` are cut again before each `Id=`; the first block gets
    // no blank line before it. The inputs: example, the blocks of three units
    // of [`SHOWN`] as their lines, with no blank line between. Decided by:
    // [`SHOWN`]'s own blocks, read.
    let lines: Vec<&str> = SHOWN
        .lines()
        .filter(|line| !line.is_empty())
        .take_while(|line| *line != "Id=late.service")
        .collect();
    let text = blocks(&lines);
    assert!(text.starts_with("Id=atomos-desktop.service\n"), "{text}");
    let units = units_of(&text);
    let shown = the_units();
    assert_eq!(
        units.keys().collect::<Vec<_>>(),
        [
            "atomos-desktop.service",
            "multi-user.target",
            "systemd-user-sessions.service"
        ]
    );
    for (name, unit) in &units {
        assert_eq!(Some(unit), shown.get(name), "{name}");
    }
}

/// Technique: partition. Oracle: specification.
#[test]
fn the_chain_follows_the_latest_unit_active_before_each_start() {
    // The chain steps to the unit ordered before that became active the latest
    // before the unit began to start -- one that became active after it is no
    // step, however late --, the first by name of two as late, and ends at a
    // unit ordered after nothing (measurement 0349). The inputs: example with
    // each case: late.service after the target's start, ldconfig and the
    // catalogue active at once. Decided by: the rule of `chain_from`, by hand.
    let millis = Duration::from_millis;
    assert_eq!(
        chain_from(&the_units(), "atomos-desktop.service"),
        [
            Link {
                unit: "atomos-desktop.service".to_owned(),
                at: millis(6551),
                took: Some(millis(1)),
            },
            Link {
                unit: "multi-user.target".to_owned(),
                at: millis(6400),
                took: None,
            },
            Link {
                unit: "basic.target".to_owned(),
                at: millis(3900),
                took: None,
            },
            Link {
                unit: "catalog.service".to_owned(),
                at: millis(3800),
                took: Some(millis(100)),
            },
        ]
    );
}

/// Technique: boundary. Oracle: specification.
#[test]
fn a_chain_ends_where_its_units_do_and_takes_no_unit_twice() {
    // A chain is empty for a head not there or neither started nor active; a
    // unit with no start stamp is bounded by its becoming active; a unit seen
    // is not stepped to again, so that a cycle of orderings ends (measurement
    // 0349). The inputs: boundary values and a cycle. Decided by: the rule of
    // `chain_from`, by hand.
    let millis = Duration::from_millis;
    assert_eq!(chain_from(&the_units(), "absent.service"), []);
    assert_eq!(chain_from(&the_units(), "never.service"), []);
    let cycle = BTreeMap::from([
        (
            "a.service".to_owned(),
            shown_unit(&["b.service"], None, Some(300)),
        ),
        (
            "b.service".to_owned(),
            shown_unit(&["a.service", "c.service"], Some(300), Some(300)),
        ),
        ("c.service".to_owned(), shown_unit(&[], Some(10), Some(400))),
    ]);
    assert_eq!(
        chain_from(&cycle, "a.service"),
        [
            Link {
                unit: "a.service".to_owned(),
                at: millis(300),
                took: None,
            },
            Link {
                unit: "b.service".to_owned(),
                at: millis(300),
                took: None,
            },
        ]
    );
}

/// Technique: partition. Oracle: specification.
#[test]
fn the_slowest_units_come_first() {
    // Every unit that took time to start is blamed with it, as `systemd-
    // analyze blame` counts it -- to its becoming active, or, run once and
    // left inactive, to its becoming inactive --, the slowest first and those
    // as slow by name; a target, which took none, and a unit that never
    // started are not (measurement 0349). The inputs: example. Decided by: the
    // differences by hand.
    let millis = Duration::from_millis;
    assert_eq!(
        blame_from(&the_units()),
        [
            ("seal.service".to_owned(), millis(2000)),
            ("late.service".to_owned(), millis(1000)),
            ("ldconfig.service".to_owned(), millis(500)),
            ("catalog.service".to_owned(), millis(100)),
            ("systemd-user-sessions.service".to_owned(), millis(100)),
            ("atomos-desktop.service".to_owned(), millis(1)),
        ]
    );
    let restarted = Unit {
        inactive: Some(millis(50)),
        ..shown_unit(&[], Some(100), Some(90))
    };
    assert_eq!(restarted.took(), None, "nothing ended after its start");
}

/// Technique: partition. Oracle: specification.
#[test]
fn the_time_before_the_kernel_is_the_kernel_s_reading_of_kvm_s_clock() {
    // The span before the kernel's clock is read from the kernel's own line of
    // its sched offset, in nanoseconds; a console without it says none
    // (measurement 0349). The inputs: example of Linux 6.12's line, and its
    // absence. Decided by: the line's number.
    let said = "[    0.000000] kvm-clock: Using msrs 4b564d01 and 4b564d00\n\
                [    0.000001] kvm-clock: using sched offset of 4509582889 cycles\n\
                [    0.000008] tsc: Detected 2596.122 MHz processor\n";
    assert_eq!(
        before_the_kernel(said),
        Some(Duration::from_nanos(4_509_582_889))
    );
    assert_eq!(
        before_the_kernel("[    0.000000] Linux version 6.12\n"),
        None
    );
}

/// Technique: partition, boundary. Oracle: specification.
#[test]
fn a_boot_s_stamps_are_split_into_its_phases() {
    // The firmware's phase is the loader's start, the loader's its handing on
    // less its start, the kernel's systemd's start and the units' the
    // session's start less systemd's; a loader that left no time or two out of
    // order gives neither of its phases, systemd's start or the session's
    // missing or out of order no phases (measurement 0349). The inputs:
    // example and boundary values. Decided by: the differences by hand.
    let stamps = "FirmwareTimestampMonotonic=0\nLoaderTimestampMonotonic=0\n\
                  UserspaceTimestampMonotonic=1150000\n";
    let loader = "LoaderTimeInitUSec=1700000\nLoaderTimeExecUSec=2100000\n";
    let session = Some(Duration::from_millis(6550));
    let phases = Phases {
        firmware: Some(Duration::from_millis(1700)),
        loader: Some(Duration::from_millis(400)),
        kernel: Duration::from_millis(1150),
        units: Duration::from_millis(5400),
        session_started: Duration::from_millis(6550),
    };
    assert_eq!(phases_of(stamps, loader, session), Some(phases.clone()));
    let unsaid = Phases {
        firmware: None,
        loader: None,
        ..phases
    };
    assert_eq!(
        phases_of(
            stamps,
            "LoaderTimeInitUSec=\nLoaderTimeExecUSec=\n",
            session
        ),
        Some(unsaid.clone())
    );
    assert_eq!(
        phases_of(
            stamps,
            "LoaderTimeInitUSec=2100000\nLoaderTimeExecUSec=1700000\n",
            session
        ),
        Some(unsaid)
    );
    assert_eq!(phases_of(stamps, loader, None), None);
    assert_eq!(
        phases_of(stamps, loader, Some(Duration::from_secs(1))),
        None
    );
    assert_eq!(
        phases_of("UserspaceTimestampMonotonic=0\n", loader, session),
        None
    );
}

/// Technique: partition. Oracle: specification.
#[test]
fn units_are_said_across_boots_by_their_medians() {
    // A unit's medians are taken over the boots it was in, the chain's in the
    // order the units became active and the blame's the slowest first
    // (measurement 0349). The inputs: example of two boots, a unit in one of
    // them only, the chain's order and the blame's against their names' order.
    // Decided by: the medians by hand, the mean of two (decision 0343's
    // quantile, Hyndman and Fan's eighth).
    let millis = Duration::from_millis;
    let link = |unit: &str, at: u64, took: u64| Link {
        unit: unit.to_owned(),
        at: millis(at),
        took: Some(millis(took)),
    };
    let boot = |chain: Vec<Link>, blame: &[(&str, u64)]| Split {
        phases: Phases {
            firmware: None,
            loader: None,
            kernel: Duration::ZERO,
            units: Duration::ZERO,
            session_started: Duration::ZERO,
        },
        chain,
        blame: blame
            .iter()
            .map(|&(unit, took)| (unit.to_owned(), millis(took)))
            .collect(),
    };
    let first = boot(
        vec![link("b.service", 300, 100), link("a.service", 500, 200)],
        &[("a.service", 200), ("b.service", 100), ("z.service", 900)],
    );
    let second = boot(
        vec![link("a.service", 450, 150)],
        &[("a.service", 250), ("z.service", 700)],
    );
    assert_eq!(
        units_across(&[&first, &second]),
        "  on the critical chain, of 2 boots:\n    b.service: on 1 chains, active at 0.300 s \
         (median), took 0.100 s (median of 1)\n    a.service: on 2 chains, active at 0.475 s \
         (median), took 0.175 s (median of 2)\n  the 15 slowest units by their median:\n    \
         z.service: 0.800 s (median of 2)\n    a.service: 0.225 s (median of 2)\n    \
         b.service: 0.100 s (median of 1)\n"
    );
}

/// Technique: boundary. Oracle: specification.
#[test]
fn a_shift_between_constant_samples_is_their_difference_at_every_draw() {
    // A sample of one value has that value as every draw's median, so the
    // interval closes on the difference; an empty sample has no median. The
    // inputs: boundary values -- samples of one value each, and an empty one.
    // Decided by: the difference of two constants, which every draw keeps.
    assert_eq!(
        shift_of_medians(&[5; 9], &[8; 7], RESAMPLES, SEED),
        Some(Shift {
            difference: 3,
            low: 3,
            high: 3
        })
    );
    assert_eq!(shift_of_medians(&[], &[8; 7], RESAMPLES, SEED), None);
    assert_eq!(shift_of_medians(&[5; 9], &[], RESAMPLES, SEED), None);
}

/// Technique: differential. Oracle: reference.
#[test]
fn the_shift_s_interval_is_the_bootstrap_s_and_its_seed_decides_the_draws() {
    // The 2.5th and the 97.5th percentiles of ten differences, each of a
    // pair of medians drawn again -- base's draw first -- are the first and
    // the last of them, below and above every position Hyndman and Fan's
    // eighth quantile reads between; of forty, a value between the first two
    // and between the last two. The inputs: examples, the same samples with
    // two seeds. Decided by: the percentile bootstrap worked by hand from
    // SplitMix64's numbers, each draw of a place the high word of the
    // number times the sample's size (an independent implementation in
    // Python, 2026-12-24, its quantile the eighth definition on 2026-12-27,
    // its places the multiply-shift reduction of the one seeded stream on
    // 2026-12-29).
    let base = [1, 2, 3, 4, 5];
    let other = [3, 4, 5, 6, 7];
    assert_eq!(
        shift_of_medians(&base, &other, 10, 349),
        Some(Shift {
            difference: 2,
            low: -2,
            high: 4
        })
    );
    assert_eq!(
        shift_of_medians(&base, &other, 10, 350),
        Some(Shift {
            difference: 2,
            low: -1,
            high: 3
        })
    );
    // Samples of two sizes, the other's median below the base's.
    assert_eq!(
        shift_of_medians(
            &[10, 20, 30, 40, 50, 60, 70],
            &[15, 25, 35, 45, 55],
            40,
            349
        ),
        Some(Shift {
            difference: -5,
            low: -35,
            high: 32
        })
    );
}

/// Technique: partition. Oracle: relation.
#[test]
fn a_screen_boot_s_row_is_read_back_as_written() {
    // Rows written are read back; a line of another kind is passed over. The
    // inputs: a round trip, and lines that are no row. Decided by: the boots
    // written.
    let rows = "first\t1.50\t1800000\t3900000\t4450000\n\
                not a row\n\
                again\tmany\t1\t2\t3\n\
                again\t0.00\t1820000\t4730000\t5340000\n";
    let boots = screen_boots_of(rows);
    assert_eq!(boots.len(), 2);
    assert!(boots[0].first && !boots[1].first);
    let written: String = boots.iter().fold(String::new(), |mut all, boot| {
        let _ = writeln!(all, "{}", screen_boot_row(boot));
        all
    });
    assert_eq!(
        written,
        "first\t1.50\t1800000\t3900000\t4450000\nagain\t0.00\t1820000\t4730000\t5340000\n"
    );
}

/// Technique: partition. Oracle: specification.
#[test]
fn two_arms_of_screen_boots_are_compared_point_by_point() {
    // Each point, start and host its own line: the busy boot only among any
    // host's, a start an arm has no boot of said too few. The inputs: example
    // of two arms, a boot on a busy host among them, and a start one arm
    // lacks. Decided by: the differences of constants, by hand.
    let base = screen_boots_of(
        "first\t1.00\t1000000\t2000000\t3000000\n\
         first\t9.00\t1000000\t2000000\t3000000\n",
    );
    let other = screen_boots_of(
        "first\t1.00\t900000\t1500000\t2500000\n\
         first\t9.00\t900000\t1500000\t2500000\n\
         again\t3.00\t1000000\t1000000\t1000000\n",
    );
    let line = |point: &str, was: &str, is: &str, shift: &str| {
        format!(
            "  {point}, started first, any host: {was} (2) -> {is} (2): {shift} s, 95 % {shift} \
             to {shift} s\n  {point}, started first, quiet host: {was} (1) -> {is} (1): {shift} \
             s, 95 % {shift} to {shift} s\n  {point}, started again, any host: too few boots (0, \
             1)\n  {point}, started again, quiet host: too few boots (0, 1)\n"
        )
    };
    assert_eq!(
        screens_compared(&base, &other, 5.0),
        [
            line("systemd", "1.00", "0.90", "-0.10"),
            line("sysinit.target", "2.00", "1.50", "-0.50"),
            line("multi-user.target", "3.00", "2.50", "-0.50"),
        ]
        .concat()
    );
}
