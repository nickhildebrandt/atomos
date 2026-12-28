// SPDX-License-Identifier: Apache-2.0

//! `capture kdf`: how long Argon2id takes on the machine -- M19.28's key
//! derivation measured where it runs, for the cost a key is made with
//! today and the floor (decision 0001, Q-245).
//!
//! Each cost is derived [`REPETITIONS`] times through
//! `atomos-cryptography`'s one password derivation, the costs taking turns
//! so that a drift of the machine's heat or clock falls on both alike,
//! after one derivation of each that is not counted. The process is not
//! pinned to a processor: a person's unlock is not either. What the times
//! depend on is recorded beside them:
//!
//! - each derivation's time and the processor its calling thread ended
//!   on, with its kind of core where the processor has two (`cpu_core`,
//!   `cpu_atom`): the lanes themselves run on OpenSSL's threads, one a
//!   lane, wherever the scheduler places them (roadmap M4.245), while the
//!   calling thread waits for them;
//! - the distribution of each cost's times -- least, median, mean, 95th
//!   percentile, most, standard deviation -- and the deviation against the
//!   mean, the noise;
//! - the processor's features the cryptography chooses by and its kinds of
//!   core, as `capture devices` says them;
//! - whether the machine ran on mains, and the package's temperature
//!   before and after.
//!
//! The frequency governor, energy preference and platform profile are
//! atomos-power's alone to read and write (decision 0202): its reader
//! says the knobs a machine has, not their values, so they are not
//! recorded here (roadmap M19.28).
//!
//! The passphrase and the salt are the harness's own constants: no
//! person's secret is derived, and the key is dropped unread.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use atomos_cryptography::password::{self, Cost, Salt};
use atomos_secret::SecretString;
use atomos_statistics::{Level, Sample};

use super::Captured;
use super::archive::Archive;
use super::devices;
use crate::machine::Machine;

/// How many times each cost is derived and counted.
pub const REPETITIONS: usize = 30;

/// The costs timed: today's and the floor.
pub const COSTS: [Cost; 2] = [Cost::DEFAULT, Cost::FLOOR];

/// The passphrase derived: no person's.
pub const PASSPHRASE: &str = "a passphrase of no one, derived to be timed";

/// The salt it is derived under: as long as a salt must be.
pub const SALT: &[u8; password::SALT] = b"atomos-kdf-timed";

/// Where the kernel lists the machine's power supplies.
pub const SUPPLIES: &str = "/sys/class/power_supply";

/// Where the kernel lists its thermal zones.
pub const ZONES: &str = "/sys/class/thermal";

/// The thermal zone of the processor's package.
pub const PACKAGE: &str = "x86_pkg_temp";

/// One derivation, timed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timed {
    /// How long it took.
    pub took: Duration,
    /// The processor the calling thread ended on, where the kernel said:
    /// the thread that waited for the lanes' threads.
    pub processor: Option<u32>,
}

/// A cost's times, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distribution {
    /// The least.
    pub least: u64,
    /// The median, Hyndman and Fan's (`atomos_statistics::Sample`), to the
    /// nearest microsecond.
    pub median: u64,
    /// The mean.
    pub mean: u64,
    /// The 95th percentile, by the same definition.
    pub p95: u64,
    /// The most.
    pub most: u64,
    /// The standard deviation of the times taken.
    pub deviation: u64,
}

impl Distribution {
    /// The distribution of `times`; none of no times.
    #[must_use]
    pub fn of(times: &[u64]) -> Option<Self> {
        // A time in microseconds is far within an i64.
        let signed: Vec<i64> = times
            .iter()
            .map(|&time| i64::try_from(time).unwrap_or(i64::MAX))
            .collect();
        let sample = Sample::of_integers(&signed).ok()?;
        let unsigned = |value: i64| u64::try_from(value).ok();
        let (least, most) = (
            unsigned(sample.least_rounded())?,
            unsigned(sample.most_rounded())?,
        );
        let count = u128::try_from(times.len()).ok()?;
        let mean = times.iter().map(|&time| u128::from(time)).sum::<u128>() / count;
        let variance = times
            .iter()
            .map(|&time| u128::from(time).abs_diff(mean).pow(2))
            .sum::<u128>()
            / count;
        Some(Self {
            least,
            median: unsigned(sample.median_rounded())?,
            mean: u64::try_from(mean).ok()?,
            p95: unsigned(sample.quantile_rounded(Level::percent::<95>()))?,
            most,
            deviation: u64::try_from(variance.isqrt()).ok()?,
        })
    }

    /// The deviation in thousandths of the mean: the noise.
    #[must_use]
    pub fn noise(&self) -> u64 {
        self.deviation
            .saturating_mul(1000)
            .checked_div(self.mean)
            .unwrap_or(0)
    }
}

/// Argon2id timed on the machine.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    captured_through(machine, REPETITIONS, &mut timed)
}

/// Argon2id timed on the machine `repetitions` times a cost, each
/// derivation made by `derive`.
pub fn captured_through(
    machine: &Machine,
    repetitions: usize,
    derive: &mut dyn FnMut(Cost) -> Result<Timed, password::Error>,
) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = vec![
        devices::processor(machine, &mut archive, "capture/kdf/processor.tsv"),
        conditions(machine, &mut archive),
    ];
    let kinds = core_kinds(machine);
    let before = package_temperature(machine);
    let mut table_of_times = String::from("cost\trepetition\tmicroseconds\tprocessor\tcore kind\n");
    let mut taken: Vec<(Vec<u64>, BTreeMap<&str, usize>)> = vec![Default::default(); COSTS.len()];
    for repetition in 0..=repetitions {
        for (cost, (samples, ended)) in COSTS.iter().zip(&mut taken) {
            let derivation = match derive(*cost) {
                Ok(derivation) => derivation,
                Err(error) => {
                    return Captured {
                        archive,
                        evidence,
                        unmet: Some(format!(
                            "Argon2id at {cost} was refused: {}",
                            atomos_error::said(&error)
                        )),
                    };
                }
            };
            if repetition == 0 {
                continue;
            }
            let micros = u64::try_from(derivation.took.as_micros()).unwrap_or(u64::MAX);
            let kind = derivation
                .processor
                .map_or("-", |processor| kind_of(&kinds, processor));
            let processor = derivation
                .processor
                .map_or_else(|| "-".to_owned(), |number| number.to_string());
            let _ = writeln!(
                table_of_times,
                "{cost}\t{repetition}\t{micros}\t{processor}\t{kind}"
            );
            samples.push(micros);
            *ended.entry(kind).or_default() += 1;
        }
    }
    let after = package_temperature(machine);
    archive.put("capture/kdf/times.tsv", table_of_times.into_bytes());
    let mut table =
        String::from("cost\tleast\tmedian\tmean\tp95\tmost\tdeviation\tnoise per mille\n");
    for (cost, (samples, ended)) in COSTS.iter().zip(&taken) {
        let Some(distribution) = Distribution::of(samples) else {
            continue;
        };
        let Distribution {
            least,
            median,
            mean,
            p95,
            most,
            deviation,
        } = distribution;
        let noise = distribution.noise();
        let _ = writeln!(
            table,
            "{cost}\t{least}\t{median}\t{mean}\t{p95}\t{most}\t{deviation}\t{noise}"
        );
        let ended: Vec<String> = ended
            .iter()
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect();
        evidence.push(format!(
            "Argon2id at {cost}, {} times after one not counted, unpinned: least {}, median {}, mean {}, p95 {}, most {}, standard deviation {} ({} per mille of the mean); ended on {}",
            samples.len(),
            milliseconds(least),
            milliseconds(median),
            milliseconds(mean),
            milliseconds(p95),
            milliseconds(most),
            milliseconds(deviation),
            noise,
            ended.join(", ")
        ));
    }
    archive.put("capture/kdf/distribution.tsv", table.into_bytes());
    evidence.push(format!(
        "the package's temperature: {} before, {} after",
        celsius(before),
        celsius(after)
    ));
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// `cost` derived once, timed, and the processor its calling thread ended
/// on.
fn timed(cost: Cost) -> Result<Timed, password::Error> {
    let passphrase = SecretString::from(PASSPHRASE);
    let salt = Salt::new(SALT)?;
    let started = Instant::now();
    let key = password::derive(&passphrase, cost, salt)?;
    let took = started.elapsed();
    drop(key);
    // The harness's own thread, not the machine's root: where it ran.
    let processor = std::fs::read_to_string("/proc/thread-self/stat")
        .ok()
        .as_deref()
        .and_then(last_processor);
    Ok(Timed { took, processor })
}

/// The processor a thread last ran on, as `/proc/<pid>/stat` says it:
/// its 39th field, the name in parentheses before counted as one.
#[must_use]
pub fn last_processor(stat: &str) -> Option<u32> {
    let (_, after) = stat.rsplit_once(')')?;
    after.split_whitespace().nth(36)?.parse().ok()
}

/// What the derivations' times depend on, copied in and said: the power
/// supply.
fn conditions(machine: &Machine, archive: &mut Archive) -> String {
    let mut mains = None;
    for name in machine.names(SUPPLIES) {
        let at = format!("{SUPPLIES}/{name}");
        if machine
            .text(&format!("{at}/type"))
            .is_ok_and(|kind| kind.trim() == "Mains")
        {
            archive.copied_all(machine, &at, &["type", "online"]);
            mains = machine.integer(&format!("{at}/online")).ok();
        }
    }
    match mains {
        Some(1) => "on mains",
        Some(_) => "on battery",
        None => "no mains supply said",
    }
    .to_owned()
}

/// The processor's kinds of core, each with its list of processors.
fn core_kinds(machine: &Machine) -> Vec<(&'static str, String)> {
    devices::CORE_KINDS
        .into_iter()
        .filter_map(|path| {
            let list = machine.text(path).ok()?;
            let kind = path
                .trim_start_matches("/sys/devices/")
                .trim_end_matches("/cpus");
            Some((kind, list.trim().to_owned()))
        })
        .collect()
}

/// The kind of core `processor` is, among `kinds`; `-` where it is none.
fn kind_of(kinds: &[(&'static str, String)], processor: u32) -> &'static str {
    kinds
        .iter()
        .find(|(_, list)| listed(list, processor))
        .map_or("-", |(kind, _)| kind)
}

/// Whether the kernel's list `processors` (`0-3,8`) holds
/// `processor`.
#[must_use]
pub fn listed(processors: &str, processor: u32) -> bool {
    processors
        .split(',')
        .any(|part| match part.split_once('-') {
            Some((first, last)) => {
                first.parse().is_ok_and(|first: u32| first <= processor)
                    && last.parse().is_ok_and(|last: u32| processor <= last)
            }
            None => part.parse() == Ok(processor),
        })
}

/// The package's temperature in thousandths of a degree Celsius, where
/// the machine has a package zone.
fn package_temperature(machine: &Machine) -> Option<i64> {
    machine
        .names(ZONES)
        .into_iter()
        .filter(|name| name.starts_with("thermal_zone"))
        .find(|name| {
            machine
                .text(&format!("{ZONES}/{name}/type"))
                .is_ok_and(|kind| kind.trim() == PACKAGE)
        })
        .and_then(|name| machine.integer(&format!("{ZONES}/{name}/temp")).ok())
}

/// `micros` microseconds as milliseconds: `412.051 ms`.
fn milliseconds(micros: u64) -> String {
    format!("{}.{:03} ms", micros / 1000, micros % 1000)
}

/// Thousandths of a degree as degrees: `47.5 degrees Celsius`, or that
/// there was no package zone.
fn celsius(millicelsius: Option<i64>) -> String {
    millicelsius.map_or_else(
        || "no package zone".to_owned(),
        |value| {
            format!(
                "{}.{} degrees Celsius",
                value / 1000,
                (value % 1000).abs() / 100
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_cryptography::password::{self, Cost};

    use super::{COSTS, Distribution, Timed, captured_through, last_processor, listed};
    use crate::machine::Machine;

    /// A hybrid machine on mains with its package
    /// zone, laid out under `root`.
    fn laid_out(root: &std::path::Path) -> Machine {
        for (path, text) in [
            ("sys/devices/cpu_core/cpus", "0-3\n"),
            ("sys/devices/cpu_atom/cpus", "4-11\n"),
            (
                "proc/cpuinfo",
                "processor\t: 0\nflags\t\t: fpu aes avx2 vaes\n",
            ),
            ("sys/class/power_supply/AC/type", "Mains\n"),
            ("sys/class/power_supply/AC/online", "1\n"),
            ("sys/class/power_supply/BAT0/type", "Battery\n"),
            ("sys/class/thermal/thermal_zone0/type", "acpitz\n"),
            ("sys/class/thermal/thermal_zone0/temp", "30000\n"),
            ("sys/class/thermal/thermal_zone9/type", "x86_pkg_temp\n"),
            ("sys/class/thermal/thermal_zone9/temp", "47500\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(path, text).expect("a file");
        }
        Machine::under(root)
    }

    #[test]
    fn each_cost_is_timed_in_turn_after_one_not_counted_and_its_distribution_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let mut asked = Vec::new();
        // Today's cost takes 400 ms and more, the floor 200 ms and more,
        // each later derivation a millisecond longer; they end on
        // processors 2, 7 and 13 in turn, the last of no kind.
        let mut derive = |cost: Cost| {
            asked.push(cost);
            let base = if cost == Cost::DEFAULT { 400 } else { 200 };
            let turn = u64::try_from(asked.len()).expect("a count");
            Ok(Timed {
                took: Duration::from_millis(base + turn),
                processor: [Some(2), Some(7), Some(13), None]
                    .get(asked.len() % 4)
                    .copied()
                    .flatten(),
            })
        };
        let captured = captured_through(&machine, 3, &mut derive);
        assert_eq!(captured.unmet, None);
        assert_eq!(asked, [COSTS, COSTS, COSTS, COSTS].concat());
        assert_eq!(
            captured.evidence,
            [
                "the processor has aes, vaes, avx2 and lacks vpclmulqdq, sha_ni; its cores are of two kinds (cpu_core 0-3, cpu_atom 4-11)",
                "on mains",
                "Argon2id at m=128 MiB, t=3, p=4, 3 times after one not counted, unpinned: least 403.000 ms, median 405.000 ms, mean 405.000 ms, p95 407.000 ms, most 407.000 ms, standard deviation 1.632 ms (4 per mille of the mean); ended on - 2, cpu_atom 1",
                "Argon2id at m=64 MiB, t=3, p=4, 3 times after one not counted, unpinned: least 204.000 ms, median 206.000 ms, mean 206.000 ms, p95 208.000 ms, most 208.000 ms, standard deviation 1.632 ms (7 per mille of the mean); ended on - 1, cpu_core 2",
                "the package's temperature: 47.5 degrees Celsius before, 47.5 degrees Celsius after",
            ]
        );
    }

    #[test]
    fn a_refused_derivation_leaves_the_capture_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let captured = captured_through(&machine, 2, &mut |_| {
            Err(password::Error::Weak {
                asked: Cost::new(8, 1, 1),
            })
        });
        assert_eq!(
            captured.unmet.as_deref(),
            Some("Argon2id at m=128 MiB, t=3, p=4 was refused: a cost below the floor")
        );
    }

    #[test]
    fn a_machine_of_one_kind_of_core_on_battery_with_no_package_zone_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let path = directory.path().join("sys/class/power_supply/AC");
        std::fs::create_dir_all(&path).expect("a directory");
        std::fs::write(path.join("type"), "Mains\n").expect("a file");
        std::fs::write(path.join("online"), "0\n").expect("a file");
        let captured = captured_through(&machine, 1, &mut |_| {
            Ok(Timed {
                took: Duration::from_micros(1500),
                processor: Some(0),
            })
        });
        assert_eq!(
            captured.evidence,
            [
                "the processor has none and lacks aes, vaes, vpclmulqdq, avx2, sha_ni; its cores are of one kind",
                "on battery",
                "Argon2id at m=128 MiB, t=3, p=4, 1 times after one not counted, unpinned: least 1.500 ms, median 1.500 ms, mean 1.500 ms, p95 1.500 ms, most 1.500 ms, standard deviation 0.000 ms (0 per mille of the mean); ended on - 1",
                "Argon2id at m=64 MiB, t=3, p=4, 1 times after one not counted, unpinned: least 1.500 ms, median 1.500 ms, mean 1.500 ms, p95 1.500 ms, most 1.500 ms, standard deviation 0.000 ms (0 per mille of the mean); ended on - 1",
                "the package's temperature: no package zone before, no package zone after",
            ]
        );
        // Nothing counted: no distribution, the times' table alone.
        let captured = captured_through(&machine, 0, &mut |_| {
            Ok(Timed {
                took: Duration::ZERO,
                processor: None,
            })
        });
        assert_eq!(captured.evidence.len(), 3, "{:?}", captured.evidence);
    }

    #[test]
    fn a_derivation_at_the_floor_is_timed_for_real() {
        let timed = super::timed(Cost::FLOOR).expect("a derivation");
        assert!(timed.took > Duration::ZERO);
        assert!(timed.processor.is_some(), "{timed:?}");
    }

    #[test]
    fn a_distribution_is_said_by_the_one_quantile_and_its_noise_is_against_the_mean() {
        assert_eq!(Distribution::of(&[]), None);
        // Hyndman and Fan's eighth, worked by hand: of the twenty values 1
        // to 20 the median is 10.5, said 11, and the 95th percentile lies
        // at the rank (20 + 1/3) 0.95 + 1/3 = 19.65, said 20.
        let times: Vec<u64> = (1..=20).rev().collect();
        let distribution = Distribution::of(&times).expect("a distribution");
        assert_eq!(
            distribution,
            Distribution {
                least: 1,
                median: 11,
                mean: 10,
                p95: 20,
                most: 20,
                deviation: 5,
            }
        );
        assert_eq!(distribution.noise(), 500);
        assert_eq!(
            Distribution::of(&[0, 0]).map(|distribution| distribution.noise()),
            Some(0)
        );
    }

    #[test]
    fn the_processor_a_thread_last_ran_on_is_read_past_a_name_with_spaces() {
        let fields: Vec<String> = (3..=52).map(|field| field.to_string()).collect();
        let stat = format!("4242 (a (name) x) {}\n", fields.join(" "));
        assert_eq!(last_processor(&stat), Some(39));
        assert_eq!(last_processor("4242 (short) S 1 2"), None);
        assert_eq!(last_processor("no parenthesis"), None);
    }

    #[test]
    fn a_kernel_list_of_processors_holds_its_ranges_and_single_numbers() {
        assert!(listed("0-3,8", 0));
        assert!(listed("0-3,8", 3));
        assert!(listed("0-3,8", 8));
        assert!(!listed("0-3,8", 4));
        assert!(!listed("x-3", 1));
        assert!(!listed("0-y", 1));
        assert!(!listed("", 0));
    }
}
