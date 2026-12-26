// SPDX-License-Identifier: Apache-2.0

//! What holds a machine's GPUs and processors back now, and what they
//! counted of it since the machine started, read from what the kernel says
//! (roadmap M7.83): the one reader of the hardware's throttling, which the
//! compositor asks as a frame-rate drop begins (M7.75), the hardware
//! harness's `thermal` claim before and after its load (decision 0263),
//! and `atomos doctor` and a diagnosis bundle can show.
//!
//! | Driver | Read from | What it says |
//! | --- | --- | --- |
//! | Intel i915 | `sys/class/drm/card<n>/gt/gt<n>/throttle_reason_*` | Whether each reason holds the graphics tile now: `pl1`, `pl2`, `pl4`, `thermal`, `prochot`, `ratl`, `vr_thermalert`, `vr_tdc`, and `status`, whether any does (`intel_gt_sysfs_pm.c`) |
//! | Intel xe | `sys/class/drm/card<n>/device/tile<n>/gt<n>/freq0/throttle/` | The same, each `reason_<name>`, and `status` -- with eleven more on the platforms that have them (`xe_gt_throttle.c`) |
//! | amdgpu | `sys/class/drm/card<n>/device/gpu_metrics` | The firmware's status now, or how long each limit held it ([`crate::gpu_metrics`]) |
//! | The processors (Intel) | `sys/devices/system/cpu/cpu<n>/thermal_throttle/` | How often each core and package began to throttle for heat, and for how long, and how often for a power limit where the kernel counts it (`drivers/thermal/intel/therm_throt.c`) |
//!
//! **A file absent is not "not throttled".** A GPU whose driver writes none
//! of these files, a revision of `gpu_metrics` not known, or processors
//! that count nothing -- AMD's, a virtual machine's -- are said as such
//! ([`Silence`]), never as a part that holds nothing back.
//!
//! **A GPU said asleep is not woken to be asked.** i915 and xe read their
//! registers for these files by waking the GPU (`with_intel_runtime_pm`,
//! `xe_pm_runtime`), and amdgpu refuses to (`amdgpu_pm_get_access_if_active`,
//! `EPERM`): a GPU whose runtime power management says it sleeps is not
//! read, and said asleep ([`Silence::Asleep`]). A GPU asleep draws nothing,
//! so nothing of it holds a frame back. The kernel offers no read of the
//! state and the reasons at once: a GPU that falls asleep between the two
//! reads is woken by the second, as any reader of these files wakes it --
//! a window of a few file reads, taken as it is.
//!
//! **Each count once per core and per package.** Each processor counts its
//! core's events on its own thermal interrupt, so both threads of a core
//! show the same events, and each processor of a package the package's:
//! each count is taken once, the largest, for the processors the kernel
//! lists as one core (`topology/core_cpus_list`) or one package
//! (`topology/package_cpus_list`) -- a processor whose topology says
//! nothing is a core and a package by itself (decision 0263, amended
//! 2026-12-24; measurement 0336: one core's 167 events were once said as
//! 334).
//!
//! **What a reading costs** (measurement 0411, release build): about
//! 0.2 ms on a build VM of 64 processors with no throttling files, about
//! 1.8 ms -- 2.4 ms at the 99th percentile -- on a laptop of 32 processors
//! and an i915 GPU of two tiles laid out as the kernel shows them, the
//! processors' some 330 small files almost all of it. Its reader reads it
//! as a drop or a period begins, never per frame.
//!
//! What a state now says and what a count says differ: a GPU's reasons are
//! read from its registers as they are, while a count says only that a
//! part throttled since the reading it is compared with ([`Throttling::since`]).
//! What each file holds is read by [`crate::sysfs`], and `gpu_metrics` by
//! [`crate::gpu_metrics`], each held to any input by a fuzz target.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::gpu_metrics;
use crate::inventory::{Unread, bytes, entries, malformed};

/// The cards the kernel's DRM devices show, under the root.
const CARDS: &str = "sys/class/drm";

/// The processors, under the root.
const PROCESSORS: &str = "sys/devices/system/cpu";

/// What a limit holds back for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Limit {
    /// Heat: a temperature at its bound.
    Thermal,
    /// Power: a limit of power or of current.
    Power,
    /// One of the two, the hardware not saying which: AMD's firmware
    /// status, whose bits differ from one chip to the next, but each a
    /// limit of temperature, current or power (`SMU_THROTTLER_*`).
    Either,
}

impl Limit {
    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Thermal => "thermal",
            Self::Power => "power",
            Self::Either => "thermal-or-power",
        }
    }
}

/// A reason the hardware names for holding a part back, and what it holds
/// it back for, where that is heat or power.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reason {
    word: &'static str,
    limit: Option<Limit>,
}

impl Reason {
    /// The driver said a part is held back without naming why: Intel's
    /// status set without a reason known, or a bit of AMD's independent
    /// status without a name.
    pub const UNNAMED: Self = Self::new("unnamed", None);

    /// AMD's firmware holds the GPU back by a limit of heat or power its
    /// own bits name, which differ from one chip to the next
    /// (`throttle_status`, where a revision has no independent status).
    pub const FIRMWARE: Self = Self::new("firmware", Some(Limit::Either));

    /// A processor's throttling for heat, as its core or package counts
    /// it.
    pub const PROCESSOR_THERMAL: Self = Self::new("thermal", Some(Limit::Thermal));

    /// A processor's power limit, where the kernel counts it.
    pub const PROCESSOR_POWER: Self = Self::new("power-limit", Some(Limit::Power));

    /// The reason the driver names `word`, held back for `limit`.
    #[must_use]
    pub const fn new(word: &'static str, limit: Option<Limit>) -> Self {
        Self { word, limit }
    }

    /// Its word: the driver's name for it, with hyphens.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.word
    }

    /// What it holds back for: heat, power, or neither of them by its
    /// name.
    #[must_use]
    pub const fn limit(self) -> Option<Limit> {
        self.limit
    }
}

/// The reasons of Intel's GPUs, each its file's name after its prefix
/// (`throttle_reason_` on i915, `reason_` on xe) and the reason. PL1, PL2,
/// PL4, the system's PSYS limits, ICCMAX, the power brake and the voltage
/// regulator's current (TDC) are limits of power; the temperatures, PROCHOT
/// -- the processor-hot signal --, the running average thermal limit
/// (RATL) and the regulator's thermal alert of heat; a regulator in its
/// fast voltage mode and the P0 frequency neither (`xe_gt_throttle.c`'s
/// table).
const INTEL: [(&str, Reason); 19] = [
    ("pl1", Reason::new("pl1", Some(Limit::Power))),
    ("pl2", Reason::new("pl2", Some(Limit::Power))),
    ("pl4", Reason::new("pl4", Some(Limit::Power))),
    ("thermal", Reason::new("thermal", Some(Limit::Thermal))),
    ("prochot", Reason::new("prochot", Some(Limit::Thermal))),
    ("ratl", Reason::new("ratl", Some(Limit::Thermal))),
    (
        "vr_thermalert",
        Reason::new("vr-thermalert", Some(Limit::Thermal)),
    ),
    ("vr_tdc", Reason::new("vr-tdc", Some(Limit::Power))),
    (
        "vr_thermal",
        Reason::new("vr-thermal", Some(Limit::Thermal)),
    ),
    (
        "soc_thermal",
        Reason::new("soc-thermal", Some(Limit::Thermal)),
    ),
    (
        "mem_thermal",
        Reason::new("mem-thermal", Some(Limit::Thermal)),
    ),
    ("iccmax", Reason::new("iccmax", Some(Limit::Power))),
    ("pwrbrk", Reason::new("pwrbrk", Some(Limit::Power))),
    (
        "soc_avg_thermal",
        Reason::new("soc-avg-thermal", Some(Limit::Thermal)),
    ),
    ("fastvmode", Reason::new("fastvmode", None)),
    ("psys_pl1", Reason::new("psys-pl1", Some(Limit::Power))),
    ("psys_pl2", Reason::new("psys-pl2", Some(Limit::Power))),
    ("p0_freq", Reason::new("p0-freq", None)),
    ("psys_crit", Reason::new("psys-crit", Some(Limit::Power))),
];

/// The counts a processor keeps of its throttling, each its file in
/// `thermal_throttle`, whether it is its core's or its package's, the
/// reason and what it measures.
const PROCESSOR_COUNTS: [(&str, bool, Reason, Measure); 6] = [
    (
        "core_throttle_count",
        false,
        Reason::PROCESSOR_THERMAL,
        Measure::Events,
    ),
    (
        "core_throttle_total_time_ms",
        false,
        Reason::PROCESSOR_THERMAL,
        Measure::Milliseconds,
    ),
    (
        "core_power_limit_count",
        false,
        Reason::PROCESSOR_POWER,
        Measure::Events,
    ),
    (
        "package_throttle_count",
        true,
        Reason::PROCESSOR_THERMAL,
        Measure::Events,
    ),
    (
        "package_throttle_total_time_ms",
        true,
        Reason::PROCESSOR_THERMAL,
        Measure::Milliseconds,
    ),
    (
        "package_power_limit_count",
        true,
        Reason::PROCESSOR_POWER,
        Measure::Events,
    ),
];

/// A part of the machine that can be held back, or that says nothing of
/// it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// A GPU, by its card's name, and where it has several, the unit of it
    /// that is held back: `card0`, and an Intel GPU's graphics tile,
    /// `gt0` on i915, `tile0/gt1` on xe.
    Gpu {
        /// Its card's name: `card0`.
        card: String,
        /// Its unit, where its driver says one.
        unit: Option<String>,
    },
    /// A physical core, by the processors the kernel lists as it: `0-1`.
    Core(String),
    /// A package, by the processors the kernel lists as it: `0-11`.
    Package(String),
    /// The machine's processors, as a whole.
    Processors,
    /// The machine's GPUs, as a whole.
    Gpus,
}

impl Part {
    /// The processors a core or a package is, as the kernel lists them;
    /// none for any other part.
    #[must_use]
    pub fn processors(&self) -> Option<&str> {
        match self {
            Self::Core(processors) | Self::Package(processors) => Some(processors),
            Self::Gpu { .. } | Self::Processors | Self::Gpus => None,
        }
    }
}

/// As a word without a space: `card0/gt0`, `core/0-1`, `package/0-11`.
impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gpu { card, unit: None } => formatter.write_str(card),
            Self::Gpu {
                card,
                unit: Some(unit),
            } => write!(formatter, "{card}/{unit}"),
            Self::Core(processors) => write!(formatter, "core/{processors}"),
            Self::Package(processors) => write!(formatter, "package/{processors}"),
            Self::Processors => formatter.write_str("processors"),
            Self::Gpus => formatter.write_str("gpus"),
        }
    }
}

/// What a count measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Measure {
    /// The times it began.
    Events,
    /// How long it lasted, in milliseconds.
    Milliseconds,
    /// How long it lasted, in units its chip decides.
    Residency,
}

impl Measure {
    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Milliseconds => "ms",
            Self::Residency => "residency",
        }
    }
}

/// A part held back now, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Held {
    /// The part.
    pub part: Part,
    /// Why.
    pub reason: Reason,
}

/// What a part counted of a reason since the machine started.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Count {
    /// The part.
    pub part: Part,
    /// The reason it counts.
    pub reason: Reason,
    /// What it counts.
    pub measure: Measure,
    /// How much.
    pub value: u64,
}

/// Why a part says nothing of its throttling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Silence {
    /// Its driver writes none of the files read: it does not say.
    Unsaid,
    /// It sleeps, and is not woken to be asked.
    Asleep,
    /// Its `gpu_metrics` are of a revision this reader does not know.
    Revision {
        /// The format revision.
        format: u8,
        /// The content revision.
        content: u8,
    },
    /// What it says could not be read, and why.
    Unread(String),
}

/// A part that says nothing of its throttling, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unsaid {
    /// The part.
    pub part: Part,
    /// Why.
    pub silence: Silence,
}

impl fmt::Display for Unsaid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let part = &self.part;
        match &self.silence {
            Silence::Unsaid => write!(formatter, "{part}: nothing said of its throttling"),
            Silence::Asleep => write!(formatter, "{part}: asleep, and not woken to be asked"),
            Silence::Revision { format, content } => write!(
                formatter,
                "{part}: metrics of revision {format}.{content}, which atomos does not read"
            ),
            Silence::Unread(why) => write!(formatter, "{part}: {why}"),
        }
    }
}

/// What held a part back between two readings: a reason it is held back
/// for now, or one whose counts moved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    /// The part.
    pub part: Part,
    /// The reason.
    pub reason: Reason,
    /// How much each of its counts moved, where it was found by its counts
    /// and not held back now.
    pub moved: Vec<(Measure, u64)>,
}

impl Found {
    /// Its word without a space, the part and the reason: `card0/gt0:pl1`,
    /// `core/0-1:thermal`.
    #[must_use]
    pub fn word(&self) -> String {
        format!("{}:{}", self.part, self.reason.word())
    }
}

/// For a person: `card0/gt0 pl1 (power) now`, `core/0-1 thermal (thermal)
/// 3 events, 8 ms`.
impl fmt::Display for Found {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.part, self.reason.word())?;
        if let Some(limit) = self.reason.limit() {
            write!(formatter, " ({})", limit.word())?;
        }
        if self.moved.is_empty() {
            return formatter.write_str(" now");
        }
        let moved: Vec<String> = self
            .moved
            .iter()
            .map(|(measure, by)| match (measure, by) {
                (Measure::Events, 1) => "1 event".to_owned(),
                _ => format!("{by} {}", measure.word()),
            })
            .collect();
        write!(formatter, " {}", moved.join(", "))
    }
}

/// What the machine's GPUs and processors said of their throttling at one
/// reading.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Throttling {
    /// Each part held back now, and why, in the parts' order.
    pub held: Vec<Held>,
    /// Each count a part keeps, in the parts' order.
    pub counts: Vec<Count>,
    /// Each part that said nothing, and why.
    pub unsaid: Vec<Unsaid>,
}

/// Which GPUs a reading asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpus<'a> {
    /// Every one the kernel shows: what a diagnosis shows.
    Every,
    /// The one of this card alone, `card0`: the compositor's, which draws
    /// on it.
    Card(&'a str),
    /// None: the processors alone, as the hardware harness's `thermal`
    /// claim counts them.
    Unasked,
}

impl Throttling {
    /// What the machine whose root is `root` says: the GPUs' `gpus` asks,
    /// and every processor's. A file that cannot be read leaves its part
    /// [`Silence::Unread`], and the rest is read.
    #[must_use]
    pub fn of(root: &Path, gpus: Gpus<'_>) -> Self {
        let mut throttling = Self::default();
        throttling.read_gpus(root, gpus);
        throttling.read_processors(root);
        throttling.held.sort();
        throttling.counts.sort();
        throttling.unsaid.sort();
        throttling
    }

    /// What held a part back since `earlier`: each reason held now, and
    /// each whose counts moved since -- a count `earlier` did not have
    /// tells nothing --, a reason once, in the parts' order.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Vec<Found> {
        let mut found: BTreeMap<(Part, Reason), Vec<(Measure, u64)>> = BTreeMap::new();
        for held in &self.held {
            found.insert((held.part.clone(), held.reason), Vec::new());
        }
        for count in &self.counts {
            let before = earlier.counts.iter().find(|before| {
                before.part == count.part
                    && before.reason == count.reason
                    && before.measure == count.measure
            });
            let Some(by) = before
                .and_then(|before| count.value.checked_sub(before.value))
                .filter(|by| *by > 0)
            else {
                continue;
            };
            let key = (count.part.clone(), count.reason);
            if !self
                .held
                .iter()
                .any(|held| (&held.part, held.reason) == (&key.0, key.1))
            {
                found.entry(key).or_default().push((count.measure, by));
            }
        }
        found
            .into_iter()
            .map(|((part, reason), moved)| Found {
                part,
                reason,
                moved,
            })
            .collect()
    }

    /// Reads the GPUs under `root` that `gpus` asks.
    fn read_gpus(&mut self, root: &Path, gpus: Gpus<'_>) {
        let cards = root.join(CARDS);
        let names = match gpus {
            Gpus::Unasked => return,
            Gpus::Card(card) => vec![card.to_owned()],
            Gpus::Every => match numbered(&cards, "card") {
                Ok(names) => names,
                Err(unread) => {
                    self.unread(Part::Gpus, &unread);
                    return;
                }
            },
        };
        for name in names {
            let at = cards.join(&name);
            if let Err(unread) = self.read_gpu(&at, &name) {
                self.unread(
                    Part::Gpu {
                        card: name,
                        unit: None,
                    },
                    &unread,
                );
            }
        }
    }

    /// Reads the GPU of the card `name` at `at`.
    fn read_gpu(&mut self, at: &Path, name: &str) -> Result<(), Unread> {
        let gpu = |unit: Option<String>| Part::Gpu {
            card: name.to_owned(),
            unit,
        };
        let status_at = at.join("device/power/runtime_status");
        if let Some(said) = text(&status_at)? {
            let asleep = crate::sysfs::runtime_status(&said)
                .ok_or_else(|| malformed(&status_at, &said))?
                .is_asleep();
            if asleep {
                self.unsaid.push(Unsaid {
                    part: gpu(None),
                    silence: Silence::Asleep,
                });
                return Ok(());
            }
        }
        let mut said = false;
        // i915: each graphics tile's reasons, `gt/gt<n>/throttle_reason_*`.
        for unit in numbered(&at.join("gt"), "gt")? {
            said |= self.read_intel(
                &at.join("gt").join(&unit),
                "throttle_reason_",
                gpu(Some(unit)),
            )?;
        }
        // xe: `device/tile<n>/gt<n>/freq0/throttle/`.
        let device = at.join("device");
        for tile in numbered(&device, "tile")? {
            for unit in numbered(&device.join(&tile), "gt")? {
                let throttle = device.join(&tile).join(&unit).join("freq0/throttle");
                said |=
                    self.read_intel(&throttle, "reason_", gpu(Some(format!("{tile}/{unit}"))))?;
            }
        }
        // amdgpu.
        said |= self.read_metrics(&device.join("gpu_metrics"), gpu(None))?;
        if !said {
            self.unsaid.push(Unsaid {
                part: gpu(None),
                silence: Silence::Unsaid,
            });
        }
        Ok(())
    }

    /// Reads an Intel GPU's unit `part` at `at`, whose reasons' files are
    /// named `prefix` and the reason; whether it says its status.
    fn read_intel(&mut self, at: &Path, prefix: &str, part: Part) -> Result<bool, Unread> {
        let status_name = if prefix == "reason_" {
            "status".to_owned()
        } else {
            format!("{prefix}status")
        };
        let Some(status) = switch(&at.join(status_name))? else {
            return Ok(false);
        };
        let mut named = false;
        for (file, reason) in INTEL {
            if switch(&at.join(format!("{prefix}{file}")))? == Some(true) {
                named = true;
                self.held.push(Held {
                    part: part.clone(),
                    reason,
                });
            }
        }
        if status && !named {
            self.held.push(Held {
                part,
                reason: Reason::UNNAMED,
            });
        }
        Ok(true)
    }

    /// Reads an AMD GPU's `gpu_metrics` at `at`, of `part`; whether it has
    /// them.
    fn read_metrics(&mut self, at: &Path, part: Part) -> Result<bool, Unread> {
        // A GPU that went to sleep since its runtime status was read is
        // refused by amdgpu with EPERM, and said unread with it.
        let Some(read) = bytes(at)? else {
            return Ok(false);
        };
        match gpu_metrics::read(&read) {
            Ok(gpu_metrics::Said::Status { own, independent }) => {
                let reasons = match (independent, own) {
                    (Some(bits), _) => gpu_metrics::reasons(bits),
                    (None, Some(bits)) if bits != 0 => vec![Reason::FIRMWARE],
                    (None, _) => Vec::new(),
                };
                self.held.extend(reasons.into_iter().map(|reason| Held {
                    part: part.clone(),
                    reason,
                }));
            }
            Ok(gpu_metrics::Said::Residencies(residencies)) => {
                self.counts
                    .extend(residencies.into_iter().map(|(reason, value)| Count {
                        part: part.clone(),
                        reason,
                        measure: Measure::Residency,
                        value: u64::from(value),
                    }));
            }
            Ok(gpu_metrics::Said::Unknown { format, content }) => self.unsaid.push(Unsaid {
                part,
                silence: Silence::Revision { format, content },
            }),
            Err(error) => self.unsaid.push(Unsaid {
                part,
                silence: Silence::Unread(format!(
                    "{} is no metrics table: {}",
                    at.display(),
                    atomos_error::said(&error)
                )),
            }),
        }
        Ok(true)
    }

    /// Reads the processors' counts under `root`, each once for its core or
    /// package.
    fn read_processors(&mut self, root: &Path) {
        let processors = root.join(PROCESSORS);
        let names = match numbered(&processors, "cpu") {
            Ok(names) => names,
            Err(unread) => {
                self.unread(Part::Processors, &unread);
                return;
            }
        };
        let mut largest: BTreeMap<(Part, Reason, Measure), u64> = BTreeMap::new();
        let mut counted = false;
        for name in names {
            let at = processors.join(&name);
            // Only a directory that is not there is one the kernel does
            // not write: one that cannot be looked at is said unread.
            let counts = at.join("thermal_throttle");
            match std::fs::metadata(&counts) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    self.unread(
                        Part::Processors,
                        &Unread::File {
                            path: counts,
                            source,
                        },
                    );
                    counted = true;
                    continue;
                }
            }
            counted = true;
            if let Err(unread) = read_processor(&at, &name, &mut largest) {
                self.unread(Part::Processors, &unread);
            }
        }
        if !counted {
            self.unsaid.push(Unsaid {
                part: Part::Processors,
                silence: Silence::Unsaid,
            });
        }
        self.counts.extend(
            largest
                .into_iter()
                .map(|((part, reason, measure), value)| Count {
                    part,
                    reason,
                    measure,
                    value,
                }),
        );
    }

    /// `part` could not be read, as `unread` says.
    fn unread(&mut self, part: Part, unread: &Unread) {
        self.unsaid.push(Unsaid {
            part,
            silence: Silence::Unread(atomos_error::said(unread)),
        });
    }
}

/// Reads the processor `name` at `at` into `largest`: each of its counts,
/// the largest kept for its core and its package.
fn read_processor(
    at: &Path,
    name: &str,
    largest: &mut BTreeMap<(Part, Reason, Measure), u64>,
) -> Result<(), Unread> {
    let number = name.trim_start_matches("cpu");
    let listed = |list: &str| -> Result<String, Unread> {
        let list_at = at.join("topology").join(list);
        Ok(match text(&list_at)? {
            Some(said) => {
                crate::cpulist::read(&said).map_err(|_| malformed(&list_at, &said))?;
                said.trim_end_matches('\n').to_owned()
            }
            None => number.to_owned(),
        })
    };
    let core = Part::Core(listed("core_cpus_list")?);
    let package = Part::Package(listed("package_cpus_list")?);
    // Every count read before any is kept: a processor with one file that
    // does not read is left out whole, never counted in part.
    let mut read = Vec::with_capacity(PROCESSOR_COUNTS.len());
    for (file, of_package, reason, measure) in PROCESSOR_COUNTS {
        let count_at = at.join("thermal_throttle").join(file);
        let Some(said) = text(&count_at)? else {
            continue;
        };
        let value = crate::sysfs::count(&said).ok_or_else(|| malformed(&count_at, &said))?;
        let part = if of_package { &package } else { &core };
        read.push(((part.clone(), reason, measure), value));
    }
    for (key, value) in read {
        let kept = largest.entry(key).or_default();
        *kept = (*kept).max(value);
    }
    Ok(())
}

/// The text of the file at `path`; none where there is none.
fn text(path: &Path) -> Result<Option<String>, Unread> {
    bytes(path)?
        .map(|read| {
            String::from_utf8(read)
                .map_err(|not| malformed(path, &String::from_utf8_lossy(not.as_bytes())))
        })
        .transpose()
}

/// What the switch at `path` says; none where there is no file.
fn switch(path: &Path) -> Result<Option<bool>, Unread> {
    text(path)?
        .map(|said| crate::sysfs::switch(&said).ok_or_else(|| malformed(path, &said)))
        .transpose()
}

/// The names in `directory` that are `prefix` and a number, in the
/// numbers' order; none where it is not there.
fn numbered(directory: &Path, prefix: &str) -> Result<Vec<String>, Unread> {
    let mut names: Vec<(u32, String)> = entries(directory, true)?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .filter_map(|name| {
            let number = name.strip_prefix(prefix)?;
            let canonical = !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && (number == "0" || !number.starts_with('0'));
            canonical
                .then(|| number.parse().ok())
                .flatten()
                .map(|number| (number, name))
        })
        .collect();
    names.sort();
    Ok(names.into_iter().map(|(_, name)| name).collect())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Count, Found, Gpus, Held, Limit, Measure, Part, Reason, Silence, Throttling, Unsaid,
    };
    use crate::gpu_metrics::LAYOUTS;

    /// Writes `contents` at `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, contents: impl AsRef<[u8]>) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::write(at, contents).expect("written");
    }

    fn gpu(card: &str, unit: Option<&str>) -> Part {
        Part::Gpu {
            card: card.to_owned(),
            unit: unit.map(ToOwned::to_owned),
        }
    }

    fn intel(word: &str) -> Reason {
        super::INTEL
            .iter()
            .find(|(_, reason)| reason.word() == word)
            .map(|(_, reason)| *reason)
            .expect("a reason of Intel's")
    }

    /// An Intel processor of two cores of two threads each in one package,
    /// as `therm_throt.c` shows it with power limit notifications off (no
    /// `*_power_limit_count`), its counts `[core 0-1, core 2-3, package]`
    /// in events and milliseconds -- the same under each thread of a core
    /// and each processor of the package, as each counts them on its own
    /// interrupt.
    fn processors(root: &Path, counts: [(u64, u64); 3]) {
        for (cpu, core) in [(0, "0-1"), (1, "0-1"), (2, "2-3"), (3, "2-3")] {
            let at = format!("sys/devices/system/cpu/cpu{cpu}");
            put(
                root,
                &format!("{at}/topology/core_cpus_list"),
                format!("{core}\n"),
            );
            put(root, &format!("{at}/topology/package_cpus_list"), "0-3\n");
            let (events, ms) = counts[cpu / 2];
            let throttle = format!("{at}/thermal_throttle");
            put(
                root,
                &format!("{throttle}/core_throttle_count"),
                format!("{events}\n"),
            );
            put(
                root,
                &format!("{throttle}/core_throttle_max_time_ms"),
                "2\n",
            );
            put(
                root,
                &format!("{throttle}/core_throttle_total_time_ms"),
                format!("{ms}\n"),
            );
            let (events, ms) = counts[2];
            put(
                root,
                &format!("{throttle}/package_throttle_count"),
                format!("{events}\n"),
            );
            put(
                root,
                &format!("{throttle}/package_throttle_total_time_ms"),
                format!("{ms}\n"),
            );
        }
        // What else the kernel lists there, which names no processor.
        put(root, "sys/devices/system/cpu/online", "0-3\n");
        std::fs::create_dir_all(root.join("sys/devices/system/cpu/cpufreq")).expect("made");
        std::fs::create_dir_all(root.join("sys/devices/system/cpu/cpuidle")).expect("made");
    }

    /// An i915 GPU, `card0`, awake, its render tile `gt0` held back by
    /// `held` and its media tile `gt1` by nothing, as
    /// `intel_gt_sysfs_pm.c` writes each reason: `%u\n` of whether it
    /// holds; with a connector beside it, as the kernel lists one.
    fn i915(root: &Path, held: &[&str]) {
        put(
            root,
            "sys/class/drm/card0/device/power/runtime_status",
            "active\n",
        );
        for unit in ["gt0", "gt1"] {
            let at = format!("sys/class/drm/card0/gt/{unit}");
            let status = unit == "gt0" && !held.is_empty();
            put(
                root,
                &format!("{at}/throttle_reason_status"),
                format!("{}\n", u8::from(status)),
            );
            for reason in [
                "pl1",
                "pl2",
                "pl4",
                "thermal",
                "prochot",
                "ratl",
                "vr_thermalert",
                "vr_tdc",
            ] {
                let on = unit == "gt0" && held.contains(&reason);
                put(
                    root,
                    &format!("{at}/throttle_reason_{reason}"),
                    format!("{}\n", u8::from(on)),
                );
            }
            put(root, &format!("{at}/rps_cur_freq_mhz"), "700\n");
        }
        put(root, "sys/class/drm/card0-eDP-1/status", "connected\n");
    }

    /// A table of `gpu_metrics` of the revision `format`.`content`, every
    /// field all ones as amdgpu begins one, then `fields` -- each an
    /// offset and its bytes -- written.
    fn metrics(format: u8, content: u8, fields: &[(usize, &[u8])]) -> Vec<u8> {
        let size = LAYOUTS
            .iter()
            .find(|layout| (layout.format, layout.content) == (format, content))
            .map_or(1024, |layout| layout.size);
        let mut bytes = vec![0xff; usize::from(size)];
        bytes[..2].copy_from_slice(&size.to_le_bytes());
        bytes[2] = format;
        bytes[3] = content;
        for (at, field) in fields {
            bytes[*at..*at + field.len()].copy_from_slice(field);
        }
        bytes
    }

    /// Requirement: M7.83 -- an Intel laptop's GPU says each reason that
    /// holds a tile back now, and its processors each count once per core
    /// and per package. Technique: a tree as the kernel lays it out, laid
    /// from Linux's sources at a79543c10b (2026-12-25) -- no capture of a
    /// throttling machine is at hand: the test laptop is QA's, and the
    /// build machines show neither file. Oracle: `intel_gt_sysfs_pm.c`'s
    /// `throttle_reason_*`, `therm_throt.c`'s counts, decision 0263's
    /// count once per core.
    #[test]
    fn an_intel_laptop_says_what_holds_its_gpu_back_and_counts_each_core_once() {
        let root = tempfile::tempdir().expect("a directory");
        i915(root.path(), &["pl1", "thermal"]);
        processors(root.path(), [(167, 12), (0, 0), (31, 55)]);
        let read = Throttling::of(root.path(), Gpus::Every);
        assert_eq!(
            read.held,
            [
                Held {
                    part: gpu("card0", Some("gt0")),
                    reason: intel("pl1")
                },
                Held {
                    part: gpu("card0", Some("gt0")),
                    reason: intel("thermal")
                },
            ]
        );
        let counted: Vec<(String, &str, Measure, u64)> = read
            .counts
            .iter()
            .map(|count| {
                (
                    count.part.to_string(),
                    count.reason.word(),
                    count.measure,
                    count.value,
                )
            })
            .collect();
        assert_eq!(
            counted,
            [
                ("core/0-1".to_owned(), "thermal", Measure::Events, 167),
                ("core/0-1".to_owned(), "thermal", Measure::Milliseconds, 12),
                ("core/2-3".to_owned(), "thermal", Measure::Events, 0),
                ("core/2-3".to_owned(), "thermal", Measure::Milliseconds, 0),
                ("package/0-3".to_owned(), "thermal", Measure::Events, 31),
                (
                    "package/0-3".to_owned(),
                    "thermal",
                    Measure::Milliseconds,
                    55
                ),
            ]
        );
        assert_eq!(read.unsaid, []);
        assert_eq!(intel("pl1").limit(), Some(Limit::Power));
        assert_eq!(intel("thermal").limit(), Some(Limit::Thermal));
    }

    /// Requirement: M7.83 -- an xe GPU says its reasons per tile and
    /// unit, a status set with no reason known said as unnamed. Technique:
    /// a tree as xe lays it out under the PCI device. Oracle:
    /// `xe_gt_throttle.c`: `status`, `reasons`, `reason_*` under
    /// `freq0/throttle/`.
    #[test]
    fn an_xe_gpu_says_its_reasons_per_tile_and_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let device = "sys/class/drm/card1/device";
        put(
            root.path(),
            &format!("{device}/power/runtime_status"),
            "active\n",
        );
        let render = format!("{device}/tile0/gt0/freq0/throttle");
        put(root.path(), &format!("{render}/status"), "1\n");
        put(root.path(), &format!("{render}/reasons"), "pl2 prochot \n");
        for (reason, on) in [
            ("pl1", 0),
            ("pl2", 1),
            ("pl4", 0),
            ("thermal", 0),
            ("prochot", 1),
        ] {
            put(
                root.path(),
                &format!("{render}/reason_{reason}"),
                format!("{on}\n"),
            );
        }
        // The media unit: held back by a bit none of its files names.
        let media = format!("{device}/tile0/gt1/freq0/throttle");
        put(root.path(), &format!("{media}/status"), "1\n");
        put(root.path(), &format!("{media}/reason_pl1"), "0\n");
        // A tile without throttling's files says nothing more.
        std::fs::create_dir_all(root.path().join(format!("{device}/tile1/gt2/freq0")))
            .expect("made");
        let read = Throttling::of(root.path(), Gpus::Every);
        assert_eq!(
            read.held,
            [
                Held {
                    part: gpu("card1", Some("tile0/gt0")),
                    reason: intel("pl2")
                },
                Held {
                    part: gpu("card1", Some("tile0/gt0")),
                    reason: intel("prochot")
                },
                Held {
                    part: gpu("card1", Some("tile0/gt1")),
                    reason: Reason::UNNAMED
                },
            ]
        );
        assert_eq!(
            read.unsaid,
            [Unsaid {
                part: Part::Processors,
                silence: Silence::Unsaid
            }]
        );
    }

    /// Requirement: M7.83 -- AMD GPUs say their throttling by their
    /// metrics' revision: the status now, the residencies that move, or a
    /// revision not known said as such; a GPU asleep is not asked, a
    /// virtual one says nothing, and metrics that do not read are said.
    /// Technique: one card of each kind. Oracle: `gpu_metrics`' layouts
    /// (the compiler's offsets), `amdgpu_pm_get_access_if_active`.
    #[test]
    fn amd_gpus_say_their_throttling_by_their_metrics_revision() {
        let root = tempfile::tempdir().expect("a directory");
        let at = |card: &str, file: &str| format!("sys/class/drm/{card}/device/{file}");
        // A Navi 2x: hot at its hotspot and at its power limit.
        let navi = metrics(1, 3, &[(112, &((1_u64 << 36) | 1).to_le_bytes())]);
        put(root.path(), &at("card0", "gpu_metrics"), navi);
        // A Renoir of revision 2.1: its firmware's own bits alone, a limit
        // of heat or power its chip does not say which.
        put(
            root.path(),
            &at("card1", "gpu_metrics"),
            metrics(2, 1, &[(108, &4_u32.to_le_bytes())]),
        );
        // A newer APU's residencies.
        put(
            root.path(),
            &at("card2", "gpu_metrics"),
            metrics(3, 0, &[(232, &90_u32.to_le_bytes())]),
        );
        put(root.path(), &at("card3", "gpu_metrics"), metrics(1, 6, &[]));
        put(root.path(), &at("card4", "gpu_metrics"), [4, 0]);
        // Asleep: its metrics are not read, whatever they would say.
        put(
            root.path(),
            &at("card5", "power/runtime_status"),
            "suspended\n",
        );
        put(root.path(), &at("card5", "gpu_metrics"), [0]);
        // virtio-gpu: no file of throttling at all.
        put(
            root.path(),
            &at("card6", "power/runtime_status"),
            "unsupported\n",
        );
        // A Renoir whose own bits are all clear, and one that does not say
        // them (all ones): neither is held back by anything.
        put(
            root.path(),
            &at("card7", "gpu_metrics"),
            metrics(2, 1, &[(108, &0_u32.to_le_bytes())]),
        );
        put(root.path(), &at("card8", "gpu_metrics"), metrics(2, 1, &[]));
        // A processor that counts nothing -- AMD's: skipped, and the
        // processors said silent.
        put(
            root.path(),
            "sys/devices/system/cpu/cpu0/topology/core_cpus_list",
            "0\n",
        );
        let read = Throttling::of(root.path(), Gpus::Every);
        let navi = gpu("card0", None);
        assert_eq!(
            read.held,
            [
                Held {
                    part: navi.clone(),
                    reason: Reason::new("ppt0", Some(Limit::Power))
                },
                Held {
                    part: navi,
                    reason: Reason::new("temp-hotspot", Some(Limit::Thermal))
                },
                Held {
                    part: gpu("card1", None),
                    reason: Reason::FIRMWARE
                },
            ]
        );
        assert_eq!(
            read.counts,
            [Count {
                part: gpu("card2", None),
                reason: Reason::new("spl", Some(Limit::Power)),
                measure: Measure::Residency,
                value: 90
            }]
        );
        let unsaid: Vec<String> = read.unsaid.iter().map(ToString::to_string).collect();
        let short = root.path().join(at("card4", "gpu_metrics"));
        assert_eq!(
            unsaid,
            [
                "card3: metrics of revision 1.6, which atomos does not read".to_owned(),
                format!(
                    "card4: {} is no metrics table: 2 bytes are shorter than a metrics table's header",
                    short.display()
                ),
                "card5: asleep, and not woken to be asked".to_owned(),
                "card6: nothing said of its throttling".to_owned(),
                "processors: nothing said of its throttling".to_owned(),
            ]
        );
    }

    /// Requirement: M7.83 -- a card named is the only GPU read: the
    /// compositor asks of the one it draws on. Technique: two cards, one
    /// named. Oracle: the tree.
    #[test]
    fn a_card_named_is_the_only_gpu_read() {
        let root = tempfile::tempdir().expect("a directory");
        i915(root.path(), &["pl4"]);
        put(
            root.path(),
            "sys/class/drm/card1/device/gpu_metrics",
            metrics(1, 3, &[(112, &1_u64.to_le_bytes())]),
        );
        let mine = Throttling::of(root.path(), Gpus::Card("card1"));
        assert_eq!(
            mine.held,
            [Held {
                part: gpu("card1", None),
                reason: Reason::new("ppt0", Some(Limit::Power))
            }]
        );
        // A card named that is not there says nothing.
        let gone = Throttling::of(root.path(), Gpus::Card("card7"));
        assert_eq!(gone.held, []);
        assert!(gone.unsaid.contains(&Unsaid {
            part: gpu("card7", None),
            silence: Silence::Unsaid
        }));
        // The processors alone, no GPU asked.
        let processors = Throttling::of(root.path(), Gpus::Unasked);
        assert_eq!(
            processors,
            Throttling {
                held: vec![],
                counts: vec![],
                unsaid: vec![Unsaid {
                    part: Part::Processors,
                    silence: Silence::Unsaid
                }],
            }
        );
    }

    /// Requirement: M7.83 -- what held a part back between two readings is
    /// each reason held now and each whose counts moved, a reason once;
    /// a count the earlier reading lacks tells nothing. Technique: two
    /// readings of one tree. Oracle: the counts' differences.
    #[test]
    fn what_held_a_part_back_since_is_a_reason_held_now_or_a_count_that_moved() {
        let root = tempfile::tempdir().expect("a directory");
        i915(root.path(), &[]);
        processors(root.path(), [(10, 4), (5, 1), (2, 2)]);
        let earlier = Throttling::of(root.path(), Gpus::Every);
        assert_eq!(earlier.since(&earlier), []);
        i915(root.path(), &["vr_tdc"]);
        processors(root.path(), [(13, 12), (5, 1), (2, 3)]);
        let now = Throttling::of(root.path(), Gpus::Every);
        let found = now.since(&earlier);
        assert_eq!(
            found,
            [
                Found {
                    part: gpu("card0", Some("gt0")),
                    reason: intel("vr-tdc"),
                    moved: vec![]
                },
                Found {
                    part: Part::Core("0-1".to_owned()),
                    reason: Reason::PROCESSOR_THERMAL,
                    moved: vec![(Measure::Events, 3), (Measure::Milliseconds, 8)]
                },
                Found {
                    part: Part::Package("0-3".to_owned()),
                    reason: Reason::PROCESSOR_THERMAL,
                    moved: vec![(Measure::Milliseconds, 1)]
                },
            ]
        );
        let words: Vec<String> = found.iter().map(Found::word).collect();
        assert_eq!(
            words,
            [
                "card0/gt0:vr-tdc",
                "core/0-1:thermal",
                "package/0-3:thermal"
            ]
        );
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "card0/gt0 vr-tdc (power) now",
                "core/0-1 thermal (thermal) 3 events, 8 ms",
                "package/0-3 thermal (thermal) 1 ms",
            ]
        );
        // A reason of neither limit is said without one.
        let unnamed = Found {
            part: gpu("card0", Some("gt0")),
            reason: Reason::UNNAMED,
            moved: vec![],
        };
        assert_eq!(unnamed.to_string(), "card0/gt0 unnamed now");
        let once = Found {
            part: Part::Core("0-1".to_owned()),
            reason: Reason::PROCESSOR_THERMAL,
            moved: vec![(Measure::Events, 1), (Measure::Milliseconds, 1)],
        };
        assert_eq!(once.to_string(), "core/0-1 thermal (thermal) 1 event, 1 ms");
        // Against a reading that counted nothing -- one that failed, or a
        // machine just started -- only what holds now is found.
        assert_eq!(now.since(&Throttling::default()).len(), 1);
        // A reason held now is said once, now, though its counts moved.
        let mut held = now.clone();
        held.held.push(Held {
            part: Part::Core("0-1".to_owned()),
            reason: Reason::PROCESSOR_THERMAL,
        });
        assert!(held.since(&earlier).contains(&Found {
            part: Part::Core("0-1".to_owned()),
            reason: Reason::PROCESSOR_THERMAL,
            moved: vec![]
        }));
    }

    /// Requirement: M7.83 -- a file that does not say what the kernel
    /// writes leaves its part unread, said with the file, and the rest is
    /// read; a processor whose topology says nothing is a core and a
    /// package by itself. Technique: one malformed file of each kind.
    /// Oracle: decision 0263's processor alone; the kernel's formats.
    #[test]
    fn a_file_that_does_not_read_is_said_and_the_rest_is_read() {
        let root = tempfile::tempdir().expect("a directory");
        i915(root.path(), &["ratl"]);
        put(
            root.path(),
            "sys/class/drm/card0/gt/gt1/throttle_reason_pl2",
            "yes\n",
        );
        put(
            root.path(),
            "sys/class/drm/card2/device/power/runtime_status",
            "dozing\n",
        );
        put(
            root.path(),
            "sys/class/drm/card3/gt/gt0/throttle_reason_status",
            b"\xff\n",
        );
        put(
            root.path(),
            "sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_count",
            "5\n",
        );
        put(
            root.path(),
            "sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_total_time_ms",
            "-1\n",
        );
        put(
            root.path(),
            "sys/devices/system/cpu/cpu1/thermal_throttle/package_throttle_count",
            "4\n",
        );
        put(
            root.path(),
            "sys/devices/system/cpu/cpu2/topology/core_cpus_list",
            "3-2\n",
        );
        std::fs::create_dir_all(
            root.path()
                .join("sys/devices/system/cpu/cpu2/thermal_throttle"),
        )
        .expect("made");
        // A directory of counts that cannot be looked at (a link to
        // itself, as EACCES or EIO would be): said, never skipped as one
        // the kernel does not write.
        std::fs::create_dir_all(root.path().join("sys/devices/system/cpu/cpu3")).expect("made");
        std::os::unix::fs::symlink(
            "thermal_throttle",
            root.path()
                .join("sys/devices/system/cpu/cpu3/thermal_throttle"),
        )
        .expect("linked");
        let read = Throttling::of(root.path(), Gpus::Every);
        // The tile read before the file that did not is kept; processor 0,
        // whose count read before its time did not, is left out whole.
        assert_eq!(
            read.held,
            [Held {
                part: gpu("card0", Some("gt0")),
                reason: intel("ratl")
            }]
        );
        assert_eq!(
            read.counts,
            [Count {
                part: Part::Package("1".to_owned()),
                reason: Reason::PROCESSOR_THERMAL,
                measure: Measure::Events,
                value: 4
            }]
        );
        let at = |path: &str| root.path().join(path).display().to_string();
        let unsaid: Vec<String> = read.unsaid.iter().map(ToString::to_string).collect();
        assert_eq!(
            unsaid,
            [
                format!(
                    "card0: {} says \"yes\\n\", which is not what the kernel writes there",
                    at("sys/class/drm/card0/gt/gt1/throttle_reason_pl2")
                ),
                format!(
                    "card2: {} says \"dozing\\n\", which is not what the kernel writes there",
                    at("sys/class/drm/card2/device/power/runtime_status")
                ),
                format!(
                    "card3: {} says \"\u{fffd}\\n\", which is not what the kernel writes there",
                    at("sys/class/drm/card3/gt/gt0/throttle_reason_status")
                ),
                format!(
                    "processors: {} says \"-1\\n\", which is not what the kernel writes there",
                    at("sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_total_time_ms")
                ),
                format!(
                    "processors: {} says \"3-2\\n\", which is not what the kernel writes there",
                    at("sys/devices/system/cpu/cpu2/topology/core_cpus_list")
                ),
                format!(
                    "processors: {} cannot be read: Too many levels of symbolic links (os error 40)",
                    at("sys/devices/system/cpu/cpu3/thermal_throttle")
                ),
            ]
        );
    }

    /// Requirement: M7.83 -- a machine whose kernel shows no GPU and no
    /// processor says so, and a directory that cannot be listed is said.
    /// Technique: boundary: an empty root, a file where a directory is.
    /// Oracle: the tree.
    #[test]
    fn a_machine_without_either_says_so() {
        let root = tempfile::tempdir().expect("a directory");
        let read = Throttling::of(root.path(), Gpus::Every);
        assert_eq!(
            read,
            Throttling {
                held: vec![],
                counts: vec![],
                unsaid: vec![Unsaid {
                    part: Part::Processors,
                    silence: Silence::Unsaid
                }],
            }
        );
        put(root.path(), "sys/class/drm", "not a directory");
        put(root.path(), "sys/devices/system/cpu", "not a directory");
        let read = Throttling::of(root.path(), Gpus::Every);
        let parts: Vec<&Part> = read.unsaid.iter().map(|unsaid| &unsaid.part).collect();
        assert_eq!(parts, [&Part::Processors, &Part::Gpus]);
        let causes: Vec<String> = read.unsaid.iter().map(ToString::to_string).collect();
        assert_eq!(
            causes,
            [
                format!(
                    "processors: {} cannot be read: Not a directory (os error 20)",
                    root.path().join("sys/devices/system/cpu").display()
                ),
                format!(
                    "gpus: {} cannot be read: Not a directory (os error 20)",
                    root.path().join("sys/class/drm").display()
                ),
            ],
            "the cause under a file that does not read is kept"
        );
        assert_eq!(Part::Gpus.to_string(), "gpus");
        let parts = [
            Part::Core("0-1".to_owned()),
            Part::Package("0-11".to_owned()),
            gpu("card0", None),
            Part::Processors,
            Part::Gpus,
        ];
        let processors: Vec<Option<&str>> = parts.iter().map(Part::processors).collect();
        assert_eq!(processors, [Some("0-1"), Some("0-11"), None, None, None]);
        assert_eq!(
            [Measure::Events, Measure::Milliseconds, Measure::Residency].map(Measure::word),
            ["events", "ms", "residency"]
        );
        assert_eq!(Limit::Power.word(), "power");
        assert_eq!(Limit::Either.word(), "thermal-or-power");
    }
}
