// SPDX-License-Identifier: Apache-2.0

//! `app-memory`: each app of the kit, alone in the person's session on a
//! machine with a GPU, holds no more memory than its budget -- R22.9's
//! 150 MiB of proportional set size, the GPU path's (Q-656's recommended
//! answer (a)) -- started cold and started warm (the desktop's rulebook
//! R16.3, R22.7, R22.9 and R20.1; roadmap M0.142; the escape ESC-2;
//! measurement 0396).
//!
//! **What is measured** is what the desktop's QEMU test measures of an app
//! (measurement 0186, `memory_budgets.rs`), on the GPU the QEMU machine
//! lacks: the proportional set size of every process of the app's unit,
//! `app-<id>.service` -- its own process the unit's main process, which
//! runs the app's program -- once it has drawn and settled, alone among the
//! kit's apps. On the GPU, "drawn" is read from the kernel's count of the
//! work the GPU's render engine ran for the app's own process
//! (`drm-usage-stats`, the `gpu` claim's reader), and "settled" from its
//! unit's processor time: a second in which the unit spent at most
//! [`SETTLED`] of it. Each app is started by its person's own manager
//! ([`crate::manager`]), as its desktop entry starts it, and stopped after
//! each start; a cold start follows the kernel's clean page cache dropped
//! (`/proc/sys/vm/drop_caches`) -- which evicts no page a process maps, so
//! that GTK's, Mesa's and glib's libraries, mapped by the compositor and
//! the shell's parts, stay; cold is the app's own files alone -- and a warm
//! one follows the app's own start before it.
//!
//! **The noise model** (R22.7) is CONTRIBUTING §5d rule 45's judgement of
//! the median ([`atomos_statistics::BudgetSequence::median_of_runs`]):
//! after each start, the 99 % confidence sequence of the starts' median,
//! decided within the first time it lies wholly at the budget or below it
//! and beyond the first time it lies wholly above it -- each wrongly in at
//! most half a per cent of series however many starts are looked at
//! (measurement 0482); where it holds the budget at the most starts
//! (forty-five, or `--samples`), the median judges it, said undecided --
//! never as proven. Ten starts all on one side are the fewest that
//! decide. A start during which the
//! machine's tasks stalled on memory (`/proc/pressure/memory`) -- reclaim
//! or refaults, which take pages from the processes it reads -- is taken
//! again and never judged; one series stalled as often as it may run ends
//! without a decision, which is no pass.
//!
//! **What it refuses to measure:** without a session -- no process runs
//! the compositor -- or with the sessions of more than one person, the
//! claim is unmet. The renderer the session draws with is read next, by
//! the `renderer` claim ([`super::renderer`]). Where it does not hold, a
//! measurement would be of the wrong renderer: a machine with no GPU, or
//! with one whose driver's render engine the `gpu` claim's reader does
//! not know, leaves the claim unmet -- R22.9's bound is the GPU path's,
//! answered on a machine whose GPU's work is read -- and a session drawn
//! in software on a machine with a GPU, or one whose renderer is not
//! proven, makes it invalid. An app whose own process ran no work on the
//! GPU's render engine within [`DRAWN_WITHIN`] draws in software on a
//! machine with a GPU, against R20.1: its memory is a software
//! rasteriser's, not judged, and the claim fails. A kit app already
//! running -- the person's own, before the claim or started by her
//! between two of its starts, each start looks -- leaves the claim unmet
//! and is never stopped.
//!
//! **What it does not measure:** each app is started without a document,
//! where R22.9 names a typical one; and the time to an app's first frame,
//! R16.3's and R22.9's start, is not measured here: it waits for the
//! compositor's first-presentation line (measurement 0396, deferrals).
//!
//! **Interim:** the apps are units of the person's own manager, reached
//! on its private socket, until block appunits (M22.238) makes each a
//! unit of the system's manager ([`apps_slice`]).
//!
//! The budgets are the harness's table, `data/budgets`, in the columns of
//! atomos's one table of budgets ([`budgets`]).

use std::fmt::Write as _;
use std::time::Duration;

use atomos_programs::Role;
use atomos_statistics::{BudgetSequence, FEWEST_RUNS, MOST_RUNS, Standing};

use super::gpu;
use super::renderer;
use crate::command::Settings;
use crate::machine::Machine;
use crate::manager::{Manager, Units};
use crate::memory;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The claim's word.
pub const CLAIM: &str = "app-memory";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 7] = [
    "R22.9", "R16.3", "R22.7", "R20.1", "M0.142", "ESC-2", "0396",
];

/// The harness's budgets, in the columns of atomos's one table of them.
pub const BUDGETS: &str = include_str!("../../data/budgets");

/// R22.9's bound of an app's proportional set size, in KiB: no budget of
/// the table is looser.
pub const R22_9: u64 = 150 * 1024;

/// The longest an app's own process is given to run work on the GPU's
/// render engine after its unit's start: a liveness bound, a hundred times
/// the laptop's first frame of an app (measurement 0103's 0.3 s), past
/// which it draws in software.
pub const DRAWN_WITHIN: Duration = Duration::from_secs(30);

/// How often the render engine's count is read while an app's first frame
/// is waited for: no event says that a process drew.
pub const LOOK: Duration = Duration::from_millis(100);

/// The window over which an app's settling is judged.
pub const WINDOW: Duration = Duration::from_secs(1);

/// The most processor time an app's unit spends in a [`WINDOW`] and is
/// settled, in microseconds: a hundredth of a processor -- a text field's
/// cursor blinking costs less, a window still laying itself out more.
pub const SETTLED: u64 = 10_000;

/// The longest an app is given to settle after it drew: a liveness bound.
pub const SETTLE_WITHIN: Duration = Duration::from_secs(60);

/// The file that drops the kernel's clean page cache when `3` is written
/// to it: a cold start's. A page some process maps is not dropped.
pub const DROP_CACHES: &str = "/proc/sys/vm/drop_caches";

/// How an app is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cache {
    /// After the kernel's clean page cache was dropped: the app's own
    /// files read again, the libraries other processes map kept.
    Cold,
    /// After its own start: its files in the page cache.
    Warm,
}

impl Cache {
    /// Both, in the order each round starts them.
    pub const ALL: [Self; 2] = [Self::Cold, Self::Warm];

    /// The word its measures are named with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
        }
    }
}

/// One row of the budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    /// Its id.
    pub id: String,
    /// The app it bounds, by its program's name.
    pub app: String,
    /// The most the app's unit may hold, in KiB.
    pub kibibytes: u64,
}

/// Why the budgets do not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The header names other columns.
    #[error("the budgets' columns are not atomos's table's: {0:?}")]
    Columns(String),
    /// A row has another number of fields.
    #[error("row {id:?} has {fields} fields, not the header's {columns}")]
    Fields {
        /// Its first field.
        id: String,
        /// How many it has.
        fields: usize,
        /// How many the header names.
        columns: usize,
    },
    /// A row is not one this claim judges: of kibibytes, an app's, a
    /// count gate, bounded by `<= <n>`.
    #[error("row {0:?} is not an app's memory counted in kibibytes and bounded by <= n")]
    Form(String),
}

/// The columns of atomos's one table of budgets, as its header names them.
pub const COLUMNS: &str = "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\tbreaker\twhy";

/// The budgets `text` holds, read.
///
/// # Errors
///
/// [`Malformed`] for the first row or header that does not read.
pub fn budgets(text: &str) -> Result<Vec<Budget>, Malformed> {
    // The header's first field is its mark, `# columns:`.
    let columns = COLUMNS.split('\t').count() - 1;
    let mut header = false;
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.starts_with("# columns:") {
            if line != COLUMNS {
                return Err(Malformed::Columns(line.to_owned()));
            }
            header = true;
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !header {
            return Err(Malformed::Columns(String::new()));
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != columns {
            return Err(Malformed::Fields {
                id: fields[0].to_owned(),
                fields: fields.len(),
                columns,
            });
        }
        let kibibytes = fields[5]
            .strip_prefix("<= ")
            .and_then(|bound| bound.parse::<u64>().ok());
        match (
            fields[2],
            fields[3].strip_prefix("app:"),
            fields[4],
            kibibytes,
        ) {
            ("kibibytes", Some(app), "count-gate", Some(kibibytes)) => rows.push(Budget {
                id: fields[0].to_owned(),
                app: app.to_owned(),
                kibibytes,
            }),
            _ => return Err(Malformed::Form(fields[0].to_owned())),
        }
    }
    Ok(rows)
}

/// An app of the kit, as the claim starts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    /// Its program's name.
    pub name: String,
    /// Its unit in the person's manager.
    pub unit: String,
    /// Its program, as the image installs it.
    pub program: String,
}

/// The kit's apps, by atomos's one table of programs, each with its unit.
#[must_use]
pub fn kit() -> Vec<App> {
    atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == Role::App)
        .filter_map(|program| {
            Some(App {
                name: program.name.to_owned(),
                unit: atomos_peer::unit::app_unit(program.identifier?.word()),
                program: program.path.to_owned(),
            })
        })
        .collect()
}

/// What one start of an app found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// Measured: the unit's proportional set size, in KiB, and whether the
    /// machine's tasks stalled on memory meanwhile.
    Measured {
        /// The unit's processes' proportional set size, in KiB.
        kibibytes: u64,
        /// How many processes the unit held.
        processes: usize,
        /// Whether the machine's tasks stalled on memory during the start.
        stalled: bool,
    },
    /// Its own process ran nothing on the GPU's render engine: it draws in
    /// software.
    Software(String),
    /// It could not be measured, as said.
    Unmeasured(String),
    /// It could not be stopped, as said: nothing more is started.
    Unstopped(String),
    /// It ran already when it was to be started -- the person's own, or
    /// one the person started: it is neither started nor stopped, and
    /// nothing more is.
    Occupied(String),
}

/// A series' starts judged against its budget by their median (§5d rule
/// 45), in KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judgement {
    /// The starts' median, to the nearest KiB.
    pub median: i64,
    /// The bounds of its 99 % confidence sequence: none where the starts
    /// are too few for one.
    pub lower: Option<i64>,
    /// Likewise, the upper.
    pub upper: Option<i64>,
    /// How it stands against the budget: decided, or, at the most starts,
    /// by the median.
    pub standing: Standing,
}

impl Judgement {
    /// The judgement `judged` came to.
    fn of(judged: &BudgetSequence) -> Option<Self> {
        let sequence = judged.sequence();
        Some(Self {
            median: sequence.point_rounded()?,
            lower: sequence.lower_rounded(),
            upper: sequence.upper_rounded(),
            standing: judged.standing()?,
        })
    }
}

/// How a series of an app's starts ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// Judged against its budget: decided, or by the median of the most
    /// starts.
    Judged(Judgement),
    /// The app draws in software.
    Software(String),
    /// It could not be measured, or starts stalled on memory left too few
    /// judged by the most: no pass.
    Undecided(String),
}

/// One app's starts of one kind, and how they ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Series {
    /// The app, by its program's name.
    pub app: String,
    /// How it was started.
    pub cache: Cache,
    /// Its budget, in KiB.
    pub budget: u64,
    /// The proportional set size of each start judged, in KiB, in order.
    pub judged: Vec<i64>,
    /// The starts taken again, the machine's tasks having stalled on
    /// memory.
    pub stalled: usize,
    /// How it ended; none while it runs.
    pub ended: Option<Ended>,
}

impl Series {
    /// A series of `app` started as `cache`, held to `budget` KiB.
    #[must_use]
    pub fn new(app: &str, cache: Cache, budget: u64) -> Self {
        Self {
            app: app.to_owned(),
            cache,
            budget,
            judged: Vec::new(),
            stalled: 0,
            ended: None,
        }
    }

    /// The series with `start` taken in, of at most `most` starts, judged
    /// and taken again together -- `most` held to rule 45's ten to
    /// forty-five, so that a series can decide and none takes longer than
    /// its controller allows: ended where it is decided or its judged
    /// starts reach the most, judged by their median, where the app drew in
    /// software or was not measured, or undecided where stalls leave too
    /// few starts judged. A series ended takes no start more: what decided
    /// it stands.
    pub fn take(&mut self, start: &Start, most: usize) {
        if self.ended.is_some() {
            return;
        }
        let most = most.clamp(FEWEST_RUNS, MOST_RUNS);
        match start {
            Start::Measured {
                kibibytes,
                stalled: false,
                ..
            } => {
                self.judged
                    .push(i64::try_from(*kibibytes).unwrap_or(i64::MAX));
                let budget = i64::try_from(self.budget).unwrap_or(i64::MAX);
                let mut judged = BudgetSequence::median_of_integer_runs(budget);
                for value in &self.judged {
                    judged.observe_integer(*value);
                }
                if !judged.wants_more(most) {
                    self.ended = Judgement::of(&judged).map(Ended::Judged);
                }
            }
            Start::Measured { stalled: true, .. } => self.stalled += 1,
            Start::Software(why) => self.ended = Some(Ended::Software(why.clone())),
            Start::Unmeasured(why) | Start::Unstopped(why) | Start::Occupied(why) => {
                self.ended = Some(Ended::Undecided(why.clone()));
            }
        }
        if self.ended.is_none() && self.judged.len() + self.stalled >= most {
            self.ended = Some(Ended::Undecided(format!(
                "the machine's tasks stalled on memory during {} of its {most} starts: the {} \
                 judged decide nothing",
                self.stalled,
                self.judged.len()
            )));
        }
    }
}

/// `kibibytes` in MiB, to a tenth.
fn mib(kibibytes: i64) -> String {
    format!("{}.{}", kibibytes / 1024, kibibytes % 1024 * 10 / 1024)
}

/// The claim's verdict, measures and evidence from its `series`, each
/// ended, and `host`, what the machine was: held where every series is
/// judged within its budget, decided or, at the most starts, by its
/// median; failed where one is judged beyond it or its app drew in
/// software on the GPU's machine (R20.1); else invalid -- a series that
/// could not be measured or that stalls left with too few starts judged,
/// which is no pass.
#[must_use]
pub fn judged(series: &[Series], host: Vec<Measure>, said: Vec<String>) -> Record {
    let mut measures = Vec::new();
    let mut evidence = said;
    let mut failed = false;
    let mut undecided = false;
    let mut largest: Option<i64> = None;
    for one in series {
        let name = format!("{}-{}", one.app, one.cache.word());
        let runs = one.judged.len() + one.stalled;
        measures.push(Measure::new(
            &format!("starts-{name}"),
            i64::try_from(runs).unwrap_or(i64::MAX),
            Unit::Count,
        ));
        let mut line = format!(
            "{} started {}: {} start(s) judged, {} taken again for memory stalls; ",
            one.app,
            one.cache.word(),
            one.judged.len(),
            one.stalled
        );
        match &one.ended {
            Some(Ended::Judged(judgement)) => {
                let median = judgement.median;
                largest = largest.max(Some(median));
                measures.push(Measure::new(
                    &format!("pss-{name}"),
                    median.saturating_mul(1024),
                    Unit::Bytes,
                ));
                let bound = |value: Option<i64>| value.map_or_else(|| "-".to_owned(), mib);
                let holds = judgement.standing.holds();
                let _ = write!(
                    line,
                    "median {} MiB (its 99 % confidence sequence from {} to {}), {} its budget of \
                     {} MiB, {}",
                    mib(median),
                    bound(judgement.lower),
                    bound(judgement.upper),
                    if holds { "within" } else { "beyond" },
                    mib(i64::try_from(one.budget).unwrap_or(i64::MAX)),
                    if judgement.standing.decided() {
                        "decided"
                    } else {
                        "undecided at the most starts, judged by its median"
                    }
                );
                failed |= !holds;
            }
            Some(Ended::Software(why)) => {
                let _ = write!(
                    line,
                    "not judged, a software rasteriser's memory: {why} (R20.1)"
                );
                failed = true;
            }
            Some(Ended::Undecided(why)) => {
                let _ = write!(line, "undecided: {why}");
                undecided = true;
            }
            None => {
                line.push_str("not ended");
                undecided = true;
            }
        }
        let values: Vec<String> = one.judged.iter().map(|value| mib(*value)).collect();
        if !values.is_empty() {
            let _ = write!(line, "; MiB a start: {}", values.join(" "));
        }
        evidence.push(line);
    }
    if let Some(largest) = largest {
        measures.insert(
            0,
            Measure::new("pss-largest", largest.saturating_mul(1024), Unit::Bytes),
        );
    }
    measures.extend(host);
    let verdict = if failed {
        Verdict::Failed
    } else if undecided || series.is_empty() {
        Verdict::Invalid
    } else {
        Verdict::Held
    };
    record(verdict, measures, evidence)
}

/// The claim's record.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// What a machine's GPU is, for the claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gpu {
    /// No render node of a GPU's driver: software devices alone, or none.
    None,
    /// GPUs whose render engine's work the `gpu` claim's reader does not
    /// know, by their drivers -- on a machine with more than one GPU, any
    /// one of them, as the session may draw on it: an app's drawing on them
    /// is not judged, as the `gpu` claim and the desktop's QEMU test do not
    /// judge it.
    Unknown(Vec<String>),
    /// GPUs whose render engines' work the reader knows, every one.
    Known,
}

/// The GPU `machine` has, by the drivers of its render nodes: known only
/// where the reader knows every GPU's, so that a session drawing on a GPU
/// it does not know is never taken for one in software.
#[must_use]
pub fn gpu_of(machine: &Machine) -> Gpu {
    let mut drivers: Vec<String> = machine
        .names("/sys/class/drm")
        .iter()
        .filter(|name| name.starts_with("renderD"))
        .filter_map(|name| {
            std::fs::read_link(machine.path(&format!("/sys/class/drm/{name}/device/driver"))).ok()
        })
        .filter_map(|driver| Some(driver.file_name()?.to_string_lossy().into_owned()))
        .filter(|driver| !gpu::SOFTWARE_DRIVERS.contains(&driver.as_str()))
        .collect();
    drivers.sort();
    drivers.dedup();
    let unknown: Vec<String> = drivers
        .iter()
        .filter(|driver| !gpu::RENDER_ENGINES.iter().any(|(known, _)| known == driver))
        .cloned()
        .collect();
    match (drivers.is_empty(), unknown.is_empty()) {
        (true, _) => Gpu::None,
        (false, true) => Gpu::Known,
        (false, false) => Gpu::Unknown(unknown),
    }
}

/// The record a renderer claim's record `renderer` leaves this claim with
/// before anything is started, on a machine whose GPU is `gpu`; none where
/// the renderer holds on a GPU the claim can judge an app's drawing on, and
/// the apps are measured.
#[must_use]
pub fn refused(renderer: &Record, gpu: &Gpu) -> Option<Record> {
    let why = renderer.evidence.last().cloned().unwrap_or_default();
    let unmet = |said: String| Some(record(Verdict::Unmet, Vec::new(), vec![said]));
    match (gpu, renderer.verdict) {
        (Gpu::None, verdict) => unmet(format!(
            "the machine has no GPU (the renderer claim is {}: {why}): R22.9's bound is the GPU \
             path's, answered on a machine with one",
            verdict.word()
        )),
        (Gpu::Unknown(drivers), _) => unmet(format!(
            "the machine's GPU is driven by {}, whose render engine's work the gpu claim's reader \
             does not know: whether an app draws on it is not judged, and the claim is answered \
             on a machine whose GPU it knows",
            drivers.join(", ")
        )),
        (Gpu::Known, Verdict::Held) => None,
        (Gpu::Known, verdict) => Some(record(
            Verdict::Invalid,
            Vec::new(),
            vec![format!(
                "the session's renderer is not proven (the renderer claim is {}: {why}): a \
                 measurement here would be of the wrong renderer, and none is made",
                verdict.word()
            )],
        )),
    }
}

/// The person a control group's path is of: the user ID of its
/// `user-<uid>.slice`.
#[must_use]
pub fn person(group: &str) -> Option<u32> {
    group
        .split('/')
        .find_map(|part| part.strip_prefix("user-")?.strip_suffix(".slice"))?
        .parse()
        .ok()
}

/// The slice the person `uid`'s manager starts apps in. Interim, as the
/// manager is: once block appunits (M22.238, decision 0239's supersession
/// of 2026-12-23) makes each app a unit of the system's manager in the
/// person's root-owned slice, this, [`crate::manager::private`] and
/// [`kit`]'s unit names are what change.
#[must_use]
pub fn apps_slice(uid: u32) -> String {
    format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice")
}

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    asked(machine, &renderer::run(machine, settings), settings)
}

/// The claim asked of `machine`, whose session's renderer the renderer
/// claim's record `renderer` says.
fn asked(machine: &Machine, renderer: &Record, settings: &Settings) -> Record {
    let compositors = session::compositors(machine);
    if compositors.is_empty() {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "no process runs {}: no session to start the apps in",
                session::COMPOSITOR
            )],
        );
    }
    if let Some(refusal) = refused(renderer, &gpu_of(machine)) {
        return refusal;
    }
    let mut people: Vec<u32> = compositors
        .into_iter()
        .filter_map(|pid| memory::group_of(machine, pid))
        .filter_map(|group| person(&group))
        .collect();
    people.sort_unstable();
    people.dedup();
    let [uid] = people[..] else {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "the compositors run for {} people ({people:?}): the apps are measured in one \
                 person's session alone",
                people.len()
            )],
        );
    };
    // The table is the crate's own, held to read whole by its tests: an
    // app without a row is said and not started.
    let budgets = budgets(BUDGETS).unwrap_or_default();
    match Manager::of(machine, uid) {
        Ok(mut manager) => measured(
            machine,
            (uid, &kit(), &budgets),
            &mut manager,
            &mut Wall,
            // Rule 45's most, which a run may lower to the fewest starts
            // that decide, ten, and never raise (`Series::take`).
            settings
                .samples
                .map_or(MOST_RUNS, |most| usize::try_from(most).unwrap_or(MOST_RUNS)),
        ),
        Err(error) => record(
            Verdict::Invalid,
            Vec::new(),
            vec![atomos_error::said(&error)],
        ),
    }
}

/// What `machine` was while it was measured, read once: its power source,
/// its memory and its kernel, each a measure or a sentence. The
/// processors' power settings are `atomos-power`'s alone to name (decision
/// 0202): the harness's `capture power` takes them whole beside the run
/// (measurement 0396's procedure).
fn host(machine: &Machine) -> (Vec<Measure>, Vec<String>) {
    let mut measures = Vec::new();
    let mut said = Vec::new();
    let mains = machine
        .names("/sys/class/power_supply")
        .into_iter()
        .filter(|supply| {
            machine
                .text(&format!("/sys/class/power_supply/{supply}/type"))
                .is_ok_and(|kind| kind.trim() == "Mains")
        })
        .filter_map(|supply| {
            machine
                .integer(&format!("/sys/class/power_supply/{supply}/online"))
                .ok()
        })
        .max();
    if let Some(online) = mains {
        measures.push(Measure::new("on-mains", online, Unit::Count));
    }
    let meminfo = machine.text("/proc/meminfo").unwrap_or_default();
    if let Some(total) = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| value.split_whitespace().next()?.parse::<i64>().ok())
    {
        measures.push(Measure::new(
            "memory-total",
            total.saturating_mul(1024),
            Unit::Bytes,
        ));
    }
    let kernel = machine
        .text("/proc/sys/kernel/osrelease")
        .map_or_else(|_| "unread".to_owned(), |text| text.trim().to_owned());
    said.push(format!("kernel: {kernel}"));
    (measures, said)
}

/// Every app of `apps` -- the person `uid`'s, held to `budgets` --
/// started on `machine` through `units`, waited for by `pace`, each kind
/// of start a series of at most `most` starts, and judged. Nothing is
/// started where a kit app or any app of the person already runs.
pub fn measured(
    machine: &Machine,
    (uid, apps, budgets): (u32, &[App], &[Budget]),
    units: &mut impl Units,
    pace: &mut impl Pace,
    most: usize,
) -> Record {
    let slice = apps_slice(uid);
    let running = memory::processes(machine, &slice);
    if !running.is_empty() {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "the person runs apps already (processes {running:?} in {}): each app is \
                 measured alone, and nothing of the person's is stopped",
                slice
            )],
        );
    }
    for app in apps {
        match units.running(&app.unit) {
            Ok(false) => {}
            Ok(true) => {
                return record(
                    Verdict::Unmet,
                    Vec::new(),
                    vec![format!(
                        "{} runs already: each app is measured alone, and nothing of the \
                         person's is stopped",
                        app.unit
                    )],
                );
            }
            Err(error) => {
                return record(
                    Verdict::Invalid,
                    Vec::new(),
                    vec![atomos_error::said(&error)],
                );
            }
        }
    }
    let (host, mut said) = host(machine);
    let stalls_before = memory::stalled_on(machine);
    let mut all = Vec::new();
    let mut occupied = false;
    'apps: for app in apps {
        let Some(budget) = budgets.iter().find(|budget| budget.app == app.name) else {
            said.push(format!("{} has no budget: it is not started", app.name));
            all.push(Series {
                ended: Some(Ended::Undecided("no budget".to_owned())),
                ..Series::new(&app.name, Cache::Cold, 0)
            });
            continue;
        };
        let mut series = Cache::ALL.map(|cache| Series::new(&app.name, cache, budget.kibibytes));
        while series.iter().any(|one| one.ended.is_none()) {
            for one in series.iter_mut().filter(|one| one.ended.is_none()) {
                let start = started(machine, (units, pace), (&slice, app), one.cache);
                one.take(&start, most);
                if let Start::Unstopped(why) | Start::Occupied(why) = &start {
                    said.push(format!("nothing more is started: {why}"));
                    occupied = matches!(start, Start::Occupied(_));
                    all.extend(series);
                    break 'apps;
                }
            }
        }
        all.extend(series);
    }
    let stalled = stalls_before
        .zip(memory::stalled_on(machine))
        .map(|(before, after)| after.saturating_sub(before));
    let mut host = host;
    if let Some(stalled) = stalled {
        host.push(Measure::new(
            "memory-stalled",
            i64::try_from(stalled).unwrap_or(i64::MAX),
            Unit::Microseconds,
        ));
    }
    let mut judged = judged(&all, host, said);
    // An app the person runs is hers: the claim is answered another time,
    // unless what it measured before failed already.
    if occupied && judged.verdict != Verdict::Failed {
        judged.verdict = Verdict::Unmet;
    }
    judged
}

/// The processes of the person's apps in her `slice` but `own`'s, the
/// unit the claim started: the apps she opened, by their units' groups.
fn others(machine: &Machine, slice: &str, own: &str) -> Vec<u32> {
    machine
        .names(&format!("{}{slice}", memory::CGROUP))
        .into_iter()
        .filter(|unit| unit != own)
        .flat_map(|unit| memory::processes(machine, &format!("{slice}/{unit}")))
        .collect()
}

/// `app` started once in the person's `slice`, as `cache` says, measured
/// and stopped; alone, as each look before its start and after its
/// reading says, or none of it is judged.
fn started(
    machine: &Machine,
    (units, pace): (&mut impl Units, &mut impl Pace),
    (slice, app): (&str, &App),
    cache: Cache,
) -> Start {
    if cache == Cache::Cold
        && let Err(error) = machine.write(DROP_CACHES, "3\n")
    {
        return Start::Unmeasured(atomos_error::said(&error));
    }
    let opened = others(machine, slice, &app.unit);
    if !opened.is_empty() {
        return Start::Occupied(format!(
            "the person opened an app (processes {opened:?} in {slice}): it is hers, not stopped"
        ));
    }
    match units.running(&app.unit) {
        Ok(false) => {}
        Ok(true) => {
            return Start::Occupied(format!(
                "{} runs already, the person's: it is not stopped",
                app.unit
            ));
        }
        Err(error) => return Start::Unmeasured(atomos_error::said(&error)),
    }
    let before = memory::stalled_on(machine);
    let pid = match units.start(&app.unit) {
        Ok(pid) => pid,
        // A start that failed may have left its unit running -- its job
        // unended, its main process unread --: what was started is
        // stopped whatever became of its start.
        Err(error) => {
            return match units.stop(&app.unit) {
                Ok(()) => Start::Unmeasured(atomos_error::said(&error)),
                Err(stop) => Start::Unstopped(format!(
                    "{}; and it was not stopped: {}",
                    atomos_error::said(&error),
                    atomos_error::said(&stop)
                )),
            };
        }
    };
    let measured = settled(machine, pace, app, pid);
    let stalled = before
        .zip(memory::stalled_on(machine))
        .map(|(before, after)| after > before);
    // An app the person opened while this one ran shares its pages: what
    // was read is not of an app alone.
    let opened = others(machine, slice, &app.unit);
    if let Err(error) = units.stop(&app.unit) {
        return Start::Unstopped(atomos_error::said(&error));
    }
    if !opened.is_empty() {
        return Start::Occupied(format!(
            "the person opened an app while {} ran (processes {opened:?} in {slice}): what was \
             read is not of an app alone, and is not judged; hers is not stopped",
            app.unit
        ));
    }
    match (measured, stalled) {
        (Ok((kibibytes, processes)), Some(stalled)) => Start::Measured {
            kibibytes,
            processes,
            stalled,
        },
        (Ok(_), None) => Start::Unmeasured(format!(
            "{} is not read: the kernel keeps no pressure stall information, so a start's \
             stalls on memory are not known",
            memory::pressure::FILE
        )),
        (Err(start), _) => start,
    }
}

/// The proportional set size of `app`'s unit, its own process `pid`, once
/// it drew on the GPU and settled, in KiB, and how many processes it held.
fn settled(
    machine: &Machine,
    pace: &mut impl Pace,
    app: &App,
    pid: u32,
) -> Result<(u64, usize), Start> {
    let exe = std::fs::read_link(machine.path(&format!("/proc/{pid}/exe")))
        .map_or_else(|_| String::new(), |exe| exe.to_string_lossy().into_owned());
    if exe != app.program {
        return Err(Start::Unmeasured(format!(
            "{}'s main process, {pid}, runs {exe:?}, not {}",
            app.unit, app.program
        )));
    }
    let group = memory::group_of(machine, pid)
        .ok_or_else(|| Start::Unmeasured(format!("{}'s main process, {pid}, ended", app.unit)))?;
    let began = pace.now();
    let within = |pace: &mut dyn Pace, bound: Duration| {
        u128::try_from(pace.now().saturating_sub(began)).unwrap_or(0) <= bound.as_nanos()
    };
    loop {
        let (clients, nodes) = gpu::clients(machine, &[pid]);
        if clients
            .values()
            .any(|client| gpu::render(client).is_some_and(|(_, work)| work > 0))
        {
            break;
        }
        if !within(pace, DRAWN_WITHIN) {
            return Err(Start::Software(format!(
                "its own process ran nothing on a GPU's render engine within {} s, holding {}",
                DRAWN_WITHIN.as_secs(),
                if nodes.is_empty() {
                    "no DRM node".to_owned()
                } else {
                    nodes.join(", ")
                }
            )));
        }
        pace.pause(LOOK);
    }
    let unread = || Start::Unmeasured(format!("{group}'s processor time was not read"));
    let mut spent = memory::spent(machine, &group).ok_or_else(unread)?;
    loop {
        pace.pause(WINDOW);
        let now = memory::spent(machine, &group).ok_or_else(unread)?;
        if now.saturating_sub(spent) <= SETTLED {
            break;
        }
        spent = now;
        if !within(pace, DRAWN_WITHIN + SETTLE_WITHIN) {
            return Err(Start::Unmeasured(format!(
                "{} did not settle within {} s of its start",
                app.unit,
                (DRAWN_WITHIN + SETTLE_WITHIN).as_secs()
            )));
        }
    }
    let processes = memory::processes(machine, &group);
    let own = memory::pss_of(machine, pid)
        .ok_or_else(|| Start::Unmeasured(format!("{}'s own process ended", app.unit)))?;
    let rest: u64 = processes
        .iter()
        .filter(|process| **process != pid)
        .filter_map(|process| memory::pss_of(machine, *process))
        .sum();
    Ok((own + rest, processes.len()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_statistics::{FEWEST_RUNS, Sample, Standing};
    use proptest::prelude::*;

    use super::{
        App, BUDGETS, Budget, COLUMNS, Cache, DRAWN_WITHIN, Ended, Gpu, Judgement, Malformed,
        R22_9, Series, Start, apps_slice, asked, budgets, gpu_of, judged, kit, measured, person,
        refused, run,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::manager::{self, Error, Units};
    use crate::memory::{self, CGROUP, pressure};
    use crate::pace::Pace;
    use crate::record::{Measure, Record, Unit, Verdict};
    use crate::session::COMPOSITOR;

    /// What an app's unit holds in the tests, in KiB, but where a test says
    /// otherwise: 100 MiB.
    const HOLDS: u64 = 100 * 1024;

    /// Every app of the kit has its budget,
    /// none looser than R22.9's 150 MiB, each on its measurement record.
    /// Technique: partition (each app; the table's rows). Oracle:
    /// specification -- the rulebook's R22.9, atomos's one table of
    /// programs.
    ///
    /// Verifies: R22.9, R22.7.
    #[test]
    fn every_app_of_the_kit_has_one_budget_none_past_r22_9() {
        let read = budgets(BUDGETS).expect("the budgets read");
        let mut apps: Vec<&str> = read.iter().map(|budget| budget.app.as_str()).collect();
        apps.sort_unstable();
        let mut expected: Vec<String> = kit().into_iter().map(|app| app.name).collect();
        expected.sort_unstable();
        assert_eq!(apps, expected);
        assert_eq!(expected.len(), 10, "the kit's ten apps");
        for budget in &read {
            assert!(budget.kibibytes <= R22_9, "{budget:?}");
            assert_eq!(budget.id, format!("laptop-memory-{}", budget.app));
        }
        let measurements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/measurements");
        let named: Vec<String> = std::fs::read_dir(measurements)
            .expect("the measurements")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        for line in BUDGETS.lines().filter(|line| line.starts_with("laptop-")) {
            let measurement = line.split('\t').nth(8).expect("a measurement");
            assert!(
                named
                    .iter()
                    .any(|name| name.starts_with(&format!("{measurement}-"))),
                "{measurement} is no record of docs/measurements"
            );
        }
        // Each app's unit is its own, as its desktop entry starts it.
        for app in kit() {
            assert!(app.unit.starts_with("app-de.ts13.atomos."), "{app:?}");
            assert!(app.program.starts_with("/usr/bin/atomos-"), "{app:?}");
        }
    }

    /// Verifies: a table not in the form of atomos's one table of budgets,
    /// or a row this claim does not judge, is refused. Technique: partition
    /// (no header, another header, a row short of fields, another unit,
    /// class, bound or scope). Oracle: specification -- the table's
    /// header.
    #[test]
    fn a_table_not_in_the_form_of_atomos_s_is_refused() {
        let row = "a\tq\tkibibytes\tapp:x\tcount-gate\t<= 10\tn\ti\t0396\tR22.9\tb\tw";
        let table = |rows: &str| format!("# kind: data\n{COLUMNS}\n{rows}\n");
        assert_eq!(
            budgets(&table(row)),
            Ok(vec![Budget {
                id: "a".to_owned(),
                app: "x".to_owned(),
                kibibytes: 10
            }])
        );
        assert_eq!(
            budgets(&format!("{row}\n")),
            Err(Malformed::Columns(String::new()))
        );
        assert_eq!(
            budgets("# columns:\tid\n"),
            Err(Malformed::Columns("# columns:\tid".to_owned()))
        );
        assert_eq!(
            budgets(&table("a\tq")).map_err(|error| error.to_string()),
            Err("row \"a\" has 2 fields, not the header's 12".to_owned())
        );
        for wrong in [
            row.replace("kibibytes", "mebibytes"),
            row.replace("app:x", "image:x"),
            row.replace("count-gate", "measurement"),
            row.replace("<= 10", "< 10"),
        ] {
            assert_eq!(
                budgets(&table(&wrong)).map_err(|error| error.to_string()),
                Err(
                    "row \"a\" is not an app's memory counted in kibibytes and bounded by <= n"
                        .to_owned()
                ),
                "{wrong}"
            );
        }
    }

    /// The series `values`, MiB a start, of an app held to `budget` MiB,
    /// at most `most` starts.
    fn series(values: &[u64], budget: u64, most: usize) -> Series {
        let mut series = Series::new("atomos-calculator", Cache::Warm, budget * 1024);
        for value in values {
            series.take(
                &Start::Measured {
                    kibibytes: value * 1024,
                    processes: 1,
                    stalled: false,
                },
                most,
            );
        }
        series
    }

    /// R22.9 under R22.7's noise model, the budgets' breaker --
    /// an app past its budget fails, one within holds, and one within the
    /// noise of the bound is judged by the median of the most starts, said
    /// undecided. Technique: boundary (within, beyond, at the bound within
    /// its noise; a most below the fewest starts that decide). Oracle:
    /// specification -- R22.9's bound and rule 45's judgement of the
    /// median, ten starts on one side the fewest that decide (its count
    /// worked by hand in atomos-statistics).
    ///
    /// Verifies: R22.9, R22.7.
    #[test]
    fn an_app_past_its_budget_fails_and_one_within_holds() {
        let within = series(&[120; 10], 150, 45);
        let beyond = series(&[160; 10], 150, 45);
        let record = judged(std::slice::from_ref(&within), Vec::new(), Vec::new());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            record.measures,
            [
                Measure::new("pss-largest", 120 * 1024 * 1024, Unit::Bytes),
                Measure::new("starts-atomos-calculator-warm", 10, Unit::Count),
                Measure::new("pss-atomos-calculator-warm", 120 * 1024 * 1024, Unit::Bytes),
            ]
        );
        assert_eq!(
            record.evidence,
            [format!(
                "atomos-calculator started warm: 10 start(s) judged, 0 taken again for memory \
                 stalls; median 120.0 MiB (its 99 % confidence sequence from 120.0 to 120.0), \
                 within its budget of 150.0 MiB, decided; MiB a start: {}",
                ["120.0"; 10].join(" ")
            )]
        );
        let record = judged(&[within, beyond], Vec::new(), Vec::new());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.measures[0],
            Measure::new("pss-largest", 160 * 1024 * 1024, Unit::Bytes)
        );
        assert!(record.evidence[1].contains("beyond its budget of 150.0 MiB, decided"));
        // Nine starts decide nothing; at the bound, the sequence holds it
        // until the most starts, whose median judges it, undecided.
        assert_eq!(series(&[160; 9], 150, 45).ended, None);
        let noisy: Vec<u64> = (0..45)
            .map(|start| if start % 2 == 0 { 148 } else { 152 })
            .collect();
        assert_eq!(series(&noisy[..44], 150, 45).ended, None);
        let at_the_bound = series(&noisy, 150, 45);
        assert_eq!(
            at_the_bound.ended,
            Some(Ended::Judged(Judgement {
                median: 148 * 1024,
                lower: Some(148 * 1024),
                upper: Some(152 * 1024),
                standing: Standing::WithinNarrowly,
            }))
        );
        let record = judged(&[at_the_bound], Vec::new(), Vec::new());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert!(
            record.evidence[0].contains(
                "within its budget of 150.0 MiB, undecided at the most starts, judged by its median"
            ),
            "{record:?}"
        );
        // A most below the fewest starts that decide is raised to them:
        // three starts never decide, and ten decide as at forty-five.
        assert_eq!(series(&[160, 100, 170], 150, 3).ended, None);
        assert!(matches!(
            series(&[160; 10], 150, 3).ended,
            Some(Ended::Judged(Judgement {
                standing: Standing::Above,
                ..
            }))
        ));
        // A series ended takes no start more: what decided it stands.
        let mut decided = series(&[120; 10], 150, 45);
        let before = decided.clone();
        decided.take(
            &Start::Measured {
                kibibytes: 900 * 1024,
                processes: 1,
                stalled: false,
            },
            45,
        );
        assert_eq!(decided, before);
    }

    /// Verifies: a start during which the machine stalled on memory is
    /// taken again and never judged, and a series stalled at every start
    /// ends undecided, no pass; one never ended is undecided too.
    /// Technique: state transition (quiet, stalled, stalled to the most).
    /// Oracle: specification -- measurement 0396's noise model.
    #[test]
    fn a_start_during_a_memory_stall_is_taken_again_and_never_judged() {
        let mut stalled = series(&[100; 3], 150, 15);
        let start = Start::Measured {
            kibibytes: 900 * 1024,
            processes: 2,
            stalled: true,
        };
        // The starts taken again count toward the most with those judged:
        // three judged and eleven stalled leave it open, the twelfth stall
        // ends it, and no start is taken after.
        for _ in 0..11 {
            stalled.take(&start, 15);
        }
        assert_eq!(stalled.ended, None);
        for _ in 0..2 {
            stalled.take(&start, 15);
        }
        assert_eq!(stalled.judged.len(), 3);
        assert_eq!(stalled.stalled, 12);
        let record = judged(&[stalled], Vec::new(), Vec::new());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains(
                "undecided: the machine's tasks stalled on memory during 12 of its 15 starts: \
                 the 3 judged decide nothing"
            ),
            "{record:?}"
        );
        // Fourteen judged about the budget, undecided, and one stall reach
        // a most of fifteen: undecided, no median judges fourteen.
        let about: Vec<u64> = (0..14).map(|start| 149 + start % 2 * 2).collect();
        let mut late = series(&about, 150, 15);
        assert_eq!(late.ended, None);
        late.take(&start, 15);
        assert!(matches!(late.ended, Some(Ended::Undecided(_))), "{late:?}");
        let open = series(&[100; 2], 150, 45);
        let record = judged(&[open], Vec::new(), Vec::new());
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].ends_with("not ended; MiB a start: 100.0 100.0"));
        assert_eq!(
            judged(&[], Vec::new(), Vec::new()).verdict,
            Verdict::Invalid
        );
    }

    /// The renderer claim's record of `verdict`, its reason `why`.
    fn renderer(verdict: Verdict, why: &str) -> Record {
        Record {
            claim: "renderer".to_owned(),
            requirements: Vec::new(),
            verdict,
            measures: Vec::new(),
            evidence: vec![why.to_owned()],
        }
    }

    /// R22.9's GPU path is measured only on the GPU's renderer:
    /// a session drawn in software, or one whose renderer is not proven,
    /// is refused as a measurement of the wrong renderer, and a machine
    /// with no GPU leaves the claim to one with. Technique: state
    /// transition (the renderer claim's verdict) by combination with a GPU
    /// or none. Oracle: specification -- the renderer claim's verdicts.
    ///
    /// Verifies: R22.9.
    #[test]
    fn a_run_on_the_wrong_renderer_is_refused() {
        assert_eq!(
            refused(&renderer(Verdict::Held, "on iris"), &Gpu::Known),
            None
        );
        let verdicts = [
            Verdict::Held,
            Verdict::Unmet,
            Verdict::Failed,
            Verdict::Invalid,
            Verdict::Recorded,
        ];
        for verdict in verdicts {
            let none = refused(&renderer(verdict, "softpipe"), &Gpu::None).expect("refused");
            assert_eq!(none.verdict, Verdict::Unmet);
            assert_eq!(
                none.evidence,
                [format!(
                    "the machine has no GPU (the renderer claim is {}: softpipe): R22.9's bound \
                     is the GPU path's, answered on a machine with one",
                    verdict.word()
                )]
            );
            let unknown = refused(
                &renderer(verdict, "on nouveau"),
                &Gpu::Unknown(vec!["nouveau".to_owned()]),
            )
            .expect("refused");
            assert_eq!(unknown.verdict, Verdict::Unmet);
            assert_eq!(
                unknown.evidence,
                [
                    "the machine's GPU is driven by nouveau, whose render engine's work the gpu \
                  claim's reader does not know: whether an app draws on it is not judged, and the \
                  claim is answered on a machine whose GPU it knows"
                ]
            );
            if verdict == Verdict::Held {
                continue;
            }
            let record = refused(&renderer(verdict, "why"), &Gpu::Known).expect("refused");
            assert_eq!(record.verdict, Verdict::Invalid, "{verdict:?}");
            assert_eq!(
                record.evidence,
                [format!(
                    "the session's renderer is not proven (the renderer claim is {}: why): a \
                     measurement here would be of the wrong renderer, and none is made",
                    verdict.word()
                )]
            );
            assert_eq!(record.claim, "app-memory");
            assert_eq!(record.measures, Vec::<Measure>::new());
        }
    }

    /// A machine laid out under `root`: the person 1000's compositor, the
    /// kernel's pressure file, the page cache's file, and a GPU's render
    /// node of `driver`.
    fn laid_out(root: &Path, driver: &str) -> Machine {
        let machine = Machine::under(root);
        lay(
            &machine,
            "/proc/77/cgroup",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        );
        lay(
            &machine,
            pressure::FILE,
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        );
        lay(&machine, super::DROP_CACHES, "");
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/77/exe")).expect("linked");
        let node = machine.path("/sys/class/drm/renderD128/device");
        std::fs::create_dir_all(&node).expect("laid out");
        std::os::unix::fs::symlink(
            format!("/sys/bus/pci/drivers/{driver}"),
            node.join("driver"),
        )
        .expect("linked");
        machine
    }

    fn lay(machine: &Machine, path: &str, text: &str) {
        let path = machine.path(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }

    /// Verifies: the machine's GPU, the person and the slice her apps run
    /// in are read as the kernel and systemd name them. Technique:
    /// partition (a GPU's driver, a software device's, none; a person's
    /// group, a system's). Oracle: specification -- sysfs's class drm,
    /// systemd.special(7)'s user-UID.slice and app.slice.
    #[test]
    fn the_gpu_the_person_and_her_apps_slice_are_read() {
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(gpu_of(&laid_out(directory.path(), "i915")), Gpu::Known);
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(gpu_of(&laid_out(directory.path(), "vgem")), Gpu::None);
        assert_eq!(
            gpu_of(&Machine::under(directory.path().join("none"))),
            Gpu::None
        );
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(
            gpu_of(&laid_out(directory.path(), "nouveau")),
            Gpu::Unknown(vec!["nouveau".to_owned()])
        );
        // A hybrid machine: the session may draw on the GPU the reader does
        // not know, so the machine is not one whose drawing is judged.
        let directory = tempfile::tempdir().expect("a directory");
        let hybrid = laid_out(directory.path(), "i915");
        let node = hybrid.path("/sys/class/drm/renderD129/device");
        std::fs::create_dir_all(&node).expect("laid out");
        std::os::unix::fs::symlink("/sys/bus/pci/drivers/nouveau", node.join("driver"))
            .expect("linked");
        assert_eq!(gpu_of(&hybrid), Gpu::Unknown(vec!["nouveau".to_owned()]));
        assert_eq!(
            person("/user.slice/user-1000.slice/session-2.scope"),
            Some(1000)
        );
        assert_eq!(person("/system.slice/atomos-desktop.service"), None);
        assert_eq!(person("/user.slice/user-x.slice"), None);
        assert_eq!(
            apps_slice(1000),
            "/user.slice/user-1000.slice/user@1000.service/app.slice"
        );
    }

    /// The person's manager played as the claim asks it, the machine's
    /// files laid out as each started app's would be.
    struct Played<'a> {
        machine: &'a Machine,
        /// Each unit's program and what it holds, in KiB.
        apps: BTreeMap<String, (String, u64)>,
        /// Whether a started app's own process runs work on the GPU.
        draws: bool,
        /// Whether the machine's tasks stall on memory at each start.
        stalls: bool,
        /// What `running` answers: whether a unit runs, or a failure.
        running: Option<bool>,
        /// What `running` answers from its third call on, once the claim
        /// has looked at both apps.
        later: Later,
        /// Whether a started app holds a DRM node at all.
        holds_a_node: bool,
        /// Whether a start or a stop fails.
        failing: (bool, bool),
        /// The file of a started app's a start does not lay out: its main
        /// process's `cgroup` or `smaps_rollup`, or its group's `cpu.stat`.
        missing: Option<&'static str>,
        /// When the person opens an app of her own beside the claim's.
        opens: Opens,
        /// The next main process.
        next: u32,
        /// Every call, in order.
        calls: Vec<String>,
    }

    /// What the played manager says of a unit once the claim has looked at
    /// both apps.
    #[derive(Debug, Clone, Copy)]
    enum Later {
        /// As it said before.
        AsBefore,
        /// That it runs: the person's own app, started since.
        Runs,
        /// Nothing: the look fails.
        Fails,
    }

    /// When the person opens an app of her own.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Opens {
        /// Never.
        Never,
        /// While the claim's first app runs.
        During,
        /// Once the claim's first app is stopped.
        AfterStop,
    }

    /// The group of the app the person opens, and its process.
    const HERS: (&str, &str) = ("app-org.example.Hers.service", "31337");

    impl<'a> Played<'a> {
        fn new(machine: &'a Machine, apps: &[App], holds: &[u64]) -> Self {
            Self {
                machine,
                apps: apps
                    .iter()
                    .zip(holds)
                    .map(|(app, holds)| (app.unit.clone(), (app.program.clone(), *holds)))
                    .collect(),
                draws: true,
                stalls: false,
                running: Some(false),
                later: Later::AsBefore,
                holds_a_node: true,
                failing: (false, false),
                missing: None,
                opens: Opens::Never,
                next: 1000,
                calls: Vec::new(),
            }
        }

        fn group(unit: &str) -> String {
            format!("{}/{unit}", apps_slice(1000))
        }

        /// The person's own app opened beside the claim's.
        fn opened(&self) {
            lay(
                self.machine,
                &format!("{CGROUP}{}/cgroup.procs", Self::group(HERS.0)),
                &format!("{}\n", HERS.1),
            );
        }
    }

    impl Units for Played<'_> {
        fn running(&mut self, unit: &str) -> Result<bool, Error> {
            self.calls.push(format!("running {unit}"));
            let answer = match self.later {
                Later::Runs if self.calls.len() > 2 => Some(true),
                Later::Fails if self.calls.len() > 2 => None,
                _ => self.running,
            };
            answer.ok_or_else(|| Error::Unended {
                unit: unit.to_owned(),
            })
        }

        fn start(&mut self, unit: &str) -> Result<u32, Error> {
            self.calls.push(format!("start {unit}"));
            if self.failing.0 {
                return Err(Error::Job {
                    unit: unit.to_owned(),
                    result: "failed".to_owned(),
                });
            }
            let pid = self.next;
            self.next += 1;
            let (program, holds) = self.apps.get(unit).cloned().unwrap_or_default();
            let group = Self::group(unit);
            let machine = self.machine;
            lay(
                machine,
                &format!("/proc/{pid}/cgroup"),
                &format!("0::{group}\n"),
            );
            lay(
                machine,
                &format!("/proc/{pid}/smaps_rollup"),
                &format!("Rss: 1 kB\nPss: {} kB\n", holds - 1000),
            );
            lay(machine, "/proc/9999/smaps_rollup", "Pss: 1000 kB\n");
            // A process a stop that failed left keeps its links.
            let _ = std::fs::remove_dir_all(machine.path(&format!("/proc/{pid}/fd")));
            let _ = std::fs::remove_file(machine.path(&format!("/proc/{pid}/exe")));
            std::os::unix::fs::symlink(&program, machine.path(&format!("/proc/{pid}/exe")))
                .expect("linked");
            lay(
                machine,
                &format!("{CGROUP}{group}/cgroup.procs"),
                &format!("{pid}\n9999\n"),
            );
            lay(
                machine,
                &format!("{CGROUP}{group}/cpu.stat"),
                "usage_usec 400000\n",
            );
            std::fs::create_dir_all(machine.path(&format!("/proc/{pid}/fd"))).expect("laid out");
            if self.holds_a_node {
                std::os::unix::fs::symlink(
                    "/dev/dri/renderD128",
                    machine.path(&format!("/proc/{pid}/fd/9")),
                )
                .expect("linked");
            }
            lay(
                machine,
                &format!("/proc/{pid}/fdinfo/9"),
                &format!(
                    "drm-driver:\ti915\ndrm-client-id:\t{pid}\ndrm-engine-render:\t{} ns\n",
                    if self.draws { 812_000 } else { 0 }
                ),
            );
            if self.stalls {
                lay(
                    machine,
                    pressure::FILE,
                    &format!("some avg10=0.00 total={pid}\n"),
                );
            }
            match self.missing {
                Some("cpu.stat") => {
                    std::fs::remove_file(machine.path(&format!("{CGROUP}{group}/cpu.stat")))
                        .expect("removed");
                }
                Some(file) => {
                    std::fs::remove_file(machine.path(&format!("/proc/{pid}/{file}")))
                        .expect("removed");
                }
                None => {}
            }
            if self.opens == Opens::During {
                self.opened();
            }
            Ok(pid)
        }

        fn stop(&mut self, unit: &str) -> Result<(), Error> {
            self.calls.push(format!("stop {unit}"));
            if self.failing.1 {
                return Err(Error::Unended {
                    unit: unit.to_owned(),
                });
            }
            // A start that failed laid nothing out.
            let pid = self.next - 1;
            let _ = std::fs::remove_dir_all(self.machine.path(&format!("/proc/{pid}")));
            let _ = std::fs::remove_dir_all(
                self.machine.path(&format!("{CGROUP}{}", Self::group(unit))),
            );
            if self.opens == Opens::AfterStop {
                self.opened();
            }
            Ok(())
        }
    }

    /// A clock that moves by each pause, and a unit that works on through
    /// each where `busy` names its processor time's file.
    #[derive(Default)]
    struct Clock {
        now: i64,
        busy: Option<PathBuf>,
    }

    impl Pace for Clock {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("a pause");
            if let Some(file) = &self.busy {
                let spent = std::fs::read_to_string(file)
                    .ok()
                    .and_then(|text| text.trim().strip_prefix("usage_usec ")?.parse::<u64>().ok());
                if let Some(spent) = spent {
                    std::fs::write(file, format!("usage_usec {}\n", spent + 20_000))
                        .expect("written");
                }
            }
        }
    }

    /// Two apps of the test's own.
    fn apps() -> Vec<App> {
        ["One", "Two"]
            .map(|name| App {
                name: format!("org-example-{name}"),
                unit: format!("app-org.example.{name}.service"),
                program: format!("/usr/bin/org-example-{name}"),
            })
            .to_vec()
    }

    fn held_to(apps: &[App], mebibytes: u64) -> Vec<Budget> {
        apps.iter()
            .map(|app| Budget {
                id: format!("laptop-memory-{}", app.name),
                app: app.name.clone(),
                kibibytes: mebibytes * 1024,
            })
            .collect()
    }

    /// R22.9 measured as the QEMU test measures it -- each app
    /// started alone by its unit, cold after the page cache dropped and
    /// warm, its unit's processes' proportional set size read once it drew
    /// on the GPU and settled, stopped after each start -- and judged.
    /// Technique: state transition (a whole claim on a laid-out machine).
    /// Oracle: specification -- measurement 0396's protocol.
    ///
    /// Verifies: R22.9.
    #[test]
    fn each_app_is_started_cold_and_warm_alone_and_judged() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        let apps = apps();
        let mut played = Played::new(&machine, &apps, &[HOLDS, 160 * 1024]);
        let record = measured(
            &machine,
            (1000, &apps, &held_to(&apps, 150)),
            &mut played,
            &mut Clock::default(),
            45,
        );
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            played.calls[..8],
            [
                "running app-org.example.One.service",
                "running app-org.example.Two.service",
                "running app-org.example.One.service",
                "start app-org.example.One.service",
                "stop app-org.example.One.service",
                "running app-org.example.One.service",
                "start app-org.example.One.service",
                "stop app-org.example.One.service",
            ]
        );
        // Ten starts of each kind of each app decide, each looked at first,
        // started and stopped.
        assert_eq!(played.calls.len(), 2 + 2 * 2 * 10 * 3);
        assert_eq!(
            std::fs::read_to_string(machine.path(super::DROP_CACHES)).expect("dropped"),
            "3\n"
        );
        assert_eq!(
            record.measures[0],
            Measure::new("pss-largest", 160 * 1024 * 1024, Unit::Bytes)
        );
        assert!(record.measures.contains(&Measure::new(
            "pss-org-example-One-cold",
            i64::try_from(HOLDS * 1024).expect("bytes"),
            Unit::Bytes
        )));
        assert!(
            record
                .measures
                .contains(&Measure::new("memory-stalled", 0, Unit::Microseconds))
        );
        assert!(record.evidence.contains(&"kernel: unread".to_owned()));
        assert!(
            record.evidence.iter().any(|line| line.starts_with(
                "org-example-Two started warm: 10 start(s) judged, 0 taken again for memory \
                 stalls; median 160.0 MiB"
            ) && line.contains("beyond its budget of 150.0 MiB")),
            "{record:?}"
        );
        // Within its budget, the whole claim holds; the host said.
        lay(
            &machine,
            "/proc/sys/kernel/osrelease",
            "6.12.57+deb13-amd64\n",
        );
        lay(
            &machine,
            "/proc/meminfo",
            "MemTotal:       16123456 kB\nMemFree: 1 kB\n",
        );
        lay(&machine, "/sys/class/power_supply/AC/type", "Mains\n");
        lay(&machine, "/sys/class/power_supply/AC/online", "1\n");
        lay(&machine, "/sys/class/power_supply/BAT0/type", "Battery\n");
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let record = measured(
            &machine,
            (1000, &apps, &held_to(&apps, 150)),
            &mut played,
            &mut Clock::default(),
            45,
        );
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert!(
            record
                .measures
                .contains(&Measure::new("on-mains", 1, Unit::Count))
        );
        assert!(record.measures.contains(&Measure::new(
            "memory-total",
            16_123_456 * 1024,
            Unit::Bytes
        )));
        assert!(
            record
                .evidence
                .contains(&"kernel: 6.12.57+deb13-amd64".to_owned())
        );
    }

    /// R20.1 and the protection of the person's session -- an
    /// app that draws in software on a machine with a GPU fails, its
    /// memory not judged; an app of the kit or any app of the person
    /// already running leaves the claim unmet and nothing is started or
    /// stopped. Technique: partition (software, running, the person's
    /// apps). Oracle: specification -- R20.1, measurement 0396's protocol.
    ///
    /// Verifies: R20.1.
    #[test]
    fn an_app_in_software_fails_and_the_person_s_apps_are_never_touched() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        let apps = apps();
        let budgets = held_to(&apps, 150);
        let ask = |played: &mut Played<'_>, clock: &mut Clock, apps: &[App], budgets: &[Budget]| {
            measured(&machine, (1000, apps, budgets), played, clock, 45)
        };
        // Drawn in software: one start each, past its wait for the GPU.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.draws = false;
        let mut clock = Clock::default();
        let record = ask(&mut played, &mut clock, &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(played.calls.len(), 2 + 2 * 2 * 3);
        assert!(clock.now > i64::try_from(DRAWN_WITHIN.as_nanos()).expect("nanoseconds"));
        assert!(
            record.evidence.iter().any(|line| line.ends_with(
                "not judged, a software rasteriser's memory: its own process ran nothing on a \
                 GPU's render engine within 30 s, holding /dev/dri/renderD128 (R20.1)"
            )),
            "{record:?}"
        );
        // Running already: nothing started.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.running = Some(true);
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(played.calls, ["running app-org.example.One.service"]);
        played.running = None;
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        let person_s = format!(
            "{CGROUP}{}/app-other.service/cgroup.procs",
            apps_slice(1000)
        );
        lay(&machine, &person_s, "31337\n");
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(record.evidence[0].starts_with("the person runs apps already (processes [31337]"));
        assert_eq!(played.calls, Vec::<String>::new());
    }

    /// Verifies: what cannot be started, stopped, read or settled is said,
    /// never passed, and a stop that fails ends the claim. Technique:
    /// partition (each way a start goes wrong). Oracle: specification --
    /// measurement 0396's protocol.
    #[test]
    fn what_cannot_be_started_stopped_or_read_is_said_and_never_passed() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        let apps = apps();
        let budgets = held_to(&apps, 150);
        let ask = |played: &mut Played<'_>, clock: &mut Clock, apps: &[App], budgets: &[Budget]| {
            measured(&machine, (1000, apps, budgets), played, clock, 45)
        };
        // A start or a stop that fails; a stop that fails ends the claim.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.failing = (true, false);
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.contains("job ended failed"))
        );
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.failing = (false, true);
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(played.calls.len(), 2 + 3);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("nothing more is started: "))
        );
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.ends_with("not ended"))
        );
        std::fs::remove_dir_all(machine.path(&format!("{CGROUP}{}", apps_slice(1000))))
            .expect("removed");
        // An app without its budget is not started.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets[..1]);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .contains(&"org-example-Two has no budget: it is not started".to_owned())
        );
        // A main process that runs another program.
        let mut wrong = apps.clone();
        wrong[0].program = "/usr/bin/other".to_owned();
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let record = ask(&mut played, &mut Clock::default(), &wrong[..1], &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence.iter().any(|line| line.contains(
            "app-org.example.One.service's main process, 1000, runs \"/usr/bin/org-example-One\", not /usr/bin/other"
        )), "{record:?}");
        // A unit that never settles.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let mut clock = Clock {
            now: 0,
            busy: Some(machine.path(&format!(
                "{CGROUP}{}/cpu.stat",
                Played::group("app-org.example.One.service")
            ))),
        };
        let record = ask(&mut played, &mut clock, &apps[..1], &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence.iter().any(|line| line
                .contains("app-org.example.One.service did not settle within 90 s of its start")),
            "{record:?}"
        );
        // Every start stalled on memory: taken again to the most.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.stalls = true;
        let record = measured(
            &machine,
            (1000, &apps[..1], &budgets),
            &mut played,
            &mut Clock::default(),
            3,
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        // The fewest starts that decide are the fewest a run takes: ten
        // each.
        assert_eq!(played.calls.len(), 1 + 2 * 10 * 3);
        // No pressure file, no page cache's file: nothing is judged.
        std::fs::remove_file(machine.path(pressure::FILE)).expect("removed");
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let record = ask(&mut played, &mut Clock::default(), &apps[..1], &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.contains("the kernel keeps no pressure stall information")),
            "{record:?}"
        );
        std::fs::remove_dir_all(machine.path("/proc/sys/vm")).expect("removed");
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        let record = ask(&mut played, &mut Clock::default(), &apps[..1], &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.contains("/proc/sys/vm/drop_caches could not be written")),
            "{record:?}"
        );
    }

    /// Verifies: a start that leaves its unit running, an app the person
    /// opens during the run and an app without a DRM node are said, never
    /// passed. Technique: partition (a stop failed after a start failed; a
    /// look that finds her app, one that fails; no node held). Oracle:
    /// specification -- measurement 0396's protocol.
    #[test]
    fn what_the_person_or_the_gpu_interrupts_is_said_and_never_passed() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        let apps = apps();
        let budgets = held_to(&apps, 150);
        let ask = |played: &mut Played<'_>, clock: &mut Clock, apps: &[App], budgets: &[Budget]| {
            measured(&machine, (1000, apps, budgets), played, clock, 45)
        };
        // A start that failed and a stop that failed after it.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.failing = (true, true);
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(played.calls.len(), 2 + 3);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("nothing more is started: ")
                    && line.contains("; and it was not stopped: ")),
            "{record:?}"
        );
        // The person starts an app once the claim has looked: it is hers,
        // neither started nor stopped, and the claim is answered another
        // time; a look that fails then is said.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.later = Later::Runs;
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(played.calls.len(), 3);
        assert!(record.evidence.contains(
            &"nothing more is started: app-org.example.One.service runs already, the person's: \
              it is not stopped"
                .to_owned()
        ));
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.later = Later::Fails;
        let record = ask(&mut played, &mut Clock::default(), &apps, &budgets);
        assert_eq!(record.verdict, Verdict::Invalid);
        // Each series ends unmeasured at its first look: nothing is started.
        assert_eq!(played.calls.len(), 2 + 2 * 2);
        assert!(played.calls.iter().all(|call| call.starts_with("running ")));
        // An app that holds no DRM node draws in software.
        let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
        played.holds_a_node = false;
        let record = ask(&mut played, &mut Clock::default(), &apps[..1], &budgets);
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.contains("within 30 s, holding no DRM node (R20.1)")),
            "{record:?}"
        );
    }

    /// Verifies: a start whose main process's group, its group's processor
    /// time or its own size cannot be read is said and never judged.
    /// Technique: partition (each file a start's reading needs, missing).
    /// Oracle: specification -- measurement 0396's method, "Measured".
    #[test]
    fn a_start_whose_files_cannot_be_read_is_said_and_never_judged() {
        for (missing, said) in [
            (
                "cgroup",
                "app-org.example.One.service's main process, 1000, ended".to_owned(),
            ),
            (
                "cpu.stat",
                format!(
                    "{}'s processor time was not read",
                    Played::group("app-org.example.One.service")
                ),
            ),
            (
                "smaps_rollup",
                "app-org.example.One.service's own process ended".to_owned(),
            ),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = laid_out(directory.path(), "i915");
            let apps = apps();
            let budgets = held_to(&apps, 150);
            let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
            played.missing = Some(missing);
            let record = measured(
                &machine,
                (1000, &apps[..1], &budgets),
                &mut played,
                &mut Clock::default(),
                45,
            );
            assert_eq!(record.verdict, Verdict::Invalid, "{missing}: {record:?}");
            assert!(
                record.evidence.iter().any(|line| line.contains(&said)),
                "{missing}: {record:?}"
            );
            // Each start's unit is stopped: a start, then a stop, a series.
            assert_eq!(played.calls.len(), 1 + 2 * 3, "{missing}");
        }
    }

    /// Verifies: an app the person opens while the claim runs -- during an
    /// app's start or between two starts -- is hers: what was read beside
    /// it is not judged, nothing more is started, hers is never stopped,
    /// and the claim is unmet. Technique: state transition (her app opened
    /// during a start; after a stop). Oracle: specification -- measurement
    /// 0396's method, "The person": each app alone.
    #[test]
    fn an_app_the_person_opens_ends_the_run_unjudged() {
        let her_group = Played::group(HERS.0);
        for (opens, calls, said) in [
            (
                Opens::During,
                vec![
                    "running app-org.example.One.service",
                    "running app-org.example.Two.service",
                    "running app-org.example.One.service",
                    "start app-org.example.One.service",
                    "stop app-org.example.One.service",
                ],
                format!(
                    "nothing more is started: the person opened an app while \
                     app-org.example.One.service ran (processes [{}] in {}): what was read is \
                     not of an app alone, and is not judged; hers is not stopped",
                    HERS.1,
                    apps_slice(1000)
                ),
            ),
            (
                Opens::AfterStop,
                vec![
                    "running app-org.example.One.service",
                    "running app-org.example.Two.service",
                    "running app-org.example.One.service",
                    "start app-org.example.One.service",
                    "stop app-org.example.One.service",
                ],
                format!(
                    "nothing more is started: the person opened an app (processes [{}] in {}): \
                     it is hers, not stopped",
                    HERS.1,
                    apps_slice(1000)
                ),
            ),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = laid_out(directory.path(), "i915");
            let apps = apps();
            let budgets = held_to(&apps, 150);
            let mut played = Played::new(&machine, &apps, &[HOLDS, HOLDS]);
            played.opens = opens;
            let record = measured(
                &machine,
                (1000, &apps, &budgets),
                &mut played,
                &mut Clock::default(),
                45,
            );
            assert_eq!(record.verdict, Verdict::Unmet, "{opens:?}: {record:?}");
            assert_eq!(played.calls, calls, "{opens:?}");
            assert!(record.evidence.contains(&said), "{opens:?}: {record:?}");
            // Hers is where she left it.
            assert_eq!(
                memory::processes(&machine, &her_group),
                [HERS.1.parse::<u32>().expect("a process")],
                "{opens:?}"
            );
        }
    }

    /// Verifies: the claim asks the renderer first, then the one person's
    /// manager. Technique: state transition (no compositor, one person's,
    /// a manager that refuses, one that answers). Oracle: specification
    /// -- the claim's order of what it asks.
    #[test]
    fn the_claim_asks_the_renderer_then_the_person_s_manager() {
        let held = renderer(Verdict::Held, "on iris");
        let empty = tempfile::tempdir().expect("a directory");
        let nobody = Machine::under(empty.path());
        assert_eq!(run(&nobody, &Settings::default()).verdict, Verdict::Unmet);
        let record = asked(&nobody, &held, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [format!(
                "no process runs {COMPOSITOR}: no session to start the apps in"
            )]
        );
        // A socket's path holds 107 bytes: a shallow directory (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("asked").expect("a directory");
        let machine = laid_out(directory.path(), "i915");
        // A second person's compositor: whose session is not known.
        lay(
            &machine,
            "/proc/78/cgroup",
            "0::/user.slice/user-1001.slice/session-3.scope\n",
        );
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/78/exe")).expect("linked");
        let record = asked(&machine, &held, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the compositors run for 2 people ([1000, 1001]): the apps are measured in one \
                 person's session alone"
            ]
        );
        std::fs::remove_dir_all(machine.path("/proc/78")).expect("removed");
        // A session on its GPU whose renderer is not proven: nothing is
        // asked of the person's manager.
        let record = asked(
            &machine,
            &renderer(Verdict::Failed, "llvmpipe"),
            &Settings::default(),
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].starts_with("the session's renderer is not proven"),
            "{record:?}"
        );
        let record = asked(&machine, &held, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].starts_with("the person's manager at unix:path="));
        // The played manager says the first app runs: the person's own.
        let served = manager::tests::played(&machine, manager::tests::Played::Running);
        let record = asked(
            &machine,
            &held,
            &Settings {
                samples: Some(15),
                ..Settings::default()
            },
        );
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(record.evidence[0].ends_with(
            "runs already: each app is measured alone, and nothing of the person's is stopped"
        ));
        assert_eq!(
            served.join().expect("served"),
            ["Subscribe", "GetUnit", "Get"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// R22.7's verdict follows the median of the starts judged
        /// -- its point is their median, it holds an app exactly where that
        /// median is within the budget, decided or not, and a series of
        /// forty-five starts is always judged. Technique: property. Oracle:
        /// invariant -- the confidence sequence decides within only where
        /// more than half the starts are at or below the budget, and its
        /// median is Hyndman and Fan's (atomos-statistics).
        ///
        /// Verifies: R22.7.
        #[test]
        fn the_verdict_follows_the_median(
            values in proptest::collection::vec(100_u64..200, 10..60),
            budget in 100_u64..200,
        ) {
            let one = series(&values, budget, 45);
            prop_assert!(one.judged.len() <= 45);
            if one.ended.is_none() {
                // Open only while fewer than the most were taken.
                prop_assert_eq!(one.judged.len(), values.len());
                prop_assert!(values.len() < 45);
            }
            if let Some(Ended::Judged(judgement)) = &one.ended {
                let median = Sample::of_integers(&one.judged).expect("starts").median_rounded();
                prop_assert_eq!(judgement.median, median);
                let budget = i64::try_from(budget * 1024).expect("a size");
                prop_assert_eq!(judgement.standing.holds(), median <= budget);
                prop_assert!(judgement.standing.decided() || one.judged.len() == 45);
                let verdict = judged(std::slice::from_ref(&one), Vec::new(), Vec::new()).verdict;
                prop_assert_eq!(verdict == Verdict::Held, median <= budget);
            }
        }

        /// Verifies: starts all within the budget are decided within at the
        /// tenth, and starts all past it beyond. Technique: property.
        /// Oracle: invariant -- ten starts on one side of the bound put the
        /// 99 % confidence sequence of their median there, nine do not.
        #[test]
        fn starts_on_one_side_of_the_budget_are_decided_at_the_tenth(
            values in proptest::collection::vec(100_u64..200, 10..45),
            budget in 0_u64..300,
        ) {
            let within: Vec<u64> = values.iter().map(|value| (*value).min(budget)).collect();
            let above: Vec<u64> = values.iter().map(|value| (*value).max(budget + 1)).collect();
            for (side, standing) in [(within, Standing::Within), (above, Standing::Above)] {
                let one = series(&side, budget, 45);
                prop_assert_eq!(one.judged.len(), FEWEST_RUNS);
                let Some(Ended::Judged(judgement)) = &one.ended else {
                    return Err(TestCaseError::fail("undecided"));
                };
                prop_assert_eq!(judgement.standing, standing);
            }
        }

        /// Verifies: an app that holds more at every start is never judged
        /// better -- shifting every start up never turns one beyond its
        /// budget within it. Technique: metamorphic property. Oracle:
        /// invariant -- the starts at or below the budget, which decide, and
        /// the median move with the values.
        #[test]
        fn more_memory_at_every_start_is_never_judged_better(
            values in proptest::collection::vec(100_u64..200, 45),
            budget in 100_u64..200,
            more in 0_u64..50,
        ) {
            let holds = |values: &[u64]| match series(values, budget, 45).ended {
                Some(Ended::Judged(judgement)) => judgement.standing.holds(),
                other => panic!("undecided: {other:?}"),
            };
            let shifted: Vec<u64> = values.iter().map(|value| value + more).collect();
            prop_assert!(holds(&values) || !holds(&shifted));
        }
    }
}
