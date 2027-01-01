// SPDX-License-Identifier: Apache-2.0

//! `app-starts`: each app of the kit started alone in the person's session
//! on the machine's own graphics card, cold and warm, and where its start's
//! time goes, phase by phase -- the desktop's QEMU start suite's figures
//! (roadmap M22.32, `atomos_frametrace::suites`), measured where QEMU's
//! standard VGA cannot say them: on a GPU, whose compositor composites on
//! the card and whose commit is the card's own (the rulebook's R16.3,
//! R22.7 and R22.9; desktop-quality SP-5 and SE-3; roadmap M0.142 and
//! M0.631).
//!
//! **A start** runs from the act that opens the app as the person opens
//! it -- its item in the overview's dock clicked, the button's press
//! ([`crate::launcher`], [`crate::dock`]) -- to the presentation that
//! first showed its
//! window, which the compositor says in its journal with the processor
//! time the process had spent by then (the catalogue's
//! `compositor-window-first-presented`, read by
//! `atomos_frametrace::suites::first_presented`); and, beside it, from the
//! person's service manager spawning the app's main process -- its
//! service's `ExecMainStartTimestampMonotonic` ([`crate::manager::Spawns`])
//! -- where the QEMU suite begins it. Each app is started as `app-memory`
//! starts it, by the protocol the two share ([`crate::starts`]): opened by
//! the harness's keyboard and placing pointer through the dock -- never
//! the search, whose providers start whole apps as a name is typed --,
//! its window proven its own unit's, alone, cold
//! after the kernel's clean page cache was dropped and warm after its own
//! start before, a stall on memory of the start's own counted with it and
//! said, a start during which the rest of the machine stalled more than
//! [`starts::OUTSIDE`] beyond it taken again and never counted
//! ([`starts::Stalls`]); the first app opened once first,
//! not counted, so that a way of opening that shows no window ends the run
//! at once. Its **launch** runs from the click to the app's own `execve`
//! (SE-3's launch request to `execve`,
//! `atomos_frametrace::suites::launched_since`).
//!
//! **Its phases** are read from the kernel's trace as the QEMU suite reads
//! them (`atomos_frametrace::suites::phases`): the probes of the system
//! call wrappers and of DRM's atomic commits
//! (`atomos_frametrace::suites::PHASE_PROBES`) and their events and every
//! `execve` ([`events`]), recorded in a tracefs instance of the run's own
//! ([`instance`]) on the monotonic clock the compositor says its
//! presentations on ([`Recording`]). `kprobe_events` is the kernel's one
//! list for every instance: the run sets the probes in a group of its own
//! ([`group`], [`probes`]) -- named by its process, so that no other
//! probe, the frame claims' among them, shares a name with one of its --
//! and takes everything it set down on every path, a failed step's too,
//! in the order the kernel needs: its instance's tracing off and its
//! events disabled, the instance removed, the probes last, as a probe
//! whose event is enabled cannot be removed. What it set is bound to its
//! life, not to its orderly end: a run killed leaves its instance and its
//! probes named by a process that is gone, and the next claim of the
//! harness, whichever it is, takes them away before it runs, as the unit
//! that ran it does once it stopped ([`swept`]); never another's, never a
//! live run's. Where the probes cannot be set, nothing is started and no
//! figure is said.
//!
//! **What is said**, a start a line: the processor time to the first frame,
//! the wall clock from the spawn to it, the launch, the major page faults
//! of the app's process once its first frame was read
//! (`/proc/<pid>/stat`, read by the one reader of it,
//! [`crate::accounting::stat`]) -- by which a start says the cache
//! it really had: one asked cold that read no page from storage was warm,
//! and is taken again -- the GPU's driver whose render engine the app's own
//! process drew on (`drm-usage-stats`, the `gpu` claim's reader) and the
//! phases as the QEMU suite says them, its graphics driver's library among
//! them; and per app and cache the median of the counted starts by
//! `atomos_statistics`' one definition, with its 95 % confidence sequence.
//! A start whose trace lost events, or holds no `execve` of the app's
//! process, says so and is taken again: no figure of it is said from a
//! time it lacks.
//!
//! **The claim is a measurement**: it judges no bound until bounds are
//! measured on the test laptop (measurement 0184), and its verdict is
//! `recorded` where every series counted its starts on a GPU's render
//! engine. An app drawn on no GPU's render engine -- in software, as
//! llvmpipe draws -- makes the record invalid, so that a software start
//! never passes for a GPU's; as do a series left with fewer starts than
//! wanted, and a recording that could not be taken down.
//!
//! **Early clicks**: a cached run that was recorded opens each app once
//! more with its dock item clicked half a second after Super ([`early::EARLY`]),
//! as a person's quick click comes, where the measured starts give the
//! overview a second and a half ([`crate::overview::DOCK_SHOWN`]) -- a
//! guest's click at half a second opened nothing (2026-12-29). Whether each
//! window came, and its first frame's time from the click, is said and
//! counted apart (`early-opened`, `early-unopened`); no figure of the
//! counted starts comes from them, and a click that opened nothing judges
//! nothing ([`early::early`]).

use std::fmt::{self, Write as _};
use std::path::Path;
use std::time::Duration;

use atomos_frametrace::suites::{
    FirstPresented, PHASE_EVENTS, PHASE_PROBES, Phases, launched_since, lost, ms, phases,
};
use atomos_node::journal::file::Entry;
use atomos_statistics::{Level, QuantileSequence, Sample};

use super::gpu;
use super::resize::Screen;
use crate::accounting;
use crate::command::Settings;
use crate::injection::{Hardware, Placing, Typing};
use crate::journal_reader::{self, Journals, Waited};
use crate::launcher::{self, Launched, Launches, Unseen};
use crate::machine::{self, Machine};
use crate::manager::{self, Manager, Spawns};
use crate::memory;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;
use crate::starts::{self, Alone, App, Cache, Occupied, Person, apps_slice, kit};

pub mod early;

/// The claim's word.
pub const CLAIM: &str = "app-starts";

/// The claim's word with Mesa's shader cache off.
pub const CLAIM_UNCACHED: &str = "app-starts-uncached";

/// Mesa's variable that turns its shader cache off for a program it is set
/// for (Mesa's environment variables, `MESA_SHADER_CACHE_DISABLE`).
pub const UNCACHED: &str = "MESA_SHADER_CACHE_DISABLE";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 9] = [
    "R16.3", "R22.9", "R22.7", "SP-5", "SE-3", "M0.142", "M0.631", "M22.32", "0184",
];

/// Where tracefs keeps its instances.
pub const INSTANCES: &str = "/sys/kernel/tracing/instances";

/// What the name of a run's own tracefs instance begins with, the run's
/// process ID after it ([`instance`]): no recording of anyone else's shares
/// its buffer, its clock or its events, and a run that is gone is known by
/// its name ([`swept`]).
pub const INSTANCE_PREFIX: &str = "atomos-hardware-harness-starts-";

/// What the name of a run's own group of probes begins with, the run's
/// process ID after it ([`group`]): a group's name is a C identifier's
/// letters, and no other probe -- the frame claims' `frametrace` group
/// among them -- shares one with the claim's.
pub const GROUP_PREFIX: &str = "atomos_harness_starts_";

/// The harness's name as the kernel keeps a process's (`comm`, its first
/// fifteen bytes): a run whose process ID names no process, or one of
/// another name, is gone.
pub const COMM: &str = "atomos-hardware";

/// The kernel's one list of probes, which every instance's events are
/// made from.
pub const KPROBE_EVENTS: &str = "/sys/kernel/tracing/kprobe_events";

/// The group the kernel puts a probe in that names none.
pub const DEFAULT_GROUP: &str = "kprobes";

/// The event of every `execve`, as a directory under `events/`: a start's
/// own, from which its phases are counted.
pub const EXECUTED: &str = "sched/sched_process_exec";

/// The instance's clock: the monotonic clock, which the compositor says
/// its presentations on and the manager its spawns.
pub const CLOCK: &str = "mono";

/// The instance's buffer on each CPU, in KiB: a start's events many times
/// over -- the QEMU suite's warm start opened 377 files, its main thread's
/// sends and the commits beside them a few dozen more -- 48 MiB of memory
/// on the test laptop's twelve CPUs for the length of the claim.
pub const BUFFER_KIB: u32 = 4_096;

/// The longest an app is given to show its first window: a liveness bound,
/// a hundred times SP-5's 320 ms of a cold start.
pub const PRESENTED_WITHIN: Duration = Duration::from_secs(30);

/// The starts counted of each app and cache where `--samples` says none:
/// SP-5's fifteen, as the QEMU suite counts its quiet runs.
pub const COUNTED: usize = 15;

/// The most `--samples` asks counted: CONTRIBUTING §5d rule 45's most
/// runs.
pub const MOST_COUNTED: usize = 45;

/// The instance of the run `run`, by its process ID.
#[must_use]
pub fn instance(run: u32) -> String {
    format!("{INSTANCES}/{INSTANCE_PREFIX}{run}")
}

/// The group of the probes of the run `run`, by its process ID.
#[must_use]
pub fn group(run: u32) -> String {
    format!("{GROUP_PREFIX}{run}")
}

/// The start suites' probes (`PHASE_PROBES`) as the run `run` sets them:
/// each in the run's own group, its event's name -- which the phases are
/// read by -- kept.
#[must_use]
pub fn probes(run: u32) -> Vec<String> {
    let group = group(run);
    PHASE_PROBES
        .iter()
        .filter_map(|probe| {
            let (head, place) = probe.split_once(' ')?;
            let (kind, name) = head.split_once(':')?;
            let event = name.rsplit('/').next()?;
            Some(format!("{kind}:{group}/{event} {place}"))
        })
        .collect()
}

/// The events the run `run`'s instance enables, as directories under
/// `events/`: its probes' group, DRM's flip of a display without blanks
/// (`PHASE_EVENTS`' last) and every `execve`.
#[must_use]
pub fn events(run: u32) -> [String; 3] {
    [group(run), PHASE_EVENTS[2].to_owned(), EXECUTED.to_owned()]
}

/// How tracefs makes and removes an instance: the seam its tests replace
/// with plain directories, which hold their files as a kernel's do not.
pub trait Instances {
    /// The run that makes them: its process's ID.
    fn run(&self) -> u32;

    /// The instance `directory` made, its files and events with it.
    ///
    /// # Errors
    ///
    /// Where it could not be made.
    fn make(&self, directory: &Path) -> Result<(), std::io::Error>;

    /// The instance `directory` removed, with everything set in it.
    ///
    /// # Errors
    ///
    /// Where it could not be removed.
    fn remove(&self, directory: &Path) -> Result<(), std::io::Error>;
}

/// The kernel's tracefs: an instance made by `mkdir`, removed by `rmdir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kernel;

impl Instances for Kernel {
    fn run(&self) -> u32 {
        std::process::id()
    }

    fn make(&self, directory: &Path) -> Result<(), std::io::Error> {
        std::fs::create_dir(directory)
    }

    fn remove(&self, directory: &Path) -> Result<(), std::io::Error> {
        std::fs::remove_dir(directory)
    }
}

atomos_error::error! {
    /// Why the recording failed.
    #[derive(Debug)]
    pub enum Error {
        /// This instance could not be made.
        #[error("the tracefs instance {0} could not be made")]
        Made(String, #[source] std::io::Error),
        /// This instance could not be taken away.
        #[error("the tracefs instance {0} could not be taken away")]
        Removed(String, #[source] std::io::Error),
        /// A file of tracefs could not be written or read.
        #[error(transparent)]
        Machine(#[from] machine::Error),
    }
}

/// The name the kernel lists `probe` by -- a line of `kprobe_events`, as
/// set or as listed, `<p|r>[maxactive]:[<group>/]<event> <place> ...` --:
/// `<group>/<event>`, its group the kernel's default where it names none.
fn listed(probe: &str) -> Option<String> {
    let (kind, name) = probe.split_whitespace().next()?.split_once(':')?;
    if !kind.starts_with(['p', 'r']) || name.is_empty() {
        return None;
    }
    Some(if name.contains('/') {
        name.to_owned()
    } else {
        format!("{DEFAULT_GROUP}/{name}")
    })
}

/// Each probe of the group `group` that `machine`'s kernel lists removed.
fn group_removed(machine: &Machine, group: &str) -> Result<(), Error> {
    let set = machine.text(KPROBE_EVENTS)?;
    let ours = format!("{group}/");
    for name in set
        .lines()
        .filter_map(listed)
        .filter(|name| name.starts_with(&ours))
    {
        machine.append(KPROBE_EVENTS, &format!("-:{name}\n"))?;
    }
    Ok(())
}

/// Whether the run `run` is alive on `machine`: its process there, and the
/// harness's.
fn alive(machine: &Machine, run: u32) -> bool {
    machine
        .text(&format!("/proc/{run}/comm"))
        .is_ok_and(|comm| comm.trim_end() == COMM)
}

/// What the claim's runs that are gone left on `machine` taken away --
/// whatever ended them, a kill among them: each instance and each group
/// of probes named by a run whose process is no longer the harness's, the
/// instance first (its removal disables its events), then its probes,
/// which an enabled event keeps. Never another's probe, never a live
/// run's. Every claim sweeps before it runs ([`super::run`]), as does the
/// unit that runs it once it stopped (`atomos-hardware-harness sweep`).
///
/// # Errors
///
/// [`Error`] for the first step that failed.
pub fn swept(machine: &Machine, instances: &impl Instances) -> Result<Vec<u32>, Error> {
    let set = if machine.path(KPROBE_EVENTS).exists() {
        machine.text(KPROBE_EVENTS)?
    } else {
        String::new()
    };
    let mut runs: Vec<u32> = machine
        .names(INSTANCES)
        .iter()
        .filter_map(|name| name.strip_prefix(INSTANCE_PREFIX)?.parse().ok())
        .chain(set.lines().filter_map(listed).filter_map(|name| {
            name.split_once('/')?
                .0
                .strip_prefix(GROUP_PREFIX)?
                .parse()
                .ok()
        }))
        .filter(|run| !alive(machine, *run))
        .collect();
    runs.sort_unstable();
    runs.dedup();
    for run in &runs {
        let left = instance(*run);
        let directory = machine.path(&left);
        if directory.exists() {
            instances
                .remove(&directory)
                .map_err(|source| Error::Removed(left, source))?;
        }
        group_removed(machine, &group(*run))?;
    }
    Ok(runs)
}

/// The recording of each start's trace, in the run's own instance.
#[derive(Debug)]
pub struct Recording<'a, I> {
    machine: &'a Machine,
    instances: &'a I,
    /// The run, by its process ID.
    run: u32,
}

impl<'a, I: Instances> Recording<'a, I> {
    /// The recording set up on `machine` -- what a run that ended before
    /// its teardown left taken away first, its instance made by
    /// `instances`, the probes set and the events enabled --, its tracing
    /// off until a start begins.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first step that failed; what the steps before it
    /// set is taken down again.
    pub fn set_up(machine: &'a Machine, instances: &'a I) -> Result<Self, Error> {
        let recording = Self {
            machine,
            instances,
            run: instances.run(),
        };
        if let Err(error) = recording.started() {
            // The failure answered is the setting up's; what it set is taken
            // down for its effect, and fails, where it does, for the same
            // cause.
            let _down = recording.down();
            return Err(error);
        }
        Ok(recording)
    }

    /// The steps of [`Recording::set_up`], up to the first that fails.
    fn started(&self) -> Result<(), Error> {
        // What the claim's runs that are gone left; then what a run of
        // this process's ID left, which can only be a gone one's: its
        // instance first, whose removal disables its events, then its
        // probes, which an enabled event keeps.
        swept(self.machine, self.instances)?;
        let name = instance(self.run);
        let directory = self.machine.path(&name);
        if directory.exists() {
            self.instances
                .remove(&directory)
                .map_err(|source| Error::Removed(name.clone(), source))?;
        }
        self.probes_removed()?;
        self.instances
            .make(&directory)
            .map_err(|source| Error::Made(name, source))?;
        self.write("tracing_on", "0")?;
        self.write("trace_clock", CLOCK)?;
        self.write("buffer_size_kb", &BUFFER_KIB.to_string())?;
        for probe in probes(self.run) {
            self.machine.append(KPROBE_EVENTS, &format!("{probe}\n"))?;
        }
        for event in events(self.run) {
            self.write(&format!("events/{event}/enable"), "1")?;
        }
        Ok(())
    }

    /// Each of the run's probes the kernel lists removed.
    fn probes_removed(&self) -> Result<(), Error> {
        group_removed(self.machine, &group(self.run))
    }

    /// `text` written to the instance's file `file`.
    fn write(&self, file: &str, text: &str) -> Result<(), Error> {
        Ok(self
            .machine
            .write(&format!("{}/{file}", instance(self.run)), text)?)
    }

    /// A start's recording begun: the buffer emptied -- `trace` opened for
    /// writing and truncated -- and tracing on.
    ///
    /// # Errors
    ///
    /// [`Error::Machine`] where a file could not be written.
    pub fn begin(&self) -> Result<(), Error> {
        self.write("trace", "")?;
        self.write("tracing_on", "1")
    }

    /// A start's recording ended: tracing off, and the trace read.
    ///
    /// # Errors
    ///
    /// [`Error::Machine`] where a file could not be written or read.
    pub fn ended(&self) -> Result<String, Error> {
        self.write("tracing_on", "0")?;
        Ok(self
            .machine
            .text(&format!("{}/trace", instance(self.run)))?)
    }

    /// Everything the recording set taken down, every step whichever
    /// failed before it, in the order the kernel needs: tracing off, each
    /// event disabled, the instance removed, the probes removed.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first step that failed.
    pub fn taken_down(self) -> Result<(), Error> {
        self.down()
    }

    /// The steps of [`Recording::taken_down`].
    fn down(&self) -> Result<(), Error> {
        let name = instance(self.run);
        let directory = self.machine.path(&name);
        let mut down = Ok(());
        if directory.exists() {
            down = down.and(self.write("tracing_on", "0"));
            for event in events(self.run) {
                let enable = format!("events/{event}/enable");
                if self.machine.path(&format!("{name}/{enable}")).exists() {
                    down = down.and(self.write(&enable, "0"));
                }
            }
            down = down.and(
                self.instances
                    .remove(&directory)
                    .map_err(|source| Error::Removed(name.clone(), source)),
            );
        }
        down.and(self.probes_removed())
    }
}

/// What the claim asks of the session's compositor: when the app's first
/// window was shown -- the seam its tests replace.
pub trait Presentations {
    /// What a start listens to from before its request on.
    type Listening;

    /// The compositor listened to from now on.
    fn listen(&mut self) -> Self::Listening;

    /// The compositor's first presentation of a window of the process
    /// `pid`, said in what `listening` heard.
    ///
    /// # Errors
    ///
    /// [`Unseen`] where none was read.
    fn presented(&mut self, listening: Self::Listening, pid: u32)
    -> Result<FirstPresented, Unseen>;
}

/// The machine's journal, where its compositor says each first
/// presentation, waited for at most `bound`.
#[derive(Debug, Clone, Copy)]
pub struct Journal<'a> {
    machine: &'a Machine,
    bound: Duration,
}

impl<'a> Journal<'a> {
    /// The journal of `machine`, each presentation waited for at most
    /// `bound`.
    #[must_use]
    pub const fn of(machine: &'a Machine, bound: Duration) -> Self {
        Self { machine, bound }
    }
}

impl Presentations for Journal<'_> {
    type Listening = Result<Journals, journal_reader::Error>;

    fn listen(&mut self) -> Self::Listening {
        Journals::from_now(self.machine)
    }

    fn presented(
        &mut self,
        listening: Self::Listening,
        pid: u32,
    ) -> Result<FirstPresented, Unseen> {
        let waited = listening?.first(&|entry| presented_in(entry, pid).is_some(), self.bound)?;
        window_shown(waited, pid, self.bound)
    }
}

/// The first presentation of a window of the process `pid` the wait for it
/// came to, or why there was none within `bound`: what of the journal could
/// not be read said with it.
fn window_shown(
    Waited { entry, unread }: Waited,
    pid: u32,
    bound: Duration,
) -> Result<FirstPresented, Unseen> {
    entry
        .and_then(|entry| presented_in(&entry, pid))
        .ok_or(Unseen::NoWindow {
            pid: Some(pid),
            within: bound,
            unread,
        })
}

atomos_error::error! {
    /// Why a start's reading refused it.
    #[derive(Debug)]
    pub enum Unread {
        /// Its recording failed.
        #[error(transparent)]
        Recording(#[from] Error),
        /// Its window was not seen.
        #[error(transparent)]
        Unseen(#[from] Unseen),
        /// The person's manager did not say its spawn.
        #[error(transparent)]
        Spawn(#[from] manager::Error),
        /// The major page faults of this process were not read.
        #[error("process {0}'s major page faults were not read, so its start's cache is not known")]
        Faults(u32),
    }
}

/// The first presentation of a window of the process `pid` that `entry`
/// of the journal says.
fn presented_in(entry: &Entry, pid: u32) -> Option<FirstPresented> {
    presentation(|name| entry.field(name), pid)
}

/// The first presentation of a window of the process `pid` that an entry
/// whose fields `field` reads says: the catalogue's
/// `compositor-window-first-presented`, said by the compositor's program
/// (journald's `_EXE`); none for any other entry.
#[must_use]
pub fn presentation<'a>(
    field: impl Fn(&str) -> Option<&'a [u8]>,
    pid: u32,
) -> Option<FirstPresented> {
    launcher::window(field).filter(|presented| presented.pid == i64::from(pid))
}

/// One start, counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The processor time the app's process spent to its first frame, in
    /// microseconds.
    pub processor_us: i64,
    /// The wall clock from the click, which opened it, to its first frame, in
    /// microseconds.
    pub wall_us: i64,
    /// The wall clock from the manager's spawn of its process to its first
    /// frame, in microseconds: where the QEMU suite begins a start.
    pub spawned_us: i64,
    /// From the click to its `execve`, in microseconds.
    pub launch_us: i64,
    /// The major page faults of its process once its first frame was read
    /// from the journal: pages read from storage, a few of them perhaps
    /// after the frame.
    pub faults: u64,
    /// The drivers of the GPUs whose render engines its own process drew
    /// on; none where it drew in software.
    pub drawn: Vec<String>,
    /// Where its time went.
    pub phases: Phases,
}

/// The GPUs `drawn` names: each driver's render engine, or none.
fn drawn_on(drawn: &[String]) -> String {
    if drawn.is_empty() {
        "no GPU's render engine (in software)".to_owned()
    } else {
        format!("{}'s render engine", drawn.join(" and "))
    }
}

impl fmt::Display for Started {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of processor time, {} from the click to its first frame ({} from its spawn), {} \
             from the click to its execve; {} major page faults; drawn on {}; phases: {}",
            ms(Some(self.processor_us)),
            ms(Some(self.wall_us)),
            ms(Some(self.spawned_us)),
            ms(Some(self.launch_us)),
            self.faults,
            drawn_on(&self.drawn),
            self.phases
        )
    }
}

/// What a start's reading came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// Counted.
    Counted(Box<Started>),
    /// Not counted, as said: taken again.
    Again(String),
}

/// A start of the process `pid` running `program`, asked as `cache`,
/// judged from what was read of it: requested -- the dock item clicked -- at
/// `requested_us` and spawned at `spawned_us` of the monotonic clock, its
/// first window `presented`, its process's major page `faults` by then,
/// the GPUs it `drawn` on, and the `trace` of its start. Counted, or taken
/// again where the trace lost events or holds no `execve` of `program` by
/// it, where its request came after that `execve` or its frame before its
/// spawn, or where it was asked cold and read no page from storage.
#[must_use]
pub fn timed(
    (pid, program, cache): (u32, &str, Cache),
    (requested_us, spawned_us): (i64, i64),
    presented: &FirstPresented,
    (faults, drawn): (u64, Vec<String>),
    trace: &str,
) -> Reading {
    match lost(trace) {
        None => {
            return Reading::Again(
                "its trace says nowhere how many events were written and kept, so a loss could \
                 not be seen"
                    .to_owned(),
            );
        }
        Some(0) => {}
        Some(lost) => return Reading::Again(format!("its trace lost {lost} event(s)")),
    }
    let process = (i64::from(pid), program);
    let Some(phases) = phases(trace, process, presented.at_us) else {
        return Reading::Again(format!(
            "no execve of {program} by process {pid} in its trace: neither its phases nor its \
             launch are said"
        ));
    };
    let Some(launch_us) = launched_since(trace, requested_us, process) else {
        return Reading::Again(format!("process {pid}'s execve came before its request"));
    };
    let wall_us = presented.at_us.saturating_sub(requested_us);
    let spawned_us = presented.at_us.saturating_sub(spawned_us);
    if spawned_us < 0 {
        return Reading::Again(format!(
            "process {pid}'s first frame was said before its spawn"
        ));
    }
    if cache == Cache::Cold && faults == 0 {
        return Reading::Again(
            "asked cold, found warm: its process read no page from storage (0 major page faults)"
                .to_owned(),
        );
    }
    Reading::Counted(Box::new(Started {
        processor_us: presented.processor_us,
        wall_us,
        spawned_us,
        launch_us,
        faults,
        drawn,
        phases,
    }))
}

/// The drivers of the GPUs whose render engines `machine`'s process `pid`
/// ran work on, sorted, each once (`drm-usage-stats`).
fn drawn(machine: &Machine, pid: u32) -> Vec<String> {
    let (clients, _) = gpu::clients(machine, &[pid]);
    let mut drivers: Vec<String> = clients
        .values()
        .filter(|client| gpu::render(client).is_some_and(|(_, work)| work > 0))
        .map(|client| client.driver.clone())
        .collect();
    drivers.sort();
    drivers.dedup();
    drivers
}

/// What the claim reads of a start: the compositor's word of its first
/// frame, its trace, and its unit's spawn, page faults and drawing.
struct Timing<'a, 'm, P, I> {
    machine: &'m Machine,
    session: &'a mut P,
    recording: &'a Recording<'m, I>,
    app: &'a App,
    cache: Cache,
}

impl<U: Spawns, P: Presentations, I: Instances> starts::Reading<U> for Timing<'_, '_, P, I> {
    type Begun = P::Listening;
    type Read = Reading;
    type Refusal = Unread;

    fn begin(&mut self) -> Result<Self::Begun, Unread> {
        self.recording.begin()?;
        Ok(self.session.listen())
    }

    fn read(
        &mut self,
        listening: Self::Begun,
        units: &mut U,
        Launched {
            requested_us: requested,
            pid,
        }: Launched,
    ) -> Result<Reading, Unread> {
        let presented = self.session.presented(listening, pid);
        let faults = self
            .machine
            .text(&format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|text| accounting::stat(&text))
            .map(|stat| stat.major_faults);
        let drawn = drawn(self.machine, pid);
        let trace = self.recording.ended();
        let spawned = units.spawned(&self.app.unit);
        let presented = presented?;
        let trace = trace?;
        let spawned = spawned?;
        let faults = faults.ok_or(Unread::Faults(pid))?;
        Ok(timed(
            (pid, &self.app.program, self.cache),
            (requested, i64::try_from(spawned).unwrap_or(i64::MAX)),
            &presented,
            (faults, drawn),
            &trace,
        ))
    }
}

/// One app's starts of one kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Series {
    /// The app, by its program's name.
    pub app: String,
    /// How it was started.
    pub cache: Cache,
    /// The starts counted, in order.
    pub counted: Vec<Started>,
    /// The starts taken again.
    pub again: usize,
    /// Why it ended before its starts were counted, where it did.
    pub ended: Option<String>,
}

impl Series {
    /// No start yet of `app` started as `cache`.
    #[must_use]
    pub fn new(app: &str, cache: Cache) -> Self {
        Self {
            app: app.to_owned(),
            cache,
            counted: Vec::new(),
            again: 0,
            ended: None,
        }
    }

    /// The starts taken.
    #[must_use]
    pub fn taken(&self) -> usize {
        self.counted.len() + self.again
    }

    /// Whether it takes another start, `wanted` counted: neither ended nor
    /// counted to its wanted, nor taken twice as often.
    #[must_use]
    pub fn open(&self, wanted: usize) -> bool {
        self.ended.is_none()
            && self.counted.len() < wanted
            && self.taken() < wanted.saturating_mul(2)
    }
}

/// The median of `values` by `atomos_statistics`' one definition, said
/// as `what` names it, with the bounds of its 95 % confidence sequence.
fn middle(values: &[i64], what: &str) -> String {
    let mut sequence = QuantileSequence::new(Level::MEDIAN, Level::percent::<95>());
    for value in values {
        sequence.observe_integer(*value);
    }
    let bound = |value: Option<i64>| value.map_or_else(|| "-".to_owned(), |us| ms(Some(us)));
    format!(
        "{} {what} (95 % between {} and {})",
        ms(Sample::of_integers(values)
            .ok()
            .map(|sample| sample.median_rounded())),
        bound(sequence.lower_rounded()),
        bound(sequence.upper_rounded())
    )
}

/// The median of what `phase` reads of each start of `counted` that has
/// it, said; `none` where none has it.
fn phase_median(counted: &[Started], phase: impl Fn(&Phases) -> Option<i64>) -> String {
    let values: Vec<i64> = counted
        .iter()
        .filter_map(|started| phase(&started.phases))
        .collect();
    ms(Sample::of_integers(&values)
        .ok()
        .map(|sample| sample.median_rounded()))
}

/// The medians of the phases of `counted`, named as the phases are.
fn phases_said(counted: &[Started]) -> String {
    let driver = counted
        .iter()
        .find_map(|started| started.phases.driver.as_ref())
        .map_or_else(String::new, |(_, path)| format!(" ({path})"));
    format!(
        "loaded {}, Wayland {}, first font {}, icons {}, driver {}{driver}, last library {}, \
         render node {}, shader cache {} to {}, the last message to the compositor {}, \
         presented {}; the last atomic commit called {} and returned {}, its flip {}",
        phase_median(counted, |phases| phases.loaded),
        phase_median(counted, |phases| phases.wayland),
        phase_median(counted, |phases| phases.font),
        phase_median(counted, |phases| phases.icons),
        phase_median(counted, |phases| phases.driver.as_ref().map(|(at, _)| *at)),
        phase_median(counted, |phases| phases.libraries),
        phase_median(counted, |phases| phases.render_node),
        phase_median(counted, |phases| phases.shader_cache.map(|(from, _)| from)),
        phase_median(counted, |phases| phases.shader_cache.map(|(_, to)| to)),
        phase_median(counted, |phases| phases.sends.last().copied()),
        phase_median(counted, |phases| Some(phases.presented)),
        phase_median(counted, |phases| phases.atomic.map(|(at, _)| at)),
        phase_median(counted, |phases| phases.atomic.and_then(|(_, done)| done)),
        phase_median(counted, |phases| phases.flip),
    )
}

/// How the claim's starts ended besides their series.
#[derive(Debug)]
pub struct Ending {
    /// Why nothing more was started, where something stopped it: the
    /// person's app (`true`), or a unit that could not be stopped.
    pub halted: Option<bool>,
    /// Whether the recording was taken down, or why not.
    pub down: Result<(), String>,
}

/// The claim's verdict, measures and evidence from its `series`, each
/// wanting `wanted` starts counted, `host`'s measures and `said`, its
/// lines so far, and how it ended.
#[must_use]
pub fn judged(
    series: &[Series],
    wanted: usize,
    (host, said): (Vec<Measure>, Vec<String>),
    ending: &Ending,
) -> Record {
    let mut measures = Vec::new();
    let mut evidence = said;
    let mut short = false;
    let mut software = false;
    let mut longest: Option<i64> = None;
    for one in series {
        let name = format!("{}-{}", one.app, one.cache.word());
        measures.push(Measure::new(
            &format!("starts-{name}"),
            i64::try_from(one.counted.len()).unwrap_or(i64::MAX),
            Unit::Count,
        ));
        let mut line = format!(
            "{} started {}: {} start(s) counted of the {wanted} wanted, {} taken again",
            one.app,
            one.cache.word(),
            one.counted.len(),
            one.again
        );
        if let Some(why) = &one.ended {
            let _ = write!(line, "; ended: {why}");
        }
        short |= one.counted.len() < wanted;
        let values = [
            one.counted
                .iter()
                .map(|started| started.processor_us)
                .collect::<Vec<_>>(),
            one.counted.iter().map(|started| started.wall_us).collect(),
            one.counted
                .iter()
                .map(|started| started.launch_us)
                .collect(),
        ];
        for (figure, values) in ["processor", "wall", "launch"].iter().zip(&values) {
            if let Ok(sample) = Sample::of_integers(values) {
                let median = sample.median_rounded();
                if *figure == "wall" {
                    longest = longest.max(Some(median));
                }
                measures.push(Measure::new(
                    &format!("{figure}-{name}"),
                    median,
                    Unit::Microseconds,
                ));
            }
        }
        if !one.counted.is_empty() {
            let mut drivers: Vec<String> = one
                .counted
                .iter()
                .flat_map(|started| started.drawn.clone())
                .collect();
            drivers.sort();
            drivers.dedup();
            let drawn_everywhere = one.counted.iter().all(|started| !started.drawn.is_empty());
            software |= !drawn_everywhere;
            let _ = write!(
                line,
                "; medians: {}, {}, {}; the phases' medians: {}; drawn on {}",
                middle(&values[0], "of processor time"),
                middle(&values[1], "from the click to its first frame"),
                middle(&values[2], "from the click to its execve"),
                phases_said(&one.counted),
                if drawn_everywhere {
                    drawn_on(&drivers)
                } else {
                    drawn_on(&[])
                }
            );
        }
        evidence.push(line);
    }
    if let Some(longest) = longest {
        measures.insert(0, Measure::new("wall-longest", longest, Unit::Microseconds));
    }
    measures.extend(host);
    if software {
        evidence.push(
            "a start drew on no GPU's render engine: its figures are a software rasteriser's, \
             never a GPU's"
                .to_owned(),
        );
    }
    if let Err(why) = &ending.down {
        evidence.push(format!("the recording was not taken down: {why}"));
    }
    // A recording not taken down leaves the kernel's probes set: that is
    // said by the verdict whatever else halted the run.
    let verdict = match ending.halted {
        _ if ending.down.is_err() => Verdict::Invalid,
        Some(true) => Verdict::Unmet,
        Some(false) => Verdict::Invalid,
        None if short || software || series.is_empty() => Verdict::Invalid,
        None => Verdict::Recorded,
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

/// The starts counted of each app and cache that `settings` asks:
/// `--samples`, [`COUNTED`] by default, one to [`MOST_COUNTED`].
#[must_use]
pub fn wanted(settings: &Settings) -> usize {
    settings
        .samples
        .map_or(COUNTED, |samples| {
            usize::try_from(samples).unwrap_or(MOST_COUNTED)
        })
        .clamp(1, MOST_COUNTED)
}

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    let drive = Hardware::new(machine, machine.uinput(), Wall);
    asked(
        machine,
        settings,
        (Shaders::Cached, &Kernel),
        (drive, |pid| starts::screen_of(machine, pid)),
    )
}

/// The claim `app-starts-uncached` asked of `machine`: the same starts with
/// Mesa's shader cache off for every app the person's manager starts.
#[must_use]
pub fn run_uncached(machine: &Machine, settings: &Settings) -> Record {
    let drive = Hardware::new(machine, machine.uinput(), Wall);
    uncached(asked(
        machine,
        settings,
        (Shaders::Uncached, &Kernel),
        (drive, |pid| starts::screen_of(machine, pid)),
    ))
}

/// `record`, the claim's, named as `app-starts-uncached`'s.
fn uncached(mut record: Record) -> Record {
    CLAIM_UNCACHED.clone_into(&mut record.claim);
    record
}

/// The claim asked of `machine`, Mesa's shader cache as `shaders` says,
/// its instance made by `instances`: the person's apps opened as she opens
/// them by `hands` -- the harness's keyboard and placing pointer, and the
/// reading of her screen ([`starts::opened`]).
fn asked(
    machine: &Machine,
    settings: &Settings,
    (shaders, instances): (Shaders, &impl Instances),
    hands: (
        impl Typing + Placing,
        impl FnOnce(u32) -> Result<Screen, (Verdict, String)>,
    ),
) -> Record {
    let uid = match starts::person_of(machine, &session::compositors(machine)) {
        Ok(uid) => uid,
        Err(unpeopled) => {
            return record(
                Verdict::Unmet,
                Vec::new(),
                vec![atomos_error::said(&unpeopled)],
            );
        }
    };
    let kit = kit();
    starts::opened(
        machine,
        (uid, &kit, PRESENTED_WITHIN),
        starts::By::Dock,
        hands,
        |person, apps| {
            with_shaders(person, shaders, |person| {
                let mut session = Journal::of(machine, PRESENTED_WITHIN);
                let record = measured(
                    machine,
                    (uid, apps),
                    (person, &mut session, instances),
                    wanted(settings),
                );
                early::early(
                    machine,
                    (uid, apps),
                    (person, &mut session),
                    (shaders, record),
                    early::hurried,
                )
            })
        },
    )
    .unwrap_or_else(|(verdict, why)| record(verdict, Vec::new(), vec![why]))
}

/// Whether Mesa's shader cache is on for the apps started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shaders {
    /// As the person's session has it: on.
    Cached,
    /// Off: [`UNCACHED`] set in the person's manager for the run, and
    /// unset at its end, whatever ended it.
    Uncached,
}

/// What `measure` records, with the `person`'s manager set for
/// `shaders` first: a cached run refused where the manager's environment
/// turns Mesa's shader cache off -- a leftover of an uncached run that did
/// not end, or the person's own --, an uncached run's variable set before
/// and unset after it, whatever it came to.
pub fn with_shaders<L>(
    person: &mut Person<Manager, L>,
    shaders: Shaders,
    measure: impl FnOnce(&mut Person<Manager, L>) -> Record,
) -> Record {
    let set = match shaders {
        Shaders::Cached => person.units.environment().map(|environment| {
            environment
                .iter()
                .find(|variable| variable.starts_with(&format!("{UNCACHED}=")))
                .map(|variable| {
                    format!(
                        "the person's manager sets {variable} for every app it starts: a start \
                         with Mesa's shader cache is not measured; `{CLAIM_UNCACHED}` sets it \
                         for its run alone"
                    )
                })
        }),
        Shaders::Uncached => person
            .units
            .set_environment(&format!("{UNCACHED}=true"))
            .map(|()| None),
    };
    match set {
        Ok(None) => {}
        Ok(Some(refusal)) => return record(Verdict::Invalid, Vec::new(), vec![refusal]),
        Err(error) => {
            return record(
                Verdict::Invalid,
                Vec::new(),
                vec![atomos_error::said(&error)],
            );
        }
    }
    let mut measured = measure(person);
    if shaders == Shaders::Uncached {
        measured.evidence.push(format!(
            "{UNCACHED}=true was set in the person's manager for the run"
        ));
        if let Err(error) = person.units.unset_environment(UNCACHED) {
            measured.verdict = Verdict::Invalid;
            measured.evidence.push(format!(
                "{UNCACHED} was not unset in the person's manager: {}",
                atomos_error::said(&error)
            ));
        }
    }
    measured
}

/// What is said beside a start of its `stalls` on memory: nothing where
/// no task stalled.
pub(crate) fn beside(stalls: starts::Stalls) -> String {
    if stalls.machine == 0 && stalls.own == 0 {
        String::new()
    } else {
        format!("; {stalls}")
    }
}

/// `one` series with its start `start`, which came to `alone`, taken in,
/// and said in `said`: counted, taken again, or the series ended; or why
/// nothing more is to be started, and whether the person's app is why.
fn taken(
    one: &mut Series,
    alone: Alone<Reading, Unread>,
    start: &str,
    said: &mut Vec<String>,
) -> Option<(String, bool)> {
    match alone {
        Alone::Read {
            stalls: Some(stalls),
            ..
        } if stalls.outside() > starts::OUTSIDE => {
            said.push(format!(
                "{start}: not counted: the rest of the machine stalled on memory for at least {} \
                 microseconds during it, more than {}; {stalls}",
                stalls.outside(),
                starts::OUTSIDE
            ));
            one.again += 1;
        }
        Alone::Read {
            read: Reading::Counted(started),
            stalls: Some(stalls),
        } => {
            said.push(format!("{start}: {started}{}", beside(stalls)));
            one.counted.push(*started);
        }
        Alone::Read {
            read: Reading::Again(why),
            stalls: Some(stalls),
        } => {
            said.push(format!("{start}: not counted: {why}{}", beside(stalls)));
            one.again += 1;
        }
        Alone::Read { stalls: None, .. } => {
            one.ended = Some(format!(
                "{} is not read: the kernel keeps no pressure stall information, so a start's \
                 stalls on memory are not known",
                memory::pressure::FILE
            ));
        }
        Alone::Refused(unread) => one.ended = Some(atomos_error::said(&unread)),
        Alone::Unmeasured(why) => one.ended = Some(why),
        Alone::Unstopped(why) => return Some((why, false)),
        Alone::Occupied(why) => return Some((why, true)),
    }
    None
}

/// What is said where the first start, of `first`, came to nothing, as
/// `why` says.
fn first_failed(first: &App, why: &str) -> String {
    format!(
        "the first start, of {} to see that a start shows a window, came to nothing, so no app \
         is measured: {why}",
        first.name
    )
}

/// Every app of `apps` -- the person `uid`'s -- started alone on `machine`
/// by `person`'s launcher and stopped by her manager, its first frame read
/// by `session`, its trace recorded in an instance `instances` makes; the
/// first app started once first, to see that a start shows a window at all
/// -- not counted --, then each cold and warm in turn until each series
/// counted `wanted` starts or took twice as many; and said. Nothing is
/// started where an app of the person runs, or the probes cannot be set,
/// and nothing more where the first start came to nothing.
pub fn measured<U: Spawns + Launches, P: Presentations, I: Instances>(
    machine: &Machine,
    (uid, apps): (u32, &[App]),
    (person, session, instances): (&mut U, &mut P, &I),
    wanted: usize,
) -> Record {
    let slice = apps_slice(uid);
    match starts::unoccupied(machine, person, &slice, apps) {
        Ok(()) => {}
        Err(Occupied::Running(said)) => return record(Verdict::Unmet, Vec::new(), vec![said]),
        Err(Occupied::Unasked(said)) => return record(Verdict::Invalid, Vec::new(), vec![said]),
    }
    let recording = match Recording::set_up(machine, instances) {
        Ok(recording) => recording,
        Err(error) => {
            return record(
                Verdict::Invalid,
                Vec::new(),
                vec![format!(
                    "the starts' probes could not be set, so nothing is started and no figure is \
                     said: {}",
                    atomos_error::said(&error)
                )],
            );
        }
    };
    let (host, mut said) = starts::host(machine);
    if let Some(first) = apps.first() {
        let mut timing = Timing {
            machine,
            session: &mut *session,
            recording: &recording,
            app: first,
            cache: Cache::Warm,
        };
        let warm = (Cache::Warm, &mut said);
        let shown = starts::alone(machine, person, (&slice, first), warm, &mut timing);
        let ended = match shown {
            Alone::Read { .. } => None,
            Alone::Occupied(why) => Some((Verdict::Unmet, why)),
            Alone::Refused(unread) => Some((
                Verdict::Invalid,
                first_failed(first, &atomos_error::said(&unread)),
            )),
            Alone::Unmeasured(why) | Alone::Unstopped(why) => {
                Some((Verdict::Invalid, first_failed(first, &why)))
            }
        };
        if let Some((verdict, why)) = ended {
            said.push(why);
            if let Err(error) = recording.taken_down() {
                said.push(format!(
                    "the recording was not taken down: {}",
                    atomos_error::said(&error)
                ));
                return record(Verdict::Invalid, host, said);
            }
            return record(verdict, host, said);
        }
        said.push(format!(
            "{} started once, not counted: a start shows a window",
            first.name
        ));
    }
    let mut all = Vec::new();
    let mut halted = None;
    'apps: for app in apps {
        let mut series = Cache::ALL.map(|cache| Series::new(&app.name, cache));
        while series.iter().any(|one| one.open(wanted)) {
            for one in series.iter_mut().filter(|one| one.open(wanted)) {
                let start = format!(
                    "{} {}, start {}",
                    app.name,
                    one.cache.word(),
                    one.taken() + 1
                );
                let mut timing = Timing {
                    machine,
                    session: &mut *session,
                    recording: &recording,
                    app,
                    cache: one.cache,
                };
                let cache = (one.cache, &mut said);
                let alone = starts::alone(machine, person, (&slice, app), cache, &mut timing);
                let halt = taken(one, alone, &start, &mut said);
                if let Some((why, occupied)) = halt {
                    said.push(format!("nothing more is started: {why}"));
                    halted = Some(occupied);
                    all.extend(series);
                    break 'apps;
                }
            }
        }
        all.extend(series);
    }
    let down = recording
        .taken_down()
        .map_err(|error| atomos_error::said(&error));
    judged(&all, wanted, (host, said), &Ending { halted, down })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_frametrace::suites::{FirstPresented, phases};
    use atomos_node::journal::file::Entry;

    use super::{
        Ending, Instances, Journal, KPROBE_EVENTS, Kernel, Presentations, Reading, Recording,
        Series, Waited, judged, measured, presentation, timed, wanted, window_shown,
    };
    use crate::command::Settings;
    use crate::launcher::{self, Launched, Launches, Unseen};
    use crate::machine::Machine;
    use crate::manager::{self, Error, Manager, Spawns, Units};
    use crate::memory::{CGROUP, pressure};
    use crate::record::{Measure, Unit, Verdict};
    use crate::session::COMPOSITOR;
    use crate::starts::{App, Cache, DROP_CACHES, Person, apps_slice};

    /// The run the tests play: its process's ID.
    const RUN: u32 = 4242;

    /// Its instance.
    pub(crate) const INSTANCE: &str =
        "/sys/kernel/tracing/instances/atomos-hardware-harness-starts-4242";

    /// The app the tests start.
    pub(crate) fn app() -> App {
        App {
            name: "org-example-One".to_owned(),
            id: "org.example.One".to_owned(),
            unit: "app-org.example.One.service".to_owned(),
            program: "/usr/bin/org-example-One".to_owned(),
            needs: Vec::new(),
            helpers: Vec::new(),
        }
    }

    /// The `k`th start's moment, in whole seconds of the monotonic clock:
    /// ten seconds after the one before.
    fn second(k: u32) -> i64 {
        1000 + 10 * i64::from(k)
    }

    /// A line of tracefs's `trace` of the event `event` of `task` at
    /// `micros` past the second `at`, with `fields`.
    fn traced(task: &str, (at, micros): (i64, u32), event: &str, fields: &str) -> String {
        format!("  {task} [000] d.... {at}.{micros:06}: {event}: {fields}\n")
    }

    /// How the played kernel recorded a start.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Recorded {
        /// Whole: every event kept.
        Whole,
        /// Without the app's own `execve`.
        NoExecve,
        /// Some events overwritten before it was read.
        Overwritten,
    }

    /// The trace of process `pid`'s start at the second `at`, as the
    /// played kernel `recorded` it: systemd's executor's `execve` and the
    /// app's, its libraries, its connection to the compositor, its render
    /// node and Mesa's shader cache, a message, and the compositor's commit
    /// and its flip.
    fn trace(pid: u32, at: i64, recorded: Recorded) -> String {
        let app = format!("org-example-One-{pid}");
        let open = |micros: u32, path: &str| {
            traced(
                &app,
                (at, micros),
                "start_open",
                &format!("(__x64_sys_openat+0x0/0x80) name=\"{path}\""),
            )
        };
        let compositor = "atomos-composit-512";
        let (kept, written) = if recorded == Recorded::Overwritten {
            (15, 20)
        } else {
            (15, 15)
        };
        let mut lines = vec![
            format!(
                "# tracer: nop\n#\n# entries-in-buffer/entries-written: {kept}/{written}   #P:12\n#\n"
            ),
            traced(
                &format!("(sd-executor)-{pid}"),
                (at, 10_000),
                "sched_process_exec",
                &format!("filename=/usr/lib/systemd/systemd-executor pid={pid} old_pid={pid}"),
            ),
        ];
        if recorded != Recorded::NoExecve {
            lines.push(traced(
                &format!("(sd-executor)-{pid}"),
                (at, 12_000),
                "sched_process_exec",
                &format!("filename=/usr/bin/org-example-One pid={pid} old_pid={pid}"),
            ));
        }
        lines.extend([
            open(15_000, "/lib/x86_64-linux-gnu/libgtk-4.so.1"),
            traced(
                &app,
                (at, 60_000),
                "start_connect",
                "(__x64_sys_connect+0x0/0x80) fd=5 path=\"/run/user/1000/wayland-0\"",
            ),
            open(170_000, "/lib/x86_64-linux-gnu/libgallium-25.0.7.so"),
            open(200_000, "/dev/dri/renderD128"),
            open(205_000, "/home/ada/.cache/mesa_shader_cache_db/index"),
            open(
                400_000,
                "/home/ada/.cache/mesa_shader_cache_db/part0/mesa_cache.db",
            ),
            traced(
                &app,
                (at, 452_000),
                "start_send",
                "(__x64_sys_sendmsg+0x0/0x80) fd=5",
            ),
            traced(
                compositor,
                (at, 460_000),
                "atomic_commit",
                "(drm_mode_atomic_ioctl+0x0/0x80) flags=0x302",
            ),
            traced(
                compositor,
                (at, 470_000),
                "atomic_committed",
                "(drm_mode_atomic_ioctl+0x0/0x80 <- drm_ioctl) result=0",
            ),
            traced(
                compositor,
                (at, 560_000),
                "drm_vblank_event_delivered",
                "crtc=0 seq=4977",
            ),
        ]);
        lines.concat()
    }

    /// The `k`th start's first presentation, of process `pid`.
    fn shown(pid: u32, k: u32) -> FirstPresented {
        FirstPresented {
            pid: i64::from(pid),
            application: "org.example.One".to_owned(),
            at_us: second(k) * 1_000_000 + 574_000,
            processor_us: 200_000 + i64::from(k) * 1000,
        }
    }

    /// A machine laid out under `root`: the person 1000's compositor, the
    /// kernel's pressure file and the page cache's, and a tracefs whose
    /// `kprobe_events` lists nothing.
    pub(crate) fn laid_out(root: &Path) -> Machine {
        let machine = Machine::under(root);
        lay(
            &machine,
            "/proc/77/cgroup",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        );
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/77/exe")).expect("linked");
        lay(&machine, pressure::FILE, &some_total(0));
        lay(&machine, DROP_CACHES, "");
        lay(&machine, KPROBE_EVENTS, "");
        std::fs::create_dir_all(machine.path("/sys/kernel/tracing/instances")).expect("laid out");
        machine
    }

    /// A pressure file as the kernel writes it, at rest, its tasks having
    /// waited `total` microseconds.
    fn some_total(total: impl std::fmt::Display) -> String {
        format!("some avg10=0.00 avg60=0.00 avg300=0.00 total={total}\n")
    }

    fn lay(machine: &Machine, path: &str, text: &str) {
        let path = machine.path(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }

    /// An instance as plain directories: made with its events' directories
    /// as the kernel lists them, removed with what was written in it; or
    /// refused, made or removed, as a test asks.
    #[derive(Debug, Default)]
    struct Plain {
        refuses_make: bool,
        refuses_remove: bool,
        /// The instance's `trace` cannot be written: a recording cannot
        /// begin.
        untraced: bool,
        /// Each instance removed, in turn: whether an event of it was
        /// enabled then.
        seen: std::cell::RefCell<Vec<bool>>,
    }

    /// Whether any event of the instance `directory` is enabled.
    fn enabled(directory: &Path) -> bool {
        super::events(run_of(directory)).iter().any(|event| {
            std::fs::read_to_string(directory.join("events").join(event).join("enable"))
                .is_ok_and(|enable| enable.trim() == "1")
        })
    }

    /// The run whose instance `directory` is, by its name.
    fn run_of(directory: &Path) -> u32 {
        directory
            .file_name()
            .and_then(|name| {
                name.to_str()?
                    .strip_prefix(super::INSTANCE_PREFIX)?
                    .parse()
                    .ok()
            })
            .expect("a run's instance")
    }

    impl Instances for Plain {
        fn run(&self) -> u32 {
            RUN
        }

        fn make(&self, directory: &Path) -> Result<(), std::io::Error> {
            if self.refuses_make {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            for event in super::events(run_of(directory)) {
                std::fs::create_dir_all(directory.join("events").join(event))?;
            }
            if self.untraced {
                std::fs::create_dir(directory.join("trace"))?;
            }
            Ok(())
        }

        /// Whether its events were enabled noted; refused where the
        /// run's probes were removed while the instance stood -- the
        /// claim's order, its probes last.
        fn remove(&self, directory: &Path) -> Result<(), std::io::Error> {
            self.seen.borrow_mut().push(enabled(directory));
            let listed = directory
                .ancestors()
                .nth(2)
                .map(|tracing| tracing.join("kprobe_events"))
                .and_then(|list| std::fs::read_to_string(list).ok())
                .unwrap_or_default();
            let removed = format!("-:{}/", super::group(run_of(directory)));
            let probes_gone = listed.lines().any(|line| line.starts_with(&removed));
            if self.refuses_remove || probes_gone {
                return Err(std::io::ErrorKind::ResourceBusy.into());
            }
            std::fs::remove_dir_all(directory)
        }
    }

    /// What disturbs a played start.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Disturbed {
        /// Nothing.
        Nothing,
        /// The machine's tasks stall on memory, 10 ms in each start, none
        /// of them the start's own.
        Stalls,
        /// The app's own tasks stall on memory, 10 ms in each start: the
        /// machine's stall is theirs.
        OwnStalls,
        /// The person opens an app of her own.
        Opens,
        /// The app's process's `stat` is not there to read.
        Unfaulted,
        /// The manager answers no unit's state.
        Unanswered,
    }

    /// The person's manager, her launcher and the kernel played as the
    /// claim asks them: each activation lays out what the app's process and
    /// unit would be, and the trace the kernel recorded of it. Its unit is
    /// never started by the manager: a service-mode app shows its window
    /// only once activated, and the claim has no other way to start it.
    pub(crate) struct Played<'a> {
        machine: &'a Machine,
        /// How the kernel records each start.
        recorded: Recorded,
        /// Whether the app's process draws on the GPU.
        draws: bool,
        /// What disturbs each start.
        pub(crate) disturbed: Disturbed,
        /// Whether an activation, a stop or the spawn's look fails.
        pub(crate) failing: (bool, bool, bool),
        /// The first start, counted from zero, that fails or is disturbed
        /// as asked: by default the one after the first start, which shows
        /// the claim that a start shows a window.
        pub(crate) from: u32,
        /// The next start's count.
        next: u32,
        /// Every call, in order.
        calls: Vec<String>,
    }

    impl<'a> Played<'a> {
        pub(crate) fn new(machine: &'a Machine) -> Self {
            Self {
                machine,
                recorded: Recorded::Whole,
                draws: true,
                disturbed: Disturbed::Nothing,
                failing: (false, false, false),
                from: 1,
                next: 0,
                calls: Vec::new(),
            }
        }

        fn group(unit: &str) -> String {
            format!("{}/{unit}", apps_slice(1000))
        }
    }

    impl Units for Played<'_> {
        fn running(&mut self, unit: &str) -> Result<bool, Error> {
            self.calls.push(format!("running {unit}"));
            if self.disturbed == Disturbed::Unanswered {
                return Err(Error::Shape {
                    method: "Get",
                    what: "unit's state",
                });
            }
            Ok(false)
        }

        fn stop(&mut self, unit: &str) -> Result<(), Error> {
            self.calls.push(format!("stop {unit}"));
            if self.failing.1 && self.next > self.from {
                return Err(Error::Unended {
                    unit: unit.to_owned(),
                });
            }
            let pid = 1000 + self.next.saturating_sub(1);
            let _ = std::fs::remove_dir_all(self.machine.path(&format!("/proc/{pid}")));
            let _ = std::fs::remove_dir_all(
                self.machine.path(&format!("{CGROUP}{}", Self::group(unit))),
            );
            Ok(())
        }
    }

    impl Launches for Played<'_> {
        fn launched(&mut self, id: &str) -> Result<Launched, launcher::Error> {
            self.calls.push(format!("activate {id}"));
            if self.failing.0 && self.next >= self.from {
                return Err(launcher::Error::Unopened {
                    name: id.to_owned(),
                    why: "no window".to_owned(),
                });
            }
            let unit = format!("app-{id}.service");
            let unit = unit.as_str();
            let k = self.next;
            self.next += 1;
            let pid = 1000 + k;
            let machine = self.machine;
            let group = Self::group(unit);
            lay(
                machine,
                &format!("/proc/{pid}/cgroup"),
                &format!("0::{group}\n"),
            );
            lay(
                machine,
                &format!("{CGROUP}{group}/cgroup.procs"),
                &format!("{pid}\n"),
            );
            // The played kernel's page cache: a start after its drop reads
            // its pages from storage, one after another start finds them.
            let dropped = machine.text(DROP_CACHES).expect("read") == "3\n";
            machine.write(DROP_CACHES, "").expect("written");
            if self.disturbed != Disturbed::Unfaulted || k < self.from {
                lay(
                    machine,
                    &format!("/proc/{pid}/stat"),
                    &format!(
                        "{pid} (org-example-One) S 1 {pid} {pid} 0 -1 4194560 9000 0 {} 0 20 \
                         10 0 0 20 0 4 0 812 223453184 2964\n",
                        if dropped { 120 } else { 0 }
                    ),
                );
            }
            std::fs::create_dir_all(machine.path(&format!("/proc/{pid}/fd"))).expect("laid out");
            std::os::unix::fs::symlink(
                "/dev/dri/renderD128",
                machine.path(&format!("/proc/{pid}/fd/9")),
            )
            .expect("linked");
            lay(
                machine,
                &format!("/proc/{pid}/fdinfo/9"),
                &format!(
                    "drm-driver:\ti915\ndrm-client-id:\t{pid}\ndrm-engine-render:\t{} ns\n",
                    if self.draws { 812_000 } else { 0 }
                ),
            );
            machine
                .write(
                    &format!("{INSTANCE}/trace"),
                    &trace(pid, second(k), self.recorded),
                )
                .expect("traced");
            if matches!(self.disturbed, Disturbed::Stalls | Disturbed::OwnStalls) {
                let total = some_total((k + 1) * 10_000);
                lay(machine, pressure::FILE, &total);
                // The app's group is new at each start: its stall alone.
                if self.disturbed == Disturbed::OwnStalls {
                    lay(
                        machine,
                        &format!("{CGROUP}{group}/memory.pressure"),
                        &some_total(10_000),
                    );
                }
            }
            if self.disturbed == Disturbed::Opens && k >= self.from {
                lay(
                    machine,
                    &format!("{CGROUP}{}/cgroup.procs", Self::group("app-hers.service")),
                    "31337\n",
                );
            }
            Ok(Launched {
                requested_us: second(k) * 1_000_000 + 5000,
                pid,
            })
        }
    }

    impl Spawns for Played<'_> {
        fn spawned(&mut self, unit: &str) -> Result<u64, Error> {
            self.calls.push(format!("spawned {unit}"));
            if self.failing.2 && self.next > self.from {
                return Err(Error::Shape {
                    method: "Get",
                    what: "main process's spawn",
                });
            }
            let k = self.next - 1;
            Ok(u64::try_from(second(k) * 1_000_000 + 9000).expect("a moment"))
        }
    }

    /// The compositor played: each start's window, of process `1000 + k`,
    /// shown as [`shown`] says, or nothing.
    #[derive(Debug, Default)]
    pub(crate) struct Shown {
        /// Whether no window is ever shown.
        pub(crate) never: bool,
    }

    impl Presentations for Shown {
        type Listening = ();

        fn listen(&mut self) {}

        fn presented(&mut self, (): (), pid: u32) -> Result<FirstPresented, Unseen> {
            if self.never {
                return Err(Unseen::NoWindow {
                    pid: Some(pid),
                    within: super::PRESENTED_WITHIN,
                    unread: Vec::new(),
                });
            }
            Ok(shown(pid, pid - 1000))
        }
    }

    /// What the `k`th start, of process `1000 + k`, says once counted:
    /// its figures and its phases, as the QEMU suite names them.
    fn started_line(k: u32, cache: Cache, faults: u32) -> String {
        let pid = 1000 + k;
        let phases = phases(
            &trace(pid, second(k), Recorded::Whole),
            (i64::from(pid), "/usr/bin/org-example-One"),
            shown(pid, k).at_us,
        )
        .expect("the start's phases");
        format!(
            "org-example-One {}, start 1: {}.0 ms of processor time, 569.0 ms from the click to \
             its first frame (565.0 ms from its spawn), 7.0 ms from the click to its execve; \
             {faults} major page faults; drawn on i915's render engine; phases: {phases}",
            cache.word(),
            200 + k
        )
    }

    /// What a series of one counted start, the `k`th, says.
    fn series_line(k: u32, cache: Cache) -> String {
        format!(
            "org-example-One started {}: 1 start(s) counted of the 1 wanted, 0 taken again; \
             medians: {}.0 ms of processor time (95 % between - and -), 569.0 ms from \
             the click to its first frame (95 % between - and -), 7.0 ms from the click to its \
             execve (95 % between - and -); the phases' medians: loaded 158.0 ms, Wayland 48.0 \
             ms, first font none, icons none, driver 158.0 ms \
             (/lib/x86_64-linux-gnu/libgallium-25.0.7.so), last library 158.0 ms, render node \
             188.0 ms, shader cache 193.0 ms to 388.0 ms, the last message to the compositor \
             440.0 ms, presented 562.0 ms; the last atomic commit called 448.0 ms and \
             returned 458.0 ms, its flip 548.0 ms; drawn on i915's render engine",
            cache.word(),
            200 + k
        )
    }

    /// Verifies: M0.631 -- an app's start measured on the machine's GPU as
    /// the QEMU suite measures it, cold after the page cache dropped and
    /// warm after its own start, each start's figures and phases and each
    /// series' medians said exactly; the probes added, removed exactly and
    /// the instance taken away after. Technique: state transition (a whole
    /// claim on a laid-out machine: two starts). Oracle: specification --
    /// the trace's own times, `atomos_frametrace::suites::phases` and its
    /// display, the QEMU suite's names of the phases.
    #[test]
    fn a_cold_and_a_warm_start_say_their_figures_and_phases_exactly() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let mut played = Played::new(&machine);
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &Plain::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(
            record.evidence,
            [
                "kernel: unread".to_owned(),
                "org-example-One started once, not counted: a start shows a window".to_owned(),
                started_line(1, Cache::Cold, 120),
                started_line(2, Cache::Warm, 0),
                series_line(1, Cache::Cold),
                series_line(2, Cache::Warm),
            ]
        );
        assert_eq!(
            record.measures,
            [
                Measure::new("wall-longest", 569_000, Unit::Microseconds),
                Measure::new("starts-org-example-One-cold", 1, Unit::Count),
                Measure::new(
                    "processor-org-example-One-cold",
                    201_000,
                    Unit::Microseconds
                ),
                Measure::new("wall-org-example-One-cold", 569_000, Unit::Microseconds),
                Measure::new("launch-org-example-One-cold", 7000, Unit::Microseconds),
                Measure::new("starts-org-example-One-warm", 1, Unit::Count),
                Measure::new(
                    "processor-org-example-One-warm",
                    202_000,
                    Unit::Microseconds
                ),
                Measure::new("wall-org-example-One-warm", 569_000, Unit::Microseconds),
                Measure::new("launch-org-example-One-warm", 7000, Unit::Microseconds),
            ]
        );
        let (unit, id) = ("app-org.example.One.service", "org.example.One");
        assert_eq!(
            played.calls,
            [
                format!("running {unit}"),
                format!("running {unit}"),
                format!("activate {id}"),
                format!("spawned {unit}"),
                format!("stop {unit}"),
                format!("running {unit}"),
                format!("activate {id}"),
                format!("spawned {unit}"),
                format!("stop {unit}"),
                format!("running {unit}"),
                format!("activate {id}"),
                format!("spawned {unit}"),
                format!("stop {unit}"),
            ]
        );
        // The probes added, and exactly they removed after; the instance
        // taken away.
        let removed = [
            "-:atomos_harness_starts_4242/start_open",
            "-:atomos_harness_starts_4242/start_connect",
            "-:atomos_harness_starts_4242/start_send",
            "-:atomos_harness_starts_4242/atomic_commit",
            "-:atomos_harness_starts_4242/atomic_committed",
        ];
        assert_eq!(
            machine.text(KPROBE_EVENTS).expect("read"),
            format!(
                "{}\n{}\n",
                super::probes(RUN).join("\n"),
                removed.join("\n")
            )
        );
        assert!(!machine.path(INSTANCE).exists());
    }

    /// Verifies: M0.631 (breakers a and c) -- a start whose trace holds no
    /// `execve` of the app says so and no figure from a time it lacks, and
    /// is taken again; a start asked cold that read no page from storage is
    /// named warm, not cold. Technique: error guessing (the trace without
    /// the `execve`; the page cache not dropped). Oracle: specification --
    /// a start's figures count from its `execve` and its spawn, a cold
    /// start reads its program from storage.
    #[test]
    fn a_start_without_its_execve_or_its_cache_says_so_and_no_figure() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let mut played = Played::new(&machine);
        played.recorded = Recorded::NoExecve;
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &Plain::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.contains(
                &"org-example-One cold, start 1: not counted: no execve of \
                  /usr/bin/org-example-One by process 1001 in its trace: neither its phases nor \
                  its launch are said"
                    .to_owned()
            )
        );
        assert!(
            record.evidence.contains(
                &"org-example-One started warm: 0 start(s) counted of the 1 wanted, 2 taken again"
                    .to_owned()
            )
        );
        assert_eq!(
            record.measures,
            [
                Measure::new("starts-org-example-One-cold", 0, Unit::Count),
                Measure::new("starts-org-example-One-warm", 0, Unit::Count),
            ]
        );
        // Asked cold, found warm: a start whose files were in the page
        // cache.
        let presented = shown(1000, 0);
        let whole = trace(1000, second(0), Recorded::Whole);
        let moments = (second(0) * 1_000_000 + 5000, second(0) * 1_000_000 + 9000);
        assert_eq!(
            timed(
                (1000, "/usr/bin/org-example-One", Cache::Cold),
                moments,
                &presented,
                (0, Vec::new()),
                &whole
            ),
            Reading::Again(
                "asked cold, found warm: its process read no page from storage (0 major page \
                 faults)"
                    .to_owned()
            )
        );
        // A warm start with no page read from storage is counted.
        assert!(matches!(
            timed(
                (1000, "/usr/bin/org-example-One", Cache::Warm),
                moments,
                &presented,
                (0, Vec::new()),
                &whole,
            ),
            Reading::Counted(warm) if warm.faults == 0
        ));
    }

    /// Verifies: M0.631 -- a start is counted only from a trace that lost
    /// nothing, a request before its `execve` and a frame after its spawn.
    /// Technique: partition (events overwritten, no account, the request
    /// after the `execve`, the frame before the spawn). Oracle:
    /// specification -- tracefs's account of its events, the order of a
    /// start's moments.
    #[test]
    fn a_start_is_counted_only_from_a_whole_trace_in_the_order_of_its_moments() {
        let presented = shown(1000, 0);
        let at = second(0) * 1_000_000;
        let whole = trace(1000, second(0), Recorded::Whole);
        let again = |moments, trace: &str| {
            timed(
                (1000, "/usr/bin/org-example-One", Cache::Warm),
                moments,
                &presented,
                (0, Vec::new()),
                trace,
            )
        };
        let taken_again = |why: &str| Reading::Again(why.to_owned());
        assert_eq!(
            again((at, at), &trace(1000, second(0), Recorded::Overwritten)),
            taken_again("its trace lost 5 event(s)")
        );
        assert_eq!(
            again((at, at), whole.split_once("#\n#").expect("a header").1),
            taken_again(
                "its trace says nowhere how many events were written and kept, so a loss could \
                 not be seen"
            )
        );
        assert_eq!(
            again((at + 12_001, at), &whole),
            taken_again("process 1000's execve came before its request")
        );
        assert_eq!(
            again((at, at + 574_001), &whole),
            taken_again("process 1000's first frame was said before its spawn")
        );
    }

    /// Verifies: M0.631 (breaker b) -- the recording set up in its own
    /// instance on the monotonic clock, what a run that ended before its
    /// teardown left taken away first -- its instance, then exactly the
    /// claim's probes, another's kept -- and a start's trace read between
    /// its begin and its end. Technique: state transition (left behind,
    /// set up, begun, ended, taken down). Oracle: specification --
    /// tracefs's files (Linux 6.12, `Documentation/trace/kprobetrace.rst`:
    /// `-:[GRP/]EVENT` removes a probe, one enabled cannot be).
    #[test]
    fn a_recording_left_behind_is_taken_away_first_and_the_run_records_all_the_same() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        // A run killed, 4141, left its instance and its probes; a run
        // alive, 5151, its own; another's probes are the frame claims' and
        // a stranger's. A process 4040 of another program left a group
        // named as a run of 4040's would be: the run is gone.
        let left = "p:atomos_harness_starts_4141/start_open __x64_sys_openat name=+0(+104(%di)):ustring\n\
                    p:kprobes/someone_else do_sys_open\n\
                    r16:atomos_harness_starts_4141/atomic_committed drm_mode_atomic_ioctl result=$retval:s32\n\
                    p:atomos_harness_starts_5151/start_send __x64_sys_sendmsg fd=+112(%di):s32\n\
                    p:frametrace/atomic_commit drm_mode_atomic_ioctl flags=+0(%si):x32\n\
                    p:atomos_harness_starts_4040/start_send __x64_sys_sendmsg fd=+112(%di):s32\n";
        lay(&machine, KPROBE_EVENTS, left);
        lay(
            &machine,
            &format!(
                "{}/events/atomos_harness_starts_4141/enable",
                super::instance(4141)
            ),
            "1\n",
        );
        std::fs::create_dir_all(machine.path(&super::instance(5151))).expect("a live run's");
        lay(&machine, "/proc/5151/comm", "atomos-hardware\n");
        lay(&machine, "/proc/4040/comm", "bash\n");
        let plain = Plain::default();
        let recording = Recording::set_up(&machine, &plain).expect("set up");
        let text = |file: &str| machine.text(&format!("{INSTANCE}/{file}")).expect("read");
        assert_eq!(
            machine.text(KPROBE_EVENTS).expect("read"),
            format!(
                "{left}-:atomos_harness_starts_4040/start_send\n\
                 -:atomos_harness_starts_4141/start_open\n\
                 -:atomos_harness_starts_4141/atomic_committed\n{}\n",
                super::probes(RUN).join("\n")
            )
        );
        assert!(!machine.path(&super::instance(4141)).exists());
        assert!(machine.path(&super::instance(5151)).exists());
        assert_eq!(text("tracing_on"), "0");
        assert_eq!(text("trace_clock"), "mono");
        assert_eq!(text("buffer_size_kb"), "4096");
        for event in super::events(RUN) {
            assert_eq!(text(&format!("events/{event}/enable")), "1", "{event}");
        }
        recording.begin().expect("begun");
        assert_eq!(text("tracing_on"), "1");
        assert_eq!(text("trace"), "");
        lay(&machine, &format!("{INSTANCE}/trace"), "# tracer: nop\n");
        assert_eq!(recording.ended().expect("read"), "# tracer: nop\n");
        assert_eq!(text("tracing_on"), "0");
        recording.taken_down().expect("taken down");
        assert!(!machine.path(INSTANCE).exists());
        // The run's own instance is removed once its events were disabled,
        // the one left behind as it was: its removal disables them.
        assert_eq!(*plain.seen.borrow(), [true, false]);
    }

    /// Verifies: M0.631 -- probes that cannot be set start nothing and say
    /// no figure, and what was set is taken down again; an instance that
    /// cannot be made, or taken away, is said. Technique: partition
    /// (`kprobe_events` refused, the instance not made, not removed, left
    /// behind and not removed). Oracle: specification -- the claim's
    /// refusal, the order of the teardown.
    #[test]
    fn probes_that_cannot_be_set_start_nothing_and_say_no_figure() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        std::fs::remove_file(machine.path(KPROBE_EVENTS)).expect("removed");
        std::fs::create_dir(machine.path(KPROBE_EVENTS)).expect("refusing");
        let mut played = Played::new(&machine);
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &Plain::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [format!(
                "the starts' probes could not be set, so nothing is started and no figure is \
                 said: {KPROBE_EVENTS} could not be read: Is a directory (os error 21)"
            )]
        );
        assert_eq!(record.measures, []);
        assert_eq!(played.calls, ["running app-org.example.One.service"]);
        assert!(!machine.path(INSTANCE).exists());

        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let refusing = Plain {
            refuses_make: true,
            ..Plain::default()
        };
        let refused = Recording::set_up(&machine, &refusing).expect_err("not made");
        assert_eq!(
            atomos_error::said(&refused),
            format!("the tracefs instance {INSTANCE} could not be made: permission denied")
        );
        // Left behind by a run of this process's ID: a gone one's, which
        // the sweep, seeing a live run, leaves to the run itself.
        std::fs::create_dir_all(machine.path(INSTANCE)).expect("left behind");
        lay(&machine, "/proc/4242/comm", "atomos-hardware\n");
        let stuck = Plain {
            refuses_remove: true,
            ..Plain::default()
        };
        let refused = Recording::set_up(&machine, &stuck).expect_err("not removed");
        assert_eq!(
            atomos_error::said(&refused),
            format!("the tracefs instance {INSTANCE} could not be taken away: resource busy")
        );
        // A recording whose instance is not taken away at its end says so,
        // and its figures are not passed.
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        lay(&machine, KPROBE_EVENTS, "");
        let mut played = Played::new(&machine);
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &stuck),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence.last(),
            Some(&format!(
                "the recording was not taken down: the tracefs instance {INSTANCE} could not be \
                 taken away: resource busy"
            ))
        );
    }

    /// Verifies: M0.631 and R20.1 -- a start drawn in software is said and
    /// makes the record invalid, never a GPU's; a start during which the
    /// rest of the machine stalled on memory is taken again, one whose own
    /// tasks stalled is counted and the stall said. Technique: partition (no
    /// render engine's work; the rest's stall at every start; the start's
    /// own). Oracle: specification -- the `gpu` claim's reader of
    /// `drm-usage-stats`, measurement 0396's noise model, the coordinator's
    /// word of 2026-12-29 on a start's own stall.
    #[test]
    fn a_start_in_software_or_during_a_stall_is_never_a_gpu_s_figure() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let mut played = Played::new(&machine);
        played.draws = false;
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &Plain::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[2].contains("drawn on no GPU's render engine (in software)"),
            "{record:?}"
        );
        assert!(record.evidence[4].ends_with("drawn on no GPU's render engine (in software)"));
        assert_eq!(
            record.evidence.last(),
            Some(
                &"a start drew on no GPU's render engine: its figures are a software \
                  rasteriser's, never a GPU's"
                    .to_owned()
            )
        );

        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let mut played = Played::new(&machine);
        played.disturbed = Disturbed::Stalls;
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &Plain::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.contains(
                &"org-example-One cold, start 2: not counted: the rest of the machine stalled on \
              memory for at least 10000 microseconds during it, more than 5000; stalled on \
              memory: its own 0 microseconds (its app's and the compositor's), the machine's 10000"
                    .to_owned()
            )
        );
        assert!(
            record.evidence.contains(
                &"org-example-One started cold: 0 start(s) counted of the 1 wanted, 2 taken again"
                    .to_owned()
            )
        );

        // A stall of the start's own is part of it: counted, and said. The
        // person's compositor found, its group's stall read beside it.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        lay(
            &machine,
            "/proc/77/status",
            "Name:\tatomos-composit\nUid:\t1000\t1000\t1000\t1000\n\
             Gid:\t1000\t1000\t1000\t1000\n",
        );
        lay(&machine, "/proc/77/environ", "HOME=/home/ada\0");
        lay(
            &machine,
            &format!("{CGROUP}/user.slice/user-1000.slice/session-2.scope/memory.pressure"),
            &some_total(0),
        );
        let mut played = Played::new(&machine);
        played.disturbed = Disturbed::OwnStalls;
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut played, &mut Shown::default(), &Plain::default()),
            1,
        );
        let own = "; stalled on memory: its own 10000 microseconds (its app's and the \
                   compositor's), the machine's 10000";
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("org-example-One cold, start 1: ")
                    && line.ends_with(own)),
            "{record:?}"
        );
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("org-example-One started cold: 1 start(s) counted")),
            "{record:?}"
        );
    }

    /// Verifies: M0.631 -- what cannot be started, stopped, read or shown
    /// ends its series or the claim, said, never passed; an app the person
    /// opens leaves the claim unmet. Technique: partition (each way a start
    /// goes wrong). Oracle: specification -- measurement 0396's protocol,
    /// which the claim shares.
    #[test]
    fn what_cannot_be_started_stopped_read_or_shown_is_said_and_never_passed() {
        let ended = |configure: &dyn Fn(&mut Played<'_>, &mut Shown), said: &str| {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = laid_out(directory.path());
            let mut played = Played::new(&machine);
            let mut shown = Shown::default();
            configure(&mut played, &mut shown);
            let record = measured(
                &machine,
                (1000, &[app()]),
                (&mut played, &mut shown, &Plain::default()),
                1,
            );
            assert!(
                record.evidence.iter().any(|line| line.contains(said)),
                "{said}: {record:?}"
            );
            record.verdict
        };
        assert_eq!(
            ended(
                &|_, shown| shown.never = true,
                "the first start, of org-example-One to see that a start shows a window, came to \
                 nothing, so no app is measured: process 1000 showed no window within 30 s"
            ),
            Verdict::Invalid
        );
        assert_eq!(
            ended(
                &|played, _| played.failing = (true, false, false),
                "; ended: org.example.One was not opened: no window"
            ),
            Verdict::Invalid
        );
        assert_eq!(
            ended(
                &|played, _| played.failing = (false, false, true),
                "; ended: the person's manager answered Get with no main process's spawn"
            ),
            Verdict::Invalid
        );
        assert_eq!(
            ended(
                &|played, _| played.disturbed = Disturbed::Unfaulted,
                "; ended: process 1001's major page faults were not read, so its start's \
                 cache is not known"
            ),
            Verdict::Invalid
        );
        assert_eq!(
            ended(
                &|played, _| played.failing = (false, true, false),
                "nothing more is started: app-org.example.One.service's job did not end within \
                 its time"
            ),
            Verdict::Invalid
        );
        assert_eq!(
            ended(
                &|played, _| played.disturbed = Disturbed::Opens,
                "nothing more is started: the person opened an app while \
                 app-org.example.One.service ran"
            ),
            Verdict::Unmet
        );
        assert_eq!(
            ended(
                &|played, _| played.disturbed = Disturbed::Unanswered,
                "the person's manager answered Get with no unit's state"
            ),
            Verdict::Invalid
        );
        // The first start, which shows the claim that a start shows a
        // window, opened beside an app of the person's: nothing is
        // measured, and hers is not stopped.
        assert_eq!(
            ended(
                &|played, _| {
                    played.disturbed = Disturbed::Opens;
                    played.from = 0;
                },
                "the person opened an app while app-org.example.One.service ran"
            ),
            Verdict::Unmet
        );
    }

    /// Verifies: M0.631 -- a first start that came to nothing whose
    /// recording could not be taken down says both and is invalid; a run
    /// with no app to start measures nothing and is invalid. Technique:
    /// partition. Oracle: specification -- the claim's teardown on every
    /// path.
    #[test]
    fn a_run_that_measured_nothing_says_why_and_is_invalid() {
        // The first start came to nothing, and its recording could not be
        // taken down: said, and invalid whatever the start came to.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let refusing = Plain {
            refuses_remove: true,
            ..Plain::default()
        };
        let record = measured(
            &machine,
            (1000, &[app()]),
            (
                &mut Played::new(&machine),
                &mut Shown { never: true },
                &refusing,
            ),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("the recording was not taken down: ")),
            "{record:?}"
        );
        // No app to start: nothing is measured, and the run says so.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let record = measured(
            &machine,
            (1000, &[]),
            (
                &mut Played::new(&machine),
                &mut Shown::default(),
                &Plain::default(),
            ),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    }

    /// Verifies: a gone run's instance that cannot be taken away is said,
    /// and nothing of a live run's is touched. Technique: partition.
    /// Oracle: specification -- the coordinator's finding on the test
    /// laptop, 2026-12-29.
    #[test]
    fn a_gone_run_s_instance_that_stays_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        std::fs::create_dir_all(machine.path(&super::instance(4141))).expect("left");
        let stuck = Plain {
            refuses_remove: true,
            ..Plain::default()
        };
        let refused = super::swept(&machine, &stuck).expect_err("not removed");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the tracefs instance {} could not be taken away: resource busy",
                super::instance(4141)
            )
        );
        lay(&machine, "/proc/4141/comm", "atomos-hardware\n");
        assert_eq!(
            super::swept(&machine, &stuck).expect("nothing gone"),
            Vec::<u32>::new()
        );
        assert!(machine.path(&super::instance(4141)).exists());
        // The run's own process, and a probe listed without its group, in
        // the kernel's default one.
        assert_eq!(Instances::run(&Kernel), std::process::id());
        assert_eq!(
            super::listed("p:bare do_sys_open"),
            Some("kprobes/bare".to_owned())
        );
    }

    /// Verifies: M0.631 -- the kernel's instance is made by `mkdir` and
    /// removed by `rmdir`; a recording that cannot begin starts nothing
    /// and is said; a run's wait for a first presentation says the one
    /// found, or why none, with what of the journal went unread.
    /// Technique: partition (made and removed; a trace not written; an
    /// entry of the process, of another, none). Oracle: specification --
    /// tracefs's instances (`mkdir`/`rmdir`), the catalogue's
    /// `compositor-window-first-presented`.
    #[test]
    fn an_instance_is_the_kernel_s_directory_and_a_recording_not_begun_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let instance = directory.path().join("instance");
        Kernel.make(&instance).expect("made");
        assert!(instance.is_dir());
        Kernel.remove(&instance).expect("removed");
        assert!(!instance.exists());

        let machine = laid_out(directory.path());
        let untraced = Plain {
            untraced: true,
            ..Plain::default()
        };
        let record = measured(
            &machine,
            (1000, &[app()]),
            (&mut Played::new(&machine), &mut Shown::default(), &untraced),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.iter().any(|line| line.contains(&format!(
                "so no app is measured: {INSTANCE}/trace could not be written: Is a directory"
            ))),
            "{record:?}"
        );

        let fixture =
            include_str!("../../../../atomos-compositor/data/first-presentation.said").trim_end();
        let entry = Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 0,
            monotonic: 5_678_901,
            boot_id: [0; 16],
            fields: vec![
                (
                    "MESSAGE_ID".to_owned(),
                    atomos_journal::message::id(
                        &atomos_journal::message::compositor::COMPOSITOR_WINDOW_FIRST_PRESENTED,
                    )
                    .into_bytes(),
                ),
                ("_EXE".to_owned(), COMPOSITOR.as_bytes().to_vec()),
                ("MESSAGE".to_owned(), fixture.as_bytes().to_vec()),
            ],
            unread: Vec::new(),
        };
        let found = |entry: Option<Entry>, pid: u32, unread: &[&str]| {
            let waited = Waited {
                entry,
                unread: unread.iter().map(|line| (*line).to_owned()).collect(),
            };
            window_shown(waited, pid, super::PRESENTED_WITHIN)
                .map_err(|unseen| atomos_error::said(&unseen))
        };
        let presented = found(Some(entry.clone()), 1234, &[]).expect("shown");
        assert_eq!((presented.pid, presented.at_us), (1234, 5_678_901));
        assert_eq!(
            found(Some(entry), 1235, &[]),
            Err("process 1235 showed no window within 30 s".to_owned())
        );
        assert_eq!(
            found(None, 1234, &["user-1000.journal: a field too large"]),
            Err(
                "process 1234 showed no window within 30 s; of the journal, unread: \
                 user-1000.journal: a field too large"
                    .to_owned()
            )
        );
    }

    /// Verifies: M0.631 -- a machine that keeps no pressure stall
    /// information ends each series unjudged, and an app of the person's
    /// running starts nothing and sets nothing up. Technique: partition.
    /// Oracle: specification -- measurement 0396's protocol, which the
    /// claim shares.
    #[test]
    fn no_stall_information_or_the_person_s_app_starts_nothing_counted() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        std::fs::remove_file(machine.path(pressure::FILE)).expect("removed");
        let record = measured(
            &machine,
            (1000, &[app()]),
            (
                &mut Played::new(&machine),
                &mut Shown::default(),
                &Plain::default(),
            ),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.contains("the kernel keeps no pressure stall information")),
            "{record:?}"
        );
        // An app of the person's running: nothing is set up or started.
        lay(
            &machine,
            &format!("{CGROUP}{}/cgroup.procs", Played::group("app-hers.service")),
            "31337\n",
        );
        let record = measured(
            &machine,
            (1000, &[app()]),
            (
                &mut Played::new(&machine),
                &mut Shown::default(),
                &Plain::default(),
            ),
            1,
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(!machine.path(INSTANCE).exists());
    }

    /// Verifies: M0.631 -- several starts' medians are `atomos_statistics`'
    /// one definition with their 95 % confidence sequence, and a series
    /// with no start or no series at all is never recorded. Technique:
    /// boundary (five starts, none, no series). Oracle: specification --
    /// Hyndman and Fan's eighth definition, the confidence sequence of
    /// `atomos_statistics`.
    #[test]
    fn a_series_says_its_starts_medians_and_an_empty_one_is_never_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let record = measured(
            &machine,
            (1000, &[app()]),
            (
                &mut Played::new(&machine),
                &mut Shown::default(),
                &Plain::default(),
            ),
            5,
        );
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        // The first start, not counted, then cold and warm in turn: the
        // cold starts are the odd ones, their processor times 201, 203,
        // 205, 207 and 209 ms; the median the third.
        assert!(record.measures.contains(&Measure::new(
            "processor-org-example-One-cold",
            205_000,
            Unit::Microseconds
        )));
        assert!(record.measures.contains(&Measure::new(
            "processor-org-example-One-warm",
            206_000,
            Unit::Microseconds
        )));
        let ending = || Ending {
            halted: None,
            down: Ok(()),
        };
        // A recording not taken down is said by the verdict, whatever
        // else halted the run.
        let undone = judged(
            &[],
            1,
            (Vec::new(), Vec::new()),
            &Ending {
                halted: Some(true),
                down: Err("busy".to_owned()),
            },
        );
        assert_eq!(undone.verdict, Verdict::Invalid);
        assert_eq!(undone.evidence, ["the recording was not taken down: busy"]);
        let empty = judged(
            &[Series::new("org-example-One", Cache::Cold)],
            1,
            (Vec::new(), Vec::new()),
            &ending(),
        );
        assert_eq!(empty.verdict, Verdict::Invalid);
        assert_eq!(
            empty.evidence,
            ["org-example-One started cold: 0 start(s) counted of the 1 wanted, 0 taken again"]
        );
        assert_eq!(
            judged(&[], 1, (Vec::new(), Vec::new()), &ending()).verdict,
            Verdict::Invalid
        );
        let mut open = Series::new("org-example-One", Cache::Warm);
        assert!(open.open(2));
        open.again = 3;
        assert!(open.open(2));
        open.again = 4;
        assert!(!open.open(2));
        open.again = 0;
        open.ended = Some("why".to_owned());
        assert!(!open.open(2));
    }

    /// Verifies: the compositor's line of a window's first presentation is
    /// read from the compositor's entry of it alone, for the process asked.
    /// Technique: partition (the entry, another message, another program,
    /// another process, no text). Oracle: specification -- the catalogue's
    /// `compositor-window-first-presented` and its fixture line.
    #[test]
    fn a_first_presentation_is_the_compositor_s_entry_of_the_process_asked() {
        let fixture =
            include_str!("../../../../atomos-compositor/data/first-presentation.said").trim_end();
        let id = atomos_journal::message::id(
            &atomos_journal::message::compositor::COMPOSITOR_WINDOW_FIRST_PRESENTED,
        );
        let entry = |id: &str, exe: &str, message: Option<&str>| {
            let fields = [
                ("MESSAGE_ID", Some(id.to_owned())),
                ("_EXE", Some(exe.to_owned())),
                ("MESSAGE", message.map(str::to_owned)),
            ];
            move |pid| {
                presentation(
                    |name| {
                        fields
                            .iter()
                            .find(|(field, _)| *field == name)
                            .and_then(|(_, value)| value.as_deref())
                            .map(str::as_bytes)
                    },
                    pid,
                )
            }
        };
        let presented = entry(&id, COMPOSITOR, Some(fixture))(1234).expect("read");
        assert_eq!((presented.pid, presented.at_us), (1234, 5_678_901));
        assert_eq!(entry(&id, COMPOSITOR, Some(fixture))(1235), None);
        assert_eq!(
            entry(
                "00000000000000000000000000000000",
                COMPOSITOR,
                Some(fixture)
            )(1234),
            None
        );
        assert_eq!(entry(&id, "/usr/bin/other", Some(fixture))(1234), None);
        assert_eq!(entry(&id, COMPOSITOR, None)(1234), None);
    }

    /// Verifies: the journal is listened to from the request on and a
    /// window not shown within the bound is said; the monotonic clock is
    /// read. Technique: partition (no journal; a journal journald wrote, no
    /// entry within a bound of none). Oracle: specification -- the
    /// journal's reader (`crate::journal_reader`).
    #[test]
    fn the_journal_is_listened_to_and_a_window_not_shown_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut journal = Journal::of(&machine, std::time::Duration::ZERO);
        let listening = journal.listen();
        assert!(
            atomos_error::said(&journal.presented(listening, 1000).expect_err("no journal"))
                .starts_with("/etc/machine-id could not be read"),
        );
        let written = atomos_testkit::journal_files::ARCHIVED;
        lay(
            &machine,
            crate::journal_reader::MACHINE_ID,
            "0fec05e2f2524efb82411d5b5587b4a5\n",
        );
        lay(
            &machine,
            crate::journal_reader::BOOT_ID,
            "0fec05e2-f252-4efb-8241-1d5b5587b4a5\n",
        );
        let kept = machine.path(&format!(
            "{}/0fec05e2f2524efb82411d5b5587b4a5",
            crate::journal_reader::JOURNALS[0]
        ));
        std::fs::create_dir_all(&kept).expect("made");
        std::fs::write(kept.join("system.journal"), written).expect("written");
        let listening = journal.listen();
        assert_eq!(
            journal
                .presented(listening, 1000)
                .map_err(|unseen| atomos_error::said(&unseen)),
            Err("process 1000 showed no window within 0 s".to_owned())
        );
    }

    /// Verifies: the claim asks the one person's manager, and a run's
    /// starts counted are `--samples`, fifteen by default, one to
    /// forty-five. Technique: state transition (no session, a manager not
    /// there, one whose app runs); boundary (none, zero, the most and past
    /// it). Oracle: specification -- the claim's order of what it asks,
    /// SP-5's fifteen.
    #[test]
    fn the_claim_asks_the_person_s_manager_for_its_counted_starts() {
        let samples = |samples| Settings {
            samples,
            ..Settings::default()
        };
        assert_eq!(wanted(&Settings::default()), 15);
        assert_eq!(wanted(&samples(Some(0))), 1);
        assert_eq!(wanted(&samples(Some(45))), 45);
        assert_eq!(wanted(&samples(Some(46))), 45);
        let empty = tempfile::tempdir().expect("a directory");
        let nobody = Machine::under(empty.path());
        assert_eq!(
            super::run(&nobody, &Settings::default()).verdict,
            Verdict::Unmet
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let record = super::run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0].starts_with("no process of a person's user runs"),
            "{record:?}"
        );
        let record = super::run_uncached(&machine, &Settings::default());
        assert_eq!(record.claim, super::CLAIM_UNCACHED);
        assert!(!machine.path(INSTANCE).exists());
    }

    /// Verifies: a run on a machine opens its apps by the person's dock
    /// and asks her manager, its shader cache set as asked and set back
    /// whatever came; here her session is not known to be in front, so the
    /// first start opens nothing and no app is measured. Technique: state
    /// transition. Oracle: specification -- the coordinator's way of
    /// 2026-12-29.
    #[test]
    fn a_run_opens_its_apps_by_the_person_s_dock_and_asks_her_manager() {
        let directory = atomos_testkit::shallow::directory("opens").expect("a directory");
        let machine = laid_out(directory.path());
        lay(
            &machine,
            "/proc/77/status",
            "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
        );
        lay(&machine, "/proc/77/environ", "HOME=/home/p\0");
        let kit = crate::starts::kit();
        lay(
            &machine,
            &format!("/usr/share/applications/{}.desktop", kit[0].id),
            "[Desktop Entry]\nType=Application\nName=Rechner\nExec=x\nDBusActivatable=true\n",
        );
        let served = manager::tests::played(&machine, manager::tests::Played::Unloaded);
        let record = super::asked(
            &machine,
            &Settings::default(),
            (super::Shaders::Uncached, &Plain::default()),
            (
                crate::starts::tests::Keys::default(),
                crate::starts::tests::shown,
            ),
        );
        let members = served.join().expect("served");
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence.iter().any(|line| {
                line.contains("so no app is measured: ") && line.contains("logind did not say")
            }),
            "{record:?}"
        );
        assert!(
            ["SetEnvironment", "UnsetEnvironment"]
                .iter()
                .all(|member| members.iter().any(|asked| asked == member)),
            "{members:?}"
        );
    }

    /// Verifies: a run's shader cache is held as asked in the person's
    /// manager: a cached run refused where her manager turns it off, an
    /// uncached run's variable set before and unset after whatever it came
    /// to, a manager that does not answer or keeps it said. Technique:
    /// state transition (read, set, run, unset); partition (the variable
    /// there, a refusal). Oracle: specification -- Mesa's
    /// `MESA_SHADER_CACHE_DISABLE`, org.freedesktop.systemd1(5).
    #[test]
    fn a_run_s_shader_cache_is_set_as_asked_and_always_set_back() {
        let ran =
            |_: &mut Person<Manager, ()>| super::record(Verdict::Recorded, Vec::new(), Vec::new());
        let (cached, uncached) = (super::Shaders::Cached, super::Shaders::Uncached);
        let ask = |played: manager::tests::Played, shaders| {
            let directory = atomos_testkit::shallow::directory("shaders").expect("a directory");
            let machine = Machine::under(directory.path());
            let served = manager::tests::played(&machine, played);
            let mut person = Person {
                units: Manager::of(&machine, 1000).expect("connected"),
                launcher: (),
            };
            let record = super::with_shaders(&mut person, shaders, ran);
            drop(person);
            (record, served.join().expect("served"))
        };
        let (record, members) = ask(manager::tests::Played::Running, cached);
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(members, ["Subscribe", "Get"]);
        let (record, _) = ask(manager::tests::Played::Uncached, cached);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].starts_with(
                "the person's manager sets MESA_SHADER_CACHE_DISABLE=true for every app it starts"
            ),
            "{record:?}"
        );
        let (record, members) = ask(manager::tests::Played::Running, uncached);
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(
            record.evidence,
            ["MESA_SHADER_CACHE_DISABLE=true was set in the person's manager for the run"]
        );
        assert_eq!(members, ["Subscribe", "SetEnvironment", "UnsetEnvironment"]);
        let (record, _) = ask(manager::tests::Played::Keeping, uncached);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[1].starts_with(
                "MESA_SHADER_CACHE_DISABLE was not unset in the person's manager: the person's \
                 manager did not answer UnsetEnvironment"
            ),
            "{record:?}"
        );
        let (record, _) = ask(manager::tests::Played::Denying, uncached);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence[0].starts_with("the person's manager did not answer SetEnvironment"),
            "{record:?}"
        );
    }

    /// Verifies: a start's line names what it read: the GPUs it drew on,
    /// one or two. Technique: partition. Oracle: specification -- the
    /// record's sentence.
    #[test]
    fn a_start_names_each_gpu_it_drew_on() {
        let presented = shown(1000, 0);
        let moments = (second(0) * 1_000_000 + 5000, second(0) * 1_000_000 + 9000);
        let read = timed(
            (1000, "/usr/bin/org-example-One", Cache::Cold),
            moments,
            &presented,
            (3, vec!["amdgpu".to_owned(), "i915".to_owned()]),
            &trace(1000, second(0), Recorded::Whole),
        );
        assert!(matches!(
            read,
            Reading::Counted(started) if started
                .to_string()
                .contains("; 3 major page faults; drawn on amdgpu and i915's render engine; ")
        ));
    }
}
