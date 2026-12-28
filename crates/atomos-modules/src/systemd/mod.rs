// SPDX-License-Identifier: Apache-2.0

//! `systemd-unit` — the one place a unit is written.
//!
//! The second of [§5a]'s base modules, and the one that proves why they are
//! worth having. Every service atomos runs goes through here, so the
//! [§12] baseline is applied to all of them without anybody remembering it:
//! a module that wrote its own unit could forget `NoNewPrivileges`, and a
//! module that calls this one **cannot**, because there is no argument for it.
//!
//! ## Two levels
//!
//! This is the internal face, and [§5b] says it is the large one. It can
//! express what a service *is* — how it starts, what it may reach, what it
//! needs to write, which capabilities it was granted — because the callers are
//! very different from one another: something that keeps a DNS record current,
//! something that serves DNS, something that terminates TLS and something that
//! runs a web application all want a unit, and they want different units.
//!
//! What it cannot express is the baseline. That is not an omission, it is the
//! rule: *everything the underlying thing can do, minus everything the project
//! has already decided.*
//!
//! ## What is decided
//!
//! | | Why it is not an argument |
//! | --- | --- |
//! | The [§12] hardening baseline | A service that could turn it off is a service that eventually does |
//! | A user of its own, never `root` | The one decision that makes every other one smaller |
//! | Where the file goes, and how it is enabled | A unit somewhere else is a unit nothing starts |
//!
//! [§5a]: ../../../../CONTRIBUTING.md
//! [§5b]: ../../../../CONTRIBUTING.md
//! [§12]: ../../../../CONTRIBUTING.md

mod accepting;
mod activation;
mod asking;
mod commands;
mod console;
mod container_host;
mod drop_ins;
mod halted;
mod mounts;
pub(crate) mod online;
pub mod person;
pub mod presets;
mod profile;
pub mod reach;
mod sealing;
mod serving;
pub mod slices;
mod sockets;
mod targets;
// The test's own units, rendered for a test image's layer and never placed
// in an image (roadmap M3.259).
pub mod tested;
mod timers;

pub mod exposure;
mod sayable;

use atomos_composition::ResourceKind;
use atomos_config::accounts::{LEAVES_NOTHING, MACHINE_PIDS, MANAGER_BY_BUS, STOP_ANSWERED};
use atomos_config::expectations::GENERATORS;
use atomos_config::layers::Layer;
use atomos_config::schema::vault::{GIVE, KEEP, KEPT, KEPT_UNIT, OPENED_UNIT, PROGRAM};
use atomos_modulekit::declare::Base;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::{Entry, Rootfs, UnitGrant};
// The vocabulary a unit is described in, the baseline and the compiler of
// its walls: one manifest per program's (decision 0323). Callers name
// them by the crate that owns them (§5d rule 11).
use atomos_program_manifest::{
    AddressFamily, BUS_DIRECTORY, Command, DevSeen, Exception, Failing, GroupAccess, Input,
    JOURNAL_CONTROL, Kind, Limits, NOTIFY_SOCKET, Output, PCR_EXTENSION, Patience, Pids, Preserved,
    ProgramManifest, Restart, Root, Screen, Session, Shown, Slice, Stopped, Succeeding, User,
    facts,
};
use atomos_secret::credential::NOT_GIVEN;
use atomos_unit_file::written::{
    Line, Part, Unit, Unsayable, command_line, listed, literal, quoted,
};

use crate::systemfile::{self, SystemFile};
use drop_ins::unloadable;
use sayable::{left_behind, unacted, unsayable};
use sockets::SocketUnit;

pub(crate) use accepting::interface_name;
pub use accepting::{Accepting, Address, Answers, Together};
pub use activation::{Activation, AtBoot, STARTED_BECAUSE, Stage, With, is_reason};
pub use asking::{AGENT_AFTER_THE_KEYMAP, CONSOLE_AGENT, KEYMAP_LOADED, takes_what_is_typed};
pub use console::CONSOLES_SET_UP;
pub use drop_ins::{
    Amount, BOOT_CHECK, BootCheck, Bounded, Carried, Changed, Conditions, Daemon, DaemonUser,
    Failed, PLACED, Prerequisite, Protection, UPHOLDS, boot_check, bound, carried, change,
    condition, enable_for_people, enabled_for_people, for_root, for_root_at, harden, import_none,
    importing_none, keeping, kept_on, made_a_boot_check, mask, masking, place,
    stopped_with_the_machine, stopping_with_the_machine, upheld, upholding,
};
pub use halted::Halted;
pub(crate) use mounts::written_by_a_mount;
pub use mounts::{Dataset, bpf, dataset, in_memory, laid_place};
pub(crate) use profile::{beside as profile_beside, loader as profiles_loader};
pub use sealing::{
    BEFORE_THE_POOLS, EARLY_TPM_UNITS, TPM_GROUP, TPM_STACK, TpmRole, hold_the_pcr_barrier,
    tpm_stack, using_the_tpm,
};
pub use serving::Serving;
pub use sockets::{Framing, Listening};
pub use targets::{Point, Reached, Target, point, point_by, reached, reached_at, target};
pub use timers::{
    Deadline, First, Marked, Timer, Watch, Watched, deadline, marked, marked_by, marked_for,
    marked_for_by, timer, watch, watched_by, written_by_deadline,
};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("systemd-unit");

/// How long a service of atomos's own may go without a sign of life before
/// systemd takes it for hung (`ProgramManifest::watchdog`): two minutes,
/// told every half of it (`atomos_journal::notify::Watch`), so that an
/// idle service wakes once a minute for it and no more often -- the
/// rulebook's "idle means silent" (docs/desktop/rules.md R22.5), as the
/// settings daemon's watchdog was chosen (decision 0215). Long past any
/// wait of a loop of its own, which waits no longer than a beat, on a
/// machine at its heaviest load and in a debug run's slower journal: a
/// beat late by a minute is a minute without the processor, which is a
/// hang; and short enough that a hung service is said and back within
/// three (D-20261224-1434-20). The compositor, whose hang a person sees at
/// once, says its own (R22.39).
pub const WATCHDOG: &str = "2min";

/// Where units live. `/etc`, not `/usr`, because these are this machine's
/// units and not the distribution's.
pub(crate) const DIRECTORY: &str = "/etc/systemd/system";

// --- what a caller describes -------------------------------------------

/// A service: the program it runs, as its manifest describes it, and what
/// its unit alone says -- where it stands among the other units, and what
/// activates it or decides whether it runs.
///
/// The program's facts are its manifest's (decision 0323): handed in once,
/// as [`Service::declared`] takes it, and never changed after ([`Declared`]).
/// Its walls are compiled from the manifest alone
/// ([`ProgramManifest::walls`]).
#[derive(Debug, Clone)]
pub struct Service {
    /// The program it runs: every fact of the program's, its walls among
    /// them.
    pub program: Declared,
    /// The layer it stands in, and so the slice it runs in where its
    /// program runs in its layer's (decision 0152): [`Layer::Workload`]
    /// unless the caller declares it in the base -- protection is a
    /// privilege, and a privilege is declared, as a capability is.
    pub layer: Layer,
    /// What decides whether it runs at all, in order (`ExecCondition=`):
    /// one that ends 1 to 254 skips the start, which is no failure; one that
    /// ends 255 fails it.
    pub run_if: Vec<Command>,
    /// What systemd asks before it starts it, each a condition's directive
    /// and its value: `("ConditionVirtualization", "kvm")`. One
    /// that does not hold skips the start, which is no failure.
    pub conditions: Vec<(String, String)>,
    /// Units it starts after.
    pub after: Vec<String>,
    /// Units that start after it: each waits until it has started, or
    /// failed to.
    pub before: Vec<String>,
    /// Units it would like, and does not need.
    pub wants: Vec<String>,
    /// Units it would like, started again whenever found stopped while it
    /// is up (`Upholds=`): a [`Service::wants`] that holds on -- one stopped
    /// by hand, or whose start failed, is started anew, at most 16 times in
    /// 10 s (systemd's own bound), where one that failed in its run comes
    /// back after its own waits.
    pub upholds: Vec<String>,
    /// Units it cannot run without.
    pub requires: Vec<String>,
    /// Units it cannot run without and never starts itself (`Requisite=`):
    /// its start fails at once where one is not active -- failed among the
    /// ways, which a start by [`Service::requires`] would run again -- and,
    /// ordered after one started in the same transaction, waits for it as
    /// a requirement does, and fails where it fails.
    pub requisite: Vec<String>,
    /// Units it runs while they run, and no longer (`BindsTo=`): stopped
    /// when one stops for whatever reason -- a crash among them -- where
    /// [`Service::requires`] follows a stop that was asked for alone.
    pub bound_to: Vec<String>,
    /// Units whose start stops it (`Conflicts=`), beside `shutdown.target`
    /// where it ends at shutdown ([`AtShutdown::Ended`]).
    pub conflicts: Vec<String>,
    /// Units whose stop and restart it follows (`PartOf=`): stopped when one
    /// is stopped, started again when one is -- and nothing else of theirs,
    /// neither their start nor their failure.
    pub part_of: Vec<String>,
    /// Units whose reload it follows (`ReloadPropagatedFrom=`): reloaded,
    /// by its program's reload, each time one of them is, while it runs.
    pub reloaded_with: Vec<String>,
    /// Units started when it fails for good (`OnFailure=`): once it is
    /// `failed` -- a restart's start limit reached among the ways --, not
    /// at each crash a restart answers, which a service that restarts
    /// passes without the failed state (`RestartMode=direct`).
    pub on_failure: Vec<String>,
    /// Where the machine says why, for a service whose failure halts it
    /// ([`Failing::Halts`]): on a machine whose desktop keeps the consoles
    /// off the screen, it starts the unit that puts them back as it fails
    /// (`OnFailure=`, beside [`Service::on_failure`]), before the machine
    /// stops (decision 0269 point 3). Said of every such service, and of
    /// no other -- the unit builder refuses either -- from the step that
    /// lays it ([`Halted::declared`]).
    pub halted: Option<Halted>,
    /// Paths whose filesystems it cannot run without: it starts once what is
    /// mounted there is, and not on the layer underneath. A state directory
    /// kept on a dataset is the case (Q-093).
    pub mounts: Vec<String>,
    /// The socket systemd listens on for it, for a service its first
    /// connection starts: a `.socket` unit of the service's name written
    /// beside it and enabled for `sockets.target`, the socket handed to the
    /// one process as its standard input (`StandardInput=socket`,
    /// `Accept=no`) -- so that no descriptor's number is taken on trust.
    pub listening: Option<Listening>,
    /// The connections systemd accepts for it, an instance of the service
    /// -- written as the template `<name>@.service` -- for each, beside a
    /// `.socket` unit of its name enabled for `sockets.target`
    /// ([`Accepting`]). Never beside [`Service::listening`].
    pub accepting: Option<Accepting>,
    /// The sockets systemd binds on the network for it, for a service that
    /// answers on the network and binds nothing itself: a `.socket` unit of
    /// the service's name written beside it and enabled for
    /// `sockets.target`, every socket handed to it as it starts
    /// (`LISTEN_FDS`, `sd_listen_fds(3)`), whatever started it. Never beside
    /// [`Service::listening`] or [`Service::accepting`], whose socket units
    /// have the same name.
    pub serving: Option<Serving>,
    /// How often it may be started ([`Starts`]).
    pub starts: Starts,
    /// The service, by its name without `.service`, systemd starts once
    /// this one succeeded (`OnSuccess=`): a step that has to run where this
    /// one cannot reach -- the machine started again, on a reason this one
    /// left ([`Succeeding::Restarts`]).
    pub then_starts: Option<String>,
    /// How it comes to run: when asked, with other units of atomos's own,
    /// at every boot for its reason, or both ([`Activation`], STD-PERF-13).
    pub activation: Activation,
    /// How it is ordered at the machine's start beside what it names itself
    /// ([`Service::after`], [`Service::before`]): systemd's default
    /// dependencies, or none of them but the two that end it at a shutdown,
    /// for what starts early or what no target that wants it waits for.
    pub ordering: Ordering,
    /// What a shutdown does to it, a service that drops the default
    /// dependencies ([`Ordering::drops_the_defaults`], [`AtShutdown`]): ends
    /// it, as systemd's default dependencies would, unless it is waited for.
    pub at_shutdown: AtShutdown,
}

/// What a shutdown (`shutdown.target`, `systemd.special(7)`) does to a
/// service that drops systemd's default dependencies
/// ([`Ordering::drops_the_defaults`]), which keeps none of them but those
/// that say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtShutdown {
    /// Ends it, as the default dependencies end a unit: it conflicts with
    /// the target and is ordered before it, so that a shutdown stops it
    /// where it runs and cancels its start where that is still to come --
    /// none starts while the machine stops, the filesystems it needs being
    /// unmounted.
    Ended,
    /// Waits for it: ordered before the target, in conflict with nothing,
    /// and in the slice a shutdown does not stop, systemd's `system.slice`, so
    /// that a start already queued runs to its end before the machine
    /// stops. The unit that puts the consoles back on the screen,
    /// which a unit whose failure halts the machine starts as it fails
    /// (`OnFailure=`): systemd queues that start before it queues the halt
    /// (`unit_notify`, `src/core/unit.c` of systemd 257), whose shutdown
    /// would otherwise cancel it, so that the machine stopped with its
    /// reason off the screen (decision 0269 point 3). Its program needs
    /// nothing a shutdown takes away: the root's own files and the
    /// framebuffer's device.
    Awaited,
}

/// How a service is ordered at the machine's start beside what it names
/// itself ([`Service::after`], [`Service::before`]): systemd's default
/// dependencies kept (`systemd.service(5)`, "Default Dependencies"), or
/// none of them but the two that end it at a shutdown (`Conflicts=` and
/// `Before=shutdown.target`) -- for one of two reasons, each said by its
/// variant, which differ in where the service's socket listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ordering {
    /// systemd's default dependencies: after `sysinit.target` and
    /// `basic.target`, and before every target that wants it, which waits
    /// for its start to end.
    #[default]
    Default,
    /// Started before the local filesystems are mounted, as what they are
    /// mounted from has to be -- a pool imported, the key it is opened
    /// with -- or where the boot's own units failed, as emergency mode's
    /// consoles: none of the default dependencies, which would order it
    /// after them; its socket listens before `sysinit.target`.
    Early,
    /// Waited for by no target that wants it: none of the default
    /// dependencies, which would order every such target after it -- after
    /// `basic.target` through what it names itself. A start that ends once
    /// something outside the machine answers -- the waiter that provides
    /// `time-sync.target`, as systemd's own `systemd-time-wait-sync`, and
    /// k3s, whose start ends once its cluster answers, which the machine's
    /// own start never waits for (decision 0148, Q-623) -- or one ordered
    /// after `boot-complete.target`, which the boot's check of failed units,
    /// after the default target, would otherwise close a cycle with.
    Unwaited,
    /// Started before the local filesystems are mounted, as [`Ordering::Early`],
    /// and still waited for by every target that wants it: none of the
    /// default dependencies -- which would order it after `sysinit.target`,
    /// so after every local filesystem, a pool slow to appear among them --
    /// but `Before=` each target that wants it ([`Activation::wanted_by`]),
    /// which waits for its start to end as it would by the defaults, a
    /// target's own `After=` on what it wants being dropped for a unit that
    /// drops its defaults (`systemd.target(5)`). It is ordered after what it
    /// names itself alone: what it reads ([`Service::after`],
    /// [`Service::mounts`]). What the machine serves on its networks starts
    /// so, on nothing of a pool or the vault -- the ingress program in front
    /// of the network stack (decision 0152 §1, Q-499; roadmap M5.284), and
    /// atomos's own network manager once it replaces NetworkManager (M21.27).
    EarlyWaited,
}

impl Ordering {
    /// Whether systemd's default dependencies are dropped: by every
    /// ordering but [`Ordering::Default`].
    #[must_use]
    pub fn drops_the_defaults(self) -> bool {
        self != Self::Default
    }

    /// Whether the service's socket listens before `sysinit.target`:
    /// [`Ordering::Early`]'s and [`Ordering::EarlyWaited`]'s, which start
    /// before anything with systemd's default dependencies.
    #[must_use]
    pub fn listens_early(self) -> bool {
        matches!(self, Self::Early | Self::EarlyWaited)
    }
}

/// A program's manifest as a service declared it ([`Service::program`]):
/// read through, and never changed -- nothing hands it out to be changed,
/// and [`Service::declared`] alone makes one.
#[derive(Debug, Clone)]
pub struct Declared(ProgramManifest);

impl std::ops::Deref for Declared {
    type Target = ProgramManifest;

    fn deref(&self) -> &ProgramManifest {
        &self.0
    }
}

/// How often a service may be started ([`Service::starts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starts {
    /// Within systemd's limit of five starts in ten seconds -- or, for a
    /// service whose starts are tried ([`Patience::Tried`]), within its
    /// tries' window.
    Limited,
    /// However often it is asked (`StartLimitIntervalSec=0`): for a oneshot
    /// each of several others starts again before it runs.
    Unlimited,
    /// At most `starts` times within `seconds` (`StartLimitBurst=`,
    /// `StartLimitIntervalSec=`), its own restarts among them, and failed
    /// at the next: for a service whose failure another unit is to follow
    /// (`OnFailure=`) once it fails again and again rather than at its
    /// first end -- the login screen, three starts in a minute (DQ-18).
    AtMost {
        /// The starts the window holds, at least one.
        starts: u32,
        /// The window, in seconds, at least one.
        seconds: u32,
    },
}

/// `time` as systemd reads a span (systemd.time(7)): in seconds where it is
/// whole seconds, in whole milliseconds otherwise -- a part of one rounded
/// up, so that no span is said shorter than it is, and none of nought.
fn span(time: std::time::Duration) -> String {
    if time.subsec_nanos() == 0 {
        format!("{}s", time.as_secs())
    } else {
        format!("{}ms", time.as_nanos().div_ceil(1_000_000))
    }
}

impl Service {
    /// The unit of the program `program` describes (decision 0323): the
    /// program as its manifest says it, and everything a unit alone says at
    /// the closed end -- ordered by nothing, pulled in by nothing, started
    /// by nothing but itself.
    #[must_use]
    pub fn declared(program: ProgramManifest) -> Self {
        Self {
            program: Declared(program),
            layer: Layer::Workload,
            run_if: Vec::new(),
            conditions: Vec::new(),
            after: Vec::new(),
            before: Vec::new(),
            wants: Vec::new(),
            upholds: Vec::new(),
            requires: Vec::new(),
            requisite: Vec::new(),
            bound_to: Vec::new(),
            conflicts: Vec::new(),
            part_of: Vec::new(),
            reloaded_with: Vec::new(),
            on_failure: Vec::new(),
            halted: None,
            mounts: Vec::new(),
            listening: None,
            accepting: None,
            serving: None,
            starts: Starts::Limited,
            then_starts: None,
            activation: Activation::default(),
            ordering: Ordering::Default,
            at_shutdown: AtShutdown::Ended,
        }
    }

    /// The layer it stands in ([`Service::layer`]).
    #[must_use]
    pub fn in_layer(mut self, layer: Layer) -> Self {
        self.layer = layer;
        self
    }

    /// Started at every boot, as `stage` is reached, for `because`
    /// ([`AtBoot`]).
    #[must_use]
    pub fn at_boot(mut self, stage: Stage, because: &'static str) -> Self {
        self.activation.at_boot = Some(AtBoot { stage, because });
        self
    }

    /// Started whenever `unit` -- a service, or a target of atomos's own --
    /// starts, as a part of it ([`Activation::with`]), for the reason
    /// `because`, beside whatever else starts it.
    #[must_use]
    pub fn with(mut self, unit: &str, because: &'static str) -> Self {
        self.activation.with.push(With {
            unit: unit.to_owned(),
            because,
        });
        self
    }
}

/// The targets that wait for `service` though it drops the default
/// dependencies: where it is [`Ordering::EarlyWaited`], each target that
/// wants it, in [`Activation::wanted_by`]'s order -- a target named among
/// its own [`Service::before`] once; none for any other ordering, whose
/// targets wait by systemd's defaults or not at all.
fn waiting_targets(service: &Service) -> impl Iterator<Item = String> + '_ {
    let waited = service.ordering == Ordering::EarlyWaited;
    service
        .activation
        .wanted_by()
        .into_iter()
        .filter(move |unit| waited && unit.ends_with(".target"))
        .filter(|target| !service.before.iter().any(|named| named == target))
        .map(str::to_owned)
}

/// The target a service that drops the default dependencies ([`Ordering`])
/// is ordered before, and conflicts with where a shutdown ends it
/// ([`AtShutdown::Ended`]), as systemd's default dependencies would say it
/// (`systemd.special(7)`, `shutdown.target`): a shutdown ends it if it runs
/// and cancels it if it is still to start, so that none starts while the
/// machine stops -- the filesystems it needs already being unmounted.
const SHUTDOWN: &str = "shutdown.target";

/// The slice a service a shutdown waits for runs in
/// ([`AtShutdown::Awaited`]), in place of its layer's: systemd's own,
/// which it never stops (`slice_load_system_slice`, `src/core/slice.c` of
/// systemd 257), where every slice of a layer conflicts with
/// `shutdown.target` (`slice_add_default_dependencies`) and a unit
/// requires its slice (`unit_add_slice_dependencies`, `src/core/unit.c`),
/// so that the shutdown's stop of the slice replaces the start still to
/// come of every unit in it (decision 0152 point 2, amended 2026-12-28).
const AWAITED_SLICE: &str = "system.slice";

/// The variable that names the zone of the C library's clock.
const ZONE: atomos_program_manifest::Variable = match atomos_program_manifest::Variable::new("TZ") {
    Ok(variable) => variable,
    Err(_) => panic!("TZ is a variable a unit sets"),
};

/// The zone of every unit that is given one ([`in_utc`]): UTC in POSIX's
/// form, offset zero, read from no file. A program that says no local
/// time reads a zone all the same the first time glibc converts a time --
/// a `syslog` stamp, `gmtime_r`, OpenSSL's time of a certificate -- from
/// `/etc/localtime` where no `TZ` says otherwise: the machine's zone, any
/// file of `/usr/share/zoneinfo`, which no `AppArmor` profile names. Given
/// `UTC0`, glibc looks for a zone file of that name, which Debian's tzdata
/// has none of, so the kernel refuses the name before `AppArmor` is asked,
/// and glibc reads the words themselves; `UTC` would read
/// `/usr/share/zoneinfo/UTC`, a file. Measured on Debian's glibc
/// 2.41-12+deb13u6 under strace (the host key agent's stop, 2027-01-01):
/// with `TZ=UTC0` its open of `/usr/share/zoneinfo/UTC0` failed with
/// `ENOENT`, no other zone file was opened, and its stamp was in UTC.
pub const UTC: &str = "UTC0";

/// `TZ` set to [`UTC`], as a unit's environment holds it: what every unit
/// that is given a zone is given.
#[must_use]
pub fn in_utc() -> (atomos_program_manifest::Variable, String) {
    (ZONE, UTC.to_owned())
}

/// Render a service as a unit file, once [`unsayable`] has found nothing in
/// it: its typed form ([`Unit`]), which [`text_or_refusal`] says as text.
///
/// Everything is in a fixed order, so that the same description produces the
/// same bytes and a unit can be compared between builds (§13).
fn render(service: &Service) -> Unit {
    let (is, mut does) = walls(service);
    // Its ceiling, derived from everything above: what the walls it says
    // score, which the running machine holds it to. A text that cannot be
    // said is refused where it is written, and says no ceiling.
    if let Ok(ceiling) = derived(&is, &does) {
        does.directive(atomos_config::expectations::CEILING, ceiling.to_string());
    }
    let mut unit = Unit::new();
    unit.push(is);
    unit.push(does);
    if let Some(install) = service.activation.install_section() {
        unit.push(install);
    }
    unit
}

/// The units `service` starts as it fails for good (`OnFailure=`): its own
/// ([`Service::on_failure`]), and where its failure halts the machine, the
/// ones that say why on the screen ([`Service::halted`]).
fn on_failure(service: &Service) -> Vec<String> {
    service
        .on_failure
        .iter()
        .cloned()
        .chain(
            service
                .halted
                .iter()
                .flat_map(|halted| halted.started())
                .map(|unit| (*unit).to_owned()),
        )
        .collect()
}

/// The two halves of `service`'s unit before its ceiling: what it is and
/// what it does, the decisions of its case among it.
fn walls(service: &Service) -> (Part, Part) {
    let is = what_it_is(service);
    let mut does = what_it_does(service);
    what_was_decided(&mut does, service);
    (is, does)
}

/// The exposure the walls `is` and `does` say derive
/// ([`exposure::exposure`]): the one derivation of a unit's ceiling, which
/// [`render`] writes into the unit and [`ceiling`] shows.
fn derived(is: &Part, does: &Part) -> Result<exposure::Exposure, Unsayable> {
    let walls = unit_of([is.clone(), does.clone()]).text()?;
    Ok(exposure::exposure(&[&walls]))
}

/// The `[Unit]`'s limits of how often the service starts
/// ([`Service::starts`], [`Restart`], [`Patience::Tried`]).
fn start_limits(part: &mut Part, service: &Service) {
    if service.starts == Starts::Unlimited
        || matches!(
            service.program.restart,
            Restart::Recovering(_) | Restart::Persisting(_)
        )
    {
        part.directive("StartLimitIntervalSec", "0");
    }
    if service.program.restart == Restart::OnceABoot {
        part.directive("StartLimitIntervalSec", "infinity")
            .directive("StartLimitBurst", "1");
    }
    if let Starts::AtMost { starts, seconds } = service.starts {
        part.directive("StartLimitIntervalSec", seconds.to_string())
            .directive("StartLimitBurst", starts.to_string());
    }
    if let Some(Patience::Tried(tries)) = service.program.start_patience {
        // The window that holds every try of a start that hangs, its stop
        // waits among it, so that the start after them is refused
        // ([`atomos_program_manifest::Tries`]).
        part.directive(
            "StartLimitIntervalSec",
            span(tries.window(service.program.stopped.bound())),
        )
        .directive("StartLimitBurst", tries.count.to_string());
    }
}

/// The `[Unit]` half: what it is and what it waits for.
fn what_it_is(service: &Service) -> Part {
    let mut part = Part::new("Unit");
    part.directive("Description", literal(&service.program.description));
    if service.ordering.drops_the_defaults() {
        part.directive("DefaultDependencies", "no");
    }
    match service.program.failing {
        Failing::Said => {}
        Failing::Halts => {
            part.directive("FailureAction", "halt");
        }
        Failing::FallsBack => {
            part.directive("OnFailure", atomos_config::schema::update::CHECK_FAILED);
        }
    }
    if service.program.succeeding == Succeeding::Restarts {
        part.directive("SuccessAction", "reboot");
    }
    if matches!(service.program.kind, Kind::Held | Kind::Holding) {
        part.directive("StopWhenUnneeded", "yes");
    }
    start_limits(&mut part, service);
    if let Some(then) = &service.then_starts {
        part.directive("OnSuccess", format!("{then}.service"));
    }
    let shutdown: Vec<String> = if service.ordering.drops_the_defaults() {
        vec![SHUTDOWN.to_owned()]
    } else {
        Vec::new()
    };
    let before: Vec<String> = service
        .before
        .iter()
        .cloned()
        .chain(waiting_targets(service))
        .chain(shutdown.iter().cloned())
        .collect();
    // What is typed at a console is read once its keymap is loaded, whatever
    // the caller said ([`asking`]).
    let keyed = |units: &[String]| asking::with_the_keymap(&service.program, units);
    // A console is hung up once its font is set ([`console`]).
    let after = console::after_the_consoles_are_set_up(&service.program, keyed(&service.after));
    let mut conflicts = service.conflicts.clone();
    if matches!(service.at_shutdown, AtShutdown::Ended) {
        conflicts.extend(shutdown);
    }
    let on_failure = on_failure(service);
    for (directive, units) in [
        ("Requires", &service.requires),
        ("Requisite", &service.requisite),
        ("Conflicts", &conflicts),
        ("BindsTo", &service.bound_to),
        ("PartOf", &service.part_of),
        ("ReloadPropagatedFrom", &service.reloaded_with),
        ("Wants", &keyed(&service.wants)),
        ("Upholds", &service.upholds),
        ("After", &after),
        ("Before", &before),
        ("RequiresMountsFor", &service.mounts),
        ("OnFailure", &on_failure),
    ] {
        if !units.is_empty() {
            part.directive(directive, units.join(" "));
        }
    }
    for (directive, value) in &service.conditions {
        part.directive(directive, literal(value));
    }
    if service.listening.is_some() || service.serving.is_some() {
        // Its socket unit, which hands it its sockets.
        let socket = format!("{}.socket", service.program.name);
        part.directive("Requires", &socket)
            .directive("After", socket);
    }
    the_vault(&mut part, service);
    if service.program.enforced() {
        // What loads its profile, before it is started under it: the one
        // loader of every enforced profile, wanted and ordered before it. A
        // profile the parser refuses fails the loader and leaves the others
        // loaded; systemd refuses the start whose profile is missing, naming
        // it, and the others start under theirs (STD-SEC-77, roadmap M4.9,
        // measurement 0558). Wanted, not required: a restart of the loader
        // restarts none of them, a vault's unit started once a boot among
        // them.
        let loader = format!("{}.service", facts::PROFILES_LOADER);
        part.directive("Wants", &loader).directive("After", loader);
    }
    if let Some(session) = &service.program.session {
        // The session starts once logins are allowed at all.
        part.directive("After", "systemd-user-sessions.service");
        if session.screen == Screen::NodesFromLogind {
            // A compositor's console is its holder's, which the session
            // lives no longer than (`console::console_holder`).
            let holder = format!("{}.service", console::holder_name(&service.program.name));
            part.directive("BindsTo", &holder)
                .directive("After", holder);
        }
    }
    part
}

/// Whether a unit given `credentials` -- each its name and where it is read
/// from -- cannot start without the vault (Q-499, roadmap M7.34): one of
/// them is read from the keyring ([`GIVE`]) and is not among the `optional`
/// ones it is given [`NOT_GIVEN`] for where the keyring gives nothing
/// ([`waits_for_the_vault`]); or it
/// `hands_over` to the keyring something to keep ([`hands_over`]), which a
/// vault that did not open refuses -- what it made would be made again at
/// every start, and never kept. The one rule, for every unit written here
/// and every drop-in over a package's: a unit that declares a secret does
/// not start without it, and everything else runs.
pub(crate) fn needs_the_vault<'a>(
    mut credentials: impl Iterator<Item = (&'a str, &'a str)>,
    optional: &[impl AsRef<str>],
    hands_over: bool,
) -> bool {
    hands_over
        || credentials.any(|(name, source)| {
            source == GIVE && !optional.iter().any(|one| one.as_ref() == name)
        })
}

/// Whether a unit given `credentials` that does not [`needs_the_vault`]
/// starts without one the keyring gives that it is given where the vault
/// opened: one among the `optional` ones read from the keyring ([`GIVE`]).
/// It starts once the vault's gate looked, which is once the keyring opened
/// the vault or knows it did not -- so that where the vault opened it is
/// given what the keyring gives, and where it did not it starts all the
/// same.
pub(crate) fn waits_for_the_vault<'a>(
    mut credentials: impl Iterator<Item = (&'a str, &'a str)>,
    optional: &[impl AsRef<str>],
) -> bool {
    credentials
        .any(|(name, source)| source == GIVE && optional.iter().any(|one| one.as_ref() == name))
}

/// The lines of a unit that [`waits_for_the_vault`]: it wants the vault's
/// gate ([`OPENED_UNIT`]) and starts after it, whether it ended well or
/// not.
pub(crate) fn vault_looked_at(part: &mut Part) {
    part.directive("Wants", OPENED_UNIT)
        .directive("After", OPENED_UNIT);
}

/// Every command `service` runs, each its program and its arguments: its
/// start, each step before, after and of a start of several steps, each
/// check that decides whether it runs, its reload and what runs as it stops.
fn every_command(service: &Service) -> impl Iterator<Item = &[String]> {
    let program = &service.program;
    std::iter::once(program.start.as_slice())
        .chain(program.start_before.iter().map(Vec::as_slice))
        .chain(program.start_after.iter().map(Vec::as_slice))
        .chain(program.stop_after.iter().map(Vec::as_slice))
        .chain(std::iter::once(program.reload.as_slice()))
        .chain(
            program
                .commands
                .iter()
                .chain(&service.run_if)
                .map(|command| command.argv.as_slice()),
        )
}

/// Whether `command` hands the keyring something to keep: `atomos-keyring
/// keep <entry> <file>` (decision 0033).
pub(crate) fn hands_over(command: &[impl AsRef<str>]) -> bool {
    matches!(
        command,
        [program, verb, ..] if program.as_ref() == PROGRAM && verb.as_ref() == KEEP
    )
}

/// The lines of a unit that [`needs_the_vault`]: it requires the vault's
/// gate ([`OPENED_UNIT`]), starts after it, and only where the keyring's
/// socket that gives secrets ([`GIVE`]) is there -- so that where the vault
/// did not open at this start, it does not start: a dependency failed where
/// the gate failed, and a condition unmet where the gate ended with the
/// status declared its success, the machine's measured state keeping the
/// vault shut (Q-499).
pub(crate) fn vault_opened(part: &mut Part) {
    part.directive("Requires", OPENED_UNIT)
        .directive("After", OPENED_UNIT)
        .directive("ConditionPathExists", GIVE);
}

/// The lines of `service` that wait for the vault: opened, where it is
/// given a secret of it or hands the keyring something to keep -- and then
/// the device vault kept too ([`device_vault_kept`]) --, or looked at, where
/// it waits for it alone.
fn the_vault(part: &mut Part, service: &Service) {
    let credentials = || {
        service
            .program
            .credentials
            .iter()
            .map(|(name, source)| (name.as_str(), source.as_str()))
    };
    let handing_over = every_command(service).any(hands_over);
    if takes_from_the_keyring(&service.program)
        || needs_the_vault(
            credentials(),
            &service.program.optional_credentials,
            handing_over,
        )
    {
        vault_opened(part);
        if handing_over {
            device_vault_kept(part);
        }
    } else if waits_for_the_vault(credentials(), &service.program.optional_credentials) {
        vault_looked_at(part);
    }
}

/// Whether `program`'s own process takes a secret from the keyring itself
/// (a `take` row of the keyring's tables; the coordinator's ruling on
/// speed-r15 D-1 (a), 2026-12-31): it is shown the keyring's socket that
/// gives secrets ([`GIVE`]) of its own `/run`. Such a unit cannot start
/// without the vault, as one given a credential from it cannot: the gate
/// derived here, as for every other ([`needs_the_vault`]), never named by
/// a module.
pub(crate) fn takes_from_the_keyring(program: &ProgramManifest) -> bool {
    program
        .own_run
        .iter()
        .flatten()
        .any(|shown| shown.path == GIVE)
}

/// The lines of a unit that [`hands_over`] to the keyring something to
/// keep, which the device vault keeps: it requires the device vault's gate
/// ([`KEPT_UNIT`]), starts after it, and asks that the device vault is open
/// ([`KEPT`]'s directory), so that where it is refused at this start --
/// lost, not open, not made or not known -- nothing is made for it to
/// keep, and nothing made anew stands in for what it kept
/// (D-20261225-0413-3): skipped by the condition, never failed, as the gate
/// declares the refusal its success.
pub(crate) fn device_vault_kept(part: &mut Part) {
    part.directive("Requires", KEPT_UNIT)
        .directive("After", KEPT_UNIT)
        .directive("ConditionPathIsDirectory", KEPT);
}

/// The directories `service` is given, each by its directive, and the mark
/// of a service the operator declares beside them.
fn directories(part: &mut Part, service: &Service) {
    for (directive, paths) in [
        ("StateDirectory", &service.program.directories.state),
        ("RuntimeDirectory", &service.program.directories.runtime),
        (
            "ConfigurationDirectory",
            &service.program.directories.configuration,
        ),
    ] {
        if !paths.is_empty() {
            part.directive(directive, listed(paths));
        }
    }
    match service.program.directories.runtime_preserved {
        Preserved::No => {}
        Preserved::Restart => {
            part.directive("RuntimeDirectoryPreserve", "restart");
        }
        Preserved::Yes => {
            part.directive("RuntimeDirectoryPreserve", "yes");
        }
    }
    if service.program.directories.alone.runtime {
        part.directive("RuntimeDirectoryMode", "0700");
    }
    if service.program.directories.alone.state {
        part.directive("StateDirectoryMode", "0700");
    }
    match service.program.directories.group_access {
        GroupAccess::None => {}
        GroupAccess::Read => {
            part.directive("StateDirectoryMode", "0750")
                .directive("RuntimeDirectoryMode", "0750");
        }
        GroupAccess::RuntimeRequests => {
            part.directive("RuntimeDirectoryMode", "0770");
        }
        GroupAccess::Connect => {
            part.directive("RuntimeDirectoryMode", "0750");
        }
    }
    if service.program.directories.operator_service {
        part.directive(
            atomos_config::state::OPERATOR_SERVICE,
            &service.program.name,
        );
    }
}

/// The directory of `file`, a file under `/run`, as `RuntimeDirectory=`
/// names it: below `/run` -- the one way a module names the directory
/// systemd makes for a unit from the path of what the unit writes there,
/// so that a path moved moves the directory with it.
pub(crate) fn beneath_run(file: &str) -> String {
    let directory = file
        .rsplit_once('/')
        .map_or(file, |(directory, _)| directory);
    directory
        .strip_prefix("/run/")
        .unwrap_or(directory)
        .to_owned()
}

/// The condition that keeps a unit from starting in atomos Setup
/// (`ConditionKernelCommandLine=`): a kernel's line that ends in Setup's
/// parameter, `systemd.unit=` and its target, skips it, which is no
/// failure. For a unit `sysinit.target` pulls in that has no business
/// there (decision 0260, roadmap M8.29): the SSH host key's opener, whose
/// seal the TPM refuses in Setup; each pool's units and the mounts of its
/// datasets, which the installed machine creates and imports at its own
/// start (Q-370), the early unit an encrypted first pool's key is derived
/// by among them; and the vault's units, which Setup does not run and an
/// encrypted pool's units pull in. A unit skipped so still pulls in what
/// it requires, wants or is bound to (systemd.unit(5), Conditions): each
/// unit pulled into Setup by skipped units alone takes the condition
/// itself.
pub(crate) fn outside_setup() -> (String, String) {
    let (directive, value) = OUTSIDE_SETUP;
    (directive.to_owned(), value.to_owned())
}

/// [`outside_setup`]'s condition as written, for what borrows its
/// conditions for the build's whole length (a path unit's,
/// [`Watch::conditions`]): `systemd.unit=` and Setup's target, as
/// `atomos-init` admits them as the kernel's line's last
/// (`atomos_init::boot::SETUP_PARAMETER`), negated.
pub(crate) const OUTSIDE_SETUP: (&str, &str) = (
    "ConditionKernelCommandLine",
    "!systemd.unit=atomos-setup.target",
);

/// Where its standard streams lead: its socket in, for a service its
/// socket starts, and what it says to the journal -- left to systemd, its
/// output would go where its input comes from, the socket; and its errors
/// to the console as well where somebody at the machine has to read them.
fn streams(part: &mut Part, service: &Service) {
    let to_console = service.program.failing == Failing::Halts
        || service.program.standard_error == Output::JournalAndConsole;
    if to_console {
        // A word that has to leave the machine, where somebody at it reads
        // it.
        part.directive("StandardError", "journal+console");
    }
    if service.program.standard_output == Output::JournalAndConsole {
        // The result, where somebody at the machine reads it.
        part.directive("StandardOutput", "journal+console");
    }
    if service.program.standard_input == Input::Console {
        // What a person at the machine answers, on the console it reads.
        part.directive("TTYPath", "/dev/console");
        part.directive("StandardInput", "tty");
    }
    if service.listening.is_some() {
        part.directive("StandardInput", "socket");
        if service.program.standard_output == Output::Journal {
            part.directive("StandardOutput", "journal");
        }
        if !to_console {
            part.directive("StandardError", "journal");
        }
    }
    if let Some(accepting) = &service.accepting {
        accepting.streams(part, to_console);
    }
    if let Some(why) = by_the_stream(service, to_console) {
        why.said(part);
    }
}

/// Why the processes of `service` say what they say by the stream systemd
/// opens for their standard error, which names the unit in its header as
/// it is opened, rather than by journald's socket: none where they may say
/// it natively, with each entry's fields.
///
/// journald learns a datagram's unit from its sender's `/proc` as it reads
/// it, which a process that has ended no longer has: of 200 transient
/// units whose one process said one entry natively and ended, 19 entries
/// came without their unit (decision 0256, systemd 257.13), and
/// `journalctl -u` does not find them. journald 257 offers no way to wait
/// until it has read a datagram -- its socket answers nothing, and its
/// `Synchronize` is root's alone -- so a process that ends by itself keeps
/// the stream: journald takes its unit from the stream's header where the
/// unit runs as root, and reads it from `/proc` at the first line for any
/// other user, which lost 2 and 12 lines of 1000 where the socket lost 32
/// and 25 (measurement 0431). systemd gives
/// every process of a unit one environment, so a unit any of whose
/// processes ends by itself -- its program, an instance for one
/// connection, or a command beside its program -- withholds the variable
/// from all of them; and so does one whose errors go to the console as
/// well (`to_console`), which only the stream reaches. A daemon that ends
/// once idle -- the scan service, the device signer -- keeps its native
/// lines and their fields for its whole life: only its last line is at
/// risk, and the stream would not make even that sure for a unit not run
/// as root (decision 0256 as amended 2026-12-26; roadmap M0.206).
fn by_the_stream(service: &Service, to_console: bool) -> Option<ByTheStream> {
    let program = &service.program;
    let beside = !service.run_if.is_empty()
        || !program.start_before.is_empty()
        || !program.start_after.is_empty()
        || !program.stop_after.is_empty()
        || !program.reload.is_empty();
    if to_console {
        Some(ByTheStream::ToTheConsole)
    } else if program.kind.ends() {
        Some(ByTheStream::ItsProgramEnds)
    } else if service.accepting.is_some() {
        Some(ByTheStream::ItsConnectionEnds)
    } else if beside {
        Some(ByTheStream::ACommandBesideEnds)
    } else {
        None
    }
}

/// Why a unit's processes say what they say by its stream
/// ([`by_the_stream`]), as its unit says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ByTheStream {
    /// Its errors go to the console as well, which only the stream
    /// reaches: journald hands the console what reaches it by the stream,
    /// and nothing that reaches it by its socket.
    ToTheConsole,
    /// Its program ends by itself ([`Kind::ends`]).
    ItsProgramEnds,
    /// It is an instance for one connection, which ends with it.
    ItsConnectionEnds,
    /// A command beside its program ends by itself: a condition, a command
    /// before or after it, or its reload.
    ACommandBesideEnds,
}

impl ByTheStream {
    /// Why, as its unit says it.
    const fn why(self) -> &'static str {
        match self {
            Self::ToTheConsole => {
                "what it says reaches the console as well, which only the stream reaches"
            }
            Self::ItsProgramEnds => {
                "its program ends by itself, perhaps before journald has read its last lines"
            }
            Self::ItsConnectionEnds => {
                "each instance ends with its connection, perhaps before journald has read its last lines"
            }
            Self::ACommandBesideEnds => {
                "a command beside its program ends by itself, perhaps before journald has read its last lines"
            }
        }
    }

    /// The unit's lines that say it: the variable that names the stream
    /// withheld ([`atomos_journal::STREAM`]), and why. Where it is withheld,
    /// atomos's programs keep the stream -- and systemd's own, which the
    /// variable tells the same.
    pub(super) fn said(self, part: &mut Part) {
        part.comment(format!("By its stream (decision 0256): {}.", self.why()))
            .directive("UnsetEnvironment", atomos_journal::STREAM);
    }
}

/// The commands of `[Service]`, in the order systemd runs them: before
/// the start, the start, after it, after the stop -- and the one a reload
/// runs.
fn commands(part: &mut Part, service: &Service) {
    for condition in &service.run_if {
        commands::said(part, condition, "ExecCondition");
    }
    for before in &service.program.start_before {
        part.directive("ExecStartPre", command_line(before));
    }
    let start = service.program.argv();
    if !start.is_empty() {
        part.directive("ExecStart", command_line(&start));
    }
    for step in &service.program.commands {
        commands::said(part, step, "ExecStart");
    }
    for after in &service.program.start_after {
        part.directive("ExecStartPost", command_line(after));
    }
    for after in &service.program.stop_after {
        part.directive("ExecStopPost", command_line(after));
    }
    if !service.program.reload.is_empty() {
        part.directive("ExecReload", command_line(&service.program.reload));
    }
}

/// The slice `service` runs in (`Slice=`): its layer's, which protects
/// the base or bounds it (decision 0152) -- systemd's own where a shutdown
/// waits for it, [`AWAITED_SLICE`] --, an account's or a session's -- and
/// for a template whose instances are held together ([`Together`]), a
/// slice of their own below that one, which the bound is written on.
fn slice_of(service: &Service) -> String {
    let within = match service.program.slice {
        Slice::Layer => match service.at_shutdown {
            AtShutdown::Ended => service.layer.slice().to_owned(),
            AtShutdown::Awaited => AWAITED_SLICE.to_owned(),
        },
        Slice::Account(uid) => format!("user-{uid}.slice"),
        Slice::Session(uid) => atomos_peer::unit::session_slice(uid),
    };
    match &service.accepting {
        Some(accepting) if accepting.together.is_some() => {
            accepting::instances_slice(&within, &service.program.name)
        }
        _ => within,
    }
}

/// The slice `service` runs in, said ([`slice_of`]); in its layer's, placed
/// there as every unit of the layer is ([`placed_within`]: in the workload
/// with its own share of the processors), with the weight the kernel kills
/// its layer's processes by where its program says none of its own
/// ([`Layer::oom_score_adjust`]). A unit a shutdown waits for stands below
/// no layer, in systemd's own slice ([`AWAITED_SLICE`]), which keeps
/// systemd's default sharing (decision 0152 §2 as amended 2026-12-28 and
/// 2026-12-31): it says its slice alone, and no share of the processors.
fn its_slice(part: &mut Part, service: &Service) {
    if matches!(service.program.slice, Slice::Layer) {
        match service.at_shutdown {
            AtShutdown::Ended => {
                placed_within(part, service.layer, slice_of(service));
            }
            AtShutdown::Awaited => {
                part.directive("Slice", slice_of(service));
            }
        }
        if service.program.oom_score_adjust.is_none() {
            part.directive(
                "OOMScoreAdjust",
                service.layer.oom_score_adjust().to_string(),
            );
        }
    } else {
        part.directive("Slice", slice_of(service));
    }
}

/// Places the unit whose `part` this is in `layer` (decision 0152 §2): its
/// layer's slice and, in the workload, its own share of the processors, as
/// [`Layer::placement`] says them -- with [`placed_within`], the one writer
/// of a layer's `Slice=`, for a service the unit builder writes, a daemon it
/// confines ([`harden`]) and a package's service it changes or places
/// ([`change`], [`place`]).
pub(crate) fn placed(part: &mut Part, layer: Layer) -> &mut Part {
    placed_within(part, layer, layer.slice().to_owned())
}

/// [`placed`], in `slice` in place of the layer's own where the unit builder
/// places a service below it ([`slice_of`]: the slice of a template's
/// instances held together): every other directive of [`Layer::placement`]
/// as it says it, so that a workload unit in its instances' slice is
/// weighed in a group of its own there as well.
fn placed_within(part: &mut Part, layer: Layer, slice: String) -> &mut Part {
    part.directive("Slice", slice);
    for (directive, value) in layer.placement() {
        if directive != "Slice" {
            part.directive(directive, value);
        }
    }
    part
}

/// When `service` is started again, and how long it waits each time.
fn restarting(part: &mut Part, service: &Service) {
    part.directive("Restart", service.program.restart.directive());
    if let Some(mode) = restart_mode(service) {
        part.directive("RestartMode", mode);
    }
    let waits = match service.program.restart {
        Restart::Backing(backoff) => {
            part.directive("RestartForceExitStatus", backoff.status.to_string());
            Some((backoff.first, backoff.steps, backoff.last))
        }
        Restart::Recovering(recovery) | Restart::Persisting(recovery) => {
            Some((recovery.first, recovery.steps, recovery.last))
        }
        Restart::Never
        | Restart::OnceABoot
        | Restart::Always
        | Restart::OnFailure
        | Restart::OnFailureAfter(_) => None,
    };
    if let Restart::OnFailureAfter(wait) = service.program.restart {
        part.directive("RestartSec", wait);
    }
    if let Some((first, steps, last)) = waits {
        part.directive("RestartSec", first)
            .directive("RestartSteps", steps.to_string())
            .directive("RestartMaxDelaySec", last);
    }
}

/// How systemd restarts `service` (`RestartMode=`), where it restarts it at
/// all:
///
/// - `direct` where it starts others as it fails for good
///   ([`Service::on_failure`]): a crash a restart answers passes no failed
///   state, and so starts none of them -- a run in debug would, at every
///   crash, as debug and normal both pass through it; and for a client that
///   restarts alone ([`Restart::OnFailureAfter`]), whose restart restarts no
///   unit bound to it with it;
/// - else `debug` where it is started again after a failure
///   ([`Restart::after_a_failure`]): the run after a crash is started with
///   `DEBUG_INVOCATION=1` in its environment, and systemd says what it does
///   with the unit at its debug level until that start succeeded
///   (`systemd.service(5)`, systemd 257) -- the one signal of detail a
///   program's own diagnostics are to read (roadmap M7.78), so that the
///   next crash says more than the first (D-20261224-1434-20). Otherwise as
///   `normal`: the failure is seen as one, by the unit's state and what
///   watches it;
/// - nothing elsewhere: systemd's `normal`, which no restart reads.
///
/// A boot's check keeps `direct` whatever its unit says, in its drop-in:
/// one mode a unit, and a check's passing fault must not fail the boot's
/// verdict.
fn restart_mode(service: &Service) -> Option<&'static str> {
    if (matches!(service.program.restart, Restart::OnFailureAfter(_))
        || !on_failure(service).is_empty())
        && !matches!(service.program.restart, Restart::Never)
    {
        Some("direct")
    } else if service.program.restart.after_a_failure() {
        Some("debug")
    } else {
        None
    }
}

/// Whether `service` is one systemd must watch for a sign of life: a
/// service of atomos's own -- the program it starts one of
/// `atomos_programs`' table, by its entry (`ProgramManifest::own`) or by
/// its path -- that keeps running until it is stopped
/// ([`Kind::keeps_running`], one process for the machine rather than one a
/// connection, its run bound by no time of its own: a [`Kind::Holding`]'s
/// time bounds its start alone). Each such has a
/// `ProgramManifest::watchdog`, or is not installed (§5a: one place, no
/// argument to forget): a program of atomos's that hangs is said, by
/// systemd as it kills it, and answered as its failure is declared --
/// started again, or the machine halted where its failure halts it, as a
/// hang is a failure (D-20261224-1434-20; the coordinator's ruling on
/// servicehangs' review, 2026-12-27).
///
/// But for a unit whose program is one blocking wait ([`Kind::Waiting`]):
/// the watchdog is for a loop of its own that can stand still, and such a
/// program has none -- one stuck in the kernel still does its whole work. A
/// unit says so by the decision it names, which the module holds it to
/// (the coordinator, 2026-12-28): today a console's holder alone, which
/// holds its descriptor and nothing else, with no socket a sign of life
/// could be sent on (decision 0293, rule 2).
#[must_use]
pub fn watched(service: &Service) -> bool {
    let ours = service.program.argv().first().is_some_and(|program| {
        atomos_programs::PROGRAMS
            .iter()
            .any(|ours| ours.path == program.as_str())
    });
    ours && service.program.kind.keeps_running()
        && service.accepting.is_none()
        && (service.program.limits.time.is_none() || service.program.kind == Kind::Holding)
        && !matches!(service.program.kind, Kind::Waiting(_))
}

/// The part of `[Service]` the caller described, and the slice it runs in
/// ([`slice_of`]).
fn what_it_does(service: &Service) -> Part {
    let mut part = Part::new("Service");
    part.directive("Type", service.program.kind.directive());
    if let Kind::Waiting(decision) = service.program.kind {
        part.comment(format!(
            "One blocking wait until it is stopped, no loop of its own ({decision}): watched for \
             no sign of life"
        ));
    }
    its_slice(&mut part, service);
    streams(&mut part, service);
    if service.program.kind.stays() {
        part.directive("RemainAfterExit", "yes");
    }
    commands(&mut part, service);
    restarting(&mut part, service);
    if let Some(watchdog) = &service.program.watchdog {
        part.directive("WatchdogSec", watchdog);
        // The first of a PID namespace is given no signal it has no handler
        // for (pid_namespaces(7)) but `SIGKILL`: systemd's `SIGABRT` would
        // fall on nothing, and a hung service would be killed only once
        // the abort's time had passed as well.
        if first_of_its_own(service) {
            part.directive("WatchdogSignal", "SIGKILL");
        }
    }
    if let Some(kept) = service.program.kept_descriptors {
        part.directive("FileDescriptorStoreMax", kept.to_string());
    }
    // Written whatever the kind where the store is kept: it is told by the
    // main process alone, said where it is kept, not left to a kind's
    // default. And for one that says its act done: what makes systemd
    // fail a start whose main process ended before it said so, though the
    // unit stays active once it ran (systemd 257's `service_sigchld_event`,
    // `!RemainAfterExit || NotifyAccess=main`; roadmap M24.107).
    if service.program.kept_descriptors.is_some() || service.program.kind == Kind::Act {
        part.directive("NotifyAccess", "main");
    }
    stopping(&mut part, service);
    if let Some(status) = service.program.declared_status {
        part.directive("SuccessExitStatus", status.to_string());
    }
    match service.program.start_patience {
        Some(Patience::Span(span)) => {
            part.directive("TimeoutStartSec", span);
        }
        Some(Patience::APerson | Patience::ItsReadiness) => {
            part.directive("TimeoutStartSec", "infinity");
        }
        Some(Patience::Tried(tries)) => {
            // Ended at once at its timeout: a start that hangs answers no
            // `SIGTERM`, which would hold each try a stop timeout longer.
            part.directive("TimeoutStartSec", span(tries.each))
                .directive("TimeoutStartFailureMode", "kill");
        }
        None => {}
    }

    who(&mut part, service);
    if let Some(weight) = service.program.oom_score_adjust {
        if service.program.console.is_some() {
            part.comment(atomos_program_manifest::UNKILLED);
        }
        part.directive("OOMScoreAdjust", weight.to_string());
    }
    if matches!(service.program.slice, Slice::Account(_)) {
        part.directive("OOMPolicy", "kill");
    }
    if !service.program.groups.is_empty() {
        part.directive("SupplementaryGroups", service.program.groups.join(" "));
    }
    if let Some(session) = &service.program.session {
        session_on_its_console(&mut part, session, service.program.directories.group_access);
    }
    if let Some(console) = service.program.console {
        said(&mut part, atomos_program_manifest::console_held(console));
    }

    environment(&mut part, service);

    directories(&mut part, service);
    what_it_sees(&mut part, service);
    if !service.program.writable.is_empty() {
        part.directive("ReadWritePaths", listed(&service.program.writable));
    }
    let readable = read_only_paths(service);
    if !readable.is_empty() {
        part.directive("ReadOnlyPaths", listed(&readable));
    }
    if !service.program.hidden.is_empty() {
        // Each where it is: one not made yet -- another service's runtime
        // before its start -- is nothing to hide, where systemd would
        // otherwise refuse to start the unit at all.
        let hidden: Vec<String> = service
            .program
            .hidden
            .iter()
            .map(|path| format!("-{path}"))
            .collect();
        part.directive("InaccessiblePaths", listed(&hidden));
    }

    limited(&mut part, &service.program.limits, service.program.kind);
    part
}

/// The lines a program's manifest gives its unit, typed as the unit's
/// own ([`Line`]), each after the others of `part`, as the manifest typed
/// it.
fn said(part: &mut Part, lines: impl IntoIterator<Item = Line>) {
    for line in lines {
        part.line(line);
    }
}

/// What `service`'s processes start in and are told: the directory, the
/// variables -- its own, a file's, the boot's identifier and the person's
/// own it sees -- and the credentials its manager hands it.
fn environment(part: &mut Part, service: &Service) {
    if let Some(directory) = &service.program.working_directory {
        // The rest of the line as it stands, quotes and backslashes included:
        // a specifier is the one thing systemd reads into it.
        part.directive("WorkingDirectory", literal(directory));
    }
    for (name, value) in &service.program.environment {
        part.directive("Environment", quoted(&format!("{name}={value}"), false));
    }
    if let Some(file) = &service.program.environment_file {
        part.directive("EnvironmentFile", literal(file));
    }
    for (name, source) in &service.program.credentials {
        part.directive("LoadCredential", format!("{name}:{}", literal(source)));
    }
    for name in &service.program.optional_credentials {
        part.directive("SetCredential", format!("{name}:{NOT_GIVEN}"));
    }
    for name in &service.program.imported_credentials {
        part.directive("ImportCredential", name);
    }
    for (name, path) in &service.program.open_files {
        // A specifier is the one thing systemd reads into the path; its `:`
        // and control characters, which `OpenFile=` escapes neither, are
        // refused before it is written (`sayable::unsayable_open_files`).
        part.directive("OpenFile", format!("{}:{name}:read-only", literal(path)));
    }
    if let Some(name) = &service.program.boot_in {
        // The boot's identifier, which systemd puts in as it loads the unit.
        part.directive("Environment", format!("{name}=%b"));
    }
    if let (Some(own), Some(at)) = (&service.program.persons_own, own_runtime(service)) {
        for (name, value) in own.environment(&at) {
            part.directive("Environment", quoted(&format!("{name}={value}"), false));
        }
    }
}

/// How `service` is stopped, as its unit says it: what its way of
/// stopping needs ([`Stopped`]), and where `SIGTERM` reaches the first
/// process of a PID namespace of its own, why, where the build's audit
/// reads it ([`STOP_ANSWERED`]). Judged by what its program does, not by
/// the namespace alone: one that handles `SIGTERM` -- its way of
/// stopping says so, or its case of root's
/// ([`atomos_program_manifest::Root::answers_its_stop`]), whose own why
/// comes first -- is stopped by it there too, and only one that does not
/// by `SIGKILL`.
///
/// **A stop by `SIGKILL` stands as a failure, and is never made a
/// success** (no `SuccessExitStatus=SIGKILL`): a oneshot without a handler
/// that a halt or a shutdown cuts short is failed in that boot's journal,
/// which is true -- it did not do its work. Counted a success, it would
/// hold the halt again: systemd 257 starts a oneshot's next `ExecStart=`
/// when a step ends as a success during a stop, and signals that step
/// not at all, so it runs under the stop bounded by the start limit alone
/// -- measurement 0358's debug run read it in systemd's own lines,
/// `Main process exited, code=killed, status=9/KILL (success)` and then
/// `Running next main command for state stop-sigkill`, for a step whose
/// failure was ignored (`ExecStart=-`). A step that fails by its
/// `SIGKILL` ends the unit there, which is what keeps the halt at 1.58 s
/// (measurement 0358).
fn stopping(part: &mut Part, service: &Service) {
    let first = first_of_its_own(service);
    // Killed at once, it is sent no `SIGTERM`, whatever its program would
    // do with one.
    let answered = (service.program.stopped != Stopped::KilledWithinSeconds)
        .then(|| {
            match &service.program.user {
                User::Root(case) => case.answers_its_stop(),
                User::Dynamic | User::Fixed(_) => None,
            }
            .or_else(|| service.program.stopped.answered())
        })
        .flatten();
    match service.program.stopped {
        Stopped::AsAnything if first && answered.is_none() => {
            part.directive("KillSignal", "SIGKILL");
        }
        Stopped::AsAnything | Stopped::HeldOff => {}
        Stopped::AsAnSshAgent => {
            part.directive("SuccessExitStatus", "2");
        }
        Stopped::Within(bound) => {
            part.directive("TimeoutStopSec", span(bound));
        }
        Stopped::KilledWithinSeconds => {
            part.directive("KillSignal", "SIGKILL")
                .directive("TimeoutStopSec", span(service.program.stopped.bound()));
        }
    }
    if let Some(why) = answered
        && first
    {
        part.directive(STOP_ANSWERED, why);
    }
}

/// Whether each command `service` runs is the first process of a PID
/// namespace of its own (`PrivatePIDs=yes`, which [`who`] writes): a
/// service account's that asks for one ([`Pids::Own`]), and root's, but for
/// a case that runs among the machine's processes
/// ([`atomos_program_manifest::Root::shares_processes`]).
fn first_of_its_own(service: &Service) -> bool {
    match &service.program.user {
        User::Dynamic => false,
        User::Fixed(_) => service.program.pids == Pids::Own,
        User::Root(case) => case.shares_processes().is_none(),
    }
}

/// Who `service` runs as, as its unit says it.
fn who(part: &mut Part, service: &Service) {
    match &service.program.user {
        User::Dynamic => {
            part.directive("DynamicUser", "yes");
            if let Some(why) = &service.program.leaves_nothing {
                part.directive(LEAVES_NOTHING, why);
            }
        }
        User::Fixed(name) => {
            part.directive("User", name).directive("Group", name);
            // What it keeps withheld from the rest of the account: systemd's
            // private state directory, and runtime directory kept past its
            // run, made for a user of the moment, and for the account named
            // where the image defines it, which systemd then runs it as and
            // allocates no uid for (systemd.exec(5)); the image's audit
            // reads it so too.
            if service.program.directories.alone.withheld {
                part.directive("DynamicUser", "yes");
            }
            if let Pids::Callers(why) = service.program.pids {
                part.directive(MACHINE_PIDS, why);
            }
        }
        User::Root(case) => {
            part.comment(format!("As root (§12b): this unit {}.", case.because()))
                .directive("User", "root")
                .directive("Group", "root");
            // Why it reaches the manager over the bus, where the claim
            // `hardening:manager_out_of_reach` reads it.
            if let Some(why) = case.acts_on_the_manager() {
                part.directive(MANAGER_BY_BUS, why);
            }
            // A user namespace of its own for a case that may open a local
            // socket: no other process's root opens to it (decision 0327);
            // but the one whose pool answers it there alone, which says why.
            if root_with_a_local_socket(service).is_some() {
                match case.machine_users() {
                    None => {
                        part.directive("PrivateUsers", "yes");
                    }
                    Some(why) => {
                        part.comment(format!("In the machine's user namespace: {why}."));
                    }
                }
            }
            // Among the machine's processes, and why, where the build's
            // audit reads it; else each command it runs the first process
            // of a PID namespace of its own (§12b): `kill(-1)` from root reaches
            // every process of root's, the keyring and PID 1 among them.
            if let Some(why) = case.shares_processes() {
                part.directive(MACHINE_PIDS, why);
            }
        }
    }
    if first_of_its_own(service) {
        part.directive("PrivatePIDs", "yes");
    }
}

/// The paths `service` reads that its `ReadOnlyPaths=` names: each, but one
/// its walls make executable again (`WRITE_XOR_EXECUTE`'s `ExecPaths=`)
/// where `ProtectSystem=strict` holds it read-only already. systemd keeps
/// one mount of a path two directives name -- the read-only one, whose mode
/// comes first -- and the 257 the image runs drops the other's exec with
/// it, so the path stayed unexecutable and no program under it ran
/// (atomos-resident's `/usr`: 203/EXEC on a booted kiosk).
fn read_only_paths(service: &Service) -> Vec<String> {
    let walls = service.program.walls().said();
    let values = |directive: &str| -> Vec<String> {
        walls
            .iter()
            .filter_map(|line| match line {
                Line::Directive { name, value } if name == directive => Some(value.clone()),
                Line::Directive { .. } | Line::Comment(_) | Line::Blank => None,
            })
            .collect()
    };
    let strict = values("ProtectSystem")
        .iter()
        .any(|value| value == "strict");
    let executable: Vec<String> = values("ExecPaths")
        .iter()
        .flat_map(|value| value.split_whitespace().map(str::to_owned))
        .collect();
    service
        .program
        .readable
        .iter()
        .filter(|path| !(strict && executable.contains(path)))
        .cloned()
        .collect()
}

/// What of the machine's `/run` and `/dev` `service` sees, where it sees
/// less than the baseline leaves it.
fn what_it_sees(part: &mut Part, service: &Service) {
    if let Some(shown) = run_shown(service) {
        // Nothing written into it runs, said where it is made: a place
        // named in `NoExecPaths=` as well would replace it with the
        // machine's (`WRITE_XOR_EXECUTE`).
        part.directive("TemporaryFileSystem", "/run:noexec");
        for path in shown {
            part.directive(
                if path.writable {
                    "BindPaths"
                } else {
                    "BindReadOnlyPaths"
                },
                format!("{}{}", if path.needed { "" } else { "-" }, path.path),
            );
        }
    }
    if service.program.dev == DevSeen::ReadOnly {
        part.directive("BindReadOnlyPaths", "/dev");
    }
    if let (Some(own), Some(at)) = (&service.program.persons_own, own_runtime(service)) {
        said(part, own.binds(&at));
    }
}

/// The unit's own runtime directory, `/run/<name>`, where it has one: what
/// a program of a person's session sees the person's own below
/// ([`atomos_program_manifest::PersonsOwn`]), whose unit `sayable` holds
/// to exactly one, or to its first where it withholds what it keeps in
/// the others ([`atomos_program_manifest::Alone::withheld`]).
fn own_runtime(service: &Service) -> Option<String> {
    service
        .program
        .directories
        .runtime
        .first()
        .map(|name| format!("/run/{name}"))
}

/// What a unit whose memory holds a secret says, of the system's manager
/// and of a person's alike ([`atomos_program_manifest::Limits::unswapped`]):
/// none of its memory to a swap device or the kernel's compressed cache of
/// one, and no core dump.
pub(crate) const UNSWAPPED: [(&str, &str); 3] = [
    ("MemorySwapMax", "0"),
    ("MemoryZSwapMax", "0"),
    ("LimitCORE", "0"),
];

/// How much of the machine a service of `kind` may use, as its unit says it.
fn limited(part: &mut Part, limits: &Limits, kind: Kind) {
    for (directive, value) in [
        ("MemoryMax", limits.memory.as_ref()),
        ("CPUQuota", limits.cpu.as_ref()),
    ] {
        if let Some(value) = value {
            part.directive(directive, value);
        }
    }
    if let Some(tasks) = limits.tasks {
        part.directive("TasksMax", tasks.to_string());
    }
    if let Some(time) = &limits.time {
        // A oneshot's start is its run, and so is the start of one whose
        // program says its act done; any other's run begins once it
        // started -- but for one that holds for another, whose run is as
        // long as the other's need, and only its start is bounded.
        let directive = match kind {
            Kind::Oneshot | Kind::Standing | Kind::Held | Kind::Act | Kind::Holding => {
                "TimeoutStartSec"
            }
            Kind::Simple
            | Kind::Exec
            | Kind::Batch
            | Kind::StandingBatch
            | Kind::Notify
            | Kind::NotifyReload
            | Kind::Forking
            | Kind::Waiting(_) => "RuntimeMaxSec",
        };
        part.directive(directive, time);
    }
    if let Some(files) = limits.files {
        part.directive("LimitNOFILE", files.to_string());
    }
    if let Some(locked) = &limits.locked {
        part.directive("LimitMEMLOCK", locked);
    }
    if limits.unswapped {
        for (directive, value) in UNSWAPPED {
            part.directive(directive, value);
        }
    }
    if limits.io_counted {
        part.directive("IOAccounting", "yes");
    }
}

/// A session opened through PAM on its console: what logind needs to make
/// the session the console's, and to hand it the screen. PAM is told the
/// console by its path (`TTYPath=`), which is what makes the session the
/// console's for logind. A program that draws in text holds the console as
/// its terminal; a compositor holds none -- the console's holder does
/// ([`console::console_holder`], decision 0293, rule 2), and the session's
/// unit leaves the console alone: a hang-up of its own would take the
/// console from the holder.
fn session_on_its_console(part: &mut Part, session: &Session, group_access: GroupAccess) {
    let tty = format!("tty{}", session.console);
    part.directive("PAMName", &session.pam)
        .directive("TTYPath", format!("/dev/{tty}"));
    if session.screen == Screen::Text {
        for directive in ["TTYReset", "TTYVHangup", "TTYVTDisallocate"] {
            part.directive(directive, "yes");
        }
        // It has to be the console's, or it is not the session on the screen.
        part.directive("StandardInput", "tty-fail");
    }
    // What it makes under /run is the account's alone, as a session's runtime
    // directory is -- but where its group is given more, in its directories.
    if group_access == GroupAccess::None {
        part.directive("RuntimeDirectoryMode", "0700");
    }
    part.directive(
        "StandardOutput",
        if session.screen == Screen::Text {
            "tty"
        } else {
            "journal"
        },
    )
    .directive("StandardError", "journal")
    .directive("UtmpIdentifier", tty)
    .directive("UtmpMode", "user");
    // PAM sets the session's runtime directory and bus last of all, over
    // the unit's own variables, to the person's under /run/user, which the
    // baseline hides from the session (`ProtectHome=`). systemd takes them
    // out again once PAM's environment is merged, so that the program is
    // told of nothing it cannot reach: its own runtime directory systemd
    // names in `$RUNTIME_DIRECTORY`, and a bus is given on its command line.
    // A compositor's `HOME` with them, which systemd sets for its `User=`:
    // its environment names no place of the person's home
    // (`atomos_program_manifest::COMPOSITOR_UNSET`). `UnsetEnvironment=`
    // takes the unit's own `Environment=` of those names with it
    // (systemd.exec(5)), which is why a session's service sets none of
    // them (`sayable`).
    part.directive("UnsetEnvironment", session.unset().join(" "));
    // A compositor's memory, which holds every key typed into the protected
    // dialog, is never dumped (REQ-SEC-141).
    if session.undumped() {
        part.directive("LimitCORE", "0");
    }
}

/// The address families a service may open a socket in, as its walls say
/// them.
fn families(service: &Service) -> Vec<AddressFamily> {
    service.program.walls().families()
}

/// The part of `[Service]` this project decided, and the caller did not:
/// after a blank line, the comment that says so, then the walls.
fn what_was_decided(part: &mut Part, service: &Service) {
    part.blank()
        .comment("Decided by atomos, not by the service (§12).");
    if service.program.exception == Some(Exception::ContainerHost) {
        container_host::container_host(part);
        excepted(part, Exception::ContainerHost);
        return;
    }
    for line in service.program.walls().said() {
        let families = matches!(
            &line,
            Line::Directive { name, .. } if name == "RestrictAddressFamilies"
        );
        part.line(line);
        if families {
            // Where it answers on the network, the addresses its sockets
            // take packets from.
            serving::what_it_may_be_sent(part, service);
        }
    }

    if let Some(home) = own_home(service) {
        part.directive("BindPaths", home);
    }
    // A program it runs that lies outside `/usr`, an operator's at the path
    // they wrote, executable as itself and nothing beside it: the walls hold
    // every other path unexecutable (`WRITE_XOR_EXECUTE`'s `ExecPaths=/usr`).
    let outside = run_outside_usr(service);
    if !outside.is_empty()
        && part
            .lines()
            .iter()
            .any(|line| matches!(line, Line::Directive { name, .. } if name == "NoExecPaths"))
    {
        part.directive("ExecPaths", listed(&outside));
    }
    // Each place it was granted to write, read from every grant above, where
    // nothing it writes is mapped executable (`WRITE_XOR_EXECUTE`): last.
    if let Some(unexecuted) = atomos_program_manifest::written_places_unexecuted(part.lines()) {
        part.line(unexecuted);
    }
    if let Some(exception) = service.program.exception {
        excepted(part, exception);
    }
}

/// The directories whose programs lie inside `/usr`: its own, and the two
/// Debian's merged `/usr` links into it, which the kernel follows to `/usr`'s
/// mount before it asks whether the file runs.
const INSIDE_USR: [&str; 3] = ["/usr/", "/bin/", "/sbin/"];

/// The programs `service` runs that lie outside `/usr` ([`INSIDE_USR`]),
/// each once, in the order its commands run them. Its start is read whole,
/// with the path of a program of atomos's own ([`ProgramManifest::argv`]).
fn run_outside_usr(service: &Service) -> Vec<String> {
    let start = service.program.argv();
    let mut outside: Vec<String> = Vec::new();
    let others = every_command(service).skip(1);
    for program in std::iter::once(start.as_slice())
        .chain(others)
        .filter_map(<[String]>::first)
    {
        let inside = atomos_objects::NormalPath::read(program)
            .is_ok_and(|path| INSIDE_USR.iter().any(|usr| path.text().starts_with(usr)));
        if !inside && !outside.contains(program) {
            outside.push(program.clone());
        }
    }
    outside
}

/// The home a unit excepted as [`Exception::OwnHome`] writes in, bound in
/// over the empty `/home`: the home of the account it runs as, named from
/// that account's name, never by the caller.
fn own_home(service: &Service) -> Option<String> {
    match (&service.program.user, service.program.exception) {
        (User::Fixed(name), Some(Exception::OwnHome)) => Some(atomos_config::schema::home_of(name)),
        _ => None,
    }
}

/// What a unit excepted from the baseline says of it: the case, with what
/// is lifted and why, and the whole of `/proc` said where the build's audit
/// reads it -- the one way a unit of an image sees it.
fn excepted(part: &mut Part, exception: Exception) {
    part.blank().comment(format!(
        "Excepted from the baseline (§12, §5a): this unit {}.",
        exception.because()
    ));
    if exception.lifts("ProcSubset") {
        part.directive(
            atomos_config::accounts::WHOLE_PROC,
            "a granted exception of CONTRIBUTING §15",
        );
    }
}

/// What [`install`] writes for `service`: its unit, a link for each target
/// that wants it, its socket's, a system service's `AppArmor` profile, its
/// console holder's, and the preset's line
/// that enables it -- what a step that runs no program says it writes
/// (Q-106).
pub(crate) fn written_by(service: &Service) -> Vec<Place> {
    let file = file_of(service);
    let holder = console::console_holder(service);
    // Enabled where it starts at boot or one of its sockets does: a
    // socket a device upholds is started by its interface, never by
    // the preset.
    let enabled = !service.activation.is_on_demand()
        || service
            .socket_units()
            .iter()
            .any(|socket| socket.upheld_by.is_none());
    std::iter::once(Place::path(format!("{DIRECTORY}/{file}")))
        .chain(
            service
                .activation
                .wanted_by()
                .into_iter()
                .map(|target| Place::path(format!("{DIRECTORY}/{target}.wants/{file}"))),
        )
        .chain(
            service
                .accepting
                .as_ref()
                .and_then(|accepting| accepting.together(&slice_of(service)))
                .map(|(drop_in, _)| Place::path(format!("{DIRECTORY}/{drop_in}"))),
        )
        .chain(profile::place(service))
        .chain(holder.iter().flat_map(written_by))
        .chain(
            asking::asks_the_agents(&service.program)
                .then(|| asking::agent_drop_in(&service.program)),
        )
        .chain(service.socket_units().into_iter().flat_map(|socket| {
            let started = socket.upheld_by.map_or_else(
                || {
                    format!(
                        "{DIRECTORY}/{}.wants/{}",
                        socket_target(service),
                        socket.name
                    )
                },
                |device| {
                    format!(
                        "{DIRECTORY}/{device}.d/{}",
                        drop_ins::upholds_sockets_of(&service.program.name)
                    )
                },
            );
            [
                Place::path(format!("{DIRECTORY}/{}", socket.name)),
                Place::path(started),
            ]
        }))
        .chain(enabled.then(|| Place::path(presets::PRESET)))
        .collect()
}

/// The file `service` is written in: a template's, `<name>@.service`, for
/// one an instance of which serves each connection its socket accepts.
pub(crate) fn file_of(service: &Service) -> String {
    if service.accepting.is_some() {
        format!("{}@.service", service.program.name)
    } else {
        format!("{}.service", service.program.name)
    }
}

/// Where a package's own units live.
pub(crate) const PACKAGED: &str = "/usr/lib/systemd/system";

/// systemd's own units that systemd's script enables, and every image keeps
/// running (Q-398): the target the network's file systems are mounted
/// under, and the service that keeps what a crash left in the firmware's
/// store. No module installs systemd -- it arrives with what needs it -- and
/// every image has it, so the root's step writes these into the preset as
/// this module's, before systemd's script runs ([`presets`]), each with why
/// it starts. The third its script enables, the login on the first console,
/// is no image's: no text login on any console (D-20261226-1715), and its
/// unit is not unpacked.
pub const OWN: [presets::Shipped; 2] = [
    presets::Shipped {
        unit: "remote-fs.target",
        because: "what waits for the network's file systems waits for it, at every start",
    },
    presets::Shipped {
        unit: "systemd-pstore.service",
        because: "what a crash left in the firmware's store is kept, and the store emptied for \
                  the next",
    },
];

/// The units of [`OWN`].
const OWN_UNITS: [&str; 2] = presets::units_of(&OWN);

/// [`presets::PRESET`] as the image keys it, for [`Module::replaceable`].
const PRESET_IN_THE_IMAGE: &str = presets::PRESET.split_at(1).1;

/// A refusal from the tree, as this module says it: with what it was doing,
/// which names the unit.
fn doing(what: String) -> impl FnOnce(atomos_modulekit::rootfs::Error) -> Error {
    move |source| Error::tree(ID, what, source)
}

/// What writing into systemd's directories takes
/// ([`systemfile::install_unit`]), and what only this module can make: its
/// one field is private here, and holds the tree's grant
/// ([`UnitGrant`]), which `ci/owners.tsv` gives this file alone of the
/// modules. A unit in an image is a record of this module's rendered, or it
/// is not written at all.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Builder(UnitGrant);

impl Builder {
    /// The unit builder, holding the grant.
    #[expect(
        clippy::disallowed_methods,
        reason = "the unit builder is the one writer of systemd's directories: it holds the \
                  tree's grant to place a unit (ci/owners.tsv, archreview-r16 R16-5)"
    )]
    const fn issued() -> Self {
        Self(UnitGrant::issue())
    }

    /// The tree's grant this builder holds.
    pub(crate) const fn grant(self) -> UnitGrant {
        self.0
    }
}

/// Write `file` -- a unit, or a drop-in, rendered here -- with the header that
/// says why: the one way any unit text reaches the image, noted in the
/// tree's record of units ([`Rootfs::placed_units`]).
///
/// Refused, before anything is written, where systemd would read the text
/// otherwise than written -- refuse it, pass over a line of it -- or where
/// it says a directive the shipped systemd does not know in its section
/// ([`unknown_to_systemd`], which reads it with the one reader of unit
/// files).
fn write_unit(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    if let Some(problem) = unknown_to_systemd(&file.contents) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{}: {problem}", file.because),
        });
    }
    systemfile::install_unit(rootfs, file, Builder::issued())
}

/// Write `file`, the image's presets -- a file of systemd's directories,
/// noted in the tree's record of units as [`write_unit`] notes a unit, but
/// no unit: lines of a verb and a unit's name or glob, and no section
/// (systemd.preset(5)), which the reader of unit files would read past.
///
/// Refused, before anything is written, for a line that is not `enable`,
/// `disable` or `ignore` followed by a unit, a comment (`#` or `;`) or
/// blank, said with the line ([`presets_unread`]).
fn write_presets(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    if let Some(problem) = presets_unread(&file.contents) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{}: {problem}", file.because),
        });
    }
    systemfile::install_unit(rootfs, file, Builder::issued())
}

/// What of `presets`, a preset file's text, systemd would not read as a
/// rule, said with its line, if any: read by the one reader of preset
/// files ([`atomos_modulekit::preset::read`]), as the image's presets are
/// read when they are applied.
fn presets_unread(presets: &str) -> Option<String> {
    atomos_modulekit::preset::read(presets)
        .err()
        .map(|unread| format!("{unread}, which systemd would not read as a preset"))
}

/// The text of `unit` -- a unit, a drop-in or a manager's configuration,
/// which `what` names -- or this module's refusal of it, naming it, where
/// its typed form holds what the text of a unit cannot carry as it is: the
/// one way a refusal of the typed form becomes this module's error.
pub(super) fn text_or_refusal(unit: &Unit, what: &str) -> Result<String, Error> {
    unit.text().map_err(|unsaid| Error::Unsupported {
        module: ID,
        problem: format!("{what}: {}", atomos_error::said(&unsaid)),
    })
}

/// A unit of the sections `parts`, in order, with nothing before them.
pub(super) fn unit_of(parts: impl IntoIterator<Item = Part>) -> Unit {
    let mut unit = Unit::new();
    for part in parts {
        unit.push(part);
    }
    unit
}

/// Make the link `link` to `target` in systemd's directories -- one that
/// enables a unit, names a check's, masks one or runs a generator -- noted
/// in the tree's record of units ([`Rootfs::placed_units`]): the one way
/// this module links a unit.
fn link_unit(
    rootfs: &mut Rootfs,
    link: &str,
    target: &str,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    rootfs.place_unit(link, Entry::symlink(target), Builder::issued().grant())
}

/// A generator of atomos's own, the program the image carries at
/// `program`, an absolute path: linked into
/// `/etc/systemd/system-generators` under its file's name, so that systemd runs it at every start and every reload, before it
/// loads a unit, and reads what it writes into the directories it is handed
/// with the units' own -- the one way a module places one, noted as the
/// builder's.
///
/// # Errors
///
/// [`Error::Unsupported`] for a `program` that is no absolute path of a
/// file; [`Error::Tree`], naming the generator.
pub fn generator(rootfs: &mut Rootfs, program: &str) -> Result<(), Error> {
    let link = generator_link(program).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!("a generator at {program:?}, which is no absolute path of a program"),
    })?;
    link_unit(rootfs, &link, program).map_err(doing(format!("placing the generator {link}")))
}

/// Keep systemd's generator `name` from running, for `module`, `why` it is
/// masked: the link by its name in `/etc/systemd/system-generators` to
/// `/dev/null`, as `systemd.generator(7)` says a generator is disabled --
/// the one way a module masks one, noted as the builder's.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is empty or holds a `/`;
/// [`Error::Tree`], naming the link and why it is masked.
pub fn mask_generator(
    rootfs: &mut Rootfs,
    module: ModuleId,
    (name, why): (&str, &str),
) -> Result<(), Error> {
    if name.is_empty() || name.contains('/') {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("masking the generator {name:?}: no generator's file name"),
        });
    }
    let link = format!("{GENERATORS}/{name}");
    link_unit(rootfs, &link, "/dev/null")
        .map_err(|source| Error::tree(module, format!("masking {link}, which {why}"), source))
}

/// The link [`generator`] places for the program at `program`, in
/// `/etc/systemd/system-generators` under its file's name: nothing for a path that is not
/// absolute or names no file.
#[must_use]
pub fn generator_link(program: &str) -> Option<String> {
    program
        .strip_prefix('/')
        .and_then(|path| path.rsplit('/').next())
        .filter(|name| !name.is_empty())
        .map(|name| format!("{GENERATORS}/{name}"))
}

/// Enable a unit of the machine's own for `module`: the link that starts
/// it, and its line in the image's preset (Q-398), so that what starts is
/// declared where systemd reads it and `systemctl preset` changes nothing.
/// The unit is the one `link` names -- an instance's name for an instance;
/// `what` says what was being done where the image refuses the link.
fn enable_own(
    rootfs: &mut Rootfs,
    module: ModuleId,
    (link, target): (&str, &str),
    what: String,
) -> Result<(), Error> {
    link_unit(rootfs, link, target).map_err(doing(what))?;
    let unit = link.rsplit('/').next().unwrap_or(link);
    presets::decide(rootfs, module, unit)
}

/// All the instances of `service` at once, whichever socket accepted them:
/// the drop-in of the slice they share, where its accepting holds them
/// together.
fn held_together(rootfs: &mut Rootfs, service: &Service) -> Result<(), Error> {
    if let Some((drop_in, together)) = service
        .accepting
        .as_ref()
        .and_then(|accepting| accepting.together(&slice_of(service)))
    {
        let contents = text_or_refusal(
            &together,
            &format!("the {} service's instances together", service.program.name),
        )?;
        write_unit(
            rootfs,
            &SystemFile {
                path: format!("{DIRECTORY}/{drop_in}"),
                contents,
                because: format!(
                    "all the {} service's instances at once, whichever socket accepted them",
                    service.program.name
                ),
            },
        )?;
    }
    Ok(())
}

/// Write a service's unit and enable it.
///
/// Enabling is a symbolic link into the target's `.wants` directory, which is
/// exactly what `systemctl enable` makes. Running `systemctl` would be running
/// a program on a build path, and there is no machine to run it on anyway.
///
/// # Errors
///
/// [`Error::Unsupported`] for what a unit file cannot say so that systemd
/// reads it as it was given -- a directive the shipped systemd does not know
/// among it; for root with a socket; and for a user of the
/// moment that would leave something behind it -- one that reaches ZFS or
/// may write a path beside its own directories and does not say why it
/// leaves nothing there, or runs a command that makes a pool or a dataset;
/// for one a target the boot's assessment waits for would wait for until
/// the network is online (`online::holds_the_boot_on_the_network`);
/// for a program that applies a changed configuration and declares no act
/// of the owner's (CONTRIBUTING §3 and §11e); and [`Error::Tree`], naming
/// the unit.
pub fn install(rootfs: &mut Rootfs, module: ModuleId, service: &Service) -> Result<(), Error> {
    if let Some(problem) = refused(service)
        .or_else(|| left_behind(rootfs, service))
        .or_else(|| unacted(service))
    {
        return Err(refusal(service, &problem));
    }
    let profile = profile::compiled(service)?;
    let file = file_of(service);
    let unit = text_or_refusal(
        &render(service),
        &format!("the {} service", service.program.name),
    )?;

    write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{file}"),
            contents: unit,
            because: format!("the {} service", service.program.name),
        },
    )?;
    if let Some(profile) = &profile {
        systemfile::install(rootfs, profile)?;
    }

    for target in service.activation.wanted_by() {
        // A relative link, so it still points at the unit when the tree is
        // mounted somewhere other than `/`, which during a build it always is.
        let link = format!("{DIRECTORY}/{target}.wants/{file}");
        enable_own(
            rootfs,
            module,
            (&link, &format!("../{file}")),
            format!("enabling {file} for {target}"),
        )?;
    }
    if let Some(holder) = console::console_holder(service) {
        install(rootfs, module, &holder)?;
    }
    if asking::asks_the_agents(&service.program) {
        asking::agent_after_the_keymap(rootfs, &service.program)?;
    }
    held_together(rootfs, service)?;
    for socket in service.socket_units() {
        let name = &socket.name;
        let contents = text_or_refusal(
            &socket.contents,
            &format!("the socket of the {} service", service.program.name),
        )?;
        write_unit(
            rootfs,
            &SystemFile {
                path: format!("{DIRECTORY}/{name}"),
                contents,
                because: format!("the socket of the {} service", service.program.name),
            },
        )?;
        if let Some(device) = &socket.upheld_by {
            // Listening whenever its interface is there: bound to it, a
            // socket cannot be before it is.
            drop_ins::upheld_in(
                rootfs,
                (device, &drop_ins::upholds_sockets_of(&service.program.name)),
                name,
                &format!(
                    "the {} service listens on this interface whenever it is there",
                    service.program.name
                ),
            )?;
        } else {
            let target = socket_target(service);
            enable_own(
                rootfs,
                module,
                (
                    &format!("{DIRECTORY}/{target}.wants/{name}"),
                    &format!("../{name}"),
                ),
                format!("enabling {name} for {target}"),
            )?;
        }
    }
    Ok(())
}

/// The case of root's `service` runs as where it may open a local socket
/// (`AF_UNIX`): its case answers or asks over one (`Root::local_sockets`),
/// or its program says its act done over the manager's notify socket
/// ([`Kind::Act`], roadmap M24.107). Such a unit sees a `/run` of its own
/// ([`run_shown`]) and runs in a user namespace of its own (decision
/// 0327, points 1 and 4); `None` for any other.
pub(crate) fn root_with_a_local_socket(service: &Service) -> Option<Root> {
    match service.program.user {
        User::Root(case) if case.local_sockets() || service.program.kind == Kind::Act => Some(case),
        User::Root(_) | User::Dynamic | User::Fixed(_) => None,
    }
}

/// The ceiling [`install`] writes into `service`'s unit
/// ([`atomos_config::expectations::CEILING`]): the exposure the walls its
/// unit says derive, by the one derivation [`install`] writes it by, so
/// that what a reader is shown of a unit is what the machine holds it to.
///
/// # Errors
///
/// [`Error::Unsupported`], naming the service, for what [`install`]
/// refuses of it before it looks at the image -- what its unit cannot say
/// as it was given among it.
pub fn ceiling(service: &Service) -> Result<exposure::Exposure, Error> {
    if let Some(problem) = refused(service) {
        return Err(refusal(service, &problem));
    }
    let (is, does) = walls(service);
    derived(&is, &does).map_err(|unsaid| refusal(service, &atomos_error::said(&unsaid)))
}

/// What in `service` [`install`] refuses before it looks at the image, if
/// anything: what a unit cannot say as it was given, what serving or
/// waiting for the network would make of it.
fn refused(service: &Service) -> Option<String> {
    unsayable(service)
        .or_else(|| serving::unsayable_serving(service))
        .or_else(|| online::holds_the_boot_on_the_network(service))
}

/// This module's refusal of `service` for `problem`, naming the service.
fn refusal(service: &Service, problem: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("the {} service: {problem}", service.program.name),
    }
}

/// What of the machine's `/run` `service` is shown where it sees one of its
/// own ([`atomos_program_manifest::ProgramManifest::own_run`]), in the order
/// its unit binds it; `None` where it sees the machine's.
///
/// A case of root's that may open a local socket sees one of its own
/// whatever its caller says ([`root_with_a_local_socket`]): the one way it
/// cannot reach the manager's private socket and its Varlink services, and
/// none a later systemd adds. The manager's notify socket where systemd
/// waits for the service to say it is ready
/// ([`Kind::tells_its_manager`]); the bus's
/// directory where its case acts on the manager over the bus
/// (`Root::acts_on_the_manager`), which must be there as it starts -- a
/// service that starts before the bus's socket is made has it made for it
/// by its module, and waits for that (decision 0327 as amended
/// 2026-12-28); systemd's measuring service where its case asks for a
/// measurement (`Root::asks_for_a_measurement`), after whose socket its
/// module orders it; journald's Varlink service where its case asks
/// journald (`Root::asks_journald`), after journald, which makes that
/// socket itself; and what its caller shows.
pub(crate) fn run_shown(service: &Service) -> Option<Vec<Shown>> {
    let program = &service.program;
    let case = root_with_a_local_socket(service);
    if program.own_run.is_none() && case.is_none() {
        return None;
    }
    let notify = program.kind.tells_its_manager().then(|| Shown {
        needed: true,
        ..Shown::read(NOTIFY_SOCKET)
    });
    // Never left out: a bind is made once, as the service starts, and a
    // directory missing then would be missing for the service's life, its
    // bus never there for it (decision 0327 as amended 2026-12-28).
    let bus = case.and_then(Root::acts_on_the_manager).map(|_| Shown {
        needed: true,
        ..Shown::read(BUS_DIRECTORY)
    });
    let measuring = case
        .filter(|case| case.asks_for_a_measurement())
        .map(|_| Shown {
            needed: true,
            ..Shown::read(PCR_EXTENSION)
        });
    let journald = case.filter(|case| case.asks_journald()).map(|_| Shown {
        needed: true,
        ..Shown::read(JOURNAL_CONTROL)
    });
    Some(
        notify
            .into_iter()
            .chain(bus)
            .chain(measuring)
            .chain(journald)
            .chain(program.own_run.iter().flatten().cloned())
            .collect(),
    )
}

/// The target a service's socket is enabled for: `sockets.target`, or
/// `sysinit.target` for a service [`Ordering::Early`] or
/// [`Ordering::EarlyWaited`], whose socket listens before anything with
/// systemd's default dependencies starts.
pub(super) fn socket_target(service: &Service) -> &'static str {
    if service.ordering.listens_early() {
        "sysinit.target"
    } else {
        "sockets.target"
    }
}

/// What of `unit`, a unit file's text read by the one reader of unit
/// files, the shipped systemd would not read as written, said, if any: a
/// line it refuses the unit for, a line it passes over, or the first
/// directive it does not know in its section ([`facts::systemd_knows`]) --
/// systemd would read past it with a warning, and the wall it says would
/// be missing with no error at all.
fn unknown_to_systemd(unit: &str) -> Option<String> {
    let file = match atomos_unit_file::UnitFile::read(unit) {
        Ok(file) => file,
        Err(refused) => {
            return Some(format!(
                "{}: systemd would load none of it",
                atomos_error::said(&refused)
            ));
        }
    };
    if let Some(line) = file.passed_over().first() {
        return Some(format!(
            "{}:{}: {}, which systemd would read past",
            line.at.line(),
            line.at.column(),
            line.why
        ));
    }
    file.sections().iter().find_map(|section| {
        section
            .assignments
            .iter()
            .find(|assignment| !facts::systemd_knows(&section.name, &assignment.key))
            .map(|assignment| {
                format!(
                    "{}= in [{}] is not a directive {} knows (its \
                     `systemd --dump-configuration-items`): it would read past it, and the unit \
                     would run without it",
                    assignment.key,
                    section.name,
                    facts::SYSTEMD
                )
            })
    })
}

/// What frames this module's declarations for its callers, and the kinds
/// it alone declares: a unit, a drop-in and an enablement (decision 0275
/// point 3; roadmap M3.142), so that a unit's walls, once its constructor
/// compiles them from its program's manifest, are decided here, and no
/// module declares a unit past them (REQ-RESOURCE-62). It has no
/// constructor of these kinds yet: the units are still written as text
/// (`write_unit`) until roadmap M3.142's constructor. No other code names
/// it ([`atomos_modulekit::declare::Framing`]; this module's own
/// [`Framing`] is a socket's).
static BASE: atomos_modulekit::declare::Framing = atomos_modulekit::declare::Framing::owning(
    ID,
    &[
        ResourceKind::Unit,
        ResourceKind::DropIn,
        ResourceKind::Enablement,
    ],
);

/// This module as a base module, for a registry ([`Base`]): what lets its
/// constructors frame what they declare, and refuses a unit, a drop-in or
/// an enablement any other module declares. It hands out no framing -- a
/// registry holds it, and only this module's code frames by it.
#[must_use]
pub fn base() -> Base {
    Base::new(&BASE)
}

/// The module, for the registry.
///
/// Contributes no steps of its own for the same reason `system-file` does not:
/// the configuration reaches it through the modules that describe services,
/// not directly. Modules that describe services reach it through
/// [`install`].
#[derive(Debug)]
pub struct SystemdUnit;

impl Module for SystemdUnit {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID]
    }

    /// systemd's own, which every image keeps as systemd's script enables
    /// them: [`OWN`].
    fn package_units(&self) -> &'static [&'static str] {
        &OWN_UNITS
    }

    /// The preset is a registry, not a configuration file: every module
    /// that runs a package's unit adds its line, as every module that makes
    /// an account adds to the account files ([`presets`]). It is shared by
    /// construction, and says the same whatever order the lines came in.
    fn replaceable(&self) -> &'static [&'static str] {
        &[PRESET_IN_THE_IMAGE]
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_program_manifest::BASELINE;

    /// The unit `file`, as the image's `systemd-analyze security` --
    /// Debian's, pinned (decision 0077) -- scores it offline, in tenths:
    /// under a root of its own, beside a stand-in for each program it runs.
    pub(crate) fn scored(file: &str, unit: &str) -> u32 {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unit-scored-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("a tree");
        std::fs::write(units.join(file), unit).expect("the unit");
        // Each command; `ExecPaths=` names a place, no program.
        for line in unit
            .lines()
            .filter(|line| line.starts_with("Exec") && !line.starts_with("ExecPaths="))
        {
            let program = line
                .split_once('=')
                .and_then(|(_, command)| command.split_whitespace().next())
                .expect("a program");
            let program = root.join(program.trim_start_matches('/'));
            std::fs::create_dir_all(program.parent().expect("a directory")).expect("a tree");
            std::fs::write(&program, b"").expect("the program");
        }
        let out = atomos_testkit::run::pinned("systemd-analyze")
            .args(["security", "--offline=true"])
            .arg(format!("--root={}", root.display()))
            .arg(file)
            .env("LANG", "C")
            .output()
            .expect("unshare runs; the mechanism stage lays the environment out");
        let said = String::from_utf8_lossy(&out.stdout);
        let level = said
            .lines()
            .find_map(|line| line.split(&format!("{file}: ")).nth(1))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        let (whole, tenth) = level.split_once('.').expect("one decimal");
        whole.parse::<u32>().expect("a number") * 10 + tenth.parse::<u32>().expect("a number")
    }

    /// Verifies: a unit whose own process takes a secret from the keyring
    /// -- shown its socket that gives secrets -- waits for the vault's gate
    /// as every unit given one does: the gate required, ordered after, and
    /// the socket its condition, derived where the unit is written and
    /// never named by a module (`OPENED_UNIT`'s rule; the review of
    /// keyringend, finding 2). Technique: partition, shown the socket and
    /// not. Oracle: the rule.
    #[test]
    fn a_unit_that_takes_from_the_keyring_waits_for_the_vault_s_gate() {
        use atomos_config::schema::vault::{GIVE, OPENED_UNIT};
        let mut program = atomos_program_manifest::ProgramManifest::new("taker", "Take a secret")
            .program(&atomos_programs::KEYRING, &["host-key"]);
        let text = |program: &atomos_program_manifest::ProgramManifest| {
            super::text_or_refusal(
                &super::render(&super::Service::declared(program.clone())),
                "taker",
            )
            .expect("a unit")
        };
        let gated = |text: &str| {
            [
                ("Requires", OPENED_UNIT),
                ("After", OPENED_UNIT),
                ("ConditionPathExists", GIVE),
            ]
            .iter()
            .all(|(directive, value)| {
                text.lines().any(|line| {
                    line.strip_prefix(&format!("{directive}="))
                        .is_some_and(|values| values.split_whitespace().any(|one| one == *value))
                })
            })
        };
        assert!(!gated(&text(&program)), "{}", text(&program));
        program.own_run = Some(vec![atomos_program_manifest::Shown::read(GIVE)]);
        assert!(super::takes_from_the_keyring(&program));
        assert!(gated(&text(&program)), "{}", text(&program));
    }

    /// Requirement: a typed form the text of a unit cannot carry is this
    /// module's refusal, naming what it is. Technique: one value of the
    /// class the writer refuses. Oracle: the writer's refusal.
    #[test]
    fn a_unit_its_text_cannot_carry_is_refused_naming_it() {
        let mut part = atomos_unit_file::written::Part::new("Service");
        part.directive("Environment", "A=1 ");
        let refused = super::text_or_refusal(&super::unit_of([part]), "the unit a.service")
            .expect_err("a blank the reader would strip");
        assert!(
            matches!(
                &refused,
                super::Error::Unsupported { problem, .. }
                    if problem.starts_with("the unit a.service: in [Service], the value \"A=1 \"")
            ),
            "{refused:?}"
        );
    }

    /// Requirement: a unit systemd would read otherwise than written is
    /// refused at its place. Technique: one case per way systemd reads a
    /// unit otherwise than written. Oracle: systemd.syntax(7) and the
    /// shipped systemd's directives.
    #[test]
    fn a_unit_systemd_would_read_otherwise_is_said_with_its_place() {
        for (unit, said) in [
            (
                "[Unit\nDescription=a\n",
                Some(
                    "1:1: the section header \"[Unit\" does not end in `]`: systemd would load none of it",
                ),
            ),
            (
                "[Unit]\nDescription=a\nWants\n",
                Some("3:1: a line without `=`, which systemd would read past"),
            ),
            (
                "[Unit]\nDescription=a \\\n  b\n[Service]\nExecStart=/bin/a\n",
                None,
            ),
        ] {
            assert_eq!(super::unknown_to_systemd(unit).as_deref(), said, "{unit:?}");
        }
        let unknown = super::unknown_to_systemd("[Unit]\nDescription=a\n[Service]\nNoSuch=b\n")
            .expect("refused");
        assert!(
            unknown.starts_with("NoSuch= in [Service] is not a directive systemd"),
            "{unknown}"
        );
    }

    /// Requirement: a generator of atomos's is placed one way, a link of its
    /// file's name in the generators' directory to the program. Technique:
    /// equivalence partitioning -- an absolute path, one that is not, one
    /// naming no file, and a place already taken. Oracle:
    /// systemd.generator(7), which runs what `/etc/systemd/system-generators`
    /// holds.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_generator_is_linked_by_its_name_and_only_a_program_s_absolute_path_is_one() {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        super::generator(&mut rootfs, "/usr/lib/atomos/a-generator").expect("placed");
        assert_eq!(
            rootfs
                .entries()
                .get("etc/systemd/system-generators/a-generator")
                .map(|entry| entry.content.clone()),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "/usr/lib/atomos/a-generator".to_owned()
            ))
        );
        assert_eq!(
            super::generator_link("/usr/lib/atomos/a-generator").as_deref(),
            Some("/etc/systemd/system-generators/a-generator")
        );
        for refused in ["a-generator", "/usr/lib/atomos/"] {
            assert_eq!(super::generator_link(refused), None);
            let said = super::generator(&mut rootfs, refused)
                .expect_err("no program")
                .to_string();
            assert!(
                said.contains(&format!(
                    "a generator at {refused:?}, which is no absolute path of a program"
                )),
                "{said}"
            );
        }
        rootfs
            .undergo(
                &[],
                vec![(
                    "etc/systemd/system-generators/taken".to_owned(),
                    super::Entry::file("", 0o644),
                )],
            )
            .expect("laid as a package lays it");
        let said = super::generator(&mut rootfs, "/usr/lib/atomos/taken")
            .expect_err("taken")
            .to_string();
        assert!(
            said.contains("placing the generator /etc/systemd/system-generators/taken"),
            "{said}"
        );
    }

    /// Requirement: a generator is masked by its file's name alone, the
    /// link of that name in the generators' directory. Technique:
    /// equivalence partitioning -- an empty name and one with a `/`, each
    /// refused before the tree is touched. Oracle: systemd.generator(7), a
    /// generator is a file of the directory it is read from.
    #[test]
    fn a_generator_is_masked_by_its_file_s_name_alone() {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        for name in ["", "systemd-a/generator"] {
            let said = super::mask_generator(&mut rootfs, super::ID, (name, "it must not run"))
                .expect_err("no file's name")
                .to_string();
            assert!(
                said.contains(&format!(
                    "masking the generator {name:?}: no generator's file name"
                )),
                "{said}"
            );
        }
        assert!(rootfs.is_empty());
    }

    /// Requirement: the image's presets are written only where each line is
    /// a rule systemd reads -- `enable`, `disable` or `ignore` and a unit --
    /// a comment or blank, and a line that is none is refused with the line
    /// said, nothing written. Technique: equivalence partitioning -- each
    /// verb, a comment of each mark and a blank line accepted; a wrong verb
    /// and a verb naming no unit refused. Oracle: systemd.preset(5).
    #[test]
    fn presets_are_written_only_of_rules_comments_and_blanks() {
        let file = |contents: &str| super::SystemFile {
            path: super::presets::PRESET.to_owned(),
            contents: contents.to_owned(),
            because: "the presets".to_owned(),
        };
        for accepted in [
            "enable ssh.service\n",
            "disable *\n",
            "ignore getty@.service\n",
            "# a comment\n; another\n\nenable getty@.service tty1 tty2\n",
        ] {
            let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
            super::write_presets(&mut rootfs, &file(accepted)).expect(accepted);
            let written = rootfs.read(super::presets::PRESET).expect("the presets");
            assert!(
                String::from_utf8_lossy(written).ends_with(accepted),
                "{accepted:?}"
            );
        }
        let mut untouched = atomos_modulekit::rootfs::Rootfs::new();
        for (refused, line) in [
            (
                "# a comment\nstart ssh.service\n",
                "line 2: neither enable, disable nor ignore: \"start ssh.service\"",
            ),
            ("enable\n", "line 1: a rule that names no unit: \"enable\""),
            (
                "disable   \n",
                "line 1: a rule that names no unit: \"disable\"",
            ),
        ] {
            let said = super::write_presets(&mut untouched, &file(refused))
                .expect_err(refused)
                .to_string();
            assert!(said.contains(&format!("the presets: {line}")), "{said}");
            assert!(
                said.contains("which systemd would not read as a preset"),
                "{said}"
            );
        }
        assert!(untouched.is_empty());
    }

    #[test]
    fn the_container_host_lifts_every_directive_of_the_baseline() {
        // `NoNewPrivileges` among them, which every container would
        // inherit (Q-550, granted).
        for (directive, _) in BASELINE {
            assert!(
                super::Exception::ContainerHost.lifts(directive),
                "{directive}"
            );
        }
    }

    /// Verifies: REQ-FIREWALL-196, REQ-FIREWALL-197. Technique: partition,
    /// a package's unit, a mount's escaped name and no unit's name. Oracle:
    /// specification.
    #[test]
    fn a_unit_kept_on_is_given_its_own_drop_in_and_a_name_that_is_none_is_refused() {
        // The drop-in that keeps a unit on is its own, beside the unit and
        // any other drop-in of it, where the step says it writes.
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        for unit in ["nftables.service", "run-atomos\\x2dingress-bpf.mount"] {
            super::kept_on(&mut rootfs, unit).expect("kept on");
            let place = super::keeping(unit);
            assert_eq!(
                place,
                super::Place::path(format!(
                    "{}/{unit}.d/10-atomos-kept-on.conf",
                    super::DIRECTORY
                ))
            );
            let text = rootfs
                .read(&format!(
                    "{}/{unit}.d/10-atomos-kept-on.conf",
                    super::DIRECTORY
                ))
                .expect("the drop-in");
            let text = String::from_utf8_lossy(text);
            assert!(
                text.ends_with(
                    "[Unit]\nDocumentation=file:///etc/systemd/system/%n.d/\
                     10-atomos-kept-on.conf\nRefuseManualStop=yes\nIgnoreOnIsolate=yes\n"
                ),
                "{unit}"
            );
            // Its documentation the drop-in itself, wherever the unit's own
            // directory is, by the name systemd gives the unit.
            assert!(
                text.contains(&format!(
                    "\nDocumentation=file://{}/%n.d/10-atomos-kept-on.conf\n",
                    super::DIRECTORY
                )),
                "{text}"
            );
        }
        let refused = super::kept_on(&mut rootfs, "nftables service").expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("\"nftables service\""),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: a unit's `RuntimeDirectory=` is named from the path of
    /// what it writes there, so that the two never part. Technique:
    /// equivalence partitioning -- a file in a directory under `/run`, and
    /// one deeper. Oracle: systemd.exec(5),
    /// `RuntimeDirectory=` names directories below `/run`.
    #[test]
    fn a_file_under_run_names_its_directory_as_runtime_directory_says_it() {
        assert_eq!(
            super::beneath_run("/run/atomos-ssh-host-key/ssh_host_ed25519_key"),
            "atomos-ssh-host-key"
        );
        assert_eq!(super::beneath_run("/run/a/b/c.conf"), "a/b");
    }
}
