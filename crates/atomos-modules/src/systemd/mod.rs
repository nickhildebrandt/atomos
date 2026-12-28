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
mod commands;
mod console;
mod container_host;
mod drop_ins;
mod mounts;
pub mod person;
pub mod presets;
mod record;
mod sealing;
mod serving;
pub mod slices;
mod sockets;
mod targets;
mod timers;
mod user;

mod sayable;
// A package's services of a person's, confined by a drop-in.
mod user_daemon;

use atomos_config::accounts::{LEAVES_NOTHING, MACHINE_PIDS, STOP_ANSWERED};
use atomos_config::expectations::GENERATORS;
use atomos_config::layers::Layer;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
// The vocabulary a unit is described in, the baseline and the compiler of
// its walls: one manifest per program's (decision 0323). Callers name
// them by the crate that owns them (§5d rule 11).
use atomos_program_manifest::{
    AddressFamily, Command, DevSeen, Exception, Failing, GroupAccess, Kind, Limits, Output,
    Patience, Pids, Preserved, ProgramManifest, Restart, SESSION_UNSET, Screen, Session, Slice,
    Stopped, Succeeding, User, facts,
};
use atomos_unit_file::written::{Line, Part, Unit, command_line, listed, literal, quoted};

use crate::systemfile::{self, SystemFile};
use drop_ins::unloadable;
use sayable::{left_behind, unsayable};

pub use accepting::{Accepting, Address, Answers};
pub use activation::{Activation, AtBoot, STARTED_BECAUSE, Stage, With, is_reason};
pub use drop_ins::{
    Amount, BOOT_CHECK, Bounded, CHECK_RESTARTS, Carried, Changed, Conditions, Daemon, Failed,
    PLACED, Protection, UPHOLDS, boot_critical, boot_verdict, bound, carried, change, condition,
    for_root, for_root_at, harden, import_none, importing_none, keeping, kept_on,
    made_a_boot_check, mask, masking, place, upheld, upholding,
};
pub(crate) use mounts::written_at_boot;
pub use mounts::{Dataset, Held, Mount, bpf, dataset, held, in_memory, laid_place, mount};
pub use record::placed_by_the_builder;
pub use sealing::{
    EARLY_TPM_UNITS, TPM_GROUP, TPM_STACK, TpmRole, hold_the_pcr_barrier, unconfigured,
};
pub use serving::Serving;
pub use sockets::{Framing, Listening};
pub use targets::{Target, target};
pub use timers::{
    Deadline, First, Marked, Timer, Watch, deadline, marked, timer, watch, written_by_deadline,
};
pub use user::run_as;
pub use user_daemon::{UserDaemon, harden_user};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("systemd-unit");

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
    /// Whether it runs before the local filesystems are mounted, as what they
    /// are mounted from has to be -- a pool imported: none of systemd's
    /// default dependencies, which would order it after them, so that it is
    /// ordered by [`Service::after`] and [`Service::before`] -- but the two
    /// of them that end it at a shutdown (`Conflicts=` and
    /// `Before=shutdown.target`), which it keeps. The same for a service no
    /// target it is wanted by may wait for, which those dependencies would
    /// order after it: the waiter that provides `time-sync.target`, as
    /// systemd's own `systemd-time-wait-sync`.
    pub early: bool,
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
    /// Within systemd's limit of five starts in ten seconds.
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
            part_of: Vec::new(),
            reloaded_with: Vec::new(),
            on_failure: Vec::new(),
            mounts: Vec::new(),
            listening: None,
            accepting: None,
            serving: None,
            starts: Starts::Limited,
            then_starts: None,
            activation: Activation::default(),
            early: false,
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

/// The target an [`Service::early`] service conflicts with and is ordered
/// before, as systemd's default dependencies would say it
/// (`systemd.special(7)`, `shutdown.target`): a shutdown ends it if it runs
/// and cancels it if it is still to start, so that none starts while the
/// machine stops -- the filesystems it needs already being unmounted.
const SHUTDOWN: &str = "shutdown.target";

/// Render a service as a unit file, once [`unsayable`] has found nothing in
/// it: its typed form ([`Unit`]), which [`text_or_refusal`] says as text.
///
/// Everything is in a fixed order, so that the same description produces the
/// same bytes and a unit can be compared between builds (§13).
fn render(service: &Service) -> Unit {
    let mut unit = Unit::new();
    unit.push(what_it_is(service));
    let mut does = what_it_does(service);
    what_was_decided(&mut does, service);
    unit.push(does);
    if let Some(install) = service.activation.install_section() {
        unit.push(install);
    }
    unit
}

/// The `[Unit]` half: what it is and what it waits for.
fn what_it_is(service: &Service) -> Part {
    let mut part = Part::new("Unit");
    part.directive("Description", literal(&service.program.description));
    if service.early {
        part.directive("DefaultDependencies", "no");
    }
    match service.program.failing {
        Failing::Said => {}
        Failing::Halts => {
            part.directive("FailureAction", "halt");
        }
        Failing::FallsBack => {
            part.directive("OnFailure", atomos_config::schema::update::FALLBACK);
        }
    }
    if service.program.succeeding == Succeeding::Restarts {
        part.directive("SuccessAction", "reboot");
    }
    if matches!(service.program.kind, Kind::Held | Kind::Holding) {
        part.directive("StopWhenUnneeded", "yes");
    }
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
    if let Some(then) = &service.then_starts {
        part.directive("OnSuccess", format!("{then}.service"));
    }
    let shutdown: Vec<String> = if service.early {
        vec![SHUTDOWN.to_owned()]
    } else {
        Vec::new()
    };
    let before: Vec<String> = service.before.iter().chain(&shutdown).cloned().collect();
    for (directive, units) in [
        ("Requires", &service.requires),
        ("Requisite", &service.requisite),
        ("Conflicts", &shutdown),
        ("BindsTo", &service.bound_to),
        ("PartOf", &service.part_of),
        ("ReloadPropagatedFrom", &service.reloaded_with),
        ("Wants", &service.wants),
        ("Upholds", &service.upholds),
        ("After", &service.after),
        ("Before", &before),
        ("RequiresMountsFor", &service.mounts),
        ("OnFailure", &service.on_failure),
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

/// The condition that keeps a unit from starting in atomos Setup
/// (`ConditionKernelCommandLine=`): a kernel's line that ends in Setup's
/// parameter, `systemd.unit=` and its target, skips it, which is no
/// failure. For a unit `sysinit.target` pulls in that has no business
/// there (decision 0260, roadmap M8.29): the SSH host key's opener, whose
/// seal the TPM refuses in Setup, and each pool's units and the mounts of
/// its datasets, which the installed machine creates and imports at its
/// own start (Q-370).
pub(crate) fn outside_setup() -> (String, String) {
    (
        "ConditionKernelCommandLine".to_owned(),
        format!("!systemd.unit={}", atomos_config::schema::SETUP_TARGET),
    )
}

/// Where its standard streams lead: its socket in, for a service its
/// socket starts, and what it says to the journal -- left to systemd, its
/// output would go where its input comes from, the socket; and its errors
/// to the console as well where somebody at the machine has to read them.
fn streams(part: &mut Part, service: &Service) {
    let to_console = service.program.failing == Failing::Halts
        || service.program.standard_error == Output::JournalAndConsole;
    if to_console {
        // The reason the machine stops, or a word that has to leave it,
        // where somebody at it reads it.
        part.directive("StandardError", "journal+console");
    }
    if service.program.standard_output == Output::JournalAndConsole {
        // The result, where somebody at the machine reads it.
        part.directive("StandardOutput", "journal+console");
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

/// The slice `service` runs in ([`Slice`]): its layer's, the account's
/// own beside the person's session, or the account's session slice.
fn its_slice(part: &mut Part, service: &Service) {
    let slice = match service.program.slice {
        Slice::Layer => service.layer.slice().to_owned(),
        Slice::Account(uid) => format!("user-{uid}.slice"),
        Slice::Session(uid) => atomos_peer::unit::session_slice(uid),
    };
    part.directive("Slice", slice);
}

/// When `service` is started again, and how long it waits each time.
fn restarting(part: &mut Part, service: &Service) {
    part.directive("Restart", service.program.restart.directive());
    // What fails for good alone starts [`Service::on_failure`]: a crash a
    // restart answers passes no failed state (`RestartMode=direct`), and
    // so starts none of them; and a client that restarts alone
    // ([`Restart::OnFailureAfter`]) restarts no unit bound to it with it.
    if (matches!(service.program.restart, Restart::OnFailureAfter(_))
        || !service.on_failure.is_empty())
        && !matches!(service.program.restart, Restart::Never)
    {
        part.directive("RestartMode", "direct");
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

/// The part of `[Service]` the caller described, and its layer's slice,
/// which protects the base or bounds it (decision 0152).
fn what_it_does(service: &Service) -> Part {
    let mut part = Part::new("Service");
    part.directive("Type", service.program.kind.directive());
    its_slice(&mut part, service);
    streams(&mut part, service);
    if matches!(service.program.kind, Kind::Standing | Kind::Held) {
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
        // Written whatever the kind: the store is told by the main process
        // alone, said where it is kept, not left to a kind's default.
        part.directive("NotifyAccess", "main");
    }
    stopping(&mut part, service);
    if let Some(status) = service.program.refused_status {
        part.directive("SuccessExitStatus", status.to_string());
    }
    if let Some(patience) = service.program.start_patience {
        let span = match patience {
            Patience::Span(span) => span,
            Patience::APerson | Patience::ItsReadiness => "infinity",
        };
        part.directive("TimeoutStartSec", span);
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
    if !service.program.readable.is_empty() {
        part.directive("ReadOnlyPaths", listed(&service.program.readable));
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
        part.directive("SetCredential", format!("{name}:"));
    }
    for name in &service.program.imported_credentials {
        part.directive("ImportCredential", name);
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
/// ([`atomos_program_manifest::Root::answers_its_stop`]) -- is stopped by
/// it there too, and only one that does not by `SIGKILL`.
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
    let answered = service
        .program
        .stopped
        .answered()
        .or_else(|| match &service.program.user {
            User::Root(case) => case.answers_its_stop(),
            User::Dynamic | User::Fixed(_) => None,
        });
    let directives: &[(&str, &str)] = match service.program.stopped {
        Stopped::AsAnything if first && answered.is_none() => &[("KillSignal", "SIGKILL")],
        Stopped::AsAnything => &[],
        Stopped::AsAnSshAgent => &[("SuccessExitStatus", "2")],
        Stopped::WithinSeconds => &[("TimeoutStopSec", "5s")],
    };
    for (directive, value) in directives {
        part.directive(*directive, *value);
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
            if let Pids::Callers(why) = service.program.pids {
                part.directive(MACHINE_PIDS, why);
            }
        }
        User::Root(case) => {
            part.comment(format!("As root (§12b): this unit {}.", case.because()))
                .directive("User", "root")
                .directive("Group", "root");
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

/// What of the machine's `/run` and `/dev` `service` sees, where it sees
/// less than the baseline leaves it.
fn what_it_sees(part: &mut Part, service: &Service) {
    if let Some(shown) = &service.program.own_run {
        part.directive("TemporaryFileSystem", "/run");
        for path in shown {
            part.directive(
                "BindReadOnlyPaths",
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
/// to exactly one.
fn own_runtime(service: &Service) -> Option<String> {
    service
        .program
        .directories
        .runtime
        .first()
        .map(|name| format!("/run/{name}"))
}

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
        // A oneshot's start is its run; any other's run begins once it
        // started -- but for one that holds for another, whose run is as
        // long as the other's need, and only its start is bounded.
        let directive = match kind {
            Kind::Oneshot | Kind::Standing | Kind::Held | Kind::Holding => "TimeoutStartSec",
            Kind::Simple | Kind::Exec | Kind::Notify | Kind::Forking => "RuntimeMaxSec",
        };
        part.directive(directive, time);
    }
    if let Some(files) = limits.files {
        part.directive("LimitNOFILE", files.to_string());
    }
    if limits.unswapped {
        part.directive("MemorySwapMax", "0")
            .directive("MemoryZSwapMax", "0")
            .directive("LimitCORE", "0");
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
    // `UnsetEnvironment=` takes the unit's own `Environment=` of those names
    // with it (systemd.exec(5)), which is why a session's service sets
    // neither (`sayable`).
    part.directive("UnsetEnvironment", SESSION_UNSET.join(" "));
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

    if let Some(exception) = service.program.exception {
        excepted(part, exception);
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
/// that wants it, its socket's, its console holder's, and the preset's line
/// that enables it -- what a step that runs no program says it writes
/// (Q-106).
pub(crate) fn written_by(service: &Service) -> Vec<Place> {
    let file = file_of(service);
    let holder = console::console_holder(service);
    let socket = service.socket_unit();
    let enabled = !service.activation.is_on_demand() || socket.is_some();
    std::iter::once(Place::path(format!("{DIRECTORY}/{file}")))
        .chain(
            service
                .activation
                .wanted_by()
                .into_iter()
                .map(|target| Place::path(format!("{DIRECTORY}/{target}.wants/{file}"))),
        )
        .chain(
            socket
                .map(|_| {
                    let socket = format!("{}.socket", service.program.name);
                    [
                        Place::path(format!("{DIRECTORY}/{socket}")),
                        Place::path(format!(
                            "{DIRECTORY}/{}.wants/{socket}",
                            socket_target(service)
                        )),
                    ]
                })
                .into_iter()
                .flatten(),
        )
        .chain(holder.iter().flat_map(written_by))
        .chain(enabled.then(|| Place::path(presets::PRESET)))
        .collect()
}

/// The file `service` is written in: a template's, `<name>@.service`, for
/// one an instance of which serves each connection its socket accepts.
fn file_of(service: &Service) -> String {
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

/// What writing into a directory systemd reads units from takes
/// ([`systemfile::install_unit`]), and what only this module can make: its
/// one field is private here. A unit in an image is a record of this module's
/// rendered, or it is not written at all.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Builder(());

/// Write `file` -- a unit, or a drop-in, rendered here -- with the header that
/// says why: the one way any unit text reaches the image, and noted as the
/// builder's ([`placed_by_the_builder`]).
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
    systemfile::install_unit(rootfs, file, Builder(()))?;
    record::note(rootfs, &file.path);
    Ok(())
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

/// Make the link `link` to `target` in a directory systemd reads units
/// from -- one that enables a unit, or names a check's -- and note it as
/// the builder's ([`placed_by_the_builder`]): the one way this module links
/// a unit.
fn link_unit(
    rootfs: &mut Rootfs,
    link: &str,
    target: &str,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    rootfs.link(link, target)?;
    record::note(rootfs, link);
    Ok(())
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
/// and [`Error::Tree`], naming the unit.
pub fn install(rootfs: &mut Rootfs, module: ModuleId, service: &Service) -> Result<(), Error> {
    if let Some(problem) = unsayable(service)
        .or_else(|| serving::unsayable_serving(service))
        .or_else(|| left_behind(rootfs, service))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the {} service: {problem}", service.program.name),
        });
    }
    let file = file_of(service);
    let unit = text_or_refusal(
        &render(service),
        &format!("the {} service", service.program.name),
    )?;
    let socket_unit = service.socket_unit();

    write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{file}"),
            contents: unit,
            because: format!("the {} service", service.program.name),
        },
    )?;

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
    if let Some(socket_unit) = socket_unit {
        let socket = format!("{}.socket", service.program.name);
        let contents = text_or_refusal(
            &socket_unit,
            &format!("the socket of the {} service", service.program.name),
        )?;
        write_unit(
            rootfs,
            &SystemFile {
                path: format!("{DIRECTORY}/{socket}"),
                contents,
                because: format!("the socket of the {} service", service.program.name),
            },
        )?;
        let target = socket_target(service);
        enable_own(
            rootfs,
            module,
            (
                &format!("{DIRECTORY}/{target}.wants/{socket}"),
                &format!("../{socket}"),
            ),
            format!("enabling {socket} for {target}"),
        )?;
    }
    Ok(())
}

/// The target a service's socket is enabled for: `sockets.target`, or
/// `sysinit.target` for a service [`Service::early`], whose socket listens
/// before anything with systemd's default dependencies starts.
pub(super) fn socket_target(service: &Service) -> &'static str {
    if service.early {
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
        for line in unit.lines().filter(|line| line.starts_with("Exec")) {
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
            .write("/etc/systemd/system-generators/taken", b"", 0o644)
            .expect("written");
        let said = super::generator(&mut rootfs, "/usr/lib/atomos/taken")
            .expect_err("taken")
            .to_string();
        assert!(
            said.contains("placing the generator /etc/systemd/system-generators/taken"),
            "{said}"
        );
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

    #[test]
    fn a_check_that_does_not_restart_by_itself_is_given_restarts_and_one_that_does_keeps_its_own() {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        for (unit, text) in [
            ("nftables.service", "[Service]\nType=oneshot\n"),
            (
                "ssh.service",
                "[Service]\nRestart=no\nRestart=on-failure\nType=notify\n",
            ),
            (
                "unbound.service",
                "[Service]\nRestart=on-failure\nRestart=\n",
            ),
        ] {
            rootfs
                .write(
                    &format!("{}/{unit}", super::PACKAGED),
                    text.as_bytes(),
                    0o644,
                )
                .expect("written");
        }
        let given = |rootfs: &mut atomos_modulekit::rootfs::Rootfs, unit: &str| {
            super::boot_critical(rootfs, super::ID, unit, super::Failed::Said)
                .expect("made a check");
            let path = format!("{}/{unit}.d/{}", super::DIRECTORY, super::BOOT_CHECK);
            let text = String::from_utf8(rootfs.read(&path).expect("the drop-in").to_vec());
            let text = text.expect("text");
            // Past the two lines that say who wrote it.
            text.splitn(3, '\n').nth(2).expect("a body").to_owned()
        };
        let restarted = "[Unit]\nBefore=boot-complete.target\nStartLimitIntervalSec=1min\n\
                         StartLimitBurst=3\n\n[Service]\nRestart=on-failure\nRestartSec=5s\n\
                         RestartMode=direct\n";
        assert_eq!(given(&mut rootfs, "nftables.service"), restarted);
        // A `Restart=` reset to none is none; one the package's unit is not
        // there to say, none either.
        assert_eq!(given(&mut rootfs, "unbound.service"), restarted);
        assert_eq!(given(&mut rootfs, "kea-dhcp4-server.service"), restarted);
        assert_eq!(
            given(&mut rootfs, "ssh.service"),
            "[Unit]\nBefore=boot-complete.target\n\n[Service]\nRestartMode=direct\n"
        );
        // A unit of this project's own, where it was installed: the target
        // requires it there, and its own `Restart=` is read.
        rootfs
            .write(
                &format!("{}/atomos-own.service", super::DIRECTORY),
                b"[Service]\nRestart=on-failure\n",
                0o644,
            )
            .expect("written");
        assert_eq!(
            given(&mut rootfs, "atomos-own.service"),
            "[Unit]\nBefore=boot-complete.target\n\n[Service]\nRestartMode=direct\n"
        );
        let required = rootfs
            .entry(&format!(
                "{}/boot-complete.target.requires/atomos-own.service",
                super::DIRECTORY
            ))
            .map(|entry| entry.content.clone());
        // Linked relatively, as `install` links what it enables.
        assert_eq!(
            required,
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "../atomos-own.service".to_owned()
            ))
        );
        assert_eq!(
            super::made_a_boot_check("atomos-own.service"),
            [
                super::Place::path(format!(
                    "{}/boot-complete.target.requires/atomos-own.service",
                    super::DIRECTORY
                )),
                super::Place::path(format!(
                    "{}/atomos-own.service.d/{}",
                    super::DIRECTORY,
                    super::BOOT_CHECK
                )),
                super::Place::path(super::presets::PRESET),
            ]
        );
    }

    #[test]
    fn what_the_claims_ask_systemd_is_the_baseline_this_writes() {
        // The claim on the machine reads the baseline back through `systemctl
        // show`; it lives with the configuration, which cannot see this list,
        // so the two are held together here. Everything but the system call
        // filter, whose expansion systemd decides.
        // `PrivateTmp=` is shown as a yes or a no, and the word it was
        // written with as `PrivateTmpEx=`.
        let written: Vec<(&str, &str)> = BASELINE
            .iter()
            .copied()
            .filter(|(directive, _)| {
                !directive.starts_with("SystemCall") || *directive == "SystemCallArchitectures"
            })
            .map(|(directive, value)| match directive {
                "PrivateTmp" => ("PrivateTmpEx", value),
                _ => (directive, value),
            })
            .collect();
        let mut claimed = atomos_config::expectations::BASELINE_AS_SYSTEMD_SHOWS.to_vec();
        let mut written_sorted = written.clone();
        claimed.sort_unstable();
        written_sorted.sort_unstable();
        assert_eq!(claimed, written_sorted);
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
}
