// SPDX-License-Identifier: Apache-2.0

//! A unit's run as its manager says it, and the claims asked of it
//! (docs/boot/testd.md, the claims file's kinds): `unit-active <unit>`,
//! that it runs; `unit-inactive <unit>`, that it does not; `unit-steady
//! <unit>`, that its manager never started it again on its own
//! (`Restart=`) within the boot; and `unit-listens <unit> <port>
//! <declared>`, that a socket of its own -- or its socket unit's, which
//! starts it -- listens at the port. A failure of each says why in the
//! program's own words: how the unit's last run ended and how often its
//! manager started it again in this boot ([`why`]), and what it said last
//! ([`in_full`]) (realuse-r4-2: a program in a loop of starts passed every
//! claim, and a program that failed was said failed and nothing more).
//!
//! **One type, read once an ask** ([`read`]): of systemd's manager on its
//! private socket, as root asks it with no bus between -- the bus is a unit
//! a breaker may stop --, by atomos's one client of it
//! (`atomos-systemd-client`): the unit's own properties whole (`GetAll`),
//! and a service's `Result`, `ExecMainCode`, `ExecMainStatus`, `NRestarts`
//! and `ExecMainStartTimestampMonotonic`, one call each on one connection.
//! Every claim of the kinds reads that one [`Run`] and says it by the one
//! [`why`], so that `unit-active` and `unit-steady` read a unit's run alike
//! and say its restarts alike, the daemon's carried among them.
//!
//! **Where the services stand, and what they hold** ([`placed`]): every
//! service that runs, starts or waits for its restart ([`counted`]), as the
//! manager lists it, with its slice, whether it is transient, a property of
//! its resource control the caller names and its control group -- on the
//! same socket, by the same client, one connection for them all: what
//! `slice-units-hold` holds a slice's units to ([`crate::slice_units`]).
//!
//! **What it said, once a failure is final** ([`in_full`]): what a unit
//! said last is read of its journal -- three runs of `journalctl` -- once
//! for each failure the daemon tells, as settling tells it final, and never
//! at an ask: a claim that fails while the machine settles is asked again
//! every second for a minute, and its manager's word is all each ask reads.
//!
//! **Steady is a run that lasted** ([`STEADY_FOR`]): a service asked
//! within ten seconds of its main process's start, its manager having
//! started it again never, is asked again once its run has lasted ten
//! seconds or its main process ended before -- its manager's
//! `PropertiesChanged` of the service says so ([`main_ended`]) --, so that
//! a program that ends a few seconds after each start is never asked
//! between its start and its first end alone.
//!
//! **What a restart is**: a rise of the manager's count of the starts it
//! made by the unit's `Restart=` (`NRestarts`, systemd.service(5)) -- a
//! start asked for by hand counts none --, and one more where the manager
//! is about to make one: its main process ended and the restart's timer
//! runs (`SubState` [`AUTO_RESTART`]), which the count takes in only once
//! the timer fires. The runtime catalogue's
//! `unit-restarting` reads the same count, as its rise within a window
//! (roadmap M7.71); `unit-steady` holds a service to no rise at all in a
//! boot, from its start to its last ask. Until systemd 258 a service
//! cannot reset its count by `RESTART_RESET=1`; the images run 257.
//!
//! **Counted across the run's own forgetting** ([`Kept`]): systemd sets
//! the count to nought when it is told to forget a unit's failures
//! (`systemctl reset-failed`, systemctl(1)), which the daemon asks before a
//! step's restart ([`crate::systemd::restarted`]) -- every unit's at once,
//! so that the restart meets no start limit. The daemon keeps, for the
//! boot, each unit asked steady from its first ask -- the boot's baseline,
//! no restart carried -- and adds what the manager had counted of it as an
//! act made the manager forget, carried into every ask after. It is kept
//! in the daemon's memory, which lives for the boot: the daemon is started
//! once in each boot, and a boot begins both of the manager's numbers
//! anew, the count and the monotonic clock. A breaker's and a mend's
//! forgetting begins an experiment of its own, and forgets what the daemon
//! carried with it ([`Kept::forget`]): a breaker of `unit-steady` begins
//! with no restart, and its mend ends with none.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_error::said;
use atomos_port::Port;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_systemd_client::manager::Instance;
use atomos_systemd_client::unit::{self, ActiveState};
use atomos_systemd_client::{manager, service};
use atomos_test_world::claim::{Check, Claim};

use crate::answer::{Answer, value};
use crate::journal::Said;
use crate::sockets::{Facts, Held};

/// How long the manager is given to answer each call, its connection made
/// and the calls answered: it answers at once, and one that does not within
/// this is no manager a claim could be asked of.
const PATIENCE: Duration = Duration::from_secs(10);

/// How many lines of what a unit said a failure carries: the last few,
/// where a program says why it ended and its manager how.
const LINES: usize = 6;

/// How many characters of each line a failure carries, the rest cut.
const LINE: usize = 160;

/// How long a service's run lasts, its manager having started it again
/// never, before it is steady: longer than a program that fails a moment
/// after each start takes to fail -- realuse-r4's three seconds -- and
/// shorter than the breaking run's look of a mend, thirty seconds.
const STEADY_FOR: Duration = Duration::from_secs(10);

/// A service's `SubState` while its manager is about to start it again:
/// its main process ended, the timer of its `RestartSec=` running
/// (systemd.service(5); systemd's `service_state_table`).
const AUTO_RESTART: &str = "auto-restart";

/// A unit's run, as its manager says it at one ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Run {
    /// Its state of activation (`ActiveState`).
    pub(crate) active: ActiveState,
    /// Its kind's own state (`SubState`): `running`, `auto-restart`,
    /// `failed`.
    pub(crate) sub: String,
    /// A service's own; none for a unit of another kind.
    pub(crate) service: Option<ServiceRun>,
}

/// What a service's manager says of its runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceRun {
    /// How its last run ended (`Result`): `success`, `exit-code`,
    /// `timeout`, `start-limit-hit`, ...
    pub(crate) result: String,
    /// How its main process last ended.
    pub(crate) ended: Ended,
    /// How often the manager started it again by its `Restart=` in this
    /// boot since it was last told to forget (`NRestarts`).
    pub(crate) restarts: u32,
    /// When its main process last started, in microseconds of the
    /// monotonic clock (`ExecMainStartTimestampMonotonic`): 0 for none.
    pub(crate) started: u64,
}

/// How a service's main process last ended, as `waitid(2)` says it and its
/// manager keeps it (`ExecMainCode`, `ExecMainStatus`): until the process
/// of a start ends, nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// No main process of its current start has ended: the code 0.
    Not,
    /// It exited with this status (`CLD_EXITED`).
    Exited(i32),
    /// A signal of this number ended it (`CLD_KILLED`).
    Killed(i32),
    /// A signal of this number ended it, and its core was dumped
    /// (`CLD_DUMPED`).
    Dumped(i32),
    /// Another code, and its status.
    Coded(i32, i32),
}

impl Ended {
    /// How `waitid(2)`'s `code` and `status` say it ended (`<sys/wait.h>`:
    /// `CLD_EXITED` 1, `CLD_KILLED` 2, `CLD_DUMPED` 3).
    pub(crate) const fn of(code: i32, status: i32) -> Self {
        match code {
            0 => Self::Not,
            1 => Self::Exited(status),
            2 => Self::Killed(status),
            3 => Self::Dumped(status),
            code => Self::Coded(code, status),
        }
    }

    /// How a failure says it, where it ended: `exit status 1`, `signal
    /// 15`.
    fn said(self) -> Option<String> {
        match self {
            Self::Not => None,
            Self::Exited(status) => Some(format!("exit status {status}")),
            Self::Killed(signal) => Some(format!("signal {signal}")),
            Self::Dumped(signal) => Some(format!("signal {signal}, its core dumped")),
            Self::Coded(code, status) => Some(format!("code {code}, status {status}")),
        }
    }
}

/// How the reason begins where the manager has not loaded the unit -- it
/// answers `GetUnit` `NoSuchUnit` (org.freedesktop.systemd1(5)) --, which
/// `unit-inactive` takes for a unit that does not run.
const NOT_LOADED: &str = "its manager has not loaded it";

/// The run of `unit`, read of the manager at the D-Bus address `manager`
/// ([`manager::PRIVATE_SOCKET`] on the machine): or why not, a unit the
/// manager has not loaded among the reasons ([`NOT_LOADED`]).
pub(crate) fn read(manager: &str, unit: &str) -> Result<Run, String> {
    let mut bus = PeerConnection::open(manager, PATIENCE)
        .map_err(|error| format!("its manager could not be reached: {}", said(&error)))?;
    let asked = |error: atomos_systemd_client::Error| said(&error);
    let path = manager::unit(Instance::System, unit)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(|error| match error {
            atomos_systemd_client::Error::NoSuchUnit { text } => format!("{NOT_LOADED}: {text}"),
            error => said(&error),
        })?;
    let described = unit::described(Instance::System, &path)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(asked)?;
    // A unit's kind is its name's suffix (systemd.unit(5)).
    let service = if unit.ends_with(".service") {
        let mut get = |property: &atomos_systemd_client::Property<i32>| {
            property
                .of(Instance::System, &path)
                .and_then(|call| call.on(&mut bus, PATIENCE))
        };
        let code = get(&service::EXEC_MAIN_CODE).map_err(asked)?;
        let status = get(&service::EXEC_MAIN_STATUS).map_err(asked)?;
        Some(ServiceRun {
            result: service::RESULT
                .of(Instance::System, &path)
                .and_then(|call| call.on(&mut bus, PATIENCE))
                .map_err(asked)?,
            ended: Ended::of(code, status),
            restarts: service::N_RESTARTS
                .of(Instance::System, &path)
                .and_then(|call| call.on(&mut bus, PATIENCE))
                .map_err(asked)?,
            started: service::EXEC_MAIN_START_MONOTONIC
                .of(Instance::System, &path)
                .and_then(|call| call.on(&mut bus, PATIENCE))
                .map_err(asked)?,
        })
    } else {
        None
    };
    Ok(Run {
        active: described.active_state,
        sub: described.sub_state,
        service,
    })
}

/// A service as its manager says it where its place and its resource
/// control are asked ([`placed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Placed {
    /// Its name.
    pub(crate) unit: String,
    /// Its state of activation (`ActiveState`).
    pub(crate) active: ActiveState,
    /// Its kind's own state (`SubState`).
    pub(crate) sub: String,
    /// The slice it is placed in (`Slice`).
    pub(crate) slice: String,
    /// Whether it was made at run time, with no file of its own
    /// (`Transient`).
    pub(crate) transient: bool,
    /// The property of its resource control asked, as systemd says it:
    /// `u64::MAX` where it sets none.
    pub(crate) value: u64,
    /// Its control group below the hierarchy's root (`ControlGroup`):
    /// empty where it has none.
    pub(crate) group: String,
}

/// Whether a unit in `active` as `sub` runs, starts or waits for its
/// restart: active, reloading, activating or refreshing -- running, or on
/// its way to it --, or its restart's timer running ([`AUTO_RESTART`], and
/// `auto-restart-queued` as systemd 257 says it once the restart is queued).
pub(crate) fn counted(active: ActiveState, sub: &str) -> bool {
    matches!(
        active,
        ActiveState::Active
            | ActiveState::Reloading
            | ActiveState::Activating
            | ActiveState::Refreshing
    ) || sub.starts_with(AUTO_RESTART)
}

/// Every service the manager at the D-Bus address `manager` has loaded
/// that runs, starts or waits for its restart ([`counted`]), as it lists
/// them (`ListUnitsByPatterns` of `*.service`), each with its slice,
/// whether it is transient, its resource control's `property`
/// (`atomos_systemd_client::service::resource`) and its control group --
/// asked on one connection. Or why not: a service whose properties cannot
/// be read is named, a unit gone between the list and its reading among
/// them, and the daemon asks again as it asks every claim.
pub(crate) fn placed(manager: &str, property: &str) -> Result<Vec<Placed>, String> {
    let mut bus = PeerConnection::open(manager, PATIENCE)
        .map_err(|error| format!("its manager could not be reached: {}", said(&error)))?;
    let listed = manager::units_by_patterns(Instance::System, &[], &["*.service"])
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(|error| format!("its manager did not list its services: {}", said(&error)))?;
    let mut placed = Vec::new();
    for listing in listed
        .into_iter()
        .filter(|listing| counted(listing.active_state, &listing.sub_state))
    {
        let path = &listing.path;
        let asked = |error: atomos_systemd_client::Error| {
            format!("{} could not be read: {}", listing.name, said(&error))
        };
        let slice = service::SLICE
            .of(Instance::System, path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(asked)?;
        let transient = unit::described(Instance::System, path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(asked)?
            .transient;
        let value = service::resource(Instance::System, path, property)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(asked)?;
        let group = service::CONTROL_GROUP
            .of(Instance::System, path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(asked)?;
        placed.push(Placed {
            unit: listing.name,
            active: listing.active_state,
            sub: listing.sub_state,
            slice,
            transient,
            value,
            group,
        });
    }
    Ok(placed)
}

/// [`placed`] on this machine: of its manager's private socket.
pub(crate) fn placed_here(property: &str) -> Result<Vec<Placed>, String> {
    placed(manager::PRIVATE_SOCKET, property)
}

/// What the daemon keeps of the boot's restarts: each unit asked steady,
/// from its first ask in the boot, with the restarts its manager had
/// counted of it when the run made the manager forget them -- or why they
/// could not be read then, which no later ask can know.
#[derive(Debug)]
pub(crate) struct Kept(Mutex<BTreeMap<String, Result<u32, String>>>);

impl Kept {
    /// Nothing kept: a boot's start.
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// What is carried of `unit`, kept from now where it was not: its
    /// baseline is this ask, with nothing carried.
    pub(crate) fn carried(&self, unit: &str) -> Result<u32, String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(unit.to_owned())
            .or_insert(Ok(0))
            .clone()
    }

    /// What is carried of `unit` where it is kept, nothing kept from it:
    /// what a failure of a claim other than `unit-steady` says among its
    /// restarts. A count that could not be read is none here; the steady
    /// claim says it.
    pub(crate) fn of(&self, unit: &str) -> u32 {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(unit)
            .and_then(|carried| carried.as_ref().ok().copied())
            .unwrap_or(0)
    }

    /// Each unit kept, its manager's count of its restarts as `run` reads
    /// it now: what an act reads before it makes the manager forget them
    /// ([`crate::systemd::restarted`]), to be carried once it has
    /// ([`Kept::carry`]). A count that cannot be read is why.
    pub(crate) fn counted(&self, run: fn(&str) -> Result<Run, String>) -> Counted {
        let units: Vec<String> = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        Counted(
            units
                .into_iter()
                .map(|unit| {
                    let count = match run(&unit) {
                        Ok(Run {
                            service: Some(service),
                            ..
                        }) => Ok(service.restarts),
                        // A unit of no service's kind is asked no restart.
                        Ok(Run { service: None, .. }) => Ok(0),
                        Err(why) => Err(format!(
                            "its manager's count of its restarts could not be read before the \
                             run made the manager forget it: {why}"
                        )),
                    };
                    (unit, count)
                })
                .collect(),
        )
    }

    /// What `counted` read, carried: what the manager forgot once it did.
    /// A count that could not be read is kept as why, and every ask of the
    /// unit after says it.
    pub(crate) fn carry(&self, counted: Counted) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for (unit, count) in counted.0 {
            let Some(carried) = kept.get_mut(&unit) else {
                continue;
            };
            if let Ok(before) = carried {
                *carried = count.map(|count| before.saturating_add(count));
            }
        }
    }

    /// Nothing carried of any unit: what an experiment -- a breaker, a
    /// mend -- begins with, as the manager forgets its count.
    pub(crate) fn forget(&self) {
        for carried in self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values_mut()
        {
            *carried = Ok(0);
        }
    }
}

/// Each kept unit's restarts as its manager counted them just before an
/// act made it forget them ([`Kept::counted`]).
#[derive(Debug)]
pub(crate) struct Counted(Vec<(String, Result<u32, String>)>);

/// What the daemon keeps of this boot's restarts: the daemon runs once in
/// each boot.
pub(crate) static BOOT: Kept = Kept::new();

/// What the claims of a unit's run ask of the machine at each ask: a
/// unit's run, the end of its main process, the clock and every socket of
/// the machine -- the machine's own ([`MACHINE`]), or a test's. What a unit
/// said is none of it: it is read once a failure is final ([`in_full`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Machine<'a> {
    /// A unit's run.
    pub(crate) run: fn(&str) -> Result<Run, String>,
    /// Every socket of the machine, and what it is.
    pub(crate) sockets: fn() -> Result<Facts, String>,
    /// The monotonic clock, in microseconds since the machine started.
    pub(crate) now: fn() -> Result<u64, String>,
    /// A wait until the main process of a service's current start ends,
    /// the time given at most ([`main_ended`]): whether it ended.
    pub(crate) ended: fn(&str, Duration) -> Result<bool, String>,
    /// What the daemon keeps of the boot's restarts.
    pub(crate) kept: &'a Kept,
}

/// A unit's run on this machine: of its manager's private socket.
pub(crate) fn this_run(unit: &str) -> Result<Run, String> {
    read(manager::PRIVATE_SOCKET, unit)
}

/// What a unit said last on this machine, [`LINES`] lines at most.
fn said_here(unit: &str) -> Result<Said, String> {
    crate::journal::said_last(
        crate::journal::JOURNALCTL,
        unit,
        LINES,
        crate::answer::PATIENCE,
    )
}

/// The monotonic clock on this machine, in microseconds since it started:
/// the clock systemd says when a unit's process started by.
fn now_here() -> Result<u64, String> {
    crate::measured::nanoseconds(clock_gettime(ClockId::Monotonic))
        .map(|nanoseconds| nanoseconds / 1_000)
}

/// Until the main process of `unit`'s current start ends on this machine,
/// `within` at most: of its manager's private socket.
fn ended_here(unit: &str, within: Duration) -> Result<bool, String> {
    main_ended(manager::PRIVATE_SOCKET, unit, within)
}

/// The machine's own.
pub(crate) const MACHINE: Machine<'static> = Machine {
    run: this_run,
    sockets: crate::sockets::machine::read,
    now: now_here,
    ended: ended_here,
    kept: &BOOT,
};

/// Whether the main process of the service `unit`'s current start ended
/// within `within`, as its manager at the D-Bus address `manager` says it:
/// its `PropertiesChanged` of the service, `MainPID` 0 and `ExecMainCode`
/// not ([`service::MainEnded`]). Subscribed to the manager's changes
/// (`Subscribe`) before the main process is looked at, so that an end
/// between the look and the wait is told to the wait; a main process ended
/// at the look is ended. On the private socket the manager alone speaks,
/// and every change it tells is read until the one of the unit's. Why not,
/// where the manager could not be asked or its changes read.
pub(crate) fn main_ended(manager: &str, unit: &str, within: Duration) -> Result<bool, String> {
    ended_from(manager, (unit, None), within)
}

/// [`main_ended`] of the run of the service `unit` whose main process was
/// `main` as the caller read it: a unit whose main process is another by
/// the look has ended that run, and the run that came after it is not
/// waited for.
pub(crate) fn run_ended(
    manager: &str,
    (unit, main): (&str, u32),
    within: Duration,
) -> Result<bool, String> {
    ended_from(manager, (unit, Some(main)), within)
}

/// [`main_ended`], or where `known` names the main process of the run
/// waited for, [`run_ended`].
fn ended_from(
    manager: &str,
    (unit, known): (&str, Option<u32>),
    within: Duration,
) -> Result<bool, String> {
    let deadline = Instant::now() + within;
    let mut bus = PeerConnection::open(manager, PATIENCE)
        .map_err(|error| format!("its manager could not be reached: {}", said(&error)))?;
    let asked = |error: atomos_systemd_client::Error| said(&error);
    manager::subscribe(Instance::System)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(asked)?;
    let path = manager::unit(Instance::System, unit)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(asked)?;
    let main = service::MAIN_PID
        .of(Instance::System, &path)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(asked)?;
    if main == 0 || known.is_some_and(|known| known != main) {
        return Ok(true);
    }
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let told = bus.receive(left).map_err(|error| {
            format!("its manager's changes could not be read: {}", said(&error))
        })?;
        match told {
            None => return Ok(false),
            Some(message)
                if service::MainEnded::told(&message).is_some_and(|ended| ended.unit == path) =>
            {
                return Ok(true);
            }
            Some(_) => {}
        }
    }
}

/// `unit-active`, of this machine: its manager says the unit `active`.
pub(crate) fn about_active(unit: &str) -> Answer {
    active(unit, MACHINE)
}

/// `unit-inactive`, of this machine: its manager says the unit anything
/// but `active`, or has not loaded it.
pub(crate) fn about_inactive(unit: &str) -> Answer {
    inactive(unit, MACHINE)
}

/// `unit-steady`, of this machine: its manager started the service again
/// on its own never within the boot.
pub(crate) fn about_steady(unit: &str) -> Answer {
    steady(unit, MACHINE)
}

/// `unit-listens`, of this machine: a listener of `unit`'s at `port`,
/// `declared` the entry of `speaks` it follows from.
pub(crate) fn about_listens(unit: &str, port: Port, declared: &str) -> Answer {
    listens(unit, &port.written(), declared, MACHINE)
}

/// The failure of a claim of `unit` whose run could not be read.
fn unread(unit: &str, why: &str) -> Answer {
    Answer::Failed(format!("{unit}'s run could not be read: {why}"))
}

/// `unit-active`: its manager says the unit `active`.
fn active(unit: &str, machine: Machine<'_>) -> Answer {
    let run = match (machine.run)(unit) {
        Ok(run) => run,
        Err(why) => return unread(unit, &why),
    };
    let state = format!("{} ({})", run.active.word(), run.sub);
    if run.active == ActiveState::Active {
        return Answer::Ok(value(state));
    }
    Answer::compared(
        false,
        why(&format!("{unit} is {state}"), &run, machine.kept.of(unit)),
        ActiveState::Active.word().to_owned(),
        run.active.word().to_owned(),
    )
}

/// `unit-inactive`: its manager says the unit anything but `active` -- a
/// unit the manager has not loaded among them, which runs no more than one
/// that is `inactive`.
fn inactive(unit: &str, machine: Machine<'_>) -> Answer {
    let run = match (machine.run)(unit) {
        Ok(run) => run,
        Err(why) if why.starts_with(NOT_LOADED) => {
            return Answer::Ok(value(format!("{unit} is not loaded")));
        }
        Err(why) => return unread(unit, &why),
    };
    let state = format!("{} ({})", run.active.word(), run.sub);
    if run.active != ActiveState::Active {
        return Answer::Ok(value(state));
    }
    let not = format!("not {}", ActiveState::Active.word());
    Answer::compared(
        false,
        why(&format!("{unit} is {state}"), &run, machine.kept.of(unit)),
        not,
        run.active.word().to_owned(),
    )
}

/// `unit-steady`: no start of its manager's by its `Restart=` in this
/// boot, counted with what the daemon carried across the run's own
/// forgetting ([`Kept`]).
fn steady(unit: &str, machine: Machine<'_>) -> Answer {
    let carried = match machine.kept.carried(unit) {
        Ok(carried) => carried,
        Err(why) => return Answer::Failed(format!("{unit}: {why}")),
    };
    let mut run = match (machine.run)(unit) {
        Ok(run) => run,
        Err(why) => return unread(unit, &why),
    };
    match young(&run, carried, (machine.now)()) {
        Ok(None) => {}
        Ok(Some(left)) => {
            if let Err(why) = (machine.ended)(unit, left) {
                return Answer::Failed(format!(
                    "{unit}: the end of its run could not be waited for: {why}"
                ));
            }
            run = match (machine.run)(unit) {
                Ok(run) => run,
                Err(why) => return unread(unit, &why),
            };
        }
        Err(why) => return Answer::Failed(format!("{unit}: {why}")),
    }
    let Some(service) = &run.service else {
        return Answer::Failed(format!(
            "{unit} is no service, whose manager counts no restarts of it"
        ));
    };
    let restarts = restarts(&run, service, carried);
    let counted = |restarts: u32| {
        crate::answer::counted(
            usize::try_from(restarts).unwrap_or(usize::MAX),
            "restart",
            "restarts",
        )
    };
    if restarts == 0 {
        return Answer::Ok(value(format!(
            "{} in this boot, its main process started at {}",
            counted(0),
            since_boot(service.started)
        )));
    }
    let lead = if pending(&run) {
        format!("{unit} ended, and its manager is about to start it again")
    } else {
        format!(
            "{unit} was started again by its manager {} in this boot",
            times(restarts)
        )
    };
    Answer::compared(
        false,
        why(&lead, &run, carried),
        counted(0),
        counted(restarts),
    )
}

/// Whether the manager of the run `run` is about to start it again: its
/// main process ended and the restart's timer runs ([`AUTO_RESTART`]).
fn pending(run: &Run) -> bool {
    run.sub == AUTO_RESTART
}

/// How often the manager of the run `run` of `service` started it again in
/// this boot: what it counts (`NRestarts`), `carried` of them before the run
/// made it forget them, and the one it is about to make ([`pending`]),
/// which it counts only once the restart's timer fires.
fn restarts(run: &Run, service: &ServiceRun, carried: u32) -> u32 {
    carried
        .saturating_add(service.restarts)
        .saturating_add(u32::from(pending(run)))
}

/// How much longer the run `run` of a service must last to have lasted
/// [`STEADY_FOR`], the monotonic clock at `now`: none where it has, where
/// its manager started it again or is about to ([`restarts`]) -- `carried`
/// of the restarts before the run made it forget them --, or where no main
/// process of its runs now. Why not, where the clock could not be read.
fn young(run: &Run, carried: u32, now: Result<u64, String>) -> Result<Option<Duration>, String> {
    let Some(service) = &run.service else {
        return Ok(None);
    };
    if restarts(run, service, carried) > 0 || service.ended != Ended::Not || service.started == 0 {
        return Ok(None);
    }
    let lasted = Duration::from_micros(now?.saturating_sub(service.started));
    Ok(STEADY_FOR
        .checked_sub(lasted)
        .filter(|left| !left.is_zero()))
}

/// `unit-listens`: a listener of `unit`'s at `port` (`declared`, the
/// entry of `speaks` it follows from), of the sockets of the machine
/// ([`crate::sockets::listeners_of`]).
fn listens(unit: &str, wanted: &str, declared: &str, machine: Machine<'_>) -> Answer {
    let facts = match (machine.sockets)() {
        Ok(facts) => facts,
        Err(why) => {
            return Answer::Failed(format!("the machine's sockets could not be read: {why}"));
        }
    };
    let inventory = crate::sockets::inventory(&facts, &BTreeMap::new());
    let held = crate::sockets::listeners_of(&inventory, unit);
    let at: Vec<String> = held
        .iter()
        .filter(|held| held.port == wanted)
        .map(held_said)
        .collect();
    if !at.is_empty() {
        return Answer::Ok(value(format!(
            "{unit} listens on {wanted} at {}",
            at.join(", ")
        )));
    }
    let mut ports: Vec<String> = held.iter().map(|held| held.port.clone()).collect();
    ports.sort();
    ports.dedup();
    let found = if ports.is_empty() {
        "nothing".to_owned()
    } else {
        ports.join(", ")
    };
    let lead = format!("{unit} listens on {found}; `speaks` declares {declared}");
    let said = match (machine.run)(unit) {
        Ok(run) => why(&lead, &run, machine.kept.of(unit)),
        Err(why) => format!("{lead}; its run could not be read: {why}"),
    };
    Answer::compared(false, said, wanted.to_owned(), found)
}

/// Where a listener listens, and the socket unit that holds it where one
/// does.
fn held_said(held: &Held) -> String {
    match &held.by {
        Some(socket) => format!("{} (held by {socket}, which starts it)", held.local),
        None => held.local.to_string(),
    }
}

/// `count` times, said as a sentence says it.
fn times(count: u32) -> String {
    match count {
        1 => "once".to_owned(),
        2 => "twice".to_owned(),
        count => format!("{count} times"),
    }
}

/// A moment of the monotonic clock, `microseconds` since the machine
/// started, in seconds to the millisecond.
fn since_boot(microseconds: u64) -> String {
    format!(
        "{}.{:03} s of the boot",
        microseconds / 1_000_000,
        microseconds % 1_000_000 / 1_000
    )
}

/// Why a claim of a unit's run did not hold, as its manager says it (the
/// one function every failure of the kinds says it by, at every ask):
/// `what` the claim found, then, of a service, how its last run ended --
/// its `Result` and how its main process ended, or since when the one of
/// its current start runs -- and how often its manager started it again in
/// this boot, `carried` of them before the run made the manager forget, or
/// that it is about to. What the unit said is added once the failure is
/// final ([`in_full`]).
pub(crate) fn why(what: &str, run: &Run, carried: u32) -> String {
    let Some(service) = &run.service else {
        return what.to_owned();
    };
    let last = match service.ended.said() {
        Some(ended) => format!(
            "its last run ended {}, its main process with {ended}",
            service.result
        ),
        None if service.started == 0 => "no main process of it has started in this boot".to_owned(),
        None => format!(
            "its main process runs since {}",
            since_boot(service.started)
        ),
    };
    let counted = carried.saturating_add(service.restarts);
    let again = match (pending(run), counted) {
        (false, 0) => "never started again by its manager in this boot".to_owned(),
        (false, counted) => format!(
            "started again by its manager {} in this boot",
            times(counted)
        ),
        (true, 0) => format!(
            "about to be started again by its manager ({AUTO_RESTART}), never before in this boot"
        ),
        (true, counted) => format!(
            "about to be started again by its manager ({AUTO_RESTART}), {} before in this boot",
            times(counted)
        ),
    };
    format!("{what}: {last}; {again}")
}

/// What a unit said, as a failure carries it once it is final: how its
/// manager says the last of its main processes ended ([`Said::ended`]) --
/// the one before the current start's, where one runs --, then its last
/// lines, each bounded and escaped ([`line_said`]) -- a program's lines are
/// its own, untrusted data --, or why they could not be read.
fn said_of(said: &Result<Said, String>) -> String {
    match said {
        Ok(said) => {
            let lines: Vec<String> = said
                .lines
                .iter()
                .filter(|line| !line.trim().is_empty())
                .map(|line| line_said(line))
                .collect();
            let lines = if lines.is_empty() {
                "it said nothing in this boot".to_owned()
            } else {
                format!("it said last: {}", lines.join(" | "))
            };
            match &said.ended {
                Some(ended) => {
                    format!("its manager logged its last main process's end as {ended}; {lines}")
                }
                None => lines,
            }
        }
        Err(why) => format!("what it said could not be read: {why}"),
    }
}

/// The failure `answer` of `claim`, where it is one of a claim of a unit's
/// run, as the daemon tells it once it is final: with what the unit said
/// ([`said_of`]), read of this machine's journal then and only then --
/// once for each failure told, never at each ask while the machine settles.
/// None for any other answer, which is told as it is.
pub(crate) fn in_full(claim: &Claim, answer: &Answer) -> Option<Answer> {
    in_full_on(&claim.check, answer, said_here)
}

/// [`in_full`], what the unit said read by `said`.
pub(crate) fn in_full_on(
    check: &Check,
    answer: &Answer,
    said: fn(&str) -> Result<Said, String>,
) -> Option<Answer> {
    let (Check::UnitActive { unit }
    | Check::UnitInactive { unit }
    | Check::UnitSteady { unit }
    | Check::UnitListens { unit, .. }) = check
    else {
        return None;
    };
    let Answer::Compared(compared) = answer else {
        return None;
    };
    if compared.holds {
        return None;
    }
    Some(Answer::compared(
        false,
        format!("{}; {}", compared.why, said_of(&said(unit))),
        compared.expected.clone(),
        compared.found.clone(),
    ))
}

/// A line a unit said, as a failure carries it: trimmed, cut after
/// [`LINE`] characters, every control character and every mark that turns
/// the direction of text escaped as Rust escapes it (`\u{1b}`,
/// `\u{202e}`) -- so that no line of a program's can write on whoever
/// reads the failure, nor make it read otherwise than it is written --,
/// its quotes and backslashes escaped too (`\"`, `\\`) -- so that no line
/// ends its quote early and seems to say more lines than it did, nor
/// writes an escape of its own --, and quoted.
fn line_said(line: &str) -> String {
    let line = line.trim();
    let cut: String = line.chars().take(LINE).collect();
    let escaped: String = cut
        .chars()
        .flat_map(|character| {
            let escaped: Vec<char> =
                if character.is_control() || turns(character) || matches!(character, '"' | '\\') {
                    character.escape_default().collect()
                } else {
                    vec![character]
                };
            escaped
        })
        .collect();
    if cut.len() < line.len() {
        format!("\"{escaped}\" (cut)")
    } else {
        format!("\"{escaped}\"")
    }
}

/// Whether `character` turns the direction text is shown in: Unicode's
/// bidirectional formatting characters and marks (UAX #9, 2.1 to 2.6),
/// which are no control characters of Rust's.
const fn turns(character: char) -> bool {
    matches!(
        character,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use atomos_netlink::diagnostics::{InetSocket, KernelSocket, Transport};
    use atomos_port::Port;
    use atomos_systemd_client::unit::ActiveState;
    use atomos_test_world::claim::{Check, Claim};
    use atomos_testkit::timeout::Timeout;

    use super::{
        AUTO_RESTART, Ended, Kept, Machine, NOT_LOADED, Placed, Run, STEADY_FOR, ServiceRun,
        counted, in_full_on, line_said, main_ended, now_here, placed, read, restarts, run_ended,
        said_of, why, young,
    };
    use crate::answer::Answer;
    use crate::journal::Said;
    use crate::sockets::Facts;

    /// What `check` says of `machine`, where it is a claim of a unit's run:
    /// none for a claim of another kind.
    fn about_check(check: &Check, machine: Machine<'_>) -> Option<Answer> {
        Some(match check {
            Check::UnitActive { unit } => super::active(unit, machine),
            Check::UnitInactive { unit } => super::inactive(unit, machine),
            Check::UnitSteady { unit } => super::steady(unit, machine),
            Check::UnitListens {
                unit,
                port,
                declared,
            } => super::listens(unit, &port.written(), declared, machine),
            _ => return None,
        })
    }

    /// What a claim of `kind` with `fields` says of `machine`, read as its
    /// line is: none where the reader refuses the line, or where it is a
    /// claim of another kind.
    fn about_on(kind: &str, fields: &[&str], machine: Machine<'_>) -> Option<Answer> {
        about_check(
            &crate::program::tests::read("services:any", kind, fields)
                .ok()?
                .check,
            machine,
        )
    }

    /// When the main process of every stand-in's service started, in
    /// microseconds of the monotonic clock: 14.203117 s into the boot.
    const STARTED: u64 = 14_203_117;

    /// Half a minute into the boot, in microseconds: every stand-in's run
    /// has lasted [`STEADY_FOR`] by then.
    const HALF_A_MINUTE: u64 = 30_000_000;

    /// Twenty seconds into the boot, in microseconds: a stand-in's run has
    /// not lasted [`STEADY_FOR`] by then.
    const TWENTY_SECONDS: u64 = 20_000_000;

    /// A service's run: `active` as `sub`, its last run ended as `ended`
    /// with `result`, `restarts` counted, started at [`STARTED`].
    fn service(
        active: ActiveState,
        sub: &str,
        (result, ended): (&str, Ended),
        restarts: u32,
    ) -> Run {
        Run {
            active,
            sub: sub.to_owned(),
            service: Some(ServiceRun {
                result: result.to_owned(),
                ended,
                restarts,
                started: STARTED,
            }),
        }
    }

    /// A machine whose unit runs as `run` says, and which holds the sockets
    /// `sockets` says, keeping restarts in `kept`: half a minute into its
    /// boot, which waits for nothing.
    fn machine(
        run: fn(&str) -> Result<Run, String>,
        sockets: fn() -> Result<Facts, String>,
        kept: &Kept,
    ) -> Machine<'_> {
        Machine {
            run,
            sockets,
            now: half_a_minute,
            ended: never,
            kept,
        }
    }

    /// [`HALF_A_MINUTE`] into the boot.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the monotonic clock's read stood in for, which can fail"
    )]
    fn half_a_minute() -> Result<u64, String> {
        Ok(HALF_A_MINUTE)
    }

    /// [`TWENTY_SECONDS`] into the boot.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the monotonic clock's read stood in for, which can fail"
    )]
    fn twenty_seconds() -> Result<u64, String> {
        Ok(TWENTY_SECONDS)
    }

    /// A monotonic clock that cannot be read.
    fn no_clock() -> Result<u64, String> {
        Err("the monotonic clock could not be read: refused".to_owned())
    }

    /// No wait: what a machine that waits for nothing never asks.
    fn never(unit: &str, left: Duration) -> Result<bool, String> {
        panic!("waited {left:?} for the end of {unit}'s run");
    }

    /// What a unit said: `lines`, and no process of it ended.
    fn lines(lines: &[&str]) -> Said {
        Said {
            lines: lines.iter().map(|line| (*line).to_owned()).collect(),
            ended: None,
        }
    }

    /// The program of the brief's developer, failed at each start (Seen,
    /// realuse-r4).
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a manager's read stood in for, which can fail"
    )]
    fn failed(_unit: &str) -> Result<Run, String> {
        Ok(service(
            ActiveState::Failed,
            "failed",
            ("start-limit-hit", Ended::Exited(1)),
            4,
        ))
    }

    /// It said why, and its manager how it ended.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a journal's read stood in for, which can fail"
    )]
    fn said_why(_unit: &str) -> Result<Said, String> {
        Ok(Said {
            ended: Some("exited, status 1".to_owned()),
            ..lines(&[
                "greeter: cannot read /etc/greeter/greeter.toml: No such file or directory (os \
                 error 2)",
                "greeter.service: Main process exited, code=exited, status=1/FAILURE",
            ])
        })
    }

    /// A program running steadily since it started.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a manager's read stood in for, which can fail"
    )]
    fn steady(_unit: &str) -> Result<Run, String> {
        Ok(service(
            ActiveState::Active,
            "running",
            ("success", Ended::Not),
            0,
        ))
    }

    /// A program in a loop of starts: running again now, its manager's
    /// twentieth start of it.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a manager's read stood in for, which can fail"
    )]
    fn looping(_unit: &str) -> Result<Run, String> {
        Ok(service(
            ActiveState::Active,
            "running",
            ("success", Ended::Not),
            20,
        ))
    }

    /// A program that ended a moment after its first start, its manager
    /// about to start it again: the restart's timer runs, which its count
    /// takes in only once it fires (systemd.service(5), `RestartSec=`).
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a manager's read stood in for, which can fail"
    )]
    fn crashing(_unit: &str) -> Result<Run, String> {
        Ok(service(
            ActiveState::Activating,
            AUTO_RESTART,
            ("exit-code", Ended::Exited(1)),
            0,
        ))
    }

    /// A manager that cannot be reached.
    fn unreachable(_unit: &str) -> Result<Run, String> {
        Err("its manager could not be reached: refused".to_owned())
    }

    /// A unit its manager has not loaded.
    fn not_loaded(_unit: &str) -> Result<Run, String> {
        Err(format!("{NOT_LOADED}: Unit greeter.service not loaded."))
    }

    /// A unit of no service's kind, running.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a manager's read stood in for, which can fail"
    )]
    fn no_service(_unit: &str) -> Result<Run, String> {
        Ok(Run {
            active: ActiveState::Active,
            sub: "running".to_owned(),
            service: None,
        })
    }

    /// A service its manager started again twice.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a manager's read stood in for, which can fail"
    )]
    fn twice(_unit: &str) -> Result<Run, String> {
        Ok(service(
            ActiveState::Active,
            "running",
            ("success", Ended::Not),
            2,
        ))
    }

    /// A machine whose service listens nowhere.
    fn none() -> Result<Facts, String> {
        on_9090().map(|facts| Facts {
            sockets: Vec::new(),
            ..facts
        })
    }

    /// No socket read: what a claim of the run alone never asks.
    fn no_sockets() -> Result<Facts, String> {
        Err("not asked".to_owned())
    }

    /// The machine of the brief's wrong port: `greeter.service` listens on
    /// tcp/9090, its group `/system.slice/greeter.service`.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the machine's sockets' read stood in for, which can fail"
    )]
    fn on_9090() -> Result<Facts, String> {
        let listener = |transport, local: &str, state| {
            KernelSocket::Inet(
                transport,
                InetSocket {
                    local: local.parse().expect("an address"),
                    remote: "[::]:0".parse().expect("an address"),
                    state,
                    device: 0,
                    v6only: false,
                    cgroup: Some(3),
                    uid: 0,
                    inode: 70,
                },
            )
        };
        Ok(Facts {
            sockets: vec![
                listener(Transport::Tcp, "[::]:9090", 10),
                listener(Transport::Udp, "[::]:9090", 7),
            ],
            groups: BTreeMap::from([
                (1, "/".to_owned()),
                (2, "/system.slice".to_owned()),
                (3, "/system.slice/greeter.service".to_owned()),
            ]),
            holders: BTreeMap::new(),
            processes: BTreeMap::new(),
            listening: Vec::new(),
            names: Vec::new(),
            ephemeral: 32768..=60999,
            links: BTreeMap::new(),
            addresses: Vec::new(),
        })
    }

    /// A played manager's socket at `socket`, listening, its connections
    /// taken as they come (`next_connection`).
    fn listening(socket: &std::path::Path) -> std::os::unix::net::UnixListener {
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("bound");
        listener.set_nonblocking(true).expect("taken as they come");
        listener
    }

    /// The next connection to a played manager's `listener`, waited for
    /// within an answer's time and taken by atomos-serving's one accept
    /// (decision 0381).
    fn next_connection(
        listener: &std::os::unix::net::UnixListener,
    ) -> std::os::unix::net::UnixStream {
        assert!(
            atomos_testkit::peers::readable(listener, Timeout::Answer),
            "no connection came to the played manager"
        );
        atomos_serving::accepting::Listener::accept_stream(listener)
            .expect("accepted")
            .expect("a connection waits")
    }

    /// The object systemd gives `greeter.service`.
    const GREETER: &str = "/org/freedesktop/systemd1/unit/greeter_2eservice";

    /// A manager on `socket` that answers `connections` connections, one
    /// after another, as systemd 257 answers the calls of a unit's run --
    /// `GetUnit`, the unit interface's `GetAll` and a service's `Get` of
    /// each property -- of a unit failed after its fourth restart, or
    /// refuses `GetUnit` as systemd refuses a unit it has not loaded where
    /// `refusing`.
    fn a_manager(
        socket: &std::path::Path,
        connections: usize,
        refusing: bool,
    ) -> std::thread::JoinHandle<()> {
        use atomos_dbus::authentication::Guid;
        use atomos_dbus::message::Message;
        use atomos_dbus::names::ObjectPath;
        use atomos_dbus::peer_to_peer::PeerConnection;
        use atomos_dbus::signature::Type;
        use atomos_dbus::value::{Array, Value};
        use atomos_namespace::{ReverseDomainName, Standard};

        let listener = listening(socket);
        std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            for _ in 0..connections {
                let stream = next_connection(&listener);
                let mut connection =
                    PeerConnection::accept(stream.into(), Guid::new([7; 16]), within)
                        .expect("accepted");
                while let Ok(Some(call)) = connection.receive(within) {
                    let member = call.member().map_or_default(ToString::to_string);
                    let body = call.body().map_or_default(<[Value]>::to_vec);
                    let property = body.get(1).and_then(Value::string).unwrap_or_default();
                    let variant = |value: Value| vec![Value::Variant(Box::new(value))];
                    let answer = if refusing {
                        Message::error(
                            &call,
                            ReverseDomainName::standard(
                                Standard::FreeDesktop,
                                "org.freedesktop.systemd1.NoSuchUnit",
                            ),
                            "Unit greeter.service not loaded.",
                        )
                    } else {
                        Message::method_return(&call).and_then(|reply| {
                            reply.with_body(match (member.as_str(), property) {
                                ("GetUnit", _) => vec![Value::ObjectPath(
                                    ObjectPath::read(GREETER).expect("a path"),
                                )],
                                ("GetAll", _) => vec![Value::Array(Array::variant_dictionary([
                                    ("Id".to_owned(), "greeter.service".into()),
                                    ("LoadState".to_owned(), "loaded".into()),
                                    ("ActiveState".to_owned(), "failed".into()),
                                    ("SubState".to_owned(), "failed".into()),
                                    ("Transient".to_owned(), Value::Boolean(false)),
                                    (
                                        "FragmentPath".to_owned(),
                                        "/etc/systemd/system/greeter.service".into(),
                                    ),
                                    (
                                        "DropInPaths".to_owned(),
                                        Value::Array(
                                            Array::new(Type::String, Vec::new()).expect("strings"),
                                        ),
                                    ),
                                ]))],
                                (_, "Result") => variant("start-limit-hit".into()),
                                (_, "ExecMainCode" | "ExecMainStatus") => variant(Value::Int32(1)),
                                (_, "NRestarts") => variant(Value::Uint32(4)),
                                _ => variant(Value::Uint64(STARTED)),
                            })
                        })
                    }
                    .expect("an answer");
                    connection.send(&answer, within).ok();
                }
            }
        })
    }

    /// The object systemd gives `web.service`, a unit of the workload's.
    const WEB: &str = "/org/freedesktop/systemd1/unit/web_2eservice";

    /// A manager on `socket` that answers one connection as systemd 257
    /// answers the calls of where its services stand: `ListUnitsByPatterns`
    /// of two services, `web.service` running and `old.service` stopped,
    /// and of `web.service` alone -- the stopped one is never asked -- its
    /// `Slice`, its unit interface's `GetAll`, its `CPUWeight` and its
    /// `ControlGroup`, each a `Get` of the service's interface.
    fn a_placing_manager(socket: &std::path::Path) -> std::thread::JoinHandle<Vec<String>> {
        use atomos_dbus::authentication::Guid;
        use atomos_dbus::message::Message;
        use atomos_dbus::names::ObjectPath;
        use atomos_dbus::peer_to_peer::PeerConnection;
        use atomos_dbus::signature::Type;
        use atomos_dbus::value::{Array, Value};

        let listener = listening(socket);
        std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            let stream = next_connection(&listener);
            let mut connection = PeerConnection::accept(stream.into(), Guid::new([7; 16]), within)
                .expect("accepted");
            let mut asked = Vec::new();
            let path = |path: &str| Value::ObjectPath(ObjectPath::read(path).expect("a path"));
            let listed = |name: &str, active: &str, sub: &str, at: &str| {
                Value::Struct(vec![
                    name.into(),
                    "".into(),
                    "loaded".into(),
                    active.into(),
                    sub.into(),
                    "".into(),
                    path(at),
                    Value::Uint32(0),
                    "".into(),
                    path("/"),
                ])
            };
            while let Ok(Some(call)) = connection.receive(within) {
                let member = call.member().map_or_default(ToString::to_string);
                let object = call.path().map_or_default(ToString::to_string);
                let body = call.body().map_or_default(<[Value]>::to_vec);
                let property = body
                    .get(1)
                    .and_then(Value::string)
                    .unwrap_or_default()
                    .to_owned();
                asked.push(format!("{member} {property}").trim().to_owned());
                let variant = |value: Value| vec![Value::Variant(Box::new(value))];
                let answer = Message::method_return(&call).and_then(|reply| {
                    reply.with_body(match (member.as_str(), property.as_str()) {
                        ("ListUnitsByPatterns", _) => vec![Value::Array(
                            Array::new(
                                Type::Struct(vec![
                                    Type::String,
                                    Type::String,
                                    Type::String,
                                    Type::String,
                                    Type::String,
                                    Type::String,
                                    Type::ObjectPath,
                                    Type::Uint32,
                                    Type::String,
                                    Type::ObjectPath,
                                ]),
                                vec![
                                    listed("web.service", "active", "running", WEB),
                                    listed(
                                        "old.service",
                                        "inactive",
                                        "dead",
                                        "/org/freedesktop/systemd1/unit/old_2eservice",
                                    ),
                                ],
                            )
                            .expect("units"),
                        )],
                        _ if object != WEB => panic!("{member} {property} asked of {object}"),
                        ("GetAll", _) => vec![Value::Array(Array::variant_dictionary([
                            ("Id".to_owned(), "web.service".into()),
                            ("LoadState".to_owned(), "loaded".into()),
                            ("ActiveState".to_owned(), "active".into()),
                            ("SubState".to_owned(), "running".into()),
                            ("Transient".to_owned(), Value::Boolean(false)),
                            (
                                "FragmentPath".to_owned(),
                                "/etc/systemd/system/web.service".into(),
                            ),
                            (
                                "DropInPaths".to_owned(),
                                Value::Array(
                                    Array::new(Type::String, Vec::new()).expect("strings"),
                                ),
                            ),
                        ]))],
                        (_, "Slice") => variant("workload.slice".into()),
                        (_, "CPUWeight") => variant(Value::Uint64(100)),
                        (_, "ControlGroup") => variant("/workload.slice/web.service".into()),
                        _ => panic!("{member} {property} is no call of the reader's"),
                    })
                });
                connection
                    .send(&answer.expect("an answer"), within)
                    .expect("answered");
            }
            asked
        })
    }

    /// Verifies: REQ-BOOT-271. Technique: partition -- a service that runs,
    /// and one that is stopped, never asked. Oracle: specification,
    /// org.freedesktop.systemd1(5).
    ///
    /// Where the services stand is read of their manager on one connection
    /// by atomos's one client of it: its list, and of each service that
    /// runs, starts or waits for its restart, its slice, whether it is
    /// transient, the resource control's property named and its group. The
    /// manager is played, answering as systemd 257 answers; a manager not
    /// there is said.
    #[test]
    fn where_the_services_stand_is_read_of_their_manager_on_one_connection() {
        let directory = atomos_testkit::shallow::directory("testd-units")
            .expect("a directory of the test's own");
        let socket = directory.path().join("placing");
        let manager = a_placing_manager(&socket);
        assert_eq!(
            placed(&format!("unix:path={}", socket.display()), "CPUWeight"),
            Ok(vec![Placed {
                unit: "web.service".to_owned(),
                active: ActiveState::Active,
                sub: "running".to_owned(),
                slice: "workload.slice".to_owned(),
                transient: false,
                value: 100,
                group: "/workload.slice/web.service".to_owned(),
            }])
        );
        assert_eq!(
            manager.join().expect("the manager ended"),
            [
                "ListUnitsByPatterns",
                "Get Slice",
                "GetAll",
                "Get CPUWeight",
                "Get ControlGroup"
            ]
        );
        let why = placed(
            &format!("unix:path={}", directory.path().join("none").display()),
            "CPUWeight",
        )
        .expect_err("no manager");
        assert!(
            why.starts_with("its manager could not be reached: "),
            "{why}"
        );
        // What runs, starts or waits for its restart is counted; what is
        // stopped, failed or stopping is not.
        for (active, sub, counts) in [
            (ActiveState::Active, "running", true),
            (ActiveState::Reloading, "reload", true),
            (ActiveState::Activating, "start", true),
            (ActiveState::Activating, AUTO_RESTART, true),
            (ActiveState::Activating, "auto-restart-queued", true),
            (ActiveState::Refreshing, "running", true),
            (ActiveState::Inactive, "dead", false),
            (ActiveState::Failed, "failed", false),
            (ActiveState::Deactivating, "stop-sigterm", false),
        ] {
            assert_eq!(counted(active, sub), counts, "{active:?} {sub}");
        }
    }

    /// What the played manager of [`a_service`] says after it is asked
    /// for the main process.
    #[derive(Debug, Clone, Copy)]
    enum Then {
        /// Changes of other units' and of other interfaces', then the end
        /// of the service's main process.
        Ends,
        /// Changes of other units' and of other interfaces' alone.
        Runs,
        /// Nothing: it hangs up.
        HangsUp,
    }

    /// A manager on `socket` that answers one connection as systemd 257
    /// answers a client subscribed to its changes
    /// (org.freedesktop.systemd1(5)): `Subscribe`, `GetUnit` of
    /// `greeter.service`, and its `MainPID`, `main` -- each change it tells,
    /// as `then` says, sent before that answer, as changes come while a
    /// call waits.
    fn a_service(socket: &std::path::Path, main: u32, then: Then) -> std::thread::JoinHandle<()> {
        use atomos_dbus::authentication::Guid;
        use atomos_dbus::message::Message;
        use atomos_dbus::names::ObjectPath;
        use atomos_dbus::peer_to_peer::PeerConnection;
        use atomos_dbus::signature::Type;
        use atomos_dbus::specified::PROPERTIES;
        use atomos_dbus::value::{Array, Value};

        let changed = |path: &str, interface: &str, main: u32, code: i32| {
            Message::signal(path, PROPERTIES, "PropertiesChanged")
                .and_then(|signal| {
                    signal.with_body(vec![
                        interface.into(),
                        Value::Array(Array::variant_dictionary([
                            ("MainPID".to_owned(), Value::Uint32(main)),
                            ("ExecMainCode".to_owned(), Value::Int32(code)),
                            ("ExecMainStatus".to_owned(), Value::Int32(1)),
                        ])),
                        Value::Array(Array::new(Type::String, Vec::new()).expect("strings")),
                    ])
                })
                .expect("a change")
        };
        let service = "org.freedesktop.systemd1.Service";
        let listener = listening(socket);
        std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            let stream = next_connection(&listener);
            let mut connection = PeerConnection::accept(stream.into(), Guid::new([7; 16]), within)
                .expect("accepted");
            while let Ok(Some(call)) = connection.receive(within) {
                let reply = Message::method_return(&call).expect("a reply");
                let answer = match call.member().map_or_default(ToString::to_string).as_str() {
                    "Subscribe" => reply,
                    "GetUnit" => reply
                        .with_body(vec![Value::ObjectPath(
                            ObjectPath::read(GREETER).expect("a path"),
                        )])
                        .expect("an answer"),
                    _ => {
                        let mut told = Vec::new();
                        if !matches!(then, Then::HangsUp) {
                            told.extend([
                                // Another unit's end; the unit's state; its
                                // main process still running.
                                changed(
                                    "/org/freedesktop/systemd1/unit/other_2eservice",
                                    service,
                                    0,
                                    1,
                                ),
                                changed(GREETER, "org.freedesktop.systemd1.Unit", 0, 1),
                                changed(GREETER, service, main, 0),
                            ]);
                        }
                        if matches!(then, Then::Ends) {
                            told.push(changed(GREETER, service, 0, 1));
                        }
                        for change in told {
                            connection.send(&change, within).expect("told");
                        }
                        let answer = reply
                            .with_body(vec![Value::Variant(Box::new(Value::Uint32(main)))])
                            .expect("an answer");
                        connection.send(&answer, within).expect("answered");
                        if matches!(then, Then::HangsUp) {
                            return;
                        }
                        continue;
                    }
                };
                connection.send(&answer, within).ok();
            }
        })
    }

    /// Verifies: REQ-SERVICES-35, REQ-SERVICES-37. Technique: partition. Oracle: specification.
    /// A unit's run is read of its manager by atomos's one client of it, on
    /// the manager's own socket (D-20261223-0653): the unit's state, and a
    /// service's `Result`, how its main process ended, `NRestarts` and when it
    /// started -- or why not, a manager not there or a unit it has not loaded.
    /// The manager is played, answering as systemd 257 answers; the classes are
    /// a service, a unit of another kind, a refusal and no manager, the
    /// expected answers those of org.freedesktop.systemd1(5).
    #[test]
    fn a_unit_s_run_is_read_of_its_manager_on_its_own_socket() {
        let directory = atomos_testkit::shallow::directory("testd-units")
            .expect("a directory of the test's own");
        let socket = directory.path().join("private");
        let manager = a_manager(&socket, 2, false);
        let address = format!("unix:path={}", socket.display());
        assert_eq!(
            read(&address, "greeter.service"),
            Ok(service(
                ActiveState::Failed,
                "failed",
                ("start-limit-hit", Ended::Exited(1)),
                4
            ))
        );
        // A unit of another kind: its state alone.
        assert_eq!(
            read(&address, "greeter.socket"),
            Ok(Run {
                active: ActiveState::Failed,
                sub: "failed".to_owned(),
                service: None,
            })
        );
        manager.join().expect("the manager ended");
        let refusing = directory.path().join("refusing");
        let manager = a_manager(&refusing, 1, true);
        let why = read(
            &format!("unix:path={}", refusing.display()),
            "greeter.service",
        )
        .expect_err("a unit not loaded");
        assert_eq!(
            why,
            "its manager has not loaded it: Unit greeter.service not loaded."
        );
        manager.join().expect("the manager ended");
        let why = read(
            &format!("unix:path={}", directory.path().join("none").display()),
            "greeter.service",
        )
        .expect_err("no manager");
        assert!(
            why.starts_with("its manager could not be reached: "),
            "{why}"
        );
        assert_eq!(Ended::of(0, 0), Ended::Not);
        assert_eq!(Ended::of(2, 15), Ended::Killed(15));
        assert_eq!(Ended::of(3, 11), Ended::Dumped(11));
        assert_eq!(Ended::of(5, 19), Ended::Coded(5, 19));
    }

    /// Verifies: REQ-SERVICES-35. Technique: partition. Oracle: specification.
    /// The end of a service's main process is waited for by its manager's
    /// word of it (org.freedesktop.systemd1(5): `PropertiesChanged` of the
    /// service, `MainPID` 0 and `ExecMainCode` not), subscribed before the
    /// process is looked at, the time left at most. The manager is played;
    /// the classes are an end told among changes of other units and other
    /// interfaces, those changes alone within no time left, a process ended
    /// at the look, another than the run's a caller names, a manager that hangs up and none there.
    #[test]
    fn the_end_of_a_run_is_waited_for_by_its_manager_s_word_the_time_left_at_most() {
        let directory = atomos_testkit::shallow::directory("testd-units")
            .expect("a directory of the test's own");
        let waited = |name: &str, main: u32, then: Then, within: Duration| {
            let socket = directory.path().join(name);
            let manager = a_service(&socket, main, then);
            let ended = main_ended(
                &format!("unix:path={}", socket.display()),
                "greeter.service",
                within,
            );
            manager.join().expect("the manager ended");
            ended
        };
        assert_eq!(
            waited("ends", 7, Then::Ends, Timeout::Answer.duration()),
            Ok(true)
        );
        assert_eq!(waited("runs", 7, Then::Runs, Duration::ZERO), Ok(false));
        assert_eq!(
            waited("ended", 0, Then::Runs, Timeout::Answer.duration()),
            Ok(true),
            "ended at the look: told nothing, waited for nothing"
        );
        // The run a caller names by its main process: another's at the look
        // is its end, and its own is waited for.
        for (name, known, within, ended) in [
            ("another", 6, Timeout::Answer.duration(), true),
            ("its-own", 7, Duration::ZERO, false),
        ] {
            let socket = directory.path().join(name);
            let manager = a_service(&socket, 7, Then::Runs);
            assert_eq!(
                run_ended(
                    &format!("unix:path={}", socket.display()),
                    ("greeter.service", known),
                    within,
                ),
                Ok(ended),
                "{name}"
            );
            manager.join().expect("the manager ended");
        }
        let why = waited("hangs-up", 7, Then::HangsUp, Timeout::Answer.duration())
            .expect_err("a manager that hung up");
        assert!(
            why.starts_with("its manager's changes could not be read: "),
            "{why}"
        );
        let why = main_ended(
            &format!("unix:path={}", directory.path().join("none").display()),
            "greeter.service",
            Duration::ZERO,
        )
        .expect_err("no manager");
        assert!(
            why.starts_with("its manager could not be reached: "),
            "{why}"
        );
    }

    /// Verifies: REQ-SERVICES-37. Technique: partition. Oracle: specification.
    /// Why a claim of a unit's run did not hold is said in its manager's
    /// words at every ask -- what it found, how the service's last run ended
    /// (its `Result`, how its main process ended or since when it runs), how
    /// often its manager started it again in this boot or that it is about
    /// to -- and in the program's own once the failure is final: how its
    /// manager logged the last end, and what it said last. The classes are
    /// how the main process ended, as `ExecMainCode`'s codes follow
    /// waitid(2), a restart counted and one about to be made, and what was
    /// said: lines, none, a read that failed.
    #[test]
    fn why_a_claim_of_a_run_failed_is_said_in_its_manager_s_words_and_the_program_s_own() {
        let Ok(run) = failed("greeter.service") else {
            panic!("a run");
        };
        assert_eq!(
            why("greeter.service is failed (failed)", &run, 0),
            "greeter.service is failed (failed): its last run ended start-limit-hit, its main \
             process with exit status 1; started again by its manager 4 times in this boot"
        );
        assert_eq!(
            said_of(&said_why("greeter.service")),
            "its manager logged its last main process's end as exited, status 1; it said last: \
             \"greeter: cannot read /etc/greeter/greeter.toml: No such file or directory (os \
             error 2)\" | \"greeter.service: Main process exited, code=exited, \
             status=1/FAILURE\""
        );
        let ended = |ended| Run {
            service: Some(ServiceRun {
                ended,
                ..run.service.clone().expect("a service")
            }),
            ..run.clone()
        };
        for (how, said) in [
            (Ended::Killed(15), "signal 15"),
            (Ended::Dumped(11), "signal 11, its core dumped"),
            (Ended::Coded(4, 5), "code 4, status 5"),
        ] {
            assert!(
                why("x", &ended(how), 0).contains(&format!("main process with {said};")),
                "{how:?}"
            );
        }
        // Running again: since when, and the restarts carried counted in.
        let Ok(running) = looping("greeter.service") else {
            panic!("a run");
        };
        assert_eq!(
            why("x", &running, 1),
            "x: its main process runs since 14.203 s of the boot; started again by its manager \
             21 times in this boot"
        );
        // About to be started again: the restart its manager has not counted
        // yet, said apart from those it has.
        let Ok(crashed) = crashing("greeter.service") else {
            panic!("a run");
        };
        assert_eq!(
            why("x", &crashed, 0),
            "x: its last run ended exit-code, its main process with exit status 1; about to be \
             started again by its manager (auto-restart), never before in this boot"
        );
        assert_eq!(
            why("x", &crashed, 2),
            "x: its last run ended exit-code, its main process with exit status 1; about to be \
             started again by its manager (auto-restart), twice before in this boot"
        );
        let never = Run {
            service: Some(ServiceRun {
                started: 0,
                restarts: 0,
                ..running.service.clone().expect("a service")
            }),
            ..running.clone()
        };
        assert_eq!(
            why("x", &never, 0),
            "x: no main process of it has started in this boot; never started again by its \
             manager in this boot"
        );
        // A unit of another kind: what was found alone.
        let socket = Run {
            active: ActiveState::Failed,
            sub: "failed".to_owned(),
            service: None,
        };
        assert_eq!(
            why("x.socket is failed (failed)", &socket, 0),
            "x.socket is failed (failed)"
        );
        assert_eq!(said_of(&Ok(lines(&[""]))), "it said nothing in this boot");
        assert_eq!(
            said_of(&Err("journalctl failed".to_owned())),
            "what it said could not be read: journalctl failed"
        );
    }

    /// Verifies: REQ-SERVICES-37. Technique: partition. Oracle: specification.
    /// A failure of a claim of a unit's run is told final with what the unit
    /// said, and nothing else is (docs/boot/testd.md, "A unit's run,
    /// said"): each of the four kinds failing; one that holds, one failed
    /// otherwise than by comparison, a kind of another module's and a claim
    /// with no unit told as they are.
    #[test]
    fn a_failure_of_a_unit_s_run_is_told_final_with_what_the_unit_said() {
        let failing = Answer::compared(
            false,
            "greeter.service is failed (failed)".to_owned(),
            "active".to_owned(),
            "failed".to_owned(),
        );
        for kind in [
            "unit-active",
            "unit-inactive",
            "unit-steady",
            "unit-listens",
        ] {
            let told = in_full_on(&crate::program::tests::sample(kind), &failing, said_why)
                .expect("told in full");
            assert_eq!(told.values(), Some(("active", "failed")), "{kind}");
            assert!(told.fails(), "{kind}");
            assert_eq!(
                told.detail(),
                format!(
                    "greeter.service is failed (failed); {}",
                    said_of(&said_why("greeter.service"))
                ),
                "{kind}"
            );
        }
        let holding = Answer::compared(
            true,
            String::new(),
            "active".to_owned(),
            "active".to_owned(),
        );
        let failed = Answer::Failed("greeter.service's run could not be read".to_owned());
        let active = crate::program::tests::sample("unit-active");
        assert_eq!(in_full_on(&active, &holding, said_why), None);
        assert_eq!(in_full_on(&active, &failed, said_why), None);
        assert_eq!(
            in_full_on(
                &crate::program::tests::sample("file-equals"),
                &failing,
                said_why
            ),
            None
        );
    }

    /// Verifies: REQ-SERVICES-37. Technique: boundary, partition. Oracle: specification.
    /// A program's line is untrusted data -- carried bounded, every control
    /// character escaped, so that nothing it wrote acts on whoever reads the
    /// failure (decision 0277 §10), and its quotes and backslashes escaped, so
    /// that no line ends its quote and seems to be two: the length at and
    /// past its bound, a terminal's escape and a carriage return, a quote and
    /// a backslash.
    #[test]
    fn a_program_s_line_is_carried_escaped_and_cut() {
        assert_eq!(line_said("  plain  "), "\"plain\"");
        assert_eq!(
            line_said("\u{1b}[2Jgone\rback\u{7}"),
            "\"\\u{1b}[2Jgone\\rback\\u{7}\""
        );
        // A line that says a quote, a separator and a quote again stays one
        // line; a backslash stays its own.
        assert_eq!(line_said("a\" | \"b \\c"), r#""a\" | \"b \\c""#);
        let whole = "a".repeat(super::LINE);
        assert_eq!(line_said(&whole), format!("\"{whole}\""));
        assert_eq!(
            line_said(&format!("{whole}b")),
            format!("\"{whole}\" (cut)")
        );
        // A mark that turns the direction of text is escaped as well, and
        // a line is cut before it is escaped: an escape is never cut.
        assert_eq!(
            line_said("price \u{202e}0001\u{2066}"),
            "\"price \\u{202e}0001\\u{2066}\""
        );
        let escapes = "\u{1b}".repeat(super::LINE + 1);
        assert_eq!(
            line_said(&escapes),
            format!("\"{}\" (cut)", "\\u{1b}".repeat(super::LINE))
        );
        // Cut at a character, never inside one.
        let wide = "\u{e9}".repeat(super::LINE + 1);
        assert_eq!(
            line_said(&wide),
            format!("\"{}\" (cut)", "\u{e9}".repeat(super::LINE))
        );
    }

    /// Verifies: REQ-SERVICES-37. Technique: partition. Oracle: specification.
    /// `unit-active` holds where the manager says the unit `active`
    /// (systemd.unit(5)'s `ActiveState`), and a unit that is not is said with
    /// its state, expected and found, and why in its manager's words; a
    /// manager that cannot be read fails it, and so does a unit it has not
    /// loaded.
    #[test]
    fn a_unit_runs_where_its_manager_says_it_active_and_says_why_not_where_it_does_not() {
        let kept = Kept::new();
        let held = about_on(
            "unit-active",
            &["greeter.service"],
            machine(steady, no_sockets, &kept),
        );
        assert_eq!(held.as_ref().map(Answer::holds), Some(true));
        assert_eq!(
            held.and_then(|answer| answer.raw()),
            Some(crate::answer::value("active (running)"))
        );
        let Some(failed) = about_on(
            "unit-active",
            &["greeter.service"],
            machine(failed, no_sockets, &kept),
        ) else {
            panic!("answered");
        };
        assert!(failed.fails());
        assert_eq!(failed.values(), Some(("active", "failed")));
        assert_eq!(
            failed.detail(),
            "greeter.service is failed (failed): its last run ended start-limit-hit, its main \
             process with exit status 1; started again by its manager 4 times in this boot"
        );
        for (run, why) in [
            (
                unreachable as fn(&str) -> Result<Run, String>,
                "its manager could not be reached: refused",
            ),
            (
                not_loaded,
                "its manager has not loaded it: Unit greeter.service not loaded.",
            ),
        ] {
            assert_eq!(
                about_on(
                    "unit-active",
                    &["greeter.service"],
                    machine(run, no_sockets, &kept)
                ),
                Some(Answer::Failed(format!(
                    "greeter.service's run could not be read: {why}"
                )))
            );
        }
    }

    /// Verifies: REQ-SERVICES-37. Technique: partition. Oracle: specification.
    /// `unit-inactive`, a unit's run negated (an operator's test of a unit
    /// with `not`), holds where its manager says the unit anything but
    /// `active` -- `failed`, `activating`, or not loaded at all, as
    /// `systemctl show` says such a unit `inactive` -- and fails, said in its
    /// manager's words, where it is `active`; a manager that cannot be read
    /// fails it. The same run, read once, as `unit-active`'s.
    #[test]
    fn a_unit_does_not_run_where_its_manager_says_it_anything_but_active() {
        let kept = Kept::new();
        let inactive = |run: fn(&str) -> Result<Run, String>| {
            about_on(
                "unit-inactive",
                &["greeter.service"],
                machine(run, no_sockets, &kept),
            )
            .expect("answered")
        };
        for (run, raw) in [
            (failed as fn(&str) -> Result<Run, String>, "failed (failed)"),
            (crashing, "activating (auto-restart)"),
            (not_loaded, "greeter.service is not loaded"),
        ] {
            assert_eq!(
                inactive(run).raw(),
                Some(crate::answer::value(raw)),
                "{raw}"
            );
        }
        let running = inactive(steady);
        assert!(running.fails());
        assert_eq!(running.values(), Some(("not active", "active")));
        assert_eq!(
            running.detail(),
            "greeter.service is active (running): its main process runs since 14.203 s of the \
             boot; never started again by its manager in this boot"
        );
        assert_eq!(
            inactive(unreachable),
            Answer::Failed(
                "greeter.service's run could not be read: its manager could not be reached: \
                 refused"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-SERVICES-35. Technique: boundary, partition. Oracle: specification.
    /// `unit-steady` holds where the manager started the service again by its
    /// `Restart=` never in this boot (`NRestarts`, as systemd.service(5) and
    /// systemctl(1) define it), and fails naming how often where it did: the
    /// count at 0 and past it, a unit of no service's kind, a run not read.
    #[test]
    fn a_service_is_steady_where_its_manager_never_started_it_again_and_names_its_restarts_where_it_did()
     {
        let kept = Kept::new();
        let held = about_on(
            "unit-steady",
            &["greeter.service"],
            machine(steady, no_sockets, &kept),
        )
        .expect("answered");
        assert!(held.holds());
        assert_eq!(
            held.raw(),
            Some(crate::answer::value(
                "0 restarts in this boot, its main process started at 14.203 s of the boot"
            ))
        );
        let failed = about_on(
            "unit-steady",
            &["greeter.service"],
            machine(looping, no_sockets, &kept),
        )
        .expect("answered");
        assert!(failed.fails());
        assert_eq!(failed.values(), Some(("0 restarts", "20 restarts")));
        assert_eq!(
            failed.detail(),
            "greeter.service was started again by its manager 20 times in this boot: its main \
             process runs since 14.203 s of the boot; started again by its manager 20 times in \
             this boot"
        );
        assert_eq!(
            about_on(
                "unit-steady",
                &["x.socket"],
                machine(no_service, no_sockets, &kept)
            ),
            Some(Answer::Failed(
                "x.socket is no service, whose manager counts no restarts of it".to_owned()
            ))
        );
        assert!(
            about_on(
                "unit-steady",
                &["greeter.service"],
                machine(unreachable, no_sockets, &kept)
            )
            .is_some_and(|answer| answer.fails())
        );
    }

    /// Verifies: REQ-SERVICES-35. Technique: partition, boundary. Oracle: specification.
    /// A service whose main process ended and whose manager is about to start
    /// it again -- `SubState` `auto-restart`, the restart's timer running,
    /// `NRestarts` not yet risen (systemd.service(5), `RestartSec=`) -- is not
    /// steady: the restart about to be made counts one, at once and with no
    /// wait, beside those counted. The classes are none counted yet, some
    /// counted, and a run whose main process ended with no restart to come.
    #[test]
    fn a_service_about_to_be_started_again_is_not_steady() {
        let kept = Kept::new();
        let crashed = about_on(
            "unit-steady",
            &["greeter.service"],
            machine(crashing, no_sockets, &kept),
        )
        .expect("answered");
        assert!(crashed.fails());
        assert_eq!(crashed.values(), Some(("0 restarts", "1 restart")));
        assert_eq!(
            crashed.detail(),
            "greeter.service ended, and its manager is about to start it again: its last run \
             ended exit-code, its main process with exit status 1; about to be started again by \
             its manager (auto-restart), never before in this boot"
        );
        let Ok(run) = crashing("greeter.service") else {
            panic!("a run");
        };
        let service = run.service.clone().expect("a service");
        assert_eq!(restarts(&run, &service, 0), 1, "the one about to be made");
        let counted = Run {
            service: Some(ServiceRun {
                restarts: 3,
                ..service.clone()
            }),
            ..run.clone()
        };
        let counted_service = counted.service.clone().expect("a service");
        assert_eq!(restarts(&counted, &counted_service, 1), 5);
        // Its main process ended, and no restart to come: none counted.
        let exited = Run {
            active: ActiveState::Active,
            sub: "exited".to_owned(),
            ..run
        };
        assert_eq!(restarts(&exited, &service, 0), 0);
    }

    /// Verifies: REQ-SERVICES-35. Technique: boundary, partition. Oracle: specification.
    /// A service asked steady before its run has lasted [`STEADY_FOR`], its
    /// manager having started it again never, is asked again once it has or
    /// its main process ended before -- the time left waited for, once, by
    /// its manager's word of the end -- so that a program that ends a few
    /// seconds after each start is not asked between its start and its first
    /// end alone; a run that has lasted, one restarted, one that ended, one
    /// never started and a unit of another kind wait for nothing; a clock
    /// that cannot be read, a wait that fails and a run that cannot be read
    /// again are said.
    #[test]
    fn a_service_asked_before_its_run_has_lasted_is_asked_again_once_it_has() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static WAITED: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
        static READ: AtomicUsize = AtomicUsize::new(0);
        #[expect(
            clippy::unnecessary_wraps,
            reason = "the manager's word of the end stood in for, which can fail"
        )]
        fn waited(_unit: &str, left: Duration) -> Result<bool, String> {
            WAITED.lock().expect("waits").push(left);
            Ok(true)
        }
        fn unwaited(_unit: &str, _left: Duration) -> Result<bool, String> {
            Err("its manager could not be reached: refused".to_owned())
        }
        // Steady at its first read, restarted three times by its second.
        fn ending(unit: &str) -> Result<Run, String> {
            if READ.fetch_add(1, Ordering::SeqCst) == 0 {
                steady(unit)
            } else {
                Ok(service(
                    ActiveState::Active,
                    "running",
                    ("success", Ended::Not),
                    3,
                ))
            }
        }
        // Read once, and not again.
        fn gone(unit: &str) -> Result<Run, String> {
            if READ.fetch_add(1, Ordering::SeqCst) == 0 {
                steady(unit)
            } else {
                unreachable(unit)
            }
        }
        let kept = Kept::new();
        let young_machine =
            |run: fn(&str) -> Result<Run, String>, now: fn() -> Result<u64, String>| Machine {
                now,
                ended: waited,
                ..machine(run, no_sockets, &kept)
            };
        let ended = about_on(
            "unit-steady",
            &["greeter.service"],
            young_machine(ending, twenty_seconds),
        )
        .expect("answered");
        assert_eq!(ended.values(), Some(("0 restarts", "3 restarts")));
        assert_eq!(
            *WAITED.lock().expect("waits"),
            [STEADY_FOR.saturating_sub(Duration::from_micros(TWENTY_SECONDS - STARTED))],
            "what is left of its run's ten seconds at twenty seconds into the boot"
        );
        READ.store(0, Ordering::SeqCst);
        let unread = about_on(
            "unit-steady",
            &["greeter.service"],
            young_machine(gone, twenty_seconds),
        );
        assert_eq!(
            unread,
            Some(Answer::Failed(
                "greeter.service's run could not be read: its manager could not be reached: \
                 refused"
                    .to_owned()
            ))
        );
        assert_eq!(
            about_on(
                "unit-steady",
                &["greeter.service"],
                young_machine(steady, no_clock)
            ),
            Some(Answer::Failed(
                "greeter.service: the monotonic clock could not be read: refused".to_owned()
            ))
        );
        assert_eq!(
            about_on(
                "unit-steady",
                &["greeter.service"],
                Machine {
                    ended: unwaited,
                    ..young_machine(steady, twenty_seconds)
                }
            ),
            Some(Answer::Failed(
                "greeter.service: the end of its run could not be waited for: its manager could \
                 not be reached: refused"
                    .to_owned()
            ))
        );
    }

    /// Verifies: REQ-SERVICES-35. Technique: boundary, partition. Oracle: specification.
    /// How long a run asked steady has left to last: what [`STEADY_FOR`]
    /// leaves of it, to the microsecond, and nothing where it has lasted, its
    /// manager started it again -- before an act, since, or about to --, its
    /// main process ended, none started or it is no service; the machine's
    /// own clock read.
    #[test]
    fn a_run_has_left_to_last_what_ten_seconds_leave_of_it_and_nothing_once_it_ended() {
        let at = |run: fn(&str) -> Result<Run, String>, carried, now| {
            young(&run("greeter.service").expect("a run"), carried, now)
        };
        let steady_for = u64::try_from(STEADY_FOR.as_micros()).expect("microseconds");
        assert_eq!(
            at(steady, 0, Ok(STARTED + steady_for)),
            Ok(None),
            "lasted exactly"
        );
        assert_eq!(
            at(steady, 0, Ok(STARTED + steady_for - 1)),
            Ok(Some(
                STEADY_FOR.saturating_sub(Duration::from_micros(steady_for - 1))
            )),
            "a microsecond short"
        );
        assert_eq!(
            at(steady, 1, no_clock()),
            Ok(None),
            "restarted before an act"
        );
        assert_eq!(at(looping, 0, no_clock()), Ok(None), "restarted");
        assert_eq!(
            at(crashing, 0, no_clock()),
            Ok(None),
            "about to be restarted"
        );
        assert_eq!(at(no_service, 0, no_clock()), Ok(None), "no service");
        // Its main process ended and the unit runs on (`RemainAfterExit=`):
        // nothing to wait for.
        let exited = Run {
            sub: "exited".to_owned(),
            service: Some(ServiceRun {
                restarts: 0,
                ended: Ended::Exited(0),
                ..failed("x").expect("a run").service.expect("a service")
            }),
            ..steady("x").expect("a run")
        };
        assert_eq!(young(&exited, 0, no_clock()), Ok(None), "ended");
        let running = steady("x").expect("a run");
        let never = Run {
            service: Some(ServiceRun {
                started: 0,
                ..running.service.clone().expect("a service")
            }),
            ..running
        };
        assert_eq!(young(&never, 0, no_clock()), Ok(None), "never started");
        assert!(now_here().is_ok_and(|now| now > 0), "the host's own clock");
    }

    /// Verifies: REQ-SERVICES-35. Technique: state-transition. Oracle: specification.
    /// The restarts a manager counted before the run made it forget them --
    /// an act's `reset-failed` -- are carried into every ask after, from the
    /// unit's first ask in the boot, its baseline; an experiment's forgetting
    /// forgets them too; a count that could not be read is said at every ask
    /// after (docs/boot/testd.md, `unit-steady`).
    #[test]
    fn restarts_counted_before_an_act_made_the_manager_forget_them_are_carried_and_an_experiment_forgets_them()
     {
        let kept = Kept::new();
        // Not asked yet: nothing kept, nothing read.
        kept.carry(kept.counted(unreachable));
        assert!(kept.0.lock().expect("kept").is_empty());
        let asked = |kept: &Kept| {
            about_on(
                "unit-steady",
                &["greeter.service"],
                machine(steady, no_sockets, kept),
            )
            .expect("answered")
        };
        assert!(asked(&kept).holds(), "its baseline: nothing carried");
        // The act read two restarts before the manager forgot them.
        kept.carry(kept.counted(twice));
        assert_eq!(kept.of("greeter.service"), 2);
        assert_eq!(kept.of("other.service"), 0, "never asked steady");
        let carried = asked(&kept);
        assert_eq!(carried.values(), Some(("0 restarts", "2 restarts")));
        assert!(
            carried
                .detail()
                .contains("started again by its manager twice in this boot"),
            "{}",
            carried.detail()
        );
        kept.forget();
        assert!(asked(&kept).holds(), "an experiment begins with none");
        // A count that cannot be read before the act is said, and kept.
        kept.carry(kept.counted(unreachable));
        kept.carry(kept.counted(twice));
        assert_eq!(
            kept.of("greeter.service"),
            0,
            "unknown: the steady claim says it"
        );
        let unknown = asked(&kept);
        assert_eq!(
            unknown,
            Answer::Failed(
                "greeter.service: its manager's count of its restarts could not be read before \
                 the run made the manager forget it: its manager could not be reached: refused"
                    .to_owned()
            )
        );
        kept.forget();
        kept.carry(kept.counted(no_service));
        assert!(
            asked(&kept).holds(),
            "a unit of no service's kind carries none"
        );
    }

    /// Verifies: REQ-SERVICES-36. Technique: partition. Oracle: specification.
    /// `unit-listens` holds where a listener of the unit's is at the port, and
    /// fails naming every port it does listen at beside what `speaks` declares
    /// (realuse-r4-2: nothing named 9090): at the port, at another, at none,
    /// sockets not read, a port the claim cannot have written.
    #[test]
    fn a_service_listens_at_its_declared_port_or_is_said_with_the_ports_it_listens_at() {
        let kept = Kept::new();
        let listens = |port: &str, sockets: fn() -> Result<Facts, String>| {
            about_on(
                "unit-listens",
                &["greeter.service", port, "http/9090"],
                machine(steady, sockets, &kept),
            )
            .expect("answered")
        };
        let held = listens("tcp/9090", on_9090);
        assert_eq!(
            held.raw(),
            Some(crate::answer::value(
                "greeter.service listens on tcp/9090 at [::]:9090"
            ))
        );
        let wrong = listens("tcp/8080", on_9090);
        assert_eq!(wrong.values(), Some(("tcp/8080", "tcp/9090, udp/9090")));
        assert_eq!(
            wrong.detail(),
            "greeter.service listens on tcp/9090, udp/9090; `speaks` declares http/9090: its \
             main process runs since 14.203 s of the boot; never started again by its manager in \
             this boot"
        );
        assert_eq!(
            listens("udp/53", none).values(),
            Some(("udp/53", "nothing"))
        );
        assert_eq!(
            listens("tcp/8080", no_sockets),
            Answer::Failed("the machine's sockets could not be read: not asked".to_owned())
        );
        let unread = about_on(
            "unit-listens",
            &["greeter.service", "tcp/8080", "http/8080"],
            machine(unreachable, on_9090, &kept),
        )
        .expect("answered");
        assert!(
            unread.detail().ends_with(
                "`speaks` declares http/8080; its run could not be read: its manager could not \
                 be reached: refused"
            ),
            "{}",
            unread.detail()
        );
        // A port that is none is refused where the line is read.
        for port in ["8080", "sctp/8080", "tcp/eighty"] {
            assert_eq!(
                about_on(
                    "unit-listens",
                    &["greeter.service", port, "http/8080"],
                    machine(steady, on_9090, &kept)
                ),
                None,
            );
        }
        assert_eq!(
            Port::read("udp/053").map(Port::written),
            Some("udp/53".to_owned())
        );
        // A kind of another module's, or its fields miscounted: not these.
        assert_eq!(
            about_on("unit-active", &[], machine(steady, no_sockets, &kept)),
            None
        );
        assert_eq!(
            about_on(
                "file-equals",
                &["/a", "b"],
                machine(steady, no_sockets, &kept)
            ),
            None
        );
    }

    /// Verifies: REQ-SERVICES-36. Technique: partition. Oracle: specification.
    /// A socket unit's listener is the service's it starts, and said so (the
    /// brief: count it for the service it activates, and say so).
    #[test]
    fn a_listener_a_socket_unit_holds_for_the_service_counts_for_it_and_says_so() {
        fn activated() -> Result<Facts, String> {
            on_9090().map(|facts| Facts {
                sockets: vec![KernelSocket::Inet(
                    Transport::Tcp,
                    InetSocket {
                        local: "0.0.0.0:8080".parse().expect("an address"),
                        remote: "0.0.0.0:0".parse().expect("an address"),
                        state: 10,
                        device: 0,
                        v6only: false,
                        cgroup: Some(4),
                        uid: 0,
                        inode: 80,
                    },
                )],
                groups: BTreeMap::from([(4, "/init.scope".to_owned())]),
                listening: vec![crate::sockets::Listening {
                    unit: "greeter.socket".to_owned(),
                    activates: vec!["greeter.service".to_owned()],
                    address: "0.0.0.0:8080".to_owned(),
                }],
                ..facts
            })
        }
        let kept = Kept::new();
        let held = about_on(
            "unit-listens",
            &["greeter.service", "tcp/8080", "http/8080"],
            machine(steady, activated, &kept),
        )
        .expect("answered");
        assert_eq!(
            held.raw(),
            Some(crate::answer::value(
                "greeter.service listens on tcp/8080 at 0.0.0.0:8080 (held by greeter.socket, \
                 which starts it)"
            ))
        );
    }

    /// The `journalctl` the settling round's test runs, counting its runs.
    static JOURNALCTL: std::sync::OnceLock<String> = std::sync::OnceLock::new();

    /// A failure told in full as the daemon tells it, what the unit said
    /// read by [`JOURNALCTL`].
    fn in_full_counted(claim: &Claim, answer: &Answer) -> Option<Answer> {
        in_full_on(&claim.check, answer, |unit| {
            crate::journal::said_last(
                JOURNALCTL.get().map_or("journalctl", String::as_str),
                unit,
                super::LINES,
                Timeout::Start.duration(),
            )
        })
    }

    /// Verifies: REQ-SERVICES-37. Technique: state-transition. Oracle: invariant.
    /// A claim of a unit's run that fails while the machine settles is asked
    /// again at each pause of the round's minute, its manager's word read at
    /// each ask, and what the unit said -- `journalctl`'s sync and its two
    /// reads, three processes -- read once, as its failure is told final
    /// (servicewitness's review, finding 6, the coordinator's ruling (a)):
    /// the processes a round of the daemon's starts, counted.
    #[test]
    fn a_failing_claim_of_a_unit_s_run_reads_what_it_said_once_as_it_is_told_not_at_each_ask() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use atomos_monotonic::Moved;

        use crate::settling::{DAEMON_PAUSE, SETTLING};

        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn counted(unit: &str) -> Result<Run, String> {
            ASKED.fetch_add(1, Ordering::SeqCst);
            looping(unit)
        }
        let (directory, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "[ \"$1\" = --sync ] && exit 0; case \"$*\" in *EXIT_CODE*) exit 0;; esac; printf \
             '%s\\n' '{\"MESSAGE\":\"cannot read /etc/greeter/greeter.toml\"}'",
        );
        JOURNALCTL.set(journalctl).expect("set once");
        let (claims, _) = atomos_test_world::claim::read(
            "services:steady/greeter\t3\tservices:1\tunit-steady\tgreeter.service\n",
        );
        let kept = Kept::new();
        let ask = |claim: &Claim, _: &crate::answer::Asking| {
            about_check(&claim.check, machine(counted, no_sockets, &kept)).expect("answered")
        };
        let said = std::cell::RefCell::new(Vec::<String>::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let (held, failed) = crate::program::round(
            &claims,
            (&[], "", false),
            (&Moved::new(), &crate::taken::Watch::own_hardware()),
            ask,
            in_full_counted,
            None,
            &say,
        );
        assert_eq!((held, failed), (vec![false], 1));
        let again =
            usize::try_from(SETTLING.as_secs() / DAEMON_PAUSE.as_secs()).unwrap_or(usize::MAX);
        assert_eq!(
            ASKED.load(Ordering::SeqCst),
            1 + again,
            "its manager asked at each ask"
        );
        assert_eq!(
            crate::journal::tests::runs(&directory),
            "3",
            "journalctl's sync and its two reads, once in the round"
        );
        let said = said.into_inner();
        assert!(
            said.first().is_some_and(
                |line| line.contains("20 times in this boot; it said last: ")
                    && line.contains("cannot read /etc/greeter/greeter.toml")
            ),
            "{said:?}"
        );
    }
}
