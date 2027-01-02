// SPDX-License-Identifier: Apache-2.0

//! An app of the kit started alone in the person's session, as the claims
//! that start apps start it -- `app-memory` ([`crate::claims::app_memory`])
//! and `app-starts` ([`crate::claims::app_starts`]) -- one way for both
//! (measurement 0396's protocol).
//!
//! **The person**: the one person whose compositor runs ([`person_of`]);
//! with the sessions of more than one, whose session is measured is not
//! known, and nothing is started.
//!
//! **Alone** ([`unoccupied`], [`alone`]): no app of the person's runs when
//! the claim begins, and none she opens between two starts or during one;
//! an app of hers is never stopped, and what was read beside it is not
//! judged.
//!
//! **A start** ([`alone`], [`opened`]): the app opened as the person opens
//! it, its item in her overview's dock clicked by the harness's keyboard
//! and placing pointer ([`crate::launcher`], [`crate::dock`]) -- which her
//! bus starts the app's own unit for -- and its unit stopped by her own
//! service manager ([`crate::manager`]) after each start. Never through
//! the search: typing a name starts every app that answers searches (a
//! guest showed it, 2026-12-29), the app itself among them. An app's unit
//! left running before its start -- by a run that was killed, or a
//! search -- is stopped through it and said ([`alone`]). A cold start
//! follows the
//! kernel's clean page cache dropped ([`DROP_CACHES`]) -- which evicts no
//! page a process maps, so that GTK's, Mesa's and glib's libraries, mapped
//! by the compositor and the shell's parts, stay; cold is the app's own
//! files alone -- and a warm one follows the app's own start before it
//! ([`Cache`]). How long tasks stalled on memory during the start is read
//! before it and after its reading, the machine's (`/proc/pressure/memory`)
//! and the start's own -- its app's groups' and the compositor's
//! (`memory.pressure`) -- ([`Stalls`]): a stall the start itself causes is
//! part of it, as the person waits through it, and is said beside it; a
//! start during which the rest of the machine stalled more than
//! [`OUTSIDE`] is taken again by the claim, never counted (the
//! coordinator's word of 2026-12-29).
//!
//! **Interim:** the apps are units of the person's own manager, reached on
//! its private socket, until block appunits (M22.238) makes each a unit of
//! the system's manager ([`apps_slice`]).

use std::path::Path;
use std::time::Duration;

use atomos_programs::Role;
use atomos_syscall_process::Errno;

use crate::claims::renderer;
use crate::claims::resize::{self, Front, Screen};
use crate::dock;
use crate::injection::{Placing, Typing};
use crate::journal_reader::{BATCH, BATCHES};
use crate::launcher::{self, Launched, Launches, Opening, Shell};
use crate::machine::Machine;
use crate::manager::{self, Manager, Spawns, Units};
use crate::memory;
use crate::overview;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The file that drops the kernel's clean page cache when `3` is written
/// to it: a cold start's. A page some process maps is not dropped.
pub const DROP_CACHES: &str = "/proc/sys/vm/drop_caches";

/// The machine's language, where the person's manager names none.
pub const LOCALE_CONF: &str = "/etc/locale.conf";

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

/// An app of the kit, as a claim starts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    /// Its program's name.
    pub name: String,
    /// Its ID, the name it owns on the session bus, which it is activated
    /// by.
    pub id: String,
    /// Its unit in the person's manager.
    pub unit: String,
    /// Its program, as the image installs it.
    pub program: String,
    /// The D-Bus activation files of the services it starts for itself,
    /// where the image puts them: the Console's host, which runs its
    /// shells, by atomos's one table of programs (`needs`).
    pub needs: Vec<String>,
    /// The units of those services in the person's manager, as their
    /// activation files on the machine name them ([`App::helped`]): theirs
    /// are the app's processes, never the person's, and they are stopped
    /// with it.
    pub helpers: Vec<String>,
}

impl App {
    /// The app with its helpers' units as `machine`'s activation files of
    /// its [`App::needs`] name them (`SystemdService=`); a file that is not
    /// there, or names none, none.
    #[must_use]
    pub fn helped(mut self, machine: &Machine) -> Self {
        self.helpers = self
            .needs
            .iter()
            .filter_map(|file| {
                machine.text(file).ok()?.lines().find_map(|line| {
                    line.strip_prefix("SystemdService=")
                        .map(|unit| unit.trim().to_owned())
                })
            })
            .collect();
        self
    }

    /// The units whose processes are the app's own: its unit, then its
    /// helpers'.
    #[must_use]
    pub fn units(&self) -> Vec<&str> {
        std::iter::once(self.unit.as_str())
            .chain(self.helpers.iter().map(String::as_str))
            .collect()
    }
}

/// The kit's apps, by atomos's one table of programs, each with its unit.
#[must_use]
pub fn kit() -> Vec<App> {
    atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == Role::App)
        .filter_map(|program| {
            let id = program.identifier?.word();
            Some(App {
                name: program.name.to_owned(),
                id: id.to_owned(),
                unit: atomos_app_id::app_unit(id),
                program: program.path.to_owned(),
                needs: program
                    .needs
                    .iter()
                    .filter_map(|need| need.activation())
                    .collect(),
                helpers: Vec::new(),
            })
        })
        .collect()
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

atomos_error::error! {
    /// Why the apps are not started: there is not one person.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unpeopled {
        /// No compositor runs.
        #[error(
            "no process runs {}: no session to start the apps in",
            session::COMPOSITOR
        )]
        NoSession,
        /// The compositors run for these people.
        #[error(
            "the compositors run for {} people ({:?}): the apps are measured in one person's session alone", .0.len(), .0
        )]
        People(Vec<u32>),
    }
}

/// The one person whose session `compositors`, the processes of
/// `machine` that run a compositor, are of; or why the apps are not
/// started: no compositor, or the compositors of more than one person.
///
/// # Errors
///
/// [`Unpeopled`], where there is not one person.
pub fn person_of(machine: &Machine, compositors: &[u32]) -> Result<u32, Unpeopled> {
    if compositors.is_empty() {
        return Err(Unpeopled::NoSession);
    }
    let mut people: Vec<u32> = compositors
        .iter()
        .filter_map(|pid| memory::group_of(machine, *pid))
        .filter_map(|group| person(&group))
        .collect();
    people.sort_unstable();
    people.dedup();
    match people[..] {
        [uid] => Ok(uid),
        _ => Err(Unpeopled::People(people)),
    }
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

/// What `machine` was while it was measured, read once: its power source,
/// its memory and its kernel, each a measure or a sentence. The
/// processors' power settings are `atomos-power`'s alone to name (decision
/// 0202): the harness's `capture power` takes them whole beside the run
/// (measurement 0396's procedure).
#[must_use]
pub fn host(machine: &Machine) -> (Vec<Measure>, Vec<String>) {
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

/// Why a claim starts nothing: the person's apps run, or the manager was
/// not asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Occupied {
    /// An app of the person's runs, as said: hers, never stopped.
    Running(String),
    /// Her manager could not be asked whether one runs, as said.
    Unasked(String),
}

/// Whether the person's `slice` on `machine` runs no app or shell of hers
/// ([`is_app_or_shell`]), and no app of `apps` runs, as `units` -- her
/// manager -- says: each app is measured alone, and nothing of hers is
/// stopped. A service of her session there, which an app had the bus
/// start, is neither.
///
/// # Errors
///
/// [`Occupied`], saying what runs or why the manager was not asked.
pub fn unoccupied(
    machine: &Machine,
    units: &mut impl Units,
    slice: &str,
    apps: &[App],
) -> Result<(), Occupied> {
    let running = others(machine, slice, &[]);
    if !running.is_empty() {
        return Err(Occupied::Running(format!(
            "the person runs apps already (processes {running:?} in {slice}): each app is \
             measured alone, and nothing of the person's is stopped"
        )));
    }
    for app in apps {
        match units.running(&app.unit) {
            Ok(false) => {}
            Ok(true) => {
                return Err(Occupied::Running(format!(
                    "{} runs already: each app is measured alone, and nothing of the person's \
                     is stopped",
                    app.unit
                )));
            }
            Err(error) => return Err(Occupied::Unasked(atomos_error::said(&error))),
        }
    }
    Ok(())
}

/// The person's side of the starts: her service manager, which looks at
/// and stops an app's unit, and her launcher, which opens the app.
#[derive(Debug)]
pub struct Person<U, L> {
    /// Her service manager.
    pub units: U,
    /// Her launcher.
    pub launcher: L,
}

impl<U: Units, L> Units for Person<U, L> {
    fn running(&mut self, unit: &str) -> Result<bool, manager::Error> {
        self.units.running(unit)
    }

    fn stop(&mut self, unit: &str) -> Result<(), manager::Error> {
        self.units.stop(unit)
    }
}

impl<U: Spawns, L> Spawns for Person<U, L> {
    fn spawned(&mut self, unit: &str) -> Result<u64, manager::Error> {
        self.units.spawned(unit)
    }
}

impl<U, L: Launches> Launches for Person<U, L> {
    fn launched(&mut self, name: &str) -> Result<Launched, launcher::Error> {
        self.launcher.launched(name)
    }
}

/// The launcher [`opened`] opens the person's apps with: `drive` clicking
/// in her overview, her journal heard, her session's standing asked of
/// logind, the boot's monotonic clock.
pub type Opener<'m, D> =
    Shell<'m, D, launcher::Journal<'m>, Box<dyn FnMut() -> Front + 'm>, fn() -> Result<i64, Errno>>;

/// The screen the compositor `pid` on `machine` said it shows the session
/// on: its last introduction of a monitor in this boot's journal
/// ([`resize::screen`]).
///
/// # Errors
///
/// The verdict and the sentence where it is not known: the journal not
/// read (invalid), or no monitor or several said (unmet).
pub fn screen_of(machine: &Machine, pid: u32) -> Result<Screen, (Verdict, String)> {
    let read = renderer::read(machine, &[pid], (BATCH, BATCHES))
        .map_err(|why| (Verdict::Invalid, atomos_error::said(&why)))?;
    let lines: Vec<String> = read.lines.into_iter().map(|said| said.text).collect();
    resize::screen(&lines).map_err(|fault| (Verdict::Unmet, atomos_error::said(&fault)))
}

/// How a claim opens the person's apps in her overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// Each app's item in the dock clicked ([`dock`]).
    Dock,
    /// The start of each app's name that no other app's name starts a word
    /// with typed into the search, then Return ([`launcher::chosen`]).
    Search,
}

/// The person `uid` on `machine` as the claims that open apps need her:
/// her manager, and `drive`, the harness's keyboard and placing pointer,
/// opening in her session's overview each app of `apps` as `by` says --
/// clicking the dock item the dock shows on the screen `screen` reads of
/// her compositor ([`dock`]), or typing its name into the search --, each
/// window waited for `within`; handed to `measure` with those apps, the
/// devices taken away after. The dock's items, each app's way, and each
/// app not opened, are said beside what it records.
///
/// # Errors
///
/// The verdict and the sentence where nothing was measured: no person's
/// session, her manager not reached or her language not read, her screen
/// not known, no app to open, or a device not attached.
pub fn opened<'m, D: Typing + Placing>(
    machine: &'m Machine,
    (uid, apps, within): (u32, &[App], Duration),
    by: By,
    (mut drive, screen): (D, impl FnOnce(u32) -> Result<Screen, (Verdict, String)>),
    measure: impl FnOnce(&mut Person<Manager, Opener<'m, D>>, &[App]) -> Record,
) -> Result<Record, (Verdict, String)> {
    let Some(seen) = resize::person(machine) else {
        return Err((
            Verdict::Unmet,
            format!(
                "no process of a person's user runs {}: no session to open the apps in",
                session::COMPOSITOR
            ),
        ));
    };
    let invalid = |error: manager::Error| (Verdict::Invalid, atomos_error::said(&error));
    let mut units = Manager::of(machine, uid).map_err(invalid)?;
    // The person's manager's environment names her language; where it
    // names none, the machine's (`/etc/locale.conf`, read after it).
    let mut environment = units.environment().map_err(invalid)?;
    environment.extend(
        machine
            .text(LOCALE_CONF)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned),
    );
    let shown = screen(seen.pid)?;
    let (openings, mut beside) = match by {
        By::Dock => docked(machine, (&seen.home, &environment), apps, &shown),
        By::Search => searchable(machine, (&seen.home, &environment), apps),
    };
    let opening: Vec<App> = apps
        .iter()
        .filter(|app| openings.iter().any(|one| one.id == app.id))
        .map(|app| app.clone().helped(machine))
        .collect();
    if opening.is_empty() {
        beside.push(
            match by {
                By::Dock => "no app is in the dock: nothing is started",
                By::Search => "no app can be found by its name in the search: nothing is started",
            }
            .to_owned(),
        );
        return Err((Verdict::Invalid, beside.join("; ")));
    }
    let attached = drive
        .attach_keyboard()
        .map_err(|error| ("keyboard", error))
        .and_then(|_| {
            drive
                .attach_placing(shown.width, shown.height)
                .map_err(|error| ("placing pointer", error))
        });
    if let Err((device, error)) = attached {
        let detached = drive.detach();
        let verdict = if error.absent() && detached.is_ok() {
            Verdict::Unmet
        } else {
            Verdict::Invalid
        };
        return Err((
            verdict,
            format!(
                "the {device} was not attached: {}",
                atomos_error::said(&error)
            ),
        ));
    }
    let pid = seen.pid;
    let mut person = Person {
        units,
        launcher: Shell {
            machine,
            drive,
            windows: launcher::Journal::of(machine, within),
            front: Box::new(move || resize::standing(machine, pid, resize::ANSWER))
                as Box<dyn FnMut() -> Front + 'm>,
            clock: launcher::monotonic_us as fn() -> Result<i64, Errno>,
            openings,
            shown: overview::DOCK_SHOWN,
            empty: (
                i32::try_from(shown.width / 2).unwrap_or(i32::MAX),
                i32::try_from(shown.height / 2).unwrap_or(i32::MAX),
            ),
        },
    };
    let mut record = measure(&mut person, &opening);
    record.evidence.extend(beside);
    if let Err(error) = person.launcher.drive.detach() {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "the keyboard and the placing pointer were not taken away: {}",
            atomos_error::said(&error)
        ));
    }
    Ok(record)
}

/// Each app of `apps` with its place in the dock of the person at `home`
/// on `machine`, as her manager's `environment` and the screen `shown`
/// have it ([`dock`]); and what is said of it beside the record: the
/// dock's items, each app's place, and each app not opened.
fn docked(
    machine: &Machine,
    (home, environment): (&Path, &[String]),
    apps: &[App],
    shown: &Screen,
) -> (Vec<Opening>, Vec<String>) {
    let entries = launcher::names(machine, Some(home), launcher::locale(environment).as_ref());
    let (desktops, path) = (dock::desktops(environment), dock::path(environment));
    let items = dock::items(&entries, |entry| {
        dock::shown(machine, entry, &desktops, &path)
    });
    let (openings, unopened) = dock::placed(apps, &items, (shown.width, shown.height));
    let listed: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    let mut beside = vec![format!(
        "the dock on {} by {} logical pixels ({}): {}",
        shown.width,
        shown.height,
        shown.line,
        if listed.is_empty() {
            "no item".to_owned()
        } else {
            listed.join(", ")
        }
    )];
    beside.extend(
        openings
            .iter()
            .map(|one| format!("{} ({}) is opened by {}", one.id, one.name, one.way.how())),
    );
    beside.extend(unopened);
    (openings, beside)
}

/// Each app of `apps` opened by its name typed into the search of the
/// person at `home` in her language (`environment`), as
/// [`launcher::chosen`] chooses it among the apps the shell shows -- its
/// search lists those alone, as its dock does ([`dock::shown`]) --, and what
/// is said of it beside the record: each app's way, and each app not
/// opened.
fn searchable(
    machine: &Machine,
    (home, environment): (&Path, &[String]),
    apps: &[App],
) -> (Vec<Opening>, Vec<String>) {
    let (desktops, path) = (dock::desktops(environment), dock::path(environment));
    let entries: Vec<launcher::Named> =
        launcher::names(machine, Some(home), launcher::locale(environment).as_ref())
            .into_iter()
            .filter(|named| dock::shown(machine, &named.entry, &desktops, &path))
            .collect();
    let layout = machine
        .text(launcher::KEYBOARD)
        .ok()
        .and_then(|text| launcher::layout(&text));
    let letters = launcher::typable(layout.as_deref());
    let (openings, unopened) = launcher::chosen(apps, &entries, &letters);
    let mut beside = vec![format!(
        "the names are typed on the keyboard layout {}: {}",
        layout.as_deref().unwrap_or("not read"),
        letters.iter().collect::<String>()
    )];
    beside.extend(
        openings
            .iter()
            .map(|one| format!("{} ({}) is opened by {}", one.id, one.name, one.way.how())),
    );
    beside.extend(unopened);
    (openings, beside)
}

/// What a claim reads of one start ([`alone`]): what it begins right
/// before the start -- its recording, which hands the reading what it
/// needs -- and what it reads from the app's launch on, asking the
/// person's manager `U` what it needs besides.
pub trait Reading<U> {
    /// What the beginning hands the reading.
    type Begun;
    /// What the reading read.
    type Read;
    /// Why the reading refused the start.
    type Refusal;

    /// Begun right before the app's start.
    ///
    /// # Errors
    ///
    /// Its refusal, where it was not begun: nothing is started.
    fn begin(&mut self) -> Result<Self::Begun, Self::Refusal>;

    /// The start read from its launch on -- the moment it was asked, and
    /// the process that owns the app's name -- `units` the person's
    /// manager, before the app is stopped.
    ///
    /// # Errors
    ///
    /// Its refusal: the start is not judged.
    fn read(
        &mut self,
        begun: Self::Begun,
        units: &mut U,
        launched: Launched,
    ) -> Result<Self::Read, Self::Refusal>;
}

/// How long the rest of the machine may stall on memory during a start,
/// beyond the start's own stall, before the start is taken again, in
/// microseconds: 5 ms (the coordinator's word of 2026-12-29).
pub const OUTSIDE: u64 = 5_000;

/// How long tasks stalled on memory during a start, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stalls {
    /// The machine's: the time any task stalled (`/proc/pressure/memory`'s
    /// `some`).
    pub machine: u64,
    /// The start's own: each of its groups' (`memory.pressure`'s `some`)
    /// -- the app's units', the shells it opened and the compositor's,
    /// which draws its window -- summed.
    pub own: u64,
}

impl Stalls {
    /// The machine's stall beyond the start's own: at least as long as the
    /// rest of the machine stalled while none of the start's groups did.
    /// The kernel counts a time once however many tasks stall in it, so a
    /// stall of the rest's that falls within the start's own is not seen
    /// in it, and a stall two of the start's groups share is summed twice:
    /// what it says the rest stalled, the rest stalled at least.
    #[must_use]
    pub const fn outside(self) -> u64 {
        self.machine.saturating_sub(self.own)
    }
}

impl std::fmt::Display for Stalls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "stalled on memory: its own {} microseconds (its app's and the compositor's), the \
             machine's {}",
            self.own, self.machine
        )
    }
}

/// What one start of an app alone came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alone<T, E> {
    /// Read: what the claim read of it, and how long tasks stalled on
    /// memory meanwhile -- none where the kernel keeps no pressure stall
    /// information, so that a stall is not known.
    Read {
        /// What the claim read.
        read: T,
        /// How long tasks stalled on memory.
        stalls: Option<Stalls>,
    },
    /// The claim's reading refused it, as it says: not begun, and nothing
    /// started, or read and its unit stopped.
    Refused(E),
    /// It could not be measured, as said: the page cache not dropped, the
    /// manager not asked, the claim's recording not begun, or the start
    /// failed and what it started stopped.
    Unmeasured(String),
    /// It could not be stopped, as said: nothing more is started.
    Unstopped(String),
    /// It ran already when it was to be started -- the person's own, or
    /// one the person started -- or the person opened an app while it ran:
    /// hers is neither started nor stopped, what was read beside it is not
    /// judged, and nothing more is started.
    Occupied(String),
}

/// `app` started once in the person's `slice` on `machine` -- activated
/// by her launcher, its unit stopped by her manager, both `person` -- as
/// `cache` says, `reading` begun right before its start and read from its
/// launch on. Alone, as each look before its start and after its reading
/// says, or none of it is judged. The app's unit left running before it --
/// by a start of the run killed in its middle, or a search that started
/// the app to ask it -- is stopped through it first, and said in `said`
/// (the coordinator's word of 2026-12-29): the person's own apps were
/// refused when the claim began ([`unoccupied`]). The services the app
/// starts for itself ([`App::helpers`]) are the app's: their processes are
/// no app the person opened, and they are stopped with it, as is one of
/// them left running before; so are the shells a terminal app opened as it
/// started.
pub fn alone<P: Units + Launches, R: Reading<P>>(
    machine: &Machine,
    person: &mut P,
    (slice, app): (&str, &App),
    (cache, said): (Cache, &mut Vec<String>),
    reading: &mut R,
) -> Alone<R::Read, R::Refusal> {
    let ours = app.units();
    let opened = others(machine, slice, &ours);
    if !opened.is_empty() {
        return Alone::Occupied(format!(
            "the person opened an app (processes {opened:?} in {slice}): it is hers, not stopped"
        ));
    }
    for unit in &ours {
        match person.running(unit) {
            Ok(false) => {}
            Ok(true) => {
                if let Err(error) = person.stop(unit) {
                    return Alone::Unstopped(format!(
                        "{unit} ran before its start, and was not stopped: {}",
                        atomos_error::said(&error)
                    ));
                }
                said.push(format!(
                    "{unit} ran before its start, left by an earlier start or a search: stopped \
                     through its unit"
                ));
            }
            Err(error) => return Alone::Unmeasured(atomos_error::said(&error)),
        }
    }
    if cache == Cache::Cold
        && let Err(error) = machine.write(DROP_CACHES, "3\n")
    {
        return Alone::Unmeasured(atomos_error::said(&error));
    }
    let present = machine.names(&format!("{}{slice}", memory::CGROUP));
    let compositor = resize::person(machine).and_then(|seen| memory::group_of(machine, seen.pid));
    let own_before = own_stalls(machine, (slice, app), compositor.as_deref());
    let before = memory::stalled_on(machine);
    let begun = match reading.begin() {
        Ok(begun) => begun,
        Err(refusal) => return Alone::Refused(refusal),
    };
    let launched = match person.launched(&app.id) {
        Ok(launched) => launched,
        // A launch that failed may have left its unit running -- the bus
        // started it, and the app did not answer --: what was started is
        // stopped whatever became of its launch.
        Err(error) => {
            return match person.stop(&app.unit) {
                Ok(()) => Alone::Unmeasured(atomos_error::said(&error)),
                Err(stop) => Alone::Unstopped(format!(
                    "{}; and it was not stopped: {}",
                    atomos_error::said(&error),
                    atomos_error::said(&stop)
                )),
            };
        }
    };
    let measured = reading.read(begun, person, launched);
    let own: u64 = own_stalls(machine, (slice, app), compositor.as_deref())
        .iter()
        .map(|(group, after)| {
            let before = own_before
                .iter()
                .find(|(was, _)| was == group)
                .map_or(0, |(_, total)| *total);
            after.saturating_sub(before)
        })
        .sum();
    let stalls = before
        .zip(memory::stalled_on(machine))
        .map(|(before, after)| Stalls {
            machine: after.saturating_sub(before),
            own,
        });
    let opened = match ended(machine, person, (slice, app), &present) {
        Ok(opened) => opened,
        Err(unended) => return Alone::Unstopped(atomos_error::said(&unended)),
    };
    if !opened.is_empty() {
        return Alone::Occupied(format!(
            "the person opened an app while {} ran (processes {opened:?} in {slice}): what was \
             read is not of an app alone, and is not judged; hers is not stopped",
            app.unit
        ));
    }
    match measured {
        Ok(read) => Alone::Read { read, stalls },
        Err(refused) => Alone::Refused(refused),
    }
}

/// The stall totals of the groups whose stalls are `app`'s start's own on
/// `machine`, each read where it is there: its units' in the person's
/// `slice` -- the app's and its helpers' --, the shells a terminal opened
/// there, and the `compositor`'s group, where it was found.
fn own_stalls(
    machine: &Machine,
    (slice, app): (&str, &App),
    compositor: Option<&str>,
) -> Vec<(String, u64)> {
    let shells: Vec<String> = machine
        .names(&format!("{}{slice}", memory::CGROUP))
        .into_iter()
        .filter(|unit| atomos_peer::unit::is_terminal(unit))
        .collect();
    app.units()
        .into_iter()
        .chain(shells.iter().map(String::as_str))
        .map(|unit| format!("{slice}/{unit}"))
        .chain(compositor.map(str::to_owned))
        .filter_map(|group| {
            let total = memory::group_stalled_on(machine, &group)?;
            Some((group, total))
        })
        .collect()
}

atomos_error::error! {
    /// What of a start was not stopped after it ([`ended`]).
    #[derive(Debug)]
    pub enum Unended {
        /// A shell the app opened as it started.
        #[error("{unit}, which {app} opened, was not stopped")]
        Shell {
            /// The shell's unit.
            unit: String,
            /// The app's unit.
            app: String,
            /// The manager's refusal.
            #[source]
            source: Box<manager::Error>,
        },
        /// The app's own unit.
        #[error(transparent)]
        App(Box<manager::Error>),
        /// A service the app started for itself.
        #[error("{unit}, which {app} started, was not stopped")]
        Helper {
            /// The helper's unit.
            unit: String,
            /// The app's unit.
            app: String,
            /// The manager's refusal.
            #[source]
            source: Box<manager::Error>,
        },
    }
}

/// `app`'s start in the person's `slice` on `machine` ended by `person`,
/// her manager: the processes of an app she opened meanwhile -- in her
/// slice, of no unit of the app's own, nor of a shell the app opened as it
/// started, none of `present`, the units before it --, once the app's
/// shells, its unit and its helpers are stopped.
///
/// # Errors
///
/// [`Unended`]: what was not stopped.
pub fn ended<P: Units>(
    machine: &Machine,
    person: &mut P,
    (slice, app): (&str, &App),
    present: &[String],
) -> Result<Vec<u32>, Unended> {
    let ours = app.units();
    // The shells a terminal app opened as it started -- the Console's
    // first tab, a unit its host starts in the person's apps
    // (`atomos_peer::unit::is_terminal`) -- are the app's: none ran before
    // it, and they end before it, so that no tab of it outlives the start.
    let shells: Vec<String> = machine
        .names(&format!("{}{slice}", memory::CGROUP))
        .into_iter()
        .filter(|unit| atomos_peer::unit::is_terminal(unit) && !present.contains(unit))
        .collect();
    // An app the person opened while this one ran shares its pages: what
    // was read is not of an app alone.
    let theirs: Vec<&str> = ours
        .iter()
        .copied()
        .chain(shells.iter().map(String::as_str))
        .collect();
    let opened = others(machine, slice, &theirs);
    for shell in &shells {
        if let Err(error) = person
            .running(shell)
            .and_then(|running| if running { person.stop(shell) } else { Ok(()) })
        {
            return Err(Unended::Shell {
                unit: shell.clone(),
                app: app.unit.clone(),
                source: Box::new(error),
            });
        }
    }
    person
        .stop(&app.unit)
        .map_err(|error| Unended::App(Box::new(error)))?;
    // The services the app started for itself end with it: a warm start
    // after finds them as the person would, a cold one does not.
    for helper in &app.helpers {
        if let Err(error) = person
            .running(helper)
            .and_then(|running| if running { person.stop(helper) } else { Ok(()) })
        {
            return Err(Unended::Helper {
                unit: helper.clone(),
                app: app.unit.clone(),
                source: Box::new(error),
            });
        }
    }
    Ok(opened)
}

/// Whether `unit`, a unit of the person's apps' slice, is an app or a
/// shell she may have opened: an app's by systemd's convention
/// (`atomos_app_id::app_named`), or a shell a terminal started
/// (`atomos_peer::unit::is_terminal`). Every other unit there is a service
/// of her session the bus started for an app -- dconf's, which System
/// Settings has started on a laptop (2026-12-29) --: no app she opened,
/// and not the claim's to stop.
#[must_use]
pub fn is_app_or_shell(unit: &str) -> bool {
    atomos_app_id::app_named(unit).is_some() || atomos_peer::unit::is_terminal(unit)
}

/// The processes of the person's apps and shells in her `slice`
/// ([`is_app_or_shell`]) but those of `ours`, the units of the app the
/// claim started and of the services it started for itself: the apps she
/// opened, by their units' groups.
fn others(machine: &Machine, slice: &str, ours: &[&str]) -> Vec<u32> {
    machine
        .names(&format!("{}{slice}", memory::CGROUP))
        .into_iter()
        .filter(|unit| is_app_or_shell(unit) && !ours.contains(&unit.as_str()))
        .flat_map(|unit| memory::processes(machine, &format!("{slice}/{unit}")))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use super::{Alone, App, Cache, Reading, alone, opened, screen_of};
    use crate::claims::resize::{Front, Screen};
    use crate::injection::{self, Drive, Placing, Typing};
    use crate::launcher::Launches;
    use crate::machine::Machine;
    use crate::manager::tests::{Played, played};
    use crate::manager::{Spawns, Units};
    use crate::record::{Record, Verdict};
    use crate::session::COMPOSITOR;

    /// What [`Keys`] refuses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Refused {
        /// The keyboard, as no compositor takes it.
        Keyboard,
        /// The keyboard, as broken.
        Broken,
        /// The placing pointer.
        Placing,
        /// Taking the devices away.
        Detach,
    }

    /// A keyboard and a placing pointer that attach, or are refused -- as
    /// no compositor takes them, or as broken --, and are taken away, or
    /// not.
    #[derive(Debug, Default)]
    pub(crate) struct Keys {
        refused: Option<Refused>,
    }

    impl Keys {
        /// Devices that refuse `refused`.
        const fn refusing(refused: Refused) -> Self {
            Self {
                refused: Some(refused),
            }
        }
    }

    impl Drive for Keys {
        fn detach(&mut self) -> Result<(), injection::Error> {
            if self.refused == Some(Refused::Detach) {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }

        fn pause(&mut self, _: Duration) {}
    }

    impl Typing for Keys {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            if self.refused == Some(Refused::Broken) {
                return Err(injection::Error::Detached);
            }
            if self.refused == Some(Refused::Keyboard) {
                return Err(injection::Error::Unread {
                    node: "/dev/input/event9".to_owned(),
                    bound: Duration::ZERO,
                });
            }
            Ok("/dev/input/event9".to_owned())
        }

        fn press(&mut self, _: u16, _: bool) -> Result<(), injection::Error> {
            Ok(())
        }
    }

    impl Placing for Keys {
        fn attach_placing(&mut self, _: u32, _: u32) -> Result<String, injection::Error> {
            if self.refused == Some(Refused::Placing) {
                return Err(injection::Error::Detached);
            }
            Ok("/dev/input/event10".to_owned())
        }

        fn place(&mut self, _: i32, _: i32) -> Result<(), injection::Error> {
            Ok(())
        }

        fn hold(&mut self, _: bool) -> Result<(), injection::Error> {
            Ok(())
        }
    }

    /// The screen a test's compositor shows: 1280 by 800 logical pixels.
    pub(crate) fn panel() -> Screen {
        Screen {
            connector: "Virtual-1".to_owned(),
            width: 1280,
            height: 800,
            refresh_millihertz: 60_000,
            line: "Virtual-1: a monitor made up, 1280x800 at 60.000 Hz, scale 1".to_owned(),
        }
    }

    /// The screen a test's compositor shows, read as [`super::screen_of`]
    /// reads it.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the screen's seam, whose reading may fail"
    )]
    pub(crate) fn shown(_: u32) -> Result<Screen, (Verdict, String)> {
        Ok(panel())
    }

    fn lay(machine: &Machine, path: &str, text: &str) {
        let path = machine.path(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }

    /// `machine` with the person 1000's session: her compositor, process
    /// 77, with its user, its group and its home.
    pub(crate) fn seen(machine: &Machine) {
        lay(
            machine,
            "/proc/77/cgroup",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        );
        std::os::unix::fs::symlink(COMPOSITOR, machine.path("/proc/77/exe")).expect("linked");
        lay(
            machine,
            "/proc/77/status",
            "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
        );
        lay(machine, "/proc/77/environ", "HOME=/home/p\0");
    }

    fn app(name: &str) -> App {
        let id = format!("org.example.{name}");
        App {
            name: name.to_lowercase(),
            unit: atomos_app_id::app_unit(&id),
            id,
            program: format!("/usr/bin/{}", name.to_lowercase()),
            needs: Vec::new(),
            helpers: Vec::new(),
        }
    }

    /// What `opened` came to on `machine`, its measure recording what it
    /// was handed.
    fn opening(
        machine: &Machine,
        by: super::By,
        hands: (Keys, impl FnOnce(u32) -> Result<Screen, (Verdict, String)>),
    ) -> Result<Record, (Verdict, String)> {
        opened(
            machine,
            (1000, &[app("One"), app("Two")], Duration::ZERO),
            by,
            hands,
            |person, apps| {
                assert_eq!(apps, [app("One")]);
                assert!(person.running(&apps[0].unit).is_ok());
                assert_eq!(person.spawned(&apps[0].unit).ok(), Some(1_234_500_000));
                assert!(person.stop(&apps[0].unit).is_ok());
                assert!(matches!((person.launcher.front)(), Front::Unknown(_)));
                assert!(person.launcher.drive.press(1, true).is_ok());
                assert!(person.launcher.drive.place(1, 1).is_ok());
                assert!(person.launcher.drive.hold(true).is_ok());
                person.launcher.drive.pause(Duration::ZERO);
                assert!(
                    person
                        .launched("org.example.Two")
                        .is_err_and(|error| error.to_string().contains("no way to be opened"))
                );
                Record {
                    claim: "app-starts".to_owned(),
                    requirements: Vec::new(),
                    verdict: Verdict::Held,
                    measures: Vec::new(),
                    evidence: vec!["measured".to_owned()],
                }
            },
        )
    }

    /// Verifies: the person's apps are opened only in her session, through
    /// her manager, each app with a safe name typed and the others said,
    /// the keyboard attached before and taken away after; what fails before
    /// measures nothing and says why. Technique: state transition (no
    /// session, no manager, no entry, a keyboard refused, one not taken
    /// away). Oracle: specification -- the coordinator's way of 2026-12-29.
    #[test]
    fn the_person_s_apps_are_opened_by_her_dock_or_nothing_is_measured() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert!(
            opening(&machine, super::By::Dock, (Keys::default(), shown))
                .is_err_and(|(verdict, why)| verdict == Verdict::Unmet
                    && why.starts_with("no process of a person's user runs"))
        );
        seen(&machine);
        assert!(
            opening(&machine, super::By::Dock, (Keys::default(), shown))
                .is_err_and(|(verdict, why)| verdict == Verdict::Invalid
                    && why.starts_with("the person's manager at"))
        );
        let dock = "the dock on 1280 by 800 logical pixels (Virtual-1: a monitor made up, \
                    1280x800 at 60.000 Hz, scale 1)";
        assert_eq!(
            served(&machine, Keys::default()),
            Err((
                Verdict::Invalid,
                format!(
                    "{dock}: no item; one: not measured, no item in the dock (no desktop entry \
                     org.example.One.desktop the shell shows); two: not measured, no item in \
                     the dock (no desktop entry org.example.Two.desktop the shell shows); no app \
                     is in the dock: nothing is started"
                )
            ))
        );
        lay(
            &machine,
            "/usr/share/applications/org.example.One.desktop",
            "[Desktop Entry]\nType=Application\nName=One\nExec=one\nDBusActivatable=true\n",
        );
        assert!(
            served(&machine, Keys::refusing(Refused::Keyboard))
                .is_err_and(|(verdict, why)| verdict == Verdict::Unmet
                    && why.starts_with("the keyboard was not attached: "))
        );
        assert_eq!(
            served(&machine, Keys::refusing(Refused::Broken)),
            Err((
                Verdict::Invalid,
                "the keyboard was not attached: no device is attached".to_owned()
            ))
        );
        assert_eq!(
            served(&machine, Keys::refusing(Refused::Placing)),
            Err((
                Verdict::Invalid,
                "the placing pointer was not attached: no device is attached".to_owned()
            ))
        );
        let manager = played(&machine, Played::Running);
        let unshown = |_: u32| -> Result<Screen, (Verdict, String)> {
            Err((Verdict::Unmet, "no monitor".to_owned()))
        };
        assert_eq!(
            opening(&machine, super::By::Dock, (Keys::default(), unshown)),
            Err((Verdict::Unmet, "no monitor".to_owned()))
        );
        manager.join().expect("played");
        std::fs::remove_file(machine.path(&crate::manager::private(1000))).expect("removed");
        let record = served(&machine, Keys::default()).expect("measured");
        assert_eq!(record.verdict, Verdict::Held);
        let record = served(&machine, Keys::refusing(Refused::Detach)).expect("measured");
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "measured".to_owned(),
                format!("{dock}: One"),
                "org.example.One (One) is opened by its dock item at 640, 746".to_owned(),
                "two: not measured, no item in the dock (no desktop entry \
                 org.example.Two.desktop the shell shows)"
                    .to_owned(),
                "the keyboard and the placing pointer were not taken away: no device is \
                 attached"
                    .to_owned(),
            ]
        );
    }

    /// Verifies: the person's apps are opened by their names typed into
    /// the search, of the letters her keyboard's layout types, among the
    /// apps the shell shows; none shown, nothing is started. Technique:
    /// state transition. Oracle: specification -- the coordinator's word of
    /// 2026-12-29 (the search's figure).
    #[test]
    fn the_person_s_apps_are_opened_by_their_names_through_the_search() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        seen(&machine);
        assert_eq!(
            served_by(&machine, super::By::Search, Keys::default()),
            Err((
                Verdict::Invalid,
                "the names are typed on the keyboard layout not read: bcdefghijklnoprstuvx; \
                 one: not measured, no desktop entry org.example.One.desktop; two: not \
                 measured, no desktop entry org.example.Two.desktop; no app can be found by its \
                 name in the search: nothing is started"
                    .to_owned()
            ))
        );
        lay(
            &machine,
            "/usr/share/applications/org.example.One.desktop",
            "[Desktop Entry]\nType=Application\nName=One\nExec=one\nDBusActivatable=true\n",
        );
        lay(&machine, "/etc/default/keyboard", "XKBLAYOUT=\"us\"\n");
        let record = served_by(&machine, super::By::Search, Keys::default()).expect("measured");
        assert_eq!(
            record.evidence[1..],
            [
                "the names are typed on the keyboard layout us: abcdefghijklmnopqrstuvwxyz"
                    .to_owned(),
                "org.example.One (One) is opened by typing o into the search".to_owned(),
                "two: not measured, no desktop entry org.example.Two.desktop".to_owned(),
            ]
        );
    }

    /// What [`opening`] came to on `machine` with `keys`, the person's
    /// manager served for it and its socket taken away after.
    fn served(machine: &Machine, keys: Keys) -> Result<Record, (Verdict, String)> {
        served_by(machine, super::By::Dock, keys)
    }

    /// What [`opening`] came to on `machine` with `keys`, opening `by`, the
    /// person's manager served for it and its socket taken away after.
    fn served_by(
        machine: &Machine,
        by: super::By,
        keys: Keys,
    ) -> Result<Record, (Verdict, String)> {
        let manager = played(machine, Played::Running);
        let came = opening(machine, by, (keys, shown));
        manager.join().expect("played");
        std::fs::remove_file(machine.path(&crate::manager::private(1000))).expect("removed");
        came
    }

    /// Verifies: the screen is the compositor's last introduction of a
    /// monitor in the journal: one read, none said unmet, a journal not
    /// read invalid. Technique: partition. Oracle: specification -- the
    /// compositor's introduction line (`kms::plan::introduction`).
    #[test]
    fn the_screen_is_the_compositor_s_introduction_of_its_monitor() {
        let (_directory, machine) = crate::claims::resize::tests::journalled(
            atomos_testkit::journal_files::MONITOR,
            "Virtual-1: ",
        );
        let pid = crate::claims::resize::person(&machine)
            .expect("a person")
            .pid;
        let screen = screen_of(&machine, pid).expect("a screen");
        assert_eq!(screen.connector, "Virtual-1");
        assert!(screen.width > 0 && screen.height > 0);
        let (_directory, machine) =
            crate::claims::resize::tests::journalled(atomos_testkit::journal_files::ARCHIVED, "");
        let pid = crate::claims::resize::person(&machine)
            .expect("a person")
            .pid;
        assert!(screen_of(&machine, pid).is_err_and(|(verdict, _)| verdict == Verdict::Unmet));
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert!(screen_of(&machine, 77).is_err_and(|(verdict, _)| verdict == Verdict::Invalid));
        assert_eq!(shown(0), Ok(panel()));
    }

    /// The person's manager and launcher as [`alone`] asks them: whether
    /// each unit runs, in turn as `answers` say and running after them, and
    /// the stop of the count `refused` refused; every call noted.
    #[derive(Debug, Default)]
    struct Left {
        answers: Vec<bool>,
        refused: Option<usize>,
        stops: usize,
        calls: Vec<String>,
        /// The processes file of a unit its launch lays, the app's shell.
        opens: Option<std::path::PathBuf>,
    }

    impl Units for Left {
        fn running(&mut self, unit: &str) -> Result<bool, crate::manager::Error> {
            self.calls.push(format!("running {unit}"));
            if self.answers.is_empty() {
                return Ok(true);
            }
            Ok(self.answers.remove(0))
        }

        fn stop(&mut self, unit: &str) -> Result<(), crate::manager::Error> {
            self.calls.push(format!("stop {unit}"));
            self.stops += 1;
            if self.refused == Some(self.stops) {
                return Err(crate::manager::Error::Unended {
                    unit: unit.to_owned(),
                });
            }
            Ok(())
        }
    }

    impl Launches for Left {
        fn launched(
            &mut self,
            name: &str,
        ) -> Result<crate::launcher::Launched, crate::launcher::Error> {
            self.calls.push(format!("launched {name}"));
            if let Some(procs) = &self.opens {
                std::fs::create_dir_all(procs.parent().expect("its unit"))
                    .expect("the shell's unit");
                std::fs::write(procs, "4003\n").expect("the shell's process");
            }
            Ok(crate::launcher::Launched {
                requested_us: 1,
                pid: 4001,
            })
        }
    }

    /// A reading that reads nothing.
    struct Nothing;

    impl Reading<Left> for Nothing {
        type Begun = ();
        type Read = ();
        type Refusal = ();

        fn begin(&mut self) -> Result<(), ()> {
            Ok(())
        }

        fn read(&mut self, (): (), _: &mut Left, _: crate::launcher::Launched) -> Result<(), ()> {
            Ok(())
        }
    }

    /// Verifies: an app's unit left running before its start is stopped
    /// through it and said, and the start goes on; one that will not stop
    /// starts nothing and says why. Technique: partition. Oracle:
    /// specification -- the coordinator's word of 2026-12-29.
    #[test]
    fn an_app_s_unit_left_running_is_stopped_and_said_before_its_start() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let one = app("One");
        let mut person = Left::default();
        let mut said = Vec::new();
        let came = alone(
            &machine,
            &mut person,
            ("app.slice", &one),
            (Cache::Warm, &mut said),
            &mut Nothing,
        );
        assert!(matches!(came, Alone::Read { read: (), .. }), "{came:?}");
        assert_eq!(
            said,
            [format!(
                "{} ran before its start, left by an earlier start or a search: stopped through \
                 its unit",
                one.unit
            )]
        );
        assert_eq!(
            person.calls,
            [
                format!("running {}", one.unit),
                format!("stop {}", one.unit),
                "launched org.example.One".to_owned(),
                format!("stop {}", one.unit),
            ]
        );
        let mut person = Left {
            refused: Some(1),
            ..Left::default()
        };
        let mut said = Vec::new();
        let came = alone(
            &machine,
            &mut person,
            ("app.slice", &one),
            (Cache::Warm, &mut said),
            &mut Nothing,
        );
        assert!(
            matches!(&came, Alone::Unstopped(why) if why.starts_with(&format!(
                "{} ran before its start, and was not stopped: ",
                one.unit
            ))),
            "{came:?}"
        );
        assert_eq!(said, Vec::<String>::new());
    }

    /// Verifies: an app's helpers are the services the table says it
    /// needs, their units named by their activation files on the machine;
    /// their processes are the app's, never the person's, and they are
    /// stopped after its start. Technique: partition (the Console with its
    /// host; a file missing, one naming no unit). Oracle: specification --
    /// atomos's table of programs (`needs`), the D-Bus activation file's
    /// `SystemdService`; a guest's Console, whose host the claim took for
    /// the person's app (2026-12-29).
    #[test]
    fn an_app_s_helpers_are_its_own_and_end_with_it() {
        let console = super::kit()
            .into_iter()
            .find(|app| app.id.ends_with(".Console"))
            .expect("the Console");
        let host = "/usr/share/dbus-1/services/de.ts13.atomos.ConsoleHost.service";
        assert_eq!(console.needs, [host]);
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(
            console.clone().helped(&machine).helpers,
            Vec::<String>::new()
        );
        lay(&machine, host, "[D-BUS Service]\nName=x\n");
        assert_eq!(
            console.clone().helped(&machine).helpers,
            Vec::<String>::new()
        );
        lay(
            &machine,
            host,
            "[D-BUS Service]\nName=x\nSystemdService=atomos-console-host.service\n",
        );
        let helped = console.helped(&machine);
        assert_eq!(helped.helpers, ["atomos-console-host.service"]);
        // The host's shell runs in the person's apps: the app's own.
        lay(
            &machine,
            "/sys/fs/cgroup/app.slice/atomos-console-host.service/cgroup.procs",
            "4002\n",
        );
        let mut person = Left::default();
        let mut said = Vec::new();
        let came = alone(
            &machine,
            &mut person,
            ("/app.slice", &helped),
            (Cache::Warm, &mut said),
            &mut Nothing,
        );
        assert!(matches!(came, Alone::Read { read: (), .. }), "{came:?}");
        let unit = helped.unit.clone();
        assert_eq!(
            person.calls,
            [
                format!("running {unit}"),
                format!("stop {unit}"),
                "running atomos-console-host.service".to_owned(),
                "stop atomos-console-host.service".to_owned(),
                "launched de.ts13.atomos.Console".to_owned(),
                format!("stop {unit}"),
                "running atomos-console-host.service".to_owned(),
                "stop atomos-console-host.service".to_owned(),
            ]
        );
        assert_eq!(said.len(), 2);
        let started = |person: &mut Left| {
            let mut said = Vec::new();
            alone(
                &machine,
                person,
                ("/app.slice", &helped),
                (Cache::Warm, &mut said),
                &mut Nothing,
            )
        };
        // Nothing left before, the host not running after.
        let mut person = Left {
            answers: vec![false, false, false],
            ..Left::default()
        };
        assert!(matches!(started(&mut person), Alone::Read { .. }));
        assert_eq!(
            person.calls,
            [
                format!("running {unit}"),
                "running atomos-console-host.service".to_owned(),
                "launched de.ts13.atomos.Console".to_owned(),
                format!("stop {unit}"),
                "running atomos-console-host.service".to_owned(),
            ]
        );
        // The host's stop refused after the start.
        let mut person = Left {
            answers: vec![false, false, true],
            refused: Some(2),
            ..Left::default()
        };
        let came = started(&mut person);
        assert!(
            matches!(&came, Alone::Unstopped(why) if why.starts_with(&format!(
                "atomos-console-host.service, which {unit} started, was not stopped: "
            ))),
            "{came:?}"
        );
    }

    /// Verifies: the shells a terminal app opened as it started are its
    /// own, never an app the person opened, and are stopped before it; a
    /// shell that will not stop says so; a shell that ran before the start
    /// is the person's. Technique: partition. Oracle: specification --
    /// `atomos_peer::unit::is_terminal`; a guest's Console, whose first
    /// tab the claim took for the person's app (2026-12-29, run 8).
    #[test]
    fn the_shells_a_terminal_app_opens_are_its_own_and_end_before_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let console = app("Console");
        let unit = console.unit.clone();
        let shell = format!(
            "{}{}.service",
            atomos_peer::unit::TERMINAL_PREFIX,
            "0f".repeat(16)
        );
        let procs = machine.path(&format!("/sys/fs/cgroup/app.slice/{shell}/cgroup.procs"));
        let started = |person: &mut Left| {
            let mut said = Vec::new();
            alone(
                &machine,
                person,
                ("/app.slice", &console),
                (Cache::Warm, &mut said),
                &mut Nothing,
            )
        };
        let mut person = Left {
            answers: vec![false, true],
            opens: Some(procs.clone()),
            ..Left::default()
        };
        assert!(matches!(started(&mut person), Alone::Read { .. }));
        assert_eq!(
            person.calls,
            [
                format!("running {unit}"),
                "launched org.example.Console".to_owned(),
                format!("running {shell}"),
                format!("stop {shell}"),
                format!("stop {unit}"),
            ]
        );
        // Ran before the start: the person's.
        let mut person = Left {
            answers: vec![false],
            ..Left::default()
        };
        assert!(matches!(started(&mut person), Alone::Occupied(_)));
        std::fs::remove_dir_all(procs.parent().expect("its unit")).expect("removed");
        let mut person = Left {
            answers: vec![false, true],
            refused: Some(1),
            opens: Some(procs),
            ..Left::default()
        };
        let came = started(&mut person);
        assert!(
            matches!(&came, Alone::Unstopped(why) if why.starts_with(&format!(
                "{shell}, which {unit} opened, was not stopped: "
            ))),
            "{came:?}"
        );
    }

    /// Verifies: a service of the person's session in her apps' slice --
    /// one an app had the bus start, dconf's -- is no app she opened: a
    /// start that starts it, and one beside it, is the app's alone, the
    /// claim begins beside it, and it is not stopped; an app's unit there
    /// is hers. Technique: partition (started during the start, running
    /// before one, an app's unit, a shell's). Oracle: specification --
    /// systemd's naming of an app's unit (`atomos_app_id::app_named`);
    /// a laptop's System Settings, whose dconf the claim took for the
    /// person's app (2026-12-29).
    #[test]
    fn a_session_service_beside_the_apps_is_no_app_the_person_opened() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let settings = app("SystemSettings");
        let unit = settings.unit.clone();
        let dconf = machine.path("/sys/fs/cgroup/app.slice/dconf.service/cgroup.procs");
        let started = |person: &mut Left| {
            let mut said = Vec::new();
            alone(
                &machine,
                person,
                ("/app.slice", &settings),
                (Cache::Warm, &mut said),
                &mut Nothing,
            )
        };
        let mut person = Left {
            answers: vec![false],
            opens: Some(dconf.clone()),
            ..Left::default()
        };
        assert!(matches!(started(&mut person), Alone::Read { .. }));
        assert_eq!(
            person.calls,
            [
                format!("running {unit}"),
                "launched org.example.SystemSettings".to_owned(),
                format!("stop {unit}"),
            ]
        );
        assert!(dconf.exists());
        let mut person = Left {
            answers: vec![false],
            ..Left::default()
        };
        assert!(matches!(started(&mut person), Alone::Read { .. }));
        let mut person = Left {
            answers: vec![false],
            ..Left::default()
        };
        assert!(
            super::unoccupied(
                &machine,
                &mut person,
                "/app.slice",
                std::slice::from_ref(&settings)
            )
            .is_ok()
        );
        lay(
            &machine,
            "/sys/fs/cgroup/app.slice/app-org.example.Hers.service/cgroup.procs",
            "4004\n",
        );
        let mut person = Left {
            answers: vec![false],
            ..Left::default()
        };
        assert!(
            matches!(started(&mut person), Alone::Occupied(why) if why.contains("[4004]")),
            "{:?}",
            person.calls
        );
        assert!(super::is_app_or_shell(&format!(
            "{}{}.service",
            atomos_peer::unit::TERMINAL_PREFIX,
            "0f".repeat(16)
        )));
        assert!(!super::is_app_or_shell("dconf.service"));
    }
}
