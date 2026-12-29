// SPDX-License-Identifier: Apache-2.0

//! `app-searches`: five apps of the kit opened as a person opens them by
//! name -- Super, the start of the app's name typed into the overview's
//! search, Return ([`crate::launcher`], [`crate::starts::By::Search`]) --,
//! and what the search did before Return: the coordinator's second figure
//! of 2026-12-29, beside `app-starts`' cold and warm starts by the dock.
//!
//! The search asks the apps that answer searches as the name is typed --
//! the Calculator, the Clocks, the Settings among them --, and the person's
//! manager starts each as it is asked: an app may run before its Return,
//! started by the search, and others with it. **Each start says** when the
//! app's own unit's main process was spawned against the moment Return was
//! pressed -- "started by the search N ms before Return", or after it --,
//! its first frame from Return (the compositor's journal entry, as
//! `app-starts` reads it), and every other unit in the person's apps that
//! the search started meanwhile, named with its own spawn. The app's own
//! units are stopped before each start and after it, so that each start
//! begins with no process of it; **the other providers are never stopped**:
//! they stay as the search left them, as they would for the person. No
//! start is cold: the page cache is left as it is.
//!
//! **The apps** ([`APPS`]): the Console, Files, the Calculator, the Clocks
//! and the Text Editor -- each started [`COUNTED`] times by default
//! (`--samples`, at most [`MOST_COUNTED`]), a start whose window or spawn
//! was not read taken again, at most twice as many. Per app the medians,
//! by `atomos_statistics`' one definition.
//!
//! **The claim is a measurement**: no bound. A person's app running when
//! it begins leaves it unmet; an app short of its starts, or a unit that
//! could not be stopped, makes it invalid.

use std::fmt::{self, Write as _};

use atomos_frametrace::suites::ms;
use atomos_statistics::Sample;

use super::app_starts::{Journal, PRESENTED_WITHIN, Presentations};
use super::resize::Screen;
use crate::command::Settings;
use crate::injection::{Hardware, Placing, Typing};
use crate::input::Uinput;
use crate::launcher::{Launched, Launches};
use crate::machine::Machine;
use crate::manager::{Spawns, Units};
use crate::memory;
use crate::pace::Wall;
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;
use crate::starts::{self, App, By, Occupied, apps_slice, kit};

/// The claim's word.
pub const CLAIM: &str = "app-searches";

/// What the claim measures: the start of an app (R16.3, SE-3) the way the
/// person opens it by name (roadmap M0.631).
pub const REQUIREMENTS: [&str; 3] = ["R16.3", "SE-3", "M0.631"];

/// The apps opened through the search, by their IDs: the coordinator's
/// five of 2026-12-29.
pub const APPS: [&str; 5] = [
    "de.ts13.atomos.Console",
    "de.ts13.atomos.Files",
    "de.ts13.atomos.Calculator",
    "de.ts13.atomos.Clocks",
    "de.ts13.atomos.TextEditor",
];

/// The starts counted of each app where `--samples` says none.
pub const COUNTED: usize = 5;

/// The most starts counted of each app.
pub const MOST_COUNTED: usize = 15;

/// The starts counted of each app that `settings` asks: `--samples`,
/// [`COUNTED`] by default, one to [`MOST_COUNTED`].
#[must_use]
pub fn wanted(settings: &Settings) -> usize {
    settings
        .samples
        .map_or(COUNTED, |samples| {
            usize::try_from(samples).unwrap_or(MOST_COUNTED)
        })
        .clamp(1, MOST_COUNTED)
}

/// `us` microseconds before Return said: after it where negative.
fn when(us: i64) -> String {
    if us < 0 {
        format!("{} after Return", ms(Some(-us)))
    } else {
        format!("{} before Return", ms(Some(us)))
    }
}

/// One start through the search, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Searched {
    /// How long before Return the app's own main process was spawned, in
    /// microseconds: negative where after it.
    pub before_us: i64,
    /// From Return to the app's first frame, in microseconds.
    pub frame_us: i64,
    /// The other units the search started meanwhile, each with when.
    pub providers: Vec<String>,
}

impl fmt::Display for Searched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let by = if self.before_us >= 0 {
            "by the search "
        } else {
            ""
        };
        let others = if self.providers.is_empty() {
            "no other app started during the search".to_owned()
        } else {
            format!("started during the search: {}", self.providers.join(", "))
        };
        write!(
            f,
            "started {by}{}; its first frame {} after Return; {others}",
            when(self.before_us),
            ms(Some(self.frame_us))
        )
    }
}

/// What one start came to where it was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// Not counted, as said: taken again.
    Again(String),
    /// Nothing more is started, as said: a unit not stopped, or the
    /// manager not answering.
    Halt(String),
}

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    let drive = Hardware::new(machine, Uinput::of(machine), Wall);
    asked(
        machine,
        settings,
        (drive, |pid| starts::screen_of(machine, pid)),
    )
}

/// The claim asked of `machine`: the person's apps of [`APPS`] opened by
/// their names by `hands` -- the harness's keyboard and placing pointer,
/// and the reading of her screen ([`starts::opened`]).
fn asked(
    machine: &Machine,
    settings: &Settings,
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
    let apps: Vec<App> = kit()
        .into_iter()
        .filter(|app| APPS.contains(&app.id.as_str()))
        .collect();
    starts::opened(
        machine,
        (uid, &apps, PRESENTED_WITHIN),
        By::Search,
        hands,
        |person, apps| {
            let mut session = Journal::of(machine, PRESENTED_WITHIN);
            searched(
                machine,
                (uid, apps),
                (person, &mut session),
                wanted(settings),
            )
        },
    )
    .unwrap_or_else(|(verdict, why)| record(verdict, Vec::new(), vec![why]))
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

/// `app` started once through the search in the person's `slice` on
/// `machine` by `person` -- her manager and launcher --, its first frame
/// heard by `session`: its own units stopped before, read, and stopped
/// after; the other units the search started left running.
///
/// # Errors
///
/// [`Unread`]: the start not read, or nothing more to start.
pub fn once<U: Spawns + Launches, P: Presentations>(
    machine: &Machine,
    (person, session): (&mut U, &mut P),
    (slice, app): (&str, &App),
) -> Result<Searched, Unread> {
    for unit in app.units() {
        let stopped = person
            .running(unit)
            .and_then(|running| if running { person.stop(unit) } else { Ok(()) });
        if let Err(error) = stopped {
            return Err(Unread::Halt(format!(
                "{unit} was not stopped before its start: {}",
                atomos_error::said(&error)
            )));
        }
    }
    let present = machine.names(&format!("{}{slice}", memory::CGROUP));
    let listening = session.listen();
    let read = person
        .launched(&app.id)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|Launched { requested_us, pid }| {
            let frame = session
                .presented(listening, pid)
                .map_err(|error| atomos_error::said(&error))?;
            let spawned = person
                .spawned(&app.unit)
                .map_err(|error| atomos_error::said(&error))?;
            let ours = app.units();
            let providers = machine
                .names(&format!("{}{slice}", memory::CGROUP))
                .into_iter()
                .filter(|unit| {
                    atomos_peer::unit::app_named(unit).is_some()
                        && !present.contains(unit)
                        && !ours.contains(&unit.as_str())
                })
                .map(|unit| match person.spawned(&unit) {
                    Ok(at) => format!(
                        "{unit} ({})",
                        when(requested_us - i64::try_from(at).unwrap_or(i64::MAX))
                    ),
                    Err(error) => format!("{unit} ({})", atomos_error::said(&error)),
                })
                .collect();
            Ok(Searched {
                before_us: requested_us - i64::try_from(spawned).unwrap_or(i64::MAX),
                frame_us: frame.at_us - requested_us,
                providers,
            })
        });
    starts::ended(machine, person, (slice, app), &present)
        .map_err(|unended| Unread::Halt(atomos_error::said(&unended)))?;
    read.map_err(Unread::Again)
}

/// Every app of `apps` -- the person `uid`'s -- started through the search
/// on `machine` by `person` until it counted `wanted` starts or took twice
/// as many, each start's first frame heard by `session` ([`once`]); and
/// said. Nothing is started where an app of the person runs.
pub fn searched<U: Spawns + Launches, P: Presentations>(
    machine: &Machine,
    (uid, apps): (u32, &[App]),
    (person, session): (&mut U, &mut P),
    wanted: usize,
) -> Record {
    let slice = apps_slice(uid);
    match starts::unoccupied(machine, person, &slice, apps) {
        Ok(()) => {}
        Err(Occupied::Running(said)) => return record(Verdict::Unmet, Vec::new(), vec![said]),
        Err(Occupied::Unasked(said)) => return record(Verdict::Invalid, Vec::new(), vec![said]),
    }
    let mut said = Vec::new();
    let mut measures = Vec::new();
    let mut short = false;
    let mut halted = false;
    let mut longest: Option<i64> = None;
    for app in apps {
        let mut counted: Vec<Searched> = Vec::new();
        let mut taken = 0;
        while counted.len() < wanted && taken < 2 * wanted && !halted {
            taken += 1;
            let start = format!("{} through the search, start {taken}", app.name);
            match once(machine, (&mut *person, &mut *session), (&slice, app)) {
                Ok(one) => {
                    said.push(format!("{start}: {one}"));
                    counted.push(one);
                }
                Err(Unread::Again(why)) => said.push(format!("{start}: not counted: {why}")),
                Err(Unread::Halt(why)) => {
                    said.push(format!("nothing more is started: {why}"));
                    halted = true;
                }
            }
        }
        short |= counted.len() < wanted;
        measures.push(Measure::new(
            &format!("searches-{}", app.name),
            i64::try_from(counted.len()).unwrap_or(i64::MAX),
            Unit::Count,
        ));
        let before: Vec<i64> = counted.iter().map(|one| one.before_us).collect();
        let frames: Vec<i64> = counted.iter().map(|one| one.frame_us).collect();
        let mut line = format!(
            "{} through the search: {} start(s) counted of the {wanted} wanted, {taken} taken",
            app.name,
            counted.len()
        );
        if let (Ok(before), Ok(frames)) =
            (Sample::of_integers(&before), Sample::of_integers(&frames))
        {
            let (before, frame) = (before.median_rounded(), frames.median_rounded());
            longest = longest.max(Some(frame));
            measures.push(Measure::new(
                &format!("before-return-{}", app.name),
                before,
                Unit::Microseconds,
            ));
            measures.push(Measure::new(
                &format!("frame-{}", app.name),
                frame,
                Unit::Microseconds,
            ));
            let _ = write!(
                line,
                "; medians: spawned {}, its first frame {} after Return",
                when(before),
                ms(Some(frame))
            );
        }
        said.push(line);
    }
    if let Some(longest) = longest {
        measures.insert(
            0,
            Measure::new("frame-longest", longest, Unit::Microseconds),
        );
    }
    halted |= !left_stopped(machine, person, &slice, &mut said);
    let verdict = if halted || short {
        Verdict::Invalid
    } else {
        Verdict::Recorded
    };
    record(verdict, measures, said)
}

/// Every app's unit of the person's `slice` on `machine`
/// (`atomos_peer::unit::app_named`) stopped by `person`, her manager, at
/// the run's end, and said in `said`: the apps the search started as it
/// was asked, which the run left as they were until then -- the slice ran
/// no app when the run began ([`starts::unoccupied`]); a unit's group is
/// there while it is active. A service of her session an app had the bus
/// start, dconf's, stays, as it would for her. Whether every one was
/// stopped.
fn left_stopped(
    machine: &Machine,
    person: &mut impl Units,
    slice: &str,
    said: &mut Vec<String>,
) -> bool {
    let mut stopped = Vec::new();
    let mut all = true;
    for unit in machine
        .names(&format!("{}{slice}", memory::CGROUP))
        .into_iter()
        .filter(|unit| atomos_peer::unit::app_named(unit).is_some())
    {
        match person.stop(&unit) {
            Ok(()) => stopped.push(unit),
            Err(error) => {
                all = false;
                said.push(format!(
                    "{unit}, which the search started, was not stopped at the run's end: {}",
                    atomos_error::said(&error)
                ));
            }
        }
    }
    if !stopped.is_empty() {
        said.push(format!(
            "stopped at the run's end, started by the search: {}",
            stopped.join(", ")
        ));
    }
    all
}

#[cfg(test)]
mod tests {
    use atomos_frametrace::suites::FirstPresented;

    use super::{App, Searched, Unread, apps_slice, once, searched, wanted};
    use crate::claims::app_starts::Presentations;
    use crate::command::Settings;
    use crate::launcher::{self, Launched, Launches, Unseen};
    use crate::machine::Machine;
    use crate::manager::{Error, Spawns, Units};
    use crate::memory::CGROUP;
    use crate::record::{Measure, Unit, Verdict};

    /// The provider the played search starts as a name is typed.
    const PROVIDER: &str = "app-org.example.Provider.service";

    /// The played app.
    fn app() -> App {
        let id = "org.example.One".to_owned();
        App {
            name: "org-example-one".to_owned(),
            unit: atomos_peer::unit::app_unit(&id),
            id,
            program: "/usr/bin/org-example-one".to_owned(),
            needs: Vec::new(),
            helpers: Vec::new(),
        }
    }

    /// The provider the played search starts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Provider {
        /// None.
        Absent,
        /// One, spawned at this moment.
        Spawned(u64),
        /// One whose spawn the manager does not answer.
        Unanswered,
    }

    /// The person's manager and launcher as the claim asks them, on a
    /// machine whose units are directories of the person's slice: each
    /// launch lays the app's unit, and the provider's where `provider` says
    /// one; Return at 10 s, the app spawned `spawned_us`;
    /// the stop of `refused` refused from the start counted `from` on.
    struct Searching<'a> {
        machine: &'a Machine,
        provider: Provider,
        opens: bool,
        spawned_us: Option<u64>,
        refused: Option<String>,
        from: u32,
        unasked: bool,
        launches: u32,
        calls: Vec<String>,
    }

    impl<'a> Searching<'a> {
        fn new(machine: &'a Machine) -> Self {
            Self {
                machine,
                provider: Provider::Spawned(9_500_000),
                opens: true,
                spawned_us: Some(9_000_000),
                refused: None,
                from: 0,
                unasked: false,
                launches: 0,
                calls: Vec::new(),
            }
        }

        fn group(&self, unit: &str) -> std::path::PathBuf {
            self.machine
                .path(&format!("{CGROUP}{}/{unit}", apps_slice(1000)))
        }

        fn lay(&self, unit: &str, pid: u32) {
            let group = self.group(unit);
            std::fs::create_dir_all(&group).expect("laid out");
            std::fs::write(group.join("cgroup.procs"), format!("{pid}\n")).expect("written");
        }
    }

    impl Units for Searching<'_> {
        fn running(&mut self, unit: &str) -> Result<bool, Error> {
            self.calls.push(format!("running {unit}"));
            if self.unasked {
                return Err(Error::Shape {
                    method: "Get",
                    what: "unit's state",
                });
            }
            Ok(self.group(unit).exists())
        }

        fn stop(&mut self, unit: &str) -> Result<(), Error> {
            self.calls.push(format!("stop {unit}"));
            if self.refused.as_deref() == Some(unit) && self.launches >= self.from {
                return Err(Error::Unended {
                    unit: unit.to_owned(),
                });
            }
            // A unit that never ran stops as systemd stops it: at once.
            let _ = std::fs::remove_dir_all(self.group(unit));
            Ok(())
        }
    }

    impl Spawns for Searching<'_> {
        fn spawned(&mut self, unit: &str) -> Result<u64, Error> {
            let unanswered = Error::Shape {
                method: "Get",
                what: "main process's spawn",
            };
            if unit == PROVIDER {
                return match self.provider {
                    Provider::Spawned(at) => Ok(at),
                    Provider::Absent | Provider::Unanswered => Err(unanswered),
                };
            }
            self.spawned_us.ok_or(unanswered)
        }
    }

    impl Launches for Searching<'_> {
        fn launched(&mut self, id: &str) -> Result<Launched, launcher::Error> {
            self.calls.push(format!("launched {id}"));
            self.launches += 1;
            if self.provider != Provider::Absent {
                self.lay(PROVIDER, 3000);
            }
            if !self.opens {
                return Err(launcher::Error::Unopened {
                    name: id.to_owned(),
                    why: "no window".to_owned(),
                });
            }
            self.lay(&atomos_peer::unit::app_unit(id), 2000 + self.launches);
            Ok(Launched {
                requested_us: 10_000_000,
                pid: 2000 + self.launches,
            })
        }
    }

    /// The compositor played: each window's first frame at 10.4 s, or none.
    #[derive(Default)]
    struct Frames {
        never: bool,
    }

    impl Presentations for Frames {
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
            Ok(FirstPresented {
                pid: i64::from(pid),
                application: "org.example.One".to_owned(),
                at_us: 10_400_000,
                processor_us: 1,
            })
        }
    }

    /// What a run of `wanted` starts of the played app came to, its manager
    /// and compositor as `configure` sets them; and the manager's calls.
    fn searched_with(
        configure: &dyn Fn(&mut Searching<'_>, &mut Frames),
        wanted: usize,
    ) -> (crate::record::Record, Vec<String>) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut person = Searching::new(&machine);
        let mut frames = Frames::default();
        configure(&mut person, &mut frames);
        let record = searched(
            &machine,
            (1000, &[app()]),
            (&mut person, &mut frames),
            wanted,
        );
        (record, person.calls)
    }

    /// Verifies: an app opened through the search says when its own process
    /// was spawned against Return -- before it, started by the search, or
    /// after it --, its first frame from Return, and the other apps the
    /// search started, each named with its spawn once; the app's units are
    /// stopped after each start, the providers only at the run's end; per
    /// app the medians. Technique: state transition (two starts).
    /// Oracle: specification -- the coordinator's word of 2026-12-29
    /// ("started by the search N ms before Return", the providers named,
    /// never stopped for it).
    #[test]
    fn each_start_says_what_the_search_started_before_return() {
        let (record, calls) = searched_with(&|_, _| {}, 2);
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        let start = "org-example-one through the search, start";
        assert_eq!(
            record.evidence,
            [
                format!(
                    "{start} 1: started by the search 1000.0 ms before Return; its first frame \
                     400.0 ms after Return; started during the search: {PROVIDER} (500.0 ms \
                     before Return)"
                ),
                format!(
                    "{start} 2: started by the search 1000.0 ms before Return; its first frame \
                     400.0 ms after Return; no other app started during the search"
                ),
                "org-example-one through the search: 2 start(s) counted of the 2 wanted, 2 \
                 taken; medians: spawned 1000.0 ms before Return, its first frame 400.0 ms after \
                 Return"
                    .to_owned(),
                format!("stopped at the run's end, started by the search: {PROVIDER}"),
            ]
        );
        assert_eq!(
            record.measures,
            [
                Measure::new("frame-longest", 400_000, Unit::Microseconds),
                Measure::new("searches-org-example-one", 2, Unit::Count),
                Measure::new(
                    "before-return-org-example-one",
                    1_000_000,
                    Unit::Microseconds
                ),
                Measure::new("frame-org-example-one", 400_000, Unit::Microseconds),
            ]
        );
        let unit = app().unit;
        assert_eq!(
            calls
                .iter()
                .filter(|call| **call == format!("stop {unit}"))
                .count(),
            2
        );
        assert_eq!(
            calls
                .iter()
                .filter(|call| **call == format!("stop {PROVIDER}"))
                .count(),
            1
        );
        let (record, _) = searched_with(
            &|person, _| {
                person.spawned_us = Some(10_200_000);
                person.provider = Provider::Absent;
            },
            1,
        );
        assert!(
            record.evidence[0].ends_with(
                ": started 200.0 ms after Return; its first frame 400.0 ms after Return; no \
                 other app started during the search"
            ),
            "{record:?}"
        );
        let (record, _) = searched_with(&|person, _| person.provider = Provider::Unanswered, 1);
        assert!(
            record.evidence[0].ends_with(&format!(
                "started during the search: {PROVIDER} (the person's manager answered Get with \
                 no main process's spawn)"
            )),
            "{record:?}"
        );
    }

    /// Verifies: a start whose window, first frame or spawn was not read is
    /// not counted and taken again, at most twice as many as wanted, the
    /// run left invalid; a unit not stopped before or after a start ends
    /// the run; a provider not stopped at the end is said; the person's
    /// app running, or her manager not asked, starts nothing. Technique:
    /// partition. Oracle: specification -- the claim's protocol.
    #[test]
    fn what_was_not_read_or_not_stopped_is_said_and_never_recorded() {
        let (record, _) = searched_with(&|person, _| person.opens = false, 1);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(
            record.evidence[0],
            "org-example-one through the search, start 1: not counted: org.example.One was not \
             opened: no window"
        );
        assert!(
            record.evidence[2].starts_with(
                "org-example-one through the search: 0 start(s) counted of the 1 wanted, 2 taken"
            ),
            "{record:?}"
        );
        let (record, _) = searched_with(&|_, frames| frames.never = true, 1);
        assert!(
            record.evidence[0].ends_with("not counted: process 2001 showed no window within 30 s"),
            "{record:?}"
        );
        let (record, _) = searched_with(&|person, _| person.spawned_us = None, 1);
        assert!(
            record.evidence[0].ends_with(
                "not counted: the person's manager answered Get with no main process's spawn"
            ),
            "{record:?}"
        );
        let (record, _) = searched_with(&|person, _| person.refused = Some(PROVIDER.to_owned()), 1);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .last()
                .is_some_and(|line| line.starts_with(&format!(
                    "{PROVIDER}, which the search started, was not stopped at the run's end: "
                ))),
            "{record:?}"
        );
        let unit = app().unit;
        let (record, _) = searched_with(
            &|person, _| {
                person.refused = Some(app().unit);
                person.from = 1;
            },
            2,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with("nothing more is started: ") && line.contains(&unit)),
            "{record:?}"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut person = Searching::new(&machine);
        person.lay(&unit, 1999);
        person.refused = Some(unit.clone());
        assert!(matches!(
            once(&machine, (&mut person, &mut Frames::default()), (&apps_slice(1000), &app())),
            Err(Unread::Halt(why)) if why.starts_with(&format!("{unit} was not stopped before its start: "))
        ));
        let record = searched(
            &machine,
            (1000, &[app()]),
            (&mut person, &mut Frames::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        let mut asked = Searching::new(&machine);
        std::fs::remove_dir_all(asked.group(&unit)).expect("removed");
        asked.unasked = true;
        let record = searched(
            &machine,
            (1000, &[app()]),
            (&mut asked, &mut Frames::default()),
            1,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    }

    /// Verifies: a start's figures said, and the counted starts asked by
    /// `--samples`. Technique: boundary values. Oracle: specification --
    /// five by default, one to fifteen.
    #[test]
    fn the_starts_counted_are_five_by_default_one_to_fifteen() {
        let samples = |samples| Settings {
            samples,
            ..Settings::default()
        };
        assert_eq!(wanted(&Settings::default()), 5);
        assert_eq!(wanted(&samples(Some(0))), 1);
        assert_eq!(wanted(&samples(Some(16))), 15);
        let one = Searched {
            before_us: -1000,
            frame_us: 1000,
            providers: Vec::new(),
        };
        assert_eq!(
            one.to_string(),
            "started 1.0 ms after Return; its first frame 1.0 ms after Return; no other app \
             started during the search"
        );
    }

    /// Verifies: a run on a machine opens its apps by their names through
    /// the person's search and asks her manager first; here an app of hers
    /// runs, so nothing is started. Technique: state transition. Oracle:
    /// specification -- the claim's protocol.
    #[test]
    fn a_run_opens_its_apps_by_the_search_and_asks_her_manager() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let lay = |path: &str, text: &str| {
            let path = machine.path(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("laid out");
            std::fs::write(path, text).expect("written");
        };
        lay(
            "/proc/77/cgroup",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        );
        std::os::unix::fs::symlink(crate::session::COMPOSITOR, machine.path("/proc/77/exe"))
            .expect("linked");
        lay(
            "/proc/77/status",
            "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
        );
        lay("/proc/77/environ", "HOME=/home/p\0");
        // Her manager not reached: nothing is opened.
        let record = super::asked(
            &machine,
            &Settings::default(),
            (
                crate::starts::tests::Keys::default(),
                crate::starts::tests::shown,
            ),
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the person's manager at"),
            "{record:?}"
        );
        lay(
            "/usr/share/applications/de.ts13.atomos.Calculator.desktop",
            "[Desktop Entry]\nType=Application\nName=Rechner\nExec=x\nDBusActivatable=true\n",
        );
        let served =
            crate::manager::tests::played(&machine, crate::manager::tests::Played::Running);
        let record = super::asked(
            &machine,
            &Settings::default(),
            (
                crate::starts::tests::Keys::default(),
                crate::starts::tests::shown,
            ),
        );
        served.join().expect("served");
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(record.evidence[0].contains("runs already"), "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line
                    .starts_with("de.ts13.atomos.Calculator (Rechner) is opened by typing ")),
            "{record:?}"
        );
    }
}
