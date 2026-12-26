// SPDX-License-Identifier: Apache-2.0

//! What starts a service of atomos's own beside a target: a timer now and
//! then, and a path unit at a request; and what reaches a target of
//! atomos's own: a service that ends well.

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::{Kind, Stopped};

use super::{Activation, AtBoot, DIRECTORY, ID, Service, Stage};
use crate::systemfile::SystemFile;

/// A timer that starts a service of atomos's own now and then: a `.timer`
/// unit beside the service's, enabled for `timers.target`, the service
/// written with it ([`timer`]).
#[derive(Debug, Clone)]
pub struct Timer<'a> {
    /// The service it starts; the timer has its name. Started on demand
    /// ([`Activation::default`]) and ordered before no target
    /// ([`Service::before`]): systemd orders a timer before the
    /// service it starts, and a calendar timer after `time-sync.target`
    /// (systemd.timer(5)), so a target that wanted the service would wait
    /// for the clock to be set -- three minutes at every start of a machine
    /// whose clock nothing sets, `atomos-time-wait.service`'s bound
    /// (decision 0207). Started as the boot starts it by [`Timer::first`].
    pub service: &'a Service,
    /// What it is for, one line.
    pub description: &'a str,
    /// When, as `OnCalendar=` says it: `monthly`, `daily`.
    pub calendar: &'a str,
    /// How far each start is put off at random, as systemd says a time span:
    /// so that a fleet started at once does not do it at once.
    pub spread: &'a str,
    /// Whether the service is also started as the machine starts.
    pub first: First,
}

/// When a timed service first runs at a start of the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum First {
    /// At its date alone, as the calendar says.
    AtItsDate,
    /// Also as the timers start, for the reason it holds
    /// ([`AtBoot`]): the service wanted by `timers.target`,
    /// which is reached once every calendar timer is, after
    /// `time-sync.target` -- the clock set, the waiter's bound passed, the
    /// waiter ended at once where nothing the machine reaches can set the
    /// clock, or no waiter at all where the configuration names nothing
    /// that could -- and which no target of the boot waits for (`basic.target` wants
    /// it and is not ordered after it, systemd.special(7)). A start that
    /// needs a clock -- a fetch over TLS, whose certificates are judged by
    /// it -- comes once the clock is known, and the boot goes on without it.
    WithTheTimers(&'static str),
}

/// The target a timer is enabled for.
const TIMERS: &str = Stage::Timers.target();

/// Write a timed service ([`Timer::service`]) and its timer, and enable the
/// timer for `timers.target`, and the service too where it starts with the
/// timers ([`First::WithTheTimers`]).
///
/// Persistent, so that a start missed while the machine was off is made up
/// once as it boots, under its random delay (systemd.timer(5)): systemd
/// keeps when each timer last fired in `/var/lib/systemd/timers`, which a
/// machine with a pool keeps on it ([`atomos_config::state::TIMERS`],
/// roadmap M24.61), and orders the timer after that place's mount. Where it
/// is in memory -- a machine without a pool -- a timer finds no record and
/// waits for its next moment, as the build says.
///
/// # Errors
///
/// [`Error::Unsupported`] for a part that is not one line, or nothing, and
/// for a service a target wants or that is ordered before a target
/// ([`Timer::service`]); what [`super::install`] refuses of the service;
/// [`Error::Tree`], naming the unit.
pub fn timer(rootfs: &mut Rootfs, module: ModuleId, timer: &Timer<'_>) -> Result<(), Error> {
    let service = timer.service;
    if let Some(part) = [
        service.program.name.as_str(),
        timer.description,
        timer.calendar,
        timer.spread,
    ]
    .into_iter()
    .find(|part| part.trim().is_empty() || part.contains(char::is_control) || part.contains('%'))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the timer of {}: {part:?} is not one line a unit says as it is",
                service.program.name
            ),
        });
    }
    // A unit that wants it, or a target it is ordered before, would wait
    // for it -- and so for its timer and the clock.
    let held: Vec<&str> = service
        .activation
        .wanted_by()
        .into_iter()
        .chain(
            service
                .before
                .iter()
                .filter(|unit| unit.ends_with(".target"))
                .map(String::as_str),
        )
        .collect();
    if !held.is_empty() {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the {} service, which its timer starts, is wanted by or ordered before {}: \
                 systemd orders the service after its calendar timer, and that after \
                 time-sync.target, so the target would wait for the clock to be set (decision \
                 0207); a timed service starts with the timers instead (First::WithTheTimers)",
                service.program.name,
                held.join(", ")
            ),
        });
    }
    match timer.first {
        First::AtItsDate => super::install(rootfs, module, service)?,
        First::WithTheTimers(because) => super::install(
            rootfs,
            module,
            &Service {
                activation: Activation {
                    before_sleep: None,
                    at_boot: Some(AtBoot {
                        stage: Stage::Timers,
                        because,
                    }),
                    with: Vec::new(),
                },
                ..service.clone()
            },
        )?,
    }
    let name = format!("{}.timer", service.program.name);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: format!(
                "[Unit]\n\
                 Description={}\n\
                 \n\
                 [Timer]\n\
                 OnCalendar={}\n\
                 RandomizedDelaySec={}\n\
                 Persistent=yes\n\
                 Unit={}.service\n\
                 \n\
                 [Install]\n\
                 WantedBy={TIMERS}\n",
                timer.description, timer.calendar, timer.spread, service.program.name
            ),
            because: format!("when {} runs", service.program.name),
        },
    )?;
    super::enable_own(
        rootfs,
        module,
        (
            &format!("{DIRECTORY}/{TIMERS}.wants/{name}"),
            &format!("../{name}"),
        ),
        format!("enabling {name}"),
    )
}

/// A path unit: a service started for as long as a request is there.
///
/// Level-triggered (`PathExists=`, `DirectoryNotEmpty=`), never
/// edge-triggered (`PathChanged=`): systemd watches no path of a path unit
/// while the unit it starts runs, and checks its paths again as that unit
/// ends. A request made while the service runs is still there then, and the
/// service is started again; a file written while it ran would be missed
/// until the next write (systemd.path(5), stage 3 at d03b39fa).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch<'a> {
    /// The service it starts, without `.service`; the path unit has its name.
    pub service: &'a str,
    /// What it is for, one line.
    pub description: &'a str,
    /// The request: a file, or a directory that holds them, as
    /// [`Watch::watched`] says.
    pub file: &'a str,
    /// How the request is told.
    pub watched: Watched,
    /// What the path unit asks before it watches at all, each a condition's
    /// directive and its value (`ConditionPathExists`, `/dev/ttyS0`): where
    /// one is false it starts nothing -- said on the path unit, never on the
    /// service alone, whose skipped start the path unit would answer by
    /// starting it again and again.
    pub conditions: &'a [(&'a str, &'a str)],
    /// The unit whose start starts the path unit: `paths.target`, or the
    /// one unit that asks what the service answers.
    pub wanted_by: &'a str,
}

/// How a path unit tells a request ([`Watch::file`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watched {
    /// The file is there (`PathExists=`): at once where it is there as the
    /// path unit starts, once it is made, and again as the service ends
    /// where it was made again. The service's first step removes it, or it
    /// is started again and again until systemd's start limit fails it.
    Exists,
    /// The directory holds a file (`DirectoryNotEmpty=`, made where it is
    /// not there, `MakeDirectory=yes`): a request another takes away once
    /// it is answered -- systemd's questions for a password, which the asker
    /// removes as the answer comes.
    HoldsOne,
}

/// What [`watch`] writes for `watch`: the path unit and its link where
/// [`Watch::wanted_by`] starts it.
#[must_use]
pub fn watched_by(watch: &Watch<'_>) -> [Place; 2] {
    let name = format!("{}.path", watch.service);
    [
        Place::path(format!("{DIRECTORY}/{name}")),
        Place::path(format!("{DIRECTORY}/{}.wants/{name}", watch.wanted_by)),
    ]
}

/// Write a path unit for a service, started by a request
/// ([`Watch::file`]), and enable it where [`Watch::wanted_by`] starts it.
///
/// # Errors
///
/// [`Error::Unsupported`] for a part that is not one line, or nothing, a
/// file that is not an absolute path, or a condition that is no
/// `Condition...` directive; [`Error::Tree`], naming the unit.
pub fn watch(rootfs: &mut Rootfs, module: ModuleId, watch: &Watch<'_>) -> Result<(), Error> {
    let parts = [
        watch.service,
        watch.description,
        watch.file,
        watch.wanted_by,
    ]
    .into_iter()
    .chain(
        watch
            .conditions
            .iter()
            .flat_map(|(directive, value)| [*directive, *value]),
    );
    if let Some(part) = parts
        .into_iter()
        .find(|part| {
            part.trim().is_empty() || part.contains(char::is_control) || part.contains('%')
        })
        .or_else(|| {
            (!watch.file.starts_with('/') || watch.file.contains(' ')).then_some(watch.file)
        })
        .or_else(|| {
            watch
                .conditions
                .iter()
                .map(|(directive, _)| *directive)
                .find(|directive| {
                    !directive.starts_with("Condition")
                        || !directive.chars().all(|c| c.is_ascii_alphanumeric())
                })
        })
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the path unit of {}: {part:?} is not one line a unit says as it is",
                watch.service
            ),
        });
    }
    let name = format!("{}.path", watch.service);
    let conditions: String = watch
        .conditions
        .iter()
        .flat_map(|(directive, value)| [directive, "=", value, "\n"])
        .collect();
    let told = match watch.watched {
        Watched::Exists => format!("PathExists={}\n", watch.file),
        Watched::HoldsOne => format!("DirectoryNotEmpty={}\nMakeDirectory=yes\n", watch.file),
    };
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: format!(
                "[Unit]\n\
                 Description={}\n\
                 {conditions}\
                 \n\
                 [Path]\n\
                 {told}\
                 Unit={}.service\n\
                 \n\
                 [Install]\n\
                 WantedBy={}\n",
                watch.description, watch.service, watch.wanted_by
            ),
            because: format!("what starts {}", watch.service),
        },
    )?;
    super::enable_own(
        rootfs,
        module,
        (
            &format!("{DIRECTORY}/{}.wants/{name}", watch.wanted_by),
            &format!("../{name}"),
        ),
        format!("enabling {name}"),
    )
}

/// A target of atomos's own reached once a state of the machine comes --
/// the clock synchronised -- whatever the moment, by the one service that
/// waits for it ([`Reached::by`]): the service ends well, exit 0, at that
/// state alone, and systemd starts the target as it does (`OnSuccess=`,
/// whose units systemd.unit(5) of systemd 257 has "activated when this
/// unit enters the inactive state"). What is to run then is wanted by the
/// target ([`Service::with`]) and started once the target is, unless
/// it runs already; a target stays active once reached, so it is reached
/// once a start of the machine. The state is the program's that knows it,
/// asked over that program's interface: no file tells it a second time,
/// and nothing polls.
#[derive(Debug, Clone, Copy)]
pub struct Reached<'a> {
    /// The target's unit name: `atomos-time-synchronised.target`.
    pub target: &'a str,
    /// What it is, one line, for whoever reads `systemctl`.
    pub description: &'a str,
    /// The service that waits for the state and reaches the target as it
    /// ends well, written with the target, its success starting it. Up once
    /// it is started (`Type=simple` or `exec`): a oneshot's start lasts its
    /// run and would hold what wants it -- the boot among it -- unfinished
    /// as long as it waits, and one that remains after its exit never
    /// enters the inactive state `OnSuccess=` follows. Stopped by `SIGKILL`
    /// ([`Stopped::AtOnce`]): systemd.service(5) of systemd 257 counts an
    /// end by `SIGTERM` as a clean one, so a stop -- the machine's among
    /// them -- would reach the target. Starting nothing else on its success.
    pub by: &'a Service,
}

/// Write a [`Reached`] target, and its service with `OnSuccess=` the
/// target.
///
/// # Errors
///
/// [`Error::Unsupported`] for a target's name that is no unit's, a
/// description that is not one line, a service whose start is its run or
/// that remains after it, one a stop by `SIGTERM` would end, or one that
/// starts another unit on its success already; what [`super::install`]
/// refuses of the service; [`Error::Tree`], naming the unit. Nothing is
/// written where it is refused.
pub fn reached(rootfs: &mut Rootfs, module: ModuleId, reached: &Reached<'_>) -> Result<(), Error> {
    let by = reached.by;
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the target {}: {problem}", reached.target),
    };
    if !reached
        .target
        .strip_suffix(".target")
        .is_some_and(super::sayable::is_unit_name)
    {
        return Err(refused("not a target's name".to_owned()));
    }
    if !super::sayable::sayable_value(reached.description) || reached.description.contains('%') {
        return Err(refused(format!(
            "{:?} is not one line a unit says as it is",
            reached.description
        )));
    }
    if !matches!(by.program.kind, Kind::Simple | Kind::Exec) {
        return Err(refused(format!(
            "the {} service is not up once it is started: its start would last as long as it \
             waits, or it would never be inactive for its success to start the target",
            by.program.name
        )));
    }
    if by.program.stopped != Stopped::AtOnce {
        return Err(refused(format!(
            "the {} service is stopped by SIGTERM, which systemd counts as a clean end: a stop \
             would reach the target",
            by.program.name
        )));
    }
    if let Some(then) = &by.then_starts {
        return Err(refused(format!(
            "the {} service starts {then} on its success already",
            by.program.name
        )));
    }
    // The service first, which is refused before anything is written where
    // a unit cannot say it.
    super::install(
        rootfs,
        module,
        &Service {
            then_starts: Some(reached.target.to_owned()),
            ..by.clone()
        },
    )?;
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}", reached.target),
            contents: format!("[Unit]\nDescription={}\n", reached.description),
            because: format!("what {} reaches as it ends well", by.program.name),
        },
    )
}

/// A timer that starts a service of atomos's own once, a span after the
/// timer itself started -- with the machine's default target, after what it
/// waits for -- rather than at a date: a deadline a boot has to meet.
/// Ordered by its own dependencies alone, so that the whole boot is not
/// ordered after what it waits for, and stopped as the machine stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline<'a> {
    /// The service it starts, without `.service`; the timer has its name.
    pub service: &'a str,
    /// What it is for, one line.
    pub description: &'a str,
    /// The units the span counts from, beside the system's start
    /// (`After=`): the keyring, which opens the vault.
    pub after: &'a [&'a str],
    /// The span, as systemd says one: `15min` (`OnActiveSec=`), met within
    /// a minute (`AccuracySec=1min`).
    pub span: &'a str,
    /// Why every boot starts it, so that the service runs a span into
    /// every start (STD-PERF-13): one line, in the timer as
    /// [`super::STARTED_BECAUSE`].
    pub because: &'a str,
}

/// Write a [`Deadline`], and enable it for `multi-user.target`: the boot's
/// target, not the timers', which a deadline counted from the keyring is
/// not to wait for.
///
/// # Errors
///
/// [`Error::Unsupported`] for a part that is not one line, or nothing; a
/// unit it waits for, or the service it starts, that is no unit's name; a
/// span systemd does not read as it is written; a reason that is no line
/// a unit says as it stands ([`super::is_reason`]); [`Error::Tree`], naming
/// the unit.
pub fn deadline(
    rootfs: &mut Rootfs,
    module: ModuleId,
    deadline: &Deadline<'_>,
) -> Result<(), Error> {
    if let Some(part) = [deadline.service, deadline.description, deadline.span]
        .into_iter()
        .chain(deadline.after.iter().copied())
        .find(|part| {
            part.trim().is_empty() || part.contains(char::is_control) || part.contains('%')
        })
        .or_else(|| {
            deadline
                .after
                .iter()
                .copied()
                .find(|unit| !unit.contains('.') || unit.contains(' '))
        })
        .or_else(|| (!super::sayable::is_unit_name(deadline.service)).then_some(deadline.service))
        .or_else(|| (!super::sayable::is_span(deadline.span)).then_some(deadline.span))
        .or_else(|| (!super::is_reason(deadline.because)).then_some(deadline.because))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the deadline of {}: {part:?} is not one line a unit says as it is",
                deadline.service
            ),
        });
    }
    let name = format!("{}.timer", deadline.service);
    let after: String = deadline.after.iter().flat_map(|unit| [" ", unit]).collect();
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: format!(
                "[Unit]\n\
                 Description={}\n\
                 DefaultDependencies=no\n\
                 Requires=sysinit.target\n\
                 After=sysinit.target{after}\n\
                 Conflicts=shutdown.target\n\
                 Before=shutdown.target\n\
                 \n\
                 [Timer]\n\
                 OnActiveSec={}\n\
                 AccuracySec=1min\n\
                 Unit={}.service\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n\
                 {}={}\n",
                deadline.description,
                deadline.span,
                deadline.service,
                super::STARTED_BECAUSE,
                deadline.because
            ),
            because: format!("by when {} runs", deadline.service),
        },
    )?;
    super::enable_own(
        rootfs,
        module,
        (
            &format!("{DIRECTORY}/multi-user.target.wants/{name}"),
            &format!("../{name}"),
        ),
        format!("enabling {name}"),
    )
}

/// What [`deadline`] writes for `service`: its timer, the link that
/// enables it and the preset's line that does.
#[must_use]
pub fn written_by_deadline(service: &str) -> [Place; 3] {
    let name = format!("{service}.timer");
    [
        Place::path(format!("{DIRECTORY}/{name}")),
        Place::path(format!("{DIRECTORY}/multi-user.target.wants/{name}")),
        Place::path(super::presets::PRESET),
    ]
}

#[cfg(test)]
mod tests {
    //! A deadline, held to systemd.timer(5) and systemd.unit(5): the timer
    //! that starts a service once, a span after the boot's own start, and
    //! what of it is refused; and a target its waiter's success reaches.

    use atomos_modulekit::effects::Place;
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_program_manifest::{Kind, ProgramManifest, Stopped};

    use super::{Deadline, Reached, Service, deadline, reached, written_by_deadline};

    /// The deadline of `atomos-thing`, counted from the keyring as well.
    fn after_the_keyring() -> Deadline<'static> {
        Deadline {
            service: "atomos-thing",
            description: "Do the thing by now",
            after: &["atomos-keyring.service", "local-fs.target"],
            span: "15min",
            because: "the thing is due by then",
        }
    }

    /// A deadline a boot has to meet, counted from the start
    /// of what it waits for and enabled for the boot's own target.
    /// Technique: one representative, its whole text compared. Oracle:
    /// systemd.timer(5) -- `OnActiveSec=` counts from the timer's own
    /// activation, `AccuracySec=`, `Unit=` -- and systemd.special(7)'s
    /// ordering of a unit without default dependencies: after
    /// `sysinit.target`, before and in conflict with `shutdown.target`.
    #[test]
    fn a_deadline_starts_its_service_once_a_span_after_it_and_is_enabled_for_the_boot() {
        let mut rootfs = Rootfs::new();
        deadline(&mut rootfs, super::ID, &after_the_keyring()).expect("written");
        let text = String::from_utf8(
            rootfs
                .read("/etc/systemd/system/atomos-thing.timer")
                .expect("the timer")
                .to_vec(),
        )
        .expect("text");
        assert!(
            text.starts_with("# Written by atomos: by when atomos-thing runs.\n"),
            "{text}"
        );
        assert_eq!(
            text.splitn(3, '\n').nth(2),
            Some(
                "[Unit]\nDescription=Do the thing by now\nDefaultDependencies=no\n\
                 Requires=sysinit.target\n\
                 After=sysinit.target atomos-keyring.service local-fs.target\n\
                 Conflicts=shutdown.target\nBefore=shutdown.target\n\n\
                 [Timer]\nOnActiveSec=15min\nAccuracySec=1min\nUnit=atomos-thing.service\n\n\
                 [Install]\nWantedBy=multi-user.target\n\
                 X-AtomosStartedBecause=the thing is due by then\n"
            )
        );
        assert_eq!(
            rootfs
                .entry("/etc/systemd/system/multi-user.target.wants/atomos-thing.timer")
                .map(|entry| entry.content.clone()),
            Some(Content::Symlink("../atomos-thing.timer".to_owned()))
        );
        assert_eq!(
            written_by_deadline("atomos-thing"),
            [
                Place::path("/etc/systemd/system/atomos-thing.timer"),
                Place::path("/etc/systemd/system/multi-user.target.wants/atomos-thing.timer"),
                Place::path("/usr/lib/systemd/system-preset/00-atomos.preset"),
            ]
        );
        // Counted from the system's start alone.
        let mut rootfs = Rootfs::new();
        deadline(
            &mut rootfs,
            super::ID,
            &Deadline {
                after: &[],
                ..after_the_keyring()
            },
        )
        .expect("written");
        let text = rootfs
            .read("/etc/systemd/system/atomos-thing.timer")
            .expect("the timer");
        assert!(
            String::from_utf8_lossy(text).contains("\nAfter=sysinit.target\n"),
            "{}",
            String::from_utf8_lossy(text)
        );
    }

    /// A deadline says each part as it was given, or nothing
    /// (section 12). Technique: equivalence partitioning of each part --
    /// empty, blank, a control character, a specifier -- of a unit it waits
    /// for: no type suffix, or a space -- of the service it starts: a space,
    /// a slash, its type already on it -- and of the span: no span, nought.
    /// Oracle: systemd.unit(5) -- a value is trimmed, `%` starts a
    /// specifier, a line ends at a newline, a unit's name is of letters,
    /// digits and `:-_.\\@` and carries its type after a dot; `After=` splits
    /// at spaces -- and systemd.time(7) for a span.
    #[test]
    fn a_deadline_that_cannot_be_said_as_it_is_is_refused_with_nothing_written() {
        let base = after_the_keyring();
        for (refused, named) in [
            (
                Deadline {
                    service: "",
                    ..base
                },
                "\"\"",
            ),
            (
                Deadline {
                    description: "  ",
                    ..base
                },
                "\"  \"",
            ),
            (
                Deadline {
                    description: "a\nb",
                    ..base
                },
                "\"a\\nb\"",
            ),
            (
                Deadline {
                    span: "15%min",
                    ..base
                },
                "\"15%min\"",
            ),
            (
                Deadline {
                    after: &["a\tb.service"],
                    ..base
                },
                "\"a\\tb.service\"",
            ),
            (
                Deadline {
                    after: &["keyring"],
                    ..base
                },
                "\"keyring\"",
            ),
            (
                Deadline {
                    after: &["a.service b.service"],
                    ..base
                },
                "\"a.service b.service\"",
            ),
            (
                Deadline {
                    service: "atomos thing",
                    ..base
                },
                "\"atomos thing\"",
            ),
            (
                Deadline {
                    service: "../atomos-thing",
                    ..base
                },
                "\"../atomos-thing\"",
            ),
            (
                Deadline {
                    service: "atomos-thing.service",
                    ..base
                },
                "\"atomos-thing.service\"",
            ),
            (
                Deadline {
                    span: "soon",
                    ..base
                },
                "\"soon\"",
            ),
            (
                Deadline {
                    span: "0min",
                    ..base
                },
                "\"0min\"",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let said = deadline(&mut rootfs, super::ID, &refused)
                .expect_err("refused")
                .to_string();
            assert!(
                said.contains("the deadline of ") && said.contains(named),
                "{named}: {said}"
            );
            assert!(rootfs.changes().is_empty(), "{said}");
        }
    }

    /// The program that waits, with no bound, for the clock synchronised,
    /// as a test names it: up once executed, killed at a stop.
    fn waiter() -> ProgramManifest {
        ProgramManifest {
            kind: Kind::Exec,
            stopped: Stopped::AtOnce,
            ..ProgramManifest::new("atomos-x-synchronised", "Wait for the clock synchronised")
                .running(&["/usr/bin/x", "wait"])
        }
    }

    /// Its service.
    fn waiting() -> Service {
        Service::declared(waiter())
    }

    /// The text of the unit `name` in `rootfs`, below its header's two
    /// lines.
    fn below_the_header(rootfs: &Rootfs, name: &str) -> String {
        let text = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect("the unit")
                .to_vec(),
        )
        .expect("text");
        text.splitn(3, '\n')
            .nth(2)
            .expect("below its two lines")
            .to_owned()
    }

    /// Requirement: a target reached once a state of the machine comes,
    /// whatever the moment, by the service that waits for it and ends well
    /// there -- once a start, as a target stays active -- and no file (the
    /// coordinator's ruling of 2026-12-26). Technique: one representative,
    /// the target's whole text and the service's lines that reach it.
    /// Oracle: systemd.unit(5) -- `OnSuccess=` -- systemd.service(5) --
    /// `Type=exec`, `KillSignal=` -- and systemd.target(5), a target's
    /// default dependencies.
    #[test]
    fn a_reached_target_is_started_by_its_waiter_s_success_alone() {
        let mut rootfs = Rootfs::new();
        let by = waiting();
        reached(
            &mut rootfs,
            super::ID,
            &Reached {
                target: "atomos-x-synchronised.target",
                description: "The clock synchronised",
                by: &by,
            },
        )
        .expect("written");
        assert_eq!(
            below_the_header(&rootfs, "atomos-x-synchronised.target"),
            "[Unit]\nDescription=The clock synchronised\n"
        );
        let service = below_the_header(&rootfs, "atomos-x-synchronised.service");
        for line in [
            "OnSuccess=atomos-x-synchronised.target",
            "Type=exec",
            "KillSignal=SIGKILL",
            "ExecStart=/usr/bin/x wait",
        ] {
            assert!(
                service.lines().any(|said| said == line),
                "{line}: {service}"
            );
        }
        // No path unit: no file tells the state.
        assert!(
            !rootfs.changes().iter().any(|path| {
                std::path::Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension == "path")
            }),
            "{:?}",
            rootfs.changes()
        );
    }

    /// Requirement: what a unit cannot say as it is given, and a waiter
    /// whose start would hold the boot, whose stop would reach the target or
    /// whose success starts another unit already, is refused, and nothing
    /// written. Technique: equivalence partitioning over each part -- a
    /// name that is no target's or no unit's, a description of two lines or
    /// with a specifier, a oneshot, one that remains after its exit, one
    /// stopped as anything is, one that starts another unit on its success.
    /// Oracle: systemd.unit(5)'s names, specifiers and `OnSuccess=`;
    /// systemd.service(5)'s `Type=` and its clean exit signals.
    #[test]
    fn a_reached_target_a_unit_cannot_say_or_its_waiter_would_hold_or_reach_wrongly_is_refused() {
        let oneshot = Service::declared(ProgramManifest {
            kind: Kind::Oneshot,
            ..waiter()
        });
        let standing = Service::declared(ProgramManifest {
            kind: Kind::Standing,
            ..waiter()
        });
        let terminated = Service::declared(ProgramManifest {
            stopped: Stopped::AsAnything,
            ..waiter()
        });
        let starting = Service {
            then_starts: Some("atomos-y.service".to_owned()),
            ..waiting()
        };
        let by = waiting();
        for (target, description, service, named) in [
            ("atomos-x.service", "The clock", &by, "not a target's name"),
            ("../x.target", "The clock", &by, "not a target's name"),
            ("atomos-x.target", "two\nlines", &by, "\"two\\nlines\""),
            ("atomos-x.target", "100%", &by, "\"100%\""),
            (
                "atomos-x.target",
                "The clock",
                &oneshot,
                "not up once it is started",
            ),
            (
                "atomos-x.target",
                "The clock",
                &standing,
                "not up once it is started",
            ),
            (
                "atomos-x.target",
                "The clock",
                &terminated,
                "stopped by SIGTERM",
            ),
            (
                "atomos-x.target",
                "The clock",
                &starting,
                "starts atomos-y.service",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            let said = reached(
                &mut rootfs,
                super::ID,
                &Reached {
                    target,
                    description,
                    by: service,
                },
            )
            .expect_err("refused")
            .to_string();
            assert!(
                said.contains(&format!("the target {target}: ")) && said.contains(named),
                "{named}: {said}"
            );
            assert!(rootfs.changes().is_empty(), "{said}");
        }
    }

    /// Requirement: STD-PERF-13 -- a deadline runs its service a span into
    /// every boot, and so says why as a unit says it, or is not written.
    /// Technique: equivalence partitioning of the reason -- none, blanks
    /// around it, an escape. Oracle: the definition of a reason
    /// (`super::super::is_reason`) and systemd.unit(5).
    #[test]
    fn a_deadline_without_a_reason_a_unit_says_is_refused_with_nothing_written() {
        for because in ["", " due", "a\\b"] {
            let mut rootfs = Rootfs::new();
            let said = deadline(
                &mut rootfs,
                super::ID,
                &Deadline {
                    because,
                    ..after_the_keyring()
                },
            )
            .expect_err("refused")
            .to_string();
            assert!(
                said.contains("the deadline of ") && said.contains(&format!("{because:?}")),
                "{because:?}: {said}"
            );
            assert!(rootfs.changes().is_empty(), "{said}");
        }
    }
}
