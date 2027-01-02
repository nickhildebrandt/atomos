// SPDX-License-Identifier: Apache-2.0

//! The machines of a project built at once (decision 0275 point 6; roadmap
//! M15.50, M15.79): a thread a machine, each with its seat in one run of
//! [`atomos_engine::actions`], whose list starts the steps of all of them
//! under the run's budget -- the processors this process may run on and the
//! memory the machine has -- each in the order of the critical path the
//! records of their builds before say. Each machine is handed with its own
//! settings file ([`Assigned`]), so a machine built beside others is bound
//! as it would be alone. A module of its own beside [`crate::build`], which
//! builds one machine and is handed its seat: what holds the machines
//! together is no business of one machine's build.

use std::path::Path;

use anyhow::Error;
use atomos_engine::actions::Seat;
use atomos_output::Output;

use crate::assignment::Assigned;
use crate::placing;
use crate::reading;

/// Each of `machines`, each with its own settings file, built by `making`
/// at once, each on a thread of its own with its seat in one run
/// ([`atomos_engine::actions`]),
/// its steps started by one run's list beside the other machines' (decision
/// 0275 point 6; roadmap M15.50, M15.79): what each build made, in the
/// project's order -- or the first failure in that order that is not a
/// machine stopped for another's, every other such failure said before it.
///
/// # Errors
///
/// The first failure, as above.
pub(crate) fn at_once<T: Send>(
    machines: &[Assigned<'_>],
    making: &(dyn Fn(Assigned<'_>, &Seat<'_>) -> Result<T, Error> + Sync),
    output: &Output,
) -> Result<Vec<T>, Error> {
    let run = atomos_engine::actions::Run::new(machines.len(), budget());
    // One machine is built on the command's thread: what its build asks of
    // a person -- the administrator's passphrase -- is asked where a prompt
    // may be, the one thread that takes the terminal's signals (atomos-tui's
    // "The terminal put back"). Several machines' command asks it before
    // they start ([`crate::program`], [`crate::testing`]).
    if let [machine] = machines {
        let seat = run.seat(0);
        let made = making(*machine, &seat);
        if made.is_ok() {
            seat.ended();
        }
        return made.map(|made| vec![made]);
    }
    let made: Vec<Result<T, Error>> = std::thread::scope(|threads| {
        let building: Vec<_> = (machines.iter().enumerate())
            .map(|(at, &machine)| {
                // Its seat before anything of it is made: a build that fails
                // before its steps stops the run's too.
                let seat = run.seat(at);
                threads.spawn(move || {
                    let made = making(machine, &seat);
                    if made.is_ok() {
                        seat.ended();
                    }
                    // What its reads kept, for the command's thread: where
                    // a refusal of its files is shown from.
                    (made, reading::Reads::taken())
                })
            })
            .collect();
        (building.into_iter())
            .map(|thread| {
                let (made, reads) = thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                reads.handed_in();
                made
            })
            .collect()
    });
    let (mut built, mut failed) = (Vec::new(), Vec::new());
    for made in made {
        match made {
            Ok(made) => built.push(made),
            Err(error) => failed.push(error),
        }
    }
    let mut failed = the_project_once(failed);
    // What stopped the run, first: a machine stopped for it is no news.
    failed.sort_by_key(stopped_for_another);
    let mut failed = failed.into_iter();
    match failed.next() {
        None => Ok(built),
        Some(first) => {
            for other in failed.filter(|error| !stopped_for_another(error)) {
                // As the command says its own failure: a refusal of a
                // configuration with its lines.
                reading::failed(output, &other);
            }
            Err(first)
        }
    }
}

/// `failed`, each machine's failure, with what holds the machines at the
/// lines of the project's file taken out of each machine's stop and said
/// once, in one stop of the project's file: one item for each finding
/// across every machine the run judged, one block to copy (S-ACK-7,
/// decision 0154 as amended 2027-01-01), as `validate` says it. That stop
/// stays in the first failure held there, after its own files, and keeps
/// that failure's place and form -- its context, a build's stop: which
/// failure the command ends with is as it was. A machine held at the
/// project's lines alone is said in that stop alone.
fn the_project_once(mut failed: Vec<Error>) -> Vec<Error> {
    let mut project: Option<(usize, atomos_config::warnings::Stopped)> = None;
    for (index, error) in failed.iter_mut().enumerate() {
        let Some(stopped) = unacknowledged(error) else {
            continue;
        };
        let (of_the_project, own): (Vec<_>, Vec<_>) = std::mem::take(&mut stopped.files)
            .into_iter()
            .partition(|file| file.in_the_project);
        stopped.files = own;
        for file in of_the_project {
            match &mut project {
                None => project = Some((index, file)),
                Some((_, project)) => {
                    for stop in file.stops {
                        if !project
                            .stops
                            .iter()
                            .any(|said| said.named() == stop.named())
                        {
                            project.stops.push(stop);
                        }
                    }
                }
            }
        }
    }
    if let Some((first, project)) = project
        && let Some(stopped) = failed.get_mut(first).and_then(unacknowledged)
    {
        stopped.files.push(project);
    }
    failed
        .retain_mut(|error| unacknowledged(error).is_none_or(|stopped| !stopped.files.is_empty()));
    failed
}

/// The stop `error` is, where it is one: of a configuration, or of the
/// build of its tree.
fn unacknowledged(error: &mut Error) -> Option<&mut atomos_config::warnings::Unacknowledged> {
    let refused = if error.is::<atomos_config::error::Error>() {
        error.downcast_mut::<atomos_config::error::Error>()?
    } else {
        match error.downcast_mut::<atomos_engine::build::Error>()? {
            atomos_engine::build::Error::Held(held)
            | atomos_engine::build::Error::Accounts(held) => &mut **held,
            _ => return None,
        }
    };
    match refused {
        atomos_config::error::Error::Unacknowledged(stopped) => Some(&mut **stopped),
        _ => None,
    }
}

/// What a run that builds several machines at once has: the processors this
/// process may run on, and the memory the machine has available to it
/// (`atomos_hardware::free::memory`: the machine's, or its control
/// groups' room where that is less) -- all of it where that is not known.
/// A bound that is there and cannot be read stops no build here: every
/// step of a build reads it again before it starts and is refused, saying
/// the group and why (`atomos_engine::sandbox::room::Free::now`), so that
/// no build runs past it.
fn budget() -> atomos_engine::actions::Budget {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    atomos_engine::actions::Budget {
        cores: u64::try_from(cores).unwrap_or(u64::MAX),
        memory_bytes: atomos_hardware::free::memory(Path::new("/")).unwrap_or(u64::MAX),
    }
}

/// Whether a machine's build failed only because the run stopped for
/// another machine's failure ([`atomos_engine::run::Error::Stopped`]).
fn stopped_for_another(error: &Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<atomos_engine::build::Error>(),
            Some(atomos_engine::build::Error::Run(run))
                if matches!(**run, atomos_engine::run::Error::Stopped { .. })
        )
    })
}

/// What each step of the machine whose files `named` names is expected to
/// cost, by its module and its summary: what it cost when it last ran, as
/// the record of the machine's build before says it; nothing where there
/// is no such record ([`atomos_engine::recorded::Recorded::expected`]).
pub(crate) fn expected_of(named: &placing::Named) -> atomos_engine::actions::Expectations {
    std::fs::read_to_string(named.record())
        .ok()
        .and_then(|text| atomos_engine::recorded::Recorded::earlier(&text))
        .map_or_else(Default::default, |earlier| earlier.expected)
}

#[cfg(test)]
mod tests {
    use atomos_engine::manifest;
    use atomos_engine::miss::{Miss, Outcome};

    use crate::assignment::Assigned;
    use crate::placing;
    use crate::reading::Place;

    /// Verifies: REQ-BUILD-741. Technique: partition. Oracle: specification.
    ///
    /// Machines built at once that all went through, one stopped for
    /// another's failure, one that failed of its own: what each made in the
    /// project's order, or the first failure of a machine's own in that
    /// order -- never a stopped machine's, whichever machine comes first.
    #[test]
    fn machines_built_at_once_answer_in_order_or_the_first_failure_of_their_own() {
        let places: Vec<Place> = ["a", "b", "c"]
            .iter()
            .map(|name| Place::File(std::path::PathBuf::from(name)))
            .collect();
        let machines: Vec<_> = places.iter().map(Assigned::unbound).collect();
        let name = |machine: Assigned<'_>| machine.place().file().display().to_string();
        let output = atomos_output::Output::new(false);
        let made = super::at_once(&machines, &|machine, _| Ok(name(machine)), &output);
        assert_eq!(made.expect("every one made"), ["a", "b", "c"]);
        let stopped = || {
            anyhow::Error::new(atomos_engine::build::Error::Run(Box::new(
                atomos_engine::run::Error::Stopped {
                    position: 1,
                    total: 2,
                    summary: "a step".to_owned(),
                },
            )))
            .context("a: building the image")
        };
        let failed = super::at_once(
            &machines,
            &|machine, _| match name(machine).as_str() {
                "a" => Err(stopped()),
                "b" => Err(anyhow::anyhow!("b: its own failure")),
                _ => Ok(name(machine)),
            },
            &output,
        )
        .expect_err("a failure");
        assert_eq!(failed.to_string(), "b: its own failure");
        assert!(!super::stopped_for_another(&failed));
        assert!(super::stopped_for_another(&stopped()));
        let others = anyhow::Error::new(atomos_engine::build::Error::Unversioned);
        assert!(
            !super::stopped_for_another(&others),
            "another of the engine's"
        );
        let alone = super::at_once(&machines[..1], &|_, _| Err::<String, _>(stopped()), &output);
        assert!(super::stopped_for_another(&alone.expect_err("stopped")));
    }

    /// Verifies: REQ-BUILD-741, REQ-VAULT-370. Technique: partition. Oracle: specification.
    ///
    /// One machine is built on the command's thread, where a prompt may ask
    /// what its build needs of a person; several each on a thread of their
    /// own. What each made is answered alike.
    #[test]
    fn one_machine_is_built_on_the_command_s_thread_and_several_apart() {
        let places: Vec<Place> = ["a", "b"]
            .iter()
            .map(|name| Place::File(std::path::PathBuf::from(name)))
            .collect();
        let machines: Vec<_> = places.iter().map(Assigned::unbound).collect();
        let output = atomos_output::Output::new(false);
        let command = std::thread::current().id();
        let on = |_: Assigned<'_>, _: &atomos_engine::actions::Seat<'_>| {
            Ok::<_, anyhow::Error>(std::thread::current().id() == command)
        };
        let alone = super::at_once(&machines[..1], &on, &output);
        assert_eq!(alone.expect("made"), [true]);
        let apart = super::at_once(&machines, &on, &output);
        assert_eq!(apart.expect("made"), [false, false]);
    }

    /// Verifies: REQ-BUILD-741. Technique: fault-injection. Oracle: specification.
    ///
    /// A machine's build that panics: the panic goes on in the command's
    /// thread, as it would have had the machine been built there, and the
    /// other machine's build, stopped by its seat dropped in the unwinding,
    /// ends rather than waits.
    #[test]
    fn a_machine_whose_build_panics_panics_the_command_and_stops_the_others() {
        let places: Vec<Place> = ["a", "b"]
            .iter()
            .map(|name| Place::File(std::path::PathBuf::from(name)))
            .collect();
        let machines: Vec<_> = places.iter().map(Assigned::unbound).collect();
        let output = atomos_output::Output::new(false);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::at_once(
                &machines,
                &|machine, seat| {
                    if machine.place().file() == std::path::Path::new("a") {
                        std::panic::panic_any("the machine's build panicked");
                    }
                    seat.said(atomos_engine::actions::Said::default());
                    Ok(())
                },
                &output,
            )
        }));
        let panic = unwound.expect_err("the panic goes on");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"the machine's build panicked")
        );
    }

    /// Verifies: REQ-BUILD-742. Technique: partition. Oracle: specification.
    ///
    /// The run's budget and what a machine's steps are expected to cost: at
    /// least a core, the memory as the machine says it; nothing expected of
    /// a machine whose build left no record, what its record says where it
    /// left one.
    #[test]
    fn a_run_has_this_process_s_cores_and_a_machine_expects_what_its_record_says() {
        let budget = super::budget();
        assert!(budget.cores >= 1, "{budget:?}");
        assert!(budget.memory_bytes > 0, "{budget:?}");
        let directory = tempfile::tempdir().expect("a directory");
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
            .expect("a configuration");
        let named = placing::Named::new(Some(&directory.path().join("gw.efi")), &config);
        assert_eq!(
            super::expected_of(&named),
            atomos_engine::actions::Expectations::default(),
            "no record"
        );
        let record = manifest::Manifest {
            steps: vec![manifest::Step {
                module: "packages",
                summary: "Install packages: vim".to_owned(),
                key: "5f1d".to_owned(),
                outcome: Outcome::Ran(Miss::FirstBuild),
                cost: Some(atomos_engine::accounting::Cost {
                    processor_microseconds: None,
                    memory_peak_bytes: Some(4096),
                }),
                recipes: Vec::new(),
            }],
            durations: vec![manifest::Timing {
                step: "Install packages: vim".to_owned(),
                key: Some("5f1d".to_owned()),
                phase: "step",
                module: Some("packages"),
                outcome: "ran",
                microseconds: 1_250_000,
                spent: None,
            }],
            ..crate::slot::tests::a_record_of("gw")
        };
        std::fs::write(named.record(), record.json()).expect("written");
        assert_eq!(
            super::expected_of(&named).of("packages", "Install packages: vim"),
            atomos_engine::actions::Expected {
                microseconds: 1_250_000,
                memory_bytes: 4096,
            }
        );
    }

    /// Verifies: S-ACK-7 in `build` and `test` (the review of
    /// acknowledgeform, finding 1). Technique: partition -- a machine held
    /// at its own lines and the project's, one at the project's alone, one
    /// by its build's stop at the project's by that finding and one of its
    /// own, a failure of another kind. Oracle: decision 0154 as amended 2027-01-01 -- one block for
    /// each file, one item for each finding across every machine the run
    /// judged -- and the failure the command ended with before: the first.
    #[test]
    fn what_holds_the_machines_at_the_project_s_lines_is_said_once_in_the_first_held() {
        use atomos_config::warnings::{Stop, Stopped, Unacknowledged, Warning};

        let stop = |warning: Warning, in_the_project: bool| Stop {
            warning,
            in_the_project,
            lapsed: None,
        };
        let shared = Warning::held(
            &atomos_config::warnings::CLIENTS_NOT_ISOLATED,
            "networks.isolation: none; project: office",
            "the clients of lan reach each other",
        )
        .of("lan");
        let stopped = |machine: &str, in_the_project: bool, warning: Warning| Stopped {
            path: format!("{machine}.atomos.yaml"),
            in_the_project,
            stops: vec![stop(warning, in_the_project)],
            listed: None,
        };
        let own = Warning::held(
            &atomos_config::warnings::DNS_WITHOUT_DNSSEC,
            "dns.dnssec: false",
            "the resolver does not check answers",
        );
        let gw = anyhow::Error::from(
            Unacknowledged {
                files: vec![
                    stopped("gw", false, own),
                    stopped("gw", true, shared.clone()),
                ],
            }
            .at(),
        )
        .context("building gw");
        let files = anyhow::Error::from(
            Unacknowledged {
                files: vec![stopped("files", true, shared.clone())],
            }
            .at(),
        )
        .context("building files");
        // Mail's build is held at the project's lines by that finding and
        // by one of its own there, which the one stop takes in beside it.
        let single = Warning::held(
            &atomos_config::warnings::SINGLE_POWER_FEED,
            "sites.power: one; project: office",
            "the site has one power feed",
        );
        let mail = anyhow::Error::from(atomos_engine::build::Error::Held(Box::new(
            Unacknowledged {
                files: vec![Stopped {
                    path: "mail.atomos.yaml".to_owned(),
                    in_the_project: true,
                    stops: vec![stop(shared, true), stop(single, true)],
                    listed: None,
                }],
            }
            .at(),
        )));
        let mut failed =
            super::the_project_once(vec![anyhow::anyhow!("the disk is full"), files, gw, mail]);
        assert_eq!(failed.len(), 3, "{failed:#?}");
        assert_eq!(failed[0].to_string(), "the disk is full");
        // The first failure held at the project's lines keeps its place and
        // its context, the project's one stop after its own files: the
        // machine held there alone is said in it alone.
        assert!(
            failed[1].to_string().starts_with("building files"),
            "{:#}",
            failed[1]
        );
        let project = super::unacknowledged(&mut failed[1]).expect("the project's stop");
        let [file] = project.files.as_slice() else {
            panic!("one file: {project}");
        };
        assert!(file.in_the_project);
        assert_eq!(
            file.stops
                .iter()
                .map(|stop| stop.warning.id())
                .collect::<Vec<_>>(),
            ["clients-not-isolated", "single-power-feed"],
            "{}",
            file.block()
        );
        let own = super::unacknowledged(&mut failed[2]).expect("gw's own stop");
        assert_eq!(
            own.files
                .iter()
                .map(|file| (file.path.as_str(), file.in_the_project))
                .collect::<Vec<_>>(),
            [("gw.atomos.yaml", false)]
        );
    }
}
