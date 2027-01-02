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

use atomos_engine::actions::Seat;
use atomos_error::Error;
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
            atomos_error::Error::new(atomos_engine::build::Error::Run(Box::new(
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
                "b" => Err(atomos_error::Error::message("b: its own failure")),
                _ => Ok(name(machine)),
            },
            &output,
        )
        .expect_err("a failure");
        assert_eq!(failed.to_string(), "b: its own failure");
        assert!(!super::stopped_for_another(&failed));
        assert!(super::stopped_for_another(&stopped()));
        let others = atomos_error::Error::new(atomos_engine::build::Error::Unversioned);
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
            Ok::<_, atomos_error::Error>(std::thread::current().id() == command)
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
}
