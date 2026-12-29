// SPDX-License-Identifier: Apache-2.0

//! A program past its stage's limit: ended by the watchdog and named, a
//! maintainer script by its package and a recipe's program by its command
//! line, and the next run builds as after any other failure (decision 0051,
//! roadmap M24.6); and a program a loaded processor keeps waiting, credited
//! its waits (decision 0051, amended 2026-12-29).

use std::collections::BTreeMap;
use std::path::Path;

use atomos_engine::sandbox::{self, Sandbox};
use atomos_modulekit::facility::Recipe;

use super::{ROOM, SENTINEL, STARTED, path_only, pool_of, shell, with_a_shell};

/// A maintainer script that hangs, run past its stage's limit: the watchdog
/// ends it, names the package and the script, and the sandbox runs the next
/// program as if the run had failed any other way (decision 0051); and a
/// recipe's program, named by its command line (requirement M24.6;
/// technique: one hung program per sandbox; oracle: the watchdog's report
/// and the next run's result).
pub(super) fn ended_past_its_limit(work: &Path) {
    let sandbox = Sandbox::with_helper(
        work,
        pool_of(work),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    a_script_ended_past_its_limit(&sandbox);
    a_recipe_ended_past_its_limit(&sandbox);
}

/// The limit of a stage whose program hangs: short, for the test's time,
/// and made to be passed. It counts from the program's word that it started
/// ([`begun_once_started`]).
const PASSED: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::seconds(1);

/// The limit of a stage that is to end: a step's, as every step of
/// atomos-engine's tests carries it (a module's step that builds a recipe
/// carries ten minutes and more). Counted from the stage's beginning, as a
/// build counts it, its span on the clock grows with the machine's load, and
/// a minute is far beyond what load draws a build of milliseconds out to.
const KEPT: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::minutes(1);

/// `run`, whose program says [`STARTED`] and then hangs, with its stage
/// begun once the program has said it: the limit counts the program's time
/// alone, and the sandbox's start, which a loaded machine draws out, is
/// waited for as the event it is (CONTRIBUTING §5d rule 45), never raced
/// by the limit. A program that never says it is ended all the same, its
/// stage begun when the wait for a start is over, and the test fails with
/// how the run ended and what it said.
fn begun_once_started<R: Send>(
    progress: &dyn atomos_engine::progress::Progress,
    run: impl FnOnce() -> Result<R, sandbox::Error> + Send,
) -> Result<R, sandbox::Error> {
    let log = atomos_testkit::heard::listen();
    std::thread::scope(|scope| {
        let running = scope.spawn(atomos_testkit::heard::inherited(run));
        let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        let started = log.awaited(|line| line.trim() == STARTED, until);
        progress.began(0);
        let ran = running
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        assert!(
            started,
            "the program never said it started; the run {}; it said:\n{log}",
            ran.as_ref().map_or_else(
                |error| format!("failed: {}", atomos_error::said(error)),
                |_| "ended".to_owned()
            )
        );
        ran
    })
}

/// [`ended_past_its_limit`]'s maintainer script, in a run of packages.
fn a_script_ended_past_its_limit(sandbox: &Sandbox) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Running};

    let hangs = shell(&format!(
        "mkdir -p /var/lib/dpkg/info
         printf '#!/bin/sh\\necho {STARTED}\\nbusybox sleep 600\\n' > /var/lib/dpkg/info/demo.postinst
         chmod 755 /var/lib/dpkg/info/demo.postinst
         /var/lib/dpkg/info/demo.postinst configure"
    ));
    let mut image = with_a_shell();
    let bounds = [Bound {
        what: "step \"Install demo\" (module demo)".to_owned(),
        limit: PASSED,
    }];
    // A build that fetches nothing: its fetcher's waits are none.
    let waits = atomos_oci::fetch::Fetcher::default().waits();
    let started = std::time::Instant::now();
    let (ran, overran) = watchdog::within(&bounds, (&Silent, sandbox, &waits), None, |progress| {
        begun_once_started(progress, || {
            sandbox.run(&mut image, &hangs, (&path_only(), ROOM))
        })
    });
    let took = started.elapsed();
    assert!(ran.is_err(), "a run whose programs were killed fails");
    assert!(
        took < std::time::Duration::from_secs(60),
        "ended in {took:?}"
    );
    let overran = overran.expect("past its limit");
    assert_eq!(
        overran.running,
        Running::Script {
            package: "demo".to_owned(),
            script: "postinst".to_owned(),
            path: "/var/lib/dpkg/info/demo.postinst".to_owned(),
        },
        "{overran}"
    );
    assert!(
        !image.exists("/var/lib/dpkg/info/demo.postinst"),
        "a run that was ended changes nothing"
    );
    sandbox
        .run(&mut image, &shell("touch /after"), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("the next run: {}", atomos_error::said(&error)));
    assert!(image.exists("/after"), "the next run runs");
}

/// [`ended_past_its_limit`]'s recipe (requirement M24.6, the watchdog's one
/// place a run starts kept for both sandboxes): a program that hangs is
/// ended at its limit and named by its command line, and the next build in
/// the same sandbox builds, held to a step's limit as any build is.
fn a_recipe_ended_past_its_limit(sandbox: &Sandbox) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Running};

    let root = with_a_shell();
    let environment = path_only();
    let recipe_built_by = |commands: &[Vec<String>]| {
        let recipe = Recipe {
            root: &root,
            sources: &[],
            declared: &BTreeMap::new(),
        };
        sandbox.build(&recipe, commands, (&environment, ROOM))
    };
    let bounds = |limit| {
        [Bound {
            what: "step \"Build demo\" (module demo)".to_owned(),
            limit,
        }]
    };
    // A build that fetches nothing: its fetcher's waits are none.
    let waits = atomos_oci::fetch::Fetcher::default().waits();
    let hangs = shell(&format!("echo {STARTED}; exec busybox sleep 600"));
    let started = std::time::Instant::now();
    let (built, overran) = watchdog::within(
        &bounds(PASSED),
        (&Silent, sandbox, &waits),
        None,
        |progress| begun_once_started(progress, || recipe_built_by(&hangs)),
    );
    let took = started.elapsed();
    assert!(built.is_err(), "a build whose programs were killed fails");
    assert!(
        took < std::time::Duration::from_secs(60),
        "ended in {took:?}"
    );
    let overran = overran.expect("past its limit");
    assert!(
        matches!(&overran.running, Running::Program { command, .. } if command.contains("sleep 600")),
        "{overran}"
    );
    let (after, overran) = watchdog::within(
        &bounds(KEPT),
        (&Silent, sandbox, &waits),
        None,
        |progress| {
            progress.began(0);
            recipe_built_by(&shell("echo after > /destination/after"))
        },
    );
    assert!(overran.is_none(), "within its limit");
    let after =
        after.unwrap_or_else(|error| panic!("the next build: {}", atomos_error::said(&error)));
    assert_eq!(
        after.read("/after"),
        Some(&b"after\n"[..]),
        "the next build builds"
    );
}

/// The processor's work of [`credited_its_waits_for_a_loaded_processor`]'s
/// program: a count a shell steps through, a fraction of a second alone on
/// a processor of a build machine.
const COUNTED: u32 = 1_000_000;

/// The limit of a stage whose program a loaded processor keeps waiting:
/// several times what its own work takes on the processor (about a second
/// on a build machine, measurement 0530), and far below what it takes on
/// the clock where it has a fortieth of it.
const LOADED: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::seconds(8);

/// The programs beside it on its processor: it has a fortieth of it.
const BESIDE: usize = 39;

/// A program held to a fortieth of one processor by programs beside it,
/// and still working: with the build's waits for the machine read from a
/// group of its run's own, its stage is credited the time it waited and not
/// ended; with only its waits for files, the same stage is ended at its
/// limit. Asleep under the same load, it is ended at its limit: a sleep is
/// no wait for the machine (requirement REQ-BUILD-767, decision 0051 amended
/// 2026-12-29; technique: scenario, a breaker beside the mend; oracle: the
/// watchdog's verdict and the kernel's own account of the run's group).
///
/// Verifies: REQ-BUILD-767
///
/// The group: one the test lays beneath its own and moves itself into,
/// marked delegated as a service manager marks a group it delegates
/// (`atomos_testkit::control_group`), so that the build's sandbox makes
/// each run a group of its own beneath it; the test is moved back and the
/// group released whatever the test's end.
pub(super) fn credited_its_waits_for_a_loaded_processor(work: &Path) {
    use atomos_engine::progress::Silent;
    use atomos_engine::watchdog::{self, Bound, Waiting};

    let heard = atomos_testkit::heard::listen();
    let delegated = atomos_testkit::control_group::Delegated::laid("atomos-test-delegated")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (sandbox, accounting) = Sandbox::with_helper(
        work,
        pool_of(work),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
    .measured();
    let bounds = [Bound {
        what: "step \"Build the image's caches\" (module demo)".to_owned(),
        limit: LOADED,
    }];
    let files = atomos_oci::fetch::Fetcher::default().waits();
    let both = Waiting {
        files: &files,
        machine: &accounting,
    };
    let counts = shell(&format!(
        "i=0; while [ $i -lt {COUNTED} ]; do i=$((i+1)); done"
    ));
    let loaded = Loaded::beside(BESIDE);

    // With its waits for the machine: credited, and not ended.
    let mut image = with_a_shell();
    let (ran, overran) = loaded.on_its_processor(|| {
        watchdog::within(&bounds, (&Silent, &sandbox, &both), None, |progress| {
            progress.began(0);
            sandbox.run(&mut image, &counts, (&path_only(), ROOM))
        })
    });
    let waited = accounting.waited();
    assert_eq!(
        overran.as_ref().map(ToString::to_string),
        None,
        "its waits for the machine credited, {waited:?}; the test's group {}",
        delegated.path().display()
    );
    ran.unwrap_or_else(|error| panic!("the run: {}", atomos_error::said(&error)));
    assert!(
        waited.processor > std::time::Duration::ZERO,
        "the run waited for its processor: {waited:?}"
    );
    assert_eq!(runs_left(&delegated), 0, "the run's group taken away");
    let unread: Vec<String> = heard
        .heard()
        .into_iter()
        .map(|(_, line)| line)
        .filter(|line| line.contains("not read") || line.contains("not counted"))
        .collect();
    assert_eq!(
        unread,
        Vec::<String>::new(),
        "the programs' bytes and waits read"
    );

    // The breaker: its waits for files alone, the clock the wall's.
    let mut image = with_a_shell();
    let (ran, overran) = loaded.on_its_processor(|| {
        watchdog::within(&bounds, (&Silent, &sandbox, &files), None, |progress| {
            progress.began(0);
            sandbox.run(&mut image, &counts, (&path_only(), ROOM))
        })
    });
    assert!(ran.is_err(), "a run whose programs were killed fails");
    assert!(overran.is_some(), "on the wall's clock, past its limit");
    assert_eq!(runs_left(&delegated), 0, "the run's group taken away");

    // Asleep under the same load: ended at its limit, credited no more
    // than its start waited.
    let mut image = with_a_shell();
    let sleeps = shell(&format!("echo {STARTED}; exec busybox sleep 600"));
    let (ran, overran) = loaded.on_its_processor(|| {
        watchdog::within(&bounds, (&Silent, &sandbox, &both), None, |progress| {
            begun_once_started(progress, || {
                sandbox.run(&mut image, &sleeps, (&path_only(), ROOM))
            })
        })
    });
    assert!(ran.is_err(), "a run whose programs were killed fails");
    let overran = overran.expect("asleep past its limit");
    assert!(
        overran.credited.total() < LOADED.duration(),
        "a sleep is no wait for the machine: {overran}"
    );
    assert_eq!(runs_left(&delegated), 0, "the run's group taken away");
    // The sandbox's own processes ended, and the group released, as the
    // handle asserts.
    drop((sandbox, accounting));
    drop(delegated);
}

/// The groups the build left beneath the test's, but the one it holds itself
/// in, [`atomos_engine::accounting::ENGINE`], and what lies beneath that.
fn runs_left(delegated: &atomos_testkit::control_group::Delegated) -> usize {
    let own = delegated.path().join(atomos_engine::accounting::ENGINE);
    delegated
        .beneath()
        .iter()
        .filter(|group| !group.starts_with(&own))
        .count()
}

/// Programs that spin beside the work on one processor -- threads of this
/// test, each held to it.
struct Loaded {
    processor: usize,
    beside: usize,
}

impl Loaded {
    /// `beside` spinners, on the last processor this test may run on.
    fn beside(beside: usize) -> Self {
        let own = atomos_syscall::thread::gettid().expect("this thread");
        let processor = *atomos_syscall::process::sched_getaffinity(own)
            .expect("its processors")
            .last()
            .expect("one at the least");
        Self { processor, beside }
    }

    /// `work` done on the processor, the spinners beside it, this thread
    /// held to it -- and what it starts, which inherits it -- and let go of
    /// to every processor it had before, whatever `work`'s end.
    fn on_its_processor<T>(&self, work: impl FnOnce() -> T) -> T {
        let own = atomos_syscall::thread::gettid().expect("this thread");
        let all = atomos_syscall::process::sched_getaffinity(own).expect("its processors");
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..self.beside {
                scope.spawn(|| {
                    let spinner = atomos_syscall::thread::gettid().expect("a spinner");
                    atomos_syscall::process::sched_setaffinity(spinner, &[self.processor])
                        .expect("held to the processor");
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                });
            }
            let _released = Released(&stop, &all);
            atomos_syscall::process::sched_setaffinity(own, &[self.processor])
                .expect("held to the processor");
            work()
        })
    }
}

/// What [`Loaded::on_its_processor`] lets go of as it is dropped: its
/// spinners told to stop, and the thread given back every processor it
/// had.
struct Released<'a>(&'a std::sync::atomic::AtomicBool, &'a [usize]);

impl Drop for Released<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(own) = atomos_syscall::thread::gettid() {
            let _ = atomos_syscall::process::sched_setaffinity(own, self.1);
        }
    }
}
