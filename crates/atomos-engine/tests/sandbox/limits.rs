// SPDX-License-Identifier: Apache-2.0

//! A program past its stage's limit: ended by the watchdog and named, a
//! maintainer script by its package and a recipe's program by its command
//! line, and the next run builds as after any other failure (decision 0051,
//! roadmap M24.6).

use std::collections::BTreeMap;
use std::path::Path;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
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
pub(super) const PASSED: atomos_modulekit::limit::Limit =
    atomos_modulekit::limit::Limit::seconds(1);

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
pub(super) fn begun_once_started<R: Send, E: std::error::Error + Send>(
    progress: &dyn atomos_engine::progress::Progress,
    run: impl FnOnce() -> Result<R, E> + Send,
) -> Result<R, E> {
    let log = atomos_testkit::heard::listen();
    std::thread::scope(|scope| {
        let running = scope.spawn(atomos_journal::event::inherited(run));
        let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        let started = log.awaited_debug(
            sandbox::PROGRAM_WROTE,
            |fields| {
                fields.iter().any(|(name, line)| {
                    name == sandbox::PROGRAM_LINE.word() && line.trim() == STARTED
                })
            },
            until,
        );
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
    let bounds = [Bound::clock(
        "step \"Install demo\" (module demo)".to_owned(),
        PASSED,
    )];
    // A build that fetches nothing: its fetcher's waits are none.
    let waits = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority)).waits();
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
        [Bound::clock(
            "step \"Build demo\" (module demo)".to_owned(),
            limit,
        )]
    };
    // A build that fetches nothing: its fetcher's waits are none.
    let waits = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority)).waits();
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
