// SPDX-License-Identifier: Apache-2.0

//! A service's life as systemd leads it: whether its process keeps running
//! once it is up, which systemd can watch, and whether a failure of it is
//! answered by a start, which a debug run is.

use atomos_program_manifest::{Backoff, Kind, Recovery, Restart};

/// Requirement: D-20261224-1434-20 items 1 and 3 -- systemd watches what
/// keeps running once it is up, and starts the run after a failure in
/// debug where it starts one at all. Technique: a decision table over
/// every kind and every restart. Oracle: systemd.service(5) -- a
/// `oneshot`'s start is its run, and `WatchdogSec=` is watched from a
/// start's end on; `Restart=` names when a failure is answered by a
/// start, and `RestartForceExitStatus=` beside `Restart=no` answers none.
#[test]
fn what_keeps_running_and_what_starts_again_after_a_failure() {
    for (kind, keeps_running) in [
        (Kind::Simple, true),
        (Kind::Exec, true),
        (Kind::Notify, true),
        (Kind::Holding, true),
        (Kind::Forking, true),
        (Kind::Waiting("decision 0293, rule 2"), true),
        (Kind::Batch, false),
        (Kind::Oneshot, false),
        (Kind::Standing, false),
        (Kind::Held, false),
    ] {
        assert_eq!(kind.keeps_running(), keeps_running, "{kind:?}");
    }
    let recovery = Recovery {
        first: "1s",
        steps: 2,
        last: "1min",
    };
    let backoff = Backoff {
        status: 75,
        first: "1s",
        steps: 2,
        last: "1min",
    };
    for (restart, after_a_failure) in [
        (Restart::Always, true),
        (Restart::OnFailure, true),
        (Restart::OnFailureAfter("1s"), true),
        (Restart::Recovering(recovery), true),
        (Restart::Persisting(recovery), true),
        (Restart::Never, false),
        (Restart::OnceABoot, false),
        (Restart::Backing(backoff), false),
    ] {
        assert_eq!(restart.after_a_failure(), after_a_failure, "{restart:?}");
    }
}
