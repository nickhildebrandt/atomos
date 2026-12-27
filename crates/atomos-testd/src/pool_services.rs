// SPDX-License-Identifier: Apache-2.0

//! `pool-service-runs <pool> <service>`: one of the services that look
//! after a pool -- its scrub, its trim, the check of its devices' health,
//! the watch of its room -- run to its end where the pool is imported, and
//! ended well (roadmap M19.47).
//!
//! Run as systemd runs jobs, on its manager through atomos's one client of
//! it ([`service_manager::run`]): `StartUnit`, which joins a start job of
//! the service that is queued or running rather than starting it a second
//! time; its end, `JobRemoved`; how its run ended, the service's `Result`
//! and `ExecMainStatus`. And once in an asking ([`Asking`]) until ZFS says
//! something new: every ask of the claim after it in that asking -- the
//! round's asks again while the machine settles, a breaker's looks while it
//! waits -- is answered by that run as long as the count of `zpool events`
//! has not grown since the run ended. Asking again without new evidence
//! reads nothing the run did not, and a start at each ask met systemd's
//! start limit (`StartLimitBurst=`, five starts in ten seconds): a claim
//! then failed with systemd's refusal rather than its own reason, and a
//! start after the cause was gone was refused for ten seconds (found by
//! M19.46's sixth run). An event ZFS posted since -- a member resilvered, a
//! device faulted or came back -- is new evidence, and the next ask runs
//! the service again; the count is read after the run, so the events the
//! run itself posted (a scrub's start and end) are no new evidence. A count
//! that cannot be read is said, never taken for "nothing new". A new asking
//! -- a round, an ask on the daemon's line, a breaker's next wait -- runs
//! it again.
//!
//! The pool is asked first, by `zpool list`: a service of a pool that is
//! not imported would fail at once, an answer that says nothing of the
//! service, and is not started; that answer is no run's, and the next ask
//! asks again.

use std::time::Duration;

use atomos_error::said;
use atomos_test_world::patience::PATIENCE;

use crate::answer::{Answer, Asking, output_within, value};
use crate::service_manager::{self, Failed, Run};

/// What a pool's service is run by: the program that lists the pools ZFS
/// has imported, what counts the events ZFS posted, the bus systemd's
/// manager is asked on, and what runs a service to its end there -- what a
/// test stands in for.
#[derive(Debug, Clone, Copy)]
struct Machine<'a> {
    /// `zpool`.
    zpool: &'a str,
    /// [`events_posted`], by that `zpool`.
    events: fn(&str) -> Result<usize, String>,
    /// The system bus's address.
    bus: &'a str,
    /// [`service_manager::run`].
    run: fn(&str, &str, Duration) -> Result<Run, Failed>,
}

/// The machine's own.
const MACHINE: Machine<'static> = Machine {
    zpool: "zpool",
    events: events_posted,
    bus: atomos_dbus::address::SYSTEM_BUS,
    run: service_manager::run,
};

/// How many events ZFS has posted since the module was loaded, as `zpool`
/// lists them (`zpool events -H`, a line each): the evidence a kept run is
/// asked again on, as a pool that resilvered, was scrubbed or lost a member
/// posted one. Every pool's, as `zpool events` lists them all.
fn events_posted(zpool: &str) -> Result<usize, String> {
    let listed = output_within(&[zpool, "events", "-H"], PATIENCE)?;
    if listed.worked {
        Ok(listed.printed.lines().count())
    } else {
        Err(match listed.said.trim() {
            "" => format!("zpool events {}", listed.status()),
            said => said.to_owned(),
        })
    }
}

/// The answer to a claim of `kind` with `fields`, where it is a pool's
/// service run, within `asking`.
pub(crate) fn about(kind: &str, fields: &[&str], asking: &Asking) -> Option<Answer> {
    about_on(kind, fields, asking, MACHINE)
}

/// [`about`], as `machine` runs it.
fn about_on(kind: &str, fields: &[&str], asking: &Asking, machine: Machine<'_>) -> Option<Answer> {
    match (kind, fields) {
        ("pool-service-runs", [pool, service]) => Some(ran(pool, service, asking, machine)),
        _ => None,
    }
}

/// `service` of `pool` run to its end, as `machine` runs it: once in
/// `asking` until ZFS posts an event after its run -- new evidence, on which
/// it is run again -- and every ask meanwhile answered by that run, which the
/// asking keeps with the events posted when it ended; or why it was not
/// run, which it does not keep.
fn ran(pool: &str, service: &str, asking: &Asking, machine: Machine<'_>) -> Answer {
    if let Some((answer, seen)) = asking.ran(service) {
        match (machine.events)(machine.zpool) {
            Ok(posted) if posted <= seen => return answer,
            // Something new since: asked again, as the pool may have mended.
            Ok(_) => {}
            Err(why) => {
                return Answer::Failed(format!(
                    "whether ZFS posted an event since {service} ran could not be asked, so its \
                     run is not taken for its answer: {why}"
                ));
            }
        }
    }
    match output_within(&[machine.zpool, "list", "-H", "-o", "name", pool], PATIENCE) {
        Ok(listed) if listed.worked => {}
        Ok(listed) => {
            let said = match listed.said.trim() {
                "" => format!("zpool list {}", listed.status()),
                said => said.to_owned(),
            };
            return Answer::Failed(format!(
                "the pool {pool} is not imported, so {service} was not started: {said}"
            ));
        }
        Err(why) => {
            return Answer::Failed(format!(
                "whether the pool {pool} is imported could not be asked, so {service} was not \
                 started: {why}"
            ));
        }
    }
    let answer = match (machine.run)(machine.bus, service, PATIENCE) {
        Ok(run) => {
            let ended = format!(
                "its job ended {}, its result {}, its main process's status {}",
                run.job, run.result, run.status
            );
            if run.succeeded() {
                Answer::Ok(value(ended))
            } else {
                Answer::Failed(format!("{service} did not end well: {ended}"))
            }
        }
        Err(failed) => {
            return Answer::Failed(format!("{service} could not be run: {}", said(&failed)));
        }
    };
    // The events its run posted itself -- a scrub's start and end -- are
    // counted in: only what comes after it is new.
    match (machine.events)(machine.zpool) {
        Ok(posted) => {
            asking.keep(service, answer.clone(), posted);
            answer
        }
        Err(why) => Answer::Failed(format!(
            "{service} ran, but whether ZFS posted an event since could not be asked, so its \
             run is not taken for its answer: {why}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use super::{Machine, about, about_on, events_posted, ran};
    use crate::answer::{Answer, Asking};
    use crate::service_manager::{Failed, Run};

    /// The answer a service's run that ended well gives: what its run said.
    fn ended_well() -> Answer {
        Answer::Ok(crate::answer::value(
            "its job ended done, its result success, its main process's status 0",
        ))
    }

    thread_local! {
        /// The services each test's stand-in ran, in order.
        static RAN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        /// The events ZFS posted so far, as the stand-in counts them; none
        /// where asking them fails.
        static POSTED: Cell<Option<usize>> = const { Cell::new(Some(0)) };
        /// Whether the pool `healing.service` looks after has mended.
        static MENDED: Cell<bool> = const { Cell::new(false) };
    }

    /// A run of `service` as systemd's manager ends it: `failing.service`
    /// failed with status 1, `limited.service` refused by its start limit,
    /// `lost.service` whose job's end never came, `healing.service` failed
    /// until [`MENDED`], any other ended well.
    fn played(_bus: &str, service: &str, patience: Duration) -> Result<Run, Failed> {
        RAN.with(|ran| ran.borrow_mut().push(service.to_owned()));
        let run = |job: &str, result: &str, status| {
            Ok(Run {
                job: job.to_owned(),
                result: result.to_owned(),
                status,
            })
        };
        match service {
            "failing.service" => run("failed", "exit-code", 1),
            "healing.service" if !MENDED.get() => run("failed", "exit-code", 1),
            "limited.service" => run("failed", "start-limit-hit", 0),
            "lost.service" => Err(Failed::Unended(patience)),
            _ => run("done", "success", 0),
        }
    }

    /// The events ZFS posted, as [`POSTED`] has them.
    fn posted(_zpool: &str) -> Result<usize, String> {
        POSTED
            .get()
            .ok_or_else(|| "zpool events exit status: 1".to_owned())
    }

    /// The machine with every pool imported, or none, and its services run
    /// by [`played`].
    fn machine(imported: bool) -> Machine<'static> {
        Machine {
            zpool: if imported { "true" } else { "false" },
            events: posted,
            bus: "unix:path=/nonexistent/bus",
            run: played,
        }
    }

    /// The services run so far, taken.
    fn ran_so_far() -> Vec<String> {
        RAN.with(|ran| std::mem::take(&mut *ran.borrow_mut()))
    }

    /// Verifies: REQ-TEST-860. Technique: state-transition. Oracle: specification.
    /// An asking's first ask, its asks after, a new asking: systemd's job model, one
    /// run, its end the job's and the service's own word, and no start
    /// again while its answer stands.
    #[test]
    fn a_service_is_run_once_in_an_asking_and_its_run_answers_every_ask_after() {
        let _ = ran_so_far();
        let asking = Asking::default();
        for _ in 0..7 {
            assert_eq!(
                ran("data", "a.service", &asking, machine(true)),
                ended_well()
            );
        }
        let failed = Answer::Failed(
            "failing.service did not end well: its job ended failed, its result exit-code, its \
             main process's status 1"
                .to_owned(),
        );
        for _ in 0..7 {
            assert_eq!(
                ran("data", "failing.service", &asking, machine(true)),
                failed
            );
        }
        // Seven asks each, one run each: never near systemd's start limit.
        assert_eq!(ran_so_far(), ["a.service", "failing.service"]);
        // A new asking runs it again.
        let again = Asking::default();
        assert_eq!(
            ran("data", "failing.service", &again, machine(true)),
            failed
        );
        assert_eq!(ran_so_far(), ["failing.service"]);
    }

    /// Verifies: REQ-TEST-860. Technique: state-transition. Oracle: specification.
    /// A member back and resilvering while the round settles: the health
    /// check run mid-resilver fails, and its run answers every ask while ZFS
    /// posts nothing; the resilver's end posts an event, new evidence, on
    /// which it is run again and holds -- and answers by that run again.
    #[test]
    fn a_kept_run_is_run_again_once_zfs_posts_an_event_and_holds_once_mended() {
        let _ = ran_so_far();
        POSTED.set(Some(3));
        let asking = Asking::default();
        let failed = Answer::Failed(
            "healing.service did not end well: its job ended failed, its result exit-code, its \
             main process's status 1"
                .to_owned(),
        );
        for _ in 0..4 {
            assert_eq!(
                ran("data", "healing.service", &asking, machine(true)),
                failed
            );
        }
        assert_eq!(ran_so_far(), ["healing.service"]);
        // The resilver ends: the pool mends, and ZFS posts its event.
        MENDED.set(true);
        POSTED.set(Some(4));
        for _ in 0..4 {
            assert_eq!(
                ran("data", "healing.service", &asking, machine(true)),
                ended_well()
            );
        }
        assert_eq!(ran_so_far(), ["healing.service"]);
    }

    /// Verifies: REQ-TEST-860. Technique: partition, fault-injection. Oracle: specification.
    /// The events ZFS posted, counted as `zpool events -H` lists them -- none,
    /// one, its refusal, no such program -- and a count that cannot be asked
    /// is said, after a run and before a kept one is taken: never taken for
    /// nothing new.
    #[test]
    fn the_events_are_counted_and_one_that_cannot_be_asked_is_said() {
        assert_eq!(events_posted("true"), Ok(0));
        assert_eq!(events_posted("echo"), Ok(1), "echo prints `events -H`");
        assert_eq!(
            events_posted("false"),
            Err("zpool events exit status: 1".to_owned())
        );
        assert!(events_posted("/nonexistent/zpool").is_err());
        // What the program says of its failure is the failure said.
        let why = events_posted("cat").expect_err("cat knows no -H");
        assert!(why.starts_with("cat:"), "{why}");
        let _ = ran_so_far();
        let asking = Asking::default();
        POSTED.set(None);
        assert_eq!(
            ran("data", "a.service", &asking, machine(true)),
            Answer::Failed(
                "a.service ran, but whether ZFS posted an event since could not be asked, so its \
                 run is not taken for its answer: zpool events exit status: 1"
                    .to_owned()
            )
        );
        POSTED.set(Some(0));
        assert_eq!(
            ran("data", "a.service", &asking, machine(true)),
            ended_well()
        );
        POSTED.set(None);
        assert_eq!(
            ran("data", "a.service", &asking, machine(true)),
            Answer::Failed(
                "whether ZFS posted an event since a.service ran could not be asked, so its run \
                 is not taken for its answer: zpool events exit status: 1"
                    .to_owned()
            )
        );
        assert_eq!(ran_so_far(), ["a.service", "a.service"]);
    }

    /// Verifies: REQ-TEST-860. Technique: partition. Oracle: specification.
    /// The pool not imported, the run's end not said, systemd's refusal, a
    /// failure, a success -- each said for its own reason, and only a
    /// run's answer kept.
    #[test]
    fn what_is_no_run_s_answer_is_asked_again_and_each_failure_says_its_reason() {
        let _ = ran_so_far();
        let asking = Asking::default();
        for _ in 0..2 {
            let Answer::Failed(why) = ran("data", "a.service", &asking, machine(false)) else {
                panic!("held without its pool");
            };
            assert_eq!(
                why,
                "the pool data is not imported, so a.service was not started: zpool list exit \
                 status: 1"
            );
        }
        assert_eq!(ran_so_far(), Vec::<String>::new());
        for _ in 0..2 {
            assert_eq!(
                ran("data", "lost.service", &asking, machine(true)),
                Answer::Failed(
                    "lost.service could not be run: the start job's end was not said within 60s"
                        .to_owned()
                )
            );
        }
        assert_eq!(ran_so_far(), ["lost.service", "lost.service"]);
        assert_eq!(
            ran("data", "limited.service", &asking, machine(true)),
            Answer::Failed(
                "limited.service did not end well: its job ended failed, its result \
                 start-limit-hit, its main process's status 0"
                    .to_owned()
            )
        );
        let unasked = Machine {
            zpool: "/nonexistent/zpool",
            events: posted,
            bus: "unix:path=/nonexistent/bus",
            run: played,
        };
        let Answer::Failed(why) = ran("data", "a.service", &asking, unasked) else {
            panic!("held without asking its pool");
        };
        assert!(
            why.starts_with(
                "whether the pool data is imported could not be asked, so a.service was not \
                 started: "
            ),
            "{why}"
        );
        // A zpool that says why it lists no such pool: said as it said it.
        let saying = Machine {
            zpool: "cat",
            ..machine(true)
        };
        let Answer::Failed(why) = ran("data", "a.service", &asking, saying) else {
            panic!("held where zpool listed nothing");
        };
        assert!(
            why.starts_with("the pool data is not imported, so a.service was not started: cat: "),
            "{why}"
        );
    }

    /// Verifies: REQ-TEST-860. Technique: syntax. Oracle: specification.
    /// Its kind and fields, and others: docs/boot/testd.md's table of kinds.
    #[test]
    fn it_answers_its_kind_with_a_pool_and_a_service_alone() {
        let asking = Asking::default();
        assert!(about("pool-service-runs", &["data"], &asking).is_none());
        assert!(about("pool-service-runs", &["data", "a", "b"], &asking).is_none());
        assert!(about("command-succeeds", &["data", "a.service"], &asking).is_none());
        assert_eq!(
            about_on(
                "pool-service-runs",
                &["data", "a.service"],
                &asking,
                machine(true)
            ),
            Some(ended_well())
        );
    }
}
