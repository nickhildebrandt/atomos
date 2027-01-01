// SPDX-License-Identifier: Apache-2.0

//! `service-manager run NAME SECONDS`: a unit started for a run of its
//! own, begun after whatever the caller prepared, and the journal's end
//! named from which that run's lines, and no other run's, are read -- the
//! one step by which a claim that prepares something and then starts a
//! unit is judged by the run it asked for.
//!
//! A start is no promise of a run. systemd merges a start into a run under
//! way, and into a start already queued (`systemd.unit(5)`, "Jobs"): a
//! claim whose start met a run begun before its preparation was judged by
//! that run, which had read the machine as it was before (the threat feed's
//! `tests:a-needed-address-is-taken-out-of-a-version`, 2026-12-27: a start
//! of the fetcher queued as the claim before's run ended -- at the guest's
//! 00:00:11, inside its timer's elapse and spread, though no line names its
//! origin -- began a run the claim's `systemctl start --wait` joined). And
//! a run is read by its unit after a cursor (decision 0256 §1, measurement
//! 0523), which holds only the run's own lines where no other run of the
//! unit wrote after it. So the step:
//!
//! 1. holds the unit loaded from the start on (`Ref`,
//!    [`unit::referenced`]), until it leaves the bus: a unit at rest that
//!    nothing else holds -- the restore check's, say, which no timer
//!    triggers -- systemd collects at its next turn, well within the
//!    cursor's synchronisation, and the start loads it anew; its first
//!    change is then said by `UnitNew`, not `PropertiesChanged`, and a run
//!    the manager says no more of before its job's end would be taken for
//!    none begun. Held, its course is said on its one object, as the
//!    service manager's QEMU test holds with units nothing else holds;
//! 2. waits, within the one deadline the caller gives, until the unit has
//!    no run under way and no job queued -- `inactive` or `failed`, or
//!    waiting to be started again (`auto-restart`), which a start hurries:
//!    systemd begins the restart at the request (service.c's `service_start`
//!    at v257), a run begun after it;
//! 3. takes the journal's cursor then ([`crate::journal::cursor`]), once
//!    journald has written what it was sent before (`journalctl --sync`):
//!    the run waited out has ended, its processes gone, and what they wrote
//!    on their streams lies in journald's sockets, which the
//!    synchronisation empties -- the lines of a run waited out lie before
//!    the cursor, however late journald read them, as the service manager's
//!    QEMU test shows: journald held through the run's end and let go only
//!    once the step's synchronisation waits for it; and asks
//!    the unit's state once more, so that a run begun between the rest and
//!    the cursor -- whose first lines would lie before it -- is waited out
//!    as well, and the cursor taken again;
//! 4. starts it, and holds the first invocation the manager says after
//!    that, other than the one the unit ended last, to be the run: begun
//!    after the cursor, so after the caller's preparation, whichever start
//!    began it; and waits for the start's job to end and for that run to
//!    end -- judged ended by the unit's state only once the job has:
//!    systemd 257 says a run's invocation first while the unit still stands
//!    as it was, `inactive` with the job queued (the system manager of the
//!    threat feed's guest, 2026-12-27), and says the unit as it stands just
//!    before the job's end (`bus_job_send_removed_signal`) -- a oneshot's
//!    job ends with its run.
//!
//! It answers a `Waited=` line for each run it waited out, once, as it
//! begins to wait on it -- the invocation of the run under way, or, where
//! only a job is queued, of the run the unit ended last, empty where it
//! never ran -- then `Cursor=`, the journal's end it took, before the start,
//! so that a caller whose start failed reads why after it as well; and
//! fails, as `systemctl start` fails, where the start's job ended otherwise
//! than `done` -- a oneshot's job ends with its run, as the run ended. Where
//! it names no run, it says what it got instead: the run still under way
//! at its deadline, or the start's end with no run begun. The run itself is
//! read by its unit after that cursor
//! (`atomos_config::expectations::reading::run_of`), never by its
//! invocation (C-JOURNAL-1).
//!
//! Every word comes from the manager on the bus, as it happens -- its unit's
//! `PropertiesChanged` and its jobs' `JobRemoved`, to which the step
//! subscribes before it reads the unit's state -- so that nothing is asked
//! again and again, and no change falls between a reading and a wait; what
//! came while its calls waited, older than the state it reads, it passes
//! over.

use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_systemd_client::manager::{self, Instance, Job, JobRemoved, Mode};
use atomos_systemd_client::unit::{self, Activation, ActiveState, UnitPath};

use crate::service_manager::Failed;

/// The state of a service that waits to be started again after its run
/// ended (`RestartSec=`): a start begins the run at once.
const AUTO_RESTART: &str = "auto-restart";

/// Whether the unit in `activation` has no run under way and no job queued:
/// a start of it then begins a run of its own.
fn at_rest(activation: &Activation) -> bool {
    activation.job.is_none()
        && (matches!(
            activation.active_state,
            ActiveState::Inactive | ActiveState::Failed
        ) || activation.sub_state == AUTO_RESTART)
}

/// Whether the run in `activation` has ended: the unit inactive, failed,
/// or waiting to be started again.
fn ended(activation: &Activation) -> bool {
    matches!(
        activation.active_state,
        ActiveState::Inactive | ActiveState::Failed
    ) || activation.sub_state == AUTO_RESTART
}

/// An invocation as the journal writes it: lower-case hexadecimal.
fn named(invocation: &[u8]) -> String {
    atomos_hexadecimal::encode(invocation)
}

/// What the unit is, in words: its states, its job and its run.
pub(crate) fn unit_said(activation: &Activation) -> String {
    let job = activation.job.map_or_else(
        || "no job queued".to_owned(),
        |job| format!("job {job} queued"),
    );
    let run = if activation.invocation.is_empty() {
        "no run yet".to_owned()
    } else {
        format!("run {}", named(&activation.invocation))
    };
    format!(
        "{} ({}), {job}, {run}",
        activation.active_state.word(),
        activation.sub_state
    )
}

/// The course of the run a start began, as the manager's words on it come.
#[derive(Debug)]
struct Course {
    /// The run the unit ended last as it came to rest: no run of the start.
    before: Vec<u8>,
    /// The start's job.
    job: Job,
    /// How the start's job ended, once it has.
    job_ended: Option<String>,
    /// The first run begun after the unit came to rest, once it has begun.
    run: Option<Vec<u8>>,
    /// Whether that run has ended.
    run_ended: bool,
    /// What the manager said last.
    last: Activation,
}

/// The run a start began, named: its invocation, and how the start's job
/// ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Ran {
    /// The run's invocation.
    pub(crate) invocation: Vec<u8>,
    /// How the start's job ended: `done`, or, for a oneshot whose run
    /// failed, `failed` (`JobRemoved`'s result) -- where a oneshot restarts
    /// on failure, its job outlives the run named and says how the last
    /// run ended.
    pub(crate) job: String,
}

/// Where a course stands.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// The run begun after the unit came to rest has ended, and the start's
    /// job too: the run, named.
    Named(Ran),
    /// The start's job ended and no run began: what it ended as.
    Unbegun(String),
    /// Still under way.
    Running,
}

impl Course {
    /// The course of the start whose job is `job`, of a unit that came to
    /// rest as `rest` says.
    fn new(rest: Activation, job: Job) -> Self {
        Self {
            before: rest.invocation.clone(),
            job,
            job_ended: None,
            run: None,
            run_ended: false,
            last: rest,
        }
    }

    /// The manager's word that a job ended: the start's, where it is -- the
    /// unit as the manager said it last is the unit at the job's end.
    fn job_removed(&mut self, removed: &JobRemoved) {
        if removed.job == self.job {
            self.job_ended = Some(removed.result.clone());
            self.judged();
        }
    }

    /// The manager's word on the unit: a run begun, under way, or ended.
    fn changed(&mut self, now: Activation) {
        if self.run.is_none() && !now.invocation.is_empty() && now.invocation != self.before {
            self.run = Some(now.invocation.clone());
        }
        self.last = now;
        self.judged();
    }

    /// Whether the run has ended, as the manager said the unit last: a
    /// later run begun ends it; a state at rest only once the start's job
    /// ended, as before that the unit is said at rest with the run's
    /// invocation as the run begins.
    fn judged(&mut self) {
        if let Some(run) = &self.run {
            self.run_ended = self.run_ended
                || self.last.invocation != *run
                || (self.job_ended.is_some() && ended(&self.last));
        }
    }

    /// Where it stands. The manager says a unit's changes before the end of
    /// the job that made them (`bus_job_send_removed_signal`, as the
    /// client's recording of systemd 257 has it): a job ended with no run
    /// said is a start that began none.
    fn standing(&self) -> Standing {
        match (&self.job_ended, &self.run) {
            (Some(job), Some(run)) if self.run_ended => Standing::Named(Ran {
                invocation: run.clone(),
                job: job.clone(),
            }),
            (Some(result), None) => Standing::Unbegun(result.clone()),
            _ => Standing::Running,
        }
    }

    /// What it got by its deadline, `seconds` after it began, in words.
    fn unfinished(&self, name: &str, seconds: u64) -> String {
        let job = self.job_ended.as_ref().map_or_else(
            || "the start's job had not ended".to_owned(),
            |result| format!("the start's job ended as {result}"),
        );
        let run = match &self.run {
            Some(run) if self.run_ended => {
                format!("run {}, begun after the start, ended", named(run))
            }
            Some(run) => format!("run {}, begun after the start, under way", named(run)),
            None => "no run begun after the start".to_owned(),
        };
        format!(
            "{name} was started for a run of its own and none was named within {seconds} s: {job}, \
             {run}; the unit {} -- its journal says what holds its run or its job",
            unit_said(&self.last)
        )
    }
}

/// The time left until `deadline`.
pub(crate) fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// The next of the manager's words on the unit at `path` or on a job, as
/// `owner`, its unique name, sends them, within `deadline`: `None` where none
/// came in time.
pub(crate) fn heard(
    bus: &mut Connection,
    owner: &str,
    path: &UnitPath,
    deadline: Instant,
) -> Result<Option<Heard>, Failed> {
    loop {
        // Past the deadline, nothing more is heard: a stream of other
        // units' words, always ready, holds it no longer.
        let Some(message) = bus
            .receive(left(deadline))
            .map_err(Failed::Bus)?
            .filter(|_| !left(deadline).is_zero())
        else {
            return Ok(None);
        };
        if let Some(word) = Heard::read(&message, owner, path) {
            return Ok(Some(word));
        }
    }
}

/// A word of the manager's the step hears.
pub(crate) enum Heard {
    /// A change of the unit.
    Changed(Activation),
    /// A job's end.
    Removed(JobRemoved),
}

impl Heard {
    /// The word `message` is, where it is the manager's, `owner`'s, on the
    /// unit at `path` or on a job.
    fn read(message: &Message, owner: &str, path: &UnitPath) -> Option<Self> {
        Activation::changed(message, owner, path)
            .map(Self::Changed)
            .or_else(|| JobRemoved::read(message, owner).map(Self::Removed))
    }
}

/// The unit `name` started on `bus` for a run of its own once it came to
/// rest, within `within` in all, the journal's end taken by `journalctl`
/// before the start: the run, after each line `said` is given as it comes
/// -- `Waited=` and the invocation of each run it waited out, a line as it
/// begins to wait, and `Cursor=` and the journal's end before the start.
///
/// # Errors
///
/// [`Failed::Unrested`] where the unit did not come to rest in time,
/// [`Failed::Cursor`] where the journal's end could not be read,
/// [`Failed::Unnamed`] where no run of the start was named in time, or the
/// start's job ended with none begun, [`Failed::Uncounted`] where the
/// deadline lies past what the clock counts; the manager's refusal, and
/// what failed on the bus.
pub(crate) fn fresh_run(
    bus: &mut Connection,
    (name, within): (&str, Duration),
    journalctl: &str,
    said: &mut dyn FnMut(String),
) -> Result<Ran, Failed> {
    let deadline = Instant::now()
        .checked_add(within)
        .ok_or(Failed::Uncounted(within))?;
    let path = manager::load_unit(Instance::System, name)?.on(bus, left(deadline))?;
    unit::referenced(Instance::System, &path)?.on(bus, left(deadline))?;
    bus.add_match(&unit::changes(Instance::System, &path)?, left(deadline))
        .map_err(Failed::Bus)?;
    bus.add_match(&manager::jobs_removed(Instance::System)?, left(deadline))
        .map_err(Failed::Bus)?;
    manager::subscribe(Instance::System)?.on(bus, left(deadline))?;
    let owner = manager::owner()?.on(bus, left(deadline))?.to_string();
    let unrested = |now: &Activation| {
        Failed::Unrested(format!(
            "{name} did not come to rest within {} s: {} -- its journal says what holds its run \
             or its job",
            within.as_secs(),
            unit_said(now)
        ))
    };
    let mut waited: Option<Vec<u8>> = None;
    let mut now = state(bus, &path, deadline)?;
    let rest = loop {
        while !at_rest(&now) {
            if waited.as_ref() != Some(&now.invocation) {
                said(format!("Waited={}", named(&now.invocation)));
                waited = Some(now.invocation.clone());
            }
            now = loop {
                match heard(bus, &owner, &path, deadline)? {
                    Some(Heard::Changed(changed)) => break changed,
                    Some(Heard::Removed(_)) => {}
                    None => return Err(unrested(&now)),
                }
            };
        }
        let cursor = crate::journal::cursor(journalctl, left(deadline)).map_err(Failed::Cursor)?;
        // The unit as it stands once the cursor was taken: still at rest
        // after the same run, no run of it can have written after the
        // cursor; else the run begun is waited out, and the cursor taken
        // again after it.
        let again = state(bus, &path, deadline)?;
        if at_rest(&again) && again.invocation == now.invocation {
            said(format!("Cursor={cursor}"));
            break again;
        }
        now = again;
    };
    let job =
        manager::start_unit(Instance::System, name, Mode::Replace)?.on(bus, left(deadline))?;
    let mut course = Course::new(rest, job);
    loop {
        match course.standing() {
            Standing::Named(ran) => return Ok(ran),
            Standing::Unbegun(result) => {
                return Err(Failed::Unnamed(format!(
                    "the start of {name} ended as {result} and began no run: the unit {}",
                    unit_said(&course.last)
                )));
            }
            Standing::Running => {}
        }
        match heard(bus, &owner, &path, deadline)? {
            Some(Heard::Changed(changed)) => course.changed(changed),
            Some(Heard::Removed(removed)) => course.job_removed(&removed),
            None => return Err(Failed::Unnamed(course.unfinished(name, within.as_secs()))),
        }
    }
}

/// The unit at `path` as the manager on `bus` answers it now, within
/// `deadline`: what the manager said while the call waited came before its
/// answer, older than it, and is passed over.
pub(crate) fn state(
    bus: &mut Connection,
    path: &UnitPath,
    deadline: Instant,
) -> Result<Activation, Failed> {
    let now = unit::activation(Instance::System, path)?.on(bus, left(deadline))?;
    while bus.kept().is_some() {}
    Ok(now)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::names::ObjectPath;
    use atomos_systemd_client::manager::{Job, JobRemoved};
    use atomos_systemd_client::unit::{Activation, ActiveState};

    use super::{Course, Ran, Standing, at_rest, ended, unit_said};

    /// Run `byte` named, its job ended as `job`.
    fn ran(byte: u8, job: &str) -> Standing {
        Standing::Named(Ran {
            invocation: vec![byte; 16],
            job: job.to_owned(),
        })
    }

    /// The job the tests' starts queue.
    const JOB: &str = "/org/freedesktop/systemd1/job/7";

    /// A unit `active` in `sub`, `job` queued, its run `invocation`.
    fn unit(active: ActiveState, sub: &str, job: Option<u32>, invocation: u8) -> Activation {
        Activation {
            active_state: active,
            sub_state: sub.to_owned(),
            job,
            invocation: if invocation == 0 {
                Vec::new()
            } else {
                vec![invocation; 16]
            },
        }
    }

    /// The start's job, as `StartUnit` answers it.
    fn job() -> Job {
        JobRemoved::read(&removal(JOB, "done"), ":1.1")
            .expect("a removal")
            .job
    }

    /// The manager's `JobRemoved` of the job at `path`, ended as `result`.
    fn removal(path: &str, result: &str) -> atomos_dbus::message::Message {
        atomos_dbus::message::Message::signal(
            "/org/freedesktop/systemd1",
            atomos_namespace::ReverseDomainName::standard(
                atomos_namespace::Standard::FreeDesktop,
                "org.freedesktop.systemd1.Manager",
            ),
            "JobRemoved",
        )
        .and_then(|signal| signal.with_sender(":1.1"))
        .and_then(|signal| {
            signal.with_body(vec![
                atomos_dbus::value::Value::Uint32(7),
                atomos_dbus::value::Value::ObjectPath(ObjectPath::read(path).expect("a path")),
                "a.service".into(),
                result.into(),
            ])
        })
        .expect("a signal")
    }

    /// The end of the job at `path` as `result`, read.
    fn removed(path: &str, result: &str) -> JobRemoved {
        JobRemoved::read(&removal(path, result), ":1.1").expect("a removal")
    }

    #[test]
    fn a_unit_is_at_rest_with_no_run_under_way_and_no_job_queued() {
        // Partition over the states a start meets: at rest where none runs
        // and none is queued, and where a restart waits -- which a start
        // hurries into a run begun at the request.
        // A run has ended where the unit is at rest but for a job queued.
        for (activation, rest, run_ended) in [
            (unit(ActiveState::Inactive, "dead", None, 1), true, true),
            (unit(ActiveState::Failed, "failed", None, 1), true, true),
            (
                unit(ActiveState::Activating, "auto-restart", None, 1),
                true,
                true,
            ),
            (unit(ActiveState::Inactive, "dead", None, 0), true, true),
            (unit(ActiveState::Inactive, "dead", Some(9), 1), false, true),
            (
                unit(ActiveState::Activating, "auto-restart", Some(9), 1),
                false,
                true,
            ),
            (
                unit(ActiveState::Activating, "start", Some(9), 2),
                false,
                false,
            ),
            (unit(ActiveState::Active, "running", None, 2), false, false),
            (unit(ActiveState::Active, "exited", None, 2), false, false),
            (
                unit(ActiveState::Deactivating, "stop-sigterm", None, 2),
                false,
                false,
            ),
            (
                unit(ActiveState::Reloading, "reload", None, 2),
                false,
                false,
            ),
        ] {
            assert_eq!(at_rest(&activation), rest, "{activation:?}");
            assert_eq!(ended(&activation), run_ended, "{activation:?}");
        }
    }

    #[test]
    fn the_run_named_is_the_first_begun_after_the_unit_came_to_rest() {
        // The race made certain, as the manager says it: the unit came to
        // rest after a run under way (1) ended; the start's run (2) begins,
        // runs and ends, and its job ends -- run 2 named, never 1. Its
        // invocation is said first with the unit still at rest and the job
        // queued, as the guest's system manager said it (2026-12-27): no
        // end of the run, which ended where it was taken for one.
        let mut course = Course::new(unit(ActiveState::Inactive, "dead", None, 1), job());
        assert_eq!(course.standing(), Standing::Running);
        course.changed(unit(ActiveState::Inactive, "dead", Some(7), 1));
        course.changed(unit(ActiveState::Inactive, "dead", Some(7), 2));
        assert_eq!(course.standing(), Standing::Running);
        course.changed(unit(ActiveState::Activating, "start", Some(7), 2));
        course.changed(unit(ActiveState::Active, "running", Some(7), 2));
        assert_eq!(course.standing(), Standing::Running);
        course.job_removed(&removed(JOB, "done"));
        // Begun, its job done (a `Type=exec` unit's start ends at its
        // exec), and not yet ended: still under way.
        assert_eq!(course.standing(), Standing::Running);
        course.changed(unit(ActiveState::Active, "running", None, 2));
        assert_eq!(course.standing(), Standing::Running);
        course.changed(unit(ActiveState::Inactive, "dead", None, 2));
        assert_eq!(course.standing(), ran(2, "done"));
        // A oneshot's run, as the guest said the firewall's sets': at rest
        // with the job queued as it begins and as it ends -- ended at its
        // job's end, the unit said just before it.
        let mut oneshot = Course::new(unit(ActiveState::Inactive, "dead", None, 1), job());
        oneshot.changed(unit(ActiveState::Inactive, "dead", Some(7), 2));
        oneshot.changed(unit(ActiveState::Activating, "start-pre", Some(7), 2));
        oneshot.changed(unit(ActiveState::Inactive, "dead", Some(7), 2));
        assert_eq!(oneshot.standing(), Standing::Running);
        oneshot.job_removed(&removed(JOB, "done"));
        assert_eq!(oneshot.standing(), ran(2, "done"));
    }

    #[test]
    fn a_run_another_start_began_after_the_rest_is_ended_by_the_next() {
        // The timer's start, deferred to the run's end, begins run 3 as run
        // 2 ends, before the manager said 2 ended: run 2 named, ended by
        // the run after it; another job's end is no end of the start's.
        let mut course = Course::new(unit(ActiveState::Failed, "failed", None, 1), job());
        course.changed(unit(ActiveState::Active, "running", Some(7), 2));
        course.job_removed(&removed("/org/freedesktop/systemd1/job/8", "done"));
        assert_eq!(course.standing(), Standing::Running);
        course.changed(unit(ActiveState::Activating, "start", Some(8), 3));
        assert_eq!(course.standing(), Standing::Running);
        course.job_removed(&removed(JOB, "done"));
        assert_eq!(course.standing(), ran(2, "done"));
        // A run that was ended when first said -- a oneshot's whole course
        // between two of the manager's words -- is named at its job's end,
        // which ends as its run ended.
        let mut quick = Course::new(unit(ActiveState::Inactive, "dead", None, 0), job());
        quick.changed(unit(ActiveState::Failed, "failed", Some(7), 4));
        assert_eq!(quick.standing(), Standing::Running);
        quick.job_removed(&removed(JOB, "failed"));
        assert_eq!(quick.standing(), ran(4, "failed"));
    }

    #[test]
    fn a_start_that_began_no_run_says_so_and_what_it_got() {
        // A start whose job ended with no run said after the rest: what it
        // ended as.
        let mut course = Course::new(unit(ActiveState::Inactive, "dead", None, 1), job());
        course.changed(unit(ActiveState::Inactive, "dead", Some(7), 1));
        course.job_removed(&removed(JOB, "canceled"));
        assert_eq!(course.standing(), Standing::Unbegun("canceled".to_owned()));
        // Short of its deadline: which run it got, and where the unit is.
        let mut late = Course::new(unit(ActiveState::Inactive, "dead", None, 1), job());
        assert_eq!(
            late.unfinished("a.service", 60),
            format!(
                "a.service was started for a run of its own and none was named within 60 s: \
                 the start's job had not ended, no run begun after the start; the unit \
                 inactive (dead), no job queued, run {} -- its journal says what holds its run or \
                 its job",
                "01".repeat(16)
            )
        );
        late.changed(unit(ActiveState::Active, "running", Some(7), 2));
        late.job_removed(&removed(JOB, "done"));
        assert!(
            late.unfinished("a.service", 60).contains(&format!(
                "the start's job ended as done, run {}, begun after the start, under way; \
                     the unit active (running), job 7 queued",
                "02".repeat(16)
            )),
            "{}",
            late.unfinished("a.service", 60)
        );
        // The run ended by a later one, and the job's end not said by the
        // deadline.
        let mut late = Course::new(unit(ActiveState::Inactive, "dead", None, 1), job());
        late.changed(unit(ActiveState::Active, "running", Some(7), 2));
        late.changed(unit(ActiveState::Activating, "start", Some(8), 3));
        assert_eq!(
            late.unfinished("a.service", 1),
            format!(
                "a.service was started for a run of its own and none was named within 1 s: the \
                 start's job had not ended, run {}, begun after the start, ended; the unit \
                 activating (start), job 8 queued, run {} -- its journal says what holds its run \
                 or its job",
                "02".repeat(16),
                "03".repeat(16)
            )
        );
        assert_eq!(
            unit_said(&unit(ActiveState::Inactive, "dead", None, 0)),
            "inactive (dead), no job queued, no run yet"
        );
    }
}
