// SPDX-License-Identifier: Apache-2.0

//! `once-started <unit> <seconds> <kind> <field>...`: a claim asked once its
//! unit's start is over (docs/boot/testd.md, the claims file's kinds).
//!
//! What the boot holds back behind the wait for the clock -- the time
//! service's claims, a resolver that checks certificates by the clock, a
//! timer on the calendar, whose start job waits for `time-sync.target` --
//! is judged once, on the event it needs: the unit's start over, no job
//! queued for it and the unit no longer `activating`, as its manager says
//! it by its own signals ([`over`]). Asked before, such a claim failed and
//! held only as the settling asked it again (QA's protection matrix on
//! 1e482aeb1c7). The wait is bounded by the seconds the claim gives; past
//! them, the claim fails, the unit as its manager last said it named,
//! never asked on a start still under way.
//!
//! Every word comes from the manager on the system bus as it happens -- its
//! `PropertiesChanged` of the unit, to which the wait subscribes before it
//! reads the unit's state, what came while that call waited passed over as
//! older than its answer ([`crate::fresh_run::state`]) -- so that nothing
//! is asked again and again, and no change falls between a reading and the
//! wait.

use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_error::said;
use atomos_systemd_client::manager::{self, Instance};
use atomos_systemd_client::unit::{self, Activation, ActiveState};
use atomos_test_world::patience::ONCE_STARTED;

use crate::answer::Answer;
use crate::claim::Claim;
use crate::fresh_run::{Heard, heard, left, state, unit_said};
use crate::service_manager::Failed;

/// Whether the unit in `activation` has started as far as it will: no job
/// queued for it, and not `activating` -- active, or ended, or failed.
fn started(activation: &Activation) -> bool {
    activation.job.is_none() && activation.active_state != ActiveState::Activating
}

/// Until the start of the unit `name` is over, as the manager on the bus
/// at `address` says it, `within` at most: subscribed to the unit's changes
/// before its state is read, so that a start that ends between the reading
/// and the wait is told to the wait.
///
/// # Errors
///
/// [`Failed::Unstarted`] where its start was not over in time, said with
/// the unit as the manager said it last; [`Failed::Uncounted`] where the
/// deadline lies past what the clock counts; the manager's refusal, and
/// what failed on the bus.
pub(crate) fn over(address: &str, name: &str, within: Duration) -> Result<(), Failed> {
    let deadline = Instant::now()
        .checked_add(within)
        .ok_or(Failed::Uncounted(within))?;
    let mut bus = Connection::open(address, left(deadline)).map_err(Failed::Bus)?;
    let path = manager::load_unit(Instance::System, name)?.on(&mut bus, left(deadline))?;
    bus.add_match(&unit::changes(Instance::System, &path)?, left(deadline))
        .map_err(Failed::Bus)?;
    manager::subscribe(Instance::System)?.on(&mut bus, left(deadline))?;
    let owner = manager::owner()?.on(&mut bus, left(deadline))?.to_string();
    let mut now = state(&mut bus, &path, deadline)?;
    while !started(&now) {
        // Only the unit's changes come, as no other rule was added.
        let Some(word) = heard(&mut bus, &owner, &path, deadline)? else {
            return Err(Failed::Unstarted(format!(
                "{name} was still starting after {} s: {}",
                within.as_secs(),
                unit_said(&now)
            )));
        };
        if let Heard::Changed(changed) = word {
            now = changed;
        }
    }
    Ok(())
}

/// The answer to `claim`, of the kind [`ONCE_STARTED`]: the claim inside it
/// asked by `inside` once its unit's start is over ([`over`], of the manager
/// on the bus at `address`); failed, with why, where it was not in time or
/// the manager could not be asked, or where the claim holds none.
pub(crate) fn asked(claim: &Claim, address: &str, inside: &dyn Fn(&Claim) -> Answer) -> Answer {
    let [unit, seconds, kind, rest @ ..] = &claim.fields[..] else {
        return Answer::Failed(format!(
            "{ONCE_STARTED} takes a unit, its seconds and a claim inside it, not {:?}",
            claim.fields
        ));
    };
    let Ok(seconds) = seconds.parse::<u64>() else {
        return Answer::Failed(format!(
            "{ONCE_STARTED} waits whole seconds, not {seconds:?}"
        ));
    };
    if let Err(failed) = over(address, unit, Duration::from_secs(seconds)) {
        return Answer::Failed(format!(
            "asked once the start of {unit} is over, which could not be waited for: {}",
            said(&failed)
        ));
    }
    inside(&Claim {
        kind: kind.clone(),
        fields: rest.to_vec(),
        ..claim.clone()
    })
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_systemd_client::unit::UnitPath;
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::timeout::Timeout;

    use super::{asked, over};
    use crate::answer::Answer;
    use crate::claim::Claim;
    use crate::service_manager::tests::{changed, course};

    /// The manager's name, as the specification gives it: the test's own
    /// oracle, not the client's.
    const SYSTEMD: &str = "org.freedesktop.systemd1";

    /// The units the played manager knows whose start is over once it has
    /// said its changes ([`after`]): `running` started and running, `ended`
    /// a oneshot whose start ended, `failed` one whose start failed,
    /// `queued` a timer whose start job waits -- as a timer on the calendar
    /// waits for `time-sync.target` -- and `activating` a service starting,
    /// said running with its start job queued still, then done. Beside
    /// them, `stuck.service`, whose start never ends.
    const OVER: [&str; 5] = [
        "running.service",
        "ended.service",
        "failed.service",
        "queued.timer",
        "activating.service",
    ];

    /// How `unit` stands as the wait first asks it: its unit interface's
    /// four properties of a course, in run 1.
    fn standing(unit: &str) -> Value {
        let (active, sub, job) = match unit {
            "running.service" => ("active", "running", 0),
            "ended.service" => ("inactive", "dead", 0),
            "failed.service" => ("failed", "failed", 0),
            "queued.timer" => ("inactive", "dead", 4),
            _ => ("activating", "start", 7),
        };
        Value::Array(Array::variant_dictionary(course(active, sub, job, 1)))
    }

    /// What the played manager says of `unit` once its state was asked:
    /// `queued` and `activating` come to the end of their start -- the
    /// latter said running with its job queued first, as systemd 257 says
    /// a unit before its job's end --, the rest say nothing more.
    fn after(unit: &str) -> Vec<[(String, Value); 4]> {
        match unit {
            "queued.timer" => vec![course("active", "waiting", 0, 1)],
            "activating.service" => vec![
                course("active", "running", 7, 1),
                course("active", "running", 0, 1),
            ],
            _ => Vec::new(),
        }
    }

    /// systemd's manager played on a system bus of the test's own, which it
    /// alone may own the manager's name on: `LoadUnit` answered with the
    /// unit's object, `GetAll` with how it stands ([`standing`]), and after
    /// that its changes ([`after`]); the bus, gone with the test.
    fn played_starts() -> Bus {
        let bus = Bus::configured("testd-started", Configuration::system().owning(SYSTEMD));
        let patience = Timeout::Answer.duration();
        let mut manager = bus.connect();
        assert_eq!(
            manager
                .request_name(
                    const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                    4,
                    patience
                )
                .expect("the name"),
            1
        );
        let sender = manager.unique_name().to_string();
        std::thread::spawn(move || {
            while let Ok(received) = manager.receive(patience) {
                let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                    continue;
                };
                let member = call.member().map_or_default(ToString::to_string);
                let unit = UnitPath::read(call.path().map_or_default(ToString::to_string).as_str())
                    .and_then(|path| path.name())
                    .unwrap_or_default();
                let path = |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
                let body = match member.as_str() {
                    "LoadUnit" => {
                        let name = call
                            .body()
                            .unwrap_or_default()
                            .first()
                            .and_then(Value::string)
                            .unwrap_or_default()
                            .to_owned();
                        vec![path(UnitPath::of(&name).as_ref())]
                    }
                    "GetAll" => vec![standing(&unit)],
                    // Subscribe, which answers nothing.
                    _ => Vec::new(),
                };
                let reply = Message::method_return(&call)
                    .and_then(|reply| reply.with_body(body))
                    .expect("an answer");
                let said = if member == "GetAll" {
                    after(&unit)
                } else {
                    Vec::new()
                };
                let sent = std::iter::once(reply)
                    .chain(said.into_iter().map(|said| changed(&sender, &unit, said)))
                    .all(|message| manager.send(&message, patience).is_ok());
                if !sent {
                    return;
                }
            }
        });
        bus
    }

    /// Verifies: the wait of a claim asked once its unit's start is over
    /// (docs/boot/testd.md, `once-started`). Technique: partitions, against
    /// a played manager: a unit started and running, ended, or failed,
    /// over at once; a timer whose start job waits and a service
    /// activating, each over once its manager says so -- the service said
    /// running with its job still queued first, which is no end. Oracle:
    /// systemd.unit(5)'s jobs and states, as the manager's
    /// `PropertiesChanged` of the unit says them.
    #[test]
    fn a_unit_s_start_is_over_once_its_manager_says_no_job_is_queued_and_it_is_not_activating() {
        let bus = played_starts();
        for unit in OVER {
            over(bus.address(), unit, Timeout::Answer.duration())
                .unwrap_or_else(|failed| panic!("{unit}: {}", atomos_error::said(&failed)));
        }
    }

    /// The claim `fields` of the kind `once-started`, as the daemon reads
    /// it.
    fn claim(fields: &[&str]) -> Claim {
        Claim {
            id: "time:synchronised".to_owned(),
            origin: "time:-".to_owned(),
            live: true,
            kind: "once-started".to_owned(),
            fields: fields.iter().map(|&field| field.to_owned()).collect(),
        }
    }

    /// Verifies: a `once-started` claim is answered as the claim inside it,
    /// asked once the wait is over, and fails -- the claim inside never
    /// asked -- where the start was not over within its seconds, said with
    /// the unit as its manager said it last, where its seconds are no
    /// number, or where it holds no claim. Technique: partitions. Oracle:
    /// docs/boot/testd.md, `once-started`.
    #[test]
    fn a_once_started_claim_is_answered_as_the_claim_inside_it_once_its_wait_is_over() {
        let bus = played_starts();
        let asked_inside = std::cell::RefCell::new(Vec::new());
        let inside = |inner: &Claim| {
            asked_inside
                .borrow_mut()
                .push((inner.kind.clone(), inner.fields.clone()));
            Answer::Measured("held".to_owned())
        };
        assert_eq!(
            asked(
                &claim(&["queued.timer", "60", "command-succeeds", "true"]),
                bus.address(),
                &inside
            ),
            Answer::Measured("held".to_owned())
        );
        assert_eq!(
            asked_inside.take(),
            [("command-succeeds".to_owned(), vec!["true".to_owned()])]
        );
        let failed = |fields: &[&str]| match asked(&claim(fields), bus.address(), &inside) {
            Answer::Failed(why) => why,
            other => panic!("{fields:?}: {other:?}"),
        };
        assert_eq!(
            failed(&["stuck.service", "3", "command-succeeds", "true"]),
            "asked once the start of stuck.service is over, which could not be waited for: \
             stuck.service was still starting after 3 s: activating (start), job 7 queued, run \
             01010101010101010101010101010101"
        );
        assert_eq!(
            failed(&["queued.timer", "a minute", "command-succeeds", "true"]),
            "once-started waits whole seconds, not \"a minute\""
        );
        assert_eq!(
            failed(&["queued.timer", "60"]),
            "once-started takes a unit, its seconds and a claim inside it, not [\"queued.timer\", \
             \"60\"]"
        );
        assert!(
            asked_inside.borrow().is_empty(),
            "asked inside: {asked_inside:?}"
        );
    }
}
