// SPDX-License-Identifier: Apache-2.0

//! Whether the consoles go on the screen while the machine stops (decision
//! 0269 point 3, as amended 2026-12-28; the coordinator's ruling on the
//! review of roadmap M22.726): the unit that puts them there is one a
//! shutdown waits for once its start is queued, so that a unit whose
//! failure halts the machine has them put back before the halt. A unit
//! that fails as a shutdown begun otherwise stops it -- a session that
//! outlives its stop time, killed and failed -- starts it too
//! (`OnFailure=`); that start puts nothing on the screen: nothing is
//! printed on the way of an ordinary power-off.
//!
//! **Asked of systemd's manager**, on its private socket, as `atomos-power`
//! asks it (`atomos_systemd_client`): whether the machine stops (its
//! `SystemState`), and where it does, whether a failure began the stop --
//! a unit failed whose failure stops the machine (its `FailureAction`
//! other than `none`). systemd queues the start of the units such a
//! failure starts before it queues the halt (`unit_notify`,
//! `src/core/unit.c` of systemd 257), so that the manager says `stopping`
//! for it as well, and the unit is still failed as it is asked. Not the
//! unit systemd names to the one its failure starts (`$MONITOR_UNIT`,
//! systemd.exec(5)): systemd names none where more than one failed unit
//! started it ("multiple trigger source candidates for exit status
//! propagation ..., skipping") -- the early key's unit and the one that
//! needs it fail together, a session and the unit that holds its console
//! stop together -- and the QEMU claim of the halt found the consoles left
//! off the screen for it.

use std::time::Duration;

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_systemd_client::manager;
use atomos_systemd_client::unit::{ActiveState, FAILURE_ACTION};

/// How long the manager is given to answer each question, the connection
/// made within the same: a shutdown waits for the unit that asks.
pub(crate) const ANSWER: Duration = Duration::from_secs(5);

/// The manager's word for a machine that stops (`SystemState`).
const STOPPING: &str = "stopping";

/// The failure action of a unit whose failure begins nothing.
const NONE: &str = "none";

/// Why the manager could not be asked.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// Its socket could not be reached.
    #[error(
        "systemd's manager could not be reached at {}",
        manager::PRIVATE_SOCKET
    )]
    Unreached(#[source] atomos_dbus::connection::Error),
    /// It did not answer a question.
    #[error("systemd's manager did not answer")]
    Unanswered(#[from] atomos_systemd_client::Error),
}

/// Whether the consoles go on the screen, by what the manager says of the
/// machine (`state`, its `SystemState`) and of each unit failed
/// (`failure_actions`, their `FailureAction`): always but while the
/// machine stops, and then only where a failed unit's failure stops it.
pub(crate) fn put_back(state: &str, failure_actions: &[String]) -> bool {
    state != STOPPING || failure_actions.iter().any(|action| action != NONE)
}

/// [`put_back`], asked of the manager at `address`, its connection made and
/// each question answered `within`.
///
/// # Errors
///
/// [`Error`], naming what failed.
pub(crate) fn asked(address: &str, within: Duration) -> Result<bool, Error> {
    let mut connection = PeerConnection::open(address, within).map_err(Error::Unreached)?;
    let state = manager::system_state()?.on(&mut connection, within)?;
    if state != STOPPING {
        return Ok(true);
    }
    let failed =
        manager::units_by_patterns(&[ActiveState::Failed], &[])?.on(&mut connection, within)?;
    let mut actions = Vec::with_capacity(failed.len());
    for unit in &failed {
        actions.push(FAILURE_ACTION.of(&unit.path)?.on(&mut connection, within)?);
    }
    Ok(put_back(&state, &actions))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::net::UnixListener;
    use std::thread::JoinHandle;

    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::peer_to_peer::PeerConnection;
    use atomos_dbus::value::{Array, Value};
    use atomos_testkit::timeout::Timeout;

    use super::{Error, asked, put_back};

    /// A failed session, as the played manager lists it, beside its
    /// `FailureAction`: one whose failure stops nothing.
    const SESSION: (&str, &str) = ("atomos-desktop.service", "none");

    /// The failed early key, as the played manager lists it, beside its
    /// `FailureAction`: one whose failure halts the machine.
    const UNLOCKING: (&str, &str) = ("atomos-early-unlock.service", "halt");

    /// The object of the failed unit at `index`, as the played manager
    /// names it.
    fn object(index: usize) -> String {
        format!("/org/freedesktop/systemd1/unit/failed{index}")
    }

    /// A failed unit listed, `(ssssssouso)`, as `ListUnitsByPatterns` lists
    /// one: `name`, at `path`.
    fn listed(name: &str, path: &str) -> Value {
        Value::Struct(vec![
            name.into(),
            "A unit".into(),
            "loaded".into(),
            "failed".into(),
            "failed".into(),
            "".into(),
            Value::ObjectPath(ObjectPath::read(path).expect("a path")),
            Value::Uint32(0),
            "".into(),
            Value::ObjectPath(ObjectPath::read("/").expect("a path")),
        ])
    }

    /// systemd's manager played on a socket of the test's own in
    /// `directory`, as it answers on its private socket: one connection,
    /// its `SystemState` answered `state`, its failed units listed `failed`
    /// by name, each one's `FailureAction` answered beside its name; the
    /// address, and what it was asked, by member, object and string
    /// arguments -- those of an array among them -- once the caller hung
    /// up.
    pub(crate) fn played(
        directory: &std::path::Path,
        state: &'static str,
        failed: &'static [(&'static str, &'static str)],
    ) -> (String, JoinHandle<Vec<String>>) {
        let socket = directory.join("private");
        let listener = UnixListener::bind(&socket)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let manager = std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            let (stream, _) = listener.accept().expect("a connection");
            let mut connection = PeerConnection::accept(stream.into(), Guid::new([7; 16]), within)
                .expect("accepted");
            let mut asked = Vec::new();
            while let Ok(Some(call)) = connection.receive(within) {
                let member = call.member().map_or_default(ToString::to_string);
                let path = call.path().map_or_default(ToString::to_string);
                let arguments: Vec<String> = call
                    .body()
                    .map_or_default(<[Value]>::to_vec)
                    .iter()
                    .flat_map(|value| match value {
                        Value::Array(array) => array.items().to_vec(),
                        value => vec![value.clone()],
                    })
                    .filter_map(|value| value.string().map(str::to_owned))
                    .collect();
                let answer = match (member.as_str(), arguments.last().map(String::as_str)) {
                    ("Get", Some("SystemState")) => Value::Variant(Box::new(state.into())),
                    ("Get", _) => {
                        let action = (0..failed.len())
                            .find(|&index| object(index) == path)
                            .map_or("unknown", |index| failed[index].1);
                        Value::Variant(Box::new(action.into()))
                    }
                    _ => {
                        let units = failed
                            .iter()
                            .enumerate()
                            .map(|(index, (name, _))| listed(name, &object(index)))
                            .collect();
                        let kind = listed("a.service", "/").type_of();
                        Value::Array(Array::new(kind, units).expect("an array"))
                    }
                };
                asked.push(format!("{member} {path} {}", arguments.join(" ")));
                let reply = Message::method_return(&call)
                    .and_then(|reply| reply.with_body(vec![answer]))
                    .expect("an answer");
                connection.send(&reply, within).expect("answered");
            }
            asked
        });
        (format!("unix:path={}", socket.display()), manager)
    }

    /// Verifies: decision 0269 point 3 (as amended 2026-12-28), the
    /// coordinator's ruling on the review of roadmap M22.726. Technique:
    /// partition by the manager's answers, against a manager the test
    /// plays. Oracle: org.freedesktop.systemd1(5) -- the manager's
    /// `SystemState` and `ListUnitsByPatterns`, a unit's `FailureAction`.
    #[test]
    fn the_failed_units_are_asked_of_only_while_the_machine_stops() {
        let directory = atomos_testkit::shallow::directory("atomos-init-stopping")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let within = Timeout::Answer.duration();
        let state = "Get /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SystemState";
        let listing = "ListUnitsByPatterns /org/freedesktop/systemd1 failed";
        let action = |index: usize| {
            format!(
                "Get {} org.freedesktop.systemd1.Unit FailureAction",
                object(index)
            )
        };
        for (case, said, failed, put, calls) in [
            // Running: the failed units are never asked of.
            (
                "running",
                "running",
                &[SESSION][..],
                true,
                vec![state.to_owned()],
            ),
            // Stopping for the failure of a unit that halts the machine,
            // listed after one whose failure stops nothing.
            (
                "halted",
                "stopping",
                &[SESSION, UNLOCKING][..],
                true,
                vec![state.to_owned(), listing.to_owned(), action(0), action(1)],
            ),
            // Stopping, a session that failed in it, which stops nothing.
            (
                "powered-off",
                "stopping",
                &[SESSION][..],
                false,
                vec![state.to_owned(), listing.to_owned(), action(0)],
            ),
            // Stopping, nothing failed.
            (
                "shut-down",
                "stopping",
                &[][..],
                false,
                vec![state.to_owned(), listing.to_owned()],
            ),
        ] {
            let at = directory.path().join(case);
            std::fs::create_dir(&at).expect("a directory");
            let (address, manager) = played(&at, said, failed);
            let answered = asked(&address, within)
                .unwrap_or_else(|error| panic!("{case}: {}", atomos_error::said(&error)));
            assert_eq!(answered, put, "{case}");
            assert_eq!(manager.join().expect("the manager"), calls, "{case}");
        }
        // No manager there: said as unreached.
        let nowhere = format!("unix:path={}", directory.path().join("none").display());
        assert!(matches!(asked(&nowhere, within), Err(Error::Unreached(_))));
    }

    /// Verifies: decision 0269 point 3 (as amended 2026-12-28), the
    /// coordinator's ruling on the review of roadmap M22.726. Technique:
    /// decision table, every state of the manager by the failed units'
    /// actions. Oracle: systemd.unit(5)'s `FailureAction=` and
    /// org.freedesktop.systemd1(5)'s `SystemState`.
    #[test]
    fn the_consoles_go_on_the_screen_but_where_the_machine_stops_for_no_failure() {
        let actions =
            |words: &[&str]| -> Vec<String> { words.iter().map(|&word| word.to_owned()).collect() };
        for state in [
            "initializing",
            "starting",
            "running",
            "degraded",
            "maintenance",
        ] {
            for failed in [&[][..], &["none"][..], &["halt"][..]] {
                assert!(put_back(state, &actions(failed)), "{state}, {failed:?}");
            }
        }
        // The halt a failure began, and a reboot of a version on trial, put
        // them back, whatever else failed; a shutdown no failure began, or
        // one only units whose failure stops nothing failed in, does not.
        for action in ["halt", "poweroff-force", "reboot", "exit"] {
            assert!(
                put_back("stopping", &actions(&["none", action])),
                "{action}"
            );
        }
        assert!(!put_back("stopping", &actions(&["none", "none"])));
        assert!(!put_back("stopping", &[]));
    }
}
