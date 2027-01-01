// SPDX-License-Identifier: Apache-2.0

//! The resolver told when a way out is up again (roadmap M5.248,
//! REQ-UNBOUND-19): the one owner of the uplinks' state tells Unbound,
//! through atomos's own client of its control socket (decision 0313), to
//! forget what it learnt while the way was gone.
//!
//! While a way out is gone, Unbound learns that its resolvers do not
//! answer: each question that times out, is reset or is told the way is
//! unreachable doubles the resolver's timeout in its infrastructure cache, until it
//! counts the resolver as out of reach and asks it no more until the
//! entry's time is up, `infra-host-ttl` (`services/cache/infra.c`,
//! `infra_rtt_update` and `infra_get_lame_rtt`, of Unbound 1.26.3). It
//! keeps each failed answer five seconds, each answer it could not validate
//! and each key it could not fetch a minute, and the questions still
//! waiting on a connection to a way that is gone wait on, and a question
//! asked again joins them. Its own probing, which the resolver's
//! configuration turns on (`infra-keep-probing`, the `unbound` module),
//! finds a way that came back within seconds, where nobody can say it
//! came back; the machine whose own way out it is knows the moment it is
//! up, and tells Unbound then. Measured ([measurement 0440]): told
//! `flush_infra all` and `flush_requestlist` at the return, the first
//! right answer came within 1.4 s in the lab in every form a way died by
//! -- a hole, ICMP unreachable, refused connections, the link lost, a hole
//! and then the link --, 0.25 s at most after five minutes; told all four
//! commands below, in one form alone -- the oracle's `told-60`, a minute
//! in which the resolvers refused every connection, Unbound's defaults
//! otherwise -- within the oracle's two seconds of the return.
//!
//! What is told is what Unbound's makers' own `dnssec-trigger` tells it at
//! a wake, when the network may be new (its `osx/wakelist.c`): what it
//! learnt of its servers (`flush_infra all`), its answers that failed
//! validation (`flush_bogus`) and the questions still waiting
//! (`flush_requestlist`) -- and its failed and negative answers and the
//! keys it could not fetch (`flush_negative`), which a name asked while the
//! way was gone would otherwise be answered from.
//!
//! - [`Ways`]: which ways out are up, from the model's changes -- a way
//!   out of the plan configured, as its network's object says -- and which
//!   came up with a change: configured again, or, while up, given another
//!   lease than the one it had -- a laptop that joined another network
//!   without its lease said gone first.
//! - [`Resolver`]: what tells the resolver: Unbound's control socket on
//!   the machine ([`Unbound`]), a stand-in in a test.
//! - [`told`]: the four commands, in their order, each said where it was
//!   not done.
//!
//! No timer and no poll of its own: the model's change that brings a way
//! out up is the event, and one telling answers it.
//!
//! [measurement 0440]: ../../../docs/measurements/0440-names-after-the-way-out-returns.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_RESOLVER_REFUSED, NETWORK_MANAGER_RESOLVER_TOLD,
};
use atomos_unbound_control::command::Command;
use atomos_unbound_control::reply::Reply;

use crate::model::{Delta, Kind, Model, Object};
use crate::program::{LINK, say};

/// What a way out's return tells the resolver: the one list of them,
/// [`atomos_unbound_control::command::WAY_OUT_BACK`], in its order.
pub const TOLD: [Command; 4] = atomos_unbound_control::command::WAY_OUT_BACK;

/// How long each command and Unbound's answer may take together: Unbound
/// answers each at once, within a millisecond; the Network Manager's loop
/// waits on it, so a resolver that hangs holds the network no longer than
/// this, four times.
pub const WITHIN: Duration = Duration::from_millis(500);

/// The ways out that are up, by their networks' names, and the lease each
/// learnt network holds: its address and its router.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ways {
    up: BTreeSet<String>,
    leases: BTreeMap<String, (String, Option<String>)>,
}

impl Ways {
    /// The ways out `model` holds up: a service that starts again with
    /// the model it kept tells nothing of ways that were up before.
    #[must_use]
    pub fn of(model: &Model) -> Self {
        Self {
            up: model
                .entries
                .values()
                .filter_map(|entry| up(&entry.object))
                .collect(),
            leases: model
                .entries
                .values()
                .filter_map(|entry| leased(&entry.object))
                .collect(),
        }
    }

    /// The ways out that came up with `deltas` -- a way out's network now
    /// configured that was not, or one up whose lease is another than it
    /// held: another address or another router, as a network joined in its
    /// place gives -- each name once; and what `deltas` say of the others
    /// kept: a network taken away, no longer configured or no longer a way
    /// out is down. A lease renewed as it was is nothing new.
    pub fn changed(&mut self, deltas: &[Delta]) -> BTreeSet<String> {
        let mut came = BTreeSet::new();
        for change in deltas.iter().flat_map(|delta| &delta.changes) {
            if change.key.0 == Kind::Lease {
                let network = &change.key.1;
                match change.object.as_ref().and_then(leased) {
                    Some((_, held)) => {
                        let before = self.leases.insert(network.clone(), held.clone());
                        if before.is_some_and(|before| before != held) && self.up.contains(network)
                        {
                            came.insert(network.clone());
                        }
                    }
                    None => {
                        self.leases.remove(network);
                    }
                }
                continue;
            }
            if change.key.0 != Kind::Network {
                continue;
            }
            if let Some(name) = change.object.as_ref().and_then(up) {
                if self.up.insert(name.clone()) {
                    came.insert(name);
                }
            } else {
                self.up.remove(&change.key.1);
                came.remove(&change.key.1);
            }
        }
        came
    }
}

/// The name of the way out `object` holds up: a network of the plan that
/// the machine leaves through, configured.
fn up(object: &Object) -> Option<String> {
    match object {
        Object::Network(network) if network.way_out && network.configured => {
            Some(network.name.clone())
        }
        _ => None,
    }
}

/// The network `object` holds a lease of, and the lease: its address and
/// its router.
fn leased(object: &Object) -> Option<(String, (String, Option<String>))> {
    match object {
        Object::Lease(lease) => Some((
            lease.network.clone(),
            (lease.address.clone(), lease.router.clone()),
        )),
        _ => None,
    }
}

atomos_error::error! {
    /// Why the resolver could not be told.
    #[derive(Debug)]
    pub enum Error {
        /// The machine runs no resolver this service tells: its socket is not
        /// there.
        #[error("no resolver listens on {}", socket.display())]
        Absent {
            /// The socket.
            socket: PathBuf,
        },
        /// The resolver was not reached, or did not answer.
        #[error(transparent)]
        Unanswered(#[from] atomos_unbound_control::Error),
    }
}

/// What tells the resolver a command.
pub trait Resolver {
    /// `command` told, and the resolver's answer as
    /// [`atomos_unbound_control::command::judged`] judges it.
    ///
    /// # Errors
    ///
    /// [`Error`]: no resolver, or none that answered.
    fn tell(&mut self, command: &Command) -> Result<Reply, Error>;
}

/// Unbound on the machine, over its control socket.
#[derive(Debug, Clone)]
pub struct Unbound {
    /// Its socket.
    pub socket: PathBuf,
}

impl Unbound {
    /// The machine's: [`atomos_unbound_control::SOCKET`].
    #[must_use]
    pub fn machine() -> Self {
        Self {
            socket: PathBuf::from(atomos_unbound_control::SOCKET),
        }
    }
}

impl Resolver for Unbound {
    fn tell(&mut self, command: &Command) -> Result<Reply, Error> {
        if !self.socket.exists() {
            return Err(Error::Absent {
                socket: self.socket.clone(),
            });
        }
        // Judged already: `tell` reads the answer as the command's.
        Ok(atomos_unbound_control::tell(&self.socket, command, WITHIN)?)
    }
}

/// `came`, the ways out that came up, told `resolver` -- [`TOLD`], each
/// command once, in its order, whatever the one before it came to -- and
/// said: once where every command was done, a line for each it refused.
/// One it did not answer within [`WITHIN`] is said, and nothing told after
/// it. Where the machine runs no resolver, nothing is told and that is
/// said once, a debug line said where the journal's detail is debug.
/// Nothing where nothing came up.
pub fn told(
    came: &BTreeSet<String>,
    resolver: &mut dyn Resolver,
    journal: &mut dyn atomos_journal::Journal,
) {
    if came.is_empty() {
        return;
    }
    let ways = came.iter().cloned().collect::<Vec<_>>().join(", ");
    let mut failed = 0;
    for command in &TOLD {
        let line = atomos_unbound_control::command::line(command);
        match resolver.tell(command) {
            Ok(Reply::Done) => {}
            Err(Error::Absent { .. }) => {
                atomos_journal::debug_to(
                    journal,
                    "atomos-network-manager: a way out came up again, and no resolver listens on \
                     Unbound's control socket to be told",
                    || vec![Field::new(LINK, &Technical(&ways))],
                );
                return;
            }
            Ok(Reply::Said(text) | Reply::Refused(text)) => {
                failed += 1;
                say(
                    journal,
                    (Priority::Warning, &NETWORK_MANAGER_RESOLVER_REFUSED),
                    format!(
                        "{ways} up again; the resolver refused {line}: {}",
                        text.trim_end()
                    ),
                    &[],
                );
            }
            Err(error) => {
                // A resolver that did not answer one command within its
                // bound answers none: the rest are not told, so that the
                // loop waits on it once, not once a command.
                say(
                    journal,
                    (Priority::Warning, &NETWORK_MANAGER_RESOLVER_REFUSED),
                    format!(
                        "{ways} up again; the resolver could not be told {line}, nor what \
                         follows it: {}",
                        atomos_error::said(&error)
                    ),
                    &[],
                );
                return;
            }
        }
    }
    if failed == 0 {
        say(
            journal,
            (Priority::Notice, &NETWORK_MANAGER_RESOLVER_TOLD),
            format!("{ways} up again; the resolver forgot what it learnt while the way was gone"),
            &[],
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Ways;
    use crate::model::{
        Change, Delta, Entry, Kind, LeaseObject, LinkObject, LinkState, Model, NetworkAddressing,
        NetworkObject, Object,
    };

    /// The network `name`'s object: a way out or not, configured or not.
    fn network(name: &str, way_out: bool, configured: bool) -> Object {
        Object::Network(NetworkObject {
            name: name.to_owned(),
            link: "wan".to_owned(),
            addressing: NetworkAddressing::Learnt,
            way_out,
            configured,
            addresses: Vec::new(),
        })
    }

    /// A delta of `changes`, each the network's object now or none.
    fn delta(changes: Vec<(&str, Option<Object>)>) -> Delta {
        Delta {
            generation: 1,
            changes: changes
                .into_iter()
                .map(|(name, object)| Change {
                    key: (Kind::Network, name.to_owned()),
                    object,
                })
                .collect(),
        }
    }

    /// A delta of the lease of `network` now, `(address, router)`, or none.
    fn lease(network: &str, held: Option<(&str, &str)>) -> Delta {
        Delta {
            generation: 1,
            changes: vec![Change {
                key: (Kind::Lease, network.to_owned()),
                object: held.map(|(address, router)| {
                    Object::Lease(LeaseObject {
                        network: network.to_owned(),
                        address: address.to_owned(),
                        router: Some(router.to_owned()),
                        routes: Vec::new(),
                    })
                }),
            }],
        }
    }

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    /// Verifies: REQ-UNBOUND-19. Technique: state transition. Oracle:
    /// specification.
    #[test]
    fn a_way_out_comes_up_once_when_its_network_is_configured_and_again_after_it_went() {
        let mut ways = Ways::default();
        // Configured: up, and said once.
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&["uplink"])
        );
        // Changed again while up -- an address more -- nothing new.
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&[])
        );
        // Unconfigured, then configured: up again.
        assert_eq!(
            ways.changed(&[delta(vec![(
                "uplink",
                Some(network("uplink", true, false))
            )])]),
            names(&[])
        );
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&["uplink"])
        );
        // Taken away, then back: up again.
        assert_eq!(ways.changed(&[delta(vec![("uplink", None)])]), names(&[]));
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&["uplink"])
        );
    }

    /// Verifies: REQ-UNBOUND-19. Technique: state transition. Oracle:
    /// specification.
    #[test]
    fn a_way_out_up_given_another_lease_comes_up_again_and_one_renewed_does_not() {
        let mut ways = Ways::default();
        let home = ("192.0.2.7/24", "192.0.2.1");
        // The first lease, then its network configured: up once.
        assert_eq!(ways.changed(&[lease("uplink", Some(home))]), names(&[]));
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&["uplink"])
        );
        // Renewed as it was: nothing.
        assert_eq!(ways.changed(&[lease("uplink", Some(home))]), names(&[]));
        // Another address, or another router, the way still configured:
        // up again, each time.
        assert_eq!(
            ways.changed(&[lease("uplink", Some(("198.51.100.9/24", "198.51.100.1")))]),
            names(&["uplink"])
        );
        assert_eq!(
            ways.changed(&[lease("uplink", Some(("198.51.100.9/24", "198.51.100.254")))]),
            names(&["uplink"])
        );
        // Gone, then a lease again while its network is not up: nothing
        // until the network is configured.
        assert_eq!(
            ways.changed(&[
                lease("uplink", None),
                delta(vec![("uplink", Some(network("uplink", true, false)))])
            ]),
            names(&[])
        );
        assert_eq!(ways.changed(&[lease("uplink", Some(home))]), names(&[]));
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&["uplink"])
        );
        // A lease of a network that is no way out up: nothing.
        assert_eq!(ways.changed(&[lease("lan", Some(home))]), names(&[]));
        assert_eq!(
            ways.changed(&[lease("lan", Some(("198.51.100.9/24", "198.51.100.1")))]),
            names(&[])
        );
    }

    /// Verifies: REQ-UNBOUND-19. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn only_a_way_out_s_network_counts_and_a_storm_within_one_advance_is_its_last_state() {
        let mut ways = Ways::default();
        // A network that is no way out, configured, and another kind's
        // object under a way out's name: nothing.
        let link = Change {
            key: (Kind::Link, "uplink".to_owned()),
            object: Some(Object::Link(LinkObject {
                name: "uplink".to_owned(),
                index: Some(2),
                kind: "ethernet".to_owned(),
                managed: true,
                up: true,
                carrier: Some(true),
                master: None,
                parent: None,
                state: LinkState::Held,
                addresses: Vec::new(),
                departures: Vec::new(),
            })),
        };
        let mut both = delta(vec![("lan", Some(network("lan", false, true)))]);
        both.changes.push(link);
        assert_eq!(ways.changed(&[both]), names(&[]));
        // Up and down again within the deltas of one advance: not up.
        assert_eq!(
            ways.changed(&[
                delta(vec![("uplink", Some(network("uplink", true, true)))]),
                delta(vec![("uplink", Some(network("uplink", true, false)))]),
            ]),
            names(&[])
        );
        // Two ways out up at once: both, each once.
        assert_eq!(
            ways.changed(&[delta(vec![
                ("mobile", Some(network("mobile", true, true))),
                ("uplink", Some(network("uplink", true, true))),
            ])]),
            names(&["mobile", "uplink"])
        );
    }

    /// Verifies: REQ-UNBOUND-19. Technique: state transition. Oracle:
    /// specification.
    #[test]
    fn a_service_started_again_with_its_model_tells_nothing_of_ways_already_up() {
        let mut model = Model::default();
        for (name, way_out, configured) in [
            ("uplink", true, true),
            ("mobile", true, false),
            ("lan", false, true),
        ] {
            model.entries.insert(
                (Kind::Network, name.to_owned()),
                Entry {
                    object: network(name, way_out, configured),
                    changed: vec![1],
                },
            );
        }
        // The lease the uplink held, kept with the model.
        let held = lease("uplink", Some(("192.0.2.7/24", "192.0.2.1")));
        model.entries.insert(
            held.changes[0].key.clone(),
            Entry {
                object: held.changes[0].object.clone().expect("a lease"),
                changed: vec![1],
            },
        );
        let mut ways = Ways::of(&model);
        assert_eq!(
            ways.changed(&[delta(vec![("uplink", Some(network("uplink", true, true)))])]),
            names(&[])
        );
        assert_eq!(
            ways.changed(&[delta(vec![("mobile", Some(network("mobile", true, true)))])]),
            names(&["mobile"])
        );
        // The lease it held renewed tells nothing; another tells.
        assert_eq!(ways.changed(&[held]), names(&[]));
        assert_eq!(
            ways.changed(&[lease("uplink", Some(("198.51.100.9/24", "198.51.100.1")))]),
            names(&["uplink"])
        );
    }

    /// Verifies: REQ-UNBOUND-19. Technique: partition. Oracle: specification.
    #[test]
    fn unbound_told_over_its_socket_is_judged_once_by_what_it_answered() {
        use std::io::{Read as _, Write as _};

        use atomos_serving::accepting::{Accepted, Accepting, Polled};
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        use atomos_syscall::time::Timespec;
        use atomos_testkit::timeout::Timeout;
        use atomos_unbound_control::command::Command;
        use atomos_unbound_control::reply::Reply;

        use super::{Error, Resolver as _, Unbound};

        let at = atomos_testkit::shallow::directory("resolver").expect("a directory");
        let socket = at.path().join("control");
        // No socket: no resolver to tell.
        assert!(matches!(
            Unbound {
                socket: socket.clone()
            }
            .tell(&Command::FlushNegative),
            Err(Error::Absent { socket: absent }) if absent == socket
        ));
        // Unbound's answer to `flush_negative`: what it removed, done --
        // judged once, by `atomos_unbound_control::tell`, not twice into a
        // refusal of its "ok".
        let listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        listening
            .set_nonblocking(true)
            .expect("a socket that does not wait");
        let serving = std::thread::spawn(move || {
            let mut polled =
                Polled::new(Accepting::new(listening, "control")).expect("the socket watched");
            let within = Timespec::from(Timeout::Answer.duration());
            let mut stream = loop {
                {
                    let mut ready = [PollFd::new(&polled, PollFlags::IN)];
                    assert_eq!(
                        poll(&mut ready, Some(&within)),
                        Ok(1),
                        "the connection within its timeout"
                    );
                }
                let taken = polled.taken().expect("what the socket brought");
                if let Some(Accepted::Connection(stream)) = taken.into_iter().next() {
                    break stream;
                }
            };
            let mut told = Vec::new();
            let mut chunk = [0; 256];
            while !told.ends_with(b"\n") {
                let read = stream.read(&mut chunk).expect("the request");
                assert_ne!(read, 0, "the request ended before its line: {told:?}");
                told.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(b"ok removed 0 rrsets, 0 messages and 0 key entries\n")
                .expect("the answer");
            told
        });
        assert_eq!(
            Unbound { socket }
                .tell(&Command::FlushNegative)
                .expect("answered"),
            Reply::Done
        );
        assert_eq!(serving.join().expect("served"), b"UBCT1 flush_negative\n");
    }
}
