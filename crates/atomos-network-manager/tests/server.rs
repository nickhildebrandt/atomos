// SPDX-License-Identifier: Apache-2.0

//! The model's socket over real Unix sockets, driven round by round as the
//! service's loop drives it: the service interface answered; `Subscribe`'s
//! snapshot and stream, held to the caller's scope and to its limits, a
//! subscriber too far behind told `ResyncRequired`; `Configured`,
//! `Explain`, `Snapshot` and `Acknowledge` answered from the model; facts
//! and enforcement refused by scope or handed on, their caller waiting;
//! one-way calls unanswered; a connection that breaks the protocol, sends
//! descriptors, a message too long, or one past the limit, ended and said;
//! a connection the process has no descriptor for said, the socket rested
//! for its pause and the connection taken after it; and the socket bound
//! in place of what a stop left behind.

mod common;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_firewall_interface::file::{PLACE, Written};
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_CALL_REFUSED, NETWORK_MANAGER_CONNECTION_ENDED,
    NETWORK_MANAGER_CONNECTION_REFUSED,
};
use atomos_journal::{Priority, Said};
use atomos_json::{Value, json};
use atomos_network_manager::control::{
    DESCRIPTION, ElementRequest, Fact, LONGEST, MOST, REFUSED, RESYNC_REQUIRED, TOO_MANY,
};
use atomos_network_manager::intended::Served;
use atomos_network_manager::model::{
    Cause, CauseKind, EnforcementObject, Entry, Key, Kind, LearntRouteObject, LeaseObject,
    LeaseRouteObject, LinkObject, LinkState, Model, NetworkAddressing, NetworkObject, Object,
    ServedLeaseObject,
};
use atomos_network_manager::program::{self, Places};
use atomos_network_manager::scope::{
    ANYONE, CONNECTIONS, PER_ACCOUNT, QUEUE, SUBSCRIPTIONS, Scope, Scopes,
};
use atomos_network_manager::server::{Asked, Asking, CALLS, Server, wire};
use atomos_network_plan::Plan;
use atomos_ruleset::rules;
use atomos_serving::accepting::FIRST_PAUSE;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error as ConnectionError;
use atomos_varlink::framer::AHEAD;
use atomos_varlink::message::{Call, Reply};

use common::{EVERYTHING, WALL, call, fields, gateway, lineage, name, ours, scopes, server};

/// How long a test waits for an answer that is to come.
const ANSWER: Duration = Timeout::Answer.duration();

/// How long a test waits for an answer that is not to come: the window
/// whose end, nothing sent, is what the test expects.
const MOMENT: Duration = Duration::from_millis(50);

/// The longest message a test's client takes.
const LIMIT: usize = 1 << 20;

/// What a reader of served leases may do.
const READER: Scope = Scope {
    reads: &[Kind::ServedLease],
    ..ANYONE
};

/// The lan, as the model holds it.
fn lan(configured: bool) -> Object {
    Object::Network(NetworkObject {
        name: "lan".to_owned(),
        link: "lan".to_owned(),
        addressing: NetworkAddressing::Fixed,
        way_out: false,
        configured,
        addresses: vec!["192.168.10.1/24".to_owned()],
    })
}

/// A served lease of the lan's, as the model holds it.
fn printer() -> Object {
    Object::ServedLease(ServedLeaseObject {
        network: "lan".to_owned(),
        address: "192.168.10.50".to_owned(),
        hardware: "02:00:00:00:00:01".to_owned(),
        hostname: Some("printer".to_owned()),
        expires: WALL + 3600,
    })
}

/// The printer's key.
fn printer_key() -> Key {
    (Kind::ServedLease, "lan/192.168.10.50".to_owned())
}

/// The lan's key.
fn lan_key() -> Key {
    (Kind::Network, "lan".to_owned())
}

/// `objects` as the model is to hold them.
fn holding(objects: &[(Key, Object)]) -> BTreeMap<Key, Object> {
    objects.iter().cloned().collect()
}

/// A model of one generation: the lan, not configured, and the printer's
/// lease.
fn started() -> Model {
    let mut model = Model {
        lineage: lineage(1),
        ..Model::default()
    };
    model
        .commit(
            &holding(&[(lan_key(), lan(false)), (printer_key(), printer())]),
            Cause::of(CauseKind::Start),
            WALL,
            "started",
        )
        .expect("a change");
    model
}

/// Returns once the service's loop would make its next round
/// (`program.rs`), `deadline` at the latest: at once where a call waits in
/// a connection's buffer already, else once a descriptor `server` watches
/// is ready for what it is watched for -- a connection, a call, a hang-up,
/// room to send (`poll(2)`) --, or the socket's rest after a failure to
/// accept has ended. An event, or the server's own pause, never the test's.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn awaited(server: &Server, deadline: Instant) {
    if server.ready() {
        return;
    }
    let watched = server.watched();
    let mut polled: Vec<PollFd<'_>> = watched
        .iter()
        .map(|(descriptor, events)| PollFd::new(descriptor, *events))
        .collect();
    // The socket's rest ends at its pause, which readies no descriptor.
    let mut left = deadline.saturating_duration_since(Instant::now());
    if let Some(resting) = server.resting() {
        left = left.min(resting);
    }
    let left = Timespec::from(left);
    atomos_syscall::event::poll(&mut polled, Some(&left)).expect("waited");
}

/// The test's socket: its server, a directory that holds it, and its path.
struct Socket {
    server: Server,
    plan: Plan,
    model: Model,
    path: std::path::PathBuf,
    _directory: atomos_testkit::shallow::Directory,
}

impl Socket {
    /// The socket, the test's account holding `scope`.
    fn of(scope: Scope) -> Self {
        // Shallow (§5d rule 31): the server binds its socket by its path.
        let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
        let (server, path) = server(directory.path(), scope);
        Self {
            server,
            plan: (*gateway()).clone(),
            model: started(),
            path,
            _directory: directory,
        }
    }

    /// The socket, its callers held to `scopes`.
    fn with(scopes: Scopes) -> Self {
        // Shallow (§5d rule 31): the server binds its socket by its path.
        let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
        let path = directory.path().join("socket");
        let server = Server::bind(&path, scopes).expect("the socket");
        Self {
            server,
            plan: (*gateway()).clone(),
            model: started(),
            path,
            _directory: directory,
        }
    }

    /// A client.
    fn client(&self) -> Client {
        Client::connect(&self.path, LIMIT, Timeout::Answer.duration()).expect("a client")
    }

    /// A raw stream to the socket.
    fn stream(&self) -> UnixStream {
        UnixStream::connect(&self.path).expect("a stream")
    }

    /// One round: what came read and answered, what is queued sent; the
    /// calls handed on.
    fn turn(&mut self) -> Vec<Asked> {
        let asked = self
            .server
            .serve(&self.model, &self.plan)
            .expect("the socket looked at");
        self.server.flush();
        asked
    }

    /// `call` sent by `client` and its first reply.
    fn ask(&mut self, client: &mut Client, call: &Call) -> Reply {
        client.send(call, Vec::new(), ANSWER).expect("sent");
        self.turn();
        client.receive(ANSWER).expect("an answer").reply
    }

    /// The changes from `objects` committed and published.
    fn commit(&mut self, objects: &[(Key, Object)], outcome: &str) -> u64 {
        let delta = self
            .model
            .commit(
                &holding(objects),
                Cause::of(CauseKind::Kernel),
                WALL,
                outcome,
            )
            .expect("a change");
        self.server.publish(&self.model, &delta);
        delta.generation
    }

    /// Rounds made until `callers` connections are left, each after what
    /// the service's loop waits for ([`awaited`]), a few seconds at most: a
    /// peer's end closed is seen at once unless a process another test
    /// forks holds a copy of it until its `exec`.
    fn settled(&mut self, callers: usize) {
        let deadline = Instant::now() + ANSWER;
        while self.server.watched().len() != callers + 1 && Instant::now() < deadline {
            awaited(&self.server, deadline);
            self.turn();
        }
        assert_eq!(self.server.watched().len(), callers + 1);
    }

    /// The flags each watched descriptor is waited on for.
    fn watched(&self) -> Vec<PollFlags> {
        self.server
            .watched()
            .into_iter()
            .map(|(_, flags)| flags)
            .collect()
    }
}

/// Whether `client` is sent nothing.
fn silent(client: &mut Client) -> bool {
    matches!(client.receive(MOMENT), Err(ConnectionError::TimedOut(_)))
}

/// The answer `reply` is: its error and parameters.
fn said(reply: &Reply) -> (Option<&str>, Value) {
    (
        reply.error.as_deref(),
        Value::Object(reply.parameters.clone()),
    )
}

/// The object of `key` as the interface carries it from `model`.
fn carried(model: &Model, key: &Key) -> Value {
    let entry = model.entries.get(key).expect("held");
    wire(key, entry.generation(), Some(&entry.object))
}

#[test]
fn the_service_interface_says_what_the_service_is() {
    let mut socket = Socket::of(ANYONE);
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &call("org.varlink.service.GetInfo", json!({})));
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "vendor": "atomos",
                "product": "atomos-network-manager",
                "version": atomos_version::STATED,
                "url": "https://atomos.ts13.de",
                "interfaces": ["org.varlink.service", "de.ts13.atomos.NetworkManager"],
            })
        )
    );
    let reply = socket.ask(
        &mut client,
        &call(
            "org.varlink.service.GetInterfaceDescription",
            json!({ "interface": "de.ts13.atomos.NetworkManager" }),
        ),
    );
    assert_eq!(said(&reply), (None, json!({ "description": DESCRIPTION })));
    let reply = socket.ask(
        &mut client,
        &call(
            "org.varlink.service.GetInterfaceDescription",
            json!({ "interface": "org.example.Nothing" }),
        ),
    );
    assert_eq!(
        said(&reply),
        (
            Some("org.varlink.service.InterfaceNotFound"),
            json!({ "interface": "org.example.Nothing" })
        )
    );
    let reply = socket.ask(&mut client, &ours("Nothing", json!({})));
    assert_eq!(
        said(&reply),
        (
            Some("org.varlink.service.MethodNotFound"),
            json!({ "method": "de.ts13.atomos.NetworkManager.Nothing" })
        )
    );
}

#[test]
fn a_subscription_without_more_is_the_snapshot_alone() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["network"] })),
    );
    assert!(!reply.continues);
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "generation": 1,
                "lineage": lineage(1),
                "snapshot": true,
                "objects": [{
                    "kind": "network",
                    "key": "lan",
                    "generation": 1,
                    "network": {
                        "name": "lan",
                        "link": "lan",
                        "addressing": "fixed",
                        "wayOut": false,
                        "configured": false,
                        "addresses": ["192.168.10.1/24"],
                    },
                }],
            })
        )
    );
    socket.commit(&[(lan_key(), lan(true))], "configured");
    socket.turn();
    assert!(silent(&mut client), "no stream was asked for");
}

#[test]
fn a_subscription_with_more_streams_whole_objects_and_what_was_taken_away() {
    let mut socket = Socket::of(EVERYTHING);
    let mut both = socket.client();
    let mut leases = socket.client();
    let subscribe = |kinds: Value| Call {
        more: true,
        ..ours("Subscribe", json!({ "kinds": kinds }))
    };
    let reply = socket.ask(&mut both, &subscribe(json!(["network", "servedLease"])));
    assert!(reply.continues);
    assert_eq!(
        reply.parameters["objects"],
        json!([
            carried(&socket.model, &lan_key()),
            carried(&socket.model, &printer_key()),
        ])
    );
    let reply = socket.ask(&mut leases, &subscribe(json!(["lease"])));
    assert_eq!(reply.parameters["objects"], json!([]));
    let generation = socket.commit(&[(lan_key(), lan(true))], "configured, lease ended");
    socket.turn();
    let reply = both.receive(ANSWER).expect("the change").reply;
    assert!(reply.continues);
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "generation": 2,
                "lineage": lineage(1),
                "snapshot": false,
                "objects": [
                    carried(&socket.model, &lan_key()),
                    { "kind": "servedLease", "key": "lan/192.168.10.50", "generation": 2 },
                ],
            })
        )
    );
    assert_eq!(generation, 2);
    assert!(silent(&mut leases), "no lease changed");
}

#[test]
fn a_kind_the_caller_does_not_read_is_refused() {
    let mut socket = Socket::of(READER);
    let mut client = socket.client();
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["servedLease", "network"] })),
    );
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["servedLease"] })),
    );
    assert_eq!(reply.error, None);
}

#[test]
fn an_account_holds_so_many_subscriptions_at_most() {
    let mut socket = Socket::of(EVERYTHING);
    let streaming = Call {
        more: true,
        ..ours("Subscribe", json!({ "kinds": ["link"] }))
    };
    let mut held = Vec::new();
    for _ in 0..SUBSCRIPTIONS {
        let mut client = socket.client();
        let reply = socket.ask(&mut client, &streaming);
        assert_eq!(reply.error, None);
        held.push(client);
    }
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &streaming);
    assert_eq!(
        said(&reply),
        (Some(TOO_MANY), json!({ "limit": SUBSCRIPTIONS }))
    );
    // A snapshot alone is no subscription.
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["link"] })),
    );
    assert_eq!(said(&reply).0, None);
    // One ended, its place is free.
    drop(held.pop());
    socket.settled(SUBSCRIPTIONS);
    let reply = socket.ask(&mut client, &streaming);
    assert_eq!(said(&reply).0, None);
}

/// An element whose cause is as long as `length`, told apart by `mark`.
fn heavy(mark: usize, length: usize) -> (Key, Object) {
    (
        (
            Kind::Enforcement,
            "respond.quarantined/192.168.10.66/32".to_owned(),
        ),
        Object::Enforcement(EnforcementObject {
            set: "respond.quarantined".to_owned(),
            element: "192.168.10.66/32".to_owned(),
            expires: None,
            cause: format!("{mark:04}{}", "x".repeat(length)),
            requester: "atomos-respond".to_owned(),
        }),
    )
}

#[test]
fn a_subscriber_too_far_behind_is_told_to_subscribe_again() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let reply = socket.ask(
        &mut client,
        &Call {
            more: true,
            ..ours("Subscribe", json!({ "kinds": ["enforcement"] }))
        },
    );
    assert!(reply.continues);
    assert_eq!(socket.watched(), [PollFlags::IN, PollFlags::IN]);
    // Each change about a tenth of the queue, none sent: the eleventh is
    // past it.
    let length = QUEUE / 10 - 400;
    let mut generations = Vec::new();
    for mark in 0..12 {
        generations.push(socket.commit(&[heavy(mark, length)], "heavy"));
    }
    assert_eq!(
        socket.watched(),
        [PollFlags::IN, PollFlags::IN | PollFlags::OUT],
        "bytes queued are waited to be sent"
    );
    let mut replies = Vec::new();
    let deadline = Instant::now() + ANSWER;
    while replies.len() < 11 && Instant::now() < deadline {
        socket.server.flush();
        if let Ok(answer) = client.receive(MOMENT) {
            replies.push(answer.reply);
        }
    }
    assert_eq!(replies.len(), 11);
    for (reply, generation) in replies.iter().zip(&generations).take(10) {
        assert!(reply.continues);
        assert_eq!(reply.parameters["generation"], json!(generation));
        assert_eq!(reply.parameters["snapshot"], json!(false));
    }
    assert_eq!(
        said(&replies[10]),
        (
            Some(RESYNC_REQUIRED),
            json!({ "generation": generations[10] })
        )
    );
    assert!(!replies[10].continues);
    socket.turn();
    assert!(silent(&mut client), "its stream ended");
    // It subscribes again for a fresh snapshot.
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["enforcement"] })),
    );
    assert_eq!(reply.parameters["generation"], json!(generations[11]));
}

#[test]
fn whether_networks_are_configured_is_said_and_said_again_where_it_changes() {
    let mut socket = Socket::of(ANYONE);
    let mut client = socket.client();
    let networks = json!({ "networks": ["lan", "wan"] });
    let reply = socket.ask(&mut client, &ours("Configured", networks.clone()));
    assert!(!reply.continues);
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "generation": 1,
                "networks": [
                    { "name": "lan", "known": true, "configured": false },
                    { "name": "wan", "known": false, "configured": false },
                ],
            })
        )
    );
    let reply = socket.ask(
        &mut client,
        &Call {
            more: true,
            ..ours("Configured", networks)
        },
    );
    assert!(reply.continues);
    // A change of no network's: nothing said.
    socket.commit(&[(lan_key(), lan(false))], "the lease ended");
    socket.turn();
    assert!(silent(&mut client));
    socket.commit(&[(lan_key(), lan(true))], "configured");
    socket.turn();
    let reply = client.receive(ANSWER).expect("the change").reply;
    assert!(reply.continues);
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "generation": 3,
                "networks": [
                    { "name": "lan", "known": true, "configured": true },
                    { "name": "wan", "known": false, "configured": false },
                ],
            })
        )
    );
}

#[test]
fn an_object_is_explained_by_the_transactions_that_made_it() {
    let mut socket = Socket::of(READER);
    let mut client = socket.client();
    let reply = socket.ask(
        &mut client,
        &ours(
            "Explain",
            json!({ "kind": "servedLease", "key": "lan/192.168.10.50" }),
        ),
    );
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "object": carried(&socket.model, &printer_key()),
                "origin": "fact",
                "transactions": [{
                    "generation": 1,
                    "at": WALL,
                    "causes": [{ "kind": "start", "from": null }],
                    "outcome": "started",
                }],
                // The caller reads no networks: the lan the lease is of is
                // not shown it.
                "provenance": [],
            })
        )
    );
    let reply = socket.ask(
        &mut client,
        &ours(
            "Explain",
            json!({ "kind": "servedLease", "key": "lan/192.168.10.99" }),
        ),
    );
    assert_eq!(
        said(&reply),
        (
            None,
            json!({ "object": null, "origin": null, "transactions": [], "provenance": [] })
        )
    );
    let reply = socket.ask(
        &mut client,
        &ours("Explain", json!({ "kind": "network", "key": "lan" })),
    );
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
}

/// Verifies: REQ-NET-703. Technique: scenario. Oracle: specification.
///
/// An object is explained with the chain it is made from, as far as the
/// caller reads its kinds: the printer's lease from the lan, whose link
/// the model does not hold -- each with its layer and the transactions
/// that made it.
#[test]
fn an_object_is_explained_with_what_it_is_made_from() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let reply = socket.ask(
        &mut client,
        &ours(
            "Explain",
            json!({ "kind": "servedLease", "key": "lan/192.168.10.50" }),
        ),
    );
    let started = json!([{
        "generation": 1,
        "at": WALL,
        "causes": [{ "kind": "start", "from": null }],
        "outcome": "started",
    }]);
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "object": carried(&socket.model, &printer_key()),
                "origin": "fact",
                "transactions": started,
                "provenance": [{
                    "object": carried(&socket.model, &lan_key()),
                    "origin": "plan",
                    "transactions": started,
                }],
            })
        )
    );
}

/// The ruleset the tests' socket explains packets by, in the form a person
/// is shown it: the lan's SSH accepted, the rest dropped.
const RULESET: &str = "table inet atomos {
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tiifname \"lan\" tcp dport 22 accept\t# the administrators
\t}
}
";

/// Verifies: REQ-NET-703. Technique: scenario. Oracle: specification.
///
/// What the firewall does with a packet, asked on the socket: the fates
/// the image's ruleset gives it, read under the root the service's places
/// name, as the program binds its server ([`program::bound`]); refused with
/// why where the image has no ruleset; denied to a caller that reads no
/// enforcement.
#[test]
fn a_packet_is_explained_by_the_image_s_ruleset() {
    let root = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("socket");
    let elsewhere = directory.path().join("elsewhere");
    let places = Places {
        plan: &elsewhere,
        container: &elsewhere,
        socket: &path,
        passwd: &elsewhere,
        devices: &elsewhere,
        profiles: None,
        engines: &elsewhere,
        keyring: &elsewhere,
        rfkill: &elsewhere,
        root: root.path(),
        sys: &elsewhere,
    };
    let server = program::bound(&places, scopes(EVERYTHING), "cd".repeat(32)).expect("bound");
    let mut socket = Socket {
        server,
        plan: (*gateway()).clone(),
        model: started(),
        path,
        _directory: directory,
    };
    // The lan's link holds the machine's address there.
    let link = Object::Link(LinkObject {
        name: "lan".to_owned(),
        index: Some(3),
        kind: "ethernet".to_owned(),
        managed: true,
        up: true,
        carrier: Some(true),
        master: None,
        parent: None,
        state: LinkState::Held,
        addresses: vec!["192.168.10.1/24".to_owned()],
        departures: Vec::new(),
    });
    socket.commit(
        &[
            (lan_key(), lan(true)),
            (printer_key(), printer()),
            ((Kind::Link, "lan".to_owned()), link),
        ],
        "the lan's link",
    );
    let mut client = socket.client();
    let packet = json!({ "packet": {
        "input": "lan",
        "protocol": 6,
        "source": "192.168.10.50",
        "destination": "192.168.10.1",
        "destinationPort": 22,
    }});
    let reply = socket.ask(&mut client, &ours("ExplainPacket", packet.clone()));
    assert_eq!(
        said(&reply),
        (
            Some(REFUSED),
            json!({ "reason": format!(
                "the image carries no ruleset at {}",
                root.path().join(PLACE.trim_start_matches('/')).display()
            ) })
        )
    );
    let declaration = root.path().join(PLACE.trim_start_matches('/'));
    std::fs::create_dir_all(declaration.parent().expect("a directory")).expect("made");
    let ruleset =
        rules::read(RULESET).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(declaration, Written::of(ruleset).json()).expect("written");
    let reply = socket.ask(&mut client, &ours("ExplainPacket", packet.clone()));
    assert_eq!(
        said(&reply),
        (
            None,
            json!({ "fates": [{
                "verdict": "accepted",
                "decidedBy": null,
                "acceptedBy": [{
                    "table": "atomos",
                    "chain": "input",
                    "line": 4,
                    "text": "iifname \"lan\" tcp dport 22 accept",
                    "comment": "the administrators",
                }],
                "assuming": [],
            }]})
        )
    );
    let mut socket = Socket::of(READER);
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &ours("ExplainPacket", packet));
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
}

/// Verifies: REQ-OBSERVE-286. Technique: scenario. Oracle: specification.
///
/// The snapshot is pseudonymised unless the full form is asked for: the
/// printer's address, hardware address and name are not in it, the lan's
/// own address is.
#[test]
fn the_snapshot_is_pseudonymised_unless_the_full_form_is_asked_for() {
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let (server, path) = server(directory.path(), EVERYTHING);
    let mut socket = Socket {
        server: server.of_plan("cd".repeat(32)),
        plan: (*gateway()).clone(),
        model: started(),
        path,
        _directory: directory,
    };
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &ours("Snapshot", json!({})));
    let (error, document) = said(&reply);
    assert_eq!(error, None);
    let written = document.to_string();
    assert_eq!(document["document"]["form"], json!("pseudonymised"));
    // The plan the service read, named by its digest.
    assert_eq!(document["document"]["plan"], json!("cd".repeat(32)));
    for named in ["192.168.10.50", "02:00:00:00:00:01", "\"printer\""] {
        assert!(!written.contains(named), "{named}");
    }
    assert!(written.contains("192.168.10.1/24"));
    let again = socket.ask(&mut client, &ours("Snapshot", json!({})));
    assert_ne!(said(&again).1, said(&reply).1, "a key of its own");
}

#[test]
fn the_whole_model_is_the_administrator_s_alone() {
    let mut socket = Socket::of(EVERYTHING);
    let mut watcher = socket.client();
    socket.ask(
        &mut watcher,
        &Call {
            more: true,
            ..ours("Subscribe", json!({ "kinds": ["network", "link"] }))
        },
    );
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &ours("Snapshot", json!({ "full": true })));
    let uid = atomos_syscall::process::geteuid().as_raw();
    assert_eq!(
        said(&reply),
        (
            None,
            json!({
                "document": {
                    "form": "full",
                    "version": atomos_version::STATED,
                    "plan": null,
                    "machine": "gw01",
                    "generation": 1,
                    "lineage": lineage(1),
                    "objects": [
                        carried(&socket.model, &lan_key()),
                        carried(&socket.model, &printer_key()),
                    ],
                    "omitted": {},
                    "transactions": [{
                        "generation": 1,
                        "at": WALL,
                        "causes": [{ "kind": "start", "from": null }],
                        "outcome": "started",
                    }],
                    "connections": [
                        { "who": "tester", "uid": uid, "subscribed": ["network", "link"], "waiting": false },
                        { "who": "tester", "uid": uid, "subscribed": [], "waiting": false },
                    ],
                    "acknowledged": null,
                }
            })
        )
    );
    let mut socket = Socket::of(READER);
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &ours("Snapshot", json!({})));
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
}

#[test]
fn the_firewall_s_writer_acknowledges_generations_the_model_has() {
    let mut socket = Socket::of(READER);
    let mut client = socket.client();
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 1 })),
    );
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
    assert_eq!(socket.server.acknowledged(), None);
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let refused = |reply: &Reply| {
        said(reply)
            == (
                Some("org.varlink.service.InvalidParameter"),
                json!({ "parameter": "generation" }),
            )
    };
    // Nothing sent to the account yet: not even the model's generation
    // holds anything.
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 1 })),
    );
    assert!(refused(&reply), "{reply:?}");
    assert_eq!(socket.server.acknowledged(), None);
    // Its stream, on a connection of its own, is sent generation 1.
    let mut stream = socket.client();
    socket.ask(
        &mut stream,
        &Call {
            more: true,
            ..ours("Subscribe", json!({ "kinds": ["network"] }))
        },
    );
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 2 })),
    );
    assert!(refused(&reply), "a generation the model has not: {reply:?}");
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 1 })),
    );
    assert_eq!(said(&reply), (None, json!({})));
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 0 })),
    );
    assert_eq!(said(&reply), (None, json!({})));
    assert_eq!(socket.server.acknowledged(), Some(1), "the latest is kept");
    // A generation the model has, and the stream was not sent -- it changed
    // nothing the stream reads -- holds nothing either.
    socket.commit(
        &[(lan_key(), lan(false)), (printer_key(), printer_moved())],
        "renewed",
    );
    socket.turn();
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 2 })),
    );
    assert!(refused(&reply), "{reply:?}");
    // Sent with a change of the stream's kinds, it holds.
    socket.commit(&[(lan_key(), lan(true))], "configured");
    socket.turn();
    assert_eq!(
        stream.receive(ANSWER).expect("the change").reply.parameters["generation"],
        json!(3)
    );
    let reply = socket.ask(
        &mut client,
        &ours("Acknowledge", json!({ "generation": 3 })),
    );
    assert_eq!(said(&reply), (None, json!({})));
    assert_eq!(socket.server.acknowledged(), Some(3));
}

/// The printer's lease, renewed for another hour.
fn printer_moved() -> Object {
    let Object::ServedLease(lease) = printer() else {
        unreachable!("a served lease")
    };
    Object::ServedLease(ServedLeaseObject {
        expires: lease.expires + 3600,
        ..lease
    })
}

/// A served lease of `network`'s, as `Ingest` carries it.
fn ingested(network: &str) -> Value {
    json!({ "facts": [{
        "servedLease": {
            "network": network,
            "address": "192.168.10.50",
            "hardware": "02:00:00:00:00:01",
            "hostname": "printer",
            "expires": WALL + 3600,
        }
    }]})
}

/// An element of `set`, as `Enforce` carries it.
fn enforced(set: &str) -> Value {
    json!({ "elements": [{
        "set": set,
        "element": "192.168.10.66/32",
        "timeout": 600,
        "cause": "a scan",
    }]})
}

#[test]
fn facts_and_enforcement_outside_the_caller_s_scope_are_refused_with_why() {
    let mut socket = Socket::of(READER);
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &ours("Ingest", ingested("lan")));
    assert_eq!(
        said(&reply),
        (
            Some(REFUSED),
            json!({ "reason": "the caller does not tell facts of the kind servedLease" })
        )
    );
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &ours("Ingest", ingested("uplink")));
    assert_eq!(
        said(&reply),
        (
            Some(REFUSED),
            json!({
                "reason": "the plan has no network uplink that a fact of the kind servedLease \
                           is about"
            })
        )
    );
    let reply = socket.ask(
        &mut client,
        &ours("Enforce", enforced("respond.destinations")),
    );
    assert_eq!(
        said(&reply),
        (
            Some(REFUSED),
            json!({
                "reason": "the caller does not ask for elements of the set respond.destinations"
            })
        )
    );
    assert_eq!(socket.turn(), [], "nothing was handed on");
}

#[test]
fn a_call_that_asks_for_a_transaction_is_handed_on_and_its_caller_waits() {
    let mut socket = Socket::of(EVERYTHING);
    // The account was sent generation 1, which it may acknowledge.
    let mut watcher = socket.client();
    socket.ask(
        &mut watcher,
        &ours("Subscribe", json!({ "kinds": ["network"] })),
    );
    let mut client = socket.client();
    client
        .send(&ours("Ingest", ingested("lan")), Vec::new(), ANSWER)
        .expect("sent");
    // A call sent behind it waits for the first's answer.
    client
        .send(
            &ours("Acknowledge", json!({ "generation": 1 })),
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    let asked = socket.turn();
    assert_eq!(
        asked,
        [Asked {
            caller: 2,
            who: "tester".to_owned(),
            uid: atomos_syscall::process::geteuid().as_raw(),
            asking: Asking::Facts(vec![Fact::ServedLease {
                network: name("lan"),
                address: Ipv4Addr::new(192, 168, 10, 50),
                served: Served {
                    hardware: "02:00:00:00:00:01".parse().expect("a hardware address"),
                    hostname: Some("printer".to_owned()),
                    expires: WALL + 3600,
                },
            }]),
            oneway: false,
        }]
    );
    socket.turn();
    assert!(silent(&mut client), "the transaction is not made yet");
    assert_eq!(
        socket.server.acknowledged(),
        None,
        "the next call is not read"
    );
    assert!(!socket.server.ready(), "the call behind waits");
    socket
        .server
        .answer(2, Reply::new(fields(json!({ "generation": 2 }))));
    assert!(
        socket.server.ready(),
        "the call behind the one answered is made at once"
    );
    socket.turn();
    assert!(!socket.server.ready());
    let reply = client.receive(ANSWER).expect("the answer").reply;
    assert_eq!(said(&reply), (None, json!({ "generation": 2 })));
    let reply = client.receive(ANSWER).expect("the next answer").reply;
    assert_eq!(said(&reply), (None, json!({})));
    assert_eq!(socket.server.acknowledged(), Some(1));
    // Enforcement the same.
    client
        .send(
            &ours("Enforce", enforced("respond.quarantined")),
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    let asked = socket.turn();
    assert_eq!(
        asked,
        [Asked {
            caller: 2,
            who: "tester".to_owned(),
            uid: atomos_syscall::process::geteuid().as_raw(),
            asking: Asking::Elements(vec![ElementRequest {
                set: "respond.quarantined".to_owned(),
                element: "192.168.10.66/32".parse().expect("a prefix"),
                timeout: Some(600),
                cause: "a scan".to_owned(),
                remove: false,
            }]),
            oneway: false,
        }]
    );
}

#[test]
fn a_one_way_call_is_never_answered() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let oneway = |call: Call| Call {
        oneway: true,
        ..call
    };
    client
        .send(&oneway(ours("Ingest", ingested("lan"))), Vec::new(), ANSWER)
        .expect("sent");
    client
        .send(
            &oneway(ours("Configured", json!({ "networks": ["lan"] }))),
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    client
        .send(
            &oneway(ours("Ingest", ingested("uplink"))),
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    client
        .send(&oneway(ours("Nothing", json!({}))), Vec::new(), ANSWER)
        .expect("sent");
    let asked = socket.turn();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].oneway);
    assert!(silent(&mut client));
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CALL_REFUSED,
            "a call of tester was refused: org.varlink.service.MethodNotFound \
             (de.ts13.atomos.NetworkManager.Nothing)"
                .to_owned()
        )]
    );
    // Said once: a round after it says nothing of it again.
    socket.turn();
    assert_eq!(socket.server.notes(), [], "said once");
    // Its caller does not wait: the next call is answered.
    let reply = socket.ask(
        &mut client,
        &ours("Configured", json!({ "networks": ["lan"] })),
    );
    assert_eq!(said(&reply).0, None);
    // A stream asked for by a call that wants no reply is refused, said,
    // and holds no stream: the account's every stream is still free.
    client
        .send(
            &Call {
                oneway: true,
                more: true,
                ..ours("Subscribe", json!({ "kinds": ["link"] }))
            },
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    socket.turn();
    assert!(silent(&mut client));
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CALL_REFUSED,
            "a call of tester was refused: org.varlink.service.InvalidParameter (more)".to_owned()
        )]
    );
    let streams: Vec<Client> = (0..SUBSCRIPTIONS)
        .map(|_| {
            let mut stream = socket.client();
            let reply = socket.ask(
                &mut stream,
                &Call {
                    more: true,
                    ..ours("Subscribe", json!({ "kinds": ["link"] }))
                },
            );
            assert_eq!(reply.error, None);
            stream
        })
        .collect();
    assert_eq!(streams.len(), SUBSCRIPTIONS);
}

/// The notes of `socket` after a round, once `stream` sent `bytes`.
fn ended_by(bytes: &[u8]) -> Vec<Said> {
    let mut socket = Socket::of(EVERYTHING);
    let mut stream = socket.stream();
    stream.write_all(bytes).expect("sent");
    socket.turn();
    assert_eq!(socket.watched(), [PollFlags::IN], "the connection is ended");
    socket.server.notes()
}

#[test]
fn a_connection_that_breaks_the_protocol_is_ended_and_said() {
    assert_eq!(
        ended_by(b"{\"parameters\":{}}\0"),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CONNECTION_ENDED,
            "the connection of tester was ended: a reply came where calls are answered".to_owned()
        )]
    );
    assert_eq!(
        ended_by(&vec![b'x'; 20_000]),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CONNECTION_ENDED,
            "the connection of tester was ended: a message is longer than the 16384 bytes the \
             connection takes"
                .to_owned()
        )]
    );
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let descriptor: OwnedFd = File::open("/proc/self/stat").expect("a file").into();
    client
        .send(&ours("Snapshot", json!({})), vec![descriptor], ANSWER)
        .expect("sent");
    socket.turn();
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CONNECTION_ENDED,
            "the connection of tester was ended: descriptors came where none are taken".to_owned()
        )]
    );
    assert!(matches!(
        client.receive(ANSWER),
        Err(ConnectionError::Ended)
    ));
}

#[test]
fn an_account_of_the_table_holds_so_many_connections_at_most() {
    let mut socket = Socket::of(ANYONE);
    let mut held: Vec<Client> = (0..PER_ACCOUNT).map(|_| socket.client()).collect();
    socket.turn();
    assert_eq!(socket.server.notes(), []);
    let mut late = socket.client();
    socket.turn();
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Warning,
            &NETWORK_MANAGER_CONNECTION_REFUSED,
            format!("a connection of tester was ended at once: it holds {PER_ACCOUNT} already")
        )]
    );
    assert!(matches!(late.receive(ANSWER), Err(ConnectionError::Ended)));
    assert_eq!(socket.watched().len(), 1 + PER_ACCOUNT);
    // One ended, its place is free.
    drop(held.pop());
    socket.settled(PER_ACCOUNT - 1);
    let mut again = socket.client();
    let reply = socket.ask(
        &mut again,
        &ours("Configured", json!({ "networks": ["lan"] })),
    );
    assert_eq!(reply.error, None);
    assert_eq!(socket.server.notes(), []);
}

#[test]
fn the_uids_without_a_row_hold_so_many_connections_together_at_most() {
    // The table without the test's account: it is anyone.
    let mut socket = Socket::with(Scopes::default());
    let uid = atomos_syscall::process::geteuid().as_raw();
    let mut held: Vec<Client> = (0..CONNECTIONS).map(|_| socket.client()).collect();
    // A round takes so many of them as one readiness of the socket accepts
    // at most, and the rest at the rounds after.
    socket.settled(CONNECTIONS);
    assert_eq!(socket.server.notes(), []);
    let mut late = socket.client();
    socket.turn();
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Warning,
            &NETWORK_MANAGER_CONNECTION_REFUSED,
            format!("a connection of uid {uid} was ended at once: it holds {CONNECTIONS} already")
        )]
    );
    assert!(matches!(late.receive(ANSWER), Err(ConnectionError::Ended)));
    assert_eq!(socket.watched().len(), 1 + CONNECTIONS);
    // Anyone asks whether networks are configured, and nothing else.
    let reply = socket.ask(
        &mut held[0],
        &ours("Subscribe", json!({ "kinds": ["network"] })),
    );
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
    let reply = socket.ask(
        &mut held[0],
        &ours("Configured", json!({ "networks": ["lan"] })),
    );
    assert_eq!(reply.error, None);
}

#[test]
fn a_caller_that_hangs_up_is_forgotten_and_its_answer_goes_nowhere() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    client
        .send(&ours("Ingest", ingested("lan")), Vec::new(), ANSWER)
        .expect("sent");
    assert_eq!(socket.turn().len(), 1);
    drop(client);
    socket.settled(0);
    socket
        .server
        .answer(1, Reply::new(fields(json!({ "generation": 2 }))));
    socket.turn();
    assert_eq!(socket.server.notes(), [], "a hang-up is no fault");
}

#[test]
fn a_connection_whose_socket_fails_is_ended_and_said() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    socket.ask(
        &mut client,
        &Call {
            more: true,
            ..ours("Subscribe", json!({ "kinds": ["network"] }))
        },
    );
    drop(client);
    // The change is queued for a peer that is gone; sending it fails
    // before the hang-up is read -- once no process another test forks
    // holds a copy of the peer's end.
    let deadline = Instant::now() + ANSWER;
    let mut configured = true;
    while socket.watched().len() > 1 && Instant::now() < deadline {
        awaited(&socket.server, deadline);
        socket.commit(&[(lan_key(), lan(configured))], "configured");
        configured = !configured;
        socket.server.flush();
    }
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CONNECTION_ENDED,
            "the connection of tester was ended: the connection's socket failed: Broken pipe \
             (os error 32)"
                .to_owned()
        )]
    );
    assert_eq!(socket.watched(), [PollFlags::IN]);
}

#[test]
fn an_object_on_the_wire_is_its_kind_key_generation_and_fields() {
    let entry = Entry {
        object: printer(),
        changed: vec![3, 7],
    };
    assert_eq!(
        wire(&printer_key(), 7, Some(&entry.object)),
        json!({
            "kind": "servedLease",
            "key": "lan/192.168.10.50",
            "generation": 7,
            "servedLease": {
                "network": "lan",
                "address": "192.168.10.50",
                "hardware": "02:00:00:00:00:01",
                "hostname": "printer",
                "expires": WALL + 3600,
            },
        })
    );
    assert_eq!(
        wire(&printer_key(), 8, None),
        json!({ "kind": "servedLease", "key": "lan/192.168.10.50", "generation": 8 })
    );
    // A lease with the routes it names, and a route of its table as the
    // kernel holds it, in the fields the interface names them by.
    let lease = Object::Lease(LeaseObject {
        network: "uplink".to_owned(),
        address: "203.0.113.10/24".to_owned(),
        router: None,
        routes: vec![LeaseRouteObject {
            destination: "10.5.0.0/16".to_owned(),
            gateway: Some("203.0.113.2".to_owned()),
        }],
    });
    assert_eq!(
        wire(&(Kind::Lease, "uplink".to_owned()), 4, Some(&lease)),
        json!({
            "kind": "lease",
            "key": "uplink",
            "generation": 4,
            "lease": {
                "network": "uplink",
                "address": "203.0.113.10/24",
                "router": null,
                "routes": [{ "destination": "10.5.0.0/16", "gateway": "203.0.113.2" }],
            },
        })
    );
    let route = Object::LearntRoute(LearntRouteObject {
        network: "uplink".to_owned(),
        table: 1001,
        destination: "10.5.0.0/16".to_owned(),
        gateway: Some("203.0.113.2".to_owned()),
        link: None,
        metric: 100,
    });
    assert_eq!(
        wire(
            &(Kind::LearntRoute, "uplink/10.5.0.0/16/100".to_owned()),
            5,
            Some(&route)
        ),
        json!({
            "kind": "learntRoute",
            "key": "uplink/10.5.0.0/16/100",
            "generation": 5,
            "learntRoute": {
                "network": "uplink",
                "table": 1001,
                "destination": "10.5.0.0/16",
                "gateway": "203.0.113.2",
                "link": null,
                "metric": 100,
            },
        })
    );
}

#[test]
fn the_socket_is_bound_in_place_of_what_a_stop_left_behind() {
    // Shallow (§5d rule 31): the server binds its socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("socket");
    std::fs::write(&path, "left behind").expect("a file");
    let server = Server::bind(&path, Scopes::default()).expect("bound");
    let mode = std::fs::metadata(&path)
        .expect("the socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o660);
    drop(server);
    // The socket itself, left behind by a stop.
    let server = Server::bind(&path, Scopes::default()).expect("bound again");
    let mut client = Client::connect(&path, LIMIT, Timeout::Answer.duration()).expect("a client");
    let mut socket = Socket {
        server,
        plan: (*gateway()).clone(),
        model: started(),
        path: path.clone(),
        _directory: directory,
    };
    let reply = socket.ask(
        &mut client,
        &ours("Configured", json!({ "networks": ["lan"] })),
    );
    assert_eq!(reply.error, None);
    // A directory in its place is not taken away.
    // The kit's (§5d rule 31): the server binds its socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let taken = directory.path().join("socket");
    std::fs::create_dir(&taken).expect("a directory in the socket's place");
    let error = Server::bind(&taken, Scopes::default()).expect_err("a directory");
    assert_eq!(
        error.raw_os_error(),
        Some(21),
        "{}",
        atomos_error::said(&error)
    );
}

/// The test that runs alone in a child, its limit of descriptors lowered.
const CHILD: &str = "ATOMOS_NETWORK_MANAGER_TEST_CHILD";

#[test]
fn a_connection_that_cannot_be_taken_is_said() {
    if std::env::var_os(CHILD).is_none() {
        let output = Run::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "a_connection_that_cannot_be_taken_is_said",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .timeout(Timeout::Answer)
            .stderr_to_stdout()
            .output()
            .expect("the test again");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let mut socket = Socket::of(ANYONE);
    let _client = socket.client();
    let before = getrlimit(Resource::Nofile).expect("the limit");
    // No descriptor past the standard three.
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(3),
            maximum: before.maximum,
        },
    )
    .expect("lowered");
    socket
        .server
        .serve(&socket.model, &socket.plan)
        .expect("the socket looked at");
    setrlimit(Resource::Nofile, before).expect("restored");
    let name = format!("the model's socket {}", socket.path.display());
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Error,
            &CONNECTION_NOT_ACCEPTED,
            format!(
                "{name}: a connection could not be accepted, 1 time(s) in a row: Too many open \
                 files (os error 24); asked again in 10 ms"
            )
        )]
    );
    // The socket rests for the pause, which bounds the loop's wait.
    let resting = socket.server.resting().expect("the socket rests");
    assert!(resting <= FIRST_PAUSE, "{resting:?}");
    // Taken once descriptors are free again and the pause has passed.
    socket.settled(1);
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Info,
            &ACCEPTING_AGAIN,
            format!("{name}: accepting again, after 1 failure(s) in a row")
        )]
    );
    assert_eq!(socket.server.resting(), None);
}

#[test]
fn a_readiness_stream_is_a_stream_the_account_holds_and_is_cut_off_too_far_behind() {
    let mut socket = Socket::of(EVERYTHING);
    // The lan, and as many networks the plan does not have as a call names.
    let mut names = vec!["lan".to_owned()];
    names.extend((1..MOST).map(|number| format!("n{number:02}")));
    let readiness = Call {
        more: true,
        ..ours("Configured", json!({ "networks": names }))
    };
    let mut held = Vec::new();
    for _ in 1..SUBSCRIPTIONS {
        let mut client = socket.client();
        let reply = socket.ask(
            &mut client,
            &Call {
                more: true,
                ..ours("Subscribe", json!({ "kinds": ["link"] }))
            },
        );
        assert_eq!(reply.error, None);
        held.push(client);
    }
    let mut client = socket.client();
    let reply = socket.ask(&mut client, &readiness);
    assert!(reply.continues);
    // The account's every stream taken: neither kind opens another.
    let mut late = socket.client();
    for kinds in [
        readiness.clone(),
        Call {
            more: true,
            ..ours("Subscribe", json!({ "kinds": ["link"] }))
        },
    ] {
        let reply = socket.ask(&mut late, &kinds);
        assert_eq!(
            said(&reply),
            (Some(TOO_MANY), json!({ "limit": SUBSCRIPTIONS }))
        );
    }
    // Its answers, none sent, past the queue: the stream is cut off.
    let mut generations = Vec::new();
    while generations.len() * DESCRIBED < 2 * QUEUE {
        let configured = generations.len() % 2 == 0;
        generations.push(socket.commit(
            &[(lan_key(), lan(configured)), (printer_key(), printer())],
            "toggled",
        ));
    }
    let mut replies = Vec::new();
    let deadline = Instant::now() + ANSWER;
    while replies.last().is_none_or(|reply: &Reply| reply.continues) && Instant::now() < deadline {
        socket.server.flush();
        if let Ok(answer) = client.receive(MOMENT) {
            replies.push(answer.reply);
        }
    }
    let (cut, sent) = replies.split_last().expect("replies");
    assert!(sent.len() * DESCRIBED <= QUEUE, "{} sent", sent.len());
    assert!(sent.len() * DESCRIBED * 2 > QUEUE, "{} sent", sent.len());
    for (reply, generation) in sent.iter().zip(&generations) {
        assert!(reply.continues);
        assert_eq!(reply.parameters["generation"], json!(generation));
    }
    assert_eq!(
        said(cut),
        (
            Some(RESYNC_REQUIRED),
            json!({ "generation": generations[sent.len()] })
        )
    );
    assert!(silent(&mut client), "its stream ended");
    // Its place is free.
    let reply = socket.ask(&mut late, &readiness);
    assert_eq!(reply.error, None);
}

/// The least a readiness answer of [`MOST`] networks takes on the wire.
const DESCRIBED: usize = MOST * 48;

#[test]
fn a_snapshot_larger_than_the_queue_is_followed_by_its_stream() {
    let mut socket = Socket::of(EVERYTHING);
    // Twice the queue of enforcement, in elements of a tenth of it each.
    let mut objects = vec![(lan_key(), lan(false)), (printer_key(), printer())];
    objects.extend((0..20).map(|mark| quarantined(mark, QUEUE / 10)));
    socket.commit(&objects, "quarantined");
    let mut client =
        Client::connect(&socket.path, 4 * QUEUE, Timeout::Answer.duration()).expect("a client");
    client
        .send(
            &Call {
                more: true,
                ..ours("Subscribe", json!({ "kinds": ["enforcement"] }))
            },
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    socket.turn();
    // A change while the snapshot is not yet read.
    objects.pop();
    let generation = socket.commit(&objects, "released");
    let mut replies = Vec::new();
    let deadline = Instant::now() + ANSWER;
    while replies.len() < 2 && Instant::now() < deadline {
        socket.server.flush();
        if let Ok(answer) = client.receive(MOMENT) {
            replies.push(answer.reply);
        }
    }
    let [snapshot, delta] = replies.as_slice() else {
        panic!("the snapshot and the change: {replies:?}");
    };
    assert_eq!(snapshot.parameters["snapshot"], json!(true));
    assert_eq!(
        snapshot.parameters["objects"].as_array().map(Vec::len),
        Some(20)
    );
    assert!(snapshot.json().len() > 2 * QUEUE);
    assert_eq!(
        said(delta),
        (
            None,
            json!({
                "generation": generation,
                "lineage": lineage(1),
                "snapshot": false,
                "objects": [{
                    "kind": "enforcement",
                    "key": quarantined(19, 0).0.1,
                    "generation": generation,
                }],
            })
        )
    );
    assert!(delta.continues);
}

/// An element of the quarantine of `mark`'s address, whose cause is as
/// long as `length`.
fn quarantined(mark: u8, length: usize) -> (Key, Object) {
    let element = format!("192.168.10.{}/32", 100 + mark);
    (
        (Kind::Enforcement, format!("respond.quarantined/{element}")),
        Object::Enforcement(EnforcementObject {
            set: "respond.quarantined".to_owned(),
            element,
            expires: None,
            cause: "x".repeat(length),
            requester: "atomos-respond".to_owned(),
        }),
    )
}

#[test]
fn two_changes_in_one_round_are_each_sent_as_its_generation_made_it() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    socket.ask(
        &mut client,
        &Call {
            more: true,
            ..ours("Subscribe", json!({ "kinds": ["network"] }))
        },
    );
    let first = socket.commit(
        &[(lan_key(), lan(true)), (printer_key(), printer())],
        "configured",
    );
    let second = socket.commit(
        &[(lan_key(), lan(false)), (printer_key(), printer())],
        "unconfigured",
    );
    socket.turn();
    for (generation, configured) in [(first, true), (second, false)] {
        let reply = client.receive(ANSWER).expect("a change").reply;
        assert_eq!(
            reply.parameters["objects"],
            json!([wire(&lan_key(), generation, Some(&lan(configured)))])
        );
    }
}

#[test]
fn enforcement_is_refused_where_the_image_has_no_firewall_s_writer() {
    let uid = atomos_syscall::process::geteuid().as_raw();
    let mut socket = Socket::with(Scopes::of(
        &format!("tester:x:{uid}:{uid}::/:/bin/false\n"),
        &[("tester", EVERYTHING)],
    ));
    let mut client = socket.client();
    client
        .send(
            &ours("Enforce", enforced("respond.quarantined")),
            Vec::new(),
            ANSWER,
        )
        .expect("sent");
    assert_eq!(socket.turn(), [], "nothing was handed on");
    let reply = client.receive(ANSWER).expect("an answer").reply;
    assert_eq!(
        said(&reply),
        (
            Some(REFUSED),
            json!({
                "reason": "the image has no firewall's writer (atomos-firewall) to hold it"
            })
        )
    );
    // Facts are taken all the same.
    client
        .send(&ours("Ingest", ingested("lan")), Vec::new(), ANSWER)
        .expect("sent");
    assert_eq!(socket.turn().len(), 1);
}

#[test]
fn a_connection_s_calls_are_read_so_many_a_round_and_the_rest_at_once_after() {
    let mut socket = Socket::of(EVERYTHING);
    let mut client = socket.client();
    let asked = ours("Configured", json!({ "networks": ["lan"] }));
    for _ in 0..CALLS + 4 {
        client.send(&asked, Vec::new(), ANSWER).expect("sent");
    }
    assert!(!socket.server.ready(), "nothing is taken yet");
    socket.turn();
    assert!(socket.server.ready(), "calls wait, read whole");
    for _ in 0..CALLS {
        let reply = client.receive(ANSWER).expect("an answer").reply;
        assert_eq!(reply.error, None);
    }
    assert!(silent(&mut client), "the rest wait for the next round");
    socket.turn();
    assert!(!socket.server.ready());
    for _ in 0..4 {
        let reply = client.receive(ANSWER).expect("an answer").reply;
        assert_eq!(reply.error, None);
    }
    assert!(silent(&mut client));
}

#[test]
fn a_caller_that_asks_and_never_reads_is_ended_before_it_is_held_without_bound() {
    let mut socket = Socket::of(EVERYTHING);
    let mut stream = socket.stream();
    let mut asked = call(
        "org.varlink.service.GetInterfaceDescription",
        json!({ "interface": "de.ts13.atomos.NetworkManager" }),
    )
    .json();
    asked.push(0);
    // Calls sent as fast as the socket takes them, the answers -- each
    // the interface's whole description -- never read.
    let flooding = std::thread::spawn(move || {
        let mut sent = 0_usize;
        while stream.write_all(&asked).is_ok() {
            sent += asked.len();
        }
        sent
    });
    socket.turn();
    assert_eq!(socket.watched().len(), 2, "the connection is taken");
    let deadline = Instant::now() + ANSWER;
    while socket.watched().len() > 1 && Instant::now() < deadline {
        awaited(&socket.server, deadline);
        socket.turn();
    }
    assert_eq!(
        socket.server.notes(),
        [(
            Priority::Notice,
            &NETWORK_MANAGER_CONNECTION_ENDED,
            format!(
                "the connection of tester was ended: more than {} bytes were sent ahead of \
                 their answers",
                AHEAD * (LONGEST + 1)
            )
        )]
    );
    // Its answers filled the queue first: the calls past it were read,
    // never answered.
    let sent = flooding.join().expect("the flood ended");
    assert!(
        sent / asked_length() * DESCRIPTION.len() > QUEUE,
        "{sent} bytes sent"
    );
}

/// The length of a call of `GetInterfaceDescription` on the wire.
fn asked_length() -> usize {
    call(
        "org.varlink.service.GetInterfaceDescription",
        json!({ "interface": "de.ts13.atomos.NetworkManager" }),
    )
    .json()
    .len()
        + 1
}

/// The image's `varlinkctl` -- Debian's, pinned (decision 0077) -- with
/// `arguments`, and what it printed.
fn varlinkctl(arguments: &[&str]) -> String {
    let pinned = atomos_testkit::oracle::words("varlinkctl");
    let output = Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(arguments)
        .timeout(Timeout::Answer)
        .output()
        .expect("unshare ran");
    assert!(
        output.status.success(),
        "varlinkctl {arguments:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("text")
}

#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_interfaces_descriptions_valid() {
    for description in [
        "data/de.ts13.atomos.NetworkManager.varlink",
        "data/de.ts13.atomos.NetworkManager.Engine.varlink",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(description);
        varlinkctl(&["validate-idl", path.to_str().expect("a path")]);
    }
}

#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_speaks_with_the_socket() {
    let stop = Arc::new(AtomicBool::new(false));
    let (bound, told) = std::sync::mpsc::channel();
    let serving = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            // The socket's accepting is its thread's own: it is made there.
            let Socket {
                mut server,
                plan,
                model,
                path,
                _directory: directory,
            } = Socket::of(ANYONE);
            bound.send(path).expect("the path told");
            let deadline = Instant::now() + Timeout::Answer.duration();
            // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the
            // thread ends and reads nothing the test wrote before setting it.
            while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                server.serve(&model, &plan).expect("the socket looked at");
                server.flush();
                awaited(&server, deadline);
            }
            drop(directory);
        })
    };
    let path = told
        .recv_timeout(Timeout::Answer.duration())
        .expect("the socket bound");
    let path = path.to_str().expect("a path").to_owned();
    let info = varlinkctl(&["info", &path]);
    let introspected = varlinkctl(&["introspect", &path, "de.ts13.atomos.NetworkManager"]);
    let called = varlinkctl(&[
        "call",
        &path,
        "de.ts13.atomos.NetworkManager.Configured",
        r#"{"networks":["lan"]}"#,
    ]);
    // Ordering: Relaxed -- the stop flag publishes no data; the join below synchronises.
    stop.store(true, Ordering::Relaxed);
    // A connection, which wakes the server's wait to see the stop.
    drop(UnixStream::connect(&path).expect("a connection that wakes the server"));
    serving.join().expect("served");
    assert!(info.contains("atomos-network-manager"), "{info}");
    assert!(info.contains("de.ts13.atomos.NetworkManager"), "{info}");
    assert!(
        introspected.contains("interface de.ts13.atomos.NetworkManager"),
        "{introspected}"
    );
    assert!(introspected.contains("method Subscribe"), "{introspected}");
    let called: Value = atomos_json::from_str(&called).expect("JSON");
    assert_eq!(
        called,
        json!({
            "generation": 1,
            "networks": [{ "name": "lan", "known": true, "configured": false }],
        })
    );
}

/// Verifies: REQ-OBSERVE-286. Technique: boundary. Oracle: systemd's
/// `varlinkctl`, which reads a message of 16 MiB at most.
///
/// A snapshot of a model larger than its bound is the bound at most, and
/// `varlinkctl` reads it whole: every object in it or counted as left out.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_reads_a_snapshot_at_its_bound() {
    let leases: Vec<(Key, Object)> = (0..40_000_u32)
        .map(|number| {
            let [_, _, high, low] = number.to_be_bytes();
            let address = Ipv4Addr::new(10, 1, high, low).to_string();
            (
                (Kind::ServedLease, format!("lan/{address}")),
                Object::ServedLease(ServedLeaseObject {
                    network: "lan".to_owned(),
                    address,
                    hardware: "02:00:00:00:00:01".to_owned(),
                    hostname: Some(format!("{}{number}", "h".repeat(200))),
                    expires: WALL + 3600,
                }),
            )
        })
        .collect();
    let total = leases.len();
    let stop = Arc::new(AtomicBool::new(false));
    let (bound, told) = std::sync::mpsc::channel();
    let serving = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            // The socket's accepting is its thread's own: it is made there.
            let mut socket = Socket::of(EVERYTHING);
            socket.commit(&leases, "forty thousand clients");
            let Socket {
                mut server,
                plan,
                model,
                path,
                _directory: directory,
            } = socket;
            bound.send(path).expect("the path told");
            let deadline = Instant::now() + Timeout::Answer.duration() * 4;
            // Ordering: Relaxed -- a stop flag that is only polled; nothing is read through it.
            while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                server.serve(&model, &plan).expect("the socket looked at");
                server.flush();
                awaited(&server, deadline);
            }
            drop(directory);
        })
    };
    let path = told
        .recv_timeout(Timeout::Answer.duration())
        .expect("the socket bound");
    let path = path.to_str().expect("a path").to_owned();
    let called = varlinkctl(&[
        "call",
        &path,
        "de.ts13.atomos.NetworkManager.Snapshot",
        r#"{"full":true}"#,
    ]);
    // Ordering: Relaxed -- the stop flag publishes no data; the join below synchronises.
    stop.store(true, Ordering::Relaxed);
    drop(UnixStream::connect(&path).expect("a connection that wakes the server"));
    serving.join().expect("served");
    let called: Value = atomos_json::from_str(&called).expect("JSON");
    let document = &called["document"];
    assert!(document.to_string().len() <= atomos_network_manager::support::BOUND);
    let held = document["objects"].as_array().map_or(0, Vec::len);
    let omitted = document["omitted"]["servedLease"].as_u64().unwrap_or(0);
    assert!(omitted > 0, "the model is larger than the bound");
    assert_eq!(held + usize::try_from(omitted).expect("a count"), total);
}

/// The variable that makes this test binary a run that connects to the
/// socket and hands its connection over (`atomos_testkit::peers`).
const HANDING: &str = "ATOMOS_NETWORK_MANAGER_TEST_HANDING";

/// The run's part: connect as its variable says, hand the connection over,
/// and end.
#[test]
fn a_run_hands_its_connection_over_where_its_variable_says() {
    atomos_testkit::peers::hand_over_where_asked(HANDING);
}

// Requirement: decision 0136 point 6 -- a caller is the user the kernel
// says it connected as (`SO_PEERCRED`, named by atomos-peer, decision
// 0216), fixed at `connect` and not subject to the reuse of a process's
// number. Technique: a connection whose process ended before the server
// took it; oracle: the server takes it, and it reads what the test's
// account reads and is refused what it does not -- its user's row.
#[test]
fn a_connection_whose_process_ended_before_it_was_taken_is_its_user_s() {
    let mut socket = Socket::of(READER);
    let at = atomos_testkit::shallow::directory("nm-handing").expect("a directory");
    let (stream, _) = atomos_testkit::peers::handed_over(
        (
            "a_run_hands_its_connection_over_where_its_variable_says",
            HANDING,
        ),
        &socket.path,
        None,
        at.path(),
    );
    let mut client = Client::over(stream, LIMIT);
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["servedLease"] })),
    );
    assert_eq!(reply.error, None);
    let reply = socket.ask(
        &mut client,
        &ours("Subscribe", json!({ "kinds": ["servedLease", "network"] })),
    );
    assert_eq!(
        said(&reply),
        (Some("org.varlink.service.PermissionDenied"), json!({}))
    );
}
