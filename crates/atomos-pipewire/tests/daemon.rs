// SPDX-License-Identifier: Apache-2.0

//! The connection against PipeWire's own daemon
//! (`atomos_testkit_oracles::pipewire::daemon`): the
//! registry read whole, a client's permissions set and taken back as the
//! daemon makes them take effect -- read through the other client's own
//! view, which this connection does not control -- a client on the
//! restricted socket held until it is granted, a refusal where the
//! manager has no `W`, and the registry's generation keeping a permission
//! off an id the daemon gave another global since. The oracle tests hold
//! the registry to `pw-dump`'s listing and the permissions to `pw-cli`'s.

mod common;

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsFd;

use atomos_pipewire::connection::{Connection, Error};
use atomos_pipewire::permissions::{Permission, Permissions, Target};
use atomos_pipewire::protocol::Interface;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::pipewire::daemon::{CLIENTS, Clients, Daemon, MANAGER, named};

use common::registry::{camera, client_named};

/// `connection`'s events read until the global `id` is gone from its
/// view, or, where `present`, back in it: each read waits for the daemon's
/// next event, an answer's timeout at most, and the daemon's log is said
/// where the change does not come.
fn until_seen(daemon: &Daemon, connection: &mut Connection, id: u32, present: bool) {
    while connection.registry().get(id).is_some() != present {
        let event = connection
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| {
                panic!(
                    "the change did not reach the client's view: {}; the daemon said: {}",
                    atomos_error::said(&error),
                    daemon.log()
                )
            });
        assert!(
            event.is_some() || connection.registry().get(id).is_some() == present,
            "the change did not reach the client's view in time; the daemon said: {}",
            daemon.log()
        );
    }
}

/// Verifies: REQ-PIPEWIRE-5. Technique: scenario. Oracle: observation.
#[test]
fn an_opened_connection_sees_the_daemon_its_nodes_and_its_own_client() {
    let daemon = Daemon::started(Clients::Granted);
    let connection = daemon.client(MANAGER, "atomos-pipewire-test");
    let version = connection
        .core()
        .and_then(|core| core.version.as_ref())
        .map(ToString::to_string);
    assert!(
        version
            .as_ref()
            .is_some_and(|version| version.starts_with("1.")),
        "the daemon's version: {version:?}"
    );
    let own = connection.client().expect("its own client's global");
    let client = connection.registry().get(own).unwrap_or_else(|| {
        panic!(
            "its own client {own} among {:?}",
            connection.registry().iter().collect::<Vec<_>>()
        )
    });
    assert_eq!(client.interface(), Some(Interface::Client));
    assert_eq!(
        client
            .properties
            .get("application.name")
            .map(ToString::to_string),
        Some("atomos-pipewire-test".to_owned())
    );
    assert_eq!(
        client
            .properties
            .get("pipewire.access")
            .map(ToString::to_string),
        Some("unrestricted".to_owned())
    );
    assert_eq!(
        connection
            .registry()
            .get(0)
            .and_then(atomos_pipewire::registry::Global::interface),
        Some(Interface::Core)
    );
    let camera = camera(&connection);
    assert_eq!(
        camera
            .properties
            .get("media.class")
            .map(ToString::to_string),
        Some("Video/Source".to_owned())
    );
    assert_eq!(connection.registry().of(Interface::Node).count(), 2);
}

/// Verifies: REQ-PIPEWIRE-6. Technique: state-transition. Oracle: observation.
#[test]
fn a_client_given_no_read_on_a_node_loses_sight_of_it_and_sees_it_again_once_given() {
    let daemon = Daemon::started(Clients::Granted);
    let mut manager = daemon.client(MANAGER, "manager");
    let mut seer = daemon.client(MANAGER, "seer");
    let camera = camera(&seer).id;
    let target = client_named(&mut manager, "seer");
    let bound = manager
        .bind_client(target.id, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let taken = [Permission {
        target: Target::Global(camera),
        permissions: Permissions::empty(),
    }];
    manager
        .update_permissions(&bound, &taken, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_seen(&daemon, &mut seer, camera, false);
    let held = manager
        .permissions(&bound, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(held.on(camera), Permissions::empty());
    assert_eq!(held.default, Some(Permissions::ALL));
    let given = [Permission {
        target: Target::Global(camera),
        permissions: Permissions::ALL,
    }];
    manager
        .update_permissions(&bound, &given, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_seen(&daemon, &mut seer, camera, true);
}

/// Verifies: REQ-PIPEWIRE-6. Technique: state-transition. Oracle: observation.
#[test]
fn a_client_on_the_restricted_socket_sees_nothing_until_the_manager_grants_it() {
    let daemon = Daemon::started(Clients::Granted);
    let mut manager = daemon.client(MANAGER, "manager");
    let directory = File::open(daemon.runtime()).expect("the runtime directory");
    let restricted = std::thread::spawn(move || {
        Connection::open(
            directory.as_fd(),
            CLIENTS,
            &named("restricted"),
            Timeout::Answer.duration(),
        )
    });
    let target = client_named(&mut manager, "restricted");
    assert_eq!(
        target
            .properties
            .get("pipewire.access")
            .map(ToString::to_string),
        Some("default".to_owned()),
        "the access module left it to a manager"
    );
    assert!(
        !restricted.is_finished(),
        "a client the access module left without permissions is held"
    );
    let camera = camera(&manager).id;
    let bound = manager
        .bind_client(target.id, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let granted = [
        Permission {
            target: Target::Default,
            permissions: Permissions::READ | Permissions::EXECUTE,
        },
        Permission {
            target: Target::Global(camera),
            permissions: Permissions::empty(),
        },
    ];
    manager
        .update_permissions(&bound, &granted, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let restricted = restricted
        .join()
        .expect("the client's thread")
        .unwrap_or_else(|error| panic!("{}; {}", atomos_error::said(&error), daemon.log()));
    assert!(
        restricted.registry().get(camera).is_none(),
        "the camera is not seen"
    );
    let nodes: Vec<String> = restricted
        .registry()
        .of(Interface::Node)
        .filter_map(|node| node.properties.get("node.name").map(ToString::to_string))
        .collect();
    assert_eq!(nodes, ["Dummy-Driver"]);
    let seen = restricted.registry().get(0).expect("the core");
    assert_eq!(
        seen.permissions,
        Permissions::READ | Permissions::EXECUTE,
        "as granted, under the core's own mask"
    );
}

/// Verifies: REQ-PIPEWIRE-6, REQ-PIPEWIRE-8. Technique: decision-table. Oracle: observation.
#[test]
fn a_client_without_write_on_another_is_refused_setting_its_permissions() {
    let daemon = Daemon::started(Clients::Granted);
    let mut manager = daemon.client(MANAGER, "manager");
    let mut other = daemon.client(MANAGER, "other");
    let other_id = other.client().expect("its global");
    let directory = File::open(daemon.runtime()).expect("the runtime directory");
    let restricted = std::thread::spawn(move || {
        Connection::open(
            directory.as_fd(),
            CLIENTS,
            &named("restricted"),
            Timeout::Answer.duration(),
        )
    });
    let target = client_named(&mut manager, "restricted");
    let bound = manager
        .bind_client(target.id, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read_and_call = [Permission {
        target: Target::Default,
        permissions: Permissions::READ | Permissions::EXECUTE,
    }];
    manager
        .update_permissions(&bound, &read_and_call, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut restricted = restricted
        .join()
        .expect("the client's thread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seen = restricted
        .bind_client(other_id, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let camera = camera(&restricted).id;
    let refused = restricted.update_permissions(
        &seen,
        &[Permission {
            target: Target::Global(camera),
            permissions: Permissions::empty(),
        }],
        Timeout::Answer.duration(),
    );
    assert!(
        matches!(&refused, Err(Error::Refused { refusal }) if refusal.result == -13),
        "EACCES: {refused:?}"
    );
    other
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(other.registry().get(camera).is_some(), "nothing was taken");
}

/// Verifies: REQ-PIPEWIRE-7. Technique: state-transition. Oracle: observation.
#[test]
fn a_permission_for_an_id_given_to_another_global_since_it_was_read_is_refused() {
    let daemon = Daemon::started(Clients::Granted);
    let mut manager = daemon.client(MANAGER, "manager");
    let mut watcher = daemon.client(MANAGER, "watcher");
    let _target = daemon.client(MANAGER, "target");
    let target = client_named(&mut manager, "target").id;
    let bound = manager
        .bind_client(target, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let first = daemon.client(MANAGER, "first");
    let reused = client_named(&mut manager, "first").id;
    drop(first);
    until_seen(&daemon, &mut watcher, reused, false);
    let _second = daemon.client(MANAGER, "second");
    let given = client_named(&mut watcher, "second").id;
    assert_eq!(
        given, reused,
        "the daemon gives the id of the global it destroyed last to the next"
    );
    // The manager has read nothing since it saw the first client: it
    // means that client, which is gone.
    let meant_the_first = [Permission {
        target: Target::Global(reused),
        permissions: Permissions::empty(),
    }];
    manager
        .update_permissions(&bound, &meant_the_first, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = manager
        .permissions(&bound, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        held.objects.get(&reused),
        None,
        "nothing set on the second client, made after what the manager had read"
    );
    // The calls since took the second client's global into the manager's
    // registry -- not yet handed on by `receive` -- and the next message
    // tells the daemon so: the same id means the second client now.
    let meant_the_second = meant_the_first;
    manager
        .update_permissions(&bound, &meant_the_second, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = manager
        .permissions(&bound, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(held.objects.get(&reused), Some(&Permissions::empty()));
}

/// `pw-dump`'s listing of `daemon`'s objects, through its manager socket.
fn dumped(daemon: &Daemon) -> Vec<atomos_json::Value> {
    let output = Run::new("pw-dump")
        .env("XDG_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_REMOTE", MANAGER)
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(output.status.success(), "pw-dump: {output:?}");
    atomos_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A JSON value as the dictionary's text it was written from.
fn as_text(value: &atomos_json::Value) -> String {
    match value {
        atomos_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Verifies: REQ-PIPEWIRE-5. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs pipewire and pw-dump, and the mechanism stage runs it"]
fn the_registry_is_what_pw_dump_lists_and_the_version_what_the_daemon_says() {
    let daemon = Daemon::started(Clients::Granted);
    let mut connection = daemon.client(MANAGER, "atomos-pipewire-test");
    let listed = dumped(&daemon);
    connection
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let flags = [
        ("r", Permissions::READ),
        ("w", Permissions::WRITE),
        ("x", Permissions::EXECUTE),
        ("m", Permissions::METADATA),
        ("l", Permissions::LINK),
    ];
    let mut expected = BTreeMap::new();
    // pw-dump's own client, which the daemon may not have removed yet when
    // the sync after it is answered: no object of the comparison.
    let mut its_own = None;
    for object in &listed {
        let properties = object
            .get("info")
            .and_then(|info| info.get("props"))
            .or_else(|| object.get("props"))
            .and_then(atomos_json::Value::as_object)
            .cloned()
            .unwrap_or_default();
        if properties.get("application.name").map(as_text) == Some("pw-dump".to_owned())
            && object["type"] == "PipeWire:Interface:Client"
        {
            its_own = object["id"].as_u64();
            continue;
        }
        let permissions = object["permissions"]
            .as_array()
            .expect("its permissions")
            .iter()
            .map(|flag| {
                flags
                    .iter()
                    .find(|(word, _)| flag == word)
                    .map(|(_, bit)| *bit)
                    .expect("a flag pw-dump names")
            })
            .fold(Permissions::empty(), |all, bit| all | bit);
        let id = u32::try_from(object["id"].as_u64().expect("an id")).expect("32 bits");
        expected.insert(
            id,
            (
                object["type"].as_str().expect("a type").to_owned(),
                object["version"].as_u64().expect("a version"),
                permissions,
                properties,
            ),
        );
    }
    assert!(its_own.is_some(), "pw-dump lists its own client");
    let compared = || {
        connection
            .registry()
            .iter()
            .filter(|global| Some(u64::from(global.id)) != its_own)
    };
    // pw-dump lists an object once it read something of it (`dump_objects`
    // passes over one unchanged): a Metadata object's only events are its
    // entries, so one without entries -- the daemon's `settings` here -- is
    // seen and never listed. Every other object is in both.
    let seen: Vec<u32> = compared()
        .filter(|global| {
            expected.contains_key(&global.id)
                || global.kind.as_bytes() != b"PipeWire:Interface:Metadata"
        })
        .map(|global| global.id)
        .collect();
    assert_eq!(seen, expected.keys().copied().collect::<Vec<_>>());
    for global in compared().filter(|global| expected.contains_key(&global.id)) {
        let (kind, version, permissions, properties) = &expected[&global.id];
        assert_eq!(&global.kind.to_string(), kind, "{}", global.id);
        assert_eq!(u64::from(global.version), *version, "{}", global.id);
        assert_eq!(global.permissions, *permissions, "{}", global.id);
        for (key, value) in global.properties.iter() {
            assert_eq!(
                properties.get(&key.to_string()).map(as_text),
                value.map(ToString::to_string),
                "{} {key}",
                global.id
            );
        }
    }
    let said = Run::new("pipewire")
        .args(["--version"])
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let version = connection
        .core()
        .and_then(|core| core.version.as_ref())
        .map(ToString::to_string)
        .expect("the daemon's version");
    assert!(
        String::from_utf8_lossy(&said.stdout)
            .contains(&format!("Linked with libpipewire {version}")),
        "{version} against {said:?}"
    );
}

/// Verifies: REQ-PIPEWIRE-6. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs pipewire and pw-cli, and the mechanism stage runs it"]
fn the_permissions_set_are_what_pw_cli_reads_back() {
    let daemon = Daemon::started(Clients::Granted);
    let mut manager = daemon.client(MANAGER, "manager");
    let target = daemon.client(MANAGER, "target");
    let id = target.client().expect("its global");
    let camera = camera(&manager).id;
    manager
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bound = manager
        .bind_client(id, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let set = [
        Permission {
            target: Target::Default,
            permissions: Permissions::READ | Permissions::EXECUTE,
        },
        Permission {
            target: Target::Global(camera),
            permissions: Permissions::READ | Permissions::LINK,
        },
    ];
    manager
        .update_permissions(&bound, &set, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = Run::new("pw-cli")
        .env("XDG_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_REMOTE", MANAGER)
        .args(["get-permissions", &id.to_string()])
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.contains("default: r-x--"), "{said}");
    assert!(said.contains(&format!("{camera}: r---l")), "{said}");
    let held = manager
        .permissions(&bound, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(held.default, Some(Permissions::READ | Permissions::EXECUTE));
    assert_eq!(held.on(camera), Permissions::READ | Permissions::LINK);
    drop(target);
}
