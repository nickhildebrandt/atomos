// SPDX-License-Identifier: Apache-2.0

//! The four interfaces GLib takes from the portal under
//! `GIO_USE_PORTALS=1` -- which decision 0298 sets in every development
//! environment -- asked on a bus of the test's own as GLib 2.84 asks them
//! (measured, the block envportals): `NetworkMonitor`, `ProxyResolver`,
//! `MemoryMonitor` and `PowerProfileMonitor`, each held to the portal
//! specification's text, and a caller the portal cannot tell refused and
//! said.

mod common;

use std::io::Write as _;
use std::process::Stdio;

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::Kind;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};
use atomos_hardware::pressure::Opener;
use atomos_journal::message::portal::PORTAL_CALLER_REFUSED;
use atomos_namespace::ReverseDomainName;
use atomos_portal::{memory, network, power, proxy};
use atomos_testkit::timeout::Timeout;

use common::bus::{Bus, PATIENCE, refusal};
use common::portal::{
    HOST, answer, call, directory, handed, placed, places, running_in, said, serving,
};
use common::power::{ending, stood_in};

/// The properties of `interface`, as `GetAll` answers them.
fn properties(connection: &mut Connection, interface: ReverseDomainName) -> Vec<(String, Value)> {
    let Value::Array(all) = answer(
        connection,
        &call(PROPERTIES, "GetAll", vec![interface.word().into()]),
    ) else {
        panic!("a dictionary");
    };
    all.entries()
        .map(|(name, value)| {
            (
                name.string().expect("a name").to_owned(),
                value.variant().expect("a variant").clone(),
            )
        })
        .collect()
}

/// Verifies: REQ-ENV-39. Technique: partition -- each of the four
/// interfaces. Oracle: specification -- the portal's interfaces, each with
/// its `version` (`NetworkMonitor` 3, the others 1), the Power Profile
/// Monitor with its `power-saver-enabled`, and the introspection naming
/// each.
#[test]
fn glib_is_told_the_four_monitors_and_their_versions() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    for (interface, version) in [
        (network::INTERFACE, 3),
        (proxy::INTERFACE, 1),
        (memory::INTERFACE, 1),
    ] {
        assert_eq!(
            properties(&mut client, interface),
            [("version".to_owned(), Value::Uint32(version))],
            "{interface}"
        );
    }
    assert_eq!(
        properties(&mut client, power::INTERFACE),
        [
            ("version".to_owned(), Value::Uint32(1)),
            ("power-saver-enabled".to_owned(), Value::Boolean(false))
        ]
    );
    let Value::String(introspected) = answer(
        &mut client,
        &call(
            atomos_dbus::specified::INTROSPECTABLE,
            "Introspect",
            Vec::new(),
        ),
    ) else {
        panic!("a description");
    };
    for interface in [
        network::INTERFACE,
        proxy::INTERFACE,
        memory::INTERFACE,
        power::INTERFACE,
    ] {
        assert!(
            introspected.contains(&format!("<interface name=\"{interface}\">")),
            "{interface}"
        );
    }
    bus.stop();
    portal.join().expect("the portal ended");
}

/// Verifies: REQ-ENV-39. Technique: partition -- each question, an
/// address, the machine's own name, another name, what is no host, a port
/// past sixteen bits. Oracle: specification -- the Network Monitor
/// portal: `GetStatus` holds what the three older questions answer, a
/// name is reached where the network is available, and an argument that
/// is none is the portal's invalid argument; the loopback is reached on
/// any machine.
#[test]
fn the_network_s_questions_agree_and_a_host_is_reached_by_the_kernel_s_word() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let ask = |client: &mut Connection, member: &str, body: Vec<Value>| {
        answer(client, &call(network::INTERFACE, member, body))
    };
    let Value::Boolean(available) = ask(&mut client, "GetAvailable", Vec::new()) else {
        panic!("a boolean");
    };
    assert_eq!(
        ask(&mut client, "GetMetered", Vec::new()),
        Value::Boolean(false)
    );
    let connectivity = if available { 4 } else { 1 };
    assert_eq!(
        ask(&mut client, "GetConnectivity", Vec::new()),
        Value::Uint32(connectivity)
    );
    let Value::Array(status) = ask(&mut client, "GetStatus", Vec::new()) else {
        panic!("a dictionary");
    };
    let entry = |key: &str| status.entry(key).and_then(Value::variant).cloned();
    assert_eq!(entry("available"), Some(Value::Boolean(available)));
    assert_eq!(entry("metered"), Some(Value::Boolean(false)));
    assert_eq!(entry("connectivity"), Some(Value::Uint32(connectivity)));
    let reach = |client: &mut Connection, host: &str| {
        ask(client, "CanReach", vec![host.into(), 443_u32.into()])
    };
    assert_eq!(reach(&mut client, "127.0.0.1"), Value::Boolean(true));
    assert_eq!(reach(&mut client, "::1"), Value::Boolean(true));
    assert_eq!(reach(&mut client, "localhost"), Value::Boolean(true));
    assert_eq!(reach(&mut client, "example.org"), Value::Boolean(available));
    for none in ["a b", "x..org", ""] {
        assert_eq!(
            refusal(
                &mut client,
                &call(
                    network::INTERFACE,
                    "CanReach",
                    vec![none.into(), 443_u32.into()]
                )
            ),
            "org.freedesktop.portal.Error.InvalidArgument",
            "{none:?}"
        );
    }
    assert_eq!(
        refusal(
            &mut client,
            &call(
                network::INTERFACE,
                "CanReach",
                vec!["127.0.0.1".into(), 65_536_u32.into()]
            )
        ),
        "org.freedesktop.portal.Error.InvalidArgument"
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

/// Verifies: REQ-ENV-39. Technique: partition -- a URI, and what is none.
/// Oracle: specification -- the Proxy Resolver portal: `Lookup` answers
/// the proxies, `direct://` where none is needed.
#[test]
fn every_uri_is_answered_direct_and_what_is_no_uri_is_refused() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let direct = Value::Array(Array::new(Type::String, vec!["direct://".into()]).expect("strings"));
    for uri in ["https://example.org/", "http://192.0.2.1:8080/"] {
        assert_eq!(
            answer(
                &mut client,
                &call(proxy::INTERFACE, "Lookup", vec![uri.into()])
            ),
            direct,
            "{uri}"
        );
    }
    assert_eq!(
        refusal(
            &mut client,
            &call(proxy::INTERFACE, "Lookup", vec!["example.org".into()])
        ),
        "org.freedesktop.portal.Error.InvalidArgument"
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

/// Verifies: REQ-ENV-39. Technique: state transition -- the service's
/// first state, a change to power-saver, its subscription ended and made
/// again. Oracle: specification -- the Power Profile Monitor portal
/// (`power-saver-enabled`, said changed by `PropertiesChanged`) and
/// decision 0202 (the profile in force).
#[test]
fn power_saving_follows_the_power_service_s_profile_in_force() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    let service_directory = directory();
    let service = stood_in(service_directory.path(), "balanced");
    places.power = service.socket.clone();
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let changes = MatchRule::new()
        .kind(Kind::Signal)
        .interface(PROPERTIES.word())
        .and_then(|rule| rule.member("PropertiesChanged"))
        .expect("a rule");
    client.add_match(&changes, PATIENCE).expect("matched");
    let saving = |client: &mut Connection| {
        answer(
            client,
            &call(
                PROPERTIES,
                "Get",
                vec![power::INTERFACE.word().into(), "power-saver-enabled".into()],
            ),
        )
    };
    assert_eq!(
        saving(&mut client),
        Value::Variant(Box::new(Value::Boolean(false)))
    );
    service.profiles.send(Some("power-saver")).expect("sent");
    assert_eq!(power_saving_changed(&mut client), Value::Boolean(true));
    assert_eq!(
        saving(&mut client),
        Value::Variant(Box::new(Value::Boolean(true)))
    );
    // The service restarted: the subscription ends, power is told not
    // saved, and the subscription is made again, which says power-saver
    // anew -- the stand-in tells its first state, balanced.
    service.profiles.send(None).expect("sent");
    assert_eq!(power_saving_changed(&mut client), Value::Boolean(false));
    service.profiles.send(Some("power-saver")).expect("sent");
    assert_eq!(power_saving_changed(&mut client), Value::Boolean(true));
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        said(
            &journal,
            &atomos_journal::message::portal::PORTAL_POWER_UNFOLLOWED
        )
        .len(),
        1
    );
}

/// Verifies: REQ-ENV-39. Technique: error guessing -- a service that
/// ends each subscription before its first answer. Oracle: specification
/// -- the Power Profile Monitor portal (`power-saver-enabled` false where
/// nothing says power is saved) and decision 0227 as amended: what the
/// portal cannot follow is said, and a subscription refused is not asked
/// again without end.
#[test]
fn a_subscription_ended_before_its_first_answer_is_not_made_again() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    let service_directory = directory();
    let (socket, ended) = ending(service_directory.path());
    places.power = socket;
    let portal = serving(&bus, places);
    ended
        .recv_timeout(Timeout::Answer.duration())
        .expect("the subscription ended in time");
    // The end was pending on the power service's socket before this call
    // was sent: the loop reads it in the turn that answers the call, or
    // an earlier one.
    let mut client = bus.connect();
    assert_eq!(
        answer(
            &mut client,
            &call(
                PROPERTIES,
                "Get",
                vec![power::INTERFACE.word().into(), "power-saver-enabled".into()],
            ),
        ),
        Value::Variant(Box::new(Value::Boolean(false)))
    );
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    let unfollowed = said(
        &journal,
        &atomos_journal::message::portal::PORTAL_POWER_UNFOLLOWED,
    );
    assert_eq!(unfollowed.len(), 1, "{unfollowed:?}");
    assert!(
        unfollowed[0].contains("before a state of it was read"),
        "{unfollowed:?}"
    );
    assert!(ended.try_recv().is_err(), "the subscription was made again");
}

/// The value of `power-saver-enabled` the next `PropertiesChanged` on
/// `client` says.
fn power_saving_changed(client: &mut Connection) -> Value {
    loop {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a change in time");
        if message
            .member()
            .is_none_or(|member| **member != *"PropertiesChanged")
        {
            continue;
        }
        let body = message.body().expect("a body");
        assert_eq!(body[0], Value::from(power::INTERFACE.word()));
        let Value::Array(changed) = &body[1] else {
            panic!("a dictionary");
        };
        return changed
            .entry("power-saver-enabled")
            .and_then(Value::variant)
            .cloned()
            .expect("the property");
    }
}

/// Verifies: REQ-ENV-39. Technique: error guessing -- a caller in the
/// apps' slice that is no app. Oracle: specification -- decision 0227: a
/// caller the portal cannot tell is refused (`AccessDenied`), never taken
/// for the host, and the refusal said; its properties, which tell nothing
/// of the caller's, are still read.
#[test]
fn a_caller_the_portal_cannot_tell_is_refused_and_said_never_answered_silently() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    places.processes = running_in(home.path(), "app.slice/run-u7.scope");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    for asked in [
        call(network::INTERFACE, "GetAvailable", Vec::new()),
        call(
            network::INTERFACE,
            "CanReach",
            vec!["127.0.0.1".into(), 443_u32.into()],
        ),
        call(
            proxy::INTERFACE,
            "Lookup",
            vec!["https://example.org/".into()],
        ),
    ] {
        assert_eq!(
            refusal(&mut client, &asked),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
    }
    assert_eq!(
        properties(&mut client, network::INTERFACE),
        [("version".to_owned(), Value::Uint32(3))]
    );
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    let refused = said(&journal, &PORTAL_CALLER_REFUSED);
    assert_eq!(refused.len(), 3, "{refused:?}");
    assert!(
        refused[0].starts_with("org.freedesktop.portal.NetworkMonitor.GetAvailable was refused: "),
        "{refused:?}"
    );
    assert!(
        refused[2].starts_with("org.freedesktop.portal.ProxyResolver.Lookup was refused: "),
        "{refused:?}"
    );
}

/// Verifies: REQ-ENV-39. Technique: partition -- each level. Oracle:
/// specification -- psi.rst: a process without privilege may write a
/// trigger whose window is a whole number of two seconds into the
/// machine's `/proc/pressure/memory`, opened once a level as its unit
/// hands it -- a privileged opener's trigger, as the portal's unit makes
/// it, may be of any window from half a second to ten, so a level taken
/// from the unprivileged is taken from it.
#[test]
fn the_kernel_takes_each_level_s_trigger_from_a_process_without_privilege() {
    let effective = atomos_syscall::thread::capabilities()
        .expect("the capabilities")
        .effective;
    assert!(
        !effective.contains(atomos_syscall::thread::CapabilitySet::SYS_RESOURCE),
        "the tests run without CAP_SYS_RESOURCE"
    );
    for (level, file) in handed(std::path::Path::new("/proc/pressure/memory")) {
        if let Err(error) = memory::triggered(file, Opener::Unprivileged, level) {
            panic!("{level:?} refused: {}", atomos_error::said(&error));
        }
    }
}

/// Verifies: REQ-ENV-39. Technique: error guessing -- a trigger's file
/// readable from the first: a named pipe in place of the machine's
/// pressure file, each trigger's text lying in it. Oracle: specification
/// -- psi.rst: a trigger fires as an exceptional condition (`POLLPRI`),
/// never as data to read; a portal that waited for its triggers to be
/// readable would say `LowMemoryWarning` at every turn of its loop.
#[test]
fn a_trigger_s_file_readable_from_the_first_raises_no_low_memory_signal() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    let root = directory();
    let pipe = root.path().join("memory");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &pipe,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("the pipe: {}", atomos_error::said(&error)));
    places.pressure = handed(&pipe);
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    let warnings = MatchRule::new()
        .kind(Kind::Signal)
        .interface(memory::INTERFACE.word())
        .and_then(|rule| rule.member("LowMemoryWarning"))
        .expect("a rule");
    client.add_match(&warnings, PATIENCE).expect("matched");
    // Were the loop woken by the pipe's readiness, it would spin on it,
    // and the turns before this call's answer would pass the four
    // wake-ups the trigger does not judge and say a warning first.
    assert_eq!(
        answer(
            &mut client,
            &call(
                PROPERTIES,
                "Get",
                vec![memory::INTERFACE.word().into(), "version".into()],
            ),
        ),
        Value::Variant(Box::new(Value::Uint32(memory::VERSION)))
    );
    while let Some(message) = client.receive(std::time::Duration::ZERO).expect("received") {
        assert!(
            message
                .member()
                .is_none_or(|member| **member != *"LowMemoryWarning"),
            "a warning said of a pipe's data"
        );
    }
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        said(
            &journal,
            &atomos_journal::message::portal::PORTAL_MEMORY_UNWATCHED
        ),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-ENV-39. Technique: error guessing -- no descriptor of the
/// memory pressure file handed, as the portal started without its unit's
/// `OpenFile=` lines finds, and no power service at its socket. Oracle:
/// specification -- decision 0256: what the portal cannot follow is said,
/// each level of the memory's at its start and the power service once; the
/// Power Profile Monitor's `power-saver-enabled` false where nothing says
/// power is saved, and the rest served.
#[test]
fn a_machine_without_its_pressure_file_or_power_service_is_said_and_the_rest_served() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let mut places = places(home.path());
    let nothing = directory();
    let mut started = atomos_journal::Recording::default();
    places.pressure = memory::handed(Ok(Vec::new()), &mut started);
    places.power = nothing.path().join("power.socket");
    let portal = serving(&bus, places);
    let mut client = bus.connect();
    assert_eq!(
        answer(
            &mut client,
            &call(
                PROPERTIES,
                "Get",
                vec![power::INTERFACE.word().into(), "power-saver-enabled".into()],
            ),
        ),
        Value::Variant(Box::new(Value::Boolean(false)))
    );
    assert_eq!(
        answer(
            &mut client,
            &call(
                PROPERTIES,
                "Get",
                vec![memory::INTERFACE.word().into(), "version".into()],
            ),
        ),
        Value::Variant(Box::new(Value::Uint32(memory::VERSION)))
    );
    bus.stop();
    let journal = portal.join().expect("the portal ended");
    assert_eq!(
        said(
            &journal,
            &atomos_journal::message::portal::PORTAL_MEMORY_UNWATCHED,
        ),
        Vec::<String>::new()
    );
    let unwatched = said(
        &started,
        &atomos_journal::message::portal::PORTAL_MEMORY_UNWATCHED,
    );
    assert_eq!(unwatched.len(), 3, "{unwatched:?}");
    for ((level, name), entry) in ["50", "100", "255"]
        .iter()
        .zip(["low", "medium", "critical"])
        .zip(&unwatched)
    {
        assert_eq!(
            *entry,
            format!(
                "no warning of level {level} is given: the unit handed no descriptor of \
                 /proc/pressure/memory named memory-pressure-{name}"
            ),
            "{unwatched:?}"
        );
    }
    let unfollowed = said(
        &journal,
        &atomos_journal::message::portal::PORTAL_POWER_UNFOLLOWED,
    );
    assert_eq!(unfollowed.len(), 1, "{unfollowed:?}");
    assert!(
        unfollowed[0].starts_with("power is told not saved until the portal starts again: "),
        "{unfollowed:?}"
    );
}

/// Verifies: REQ-ENV-39. Technique: scenario -- a GLib program under
/// `GIO_USE_PORTALS=1` on the portal's bus, as a development environment
/// runs one. Oracle: reference -- Debian's GLib itself, pinned (decision
/// 0077), called through python3's ctypes: it takes the portal's back end
/// for each of the four monitors, and says what the portal answers --
/// the network's status as `GetStatus` gives it, a loopback address
/// reached, a proxy lookup `direct://`, power not saved where the power
/// service is balanced. Before the block it read "no network" for ever
/// and failed every lookup (measured on GLib 2.84.4).
#[test]
#[ignore = "an oracle: needs the pinned python3 and GLib, and unshare, and the mechanism stage runs it"]
fn glib_takes_the_four_monitors_from_the_portal_and_says_what_it_answers() {
    let mut bus = Bus::start("portal");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = bus.connect();
    let ask = |client: &mut Connection, member: &str| {
        answer(client, &call(network::INTERFACE, member, Vec::new()))
    };
    let Value::Boolean(available) = ask(&mut client, "GetAvailable") else {
        panic!("a boolean");
    };
    let Value::Uint32(connectivity) = ask(&mut client, "GetConnectivity") else {
        panic!("a number");
    };
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/glib/portals.py");
    let mut glib = atomos_testkit::run::pinned("python3")
        .arg("-I")
        .arg(&script)
        .arg(Timeout::Answer.duration().as_secs().max(1).to_string())
        .arg(if available { "1" } else { "0" })
        .arg(connectivity.to_string())
        .env("GIO_USE_PORTALS", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .env("HOME", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("python3 starts: {}", atomos_error::said(&error)));
    // The program is told by its unit, as an environment's process is
    // (the host's here): placed before it asks, for it waits for a line.
    placed(home.path(), glib.id(), HOST);
    let mut go = glib.stdin.take().expect("its input");
    writeln!(go, "placed").expect("told to begin");
    drop(go);
    let output = glib
        .wait_with_output()
        .unwrap_or_else(|error| panic!("GLib answers: {}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "GLib answered: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let said: atomos_json::Value =
        atomos_json::from_slice(&output.stdout).expect("GLib's answers read");
    assert_eq!(
        said,
        atomos_json::json!({
            "network": {
                "type": "GNetworkMonitorPortal",
                "available": available,
                "metered": false,
                "connectivity": connectivity,
                "reaches loopback": true,
                "reach failure": null,
            },
            "proxy": {
                "type": "GProxyResolverPortal",
                "lookup": ["direct://"],
                "failure": null,
            },
            "memory": {"type": "GMemoryMonitorPortal"},
            "power": {"type": "GPowerProfileMonitorPortal", "saver": false},
        }),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    bus.stop();
    portal.join().expect("the portal ended");
}

/// Verifies: REQ-ENV-39. Technique: example -- the critical level.
/// Oracle: specification -- the Memory Monitor portal: the signal
/// `LowMemoryWarning` of the portal's object, its one argument the level, a
/// byte.
#[test]
fn a_low_memory_warning_is_said_to_every_program_with_its_level() {
    let bus = Bus::start("portal");
    let mut portal = bus.connect();
    let mut client = bus.connect();
    let warnings = MatchRule::new()
        .kind(Kind::Signal)
        .interface(memory::INTERFACE.word())
        .and_then(|rule| rule.member("LowMemoryWarning"))
        .expect("a rule");
    client.add_match(&warnings, PATIENCE).expect("matched");
    atomos_portal::service::Serving::warn(&mut portal, memory::Level::Critical)
        .unwrap_or_else(|error| panic!("said: {}", atomos_error::said(&error)));
    let message = loop {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a warning in time");
        if message.kind() == Kind::Signal
            && message
                .member()
                .is_some_and(|member| **member == *"LowMemoryWarning")
        {
            break message;
        }
    };
    assert_eq!(
        message.path().map(ToString::to_string).as_deref(),
        Some(atomos_portal_interface::desktop::PATH)
    );
    assert_eq!(message.body().expect("a body"), [Value::Byte(255)]);
}
