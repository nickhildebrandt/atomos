// SPDX-License-Identifier: Apache-2.0

//! The person's sound read and changed on a connection that never waits,
//! against PipeWire's own daemon (`common::daemon`, of the configuration
//! [`POLICY`], which holds the `default` metadata): two sinks of SPA's null
//! sink and a stream, made by a second client of the test's as a session
//! manager would host them, read by a [`Session`] whose program waits on
//! the connection's descriptor alone; each change a person makes written
//! and answered, the default read back as the daemon tells it; and the
//! daemon gone under it.

mod common;

use std::time::{Duration, Instant};

use atomos_pipewire::connection::{Connection, Error, Proxy};
use atomos_pipewire::protocol::{Event, Interface};
use atomos_pipewire::sound::channels::NORM;
use atomos_pipewire::sound::session::{self, Session};
use atomos_pipewire::sound::{CONFIGURED_SINK, Change, DEFAULT_SINK, Direction, JSON, Sound};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

use common::daemon::{Daemon, MANAGER, POLICY, named, properties, text};

/// A node of SPA's null sink in SPA's converter, of the class `class`,
/// named `name`, made by `maker` through the `adapter` factory, its ports
/// laid out by the adapter as it is made -- a port of planar floats for
/// each of two channels, with its monitor --, as a session manager hosts a
/// card's sinks and lays out every node's ports, and as a player's stream
/// is made. A `Props` set on such a node is answered only after half a
/// minute (measured 2026-12-29 on PipeWire 1.4.2, the ports laid out by
/// the adapter as here and by a `PortConfig` set alike: the daemon holds
/// the writing client busy until the node's sync, `impl-node.c`'s
/// `node_set_param`), where a node of the daemon's own configuration
/// answers at once (atomos-settingsd's `tests/sound_server.rs`); the test
/// waits for each answer within its bound.
fn node_made(maker: &mut Connection, class: &str, name: &str, extra: &[(&str, &str)]) -> Proxy {
    let mut items = vec![
        ("factory.name", "support.null-audio-sink"),
        ("node.name", name),
        ("media.class", class),
        ("audio.position", "[ FL FR ]"),
        (
            "adapter.auto-port-config",
            "{ mode = dsp monitor = true position = preserve }",
        ),
    ];
    items.extend_from_slice(extra);
    maker
        .create_object(
            &text("adapter"),
            Interface::Node,
            &properties(&items),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

/// A program's loop around `session`: the connection's descriptor waited
/// on -- for writing too while something waits to be written -- and what
/// came served, until `wanted` finds what it waits for in the sound read
/// whole, an answer's timeout at most.
fn sound_until<T>(
    daemon: &Daemon,
    connection: &mut Connection,
    session: &mut Session,
    what: &str,
    mut wanted: impl FnMut(&Sound) -> Option<T>,
) -> T {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let refused = session.serve(connection).unwrap_or_else(|error| {
            panic!("{what}: {}; {}", atomos_error::said(&error), daemon.log())
        });
        assert!(refused.is_empty(), "{what}: refused {refused:?}");
        if let Some(found) = session.sound().as_ref().and_then(&mut wanted) {
            return found;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "{what} did not come in time, the sound read {:?}; {}",
            session.sound(),
            daemon.log()
        );
        waited(connection, left);
    }
}

/// The program's loop around `session` until everything it wrote was
/// answered.
fn answered(daemon: &Daemon, connection: &mut Connection, session: &mut Session) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let before = session.answers();
    while !session.answered() {
        let refused = session
            .serve(connection)
            .unwrap_or_else(|error| panic!("{}; {}", atomos_error::said(&error), daemon.log()));
        assert!(refused.is_empty(), "refused {refused:?}");
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no answer in time; {}", daemon.log());
        waited(connection, left);
    }
    assert!(session.answers() > before, "answered by an answer");
}

/// The connection's descriptor waited on for at most `left`: for reading,
/// and for writing while posted calls wait, which are written then.
fn waited(connection: &mut Connection, left: Duration) {
    let flags = if connection.wants_write() {
        PollFlags::IN | PollFlags::OUT
    } else {
        PollFlags::IN
    };
    let timeout = Timespec::from(left);
    let mut watched = [PollFd::new(&*connection, flags)];
    atomos_syscall::event::poll(&mut watched, Some(&timeout)).expect("the wait");
    let writable = watched[0].revents().contains(PollFlags::OUT);
    if writable {
        connection.flush().expect("written");
    }
}

/// The default metadata of `maker`'s daemon, bound.
fn default_metadata_bound(maker: &mut Connection) -> Proxy {
    let global = maker
        .registry()
        .of(Interface::Metadata)
        .find(|global| global.properties.get("metadata.name") == Some(&text("default")))
        .map(|global| global.id)
        .expect("the daemon's default metadata");
    maker
        .bind_object(global, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The value `key` is set to in the default metadata, as `maker` is told
/// it, waited for.
fn metadata_said(maker: &mut Connection, key: &str) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        match maker.receive(Timeout::Answer.duration()) {
            Ok(Some(Event::MetadataProperty(property)))
                if property.key.as_ref().and_then(|key| key.to_str()) == Some(key) =>
            {
                return property
                    .value
                    .as_ref()
                    .and_then(|value| value.to_str())
                    .unwrap_or_default()
                    .to_owned();
            }
            Ok(_) => assert!(Instant::now() < deadline, "{key} was not told in time"),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}

/// A session started on the manager's socket of `daemon`.
fn session_started(daemon: &Daemon) -> (Connection, Session) {
    let (connection, registry) =
        Connection::start(daemon.directory(), MANAGER, &named("atomos-settings-test"))
            .unwrap_or_else(|error| panic!("{}; {}", atomos_error::said(&error), daemon.log()));
    (connection, Session::new(registry))
}

/// Verifies: REQ-PIPEWIRE-16, REQ-PIPEWIRE-17, REQ-PIPEWIRE-18.
/// Technique: integration. Oracle: the daemon's own word (its events, and
/// the default metadata a second client is told).
#[test]
fn sinks_a_stream_and_the_default_are_read_and_changed_without_a_wait() {
    let daemon = Daemon::started_with(POLICY);
    let mut maker = daemon.client(MANAGER, "a session manager");
    let _first = node_made(
        &mut maker,
        "Audio/Sink",
        "first",
        &[("node.description", "First")],
    );
    let second = node_made(&mut maker, "Audio/Sink", "second", &[]);
    let player = node_made(
        &mut maker,
        "Stream/Output/Audio",
        "player",
        &[("application.name", "A Player"), ("media.role", "Music")],
    );
    let metadata = default_metadata_bound(&mut maker);
    maker
        .set_metadata(
            &metadata,
            0,
            &text(DEFAULT_SINK),
            Some((&text(JSON), &text(r#"{"name":"first"}"#))),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (mut connection, mut session) = session_started(&daemon);
    let sound = sound_until(
        &daemon,
        &mut connection,
        &mut session,
        "the sinks",
        |sound| (sound.outputs.len() == 2 && !sound.playbacks.is_empty()).then(|| sound.clone()),
    );
    let first = sound.chosen(Direction::Output).expect("the default sink");
    assert_eq!(
        (first.name.as_str(), first.description.as_str()),
        ("first", "First")
    );
    assert_eq!(first.volumes, [NORM, NORM]);
    assert_eq!(first.positions.len(), 2);
    assert_eq!(first.card, None);
    let stream = sound
        .stream(Direction::Output, player.global())
        .expect("the player's stream");
    assert_eq!(stream.name.as_deref(), Some("A Player"));
    assert_eq!(stream.role.as_deref(), Some("Music"));
    assert!(stream.settable);

    // A volume, a muting and a stream's volume, each answered by the
    // daemon, none refused. A daemon with no session manager applies none
    // of them to a node it gave no route (measured 2026-12-24 and
    // 2026-12-25, atomos-settingsd's `tests/sound_server.rs`; here again
    // 2026-12-29: a second client enumerates 1.0 after the write): the
    // level read back is the QEMU case's, where WirePlumber runs, and the
    // reading anew of a parameter the node says changed is held to a
    // daemon of the tests' own (the unit tests, atomos-settingsd's).
    let changes = [
        Change::Volume(Direction::Output, "first".to_owned(), vec![NORM / 2; 2]),
        Change::Mute(Direction::Output, "first".to_owned(), true),
        Change::StreamVolume(Direction::Output, player.global(), vec![NORM / 4; 2]),
        Change::StreamMute(Direction::Output, player.global(), true),
    ];
    for change in &changes {
        session
            .change(&mut connection, change)
            .unwrap_or_else(|error| panic!("{change:?}: {}", atomos_error::said(&error)));
        answered(&daemon, &mut connection, &mut session);
    }

    // The default a person chooses is the configured key the session
    // manager follows.
    session
        .change(
            &mut connection,
            &Change::Default(Direction::Output, "second".to_owned()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        metadata_said(&mut maker, CONFIGURED_SINK),
        r#"{"name":"second"}"#
    );
    // What names nothing is refused before anything is written.
    assert!(matches!(
        session.change(
            &mut connection,
            &Change::Default(Direction::Output, "third".to_owned())
        ),
        Err(session::Error::Refused(_))
    ));

    // A sink gone is gone from the sound.
    maker
        .release(second, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    sound_until(
        &daemon,
        &mut connection,
        &mut session,
        "the sink's going",
        |sound| (sound.outputs.len() == 1).then_some(()),
    );
    // Nothing left to ask: nothing waits to be written.
    assert!(!connection.wants_write());
}

/// Verifies: REQ-PIPEWIRE-16. Technique: fault-injection (the daemon
/// ended). Oracle: specification.
#[test]
fn a_daemon_gone_ends_the_session_and_a_new_one_is_read_afresh() {
    let daemon = Daemon::started_with(POLICY);
    let mut maker = daemon.client(MANAGER, "a session manager");
    let _sink = node_made(&mut maker, "Audio/Sink", "only", &[]);
    let (mut connection, mut session) = session_started(&daemon);
    sound_until(
        &daemon,
        &mut connection,
        &mut session,
        "the sink",
        |sound| (sound.outputs.len() == 1).then_some(()),
    );
    drop(maker);
    drop(daemon);
    let deadline = Instant::now() + Timeout::Answer.duration();
    let failed = loop {
        if let Err(error) = session.serve(&mut connection) {
            break error;
        }
        assert!(Instant::now() < deadline, "the daemon's end was not read");
        waited(
            &mut connection,
            deadline.saturating_duration_since(Instant::now()),
        );
    };
    assert!(
        matches!(failed, session::Error::Connection(Error::Closed)),
        "{failed:?}"
    );
    // A daemon started again is read as a new one, from nothing.
    let again = Daemon::started_with(POLICY);
    let (mut connection, mut session) = session_started(&again);
    assert_eq!(session.sound(), None);
    let sound = sound_until(
        &again,
        &mut connection,
        &mut session,
        "the empty graph",
        |sound| Some(sound.clone()),
    );
    assert_eq!(sound.outputs.len(), 0);
}

/// Verifies: REQ-PIPEWIRE-16. Technique: fault-injection (no daemon).
/// Oracle: specification.
#[test]
fn a_start_where_no_daemon_listens_fails_at_once() {
    let daemon = Daemon::started_with(POLICY);
    let refused = Connection::start(daemon.directory(), "pipewire-9", &named("nobody"));
    assert!(matches!(refused, Err(Error::Connect(_))), "{refused:?}");
    let named_wrongly = Connection::start(daemon.directory(), "a/b", &named("nobody"));
    assert!(
        matches!(named_wrongly, Err(Error::Name(_))),
        "{named_wrongly:?}"
    );
}
