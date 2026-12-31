// SPDX-License-Identifier: Apache-2.0

//! The policy against PipeWire's own daemon, the one the image ships, with
//! logind played on a system bus of the test's own and no sound card (a
//! build machine has none; the cards are the QEMU claims'): the policy is
//! started as the unit starts it, and the test, a client of the daemon's
//! manager socket, makes sinks and a stream as a card's device and a
//! program would, and reads what the policy did of them in the graph.
//!
//! - The default sink is written to the `default` metadata, the best by
//!   its priority, and the person's choice where one is said.
//! - A program's stream that asks to be linked -- PipeWire's own
//!   `pw-play` -- is laid out in its sink's channels and linked to it
//!   channel to channel; it moves when its sink goes.
//! - The person's choice of default is kept in the state directory and
//!   given back to a daemon started anew, as after a reboot.
//! - The policy ends when its daemon does, and says so.
//! - Away from the screen, a card's microphone is closed and stays closed
//!   while what plays plays on; it is made anew once the session is back.

mod common;

use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::thread::JoinHandle;

use atomos_media_policy::service::{Cards, Error, MANAGER_SOCKET, Places, Policy, Start};
use atomos_pipewire::connection::{Connection, Proxy};
use atomos_pipewire::param::{
    Channel, DspFormat, ParamId, PortConfigMode, Profile, Props, port_config,
};
use atomos_pipewire::pod::Value;
use atomos_pipewire::protocol::{Direction, Event, Interface, NodeState};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::logind::{Logind, Session, State};
use atomos_testkit::timeout::Timeout;

use common::card::{PRO, StandIn, chosen};
use common::daemon::{Daemon, MANAGER, properties, text};

/// logind's name, which the test's bus lets its stand-in own.
const LOGIND: &str = "org.freedesktop.login1";

/// The card the kernel lists in [`Running::listing`]: a number no machine
/// that runs the tests has, which ACP opens as a card of no PCM -- its
/// profiles `off` and `pro-audio`, no node.
const CARD: u32 = 99;

/// The volume the person turns each channel of a program's stream to.
const QUIETER: f32 = 0.25;

/// Whether `props` are the volumes the person turned a stream to: every
/// channel, of one or more, at [`QUIETER`].
fn quieter(props: &Props) -> bool {
    props.channel_volumes.as_ref().is_some_and(|volumes| {
        !volumes.is_empty() && volumes.iter().all(|volume| (volume - QUIETER).abs() < 1e-6)
    })
}

/// The `default` metadata's type of value.
const JSON: &str = "Spa:String:JSON";

/// The policy running on its own thread, as its unit runs it.
struct Running {
    /// The thread; it ends with what ended the policy.
    thread: Option<JoinHandle<Error>>,
    /// The places it was given.
    places: atomos_testkit::shallow::Directory,
}

impl Running {
    /// The policy started for the person `uid` against `daemon` and `bus`,
    /// its choices kept in `state`, and waited for until it is ready, as
    /// systemd waits for its `READY=1`.
    fn started(daemon: &Daemon, bus: &Bus, state: &std::path::Path) -> Self {
        Self::listing(daemon, bus, state, false, false)
    }

    /// [`Running::started`], the kernel listing the card [`CARD`] where
    /// `card`: its control device's link in the sound class, as sysfs
    /// links it, and its device file there for the person where `granted`.
    fn listing(
        daemon: &Daemon,
        bus: &Bus,
        state: &std::path::Path,
        card: bool,
        granted: bool,
    ) -> Self {
        Self::given(
            daemon,
            bus,
            state,
            Given {
                card,
                granted,
                ..Given::default()
            },
        )
    }

    /// [`Running::started`] with what `given` says.
    fn given(daemon: &Daemon, bus: &Bus, state: &std::path::Path, given: Given) -> Self {
        let Given {
            card,
            granted,
            devices_later,
            cards,
            announcements,
        } = given;
        let places = atomos_testkit::shallow::directory("media-policy")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let class = places.path().join("class");
        let devices = places.path().join("snd");
        let made = if devices_later {
            vec![&class]
        } else {
            vec![&class, &devices]
        };
        for directory in made {
            std::fs::create_dir(directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        if card {
            std::os::unix::fs::symlink(
                format!("../../devices/platform/fake/sound/card{CARD}/controlC{CARD}"),
                class.join(format!("controlC{CARD}")),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        if granted {
            std::fs::write(devices.join(format!("controlC{CARD}")), b"")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let start = Start {
            uid: atomos_syscall::process::getuid().as_raw(),
            state: state.to_owned(),
            runtime: OwnedFd::from(
                std::fs::File::open(daemon.runtime())
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            places: Places {
                socket: MANAGER_SOCKET.to_owned(),
                bus: bus.address().to_owned(),
                // No video device: the cameras' tests are tests/cameras.rs.
                video_class: class.clone(),
                video_devices: class.clone(),
                udev_data: class.clone(),
                sound_class: class,
                sound_devices: devices,
            },
            announcements,
        };
        let (ready, started) = mpsc::channel();
        let thread = std::thread::spawn(move || match cards {
            Some(cards) => ran(Policy::start_with(start, cards), &ready),
            None => ran(Policy::start(start), &ready),
        });
        let outcome = started
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|_| {
                panic!(
                    "the policy did not start in time; the daemon said: {}",
                    daemon.log()
                )
            });
        if let Some(why) = outcome {
            panic!(
                "the policy did not start: {why}; the daemon said: {}",
                daemon.log()
            );
        }
        Self {
            thread: Some(thread),
            places,
        }
    }

    /// The directory of the sound class it was given, as sysfs's.
    fn class(&self) -> std::path::PathBuf {
        self.places.path().join("class")
    }

    /// The directory of the cards' device files it was given.
    fn devices(&self) -> std::path::PathBuf {
        self.places.path().join("snd")
    }

    /// Whether it still runs.
    fn runs(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    }

    /// What ended it, once its daemon went.
    fn ended(mut self) -> Error {
        self.thread
            .take()
            .expect("a thread")
            .join()
            .unwrap_or_else(|_| panic!("the policy's thread panicked"))
    }
}

/// What a test gives the policy beside the daemon and the bus.
#[derive(Default)]
struct Given {
    /// Whether the kernel lists the card [`CARD`].
    card: bool,
    /// Whether the card's device file is there for the person.
    granted: bool,
    /// Whether the directory of the cards' device files is made by the
    /// test later, as a machine with no sound device has no `/dev/snd`.
    devices_later: bool,
    /// The cards' host, in place of SPA's.
    cards: Option<StandIn>,
    /// The socket the kernel's announcements come on, in place of the
    /// kernel's.
    announcements: Option<OwnedFd>,
}

/// The policy `started` run until it ends, its start told on `ready`:
/// what ended it.
fn ran<C: Cards>(started: Result<Policy<C>, Error>, ready: &mpsc::Sender<Option<String>>) -> Error {
    match started {
        Ok(mut policy) => {
            let _ = ready.send(None);
            let error = policy.run();
            // Said as the program says it, so that a test that fails
            // after the policy ended shows why.
            atomos_journal::say(
                atomos_journal::Priority::Error,
                &atomos_journal::message::media_policy::MEDIA_POLICY_ENDED,
                atomos_error::said(&error),
            );
            error
        }
        Err(error) => {
            let said = atomos_error::said(&error);
            let _ = ready.send(Some(said));
            error
        }
    }
}

/// A bus with logind played on it, the person `uid`'s graphical session
/// at the screen.
fn seated(uid: u32) -> (Bus, Logind) {
    let bus = Bus::configured("media-policy", Configuration::system().owning(LOGIND));
    let logind = Logind::start(&bus, State::of(Session::graphical("2", uid)));
    (bus, logind)
}

/// A sink of two channels made by `connection` through the daemon's
/// adapter, its ports laid out one a channel as the policy lays out a
/// card's node's, called `name`, of priority `priority`.
fn sink(connection: &mut Connection, name: &str, priority: &str) -> Proxy {
    sink_with(connection, name, priority, &[])
}

/// [`sink`], with the properties `more` beside its own.
fn sink_with(
    connection: &mut Connection,
    name: &str,
    priority: &str,
    more: &[(&str, &str)],
) -> Proxy {
    let mut said = vec![
        ("factory.name", "support.null-audio-sink"),
        ("node.name", name),
        ("media.class", "Audio/Sink"),
        ("audio.position", "[ FL, FR ]"),
        ("priority.session", priority),
    ];
    said.extend_from_slice(more);
    let sink = connection
        .create_object(
            &text("adapter"),
            Interface::Node,
            &properties(&said),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let layout = port_config(
        Direction::Input,
        PortConfigMode::Dsp,
        true,
        Some(&DspFormat {
            rate: 48_000,
            positions: vec![Channel::FrontLeft, Channel::FrontRight],
        }),
    );
    connection
        .set_param(
            &sink,
            ParamId::PortConfig.number(),
            &layout,
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    sink
}

/// A program that plays: PipeWire's own `pw-play`, as a program's stream
/// asks to be linked (`node.autoconnect`), playing a minute of silence
/// from `directory`; it ends with the test.
struct Player {
    /// The program.
    child: std::process::Child,
    /// What it says.
    log: std::path::PathBuf,
}

impl Player {
    /// `pw-play` started against `daemon`.
    fn started(daemon: &Daemon, directory: &std::path::Path) -> Self {
        let silence = directory.join("silence.wav");
        std::fs::write(&silence, wave(48_000 * 60))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self::run(daemon, directory, "pw-play", "Music", &silence)
    }

    /// A program that records, PipeWire's own `pw-record`, started against
    /// `daemon`, writing into `directory`.
    fn recording(daemon: &Daemon, directory: &std::path::Path) -> Self {
        let recorded = directory.join("recorded.wav");
        Self::run(daemon, directory, "pw-record", "Communication", &recorded)
    }

    /// `program` of PipeWire's started against `daemon` as a stream of the
    /// role `role` on the file `file`, what it says kept in `directory`.
    fn run(
        daemon: &Daemon,
        directory: &std::path::Path,
        program: &str,
        role: &str,
        file: &std::path::Path,
    ) -> Self {
        let log = directory.join(format!("{program}.log"));
        let child = atomos_testkit::run::orphanless(program)
            .args(["--verbose", "--remote", MANAGER, "--media-role", role])
            .arg(file)
            .env("PIPEWIRE_RUNTIME_DIR", daemon.runtime())
            .env("XDG_RUNTIME_DIR", daemon.runtime())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(
                std::fs::File::create(&log)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "{program}, which ci/host-setup.sh installs with pipewire: {}",
                    atomos_error::said(&error)
                )
            });
        Self { child, log }
    }

    /// What it said.
    fn said(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A RIFF WAVE file of `frames` frames of silence, one channel of 16-bit
/// samples at 48 kHz.
fn wave(frames: u32) -> Vec<u8> {
    let data = frames * 2;
    let mut file = Vec::with_capacity(44 + data as usize);
    file.extend_from_slice(b"RIFF");
    file.extend_from_slice(&(36 + data).to_le_bytes());
    file.extend_from_slice(b"WAVEfmt ");
    file.extend_from_slice(&16_u32.to_le_bytes());
    file.extend_from_slice(&1_u16.to_le_bytes());
    file.extend_from_slice(&1_u16.to_le_bytes());
    file.extend_from_slice(&48_000_u32.to_le_bytes());
    file.extend_from_slice(&96_000_u32.to_le_bytes());
    file.extend_from_slice(&2_u16.to_le_bytes());
    file.extend_from_slice(&16_u16.to_le_bytes());
    file.extend_from_slice(b"data");
    file.extend_from_slice(&data.to_le_bytes());
    file.resize(44 + data as usize, 0);
    file
}

/// The global of `player`'s stream, waited for.
fn playing(daemon: &Daemon, connection: &mut Connection, player: &Player) -> u32 {
    stream_of(daemon, connection, player, "Stream/Output/Audio")
}

/// The global of `player`'s stream of the class `class`, waited for.
fn stream_of(daemon: &Daemon, connection: &mut Connection, player: &Player, class: &str) -> u32 {
    let found = |connection: &Connection| {
        connection
            .registry()
            .of(Interface::Node)
            .find(|node| {
                node.properties
                    .get("media.class")
                    .and_then(|class| class.to_str())
                    == Some(class)
            })
            .map(|node| node.id)
    };
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        if let Some(found) = found(connection) {
            return found;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !left.is_zero(),
            "the {class} stream did not come in time; its program said: {}; the daemon said: {}",
            player.said(),
            daemon.log()
        );
        connection
            .receive(left)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// `connection`'s events read until `wanted` finds what it waits for in the
/// registry or the event, each read waiting for the daemon's next event,
/// an answer's timeout at most.
fn until<T>(
    daemon: &Daemon,
    connection: &mut Connection,
    what: &str,
    mut wanted: impl FnMut(&Connection, Option<&Event>) -> Option<T>,
) -> T {
    if let Some(found) = wanted(connection, None) {
        return found;
    }
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !left.is_zero(),
            "{what} did not come in time; the graph held: {}; the daemon said: {}",
            graph(connection),
            daemon.log()
        );
        let event = connection
            .receive(left)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if let Some(found) = wanted(connection, event.as_ref()) {
            return found;
        }
    }
}

/// The graph's nodes, ports and links as the registry shows them, for a
/// failed step's message.
fn graph(connection: &Connection) -> String {
    let mut held = String::new();
    let shown = connection.registry().iter().filter(|global| {
        matches!(
            global.interface(),
            Some(Interface::Node | Interface::Port | Interface::Link)
        )
    });
    for global in shown {
        let properties: Vec<String> = global
            .properties
            .iter()
            .filter_map(|(key, value)| Some(format!("{}={}", key.to_str()?, value?.to_str()?)))
            .collect();
        let _ = write!(
            held,
            "\n  {} {:?}: {}",
            global.id,
            global.interface(),
            properties.join(" ")
        );
    }
    held
}

/// The links from the node `output` to the node `input` the registry
/// shows.
fn links(connection: &Connection, output: u32, input: u32) -> usize {
    connection
        .registry()
        .of(Interface::Link)
        .filter(|link| {
            let number = |key: &str| {
                link.properties
                    .get(key)
                    .and_then(|value| value.to_str()?.parse::<u32>().ok())
            };
            number("link.output.node") == Some(output) && number("link.input.node") == Some(input)
        })
        .count()
}

/// The `default` metadata bound by `connection`.
fn metadata(daemon: &Daemon, connection: &mut Connection) -> Proxy {
    let global = until(
        daemon,
        connection,
        "the default metadata",
        |connection, _| {
            connection
                .registry()
                .of(Interface::Metadata)
                .find(|global| {
                    global
                        .properties
                        .get("metadata.name")
                        .and_then(|name| name.to_str())
                        == Some("default")
                })
                .map(|global| global.id)
        },
    );
    connection
        .bind_object(global, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The value the metadata says of `key`, waited for until it is `wanted`.
fn said(daemon: &Daemon, connection: &mut Connection, key: &str, wanted: &str) {
    let mut last = None;
    until(daemon, connection, key, |_, event| {
        if let Some(Event::MetadataProperty(property)) = event
            && property.key.as_ref().and_then(|key| key.to_str()) == Some(key)
        {
            last = property
                .value
                .as_ref()
                .and_then(|value| value.to_str())
                .map(str::to_owned);
        }
        (last.as_deref() == Some(wanted)).then_some(())
    });
}

/// The global of the node `proxy` stands for.
fn global(proxy: &Proxy) -> u32 {
    proxy.global()
}

/// Verifies: REQ-MEDIAPOLICY-4, REQ-MEDIAPOLICY-5, REQ-MEDIAPOLICY-6,
/// REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-9. Technique: scenario, a sink, a second,
/// a stream, the second gone, the person's choice, a restart. Oracle:
/// observation, the daemon's registry and metadata read by another client.
#[test]
fn the_default_sink_is_written_and_a_stream_is_linked_and_moved() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut test = daemon.client("test");
    let watched = metadata(&daemon, &mut test);
    let speakers = sink(&mut test, "speakers", "1000");
    let running = Running::started(&daemon, &bus, state.path());

    // Control: the daemon writes no default of its own; the policy's is
    // the one sink there.
    said(
        &daemon,
        &mut test,
        "default.audio.sink",
        r#"{"name":"speakers"}"#,
    );
    let headset = sink(&mut test, "headset", "1100");
    said(
        &daemon,
        &mut test,
        "default.audio.sink",
        r#"{"name":"headset"}"#,
    );

    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);
    until(
        &daemon,
        &mut test,
        "the stream linked to the headset",
        |connection, _| (links(connection, player, global(&headset)) == 2).then_some(()),
    );

    assert!(
        running.runs(),
        "the policy ended; the bus ended: {:?}",
        bus.ending()
    );

    test.release(headset, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    said(
        &daemon,
        &mut test,
        "default.audio.sink",
        r#"{"name":"speakers"}"#,
    );
    until(
        &daemon,
        &mut test,
        "the stream moved to the speakers",
        |connection, _| (links(connection, player, global(&speakers)) == 2).then_some(()),
    );

    // The person chooses the speakers, as the Settings write it.
    test.set_metadata(
        &watched,
        0,
        &text("default.configured.audio.sink"),
        Some((&text(JSON), &text(r#"{"name":"speakers"}"#))),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = state.path().join("choices.tsv");
    until(&daemon, &mut test, "the choice kept", |_, _| {
        std::fs::read_to_string(&kept)
            .ok()
            .filter(|text| text.contains("default\taudio.sink\t-\tspeakers"))
    });
    drop(daemon);
    assert!(
        matches!(running.ended(), Error::Daemon(_)),
        "the policy ends with its daemon"
    );

    // As after a reboot: a daemon anew, its metadata empty, is given the
    // person's choice back.
    let again = Daemon::started();
    let mut test = again.client("test");
    let _watched = metadata(&again, &mut test);
    let _running = Running::started(&again, &bus, state.path());
    said(
        &again,
        &mut test,
        "default.configured.audio.sink",
        r#"{"name":"speakers"}"#,
    );
}

/// The file of the person's choices in `state`, as it is now; empty where
/// none was written.
fn kept(state: &std::path::Path) -> String {
    std::fs::read_to_string(state.join("choices.tsv")).unwrap_or_default()
}

/// The default `endpoint` (`audio.sink`) chosen by `connection` through
/// the `default` metadata `watched` as `name`, or taken off.
fn choose(connection: &mut Connection, watched: &Proxy, endpoint: &str, name: Option<&str>) {
    let key = text(&format!("default.configured.{endpoint}"));
    let value = name.map(|name| text(&format!(r#"{{"name":"{name}"}}"#)));
    let json = text(JSON);
    connection
        .set_metadata(
            watched,
            0,
            &key,
            value.as_ref().map(|value| (&json, value)),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Waits until the file of the person's choices in `state` holds `row`:
/// what the policy heard before it is handled, as it handles the
/// daemon's events in their order.
fn kept_row(state: &std::path::Path, row: &str) -> String {
    let held = atomos_testkit::watched::until(state, Timeout::Answer.duration(), || {
        kept(state).contains(row)
    });
    assert!(held, "{row:?} not kept; the file holds: {}", kept(state));
    kept(state)
}

/// Verifies: REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-9. Technique: scenario, a
/// default kept, another chosen through another client while no policy
/// ran, then taken off; each step closed by a choice of the source, which
/// the policy hears after it. Oracle: observation, the file of the person's
/// choices.
#[test]
fn a_default_chosen_meanwhile_stands_and_one_taken_off_is_forgotten() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(
        state.path().join("choices.tsv"),
        "# columns:\tkind\tsubject\tpart\tvalue\ndefault\taudio.sink\t-\tspeakers\nno row of the policy's\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut test = daemon.client("test");
    let watched = metadata(&daemon, &mut test);
    // As PipeWire's PulseAudio server writes it while the policy starts
    // again.
    choose(&mut test, &watched, "audio.sink", Some("headset"));
    let _running = Running::started(&daemon, &bus, state.path());

    choose(&mut test, &watched, "audio.source", Some("microphone"));
    let held = kept_row(state.path(), "default\taudio.source\t-\tmicrophone");
    assert!(
        held.contains("default\taudio.sink\t-\theadset") && !held.contains("speakers"),
        "the choice made meanwhile stands: {held}"
    );

    choose(&mut test, &watched, "audio.sink", None);
    choose(&mut test, &watched, "audio.source", Some("line-in"));
    let held = kept_row(state.path(), "default\taudio.source\t-\tline-in");
    assert!(
        !held.contains("audio.sink"),
        "the default taken off is forgotten: {held}"
    );
}

/// The global of the device the policy exported for [`CARD`], waited for
/// until it is there, or gone where `there` is false.
fn exported(daemon: &Daemon, connection: &mut Connection, there: bool) -> Option<u32> {
    let what = if there {
        "the card's device"
    } else {
        "the card's device gone"
    };
    until(daemon, connection, what, |connection, _| {
        let found = connection
            .registry()
            .of(Interface::Device)
            .find(|device| {
                device
                    .properties
                    .get("device.name")
                    .and_then(|name| name.to_str())
                    == Some("alsa_card.platform-fake")
            })
            .map(|device| device.id);
        (found.is_some() == there).then_some(found)
    })
}

/// Verifies: REQ-MEDIAPOLICY-1. Technique: scenario, a card listed, then
/// granted, its profiles asked through the daemon. Oracle: observation,
/// the daemon's registry read by another client.
#[test]
fn a_card_is_taken_once_the_person_may_open_it_and_answers_through_the_daemon() {
    let daemon = Daemon::started();
    let uid = atomos_syscall::process::getuid().as_raw();
    let (bus, logind) = seated(uid);
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut test = daemon.client("test");
    let running = Running::listing(&daemon, &bus, state.path(), true, false);

    // Control: the kernel lists the card, but its device file is not
    // there for the person yet, as before logind's `uaccess` grants it.
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        test.registry().of(Interface::Device).next().is_none(),
        "no card is taken that the person may not open"
    );
    std::fs::write(running.devices().join(format!("controlC{CARD}")), b"")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let device = exported(&daemon, &mut test, true).expect("a device");

    // A client asks the card's profiles of the daemon, which asks the
    // policy's device, as the Settings ask them.
    let bound = test
        .bind_object(device, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let profiles = test
        .enum_params(
            &bound,
            ParamId::EnumProfile.number(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        profiles
            .iter()
            .filter_map(|param| Profile::of(&param.param).ok())
            .any(|profile| profile.name.as_ref().and_then(|name| name.to_str()) == Some("off")),
        "{profiles:?}"
    );
    test.release(bound, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Said again as it is, nothing changes.
    logind.set_active("2", true);
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(exported(&daemon, &mut test, true), Some(device));
    assert!(running.runs());
}

/// The links into the node `input` the registry shows, from any node.
fn links_into(connection: &Connection, input: u32) -> usize {
    connection
        .registry()
        .of(Interface::Link)
        .filter(|link| {
            link.properties
                .get("link.input.node")
                .and_then(|value| value.to_str()?.parse::<u32>().ok())
                == Some(input)
        })
        .count()
}

/// The global of the card's microphone, waited for until it is there, or
/// gone where `there` is false.
fn microphone(daemon: &Daemon, connection: &mut Connection, there: bool) -> Option<u32> {
    let what = if there {
        "the card's microphone"
    } else {
        "the card's microphone closed"
    };
    until(daemon, connection, what, |connection, _| {
        let found = named(connection, "alsa_input.platform-fake.analog-stereo");
        (found.is_some() == there).then_some(found)
    })
}

/// Verifies: REQ-MEDIAPOLICY-23, REQ-MEDIAPOLICY-2. Technique: state
/// transition, a card of a speaker and a microphone hosted, a player and a
/// recorder linked; the person's access taken before logind says the
/// session left, as logind switches; the card's nodes offered again while
/// away; the session back, away and back by its `Display`, and away as
/// logind starts again. Oracle: observation, the daemon's registry read by
/// another client and what the card was asked: the microphone's node gone
/// is its device closed, as the daemon's node holds a card's PCM.
#[test]
fn away_from_the_screen_the_microphone_is_closed_and_what_plays_plays_on() {
    use std::os::unix::fs::PermissionsExt as _;

    let daemon = Daemon::started();
    let uid = atomos_syscall::process::getuid().as_raw();
    let (bus, logind) = seated(uid);
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    let running = hosting(&daemon, &bus, state.path(), &cards, None);
    let mut test = daemon.client("test");
    let input = microphone(&daemon, &mut test, true).expect("a microphone");
    let speakers = |connection: &Connection| {
        named(connection, "alsa_output.platform-fake.analog-stereo").expect("the speakers")
    };
    let output = speakers(&test);
    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);
    let recording = Player::recording(&daemon, state.path());
    let recorder = stream_of(&daemon, &mut test, &recording, "Stream/Input/Audio");
    until(&daemon, &mut test, "both linked", |connection, _| {
        (links(connection, player, output) > 0 && links(connection, input, recorder) > 0)
            .then_some(())
    });
    let opened = cards.opened();

    // logind takes the access lists as it switches, and says the session
    // left after (`seat_set_active`): the access gone is read as the
    // switch it is, and the card kept.
    logind.announce(|state| {
        state.sessions[0].active = false;
        Vec::new()
    });
    let control = running.devices().join(format!("controlC{CARD}"));
    let mode = |mode: u32| {
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    mode(0o000);
    microphone(&daemon, &mut test, false);
    until(&daemon, &mut test, "the recorder cut", |connection, _| {
        (links_into(connection, recorder) == 0).then_some(())
    });
    assert_eq!(
        speakers(&test),
        output,
        "the speakers kept: {}",
        graph(&test)
    );
    assert!(links(&test, player, output) > 0, "the player plays on");
    assert_eq!(cards.opened(), opened, "the card kept, never opened again");

    // The card offers its nodes again, as ACP does as its profile is set
    // anew: the microphone is not made while away.
    let asked = cards.asked_routes();
    cards.offer_again();
    assert!(cards.routes_asked_past(asked), "the card heard");
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        named(&test, "alsa_input.").is_none(),
        "no microphone while away: {}",
        graph(&test)
    );

    // Back: the microphone made anew and the recorder linked to it.
    mode(0o600);
    logind.set_active("2", true);
    let input = microphone(&daemon, &mut test, true).expect("the microphone");
    until(
        &daemon,
        &mut test,
        "the recorder linked anew",
        |connection, _| (links(connection, input, recorder) > 0).then_some(()),
    );

    // The person's display session gone, and back.
    let user = format!("/org/freedesktop/login1/user/_{uid}");
    for display in [None, Some("2")] {
        let user = user.clone();
        logind.announce(move |state| {
            state.users[0].display = display.map(str::to_owned);
            vec![atomos_testkit::logind::properties_changed(
                &user,
                atomos_media_policy::seat::USER,
                vec![("Display", "".into())],
                &[],
            )]
        });
        microphone(&daemon, &mut test, display.is_some());
    }

    // logind gone from the bus and back, as it restarts: the seat read
    // anew from the new one.
    logind.release();
    let again = Logind::start(&bus, State::of(Session::graphical("2", uid)));
    again.set_active("2", false);
    microphone(&daemon, &mut test, false);
    assert!(
        links(&test, player, speakers(&test)) > 0,
        "the player plays on"
    );
    assert_eq!(cards.opened(), opened, "the card kept throughout");
    assert!(running.runs());
}

/// Verifies: REQ-MEDIAPOLICY-13, REQ-MEDIAPOLICY-1. Technique: scenario, a
/// card the person may open there when the policy starts. Oracle:
/// observation, the daemon's registry read by another client.
#[test]
fn a_card_there_at_start_is_hosted_before_the_policy_is_ready() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let running = Running::listing(&daemon, &bus, state.path(), true, true);
    // Ready said: a program that asks now finds the card, unwaited.
    let mut test = daemon.client("test");
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        test.registry().of(Interface::Device).any(|device| {
            device
                .properties
                .get("device.name")
                .and_then(|name| name.to_str())
                == Some("alsa_card.platform-fake")
        }),
        "the card's device is there once the policy is ready"
    );
    assert!(running.runs());
}

/// Verifies: REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-9. Technique: scenario, a
/// program's stream turned down, ended, and played again. Oracle:
/// observation, the stream's volumes read by another client.
#[test]
fn a_stream_s_volume_is_kept_and_given_back_to_its_kind() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut test = daemon.client("test");
    let _watched = metadata(&daemon, &mut test);
    let _speakers = sink(&mut test, "speakers", "1000");
    let _running = Running::started(&daemon, &bus, state.path());
    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);

    // The person turns the program's stream down, as the Settings do.
    let stream = test
        .bind_object(player, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Its volumes are its own channels', the file's one, whatever layout
    // the policy gave its ports.
    let channels = 1;
    let turned = Props {
        volume: None,
        mute: Some(false),
        channel_volumes: Some(vec![QUIETER; channels]),
        channel_map: None,
    };
    test.set_param(
        &stream,
        ParamId::Props.number(),
        &turned.value(),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = state.path().join("choices.tsv");
    until(&daemon, &mut test, "the stream's volume kept", |_, _| {
        std::fs::read_to_string(&kept).ok().filter(|text| {
            text.contains(&format!(
                "stream\tOutput/Audio:media.role:Music\t-\tunmuted{}\n",
                " 0.25".repeat(channels)
            ))
        })
    });
    test.release(stream, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    // The program plays again: its kind's volume is given back, as its
    // stream says once asked, or as it says later.
    drop(started);
    until(
        &daemon,
        &mut test,
        "the first stream gone",
        |connection, _| connection.registry().get(player).is_none().then_some(()),
    );
    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);
    let stream = test
        .bind_object(player, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    test.subscribe_params(
        &stream,
        &[ParamId::Props.number()],
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let now = test
        .enum_params(&stream, ParamId::Props.number(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if !now
        .iter()
        .any(|param| Props::of(&param.param).is_ok_and(|props| quieter(&props)))
    {
        until(
            &daemon,
            &mut test,
            "the stream's volume given back",
            |_, event| {
                let Some(Event::Param(param)) = event else {
                    return None;
                };
                (param.object == player
                    && Props::of(&param.param).is_ok_and(|props| quieter(&props)))
                .then_some(())
            },
        );
    }
}

/// The global of the node whose name begins with `prefix`, where one is.
fn named(connection: &Connection, prefix: &str) -> Option<u32> {
    connection
        .registry()
        .of(Interface::Node)
        .find(|node| {
            node.properties
                .get("node.name")
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(prefix))
        })
        .map(|node| node.id)
}

/// The serial of the global `id`, which the daemon gives no other.
fn serial(connection: &Connection, id: u32) -> Option<u64> {
    connection
        .registry()
        .get(id)?
        .properties
        .get("object.serial")?
        .to_str()?
        .parse()
        .ok()
}

/// The volumes the policy set each route of the stand-in to, by the
/// profile's device.
fn route_volumes(set: &[(ParamId, Value)]) -> Vec<(i32, Vec<f32>)> {
    set.iter()
        .filter(|(id, _)| *id == ParamId::Route)
        .map(|(_, param)| {
            let (_, device, props) = chosen(param);
            (device, props.channel_volumes.unwrap_or_default())
        })
        .collect()
}

/// A card of the stand-in's hosted by a policy started against `daemon`
/// and `bus`, its choices in `state`; the kernel announces on the
/// policy's `announcements` where they are given.
fn hosting(
    daemon: &Daemon,
    bus: &Bus,
    state: &std::path::Path,
    cards: &StandIn,
    announcements: Option<OwnedFd>,
) -> Running {
    let listed = announcements.is_none();
    Running::given(
        daemon,
        bus,
        state,
        Given {
            card: listed,
            granted: listed,
            devices_later: !listed,
            cards: Some(cards.clone()),
            announcements,
        },
    )
}

/// Verifies: REQ-MEDIAPOLICY-1, REQ-MEDIAPOLICY-13, REQ-MEDIAPOLICY-17.
/// Technique: scenario, a card of a speaker, a headphone jack and a
/// microphone, the jack plugged and pulled. Oracle: observation, the
/// daemon's registry read by another client and what the card was set
/// to; specification, the first volumes.
#[test]
fn a_card_is_hosted_given_its_first_volumes_and_heard_again_as_its_jack_changes() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    let running = hosting(&daemon, &bus, state.path(), &cards, None);
    let mut test = daemon.client("test");
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        named(&test, "alsa_output.platform-fake.analog-stereo").is_some()
            && named(&test, "alsa_input.platform-fake.analog-stereo").is_some(),
        "the card's nodes are there once the policy is ready: {}",
        graph(&test)
    );

    // A fresh home: no volumes kept, and ACP's own first volume is not
    // what the person hears.
    let volumes = route_volumes(&cards.set());
    for (device, first) in [(0, 0.064), (1, 1.0)] {
        assert!(
            volumes.iter().any(|(at, channels)| *at == device
                && channels.len() == 2
                && channels.iter().all(|volume| (*volume - first).abs() < 1e-6)),
            "device {device} set to {first}: {volumes:?}"
        );
    }
    assert!(!kept(state.path()).contains("volume"), "no choice kept");

    for plugged in [true, false] {
        let asked = cards.asked_routes();
        cards.plug(plugged);
        assert!(
            cards.routes_asked_past(asked),
            "the card's routes read again"
        );
    }
    assert!(running.runs());
}

/// Verifies: REQ-MEDIAPOLICY-1, REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-11.
/// Technique: scenario, a client's enumerations and choice of profile
/// through the daemon, a setting refused, nodes offered past their names
/// and of a factory the daemon has not, the card's loop failing. Oracle:
/// observation, the registry, the file of the person's choices, and what
/// ended the policy.
#[test]
fn a_client_s_calls_of_a_card_are_answered_and_its_profile_chosen() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    let running = hosting(&daemon, &bus, state.path(), &cards, None);
    let mut test = daemon.client("test");
    let device = exported(&daemon, &mut test, true).expect("a device");
    let bound = test
        .bind_object(device, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for id in [ParamId::EnumRoute, ParamId::EnumPortConfig] {
        test.enum_params(&bound, id.number(), Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    // The person chooses the professional profile, as the Settings do.
    test.set_param(
        &bound,
        ParamId::Profile.number(),
        &atomos_pipewire::param::Profile::chosen(PRO, true),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    kept_row(
        state.path(),
        "profile\talsa_card.platform-fake\t-\tpro-audio",
    );
    until(&daemon, &mut test, "the profile's node", |connection, _| {
        (named(connection, "alsa_output.platform-fake.pro-output-0").is_some()
            && named(connection, "alsa_output.platform-fake.analog-stereo").is_none())
        .then_some(())
    });
    assert_eq!(cards.profile(), PRO);

    // A setting the card refuses is said and passed over.
    cards.refusing(true);
    let set = cards.set().len();
    test.set_param(
        &bound,
        ParamId::Profile.number(),
        &atomos_pipewire::param::Profile::chosen(1, true),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    cards.refusing(false);

    // The profile's node taken away by another client: offered again, it
    // is made anew, and nothing else is taken away by its global.
    let pro = named(&test, "alsa_output.platform-fake.pro-output-0").expect("the node");
    test.destroy_global(pro, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    cards.crowd(100);
    until(&daemon, &mut test, "every name taken", |connection, _| {
        named(connection, "alsa_output.platform-fake.crowded.99").map(|_| ())
    });
    until(
        &daemon,
        &mut test,
        "the profile's node made anew",
        |connection, _| named(connection, "alsa_output.platform-fake.pro-output-0").map(|_| ()),
    );
    assert_eq!(cards.profile(), PRO, "the refused setting changed nothing");
    assert_eq!(cards.set().len(), set, "and was never taken");

    cards.fail();
    assert!(
        matches!(running.ended(), Error::Spa(_)),
        "the policy ends where its cards' loop fails"
    );
}

/// Verifies: REQ-MEDIAPOLICY-18, REQ-MEDIAPOLICY-13. Technique: scenario,
/// a stream playing through a card's node while the policy ends and starts
/// again, the card probing its playback device as ACP does, then the
/// stream ending; a node a policy before left with no card. Oracle:
/// observation, the daemon's registry -- the node's serial, its links, its
/// device -- and when the card is opened.
#[test]
fn a_card_s_node_outlives_the_policy_and_is_made_anew_once_its_device_is_closed() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    let first = hosting(&daemon, &bus, state.path(), &cards, None);
    let mut test = daemon.client("test");
    let output = "alsa_output.platform-fake.analog-stereo";
    let sink = until(&daemon, &mut test, "the card's sink", |connection, _| {
        named(connection, output)
    });
    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);
    until(&daemon, &mut test, "the stream linked", |connection, _| {
        (links(connection, player, sink) == 2).then_some(())
    });
    // A node a policy before left lingering, whose card is gone.
    let _left = test
        .create_object(
            &text("adapter"),
            Interface::Node,
            &properties(&[
                ("factory.name", "support.null-audio-sink"),
                ("node.name", "alsa_output.gone.analog-stereo"),
                ("media.class", "Audio/Sink"),
                ("object.linger", "true"),
            ]),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The daemon gives a freed global out again: the node is known by its
    // serial, which it never does.
    let made = serial(&test, sink).expect("its serial");

    cards.fail();
    assert!(matches!(first.ended(), Error::Spa(_)));
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(serial(&test, sink), Some(made), "the node lingers");
    assert_eq!(links(&test, player, sink), 2, "and so do its links");

    // The card probes its playback device as ACP does as it is opened:
    // busy while the node left holds it open.
    let again = StandIn::new();
    again.probing(
        daemon
            .directory()
            .try_clone_to_owned()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        output,
    );
    let second = hosting(&daemon, &bus, state.path(), &again, None);
    until(
        &daemon,
        &mut test,
        "the node left taken away",
        |connection, _| {
            named(connection, "alsa_output.gone.")
                .is_none()
                .then_some(())
        },
    );
    // Everything the policy did as it started is done before it is ready.
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(serial(&test, sink), Some(made), "left as it is");
    assert_eq!(links(&test, player, sink), 2, "the stream plays on");
    assert_eq!(again.opened(), 0, "the card waits on its node left open");

    // Once it plays nothing, it is suspended, the card opened -- its
    // playback found free -- and the node made anew with the device
    // exported now.
    drop(started);
    assert!(again.opened_past(0), "the card opened once its node closed");
    let device = exported(&daemon, &mut test, true).expect("the device");
    until(&daemon, &mut test, "the node made anew", |connection, _| {
        let node = named(connection, output)?;
        let anew = serial(connection, node).is_some_and(|serial| serial != made);
        let global = connection.registry().get(node)?;
        let of = global
            .properties
            .get("device.id")
            .and_then(|id| id.to_str()?.parse::<u32>().ok());
        (anew && of == Some(device)).then_some(())
    });
    assert!(second.runs());
}

/// Verifies: REQ-MEDIAPOLICY-23, REQ-MEDIAPOLICY-18. Technique: state
/// transition, a policy ended with a card's speakers playing and its
/// microphone made, and a policy started while the session is away.
/// Oracle: observation, the daemon's registry -- the nodes' serials and the
/// stream's links.
#[test]
fn a_policy_started_away_from_the_screen_closes_the_microphone_left_and_plays_on() {
    let daemon = Daemon::started();
    let (bus, logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    let first = hosting(&daemon, &bus, state.path(), &cards, None);
    let mut test = daemon.client("test");
    let input = microphone(&daemon, &mut test, true).expect("a microphone");
    let sink = named(&test, "alsa_output.platform-fake.analog-stereo").expect("the speakers");
    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);
    until(&daemon, &mut test, "the stream linked", |connection, _| {
        (links(connection, player, sink) == 2).then_some(())
    });
    let made = serial(&test, sink).expect("its serial");
    cards.fail();
    assert!(matches!(first.ended(), Error::Spa(_)));
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        test.registry().get(input).is_some(),
        "the microphone lingers"
    );

    // The session leaves the screen while no policy runs; one starts.
    logind.set_active("2", false);
    let again = StandIn::new();
    let second = hosting(&daemon, &bus, state.path(), &again, None);
    microphone(&daemon, &mut test, false);
    test.roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        serial(&test, sink),
        Some(made),
        "the speakers left as they are"
    );
    assert_eq!(links(&test, player, sink), 2, "the stream plays on");
    assert_eq!(again.opened(), 0, "no card opened away from the screen");
    assert!(second.runs());
}

/// The announcement the kernel makes of `action` on the stand-in card's
/// control device.
fn announced(action: &str) -> Vec<u8> {
    let devpath = format!("/devices/platform/fake/sound/card{CARD}/controlC{CARD}");
    format!("{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM=sound\0SEQNUM=1\0")
        .into_bytes()
}

/// Verifies: REQ-MEDIAPOLICY-1, REQ-MEDIAPOLICY-2. Technique: scenario,
/// a machine with no sound device at the start, a card announced, its
/// access withdrawn and given, gone, announcements lost and read again
/// from sysfs, a datagram that is none, a card refused. Oracle:
/// observation, the daemon's registry and what the card was asked.
#[test]
fn a_card_announced_is_hosted_and_left_as_its_access_and_its_presence_change() {
    use std::os::unix::fs::PermissionsExt as _;

    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (kernel, heard) = std::os::unix::net::UnixDatagram::pair()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A profile the person chose, given back; and every choice it is
    // given back refused by the card, said and passed over.
    std::fs::write(
        state.path().join("choices.tsv"),
        "profile\talsa_card.platform-fake\t-\tpro-audio\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    cards.refusing(true);
    let running = hosting(&daemon, &bus, state.path(), &cards, Some(heard.into()));
    let mut test = daemon.client("test");
    let send = |message: &[u8]| {
        kernel
            .send(message)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };

    // The card's device file, made with the card, as the kernel and
    // logind make it.
    let control = running.devices().join(format!("controlC{CARD}"));
    std::fs::create_dir(running.devices())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(&control, b"").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    send(b"no announcement");
    send(&announced("add"));
    exported(&daemon, &mut test, true);

    let mode = |mode: u32| {
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    mode(0o000);
    exported(&daemon, &mut test, false);
    mode(0o600);
    exported(&daemon, &mut test, true);

    send(&announced("remove"));
    exported(&daemon, &mut test, false);

    // Announcements lost: the cards sysfs lists read again.
    std::os::unix::fs::symlink(
        format!("../../devices/platform/fake/sound/card{CARD}/controlC{CARD}"),
        running.class().join(format!("controlC{CARD}")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    send(&vec![b'x'; 9000]);
    exported(&daemon, &mut test, true);
    // And again, the card no longer listed: it went meanwhile.
    std::fs::remove_file(running.class().join(format!("controlC{CARD}")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    send(&vec![b'x'; 9000]);
    exported(&daemon, &mut test, false);
    send(&announced("add"));
    exported(&daemon, &mut test, true);

    // A card ALSA's plugin refuses is said and not taken until it comes
    // again.
    cards.refuse();
    send(&announced("remove"));
    exported(&daemon, &mut test, false);
    let opened = cards.opened();
    send(&announced("add"));
    assert!(cards.opened_past(opened), "the card asked for");
    // Gone again, a card that was not taken; then come again, asked for
    // once all before it was heard.
    send(&announced("remove"));
    send(b"");
    let opened = cards.opened();
    send(&announced("add"));
    assert!(cards.opened_past(opened), "the card asked for again");
    assert!(running.runs());
}

/// Verifies: REQ-MEDIAPOLICY-2. Technique: scenario, the machine's last
/// card gone and `/dev/snd` with it, as devtmpfs removes a directory left
/// empty, then a card come again into a `/dev/snd` made anew. Oracle:
/// observation, the card's access withdrawn in the new directory heard, the
/// card let go of.
#[test]
fn a_dev_snd_gone_with_the_last_card_and_made_again_is_watched_again() {
    use std::os::unix::fs::PermissionsExt as _;

    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (kernel, heard) = std::os::unix::net::UnixDatagram::pair()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cards = StandIn::new();
    let running = hosting(&daemon, &bus, state.path(), &cards, Some(heard.into()));
    let mut test = daemon.client("test");
    let send = |message: &[u8]| {
        kernel
            .send(message)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    let control = running.devices().join(format!("controlC{CARD}"));
    let came = |test: &mut Connection| {
        std::fs::create_dir(running.devices())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&control, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        send(&announced("add"));
        exported(&daemon, test, true);
    };

    came(&mut test);
    send(&announced("remove"));
    std::fs::remove_file(&control).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::remove_dir(running.devices())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    exported(&daemon, &mut test, false);

    came(&mut test);
    std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    exported(&daemon, &mut test, false);
    assert!(running.runs());
}

/// Verifies: REQ-MEDIAPOLICY-11. Technique: fault injection, a directory
/// of device files that cannot be watched. Oracle: specification, the
/// start refused with what failed.
#[test]
fn a_policy_that_cannot_watch_its_device_files_does_not_start() {
    use std::os::unix::fs::PermissionsExt as _;

    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let places = atomos_testkit::shallow::directory("media-policy")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let shut = places.path().join("shut");
    std::fs::create_dir_all(shut.join("snd"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let started = Policy::start_with(
        Start {
            uid: atomos_syscall::process::getuid().as_raw(),
            state: places.path().to_owned(),
            runtime: OwnedFd::from(
                std::fs::File::open(daemon.runtime())
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            places: Places {
                socket: MANAGER_SOCKET.to_owned(),
                bus: bus.address().to_owned(),
                sound_class: places.path().to_owned(),
                sound_devices: shut.join("snd"),
                video_class: places.path().to_owned(),
                video_devices: places.path().to_owned(),
                udev_data: places.path().to_owned(),
            },
            announcements: None,
        },
        StandIn::new(),
    );
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Err(error) = started else {
        panic!("the policy started");
    };
    assert_eq!(
        atomos_error::said(&error),
        "a watch of /dev/snd: the kernel refused the event loop's inotify_add_watch: Permission \
         denied (os error 13)"
    );
}

/// Verifies: REQ-MEDIAPOLICY-10, REQ-MEDIAPOLICY-11. Technique: fault
/// injection, a file of choices that can be neither read nor written.
/// Oracle: observation, the policy runs on and the person's choice still
/// reaches the metadata.
#[test]
fn a_file_of_choices_that_cannot_be_read_or_written_is_said_and_passed_over() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A directory where the file is: neither read nor replaced.
    std::fs::create_dir(state.path().join("choices.tsv"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut test = daemon.client("test");
    let watched = metadata(&daemon, &mut test);
    let _speakers = sink(&mut test, "speakers", "1000");
    let _headset = sink(&mut test, "headset", "900");
    let running = Running::started(&daemon, &bus, state.path());
    // The person's choice reaches the default, written in the turn the
    // policy keeps its choices in.
    choose(&mut test, &watched, "audio.sink", Some("headset"));
    said(
        &daemon,
        &mut test,
        "default.audio.sink",
        r#"{"name":"headset"}"#,
    );
    // A choice of the next turn heard: the turn before, which tried to
    // keep the first, is done.
    choose(&mut test, &watched, "audio.sink", Some("speakers"));
    said(
        &daemon,
        &mut test,
        "default.audio.sink",
        r#"{"name":"speakers"}"#,
    );
    assert!(running.runs(), "the policy runs on");
    assert!(
        state.path().join("choices.tsv").is_dir(),
        "nothing written in its place"
    );
}

/// Verifies: REQ-MEDIAPOLICY-6, REQ-MEDIAPOLICY-7, REQ-MEDIAPOLICY-4.
/// Technique: scenario, a stream moved by a client and given back to its
/// own wish, a sink left idle past its own timeout, the `default`
/// metadata gone. Oracle: observation, the links in the registry and the
/// sink's state its maker hears.
#[test]
fn a_stream_a_client_moves_is_linked_anew_and_a_sink_left_idle_suspended() {
    let daemon = Daemon::started();
    let (bus, _logind) = seated(atomos_syscall::process::getuid().as_raw());
    let state = atomos_testkit::shallow::directory("media-policy-state")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut test = daemon.client("test");
    let watched = metadata(&daemon, &mut test);
    let speakers = sink_with(
        &mut test,
        "speakers",
        "1000",
        &[("session.suspend-timeout-seconds", "0.1")],
    );
    let speakers = global(&speakers);
    let headset = sink(&mut test, "headset", "900");
    let running = Running::started(&daemon, &bus, state.path());
    let started = Player::started(&daemon, state.path());
    let player = playing(&daemon, &mut test, &started);
    // Playing on the speakers before it moves: moved while its links still
    // negotiate, the speakers never ran and have no idle to sleep from.
    let mut ran = false;
    until(
        &daemon,
        &mut test,
        "the stream playing on the speakers",
        |connection, event| {
            if let Some(Event::NodeInfo(info)) = event
                && info.id == speakers
                && let Some(state) = &info.state
            {
                ran = *state == NodeState::Running;
            }
            (ran && links(connection, player, speakers) == 2).then_some(())
        },
    );

    // Moved, as PipeWire's PulseAudio server moves a stream.
    let target = text("target.object");
    test.set_metadata(
        &watched,
        player,
        &target,
        Some((&text("Spa:Id"), &text("headset"))),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The speakers stand idle once it moved, and sleep past their own
    // timeout.
    let mut asleep = false;
    until(
        &daemon,
        &mut test,
        "the stream moved and the speakers suspended",
        |connection, event| {
            if let Some(Event::NodeInfo(info)) = event
                && info.id == speakers
                && let Some(state) = &info.state
            {
                asleep = *state == NodeState::Suspended;
            }
            (asleep
                && links(connection, player, global(&headset)) == 2
                && links(connection, player, speakers) == 0)
                .then_some(())
        },
    );
    test.set_metadata(&watched, player, &target, None, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until(
        &daemon,
        &mut test,
        "the stream given back",
        |connection, _| (links(connection, player, speakers) == 2).then_some(()),
    );

    // A word of the stream's that is no move changes nothing.
    test.set_metadata(
        &watched,
        player,
        &text("media.note"),
        Some((&text("Spa:String"), &text("a note"))),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    // The metadata gone, the defaults are written nowhere.
    test.destroy_global(watched.global(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    test.release(headset, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A louder sink the default: the stream follows it, the default
    // written nowhere on the way.
    let louder = sink(&mut test, "louder", "2000");
    let louder = global(&louder);
    until(
        &daemon,
        &mut test,
        "the stream on the louder sink",
        |connection, _| (links(connection, player, louder) == 2).then_some(()),
    );
    assert!(running.runs(), "the policy runs on");
}
