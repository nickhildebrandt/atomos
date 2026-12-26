// SPDX-License-Identifier: GPL-3.0-or-later

//! The `PulseAudio` protocol as the model writes and reads it, held to
//! PipeWire's own `PulseAudio` server (decision 0241), the test's own daemon
//! ([`daemon`]): each request the Sound page sends is sent, and what the
//! server answers is read by the model's readers, so that the layout the
//! model knows is the one the server writes.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_pulseaudio::{self as pulse, DESCRIPTOR, Device, Direction, NORM, Packet, Request};
use atomos_testkit::timeout::Timeout;

use daemon::{Daemon, MICROPHONE, SPEAKERS};

#[path = "window/daemon.rs"]
mod daemon;

/// A client of the server, speaking as the Sound page does.
struct Client {
    /// The connection, each read and write bounded.
    stream: Uninterrupted<UnixStream>,
    /// The next tag.
    tag: u32,
    /// The index the server gave the client as it named itself.
    index: u32,
}

impl Client {
    /// A client connected to `socket`, authenticated, named and subscribed
    /// to the devices.
    fn connected(socket: &Path) -> Self {
        Self::subscribed(socket, pulse::Events::DEVICES)
    }

    /// A client connected to `socket`, authenticated, named and subscribed
    /// to `events`.
    fn subscribed(socket: &Path, events: pulse::Events) -> Self {
        let stream = Uninterrupted::new(
            UnixStream::connect(socket)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            Timeout::Answer.duration(),
        );
        let mut client = Self {
            stream,
            tag: 0,
            index: pulse::INVALID,
        };
        let version = pulse::version(&client.asked(&Request::Authenticate))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(version >= pulse::OLDEST, "{version}");
        let mut properties = BTreeMap::new();
        properties.insert(String::from("application.name"), String::from("Settings"));
        client.index = pulse::named(&client.asked(&Request::Name(properties)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        pulse::acknowledged(&client.asked(&Request::Subscribe(events)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        client
    }

    /// The next packet.
    fn received(&mut self) -> Packet {
        let mut descriptor = [0; DESCRIPTOR];
        self.stream
            .read_exact(&mut descriptor)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let length = pulse::length(&descriptor)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut payload = vec![0; length];
        self.stream
            .read_exact(&mut payload)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        pulse::read(&payload).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// `request` sent; its reply's values, or its error's number.
    fn sent(&mut self, request: &Request) -> Result<Vec<u8>, u32> {
        let tag = self.tag;
        self.tag += 1;
        self.stream
            .write_all(&pulse::packet(request, tag))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        loop {
            match self.received() {
                Packet::Reply {
                    tag: replied,
                    values,
                } if replied == tag => return Ok(values),
                Packet::Failed { tag: replied, code } if replied == tag => return Err(code),
                Packet::Event | Packet::Other(_) => {}
                other => panic!("{other:?} answers no request of {request:?}"),
            }
        }
    }

    /// `request` sent, and its reply's values.
    fn asked(&mut self, request: &Request) -> Vec<u8> {
        let answered = self.sent(request);
        assert!(answered.is_ok(), "{request:?} refused: {answered:?}");
        answered.unwrap_or_default()
    }

    /// The next event the server says, the replies of nothing passed over.
    fn event(&mut self) {
        while self.received() != Packet::Event {}
    }

    /// The devices of `direction`.
    fn devices(&mut self, direction: Direction) -> Vec<Device> {
        pulse::devices(&self.asked(&Request::Devices(direction)), direction)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The device named `name` of `direction`.
    fn device(&mut self, direction: Direction, name: &str) -> Device {
        self.devices(direction)
            .into_iter()
            .find(|device| device.name == name)
            .unwrap_or_else(|| panic!("no {name}"))
    }
}

#[test]
fn the_server_s_devices_and_defaults_are_read_as_the_model_knows_them() {
    let daemon = Daemon::started();
    let mut client = Client::connected(&daemon.socket());
    let defaults = pulse::defaults(&client.asked(&Request::Server))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let speakers = client.device(Direction::Output, SPEAKERS);
    assert_eq!(speakers.description, "Test Speakers");
    assert_eq!(speakers.volumes.len(), 2, "{speakers:?}");
    assert!(!speakers.monitor);
    let inputs = client.devices(Direction::Input);
    let microphone = inputs
        .iter()
        .find(|device| device.name == MICROPHONE)
        .unwrap_or_else(|| panic!("no microphone in {inputs:?}"));
    assert!(!microphone.monitor);
    // The sink's monitor is listed among the sources, as one.
    assert!(
        inputs
            .iter()
            .any(|device| device.name == format!("{SPEAKERS}.monitor") && device.monitor),
        "{inputs:?}"
    );
    assert_eq!(defaults.output.as_deref(), Some(SPEAKERS), "{defaults:?}");
}

#[test]
fn a_volume_its_muting_and_a_default_are_taken_by_the_server() {
    // Without a session manager the server's nodes have no format, and
    // PipeWire applies no volume to them: what is held here is that the
    // server takes each request as the model writes it. That a taken
    // change is shown is the window tests' and the QEMU test's, with
    // WirePlumber.
    let daemon = Daemon::started();
    let mut client = Client::connected(&daemon.socket());
    let speakers = client.device(Direction::Output, SPEAKERS);
    for request in [
        Request::Volume(
            Direction::Output,
            String::from(SPEAKERS),
            pulse::scaled(&speakers.volumes, 40),
        ),
        Request::Volume(Direction::Input, String::from(MICROPHONE), vec![NORM / 2]),
        Request::Mute(Direction::Input, String::from(MICROPHONE), true),
        Request::Mute(Direction::Output, String::from(SPEAKERS), false),
        Request::Default(Direction::Output, String::from(SPEAKERS)),
        Request::Default(Direction::Input, String::from(MICROPHONE)),
    ] {
        pulse::acknowledged(&client.asked(&request))
            .unwrap_or_else(|error| panic!("{request:?}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_device_the_server_does_not_have_is_refused() {
    let daemon = Daemon::started();
    let mut client = Client::connected(&daemon.socket());
    let refused = client.sent(&Request::Mute(
        Direction::Output,
        String::from("atomos_test_nowhere"),
        true,
    ));
    // PA_ERR_NOENTITY.
    assert_eq!(refused, Err(5));
}

#[test]
fn a_device_that_comes_and_goes_is_said_in_an_event() {
    let daemon = Daemon::without_devices();
    let mut client = Client::connected(&daemon.socket());
    assert_eq!(client.devices(Direction::Output), []);
    let headphones = daemon.sink("atomos_test_headphones", "Test Headphones");
    // Each event asks the list again, until the device is in it: the server
    // may say another change -- its default -- first.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        client.event();
        let listed: Vec<String> = client
            .devices(Direction::Output)
            .into_iter()
            .map(|device| device.description)
            .collect();
        if listed == ["Test Headphones"] {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the device was not listed: {listed:?}"
        );
    }
    drop(headphones);
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !client.devices(Direction::Output).is_empty() {
        assert!(std::time::Instant::now() < deadline, "the device stayed");
        client.event();
    }
}

/// How long a halted server is watched answering nothing: the wait a test
/// lets pass, its subject.
const HALTED: Duration = Duration::from_millis(500);

#[test]
fn a_halted_server_takes_a_request_and_answers_it_once_it_goes_on() {
    let daemon = Daemon::started();
    let mut client = Client::connected(&daemon.socket());
    daemon.halt();
    let tag = client.tag;
    client.tag += 1;
    client
        .stream
        .write_all(&pulse::packet(&Request::Server, tag))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    client.stream.set_deadline(Some(Instant::now() + HALTED));
    assert!(
        client.stream.read(&mut [0]).is_err(),
        "a halted server answered"
    );
    daemon.go_on();
    client.stream.set_deadline(None);
    loop {
        match client.received() {
            Packet::Reply { tag: replied, .. } if replied == tag => break,
            Packet::Event | Packet::Other(_) => {}
            other => panic!("{other:?} answers no request"),
        }
    }
}

#[test]
fn a_server_that_goes_away_ends_the_connection_and_answers_once_back() {
    let mut daemon = Daemon::started();
    let mut client = Client::connected(&daemon.socket());
    daemon.stop();
    let mut rest = Vec::new();
    client
        .stream
        .read_to_end(&mut rest)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    daemon.resume();
    let mut again = Client::connected(&daemon.socket());
    assert_eq!(again.device(Direction::Output, SPEAKERS).name, SPEAKERS);
}

/// The application the tests' own streams are of.
const APPLICATION: &str = "de.ts13.atomos.SystemSettings.Test";

/// Each event `client` is told, until `daemon` lists streams of
/// `direction` that `wanted` takes, within an answer's bound: those
/// streams.
fn awaited(
    client: &mut Client,
    daemon: &Daemon,
    direction: Direction,
    wanted: impl Fn(&[pulse::streams::Stream]) -> bool,
) -> Vec<pulse::streams::Stream> {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let streams = daemon.streams(direction);
        if wanted(&streams) {
            return streams;
        }
        assert!(Instant::now() < deadline, "not listed: {streams:?}");
        client.event();
    }
}

#[test]
fn an_application_s_stream_is_read_and_set_as_the_model_knows_it() {
    let daemon = Daemon::started();
    let mut client = Client::subscribed(&daemon.socket(), pulse::Events::PLAYBACKS);
    assert_eq!(daemon.streams(Direction::Output), []);
    let playing = daemon.player("Test Music");
    let player = |stream: &pulse::streams::Stream| stream.name.as_deref() == Some("Test Music");
    let stream = awaited(&mut client, &daemon, Direction::Output, |streams| {
        streams.iter().any(player)
    })
    .into_iter()
    .find(player)
    .unwrap_or_else(|| panic!("the player went"));
    assert_eq!(stream.volumes.len(), 2, "{stream:?}");
    assert!(!stream.muted);
    for request in [
        Request::StreamVolume(Direction::Output, stream.index, vec![NORM / 2, NORM / 2]),
        Request::StreamMute(Direction::Output, stream.index, true),
    ] {
        pulse::acknowledged(&client.asked(&request))
            .unwrap_or_else(|error| panic!("{request:?}: {}", atomos_error::said(&error)));
    }
    drop(playing);
    // The player's stream goes as its client quits.
    awaited(&mut client, &daemon, Direction::Output, |streams| {
        !streams.iter().any(player)
    });
    // A stream, a port, a profile or a card the server does not have is
    // refused.
    for request in [
        Request::StreamVolume(Direction::Output, stream.index, vec![NORM]),
        Request::StreamMute(Direction::Input, 9999, true),
        Request::StreamVolume(Direction::Input, 9999, vec![NORM]),
        Request::Port(
            Direction::Output,
            String::from(SPEAKERS),
            String::from("atomos-test-nowhere"),
        ),
        Request::Profile(9999, String::from("off")),
    ] {
        assert!(client.sent(&request).is_err(), "{request:?} was taken");
    }
}

#[test]
fn a_server_without_cards_lists_none() {
    // Oracle: the test's daemon has no card: its devices are null devices.
    let daemon = Daemon::started();
    let mut client = Client::connected(&daemon.socket());
    let cards = pulse::cards::cards(&client.asked(&Request::Cards))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(cards, []);
}

#[test]
fn the_page_s_own_streams_are_opened_as_it_asks() {
    // Without a session manager no stream is linked, so the server never
    // answers a stream's opening (its format is never set) and lists no
    // device of it (PipeWire's server says a stream's device by its peer):
    // what is held here is that the server takes each as the model writes
    // it, and lists it with the application's properties and its channels.
    let daemon = Daemon::started();
    let mut client = Client::subscribed(
        &daemon.socket(),
        pulse::Events::RECORDINGS.and(pulse::Events::PLAYBACKS),
    );
    for (direction, device) in [
        (Direction::Input, MICROPHONE),
        (Direction::Output, SPEAKERS),
    ] {
        let tag = client.tag;
        client.tag += 1;
        client
            .stream
            .write_all(&pulse::packet(
                &Request::Peaks {
                    direction,
                    device: device.to_owned(),
                    application: APPLICATION.to_owned(),
                },
                tag,
            ))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    // The test's own streams, by the index the server gave its client as
    // it named itself -- which is how the page knows its own -- each of
    // them of the role a stream of the page's carries.
    let index = client.index;
    let ours = |stream: &pulse::streams::Stream| stream.client == index;
    let meters = awaited(&mut client, &daemon, Direction::Input, |streams| {
        streams.iter().filter(|stream| ours(stream)).count() == 2
    });
    for meter in meters.iter().filter(|stream| ours(stream)) {
        assert_eq!(meter.role.as_deref(), Some("test"));
        assert_eq!(meter.volumes.len(), 1, "one channel: {meter:?}");
    }
    let tag = client.tag;
    client.tag += 1;
    client
        .stream
        .write_all(&pulse::packet(
            &Request::Playback {
                sink: String::from(SPEAKERS),
                position: pulse::channels::Position::FRONT_RIGHT,
                rate: 48_000,
                bytes: 4800,
                application: APPLICATION.to_owned(),
            },
            tag,
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let tests = awaited(&mut client, &daemon, Direction::Output, |streams| {
        streams.iter().any(&ours)
    });
    let test = tests
        .iter()
        .find(|stream| ours(stream))
        .unwrap_or_else(|| panic!("no test"));
    assert_eq!(test.role.as_deref(), Some("test"));
    assert_eq!(test.volumes.len(), 1, "one channel: {test:?}");
}
