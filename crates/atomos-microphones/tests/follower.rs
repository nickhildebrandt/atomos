// SPDX-License-Identifier: Apache-2.0

//! The microphones followed over the `PulseAudio` protocol: the desktop's
//! fixture served by the desktop's one fake sound server, each source shown
//! by the name its active port has where Settings and the quick settings
//! show it, the name following the port, a server that cannot be
//! followed said and the microphones unlistable, and a device that cannot
//! be read said and the server followed on.

use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Instant;

use atomos_desktop_testkit::sound::server::{Graph, Node, Sound};
use atomos_desktop_testkit::sound::{self as fixture, State};
use atomos_desktop_testkit::wait::{drained_on, until_undrained_on};
use atomos_journal::entry::Entry;
use atomos_journal::message::microphones::MICROPHONES_UNREADABLE;
use atomos_journal::{Journal, Priority, Recorded, Recording};
use atomos_microphones::choice::Unavailable;
use atomos_microphones::server::{self, Error, Reading};
use atomos_microphones::{Found, Microphones};
use atomos_testkit::timeout::Timeout;

/// What the test process said to its journal, kept from before its first
/// entry: every test that can say one starts on [`on_context`], which
/// gives the process's journal this place first.
#[derive(Debug, Clone, Default)]
struct Heard(Arc<Mutex<Recording>>);

impl Journal for Heard {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(entry);
    }
}

/// The process's journal, given its place once.
static HEARD: LazyLock<Heard> = LazyLock::new(|| {
    let heard = Heard::default();
    assert!(
        atomos_journal::say_to(heard.clone()),
        "the process's journal was made before the tests gave it its place"
    );
    heard
});

/// The entries said of a device that cannot be read, in order.
fn unreadable_said() -> Vec<Recorded> {
    HEARD
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .of(&MICROPHONES_UNREADABLE)
        .into_iter()
        .cloned()
        .collect()
}

/// `body` on a main context of its own, the thread's default.
fn on_context(body: impl FnOnce(&glib::MainContext)) {
    LazyLock::force(&HEARD);
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| body(&context))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// A scratch directory, and the socket's place in it.
fn place() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("a directory");
    let socket = directory.path().join("pulse").join("native");
    (directory, socket)
}

/// The fixture's sources by the names they are shown by, each with its
/// server's name, the monitor by its description.
fn shown(found: &[Found]) -> Vec<(String, bool)> {
    found
        .iter()
        .filter(|source| !source.monitor)
        .map(|source| (source.label.clone(), source.default))
        .collect()
}

#[test]
fn each_source_is_shown_by_its_active_port_as_settings_shows_it() {
    // Requirement: the coordinator's ruling on finding 3 of the soundnames
    // review: one entry for each source, named by its active port through
    // the one shared function, the name following as the port changes.
    // Technique: the desktop's fixture, then the laptop's microphone moved
    // to its other port. Oracle: `atomos_desktop_testkit::sound::shown`,
    // the names the settings daemon, the shell and Settings are held to.
    let reading = Reading {
        defaults: fixture::laptop_with_headset().defaults,
        sources: fixture::laptop_with_headset().inputs,
        cards: fixture::laptop_with_headset().cards,
    };
    let found = Found::of(&reading);
    let expected: Vec<(String, bool)> = fixture::shown(State::Half)
        .inputs
        .iter()
        .map(|(key, name)| {
            (
                (*name).to_owned(),
                *key == fixture::shown(State::Half).input,
            )
        })
        .collect();
    assert_eq!(shown(&found), expected);
    let monitor = found
        .iter()
        .find(|source| source.monitor)
        .expect("the monitor");
    assert_eq!(
        monitor.label, monitor.description,
        "a monitor by its description"
    );
    assert!(found.iter().all(|source| source.channels.is_some()));
    // Every entry, one for each source: one source of two ports usable is
    // one entry, by its active port.
    let mut two_ports = reading.clone();
    for port in two_ports
        .sources
        .iter_mut()
        .flat_map(|source| source.ports.iter_mut())
    {
        port.available = atomos_pulseaudio::Availability::Yes;
    }
    assert_eq!(Found::of(&two_ports).len(), reading.sources.len());
    assert_eq!(
        shown(&Found::of(&two_ports)),
        shown(&found),
        "by the active port"
    );
}

#[test]
fn the_microphones_follow_the_server_and_the_name_follows_the_port() {
    // Requirement: the coordinator's ruling on finding 3 of the soundnames
    // review. Technique: state transition: started twice, read, the port
    // moved by another client, stopped. Oracle: the fixture's names; the
    // fake server's own record of its clients.
    on_context(|context| {
        let (_directory, socket) = place();
        let machine = fixture::laptop_with_headset();
        let sound = Sound::start(&socket, Graph::of(&machine)).expect("the server");
        let microphones = Microphones::new();
        assert!(!microphones.listed());
        microphones.start(socket.clone());
        microphones.start(socket.clone());
        until_undrained_on(context, "the sources", || microphones.listed());
        assert_eq!(microphones.unavailable(), None);
        let names = |microphones: &Microphones| shown(&microphones.found());
        assert_eq!(
            names(&microphones),
            [
                (fixture::MICROPHONE_NAME.to_owned(), true),
                (fixture::HEADSET_MICROPHONE_NAME.to_owned(), false)
            ]
        );
        // Offered by the names they are shown by, and chosen by them.
        let (listed, place) = microphones.items("", "", |message| message.identifier.to_owned());
        assert_eq!(place, 0, "the default chosen");
        let mut offered: Vec<&str> = listed
            .iter()
            .skip(1)
            .map(|item| item.label.as_str())
            .collect();
        offered.sort_unstable();
        let mut expected = [fixture::MICROPHONE_NAME, fixture::HEADSET_MICROPHONE_NAME];
        expected.sort_unstable();
        assert_eq!(offered, expected);
        assert!(
            listed
                .iter()
                .skip(1)
                .all(|item| item.description == item.label),
            "chosen by the name shown"
        );
        // Settings moves the laptop's microphone to its other port.
        let laptop = machine.inputs.first().map(|source| source.name.clone());
        sound.change(|graph| {
            for source in &mut graph.inputs {
                if Some(&source.name) == laptop.as_ref() {
                    source.port = source.ports.get(1).map(|port| port.name.clone());
                }
            }
        });
        // The port is the machine's "Microphone", which the headset's port
        // is called too: named with its card, as Settings names it.
        until_undrained_on(context, "the port's name", || {
            names(&microphones).first().map(|(name, _)| name.as_str())
                == Some("Microphone \u{2013} Built-in Audio")
        });
        assert_eq!(sound.clients(), 1, "one connection, started twice");
        microphones.stop();
        drop(microphones);
        // The connection is closed as the main loop next runs.
        drained_on(context);
        assert!(
            sound.let_go(Timeout::Answer.duration()),
            "the connection closed"
        );
    });
}

#[test]
fn a_recording_captures_the_chosen_source_and_each_change_is_said_once() {
    // Requirement: decision 0143 (the chosen source where it is connected,
    // else the default) over the server followed. Technique: state
    // transition: unread, read, the same list again. Oracle: the
    // fixture's sources and their channels; the signal counted.
    on_context(|context| {
        let (_directory, socket) = place();
        let machine = fixture::laptop_with_headset();
        let _sound = Sound::start(&socket, Graph::of(&machine)).expect("the server");
        let microphones = Microphones::new();
        let changes = std::rc::Rc::new(std::cell::Cell::new(0));
        microphones.connect_changed({
            let changes = changes.clone();
            move |_| changes.set(changes.get() + 1)
        });
        let headset = fixture::HEADSET_MICROPHONE;
        let unread = microphones.capture(headset);
        assert_eq!(
            (unread.device.as_deref(), unread.channels, unread.missing),
            (Some(headset), None, false),
            "unread, the chosen one is asked for by its name"
        );
        microphones.start(socket.clone());
        until_undrained_on(context, "the sources", || microphones.listed());
        assert_eq!(changes.get(), 1, "the reading said once");
        let channels = |name: &str| {
            machine
                .inputs
                .iter()
                .find(|source| source.name == name)
                .and_then(|source| u32::try_from(source.volumes.len()).ok())
        };
        let chosen = microphones.capture(headset);
        assert_eq!(
            (chosen.device.as_deref(), chosen.channels, chosen.missing),
            (Some(headset), channels(headset), false)
        );
        let gone = microphones.capture("alsa_input.usb.unplugged");
        assert_eq!(
            (gone.device, gone.channels, gone.missing),
            (None, channels(fixture::MICROPHONE), true),
            "the default, with its channels, in place of one not connected"
        );
        // The same list again says nothing.
        microphones.set_found(microphones.found());
        drained_on(context);
        assert_eq!(changes.get(), 1);
        microphones.stop();
    });
    // The session's server listens in the person's runtime directory.
    assert_eq!(
        atomos_microphones::socket(),
        glib::user_runtime_dir().join("pulse").join("native")
    );
}

#[test]
fn a_server_that_cannot_be_followed_makes_the_microphones_unlistable() {
    // Requirement: decision 0266, amended: a sound server that cannot be
    // reached, refuses the client or goes is said, and no recording is
    // offered. Technique: partition (no socket; a server that refuses the
    // client; one that ends the connection once read). Oracle: the
    // choice's reason, no sound server.
    on_context(|context| {
        let (_directory, socket) = place();
        let absent = Microphones::new();
        absent.start(socket.clone());
        until_undrained_on(context, "no server said", || absent.unavailable().is_some());
        assert_eq!(absent.unavailable(), Some(Unavailable::NoSoundServer));
        let refusing = Graph {
            denying: true,
            ..Graph::of(&fixture::laptop_with_headset())
        };
        let sound = Sound::start(&socket, refusing).expect("the server");
        let refused = Microphones::new();
        refused.start(socket.clone());
        until_undrained_on(context, "the refusal said", || {
            refused.unavailable().is_some()
        });
        assert!(!refused.listed());
        // Started anew: the server answers now, and ends the connection.
        sound.change(|graph| graph.denying = false);
        refused.stop();
        refused.start(socket.clone());
        until_undrained_on(context, "the sources", || refused.listed());
        assert_eq!(refused.unavailable(), None);
        sound.end();
        until_undrained_on(context, "the end said", || refused.unavailable().is_some());
    });
}

#[test]
fn a_server_that_breaks_the_protocol_or_does_not_answer_is_left() {
    // Requirement: decision 0266, amended; every request answered within a
    // bound. Technique: partition (a server whose answers break the
    // protocol; one that floods events, read again and again; one that
    // answers nothing). Oracle: the reader's error, by kind. A packet
    // whose frame breaks the protocol ends the connection, as no next
    // packet can be found after it; a reply that came whole but holds a
    // device that cannot be read does not (the next test).
    on_context(|context| {
        let ended = |graph: Graph| {
            let (_directory, socket) = place();
            let _sound = Sound::start(&socket, graph).expect("the server");
            let readings = std::cell::Cell::new(0);
            let error = context.block_on(server::followed(&socket, |_| {
                readings.set(readings.get() + 1);
            }));
            (error, readings.get())
        };
        let garbling = Graph {
            garbling: true,
            ..Graph::laptop()
        };
        assert!(matches!(ended(garbling), (Error::Protocol(_), 0)));
        let started = Instant::now();
        let silent = Graph {
            silent: true,
            ..Graph::laptop()
        };
        assert!(matches!(ended(silent), (Error::Silent(_), 0)));
        assert!(started.elapsed() >= server::ANSWER);
        // A server that sends events without end: each reading is read
        // again, until it ends the session.
        let (_directory, socket) = place();
        let flooding = Graph {
            flooding: true,
            ..Graph::laptop()
        };
        let sound = Sound::start(&socket, flooding).expect("the server");
        let microphones = Microphones::new();
        microphones.start(socket.clone());
        until_undrained_on(context, "a reading", || microphones.listed());
        sound.end();
        until_undrained_on(context, "the end", || microphones.unavailable().is_some());
    });
}

#[test]
fn a_device_that_cannot_be_read_leaves_the_microphones_followed() {
    // Requirement: the norms round 26, finding 1: one device of any
    // program described with a byte that is no UTF-8 ends nothing; it is
    // said once with its cause, the list stays as last read, and the
    // microphones are listed again once it goes, without a restart.
    // Technique: state transition over the fake server: the fixture read,
    // a source described with 0xff added, the default moved while it is
    // there, the source taken away; then a server that has one before the
    // first reading, of no microphone read. Oracle: the choice's reason;
    // the journal's entries of the catalogue's message and their cause;
    // the fake server's own count of its clients -- one connection each.
    on_context(|context| {
        let odd = Node::stereo("virtual.odd", "Odd Source", 100, "analog-input-mic");
        let (_directory, socket) = place();
        let machine = fixture::laptop_with_headset();
        let sound = Sound::start(&socket, Graph::of(&machine)).expect("the server");
        let microphones = Microphones::new();
        microphones.start(socket.clone());
        until_undrained_on(context, "the sources", || microphones.listed());
        let read = microphones.found();
        let default = |microphones: &Microphones| {
            microphones
                .found()
                .into_iter()
                .find(|source| source.default)
                .map(|source| source.name)
        };
        assert_eq!(default(&microphones).as_deref(), Some(fixture::MICROPHONE));
        sound.change(|graph| graph.unreadable.push(odd.clone()));
        until_undrained_on(context, "the device said", || !unreadable_said().is_empty());
        let said = unreadable_said();
        let entry = said.first().expect("the entry");
        assert_eq!(entry.priority, Priority::Warning);
        assert!(
            entry.text.starts_with(
                "the microphones cannot be read anew, those read last kept: \
                 a source of the sound server's cannot be read: the string at byte "
            ) && entry.text.ends_with(" is not ended UTF-8"),
            "{}",
            entry.text
        );
        // The list as it was read, a microphone among it: Record stays.
        assert_eq!(microphones.found(), read);
        assert!(microphones.listed());
        assert_eq!(microphones.unavailable(), None);
        // A change while the device is there reads nothing anew, and says
        // nothing more; the change is read once the device has gone.
        sound.change(|graph| graph.input = Some(fixture::HEADSET_MICROPHONE.to_owned()));
        sound.change(|graph| graph.unreadable.clear());
        until_undrained_on(context, "the sources read anew", || {
            default(&microphones).as_deref() == Some(fixture::HEADSET_MICROPHONE)
        });
        assert_eq!(microphones.unavailable(), None);
        assert_eq!(unreadable_said().len(), 1, "said once");
        assert_eq!(sound.clients(), 1, "followed on the one connection");
        microphones.stop();

        // One there before the first reading: none read is a microphone,
        // and the reason is the device, not the server.
        let (_directory, socket) = place();
        let graph = Graph {
            unreadable: vec![odd],
            ..Graph::of(&machine)
        };
        let sound = Sound::start(&socket, graph).expect("the server");
        let first = Microphones::new();
        first.start(socket.clone());
        until_undrained_on(context, "the device's reason", || {
            first.unavailable().is_some()
        });
        assert_eq!(first.unavailable(), Some(Unavailable::UnreadableDevice));
        assert!(!first.listed());
        assert_eq!(unreadable_said().len(), 2, "said by the second start");
        sound.change(|graph| graph.unreadable.clear());
        until_undrained_on(context, "the sources", || first.listed());
        assert_eq!(first.unavailable(), None);
        assert_eq!(shown(&first.found()), shown(&read));
        assert_eq!(sound.clients(), 1, "no start anew");
        first.stop();
    });
}
