// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound page as a person and a screen reader meet it, fed by
//! PipeWire's own `PulseAudio` server, the test's daemon ([`Daemon`]): the
//! output and input devices and their volumes, a device that comes and
//! goes, a choice, a volume and a muting asked of the server, a change it
//! refuses said, a server with no devices, a server that is not there
//! or goes, one that refuses the account and one that does not answer.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::sound::{self as fixture, server::Graph, server::Sound as Played};
use atomos_journal::Priority;
use atomos_pulseaudio::{self as pulse, DESCRIPTOR};
use atomos_system_settings::page::Page;
use atomos_system_settings::sources::Sources;
use atomos_system_settings::window::Window;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::sound::{self, actions};
use atomos_system_settings_model::text::Text;
use atomos_system_settings_model::view::{Group, Kind, Row, View};
use atomos_testkit::timeout::Timeout;

use super::daemon::{Daemon, MICROPHONE, SPEAKERS};
use super::pages::{SHORT, fed};
use super::{
    act, descendants, drained, drawn_and_named, nowhere, scratch, texts, until, window_on,
};

/// The tests of this module.
pub(crate) fn sound_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_sound_page_shows_the_devices_and_their_volumes",
            devices,
        ),
        Test::new(
            "a_device_that_comes_and_goes_is_listed_while_it_is_there",
            coming_and_going,
        ),
        Test::new(
            "a_chosen_device_volume_and_muting_are_taken_and_a_refused_change_said",
            changed,
        ),
        Test::new("a_server_without_devices_says_so", without_devices),
        Test::new(
            "a_sound_server_that_is_not_there_or_goes_is_said",
            server_absent,
        ),
        Test::new(
            "a_sound_server_that_refuses_the_account_is_said_so",
            server_denying,
        ),
        Test::new(
            "a_sound_server_that_does_not_answer_is_said_so",
            server_silent,
        ),
        Test::new(
            "a_sound_server_that_falls_silent_once_open_is_said_not_to_answer",
            server_falling_silent,
        ),
        Test::new(
            "a_sound_server_that_hangs_under_a_change_is_said_not_to_answer_and_then_followed",
            server_halted,
        ),
        Test::new(
            "a_sound_server_that_breaks_the_protocol_is_said_not_to_answer",
            server_breaking,
        ),
        Test::new(
            "the_mute_button_mutes_a_device_not_muted_and_unmutes_a_muted_one",
            pressed,
        ),
        Test::new(
            "one_device_is_named_and_drawn_as_the_quick_settings_show_it",
            as_the_quick_settings,
        ),
        Test::new(
            "a_volume_the_server_refuses_is_put_back_once_the_scale_is_let_be",
            volume_refused,
        ),
    ]
}

/// Sources whose sound server is `daemon`'s.
fn served_by(directory: &tempfile::TempDir, daemon: &Daemon) -> Sources {
    let mut sources = nowhere(directory.path());
    sources.sound = daemon.socket();
    sources
}

/// The kind of the row `key` of the group `group` of the Sound page.
fn row(window: &Window, group: &str, key: &str) -> Option<Kind> {
    window
        .page(Panel::Sound)
        .and_then(|page| page.view().row(group, key).map(|row| row.kind.clone()))
}

/// The page shows the server's state: the defaults chosen, their
/// volumes, the monitor no input.
fn devices() {
    let daemon = Daemon::started();
    let directory = scratch("sources-");
    let window = window_on(served_by(&directory, &daemon));
    let page = fed(&window, Panel::Sound);
    until("the devices are shown", || {
        texts(&page).iter().any(|text| text == "Test Speakers")
    });
    let shown = texts(&page);
    assert!(
        shown.iter().any(|text| text == "Test Microphone"),
        "{shown:?}"
    );
    assert!(
        matches!(
            row(&window, "output", "volume"),
            Some(Kind::Volume { target, level: 100, muted: false, .. }) if target == SPEAKERS
        ),
        "{:?}",
        row(&window, "output", "volume")
    );
    let Some(Kind::Choices {
        entries, active, ..
    }) = row(&window, "input", "device")
    else {
        panic!("no input device");
    };
    assert_eq!(active, MICROPHONE);
    assert_eq!(entries.len(), 1, "the monitor is no input: {entries:?}");
    let scales: Vec<gtk::Scale> = descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Scale>().ok())
        .collect();
    // The output's volume and balance -- a stereo sink leans left and
    // right, not back and forth -- and the input's volume.
    assert_eq!(scales.len(), 3);
    assert!((scales[0].value() - 100.0).abs() < f64::EPSILON);
    assert!(scales[1].value().abs() < f64::EPSILON, "balanced");
    assert!(
        shown.iter().any(|text| text == "No Sound Playing"),
        "{shown:?}"
    );
    drawn_and_named(&window, "sound");
    window.destroy();
}

/// A device that comes is listed, and gone once it goes.
fn coming_and_going() {
    let daemon = Daemon::started();
    let directory = scratch("sources-");
    let window = window_on(served_by(&directory, &daemon));
    fed(&window, Panel::Sound);
    let listed = |window: &Window| match row(window, "output", "device") {
        Some(Kind::Choices { entries, .. }) => entries.len(),
        _ => 0,
    };
    until("the speakers are listed", || listed(&window) == 1);
    let headphones = daemon.sink("atomos_test_headphones", "Test Headphones");
    until("the headphones are listed", || listed(&window) == 2);
    let combo: adw::ComboRow = descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ComboRow>().ok())
        .unwrap_or_else(|| panic!("no device row"));
    assert_eq!(
        combo.model().map(|model| model.n_items()),
        Some(2),
        "the row is drawn anew with the new device"
    );
    drop(headphones);
    until("the headphones are gone", || listed(&window) == 1);
    window.destroy();
}

/// A device chosen, a volume set and a muting toggled are each asked of
/// the server, which takes them: nothing is refused. A change it refuses
/// is said in a toast and warned of in the journal.
fn changed() {
    let daemon = Daemon::started();
    let directory = scratch("sources-");
    let window = window_on(served_by(&directory, &daemon));
    let page = fed(&window, Panel::Sound);
    until("the devices are shown", || {
        texts(&page).iter().any(|text| text == "Test Speakers")
    });
    let headphones = daemon.sink("atomos_test_headphones", "Test Headphones");
    until(
        "the headphones are listed",
        || matches!(row(&window, "output", "device"), Some(Kind::Choices { entries, .. }) if entries.len() == 2),
    );
    let combo: adw::ComboRow = descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ComboRow>().ok())
        .unwrap_or_else(|| panic!("no device row"));
    // A person chooses the headphones, moves the scale and mutes.
    combo.set_selected(1);
    let scale: gtk::Scale = descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Scale>().ok())
        .unwrap_or_else(|| panic!("no scale"));
    scale.set_value(40.0);
    let mute: gtk::Button = descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| {
            button
                .icon_name()
                .is_some_and(|icon| icon.starts_with("audio-volume-"))
        })
        .unwrap_or_else(|| panic!("no mute button"));
    assert_eq!(mute.tooltip_text().as_deref(), Some("Mute"));
    mute.emit_clicked();
    act(
        &page,
        actions::INPUT_VOLUME,
        Some(&(MICROPHONE, 30_u32).to_variant()),
    );
    act(&page, actions::INPUT, Some(&MICROPHONE.to_variant()));
    act(
        &page,
        actions::INPUT_MUTE,
        Some(&(MICROPHONE, false).to_variant()),
    );
    // Last, a change the server refuses -- a device it does not have. The
    // server answers in order: once its refusal is said, every request
    // before it was answered, and none of them was refused.
    act(
        &page,
        actions::OUTPUT_MUTE,
        Some(&("atomos_test_nowhere", true).to_variant()),
    );
    let refusals = || {
        texts(&window)
            .iter()
            .filter(|text| *text == "The setting could not be changed")
            .count()
    };
    until("the refusal is said", || refusals() > 0);
    assert_eq!(refusals(), 1, "only the last change was refused");
    let failure = journal::awaited(Sought::Failure("a setting could not be changed"));
    assert_eq!(failure.priority, Priority::Warning);
    // The page shows the server's word again: without a session manager,
    // which would make the chosen device the default, the server's
    // default stays the speakers.
    until("the server's default is shown again", || {
        combo.selected() == 0
    });
    drop(headphones);
    window.destroy();
}

/// A server without devices: each direction says it has none.
fn without_devices() {
    let daemon = Daemon::without_devices();
    let directory = scratch("sources-");
    let window = window_on(served_by(&directory, &daemon));
    let page = fed(&window, Panel::Sound);
    until("the page says there are no devices", || {
        let shown = texts(&page);
        shown.iter().any(|text| text == "No Output Devices")
            && shown.iter().any(|text| text == "No Input Devices")
    });
    window.destroy();
}

/// A server that is not there, its socket gone with it: the page says it
/// does not answer, and its feed ends. A page opened once the server is
/// back shows its devices; the server then goes away, which ends the
/// connection: the page connects again at once, finds no socket, and says
/// the server does not answer (decision 0217 as amended 2026-12-24). The
/// journal notes the server away each time the page comes to say so.
fn server_absent() {
    let mut daemon = Daemon::started();
    daemon.stop();
    let directory = scratch("sources-");
    let window = window_on(served_by(&directory, &daemon));
    let page = fed(&window, Panel::Sound);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer."),
        "{:?}",
        texts(&page)
    );
    let absent = journal::awaited(Sought::Failure(
        "the service of the page sound could not be followed: the sound server could not be followed: \
         the sound server's socket failed",
    ));
    assert_eq!(absent.priority, Priority::Notice);
    window.destroy();
    daemon.resume();
    let window = window_on(served_by(&directory, &daemon));
    let page = fed(&window, Panel::Sound);
    until("the devices are shown once the server is back", || {
        texts(&page).iter().any(|text| text == "Test Speakers")
    });
    // The server goes away: said gone again, an entry after those said
    // before it went.
    journal::passed_over();
    daemon.stop();
    until("the server's going is said", || {
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer.")
    });
    let gone = journal::awaited(Sought::Failure(
        "the service of the page sound could not be followed",
    ));
    assert_eq!(gone.priority, Priority::Notice);
    window.destroy();
}

/// A packet of `words`, each a 32-bit number, as a server writes one.
pub(super) fn packet(words: &[u32]) -> Vec<u8> {
    let mut values = Vec::new();
    for word in words {
        values.push(b'L');
        values.extend_from_slice(&word.to_be_bytes());
    }
    let mut packet = Vec::new();
    for word in [u32::try_from(values.len()).unwrap_or(0), u32::MAX, 0, 0, 0] {
        packet.extend_from_slice(&word.to_be_bytes());
    }
    packet.extend_from_slice(&values);
    packet
}

/// A reply to `tag`, of `words`.
pub(super) fn answer_to(tag: u32, words: &[u32]) -> Vec<u8> {
    packet(&[[pulse::command::REPLY, tag].as_slice(), words].concat())
}

/// What a server of the test's own answers a request of a command and a
/// tag: the packets it writes.
type Answer = fn(u32, u32) -> Vec<Vec<u8>>;

/// A server of the test's own: each packet the client sends answered with
/// the packets `answer` gives for its command and tag, until the client
/// ends the connection.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn scripted(
    answer: fn(u32, u32) -> Vec<Vec<u8>>,
) -> (
    atomos_testkit::shallow::Directory,
    std::thread::JoinHandle<()>,
) {
    let place = atomos_testkit::shallow::directory("pulse")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let listener = UnixListener::bind(place.path().join("native"))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let server = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        loop {
            let mut descriptor = [0; DESCRIPTOR];
            if stream.read_exact(&mut descriptor).is_err() {
                return;
            }
            let mut payload = vec![0; pulse::length(&descriptor).unwrap_or(0)];
            if stream.read_exact(&mut payload).is_err() || payload.len() < 10 {
                return;
            }
            // A request: its command and its tag, each a tagged number.
            let word = |at: usize| {
                u32::from_be_bytes([
                    payload[at],
                    payload[at + 1],
                    payload[at + 2],
                    payload[at + 3],
                ])
            };
            for answered in answer(word(1), word(6)) {
                if stream.write_all(&answered).is_err() {
                    return;
                }
            }
        }
    });
    (place, server)
}

/// The Sound page of a window whose sound server is the one at `place`.
fn page_of(
    place: &atomos_testkit::shallow::Directory,
    answer: std::time::Duration,
) -> (Window, Page, tempfile::TempDir) {
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.sound = place.path().join("native");
    sources.answer = answer;
    let window = window_on(sources);
    let page = fed(&window, Panel::Sound);
    (window, page, directory)
}

/// A server that breaks the protocol: a reply of another tag while the
/// connection opens, an error answering the state's query -- after
/// packets the page does not know, which it passes over -- a reply it
/// cannot read, a reply of nothing it asked, and a connection reset. Each ends the connection, and the page says that the
/// server does not answer, which the journal notes.
fn server_breaking() {
    let answers: [Answer; 4] = [
        |_, tag| vec![answer_to(tag + 7, &[pulse::VERSION])],
        |command, tag| match command {
            // A packet the page does not know before each answer, which it
            // passes over.
            pulse::command::AUTH => {
                [vec![packet(&[99, pulse::INVALID])], opened(command, tag)].concat()
            }
            pulse::command::GET_SERVER_INFO => {
                vec![
                    packet(&[99, pulse::INVALID]),
                    packet(&[pulse::command::ERROR, tag, 5]),
                ]
            }
            _ => opened(command, tag),
        },
        |command, tag| match command {
            pulse::command::GET_SERVER_INFO => vec![answer_to(tag, &[1])],
            _ => opened(command, tag),
        },
        |command, tag| match command {
            pulse::command::GET_SERVER_INFO => vec![answer_to(tag + 100, &[])],
            _ => opened(command, tag),
        },
    ];
    // What each server's breach is said as, in the order of the servers.
    let said = [
        Sought::Text(
            "the service of the page sound could not be followed: the sound server could not be followed: \
             the sound server answered tag 7, not the command waited for",
        ),
        Sought::Text(
            "the service of the page sound could not be followed: the sound server could not be followed: \
             the sound server answered error 5",
        ),
        Sought::Failure(
            "the service of the page sound could not be followed: the sound server could not be followed: \
             the sound server's packet breaks the protocol",
        ),
        Sought::Text(
            "the service of the page sound could not be followed: the sound server could not be followed: \
             the sound server answered tag 103, not the command waited for",
        ),
        Sought::Failure(
            "the service of the page sound could not be followed: the sound server could not be followed: \
             the sound server's socket failed",
        ),
    ];
    let servers = answers.into_iter().map(scripted).chain([resetting()]);
    for ((place, server), breach) in servers.zip(said) {
        let (window, page, _directory) = page_of(&place, Timeout::Answer.duration());
        until("the broken server is said not to answer", || {
            texts(&page)
                .iter()
                .any(|text| text == "The service that owns this setting does not answer.")
        });
        let broken = journal::awaited(breach);
        assert_eq!(broken.priority, Priority::Notice);
        window.destroy();
        drained();
        drop(server);
    }
}

/// A server of the test's own that resets the connection: it closes it
/// with the client's first packet half read, which the kernel says to the
/// client as a reset (`ECONNRESET`), not as an end.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn resetting() -> (
    atomos_testkit::shallow::Directory,
    std::thread::JoinHandle<()>,
) {
    let place = atomos_testkit::shallow::directory("pulse")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let listener = UnixListener::bind(place.path().join("native"))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.read_exact(&mut [0; DESCRIPTOR]);
        }
    });
    (place, server)
}

/// What a server answers as the connection opens: the version, the
/// client's index, the subscription taken; nothing else.
fn opened(command: u32, tag: u32) -> Vec<Vec<u8>> {
    match command {
        pulse::command::AUTH => vec![answer_to(tag, &[pulse::VERSION])],
        pulse::command::SET_CLIENT_NAME => vec![answer_to(tag, &[1])],
        pulse::command::SUBSCRIBE => vec![answer_to(tag, &[])],
        _ => Vec::new(),
    }
}

/// A server that refuses this client: the page says it does not let this
/// account read it, and the journal notes it.
fn server_denying() {
    let (place, server) =
        scripted(|_, tag| vec![packet(&[pulse::command::ERROR, tag, pulse::ACCESS])]);
    let (window, page, _directory) = page_of(&place, Timeout::Answer.duration());
    assert!(
        texts(&page)
            .iter()
            .any(|text| text
                == "The service that owns this setting does not let this account read it."),
        "{:?}",
        texts(&page)
    );
    let denied = journal::awaited(Sought::Text(
        "the service of the page sound could not be followed: the sound server could not be followed: \
         the sound server answered error 1",
    ));
    assert_eq!(denied.priority, Priority::Notice);
    window.destroy();
    drained();
    drop(server);
}

/// A server that takes the connection and never answers: the page says it
/// does not answer, once the deadline has passed, and the journal notes it.
fn server_silent() {
    let (place, server) = scripted(|_, _| Vec::new());
    let (window, page, _directory) = page_of(&place, SHORT);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer."),
        "{:?}",
        texts(&page)
    );
    let silent = journal::awaited(Sought::Text(
        "the service of the page sound could not be followed: the sound server could not be followed: \
         the sound server did not answer within 200ms",
    ));
    assert_eq!(silent.priority, Priority::Notice);
    window.destroy();
    drained();
    drop(server);
}

/// A server that opens the connection and then answers nothing: the
/// state's queries go unanswered, and the page says that the server does
/// not answer once the deadline has passed, as the journal notes.
fn server_falling_silent() {
    let (place, server) = scripted(opened);
    let (window, page, _directory) = page_of(&place, SHORT);
    until("the silent server is said not to answer", || {
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer.")
    });
    let silent = journal::awaited(Sought::Text(
        "the service of the page sound could not be followed: the sound server could not be followed: \
         the sound server did not answer within 200ms",
    ));
    assert_eq!(silent.priority, Priority::Notice);
    window.destroy();
    drained();
    drop(server);
}

/// A server that hangs -- halted, its socket still taking what is sent --
/// while the person mutes: the change goes unanswered, the page says that
/// the server does not answer once the deadline has passed, as the journal
/// notes, and it follows the server again once it goes on: the connection
/// that showed the devices ended, so the page connects again at once, and
/// its call waits in the halted server's queue until the server goes on,
/// within the deadline.
fn server_halted() {
    let daemon = Daemon::started();
    let directory = scratch("sources-");
    let mut sources = served_by(&directory, &daemon);
    // Room for the state's first reading on a loaded machine, and a
    // deadline the halted server passes well within the tests' bound.
    sources.answer = Timeout::Answer.duration() / 6;
    let window = window_on(sources);
    let page = fed(&window, Panel::Sound);
    until("the devices are shown", || {
        texts(&page).iter().any(|text| text == "Test Speakers")
    });
    daemon.halt();
    act(
        &page,
        actions::OUTPUT_MUTE,
        Some(&(SPEAKERS, true).to_variant()),
    );
    until("the hung server is said not to answer", || {
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer.")
    });
    let hung = journal::awaited(Sought::Text(
        "the service of the page sound could not be followed: the sound server could not be followed: \
         the sound server did not answer within 5s",
    ));
    assert_eq!(hung.priority, Priority::Notice);
    daemon.go_on();
    until("the devices are shown once the server goes on", || {
        texts(&page).iter().any(|text| text == "Test Speakers")
    });
    window.destroy();
}

/// The Sound page's volume row, shown at `level`, `muted` or not.
fn shown_at(level: u8, muted: bool) -> View {
    View {
        groups: vec![Group {
            key: "output",
            title: None,
            description: None,
            header: Vec::new(),
            rows: vec![
                Row::new(
                    "volume",
                    Text::of(sound::messages::OUTPUT_VOLUME),
                    Kind::Volume {
                        action: actions::OUTPUT_VOLUME,
                        mute: actions::OUTPUT_MUTE,
                        target: SPEAKERS.to_owned(),
                        level,
                        muted,
                    },
                )
                .with_icon(atomos_device_presentation::sound::icon(
                    pulse::Direction::Output.into(),
                    level,
                    muted,
                )),
            ],
        }],
        status: None,
    }
}

/// The volume's button, pressed, asks the desktop's one act of a volume's
/// button: a muted device unmuted, any other muted, a silent one too (the
/// coordinator's ruling on finding 4 of the soundnames review, where
/// upstream raised a silent one to a quarter); its tooltip what it does,
/// "Unmute" where muted and "Mute" else; its icon the desktop's one icon
/// of a volume, muted apart from silent.
fn pressed() {
    let page = Page::new(Panel::Sound, Sources::machine());
    let asked: std::rc::Rc<std::cell::RefCell<Vec<String>>> = std::rc::Rc::default();
    let group = gio::SimpleActionGroup::new();
    for (name, kind) in [("output-volume", "(su)"), ("output-mute", "(sb)")] {
        let action = gio::SimpleAction::new(
            name,
            Some(
                glib::VariantTy::new(kind)
                    .unwrap_or_else(|error| panic!("{}", super::said(&error))),
            ),
        );
        let asked = std::rc::Rc::clone(&asked);
        action.connect_activate(move |action, target| {
            asked.borrow_mut().push(format!(
                "{} {}",
                action.name(),
                target.map_or_default(|target| target.print(false).to_string())
            ));
        });
        group.add_action(&action);
    }
    page.insert_action_group(actions::GROUP, Some(&group));
    let window = gtk::Window::builder().child(&page).build();
    window.present();
    for (level, muted, tooltip, icon, expected) in [
        (
            0,
            true,
            "Unmute",
            "audio-volume-muted-symbolic",
            "output-mute ('atomos_test_speakers', false)",
        ),
        (
            0,
            false,
            "Mute",
            "audio-volume-low-symbolic",
            "output-mute ('atomos_test_speakers', true)",
        ),
        (
            40,
            false,
            "Mute",
            "audio-volume-medium-symbolic",
            "output-mute ('atomos_test_speakers', true)",
        ),
    ] {
        page.show(shown_at(level, muted));
        drained();
        let button: gtk::Button = descendants(page.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
            .find(|button| {
                button
                    .icon_name()
                    .is_some_and(|name| name.starts_with("audio-volume-"))
            })
            .unwrap_or_else(|| panic!("no mute button"));
        assert_eq!(button.icon_name().as_deref(), Some(icon));
        assert_eq!(button.tooltip_text().as_deref(), Some(tooltip));
        button.emit_clicked();
        assert_eq!(asked.borrow_mut().pop().as_deref(), Some(expected));
    }
    window.destroy();
}

/// The desktop's sound fixture -- the laptop and its headset as PipeWire's
/// server describes them -- served over the protocol by the desktop's one
/// played server and read by the page's own connection, in each of its
/// three states and in English and German: each entry by the name the
/// quick settings give it, the one in use chosen, the volume's button by
/// the desktop's one icon -- the lowest level's at an unmuted nought --,
/// and the devices' rows by the desktop's nouns (clarity round 3, root D1;
/// the soundnames review, finding 6). Technique: equivalence over both
/// languages and the three states. Oracle:
/// `atomos_desktop_testkit::sound::shown`, written out by hand, which the
/// settings daemon's publishing and the shell's quick settings are held to
/// too (`the_daemon_publishes_the_desktop_s_fixture_as_every_reader_shows_it`,
/// `quick_settings::the_fixture_is_shown_in_each_state_as_the_daemon_publishes_it`).
fn as_the_quick_settings() {
    let entries = |view: &View, group: &str| match view.row(group, "device").map(|row| &row.kind) {
        Some(Kind::Choices {
            entries, active, ..
        }) => Some((
            entries
                .iter()
                .map(|entry| (entry.name.clone(), entry.label.clone()))
                .collect::<Vec<_>>(),
            active.clone(),
        )),
        _ => None,
    };
    let owned = |listed: &[(&str, &str)]| -> Vec<(String, String)> {
        listed
            .iter()
            .map(|(key, name)| ((*key).to_owned(), (*name).to_owned()))
            .collect()
    };
    let po = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po");
    let compiled = atomos_desktop_testkit::translations::compiled(
        &po,
        atomos_system_settings::messages::DOMAIN,
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    for (language, nouns) in [
        (None, ["Output", "Output Device", "Input", "Input Device"]),
        (
            Some(compiled.path()),
            [
                "Ausgabe",
                "Ausgabeger\u{e4}t",
                "Eingabe",
                "Eingabeger\u{e4}t",
            ],
        ),
    ] {
        if let Some(path) = language {
            atomos_system_settings::application::PROGRAM.translate_from(path);
        }
        for state in fixture::State::ALL {
            let shown = fixture::shown(state);
            let directory = scratch("fixture-");
            let place = directory.path().join("pulse/native");
            let _server = Played::start(&place, Graph::of(&fixture::laptop_at(state)))
                .expect("the sound server");
            let mut sources = nowhere(directory.path());
            sources.sound = place;
            let window = window_on(sources);
            let page = fed(&window, Panel::Sound);
            until("the fixture is shown", || {
                entries(&page.view(), "output").is_some()
                    && entries(&page.view(), "input").is_some()
            });
            let view = page.view();
            assert_eq!(
                entries(&view, "output"),
                Some((owned(&shown.outputs), shown.output.to_owned())),
                "{state:?}"
            );
            assert_eq!(
                entries(&view, "input"),
                Some((owned(&shown.inputs), shown.input.to_owned())),
                "{state:?}"
            );
            let words = texts(&page);
            for text in nouns.iter().chain(&[shown.outputs[0].1, shown.inputs[0].1]) {
                assert!(words.iter().any(|word| word == text), "{text}: {words:?}");
            }
            let buttons: Vec<String> = descendants(page.upcast_ref())
                .into_iter()
                .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
                .filter_map(|button| button.icon_name())
                .map(|name| name.to_string())
                .filter(|name| name.starts_with("audio-volume-"))
                .collect();
            assert_eq!(buttons, [shown.output_icon], "{state:?}");
            window.destroy();
        }
    }
    atomos_system_settings::application::PROGRAM.translate_from(std::path::Path::new(
        atomos_desktop_kit::program::LOCALE_DIRECTORY,
    ));
}

/// A volume the server refuses: the page shows the level in force again as
/// the refusal comes, within `page::MOVED` of the person's move, which the
/// scale holds back while the pointer may still be on it, and shows once
/// the person has let it be.
fn volume_refused() {
    let page = Page::new(Panel::Sound, Sources::machine());
    let group = gio::SimpleActionGroup::new();
    group.add_action(&gio::SimpleAction::new(
        "output-volume",
        Some(
            glib::VariantTy::new("(su)").unwrap_or_else(|error| panic!("{}", super::said(&error))),
        ),
    ));
    page.insert_action_group(actions::GROUP, Some(&group));
    let window = gtk::Window::builder().child(&page).build();
    window.present();
    page.show(shown_at(40, false));
    drained();
    let scale: gtk::Scale = descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Scale>().ok())
        .unwrap_or_else(|| panic!("no scale"));
    scale.set_value(70.0);
    page.show(shown_at(40, false));
    assert!(
        (scale.value() - 70.0).abs() < f64::EPSILON,
        "the scale moved under the pointer"
    );
    until("the level in force is shown again", || {
        (scale.value() - 40.0).abs() < f64::EPSILON
    });
    window.destroy();
}
