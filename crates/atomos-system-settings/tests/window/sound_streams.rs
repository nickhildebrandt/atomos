// SPDX-License-Identifier: GPL-3.0-or-later

//! The rest of the Sound page (roadmap M22.137) as a person and a screen
//! reader meet it: the meters in the groups' headers and the speaker
//! test's button, the balance, fade and subwoofer sliders, the speaker
//! test's dialog, and against PipeWire's own `PulseAudio` server, the
//! test's daemon ([`Daemon`]), the page's own streams -- its meters and the
//! test's sound -- opened on the devices shown, and an application's
//! stream listed with its volume and its muting taken.

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_pulseaudio::channels::Position;
use atomos_pulseaudio::{self as pulse, DESCRIPTOR, Direction};
use atomos_system_settings::page::{Page, SMOOTHING};
use atomos_system_settings::sources::Sources;
use atomos_system_settings::speaker_test;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::sound::{self, PLAN, actions};
use atomos_system_settings_model::text::Text;
use atomos_system_settings_model::view::{Group, Header, Kind, Row, View};

use super::daemon::{Daemon, SPEAKERS};
use super::pages::{SHORT, fed};
use super::sound::{answer_to, packet};
use super::{act, descendants, drained, nowhere, scratch, texts, until, window_on};

/// The tests of this module.
pub(crate) fn sound_streams_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_meter_shows_its_device_s_peaks_smoothed_and_the_test_button_opens_the_test",
            metered,
        ),
        Test::new(
            "a_slider_leans_both_ways_from_its_middle_or_rises_from_nought",
            slid,
        ),
        Test::new(
            "the_speaker_test_offers_each_speaker_by_its_icon_and_name",
            tested,
        ),
        Test::new(
            "the_page_opens_its_meters_and_the_speaker_test_on_the_server",
            opened_on_the_server,
        ),
        Test::new(
            "an_application_s_stream_is_listed_with_its_volume_and_its_muting_taken",
            applications,
        ),
        Test::new(
            "the_page_s_streams_follow_a_server_that_links_them_refuses_and_ends_them",
            relayed,
        ),
    ]
}

/// An action group of `names`, each of a parameter of `kind`, that
/// writes each activation into the returned list as `name target`.
fn recording(names: &[(&str, &str)]) -> (gio::SimpleActionGroup, Rc<RefCell<Vec<String>>>) {
    let asked: Rc<RefCell<Vec<String>>> = Rc::default();
    let group = gio::SimpleActionGroup::new();
    for (name, kind) in names {
        let action = gio::SimpleAction::new(
            name,
            Some(
                glib::VariantTy::new(kind)
                    .unwrap_or_else(|error| panic!("{}", super::said(&error))),
            ),
        );
        let asked = Rc::clone(&asked);
        action.connect_activate(move |action, target| {
            asked.borrow_mut().push(format!(
                "{} {}",
                action.name(),
                target.map_or_default(|target| target.print(false).to_string())
            ));
        });
        group.add_action(&action);
    }
    (group, asked)
}

/// A page of the Sound panel showing `view`, its actions `group`, in a
/// window of its own.
fn page_showing(view: View, group: &gio::SimpleActionGroup) -> (gtk::Window, Page) {
    let page = Page::new(Panel::Sound, Sources::machine());
    page.insert_action_group(actions::GROUP, Some(group));
    let window = gtk::Window::builder().child(&page).build();
    window.present();
    page.show(view);
    drained();
    (window, page)
}

/// The widgets of type `T` under `root`.
fn all<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// The output's group's header: its meter and the test's button; a meter
/// fed peaks shows them smoothed as upstream's level bar does, a peak of
/// no number as silence, and a meter the page does not show takes
/// nothing.
fn metered() {
    let (group, asked) = recording(&[("test", "s")]);
    let view = View {
        groups: vec![Group {
            key: "output",
            title: Some(Text::of(sound::messages::OUTPUT)),
            description: None,
            header: vec![
                Header::Meter("output"),
                Header::Button {
                    label: sound::messages::TEST,
                    action: actions::TEST,
                    target: SPEAKERS.to_owned(),
                },
            ],
            rows: vec![Row::new(
                "none",
                Text::verbatim("Speakers"),
                Kind::Value(None),
            )],
        }],
        status: None,
    };
    let (window, page) = page_showing(view, &group);
    let bars: Vec<gtk::LevelBar> = all(&page);
    assert_eq!(bars.len(), 1);
    assert_eq!(page.meter("output"), Some(0.0));
    assert_eq!(page.meter("input"), None);
    // Oracle: upstream's update_level, value = peak * 0.3 + value * 0.7.
    let mut expected = 0.0;
    for peak in [1.0, 1.0, 0.0, f64::NAN, 2.0] {
        page.metered("output", peak);
        let taken = if peak.is_nan() { 0.0 } else { peak };
        expected = (taken * SMOOTHING + expected * (1.0 - SMOOTHING)).clamp(0.0, 1.0);
        let shown = page.meter("output").unwrap_or(f64::NAN);
        assert!((shown - expected).abs() < 1e-9, "{shown} after {peak}");
        assert!((bars[0].value() - expected).abs() < 1e-9);
    }
    page.metered("input", 1.0);
    assert!(
        (bars[0].value() - expected).abs() < 1e-9,
        "another meter's peak"
    );
    let button = all::<gtk::Button>(&page)
        .into_iter()
        .find(|button| button.label().as_deref() == Some("_Test"))
        .unwrap_or_else(|| panic!("no test button"));
    assert!(button.uses_underline());
    button.emit_clicked();
    assert_eq!(asked.borrow().as_slice(), [format!("test '{SPEAKERS}'")]);
    // A group inserted after the header was built, as a feed's is once its
    // service answers, is the one the header's button finds.
    let (later, asked_later) = recording(&[("test", "s")]);
    page.insert_action_group(actions::GROUP, Some(&later));
    button.emit_clicked();
    assert_eq!(asked.borrow().len(), 1);
    assert_eq!(
        asked_later.borrow().as_slice(),
        [format!("test '{SPEAKERS}'")]
    );
    // Shown again, the page's meters are the new view's.
    page.show(View {
        groups: Vec::new(),
        status: None,
    });
    drained();
    assert_eq!(page.meter("output"), None);
    window.destroy();
}

/// The balance from left to right with its middle marked, the subwoofer
/// from nought: each shown at its value, moving one activates its action
/// with the output and the value, a value within a hundredth of the
/// middle the middle.
fn slid() {
    let (group, asked) = recording(&[("balance", "(sd)"), ("subwoofer", "(sd)")]);
    let slider = |key: &str, title, action, value, lower| {
        Row::new(
            key,
            Text::of(title),
            Kind::Slider {
                action,
                target: SPEAKERS.to_owned(),
                value,
                lower,
            },
        )
    };
    let view = |balance, subwoofer| View {
        groups: vec![Group {
            key: "output",
            title: None,
            description: None,
            header: Vec::new(),
            rows: vec![
                slider(
                    "balance",
                    sound::messages::BALANCE_TITLE,
                    actions::BALANCE,
                    balance,
                    -1000,
                ),
                slider(
                    "subwoofer",
                    sound::messages::SUBWOOFER_TITLE,
                    actions::SUBWOOFER,
                    subwoofer,
                    0,
                ),
            ],
        }],
        status: None,
    };
    let (window, page) = page_showing(view(-250, 500), &group);
    let scales: Vec<gtk::Scale> = all(&page);
    assert_eq!(scales.len(), 2);
    let (balance, subwoofer) = (&scales[0], &scales[1]);
    assert!((balance.value() + 0.25).abs() < 1e-9, "{}", balance.value());
    assert!((balance.adjustment().lower() + 1.0).abs() < f64::EPSILON);
    assert!(!balance.has_origin(), "a balance leans from its middle");
    assert!((subwoofer.value() - 0.5).abs() < 1e-9);
    assert!(subwoofer.adjustment().lower().abs() < f64::EPSILON);
    assert!(subwoofer.has_origin());
    assert_eq!(balance.direction(), gtk::TextDirection::Ltr);
    let shown = texts(&page);
    assert!(
        shown.iter().any(|text| text == "Balance") && shown.iter().any(|text| text == "Subwoofer"),
        "{shown:?}"
    );
    balance.set_value(0.005);
    balance.set_value(0.5);
    subwoofer.set_value(0.75);
    let print =
        |name: &str, value: f64| format!("{name} {}", (SPEAKERS, value).to_variant().print(false));
    assert_eq!(
        asked.borrow().as_slice(),
        [
            print("balance", 0.0),
            print("balance", 0.5),
            print("subwoofer", 0.75)
        ]
    );
    // The server's word on the balance just moved is held back while the
    // person may still be moving it, and shown once they have let it be.
    page.show(view(-500, 750));
    drained();
    assert!((balance.value() - 0.5).abs() < 1e-9, "{}", balance.value());
    until("the server's balance is shown", || {
        (balance.value() + 0.5).abs() < 1e-9
    });
    assert_eq!(asked.borrow().len(), 3, "the server's word asks nothing");
    window.destroy();
}

/// The speaker test of a sink of a front left and right and a subwoofer:
/// one circular button per speaker, upstream's icon, its name its tooltip,
/// each in its place, the first focused as the dialog opens; a button
/// pressed asks for the test's sound at its position on that sink.
fn tested() {
    let (group, asked) = recording(&[("speaker", "(sy)")]);
    let (window, page) = page_showing(
        View {
            groups: Vec::new(),
            status: None,
        },
        &group,
    );
    let speakers: Vec<sound::Speaker> = PLAN
        .into_iter()
        .filter(|speaker| {
            [Position::FRONT_LEFT, Position::FRONT_RIGHT, Position::LFE].contains(&speaker.position)
        })
        .collect();
    let dialog = speaker_test::dialog(&page, SPEAKERS, &speakers);
    dialog.present(Some(&page));
    drained();
    assert_eq!(dialog.title().as_str(), "Test Speakers");
    assert_eq!(
        dialog
            .focus()
            .and_then(|widget| widget.downcast::<gtk::Button>().ok())
            .and_then(|button| button.icon_name())
            .as_deref(),
        Some("audio-speaker-left-symbolic"),
        "the first speaker has the focus"
    );
    assert!(
        texts(&dialog).iter().any(|text| text == "Select a Speaker"),
        "{:?}",
        texts(&dialog)
    );
    let buttons: Vec<(String, String)> = all::<gtk::Button>(&dialog)
        .into_iter()
        .filter(|button| button.has_css_class("circular"))
        .map(|button| {
            (
                button.icon_name().map_or_else(String::new, String::from),
                button.tooltip_text().map_or_else(String::new, String::from),
            )
        })
        .collect();
    assert_eq!(
        buttons,
        [
            (
                "audio-speaker-left-symbolic".to_owned(),
                "Front Left".to_owned()
            ),
            (
                "audio-speaker-right-symbolic".to_owned(),
                "Front Right".to_owned()
            ),
            (
                "audio-subwoofer-symbolic".to_owned(),
                "Subwoofer".to_owned()
            ),
        ]
    );
    for button in all::<gtk::Button>(&dialog)
        .into_iter()
        .filter(|button| button.has_css_class("circular"))
    {
        button.emit_clicked();
    }
    let print = |position: Position| {
        format!(
            "speaker {}",
            (SPEAKERS, position.0).to_variant().print(false)
        )
    };
    assert_eq!(
        asked.borrow().as_slice(),
        [
            print(Position::FRONT_LEFT),
            print(Position::FRONT_RIGHT),
            print(Position::LFE)
        ]
    );
    // With the page's actions gone, as while its connection is, a button
    // pressed asks for nothing and the dialog stays.
    page.insert_action_group(actions::GROUP, None::<&gio::SimpleActionGroup>);
    let first = all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|button| button.has_css_class("circular"))
        .unwrap_or_else(|| panic!("no speaker's button"));
    first.emit_clicked();
    drained();
    assert_eq!(asked.borrow().len(), 3);
    assert!(dialog.is_mapped());
    placed_as_upstream_places_them(&dialog);
    dialog.close();
    window.destroy();
}

/// The speaker test's grid places a front left and right and a subwoofer
/// as upstream's wheel does: the front at the top, the subwoofer in the
/// middle.
fn placed_as_upstream_places_them(dialog: &adw::Dialog) {
    let grid = all::<gtk::Grid>(dialog)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no grid"));
    for (column, row, icon) in [
        (0, 0, "audio-speaker-left-symbolic"),
        (4, 0, "audio-speaker-right-symbolic"),
        (2, 1, "audio-subwoofer-symbolic"),
    ] {
        let placed = grid
            .child_at(column, row)
            .and_then(|widget| widget.downcast::<gtk::Button>().ok())
            .and_then(|button| button.icon_name());
        assert_eq!(placed.as_deref(), Some(icon));
    }
}

/// The page fed by the test's daemon opens a meter on each device it
/// shows -- the speakers' through their monitor, the microphone itself --
/// and the speaker test's button opens the test, whose speaker plays the
/// test's sound: each a stream of the Settings' on the server. Without a
/// session manager none is linked, so none is answered: once the page's
/// own bound has passed, it says that the meters and the test could not
/// start, and goes on following the server all the same.
fn opened_on_the_server() {
    let daemon = Daemon::started();
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.sound = daemon.socket();
    // The page's own bound, whose passing is what the test waits for: the
    // tests' time for a service that is to be silent.
    sources.linked = SHORT;
    let window = window_on(sources);
    let page = fed(&window, Panel::Sound);
    until("the devices are shown", || {
        texts(&page).iter().any(|text| text == "Test Speakers")
    });
    assert_eq!(all::<gtk::LevelBar>(&page).len(), 2, "a meter each");
    // PipeWire's server says no device of a stream no session manager
    // linked: the meters are told by their role and their one channel.
    until("the meters are open on the server", || {
        daemon
            .streams(Direction::Input)
            .iter()
            .filter(|stream| stream.role.as_deref() == Some("test") && stream.volumes.len() == 1)
            .count()
            == 2
    });
    until("the meters are said not to start", || {
        texts(&window)
            .iter()
            .any(|text| text == "The level meter could not start")
    });
    // The test's button beside the output's title opens the test.
    let test = all::<gtk::Button>(&page)
        .into_iter()
        .find(|button| button.label().as_deref() == Some("_Test"))
        .unwrap_or_else(|| panic!("no test button"));
    assert!(test.is_sensitive(), "the test's action is the page's");
    test.emit_clicked();
    drained();
    let dialog = all::<adw::Dialog>(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no speaker test"));
    let left = all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|button| button.icon_name().as_deref() == Some("audio-speaker-left-symbolic"))
        .unwrap_or_else(|| panic!("no front left"));
    assert_eq!(
        all::<gtk::Button>(&dialog)
            .iter()
            .filter(|button| button
                .icon_name()
                .is_some_and(|icon| icon.starts_with("audio-s")))
            .count(),
        2,
        "the test's speakers are the stereo sink's two"
    );
    left.emit_clicked();
    until("the test plays", || {
        daemon
            .streams(Direction::Output)
            .iter()
            .any(|stream| stream.role.as_deref() == Some("test") && stream.volumes.len() == 1)
    });
    // Said at once, before the meters' toasts.
    until("the test is said not to start", || {
        texts(&window)
            .iter()
            .any(|text| text == "The speaker test could not start")
    });
    dialog.close();
    // Still followed: a device that comes is listed.
    let headphones = daemon.sink("atomos_test_headphones", "Test Headphones");
    until("the headphones are listed", || {
        matches!(
            page.view().row("output", "device").map(|row| row.kind.clone()),
            Some(Kind::Choices { entries, .. }) if entries.len() == 2
        )
    });
    drop(headphones);
    // A row's control finds the page's actions where the page stands in
    // the window, as the header's button does: the balance moved asks for
    // it.
    let (group, asked) = recording(&[("balance", "(sd)")]);
    page.insert_action_group(actions::GROUP, Some(&group));
    let scales: Vec<gtk::Scale> = all(&page);
    scales
        .iter()
        .find(|scale| (scale.adjustment().lower() + 1.0).abs() < f64::EPSILON)
        .unwrap_or_else(|| panic!("no balance"))
        .set_value(0.5);
    assert_eq!(
        asked.borrow().as_slice(),
        [format!(
            "balance {}",
            (SPEAKERS, 0.5).to_variant().print(false)
        )]
    );
    window.destroy();
}

/// An application's stream is a row of the Volume Levels, by its name,
/// its volume the server's -- though it gives itself the Settings' own
/// `application.id` ([`Daemon::player`]): the page knows its own streams by
/// the index the server gave its client alone. Its muting is asked of the
/// server, which takes it. With none, the group says no sound plays.
fn applications() {
    let daemon = Daemon::started();
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.sound = daemon.socket();
    let window = window_on(sources);
    let page = fed(&window, Panel::Sound);
    until("no sound is said to play", || {
        texts(&page).iter().any(|text| text == "No Sound Playing")
    });
    let player = daemon.player("Test Music");
    let playing = || {
        daemon
            .streams(Direction::Output)
            .into_iter()
            .find(|stream| stream.name.as_deref() == Some("Test Music"))
    };
    until("the server lists the player", || playing().is_some());
    let stream = playing().unwrap_or_else(|| panic!("the player went"));
    let key = format!("playback-{}", stream.index);
    until("the player is a row", || {
        matches!(
            page.view().row("levels", &key).map(|row| row.kind.clone()),
            Some(Kind::Volume {
                level: 100,
                muted: false,
                ..
            })
        )
    });
    assert!(texts(&page).iter().any(|text| text == "Test Music"));
    // The muting asked, then a change the server refuses -- a device it
    // does not have. The server answers in order: once the refusal is
    // said, the muting was answered, and was not refused. (Without a
    // session manager the server's nodes have no format, and PipeWire
    // applies no muting to them: that a taken muting is shown is the
    // device's, in tests/window/sound.rs.)
    act(
        &page,
        actions::PLAYBACK_MUTE,
        Some(&(stream.index.to_string(), true).to_variant()),
    );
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
    drop(player);
    until("the player's row is gone", || {
        texts(&page).iter().any(|text| text == "No Sound Playing")
    });
    window.destroy();
}

/// What the relaying server did with the page's own streams, in order.
type Heard = Arc<Mutex<Vec<&'static str>>>;

/// The relay's end of the page's connection, once the page connected: shut
/// by the test, it ends the relay, as the page follows the relay for as long
/// as it is open.
type Accepted = Arc<Mutex<Option<UnixStream>>>;

/// The channel the relay opens the output's meter on.
const METER_CHANNEL: u32 = 4;

/// The channel the relay opens the test's sound on.
const TEST_CHANNEL: u32 = 5;

/// The peak the relay sends on the output's meter.
const PEAK: f32 = 0.5;

/// `PulseAudio`'s error of an entity that does not exist
/// (`PA_ERR_NOENTITY`), the relay's refusal of a meter.
const NO_ENTITY: u32 = 5;

/// The 32-bit big-endian number at `at` of `bytes`.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The next frame read whole from `stream`, its descriptor with it; none
/// once it ends.
fn framed(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let mut frame = vec![0; DESCRIPTOR];
    stream.read_exact(&mut frame).ok()?;
    let length = usize::try_from(word(&frame, 0)).ok()?;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).ok()?;
    frame.extend(payload);
    Some(frame)
}

/// A reply to `tag` of `values`, as a server writes one.
fn replied(tag: u32, values: &[u8]) -> Vec<u8> {
    let mut reply = answer_to(tag, &[]);
    reply.extend_from_slice(values);
    let length = u32::try_from(reply.len() - DESCRIPTOR).unwrap_or(0);
    reply[..4].copy_from_slice(&length.to_be_bytes());
    reply
}

/// The values of a reply opening a stream on `channel`, the server asking
/// for `requested` bytes where it plays (none where it records), in the
/// tags `stream.c` reads: the channel, the index, the buffer, a mono float
/// sample spec at 25 Hz, the device's index, name and state, the latency
/// and the format.
fn opening(channel: u32, requested: Option<u32>) -> Vec<u8> {
    let number = |value: u32| [b"L".as_slice(), &value.to_be_bytes()].concat();
    let mut reply = [number(channel), number(9)].concat();
    let buffer = if let Some(requested) = requested {
        reply.extend(number(requested));
        4
    } else {
        2
    };
    for _ in 0..buffer {
        reply.extend(number(4096));
    }
    reply.extend([b'a', 5, 1, 0, 0, 0, 25, b'm', 1, 0]);
    reply.extend(number(3));
    reply.extend(b"tspeakers\0");
    reply.push(b'0');
    reply.push(b'U');
    reply.extend(40_000_u64.to_be_bytes());
    reply.extend([b'f', b'B', 1, b'P', b'N']);
    reply
}

/// What the relay answers the page's packet of `command` and `tag` itself,
/// where it is one of the page's own streams' -- `records` the meters
/// asked for before it -- and what it heard; none for any other, which it
/// passes on to the daemon.
fn answered(command: u32, tag: u32, records: &mut u32) -> Option<(&'static str, Vec<Vec<u8>>)> {
    Some(match command {
        pulse::command::CREATE_RECORD_STREAM => {
            *records += 1;
            match records {
                // A stream's audio of a channel no meter's, which the page
                // passes over, then the meter's peak.
                1 => (
                    "meter opened",
                    vec![
                        replied(tag, &opening(METER_CHANNEL, None)),
                        pulse::streams::data(METER_CHANNEL + 10, &1.0_f32.to_le_bytes()),
                        pulse::streams::data(METER_CHANNEL, &PEAK.to_le_bytes()),
                    ],
                ),
                2 => (
                    "meter refused",
                    vec![packet(&[pulse::command::ERROR, tag, NO_ENTITY])],
                ),
                // A reply that names its channel and no more.
                _ => (
                    "meter unreadable",
                    vec![replied(tag, &opening(METER_CHANNEL + 1, None)[..5])],
                ),
            }
        }
        pulse::command::CREATE_PLAYBACK_STREAM => (
            "test opened",
            vec![
                replied(tag, &opening(TEST_CHANNEL, Some(0))),
                packet(&[
                    pulse::command::REQUEST,
                    pulse::INVALID,
                    TEST_CHANNEL,
                    u32::MAX,
                ]),
            ],
        ),
        pulse::command::DRAIN_PLAYBACK_STREAM => (
            "test drained",
            vec![
                packet(&[
                    pulse::command::PLAYBACK_STREAM_KILLED,
                    pulse::INVALID,
                    TEST_CHANNEL,
                ]),
                answer_to(tag, &[]),
            ],
        ),
        // A meter the page closes itself, which the relay takes.
        pulse::command::DELETE_RECORD_STREAM => ("meter closed", vec![answer_to(tag, &[])]),
        pulse::command::DELETE_PLAYBACK_STREAM => (
            "test closed",
            vec![
                packet(&[pulse::command::ERROR, tag, NO_ENTITY]),
                packet(&[
                    pulse::command::RECORD_STREAM_KILLED,
                    pulse::INVALID,
                    METER_CHANNEL,
                ]),
            ],
        ),
        _ => return None,
    })
}

/// A server of the test's own between the page and `daemon`: every packet
/// passed on both ways but the page's own streams', which PipeWire's server
/// without a session manager never answers, and which it answers itself as
/// a server that links them would ([`answered`]), each written into
/// `heard`; the test's sound written to it is played nowhere. The page's
/// connection is kept in `accepted`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn relaying(
    daemon: &Daemon,
    heard: &Heard,
    accepted: &Accepted,
) -> (
    atomos_testkit::shallow::Directory,
    std::thread::JoinHandle<()>,
) {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies, as the page reaches the socket by its path.
    let place = atomos_testkit::shallow::directory("relay")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let listener = UnixListener::bind(place.path().join("native"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let socket = daemon.socket();
    let heard = Arc::clone(heard);
    let accepted = Arc::clone(accepted);
    let relay = std::thread::spawn(move || {
        let Ok((mut from_page, _)) = listener.accept() else {
            return;
        };
        let mut to_server = UnixStream::connect(&socket)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let cloned = |stream: &UnixStream| {
            stream
                .try_clone()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        *accepted.lock().unwrap_or_else(PoisonError::into_inner) = Some(cloned(&from_page));
        let to_page = Arc::new(Mutex::new(cloned(&from_page)));
        let back = {
            let to_page = Arc::clone(&to_page);
            let mut from_server = cloned(&to_server);
            std::thread::spawn(move || {
                while let Some(frame) = framed(&mut from_server) {
                    let mut page = to_page.lock().unwrap_or_else(PoisonError::into_inner);
                    if page.write_all(&frame).is_err() {
                        return;
                    }
                }
            })
        };
        let mut records = 0;
        while let Some(frame) = framed(&mut from_page) {
            // The test's sound, played nowhere; a command too short to
            // hold its command and tag is the daemon's to refuse.
            if word(&frame, 4) != pulse::INVALID {
                continue;
            }
            if frame.len() < DESCRIPTOR + 10 {
                if to_server.write_all(&frame).is_err() {
                    break;
                }
                continue;
            }
            let (command, tag) = (word(&frame, DESCRIPTOR + 1), word(&frame, DESCRIPTOR + 6));
            let Some((what, answers)) = answered(command, tag, &mut records) else {
                if to_server.write_all(&frame).is_err() {
                    break;
                }
                continue;
            };
            // Heard and answered under the page's lock, so that nothing the
            // daemon says comes between; the page's waits told of it.
            let mut page = to_page.lock().unwrap_or_else(PoisonError::into_inner);
            heard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(what);
            let written = answers.iter().all(|answer| page.write_all(answer).is_ok());
            drop(page);
            atomos_desktop_testkit::wait::announce();
            if !written {
                break;
            }
        }
        let _ = to_server.shutdown(Shutdown::Both);
        let _ = back.join();
    });
    (place, relay)
}

/// The page's own streams against a server that links them, through the
/// relay ([`relaying`]) in front of the test's daemon: the output's meter
/// shows the peak its stream carries, the input's refused stays shut; the
/// test's sound is asked for, drained, and closed though the server ended
/// it as it drained; the meter the server ended -- never closed by the
/// page -- is opened again once the devices change, and an opening the
/// page cannot read drops that stream alone: the page closes it, says
/// that the meter could not start, and goes on following the server.
fn relayed() {
    let daemon = Daemon::started();
    let heard: Heard = Arc::default();
    let accepted: Accepted = Arc::default();
    let (place, relay) = relaying(&daemon, &heard, &accepted);
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    sources.sound = place.path().join("native");
    let window = window_on(sources);
    let page = fed(&window, Panel::Sound);
    // Oracle: upstream's update_level, a first peak taken at SMOOTHING.
    let shown = f64::from(PEAK) * SMOOTHING;
    until("the output's meter shows its peak", || {
        page.meter("output")
            .is_some_and(|level| (level - shown).abs() < 1e-6)
    });
    until("the input's meter is refused", || {
        heard.lock().unwrap_or_else(PoisonError::into_inner).len() == 2
    });
    assert_eq!(page.meter("input"), Some(0.0), "shut, it shows nothing");
    until("the refused meter is said not to start", || {
        texts(&window)
            .iter()
            .any(|text| text == "The level meter could not start")
    });
    let test = all::<gtk::Button>(&page)
        .into_iter()
        .find(|button| button.label().as_deref() == Some("_Test"))
        .unwrap_or_else(|| panic!("no test button"));
    test.emit_clicked();
    drained();
    let dialog = all::<adw::Dialog>(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no speaker test"));
    all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|button| button.icon_name().as_deref() == Some("audio-speaker-left-symbolic"))
        .unwrap_or_else(|| panic!("no front left"))
        .emit_clicked();
    until("the test is closed", || {
        heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&"test closed")
    });
    dialog.close();
    // A device that comes is an event: the page shows the devices again
    // and opens the ended meter anew, whose opening it cannot read, and
    // closes that stream by the channel the reply names.
    let headphones = daemon.sink("atomos_test_headphones", "Test Headphones");
    until("the unreadable opening's stream is closed", || {
        heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&"meter closed")
    });
    // Still followed: the headphones that go are no longer listed.
    drop(headphones);
    until("the headphones are no longer listed", || {
        matches!(
            page.view().row("output", "device").map(|row| row.kind.clone()),
            Some(Kind::Choices { entries, .. }) if entries.len() == 1
        )
    });
    assert!(
        !texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer."),
        "the connection goes on"
    );
    window.destroy();
    drained();
    // The page's connection, which it follows on, shut at the relay: the
    // relay reads its end and ends.
    if let Some(page) = accepted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        let _ = page.shutdown(Shutdown::Both);
    }
    relay
        .join()
        .unwrap_or_else(|_| panic!("the relay panicked"));
    assert_eq!(
        heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice(),
        [
            "meter opened",
            "meter refused",
            "test opened",
            "test drained",
            "test closed",
            "meter unreadable",
            "meter closed"
        ]
    );
}
