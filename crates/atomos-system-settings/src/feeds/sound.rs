// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound page fed by PipeWire's `PulseAudio` server (decision 0241):
//! its devices, cards and streams asked again at each of its events, and
//! the page's own streams on the same connection -- each direction's
//! meter, a record stream of the shown device's peaks opened as the device
//! is shown and closed as another is ([`Streams::metered`]), and the
//! speaker test's sound, written as the server asks for it, drained and
//! closed ([`Streams::play`]).
//!
//! Each of the page's own requests whose answer waits on PipeWire's graph
//! rather than on the server -- a stream's opening, answered once the
//! session manager linked the stream, and a drain, answered once the sound
//! played -- is held to the page's own bound ([`Sources::linked`],
//! decision 0241), not to the connection's: a session manager that hangs
//! while the server answers all else leaves the server answering. Once
//! the bound runs out, the journal says so, the page says that the meter
//! or the test could not start, and a late answer is taken, the stream
//! it opened closed ([`Streams::expired`]). An opening that cannot be
//! read drops that stream alone, never the connection.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::message::system_settings::{
    SYSTEM_SETTINGS_LEVEL_NOT_FOLLOWED, SYSTEM_SETTINGS_SPEAKER_TEST_PLAYED,
};
use atomos_pulseaudio::channels::Position;
use atomos_pulseaudio::{self as pulse, Direction, Events, Packet, Request};
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::sound::{self, Devices, Lean, actions};
use gtk::prelude::*;

use super::{Error, gone};
use crate::messages;
use crate::page::Page;
use crate::pulse::{Connection, Incoming, Writer};
use crate::settings::SCHEMA;
use crate::sources::Sources;
use crate::speaker_test;
use crate::window::Window;

/// What the page is told of: the devices and the server's defaults, the
/// cards, and what plays and records.
const EVENTS: Events = Events::DEVICES
    .and(Events::CARDS)
    .and(Events::PLAYBACKS)
    .and(Events::RECORDINGS);

/// The most bytes of a sound one frame carries: what `PulseAudio`'s own
/// client writes at most at once, a memory block's 64 KiB.
const FRAME: usize = 64 * 1024;

/// The Sound page fed by PipeWire's `PulseAudio` server, as a Varlink
/// service is followed ([`crate::varlink::follow`]): its socket is the
/// person's socket unit's, which starts the server for a connection, so a
/// connection that showed the server's state and ended is made again at
/// once. One that ended or failed under the page before it showed the
/// state is made once more, and a second such in a row ends the feed; a
/// connection that could not be made, or an answer that refuses or breaks
/// the protocol before the state was shown, ends it at once.
pub(super) async fn fed(window: Window, page: Page, sources: Sources) {
    // Whether the connection before this one ended before it showed the
    // state.
    let mut unshown = false;
    loop {
        let (followed, error) = followed(&window, &page, &sources).await;
        page.insert_action_group(actions::GROUP, None::<&gio::ActionGroup>);
        let ended = matches!(
            error,
            Error::Sound(crate::pulse::Error::Ended | crate::pulse::Error::Socket(_))
        );
        gone(&page, Panel::Sound, &error);
        match followed {
            Followed::Shown => unshown = false,
            Followed::Unshown if ended && !unshown => unshown = true,
            Followed::Unshown | Followed::Unmade => return,
        }
    }
}

/// How far one connection to the sound server came before it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Followed {
    /// It could not be made.
    Unmade,
    /// It was made, and ended before it showed the server's state.
    Unshown,
    /// It showed the server's state.
    Shown,
}

/// What a query of the sound server's state asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// The defaults.
    Defaults,
    /// Every device of a direction.
    Devices(Direction),
    /// Every card.
    Cards,
    /// Every stream of a direction: what plays, or what records.
    Streams(Direction),
}

/// The state's six queries sent on `writer`, each tag kept in `asked`.
fn ask(writer: &Rc<Writer>, asked: &mut BTreeMap<u32, Asked>) {
    asked.insert(writer.send(&Request::Server), Asked::Defaults);
    for direction in [Direction::Output, Direction::Input] {
        asked.insert(
            writer.send(&Request::Devices(direction)),
            Asked::Devices(direction),
        );
    }
    asked.insert(writer.send(&Request::Cards), Asked::Cards);
    asked.insert(
        writer.send(&Request::Playbacks),
        Asked::Streams(Direction::Output),
    );
    asked.insert(
        writer.send(&Request::Recordings),
        Asked::Streams(Direction::Input),
    );
}

/// The reply of `what`, `values`, taken into `devices`.
fn took(devices: &mut Devices, what: Asked, values: &[u8]) -> Result<(), pulse::Error> {
    match what {
        Asked::Defaults => devices.defaults = pulse::defaults(values)?,
        Asked::Devices(Direction::Output) => {
            devices.outputs = pulse::devices(values, Direction::Output)?;
        }
        Asked::Devices(Direction::Input) => {
            devices.inputs = pulse::devices(values, Direction::Input)?;
        }
        Asked::Cards => devices.cards = pulse::cards::cards(values)?,
        Asked::Streams(Direction::Output) => {
            devices.playbacks = pulse::streams::streams(values, false)?;
        }
        Asked::Streams(Direction::Input) => {
            devices.recordings = pulse::streams::streams(values, true)?;
        }
    }
    Ok(())
}

/// What a request opening a stream of the page's opens.
#[derive(Debug)]
enum Opening {
    /// The meter of a direction.
    Meter(Direction),
    /// The speaker test's sound, its bytes.
    Test(Vec<u8>),
}

/// A direction's meter: the device it shows, the request opening its
/// stream while that is waited for, and its stream's channel once open.
#[derive(Debug)]
struct Meter {
    /// The device's name.
    device: String,
    /// The request opening its stream, while it is answered.
    tag: Option<u32>,
    /// Its stream's channel, once open.
    channel: Option<u32>,
    /// Whether its stream carried a peak above silence yet.
    heard: bool,
}

/// What the journal says of the meter of `direction`: that its stream
/// opened, and that it carried a peak above silence the first time -- the
/// page's own streams' course, which a machine's claims read.
const fn level_lines(direction: Direction) -> (&'static str, &'static str) {
    match direction {
        Direction::Output => (
            "the output's level is followed",
            "the output's level rose above silence",
        ),
        Direction::Input => (
            "the input's level is followed",
            "the input's level rose above silence",
        ),
    }
}

/// A request of the page's streams the page stopped waiting for at its
/// bound, whose late answer is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abandoned {
    /// A stream's opening, of the direction its stream is closed as -- a
    /// meter's record stream's, or the test's playback stream's -- once a
    /// late reply names its channel.
    Opening(Direction),
    /// A drain, its stream closed already.
    Drain,
}

/// Whether `answer` was to one of the page's streams' requests, a stream
/// that did not start said on `window`.
fn taken(answer: Answer, window: &Window) -> bool {
    match answer {
        Answer::Others => false,
        Answer::Taken => true,
        Answer::Unstarted(unstarted) => {
            unstarted.said(window);
            true
        }
    }
}

/// One of the page's streams that did not start, which the page says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unstarted {
    /// A meter of the device shown.
    Meter,
    /// The speaker test's sound.
    Test,
}

impl Unstarted {
    /// What the journal says of it, `error` the reason.
    fn journalled(self, error: &Error) {
        let said = |what: &str| format!("{what}: {}", atomos_desktop_kit::journal::said(error));
        match self {
            Self::Meter => atomos_journal::say(
                Priority::Notice,
                &SYSTEM_SETTINGS_LEVEL_NOT_FOLLOWED,
                said("a sound device's level could not be followed"),
            ),
            Self::Test => crate::journal::speaker_test_not_played(
                &mut atomos_journal::Process,
                Priority::Notice,
                said("the speaker test's sound could not be played"),
            ),
        }
    }

    /// What the page says of it: a meter's after the toasts before it, the
    /// test's at once, as what follows from the person's press.
    fn said(self, window: &Window) {
        let (message, priority) = match self {
            Self::Meter => (sound::messages::METER_UNSTARTED, adw::ToastPriority::Normal),
            Self::Test => (sound::messages::TEST_UNSTARTED, adw::ToastPriority::High),
        };
        window.said(message, priority);
    }
}

/// What an answer of the server's was to the page's streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// An answer to another request.
    Others,
    /// An answer to one of the streams' requests, taken.
    Taken,
    /// An answer to a stream's opening, the stream not started -- refused,
    /// or its reply unreadable, the stream it opened closed where the
    /// reply names its channel -- which the journal has said.
    Unstarted(Unstarted),
}

/// The page's own streams on one connection.
#[derive(Debug, Default)]
struct Streams {
    /// What each request opening a stream opens, by its tag.
    opening: BTreeMap<u32, Opening>,
    /// Each direction's meter.
    meters: BTreeMap<Direction, Meter>,
    /// The test's sounds playing: what is still to be written, by channel.
    playing: BTreeMap<u32, Vec<u8>>,
    /// The requests draining a test's sound: its channel, by their tags.
    draining: BTreeMap<u32, u32>,
    /// The requests closing a stream, by their tags.
    closing: BTreeSet<u32>,
    /// The openings and drains sent and not yet held to the page's bound,
    /// by their tags ([`bounding`]).
    sent: Vec<u32>,
    /// The requests the page stopped waiting for at its bound, by their
    /// tags.
    abandoned: BTreeMap<u32, Abandoned>,
}

impl Streams {
    /// Closes the stream of `direction` on `channel`.
    fn close(&mut self, writer: &Rc<Writer>, direction: Direction, channel: u32) {
        self.closing
            .insert(writer.send(&Request::Close(direction, channel)));
    }

    /// Each direction's meter showing the device `devices` shows: a meter
    /// of another device closed -- or, where its stream is still being
    /// opened, closed as it opens -- and one of the device shown opened. A
    /// meter whose stream could not be opened is not opened again for the
    /// same device.
    fn metered(&mut self, writer: &Rc<Writer>, devices: &Devices) {
        for direction in [Direction::Output, Direction::Input] {
            let shown = devices.shown(direction).map(|device| device.name.clone());
            if self.meters.get(&direction).map(|meter| &meter.device) == shown.as_ref() {
                continue;
            }
            if let Some(channel) = self
                .meters
                .remove(&direction)
                .and_then(|meter| meter.channel)
            {
                self.close(writer, Direction::Input, channel);
            }
            if let Some(device) = shown {
                let tag = writer.send(&Request::Peaks {
                    direction,
                    device: device.clone(),
                    application: SCHEMA.word().to_owned(),
                });
                self.sent.push(tag);
                self.opening.insert(tag, Opening::Meter(direction));
                self.meters.insert(
                    direction,
                    Meter {
                        device,
                        tag: Some(tag),
                        channel: None,
                        heard: false,
                    },
                );
            }
        }
    }

    /// The speaker test's sound played at `position` of the sink named
    /// `sink`: a playback stream of its own, written as it opens.
    fn play(&mut self, writer: &Rc<Writer>, sink: &str, position: Position) {
        let sound = pulse::streams::encoded(&sound::test_sound());
        let tag = writer.send(&Request::Playback {
            sink: sink.to_owned(),
            position,
            rate: sound::TEST_RATE,
            bytes: u32::try_from(sound.len()).unwrap_or(u32::MAX),
            application: SCHEMA.word().to_owned(),
        });
        self.sent.push(tag);
        self.opening.insert(tag, Opening::Test(sound));
    }

    /// The sound of the test playing on `channel` written, `length` bytes
    /// of it at most, in frames of [`FRAME`]; once all of it is written,
    /// drained, so that its stream is closed once it has played.
    fn feed(&mut self, writer: &Rc<Writer>, channel: u32, length: u32) {
        let Some(rest) = self.playing.get_mut(&channel) else {
            return;
        };
        let length = usize::try_from(length)
            .unwrap_or(usize::MAX)
            .min(rest.len());
        for chunk in rest.drain(..length).collect::<Vec<u8>>().chunks(FRAME) {
            writer.write(pulse::streams::data(channel, chunk));
        }
        if rest.is_empty() {
            self.playing.remove(&channel);
            let tag = writer.send(&Request::Drain(channel));
            self.sent.push(tag);
            self.draining.insert(tag, channel);
        }
    }

    /// The meter of `direction` no longer waiting for its opening of
    /// `tag`, and not opened again for its device: whether it was the
    /// meter of the device shown, waiting for it.
    fn unwaited(&mut self, direction: Direction, tag: u32) -> bool {
        let Some(meter) = self
            .meters
            .get_mut(&direction)
            .filter(|meter| meter.tag == Some(tag))
        else {
            return false;
        };
        meter.tag = None;
        true
    }

    /// The stream of `direction` closed whose opening's reply `values`
    /// names its channel, where it does ([`pulse::streams::channel`]).
    fn dropped(&mut self, writer: &Rc<Writer>, direction: Direction, values: &[u8]) {
        if let Ok(channel) = pulse::streams::channel(values) {
            self.close(writer, direction, channel);
        }
    }

    /// The opening of `tag`, of `opening`, not started for `error`: said
    /// in the journal, and what the page says of it, where the meter it
    /// opened is still the device shown's.
    fn unstarted(&mut self, tag: u32, opening: &Opening, error: &Error) -> Answer {
        let unstarted = match opening {
            Opening::Meter(direction) => {
                if !self.unwaited(*direction, tag) {
                    return Answer::Taken;
                }
                Unstarted::Meter
            }
            Opening::Test(_) => Unstarted::Test,
        };
        unstarted.journalled(error);
        Answer::Unstarted(unstarted)
    }

    /// The request of `tag` not answered within the page's bound,
    /// `bound`, where it is one of the streams' openings or drains still
    /// waited for: no longer waited for, its late answer taken -- the
    /// stream it opened closed -- and said in the journal. A drain's
    /// stream is closed at once; an opening's not started, which the page
    /// says where it is a meter of the device shown or the test.
    fn expired(&mut self, writer: &Rc<Writer>, tag: u32, bound: Duration) -> Option<Unstarted> {
        let silent = Error::Sound(crate::pulse::Error::Silent(bound));
        if let Some(opening) = self.opening.remove(&tag) {
            let direction = match opening {
                Opening::Meter(_) => Direction::Input,
                Opening::Test(_) => Direction::Output,
            };
            self.abandoned.insert(tag, Abandoned::Opening(direction));
            return match self.unstarted(tag, &opening, &silent) {
                Answer::Unstarted(unstarted) => Some(unstarted),
                Answer::Others | Answer::Taken => None,
            };
        }
        if let Some(channel) = self.draining.remove(&tag) {
            self.abandoned.insert(tag, Abandoned::Drain);
            self.close(writer, Direction::Output, channel);
            crate::journal::speaker_test_not_played(
                &mut atomos_journal::Process,
                Priority::Notice,
                format_args!(
                    "the speaker test's sound was not said to have played: {}",
                    atomos_desktop_kit::journal::said(&silent)
                ),
            );
        }
        None
    }

    /// The reply `values` to the request of `tag`, where it is one of the
    /// page's streams'. An opening that cannot be read drops its stream
    /// alone -- closed, where the reply names its channel -- and is not
    /// started; a late reply to an opening the page stopped waiting for
    /// closes the stream it opened.
    fn replied(&mut self, writer: &Rc<Writer>, tag: u32, values: &[u8]) -> Answer {
        match self.opening.remove(&tag) {
            Some(Opening::Meter(direction)) => match pulse::streams::opened(values, true) {
                Ok(opened) => match self
                    .meters
                    .get_mut(&direction)
                    .filter(|meter| meter.tag == Some(tag))
                {
                    Some(meter) => {
                        meter.tag = None;
                        meter.channel = Some(opened.channel);
                        crate::journal::level_followed(
                            &mut atomos_journal::Process,
                            Priority::Info,
                            level_lines(direction).0,
                        );
                    }
                    // A meter of a device no longer shown.
                    None => self.close(writer, Direction::Input, opened.channel),
                },
                Err(error) => {
                    self.dropped(writer, Direction::Input, values);
                    let unreadable = Error::Sound(crate::pulse::Error::from(error));
                    return self.unstarted(tag, &Opening::Meter(direction), &unreadable);
                }
            },
            Some(Opening::Test(sound)) => match pulse::streams::opened(values, false) {
                Ok(opened) => {
                    self.playing.insert(opened.channel, sound);
                    self.feed(writer, opened.channel, opened.requested);
                }
                Err(error) => {
                    self.dropped(writer, Direction::Output, values);
                    let unreadable = Error::Sound(crate::pulse::Error::from(error));
                    return self.unstarted(tag, &Opening::Test(sound), &unreadable);
                }
            },
            None => match self.abandoned.remove(&tag) {
                Some(Abandoned::Opening(direction)) => self.dropped(writer, direction, values),
                // Its stream closed as the page gave it up.
                Some(Abandoned::Drain) => {}
                None => {
                    if let Some(channel) = self.draining.remove(&tag) {
                        atomos_journal::say(
                            Priority::Info,
                            &SYSTEM_SETTINGS_SPEAKER_TEST_PLAYED,
                            "the speaker test's sound played",
                        );
                        self.close(writer, Direction::Output, channel);
                    } else if !self.closing.remove(&tag) {
                        return Answer::Others;
                    }
                }
            },
        }
        Answer::Taken
    }

    /// The server's refusal of the request of `tag`, where it is one of the
    /// page's streams'. A meter refused is not opened again for its device;
    /// a meter or a test refused is not started; a late refusal of a
    /// request the page stopped waiting for is taken, as is a stream that
    /// cannot be drained or closed.
    fn refused(&mut self, writer: &Rc<Writer>, tag: u32, code: u32) -> Answer {
        if let Some(opening) = self.opening.remove(&tag) {
            let refusal = Error::Sound(crate::pulse::Error::Failed(code));
            return self.unstarted(tag, &opening, &refusal);
        }
        if self.abandoned.remove(&tag).is_none() {
            if let Some(channel) = self.draining.remove(&tag) {
                self.close(writer, Direction::Output, channel);
            } else if !self.closing.remove(&tag) {
                return Answer::Others;
            }
        }
        Answer::Taken
    }

    /// The meter whose stream on `channel` carried `peak`, where there is
    /// one; the first peak above silence it carried said in the journal.
    fn peaked(&mut self, channel: u32, peak: f32) -> Option<Direction> {
        let (direction, meter) = self
            .meters
            .iter_mut()
            .find(|(_, meter)| meter.channel == Some(channel))?;
        if peak > 0.0 && !std::mem::replace(&mut meter.heard, true) {
            crate::journal::level_followed(
                &mut atomos_journal::Process,
                Priority::Info,
                level_lines(*direction).1,
            );
        }
        Some(*direction)
    }

    /// The meter whose stream is on `channel`, where there is one.
    fn meter_on(&self, channel: u32) -> Option<Direction> {
        self.meters
            .iter()
            .find(|(_, meter)| meter.channel == Some(channel))
            .map(|(direction, _)| *direction)
    }

    /// The stream of `direction` on `channel` ended by the server: a
    /// meter's -- a record stream's -- opened again as its device is shown
    /// again; a test's -- a playback stream's -- no longer written. A
    /// drain asked of it before is answered still, and its close refused,
    /// both taken.
    fn killed(&mut self, direction: Direction, channel: u32) {
        match direction {
            Direction::Input => {
                if let Some(metered) = self.meter_on(channel) {
                    self.meters.remove(&metered);
                }
            }
            Direction::Output => {
                self.playing.remove(&channel);
            }
        }
    }
}

/// The page fed by one connection to the sound server, until it ends:
/// how far it came ([`Followed`]), and why it ended. Each event the
/// server says asks the state again -- once more after the queries in
/// flight, where events come while they are -- and the page shows it
/// once the six replies are in, then opens the meters of the devices it
/// shows.
async fn followed(window: &Window, page: &Page, sources: &Sources) -> (Followed, Error) {
    let connection = match Connection::opened(
        &sources.sound,
        &messages::translated(messages::SETTINGS),
        SCHEMA.word(),
        EVENTS,
        sources.answer,
    )
    .await
    {
        Ok(connection) => connection,
        Err(error) => return (Followed::Unmade, error.into()),
    };
    let writer = connection.writer();
    let devices: Rc<RefCell<Devices>> = Rc::new(RefCell::new(Devices {
        client: connection.client(),
        ..Devices::default()
    }));
    let changes: Rc<RefCell<BTreeSet<u32>>> = Rc::default();
    let streams: Rc<RefCell<Streams>> = Rc::default();
    let bounded = bounding(&streams, &writer, window.downgrade(), sources.linked);
    page.insert_action_group(
        actions::GROUP,
        Some(&sound_actions(
            &writer,
            &devices,
            &changes,
            &streams,
            page.downgrade(),
            &bounded,
        )),
    );
    let mut asked = BTreeMap::new();
    let mut stale = false;
    let mut followed = Followed::Unshown;
    ask(&writer, &mut asked);
    loop {
        // What the last packet's handling sent, held to the page's bound.
        bounded();
        let packet = match connection.receive().await {
            Ok(Incoming::Packet(packet)) => packet,
            Ok(Incoming::Audio { channel, samples }) => {
                metered(&streams, page, channel, &samples);
                continue;
            }
            Err(error) => return (followed, error.into()),
        };
        match packet {
            Packet::Reply { tag, values } => {
                if let Some(what) = asked.remove(&tag) {
                    if let Err(error) = took(&mut devices.borrow_mut(), what, &values) {
                        return (followed, crate::pulse::Error::from(error).into());
                    }
                    if asked.is_empty() {
                        page.show(sound::view(&devices.borrow()));
                        followed = Followed::Shown;
                        streams.borrow_mut().metered(&writer, &devices.borrow());
                        if std::mem::take(&mut stale) {
                            ask(&writer, &mut asked);
                        }
                    }
                    continue;
                }
                let answer = streams.borrow_mut().replied(&writer, tag, &values);
                if taken(answer, window) {
                    continue;
                }
                // A change taken; a reply of nothing asked breaks the
                // protocol.
                if !changes.borrow_mut().remove(&tag) {
                    return (followed, crate::pulse::Error::Unexpected(tag).into());
                }
            }
            Packet::Failed { tag, code } => {
                let answer = streams.borrow_mut().refused(&writer, tag, code);
                if taken(answer, window) {
                    continue;
                }
                if !changes.borrow_mut().remove(&tag) {
                    return (followed, crate::pulse::Error::Failed(code).into());
                }
                window.refused(&Error::Sound(crate::pulse::Error::Failed(code)));
                // The device and volume in force shown again in place of
                // the ones the server refused.
                page.show(sound::view(&devices.borrow()));
            }
            Packet::Event => {
                if asked.is_empty() {
                    ask(&writer, &mut asked);
                } else {
                    stale = true;
                }
            }
            Packet::Request { channel, length } => {
                streams.borrow_mut().feed(&writer, channel, length);
            }
            Packet::Killed { direction, channel } => {
                streams.borrow_mut().killed(direction, channel);
            }
            Packet::Other(_) => {}
        }
    }
}

/// The audio `samples` of the stream on `channel` shown on `page`, where it
/// is a meter of `streams`': its last peak.
fn metered(streams: &RefCell<Streams>, page: &Page, channel: u32, samples: &[u8]) {
    let peak = pulse::streams::peaks_of(samples).last();
    let metered = peak.and_then(|peak| streams.borrow_mut().peaked(channel, peak));
    if let (Some(direction), Some(peak)) = (metered, peak) {
        page.metered(sound::meter(direction), f64::from(peak));
    }
}

/// What holds the openings and drains `streams` sent on `writer` to the
/// page's bound, `bound`: each, once the bound has passed and where it is
/// still waited for, given up ([`Streams::expired`]), and a stream that
/// did not start said on `window` while it is open. Called once requests
/// may have been sent: before the page waits for the server's next packet,
/// and after an action of the page's. Nothing is given up once the page's
/// streams or its connection's writer are gone.
fn bounding(
    streams: &Rc<RefCell<Streams>>,
    writer: &Rc<Writer>,
    window: glib::WeakRef<Window>,
    bound: Duration,
) -> Rc<dyn Fn()> {
    let (streams, writer) = (Rc::downgrade(streams), Rc::downgrade(writer));
    Rc::new(move || {
        let Some(held) = streams.upgrade() else {
            return;
        };
        for tag in std::mem::take(&mut held.borrow_mut().sent) {
            let (streams, writer, window) = (streams.clone(), writer.clone(), window.clone());
            glib::timeout_add_local_once(bound, move || {
                let (Some(streams), Some(writer)) = (streams.upgrade(), writer.upgrade()) else {
                    return;
                };
                let unstarted = streams.borrow_mut().expired(&writer, tag, bound);
                if let (Some(unstarted), Some(window)) = (unstarted, window.upgrade()) {
                    unstarted.said(&window);
                }
            });
        }
    })
}

/// A parameter's type, of its text: one of the few this module writes.
fn typed(text: &'static str) -> &'static glib::VariantTy {
    glib::VariantTy::new(text).unwrap_or(glib::VariantTy::VARIANT)
}

/// The action `name` of a parameter of type `kind` added to `group`: what
/// `asking` makes of the devices `devices` hold and the parameter, each
/// request sent by `send`. An action activated without its parameter asks
/// nothing.
fn added(
    group: &gio::SimpleActionGroup,
    (name, kind): (&str, &'static str),
    send: &Rc<dyn Fn(&Request)>,
    devices: &Rc<RefCell<Devices>>,
    asking: impl Fn(&Devices, &glib::Variant) -> Vec<Request> + 'static,
) {
    let action = gio::SimpleAction::new(name, Some(typed(kind)));
    let send = Rc::clone(send);
    let held = Rc::clone(devices);
    action.connect_activate(move |_, target| {
        if let Some(target) = target {
            for request in asking(&held.borrow(), target) {
                send(&request);
            }
        }
    });
    group.add_action(&action);
}

/// A percentage a slider's parameter says, at most a hundred.
fn percent(percent: u32) -> u8 {
    u8::try_from(percent.min(100)).unwrap_or(100)
}

/// The Sound page's actions ([`sound::actions`]), each sent on `writer`,
/// its tag kept in `changes` so that the server's refusal is said, as the
/// model asks it of `devices`; the speaker test's dialog opened on
/// `page`, its sounds played as `streams` of the page's, each held to the
/// page's bound by `bounded` ([`bounding`]).
fn sound_actions(
    writer: &Rc<Writer>,
    devices: &Rc<RefCell<Devices>>,
    changes: &Rc<RefCell<BTreeSet<u32>>>,
    streams: &Rc<RefCell<Streams>>,
    page: glib::WeakRef<Page>,
    bounded: &Rc<dyn Fn()>,
) -> gio::SimpleActionGroup {
    let group = gio::SimpleActionGroup::new();
    let send: Rc<dyn Fn(&Request)> = {
        let writer = Rc::clone(writer);
        let changes = Rc::clone(changes);
        Rc::new(move |request: &Request| {
            changes.borrow_mut().insert(writer.send(request));
        })
    };
    device_actions(&group, &send, devices);
    stream_actions(&group, &send, devices);
    test_actions(&group, writer, devices, streams, page, bounded);
    group
}

/// The devices' actions added to `group`: each direction's device chosen,
/// its profile, its volume and its muting, and an output's sliders.
fn device_actions(
    group: &gio::SimpleActionGroup,
    send: &Rc<dyn Fn(&Request)>,
    devices: &Rc<RefCell<Devices>>,
) {
    for (direction, choose, configure, level, mute) in [
        (
            Direction::Output,
            "output",
            "output-profile",
            "output-volume",
            "output-mute",
        ),
        (
            Direction::Input,
            "input",
            "input-profile",
            "input-volume",
            "input-mute",
        ),
    ] {
        added(
            group,
            (choose, "s"),
            send,
            devices,
            move |devices, target| {
                target
                    .str()
                    .map_or_else(Vec::new, |key| sound::chosen(devices, direction, key))
            },
        );
        added(
            group,
            (configure, "s"),
            send,
            devices,
            move |devices, target| {
                target
                    .str()
                    .and_then(|name| sound::profile(devices, direction, name))
                    .into_iter()
                    .collect()
            },
        );
        added(
            group,
            (level, "(su)"),
            send,
            devices,
            move |devices, target| {
                target
                    .get::<(String, u32)>()
                    .map_or_else(Vec::new, |(name, level)| {
                        sound::volume(devices, direction, &name, percent(level))
                    })
            },
        );
        added(
            group,
            (mute, "(sb)"),
            send,
            devices,
            move |devices, target| {
                target
                    .get::<(String, bool)>()
                    .map_or_else(Vec::new, |(name, muted)| {
                        sound::muted(devices, direction, &name, muted)
                    })
            },
        );
    }
    for (name, lean) in [
        ("balance", Lean::Balance),
        ("fade", Lean::Fade),
        ("subwoofer", Lean::Subwoofer),
    ] {
        added(
            group,
            (name, "(sd)"),
            send,
            devices,
            move |devices, target| {
                target
                    .get::<(String, f64)>()
                    .and_then(|(name, value)| sound::leaned(devices, lean, &name, value))
                    .into_iter()
                    .collect()
            },
        );
    }
}

/// The applications' streams' actions added to `group`: each direction's
/// volume and muting of a stream, by its index.
fn stream_actions(
    group: &gio::SimpleActionGroup,
    send: &Rc<dyn Fn(&Request)>,
    devices: &Rc<RefCell<Devices>>,
) {
    for (direction, level, mute) in [
        (Direction::Output, "playback-volume", "playback-mute"),
        (Direction::Input, "recording-volume", "recording-mute"),
    ] {
        added(
            group,
            (level, "(su)"),
            send,
            devices,
            move |devices, target| {
                target
                    .get::<(String, u32)>()
                    .map_or_else(Vec::new, |(index, level)| {
                        sound::stream_volume(devices, direction, &index, percent(level))
                    })
            },
        );
        added(
            group,
            (mute, "(sb)"),
            send,
            devices,
            move |devices, target| {
                target
                    .get::<(String, bool)>()
                    .and_then(|(index, muted)| {
                        sound::stream_mute(devices, direction, &index, muted)
                    })
                    .into_iter()
                    .collect()
            },
        );
    }
}

/// The speaker test's actions added to `group`: its dialog opened on
/// `page` for an output of `devices`, and a speaker's sound played on
/// `writer` as one of the page's `streams`, its opening held to the
/// page's bound by `bounded`.
fn test_actions(
    group: &gio::SimpleActionGroup,
    writer: &Rc<Writer>,
    devices: &Rc<RefCell<Devices>>,
    streams: &Rc<RefCell<Streams>>,
    page: glib::WeakRef<Page>,
    bounded: &Rc<dyn Fn()>,
) {
    let test = gio::SimpleAction::new("test", Some(typed("s")));
    let held = Rc::clone(devices);
    test.connect_activate(move |_, target| {
        if let (Some(name), Some(page)) = (target.and_then(glib::Variant::str), page.upgrade()) {
            let speakers = speaker_test::offered(&held.borrow(), name);
            adw::prelude::AdwDialogExt::present(
                &speaker_test::dialog(&page, name, &speakers),
                Some(&page),
            );
        }
    });
    group.add_action(&test);
    let speaker = gio::SimpleAction::new("speaker", Some(typed("(sy)")));
    let (writer, playing, bounded) = (Rc::clone(writer), Rc::clone(streams), Rc::clone(bounded));
    speaker.connect_activate(move |_, target| {
        if let Some((sink, position)) = target.and_then(glib::Variant::get::<(String, u8)>) {
            playing
                .borrow_mut()
                .play(&writer, &sink, Position(position));
            bounded();
        }
    });
    group.add_action(&speaker);
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::rc::Rc;

    use atomos_pulseaudio::channels::Position;
    use atomos_pulseaudio::{self as pulse, Defaults, Device, Direction, Request};
    use atomos_system_settings_model::sound::{self, Devices};
    use gio::prelude::*;

    use super::{Answer, FRAME, Streams, Unstarted, bounding, sound_actions};
    use crate::pulse::Writer;
    use crate::settings::SCHEMA;

    /// `check` run with a writer of a memory stream on a main context of
    /// its own; what the writer wrote, once the context has nothing left
    /// to do.
    fn written(check: impl FnOnce(&Rc<Writer>)) -> Vec<u8> {
        let context = glib::MainContext::new();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let bytes = context
            .with_thread_default(|| {
                let output = gio::MemoryOutputStream::new_resizable();
                let writer = Rc::new(Writer::new(output.clone().upcast()));
                check(&writer);
                while context.iteration(false) {}
                output
                    .close(None::<&gio::Cancellable>)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                output.steal_as_bytes().to_vec()
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(acquired);
        bytes
    }

    /// A stereo device of `direction` named `name`.
    fn device(name: &str) -> Device {
        Device {
            name: name.to_owned(),
            description: name.to_owned(),
            volumes: vec![pulse::NORM, pulse::NORM],
            positions: vec![Position::FRONT_LEFT, Position::FRONT_RIGHT],
            muted: false,
            monitor: false,
            card: None,
            ports: Vec::new(),
            port: None,
            form_factor: None,
        }
    }

    /// Devices of an output and an input, each shown.
    fn devices(output: &str, input: &str) -> Devices {
        Devices {
            defaults: Defaults::default(),
            outputs: vec![device(output)],
            inputs: vec![device(input)],
            ..Devices::default()
        }
    }

    /// The request opening the meter of `direction` on `device`.
    fn peaks(direction: Direction, device: &str) -> Request {
        Request::Peaks {
            direction,
            device: device.to_owned(),
            application: SCHEMA.word().to_owned(),
        }
    }

    /// The request opening the speaker test's sound at `position` of the
    /// speakers.
    fn playback(position: Position) -> Request {
        Request::Playback {
            sink: String::from("speakers"),
            position,
            rate: sound::TEST_RATE,
            bytes: u32::try_from(pulse::streams::encoded(&sound::test_sound()).len())
                .unwrap_or(u32::MAX),
            application: SCHEMA.word().to_owned(),
        }
    }

    /// A reply opening a stream on `channel`, the server asking for
    /// `requested` bytes where it plays (none where it records), in the
    /// tags `stream.c` reads: the channel, the index, the buffer, a mono
    /// float sample spec at 25 Hz, the device's index, name and state, the
    /// latency and the format.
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

    #[test]
    fn a_sound_action_without_its_parameter_asks_the_server_nothing() {
        let changes: Rc<RefCell<BTreeSet<u32>>> = Rc::default();
        let streams: Rc<RefCell<Streams>> = Rc::default();
        let calls = Rc::new(Cell::new(0));
        let bounded: Rc<dyn Fn()> = {
            let calls = Rc::clone(&calls);
            Rc::new(move || calls.set(calls.get() + 1))
        };
        let bytes = written(|writer| {
            let group = sound_actions(
                writer,
                &Rc::default(),
                &changes,
                &streams,
                glib::WeakRef::new(),
                &bounded,
            );
            // GIO hands an action no parameter of another type; the
            // signal, emitted by hand, hands none at all.
            for name in group.list_actions() {
                group
                    .lookup_action(&name)
                    .unwrap_or_else(|| panic!("no action {name}"))
                    .emit_by_name::<()>("activate", &[&None::<glib::Variant>]);
            }
            assert!(changes.borrow().is_empty());
            // A device the server does not list is asked nothing of either;
            // a test without its page opens nothing.
            for (name, target) in [
                ("output", "speakers".to_variant()),
                ("output-profile", "analog".to_variant()),
                ("balance", ("speakers", 0.5).to_variant()),
                ("playback-volume", ("3", 50_u32).to_variant()),
                ("recording-mute", ("3", true).to_variant()),
                ("test", "speakers".to_variant()),
            ] {
                group.activate_action(name, Some(&target));
            }
            assert!(changes.borrow().is_empty());
            group.activate_action("output-mute", Some(&("speakers", true).to_variant()));
            assert_eq!(changes.borrow().len(), 1);
            // A speaker's sound played is no change: its opening is held
            // to the page's bound at once.
            assert_eq!(calls.get(), 0);
            group.activate_action("speaker", Some(&("speakers", 1_u8).to_variant()));
            assert_eq!(calls.get(), 1);
            assert_eq!(streams.borrow().sent, [1]);
            assert_eq!(changes.borrow().len(), 1);
        });
        let mut expected = pulse::packet(
            &Request::Mute(Direction::Output, String::from("speakers"), true),
            0,
        );
        expected.extend(pulse::packet(&playback(Position(1)), 1));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn a_meter_follows_the_device_shown_and_closes_the_one_it_showed() {
        let mut streams = Streams::default();
        let bytes = written(|writer| {
            streams.metered(writer, &devices("speakers", "microphone"));
            assert_eq!(streams.meter_on(4), None, "not yet open");
            // The output's stream opens on 4, the input's on 5.
            assert_eq!(streams.replied(writer, 0, &opening(4, None)), Answer::Taken);
            assert_eq!(streams.replied(writer, 1, &opening(5, None)), Answer::Taken);
            assert_eq!(streams.meter_on(4), Some(Direction::Output));
            assert_eq!(streams.meter_on(5), Some(Direction::Input));
            // A peak of silence, then one above it: heard from then on; a
            // channel no meter's carries none of theirs.
            let heard = |streams: &Streams| {
                streams
                    .meters
                    .get(&Direction::Output)
                    .is_some_and(|meter| meter.heard)
            };
            assert_eq!(streams.peaked(4, 0.0), Some(Direction::Output));
            assert!(!heard(&streams));
            assert_eq!(streams.peaked(4, 0.5), Some(Direction::Output));
            assert_eq!(streams.peaked(4, 0.25), Some(Direction::Output));
            assert!(heard(&streams));
            assert_eq!(streams.peaked(9, 0.5), None);
            // The same devices shown again open nothing.
            streams.metered(writer, &devices("speakers", "microphone"));
            // Headphones shown in place of the speakers: the speakers'
            // stream closed, the headphones' opened (tags 2 and 3); the
            // close's reply taken.
            streams.metered(writer, &devices("headphones", "microphone"));
            assert_eq!(streams.meter_on(4), None);
            assert_eq!(streams.replied(writer, 2, &[]), Answer::Taken);
            // The speakers again before the headphones' stream opened: it
            // is closed as it opens (tag 5), the speakers' opened anew (4).
            streams.metered(writer, &devices("speakers", "microphone"));
            assert_eq!(streams.replied(writer, 3, &opening(6, None)), Answer::Taken);
            assert_eq!(streams.meter_on(6), None);
            // A reply of nothing the streams asked is not theirs.
            assert_eq!(streams.replied(writer, 40, &[]), Answer::Others);
            assert_eq!(streams.refused(writer, 40, 1), Answer::Others);
            // A stream whose opening cannot be read is not started.
            assert_eq!(
                streams.replied(writer, 4, &[]),
                Answer::Unstarted(Unstarted::Meter)
            );
        });
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 4), 2));
        expected.extend(pulse::packet(&peaks(Direction::Output, "headphones"), 3));
        expected.extend(pulse::packet(&peaks(Direction::Output, "speakers"), 4));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 6), 5));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn a_refused_meter_is_not_asked_again_and_a_killed_one_is() {
        let mut streams = Streams::default();
        let bytes = written(|writer| {
            let shown = devices("speakers", "microphone");
            streams.metered(writer, &shown);
            assert_eq!(
                streams.refused(writer, 0, 1),
                Answer::Unstarted(Unstarted::Meter)
            );
            assert_eq!(streams.replied(writer, 1, &opening(5, None)), Answer::Taken);
            // Shown again: the refused output is not asked again.
            streams.metered(writer, &shown);
            // The input's stream ended by the server is opened anew (2); a
            // playback stream of its channel is another one.
            streams.killed(Direction::Output, 5);
            assert_eq!(streams.meter_on(5), Some(Direction::Input));
            streams.killed(Direction::Input, 5);
            assert_eq!(streams.meter_on(5), None);
            streams.metered(writer, &shown);
            // No device shown: the input's stream, still opening, is
            // closed as it opens; a refused close is taken.
            streams.metered(writer, &Devices::default());
            assert_eq!(streams.replied(writer, 2, &opening(8, None)), Answer::Taken);
            assert_eq!(streams.refused(writer, 3, 1), Answer::Taken);
        });
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 2));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 8), 3));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn a_refusal_or_an_end_of_a_stream_no_longer_shown_leaves_the_meter_shown() {
        let mut streams = Streams::default();
        let bytes = written(|writer| {
            streams.metered(writer, &devices("speakers", "microphone"));
            // The headphones shown while the speakers' stream is still
            // being opened (2); the speakers' refused then: the
            // headphones' meter is not the one refused, and opens; the
            // refusal is no meter's the page says did not start.
            streams.metered(writer, &devices("headphones", "microphone"));
            assert_eq!(streams.refused(writer, 0, 1), Answer::Taken);
            assert_eq!(streams.replied(writer, 2, &opening(6, None)), Answer::Taken);
            assert_eq!(streams.meter_on(6), Some(Direction::Output));
            // A record stream ended that is no meter's -- the closed
            // speakers' channel -- changes none, the microphone's either.
            assert_eq!(streams.replied(writer, 1, &opening(5, None)), Answer::Taken);
            streams.killed(Direction::Input, 9);
            assert_eq!(streams.meter_on(6), Some(Direction::Output));
            assert_eq!(streams.meter_on(5), Some(Direction::Input));
        });
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        expected.extend(pulse::packet(&peaks(Direction::Output, "headphones"), 2));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn the_test_s_sound_is_written_as_asked_then_drained_and_closed() {
        let mut streams = Streams::default();
        let sound = pulse::streams::encoded(&sound::test_sound());
        let bytes = written(|writer| {
            streams.play(writer, "speakers", Position::FRONT_LEFT);
            // The server asks for one frame and a byte first, the rest
            // later.
            let first = u32::try_from(FRAME + 1).unwrap_or(u32::MAX);
            assert_eq!(
                streams.replied(writer, 0, &opening(2, Some(first))),
                Answer::Taken
            );
            streams.feed(writer, 2, u32::MAX);
            // Asked again once all is written: nothing more.
            streams.feed(writer, 2, 4);
            // The drain answered: the stream closed, its close taken.
            assert_eq!(streams.replied(writer, 1, &[]), Answer::Taken);
            assert_eq!(streams.replied(writer, 2, &[]), Answer::Taken);
            // A test refused is not started; a drain refused: the stream
            // closed.
            streams.play(writer, "speakers", Position::FRONT_RIGHT);
            assert_eq!(
                streams.refused(writer, 3, 1),
                Answer::Unstarted(Unstarted::Test)
            );
            streams.play(writer, "speakers", Position::LFE);
            assert_eq!(
                streams.replied(writer, 4, &opening(3, Some(u32::MAX))),
                Answer::Taken
            );
            assert_eq!(streams.refused(writer, 5, 1), Answer::Taken);
            // A stream killed is written no more.
            streams.play(writer, "speakers", Position::MONO);
            assert_eq!(
                streams.replied(writer, 7, &opening(7, Some(0))),
                Answer::Taken
            );
            streams.killed(Direction::Output, 7);
            streams.feed(writer, 7, u32::MAX);
        });
        let mut expected = pulse::packet(&playback(Position::FRONT_LEFT), 0);
        expected.extend(pulse::streams::data(2, &sound[..FRAME]));
        expected.extend(pulse::streams::data(2, &sound[FRAME..=FRAME]));
        for chunk in sound[FRAME + 1..].chunks(FRAME) {
            expected.extend(pulse::streams::data(2, chunk));
        }
        expected.extend(pulse::packet(&Request::Drain(2), 1));
        expected.extend(pulse::packet(&Request::Close(Direction::Output, 2), 2));
        expected.extend(pulse::packet(&playback(Position::FRONT_RIGHT), 3));
        expected.extend(pulse::packet(&playback(Position::LFE), 4));
        for chunk in sound.chunks(FRAME) {
            expected.extend(pulse::streams::data(3, chunk));
        }
        expected.extend(pulse::packet(&Request::Drain(3), 5));
        expected.extend(pulse::packet(&Request::Close(Direction::Output, 3), 6));
        expected.extend(pulse::packet(&playback(Position::MONO), 7));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn an_opening_that_cannot_be_read_drops_its_stream_alone() {
        // Requirement: decision 0241, the page's own streams. Technique:
        // partition (a reply naming its channel alone, one naming nothing,
        // one of a meter no longer shown). Oracle: what the page sends.
        let mut streams = Streams::default();
        let bytes = written(|writer| {
            streams.metered(writer, &devices("speakers", "microphone"));
            // The output's reply names its channel and no more: that
            // stream closed (2) and not started; the input's opens.
            assert_eq!(
                streams.replied(writer, 0, &opening(4, None)[..5]),
                Answer::Unstarted(Unstarted::Meter)
            );
            assert_eq!(streams.replied(writer, 1, &opening(5, None)), Answer::Taken);
            assert_eq!(streams.meter_on(5), Some(Direction::Input));
            assert_eq!(streams.meter_on(4), None);
            // A test's reply that names nothing: nothing to close.
            streams.play(writer, "speakers", Position::FRONT_LEFT);
            assert_eq!(
                streams.replied(writer, 3, &[]),
                Answer::Unstarted(Unstarted::Test)
            );
            // Another microphone shown, then the first again before the
            // other's stream opened (5, 6): the other's unreadable reply
            // closes its stream (7) and is no meter's the page says.
            streams.metered(writer, &devices("speakers", "headset"));
            streams.metered(writer, &devices("speakers", "microphone"));
            assert_eq!(
                streams.replied(writer, 5, &opening(7, None)[..5]),
                Answer::Taken
            );
        });
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 4), 2));
        expected.extend(pulse::packet(&playback(Position::FRONT_LEFT), 3));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 5), 4));
        expected.extend(pulse::packet(&peaks(Direction::Input, "headset"), 5));
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 6));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 7), 7));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn a_stream_not_answered_within_the_page_s_bound_is_given_up_and_closed_when_answered() {
        // Requirement: decision 0241, every opening within the page's
        // bound. Technique: state transition (waited for, given up, a late
        // reply or refusal). Oracle: what the page sends, and that a given
        // up meter is not asked again for its device.
        let bound = crate::sources::ANSWER;
        let mut streams = Streams::default();
        let sound = pulse::streams::encoded(&sound::test_sound());
        let bytes = written(|writer| {
            streams.metered(writer, &devices("speakers", "microphone"));
            assert_eq!(streams.sent, [0, 1], "each held to the bound");
            // The output's opening given up: not started. The input's,
            // answered in time, is given up no more.
            assert_eq!(streams.expired(writer, 0, bound), Some(Unstarted::Meter));
            assert_eq!(streams.replied(writer, 1, &opening(5, None)), Answer::Taken);
            assert_eq!(streams.expired(writer, 1, bound), None);
            // The output's late reply: its stream closed (2), no meter's.
            assert_eq!(streams.replied(writer, 0, &opening(4, None)), Answer::Taken);
            assert_eq!(streams.meter_on(4), None);
            assert_eq!(streams.replied(writer, 2, &[]), Answer::Taken);
            // Shown again: the given-up meter is not asked again.
            streams.metered(writer, &devices("speakers", "microphone"));
            // A test given up (3): not started; its late refusal taken,
            // once.
            streams.play(writer, "speakers", Position::FRONT_LEFT);
            assert_eq!(streams.expired(writer, 3, bound), Some(Unstarted::Test));
            assert_eq!(streams.refused(writer, 3, 1), Answer::Taken);
            assert_eq!(streams.refused(writer, 3, 1), Answer::Others);
            // A test whose drain (5) is given up: its stream closed at
            // once (6), the late drain taken.
            streams.play(writer, "speakers", Position::FRONT_RIGHT);
            assert_eq!(
                streams.replied(writer, 4, &opening(6, Some(u32::MAX))),
                Answer::Taken
            );
            assert_eq!(streams.expired(writer, 5, bound), None);
            assert_eq!(streams.replied(writer, 5, &[]), Answer::Taken);
            assert_eq!(streams.replied(writer, 6, &[]), Answer::Taken);
            // A meter of a device no longer shown given up is no meter the
            // page says (7, then 8 as the speakers come back).
            streams.metered(writer, &devices("headphones", "microphone"));
            streams.metered(writer, &devices("speakers", "microphone"));
            assert_eq!(streams.expired(writer, 7, bound), None);
            // A request of no stream's, and one answered, give nothing up.
            assert_eq!(streams.expired(writer, 40, bound), None);
            assert_eq!(streams.expired(writer, 2, bound), None);
            assert_eq!(streams.sent, [0, 1, 3, 4, 5, 7, 8]);
        });
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        expected.extend(pulse::packet(&Request::Close(Direction::Input, 4), 2));
        expected.extend(pulse::packet(&playback(Position::FRONT_LEFT), 3));
        expected.extend(pulse::packet(&playback(Position::FRONT_RIGHT), 4));
        for chunk in sound.chunks(FRAME) {
            expected.extend(pulse::streams::data(6, chunk));
        }
        expected.extend(pulse::packet(&Request::Drain(6), 5));
        expected.extend(pulse::packet(&Request::Close(Direction::Output, 6), 6));
        expected.extend(pulse::packet(&peaks(Direction::Output, "headphones"), 7));
        expected.extend(pulse::packet(&peaks(Direction::Output, "speakers"), 8));
        assert_eq!(bytes, expected);
    }

    /// The page's bound passed: what it set on the default main context,
    /// as GTK's main loop runs it, run until nothing is left.
    fn passed() {
        let context = glib::MainContext::default();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        while context.iteration(false) {}
        drop(acquired);
    }

    #[test]
    fn a_stream_is_held_to_the_bound_only_while_the_page_holds_its_streams() {
        // Requirement: decision 0241, every opening within the page's
        // bound, and a page closed meanwhile gives nothing up. Technique:
        // state transition (held to the bound, the bound passed with the
        // window closed; the streams gone before the bound is set, and
        // before it passes). Oracle: what the page sends and what it still
        // waits for, by hand.
        let bound = std::time::Duration::ZERO;
        let held = Rc::new(RefCell::new(Streams::default()));
        let bytes = written(|writer| {
            held.borrow_mut()
                .metered(writer, &devices("speakers", "microphone"));
            let bounded = bounding(&held, writer, glib::WeakRef::new(), bound);
            bounded();
            assert!(held.borrow().sent.is_empty(), "each held to the bound");
            passed();
        });
        // The bound passed: both openings given up, though no window is
        // open to say the meter that did not start.
        assert_eq!(held.borrow().opening.len(), 0, "{:?}", held.borrow());
        assert_eq!(held.borrow().abandoned.len(), 2, "{:?}", held.borrow());
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        assert_eq!(bytes, expected);
        // The streams gone: before the bound is set, nothing is held to
        // it; before it passes, nothing is given up.
        let bytes = written(|writer| {
            let streams = Rc::new(RefCell::new(Streams::default()));
            streams
                .borrow_mut()
                .metered(writer, &devices("speakers", "microphone"));
            let bounded = bounding(&streams, writer, glib::WeakRef::new(), bound);
            bounded();
            let gone = Rc::new(RefCell::new(Streams::default()));
            gone.borrow_mut().sent.push(9);
            let unheld = bounding(&gone, writer, glib::WeakRef::new(), bound);
            drop(gone);
            unheld();
            drop(streams);
            passed();
        });
        let mut expected = pulse::packet(&peaks(Direction::Output, "speakers"), 0);
        expected.extend(pulse::packet(&peaks(Direction::Input, "microphone"), 1));
        assert_eq!(bytes, expected);
    }
}
