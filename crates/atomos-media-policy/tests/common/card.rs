// SPDX-License-Identifier: Apache-2.0

//! A sound card's device stood in for, as no build machine has a sound
//! card: what ALSA's ACP device says of a card of an analog profile -- a
//! speaker and a headphone jack on its playback device, a microphone on
//! its capture device -- and of a professional profile, in the order and
//! the form the device says it: its information when it is made, each
//! parameter it is asked for, each node it offers. Its nodes are made of
//! the daemon's own null sink (`support.null-audio-sink`), which runs on
//! the daemon's clock. The test changes what the card says: a jack
//! plugged, a node offered more often than it can be named or of a
//! factory the daemon has not, a setting refused, the card refused, the
//! card's loop failing. As ACP, it probes its playback device as it is
//! made, where the test asks it to: one a node holds open is busy, and its
//! profile's playback is none.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use atomos_media_policy::service::{CardDevice, Cards};
use atomos_pipewire::connection::Connection;
use atomos_pipewire::param::{ParamId, Profile, Props, Route};
use atomos_pipewire::pod::{Elements, Object, Property, Text, Value};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Event as Heard, Interface, NodeState};
use atomos_spa::{Error, Event, Info, Kind, ParamInfo, Sequence, Status, Unreadable};
use atomos_testkit::timeout::Timeout;

/// `SPA_PARAM_INFO_SERIAL`, `<spa/param/param.h>`: flipped where a
/// parameter changed.
const SERIAL: u32 = 1;

/// `SPA_PARAM_INFO_READ | SPA_PARAM_INFO_WRITE`.
const READ_WRITE: u32 = 2 | 4;

/// `SPA_TYPE_OBJECT_ParamProfile`.
const OBJECT_PROFILE: u32 = 0x4_0007;

/// `SPA_TYPE_OBJECT_ParamRoute`.
const OBJECT_ROUTE: u32 = 0x4_0009;

/// The volume ACP gives a route first, as the spike measured it on
/// QEMU's card.
pub(crate) const ACP_FIRST: f32 = 0.064_563;

/// The analog profile's index.
pub(crate) const ANALOG: i32 = 1;

/// The professional profile's index.
pub(crate) const PRO: i32 = 2;

/// The speaker's route.
const SPEAKER: i32 = 0;

/// The headphone jack's route.
const HEADPHONES: i32 = 1;

/// The microphone's route.
const MICROPHONE: i32 = 2;

/// What the card is and says, shared by the test and the policy's thread.
#[derive(Debug, Default)]
pub(crate) struct Said {
    /// What the device says next.
    queue: Vec<Event>,
    /// What the card says of itself, unasked, once its loop is next
    /// dispatched: as SPA's device says a jack's change, from its loop
    /// alone.
    arriving: Vec<Event>,
    /// Its profile's index.
    profile: i32,
    /// Whether the profile was chosen for the person.
    profile_saved: bool,
    /// Whether something is plugged into the headphone jack.
    plugged: bool,
    /// Each route's volumes and whether they were chosen for the person,
    /// by the route's index.
    volumes: BTreeMap<i32, (Props, bool)>,
    /// The route a client made active on each device of the profile.
    chosen: BTreeMap<i32, i32>,
    /// The last sequence a parameter was asked under.
    sequence: i32,
    /// Each parameter the policy set, in its order.
    set: Vec<(ParamId, Value)>,
    /// How many times its routes were asked for.
    asked_routes: usize,
    /// How many times its device was asked to be made.
    opened: usize,
    /// What fails, as the test asks.
    faults: BTreeSet<Fault>,
    /// The daemon's directory and the node whose device is its playback
    /// device, which it probes as it is made.
    probed: Option<(OwnedFd, String)>,
}

/// What the test makes the card fail at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Fault {
    /// The card's loop, when it is next dispatched.
    Loop,
    /// The card's device, when it is next made.
    Card,
    /// Every setting.
    Settings,
}

/// The card's host, which the policy is given in place of SPA's.
#[derive(Debug, Clone)]
pub(crate) struct StandIn {
    /// What the card is and says.
    said: Arc<Mutex<Said>>,
    /// Told whenever the policy asked something of the card.
    asked: Arc<Condvar>,
    /// The end the test wakes the policy through.
    waking: Arc<UnixStream>,
    /// The end the policy waits on.
    woken: Arc<UnixStream>,
}

impl StandIn {
    /// A card of the analog profile, nothing plugged into its jack.
    pub(crate) fn new() -> Self {
        let (waking, woken) = UnixStream::pair().expect("a pair of sockets");
        woken.set_nonblocking(true).expect("not waiting");
        let said = Said {
            profile: ANALOG,
            ..Said::default()
        };
        Self {
            said: Arc::new(Mutex::new(said)),
            asked: Arc::new(Condvar::new()),
            waking: Arc::new(waking),
            woken: Arc::new(woken),
        }
    }

    /// What the card is and says, held.
    fn said(&self) -> MutexGuard<'_, Said> {
        self.said.lock().expect("not poisoned")
    }

    /// Each parameter the policy set, in its order.
    pub(crate) fn set(&self) -> Vec<(ParamId, Value)> {
        self.said().set.clone()
    }

    /// How many times its routes were asked for.
    pub(crate) fn asked_routes(&self) -> usize {
        self.said().asked_routes
    }

    /// How many times its device was asked to be made.
    pub(crate) fn opened(&self) -> usize {
        self.said().opened
    }

    /// Waits until `done` holds of what the card was asked, as the policy
    /// asks it, an answer's timeout at most: whether it held.
    fn waited(&self, done: impl Fn(&Said) -> bool) -> bool {
        let said = self.said();
        let (said, _) = self
            .asked
            .wait_timeout_while(said, Timeout::Answer.duration(), |said| !done(said))
            .expect("not poisoned");
        done(&said)
    }

    /// Waits until its routes were asked for more than `count` times:
    /// whether they were.
    pub(crate) fn routes_asked_past(&self, count: usize) -> bool {
        self.waited(|said| said.asked_routes > count)
    }

    /// Waits until its device was asked to be made more than `count`
    /// times: whether it was.
    pub(crate) fn opened_past(&self, count: usize) -> bool {
        self.waited(|said| said.opened > count)
    }

    /// Its profile's index.
    pub(crate) fn profile(&self) -> i32 {
        self.said().profile
    }

    /// The card's device refused from now on, as ALSA's plugin refuses a
    /// card it cannot open.
    pub(crate) fn refuse(&self) {
        self.said().faults.insert(Fault::Card);
    }

    /// Every setting refused from now on, or taken again.
    pub(crate) fn refusing(&self, refusing: bool) {
        let mut said = self.said();
        if refusing {
            said.faults.insert(Fault::Settings);
        } else {
            said.faults.remove(&Fault::Settings);
        }
    }

    /// Something plugged into the headphone jack, or pulled out: the
    /// device makes the headphones its playback's route, or the speaker,
    /// and says its routes changed, with a word it says no more of and
    /// one that cannot be read.
    pub(crate) fn plug(&self, plugged: bool) {
        {
            let mut said = self.said();
            said.plugged = plugged;
            said.chosen.remove(&0);
            said.arriving
                .push(changed(&[ParamId::Route, ParamId::EnumRoute]));
            said.arriving.push(Event::Event(Value::Int(0)));
            // A parameter it says of itself that the policy does not
            // follow, and a node it never offered said gone.
            said.arriving.push(Event::Param {
                sequence: Sequence::new(0),
                id: ParamId::Props.number(),
                index: 0,
                next: 1,
                param: Props::default().value(),
            });
            said.arriving.push(Event::Removed { id: 77 });
            said.arriving
                .push(Event::Unreadable(Unreadable::Overflow(1)));
        }
        self.wake();
    }

    /// Its profile's nodes offered again, as ACP offers them when its
    /// profile is set anew, and its routes said changed.
    pub(crate) fn offer_again(&self) {
        {
            let mut said = self.said();
            let offered = nodes_of(said.profile);
            said.arriving.extend(offered);
            said.arriving
                .push(changed(&[ParamId::Route, ParamId::EnumRoute]));
        }
        self.wake();
    }

    /// Nodes offered past what can be named -- the playback node's
    /// profile `count` times over -- and one of a factory the daemon has
    /// not.
    pub(crate) fn crowd(&self, count: u32) {
        {
            let mut said = self.said();
            for id in 0..count {
                said.arriving.push(node(100 + id, "playback", 0, "crowded"));
            }
            // The professional profile's node said again, changed, and an
            // object of another kind than a node.
            said.arriving.push(node(2, "playback", 0, "pro-output-0"));
            let mut other = node(98, "playback", 0, "other");
            if let Event::Object { object, .. } = &mut other {
                object.kind = Kind::Other(text("Spa:Pointer:Interface:Device"));
            }
            said.arriving.push(other);
            let mut unmade = node(99, "playback", 0, "unmade");
            if let Event::Object { object, .. } = &mut unmade {
                object.factory = text("no-such-factory");
            }
            said.arriving.push(unmade);
        }
        self.wake();
    }

    /// Its playback device probed from now on as it is made, as ACP probes
    /// each profile's: busy while the node `node` of the daemon in
    /// `directory` holds it open -- is there and not suspended --, the
    /// profile's playback then none.
    pub(crate) fn probing(&self, directory: OwnedFd, node: &str) {
        self.said().probed = Some((directory, node.to_owned()));
    }

    /// The card's loop failing when it is next dispatched.
    pub(crate) fn fail(&self) {
        self.said().faults.insert(Fault::Loop);
        self.wake();
    }

    /// The policy woken to hear the card.
    fn wake(&self) {
        (&*self.waking).write_all(b"w").expect("woken");
    }
}

impl Cards for StandIn {
    type Device = Played;

    fn descriptor(&self) -> BorrowedFd<'_> {
        self.woken.as_fd()
    }

    fn dispatch(&self) -> Result<(), Error> {
        let mut buffer = [0_u8; 64];
        while (&*self.woken).read(&mut buffer).is_ok_and(|read| read > 0) {}
        let mut said = self.said();
        if said.faults.contains(&Fault::Loop) {
            return Err(Error::Exhausted);
        }
        let arriving = std::mem::take(&mut said.arriving);
        said.queue.extend(arriving);
        Ok(())
    }

    fn card(&self, properties: &Properties) -> Result<Played, Error> {
        let mut said = self.said();
        said.opened += 1;
        self.asked.notify_all();
        if said.faults.contains(&Fault::Card) {
            return Err(Error::Refused {
                factory: "api.alsa.acp.device".to_owned(),
                status: Status(-2),
            });
        }
        assert!(
            properties.get("api.alsa.path").is_some(),
            "the card is named"
        );
        let busy = said
            .probed
            .as_ref()
            .is_some_and(|(directory, node)| held_open(directory.as_fd(), node));
        let information = Properties::new()
            .with(text("alsa.card_name"), text("Stand-in Audio"))
            .with(text("api.alsa.card.name"), text("Stand-in Audio"));
        said.queue.push(Event::Info(Info {
            flags: None,
            properties: Some(information),
            params: Some(params(&[])),
        }));
        let profile = said.profile;
        said.queue.extend(
            nodes_of(profile)
                .into_iter()
                .filter(|offered| !(busy && is_playback(offered))),
        );
        drop(said);
        Ok(Played {
            said: Arc::clone(&self.said),
            asked: Arc::clone(&self.asked),
        })
    }
}

/// The card's device.
#[derive(Debug)]
pub(crate) struct Played {
    /// What the card is and says.
    said: Arc<Mutex<Said>>,
    /// Told whenever the policy asked something of the card.
    asked: Arc<Condvar>,
}

impl Played {
    /// What the card is and says, held.
    fn said(&self) -> MutexGuard<'_, Said> {
        self.said.lock().expect("not poisoned")
    }
}

impl CardDevice for Played {
    fn events(&self) -> Vec<Event> {
        std::mem::take(&mut self.said().queue)
    }

    fn enum_params(&self, id: ParamId, start: u32, count: u32) -> Result<Sequence, Error> {
        let mut said = self.said();
        said.sequence += 1;
        let sequence = Sequence::new(said.sequence);
        let values = match id {
            ParamId::EnumProfile => (0..=PRO).map(|index| profile(index, None)).collect(),
            ParamId::Profile => vec![profile(said.profile, Some(said.profile_saved))],
            ParamId::EnumRoute => {
                said.asked_routes += 1;
                self.asked.notify_all();
                (SPEAKER..=MICROPHONE)
                    .map(|index| route(index, &said, None))
                    .collect()
            }
            ParamId::Route => active(&said)
                .into_iter()
                .map(|(device, index)| route(index, &said, Some(device)))
                .collect(),
            ParamId::EnumPortConfig => {
                return Err(Error::Failed {
                    method: "enum_params",
                    status: Status(-2),
                });
            }
            _ => {
                said.queue.push(Event::Failed {
                    sequence,
                    status: Status(-2),
                });
                return Ok(sequence);
            }
        };
        let id = id.number();
        let shown: Vec<Event> = values
            .into_iter()
            .zip(0_u32..)
            .skip(usize::try_from(start).unwrap_or(usize::MAX))
            .take(usize::try_from(count).unwrap_or(usize::MAX))
            .map(|(param, index)| Event::Param {
                sequence,
                id,
                index,
                next: index + 1,
                param,
            })
            .collect();
        said.queue.extend(shown);
        said.queue.push(Event::Done { sequence });
        Ok(sequence)
    }

    fn set_param(&self, id: ParamId, param: &Value) -> Result<(), Error> {
        let mut said = self.said();
        if said.faults.contains(&Fault::Settings) {
            return Err(Error::Failed {
                method: "set_param",
                status: Status(-22),
            });
        }
        said.set.push((id, param.clone()));
        self.asked.notify_all();
        match id {
            ParamId::Profile => {
                let index = Profile::of(param).expect("a profile").index;
                said.profile_saved = Profile::saved(param);
                if index != said.profile {
                    let before = said.profile;
                    said.queue
                        .extend(
                            nodes_of(before)
                                .into_iter()
                                .filter_map(|offered| match offered {
                                    Event::Object { id, .. } => Some(Event::Removed { id }),
                                    _ => None,
                                }),
                        );
                    said.profile = index;
                    said.chosen.clear();
                    said.queue.extend(nodes_of(index));
                }
                said.queue
                    .push(changed(&[ParamId::Profile, ParamId::Route]));
            }
            ParamId::Route => {
                let (index, device, props) = chosen(param);
                let saved = Route::saved(param);
                said.chosen.insert(device, index);
                said.volumes.insert(index, (props, saved));
                said.queue.push(changed(&[ParamId::Route]));
            }
            _ => {}
        }
        Ok(())
    }
}

/// What a `Route` set says (`Route::chosen`): the route's index, the
/// profile's device it is made active on, and its volumes.
pub(crate) fn chosen(param: &Value) -> (i32, i32, Props) {
    let Value::Object(object) = param else {
        panic!("a route is an object: {param:?}");
    };
    let key = |key: u32| {
        object
            .properties
            .iter()
            .find(|property| property.key == key)
            .map(|property| &property.value)
    };
    let int = |wanted: u32| match key(wanted) {
        Some(Value::Int(value)) => *value,
        other => panic!("key {wanted} is no Int: {other:?}"),
    };
    let props = key(10).map_or_else(Props::default, |props| {
        Props::of(props).expect("its volumes")
    });
    (int(1), int(3), props)
}

/// `word` as a dictionary's string.
fn text(word: &str) -> Text {
    Text::new(word).expect("no NUL")
}

/// The device's information: each of its parameters, those of `ids`
/// said changed, as ACP says them whole each time.
fn changed(ids: &[ParamId]) -> Event {
    Event::Info(Info {
        flags: None,
        properties: None,
        params: Some(params(ids)),
    })
}

/// Each parameter the device has, those of `changed` with their serial
/// flipped.
fn params(changed: &[ParamId]) -> Vec<ParamInfo> {
    [
        ParamId::EnumProfile,
        ParamId::Profile,
        ParamId::EnumRoute,
        ParamId::Route,
        // Listed, as ACP lists it, and refused when asked for: the
        // stand-in has no ports to say.
        ParamId::EnumPortConfig,
    ]
    .into_iter()
    .map(|id| ParamInfo {
        id: id.number(),
        flags: if changed.contains(&id) {
            READ_WRITE | SERIAL
        } else {
            READ_WRITE
        },
    })
    .collect()
}

/// Whether the node named `node` of the daemon in `directory` holds its
/// device open: is there, and the daemon says it is not suspended.
fn held_open(directory: BorrowedFd<'_>, node: &str) -> bool {
    let mut probe = Connection::open(
        directory,
        crate::common::daemon::MANAGER,
        &Properties::new(),
        Timeout::Answer.duration(),
    )
    .expect("the daemon probed");
    probe
        .roundtrip(Timeout::Answer.duration())
        .expect("its globals");
    let Some(global) = probe
        .registry()
        .of(Interface::Node)
        .find(|global| global.properties.get("node.name").and_then(Text::to_str) == Some(node))
        .map(|global| global.id)
    else {
        return false;
    };
    let _bound = probe
        .bind_object(global, Timeout::Answer.duration())
        .expect("the node bound");
    loop {
        match probe
            .receive(Timeout::Answer.duration())
            .expect("its state")
        {
            Some(Heard::NodeInfo(info)) if info.id == global && info.state.is_some() => {
                return info.state != Some(NodeState::Suspended);
            }
            Some(_) => {}
            None => panic!("node {node} said no state"),
        }
    }
}

/// Whether `offered` is a node of playback.
fn is_playback(offered: &Event) -> bool {
    matches!(offered, Event::Object { object, .. }
        if object.properties.as_ref().and_then(|properties| properties.get("api.alsa.pcm.stream")).and_then(Text::to_str) == Some("playback"))
}

/// The nodes the profile `index` offers.
fn nodes_of(index: i32) -> Vec<Event> {
    match index {
        ANALOG => vec![
            node(0, "playback", 0, "analog-stereo"),
            node(1, "capture", 1, "analog-stereo"),
        ],
        PRO => vec![node(2, "playback", 0, "pro-output-0")],
        _ => Vec::new(),
    }
}

/// The node `id` the device offers: of `stream` (`playback`), on the
/// profile's device `device`, its profile's name `profile`.
fn node(id: u32, stream: &str, device: i32, profile: &str) -> Event {
    let properties = [
        ("api.alsa.path", format!("front:99,{device}")),
        ("api.alsa.pcm.stream", stream.to_owned()),
        ("api.alsa.pcm.device", device.to_string()),
        ("card.profile.device", device.to_string()),
        ("device.profile.name", profile.to_owned()),
        ("device.profile.description", "Analog Stereo".to_owned()),
        ("audio.channels", "2".to_owned()),
        ("audio.position", "[ FL, FR ]".to_owned()),
    ]
    .into_iter()
    // The professional profile's node says no positions: its channels
    // are the card's own, laid out by nobody.
    .filter(|(key, _)| !(profile.starts_with("pro-") && *key == "audio.position"))
    .fold(Properties::new(), |all, (key, value)| {
        all.with(text(key), text(&value))
    });
    Event::Object {
        id,
        object: atomos_spa::Object {
            kind: Kind::Node,
            factory: text("support.null-audio-sink"),
            flags: None,
            properties: Some(properties),
        },
    }
}

/// `key` set to `value` in an object.
const fn property(key: u32, value: Value) -> Property {
    Property {
        key,
        flags: 0,
        value,
    }
}

/// The profile `index`, chosen for the person where `saved` says so, said
/// as the current one.
fn profile(index: i32, saved: Option<bool>) -> Value {
    let name = match index {
        ANALOG => "output:analog-stereo+input:analog-stereo",
        PRO => "pro-audio",
        _ => "off",
    };
    let mut properties = vec![
        property(1, Value::Int(index)),
        property(2, Value::String(text(name))),
        property(3, Value::String(text(name))),
        // `SPA_PARAM_AVAILABILITY_yes`.
        property(5, Value::Id(2)),
    ];
    if let Some(saved) = saved {
        properties.push(property(8, Value::Bool(saved)));
    }
    Value::Object(Object {
        kind: OBJECT_PROFILE,
        id: ParamId::Profile.number(),
        properties,
    })
}

/// The route active on each device of the profile, by the device.
fn active(said: &Said) -> BTreeMap<i32, i32> {
    if said.profile != ANALOG {
        return BTreeMap::new();
    }
    let playback = if said.plugged { HEADPHONES } else { SPEAKER };
    let mut active = BTreeMap::from([(0, playback), (1, MICROPHONE)]);
    active.extend(said.chosen.iter().map(|(device, index)| (*device, *index)));
    active
}

/// The route `index`, as the device lists it, or as it is active on the
/// profile's device `device`.
fn route(index: i32, said: &Said, device: Option<i32>) -> Value {
    let (name, input, on, available) = match index {
        SPEAKER => ("analog-output-speaker", false, 0, 0),
        HEADPHONES => (
            "analog-output-headphones",
            false,
            0,
            if said.plugged { 2 } else { 1 },
        ),
        _ => ("analog-input-mic", true, 1, 0),
    };
    let mut properties = vec![
        property(1, Value::Int(index)),
        property(2, Value::Id(u32::from(!input))),
        property(4, Value::String(text(name))),
        property(7, Value::Id(available)),
        property(9, Value::Array(Elements::Int(vec![ANALOG]))),
        property(11, Value::Array(Elements::Int(vec![on]))),
    ];
    if let Some(device) = device {
        let (props, saved) = said.volumes.get(&index).cloned().unwrap_or_else(|| {
            (
                Props {
                    volume: None,
                    mute: Some(false),
                    channel_volumes: Some(vec![ACP_FIRST; 2]),
                    channel_map: None,
                },
                false,
            )
        });
        properties.push(property(3, Value::Int(device)));
        properties.push(property(10, props.value()));
        properties.push(property(13, Value::Bool(saved)));
    }
    Value::Object(Object {
        kind: OBJECT_ROUTE,
        id: ParamId::Route.number(),
        properties,
    })
}
