// SPDX-License-Identifier: Apache-2.0

//! The policy at work: one loop over everything it hears -- PipeWire's
//! daemon, SPA's loop of the cards it hosts, the kernel's announcements of
//! sound cards, the files of `/dev/snd` whose access logind grants, and
//! logind on the system bus -- that tells the decisions of the other
//! modules what was heard and does what they decide. Nothing is polled:
//! atomos's one event loop ([`atomos_event_loop`], decision 0149) waits on
//! the descriptors, on the devices' files through its one watch of the file
//! system ([`FileWatch`]) and on the moment the next idle node is due.
//!
//! A card is hosted while the kernel has it, the person may open it --
//! logind's `uaccess` grants it to the session at the seat's screen, after
//! the kernel announced the card -- and the person's session is the one at
//! the screen. Once the session leaves the screen, the card stays hosted
//! and what plays plays on, but each of its nodes that records is taken
//! away, which closes its capture device, and made anew once the session
//! is back; meanwhile the graph links no stream that records
//! (REQ-MEDIAPOLICY-23). It is hosted as WirePlumber hosts it: ALSA's ACP device of
//! SPA's loaded in this process ([`atomos_spa`]), exported to the daemon
//! (`client-device`), and each node it offers made in the daemon by its
//! `adapter` factory, named, ranked and described by [`crate::nodes`], its
//! ports laid out as one port of floats per channel. The daemon calls the
//! exported device for what clients ask of it -- the Settings' profiles,
//! routes and volumes --, which the loop answers from the device.
//!
//! The device is this connection's and goes with it where the policy ends;
//! the nodes and the links linger in the daemon (`object.linger`), so that
//! what plays plays on. The service manager starts the policy again, which
//! knows each such node by its name as its card's, follows it -- links
//! streams to it, suspends it when idle -- and hosts the card only once the
//! daemon closed the node's device: ACP probes each profile's PCMs as it
//! opens a card, and one held open would be busy and its profiles taken
//! for none. Then it makes each node anew in its place, with the device it
//! exported now; a node it finds no card for it takes away.
//!
//! A camera ([`crate::cameras`]) is hosted by the same rule -- the kernel
//! has it, the person may open its device file, the session is at the
//! screen -- and only where udev says it captures: its node is made in the
//! daemon by `spa-node-factory` as SPA's V4L2 source, which the daemon
//! loads, and taken away as the camera, the person's access or the
//! session's place at the screen goes. It goes with this connection, as a
//! camera's stream does not play on without a program that shows it.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, FileChange, FileWatch, Generic, LoopHandle, PostAction};
use atomos_journal::Priority;
use atomos_journal::message::media_policy::{
    MEDIA_POLICY_CAMERA_LEFT, MEDIA_POLICY_CAMERA_NOT_TAKEN, MEDIA_POLICY_CAMERA_TAKEN,
    MEDIA_POLICY_CAPTURE_CLOSED, MEDIA_POLICY_CAPTURE_OPENED, MEDIA_POLICY_CARD_LEFT,
    MEDIA_POLICY_CARD_NOT_TAKEN, MEDIA_POLICY_CARD_TAKEN, MEDIA_POLICY_CHOICE_PASSED,
    MEDIA_POLICY_CHOICES_NOT_KEPT, MEDIA_POLICY_REFUSED,
};
use atomos_pipewire::client_device::{SpaDeviceEvent, SpaDeviceInfo, SpaDeviceMethod};
use atomos_pipewire::connection::{self, Connection, Exported, Proxy};
use atomos_pipewire::param::{
    self, Channel, DspFormat, NodeCommand, ParamId, PortConfigMode, Profile, Props, Route,
};
use atomos_pipewire::pod::{self, Text, Value};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Direction, Event, Interface, NodeState, ParamInfo};
use atomos_spa::{Device, Host};
use atomos_syscall::fs::{Access, AtFlags};
use atomos_syscall::net::netlink::uevent;
use atomos_syscall_process::Errno;

use crate::cameras;
use crate::cards::{self, Change};
use crate::choices::{self, Choices, Endpoint};
use crate::defaults;
use crate::graph::{Ask, Graph, Node, Running};
use crate::names;
use crate::nodes;
use crate::profiles::{self, Card, Set};
use crate::seat::{self, Heard};

/// How long one call to the daemon or the bus is waited for.
pub const CALL: Duration = Duration::from_secs(2);

/// The graph's rate where the daemon says none (`default.clock.rate`).
pub const RATE: i32 = 48_000;

/// The daemon's socket for its session manager, which the access module
/// leaves unrestricted (`pipewire-0-manager`, as WirePlumber reaches it).
pub const MANAGER_SOCKET: &str = "pipewire-0-manager";

/// The `default` metadata's name.
const DEFAULT_METADATA: &str = "default";

/// The kernel's announcements the policy hears: of its sound cards and its
/// video devices, the cameras.
const DEVICES: uevent::Matcher<'static> =
    uevent::Matcher::Subsystem(&[b"sound", cameras::SUBSYSTEM.as_bytes()]);

/// What one announcement read says, kept beyond the buffer it was read
/// into.
enum Told {
    /// Announcements were lost: what they said is read from sysfs.
    Lost,
    /// What an announcement says of a video device and of a sound card.
    Changed(Option<cameras::Change>, Option<Change>),
}

/// What ended the policy.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// PipeWire's daemon failed or went.
    #[error("PipeWire's daemon")]
    Daemon(#[from] connection::Error),
    /// The system bus failed or went.
    #[error("the system bus")]
    Bus(#[from] atomos_dbus::connection::Error),
    /// SPA's loop, or a card's plugin, failed.
    #[error("SPA's loop")]
    Spa(#[from] atomos_spa::Error),
    /// The event loop failed, or refused a source.
    #[error("the event loop")]
    Loop(#[from] atomos_event_loop::Error),
    /// A directory of device files could not be watched.
    #[error("{what}")]
    Watch {
        /// Which.
        what: &'static str,
        /// Why not.
        #[source]
        error: atomos_event_loop::Error,
    },
    /// The loop's own descriptor of what it is to wait on could not be
    /// had: the process holds as many as it may.
    #[error("the event loop's own descriptor")]
    Descriptor(#[from] std::io::Error),
    /// A call of the kernel's failed.
    #[error("{what}")]
    System {
        /// What was called.
        what: &'static str,
        /// What the kernel answered.
        #[source]
        errno: Errno,
    },
}

/// What the loop's sources said in one dispatch: what the turn handles
/// after it, in the order it always has.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each of the loop's sources heard or not, apart from the others: a record of them"
)]
struct Ready {
    /// The daemon said something.
    daemon: bool,
    /// SPA's loop of the cards has something due.
    cards: bool,
    /// The kernel announced something.
    kernel: bool,
    /// The system bus said something.
    bus: bool,
    /// A device's file was made, gone or its access changed.
    devices: bool,
    /// The watch of `/dev/snd` ended with its directory: it is watched
    /// again once the kernel announces a card.
    sound_unwatched: bool,
}

/// `descriptor` waited on by the loop of `handle` until it has something
/// to read, which `heard` marks: through a descriptor of the loop's own of
/// the same open file, as the loop holds what it waits on.
fn waited_on(
    handle: &LoopHandle<Ready>,
    descriptor: BorrowedFd<'_>,
    heard: fn(&mut Ready),
) -> Result<(), Error> {
    let source = Generic::<_, Infallible>::new(descriptor.try_clone_to_owned()?);
    handle.insert_source(source, move |_, ready: &mut Ready| {
        heard(ready);
        Ok(PostAction::Continue)
    })?;
    Ok(())
}

/// `/dev/snd`, `place`, watched by the loop of `handle` for a device file
/// made, gone or its access changed: whether it is, `false` where it is
/// not there yet -- a machine with no sound device has none until the
/// kernel announces its first card.
fn sound_watched(handle: &LoopHandle<Ready>, place: &Path) -> Result<bool, Error> {
    match FileWatch::directory(place) {
        Ok(watch) => {
            handle.insert_source(watch, |change, ready: &mut Ready| {
                told(&change, ready, true);
            })?;
            Ok(true)
        }
        Err(atomos_event_loop::Error::Kernel {
            errno: Errno::NOENT,
            ..
        }) => Ok(false),
        Err(error) => Err(Error::Watch {
            what: "a watch of /dev/snd",
            error,
        }),
    }
}

/// What a watch of the devices' files telling `change` marks in `ready`
/// -- the watch of `/dev/snd` where `sound`: a file made, gone, moved or
/// its access changed, or changes lost, as each may make, take or grant a
/// device; never a file's contents written, which says nothing of one, so
/// that a write to `/dev/null` beside the video devices wakes the policy
/// for nothing more than the watch's read. The end of the watch of
/// `/dev/snd` with its directory is marked, so that it is made again.
fn told(change: &FileChange, ready: &mut Ready, sound: bool) {
    match change {
        FileChange::Changed(_)
        | FileChange::ChangesDone(_)
        | FileChange::Read(_)
        | FileChange::Listed => {}
        FileChange::Ended => {
            ready.devices = true;
            ready.sound_unwatched |= sound;
        }
        FileChange::Created(_)
        | FileChange::MetadataChanged(_)
        | FileChange::Moved { .. }
        | FileChange::Deleted(_)
        | FileChange::Replaced(_)
        | FileChange::Lost => ready.devices = true,
    }
}

/// What hosts the cards' devices: SPA's ALSA plugin in this process
/// ([`Host`]), or a test's stand-in that says what a card's device says.
pub trait Cards: std::fmt::Debug {
    /// A card's device.
    type Device: CardDevice + std::fmt::Debug;

    /// The descriptor that is readable where a device has something to
    /// say.
    fn descriptor(&self) -> BorrowedFd<'_>;

    /// What became due handled, without waiting: each device's events
    /// queued.
    ///
    /// # Errors
    ///
    /// [`atomos_spa::Error`] where the loop failed.
    fn dispatch(&self) -> Result<(), atomos_spa::Error>;

    /// The device of the card `properties` name (`api.alsa.path`).
    ///
    /// # Errors
    ///
    /// [`atomos_spa::Error`] where the card's device could not be made.
    fn card(&self, properties: &Properties) -> Result<Self::Device, atomos_spa::Error>;
}

/// A card's device, as [`Device`] is one.
pub trait CardDevice {
    /// Every event it said since the last call, in its order.
    fn events(&self) -> Vec<atomos_spa::Event>;

    /// Its parameters `id` asked for, `count` from the index `start`: they
    /// come as events of the sequence answered.
    ///
    /// # Errors
    ///
    /// [`atomos_spa::Error`] where the device refused.
    fn enum_params(
        &self,
        id: ParamId,
        start: u32,
        count: u32,
    ) -> Result<atomos_spa::Sequence, atomos_spa::Error>;

    /// Its parameter `id` set to `param`.
    ///
    /// # Errors
    ///
    /// [`atomos_spa::Error`] where the device refused.
    fn set_param(&self, id: ParamId, param: &Value) -> Result<(), atomos_spa::Error>;
}

impl Cards for Host {
    type Device = Device;

    fn descriptor(&self) -> BorrowedFd<'_> {
        Self::descriptor(self)
    }

    fn dispatch(&self) -> Result<(), atomos_spa::Error> {
        Self::dispatch(self)
    }

    fn card(&self, properties: &Properties) -> Result<Device, atomos_spa::Error> {
        Self::card(self, properties)
    }
}

impl CardDevice for Device {
    fn events(&self) -> Vec<atomos_spa::Event> {
        Self::events(self)
    }

    fn enum_params(
        &self,
        id: ParamId,
        start: u32,
        count: u32,
    ) -> Result<atomos_spa::Sequence, atomos_spa::Error> {
        Self::enum_params(self, id, start, count)
    }

    fn set_param(&self, id: ParamId, param: &Value) -> Result<(), atomos_spa::Error> {
        Self::set_param(self, id, param)
    }
}

/// `what` failed with `errno`.
const fn system(what: &'static str) -> impl FnOnce(Errno) -> Error {
    move |errno| Error::System { what, errno }
}

/// What the policy is started with.
#[derive(Debug)]
pub struct Start {
    /// The person's account.
    pub uid: u32,
    /// The policy's state directory, where the choices are kept.
    pub state: PathBuf,
    /// The person's runtime directory, open, which holds the daemon's
    /// socket.
    pub runtime: OwnedFd,
    /// Where the rest is reached.
    pub places: Places,
    /// The kernel's announcements of devices: none, where the policy joins
    /// the kernel's group itself (`NETLINK_KOBJECT_UEVENT`), as the
    /// program does; a test's socket it announces on.
    pub announcements: Option<OwnedFd>,
}

/// Where the policy reaches what it hears: the machine's own places, or a
/// test's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The daemon's socket in the runtime directory.
    pub socket: String,
    /// The system bus's address.
    pub bus: String,
    /// The directory the kernel lists its sound devices in.
    pub sound_class: PathBuf,
    /// The directory of the cards' device files, whose access logind
    /// grants.
    pub sound_devices: PathBuf,
    /// The directory the kernel lists its video devices in.
    pub video_class: PathBuf,
    /// The directory of the video devices' files, whose access logind
    /// grants.
    pub video_devices: PathBuf,
    /// udev's database of the devices it handled, which says what a video
    /// device is.
    pub udev_data: PathBuf,
}

impl Places {
    /// The machine's own: the daemon's manager socket, the system bus,
    /// `/sys/class/sound` and `/dev/snd`, `/sys/class/video4linux` and
    /// `/dev`, and `/run/udev/data`.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            socket: MANAGER_SOCKET.to_owned(),
            bus: atomos_dbus::address::SYSTEM_BUS.to_owned(),
            sound_class: PathBuf::from("/sys/class/sound"),
            sound_devices: PathBuf::from("/dev/snd"),
            video_class: PathBuf::from("/sys/class/video4linux"),
            video_devices: PathBuf::from("/dev"),
            udev_data: PathBuf::from("/run/udev/data"),
        }
    }
}

/// A card the policy hosts.
#[derive(Debug)]
struct Hosted<D> {
    /// The device, in this process.
    device: D,
    /// The device as the daemon shows it.
    exported: Exported,
    /// Its properties, as exported.
    properties: Vec<(String, String)>,
    /// Its profiles and routes, and the choices given back.
    card: Card,
    /// Each node of it made in the daemon, by its id within the device.
    nodes: BTreeMap<u32, Made>,
    /// The daemon's sequence of each enumeration asked of the device, by
    /// the device's own.
    asked: BTreeMap<i32, i32>,
    /// Each node of it that records, offered while the person's session is
    /// away from its seat's screen, by its id within the device: made once
    /// the session is back (REQ-MEDIAPOLICY-23).
    held_back: BTreeMap<u32, atomos_spa::Object>,
}

/// A node of a hosted card's, made in the daemon. It lingers there
/// (`object.linger`): it is taken away by its global, not with its proxy.
#[derive(Debug)]
struct Made {
    /// Its proxy.
    proxy: Proxy,
    /// Its name.
    name: String,
    /// The device of the card's profile it is (`card.profile.device`).
    device: Option<i32>,
    /// Whether it records: a source, closed while the person's session is
    /// away from its seat's screen.
    capture: bool,
    /// What the card offered it as, by which it is made again.
    offered: atomos_spa::Object,
}

/// The seat, as logind says it.
#[derive(Debug, Default)]
struct Seat {
    /// The unique name that holds logind's.
    logind: Option<String>,
    /// The person's user's path.
    user: String,
    /// The person's graphical session's path.
    session: Option<String>,
    /// Whether that session is at its seat's screen.
    active: bool,
}

/// The policy.
#[derive(Debug)]
pub struct Policy<C: Cards = Host> {
    /// The person's account.
    uid: u32,
    /// The daemon.
    pipewire: Connection,
    /// What hosts the cards: SPA's loop.
    host: C,
    /// The system bus.
    bus: atomos_dbus::connection::Connection,
    /// The kernel's announcements.
    uevents: OwnedFd,
    /// The one loop the policy waits in, on everything it hears.
    event_loop: EventLoop<Ready>,
    /// Whether `/dev/snd` is watched: not before it is there.
    watching: bool,
    /// The graph.
    graph: Graph,
    /// The person's choices.
    choices: Choices,
    /// Where they are kept.
    file: PathBuf,
    /// Whether they changed since they were last written.
    unwritten: bool,
    /// The cards the kernel has, by number.
    present: BTreeMap<u32, cards::Card>,
    /// The cards hosted, by number.
    hosted: BTreeMap<u32, Hosted<C::Device>>,
    /// The nodes bound to hear their information and volumes, by global.
    bound: BTreeMap<u32, Proxy>,
    /// The key each stream's volumes are kept by, by global: read once from
    /// the stream's whole properties, which the registry's global shows
    /// only in part.
    streams: BTreeMap<u32, String>,
    /// The `default` metadata, bound.
    metadata: Option<Proxy>,
    /// Whether the person's chosen defaults are to be given back to the
    /// metadata just bound, once what it holds was heard.
    giving_back: bool,
    /// The seat.
    seat: Seat,
    /// The cameras.
    cameras: Cameras,
    /// Where the cards are listed and opened.
    places: Places,
    /// The graph's rate.
    rate: i32,
}

impl Policy {
    /// The policy started, its cards hosted by SPA's ALSA plugin in this
    /// process: [`Policy::start_with`].
    ///
    /// # Errors
    ///
    /// [`Error`] for what could not be reached.
    pub fn start(start: Start) -> Result<Self, Error> {
        Self::start_with(start, Host::new()?)
    }
}

impl<C: Cards> Policy<C> {
    /// The policy started, its cards hosted by `host`: the daemon, the bus
    /// and the kernel's announcements reached, the choices read, and every
    /// card there hosted where the person's session is at the screen.
    ///
    /// # Errors
    ///
    /// [`Error`] for what could not be reached.
    pub fn start_with(start: Start, host: C) -> Result<Self, Error> {
        let identity = Properties::new()
            .with(text("application.name"), text("atomos-media-policy"))
            .with(text("media.category"), text("Manager"));
        let pipewire = Connection::open(
            start.runtime.as_fd(),
            &start.places.socket,
            &identity,
            CALL * 5,
        )?;
        let rate = pipewire
            .core()
            .and_then(|core| core.properties.as_ref()?.get("default.clock.rate"))
            .and_then(|rate| rate.to_str()?.parse().ok())
            .unwrap_or(RATE);
        let bus = atomos_dbus::connection::Connection::open(&start.places.bus, CALL)?;
        let uevents = match start.announcements {
            Some(announcements) => announcements,
            None => uevent::listen(atomos_syscall::net::Waiting::Returns, &DEVICES)
                .map_err(system("the kernel's announcements of devices"))?,
        };
        let event_loop = EventLoop::new()?;
        let handle = event_loop.handle();
        waited_on(&handle, pipewire.as_fd(), |ready| ready.daemon = true)?;
        waited_on(&handle, host.descriptor(), |ready| ready.cards = true)?;
        waited_on(&handle, uevents.as_fd(), |ready| ready.kernel = true)?;
        waited_on(&handle, bus.as_fd(), |ready| ready.bus = true)?;
        // A machine with no sound device yet has no /dev/snd: it is
        // watched once the kernel announces its first card.
        let watching = sound_watched(&handle, &start.places.sound_devices)?;
        let cameras = Cameras::watched(&handle, &start.places.video_devices)?;
        let file = start.state.join(choices::FILE);
        let mut policy = Self {
            uid: start.uid,
            pipewire,
            host,
            bus,
            uevents,
            event_loop,
            watching,
            graph: Graph::default(),
            choices: Choices::default(),
            file,
            unwritten: false,
            present: BTreeMap::new(),
            hosted: BTreeMap::new(),
            bound: BTreeMap::new(),
            streams: BTreeMap::new(),
            metadata: None,
            giving_back: false,
            seat: Seat::default(),
            cameras,
            places: start.places,
            rate,
        };
        policy.read_choices();
        policy.seated()?;
        let globals: Vec<u32> = policy
            .pipewire
            .registry()
            .iter()
            .map(|global| global.id)
            .collect();
        for global in globals {
            policy.global(global)?;
        }
        policy.cards_listed();
        policy.host_all();
        Ok(policy)
    }

    /// The loop, until something it waits on fails: what failed.
    pub fn run(&mut self) -> Error {
        loop {
            if let Err(error) = self.turn() {
                return error;
            }
        }
    }

    /// One turn of the loop: what the graph asks done, one wait, and what
    /// came handled.
    fn turn(&mut self) -> Result<(), Error> {
        // What came with the last calls first: the graph decides on
        // what the daemon said last.
        if self.pipewire.pending() || self.bus.pending() {
            self.heard_daemon()?;
            self.heard_bus()?;
        }
        self.settle()?;
        let wait = self
            .graph
            .next()
            .map(|due| due.saturating_duration_since(Instant::now()));
        if self.pipewire.pending() || self.bus.pending() {
            return Ok(());
        }
        let mut ready = Ready::default();
        self.event_loop.dispatch(wait, &mut ready)?;
        if ready.sound_unwatched {
            self.watching = false;
        }
        if ready.daemon {
            self.heard_daemon()?;
        }
        if ready.cards {
            self.host.dispatch()?;
            self.heard_cards()?;
        }
        if ready.kernel {
            self.heard_kernel()?;
        }
        if ready.bus {
            self.heard_bus()?;
        }
        if ready.devices {
            self.heard_devices();
        }
        Ok(())
    }

    /// The person's choices read from the state directory, each row passed
    /// over said.
    fn read_choices(&mut self) {
        let text = match std::fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &MEDIA_POLICY_CHOICES_NOT_KEPT,
                    format_args!("{} not read: {}", choices::FILE, atomos_error::said(&error)),
                );
                return;
            }
        };
        let (choices, passed) = Choices::read(&text);
        for passed in passed {
            atomos_journal::say(
                Priority::Warning,
                &MEDIA_POLICY_CHOICE_PASSED,
                format_args!("{}: {}", choices::FILE, atomos_error::said(&passed)),
            );
        }
        self.choices = choices;
    }

    /// The choices written, where they changed.
    fn keep_choices(&mut self) {
        if !self.unwritten {
            return;
        }
        let (text, _) = self.choices.written();
        let written = atomos_syscall_process::replacement::replace(
            &self.file,
            atomos_syscall_process::replacement::Attributes::mode(0o600),
            atomos_syscall_process::replacement::Existing::Replaced,
            |file| std::io::Write::write_all(&mut &*file, text.as_bytes()),
        );
        match written {
            Ok(()) => self.unwritten = false,
            Err(error) => atomos_journal::say(
                Priority::Warning,
                &MEDIA_POLICY_CHOICES_NOT_KEPT,
                format_args!(
                    "{} not written: {}",
                    choices::FILE,
                    atomos_error::said(&error)
                ),
            ),
        }
    }

    /// The choices given back where the metadata was bound, what the graph
    /// asks done, and the choices kept.
    fn settle(&mut self) -> Result<(), Error> {
        if std::mem::take(&mut self.giving_back)
            && let Some(metadata) = self.metadata.take()
        {
            let given = self.give_back_defaults(&metadata);
            self.metadata = Some(metadata);
            given?;
        }
        for ask in self.graph.asks(Instant::now()) {
            self.ask(&ask)?;
        }
        self.keep_choices();
        Ok(())
    }

    /// `ask` done; a refusal of the daemon's said, an end of it returned.
    fn ask(&mut self, ask: &Ask) -> Result<(), Error> {
        let outcome = match ask {
            Ask::Default { endpoint, name } => self.write_default(*endpoint, name.as_deref()),
            Ask::Link {
                output_node,
                output_port,
                input_node,
                input_port,
            } => {
                let properties = Properties::new()
                    .with(text("link.output.node"), number(*output_node))
                    .with(text("link.output.port"), number(*output_port))
                    .with(text("link.input.node"), number(*input_node))
                    .with(text("link.input.port"), number(*input_port))
                    .with(text("object.linger"), text("true"));
                self.pipewire
                    .create_object(&text("link-factory"), Interface::Link, &properties, CALL)
                    // The link is the daemon's to keep while both ports are:
                    // it outlives this connection, so that what plays goes
                    // on playing through the policy's restart, and the
                    // policy started again finds it in the graph.
                    .and_then(|proxy| self.pipewire.release(proxy, CALL))
            }
            Ask::Unlink(link) => self.pipewire.destroy_global(*link, CALL),
            // A node not bound -- the daemon refused it -- is left as it is.
            Ask::Suspend(node) => self.bound.get(node).map_or(Ok(()), |proxy| {
                self.pipewire
                    .send_command(proxy, &NodeCommand::Suspend.value(), CALL)
            }),
            Ask::Layout {
                stream,
                output,
                positions,
            } => self.bound.get(stream).map_or(Ok(()), |proxy| {
                let layout = layout(*output, false, positions, self.rate);
                self.pipewire
                    .set_param(proxy, ParamId::PortConfig.number(), &layout, CALL)
            }),
        };
        refused(outcome, || format!("{ask:?}"))
    }

    /// The default `endpoint` written as the node `name`, or taken off.
    fn write_default(
        &mut self,
        endpoint: Endpoint,
        name: Option<&str>,
    ) -> Result<(), connection::Error> {
        let Some(metadata) = &self.metadata else {
            return Ok(());
        };
        let key = text(&format!("default.{}", endpoint.word()));
        match name {
            Some(name) => {
                let value = text(&defaults::value_of(name));
                self.pipewire.set_metadata(
                    metadata,
                    0,
                    &key,
                    Some((&text("Spa:String:JSON"), &value)),
                    CALL,
                )
            }
            None => self.pipewire.set_metadata(metadata, 0, &key, None, CALL),
        }
    }

    /// The person's choice of each endpoint written to the metadata, where
    /// it holds none: the choice given back after a start. What the metadata
    /// held when it was bound was heard before -- the daemon says it before
    /// the bind is done --, and a choice made meanwhile through another
    /// client (PipeWire's PulseAudio server, while the policy started
    /// again) stands.
    fn give_back_defaults(&mut self, metadata: &Proxy) -> Result<(), Error> {
        let unchosen = self
            .choices
            .defaults
            .iter()
            .filter(|(endpoint, _)| !self.graph.chosen(**endpoint));
        for (endpoint, name) in unchosen {
            let key = text(&format!("default.configured.{}", endpoint.word()));
            let value = text(&defaults::value_of(name));
            let outcome = self.pipewire.set_metadata(
                metadata,
                0,
                &key,
                Some((&text("Spa:String:JSON"), &value)),
                CALL,
            );
            refused(outcome, || format!("{key:?} not given back"))?;
        }
        Ok(())
    }

    /// Every event the daemon sent, handled.
    fn heard_daemon(&mut self) -> Result<(), Error> {
        while let Some(event) = self.pipewire.receive(Duration::ZERO)? {
            self.event(event)?;
        }
        Ok(())
    }

    /// One event of the daemon's handled.
    fn event(&mut self, event: Event) -> Result<(), Error> {
        match event {
            Event::Global(global) => self.global(global.id)?,
            Event::GlobalRemove(id) => {
                self.graph.removed(id);
                self.streams.remove(&id);
                if let Some(proxy) = self.bound.remove(&id) {
                    // Not sent is the connection's failure, which the
                    // next wait hears.
                    let _ = self.pipewire.release(proxy, CALL);
                    // One a card waited on, taken away by another client.
                    self.host_all();
                }
                if self
                    .metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.global() == id)
                {
                    self.metadata = None;
                }
            }
            Event::NodeInfo(info) => {
                if let Some(properties) = &info.properties {
                    let node = Node::read(|key| properties.get(key).and_then(Text::to_str));
                    let stream = node
                        .as_ref()
                        .is_some_and(|node| !node.class.starts_with("Audio/"));
                    self.graph.node(info.id, node);
                    if stream {
                        self.stream_came(info.id, properties)?;
                    }
                }
                if let Some(state) = &info.state {
                    let running = match state {
                        NodeState::Idle => Running::Idle,
                        NodeState::Running => Running::Running,
                        _ => Running::Closed,
                    };
                    self.graph.state(info.id, running, Instant::now());
                    // A card waiting on the nodes a policy before left
                    // lingering is hosted once their devices are closed.
                    if running == Running::Closed {
                        self.host_all();
                    }
                }
            }
            Event::MetadataProperty(property) if property.subject != 0 => {
                // A stream moved, as PipeWire's PulseAudio server moves one
                // (`move-sink-input`): its target said of it as subject.
                let key = property.key.as_ref().and_then(Text::to_str);
                if matches!(key, Some("target.object" | "target.node") | None) {
                    let target = property
                        .value
                        .as_ref()
                        .and_then(Text::to_str)
                        .filter(|target| !target.is_empty() && *target != "-1")
                        .map(str::to_owned);
                    self.graph.moved(property.subject, target);
                }
            }
            Event::MetadataProperty(property) => {
                let key = property
                    .key
                    .as_ref()
                    .and_then(Text::to_str)
                    .unwrap_or_default();
                let name = property
                    .value
                    .as_ref()
                    .and_then(Text::to_str)
                    .and_then(defaults::name_of);
                for endpoint in [Endpoint::Sink, Endpoint::Source] {
                    if key == format!("default.configured.{}", endpoint.word()) {
                        self.graph.configured(endpoint, name.clone());
                        // The choice follows the metadata's, taken off where
                        // a client took it off (`pw-metadata -d`).
                        if self.choices.defaults.get(&endpoint) != name.as_ref() {
                            match &name {
                                Some(name) => self.choices.defaults.insert(endpoint, name.clone()),
                                None => self.choices.defaults.remove(&endpoint),
                            };
                            self.unwritten = true;
                        }
                    } else if key == format!("default.{}", endpoint.word()) {
                        self.graph.written(endpoint, name.clone());
                    }
                }
            }
            Event::Param(param) if param.id == ParamId::Props.number() => {
                self.stream_volumes(param.object, &param.param);
            }
            Event::DeviceCall { device, method } => self.device_call(device, method)?,
            Event::Error(refusal) => atomos_journal::say(
                Priority::Warning,
                &MEDIA_POLICY_REFUSED,
                format_args!("{refusal:?}"),
            ),
            _ => {}
        }
        Ok(())
    }

    /// The global `id` the registry names: a node bound to hear it, a port
    /// or a link told to the graph, the `default` metadata bound.
    fn global(&mut self, id: u32) -> Result<(), Error> {
        let Some(global) = self.pipewire.registry().get(id).cloned() else {
            return Ok(());
        };
        let property = |key: &str| global.properties.get(key).and_then(Text::to_str);
        match global.interface() {
            Some(Interface::Node) => {
                let class = property("media.class").unwrap_or_default();
                if class.starts_with("Audio/")
                    || (class.starts_with("Stream/") && class.ends_with("/Audio"))
                    || matches!(class, "Video/Source" | "Stream/Input/Video")
                {
                    let bound = self.pipewire.bind_object(id, CALL);
                    refused_value(bound, || format!("node {id} not bound"))?
                        .into_iter()
                        .try_for_each(|proxy| self.followed(id, proxy))?;
                }
            }
            Some(Interface::Port) => self.graph.port(id, property),
            Some(Interface::Link) => self.graph.link(id, property),
            Some(Interface::Metadata) if property("metadata.name") == Some(DEFAULT_METADATA) => {
                let bound = self.pipewire.bind_object(id, CALL);
                let bound = refused_value(bound, || "the default metadata not bound".to_owned())?;
                self.giving_back |= bound.is_some();
                self.metadata = bound.or_else(|| self.metadata.take());
            }
            _ => {}
        }
        Ok(())
    }

    /// The node `id`, bound as `proxy`, followed: its volumes heard.
    fn followed(&mut self, id: u32, proxy: Proxy) -> Result<(), Error> {
        let subscribed = self
            .pipewire
            .subscribe_params(&proxy, &[ParamId::Props.number()], CALL);
        refused(subscribed, || format!("node {id}'s volumes not followed"))?;
        self.bound.insert(id, proxy);
        Ok(())
    }

    /// A stream came: its kind's volumes given back, once.
    fn stream_came(&mut self, id: u32, properties: &Properties) -> Result<(), Error> {
        self.stream_kept(id, properties).unwrap_or(Ok(()))
    }

    /// [`Policy::stream_came`]: none where the stream was heard before, is
    /// of no kind the choices keep -- none named --, has none kept, or is
    /// not bound.
    fn stream_kept(&mut self, id: u32, properties: &Properties) -> Option<Result<(), Error>> {
        if self.streams.contains_key(&id) {
            return None;
        }
        let class = properties
            .get("media.class")
            .and_then(Text::to_str)
            .unwrap_or_default();
        let key = choices::stream_key(class, |key| {
            properties
                .get(key)
                .and_then(Text::to_str)
                .map(str::to_owned)
        })?;
        let kept = self.choices.streams.get(&key).map(profiles::props);
        self.streams.insert(id, key);
        let (kept, proxy) = (kept?, self.bound.get(&id)?);
        let outcome = self
            .pipewire
            .set_param(proxy, ParamId::Props.number(), &kept.value(), CALL);
        let what = || format!("stream {id}'s volumes not given back");
        Some(refused(outcome, what))
    }

    /// A stream's volumes said: kept as its kind's.
    fn stream_volumes(&mut self, id: u32, value: &Value) {
        // Volumes of no channels, or none that can be read, keep nothing.
        let props = Props::of(value)
            .ok()
            .filter(|props| props.channel_volumes.is_some());
        if let (Some(props), Some(node)) = (props, self.streams.get(&id).cloned()) {
            let kept = profiles::volumes(&props);
            if self.choices.streams.get(&node) != Some(&kept) {
                self.choices.streams.insert(node, kept);
                self.unwritten = true;
            }
        }
    }

    /// Every announcement of the kernel's handled.
    fn heard_kernel(&mut self) -> Result<(), Error> {
        let mut buffer = vec![0_u8; uevent::LONGEST];
        let mut told = Vec::new();
        uevent::for_each_queued(&self.uevents, &mut buffer, |heard| match heard {
            uevent::Heard::Announced(announcement) => told.push(Told::Changed(
                cameras::change(announcement),
                cards::change(announcement),
            )),
            uevent::Heard::Lost => told.push(Told::Lost),
            uevent::Heard::Refused(_) | uevent::Heard::Ended => {}
        })
        .map_err(system("the kernel's announcements of devices"))?;
        for one in told {
            match one {
                Told::Lost => self.cards_listed(),
                Told::Changed(camera, card) => {
                    self.camera_changed(camera);
                    match card {
                        Some(Change::Came(card)) => {
                            self.present.insert(card.number, card);
                            if !self.watching {
                                self.watching = sound_watched(
                                    &self.event_loop.handle(),
                                    &self.places.sound_devices,
                                )?;
                            }
                        }
                        Some(Change::Went(number)) => {
                            self.present.remove(&number);
                            self.let_go(number, "it was unplugged");
                        }
                        None => {}
                    }
                }
            }
        }
        self.host_all();
        Ok(())
    }

    /// The cards sysfs lists read again: what the kernel announced and was
    /// lost.
    fn cards_listed(&mut self) {
        let entries = links(&self.places.sound_class);
        let listed = cards::listed(
            entries
                .iter()
                .map(|(name, target)| (name.as_str(), target.as_str())),
        );
        let gone: Vec<u32> = self
            .present
            .keys()
            .filter(|number| listed.iter().all(|card| card.number != **number))
            .copied()
            .collect();
        for number in gone {
            self.let_go(number, "it was unplugged");
        }
        self.present = listed.into_iter().map(|card| (card.number, card)).collect();
        self.cameras_listed();
    }

    /// Something of `/dev/snd`, or of the video devices' files, changed: a
    /// card's or a camera's access may be granted or taken.
    fn heard_devices(&mut self) {
        // A card the person may no longer open -- logind gave it to
        // another seat's session -- is let go of at once; but where logind
        // took the access lists as the person's session left the screen,
        // which it does before it says the session is no longer active,
        // the card plays on and its capture is closed: the seat is read
        // first.
        let mut withdrawn: Vec<u32> = self.withdrawn();
        if !withdrawn.is_empty() && self.seat.active {
            self.read_seat();
            withdrawn = self.withdrawn();
        }
        for number in withdrawn {
            self.let_go(number, "the person may no longer open it");
        }
        self.cameras_withdrawn();
        self.host_all();
    }

    /// The hosted cards the person may no longer open, while the session is
    /// at the screen: away, the access lists are logind's to take, and the
    /// cards play on.
    fn withdrawn(&self) -> Vec<u32> {
        self.hosted
            .keys()
            .copied()
            .filter(|number| self.seat.active && !self.may_open(*number))
            .collect()
    }

    /// Whether the person may open the card `number`'s control device, as
    /// logind's `uaccess` grants it to the session at the screen.
    fn may_open(&self, number: u32) -> bool {
        let control = self
            .places
            .sound_devices
            .join(format!("{}{number}", cards::CONTROL));
        may_open_file(&control)
    }

    /// Every card there hosted that is not, where the session is at the
    /// screen and the person may open it -- but one whose nodes a policy
    /// before left lingering hold its device open, which ACP's probe of
    /// each profile would find busy and take for none: those play on as
    /// they are, and the card is hosted once the daemon closed them. Every
    /// other node such a policy left is taken away.
    fn host_all(&mut self) {
        self.host_cameras();
        let mut waiting_on = Vec::new();
        let waiting: Vec<cards::Card> = self
            .present
            .values()
            .filter(|card| self.seat.active && !self.hosted.contains_key(&card.number))
            .cloned()
            .collect();
        for card in waiting {
            if !self.may_open(card.number) {
                // logind grants it after the kernel's announcement: the
                // watch of /dev/snd hears it.
                continue;
            }
            let (_, name) = named(&card);
            if self.left_open(&name) {
                waiting_on.push(name);
                continue;
            }
            if let Err(why) = self.host(&card) {
                atomos_journal::say(
                    Priority::Warning,
                    &MEDIA_POLICY_CARD_NOT_TAKEN,
                    format_args!("card {}: {}", card.number, atomos_error::said(&why)),
                );
                // Not taken again until it comes again.
                self.present.remove(&card.number);
            }
        }
        self.sweep(&waiting_on);
    }

    /// Whether a node a policy before left lingering of the card named
    /// `card` may hold its device open: one the daemon has not said is
    /// closed.
    fn left_open(&self, card: &str) -> bool {
        self.left()
            .any(|(id, name)| names::of_card(&name, card) && !self.graph.closed(id))
    }

    /// The nodes of cards a policy that ran before left lingering in the
    /// daemon and this one holds not, by their globals and names: a card's
    /// node is named `alsa_output.` or `alsa_input.` by this policy alone
    /// (REQ-MEDIAPOLICY-3).
    fn left(&self) -> impl Iterator<Item = (u32, String)> + '_ {
        let held: BTreeSet<u32> = self
            .hosted
            .values()
            .flat_map(|hosted| hosted.nodes.values().map(|made| made.proxy.global()))
            .collect();
        self.pipewire
            .registry()
            .of(Interface::Node)
            .filter(move |global| !held.contains(&global.id))
            .filter_map(|global| {
                let name = global.properties.get("node.name")?.to_str()?;
                (name.starts_with("alsa_output.") || name.starts_with("alsa_input."))
                    .then(|| (global.id, name.to_owned()))
            })
    }

    /// The card `card` hosted: its device made, exported and its nodes
    /// made.
    fn host(&mut self, card: &cards::Card) -> Result<(), Error> {
        let (place, card_name) = named(card);
        let opened = Properties::new()
            .with(text("api.alsa.path"), text(&format!("hw:{}", card.number)))
            .with(text("api.alsa.card"), number(card.number))
            .with(text("api.acp.auto-profile"), text("true"))
            .with(text("api.acp.auto-port"), text("true"))
            .with(text("device.name"), text(&card_name));
        let device = self.host.card(&opened)?;
        let early = device.events();
        let mut info = None;
        for event in &early {
            if let atomos_spa::Event::Info(said) = event {
                info = Some(said.clone());
            }
        }
        let properties = device_properties(card, &place, &card_name, info.as_ref());
        let description = properties
            .iter()
            .find(|(key, _)| key == "device.description")
            .map_or_else(String::new, |(_, value)| value.clone());
        let exported_properties = properties
            .iter()
            .fold(Properties::new(), |all, (key, value)| {
                all.with(text(key), text(value))
            });
        let params = info
            .as_ref()
            .and_then(|info| info.params.as_deref())
            .map(param_infos);
        let exported = self.pipewire.export_device(
            &exported_properties,
            &SpaDeviceInfo {
                properties: Some(exported_properties.clone()),
                params,
            },
            CALL,
        )?;
        let mut hosted = Hosted {
            device,
            exported,
            properties,
            card: Card::new(&card_name),
            nodes: BTreeMap::new(),
            asked: BTreeMap::new(),
            held_back: BTreeMap::new(),
        };
        let number = card.number;
        atomos_journal::say(
            Priority::Info,
            &MEDIA_POLICY_CARD_TAKEN,
            format_args!("{card_name} ({description})"),
        );
        let mut events = early;
        events.extend(enumerated(&hosted.device));
        self.device_events(&mut hosted, events, true)?;
        self.hosted.insert(number, hosted);
        Ok(())
    }

    /// The card `number` let go of, for `why`: its nodes and its device
    /// taken away.
    fn let_go(&mut self, number: u32, why: &str) {
        let Some(hosted) = self.hosted.remove(&number) else {
            return;
        };
        for made in hosted.nodes.into_values() {
            self.unmake(made);
        }
        let _ = self.pipewire.release(hosted.exported, CALL);
        atomos_journal::say(
            Priority::Info,
            &MEDIA_POLICY_CARD_LEFT,
            format_args!("{}: {why}", hosted.card.name()),
        );
    }

    /// Every hosted card's events handled.
    fn heard_cards(&mut self) -> Result<(), Error> {
        let numbers: Vec<u32> = self.hosted.keys().copied().collect();
        for number in numbers {
            self.heard_card(number).unwrap_or(Ok(()))?;
        }
        Ok(())
    }

    /// The hosted card `number`'s events handled: none where it is none
    /// hosted.
    fn heard_card(&mut self, number: u32) -> Option<Result<(), Error>> {
        let mut hosted = self.hosted.remove(&number)?;
        let events = hosted.device.events();
        let outcome = self.device_events(&mut hosted, events, true);
        self.hosted.insert(number, hosted);
        Some(outcome)
    }

    /// The events `events` of the hosted card `hosted` handled: its
    /// information shown to the daemon, its nodes made and taken away,
    /// its profile and routes kept or given back, and each enumeration
    /// asked by the daemon answered.
    fn device_events(
        &mut self,
        hosted: &mut Hosted<C::Device>,
        events: Vec<atomos_spa::Event>,
        follow: bool,
    ) -> Result<(), Error> {
        let mut answers = Vec::new();
        let mut profiles = Vec::new();
        let mut routes = Vec::new();
        let mut current = Vec::new();
        let mut active = Vec::new();
        let mut again = false;
        for event in events {
            match event {
                atomos_spa::Event::Info(info) => {
                    if info
                        .params
                        .as_ref()
                        .is_some_and(|params| params.iter().any(|param| param.serial()))
                    {
                        again = true;
                    }
                    answers.push(SpaDeviceEvent::Info(SpaDeviceInfo {
                        properties: None,
                        params: info.params.as_deref().map(param_infos),
                    }));
                }
                atomos_spa::Event::Param {
                    sequence,
                    id,
                    index,
                    next,
                    param,
                } => {
                    if let Some(asked) = hosted.asked.get(&sequence.number()) {
                        // An enumeration the daemon asked, answered to it.
                        answers.extend(object_of(&param).map(|param| SpaDeviceEvent::Param {
                            sequence: *asked,
                            id,
                            index,
                            next,
                            param,
                        }));
                        continue;
                    }
                    if id == ParamId::EnumProfile.number() {
                        profiles.extend(Profile::of(&param).ok());
                    } else if id == ParamId::EnumRoute.number() {
                        routes.extend(Route::of(&param).ok());
                    } else if id == ParamId::Profile.number() {
                        current.extend(
                            Profile::of(&param)
                                .ok()
                                .map(|profile| (profile, Profile::saved(&param))),
                        );
                    } else if id == ParamId::Route.number() {
                        active.extend(
                            Route::of(&param)
                                .ok()
                                .map(|route| (route, Route::saved(&param))),
                        );
                    }
                }
                atomos_spa::Event::Done { sequence }
                | atomos_spa::Event::Failed { sequence, .. } => {
                    hosted.asked.remove(&sequence.number());
                }
                atomos_spa::Event::Object { id, object } => {
                    self.node_offered(hosted, id, &object);
                }
                atomos_spa::Event::Removed { id } => {
                    hosted.held_back.remove(&id);
                    if let Some(made) = hosted.nodes.remove(&id) {
                        self.unmake(made);
                    }
                }
                atomos_spa::Event::Event(_) => again = true,
                atomos_spa::Event::Unreadable(why) => atomos_journal::say(
                    Priority::Warning,
                    &MEDIA_POLICY_REFUSED,
                    format_args!(
                        "{}: the card said what could not be read: {why:?}",
                        hosted.card.name()
                    ),
                ),
            }
        }
        self.card_params(hosted, profiles, routes, current, active);
        if !answers.is_empty() {
            let emitted = self.pipewire.emit(&hosted.exported, &answers, CALL);
            refused(emitted, || format!("{}'s answers", hosted.card.name()))?;
        }
        if again && follow {
            // What changed is enumerated once more: ACP answers at once,
            // and what it answers changes nothing further.
            let events = enumerated(&hosted.device);
            return self.device_events(hosted, events, false);
        }
        // What the card said to a choice given back above -- ACP answers a
        // parameter set at once, and nothing wakes the loop for it -- is
        // handled now, not when the card next says something.
        let more = hosted.device.events();
        if !more.is_empty() {
            return self.device_events(hosted, more, follow);
        }
        Ok(())
    }

    /// The profiles and routes a card listed, then its profile and its
    /// active routes, each with whether it was chosen for the person: the
    /// choices kept or given back, and each node told whether something is
    /// plugged into its route.
    fn card_params(
        &mut self,
        hosted: &mut Hosted<C::Device>,
        profiles: Vec<Profile>,
        routes: Vec<Route>,
        current: Vec<(Profile, bool)>,
        active: Vec<(Route, bool)>,
    ) {
        if !profiles.is_empty() {
            hosted.card.profiles(profiles);
        }
        if !routes.is_empty() {
            hosted.card.routes(routes);
        }
        for (profile, saved) in current {
            let heard = hosted.card.profile(&profile, saved, &mut self.choices);
            self.card_heard(hosted, heard);
        }
        for (route, saved) in active {
            let heard = hosted.card.route(&route, saved, &mut self.choices);
            self.card_heard(hosted, heard);
            let unplugged = route.available == param::Availability::No;
            for made in hosted.nodes.values() {
                if made.device == route.device {
                    self.graph.unplugged(made.proxy.global(), unplugged);
                }
            }
        }
    }

    /// What a card's profile or route came to done.
    fn card_heard(&mut self, hosted: &Hosted<C::Device>, heard: profiles::Heard) {
        self.unwritten |= heard.kept;
        let Some(set) = heard.set else {
            return;
        };
        let (id, value) = match set {
            Set::Profile(index) => (ParamId::Profile, Profile::chosen(index, false)),
            Set::Route {
                index,
                device,
                props,
            } => (ParamId::Route, Route::chosen(index, device, &props, false)),
        };
        if let Err(error) = hosted.device.set_param(id, &value) {
            atomos_journal::say(
                Priority::Warning,
                &MEDIA_POLICY_REFUSED,
                format_args!(
                    "{}: a choice not given back: {}",
                    hosted.card.name(),
                    atomos_error::said(&error)
                ),
            );
        }
    }

    /// The node `id` the card `hosted` offers made in the daemon -- or made
    /// anew where it changed.
    fn node_offered(
        &mut self,
        hosted: &mut Hosted<C::Device>,
        id: u32,
        object: &atomos_spa::Object,
    ) {
        if !matches!(object.kind, atomos_spa::Kind::Node) {
            return;
        }
        if let Some(made) = hosted.nodes.remove(&id) {
            self.unmake(made);
        }
        hosted.held_back.remove(&id);
        let offered: Vec<(String, String)> = object
            .properties
            .iter()
            .flat_map(Properties::iter)
            .filter_map(|(key, value)| {
                Some((key.to_str()?.to_owned(), value?.to_str()?.to_owned()))
            })
            .collect();
        let taken: Vec<String> = self
            .hosted
            .values()
            .chain(std::iter::once(&*hosted))
            .flat_map(|hosted| hosted.nodes.values().map(|made| made.name.clone()))
            .collect();
        let device = |key: &str| {
            hosted
                .properties
                .iter()
                .find(|(held, _)| held == key)
                .map(|(_, value)| value.as_str())
        };
        let factory = object.factory.to_str().unwrap_or_default();
        let Some(made) = nodes::made(
            device,
            &offered,
            factory,
            hosted.exported.global(),
            |name| taken.iter().any(|held| held == name),
        ) else {
            atomos_journal::say(
                Priority::Warning,
                &MEDIA_POLICY_CARD_NOT_TAKEN,
                format_args!(
                    "{}: every name of its node {id} is taken",
                    hosted.card.name()
                ),
            );
            return;
        };
        let capture = records(&made);
        if capture && !self.seat.active {
            // Opened once the session is back.
            hosted.held_back.insert(id, object.clone());
            return;
        }
        let name = made.get("node.name").unwrap_or_default().to_owned();
        // A node of this name a policy before left lingering -- its device
        // closed, as the card waited on it -- is made anew in its place,
        // with the device exported now: the streams linked through it are
        // linked to the new one.
        let lingering = self
            .left()
            .find(|(_, left)| *left == name)
            .map(|(global, _)| global);
        if let Some(global) = lingering {
            // Refused, it is gone already, which is what was wanted.
            let _ = self.pipewire.destroy_global(global, CALL);
        }
        let Some(proxy) = self.make(&made, hosted.card.name()) else {
            return;
        };
        hosted.nodes.insert(
            id,
            Made {
                proxy,
                device: made
                    .get("card.profile.device")
                    .and_then(|device| device.parse().ok()),
                name,
                capture,
                offered: object.clone(),
            },
        );
    }

    /// The node `made` made in the daemon by its `adapter`, its ports laid
    /// out: its proxy, none where the daemon refused it (said, of the card
    /// `card`).
    fn make(&mut self, made: &nodes::Made, card: &str) -> Option<Proxy> {
        let properties = made
            .properties
            .iter()
            .fold(Properties::new(), |all, (key, value)| {
                all.with(text(key), text(value))
            });
        let node = made.get("node.name").unwrap_or_default();
        let capture = records(made);
        let created =
            self.pipewire
                .create_object(&text("adapter"), Interface::Node, &properties, CALL);
        let proxy = match created {
            Ok(proxy) => proxy,
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &MEDIA_POLICY_CARD_NOT_TAKEN,
                    format_args!("{card}: its node {node}: {}", atomos_error::said(&error)),
                );
                return None;
            }
        };
        if let Some(positions) = made.get("audio.position") {
            let layout = layout(capture, !capture, positions, self.rate);
            let set = self
                .pipewire
                .set_param(&proxy, ParamId::PortConfig.number(), &layout, CALL);
            // Said where refused; the daemon lost, none is made.
            refused(set, || format!("{node}'s ports not laid out")).ok()?;
        }
        Some(proxy)
    }

    /// The node `made` taken away from the daemon: it lingers, so it is
    /// destroyed by its global once its proxy is let go of -- where the
    /// registry still names it so: one gone meanwhile, its global perhaps
    /// given to another object since, is left.
    fn unmake(&mut self, made: Made) {
        let global = made.proxy.global();
        let _ = self.pipewire.release(made.proxy, CALL);
        let still = self.pipewire.registry().get(global).is_some_and(|held| {
            held.properties.get("node.name").and_then(Text::to_str) == Some(made.name.as_str())
        });
        if still {
            // Refused, it is gone already, which is what was wanted.
            let _ = self.pipewire.destroy_global(global, CALL);
        }
    }

    /// Every node a policy that ran before left lingering -- its card gone
    /// meanwhile, or not to be hosted now -- taken away, but those of the
    /// cards named `waiting_on`, which wait on them; each said. While the
    /// person's session is away from the screen, only those that record are
    /// taken away -- what plays plays on -- and the cards hosted once the
    /// session is back wait on the rest (REQ-MEDIAPOLICY-23).
    fn sweep(&mut self, waiting_on: &[String]) {
        let away = !self.seat.active;
        let left: Vec<(u32, String)> = self
            .left()
            .filter(|(_, name)| !waiting_on.iter().any(|card| names::of_card(name, card)))
            .filter(|(_, name)| !away || name.starts_with("alsa_input."))
            .collect();
        for (global, node) in left {
            // Refused, it is gone already, which is what was wanted.
            let _ = self.pipewire.destroy_global(global, CALL);
            let (message, why) = if away {
                (
                    &MEDIA_POLICY_CAPTURE_CLOSED,
                    "the person's session is away from its seat's screen",
                )
            } else {
                (&MEDIA_POLICY_CARD_LEFT, "its card is not hosted")
            };
            atomos_journal::say(
                Priority::Info,
                message,
                format_args!("{node}, left lingering by the policy before: {why}"),
            );
        }
    }

    /// A method the daemon called of an exported device answered from the
    /// device.
    fn device_call(&mut self, device: u32, method: SpaDeviceMethod) -> Result<(), Error> {
        // A call of a device let go of meanwhile is answered by none.
        self.called(device, method).unwrap_or(Ok(()))
    }

    /// [`Policy::device_call`]: none where the device is none hosted.
    fn called(&mut self, device: u32, method: SpaDeviceMethod) -> Option<Result<(), Error>> {
        let number = self
            .hosted
            .iter()
            .find(|(_, hosted)| hosted.exported.global() == device)
            .map(|(number, _)| *number)?;
        let mut hosted = self.hosted.remove(&number)?;
        let mut answers = Vec::new();
        match method {
            SpaDeviceMethod::Sync { sequence } => answers.push(SpaDeviceEvent::Done { sequence }),
            // The filter a client gave is not applied: the daemon hands a
            // device's values to the client as they come, and no client of
            // a card's device filters them.
            SpaDeviceMethod::EnumParams {
                sequence,
                id,
                index,
                count,
                ..
            } => {
                if let Some(Ok(asked)) =
                    param_id(id).map(|id| hosted.device.enum_params(id, index, count))
                {
                    hosted.asked.insert(asked.number(), sequence);
                }
            }
            SpaDeviceMethod::SetParam { id, param, .. } => {
                if let Some(id) = param_id(id)
                    && let Err(error) = hosted.device.set_param(id, &param)
                {
                    atomos_journal::say(
                        Priority::Warning,
                        &MEDIA_POLICY_REFUSED,
                        format_args!(
                            "{}: a client's setting refused: {}",
                            hosted.card.name(),
                            atomos_error::said(&error)
                        ),
                    );
                }
            }
        }
        let events = hosted.device.events();
        let outcome = self
            .device_events(&mut hosted, events, true)
            .and_then(|()| {
                if answers.is_empty() {
                    return Ok(());
                }
                let emitted = self.pipewire.emit(&hosted.exported, &answers, CALL);
                refused(emitted, || "answers".to_owned())
            });
        // ACP answers an enumeration at once: what it asked is answered.
        hosted.asked.clear();
        self.hosted.insert(number, hosted);
        Some(outcome)
    }

    /// The seat read whole from logind.
    fn seated(&mut self) -> Result<(), Error> {
        for rule in seat::rules().unwrap_or_default() {
            self.bus.add_match(&rule, CALL)?;
        }
        self.seat.logind = self
            .bus
            .name_owner(seat::LOGIND, CALL)?
            .map(|owner| owner.to_string());
        self.read_seat();
        Ok(())
    }

    /// The person's session and whether it is at the screen read again;
    /// the cards hosted or let go of accordingly.
    fn read_seat(&mut self) {
        let was = self.seat.active;
        let user = seat::user(self.uid)
            .ok()
            .and_then(|call| self.bus.call(&call, CALL).ok())
            .and_then(|answer| seat::user_of(&answer));
        self.seat.user = user.unwrap_or_default();
        self.seat.session = self
            .bus
            .property(seat::LOGIND, &self.seat.user, seat::USER, "Display", CALL)
            .ok()
            .and_then(|display| seat::display(&display));
        self.seat.active = self.seat.session.clone().is_some_and(|session| {
            self.bus
                .property(seat::LOGIND, &session, seat::SESSION, "Active", CALL)
                .ok()
                .and_then(|active| active.boolean())
                .unwrap_or(false)
        });
        self.seat_changed(was);
    }

    /// The cards' capture closed or opened again, and the cards and the
    /// cameras hosted or let go of, as the seat changed from `was`: away
    /// from the screen, the person records nothing -- no node of a card's
    /// that records, no camera, no stream that records linked -- and what
    /// plays plays on (REQ-MEDIAPOLICY-23).
    fn seat_changed(&mut self, was: bool) {
        self.graph.away(!self.seat.active);
        if self.seat.active && !was {
            self.capture_opened();
            // The cards read anew: one not taken before -- its device still
            // held by the session that left -- is tried again.
            self.cards_listed();
            self.host_all();
        } else if !self.seat.active && was {
            self.capture_closed();
            self.cameras_let_go("the person's session left its seat's screen");
        }
    }

    /// Every node of a hosted card's that records taken away, which closes
    /// its device, and kept as the card offered it, said.
    fn capture_closed(&mut self) {
        let mut all = std::mem::take(&mut self.hosted);
        for hosted in all.values_mut() {
            let (closing, kept): (BTreeMap<u32, Made>, BTreeMap<u32, Made>) =
                std::mem::take(&mut hosted.nodes)
                    .into_iter()
                    .partition(|(_, made)| made.capture);
            hosted.nodes = kept;
            for (id, made) in closing {
                atomos_journal::say(
                    Priority::Info,
                    &MEDIA_POLICY_CAPTURE_CLOSED,
                    format_args!("{}: the person's session left its seat's screen", made.name),
                );
                hosted.held_back.insert(id, made.offered.clone());
                self.unmake(made);
            }
        }
        self.hosted = all;
    }

    /// Every node of a hosted card's that records, held back while the
    /// session was away, made again, said: each card in turn, those done
    /// hosted again, so that a node made names none of theirs.
    fn capture_opened(&mut self) {
        let mut pending = std::mem::take(&mut self.hosted);
        while let Some((number, mut hosted)) = pending.pop_first() {
            let held = std::mem::take(&mut hosted.held_back);
            for (id, object) in &held {
                self.node_offered(&mut hosted, *id, object);
            }
            let opened: Vec<String> = held
                .keys()
                .filter_map(|id| hosted.nodes.get(id))
                .map(|made| made.name.clone())
                .collect();
            for node in opened {
                atomos_journal::say(
                    Priority::Info,
                    &MEDIA_POLICY_CAPTURE_OPENED,
                    format_args!("{node}: the person's session is back at its seat's screen"),
                );
            }
            self.hosted.insert(number, hosted);
        }
    }

    /// Every message of the bus's handled.
    fn heard_bus(&mut self) -> Result<(), Error> {
        while let Some(message) = self.bus.receive(Duration::ZERO)? {
            let heard = seat::told(
                &message,
                self.seat.logind.as_deref(),
                &self.seat.user,
                self.seat.session.as_deref(),
            );
            match heard {
                Some(Heard::Active(active)) => {
                    let was = self.seat.active;
                    self.seat.active = active;
                    self.seat_changed(was);
                }
                Some(Heard::Display) => self.read_seat(),
                Some(Heard::Logind(owner)) => {
                    self.seat.logind = owner;
                    if self.seat.logind.is_some() {
                        self.read_seat();
                    }
                }
                None => {}
            }
        }
        Ok(())
    }
}

/// A camera the policy hosts: its node in the daemon, which goes with its
/// proxy.
#[derive(Debug)]
struct Camera {
    /// Its proxy.
    proxy: Proxy,
    /// Its name.
    name: String,
}

/// The cameras, as the policy holds them.
#[derive(Debug, Default)]
struct Cameras {
    /// The video devices the kernel has, by number.
    present: BTreeMap<u32, cameras::Video>,
    /// Those passed over until they come again: no camera, as udev says,
    /// or one whose node the daemon refused.
    passed: BTreeSet<u32>,
    /// The cameras hosted, by number.
    hosted: BTreeMap<u32, Camera>,
}

impl Cameras {
    /// None yet; the directory of the video devices' files, `place`,
    /// watched by the loop of `handle` for a file made, gone or its access
    /// changed.
    fn watched(handle: &LoopHandle<Ready>, place: &Path) -> Result<Self, Error> {
        let watch = FileWatch::directory(place).map_err(|error| Error::Watch {
            what: "a watch of the video devices' files",
            error,
        })?;
        handle.insert_source(watch, |change, ready: &mut Ready| {
            told(&change, ready, false);
        })?;
        Ok(Self::default())
    }
}

impl<C: Cards> Policy<C> {
    /// What the kernel announced of a video device, heard.
    fn camera_changed(&mut self, change: Option<cameras::Change>) {
        match change {
            Some(cameras::Change::Came(video)) => {
                self.cameras.passed.remove(&video.number);
                self.cameras.present.insert(video.number, video);
            }
            Some(cameras::Change::Went(number)) => {
                self.cameras.present.remove(&number);
                self.cameras.passed.remove(&number);
                self.camera_let_go(number, "it was unplugged");
            }
            None => {}
        }
    }

    /// The video devices sysfs lists read again, each looked at anew, and
    /// a camera hosted that is not among them let go of.
    fn cameras_listed(&mut self) {
        let entries = links(&self.places.video_class);
        let listed = cameras::listed(
            entries
                .iter()
                .map(|(name, target)| (name.as_str(), target.as_str())),
        );
        self.cameras.present = listed
            .into_iter()
            .map(|video| (video.number, video))
            .collect();
        self.cameras.passed.clear();
        self.cameras_withdrawn();
    }

    /// The file of the video device `number`.
    fn camera_path(&self, number: u32) -> PathBuf {
        self.places
            .video_devices
            .join(format!("{}{number}", cameras::DEVICE))
    }

    /// What udev keeps of the video device `number`: none before udev has
    /// handled it -- it writes its database before logind's `uaccess`
    /// grants the device, so that a device the person may open is one it
    /// has written.
    fn udev_of(&self, number: u32) -> Option<BTreeMap<String, String>> {
        let class = self
            .places
            .video_class
            .join(format!("{}{number}", cameras::DEVICE));
        let dev = std::fs::read_to_string(class.join("dev")).ok()?;
        let file = self.places.udev_data.join(cameras::database_name(&dev)?);
        let text = std::fs::read_to_string(file).ok()?;
        Some(cameras::udev_properties(&text))
    }

    /// Every camera there hosted that is not, where the session is at the
    /// screen, the person may open it and udev says it captures.
    fn host_cameras(&mut self) {
        if !self.seat.active {
            return;
        }
        let waiting: Vec<cameras::Video> = self
            .cameras
            .present
            .values()
            .filter(|video| {
                !self.cameras.hosted.contains_key(&video.number)
                    && !self.cameras.passed.contains(&video.number)
            })
            .cloned()
            .collect();
        for video in waiting {
            let path = self.camera_path(video.number);
            // logind grants it after udev handled it: the watch of the
            // devices' files hears it.
            let Some(udev) = self.udev_of(video.number).filter(|_| may_open_file(&path)) else {
                continue;
            };
            if cameras::captures(&udev) {
                self.host_camera(&video, &path, &udev);
            } else {
                self.cameras.passed.insert(video.number);
            }
        }
    }

    /// The camera `video`, its file at `path` and udev saying `udev` of
    /// it, made a node in the daemon; a refusal said, and the camera passed
    /// over until it comes again.
    fn host_camera(
        &mut self,
        video: &cameras::Video,
        path: &Path,
        udev: &BTreeMap<String, String>,
    ) {
        let hosted = &self.cameras.hosted;
        let made = cameras::node(video, &path.to_string_lossy(), udev, |name| {
            hosted.values().any(|camera| camera.name == name)
        });
        let node = made
            .iter()
            .find(|(key, _)| key == "node.name")
            .map_or_else(String::new, |(_, name)| name.clone());
        let properties = made.iter().fold(Properties::new(), |all, (key, value)| {
            all.with(text(key), text(value))
        });
        let created = self.pipewire.create_object(
            &text(cameras::FACTORY),
            Interface::Node,
            &properties,
            CALL,
        );
        match created {
            Ok(proxy) => {
                atomos_journal::say(
                    Priority::Info,
                    &MEDIA_POLICY_CAMERA_TAKEN,
                    format_args!("{node} (video device {})", video.number),
                );
                self.cameras
                    .hosted
                    .insert(video.number, Camera { proxy, name: node });
            }
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &MEDIA_POLICY_CAMERA_NOT_TAKEN,
                    format_args!("{node}: {}", atomos_error::said(&error)),
                );
                self.cameras.passed.insert(video.number);
            }
        }
    }

    /// The camera `number` let go of, for `why`: its node taken away.
    fn camera_let_go(&mut self, number: u32, why: &str) {
        let Some(camera) = self.cameras.hosted.remove(&number) else {
            return;
        };
        let _ = self.pipewire.release(camera.proxy, CALL);
        atomos_journal::say(
            Priority::Info,
            &MEDIA_POLICY_CAMERA_LEFT,
            format_args!("{}: {why}", camera.name),
        );
    }

    /// Every camera hosted that the kernel no longer has, or the person may
    /// no longer open -- logind gave it to another seat's session -- let go
    /// of at once.
    fn cameras_withdrawn(&mut self) {
        let withdrawn: Vec<u32> = self
            .cameras
            .hosted
            .keys()
            .copied()
            .filter(|number| {
                !self.cameras.present.contains_key(number)
                    || !may_open_file(&self.camera_path(*number))
            })
            .collect();
        for number in withdrawn {
            self.camera_let_go(number, "the person may no longer open it");
        }
    }

    /// Every camera hosted let go of, for `why`.
    fn cameras_let_go(&mut self, why: &str) {
        let numbers: Vec<u32> = self.cameras.hosted.keys().copied().collect();
        for number in numbers {
            self.camera_let_go(number, why);
        }
    }
}

/// Whether the card's node `made` records: a source.
fn records(made: &nodes::Made) -> bool {
    made.get("media.class")
        .is_some_and(|class| class.contains("Source"))
}

/// Each name of the directory `directory` with the target of its link, as
/// sysfs lists a class's devices; what is no link, or no UTF-8, passed
/// over.
fn links(directory: &Path) -> Vec<(String, String)> {
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let target = std::fs::read_link(entry.path()).ok()?;
            Some((
                entry.file_name().to_str()?.to_owned(),
                target.to_str()?.to_owned(),
            ))
        })
        .collect()
}

/// Whether the person may open the device file `path` to read and write,
/// as logind's `uaccess` grants it to the session at the screen.
fn may_open_file(path: &Path) -> bool {
    atomos_syscall::fs::accessat(
        atomos_syscall::fs::CWD,
        path,
        Access::READ_OK | Access::WRITE_OK,
        AtFlags::empty(),
    )
    .is_ok()
}

/// The card `card`'s place, as udev's `path_id` names it -- else its
/// number --, and its name.
fn named(card: &cards::Card) -> (String, String) {
    let place = names::place(&card.device).unwrap_or_else(|| format!("card{}", card.number));
    let name = names::card(&place);
    (place, name)
}

/// The properties of the card `card`, at `place` and named `name`, that its
/// device is exported with: what ACP said of it in `info`, and what the
/// policy adds -- its name, description and nick as WirePlumber gives
/// them, its bus, its class and factory, and whether it is inside the
/// machine.
fn device_properties(
    card: &cards::Card,
    place: &str,
    name: &str,
    info: Option<&atomos_spa::Info>,
) -> Vec<(String, String)> {
    let said = |key: &str| {
        info.and_then(|info| info.properties.as_ref())
            .and_then(|properties| properties.get(key))
            .and_then(Text::to_str)
            .map(str::to_owned)
    };
    let internal = is_internal(&card.device);
    let product = product(Path::new("/sys"), &card.device);
    let description = names::card_description(
        internal,
        said("alsa.card_name").as_deref(),
        product.as_deref(),
    );
    let bus = bus_of(place).to_owned();
    let mut properties: Vec<(String, String)> = info
        .and_then(|info| info.properties.as_ref())
        .map_or_else(Vec::new, |properties| {
            properties
                .iter()
                .filter_map(|(key, value)| {
                    Some((key.to_str()?.to_owned(), value?.to_str()?.to_owned()))
                })
                .collect()
        });
    for (key, value) in [
        ("device.name", name.to_owned()),
        ("device.description", description.clone()),
        (
            "device.nick",
            said("alsa.card_name").unwrap_or_else(|| description.clone()),
        ),
        ("device.api", "alsa".to_owned()),
        ("device.bus-path", place.to_owned()),
        ("device.bus", bus),
        ("media.class", "Audio/Device".to_owned()),
        ("factory.name", "api.alsa.acp.device".to_owned()),
    ]
    .into_iter()
    .chain(internal.then(|| ("device.form-factor", "internal".to_owned())))
    {
        match properties.iter_mut().find(|(held, _)| held == key) {
            Some((_, held)) => *held = value,
            None => properties.push((key.to_owned(), value)),
        }
    }
    properties
}

/// A device's parameters as the daemon is told them.
fn param_infos(params: &[atomos_spa::ParamInfo]) -> Vec<ParamInfo> {
    params
        .iter()
        .map(|param| ParamInfo {
            id: param.id,
            flags: param.flags,
        })
        .collect()
}

/// The text `word`; a word with a nul byte, which no key or value of the
/// policy's holds, as the empty one.
fn text(word: &str) -> Text {
    Text::new(word).unwrap_or_default()
}

/// The number `value` as a text.
fn number(value: u32) -> Text {
    text(&value.to_string())
}

/// Every parameter of a device's that the policy follows enumerated anew.
fn enumerated(device: &impl CardDevice) -> Vec<atomos_spa::Event> {
    for id in [
        ParamId::EnumProfile,
        ParamId::Profile,
        ParamId::EnumRoute,
        ParamId::Route,
    ] {
        let _ = device.enum_params(id, 0, u32::MAX);
    }
    device.events()
}

/// The parameter of the number `id`, of those a device answers.
fn param_id(id: u32) -> Option<ParamId> {
    [
        ParamId::Props,
        ParamId::EnumProfile,
        ParamId::Profile,
        ParamId::EnumPortConfig,
        ParamId::PortConfig,
        ParamId::EnumRoute,
        ParamId::Route,
    ]
    .into_iter()
    .find(|known| known.number() == id)
}

/// The `PortConfig` that lays a node's ports out, one port of floats per
/// channel of `positions` (`[ FL, FR ]`) at `rate`: its outputs where
/// `output`, with monitor ports beside them where `monitor`.
fn layout(output: bool, monitor: bool, positions: &str, rate: i32) -> Value {
    let positions: Vec<Channel> = positions
        .trim_matches(|letter: char| letter == '[' || letter == ']' || letter.is_whitespace())
        .split(|letter: char| letter == ',' || letter.is_whitespace())
        .filter(|word| !word.is_empty())
        .filter_map(Channel::of_name)
        .collect();
    let direction = if output {
        Direction::Output
    } else {
        Direction::Input
    };
    param::port_config(
        direction,
        PortConfigMode::Dsp,
        monitor,
        (!positions.is_empty()).then_some(&DspFormat { rate, positions }),
    )
}

/// Whether the card whose device is at `device` (sysfs's path) is inside
/// the machine, as udev's `78-sound-card.rules` says it: on the platform
/// bus, or a function of the PCI root bus's.
fn is_internal(device: &str) -> bool {
    if device.contains("/platform/") {
        return true;
    }
    device.rsplit('/').next().is_some_and(|function| {
        function
            .strip_prefix("0000:00:")
            .is_some_and(|rest| rest.len() == 4 && rest.as_bytes().get(2) == Some(&b'.'))
    })
}

/// The bus a card is on, as udev's `ID_BUS` says it, from its place: a
/// USB card's place begins with its controller's PCI function
/// (`pci-0000:00:14.0-usb-0:2:1.0`), and it is on USB.
fn bus_of(place: &str) -> &str {
    if place.contains("-usb-") {
        "usb"
    } else {
        place.split('-').next().unwrap_or_default()
    }
}

/// The object a parameter is, where it is one.
fn object_of(param: &Value) -> Option<pod::Object> {
    match param {
        Value::Object(object) => Some(object.clone()),
        _ => None,
    }
}

/// The product name a USB card's device says of itself (its `product`),
/// below sysfs at `sysfs`.
fn product(sysfs: &Path, device: &str) -> Option<String> {
    let path = sysfs.join(device.trim_start_matches('/'));
    let product = std::fs::read_to_string(path.parent()?.join("product")).ok()?;
    let product = product.trim();
    (!product.is_empty()).then(|| product.to_owned())
}

/// The outcome of a call of the daemon's: its refusal said and passed
/// over, the daemon's end returned.
fn refused(
    outcome: Result<(), connection::Error>,
    what: impl FnOnce() -> String,
) -> Result<(), Error> {
    refused_value(outcome, what).map(|_| ())
}

/// As [`refused`], with the call's value where it answered.
fn refused_value<T>(
    outcome: Result<T, connection::Error>,
    what: impl FnOnce() -> String,
) -> Result<Option<T>, Error> {
    match outcome {
        Ok(value) => Ok(Some(value)),
        Err(error) if lost(&error) => Err(error.into()),
        Err(error) => {
            atomos_journal::say(
                Priority::Warning,
                &MEDIA_POLICY_REFUSED,
                format_args!("{}: {}", what(), atomos_error::said(&error)),
            );
            Ok(None)
        }
    }
}

/// Whether `error` is the daemon lost, not a call of it refused.
const fn lost(error: &connection::Error) -> bool {
    matches!(
        error,
        connection::Error::Socket(_)
            | connection::Error::Connect(_)
            | connection::Error::Message(_)
            | connection::Error::Event(_)
            | connection::Error::Descriptors
            | connection::Error::Closed
            | connection::Error::Broken
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_pipewire::param::{ParamId, Profile};
    use atomos_pipewire::pod::Text;
    use atomos_pipewire::properties::Properties;
    use atomos_spa::Host;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Cameras, CardDevice, Cards, Error, EventLoop, FileChange, Ready, bus_of, is_internal,
        object_of, param_id, product, sound_watched, system, told,
    };

    /// Verifies: REQ-MEDIAPOLICY-2, REQ-MEDIAPOLICY-11. Technique:
    /// partition, each change a watch of the devices' files tells, of
    /// `/dev/snd` and of the video devices'. Oracle: specification, a file
    /// made, gone, moved or its access changed, or changes lost, wakes the
    /// policy to look at the devices; a file's contents written does not;
    /// the end of `/dev/snd`'s watch is marked for it to be made again.
    #[test]
    fn a_device_file_made_gone_or_granted_is_heard_and_one_written_is_not() {
        let marked = |change: FileChange, sound: bool| {
            let mut ready = Ready::default();
            told(&change, &mut ready, sound);
            (ready.devices, ready.sound_unwatched)
        };
        let name = || OsString::from("controlC0");
        for sound in [true, false] {
            assert_eq!(marked(FileChange::Changed(name()), sound), (false, false));
            assert_eq!(
                marked(FileChange::ChangesDone(name()), sound),
                (false, false)
            );
            for change in [
                FileChange::Created(name()),
                FileChange::MetadataChanged(name()),
                FileChange::Moved {
                    from: name(),
                    to: OsString::from("controlC1"),
                },
                FileChange::Deleted(name()),
                FileChange::Replaced(name()),
                FileChange::Lost,
            ] {
                assert_eq!(marked(change, sound), (true, false));
            }
            assert_eq!(marked(FileChange::Ended, sound), (true, sound));
        }
    }

    /// Verifies: REQ-MEDIAPOLICY-11. Technique: partition, `/dev/snd` there,
    /// not there yet, and no directory. Oracle: specification, watched where
    /// it is there and its device file made heard through the loop; not yet
    /// where it is not; the start refused where it is no directory.
    #[test]
    fn dev_snd_is_watched_where_it_is_there_and_not_yet_where_it_is_not() {
        let places = atomos_testkit::shallow::directory("media-policy-watch").expect("a place");
        let mut event_loop = EventLoop::<Ready>::new().expect("a loop");
        let handle = event_loop.handle();
        let snd = places.path().join("snd");
        assert!(matches!(sound_watched(&handle, &snd), Ok(false)));
        assert!(matches!(
            Cameras::watched(&handle, &snd),
            Err(Error::Watch {
                what: "a watch of the video devices' files",
                error: atomos_event_loop::Error::Kernel {
                    errno: Errno::NOENT,
                    ..
                },
            })
        ));
        std::fs::write(&snd, b"").expect("a file");
        assert!(matches!(
            sound_watched(&handle, &snd),
            Err(Error::Watch {
                what: "a watch of /dev/snd",
                error: atomos_event_loop::Error::Kernel {
                    errno: Errno::NOTDIR,
                    ..
                },
            })
        ));
        std::fs::remove_file(&snd).expect("the file gone");
        std::fs::create_dir(&snd).expect("a directory");
        assert!(matches!(sound_watched(&handle, &snd), Ok(true)));
        std::fs::write(snd.join("controlC0"), b"").expect("a device's file");
        let mut ready = Ready::default();
        let wait = Some(Timeout::Answer.duration());
        event_loop.dispatch(wait, &mut ready).expect("a dispatch");
        assert!(ready.devices && !ready.sound_unwatched, "{ready:?}");
    }

    /// Verifies: REQ-MEDIAPOLICY-11. Technique: example, a call of the
    /// kernel's refused. Oracle: specification, said with what was asked
    /// and the kernel's answer.
    #[test]
    fn a_call_the_kernel_refused_is_said_with_what_was_asked() {
        assert!(matches!(
            system("a look")(Errno::INVAL),
            Error::System {
                what: "a look",
                errno: Errno::INVAL
            }
        ));
    }

    /// Verifies: REQ-MEDIAPOLICY-3, REQ-MEDIAPOLICY-1. Technique:
    /// partition, a USB card's device that names its product, one that
    /// names none and one that says nothing; a parameter that is an object
    /// and one that is not. Oracle: specification, sysfs's `product`.
    #[test]
    fn a_usb_card_s_product_is_read_and_a_parameter_s_object_told() {
        let sysfs = tempfile::tempdir().expect("a directory");
        let usb = sysfs.path().join("devices/usb1/1-1");
        std::fs::create_dir_all(usb.join("1-1:1.0")).expect("its interface");
        std::fs::write(usb.join("product"), "Stand-in USB Audio\n").expect("its product");
        assert_eq!(
            product(sysfs.path(), "/devices/usb1/1-1/1-1:1.0").as_deref(),
            Some("Stand-in USB Audio")
        );
        std::fs::write(usb.join("product"), "  \n").expect("its product");
        assert_eq!(product(sysfs.path(), "/devices/usb1/1-1/1-1:1.0"), None);
        assert_eq!(product(sysfs.path(), "/devices/gone/1-2:1.0"), None);
        assert_eq!(product(sysfs.path(), "/"), None, "nothing there");
        assert_eq!(object_of(&atomos_pipewire::pod::Value::Int(1)), None);
        assert!(object_of(&Profile::chosen(0, false)).is_some());
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: specification based, SPA's
    /// host and a card's device as the policy reaches them. Oracle: SPA's
    /// own answers, as `atomos-spa`'s tests read them: its loop with
    /// nothing to do, a card that is not there made all the same, its
    /// profile set.
    #[test]
    fn spa_s_host_and_its_card_are_reached_as_the_policy_s_cards() {
        let host = Host::new().expect("SPA's support plugin");
        Cards::dispatch(&host).expect("nothing to do");
        let card = Cards::card(
            &host,
            &Properties::new().with(
                Text::new("api.alsa.path").expect("no NUL"),
                Text::new("hw:100").expect("no NUL"),
            ),
        )
        .expect("ALSA's plugin makes a card that is not there");
        let _ = CardDevice::events(&card);
        let _ = CardDevice::set_param(&card, ParamId::Profile, &Profile::chosen(0, false));
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a card of the PCI
    /// bus, of USB and of the platform. Oracle: specification.
    #[test]
    fn a_card_inside_the_machine_is_told_by_its_bus_and_place() {
        assert!(is_internal("/devices/pci0000:00/0000:00:1f.3"));
        assert!(is_internal("/devices/platform/sof-audio"));
        assert!(!is_internal(
            "/devices/pci0000:00/0000:00:01.0/0000:01:00.1"
        ));
        assert!(!is_internal(
            "/devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0"
        ));
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: partition, each parameter a
    /// card's device answers and one it does not. Oracle: specification, SPA's
    /// parameter numbers.
    #[test]
    fn the_parameters_a_device_answers_are_known_by_number() {
        assert_eq!(param_id(9), Some(ParamId::Profile));
        assert_eq!(param_id(13), Some(ParamId::Route));
        assert_eq!(param_id(4), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-3. Technique: partition, a card of the PCI
    /// bus, of USB behind a PCI controller, and of the platform. Oracle:
    /// specification, udev's `ID_BUS`.
    #[test]
    fn a_card_s_bus_is_read_from_its_place() {
        assert_eq!(bus_of("pci-0000:00:1f.3"), "pci");
        assert_eq!(bus_of("pci-0000:00:14.0-usb-0:2:1.0"), "usb");
        assert_eq!(bus_of("platform-sof-audio"), "platform");
    }
}
