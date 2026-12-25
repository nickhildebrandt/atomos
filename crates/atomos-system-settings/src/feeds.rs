// SPDX-License-Identifier: GPL-3.0-or-later

//! Each page fed by the one service that owns its setting (decision 0217),
//! on the main loop (the rulebook, R12.1), for as long as the page lives:
//!
//! | Page | Service | How |
//! | --- | --- | --- |
//! | Power | `atomos-power` | `de.ts13.atomos.Power.Subscribe`, `SetProfile` (Varlink) |
//! | Network | the atomos Network Manager | `de.ts13.atomos.NetworkManager.Subscribe` of networks and links (Varlink) |
//! | Bluetooth | the settings daemon | `de.ts13.atomos.Bluetooth.Watch`, a search (`Discover`) while the page is open, `SetPowered`, `Pair`, `Connect`, `Disconnect` (Varlink, decision 0226) |
//! | Sound | PipeWire's `PulseAudio` server | the `PulseAudio` native protocol on `pulse/native` in the person's runtime directory (decision 0241) |
//! | Date & Time | the time service; the machine's time zone; the desktop's settings | `de.ts13.atomos.Time.Watch` (Varlink, decision 0207), heard as it changes; the C library's and GLib's local zone, `/etc/localtime` (Q-043); `org.gnome.desktop.interface`'s `clock-format` |
//! | Users | accountsservice | `org.freedesktop.Accounts.FindUserByName`, the person's `org.freedesktop.Accounts.User` (D-Bus) |
//! | Keyboard | systemd-localed; XKB's list | `org.freedesktop.locale1`'s `X11Layout`, `X11Variant` (D-Bus); `evdev.lst`, its names in xkeyboard-config's catalogue |
//! | System, About | none: the program's own version | -- |
//!
//! No page writes a file; a change goes to the service, and the page shows
//! what the service then says. A Varlink service or the sound server that
//! does not answer, or refuses this account, is said on the page
//! ([`waiting::unreachable`], [`waiting::denied`]) -- the time service's
//! on the Date & Time page's row alone, where the zone and the format stand
//! without it -- and once in the journal, and followed again as it comes
//! back ([`varlink::follow`], and the same waits for the sound server); no
//! page asks a service on a timer of its own. localed and accountsservice,
//! which the bus starts as they are asked, are said so where the bus
//! cannot reach them.
//!
//! Each feed holds its page and runs as the page's task; the page's window
//! stops the page as it goes ([`Page::stop`]), which ends the feeds. A
//! property's change is taken on the main thread: GIO's typed connection
//! asks a handler that may run on any thread, so a local closure is
//! connected instead.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use atomos_desktop_kit::{journal, translation};
use atomos_journal::Priority;
use atomos_pulseaudio::{self as pulse, Direction, Request};
use atomos_syscall::fs::{self, FileType, Mode, OFlags};
use atomos_syscall_process::Errno;
use atomos_system_settings_model::bluetooth;
use atomos_system_settings_model::datetime::{self, ClockFormat, Synchronisation};
use atomos_system_settings_model::keyboard::{self, Registry};
use atomos_system_settings_model::network::{self, Applied, Networks};
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::sound::{self, Devices};
use atomos_system_settings_model::users::{self, Person};
use atomos_system_settings_model::view::View;
use atomos_system_settings_model::{power, system, waiting};
use atomos_time_interface::Standing;
use atomos_varlink::message::{Call, Reply};
use gtk::prelude::*;

use crate::messages;
use crate::page::Page;
use crate::pulse::Writer;
use crate::settings::{SCHEMA, keys};
use crate::sources::Sources;
use crate::varlink::{self, Flow, PERMISSION_DENIED};
use crate::window::Window;

/// localed's name and interface.
pub const LOCALE: &str = "org.freedesktop.locale1";

/// localed's object.
pub const LOCALE_PATH: &str = "/org/freedesktop/locale1";

/// accountsservice's name and interface.
pub const ACCOUNTS: &str = "org.freedesktop.Accounts";

/// accountsservice's object.
pub const ACCOUNTS_PATH: &str = "/org/freedesktop/Accounts";

/// The interface of a person's object of accountsservice's.
pub const ACCOUNTS_USER: &str = "org.freedesktop.Accounts.User";

/// The bus's error for a call its peer does not allow the caller.
pub const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// The Network Manager's error for a stream that lost what it told and
/// asks to be subscribed to anew.
pub const RESYNC_REQUIRED: &str =
    atomos_namespace::reverse_domain!("NetworkManager", "ResyncRequired");

/// How much of a file is read at a time.
const CHUNK: usize = 16 * 1024;

/// Why a service's word could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Varlink call failed.
    #[error("the service could not be asked")]
    Varlink(#[from] varlink::Error),
    /// The power service's state could not be read.
    #[error("the power service's state could not be read")]
    Power(#[from] power::Error),
    /// The Network Manager's answer could not be read.
    #[error("the network manager's answer could not be read")]
    Network(#[from] network::Error),
    /// The Bluetooth service's answer could not be read.
    #[error("the Bluetooth service's answer could not be read")]
    Bluetooth(#[from] bluetooth::Error),
    /// The time service's answer could not be read.
    #[error("the time service's answer could not be read")]
    Time(#[from] atomos_time_interface::wire::Malformed),
    /// A file could not be opened, or asked what it is.
    #[error("the file could not be opened")]
    Opened(#[source] Errno),
    /// A file could not be read.
    #[error("the file could not be read")]
    File(#[source] glib::Error),
    /// A file is longer than what is read of it.
    #[error("the file is longer than {0} bytes")]
    TooLong(usize),
    /// The sound server could not be spoken to.
    #[error("the sound server could not be followed")]
    Sound(#[from] crate::pulse::Error),
    /// A service on the bus could not be asked.
    #[error("the service on the bus could not be asked")]
    Bus(#[source] glib::Error),
    /// A file is not a regular file: a directory, a device or a pipe.
    #[error("the file is not a regular file")]
    Irregular,
    /// A picture could not be decoded, or is larger than is decoded.
    #[error("the picture could not be decoded")]
    Picture(#[source] glib::Error),
    /// A picture is neither a PNG nor a JPEG.
    #[error("the picture is neither a PNG nor a JPEG")]
    Unknown,
}

impl Error {
    /// Whether the service refused this account.
    fn denied(&self) -> bool {
        match self {
            Self::Varlink(error) => error.is(PERMISSION_DENIED),
            Self::Sound(error) => error.denied(),
            Self::Bus(error) => refused(error),
            Self::Power(_)
            | Self::Network(_)
            | Self::Bluetooth(_)
            | Self::Time(_)
            | Self::Opened(_)
            | Self::File(_)
            | Self::TooLong(_)
            | Self::Irregular
            | Self::Picture(_)
            | Self::Unknown => false,
        }
    }
}

/// Feeds `page`, the page of `panel` in `window`.
pub fn fed(window: &Window, page: &Page, panel: Panel) {
    let sources = window.sources();
    match panel {
        Panel::Power => page.feed(power_fed(
            page.clone(),
            glib::clone!(
                #[weak]
                window,
                move |profile: &str| window.follow_profile(profile)
            ),
            &sources,
        )),
        Panel::Network => page.feed(network_fed(page.clone(), &sources)),
        Panel::Bluetooth => bluetooth_fed(window, page, &sources),
        Panel::DateTime => datetime_fed(page, &window.interface(), &sources),
        Panel::Keyboard => page.feed(keyboard_fed(page.clone(), sources)),
        Panel::Sound => page.feed(sound_fed(window.clone(), page.clone(), sources)),
        Panel::Users => page.feed(users_fed(page.clone(), sources)),
        Panel::System => page.show(system::view()),
        Panel::About => page.show(system::about(&(sources.release)())),
        Panel::Wifi | Panel::Displays => {
            page.show(waiting::view(panel).unwrap_or_default());
        }
    }
}

/// A reply's parameters as the bytes of a JSON object, as the model reads
/// them.
fn parameters(reply: &Reply) -> Vec<u8> {
    serde_json::Value::Object(reply.parameters.clone())
        .to_string()
        .into_bytes()
}

/// Shows on `page` why `panel`'s service could not be followed -- it
/// refuses this account, or does not answer -- said in the journal the
/// first time it is seen so.
fn gone(page: &Page, panel: Panel, error: &Error) {
    let away = if error.denied() {
        waiting::denied(panel)
    } else {
        waiting::unreachable(panel)
    };
    if page.view() != away {
        journal::failed(
            Priority::Notice,
            "a setting's service could not be followed",
            error,
        );
        page.show(away);
    }
}

/// The Power page fed by the power service's state, the profile in force
/// handed to `follow` -- the window's, which a person's choice starts from.
fn power_fed<F: Fn(&str) + 'static>(
    page: Page,
    follow: F,
    sources: &Sources,
) -> impl Future<Output = ()> + use<F> {
    let call = Call {
        method: String::from(atomos_namespace::reverse_domain!("Power", "Subscribe")),
        more: true,
        ..Call::default()
    };
    varlink::follow(sources.power.clone(), call, sources.answer, move |reply| {
        let state = reply
            .map_err(Error::from)
            .and_then(|reply| power::read(&parameters(&reply)).map_err(Error::from));
        match state {
            Ok(state) => {
                follow(&state.profile);
                page.show(power::view(&state));
            }
            Err(error) => gone(&page, Panel::Power, &error),
        }
        Flow::Continue
    })
}

/// Asks the power service of `sources` for `profile`.
///
/// # Errors
///
/// [`Error::Varlink`] where it could not be asked, refused, or did not
/// answer in time.
pub async fn set_profile(sources: &Sources, profile: &str) -> Result<(), Error> {
    let mut parameters = serde_json::Map::new();
    parameters.insert(
        String::from("profile"),
        serde_json::Value::String(profile.to_owned()),
    );
    varlink::call(
        &sources.power,
        atomos_namespace::reverse_domain!("Power", "SetProfile"),
        parameters,
        sources.answer,
    )
    .await?;
    Ok(())
}

/// The Network page fed by the Network Manager's stream of networks and
/// links, subscribed to again where the stream follows a restart or asks
/// to be.
fn network_fed(page: Page, sources: &Sources) -> impl Future<Output = ()> + use<> {
    let mut kinds = serde_json::Map::new();
    kinds.insert(
        String::from("kinds"),
        serde_json::Value::from(network::KINDS.to_vec()),
    );
    let call = Call {
        method: String::from(atomos_namespace::reverse_domain!(
            "NetworkManager",
            "Subscribe"
        )),
        parameters: kinds,
        more: true,
        ..Call::default()
    };
    let mut networks = Networks::default();
    varlink::follow(
        sources.network.clone(),
        call,
        sources.answer,
        move |reply| {
            let answer = reply
                .map_err(Error::from)
                .and_then(|reply| network::read(&parameters(&reply)).map_err(Error::from));
            match answer {
                Ok(answer) => match networks.apply(answer) {
                    Applied::Taken => {
                        page.show(networks.view());
                        Flow::Continue
                    }
                    Applied::Resubscribe => {
                        networks = Networks::default();
                        Flow::Again
                    }
                },
                Err(Error::Varlink(error)) if error.is(RESYNC_REQUIRED) => {
                    networks = Networks::default();
                    Flow::Again
                }
                Err(error) => {
                    networks = Networks::default();
                    gone(&page, Panel::Network, &error);
                    Flow::Continue
                }
            }
        },
    )
}

/// The Bluetooth page fed by the settings daemon's state of Bluetooth,
/// followed again as it comes back; a search held open on the page's
/// adapter for as long as the page lives -- the daemon ends it as the page
/// hangs up --; and the page's actions ([`bluetooth::actions`]), each a
/// call of the daemon's, a refusal said.
fn bluetooth_fed(window: &Window, page: &Page, sources: &Sources) {
    let held: Rc<RefCell<Option<bluetooth::State>>> = Rc::default();
    page.insert_action_group(
        bluetooth::actions::GROUP,
        Some(&bluetooth_actions(window, page, sources, &held)),
    );
    let call = Call {
        method: String::from(atomos_namespace::reverse_domain!("Bluetooth", "Watch")),
        more: true,
        ..Call::default()
    };
    let searched = Rc::new(Cell::new(false));
    let following = page.clone();
    let socket = sources.bluetooth.clone();
    let answer = sources.answer;
    page.feed(varlink::follow(
        sources.bluetooth.clone(),
        call,
        sources.answer,
        move |reply| {
            let state = reply
                .map_err(Error::from)
                .and_then(|reply| bluetooth::read(&parameters(&reply)).map_err(Error::from));
            match state {
                Ok(state) => {
                    if let Some(adapter) = state.adapter().filter(|_| !searched.replace(true)) {
                        following.feed(searched_on(&socket, &adapter.object, answer));
                    }
                    following.show(bluetooth::view(&state));
                    held.replace(Some(state));
                }
                Err(error) => {
                    held.replace(None);
                    gone(&following, Panel::Bluetooth, &error);
                }
            }
            Flow::Continue
        },
    ));
}

/// A search on `adapter`, held open on the socket at `socket` until the
/// page that feeds it goes: the daemon searches while the adapter is on.
fn searched_on(
    socket: &Path,
    adapter: &str,
    answer: std::time::Duration,
) -> impl Future<Output = ()> + use<> {
    let mut parameters = serde_json::Map::new();
    parameters.insert(
        String::from("adapter"),
        serde_json::Value::String(adapter.to_owned()),
    );
    let call = Call {
        method: String::from(atomos_namespace::reverse_domain!("Bluetooth", "Discover")),
        parameters,
        more: true,
        ..Call::default()
    };
    varlink::follow(socket.to_path_buf(), call, answer, |_| Flow::Continue)
}

/// The Bluetooth page's actions: the switch of an adapter `held` names,
/// and a device's, which asks what its row offers of the device `held`
/// names -- one gone since its row was drawn asks nothing. A refusal is
/// said, and `page` shows what it shows again, so that a switch the daemon
/// did not take stands where the daemon has it.
fn bluetooth_actions(
    window: &Window,
    page: &Page,
    sources: &Sources,
    held: &Rc<RefCell<Option<bluetooth::State>>>,
) -> gio::SimpleActionGroup {
    let group = gio::SimpleActionGroup::new();
    let asked = glib::clone!(
        #[weak]
        window,
        #[weak]
        page,
        move |socket: std::path::PathBuf,
              method: &'static str,
              parameters: serde_json::Map<String, serde_json::Value>,
              answer| {
            glib::spawn_future_local(async move {
                if let Err(error) = varlink::call(&socket, method, parameters, answer).await {
                    window.refused(&Error::Varlink(error));
                    page.show(page.view());
                }
            });
        }
    );
    let powered = gio::SimpleAction::new(
        "powered",
        Some(glib::VariantTy::new("(sb)").unwrap_or(glib::VariantTy::VARIANT)),
    );
    let (socket, answer, switched) = (sources.bluetooth.clone(), sources.answer, Rc::clone(held));
    let ask = asked.clone();
    powered.connect_activate(move |_, target| {
        let held_adapter = target
            .and_then(glib::Variant::get::<(String, bool)>)
            .filter(|(adapter, _)| {
                switched
                    .borrow()
                    .as_ref()
                    .is_some_and(|state| state.adapter_at(adapter).is_some())
            });
        if let Some((adapter, on)) = held_adapter {
            let mut parameters = serde_json::Map::new();
            parameters.insert(String::from("adapter"), adapter.into());
            parameters.insert(String::from("powered"), on.into());
            ask(
                socket.clone(),
                atomos_namespace::reverse_domain!("Bluetooth", "SetPowered"),
                parameters,
                answer,
            );
        }
    });
    group.add_action(&powered);
    let device = gio::SimpleAction::new("device", Some(glib::VariantTy::STRING));
    let (socket, held) = (sources.bluetooth.clone(), Rc::clone(held));
    device.connect_activate(move |_, target| {
        let object = target.and_then(glib::Variant::str).unwrap_or_default();
        let offered = held
            .borrow()
            .as_ref()
            .and_then(|state| bluetooth::ask(state, object));
        if let Some(offered) = offered {
            let mut parameters = serde_json::Map::new();
            parameters.insert(String::from("device"), object.into());
            asked(socket.clone(), offered.method(), parameters, answer);
        }
    });
    group.add_action(&device);
    group
}

/// The Date & Time page fed by the clock's synchronisation as the time
/// service says it ([`time_fed`]), the machine's time zone, the desktop's
/// clock format and the clock of `sources`: shown again where the
/// synchronisation or the format changes, and at every minute's start
/// ([`minutely`]).
fn datetime_fed(page: &Page, interface: &gio::Settings, sources: &Sources) {
    let clock = sources.clock;
    let zone = sources.zone;
    let synchronisation = Rc::new(Cell::new(Synchronisation::Asked));
    let shown: Rc<dyn Fn()> = Rc::new(glib::clone!(
        #[strong]
        page,
        #[strong]
        interface,
        #[strong]
        synchronisation,
        move || {
            let format = if interface.string(keys::CLOCK_FORMAT) == ClockFormat::Hours12.word() {
                ClockFormat::Hours12
            } else {
                ClockFormat::Hours24
            };
            let now = clock()
                .and_then(|now| now.format(&messages::translated(format.format())))
                .map_or_else(|_| String::new(), |now| now.to_string());
            page.show(datetime::view(
                synchronisation.get(),
                &now,
                Some(&zone()),
                format,
            ));
        }
    ));
    shown();
    let changed = shown.clone();
    let handler = interface.connect_changed(Some(keys::CLOCK_FORMAT), move |_, _| changed());
    page.watch(interface, handler);
    page.feed(time_fed(sources, synchronisation, shown.clone()));
    page.feed(minutely(clock, shown));
}

/// The clock's synchronisation followed on the time service's interface
/// (decision 0207): `Watch`, which answers at once and again at each
/// change, so that nothing is asked on a timer (D-20261224-1329-4), on the
/// Settings' one Varlink follower ([`varlink::follow`], decision 0217:
/// the interface's own client waits, which the main thread may not), each
/// answer read by the interface's one reader. What comes is judged by
/// [`TimeWatch::heard`]: a change is put in `synchronisation` and `shown`,
/// and a failure that changes what the page says is said in the journal
/// once; a watch watched again at once is said in the journal as it is.
fn time_fed(
    sources: &Sources,
    synchronisation: Rc<Cell<Synchronisation>>,
    shown: Rc<dyn Fn()>,
) -> impl Future<Output = ()> + use<> {
    let call = Call {
        method: String::from(atomos_time_interface::WATCH),
        more: true,
        ..Call::default()
    };
    let mut watch = TimeWatch::default();
    varlink::follow(
        sources.time.clone(),
        call,
        sources.answer,
        move |reply| match watch.heard(reply) {
            Heard::Again(error) => {
                journal::failed(
                    Priority::Info,
                    "the time service ended its watch, which is watched again",
                    &error,
                );
                Flow::Again
            }
            Heard::Said(now, why) => {
                if synchronisation.replace(now) != now {
                    if let Some(error) = &why {
                        journal::failed(
                            Priority::Notice,
                            "the time service could not be followed",
                            error,
                        );
                    }
                    shown();
                }
                Flow::Continue
            }
        },
    )
}

/// How the page's watch of the time service stands: how many answers the
/// watch on its connection has given, and whether it was watched again at
/// once and has brought no change since.
#[derive(Debug, Default)]
struct TimeWatch {
    /// The answers of the watch on the connection, while it goes on.
    answers: usize,
    /// Whether the watch was watched again at once, and its new
    /// connection has said nothing but its first answer since.
    again: bool,
}

/// What a reply of the watch, or its failure, comes to.
#[derive(Debug)]
enum Heard {
    /// What the row says now, and why, where the service could not be
    /// followed.
    Said(Synchronisation, Option<Error>),
    /// The watch watched again at once, the page saying nothing
    /// meanwhile; why it ended.
    Again(Error),
}

impl TimeWatch {
    /// What `reply` comes to. A watch that answered, and then ends -- a
    /// watcher fallen behind, which the service cuts off and which watches
    /// again (the interface's description), or a service that restarted
    /// -- is watched again at once, as the interface's one client watches
    /// again ([`atomos_time_interface::client::wait`], which does so each
    /// time until its deadline; one rule that both drive is roadmap
    /// M5.232, decision 0207 as amended 2026-12-25); once in a row, until a
    /// change comes on the new watch, so that a service that answers and
    /// ends each watch is followed with [`varlink::follow`]'s first wait,
    /// said: no page calls such a service again at once, and its row says
    /// in turn the answer and that it does not answer.
    /// A watch that ended with its final reply, refused, or said what
    /// cannot be read is said, as is a service that does not answer.
    fn heard(&mut self, reply: Result<Reply, varlink::Error>) -> Heard {
        match reply {
            Ok(reply) => match atomos_time_interface::Synchronisation::replied(&reply.parameters) {
                Ok(said) => {
                    self.answers = if reply.continues { self.answers + 1 } else { 0 };
                    if self.answers > 1 {
                        self.again = false;
                    }
                    Heard::Said(standing(&said.standing), None)
                }
                Err(malformed) => Heard::Said(Synchronisation::Unreachable, Some(malformed.into())),
            },
            Err(error) => {
                let answered = std::mem::take(&mut self.answers) > 0;
                let ended = matches!(error, varlink::Error::Ended | varlink::Error::Socket(_));
                if answered && ended && !std::mem::replace(&mut self.again, true) {
                    return Heard::Again(error.into());
                }
                let error = Error::from(error);
                let now = if error.denied() {
                    Synchronisation::Denied
                } else {
                    Synchronisation::Unreachable
                };
                Heard::Said(now, Some(error))
            }
        }
    }
}

/// What the page says of the clock that `standing` says, as the time
/// service says it: synchronised; not, where it was never set since the
/// machine started or runs on since its sources stopped agreeing (a
/// holdover); or not, as nothing can set it.
const fn standing(standing: &Standing) -> Synchronisation {
    match standing {
        Standing::Synchronised => Synchronisation::Synchronised,
        Standing::Unset | Standing::Holdover => Synchronisation::Unsynchronised,
        Standing::Unsettable { .. } => Synchronisation::Unsettable,
    }
}

/// `shown` called at the start of each minute by `clock`, until the task
/// ends with its page: the date and time the page shows drawn again as the
/// minute changes, as GNOME's wall clock does. It is the page's one timer,
/// and asks no service anything.
async fn minutely(clock: fn() -> Result<glib::DateTime, glib::BoolError>, shown: Rc<dyn Fn()>) {
    loop {
        let second = clock().map_or(0, |now| now.second());
        let wait = u64::try_from(60 - second.clamp(0, 59)).unwrap_or(60);
        glib::timeout_future(std::time::Duration::from_secs(wait)).await;
        shown();
    }
}

/// Whether a service on the bus answered `error` as a refusal of this
/// account.
fn refused(error: &glib::Error) -> bool {
    gio::DBusError::remote_error(error).as_deref() == Some(ACCESS_DENIED)
}

/// `duration` as the milliseconds a bus call is given.
fn milliseconds(duration: std::time::Duration) -> i32 {
    i32::try_from(duration.as_millis()).unwrap_or(i32::MAX)
}

/// The string property `name` of `proxy`, where it has one.
fn string_property(proxy: &gio::DBusProxy, name: &str) -> Option<String> {
    proxy
        .cached_property(name)
        .and_then(|value| value.str().map(str::to_owned))
        .filter(|value| !value.is_empty())
}

/// The most bytes of a person's picture read: accountsservice keeps one
/// at 96 by 96 pixels, a few kilobytes.
pub const PICTURE: usize = 1024 * 1024;

/// The formats a person's picture is decoded from, by the bytes each
/// begins with: what accountsservice and GNOME write. No other of
/// gdk-pixbuf's loaders is handed what the file holds, as some decode a
/// picture whole before they say its size.
const FORMATS: [(&[u8], &str); 2] = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg")];

/// The longest side of a person's picture decoded: a picture with a longer
/// one is refused as its size is read, before its pixels are, so that a
/// small file of a huge picture is never decoded whole.
pub const PICTURE_SIDE: i32 = 4096;

/// The person's picture in the file at `path`, as upstream's
/// `setup_avatar_for_user` (`user-utils.c`) takes it: decoded at `size`
/// pixels a side at most, its proportions kept; none where the file is
/// not there, or holds the picture GNOME made of the initials
/// (`tEXt::source` "gnome-generated"), which the avatar draws itself.
///
/// # Errors
///
/// [`Error::Opened`] where it cannot be opened, [`Error::Irregular`] where
/// it is no regular file, [`Error::File`] where it cannot be read,
/// [`Error::TooLong`] past [`PICTURE`], [`Error::Unknown`] where it is
/// neither a PNG nor a JPEG, and [`Error::Picture`] where it cannot be
/// decoded, or has a side longer than [`PICTURE_SIDE`].
pub async fn portrait(path: &Path, size: i32) -> Result<Option<gtk::gdk::Texture>, Error> {
    let bytes = match bounded(path, PICTURE).await {
        Err(Error::Opened(Errno::NOENT)) => return Ok(None),
        read => read?,
    };
    let format = FORMATS
        .iter()
        .find(|(magic, _)| bytes.starts_with(magic))
        .map(|(_, format)| *format)
        .ok_or(Error::Unknown)?;
    let loader = gtk::gdk_pixbuf::PixbufLoader::with_type(format).map_err(Error::Picture)?;
    loader.connect_size_prepared(move |loader, width, height| {
        let longest = width.max(height);
        if longest > PICTURE_SIDE {
            // A size of nothing ends the decoding (gdk-pixbuf's
            // `GdkPixbufModuleSizeFunc`).
            loader.set_size(0, 0);
        } else if longest > size {
            loader.set_size(
                (width * size / longest).max(1),
                (height * size / longest).max(1),
            );
        }
    });
    loader
        .write(&bytes)
        .and_then(|()| loader.close())
        .map_err(Error::Picture)?;
    Ok(loader
        .pixbuf()
        .filter(|pixbuf| pixbuf.option("tEXt::source").as_deref() != Some("gnome-generated"))
        .map(|pixbuf| gtk::gdk::Texture::for_pixbuf(&pixbuf)))
}

/// The regular file at `path`, `limit` bytes at most, read on the main
/// loop. It is opened first and asked what it is after, so that what is
/// read is what was asked about (decision 0241); opened `O_NONBLOCK`, so
/// that a pipe in its place answers the open at once rather than holding
/// it until a writer comes.
///
/// # Errors
///
/// [`Error::Opened`] where it cannot be opened or asked about,
/// [`Error::Irregular`] where it is a directory, a device or a pipe,
/// [`Error::File`] where it cannot be read, [`Error::TooLong`] where it
/// holds more.
pub async fn bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let file = fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::Opened)?;
    let status = fs::fstat(&file).map_err(Error::Opened)?;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
        return Err(Error::Irregular);
    }
    let stream = gio_unix::InputStream::take_fd(file);
    let mut read = Vec::new();
    loop {
        let chunk = stream
            .read_bytes_future(CHUNK, glib::Priority::DEFAULT)
            .await
            .map_err(Error::File)?;
        if chunk.is_empty() {
            return Ok(read);
        }
        read.extend_from_slice(&chunk);
        if read.len() > limit {
            return Err(Error::TooLong(limit));
        }
    }
}

/// The layouts XKB's list at `path` names; none where it cannot be read
/// or is malformed, said in the journal.
async fn registry(path: &Path) -> Registry {
    match bounded(path, keyboard::BYTES).await {
        Ok(bytes) => keyboard::read(&String::from_utf8_lossy(&bytes)).unwrap_or_else(|error| {
            journal::failed(
                Priority::Notice,
                "XKB's list of layouts is malformed",
                &error,
            );
            Registry::default()
        }),
        Err(error) => {
            journal::failed(
                Priority::Notice,
                "XKB's list of layouts could not be read",
                &error,
            );
            Registry::default()
        }
    }
}

/// The Keyboard page fed by localed's layouts, named by XKB's list.
async fn keyboard_fed(page: Page, sources: Sources) {
    let registry = registry(&sources.layouts).await;
    let proxy = gio::DBusProxy::for_bus_future(
        sources.bus,
        gio::DBusProxyFlags::NONE,
        None,
        LOCALE,
        LOCALE_PATH,
        LOCALE,
    )
    .await;
    match proxy {
        Ok(proxy) => {
            let read = move |proxy: &gio::DBusProxy| -> View {
                let layouts = string_property(proxy, "X11Layout").unwrap_or_default();
                let variants = string_property(proxy, "X11Variant").unwrap_or_default();
                keyboard::view(&layouts, &variants, &registry, &|name| {
                    translation::text(keyboard::DOMAIN, name)
                })
            };
            page.show(read(&proxy));
            let shown = page.clone();
            proxy.connect_closure(
                "g-properties-changed",
                false,
                glib::closure_local!(
                    move |proxy: gio::DBusProxy,
                          _changed: glib::Variant,
                          _invalidated: glib::StrV| {
                        // localed ends when it has been idle a while, and
                        // the proxy, its name without an owner, empties its
                        // cache and says so: the layouts shown stay until
                        // localed is back, which the proxy reads whole again.
                        if proxy.name_owner().is_some() {
                            shown.show(read(&proxy));
                        }
                    }
                ),
            );
            page.keep(proxy.upcast());
        }
        Err(error) => {
            journal::failed(Priority::Notice, "localed could not be reached", &error);
            page.show(waiting::unreachable(Panel::Keyboard));
        }
    }
}

/// The Sound page fed by PipeWire's `PulseAudio` server: followed again as
/// it comes back, with the waits a Varlink service is followed with
/// ([`varlink::RETRY`], [`varlink::RETRY_LIMIT`]).
async fn sound_fed(window: Window, page: Page, sources: Sources) {
    let mut wait = varlink::RETRY;
    loop {
        let (taken, error) = sound_followed(&window, &page, &sources).await;
        page.insert_action_group(sound::actions::GROUP, None::<&gio::ActionGroup>);
        gone(&page, Panel::Sound, &error);
        if taken {
            wait = varlink::RETRY;
        }
        glib::timeout_future(wait).await;
        wait = (wait * 2).min(varlink::RETRY_LIMIT);
    }
}

/// What a query of the sound server's state asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// The defaults.
    Defaults,
    /// Every device of a direction.
    Devices(Direction),
}

/// The state's three queries sent on `writer`, each tag kept in `asked`.
fn ask(writer: &Rc<Writer>, asked: &mut BTreeMap<u32, Asked>) {
    asked.insert(writer.send(&Request::Server), Asked::Defaults);
    for direction in [Direction::Output, Direction::Input] {
        asked.insert(
            writer.send(&Request::Devices(direction)),
            Asked::Devices(direction),
        );
    }
}

/// The page fed by one connection to the sound server, until it ends:
/// whether it showed the server's state, and why it ended. Each event the
/// server says asks the state again -- once more after the queries in
/// flight, where events come while they are -- and the page shows it
/// once the three replies are in.
async fn sound_followed(window: &Window, page: &Page, sources: &Sources) -> (bool, Error) {
    let connection = match crate::pulse::Connection::opened(
        &sources.sound,
        &messages::translated(messages::SETTINGS),
        SCHEMA,
        sources.answer,
    )
    .await
    {
        Ok(connection) => connection,
        Err(error) => return (false, error.into()),
    };
    let writer = connection.writer();
    let devices: Rc<RefCell<Devices>> = Rc::default();
    let changes: Rc<RefCell<BTreeSet<u32>>> = Rc::default();
    page.insert_action_group(
        sound::actions::GROUP,
        Some(&sound_actions(&writer, &devices, &changes)),
    );
    let mut asked = BTreeMap::new();
    let mut stale = false;
    let mut taken = false;
    ask(&writer, &mut asked);
    loop {
        let packet = match connection.receive().await {
            Ok(packet) => packet,
            Err(error) => return (taken, error.into()),
        };
        match packet {
            pulse::Packet::Reply { tag, values } => {
                let Some(what) = asked.remove(&tag) else {
                    // A change taken; a reply of nothing asked breaks the
                    // protocol.
                    if !changes.borrow_mut().remove(&tag) {
                        return (taken, crate::pulse::Error::Unexpected(tag).into());
                    }
                    continue;
                };
                let read = match what {
                    Asked::Defaults => pulse::defaults(&values)
                        .map(|defaults| devices.borrow_mut().defaults = defaults),
                    Asked::Devices(direction) => pulse::devices(&values, direction).map(|listed| {
                        let mut held = devices.borrow_mut();
                        match direction {
                            Direction::Output => held.outputs = listed,
                            Direction::Input => held.inputs = listed,
                        }
                    }),
                };
                if let Err(error) = read {
                    return (taken, crate::pulse::Error::from(error).into());
                }
                if asked.is_empty() {
                    page.show(sound::view(&devices.borrow()));
                    taken = true;
                    if std::mem::take(&mut stale) {
                        ask(&writer, &mut asked);
                    }
                }
            }
            pulse::Packet::Failed { tag, code } => {
                if !changes.borrow_mut().remove(&tag) {
                    return (taken, crate::pulse::Error::Failed(code).into());
                }
                window.refused(&Error::Sound(crate::pulse::Error::Failed(code)));
                // The device and volume in force shown again in place of
                // the ones the server refused.
                page.show(sound::view(&devices.borrow()));
            }
            pulse::Packet::Event => {
                if asked.is_empty() {
                    ask(&writer, &mut asked);
                } else {
                    stale = true;
                }
            }
            pulse::Packet::Other(_) => {}
        }
    }
}

/// The Sound page's actions ([`sound::actions`]), each sent on `writer`,
/// its tag kept in `changes` so that the server's refusal is said; a
/// volume as [`sound::volume`] asks it of `devices`.
fn sound_actions(
    writer: &Rc<Writer>,
    devices: &Rc<RefCell<Devices>>,
    changes: &Rc<RefCell<BTreeSet<u32>>>,
) -> gio::SimpleActionGroup {
    let group = gio::SimpleActionGroup::new();
    let asking = {
        let writer = Rc::clone(writer);
        let changes = Rc::clone(changes);
        move |request: &Request| {
            changes.borrow_mut().insert(writer.send(request));
        }
    };
    for (direction, choose, level, mute) in [
        (Direction::Output, "output", "output-volume", "output-mute"),
        (Direction::Input, "input", "input-volume", "input-mute"),
    ] {
        let chosen = gio::SimpleAction::new(choose, Some(glib::VariantTy::STRING));
        let send = asking.clone();
        chosen.connect_activate(move |_, target| {
            if let Some(name) = target.and_then(glib::Variant::str) {
                send(&Request::Default(direction, name.to_owned()));
            }
        });
        group.add_action(&chosen);
        let volume = gio::SimpleAction::new(
            level,
            Some(glib::VariantTy::new("(su)").unwrap_or(glib::VariantTy::VARIANT)),
        );
        let send = asking.clone();
        let held = Rc::clone(devices);
        volume.connect_activate(move |_, target| {
            if let Some((name, percent)) = target.and_then(glib::Variant::get::<(String, u32)>) {
                let percent = u8::try_from(percent.min(100)).unwrap_or(100);
                for request in sound::volume(&held.borrow(), direction, &name, percent) {
                    send(&request);
                }
            }
        });
        group.add_action(&volume);
        let muted = gio::SimpleAction::new(
            mute,
            Some(glib::VariantTy::new("(sb)").unwrap_or(glib::VariantTy::VARIANT)),
        );
        let send = asking.clone();
        muted.connect_activate(move |_, target| {
            if let Some((name, muted)) = target.and_then(glib::Variant::get::<(String, bool)>) {
                send(&Request::Mute(direction, name, muted));
            }
        });
        group.add_action(&muted);
    }
    group
}

/// The Users page fed by accountsservice's word on the person running the
/// Settings: their object found by their account's name, its properties
/// followed as accountsservice says they change -- one at a time, or all
/// of them by its own `Changed` signal, which it sends where a picture is
/// written anew at the same place and no property changes, and on which
/// upstream's `ActUser` reads every property again.
async fn users_fed(page: Page, sources: Sources) {
    match person_proxy(&sources).await {
        Ok(proxy) => {
            page.show(person_read(&proxy));
            let shown = page.clone();
            proxy.connect_closure(
                "g-properties-changed",
                false,
                glib::closure_local!(
                    move |proxy: gio::DBusProxy,
                          _changed: glib::Variant,
                          _invalidated: glib::StrV| {
                        shown.show(person_read(&proxy));
                    }
                ),
            );
            let shown = page.clone();
            let answer = sources.answer;
            proxy.connect_closure(
                "g-signal",
                false,
                glib::closure_local!(
                    move |proxy: gio::DBusProxy,
                          _sender: Option<String>,
                          signal: String,
                          _parameters: glib::Variant| {
                        if signal == "Changed" {
                            glib::spawn_future_local(person_reread(proxy, shown.clone(), answer));
                        }
                    }
                ),
            );
            page.keep(proxy.upcast());
        }
        Err(error) => gone(&page, Panel::Users, &error),
    }
}

/// The Users page's view of the person `proxy` holds.
fn person_read(proxy: &gio::DBusProxy) -> View {
    users::view(&Person {
        name: string_property(proxy, "RealName").unwrap_or_default(),
        account: string_property(proxy, "UserName")
            .unwrap_or_else(|| glib::user_name().to_string_lossy().into_owned()),
        picture: string_property(proxy, "IconFile"),
    })
}

/// Every property of the person read again into `proxy` (`GetAll`, within
/// `answer`) and shown on `page`; where they cannot be read, the page shows
/// what it holds, and the journal says why.
async fn person_reread(proxy: gio::DBusProxy, page: Page, answer: std::time::Duration) {
    let reply = proxy
        .connection()
        .call_future(
            proxy.name().as_deref(),
            &proxy.object_path(),
            "org.freedesktop.DBus.Properties",
            "GetAll",
            Some(&(ACCOUNTS_USER,).to_variant()),
            Some(glib::VariantTy::new("(a{sv})").unwrap_or(glib::VariantTy::VARIANT)),
            gio::DBusCallFlags::NONE,
            milliseconds(answer),
        )
        .await;
    match reply {
        Ok(reply) => {
            for (name, value) in reply
                .child_value(0)
                .get::<BTreeMap<String, glib::Variant>>()
                .unwrap_or_default()
            {
                proxy.set_cached_property(&name, Some(&value));
            }
        }
        Err(error) => journal::failed(
            Priority::Notice,
            "the person's properties could not be read again",
            &Error::Bus(error),
        ),
    }
    page.show(person_read(&proxy));
}

/// The proxy of the person's object of accountsservice's, on the bus of
/// `sources`: their account's name asked of `FindUserByName`, within the
/// deadline of `sources`.
async fn person_proxy(sources: &Sources) -> Result<gio::DBusProxy, Error> {
    let connection = gio::bus_get_future(sources.bus).await.map_err(Error::Bus)?;
    let account = glib::user_name().to_string_lossy().into_owned();
    let reply = connection
        .call_future(
            Some(ACCOUNTS),
            ACCOUNTS_PATH,
            ACCOUNTS,
            "FindUserByName",
            Some(&(account,).to_variant()),
            Some(glib::VariantTy::new("(o)").unwrap_or(glib::VariantTy::VARIANT)),
            gio::DBusCallFlags::NONE,
            milliseconds(sources.answer),
        )
        .await
        .map_err(Error::Bus)?;
    let path = reply
        .child_value(0)
        .get::<glib::variant::ObjectPath>()
        .map_or_else(String::new, |path| path.as_str().to_owned());
    gio::DBusProxy::for_bus_future(
        sources.bus,
        gio::DBusProxyFlags::NONE,
        None,
        ACCOUNTS,
        &path,
        ACCOUNTS_USER,
    )
    .await
    .map_err(Error::Bus)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::rc::Rc;

    use atomos_system_settings_model::datetime::Synchronisation;
    use atomos_time_interface::Standing;
    use atomos_varlink::message::Reply;
    use gio::prelude::*;

    use super::{Error, Heard, TimeWatch, sound_actions, standing};
    use crate::pulse::Writer;
    use crate::varlink::{self, PERMISSION_DENIED};

    #[test]
    fn a_sound_action_without_its_parameter_asks_the_server_nothing() {
        let context = glib::MainContext::new();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        context
            .with_thread_default(|| {
                let output = gio::MemoryOutputStream::new_resizable();
                let writer = Rc::new(Writer::new(output.upcast()));
                let changes: Rc<RefCell<BTreeSet<u32>>> = Rc::default();
                let group = sound_actions(&writer, &Rc::default(), &changes);
                // GIO hands an action no parameter of another type; the
                // signal, emitted by hand, hands none at all.
                for name in group.list_actions() {
                    group
                        .lookup_action(&name)
                        .unwrap_or_else(|| panic!("no action {name}"))
                        .emit_by_name::<()>("activate", &[&None::<glib::Variant>]);
                }
                assert!(changes.borrow().is_empty());
                group.activate_action("output", Some(&"speakers".to_variant()));
                assert_eq!(changes.borrow().len(), 1);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(acquired);
    }

    #[test]
    fn only_a_service_s_refusal_is_a_refusal_of_the_account() {
        let failed = || glib::Error::new(gio::IOErrorEnum::Failed, "failed");
        for error in [
            Error::File(failed()),
            Error::TooLong(1),
            Error::Irregular,
            Error::Picture(failed()),
            Error::Unknown,
            Error::Bus(failed()),
            Error::Time(atomos_time_interface::wire::Malformed::Missing(
                "synchronisation",
            )),
        ] {
            assert!(!error.denied(), "{}", atomos_error::said(&error));
        }
        assert!(Error::Sound(crate::pulse::Error::Failed(1)).denied());
    }

    /// Verifies: R22.4. Technique: partition. Oracle: specification.
    #[test]
    fn each_standing_of_the_clock_is_said_as_the_row_says_it() {
        assert_eq!(
            standing(&Standing::Synchronised),
            Synchronisation::Synchronised
        );
        assert_eq!(standing(&Standing::Unset), Synchronisation::Unsynchronised);
        assert_eq!(
            standing(&Standing::Holdover),
            Synchronisation::Unsynchronised
        );
        assert_eq!(
            standing(&Standing::Unsettable {
                reason: String::from("no server to ask"),
            }),
            Synchronisation::Unsettable
        );
    }

    /// The time service's answer of a clock that stands as `standing`, the
    /// last of its watch where `continues` is false.
    fn answer(standing: Standing, continues: bool) -> Reply {
        atomos_time_interface::Synchronisation {
            standing,
            ..atomos_time_interface::Synchronisation::default()
        }
        .reply(continues)
    }

    /// What `heard` says on the row: its synchronisation, and whether it
    /// gives why the service could not be followed; or that the watch is
    /// watched again at once.
    fn said(heard: &Heard) -> Option<(Synchronisation, bool)> {
        match heard {
            Heard::Said(now, why) => Some((*now, why.is_some())),
            Heard::Again(_) => None,
        }
    }

    /// Verifies: R22.4. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_watch_that_ends_after_it_answered_is_watched_again_once_until_a_change_comes() {
        let mut watch = TimeWatch::default();
        // Before any answer, a watch that ends is a service not there.
        assert_eq!(
            said(&watch.heard(Err(varlink::Error::Ended))),
            Some((Synchronisation::Unreachable, true))
        );
        assert_eq!(
            said(&watch.heard(Ok(answer(Standing::Unset, true)))),
            Some((Synchronisation::Unsynchronised, false))
        );
        // Answered, then cut off: watched again at once, nothing said.
        assert_eq!(said(&watch.heard(Err(varlink::Error::Ended))), None);
        // The new watch answers once and is cut off again before any
        // change: followed with the follower's waits, said.
        assert_eq!(
            said(&watch.heard(Ok(answer(Standing::Unset, true)))),
            Some((Synchronisation::Unsynchronised, false))
        );
        assert_eq!(
            said(&watch.heard(Err(varlink::Error::Ended))),
            Some((Synchronisation::Unreachable, true))
        );
        // A watch that brings a change is a watch again: the next end of
        // it, a socket that failed, is watched again at once.
        for standing in [Standing::Unset, Standing::Synchronised] {
            assert!(said(&watch.heard(Ok(answer(standing, true)))).is_some());
        }
        let failed = varlink::Error::Socket(glib::Error::new(
            gio::IOErrorEnum::BrokenPipe,
            "the time service closed the connection",
        ));
        assert_eq!(said(&watch.heard(Err(failed))), None);
    }

    /// Verifies: R22.4. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_final_answer_a_refusal_and_what_cannot_be_read_are_said() {
        let mut watch = TimeWatch::default();
        // The watch's final answer ends it: the next failure is said, not
        // hidden behind a watch watched again.
        assert_eq!(
            said(&watch.heard(Ok(answer(Standing::Synchronised, false)))),
            Some((Synchronisation::Synchronised, false))
        );
        assert_eq!(
            said(&watch.heard(Err(varlink::Error::Ended))),
            Some((Synchronisation::Unreachable, true))
        );
        // A refusal after an answer is said as one, never watched again.
        assert!(said(&watch.heard(Ok(answer(Standing::Holdover, true)))).is_some());
        assert_eq!(
            said(&watch.heard(Err(varlink::Error::Failed(String::from(PERMISSION_DENIED))))),
            Some((Synchronisation::Denied, true))
        );
        // A reply that carries no synchronisation is said as no answer.
        let unreadable = Reply {
            parameters: serde_json::Map::new(),
            continues: true,
            error: None,
        };
        assert_eq!(
            said(&watch.heard(Ok(unreadable))),
            Some((Synchronisation::Unreachable, true))
        );
        assert_eq!(
            said(&watch.heard(Ok(answer(
                Standing::Unsettable {
                    reason: String::from("no server to ask"),
                },
                true
            )))),
            Some((Synchronisation::Unsettable, false))
        );
    }
}
