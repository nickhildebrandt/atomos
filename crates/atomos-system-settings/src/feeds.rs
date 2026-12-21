// SPDX-License-Identifier: GPL-3.0-or-later

//! Each page fed by the one service that owns its setting (decision 0217),
//! on the main loop (the rulebook, R12.1), for as long as the page lives:
//!
//! | Page | Service | How |
//! | --- | --- | --- |
//! | Power | `atomos-power` | `org.atomos.Power.Subscribe`, `SetProfile` (Varlink) |
//! | Network | the atomos Network Manager | `org.atomos.NetworkManager.Subscribe` of networks and links (Varlink) |
//! | Date & Time | the machine's time zone; the desktop's settings | the C library's and GLib's local zone, `/etc/localtime` (Q-043); `org.gnome.desktop.interface`'s `clock-format` |
//! | Keyboard | systemd-localed; XKB's list | `org.freedesktop.locale1`'s `X11Layout`, `X11Variant` (D-Bus); `evdev.lst` |
//! | System, About | none: the program's own version | -- |
//!
//! No page writes a file; a change goes to the service, and the page shows
//! what the service then says. A Varlink service that does not answer, or
//! refuses this account, is said on the page ([`waiting::unreachable`],
//! [`waiting::denied`]) and once in the journal, and followed again as it
//! comes back ([`varlink::follow`]); localed, which the bus starts as it
//! is asked and which ends when idle, is said in the journal where the
//! bus cannot be reached.
//!
//! Each feed holds its page and runs as the page's task; the page's window
//! stops the page as it goes ([`Page::stop`]), which ends the feeds. A
//! property's change is taken on the main thread: GIO's typed connection
//! asks a handler that may run on any thread, so a local closure is
//! connected instead.

use std::path::Path;
use std::rc::Rc;

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use atomos_system_settings_model::datetime::{self, ClockFormat};
use atomos_system_settings_model::keyboard::{self, Registry};
use atomos_system_settings_model::network::{self, Applied, Networks};
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::view::View;
use atomos_system_settings_model::{power, system, waiting};
use atomos_varlink::message::{Call, Reply};
use gio::prelude::*;

use crate::messages;
use crate::page::Page;
use crate::settings::keys;
use crate::sources::Sources;
use crate::varlink::{self, Flow, PERMISSION_DENIED};
use crate::window::Window;

/// localed's name and interface.
pub const LOCALE: &str = "org.freedesktop.locale1";

/// localed's object.
pub const LOCALE_PATH: &str = "/org/freedesktop/locale1";

/// The Network Manager's error for a stream that lost what it told and
/// asks to be subscribed to anew.
pub const RESYNC_REQUIRED: &str = "org.atomos.NetworkManager.ResyncRequired";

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
    /// A file could not be opened or read.
    #[error("the file could not be read")]
    File(#[source] glib::Error),
    /// A file is longer than what is read of it.
    #[error("the file is longer than {0} bytes")]
    TooLong(usize),
}

impl Error {
    /// Whether the service refused this account.
    fn denied(&self) -> bool {
        matches!(self, Self::Varlink(error) if error.is(PERMISSION_DENIED))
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
        Panel::DateTime => datetime_fed(page, &window.interface(), &sources),
        Panel::Keyboard => page.feed(keyboard_fed(page.clone(), sources)),
        Panel::System => page.show(system::view()),
        Panel::About => page.show(system::about(&(sources.release)())),
        Panel::Wifi | Panel::Bluetooth | Panel::Displays | Panel::Sound | Panel::Users => {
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
        method: String::from("org.atomos.Power.Subscribe"),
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
        "org.atomos.Power.SetProfile",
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
        method: String::from("org.atomos.NetworkManager.Subscribe"),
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

/// The Date & Time page fed by the machine's time zone, the desktop's
/// clock format and the clock of `sources`: shown again where the format
/// changes, and at every minute's start.
fn datetime_fed(page: &Page, interface: &gio::Settings, sources: &Sources) {
    let clock = sources.clock;
    let zone = sources.zone;
    let shown: Rc<dyn Fn()> = Rc::new(glib::clone!(
        #[strong]
        page,
        #[strong]
        interface,
        move || {
            let format = if interface.string(keys::CLOCK_FORMAT) == ClockFormat::Hours12.word() {
                ClockFormat::Hours12
            } else {
                ClockFormat::Hours24
            };
            let now = clock()
                .and_then(|now| now.format(&messages::translated(format.format())))
                .map_or_else(|_| String::new(), |now| now.to_string());
            page.show(datetime::view(&now, Some(&zone()), format));
        }
    ));
    shown();
    let changed = shown.clone();
    let handler = interface.connect_changed(Some(keys::CLOCK_FORMAT), move |_, _| changed());
    page.watch(interface, handler);
    page.feed(minutely(clock, shown));
}

/// `shown` called again at the start of each minute by `clock`, until the
/// task ends with its page.
async fn minutely(clock: fn() -> Result<glib::DateTime, glib::BoolError>, shown: Rc<dyn Fn()>) {
    loop {
        let second = clock().map_or(0, |now| now.second());
        let wait = u64::try_from(60 - second.clamp(0, 59)).unwrap_or(60);
        glib::timeout_future(std::time::Duration::from_secs(wait)).await;
        shown();
    }
}

/// The string property `name` of `proxy`, where it has one.
fn string_property(proxy: &gio::DBusProxy, name: &str) -> Option<String> {
    proxy
        .cached_property(name)
        .and_then(|value| value.str().map(str::to_owned))
        .filter(|value| !value.is_empty())
}

/// The file at `path`, `limit` bytes at most, read on the main loop.
///
/// # Errors
///
/// [`Error::File`] where it cannot be opened or read, [`Error::TooLong`]
/// where it holds more.
async fn bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let stream = gio::File::for_path(path)
        .read_future(glib::Priority::DEFAULT)
        .await
        .map_err(Error::File)?;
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
                keyboard::view(&layouts, &variants, &registry)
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
