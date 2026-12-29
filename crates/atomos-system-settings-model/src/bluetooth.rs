// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/bluetooth/cc-bluetooth-panel.c`; ported to Rust,
//! made of the settings daemon's Bluetooth service in place of gnome-bluetooth's client of
//! BlueZ.
//!
//! The Bluetooth page: GNOME Settings' Bluetooth panel
//! (`panels/bluetooth/`) with gnome-bluetooth's list of devices, made of
//! what the settings daemon serves on `de.ts13.atomos.Bluetooth`
//! ([decision 0226](../../../docs/decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md))
//! in place of gnome-bluetooth's client of BlueZ.
//!
//! - **The switch**: the adapter's radio, a switch row as upstream's header
//!   switch, on or off as the adapter says; switching it asks the daemon
//!   (`SetPowered`), and the next state it reports moves the switch. A radio
//!   blocked by rfkill is off, and switching it on unblocks it, as BlueZ
//!   does.
//! - **Devices**: while the radio is on, every device worth the person's
//!   attention -- one paired, or one that named itself while the page
//!   searched -- by the label the daemon made safe, with its kind's icon
//!   and whether it is connected, paired or not set up. The page searches
//!   while it is open (`Discover`), and says so.
//! - Activating a device does what its row offers: a device not set up is
//!   paired, a paired one connected or disconnected. A question a pairing
//!   asks is never put here: the protected dialog takes it (roadmap
//!   M22.20); a device that pairs by Just Works asks none.
//! - **No adapter**, or BlueZ not running: upstream's "No Bluetooth Found".
//!   The radio off: upstream's "Bluetooth Turned Off" under the switch.

use atomos_gettext::Message;
use serde::Deserialize;

use self::messages::{
    DEVICES, DISCONNECTED, NONE, NONE_LINE, NOT_SET_UP, OFF, OFF_LINE, SEARCHING,
};
use crate::text::Text;
use crate::view::{Group, Kind, Row, Status, View};

/// The page's actions: the switch's and a device's, in the page's own
/// group.
pub mod actions {
    /// The group's name.
    pub const GROUP: &str = "bluetooth";
    /// Switches an adapter's radio: `(adapter, on)`.
    pub(crate) const POWERED: &str = "bluetooth.powered";
    /// Does what a device's row offers: the device.
    pub(crate) const DEVICE: &str = "bluetooth.device";
}

/// The page's messages: upstream's, and the port's own.
pub(crate) mod messages {
    use atomos_gettext::Message;

    /// No adapter: upstream's.
    pub(crate) const NONE: Message = Message::new("No Bluetooth Found");
    /// No adapter, what to do: upstream's.
    pub(crate) const NONE_LINE: Message = Message::new("Plug in a dongle to use Bluetooth");
    /// The radio off: upstream's.
    pub(crate) const OFF: Message = Message::new("Bluetooth Turned Off");
    /// The radio off, what to do: the port's -- upstream's adds "and
    /// receive file transfers", which atomos does not serve.
    pub(crate) const OFF_LINE: Message = Message::new("Turn on to connect devices");
    /// The devices' group: upstream's.
    pub(crate) const DEVICES: Message = Message::new("Devices");
    /// The search, while it runs: gnome-bluetooth's words.
    pub(crate) const SEARCHING: Message = Message::new("Searching for devices…");
    /// A paired device not connected: gnome-bluetooth's words.
    pub(crate) const DISCONNECTED: Message =
        Message::in_context("Bluetooth device", "Disconnected");
    /// A device not paired: gnome-bluetooth's words.
    pub(crate) const NOT_SET_UP: Message = Message::in_context("Bluetooth device", "Not Set Up");
}

/// Every message of the page's, once.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![
        NONE,
        NONE_LINE,
        OFF,
        OFF_LINE,
        DEVICES,
        SEARCHING,
        DISCONNECTED,
        NOT_SET_UP,
    ]
}

/// Why a state could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reply's parameters are not `Watch`'s.
    #[error("the Bluetooth service's reply is not its state")]
    Malformed(#[source] atomos_json::Error),
}

/// An adapter, as `Watch` says it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Adapter {
    /// Its object.
    pub object: String,
    /// Its name.
    pub name: String,
    /// Whether its radio is on.
    pub powered: bool,
    /// Whether it searches.
    pub discovering: bool,
}

/// A device, as `Watch` says it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Device {
    /// Its object.
    pub object: String,
    /// Its adapter's object.
    pub adapter: String,
    /// What the person is shown: never a character that could make it
    /// read as another's.
    pub label: String,
    /// Its kind's icon, as BlueZ names it.
    pub icon: Option<String>,
    /// Whether it is paired.
    pub paired: bool,
    /// Whether it is connected.
    pub connected: bool,
}

/// What the daemon serves of Bluetooth.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct State {
    /// Whether BlueZ runs.
    pub present: bool,
    /// The adapters.
    pub adapters: Vec<Adapter>,
    /// The devices worth the person's attention.
    pub devices: Vec<Device>,
}

/// The state a `Watch` reply's parameters, a JSON object, carry.
///
/// # Errors
///
/// [`Error::Malformed`] where they carry no state of the interface's form.
pub fn read(input: &[u8]) -> Result<State, Error> {
    atomos_json::from_slice(input).map_err(Error::Malformed)
}

impl State {
    /// The adapter the page is of: the first, as upstream's panel takes
    /// gnome-bluetooth's default one.
    #[must_use]
    pub fn adapter(&self) -> Option<&Adapter> {
        self.adapters.first()
    }

    /// The adapter at `object`, where the state holds one.
    #[must_use]
    pub fn adapter_at(&self, object: &str) -> Option<&Adapter> {
        self.adapters
            .iter()
            .find(|adapter| adapter.object == object)
    }
}

/// What activating a device's row asks of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// `Pair`: a device not set up.
    Pair,
    /// `Connect`: a paired device not connected.
    Connect,
    /// `Disconnect`: a connected device.
    Disconnect,
}

impl Ask {
    /// The method of `de.ts13.atomos.Bluetooth` it is.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Self::Pair => atomos_namespace::reverse_domain!("Bluetooth", "Pair"),
            Self::Connect => atomos_namespace::reverse_domain!("Bluetooth", "Connect"),
            Self::Disconnect => atomos_namespace::reverse_domain!("Bluetooth", "Disconnect"),
        }
    }
}

/// What activating `object`'s row asks, of the devices `state` holds; none
/// for a device it no longer holds.
#[must_use]
pub fn ask(state: &State, object: &str) -> Option<Ask> {
    state
        .devices
        .iter()
        .find(|device| device.object == object)
        .map(|device| match (device.paired, device.connected) {
            (_, true) => Ask::Disconnect,
            (true, false) => Ask::Connect,
            (false, false) => Ask::Pair,
        })
}

/// The icon of a device of BlueZ's `kind`, the icon theme's symbolic one
/// gnome-bluetooth shows; a generic one for a kind it has none for.
fn icon(kind: Option<&str>) -> &'static str {
    match kind {
        Some("audio-headset" | "audio-headphones") => "audio-headphones-symbolic",
        Some("audio-card") => "audio-speakers-symbolic",
        Some("input-keyboard") => "input-keyboard-symbolic",
        Some("input-mouse") => "input-mouse-symbolic",
        Some("input-tablet") => "input-tablet-symbolic",
        Some("input-gaming") => "input-gaming-symbolic",
        Some("phone") => "phone-symbolic",
        Some("computer") => "computer-symbolic",
        Some("printer") => "printer-symbolic",
        Some("camera-photo" | "camera-video") => "camera-photo-symbolic",
        _ => "bluetooth-symbolic",
    }
}

/// What the page shows of `state`.
#[must_use]
pub fn view(state: &State) -> View {
    let Some(adapter) = state.adapter().filter(|_| state.present) else {
        return View {
            groups: Vec::new(),
            status: Some(Status {
                icon: crate::panel::Panel::Bluetooth.icon(),
                title: Text::of(NONE),
                description: Text::of(NONE_LINE),
            }),
        };
    };
    let switch = Group {
        key: "radio",
        title: None,
        description: (!adapter.powered).then(|| Text::of(OFF_LINE)),
        header: Vec::new(),
        rows: vec![Row {
            key: adapter.object.clone(),
            title: Text::of(crate::panel::messages::BLUETOOTH),
            subtitle: Some(if adapter.powered {
                Text::verbatim(&adapter.name)
            } else {
                Text::of(OFF)
            }),
            icon: None,
            kind: Kind::Switch {
                action: actions::POWERED,
                target: adapter.object.clone(),
                on: adapter.powered,
            },
        }],
    };
    let mut groups = vec![switch];
    if adapter.powered {
        groups.push(Group {
            key: "devices",
            title: Some(Text::of(DEVICES)),
            description: adapter.discovering.then(|| Text::of(SEARCHING)),
            header: Vec::new(),
            rows: state
                .devices
                .iter()
                .filter(|device| device.adapter == adapter.object)
                .map(device_row)
                .collect(),
        });
    }
    View {
        groups,
        status: None,
    }
}

/// A device's row: its label, its kind's icon, its state, and what
/// activating it does.
fn device_row(device: &Device) -> Row {
    let state = match (device.paired, device.connected) {
        (_, true) => crate::network::messages::CONNECTED,
        (true, false) => DISCONNECTED,
        (false, false) => NOT_SET_UP,
    };
    Row {
        key: device.object.clone(),
        title: Text::verbatim(&device.label),
        subtitle: Some(Text::of(state)),
        icon: Some(icon(device.icon.as_deref())),
        kind: Kind::Link {
            action: actions::DEVICE,
            target: device.object.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::messages::{DISCONNECTED, NOT_SET_UP};
    use super::{Adapter, Ask, Device, State, ask, icon, read, view};
    use crate::network::messages::CONNECTED;
    use crate::text::Text;
    use crate::view::Kind;

    const HCI0: &str = "/org/bluez/hci0";
    const HEADSET: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_13";

    fn state(powered: bool) -> State {
        State {
            present: true,
            adapters: vec![Adapter {
                object: HCI0.to_owned(),
                name: "laptop".to_owned(),
                powered,
                discovering: powered,
            }],
            devices: vec![Device {
                object: HEADSET.to_owned(),
                adapter: HCI0.to_owned(),
                label: "Headset".to_owned(),
                icon: Some("audio-headset".to_owned()),
                paired: false,
                connected: false,
            }],
        }
    }

    #[test]
    fn a_watch_reply_reads_and_what_it_does_not_name_is_left() {
        let read = read(
            br#"{"present":true,"adapters":[{"object":"/org/bluez/hci0","address":"00:00:00:00:00:01","name":"laptop","powered":true,"visible":false,"discovering":false}],"devices":[],"question":null,"notice":null,"outcome":null}"#,
        )
        .expect("read");
        assert_eq!(read.adapters[0].name, "laptop");
        assert!(super::read(b"{}").is_err());
    }

    #[test]
    fn no_adapter_or_no_bluez_is_upstream_s_status() {
        for absent in [
            State {
                present: true,
                adapters: Vec::new(),
                devices: Vec::new(),
            },
            State {
                present: false,
                ..state(true)
            },
        ] {
            let shown = view(&absent);
            assert_eq!(shown.groups, []);
            assert_eq!(
                shown.status.map(|status| status.icon),
                Some("org.gnome.Settings-bluetooth-symbolic")
            );
        }
    }

    #[test]
    fn the_switch_follows_the_radio_and_devices_show_only_while_it_is_on() {
        let off = view(&state(false));
        assert_eq!(off.groups.len(), 1);
        assert_eq!(
            off.row("radio", HCI0).map(|row| &row.kind),
            Some(&Kind::Switch {
                action: "bluetooth.powered",
                target: HCI0.to_owned(),
                on: false,
            })
        );
        let on = view(&state(true));
        assert_eq!(on.groups.len(), 2);
        assert!(on.groups[1].description.is_some(), "searching said");
        let device = on.row("devices", HEADSET).expect("the headset");
        assert_eq!(device.icon, Some("audio-headphones-symbolic"));
        assert!(off.same_shape(&off.clone()));
        assert!(!off.same_shape(&on));
    }

    #[test]
    fn a_device_s_row_asks_what_it_offers() {
        let mut held = state(true);
        assert_eq!(ask(&held, HEADSET), Some(Ask::Pair));
        held.devices[0].paired = true;
        assert_eq!(ask(&held, HEADSET), Some(Ask::Connect));
        held.devices[0].connected = true;
        assert_eq!(ask(&held, HEADSET), Some(Ask::Disconnect));
        assert_eq!(ask(&held, "/org/bluez/hci0/dev_gone"), None);
        assert_eq!(
            [Ask::Pair, Ask::Connect, Ask::Disconnect].map(|ask| ask.method()),
            [
                "de.ts13.atomos.Bluetooth.Pair",
                "de.ts13.atomos.Bluetooth.Connect",
                "de.ts13.atomos.Bluetooth.Disconnect"
            ]
        );
    }

    #[test]
    fn a_device_s_row_says_whether_it_is_set_up_and_connected() {
        let mut held = state(true);
        for (paired, connected, said) in [
            (false, false, NOT_SET_UP),
            (true, false, DISCONNECTED),
            (true, true, CONNECTED),
            (false, true, CONNECTED),
        ] {
            held.devices[0].paired = paired;
            held.devices[0].connected = connected;
            assert_eq!(
                view(&held)
                    .row("devices", HEADSET)
                    .and_then(|row| row.subtitle.clone()),
                Some(Text::of(said)),
                "paired {paired}, connected {connected}"
            );
        }
    }

    #[test]
    fn an_adapter_is_found_by_its_object_and_a_gone_one_is_not() {
        let held = state(true);
        assert_eq!(
            held.adapter_at(HCI0).map(|adapter| adapter.name.as_str()),
            Some("laptop")
        );
        assert_eq!(held.adapter_at("/org/bluez/hci9"), None);
    }

    #[test]
    fn every_kind_has_its_icon_and_an_unknown_one_the_generic() {
        for (kind, expected) in [
            ("audio-headset", "audio-headphones-symbolic"),
            ("audio-headphones", "audio-headphones-symbolic"),
            ("audio-card", "audio-speakers-symbolic"),
            ("input-keyboard", "input-keyboard-symbolic"),
            ("input-mouse", "input-mouse-symbolic"),
            ("input-tablet", "input-tablet-symbolic"),
            ("input-gaming", "input-gaming-symbolic"),
            ("phone", "phone-symbolic"),
            ("computer", "computer-symbolic"),
            ("printer", "printer-symbolic"),
            ("camera-photo", "camera-photo-symbolic"),
            ("camera-video", "camera-photo-symbolic"),
            ("modem", "bluetooth-symbolic"),
        ] {
            assert_eq!(icon(Some(kind)), expected, "{kind}");
        }
        assert_eq!(icon(None), "bluetooth-symbolic");
    }
}
