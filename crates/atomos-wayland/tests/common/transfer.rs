// SPDX-License-Identifier: Apache-2.0

//! What the tests of copy and paste and of drag and drop share: a client's
//! data device and primary selection device, the offers it was made, and a
//! pipe its data is read through -- the one way data passes between two
//! clients, which the compositor never reads (rules R22.37).

use std::io::{PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::OwnedFd;

use atomos_wayland::access::{Access, SandboxIdentity};
use atomos_wayland::data_device::DATA_DEVICE_MANAGER_VERSION;
use atomos_wayland::primary_selection::PRIMARY_SELECTION_VERSION;
use atomos_wayland::serial::Serial;
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_device_v1::{
    self, ExtDataControlDeviceV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_offer_v1::{
    self, ExtDataControlOfferV1,
};
use atomos_wayland_protocols::ext_data_control::client::ext_data_control_source_v1;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1;
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_device_v1::{
    self, ZwpPrimarySelectionDeviceV1,
};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_offer_v1::{
    self, ZwpPrimarySelectionOfferV1,
};
use atomos_wayland_protocols::primary_selection::client::zwp_primary_selection_source_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::Proxy as _;
use wayland_client::backend::ObjectId;
use wayland_client::protocol::wl_data_device::{self, WlDataDevice};
use wayland_client::protocol::wl_data_device_manager::WlDataDeviceManager;
use wayland_client::protocol::wl_data_offer::{self, WlDataOffer};
use wayland_client::protocol::wl_data_source;

use super::client::Event;
use super::{Seated, World};

/// A client's devices of the seat: the clipboard's and the primary
/// selection's, with the managers that made them.
pub(crate) struct Devices {
    pub(crate) manager: WlDataDeviceManager,
    pub(crate) device: WlDataDevice,
    pub(crate) primary_manager: ZwpPrimarySelectionDeviceManagerV1,
    pub(crate) primary: ZwpPrimarySelectionDeviceV1,
}

impl World<Harness> {
    /// The world's own client given the keyboard's focus on a surface of
    /// its, what it heard of that -- its entry, and the selection as it is
    /// -- taken.
    pub(crate) fn focus_ours(&mut self) -> ServerSurface {
        self.focus_ours_hearing().0
    }

    /// The world's own client given the keyboard's focus as
    /// [`World::focus_ours`] gives it, and what it heard of that.
    pub(crate) fn focus_ours_hearing(&mut self) -> (ServerSurface, Vec<Event>) {
        let surface = self.surface();
        let ours: ServerSurface = self.on_server(&surface);
        self.server.seat.set_keyboard_focus(Some(&ours));
        let heard = self.heard();
        (ours, heard)
    }

    /// The world's own client's devices, its managers bound at the version
    /// served.
    pub(crate) fn devices(&mut self) -> Devices {
        self.devices_at(DATA_DEVICE_MANAGER_VERSION)
    }

    /// The world's own client's devices, the data device manager bound at
    /// `version`.
    pub(crate) fn devices_at(&mut self, version: u32) -> Devices {
        let manager: WlDataDeviceManager = self.bind(version);
        let primary_manager: ZwpPrimarySelectionDeviceManagerV1 =
            self.bind(PRIMARY_SELECTION_VERSION);
        let device = manager.get_data_device(&self.seat, &self.queue(), ());
        let primary = primary_manager.get_device(&self.seat, &self.queue(), ());
        self.pump();
        Devices {
            manager,
            device,
            primary_manager,
            primary,
        }
    }

    /// `seated`'s devices, its managers bound at the version served.
    pub(crate) fn neighbour_devices(&mut self, seated: &mut Seated) -> Devices {
        self.neighbour_devices_at(seated, DATA_DEVICE_MANAGER_VERSION)
    }

    /// The neighbour's devices, the data device manager bound at
    /// `version`.
    pub(crate) fn neighbour_devices_at(&mut self, seated: &mut Seated, version: u32) -> Devices {
        let manager: WlDataDeviceManager = self.neighbour_bind(seated, version);
        let primary_manager: ZwpPrimarySelectionDeviceManagerV1 =
            self.neighbour_bind(seated, PRIMARY_SELECTION_VERSION);
        let queue = seated.neighbour.queue();
        let device = manager.get_data_device(&seated.seat, &queue, ());
        let primary = primary_manager.get_device(&seated.seat, &queue, ());
        let _ = self.neighbour_heard(&mut seated.neighbour);
        Devices {
            manager,
            device,
            primary_manager,
            primary,
        }
    }

    /// The serial of an input event: what a client's request names as the
    /// input it answers, handed out by the compositor's one counter.
    pub(crate) fn input(&self) -> u32 {
        self.server.serials.next_serial().into()
    }

    /// A serial the compositor has not handed out yet.
    pub(crate) fn unissued(&self) -> u32 {
        u32::from(self.server.serials.latest()).wrapping_add(1000)
    }
}

/// `serial` as the server names it.
pub(crate) fn serial(serial: u32) -> Serial {
    Serial::from(serial)
}

/// A pipe: the end the receiving client reads, and the end handed over.
pub(crate) fn pipe() -> (PipeReader, PipeWriter) {
    std::io::pipe().expect("a pipe")
}

/// Everything read from `reader` until its every writer closed.
pub(crate) fn read_all(mut reader: PipeReader) -> Vec<u8> {
    let mut read = Vec::new();
    reader.read_to_end(&mut read).expect("the pipe read");
    read
}

/// `data` written to `fd`, a source's `send` descriptor, which is closed
/// after it, as a source does.
pub(crate) fn write_and_close(fd: OwnedFd, data: &[u8]) {
    let mut writer = std::fs::File::from(fd);
    writer.write_all(data).expect("written to the pipe");
}

/// The events of the clipboard's device `device` among `events`, in order.
pub(crate) fn device_events<'a>(
    events: &'a [Event],
    device: &WlDataDevice,
) -> Vec<&'a wl_data_device::Event> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::DataDevice(id, event) if *id == device.id() => Some(event),
            _ => None,
        })
        .collect()
}

/// The events of every clipboard device, offer and source among `events`:
/// whether a client heard anything of a transfer at all.
pub(crate) fn transfer_events(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|event| {
            matches!(
                event,
                Event::DataDevice(..)
                    | Event::DataOffer(..)
                    | Event::DataSource(..)
                    | Event::PrimaryDevice(..)
                    | Event::PrimaryOffer(..)
                    | Event::PrimarySource(..)
                    | Event::ControlDevice(..)
                    | Event::ControlOffer(..)
                    | Event::ControlSource(..)
            )
        })
        .count()
}

/// What a device was told the selection is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Selected<T> {
    /// An offer of it.
    Offer(T),
    /// None: `selection(null)`.
    Nothing,
}

impl<T> Selected<T> {
    /// The offer, where there is one.
    pub(crate) fn offer(self) -> Option<T> {
        match self {
            Self::Offer(offer) => Some(offer),
            Self::Nothing => None,
        }
    }

    fn of(offer: Option<T>) -> Self {
        offer.map_or(Self::Nothing, Self::Offer)
    }
}

/// The selection `device` was last told of among `events`; `None` where
/// it was told of none.
pub(crate) fn selection_of(
    events: &[Event],
    device: &WlDataDevice,
) -> Option<Selected<WlDataOffer>> {
    device_events(events, device)
        .into_iter()
        .filter_map(|event| match event {
            wl_data_device::Event::Selection { id } => Some(Selected::of(id.clone())),
            _ => None,
        })
        .next_back()
}

/// The mime types `offer` was told of among `events`, in order.
pub(crate) fn offered_types(events: &[Event], offer: &ObjectId) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::DataOffer(id, wl_data_offer::Event::Offer { mime_type }) if id == offer => {
                Some(mime_type.clone())
            }
            Event::PrimaryOffer(id, zwp_primary_selection_offer_v1::Event::Offer { mime_type })
                if id == offer =>
            {
                Some(String::from(mime_type.clone()))
            }
            Event::ControlOffer(id, ext_data_control_offer_v1::Event::Offer { mime_type })
                if id == offer =>
            {
                Some(String::from(mime_type.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The events of the clipboard's data source `source` among `events`, in
/// order, taken: `send`'s descriptor with it.
pub(crate) fn source_events(events: Vec<Event>, source: &ObjectId) -> Vec<wl_data_source::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::DataSource(id, event) if id == *source => Some(event),
            _ => None,
        })
        .collect()
}

/// The events of the primary selection's device `device` among `events`.
pub(crate) fn primary_device_events<'a>(
    events: &'a [Event],
    device: &ZwpPrimarySelectionDeviceV1,
) -> Vec<&'a zwp_primary_selection_device_v1::Event> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::PrimaryDevice(id, event) if *id == device.id() => Some(event),
            _ => None,
        })
        .collect()
}

/// The primary selection `device` was last told of among `events`.
pub(crate) fn primary_selection_of(
    events: &[Event],
    device: &ZwpPrimarySelectionDeviceV1,
) -> Option<Selected<ZwpPrimarySelectionOfferV1>> {
    primary_device_events(events, device)
        .into_iter()
        .filter_map(|event| match event {
            zwp_primary_selection_device_v1::Event::Selection { id } => {
                Some(Selected::of(id.clone()))
            }
            zwp_primary_selection_device_v1::Event::DataOffer { .. } => None,
        })
        .next_back()
}

/// The events of the primary selection's source `source`, taken.
pub(crate) fn primary_source_events(
    events: Vec<Event>,
    source: &ObjectId,
) -> Vec<zwp_primary_selection_source_v1::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::PrimarySource(id, event) if id == *source => Some(event),
            _ => None,
        })
        .collect()
}

/// The accesses copy and paste and drag and drop are partitioned by, each
/// with whether its client takes part: the lock screen's role, which never
/// does (decision 0303, item 4) -- the control -- the clipboard history's,
/// which is told the selections by data-control alone, so that no window
/// of its is offered one marked sensitive (item 7), a sandboxed app's, and
/// a public client's, which take part alike, nothing depending on what
/// program a client is (SE-16, SE-17).
pub(crate) fn partitions() -> [(Access, bool); 4] {
    [
        (Access::Shell(ShellRole::Lock), false),
        (Access::Shell(ShellRole::ClipboardHistory), false),
        (
            Access::Sandboxed(SandboxIdentity {
                engine: Some("de.ts13.atomos.sandbox".to_owned()),
                app_id: Some("org.example.Editor".to_owned()),
                instance_id: Some("1".to_owned()),
            }),
            true,
        ),
        (Access::Public, true),
    ]
}

/// Which of the two selections a data-control device was told of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    /// The clipboard: `selection`.
    Clipboard,
    /// The primary selection: `primary_selection`.
    Primary,
}

/// The selection of `which` the data-control `device` was last told of
/// among `events`; `None` where it was told of none.
pub(crate) fn controlled_of(
    events: &[Event],
    device: &ExtDataControlDeviceV1,
    which: Which,
) -> Option<Selected<ExtDataControlOfferV1>> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::ControlDevice(
                id,
                ext_data_control_device_v1::Event::Selection { id: offer },
            ) if *id == device.id() && which == Which::Clipboard => {
                Some(Selected::of(offer.clone()))
            }
            Event::ControlDevice(
                id,
                ext_data_control_device_v1::Event::PrimarySelection { id: offer },
            ) if *id == device.id() && which == Which::Primary => Some(Selected::of(offer.clone())),
            _ => None,
        })
        .next_back()
}

/// The events of the data-control source `source`, taken.
pub(crate) fn control_source_events(
    events: Vec<Event>,
    source: &ObjectId,
) -> Vec<ext_data_control_source_v1::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::ControlSource(id, event) if id == *source => Some(event),
            _ => None,
        })
        .collect()
}
