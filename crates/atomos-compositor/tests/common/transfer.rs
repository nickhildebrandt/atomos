// SPDX-License-Identifier: GPL-3.0-or-later

//! The client's side of copy and paste and of drag and drop: each event of
//! its data devices, offers and sources told as a line, the offers kept to
//! read through, and each `send` its sources were asked for kept with the
//! descriptor to write to -- what passes between two clients, and never
//! through the compositor.

use std::io::{PipeReader, Read as _, Write as _};
use std::os::fd::OwnedFd;

use atomos_wayland_protocols::atomos_clipboard_history::client::atomos_clipboard_history_v1;
use atomos_wayland_protocols::ext_data_control::client::{
    ext_data_control_device_v1, ext_data_control_manager_v1, ext_data_control_offer_v1,
    ext_data_control_source_v1,
};
use atomos_wayland_protocols::primary_selection::client::{
    zwp_primary_selection_device_manager_v1, zwp_primary_selection_device_v1,
    zwp_primary_selection_offer_v1, zwp_primary_selection_source_v1,
};
use wayland_client::protocol::{
    wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source,
};
use wayland_client::{Connection, Dispatch, Proxy as _, QueueHandle, WEnum, delegate_noop};

use super::world::{Told, id};

/// The protocol id of an offer, or "none".
fn named(offer: Option<&impl wayland_client::Proxy>) -> String {
    offer.map_or_else(
        || "none".to_owned(),
        |offer| offer.id().protocol_id().to_string(),
    )
}

/// An action told, by its bits, "unknown" for one outside the protocol.
fn bits(action: WEnum<wl_data_device_manager::DndAction>) -> String {
    match action {
        WEnum::Value(action) => action.bits().to_string(),
        WEnum::Unknown(_) => "unknown".to_owned(),
    }
}

delegate_noop!(Told: wl_data_device_manager::WlDataDeviceManager);
delegate_noop!(Told: zwp_primary_selection_device_manager_v1::ZwpPrimarySelectionDeviceManagerV1);

impl Dispatch<wl_data_device::WlDataDevice, ()> for Told {
    fn event(
        told: &mut Self,
        _device: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_data_device::Event::DataOffer { id: offer } => {
                format!("data_offer {}", offer.id().protocol_id())
            }
            wl_data_device::Event::Selection { id: offer } => {
                let line = format!("selection {}", named(offer.as_ref()));
                told.selections.push(offer);
                line
            }
            wl_data_device::Event::Enter {
                surface,
                x,
                y,
                id: offer,
                ..
            } => {
                let line = format!(
                    "drag enter {} {x} {y} {}",
                    id(&surface),
                    named(offer.as_ref())
                );
                told.drag_offer = offer;
                line
            }
            wl_data_device::Event::Leave => "drag leave".to_owned(),
            wl_data_device::Event::Motion { x, y, .. } => format!("drag motion {x} {y}"),
            wl_data_device::Event::Drop => "drop".to_owned(),
            _ => return,
        };
        told.heard.push(line);
    }

    wayland_client::event_created_child!(Told, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

impl Dispatch<wl_data_offer::WlDataOffer, ()> for Told {
    fn event(
        told: &mut Self,
        offer: &wl_data_offer::WlDataOffer,
        event: wl_data_offer::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_data_offer::Event::Offer { mime_type } => {
                format!("offer {} {mime_type}", offer.id().protocol_id())
            }
            wl_data_offer::Event::SourceActions { source_actions } => {
                format!("source_actions {}", bits(source_actions))
            }
            wl_data_offer::Event::Action { dnd_action } => format!("action {}", bits(dnd_action)),
            _ => return,
        };
        told.heard.push(line);
    }
}

impl Dispatch<wl_data_source::WlDataSource, ()> for Told {
    fn event(
        told: &mut Self,
        _source: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            wl_data_source::Event::Target { mime_type } => {
                format!("target {}", mime_type.unwrap_or_else(|| "none".to_owned()))
            }
            wl_data_source::Event::Send { mime_type, fd } => {
                let line = format!("send {mime_type}");
                told.sends.push((mime_type, fd));
                line
            }
            wl_data_source::Event::Cancelled => "cancelled".to_owned(),
            wl_data_source::Event::DndDropPerformed => "dnd_drop_performed".to_owned(),
            wl_data_source::Event::DndFinished => "dnd_finished".to_owned(),
            wl_data_source::Event::Action { dnd_action } => {
                format!("source action {}", bits(dnd_action))
            }
            _ => return,
        };
        told.heard.push(line);
    }
}

impl Dispatch<zwp_primary_selection_device_v1::ZwpPrimarySelectionDeviceV1, ()> for Told {
    fn event(
        told: &mut Self,
        _device: &zwp_primary_selection_device_v1::ZwpPrimarySelectionDeviceV1,
        event: zwp_primary_selection_device_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_primary_selection_device_v1::Event::DataOffer { offer } => {
                format!("primary data_offer {}", offer.id().protocol_id())
            }
            zwp_primary_selection_device_v1::Event::Selection { id: offer } => {
                let line = format!("primary selection {}", named(offer.as_ref()));
                told.primary_selections.push(offer);
                line
            }
        };
        told.heard.push(line);
    }

    wayland_client::event_created_child!(Told, zwp_primary_selection_device_v1::ZwpPrimarySelectionDeviceV1, [
        zwp_primary_selection_device_v1::EVENT_DATA_OFFER_OPCODE => (zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1, ()),
    ]);
}

impl Dispatch<zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1, ()> for Told {
    fn event(
        told: &mut Self,
        offer: &zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1,
        event: zwp_primary_selection_offer_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let zwp_primary_selection_offer_v1::Event::Offer { mime_type } = event;
        told.heard.push(format!(
            "primary offer {} {mime_type}",
            offer.id().protocol_id()
        ));
    }
}

impl Dispatch<zwp_primary_selection_source_v1::ZwpPrimarySelectionSourceV1, ()> for Told {
    fn event(
        told: &mut Self,
        _source: &zwp_primary_selection_source_v1::ZwpPrimarySelectionSourceV1,
        event: zwp_primary_selection_source_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            zwp_primary_selection_source_v1::Event::Send { mime_type, fd } => {
                let line = format!("primary send {mime_type}");
                told.sends.push((String::from(mime_type), fd));
                line
            }
            zwp_primary_selection_source_v1::Event::Cancelled => "primary cancelled".to_owned(),
        };
        told.heard.push(line);
    }
}

delegate_noop!(Told: ext_data_control_manager_v1::ExtDataControlManagerV1);

impl Dispatch<ext_data_control_device_v1::ExtDataControlDeviceV1, ()> for Told {
    fn event(
        told: &mut Self,
        _device: &ext_data_control_device_v1::ExtDataControlDeviceV1,
        event: ext_data_control_device_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            ext_data_control_device_v1::Event::DataOffer { id: offer } => {
                format!("control data_offer {}", offer.id().protocol_id())
            }
            ext_data_control_device_v1::Event::Selection { id: offer } => {
                let line = format!("control selection {}", named(offer.as_ref()));
                told.controlled.push(offer);
                line
            }
            ext_data_control_device_v1::Event::PrimarySelection { id: offer } => {
                format!("control primary {}", named(offer.as_ref()))
            }
            ext_data_control_device_v1::Event::Finished => "control finished".to_owned(),
        };
        told.heard.push(line);
    }

    wayland_client::event_created_child!(Told, ext_data_control_device_v1::ExtDataControlDeviceV1, [
        ext_data_control_device_v1::EVENT_DATA_OFFER_OPCODE => (ext_data_control_offer_v1::ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ext_data_control_offer_v1::ExtDataControlOfferV1, ()> for Told {
    fn event(
        told: &mut Self,
        offer: &ext_data_control_offer_v1::ExtDataControlOfferV1,
        event: ext_data_control_offer_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let ext_data_control_offer_v1::Event::Offer { mime_type } = event;
        told.heard.push(format!(
            "control offer {} {mime_type}",
            offer.id().protocol_id()
        ));
    }
}

impl Dispatch<ext_data_control_source_v1::ExtDataControlSourceV1, ()> for Told {
    fn event(
        told: &mut Self,
        _source: &ext_data_control_source_v1::ExtDataControlSourceV1,
        event: ext_data_control_source_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let line = match event {
            ext_data_control_source_v1::Event::Send { mime_type, fd } => {
                let line = format!("control send {mime_type}");
                told.sends.push((String::from(mime_type), fd));
                line
            }
            ext_data_control_source_v1::Event::Cancelled => "control cancelled".to_owned(),
        };
        told.heard.push(line);
    }
}

impl Dispatch<atomos_clipboard_history_v1::AtomosClipboardHistoryV1, ()> for Told {
    fn event(
        told: &mut Self,
        _history: &atomos_clipboard_history_v1::AtomosClipboardHistoryV1,
        event: atomos_clipboard_history_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let atomos_clipboard_history_v1::Event::Kept { .. } = event;
        told.heard.push("control kept".to_owned());
    }
}

/// A pipe: the end the receiving client reads, and the end it hands over.
pub(crate) fn pipe() -> (PipeReader, std::io::PipeWriter) {
    std::io::pipe().expect("a pipe")
}

/// Everything read from `reader` until every writer closed.
pub(crate) fn read_all(mut reader: PipeReader) -> Vec<u8> {
    let mut read = Vec::new();
    reader.read_to_end(&mut read).expect("the pipe read");
    read
}

/// `data` written to `fd`, a source's `send` descriptor, closed after it.
pub(crate) fn write_and_close(fd: OwnedFd, data: &[u8]) {
    std::fs::File::from(fd)
        .write_all(data)
        .expect("written to the pipe");
}
