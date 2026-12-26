// SPDX-License-Identifier: Apache-2.0

//! A selection: what a client copied, offered to be pasted. The seat holds
//! two, the clipboard (`wl_data_device`, [`crate::data_device`]) and the
//! primary selection a middle click pastes
//! (`zwp_primary_selection_device_v1`, [`crate::primary_selection`]), and
//! both are this one implementation, `Selection`, over the protocol's
//! objects of each (`Protocol`).
//!
//! What holds, by construction (rules R22.37, M22.5, the porting record's
//! D-10):
//!
//! - **A selection is offered to the client with the keyboard's focus
//!   alone**: when the focus moves to another client, before its keyboards
//!   are told (`Selections::focus`, called by the seat's one move of the
//!   focus), and when the selection changes while it has it. No other
//!   client is ever made an offer, and a `receive` is passed on only while
//!   the offer's source is still the selection and its client still has
//!   the focus -- an offer kept past either asks nothing of the source
//!   (the primary selection's protocol says the offer is valid "until the
//!   client loses keyboard focus"; `wl_data_device` says the same).
//! - **The compositor never holds what was copied** (R22.37): a `receive`
//!   hands the receiving client's descriptor to the source's client as
//!   `send`, once, and closes the compositor's copy of it. No byte of the
//!   data passes through the compositor.
//! - **A selection is set only by the client with the focus, for its own
//!   input**: the request's serial must name an input event that client
//!   was told of, as the compositor answers
//!   ([`SelectionHandler::grants_selection`]); it must be one the
//!   compositor handed out, and no older than the serial the selection was
//!   set with (Mutter's `meta_wayland_data_device_set_selection`), so that
//!   a request sent before another is never applied after it. Anything
//!   else is refused, as the protocol has no error for it, and the source
//!   refused is told so where its protocol has a word for it
//!   (`Protocol::refused`: `cancelled`), so that its client knows it is
//!   not the selection and lets its data go -- Mutter's
//!   `data_device_set_selection` cancels the source of a client without
//!   the focus, and the same holds here for every refusal. While the
//!   session is locked the keyboard's focus is the lock screen's, which is
//!   never offered the selections (below), or nobody's: every request is
//!   refused so (decision 0303, item 3).
//! - **Both selections are unset when the session locks**
//!   ([`SeatState::unset_selections`], decision 0303, item 1): each source
//!   told `cancelled`, every offer made of it inert from then on -- its
//!   `receive` asks nothing of the source, as it is no longer the
//!   selection -- and the client with the focus told there is none.
//! - **The lock screen is offered nothing** (decision 0303, item 4): a
//!   client in the lock's role (`ShellRole::Lock`) is made no offer,
//!   whatever it has the focus of and whatever the seat holds. A sandboxed
//!   client is offered as any other: nothing here goes by who a program is.
//!
//! What is offered moves with the client, not with its surfaces: a focus
//! moved between two surfaces of one client offers nothing anew, as Mutter
//! and the protocol's text ("switching surface with keyboard focus within
//! the same client doesn't mean a new selection will be sent") have it.

use std::os::fd::BorrowedFd;
use std::sync::{Mutex, Weak};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DisplayHandle, Resource};

use crate::access;
use crate::compositor::{exhausted, implementation_error, malformed};
use crate::data_device::{Clipboard, Drag};
use crate::locking::locked;
use crate::primary_selection::Primary;
use crate::quota;
use crate::retained::{Charge, Retained, hold};
use crate::seat::{Inner, SeatData, SeatState};
use crate::serial::Serial;

/// What the compositor is asked by a selection.
pub trait SelectionHandler {
    /// Whether `client`, which has the keyboard's focus, may set a
    /// selection for its input of `serial`: an input event it was told of,
    /// a key's or a button's, which the compositor alone knows the meaning
    /// of. Asked for the clipboard and the primary selection alike.
    fn grants_selection(&self, client: &ClientId, serial: Serial) -> bool;
}

/// What a selection needs of its protocol's objects: its sources, the
/// devices it is offered on, and the offers it makes.
pub(crate) trait Protocol: 'static {
    /// What a client offers its data by.
    type Source: Resource + Clone + PartialEq + std::fmt::Debug;
    /// What a client is offered selections on: one or more a seat.
    type Device: Resource + Clone + PartialEq + std::fmt::Debug;
    /// An offer of a source's data, made for one device.
    type Offer: Resource;

    /// Whether the client the keyboard's focus leaves is told the
    /// selection is none: primary-selection-unstable-v1 has it ("Across
    /// keyboard focus changes, previously focused clients will receive
    /// ... a NULL `wp_primary_selection_offer`"); `wl_data_device` asks
    /// nothing of the kind.
    const NONE_ON_LEAVING: bool;

    /// A new offer of `source` introduced on `device`, its mime types told:
    /// none where the device's client or display is gone.
    fn introduce(device: &Self::Device, source: &Self::Source) -> Option<Self::Offer>;

    /// `device` told the selection is `offer`, or none.
    fn selection(device: &Self::Device, offer: Option<&Self::Offer>);

    /// `source` told it is no longer the selection.
    fn cancelled(source: &Self::Source);

    /// `source`, which a request asked to be the selection, told it was
    /// refused, where its protocol's version has a word for that.
    fn refused(source: &Self::Source);

    /// Whether `source` offers `mime_type`.
    fn offers(source: &Self::Source, mime_type: &str) -> bool;

    /// `source` asked to write its data as `mime_type` to `fd`.
    fn send(source: &Self::Source, mime_type: WireString, fd: BorrowedFd<'_>);

    /// The seat's selection of this protocol.
    fn of(selections: &mut Selections) -> &mut Selection<Self>
    where
        Self: Sized;
}

/// One selection of the seat: its source, the serial it was set with, and
/// every device it is offered on.
#[derive(Debug)]
pub(crate) struct Selection<P: Protocol> {
    devices: Vec<P::Device>,
    source: Option<P::Source>,
    serial: Option<Serial>,
}

impl<P: Protocol> Default for Selection<P> {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            source: None,
            serial: None,
        }
    }
}

impl<P: Protocol> Selection<P> {
    /// `device` added, offered the selection at once where its client is
    /// `offered`: a client that has the focus and makes a device then.
    pub(crate) fn add_device(&mut self, device: P::Device, offered: Option<&ClientId>) {
        if offered.is_some_and(|client| is_of(&device, client)) {
            self.offer_on(&device);
        }
        self.devices.push(device);
    }

    /// `device` forgotten: destroyed, or its client gone.
    pub(crate) fn remove_device(&mut self, device: &P::Device) {
        self.devices.retain(|held| held != device);
    }

    /// Each device of `client`.
    pub(crate) fn devices_of<'a>(
        &'a self,
        client: &'a ClientId,
    ) -> impl Iterator<Item = &'a P::Device> + 'a {
        self.devices
            .iter()
            .filter(move |device| is_of(*device, client))
    }

    /// Whether `source` is the selection.
    pub(crate) fn is(&self, source: &P::Source) -> bool {
        self.source.as_ref() == Some(source)
    }

    /// Whether an offer of `source` made to `client` is still answered:
    /// `source` is the selection, and `client` has the focus the
    /// selections are offered to, `offered`.
    pub(crate) fn serves(
        &self,
        source: &P::Source,
        client: &ClientId,
        offered: Option<&ClientId>,
    ) -> bool {
        self.is(source) && offered == Some(client)
    }

    /// `client` asks for `source`, or none, to be the selection, for its
    /// input of `serial`, `granted` by the compositor; `offered` is the
    /// client with the focus, and `latest` the newest serial handed out.
    /// Set only for the client with the focus, by a serial handed out and
    /// no older than the selection's own; a source refused is told so
    /// ([`Protocol::refused`]), unless it is the selection already, which
    /// stays.
    pub(crate) fn request(
        &mut self,
        client: &ClientId,
        source: Option<P::Source>,
        (serial, latest): (Serial, Serial),
        granted: bool,
        offered: Option<&ClientId>,
    ) {
        let focused = offered == Some(client);
        let handed_out = latest.is_no_older_than(serial);
        let in_order = self
            .serial
            .is_none_or(|current| serial.is_no_older_than(current));
        if !(granted && focused && handed_out && in_order) {
            if let Some(refused) = source.filter(|refused| !self.is(refused)) {
                P::refused(&refused);
            }
            return;
        }
        if let Some(old) = &self.source
            && Some(old) != source.as_ref()
        {
            P::cancelled(old);
        }
        self.source = source;
        self.serial = Some(serial);
        self.offer_to(offered);
    }

    /// The selection unset, whoever set it: its source told `cancelled`,
    /// every offer of it inert from now on ([`Self::serves`] answers no for
    /// a source that is not the selection), and the client with the focus,
    /// `offered`, told there is none. Nothing where there is no selection.
    /// The serial it was set with is kept: a request older than it is still
    /// never applied after it.
    fn unset(&mut self, offered: Option<&ClientId>) {
        if let Some(source) = self.source.take() {
            P::cancelled(&source);
            self.offer_to(offered);
        }
    }

    /// `source` went: where it was the selection, there is none, and the
    /// client with the focus, `offered`, is told so.
    pub(crate) fn source_gone(&mut self, source: &P::Source, offered: Option<&ClientId>) {
        if self.is(source) {
            self.source = None;
            self.offer_to(offered);
        }
    }

    /// The selection as it is offered on every device of `client`.
    fn offer_to(&self, client: Option<&ClientId>) {
        let Some(client) = client else {
            return;
        };
        for device in self.devices_of(client) {
            self.offer_on(device);
        }
    }

    /// The client the focus left, `client`, told the selection is none on
    /// each of its devices, where the protocol has it told
    /// ([`Protocol::NONE_ON_LEAVING`]).
    fn withdraw_from(&self, client: Option<&ClientId>) {
        let Some(client) = client.filter(|_| P::NONE_ON_LEAVING) else {
            return;
        };
        for device in self.devices_of(client) {
            P::selection(device, None);
        }
    }

    /// The selection as it is offered on `device`: an offer of its source,
    /// or none.
    fn offer_on(&self, device: &P::Device) {
        let offer = self
            .source
            .as_ref()
            .and_then(|source| P::introduce(device, source));
        P::selection(device, offer.as_ref());
    }

    /// Every device let go: the seat goes.
    fn clear(&mut self) {
        self.devices.clear();
        self.source = None;
    }
}

/// Whether `resource` is one of `client`'s.
fn is_of(resource: &impl Resource, client: &ClientId) -> bool {
    resource.client().is_some_and(|its| its.id() == *client)
}

/// What a seat holds of data passed between clients: the two selections,
/// the client they are offered to, and a drag going on.
#[derive(Debug, Default)]
pub(crate) struct Selections {
    /// The clipboard: `wl_data_device`'s selection.
    pub(crate) clipboard: Selection<Clipboard>,
    /// The primary selection: `zwp_primary_selection_device_v1`'s.
    pub(crate) primary: Selection<Primary>,
    /// The client with the keyboard's focus that the selections are
    /// offered to: none where nobody has the focus, or the lock screen has.
    offered: Option<ClientId>,
    /// A drag going on ([`crate::data_device`]).
    pub(crate) drag: Option<Drag>,
}

impl Selections {
    /// A device of `client`'s, `device`, kept for the selection of its
    /// protocol, and offered it at once where its client has the focus. A
    /// client past [`quota::DATA_DEVICES`] devices of one protocol is ended
    /// with `wl_display.no_memory`: each is told of every selection its
    /// client is offered, and of every drag over its surfaces.
    pub(crate) fn add_device<P: Protocol>(
        &mut self,
        client: &Client,
        handle: &DisplayHandle,
        device: P::Device,
    ) {
        let offered = self.offered.clone();
        let selection = P::of(self);
        if selection.devices_of(&client.id()).count() >= quota::DATA_DEVICES {
            exhausted(
                client,
                handle,
                &format!(
                    "a client may make {} data devices of a seat",
                    quota::DATA_DEVICES
                ),
            );
            return;
        }
        selection.add_device(device, offered.as_ref());
    }

    /// `device` forgotten: destroyed, or its client gone.
    pub(crate) fn remove_device<P: Protocol>(&mut self, device: &P::Device) {
        P::of(self).remove_device(device);
    }

    /// `client` asks for `source`, or none, to be the selection of its
    /// protocol, for its input of `serial`, `granted` by the compositor;
    /// `latest` is the newest serial handed out. Set as
    /// [`Selection::request`] sets it.
    pub(crate) fn request<P: Protocol>(
        &mut self,
        client: &ClientId,
        source: Option<P::Source>,
        serials: (Serial, Serial),
        granted: bool,
    ) {
        let offered = self.offered.clone();
        P::of(self).request(client, source, serials, granted, offered.as_ref());
    }

    /// Both selections unset, as [`Selection::unset`] unsets each.
    fn unset(&mut self) {
        let offered = self.offered.clone();
        self.clipboard.unset(offered.as_ref());
        self.primary.unset(offered.as_ref());
    }

    /// `source` went: where it was the selection of its protocol, there is
    /// none, and the client with the focus is told so.
    pub(crate) fn source_gone<P: Protocol>(&mut self, source: &P::Source) {
        let offered = self.offered.clone();
        P::of(self).source_gone(source, offered.as_ref());
    }

    /// Whether an offer of `source` made to `client` is still answered, as
    /// [`Selection::serves`] answers.
    pub(crate) fn serves<P: Protocol>(&mut self, source: &P::Source, client: &ClientId) -> bool {
        let offered = self.offered.clone();
        P::of(self).serves(source, client, offered.as_ref())
    }

    /// The keyboard's focus moved to a client that may be offered the
    /// selections -- `offered`, [`offered_client`] of the surface -- or
    /// to none: a client it moved to is offered both.
    pub(crate) fn focus(&mut self, offered: Option<ClientId>) {
        if self.offered == offered {
            return;
        }
        let left = std::mem::replace(&mut self.offered, offered);
        self.clipboard.withdraw_from(left.as_ref());
        self.primary.withdraw_from(left.as_ref());
        let client = self.offered.as_ref();
        self.clipboard.offer_to(client);
        self.primary.offer_to(client);
    }

    /// Everything let go: the seat goes.
    pub(crate) fn clear(&mut self) {
        self.clipboard.clear();
        self.primary.clear();
        self.offered = None;
        self.drag = None;
    }
}

impl SeatState {
    /// The clipboard and the primary selection unset, whoever set them:
    /// what the compositor does in the step that engages the session's
    /// lock, before it gives the keyboard's focus to the lock (decision
    /// 0303, item 1). Each source is told `cancelled`, so that its client
    /// lets the data go; every offer made of it is inert from now on, its
    /// `receive` passed on to no one and the receiver's descriptor closed,
    /// so a client that took an offer before reads nothing through it; the
    /// client with the focus is told there is none (`selection(null)`),
    /// and every other client is offered none when it next has the focus.
    /// Nothing is kept to be restored: the compositor holds no selection's
    /// contents (R22.37).
    pub fn unset_selections(&self) {
        locked(self.inner()).selections.unset();
    }
}

/// The client of `surface`, the keyboard's focus, that the selections are
/// offered to: none for none, and none for the lock screen (decision 0303,
/// item 4).
pub(crate) fn offered_client(surface: Option<&WlSurface>) -> Option<ClientId> {
    let client = surface?.client()?;
    may_be_offered(&client).then(|| client.id())
}

/// The shared state of `seat`, which a device of either selection is made
/// for. Every `wl_seat` of the display is one of this crate's seats; one that
/// is not is the compositor's own fault, and `client` is ended for it with
/// `wl_display`'s implementation error -- none returned -- rather than the
/// new object left without its data, which the backend would panic on.
pub(crate) fn seat_of(client: &Client, handle: &DisplayHandle, seat: &WlSeat) -> Option<SeatData> {
    let shared = seat.data::<SeatData>().cloned();
    if shared.is_none() {
        implementation_error(
            client,
            handle,
            "the wl_seat is none of this compositor's seats",
        );
    }
    shared
}

/// A `receive` of `mime_type` into the receiver's `fd`, on an offer of
/// `source` that is `live` -- still answered -- passed on: where the source
/// offers the type, its client is asked to `send` into the receiver's
/// descriptor as it is. The compositor's copy closes as the request's
/// descriptor drops, and no byte of the data passes here (R22.37).
pub(crate) fn forward<P: Protocol>(
    live: bool,
    source: &P::Source,
    mime_type: WireString,
    fd: BorrowedFd<'_>,
) {
    if live && P::offers(source, mime_type.as_str()) {
        P::send(source, mime_type, fd);
    }
}

/// Whether an offer of `source`, a selection's of the protocol `P` made to
/// `client` on the seat `seat`, may still ask its source for data: the
/// source alive, still the selection, and `client` still offered it.
pub(crate) fn still_offered<P: Protocol>(
    seat: &Weak<Mutex<Inner>>,
    source: &P::Source,
    client: &ClientId,
) -> bool {
    source.is_alive()
        && seat
            .upgrade()
            .is_some_and(|seat| locked(&seat).selections.serves::<P>(source, client))
}

/// Whether `client` may be made an offer, of a selection or a drag: any
/// but the lock screen.
pub(crate) fn may_be_offered(client: &wayland_server::Client) -> bool {
    access::role_of(client) != Some(ShellRole::Lock)
}

/// What a source of either selection carries: the mime types its client
/// offered, and the seat it was used on, which is told when it goes.
#[derive(Debug, Default)]
pub(crate) struct Offered {
    /// The mime types, in the order they were offered, each once.
    pub(crate) mime_types: Vec<WireString>,
    /// The seat the source was made a selection or a drag of.
    pub(crate) seat: Option<Weak<Mutex<Inner>>>,
    /// What the mime types are counted as against the client's
    /// [`quota::RETAINED_BYTES`], from the first.
    charge: Option<Charge>,
}

impl Offered {
    /// `mime_type` offered by `client`'s source: kept once. The bounds of
    /// [`crate::quota`] hold, each with its error: a type longer than
    /// [`quota::MIME_TYPE_BYTES`] names no type (RFC 6838, section 4.2),
    /// and ends the client with `wl_display.invalid_method`, a malformed
    /// request; a type past [`quota::MIME_TYPES`], or past what its
    /// client may have kept ([`quota::RETAINED_BYTES`]), ends it with
    /// `wl_display.no_memory`. Returns whether it was kept or held already.
    pub(crate) fn offer(
        &mut self,
        retained: &Retained,
        client: &Client,
        handle: &DisplayHandle,
        mime_type: WireString,
    ) -> bool {
        if mime_type.as_str().len() > quota::MIME_TYPE_BYTES {
            malformed(
                client,
                handle,
                &format!(
                    "a mime type of {} bytes is longer than any type, {} at the most",
                    mime_type.as_str().len(),
                    quota::MIME_TYPE_BYTES
                ),
            );
            return false;
        }
        if self.mime_types.contains(&mime_type) {
            return true;
        }
        if self.mime_types.len() >= quota::MIME_TYPES {
            exhausted(
                client,
                handle,
                &format!("a data source may offer {} mime types", quota::MIME_TYPES),
            );
            return false;
        }
        // Each type as it is kept: its text and the string that holds it.
        let bytes = self
            .mime_types
            .iter()
            .chain([&mime_type])
            .map(|kept| size_of::<WireString>() + kept.as_str().len())
            .sum();
        if !hold(retained, &mut self.charge, client, handle, bytes) {
            return false;
        }
        self.mime_types.push(mime_type);
        true
    }

    /// Whether `mime_type` is one the source offered: what a `receive` may
    /// ask it for.
    pub(crate) fn holds(&self, mime_type: &str) -> bool {
        self.mime_types
            .iter()
            .any(|held| held.as_str() == mime_type)
    }
}
