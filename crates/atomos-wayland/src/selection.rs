// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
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
//! - **The clipboard history is told each selection, but never one marked
//!   sensitive** (decision 0303, items 6 and 7): its data-control devices
//!   ([`crate::data_control`]) are told both selections whenever either
//!   changes, whoever has the focus; a selection is marked sensitive where
//!   its source offers [`SECRET_MARK`] or it was set from a sensitive field
//!   ([`SelectionHandler::copies_from_sensitive_field`]), and is then told
//!   to them as none. The history's own windows are offered no selection
//!   and no drag through the clipboard's or the primary selection's
//!   devices, and their copies through them are refused, so that no way
//!   but data-control reaches the selections from it. The history sets
//!   either selection with a data-control source (`Source::Control`),
//!   which the client with the focus is offered as any other, except while
//!   the compositor grants it nothing
//!   ([`SelectionHandler::grants_control`]: the session locked).
//! - **What was copied stays after its program closes**
//!   (D-20261224-1413-13), without the compositor holding it -- the
//!   clipboard alone, never the primary selection, and only where the
//!   compositor lets the program's copies outlive it
//!   ([`SelectionHandler::stands_in_for`]): the history
//!   hands a data-control source of its own that offers what it read of
//!   the selection as the selection's stand-in
//!   ([`crate::clipboard_history`]), and where the selection's source goes
//!   while it is the selection, the stand-in is made the selection in the
//!   same step, at the selection's serial -- it is the same copy --, so no
//!   client is ever told the selection is gone and no copy made meanwhile
//!   can be replaced by it. Every other change of the selection -- set
//!   anew, cleared, unset at the lock, marked sensitive -- tells the
//!   stand-in `cancelled` before the change is told, so that the history
//!   lets go of what it read first.
//! - **A copied secret ends in the compositor** (D-20261227-2253-3, the
//!   owner's three answers cso-1 to cso-3; decision 0303's amendment of
//!   2026-12-31), once for every program, none of which keeps a timer of
//!   its own:
//!   - a selection marked sensitive, on either ground, is unset
//!     [`SECRET_KEPT_US`] after it became sensitive -- at the copy, or at
//!     its mark told late --, as the lock unsets it: its source told
//!     `cancelled`, every offer of it inert, the client with the focus and
//!     the clipboard history told there is none. A selection replaced or
//!     unset before then takes its end with it. The compositor's loop has
//!     the one timer: [`SeatState::secret_deadline`] names when the next
//!     end is due, [`SeatState::end_secrets`] makes it;
//!   - a primary selection set from a sensitive field (the second ground)
//!     is offered to the client that set it alone
//!     (`Protocol::FIELD_KEPT_TO_ITS_CLIENT`): another program's middle
//!     click is offered none, and an offer it held from before reads
//!     nothing. One marked by its source alone is offered as any other;
//!   - a `receive` on an offer of a sensitive selection is passed on only
//!     after the person's own act reached the client since the selection
//!     was offered to it -- a key or a button pressed
//!     ([`SeatState::key`], [`SeatState::pointer_button`]), each told to
//!     that client; before, it is withheld: its descriptor is closed unwritten,
//!     so the client reads the end of the file, and the compositor is told
//!     ([`SelectionHandler::secret_withheld`]), once an offer. An ordinary
//!     selection is served as before;
//!   - the compositor may narrow both for an offer, never widen them
//!     ([`SelectionHandler::secret_terms`], [`SecretTerms`]): an end
//!     sooner than [`SECRET_KEPT_US`], and a read only after a key -- a
//!     dialog's copy meant to be pasted once, say. The timer and the gate
//!     stay one for every secret.
//!
//! What is offered moves with the client, not with its surfaces: a focus
//! moved between two surfaces of one client offers nothing anew, as Mutter
//! and the protocol's text ("switching surface with keyboard focus within
//! the same client doesn't mean a new selection will be sent") have it.

use std::os::fd::{AsFd as _, BorrowedFd};
use std::sync::{Arc, Mutex, Weak};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_clipboard_history::server::atomos_clipboard_history_v1::AtomosClipboardHistoryV1;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_device_v1::ExtDataControlDeviceV1;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_offer_v1::ExtDataControlOfferV1;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_source_v1::ExtDataControlSourceV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::selection::SECRET_MARK;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, DisplayHandle, Resource};
use atomos_wayland_server::{ClientId, Ticket};

use crate::access;
use crate::clients::connections::Holder;
use crate::clients::passing::{self, Passed};
use crate::compositor::{exhausted, implementation_error, malformed};
use crate::data_control::{self, Held};
use crate::data_device::{Clipboard, Drag};
use crate::locking::locked;
use crate::primary_selection::Primary;
use crate::quota::{self, Count, Counted};
use crate::retained::{Kept, Retained};
use crate::seat::{Inner, SeatData, SeatState};
use crate::serial::Serial;

/// How long a selection marked sensitive stays the selection, in
/// microseconds, counted from when it became sensitive: two minutes, the
/// owner's "the system clears them after two minutes" (D-20261227-2253-3),
/// the one end of every copied secret on the seat, whichever program
/// copied it.
pub const SECRET_KEPT_US: i64 = 120_000_000;

/// How a selection marked sensitive is kept on the seat: how long it stays
/// the selection, and which act of the person's lets a program read it.
/// [`SecretTerms::DEFAULT`] for every copied secret, unless the compositor
/// narrows them for an offer ([`SelectionHandler::secret_terms`]) -- a
/// dialog's copy meant to be pasted once, say -- and never wider: one
/// timer and one gate hold every secret selection (D-20261227-2253-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretTerms {
    /// How long it stays the selection, in microseconds, from when it
    /// became sensitive: [`SECRET_KEPT_US`] at most and none below zero,
    /// whatever is asked.
    pub kept_us: i64,
    /// Whether only a key pressed in a program lets it read the secret: a
    /// button pressed in it does not.
    pub key_only: bool,
}

impl SecretTerms {
    /// Every copied secret's terms: kept [`SECRET_KEPT_US`], and read
    /// after any act of the person's.
    pub const DEFAULT: Self = Self {
        kept_us: SECRET_KEPT_US,
        key_only: false,
    };

    /// The terms as the seat holds them: kept no longer than
    /// [`SECRET_KEPT_US`], and no less than none.
    fn bounded(self) -> Self {
        Self {
            kept_us: self.kept_us.clamp(0, SECRET_KEPT_US),
            ..self
        }
    }
}

/// An act of the person's told to a client: what a selection marked
/// sensitive is read after ([`Selection::serves`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    /// A key pressed.
    Key,
    /// A pointer's button pressed.
    Button,
    /// A point of a touch screen put down: the touch screen's press.
    Touch,
}

/// What the compositor is asked by a selection.
pub trait SelectionHandler {
    /// Whether `client`, which has the keyboard's focus, may set a
    /// selection for its input of `serial`: an input event it was told of,
    /// a key's or a button's, which the compositor alone knows the meaning
    /// of. Asked for the clipboard and the primary selection alike.
    fn grants_selection(&self, client: &ClientId, serial: Serial) -> bool;

    /// Whether `client`, which sets a selection, does so from a sensitive
    /// field: its enabled text input says it holds a password, a PIN,
    /// hidden text or sensitive data, or a purpose the served version does
    /// not name (`crate::text_input::TextState::is_sensitive`, decision
    /// 0303, item 7). Such a selection is never offered to the clipboard
    /// history.
    fn copies_from_sensitive_field(&self, client: &ClientId) -> bool;

    /// Whether the clipboard history may set a selection now, through
    /// data-control, which names no input of the person's: never while the
    /// session is locked (decision 0303, item 3).
    fn grants_control(&self) -> bool;

    /// Whether what `client` copies to the clipboard may outlive it: the
    /// clipboard history's stand-in kept for its copy
    /// ([`crate::clipboard_history`], D-20261224-1413-13). Asked of the
    /// program as the compositor itself tells it, never by a name the
    /// client gives: a program that marks no secret it copies is
    /// answered no, and its copy goes with it.
    fn stands_in_for(&self, client: &Client) -> bool;

    /// The compositor's monotonic clock, in microseconds: what a
    /// selection's time as a secret is counted on ([`SECRET_KEPT_US`]), the
    /// same clock its loop's deadlines are named on
    /// ([`SeatState::secret_deadline`]).
    fn monotonic_us(&self) -> i64;

    /// `client` asked to read a selection marked sensitive before any act
    /// of the person's reached it since it was offered the selection: the
    /// read was withheld, its descriptor closed unwritten. What the
    /// compositor says of it -- a program reading a secret by itself, or a
    /// toolkit that reads ahead.
    fn secret_withheld(&mut self, client: &Client);

    /// How a selection marked sensitive is kept whose source, `client`'s,
    /// offers `mime_types`: [`SecretTerms::DEFAULT`], unless the compositor
    /// narrows them for such an offer. Asked when the source is made the
    /// selection and when it offers [`SECRET_MARK`]. An answer longer than
    /// [`SECRET_KEPT_US`] is held to it, an end is never moved later, and a
    /// gate narrowed to a key holds until the selection is replaced or
    /// unset.
    fn secret_terms(&self, _client: &ClientId, _mime_types: &[WireString]) -> SecretTerms {
        SecretTerms::DEFAULT
    }
}

/// What offers a selection's data: a source of the selection's own
/// protocol, set by the client with the focus, or a data-control source
/// the clipboard history set ([`crate::data_control`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Source<S> {
    /// A source of the selection's own protocol.
    Own(S),
    /// A data-control source.
    Control(ExtDataControlSourceV1),
}

impl<S: Resource> Source<S> {
    /// The client whose object the source is, while it is connected.
    pub(crate) fn client(&self) -> Option<Client> {
        match self {
            Self::Own(source) => source.client(),
            Self::Control(source) => source.client(),
        }
    }

    /// Whether the source's object is alive.
    pub(crate) fn is_alive(&self) -> bool {
        match self {
            Self::Own(source) => source.is_alive(),
            Self::Control(source) => source.is_alive(),
        }
    }
}

/// What a selection needs of its protocol's objects: its sources, the
/// devices it is offered on, and the offers it makes.
pub(crate) trait Protocol: 'static {
    /// What a client offers its data by.
    type Source: Resource + Clone + PartialEq + std::fmt::Debug + Send;
    /// What a client is offered selections on: one or more a seat.
    type Device: Resource + Clone + PartialEq + std::fmt::Debug;
    /// An offer of a source's data, made for one device.
    type Offer: Resource;

    /// What its devices are called in the plural, by which a client past
    /// [`quota::DATA_DEVICES`] of them is told.
    const DEVICES: &'static str;

    /// Whether the client the keyboard's focus leaves is told the
    /// selection is none: primary-selection-unstable-v1 has it ("Across
    /// keyboard focus changes, previously focused clients will receive
    /// ... a NULL `wp_primary_selection_offer`"); `wl_data_device` asks
    /// nothing of the kind.
    const NONE_ON_LEAVING: bool;

    /// Whether a selection set from a sensitive field is offered to the
    /// client that set it alone: the primary selection's, which a person
    /// makes by selecting text and another program reads by a middle
    /// click, never meaning to copy it (the owner's cso-1,
    /// D-20261227-2253-3: "a shown password's selection is not pasted by
    /// the middle button elsewhere"); the clipboard's is copied to be
    /// pasted elsewhere.
    const FIELD_KEPT_TO_ITS_CLIENT: bool;

    /// A new offer of `source` introduced on `device`, its mime types told:
    /// none where the device's client or display is gone.
    fn introduce(device: &Self::Device, source: &Source<Self::Source>) -> Option<Self::Offer>;

    /// `device` told the selection is `offer`, or none.
    fn selection(device: &Self::Device, offer: Option<&Self::Offer>);

    /// A data-control device told this selection is `offer`, or none: its
    /// `selection` or its `primary_selection`.
    fn control_selection(device: &ExtDataControlDeviceV1, offer: Option<&ExtDataControlOfferV1>);

    /// What a data-control offer of `source` holds of it.
    fn held(source: &Source<Self::Source>) -> Held;

    /// `source` told it is no longer the selection.
    fn cancelled(source: &Self::Source);

    /// `source`, which a request asked to be the selection, told it was
    /// refused, where its protocol's version has a word for that.
    fn refused(source: &Self::Source);

    /// The mime types `source` offers, in the order it offered them.
    fn mime_types(source: &Self::Source) -> Vec<WireString>;

    /// Whether `source` offers `mime_type`.
    fn offers(source: &Self::Source, mime_type: &str) -> bool;

    /// `source` asked to write its data as `mime_type` to `fd`.
    fn send(source: &Self::Source, mime_type: WireString, fd: BorrowedFd<'_>);

    /// The seat's selection of this protocol.
    fn of(selections: &mut Selections) -> &mut Selection<Self>
    where
        Self: Sized;
}

/// The mime types `source` offers.
pub(crate) fn mime_types<P: Protocol>(source: &Source<P::Source>) -> Vec<WireString> {
    match source {
        Source::Own(source) => P::mime_types(source),
        Source::Control(source) => data_control::mime_types(source),
    }
}

/// Whether `source` offers `mime_type`.
fn offers<P: Protocol>(source: &Source<P::Source>, mime_type: &str) -> bool {
    match source {
        Source::Own(source) => P::offers(source, mime_type),
        Source::Control(source) => data_control::offers(source, mime_type),
    }
}

/// `source` told it is no longer the selection: `cancelled`, the one word
/// of every protocol for it.
fn cancelled<P: Protocol>(source: &Source<P::Source>) {
    match source {
        Source::Own(source) => P::cancelled(source),
        Source::Control(source) => source.cancelled(),
    }
}

/// `source`, refused as the selection, told so where its protocol has a
/// word for it: a data-control source is told `cancelled`, as decision
/// 0303's item 3 has it for every request refused while locked.
fn refused<P: Protocol>(source: &Source<P::Source>) {
    match source {
        Source::Own(source) => P::refused(source),
        Source::Control(source) => source.cancelled(),
    }
}

/// A data-control source the clipboard history gave as the stand-in of a
/// selection (`atomos_clipboard_history_v1.keep`), and the object it gave it
/// through, which is told `kept` once the source is made the selection.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StandIn {
    /// The history's source, offering what it read of the selection.
    pub(crate) source: ExtDataControlSourceV1,
    /// The history's object it was given through.
    pub(crate) history: AtomosClipboardHistoryV1,
}

/// One selection of the seat: its source, the serial it was set with,
/// whether it was set from a sensitive field, when it ends as a secret,
/// whether the person acted in the client it is offered to since, every
/// device it is offered on, the clipboard history's data-control devices,
/// and the stand-in the history gave for it.
#[derive(Debug)]
pub(crate) struct Selection<P: Protocol> {
    /// Each device, counted among its client's devices of the protocol.
    devices: Vec<Counted<P::Device>>,
    /// The devices each client holds, against [`quota::DATA_DEVICES`].
    count: Count,
    /// Each data-control device, counted once among its client's
    /// data-control devices by the one entry both selections share.
    controls: Vec<Arc<Counted<ExtDataControlDeviceV1>>>,
    source: Option<Source<P::Source>>,
    serial: Option<Serial>,
    from_sensitive_field: bool,
    /// When the selection, marked sensitive, is unset: [`SECRET_KEPT_US`]
    /// after it became sensitive, or sooner by its [`SecretTerms`]; none
    /// while it is not.
    secret_end_us: Option<i64>,
    /// The serial of the input a secret that ended was set for: spent, so
    /// that the program that copied it cannot set it, or another, again
    /// by that input -- the end holds against it too.
    ended_serial: Option<Serial>,
    /// Whether a `receive` of it, marked sensitive, is served only after a
    /// key ([`SecretTerms::key_only`]).
    key_only: bool,
    /// What came to pass since the selection was offered to the client it
    /// is offered to.
    since: SinceOffered,
    stand_in: Option<StandIn>,
}

/// What came to pass since a selection was offered to the client it is
/// offered to: what a `receive` of it, marked sensitive, is served after,
/// and whether the compositor said a read of it was withheld.
#[derive(Debug, Clone, Copy, Default)]
struct SinceOffered {
    /// Whether an act of the person's reached the client.
    acted: bool,
    /// Whether that act was a key pressed.
    keyed: bool,
    /// Whether a read of it was withheld from the client: the compositor
    /// says so once an offer.
    withheld: bool,
}

impl<P: Protocol> Default for Selection<P> {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            count: Count::new(quota::DATA_DEVICES, P::DEVICES),
            controls: Vec::new(),
            source: None,
            serial: None,
            from_sensitive_field: false,
            secret_end_us: None,
            ended_serial: None,
            key_only: false,
            since: SinceOffered::default(),
            stand_in: None,
        }
    }
}

/// What the compositor said of a request to set a selection: whether it
/// granted it, whether it was made from a sensitive field, when, on its
/// clock, and how it is kept where it is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Judged {
    /// Granted for the client's own input ([`SelectionHandler::grants_selection`]).
    pub(crate) granted: bool,
    /// Made from a sensitive field
    /// ([`SelectionHandler::copies_from_sensitive_field`]).
    pub(crate) from_sensitive_field: bool,
    /// The compositor's time of the request
    /// ([`SelectionHandler::monotonic_us`]).
    pub(crate) at_us: i64,
    /// How it is kept, marked sensitive ([`SelectionHandler::secret_terms`]).
    pub(crate) terms: SecretTerms,
}

impl Judged {
    /// What `handler` says of `client`'s request for its input of
    /// `serial`, now, to set a source that offers `mime_types`.
    pub(crate) fn of(
        handler: &impl SelectionHandler,
        client: &ClientId,
        serial: Serial,
        mime_types: &[WireString],
    ) -> Self {
        Self {
            granted: handler.grants_selection(client, serial),
            from_sensitive_field: handler.copies_from_sensitive_field(client),
            at_us: handler.monotonic_us(),
            terms: handler.secret_terms(client, mime_types),
        }
    }
}

/// What a `receive` on an offer of a selection is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Passed on to the source, which writes into the receiver's
    /// descriptor.
    Forwarded,
    /// Nothing: the offer's source is no longer the selection, or its
    /// client is not the one the selection is offered to (it lost the
    /// focus, or the selection is kept to the client that set it).
    Inert,
    /// Withheld: the selection is marked sensitive, and no act of the
    /// person's reached the client since it was offered the selection --
    /// none of its terms' acts ([`SecretTerms::key_only`]).
    Withheld {
        /// Whether it is the first read withheld from the client since it
        /// was offered the selection: the one the compositor says.
        first: bool,
    },
}

/// Which of the seat's two selections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The clipboard: what is copied.
    Clipboard,
    /// The primary selection: what is selected, pasted by a middle click.
    Primary,
}

impl<P: Protocol> Selection<P> {
    /// `device`, counted by `ticket`, added, offered the selection at once
    /// where its client is `offered`: a client that has the focus and
    /// makes a device then.
    fn add_device(&mut self, device: P::Device, ticket: Ticket, offered: Option<&ClientId>) {
        if offered.is_some_and(|client| is_of(&device, client)) {
            self.offer_on(&device);
        }
        self.devices.push(Counted::new(device, ticket));
    }

    /// `device` forgotten: destroyed, or its client gone.
    pub(crate) fn remove_device(&mut self, device: &P::Device) {
        self.devices.retain(|held| **held != *device);
    }

    /// A data-control device added, told the selection at once, as the
    /// protocol has it ("the first selection event is sent upon binding").
    fn add_control(&mut self, device: Arc<Counted<ExtDataControlDeviceV1>>) {
        self.announce_on(&device);
        self.controls.push(device);
    }

    /// A data-control device forgotten.
    fn remove_control(&mut self, device: &ExtDataControlDeviceV1) {
        self.controls.retain(|held| ***held != *device);
    }

    /// Each device of `client`.
    pub(crate) fn devices_of<'a>(
        &'a self,
        client: &'a ClientId,
    ) -> impl Iterator<Item = &'a P::Device> + 'a {
        self.devices
            .iter()
            .map(|device| &**device)
            .filter(move |device| is_of(*device, client))
    }

    /// Whether `source` is the selection.
    pub(crate) fn is(&self, source: &Source<P::Source>) -> bool {
        self.source.as_ref() == Some(source)
    }

    /// Whether the selection is marked sensitive (decision 0303, item 7): set
    /// from a sensitive field, or its source offers [`SECRET_MARK`] --
    /// read as it is now, so that a mark offered after the source was made
    /// the selection holds from then on. No selection is no secret, set
    /// from whatever field it was cleared.
    fn is_sensitive(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| self.from_sensitive_field || offers::<P>(source, SECRET_MARK))
    }

    /// Whether the selection may be offered to `client`: any client, but
    /// one other than the selection's own where the selection is kept to
    /// the client that set it ([`Protocol::FIELD_KEPT_TO_ITS_CLIENT`], set
    /// from a sensitive field).
    fn reaches(&self, client: &ClientId) -> bool {
        let kept = P::FIELD_KEPT_TO_ITS_CLIENT && self.from_sensitive_field;
        !kept
            || self
                .source
                .as_ref()
                .and_then(Source::client)
                .is_some_and(|its| its.id() == *client)
    }

    /// How a `receive` on an offer of `source` made to `client` is
    /// answered: passed on where `source` is the selection, `client` has
    /// the focus the selections are offered to, `offered`, the selection
    /// reaches it ([`Self::reaches`]) and, where it is marked sensitive,
    /// the person acted in it since it was offered the selection -- by a
    /// key, where its terms narrow the act to one ([`SecretTerms::key_only`]);
    /// withheld where only that act is missing; else inert.
    pub(crate) fn serves(
        &mut self,
        source: &Source<P::Source>,
        client: &ClientId,
        offered: Option<&ClientId>,
    ) -> Answer {
        let reached = if self.key_only {
            self.since.keyed
        } else {
            self.since.acted
        };
        if !(self.is(source) && offered == Some(client) && self.reaches(client)) {
            Answer::Inert
        } else if self.is_sensitive() && !reached {
            let first = !std::mem::replace(&mut self.since.withheld, true);
            Answer::Withheld { first }
        } else {
            Answer::Forwarded
        }
    }

    /// Whether a data-control offer of `source` is still answered: `source`
    /// is the selection, and it is not marked sensitive.
    fn serves_control(&self, source: &Source<P::Source>) -> bool {
        self.is(source) && !self.is_sensitive()
    }

    /// `client` asks for `source`, or none, to be the selection, for its
    /// input of `serial`, as the compositor `judged` it; `offered` is the
    /// client with the focus, and `latest` the newest serial handed out.
    /// Set only for the client with the focus, by a serial handed out, no
    /// older than the selection's own and not spent by a secret that ended
    /// ([`Self::end_secret`]); a source refused is told so
    /// ([`Protocol::refused`]), unless it is the selection already, which
    /// stays.
    pub(crate) fn request(
        &mut self,
        client: &ClientId,
        source: Option<P::Source>,
        (serial, latest): (Serial, Serial),
        judged: Judged,
        offered: Option<&ClientId>,
    ) {
        let source = source.map(Source::Own);
        let focused = offered == Some(client);
        let handed_out = latest.is_no_older_than(serial);
        let in_order = self
            .serial
            .is_none_or(|current| serial.is_no_older_than(current));
        let unspent = self.ended_serial != Some(serial);
        if !(judged.granted && focused && handed_out && in_order && unspent) {
            if let Some(refused) = source.filter(|refused| !self.is(refused)) {
                self::refused::<P>(&refused);
            }
            return;
        }
        self.serial = Some(serial);
        self.set(
            source,
            judged.from_sensitive_field,
            (judged.at_us, judged.terms),
            offered,
        );
    }

    /// The clipboard history asks for its data-control `source`, or none,
    /// to be the selection; `granted` is the serial the compositor sets it
    /// at, a new one, or none where it refuses; `offered` is the client
    /// with the focus. Data-control names no serial, so the selection takes
    /// the one granted, as wlroots takes the display's next: a client's
    /// request of a serial handed out before it -- the copy the history's
    /// choice replaced, sent again or late -- is never applied after it. A
    /// source refused is told `cancelled`. `at_us` is the compositor's
    /// time of the request; the history's source, never a copy of a
    /// secret, is kept by [`SecretTerms::DEFAULT`] where it offers the mark.
    fn control(
        &mut self,
        source: Option<ExtDataControlSourceV1>,
        (granted, at_us): (Option<Serial>, i64),
        offered: Option<&ClientId>,
    ) {
        let source = source.map(Source::Control);
        let Some(serial) = granted else {
            if let Some(refused) = source.filter(|refused| !self.is(refused)) {
                self::refused::<P>(&refused);
            }
            return;
        };
        self.serial = Some(serial);
        self.set(source, false, (at_us, SecretTerms::DEFAULT), offered);
    }

    /// `source`, or none, made the selection: the one it replaces told
    /// `cancelled`, as is the stand-in of the one replaced, and the change
    /// told to the client with the focus, `offered`, and to the clipboard
    /// history. A source set again keeps the mark it was set with: a copy
    /// from a sensitive field stays sensitive, whatever field it is set
    /// again from -- and a stand-in of a selection set again from a
    /// sensitive field ends, as the history may keep nothing of it. A
    /// selection replaced takes its end as a secret and its gate with it;
    /// one set again keeps the end it had, and one that becomes sensitive
    /// now, at `at_us`, ends as its `terms` have it ([`Self::settle_end`]).
    fn set(
        &mut self,
        source: Option<Source<P::Source>>,
        from_sensitive_field: bool,
        at: (i64, SecretTerms),
        offered: Option<&ClientId>,
    ) {
        let again = self.source.is_some() && self.source == source;
        if !again || from_sensitive_field {
            self.end_stand_in();
        }
        if let Some(old) = &self.source
            && !again
        {
            self::cancelled::<P>(old);
        }
        if !again {
            self.secret_end_us = None;
            self.key_only = false;
        }
        self.from_sensitive_field = from_sensitive_field || (again && self.from_sensitive_field);
        self.source = source;
        self.settle_end(at);
        self.changed(offered);
    }

    /// The end of the selection as a secret, as it is now, with its `terms`
    /// at `at_us`: none where it is not marked sensitive; where it is, the
    /// end it has or the one its terms give from `at_us`, whichever comes
    /// first -- it is never moved later, so a secret set again or marked
    /// again ends when it first would, and terms that shorten it, asked
    /// late, still do. Its gate narrows where its terms narrow it, and
    /// never widens until it is replaced.
    fn settle_end(&mut self, (at_us, terms): (i64, SecretTerms)) {
        if self.is_sensitive() {
            let terms = terms.bounded();
            let end_us = at_us.saturating_add(terms.kept_us);
            self.secret_end_us = Some(self.secret_end_us.map_or(end_us, |held| held.min(end_us)));
            self.key_only |= terms.key_only;
        } else {
            self.secret_end_us = None;
            self.key_only = false;
        }
    }

    /// The selection unset where it is a secret whose end is `now_us` or
    /// before ([`Self::unset`]), and the serial it was set with spent
    /// ([`Self::request`]); whether one was.
    fn end_secret(&mut self, now_us: i64, offered: Option<&ClientId>) -> bool {
        if self.secret_end_us.is_none_or(|end_us| end_us > now_us) {
            return false;
        }
        let held = self.source.is_some();
        self.unset(offered);
        self.ended_serial = self.serial;
        held
    }

    /// `source` offered [`SECRET_MARK`], once it was made the selection,
    /// at a time and with terms `at`: where it is still the selection, its
    /// stand-in ends and the clipboard history is told it anew -- none now
    /// -- so that it lets go of what it was told and of what it read; and
    /// it ends as its terms have it from when it became sensitive, now
    /// where it was not before ([`Self::settle_end`]). A selection that
    /// becomes a secret now is offered anew as one ([`Self::offered_anew`]):
    /// an act of the person's before the mark counts for none of it.
    fn marked(&mut self, source: &Source<P::Source>, at: (i64, SecretTerms)) {
        if self.is(source) {
            self.end_stand_in();
            for device in &self.controls {
                self.announce_on(device);
            }
            if self.secret_end_us.is_none() {
                self.offered_anew();
            }
            self.settle_end(at);
        }
    }

    /// `stand_in` given by the clipboard history for the selection whose
    /// source is `kept`, the source of the offer it read: kept where `kept`
    /// is still the selection and the selection is not marked sensitive --
    /// any stand-in given before told `cancelled` --, else told `cancelled`
    /// at once.
    fn keep(&mut self, kept: &Source<P::Source>, stand_in: StandIn) {
        if self.is(kept) && !self.is_sensitive() {
            self.end_stand_in();
            self.stand_in = Some(stand_in);
        } else {
            stand_in.source.cancelled();
        }
    }

    /// The stand-in, where there is one, told `cancelled` and let go.
    fn end_stand_in(&mut self) {
        if let Some(stand_in) = self.stand_in.take() {
            stand_in.source.cancelled();
        }
    }

    /// The stand-in let go where it is `source`, which went.
    fn forget_stand_in(&mut self, source: &ExtDataControlSourceV1) {
        if self
            .stand_in
            .as_ref()
            .is_some_and(|stand_in| stand_in.source == *source)
        {
            self.stand_in = None;
        }
    }

    /// The stand-in ended where it was given through `history`, which is
    /// destroyed: no stand-in is made the selection with nothing to tell
    /// `kept` on.
    fn end_stand_in_of(&mut self, history: &AtomosClipboardHistoryV1) {
        if self
            .stand_in
            .as_ref()
            .is_some_and(|stand_in| stand_in.history == *history)
        {
            self.end_stand_in();
        }
    }

    /// The selection unset, whoever set it: its source told `cancelled`,
    /// every offer of it inert from now on ([`Self::serves`] answers no for
    /// a source that is not the selection), and the client with the focus,
    /// `offered`, and the clipboard history told there is none. Nothing
    /// where there is no selection. The serial it was set with is kept: a
    /// request older than it is still never applied after it. Its end as a
    /// secret, its gate and the field it was set from go with it.
    fn unset(&mut self, offered: Option<&ClientId>) {
        self.end_stand_in();
        self.secret_end_us = None;
        self.key_only = false;
        self.from_sensitive_field = false;
        if let Some(source) = self.source.take() {
            self::cancelled::<P>(&source);
            self.changed(offered);
        }
    }

    /// `source` went, at `at_us`: where it was the selection, its stand-in
    /// is made the selection, at the selection's serial -- told `kept`
    /// first --, or where there is none, there is no selection; the client
    /// with the focus, `offered`, and the clipboard history are told which.
    /// The end as a secret, its gate and the field it was set from go with
    /// the source; the stand-in, the history's and set from no field, has
    /// an end of its own, from now, where it offers the mark itself.
    pub(crate) fn source_gone(
        &mut self,
        source: &Source<P::Source>,
        at_us: i64,
        offered: Option<&ClientId>,
    ) {
        if self.is(source) {
            self.source = self
                .stand_in
                .take()
                .filter(|stand_in| stand_in.source.is_alive())
                .map(|stand_in| {
                    stand_in.history.kept(&stand_in.source);
                    Source::Control(stand_in.source)
                });
            self.secret_end_us = None;
            self.key_only = false;
            self.from_sensitive_field = false;
            self.settle_end((at_us, SecretTerms::DEFAULT));
            self.changed(offered);
        }
    }

    /// The selection changed: told on every device of the client with the
    /// focus, `offered`, and on every data-control device. The offer is a
    /// new one ([`Self::offered_anew`]).
    fn changed(&mut self, offered: Option<&ClientId>) {
        self.offered_anew();
        self.offer_to(offered);
        for device in &self.controls {
            self.announce_on(device);
        }
    }

    /// The selection offered anew -- it changed, or the focus moved to
    /// another client: no act of the person's has reached the client it is
    /// offered to since, and no read of it was withheld from it yet.
    fn offered_anew(&mut self) {
        self.since = SinceOffered::default();
    }

    /// `act` of the person's told to the client the selection is offered
    /// to.
    fn acted(&mut self, act: Act) {
        self.since.acted = true;
        self.since.keyed |= act == Act::Key;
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
    /// or none -- where there is none, or it does not reach the device's
    /// client ([`Self::reaches`]).
    fn offer_on(&self, device: &P::Device) {
        let offer = self
            .source
            .as_ref()
            .filter(|_| {
                device
                    .client()
                    .is_some_and(|client| self.reaches(&client.id()))
            })
            .and_then(|source| P::introduce(device, source));
        P::selection(device, offer.as_ref());
    }

    /// The selection as the clipboard history is told it on its
    /// data-control `device`: an offer of its source, or none where there is
    /// none or it is marked sensitive -- the history cannot keep what it is
    /// never given (decision 0303, item 7).
    fn announce_on(&self, device: &ExtDataControlDeviceV1) {
        let offer = self
            .source
            .as_ref()
            .filter(|_| !self.is_sensitive())
            .and_then(|source| data_control::introduce(device, P::held(source)));
        P::control_selection(device, offer.as_ref());
    }

    /// Every device let go: the seat goes.
    fn clear(&mut self) {
        self.devices.clear();
        self.controls.clear();
        self.source = None;
        self.from_sensitive_field = false;
        self.secret_end_us = None;
        self.ended_serial = None;
        self.key_only = false;
        self.offered_anew();
        self.stand_in = None;
    }
}

/// Whether `resource` is one of `client`'s.
fn is_of(resource: &impl Resource, client: &ClientId) -> bool {
    resource.client().is_some_and(|its| its.id() == *client)
}

/// What a seat holds of data passed between clients: the two selections,
/// the client they are offered to, and a drag going on.
#[derive(Debug)]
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
    /// The data-control devices each client holds, against
    /// [`quota::DATA_DEVICES`].
    controls: Count,
}

impl Default for Selections {
    fn default() -> Self {
        Self {
            clipboard: Selection::default(),
            primary: Selection::default(),
            offered: None,
            drag: None,
            controls: Count::new(
                quota::DATA_DEVICES,
                "data-control devices of one client on a seat",
            ),
        }
    }
}

impl Selections {
    /// A ticket for one more device of `client`'s of the protocol `P`: one
    /// where it holds fewer than [`quota::DATA_DEVICES`] of them, each told
    /// of every selection its client is offered, and of every drag over
    /// its surfaces; else the count to refuse the device by.
    pub(crate) fn device_ticket<P: Protocol>(
        &mut self,
        client: &ClientId,
    ) -> Result<Ticket, Count> {
        let count = &P::of(self).count;
        count.take(client).ok_or_else(|| count.clone())
    }

    /// A device of the protocol `P`, `device`, counted by `ticket`
    /// ([`Selections::device_ticket`]), kept for the selection of its
    /// protocol, and offered it at once where its client has the focus.
    pub(crate) fn add_device<P: Protocol>(&mut self, device: P::Device, ticket: Ticket) {
        let offered = self.offered.clone();
        P::of(self).add_device(device, ticket, offered.as_ref());
    }

    /// `device` forgotten: destroyed, or its client gone.
    pub(crate) fn remove_device<P: Protocol>(&mut self, device: &P::Device) {
        P::of(self).remove_device(device);
    }

    /// `client` asks for `source`, or none, to be the selection of its
    /// protocol, for its input of `serial`, as the compositor `judged` it;
    /// `latest` is the newest serial handed out. Set as
    /// [`Selection::request`] sets it.
    pub(crate) fn request<P: Protocol>(
        &mut self,
        client: &ClientId,
        source: Option<P::Source>,
        serials: (Serial, Serial),
        judged: Judged,
    ) {
        let offered = self.offered.clone();
        P::of(self).request(client, source, serials, judged, offered.as_ref());
    }

    /// The clipboard history asks for its data-control `source`, or none,
    /// to be the selection of the protocol `P`, at the serial `granted`
    /// gives and that time, or refused where it gives none
    /// ([`SelectionHandler::grants_control`]). Set as [`Selection::control`]
    /// sets it.
    pub(crate) fn control<P: Protocol>(
        &mut self,
        source: Option<ExtDataControlSourceV1>,
        granted: (Option<Serial>, i64),
    ) {
        let offered = self.offered.clone();
        P::of(self).control(source, granted, offered.as_ref());
    }

    /// A ticket for one more data-control device of `client`'s: one where
    /// it holds fewer than [`quota::DATA_DEVICES`] of them on the seat, as
    /// for every other kind of data device, each told every change of
    /// either selection; else the count to refuse the device by.
    pub(crate) fn control_ticket(&self, client: &ClientId) -> Result<Ticket, Count> {
        self.controls
            .take(client)
            .ok_or_else(|| self.controls.clone())
    }

    /// A data-control device, counted by `ticket`
    /// ([`Selections::control_ticket`]), kept, and told both selections at
    /// once.
    pub(crate) fn add_control(&mut self, device: ExtDataControlDeviceV1, ticket: Ticket) {
        let device = Arc::new(Counted::new(device, ticket));
        self.clipboard.add_control(Arc::clone(&device));
        self.primary.add_control(device);
    }

    /// A data-control device forgotten: destroyed, or its client gone.
    pub(crate) fn remove_control(&mut self, device: &ExtDataControlDeviceV1) {
        self.clipboard.remove_control(device);
        self.primary.remove_control(device);
    }

    /// Both selections unset, as [`Selection::unset`] unsets each.
    fn unset(&mut self) {
        let offered = self.offered.clone();
        self.clipboard.unset(offered.as_ref());
        self.primary.unset(offered.as_ref());
    }

    /// `source` went, at `at_us`: where it was the selection of its
    /// protocol, it is as [`Selection::source_gone`] leaves it, and the
    /// client with the focus is told so.
    pub(crate) fn source_gone<P: Protocol>(&mut self, source: &Source<P::Source>, at_us: i64) {
        let offered = self.offered.clone();
        P::of(self).source_gone(source, at_us, offered.as_ref());
    }

    /// How a `receive` on an offer of `source` made to `client` is
    /// answered, as [`Selection::serves`] answers.
    pub(crate) fn serves<P: Protocol>(
        &mut self,
        source: &Source<P::Source>,
        client: &ClientId,
    ) -> Answer {
        let offered = self.offered.clone();
        P::of(self).serves(source, client, offered.as_ref())
    }

    /// `source`, of the protocol `P`, offered [`SECRET_MARK`] at a time
    /// and with terms `at`: told as [`Selection::marked`] tells it.
    pub(crate) fn marked<P: Protocol>(
        &mut self,
        source: &Source<P::Source>,
        at: (i64, SecretTerms),
    ) {
        P::of(self).marked(source, at);
    }

    /// An act of the person's, `act` -- a key, a button or a point of a
    /// touch screen pressed -- told
    /// to `client`: where the
    /// selections are offered to it, each may serve it a sensitive offer
    /// from now on, where its terms take that act ([`Selection::serves`]),
    /// until it is offered anew.
    pub(crate) fn acted(&mut self, client: &ClientId, act: Act) {
        if self.offered.as_ref() == Some(client) {
            self.clipboard.acted(act);
            self.primary.acted(act);
        }
    }

    /// When the next selection marked sensitive is to be unset, where one
    /// is.
    fn secret_deadline(&self) -> Option<i64> {
        self.clipboard
            .secret_end_us
            .into_iter()
            .chain(self.primary.secret_end_us)
            .min()
    }

    /// Each selection marked sensitive whose end is `now_us` or before
    /// unset, as [`Selection::unset`] unsets it: which were.
    fn end_secrets(&mut self, now_us: i64) -> Vec<Kind> {
        let offered = self.offered.clone();
        let mut ended = Vec::new();
        if self.clipboard.end_secret(now_us, offered.as_ref()) {
            ended.push(Kind::Clipboard);
        }
        if self.primary.end_secret(now_us, offered.as_ref()) {
            ended.push(Kind::Primary);
        }
        ended
    }

    /// `stand_in` given for the clipboard whose source is `kept`: kept as
    /// [`Selection::keep`] keeps it. The primary selection has none
    /// (D-20261224-1413-13 keeps what was copied, never what was
    /// selected).
    pub(crate) fn keep(
        &mut self,
        kept: &Source<<Clipboard as Protocol>::Source>,
        stand_in: StandIn,
    ) {
        self.clipboard.keep(kept, stand_in);
    }

    /// The data-control `source`, which went, let go where it stood in for
    /// the clipboard.
    pub(crate) fn forget_stand_in(&mut self, source: &ExtDataControlSourceV1) {
        self.clipboard.forget_stand_in(source);
    }

    /// The stand-in given through `history`, which is destroyed, ended.
    pub(crate) fn end_stand_ins_of(&mut self, history: &AtomosClipboardHistoryV1) {
        self.clipboard.end_stand_in_of(history);
    }

    /// Whether a data-control offer of `source` is still answered, as
    /// [`Selection::serves_control`] answers.
    pub(crate) fn serves_control<P: Protocol>(&mut self, source: &Source<P::Source>) -> bool {
        P::of(self).serves_control(source)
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
        self.clipboard.offered_anew();
        self.primary.offered_anew();
        let client = self.offered.as_ref();
        self.clipboard.offer_to(client);
        self.primary.offer_to(client);
    }

    /// Everything let go: the seat goes. Each data-control device is told
    /// it is `finished`, as the seat it controls is gone.
    pub(crate) fn clear(&mut self) {
        for device in &self.clipboard.controls {
            device.finished();
        }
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

    /// When the next selection marked sensitive is to be unset, on the
    /// compositor's monotonic clock in microseconds
    /// ([`SelectionHandler::monotonic_us`]): [`SECRET_KEPT_US`] after it
    /// became sensitive, or sooner by its [`SecretTerms`]; none where
    /// neither selection is. The compositor's
    /// loop wakes for it and calls [`SeatState::end_secrets`].
    #[must_use]
    pub fn secret_deadline(&self) -> Option<i64> {
        locked(self.inner()).selections.secret_deadline()
    }

    /// Each selection marked sensitive whose end is `now_us` or before
    /// unset, as the lock unsets it ([`SeatState::unset_selections`]): its
    /// source told `cancelled`, every offer of it inert, the client with
    /// the focus and the clipboard history told there is none (the
    /// owner's D-20261227-2253-3: "the system clears them after two
    /// minutes"). Returns which were, for the compositor to say.
    #[must_use = "a secret taken off the seat is the compositor's to say"]
    pub fn end_secrets(&self, now_us: i64) -> Vec<Kind> {
        locked(self.inner()).selections.end_secrets(now_us)
    }
}

/// The client of `surface`, the keyboard's focus, that the selections are
/// offered to: none for none, and none for the lock screen (decision 0303,
/// item 4) and the clipboard history ([`may_be_offered`]).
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

/// A `receive` by `client` of `mime_type` into the receiver's `fd`, on an
/// offer of a selection's `source`, answered as `answer` says: passed on
/// ([`forward`]), as the client's holder's -- its process, or its
/// sandboxed app's instance; withheld, the compositor told the first time
/// an offer ([`SelectionHandler::secret_withheld`]), so that a program
/// asking again and again says it once; or inert. Either way but the
/// first, the descriptor closes unwritten as the request's drops, and the
/// receiver reads the end of the file.
pub(crate) fn receive<P: Protocol>(
    state: &mut impl SelectionHandler,
    client: &Client,
    answer: Answer,
    source: &Source<P::Source>,
    (mime_type, fd): (WireString, BorrowedFd<'_>),
) {
    match answer {
        Answer::Forwarded => forward::<P>(true, &access::holder_of(client), source, mime_type, fd),
        Answer::Withheld { first: true } => state.secret_withheld(client),
        Answer::Withheld { first: false } | Answer::Inert => {}
    }
}

/// A `receive` of `mime_type` into the receiver's `fd`, a client's of
/// `asker` -- its process, or its sandboxed app's instance --, on an
/// offer of `source` that is `live` -- still answered -- passed on: where
/// the source offers the type, its client is asked to `send` into the
/// receiver's descriptor as it is. The compositor's copy closes as the
/// request's descriptor drops, and no byte of the data passes here
/// (R22.37). Of the clipboard, the primary selection and a drag alike:
/// where the source's client has not read what it was passed, the send
/// waits as `asker`'s, of which only so many may wait over all its
/// connections
/// ([`passing::ASKER_PASSES`], and of all askers
/// [`passing::ASKED_PASSES`]); past them it is refused -- the receiver
/// reads the data's end at once, the source is told nothing, and neither
/// client is ended (the coordinator's ruling of 2026-12-31).
pub(crate) fn forward<P: Protocol>(
    live: bool,
    asker: &Holder,
    source: &Source<P::Source>,
    mime_type: WireString,
    fd: BorrowedFd<'_>,
) {
    if !(live && offers::<P>(source, mime_type.as_str())) {
        return;
    }
    // A descriptor: it waits where the source's client holds a message's
    // worth passed it unread (`passing`), its duplicate held by the
    // compositor until then -- or nowhere, where none can be made, as a
    // source whose client never asks.
    let later = || {
        let fd = fd.try_clone_to_owned().ok()?;
        let (source, mime_type) = (source.clone(), mime_type.clone());
        Some(Box::new(move || sent::<P>(&source, mime_type, fd.as_fd())) as passing::Later)
    };
    match passing::asked(source.client(), asker, later) {
        Passed::Now => sent::<P>(source, mime_type, fd),
        // Waiting for the source's client to read, or refused: the
        // request's descriptor closes as it drops.
        Passed::Waits | Passed::Refused => {}
    }
}

/// `source` asked to `send` its data of `mime_type` into `fd`.
fn sent<P: Protocol>(source: &Source<P::Source>, mime_type: WireString, fd: BorrowedFd<'_>) {
    match source {
        Source::Own(source) => P::send(source, mime_type, fd),
        Source::Control(source) => source.send(mime_type, fd),
    }
}

/// How a `receive` on an offer of `source`, a selection's of the protocol
/// `P` made to `client` on the seat `seat`, is answered: inert where the
/// source or the seat is gone, else as the seat's selection answers it
/// ([`Selection::serves`]).
pub(crate) fn still_offered<P: Protocol>(
    seat: &Weak<Mutex<Inner>>,
    source: &Source<P::Source>,
    client: &ClientId,
) -> Answer {
    seat.upgrade()
        .filter(|_| source.is_alive())
        .map_or(Answer::Inert, |seat| {
            locked(&seat).selections.serves::<P>(source, client)
        })
}

/// Whether `client` may be made an offer, of a selection or a drag: any
/// but the lock screen (decision 0303, item 4) and the clipboard history,
/// which is told the selections by data-control alone, where one marked
/// sensitive is told as none (item 7) -- offered them on its window's
/// devices, it would be offered a secret whenever its window had the
/// keyboard.
pub(crate) fn may_be_offered(client: &atomos_wayland_server::Client) -> bool {
    !matches!(
        access::role_of(client),
        Some(ShellRole::Lock | ShellRole::ClipboardHistory)
    )
}

/// What a source of either selection carries: the mime types its client
/// offered, and the seat it was used on, which is told when it goes.
#[derive(Debug, Default)]
pub(crate) struct Offered {
    /// The mime types, in the order they were offered, each once, kept
    /// counted against the client's [`quota::RETAINED_BYTES`] from the
    /// first.
    mime_types: Option<Kept<Vec<WireString>>>,
    /// The seat the source was made a selection or a drag of.
    pub(crate) seat: Option<Weak<Mutex<Inner>>>,
}

/// `source`, `client`'s of the protocol `P` used on `seat`, offered
/// [`SECRET_MARK`] now: the seat's selection of `P` is told it is marked
/// ([`Selections::marked`]), at the compositor's time and with the terms
/// it gives the source's offer ([`SelectionHandler::secret_terms`]).
pub(crate) fn mark_offered<P: Protocol>(
    state: &impl SelectionHandler,
    client: &Client,
    seat: Option<&Weak<Mutex<Inner>>>,
    source: &P::Source,
) {
    if let Some(seat) = seat.and_then(Weak::upgrade) {
        let at = (
            state.monotonic_us(),
            state.secret_terms(&client.id(), &P::mime_types(source)),
        );
        locked(&seat)
            .selections
            .marked::<P>(&Source::Own(source.clone()), at);
    }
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
        if self.types().contains(&mime_type) {
            return true;
        }
        if self.types().len() >= quota::MIME_TYPES {
            exhausted(
                client,
                handle,
                &format!("a data source may offer {} mime types", quota::MIME_TYPES),
            );
            return false;
        }
        // Counted with the type in it; past the bound, the client is
        // ended.
        if let Some(kept) = &mut self.mime_types {
            return kept.change(client, handle, |held| held.push(mime_type));
        }
        self.mime_types = retained.keep(client, handle, vec![mime_type]);
        self.mime_types.is_some()
    }

    /// The mime types, in the order they were offered, each once.
    pub(crate) fn types(&self) -> &[WireString] {
        self.mime_types.as_deref().map_or(&[], Vec::as_slice)
    }

    /// Whether `mime_type` is one the source offered: what a `receive` may
    /// ask it for.
    pub(crate) fn holds(&self, mime_type: &str) -> bool {
        self.types().iter().any(|held| held.as_str() == mime_type)
    }
}
