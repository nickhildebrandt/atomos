// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `atomos_clipboard_history_v1`: the clipboard history's keeping of what
//! was copied after the program that copied it has closed
//! (D-20261224-1413-13, roadmap M22.161), without the compositor holding
//! a byte of it (R22.37).
//!
//! On Wayland a selection is a source of the program that copied, and
//! goes with it. The history reads each selection it is told through its
//! data-control device ([`crate::data_control`]) and gives the compositor
//! a data-control source of its own that offers what it read as the
//! selection's stand-in (`keep`); [`crate::selection`] makes the stand-in
//! the selection in the step in which the selection's source goes, and
//! ends it at every other change. GNOME's compositor keeps the text itself
//! and sets it as the clipboard once its owner goes (Mutter's clipboard
//! manager); here the history keeps it, and the compositor's part is the
//! one step that makes it the selection, so that no client is told the
//! clipboard is empty in between and no copy made meanwhile can be
//! replaced by a restore that comes too late -- the race of a history that
//! sets its copy again only once it is told the selection is gone.
//!
//! What holds, by construction:
//!
//! - **The clipboard history's role alone sees the global**
//!   ([`Privilege::ClipboardHistory`], `access::ROLES`), as every
//!   privileged global; a bind by a guessed name ends the client
//!   (`access`).
//! - **A stand-in is kept only for the selection its offer is of, as it is
//!   when the request arrives, and never for one marked sensitive**: an
//!   offer of a selection replaced since, or marked since, keeps nothing,
//!   and the source is told `cancelled` at once.
//! - **A source is given once**, to `keep` or to a data-control
//!   `set_selection` or `set_primary_selection` (`used_source`), and offers
//!   no type after it (data-control's `invalid_offer`), so that what a
//!   stand-in offers is fixed when it is kept.
//! - **No stand-in outlives its object**: destroying the history's object
//!   ends each stand-in given through it, so that `kept` always has an
//!   object to be told on.

use std::sync::{Mutex, Weak};

use atomos_wayland_protocols::atomos_clipboard_history::server::atomos_clipboard_history_v1::{
    self, AtomosClipboardHistoryV1,
};
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_offer_v1::ExtDataControlOfferV1;
use atomos_wayland_protocols::ext_data_control::server::ext_data_control_source_v1::ExtDataControlSourceV1;
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, GlobalId, New, Resource,
    Taken,
};

use crate::access::{Privilege, permits};
use crate::data_control::{ControlOfferData, ControlSourceData, Held};
use crate::locking::locked;
use crate::seat::Inner;
use crate::selection::{SelectionHandler, StandIn};

/// The version of `atomos_clipboard_history_v1` served: 1, its only one.
pub const CLIPBOARD_HISTORY_VERSION: u32 = 1;

/// The `atomos_clipboard_history_v1` global.
#[derive(Debug)]
pub struct ClipboardHistoryState {
    global: GlobalId,
}

impl ClipboardHistoryState {
    /// The global, made on `display`, seen by the clipboard history's role
    /// alone.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<AtomosClipboardHistoryV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, AtomosClipboardHistoryV1, ()>(CLIPBOARD_HISTORY_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What an `atomos_clipboard_history_v1` carries: each seat a stand-in was
/// given on through it, whose stand-ins end when it is destroyed.
#[derive(Debug, Default)]
pub struct HistoryData {
    seats: Mutex<Vec<Weak<Mutex<Inner>>>>,
}

impl HistoryData {
    /// `seat` noted as one a stand-in was given on, once.
    fn note(&self, seat: &Weak<Mutex<Inner>>) {
        let mut seats = locked(&self.seats);
        if !seats.iter().any(|held| held.ptr_eq(seat)) {
            seats.push(seat.clone());
        }
    }
}

impl<D> GlobalDispatch<AtomosClipboardHistoryV1, (), D> for ClipboardHistoryState
where
    D: GlobalDispatch<AtomosClipboardHistoryV1, ()>
        + Dispatch<AtomosClipboardHistoryV1, HistoryData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<AtomosClipboardHistoryV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, HistoryData::default()).1
    }

    fn can_view(client: Client, _global_data: &()) -> bool {
        permits(&client, Privilege::ClipboardHistory)
    }
}

impl<D> Dispatch<AtomosClipboardHistoryV1, HistoryData, D> for ClipboardHistoryState
where
    D: Dispatch<AtomosClipboardHistoryV1, HistoryData> + SelectionHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        history: &AtomosClipboardHistoryV1,
        request: atomos_clipboard_history_v1::Request,
        data: &HistoryData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let atomos_clipboard_history_v1::Request::Keep { offer, source } = request else {
            // Destroy, the destructor: its stand-ins end as it is destroyed.
            return;
        };
        keep(state, history, data, &offer, source);
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        history: &AtomosClipboardHistoryV1,
        data: &HistoryData,
    ) {
        let seats = std::mem::take(&mut *locked(&data.seats));
        for seat in seats.iter().filter_map(Weak::upgrade) {
            locked(&seat).selections.end_stand_ins_of(history);
        }
    }
}

/// `source` given through `history` to stand in for the selection `offer`
/// is of, as `state` judges the program that copied. Objects of their
/// interfaces are this crate's alone, each made with its data: one
/// without is none of a seat's, and keeps nothing. Nor does an offer whose
/// seat is gone; the seat's global holds the seat for as long as the
/// display is, so that is none while requests are dispatched. `None` where
/// nothing was kept and nothing told.
fn keep(
    state: &impl SelectionHandler,
    history: &AtomosClipboardHistoryV1,
    data: &HistoryData,
    offer: &ExtDataControlOfferV1,
    source: ExtDataControlSourceV1,
) -> Option<()> {
    let offered = offer.data::<ControlOfferData>()?;
    let given = source.data::<ControlSourceData>()?;
    if !given.used_on(offered.seat.clone()) {
        history.post_error(
            atomos_clipboard_history_v1::Error::UsedSource,
            "a data-control source is given to keep, or set as a selection, once",
        );
        return Some(());
    }
    let seat = offered.seat.upgrade()?;
    // The clipboard alone is stood in for (D-20261224-1413-13), and only a
    // copy of a program whose copies the compositor lets outlive it.
    let kept = match &offered.held {
        Held::Clipboard(kept) if kept.client().is_some_and(|its| state.stands_in_for(&its)) => kept,
        Held::Clipboard(_) | Held::Primary(_) => {
            source.cancelled();
            return Some(());
        }
    };
    data.note(&offered.seat);
    let stand_in = StandIn {
        source,
        history: history.clone(),
    };
    locked(&seat).selections.keep(kept, stand_in);
    Some(())
}

/// Delegates `atomos_clipboard_history_v1` to [`ClipboardHistoryState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_clipboard_history {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::atomos_clipboard_history::server::atomos_clipboard_history_v1::AtomosClipboardHistoryV1: ()] => $crate::clipboard_history::ClipboardHistoryState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::atomos_clipboard_history::server::atomos_clipboard_history_v1::AtomosClipboardHistoryV1: $crate::clipboard_history::HistoryData] => $crate::clipboard_history::ClipboardHistoryState);
    };
}
