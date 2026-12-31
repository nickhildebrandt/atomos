// SPDX-License-Identifier: GPL-3.0-or-later

//! Copy and paste and drag and drop between programs: what the desktop
//! decides of them -- which input a selection or a drag may be asked for
//! with, where a drag goes, and its icon drawn at the pointer. The
//! protocol, and the rule that a selection goes to the client with the
//! keyboard's focus alone and is never held here, are `atomos-wayland`'s
//! (`selection`, `data_device`, `primary_selection`).
//!
//! **A selection is granted for the client's own input**, as Mutter's
//! `meta_wayland_seat_get_grab_info` grants a grab: the request's serial
//! must be no older than the last press of a key or a button its client was
//! told of -- GTK names the newest of its key and press serials, a key's
//! release included, so the serial of a later event of the same input is
//! taken too -- and that press is forgotten as soon as the focus goes to
//! another client, the compositor holds the keyboard, or the session
//! leaves the front of its seat (`focus`). A client that copies on its own,
//! with no input of the person's, copies nothing.
//!
//! **Nothing is set or dragged while the session is locked** (decision
//! 0303, item 3), so that the seat holds no selection from the lock's
//! engagement -- which unsets both and forgets the last press (`lock`) --
//! until the person copies again after the unlock. A selection is set only
//! by the client offered the selections, and while locked that is none:
//! the keyboard is the lock screen's, which is never offered one
//! (`atomos_wayland::selection`), or nobody's; every request is refused,
//! its source told `cancelled` (a `wl_data_source` from version 3). A drag is granted for nothing while locked,
//! the lock screen's own press on its own surface included.
//!
//! **The clipboard history is never told a sensitive copy** (decision 0303,
//! item 7): a copy made while the field that takes text is sensitive -- as
//! its text input says (`TextState::is_sensitive`) -- is told to it as
//! none, and so is one whose source offers `x-kde-passwordManagerHint`; the
//! app with the keyboard is offered both. Nothing the history asks for is
//! set while the session is locked (decision 0303, item 3; data-control
//! names no serial, so the lock alone decides).
//!
//! **A copied secret ends here, once for every program**
//! (D-20261227-2253-3): the seat unsets a selection marked sensitive two
//! minutes after it became sensitive, and the loop wakes for it at the
//! seat's deadline (`Desktop::deadline`, `Desktop::advance`); a primary
//! selection made in a sensitive field is offered to its own client alone;
//! and a program reads a secret only once a key, a button or an input
//! method's text of the person's reached it since it was offered the
//! copy (`atomos_wayland::selection`). Each end and each read withheld is
//! said.
//!
//! **A drag is granted for the press of a button still held** that began
//! the pointer's implicit grab on the origin's window, as a window's move
//! is (`pointer`). From then on the pointer is the drag's: the surface that
//! had the pointer is told it left, the drag goes to the surface under the
//! pointer, whatever its client -- no implicit grab holds it -- and the
//! buttons reach no client until the last is let go, which drops the drag.
//! The session locked or away cancels it (`pointer`). Its icon, a surface
//! of the dragging client, is drawn above every window with its corner at
//! the pointer's point, moved as its client offsets it
//! (`wl_surface.offset`, `attach`'s delta).

use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_DRAG_ENDED, COMPOSITOR_DRAG_REFUSED, COMPOSITOR_DRAG_STARTED,
    COMPOSITOR_SECRET_ENDED, COMPOSITOR_SECRET_WITHHELD,
};
use atomos_wayland::access::{self, ClientAccess};
use atomos_wayland::data_device::{DataDeviceHandler, Dropped};
use atomos_wayland::geometry::{Logical, Point};
use atomos_wayland::selection::{Kind, SelectionHandler};
use atomos_wayland::serial::Serial;
use atomos_wayland::text_input::TextInputData;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, ClientId, Resource as _};

use super::pointer::root_of;
use super::{Changed, Desktop, copies};
use crate::shell::grant;

impl SelectionHandler for Desktop {
    fn grants_selection(&self, client: &ClientId, serial: Serial) -> bool {
        self.pressed
            .as_ref()
            .is_some_and(|press| press.client == *client && serial.is_no_older_than(press.serial))
    }

    /// The field that takes text -- the enabled text input of the surface
    /// with the keyboard's focus -- is `client`'s, and sensitive in the one
    /// sense atomos has (`TextState::is_sensitive`, decisions 0222 and
    /// 0303).
    fn copies_from_sensitive_field(&self, client: &ClientId) -> bool {
        self.text_input.active().is_some_and(|input| {
            input.client().is_some_and(|its| its.id() == *client)
                && input
                    .data::<TextInputData>()
                    .is_some_and(|data| data.current().is_sensitive())
        })
    }

    fn grants_control(&self) -> bool {
        !self.is_locked()
    }

    /// As the desktop's `copies` module tells `client` by its access and the process
    /// that connected it, placed in the compositor's own user's manager: the
    /// person's.
    fn stands_in_for(&self, client: &Client) -> bool {
        let access = client.get_data::<ClientAccess>();
        copies::outlive(
            &access::access_of(client),
            access.and_then(ClientAccess::process),
            atomos_syscall::process::getuid().as_raw(),
            Path::new(grant::PROCESSES),
        )
    }

    /// The time of the dispatch under way: what xdg-activation's tokens
    /// are aged by too.
    fn monotonic_us(&self) -> i64 {
        self.dispatched_us
    }

    /// Said, naming the program as every line names a client.
    fn secret_withheld(&mut self, client: &Client) {
        let named = self.named_client(&client.id());
        self.said.push((
            Priority::Info,
            &COMPOSITOR_SECRET_WITHHELD,
            format!(
                "{named} asked to read a copied secret before a key, a button or an input \
                 method's text of the person's reached it: it read nothing"
            ),
        ));
    }
}

impl DataDeviceHandler for Desktop {
    /// The origin is an object of the asking client's -- a request names
    /// none of another's -- so the press's client checked against the
    /// origin's is checked against the asking client.
    fn grants_drag(&self, _client: &ClientId, origin: &WlSurface, serial: Serial) -> bool {
        let grabbed = self
            .pointer
            .implicit
            .as_ref()
            .is_some_and(|grabbed| root_of(grabbed) == root_of(origin));
        !self.is_locked() && grabbed && self.grants(origin, serial)
    }

    /// Said, with what a person debugging a toolkit needs to tell why: the
    /// serial named, the last press of a button, the buttons held, whether
    /// the pointer's grab is on the origin's window, and whether the
    /// session is locked.
    fn drag_refused(&mut self, origin: &WlSurface, serial: Serial) {
        let pressed = self
            .pressed
            .as_ref()
            .filter(|press| press.button)
            .map_or_else(
                || "none".to_owned(),
                |press| u32::from(press.serial).to_string(),
            );
        let grabbed = self
            .pointer
            .implicit
            .as_ref()
            .is_some_and(|grabbed| root_of(grabbed) == root_of(origin));
        self.said.push((
            Priority::Info,
            &COMPOSITOR_DRAG_REFUSED,
            format!(
                "a drag was refused: it named the serial {}, the last press of a button was {pressed}, \
                 {} button(s) are held, and the pointer's grab is {}on its window{}",
                u32::from(serial),
                self.pointer.buttons.len(),
                if grabbed { "" } else { "not " },
                if self.is_locked() {
                    "; the session is locked"
                } else {
                    ""
                }
            ),
        ));
    }

    fn drag_started(&mut self) {
        self.said.push((
            Priority::Info,
            &COMPOSITOR_DRAG_STARTED,
            "a drag began".to_owned(),
        ));
        self.pointer.implicit = None;
        self.pointer.focus = None;
        self.pointer.drag_icon_offset = Point::default();
        self.seat.set_pointer_focus(None, 0);
        self.pointer.stale = true;
        self.changed = Changed::Places;
    }

    fn drag_ended(&mut self) {
        self.said.push((
            Priority::Info,
            &COMPOSITOR_DRAG_ENDED,
            "a drag ended: its source went".to_owned(),
        ));
        // The buttons still held were the drag's: their releases reach no
        // client.
        self.pointer.swallowed.clone_from(&self.pointer.buttons);
        self.pointer.stale = true;
        self.changed = Changed::Places;
    }
}

impl Desktop {
    /// When the next copied secret is to be taken off the seat, where one
    /// is on it.
    pub(super) fn secret_deadline(&self) -> Option<i64> {
        self.seat.secret_deadline()
    }

    /// Each copied secret whose time is up at `now_us` taken off the seat,
    /// as the lock takes every selection off it, and said.
    pub(super) fn end_secrets(&mut self, now_us: i64) {
        for kind in self.seat.end_secrets(now_us) {
            let which = match kind {
                Kind::Clipboard => "the clipboard",
                Kind::Primary => "the primary selection",
            };
            self.said.push((
                Priority::Info,
                &COMPOSITOR_SECRET_ENDED,
                format!("a copied secret was taken off {which}, its time there up"),
            ));
        }
    }

    /// The drag let go, as it `ended`: said.
    pub(super) fn drag_let_go(&mut self, ended: Dropped) {
        let how = match ended {
            Dropped::Dropped => "dropped",
            Dropped::Nowhere => "cancelled, let go over no window",
            Dropped::Refused => "cancelled, its target took no type or no action",
        };
        self.said.push((
            Priority::Info,
            &COMPOSITOR_DRAG_ENDED,
            format!("a drag was {how}"),
        ));
    }

    /// The drag's icon and where its corner goes, where a drag shows one:
    /// at the pointer's point, moved by what its client offset it by.
    pub(super) fn drag_icon(&self) -> Option<(WlSurface, Point<Logical>)> {
        let icon = self.seat.drag_icon()?;
        let (x, y) = self.pointer_position();
        let at = Point::<Logical>::new(
            super::pointer::whole(x).saturating_add(self.pointer.drag_icon_offset.x),
            super::pointer::whole(y).saturating_add(self.pointer.drag_icon_offset.y),
        );
        Some((icon, at))
    }

    /// The drag's icon `surface` committed, moving its buffer by `delta`:
    /// the icon moves with it, from where its corner was.
    pub(super) fn drag_icon_committed(
        &mut self,
        surface: &WlSurface,
        delta: Option<Point<Logical>>,
    ) {
        if self.seat.drag_icon().as_ref() != Some(surface) {
            return;
        }
        if let Some(delta) = delta {
            self.pointer.drag_icon_offset = self.pointer.drag_icon_offset.offset(delta);
        }
        self.changed = Changed::Places;
    }

    /// The drag follows the pointer at `time`: the surface under it. No
    /// drag goes on while the session is away from the front of its seat:
    /// going away cancels it ([`Desktop::set_in_front`]), and away no press
    /// grants one.
    pub(super) fn drag_follows(&mut self, time: u32) {
        let (x, y) = self.pointer_position();
        let target = self.pick(x, y);
        self.seat.drag_to(
            target.as_ref().map(|(surface, x, y)| (surface, *x, *y)),
            time,
        );
    }
}
