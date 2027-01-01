// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the seat's devices brought, read and handed on: where a turn of the
//! loop reads them ([`Session::read_devices`]), and where a change of the
//! session asks them first -- to let go of them or to resume them -- and
//! then reads what that queued.

use super::{Error, Screen, Session, screen_space};
use crate::input::{self, Devices};

impl<S: Screen> Session<S> {
    /// Reads what the seat's devices brought, where the session has a
    /// seat, and hands it on; what their reader said of them since it was
    /// last read -- a device found, or refused -- is said in its turn.
    ///
    /// # Errors
    ///
    /// When the devices' events cannot be read.
    pub fn read_devices(&mut self, now_us: i64) -> Result<(), Error> {
        self.ask_devices(now_us, |_| Ok(()))
    }

    /// Asks the seat's devices `ask`, where the session has a seat, then
    /// reads what they brought -- what the asking queued among it -- and
    /// hands it on; what their reader said of them meanwhile is said in its
    /// turn.
    pub(super) fn ask_devices(
        &mut self,
        now_us: i64,
        ask: impl FnOnce(&mut dyn Devices) -> Result<(), input::Error>,
    ) -> Result<(), Error> {
        // An absolute pointer -- a tablet, a virtual machine's -- spans
        // every monitor, as Mutter maps one to the whole stage, whose
        // corner is the logical space's origin (`laid_out`).
        let size = screen_space(&self.heads).size;
        let Some(seat) = &mut self.seat else {
            return Ok(());
        };
        let length = |value: i32| u32::try_from(value).unwrap_or_default();
        let events = ask(seat.devices.as_mut())
            .and_then(|()| seat.devices.events(length(size.width), length(size.height)));
        self.said.append(&mut seat.devices.take_said());
        // A tablet plugged is known before any of its events is read.
        let plugged = seat.devices.take_plugged();
        if !plugged.is_empty() {
            for plugged in plugged {
                self.desktop.tablet_plugged(plugged);
            }
            self.flush();
        }
        let events = events?;
        self.count_read(&events);
        for event in events {
            self.input(event, now_us);
        }
        Ok(())
    }
}
