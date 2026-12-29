// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The seat a session on a screen has: its session in logind, which opens
//! the devices, and its input devices read through it.

use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::Rc;

use super::Error;
use crate::input::Devices;
use crate::input::libinput::Context;
use crate::input::reader::Reader;
use crate::logind::{DeviceNumber, Logind};

/// The seat a session on a screen has: its session in logind, and the
/// devices read through it.
#[derive(Debug)]
pub struct Seat {
    /// The session in logind, shared with the devices, which it opens.
    pub(super) logind: Rc<RefCell<Logind>>,
    /// The devices.
    pub(super) devices: Box<dyn Devices>,
}

impl Seat {
    /// The seat of the session `logind` controls, its input devices read
    /// through libinput on a thread of their own ([`Reader`]), each opened
    /// by `logind` as that thread asks.
    ///
    /// # Errors
    ///
    /// When libinput cannot take the seat, or its thread cannot start or
    /// does not answer.
    pub fn new(logind: Logind) -> Result<Self, Error> {
        let seat = logind.seat().to_owned();
        let logind = Rc::new(RefCell::new(logind));
        let devices = Reader::new(Rc::clone(&logind), move |opening| {
            Context::new(opening, &seat)
        })?;
        Ok(Self {
            logind,
            devices: Box::new(devices),
        })
    }

    /// The seat of the session `logind` controls, its input devices read
    /// by `devices`.
    #[must_use]
    pub fn with_devices(logind: Logind, devices: impl Devices + 'static) -> Self {
        Self {
            logind: Rc::new(RefCell::new(logind)),
            devices: Box::new(devices),
        }
    }

    /// The device at `path`, opened by logind for the session, and its
    /// number.
    ///
    /// # Errors
    ///
    /// When logind does not hand it over.
    pub fn take_device(&self, path: &Path) -> Result<(OwnedFd, DeviceNumber), Error> {
        Ok(self.logind.borrow_mut().take_device(path)?)
    }
}
