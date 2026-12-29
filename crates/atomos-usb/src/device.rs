// SPDX-License-Identifier: Apache-2.0

//! A device opened through usbfs, and its IPP-over-USB interfaces claimed:
//! the one part of this crate that needs a device, as thin as the calls it
//! makes, each of `atomos-syscall`'s `usb`.
//!
//! An interface is claimed from no driver but `usblp`: a printer's
//! interface whose first setting is the bidirectional printer's (7/1/2) is
//! `usblp`'s until a program claims it -- the kernel's printer driver binds
//! protocols one to three alone, so an interface of IPP over USB alone is
//! nobody's -- and any other driver's interface stays that driver's
//! (`USBDEVFS_DISCONNECT_CLAIM_IF_DRIVER`). Claimed, it is set to its
//! setting of IPP over USB. The claim ends when its value is dropped, and
//! at the latest when the device's descriptor is closed.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atomos_monotonic::{Deadline, Monotonic};
use atomos_syscall::usb::{self, Setup};
use atomos_syscall_process::Errno;

use crate::ippusb::Interface;
use crate::ippusb::channel::Pipe;

/// The printer class's `SOFT_RESET` (its specification, 1.1, 4.2.3).
const SOFT_RESET: u8 = 2;

/// `USB_TYPE_CLASS | USB_RECIP_INTERFACE`: the recipient some devices
/// take the soft reset at where they refuse it at "other" -- a stall,
/// `EPIPE` -- as ipp-usb asks again.
const REQUEST_CLASS_INTERFACE: u8 = 0x21;

/// A device, opened.
#[derive(Debug, Clone)]
pub struct Opened {
    node: Arc<OwnedFd>,
}

impl Opened {
    /// The device whose node is `node`.
    ///
    /// # Errors
    ///
    /// What the kernel answered: `EACCES` where the node is not the
    /// caller's to open, `ENOENT` where the device went.
    pub fn open(node: &Path) -> Result<Self, Errno> {
        Ok(Self {
            node: Arc::new(usb::open(node)?),
        })
    }

    /// The device reset on its port, as ipp-usb's `init-reset = hard`.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn reset(&self) -> Result<(), Errno> {
        usb::reset(&*self.node)
    }

    /// `interface` claimed -- from `usblp` where it holds it -- and set to
    /// its setting of IPP over USB.
    ///
    /// # Errors
    ///
    /// What the kernel answered: `EBUSY` where another driver or program
    /// holds it.
    pub fn claim(&self, interface: Interface) -> Result<Claimed, Errno> {
        usb::disconnect_claim(&*self.node, interface.number, c"usblp")?;
        let claimed = Claimed {
            node: Arc::clone(&self.node),
            interface,
        };
        usb::set_interface(&*self.node, interface.number, interface.alternate)?;
        Ok(claimed)
    }
}

/// An interface claimed, until it is dropped.
#[derive(Debug)]
pub struct Claimed {
    node: Arc<OwnedFd>,
    interface: Interface,
}

impl Pipe for Claimed {
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<usize, Errno> {
        usb::bulk_in(&*self.node, self.interface.inward, buffer, timeout)
    }

    fn send(&mut self, bytes: &[u8], timeout: Duration) -> Result<usize, Errno> {
        usb::bulk_out(&*self.node, self.interface.outward, bytes, timeout)
    }

    fn reset(&mut self, timeout: Duration) -> Result<(), Errno> {
        let index = u16::from(self.interface.number);
        soft_reset(timeout, |request_type, timeout| {
            let setup = Setup {
                request_type,
                request: SOFT_RESET,
                value: 0,
                index,
            };
            usb::control_out(&*self.node, setup, &[], timeout).map(drop)
        })
    }
}

/// The printer class's soft reset, asked by `asked` of a recipient within
/// what is left: at "other", and where the device stalls it (`EPIPE`) at
/// the interface, as ipp-usb asks again -- both within the one `timeout`,
/// so that a reset never outlasts the time a cancel leaves it (SC-8).
fn soft_reset(
    timeout: Duration,
    mut asked: impl FnMut(u8, Duration) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let deadline = Deadline::after(&Monotonic, timeout);
    match asked(usb::REQUEST_CLASS_OTHER, timeout) {
        Err(Errno::PIPE) => {
            let left = deadline.left();
            if left.is_zero() {
                return Err(Errno::TIMEDOUT);
            }
            asked(REQUEST_CLASS_INTERFACE, left)
        }
        other => other,
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        // A device gone has released it already; the descriptor's close
        // releases it at the latest.
        let _ = usb::release_interface(&*self.node, self.interface.number);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::usb::REQUEST_CLASS_OTHER;
    use atomos_syscall_process::Errno;

    use super::{REQUEST_CLASS_INTERFACE, soft_reset};

    // Requirement: SC-8 and ipp-usb's soft reset -- asked at "other", and
    // at the interface only where the device stalls it, both within the
    // one timeout a cancel leaves. Technique: partition of the first
    // answer (done, stalled, refused otherwise), and a stall that used the
    // whole timeout. Oracle: the recipients asked and the timeouts handed.
    #[test]
    fn a_soft_reset_asks_the_interface_only_after_a_stall_and_within_one_timeout() {
        let whole = Duration::from_secs(1);
        for (first, expected, asked_twice) in [
            (Ok(()), Ok(()), false),
            (Err(Errno::PIPE), Ok(()), true),
            (Err(Errno::NODEV), Err(Errno::NODEV), false),
        ] {
            let mut asked = Vec::new();
            let answered = soft_reset(whole, |recipient, timeout| {
                asked.push((recipient, timeout));
                if asked.len() == 1 { first } else { Ok(()) }
            });
            assert_eq!(answered, expected);
            assert_eq!(asked[0], (REQUEST_CLASS_OTHER, whole));
            assert_eq!(asked.len(), if asked_twice { 2 } else { 1 });
            if asked_twice {
                assert_eq!(asked[1].0, REQUEST_CLASS_INTERFACE);
                assert!(asked[1].1 <= whole, "{:?}", asked[1].1);
            }
        }
        // A stall that took the whole timeout leaves nothing to ask again.
        let mut asked = 0;
        let answered = soft_reset(Duration::from_millis(1), |_, timeout| {
            asked += 1;
            #[expect(
                clippy::disallowed_methods,
                reason = "the case's subject: a stall that takes the whole timeout, as a device that never answers does"
            )]
            std::thread::sleep(timeout);
            Err(Errno::PIPE)
        });
        assert_eq!((answered, asked), (Err(Errno::TIMEDOUT), 1));
    }
}
