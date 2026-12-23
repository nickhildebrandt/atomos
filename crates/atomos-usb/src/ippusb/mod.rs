// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the USB-IF's IPP over USB specification
// (revision 1.0) as the scan strand of desktop-quality summarises it
// (section 5.3), and from ipp-usb's observed behaviour, its quirks among it
// (OpenPrinting, BSD-2-Clause; nothing of its code is taken).

//! IPP over USB, as a scanner speaks eSCL over it (decision 0305, roadmap
//! M22.95): the interfaces a device carries HTTP on, each a channel of its
//! own, and the quirks of the devices that need them.
//!
//! - [`interfaces`]: the device's interfaces of class 7, subclass 1 and
//!   protocol 4 -- IPP over USB -- at the alternate setting that is, each
//!   with its bulk endpoint in and out. The owner's Canon `LiDE 400` has two,
//!   its interfaces 1 and 2 at their setting 1 (scan.md section 9).
//! - [`channel`]: one interface as a channel one HTTP exchange at a time
//!   crosses: bytes sent to its endpoint out, bytes received from its
//!   endpoint in -- always a whole number of its packets asked, the
//!   surplus kept for the next receive, so that a device that sends more
//!   than was wanted overflows nothing -- and the interface's soft reset.
//! - [`quirks`]: ipp-usb's quirks that bear on eSCL, as rows.
//!
//! The specification lets a device say, in a descriptor of the class's
//! own, whether it carries HTTP other than IPP ("any HTTP"). The `LiDE 400`
//! carries none -- its configuration's 131 bytes are its interfaces and
//! endpoints alone -- and serves eSCL all the same, and ipp-usb asks for no
//! such descriptor: so none is asked for here either, and a device is a
//! scanner where its eSCL capabilities answer.

pub mod channel;
pub mod quirks;

use crate::descriptor::{Configuration, Transfer};

/// The printer class, `USB_CLASS_PRINTER`.
pub const CLASS: u8 = 7;

/// The printer subclass.
pub const SUBCLASS: u8 = 1;

/// The protocol of IPP over USB.
pub const PROTOCOL: u8 = 4;

/// An interface that carries IPP over USB, at the setting that does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    /// `bInterfaceNumber`.
    pub number: u8,
    /// `bAlternateSetting`: the setting of class 7/1/4.
    pub alternate: u8,
    /// The bulk endpoint the device sends on.
    pub inward: u8,
    /// The bulk endpoint the device is sent to.
    pub outward: u8,
    /// The longest packet of the endpoint in.
    pub packet: u16,
}

/// The interfaces of `configuration` that carry IPP over USB, each once --
/// its first setting of class 7/1/4 that has a bulk endpoint each way --
/// in the order of their numbers.
#[must_use]
pub fn interfaces(configuration: &Configuration) -> Vec<Interface> {
    let mut found: Vec<Interface> = Vec::new();
    for setting in &configuration.settings {
        if (setting.class, setting.subclass, setting.protocol) != (CLASS, SUBCLASS, PROTOCOL)
            || found.iter().any(|known| known.number == setting.interface)
        {
            continue;
        }
        let bulk = |inward: bool| {
            setting
                .endpoints
                .iter()
                .find(|endpoint| endpoint.transfer == Transfer::Bulk && endpoint.is_in() == inward)
        };
        if let (Some(inward), Some(outward)) = (bulk(true), bulk(false)) {
            found.push(Interface {
                number: setting.interface,
                alternate: setting.alternate,
                inward: inward.address,
                outward: outward.address,
                packet: inward.packet,
            });
        }
    }
    found.sort_by_key(|interface| interface.number);
    found
}
