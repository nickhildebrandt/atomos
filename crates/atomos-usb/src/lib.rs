// SPDX-License-Identifier: Apache-2.0

//! USB devices as a program of atomos reaches them through usbfs (decision
//! 0305, roadmap M22.95): what is attached, what each device describes,
//! and IPP over USB -- the way the scan service speaks eSCL to a scanner on
//! a cable, the owner's Canon `LiDE 400` among them.
//!
//! - [`descriptor`]: a device's descriptors read, every length checked
//!   before a byte under it, as the kernel reads them.
//! - [`attached`]: the devices attached now, as sysfs lists them, with
//!   nothing opened but sysfs's own files.
//! - [`ippusb`]: the interfaces of IPP over USB, each a channel of whole
//!   packets, and ipp-usb's quirks as rows.
//! - [`device`]: a device opened and its interfaces claimed, through
//!   `atomos-syscall`'s `usb`: the one part that needs a device.
//!
//! It holds no thread, timer or descriptor of its own: a device is opened
//! when it is used and closed when its value goes, so that a service idle
//! holds no device and leaves no transfer pending (SC-16).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod attached;
pub mod descriptor;
pub mod device;
pub mod ippusb;
