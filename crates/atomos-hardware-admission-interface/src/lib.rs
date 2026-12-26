// SPDX-License-Identifier: Apache-2.0

//! How a USB device is admitted to its driver, as PID 1, the USB admission
//! service and the test daemon all read it (decision 0310; archreview-r3
//! R3-7): one crate of what the three share, so that none links another's
//! program (§5d rule 4).
//!
//! - [`bus`]: the kernel's switches of the USB bus in sysfs, read and
//!   written through a handle of each device;
//! - [`confinement`]: the Landlock domain the admission service lays on
//!   itself, which the test daemon lays as the service does to break it
//!   from inside;
//! - [`relay`]: the account of the relay of logind's word to the service,
//!   and the socket it tells the service on.
//!
//! Which interface gets its driver -- the decision -- is PID 1's
//! (`atomos_init::peripherals`); the service's rounds are its own.
//!
//! ```
//! use atomos_hardware_admission_interface::bus::Bus;
//!
//! # fn main() -> Result<(), std::io::Error> {
//! // A machine's sysfs, here a directory of its own: one controller's root
//! // hub, `usb1`, and a device below it, `1-1`.
//! let sys = tempfile::tempdir()?;
//! std::fs::create_dir_all(sys.path().join("bus/usb/devices/usb1"))?;
//! std::fs::create_dir_all(sys.path().join("bus/usb/devices/1-1"))?;
//! let bus = Bus::under(sys.path());
//!
//! // The controllers, by their root hub's name, each opened as it is now:
//! // the places the admission service's Landlock domain lets it write.
//! let controllers: Vec<String> = bus.controllers().into_iter().map(|(name, _)| name).collect();
//! assert_eq!(controllers, ["usb1"]);
//! assert_eq!(
//!     bus.parameter(),
//!     sys.path().join("module/usbcore/parameters/authorized_default")
//! );
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod bus;
pub mod confinement;
pub mod relay;
