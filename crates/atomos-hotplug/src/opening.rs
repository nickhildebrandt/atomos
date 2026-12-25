// SPDX-License-Identifier: Apache-2.0

//! Every gate opened where the service cannot run (decision 0310; the
//! owner, 2026-12-23 06:24, item 6): `atomos-hotplug open`, which systemd
//! starts once the service failed to start again and again
//! (`OnFailure=`). It reads nothing a device says -- no descriptor, no
//! class, no driver table -- so no device can make it fail: it writes the
//! kernel's switches open and says, as loudly as the journal says
//! anything, that every USB device is admitted until the machine starts
//! again.
//!
//! **Not where a device ended the service.** The service marks a device
//! before its driver is let near it, and a mark found means a device ended
//! it ([`crate::service`]): then the gates stay as they are, said as
//! loudly. A device that ends the service again and again, under a new
//! name each time, so reaches nothing the person did not allow.

use std::io::Write;
use std::path::Path;

use atomos_hardware_admission_interface::bus::Bus;
use atomos_hardware_admission_interface::confinement::{Confined, Role};
use atomos_journal::Priority;

use crate::say;
use crate::service::REFUSED;

/// Every gate of the bus under `sys` opened and said, as [`open`] does, by
/// a process confined first to write the bus's switches alone
/// ([`Confined`], [`Role::Opening`]); a confinement the kernel refuses is
/// said, and the gates are opened all the same.
pub fn opened(sys: &Path, runtime: &Path, journal: &mut dyn Write) -> bool {
    let bus = Bus::under(sys);
    if let Err(error) = Confined::lay(sys, runtime, Role::Opening) {
        say(
            journal,
            Priority::Error,
            format_args!(
                "it runs unconfined, its writes bounded by its unit alone: {}",
                atomos_error::said(&error)
            ),
        );
    }
    open(&bus, runtime, journal)
}

/// Every gate of `bus` opened and said, unless the service's runtime
/// directory `runtime` holds the mark of a device that ended it, or its
/// marks cannot be read: whether every gate is as this leaves it.
pub fn open(bus: &Bus, runtime: &Path, journal: &mut dyn Write) -> bool {
    let marked = match std::fs::read_dir(runtime.join(REFUSED)) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .min(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => Some(format!(
            "whether one did cannot be read: {}",
            atomos_error::said(&error)
        )),
    };
    if let Some(mark) = marked {
        say(
            journal,
            Priority::Critical,
            format_args!(
                "the service that decides which USB device gets a driver could not run after a \
                 USB device may have ended it ({mark}), so no gate is opened: no USB device new \
                 to the machine gets a driver until it starts again"
            ),
        );
        return true;
    }
    let opened = bus.open();
    let failed = opened
        .as_ref()
        .err()
        .map_or_default(|error| format!("; one switch was refused: {}", atomos_error::said(error)));
    say(
        journal,
        Priority::Critical,
        format_args!(
            "the service that decides which USB device gets a driver could not run, so every USB \
             device is admitted, also while the machine is locked, until it starts again{failed}"
        ),
    );
    opened.is_ok()
}
