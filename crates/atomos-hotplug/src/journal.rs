// SPDX-License-Identifier: Apache-2.0

//! The service's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it.

use std::fmt::Display;

use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::hotplug::{
    USB_ANNOUNCEMENTS_UNHEARD, USB_MEMORY_NOT_KEPT, USB_SERVICE_UNCONFINED,
};
use atomos_journal::{Journal, Priority};

use crate::service::USB_NAME;

/// Says that the kernel's announcements of USB devices can no longer be
/// heard, `why`: the service cannot go on.
#[track_caller]
pub fn announcements_unheard(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &USB_ANNOUNCEMENTS_UNHEARD, why);
}

/// Says that the service, or the unit that opens the gates, runs without
/// the Landlock domain it lays on itself, for `why`: its writes are bounded
/// by its unit alone.
#[track_caller]
pub fn unconfined(journal: &mut dyn Journal, why: impl Display) {
    journal.say(
        Priority::Error,
        &USB_SERVICE_UNCONFINED,
        format_args!("it runs unconfined, its writes bounded by its unit alone: {why}"),
    );
}

/// Says that what the service remembers across a restart could not be
/// kept, read or forgotten, `why` -- of the USB device named `device`,
/// which [`USB_NAME`] names, where it is of one.
#[track_caller]
pub fn memory_not_kept(journal: &mut dyn Journal, device: Option<&str>, why: impl Display) {
    let text = why.to_string();
    let named = device.map(|name| [Field::new(USB_NAME, &Technical(name))]);
    journal.record(
        &Entry::new(Priority::Error, &USB_MEMORY_NOT_KEPT, &text)
            .with(named.as_ref().map_or(&[][..], |named| &named[..])),
    );
}
