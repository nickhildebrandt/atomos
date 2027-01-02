// SPDX-License-Identifier: Apache-2.0

//! The service's messages that more than one place says, each said by its
//! one function here (C-WARNINGS-2, CONTRIBUTING §6a: every message of the
//! journal is said at one place), from the line that calls it.

use std::fmt::Display;

use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::hotplug::{
    LOGIND_LOST, LOGIND_UNREACHABLE, MEDIA_BUS_UNUSABLE, MEDIA_MOUNT_FAILED, MEDIA_MOUNTED,
    MEDIA_MOUNTER_UNUSABLE, MEDIA_UNMOUNT_FAILED, MEDIA_UNMOUNTED, PRESENCE_LATCH_NOT_KEPT,
    USB_ANNOUNCEMENTS_UNHEARD, USB_MEMORY_NOT_KEPT,
};
use atomos_journal::{Journal, Priority};

use crate::service::USB_NAME;

/// Says that the kernel's announcements of USB devices can no longer be
/// heard, `why`: the service cannot go on.
#[track_caller]
pub fn announcements_unheard(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &USB_ANNOUNCEMENTS_UNHEARD, why);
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

/// Says that logind can no longer be heard, `why`: nobody counts as
/// present until it is again.
#[track_caller]
pub fn logind_lost(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &LOGIND_LOST, why);
}

/// Says that logind cannot be reached, `why`: nobody counts as present
/// until it is.
#[track_caller]
pub fn logind_unreachable(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &LOGIND_UNREACHABLE, why);
}

/// Says that the latch of a lock heard cannot be kept, `why`: a restart
/// would forget it.
#[track_caller]
pub fn latch_not_kept(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &PRESENCE_LATCH_NOT_KEPT, why);
}

/// Says that a person's medium was mounted for them, `how`.
#[track_caller]
pub fn medium_mounted(journal: &mut dyn Journal, how: impl Display) {
    journal.say(Priority::Info, &MEDIA_MOUNTED, how);
}

/// Says that a person's medium could not be mounted, `why`.
#[track_caller]
pub fn medium_not_mounted(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &MEDIA_MOUNT_FAILED, why);
}

/// Says that a person's medium was unmounted, `how`.
#[track_caller]
pub fn medium_unmounted(journal: &mut dyn Journal, how: impl Display) {
    journal.say(Priority::Info, &MEDIA_UNMOUNTED, how);
}

/// Says that a person's medium could not be unmounted, `why`.
#[track_caller]
pub fn medium_not_unmounted(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Warning, &MEDIA_UNMOUNT_FAILED, why);
}

/// Says that the media service cannot use the system bus, `why`.
#[track_caller]
pub fn media_bus_unusable(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &MEDIA_BUS_UNUSABLE, why);
}

/// Says that the media service's mounter cannot serve, `why`.
#[track_caller]
pub fn mounter_unusable(journal: &mut dyn Journal, why: impl Display) {
    journal.say(Priority::Error, &MEDIA_MOUNTER_UNUSABLE, why);
}
