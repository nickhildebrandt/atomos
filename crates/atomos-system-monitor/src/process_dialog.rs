// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/memmaps.cpp`, `src/openfiles.cpp`; ported to Rust, the
//! banner that says why a process's files are unread atomos's own.
//!
//! What a process's three dialogs -- its properties, memory maps and open
//! files -- share: the process named in their subtitle as upstream names
//! it, and why its files could not be read, said in a sentence in their
//! banner and whole in the journal.
//!
//! Upstream's dialogs kept the last values they read without a word once
//! the process had ended, and showed an empty list where libgtop could not
//! read it; here the banner says either.

use atomos_journal::message::system_monitor::SYSTEM_MONITOR_PROCESS_UNREAD;
use atomos_journal::{Journal, Priority};
use atomos_system_monitor_model::processes::Process as Value;
use atomos_system_monitor_model::reader;

use crate::messages;

/// The process as a dialog's subtitle names it: "firefox (PID 4242)".
#[must_use]
pub fn subtitle(value: &Value) -> String {
    messages::filled(
        messages::PROCESS_AND_ID,
        &[&value.name, &value.pid.to_string()],
    )
}

/// Says in `banner` why the process's files could not be read, and in
/// `journal`, whole, where the banner did not say it already: an open
/// dialog reads its process again with every table, and one failure is
/// journalled once while it lasts. A process that has ended is no failure
/// to journal. Whether the banner says something new: the dialogs act on
/// the banner alone, and the answer is for the tests.
pub fn say(banner: &adw::Banner, error: &reader::Error, journal: &mut dyn Journal) -> bool {
    let sentence = said(error);
    if banner.is_revealed() && banner.title() == sentence {
        return false;
    }
    if !matches!(error, reader::Error::Gone { .. }) {
        journal.say(
            Priority::Warning,
            &SYSTEM_MONITOR_PROCESS_UNREAD,
            format_args!(
                "a process's files could not be read: {}",
                atomos_desktop_kit::journal::said(error)
            ),
        );
    }
    banner.set_title(&sentence);
    banner.set_revealed(true);
    true
}

/// Why the process's files could not be read, as the banner says it: that
/// it has ended, or that it cannot be read and why -- the kernel's answer
/// in the person's language where it gave one, the model's words where
/// what it gave was not what the kernel writes.
fn said(error: &reader::Error) -> String {
    let why = match error {
        reader::Error::Gone { .. } => return messages::translated(messages::ENDED),
        reader::Error::Refused { .. } => messages::reason(PERMISSION_DENIED),
        reader::Error::Unreadable { source, .. } => messages::reason(source.raw_os_error()),
        other => atomos_error::said(other),
    };
    messages::filled(messages::PROCESS_UNREADABLE, &[&why])
}

/// The kernel's `EACCES` (`include/uapi/asm-generic/errno-base.h`, alike on
/// every architecture), which the files of another user's process answer
/// with.
const PERMISSION_DENIED: i32 = 13;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_syscall_process::Errno;
    use atomos_system_monitor_model::reader;

    use super::said;

    #[test]
    fn each_failure_is_said_in_a_sentence() {
        assert_eq!(
            said(&reader::Error::Gone { pid: 7 }),
            "The process has ended"
        );
        assert_eq!(
            said(&reader::Error::Refused { pid: 7 }),
            "The process cannot be read: Permission denied"
        );
        assert_eq!(
            said(&reader::Error::Unreadable {
                path: PathBuf::from("/proc/7/maps"),
                source: Errno::NOENT,
            }),
            "The process cannot be read: No such file or directory"
        );
        let too_large = said(&reader::Error::TooLarge {
            path: PathBuf::from("/proc/7/maps"),
            limit: 16,
        });
        assert!(
            too_large.starts_with("The process cannot be read: ")
                && too_large.contains("/proc/7/maps"),
            "{too_large}"
        );
    }
}
