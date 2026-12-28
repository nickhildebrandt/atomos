// SPDX-License-Identifier: Apache-2.0

//! The one entry a crash is said by: an instance of the catalogue's
//! [`PROCESS_CRASHED`], at the critical level as systemd says a crash, its
//! fields named as systemd-coredump(8) names the same facts where it names
//! them -- so that a reader who looks for `COREDUMP_UNIT=` finds the crash
//! -- and as atomos's own where it does not.
//!
//! What the entry may carry is fixed here, field by field: the kernel's
//! numbers, the units, the program's and the module's file names, their
//! build identifiers, the address and atomos's version. Nothing else of
//! the process reaches it.

use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::PROCESS_CRASHED;
use atomos_journal::{Journal, Priority};

use crate::arguments::Crash;
use crate::process::Described;

/// `COREDUMP_PID`: the process (systemd-coredump(8)).
pub const PID: FieldName = FieldName::new("COREDUMP_PID");
/// `COREDUMP_UID`: its real user.
pub const UID: FieldName = FieldName::new("COREDUMP_UID");
/// `COREDUMP_SIGNAL`: the signal's number.
pub const SIGNAL: FieldName = FieldName::new("COREDUMP_SIGNAL");
/// `COREDUMP_SIGNAL_NAME`: the signal's name.
pub const SIGNAL_NAME: FieldName = FieldName::new("COREDUMP_SIGNAL_NAME");
/// `COREDUMP_UNIT`: the unit of the system's manager that holds it.
pub const UNIT: FieldName = FieldName::new("COREDUMP_UNIT");
/// `COREDUMP_USER_UNIT`: the unit of its user's manager it ran in.
pub const USER_UNIT: FieldName = FieldName::new("COREDUMP_USER_UNIT");
/// `ATOMOS_PROGRAM`: its program's file name.
pub const PROGRAM: FieldName = FieldName::new("ATOMOS_PROGRAM");
/// `ATOMOS_BUILD_ID`: its program's build identifier.
pub const BUILD_ID: FieldName = FieldName::new("ATOMOS_BUILD_ID");
/// `ATOMOS_CRASH_MODULE`: the file name of the module the crash site is in.
pub const MODULE: FieldName = FieldName::new("ATOMOS_CRASH_MODULE");
/// `ATOMOS_CRASH_MODULE_BUILD_ID`: that module's build identifier.
pub const MODULE_BUILD_ID: FieldName = FieldName::new("ATOMOS_CRASH_MODULE_BUILD_ID");
/// `ATOMOS_CRASH_ADDRESS`: the crash site's address, in hexadecimal.
pub const ADDRESS: FieldName = FieldName::new("ATOMOS_CRASH_ADDRESS");
/// `ATOMOS_VERSION`: the atomos the machine runs, as its programs say it.
pub const VERSION: FieldName = FieldName::new("ATOMOS_VERSION");
/// `ATOMOS_UNREAD`: why nothing beyond the kernel's words is said.
pub const UNREAD: FieldName = FieldName::new("ATOMOS_UNREAD");

/// The crash `crash` said, with what was `described` of its process -- or
/// why nothing was, `unread` -- to `journal`.
pub fn said(crash: &Crash, described: &Described, unread: Option<&str>, journal: &mut dyn Journal) {
    let (pid, uid, signal, name) = (
        crash.process.to_string(),
        crash.user.to_string(),
        crash.signal.as_raw().to_string(),
        crash.signal.to_string(),
    );
    let address = described.address.map(|address| format!("0x{address:x}"));
    let mut fields = vec![
        (PID, pid.as_str()),
        (UID, uid.as_str()),
        (SIGNAL, signal.as_str()),
        (SIGNAL_NAME, name.as_str()),
        (VERSION, atomos_version::STATED),
    ];
    for (field, value) in [
        (UNIT, &described.unit),
        (USER_UNIT, &described.user_unit),
        (PROGRAM, &described.program),
        (BUILD_ID, &described.build_id),
        (MODULE, &described.module),
        (MODULE_BUILD_ID, &described.module_build_id),
        (ADDRESS, &address),
    ] {
        if let Some(value) = value {
            fields.push((field, value.as_str()));
        }
    }
    if let Some(unread) = unread {
        fields.push((UNREAD, unread));
    }
    let message = message(crash, described, address.as_deref(), unread);
    journal.record(
        &Entry::new(Priority::Critical, &message)
            .of(&PROCESS_CRASHED)
            .with(&fields),
    );
}

/// The entry's text, for a person.
fn message(
    crash: &Crash,
    described: &Described,
    address: Option<&str>,
    unread: Option<&str>,
) -> String {
    let who = described.program.as_deref().unwrap_or("a program");
    let within = described
        .user_unit
        .as_deref()
        .or(described.unit.as_deref())
        .map_or_else(String::new, |unit| format!(" in {unit}"));
    let at = match (described.module.as_deref(), address) {
        (Some(module), Some(address)) => format!(", at {module}+{address}"),
        (Some(module), None) => format!(", in {module}"),
        (None, Some(address)) => format!(", at {address} in no file"),
        (None, None) => String::new(),
    };
    let unread = unread.map_or_else(String::new, |why| format!("; nothing more was read: {why}"));
    format!(
        "Process {} ({who}) of user {}{within} was ended by {}{at}{unread}; no copy of its \
         memory is kept.",
        crash.process, crash.user, crash.signal
    )
}

#[cfg(test)]
mod tests {
    use atomos_journal::Journal;
    use atomos_journal::entry::Entry;
    use atomos_syscall_process::process::Signal;

    use super::said;
    use crate::arguments::Crash;
    use crate::process::Described;

    /// The entries said, each as its native datagram.
    #[derive(Default)]
    struct Kept(Vec<String>);

    impl Journal for Kept {
        fn record(&mut self, entry: &Entry<'_>) {
            self.0
                .push(String::from_utf8_lossy(&entry.native("atomos-crash-handler")).into_owned());
        }
    }

    const CRASH: Crash = Crash {
        process: 4242,
        thread: 4243,
        signal: Signal::SEGV,
        user: 1000,
        pidfd: 3,
        own_user: 641,
        own_group: 641,
    };

    fn entry(described: &Described, unread: Option<&str>) -> String {
        let mut kept = Kept::default();
        said(&CRASH, described, unread, &mut kept);
        assert_eq!(kept.0.len(), 1);
        kept.0.remove(0)
    }

    #[test]
    fn a_crash_read_whole_is_said_by_every_field_it_names() {
        let entry = entry(
            &Described {
                program: Some("atomos-text-editor".to_owned()),
                build_id: Some("ab01".to_owned()),
                unit: Some("user@1000.service".to_owned()),
                user_unit: Some("app-de.ts13.atomos.TextEditor.service".to_owned()),
                module: Some("libc.so.6".to_owned()),
                module_build_id: Some("cd02".to_owned()),
                address: Some(0x8_eb2c),
            },
            None,
        );
        for line in [
            "PRIORITY=2\n",
            "MESSAGE_ID=e8f49f592c9c4cb4be4ecc0560ac0900\n",
            "COREDUMP_PID=4242\n",
            "COREDUMP_UID=1000\n",
            "COREDUMP_SIGNAL=11\n",
            "COREDUMP_SIGNAL_NAME=SIGSEGV\n",
            "COREDUMP_UNIT=user@1000.service\n",
            "COREDUMP_USER_UNIT=app-de.ts13.atomos.TextEditor.service\n",
            "ATOMOS_PROGRAM=atomos-text-editor\n",
            "ATOMOS_BUILD_ID=ab01\n",
            "ATOMOS_CRASH_MODULE=libc.so.6\n",
            "ATOMOS_CRASH_MODULE_BUILD_ID=cd02\n",
            "ATOMOS_CRASH_ADDRESS=0x8eb2c\n",
            &format!("ATOMOS_VERSION={}\n", atomos_version::STATED),
            "MESSAGE=Process 4242 (atomos-text-editor) of user 1000 in \
             app-de.ts13.atomos.TextEditor.service was ended by SIGSEGV, at \
             libc.so.6+0x8eb2c; no copy of its memory is kept.\n",
        ] {
            assert!(entry.contains(line), "{line:?} is not in\n{entry}");
        }
        assert!(!entry.contains("ATOMOS_UNREAD"));
    }

    #[test]
    fn what_was_not_read_is_left_out_and_why_said() {
        let entry = entry(
            &Described::default(),
            Some("the process ended while it was read"),
        );
        assert!(entry.contains(
            "MESSAGE=Process 4242 (a program) of user 1000 was ended by SIGSEGV; nothing more \
             was read: the process ended while it was read; no copy of its memory is kept.\n"
        ));
        assert!(entry.contains("ATOMOS_UNREAD=the process ended while it was read\n"));
        for field in [
            "COREDUMP_UNIT",
            "ATOMOS_PROGRAM",
            "ATOMOS_BUILD_ID",
            "ATOMOS_CRASH_",
        ] {
            assert!(!entry.contains(field), "{field} in\n{entry}");
        }
    }

    #[test]
    fn a_crash_site_is_said_as_far_as_it_was_read() {
        let in_module = entry(
            &Described {
                unit: Some("a.service".to_owned()),
                module: Some("libx.so".to_owned()),
                ..Described::default()
            },
            None,
        );
        assert!(in_module.contains(" in a.service was ended by SIGSEGV, in libx.so; "));
        let nowhere = entry(
            &Described {
                address: Some(0x10),
                ..Described::default()
            },
            None,
        );
        assert!(nowhere.contains("was ended by SIGSEGV, at 0x10 in no file; "));
    }
}
