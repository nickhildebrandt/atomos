// SPDX-License-Identifier: Apache-2.0

//! Which entries of the journal leave the machine (round 16, roadmap M7.5:
//! "clients filtered"): everything the system says -- the kernel, every
//! service, every unit of systemd's, a person's login as the services that
//! let them in say it -- and of what a person's own session says only what
//! went wrong, a warning or worse. The rest of a session's lines -- which
//! programs a person ran, what their desktop did -- stays in the machine's
//! own journal and nowhere else: data protection's minimisation (GDPR
//! Art. 5(1)(c)) and what a works council asks of a system that could
//! watch how people work (the Works Constitution Act,
//! Betriebsverfassungsgesetz, section 87(1) no. 6).
//!
//! The line is drawn by the entry, not by the machine: a machine has no
//! kind (a server is no "server" to atomos), and a person's session on a
//! server is a person's session too. An entry is a person's where journald
//! says it came from a person's session: a process of a person's account
//! (`_UID`), one in a session a person owns (`_SYSTEMD_OWNER_UID`), or a
//! unit of a user's manager (`_SYSTEMD_USER_UNIT`) whose account does not
//! read -- a manager runs as its account, and the manager systemd starts
//! for a system's account (`nobody`'s, a greeter's) is the system's. An account is a
//! person's by systemd's own ranges (`docs/UIDS-GIDS.md`), as decision 0122
//! counts one (`atomos_accounts::person::Rule::Systemd`): the regular
//! users, 1000 to 60000, and those systemd-homed makes, 60001 to 60513 --
//! not the dynamic users services run as (61184 to 65519), and not
//! `nobody`.
//!
//! An entry with a field that could not be read ([`Entry::unread`]) may be
//! a person's by that very field: it counts as one, and leaves the machine
//! only where it says a warning or worse. Where the line cannot be drawn,
//! it is drawn on the side of the person.

use atomos_accounts::person;

use crate::journal::file::Entry;

/// The priority from which a person's line leaves the machine: a warning,
/// and everything worse (syslog's `LOG_WARNING`).
pub const WARNING: u8 = 4;

/// The priority of a line that says none: journald's, `LOG_INFO`.
pub const UNSAID: u8 = 6;

/// Whether `entry` leaves the machine.
#[must_use]
pub fn shipped(entry: &Entry) -> bool {
    !personal(entry) || priority(entry) <= WARNING
}

/// Whether `entry` came from a person's session, or may have: a field of
/// it unread could have said so.
#[must_use]
pub fn personal(entry: &Entry) -> bool {
    let account = |field: &str| {
        entry
            .field(field)
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(|value| value.parse::<u32>().ok())
    };
    // systemd's rule of a person's account, as decision 0122 counts one.
    let a_person_s =
        |field: &str| account(field).is_some_and(|account| person::Rule::Systemd.counts(account));
    !entry.unread.is_empty()
        || a_person_s("_UID")
        || a_person_s("_SYSTEMD_OWNER_UID")
        || (entry.field("_SYSTEMD_USER_UNIT").is_some() && account("_UID").is_none())
}

/// The priority `entry` says, from 0, the most urgent, to 7; journald's
/// [`UNSAID`] where it says none or none that reads.
#[must_use]
pub fn priority(entry: &Entry) -> u8 {
    entry
        .field("PRIORITY")
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|priority| *priority <= 7)
        .unwrap_or(UNSAID)
}

#[cfg(test)]
mod tests {
    use super::{personal, priority, shipped};
    use crate::journal::file::Entry;

    fn entry(fields: &[(&str, &str)]) -> Entry {
        Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 1,
            monotonic: 1,
            boot_id: [0; 16],
            fields: fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                .collect(),
            unread: Vec::new(),
        }
    }

    #[test]
    fn a_system_entry_leaves_the_machine_at_every_priority() {
        for level in ["0", "4", "6", "7"] {
            assert!(shipped(&entry(&[("_UID", "0"), ("PRIORITY", level)])));
        }
        // The edges of the people's accounts: below and above them, a
        // system's, and systemd's dynamic users.
        for account in ["999", "60514", "61184", "65534"] {
            assert!(!personal(&entry(&[("_UID", account)])), "{account}");
        }
        assert!(shipped(&entry(&[])));
        // The manager systemd starts for a system's account: the system's.
        for account in ["0", "65534"] {
            assert!(
                !personal(&entry(&[
                    ("_SYSTEMD_USER_UNIT", "init.scope"),
                    ("_UID", account)
                ])),
                "{account}"
            );
        }
    }

    #[test]
    fn a_person_s_entry_leaves_only_from_a_warning_up() {
        for account in ["1000", "60000", "60001", "60513"] {
            assert!(personal(&entry(&[("_UID", account)])), "{account}");
        }
        assert!(personal(&entry(&[("_SYSTEMD_OWNER_UID", "1000")])));
        assert!(personal(&entry(&[("_SYSTEMD_USER_UNIT", "app.service")])));
        assert!(personal(&entry(&[
            ("_SYSTEMD_USER_UNIT", "app.service"),
            ("_UID", "1000")
        ])));
        for (level, leaves) in [
            ("0", true),
            ("3", true),
            ("4", true),
            ("5", false),
            ("7", false),
        ] {
            assert_eq!(
                shipped(&entry(&[("_UID", "1000"), ("PRIORITY", level)])),
                leaves,
                "{level}"
            );
        }
        // No priority said is journald's info, which stays.
        assert!(!shipped(&entry(&[("_UID", "1000")])));
    }

    #[test]
    fn an_entry_with_a_field_unread_counts_as_a_person_s() {
        // A system's account said, and a field unread that could have been
        // _SYSTEMD_OWNER_UID: the line is drawn on the person's side.
        let mut unread = entry(&[("_UID", "0"), ("PRIORITY", "6")]);
        unread.unread = vec!["a field compressed as no library here unpacks".to_owned()];
        assert!(personal(&unread));
        assert!(!shipped(&unread));
        // An error it says leaves, as a person's does.
        unread.fields[1].1 = b"3".to_vec();
        assert!(shipped(&unread));
    }

    #[test]
    fn a_priority_that_does_not_read_is_journald_s_info() {
        assert_eq!(priority(&entry(&[("PRIORITY", "2")])), 2);
        for unread in ["8", "-1", "warning", ""] {
            assert_eq!(priority(&entry(&[("PRIORITY", unread)])), 6, "{unread:?}");
        }
        assert_eq!(priority(&entry(&[])), 6);
        assert!(!personal(&entry(&[("_UID", "a person")])));
    }
}
