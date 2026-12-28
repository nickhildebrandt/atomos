// SPDX-License-Identifier: Apache-2.0

//! The programs known to end while journald may not have read their last
//! datagram yet, each with its unit and the identifier its lines carry
//! (decision 0256 §1, "Stated openly: the last entries of a program that
//! ends").
//!
//! journald reads a datagram's unit from its sender's `/proc` when it takes
//! the datagram from its socket: a sender that has ended by then leaves the
//! line under no unit, its `SYSLOG_IDENTIFIER` kept. A reader of one of
//! these units' lines therefore asks the identifier too: the test daemon's
//! `journal` claims weigh a line of no unit said under it as the unit's
//! (atomos-testd's `journal::Whose`), and the repository's rule C-JOURNAL-1
//! refuses a read of the unit alone in the workspace's code, its list held
//! to this one by its tests.

/// A program that ends, and says its lines by a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending {
    /// The unit it runs in, as systemd names it.
    pub unit: &'static str,
    /// The identifier its lines carry, `SYSLOG_IDENTIFIER`.
    pub identifier: &'static str,
}

/// Every program known to end while its last datagram may not be read.
pub const ENDING: &[Ending] = &[
    // systemd's own oneshot, early in every boot: it moves what pstore kept
    // of a crash and says so by the native protocol as it ends.
    Ending {
        unit: "systemd-pstore.service",
        identifier: "systemd-pstore",
    },
    // OpenSSH's process of one connection logs by syslog's socket, and ends
    // as the connection closes.
    Ending {
        unit: "ssh.service",
        identifier: "sshd-session",
    },
    // The scan service is started by its socket and ends when idle; it says
    // its lines natively until it tells its stop (decision 0224), and an
    // entry of the catalogue at any time, and either may come after its
    // end.
    Ending {
        unit: "atomos-scand.service",
        identifier: "atomos-scand",
    },
];

/// The identifiers of the programs of [`ENDING`] that run in `unit`, named
/// with its type or without it, as `journalctl --unit` takes it.
pub fn identifiers_of(unit: &str) -> impl Iterator<Item = &'static str> {
    ENDING
        .iter()
        .filter(move |ending| {
            ending.unit == unit || ending.unit.strip_suffix(".service") == Some(unit)
        })
        .map(|ending| ending.identifier)
}

#[cfg(test)]
mod tests {
    use super::identifiers_of;

    /// Equivalence partitions of the unit's name: with its type, without
    /// it, another unit, and a name that only begins as a listed one's.
    #[test]
    fn a_unit_s_ending_programs_are_found_by_its_name_with_or_without_its_type() {
        assert_eq!(
            identifiers_of("ssh.service").collect::<Vec<_>>(),
            ["sshd-session"]
        );
        assert_eq!(
            identifiers_of("atomos-scand").collect::<Vec<_>>(),
            ["atomos-scand"]
        );
        assert_eq!(identifiers_of("sshd.service").count(), 0);
        assert_eq!(identifiers_of("ssh.socket").count(), 0);
    }
}
