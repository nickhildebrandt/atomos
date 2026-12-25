// SPDX-License-Identifier: Apache-2.0

//! The baseline every service unit carries (§12), and how a unit of a named
//! exception departs from it, as one table each: the unit module writes
//! every unit from them (`atomos_modules::systemd`), and the claims read them
//! back from `systemctl show` -- the unit module's own copy, once held equal
//! to the claims' by a test, is gone (archreview-r5 R5-6).

/// How a unit of a named exception to the §12 baseline (the unit module's
/// `Exception`, §15.6) departs from it in one directive: what the unit
/// module writes, and what a claim reads back from `systemctl show` -- one
/// row, so that the two cannot name different departures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Departure {
    /// Left out of the unit, so that systemd keeps its own default, which
    /// it shows as `shown`.
    Lifted {
        /// The directive, as systemd names it.
        directive: &'static str,
        /// What systemd shows for it once it is left out.
        shown: &'static str,
    },
    /// Written with a value of its own, narrower than lifting it, which
    /// systemd shows as written.
    Narrowed {
        /// The directive, as systemd names it.
        directive: &'static str,
        /// What the unit says instead of the baseline's value.
        value: &'static str,
    },
}

impl Departure {
    /// The directive it departs in.
    #[must_use]
    pub const fn directive(self) -> &'static str {
        match self {
            Self::Lifted { directive, .. } | Self::Narrowed { directive, .. } => directive,
        }
    }

    /// What systemd shows for the directive in a unit that departs so.
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Lifted { shown, .. } => shown,
            Self::Narrowed { value, .. } => value,
        }
    }
}

/// A web browser's departures from the baseline (Q-109): it compiles the
/// pages' scripts while it runs, which `MemoryDenyWriteExecute` exists to
/// stop; reads what processor and memory the machine has from `/proc`
/// beyond the processes; and confines every page it shows in namespaces of
/// its own -- a user namespace to drop its rights in, and a process and a
/// network namespace of each page's -- so `RestrictNamespaces` is narrowed
/// to those three rather than lifted. Each was measured: Chromium does not
/// start without any of them, nor with fewer namespaces. The three are
/// written in systemd's own order of them, which is the order it shows
/// them in.
pub const A_BROWSER: &[Departure] = &[
    Departure::Lifted {
        directive: "MemoryDenyWriteExecute",
        shown: "no",
    },
    Departure::Lifted {
        directive: "ProcSubset",
        shown: "all",
    },
    Departure::Narrowed {
        directive: "RestrictNamespaces",
        value: "net pid user",
    },
];

/// How `systemctl show` reports a directive of [`UNIT_BASELINE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// As the directive, with the value as written.
    AsWritten,
    /// Under another property's name, with the value as written:
    /// `PrivateTmp=` is shown as a yes or a no, and the word it was written
    /// with as `PrivateTmpEx=`.
    Under(&'static str),
    /// In a form of systemd's own -- the whole set a system call filter
    /// expands to, which changes with systemd rather than with anything this
    /// project decides; an error's number -- which no claim compares.
    Unread,
}

/// The directives every service unit gets, whatever it asked for (§12):
/// [§12]'s baseline, plus the ones that cost nothing and close something.
/// Each is here because turning it off would need an argument, and there is
/// nowhere to make one. One table: the unit module writes every unit from
/// it (`atomos_modules::systemd`), the claims read it back from
/// `systemctl show` ([`baseline_as_systemd_shows`]), and the conformance
/// rule `§12 baseline` holds it to the unit module's page.
///
/// `MemoryDenyWriteExecute` is in it, and what cannot live under it is a
/// **named exception** (the unit module's `Exception`, §15.6; [`A_BROWSER`])
/// rather than a field: a caller says what it is running, not which
/// directive to drop.
///
/// One that is **deliberately absent** is worth saying out loud, because its
/// absence looks like an oversight. `PrivateDevices` takes away
/// `/dev/net/tun`, which is what a VPN needs, and the block devices an
/// installer needs. Taking every device away and handing some back is a
/// blanket the caller then fights; device access is a **positive grant**,
/// like a capability, and lives in the caller's description where a
/// reviewer can see it (§12).
///
/// [§12]: ../../../CONTRIBUTING.md
pub const UNIT_BASELINE: &[(&str, &str)] = &[
    // The one that makes the others hold: no child of this can gain rights
    // the parent did not have.
    ("NoNewPrivileges", "yes"),
    // The filesystem is read-only except for what the service was given.
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    // What it writes to its temporary directories is its own, in a file
    // system in memory of its own -- a tenth of the memory, systemd's own
    // bound for one -- and gone when it stops; and so is the memory it
    // shares between its processes. Neither is the machine's, where one
    // service could fill half the memory for everybody (Q-229).
    ("PrivateTmp", "disconnected"),
    ("TemporaryFileSystem", "/dev/shm:mode=1777"),
    // A process table with nothing else in it.
    ("ProtectProc", "invisible"),
    ("ProcSubset", "pid"),
    // The kernel is not the service's business.
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    // No setuid binary it drops can be used to climb back out.
    ("RestrictSUIDSGID", "yes"),
    ("RemoveIPC", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("SystemCallArchitectures", "native"),
    // The set a well-behaved service uses, and nothing beyond it.
    ("SystemCallFilter", "@system-service"),
    ("SystemCallErrorNumber", "EPERM"),
    // No page is both writable and executable, so nothing this service was
    // talked into downloading becomes something it runs. The runtimes that
    // compile while they run are §15.6's named exception.
    ("MemoryDenyWriteExecute", "yes"),
    // What it creates is readable by nobody else.
    ("UMask", "0077"),
    // Devices are a positive grant (§12): the standard pseudo devices,
    // `/dev/null` and `/dev/urandom` among them, and what the caller was
    // granted -- where systemd's own default lets a unit that listed nothing
    // reach every device there is.
    ("DevicePolicy", "closed"),
];

impl Shown {
    /// How `systemctl show` reports `directive` of [`UNIT_BASELINE`].
    #[must_use]
    fn of(directive: &str) -> Self {
        match directive {
            "PrivateTmp" => Self::Under("PrivateTmpEx"),
            "SystemCallFilter" | "SystemCallErrorNumber" => Self::Unread,
            _ => Self::AsWritten,
        }
    }
}

/// [`UNIT_BASELINE`] as systemd reads it for a service unit that departs
/// from it by `departures` -- none for every unit but a named exception's:
/// the values `systemctl show` reports, a property each, of every directive
/// it shows with the value as written (`Shown`), a departure's as it
/// shows that.
pub fn baseline_as_systemd_shows(
    departures: &[Departure],
) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    UNIT_BASELINE.iter().filter_map(|&(directive, value)| {
        let value = departures
            .iter()
            .find(|departure| departure.directive() == directive)
            .map_or(value, |departure| departure.value());
        match Shown::of(directive) {
            Shown::AsWritten => Some((directive, value)),
            Shown::Under(property) => Some((property, value)),
            Shown::Unread => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{A_BROWSER, UNIT_BASELINE, baseline_as_systemd_shows};

    /// Verifies: REQ-SEC-235. Technique: exhaustive. Oracle: specification.
    #[test]
    fn systemd_shows_the_baseline_as_written_but_where_it_reports_a_form_of_its_own() {
        // Requirement (§12; systemd.exec(5), `systemctl show`): what the
        // claims compare is the one table as systemd reports it -- every
        // directive by its own name and value, `PrivateTmp=` under
        // `PrivateTmpEx=`, and neither the system call filter nor its
        // error, which systemd prints in forms of its own; and a browser's
        // unit with its departures as systemd shows them. Technique:
        // exhaustive over the table. Oracle: systemd's documented
        // properties, written out here, and the browser's table.
        let shown: Vec<(&str, &str)> = baseline_as_systemd_shows(&[]).collect();
        for &(directive, value) in UNIT_BASELINE {
            match directive {
                "PrivateTmp" => assert!(shown.contains(&("PrivateTmpEx", value))),
                "SystemCallFilter" | "SystemCallErrorNumber" => {
                    assert!(shown.iter().all(|&(property, _)| property != directive));
                }
                _ => assert!(shown.contains(&(directive, value)), "{directive}"),
            }
        }
        let browser: Vec<(&str, &str)> = baseline_as_systemd_shows(A_BROWSER).collect();
        assert_eq!(browser.len(), shown.len());
        for departure in A_BROWSER {
            assert!(browser.contains(&(departure.directive(), departure.value())));
        }
    }

    /// Verifies: REQ-SEC-235. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_browser_departs_from_the_baseline_only_in_directives_the_baseline_has() {
        // Requirement (Q-109, §15.6): a named exception lifts or narrows a
        // directive of the baseline, never one it does not write, and says
        // what systemd shows for each. Technique: exhaustive over the
        // browser's table. Oracle: the baseline table and systemd's
        // defaults for a directive left out (`MemoryDenyWriteExecute=no`,
        // `ProcSubset=all`).
        for departure in A_BROWSER {
            assert!(
                UNIT_BASELINE
                    .iter()
                    .any(|&(directive, _)| directive == departure.directive()),
                "{departure:?}"
            );
        }
        let shown: Vec<(&str, &str)> = A_BROWSER
            .iter()
            .map(|departure| (departure.directive(), departure.value()))
            .collect();
        assert_eq!(
            shown,
            [
                ("MemoryDenyWriteExecute", "no"),
                ("ProcSubset", "all"),
                ("RestrictNamespaces", "net pid user")
            ]
        );
    }
}
