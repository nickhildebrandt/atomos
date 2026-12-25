// SPDX-License-Identifier: Apache-2.0

//! The baseline every service unit carries (§12), and how a unit of a named
//! exception departs from it, as systemd shows them: one table each,
//! [`BASELINE`] and [`A_BROWSER`](atomos_program_manifest::A_BROWSER), which the unit writer writes every unit
//! from (`atomos_program_manifest`) and the claims read back from
//! `systemctl show` -- the claims' own copy, once held equal to the unit
//! writer's by a test, is gone (archreview-r5 R5-6).

use atomos_program_manifest::{BASELINE, Departure};

/// How `systemctl show` reports a directive of [`BASELINE`].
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

impl Shown {
    /// How `systemctl show` reports `directive` of [`BASELINE`].
    #[must_use]
    fn of(directive: &str) -> Self {
        match directive {
            "PrivateTmp" => Self::Under("PrivateTmpEx"),
            "SystemCallFilter" | "SystemCallErrorNumber" => Self::Unread,
            _ => Self::AsWritten,
        }
    }
}

/// [`BASELINE`] as systemd reads it for a service unit that departs
/// from it by `departures` -- none for every unit but a named exception's:
/// the values `systemctl show` reports, a property each, of every directive
/// it shows with the value as written (`Shown`), a departure's as it
/// shows that.
pub fn baseline_as_systemd_shows(
    departures: &[Departure],
) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    BASELINE.iter().filter_map(|&(directive, value)| {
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
    use atomos_program_manifest::{A_BROWSER, BASELINE};

    use super::baseline_as_systemd_shows;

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
        for &(directive, value) in BASELINE {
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
                BASELINE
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
